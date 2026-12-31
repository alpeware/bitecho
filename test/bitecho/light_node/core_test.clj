(ns bitecho.light-node.core-test
  "Tests and generative invariants for the pure light-node protocol state machine."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.record :as core-record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.rendezvous.core :as rdv]
            [bitecho.shell.browser :as browser]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- sample-pubkey-hex
  "Returns an 88-character SubjectPublicKeyInfo hex string for testing."
  []
  (basalt/bytes->hex (:public (crypto/generate-keypair))))

(defn- test-identity
  "Creates a test identity map with keypair."
  []
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))]
    {:identity {:pubkey-hex pub-hex
                :fingerprint "95:09:40:3B:04:A0:B3:F5:88:26:51:CE:C9:A9:8E:0C:A1:15:92:8F:D5:7D:4A:11:A2:6C:3C:B0:0B:AB:0C:3B"
                :ice-creds {:ufrag "ufrag123" :pwd "pwd123456789012345678901"}}
     :keypair kp
     :pubkey-hex pub-hex
     :privkey-bytes (:private kp)}))

(def gen-text-message
  "Generator for non-blank ascii test strings."
  (gen/such-that #(not (str/blank? %))
                 (gen/fmap (partial apply str) (gen/vector gen/char-ascii 1 128))))

(defn- rx-v2
  "Upgrades internal `:v 1` test envelopes produced by 3-arity `handle-command` into real
   signed `:v 2` envelopes before passing them to `hub-dispatch/handle-wire-payload`."
  [st env & more]
  (let [eff (if (and (map? env) (not= 2 (:v env)) (string? (:agent-pubkey env)) (map? (:event env)))
              (env2-h/upgrade-env env)
              env)]
    (apply hub-dispatch/handle-wire-payload st eff more)))

(defn- gossip-env?
  "Predicate to detect gossip network envelopes."
  [env]
  (or (= :receive-gossip (:type env))
      (= :receive-gossip (get-in env [:event :type]))
      (and (= 2 (:v env)) (= :gossip/msg (:t env)))))

(defspec ^{:doc "Property: Two-party light-node rendezvous and sealed-channel bidirectional messaging conversation"}
  prop-two-party-sealed-conversation 20
  (prop/for-all [msg1-text gen-text-message
                 msg2-text gen-text-message
                 autonomous? gen/boolean]
                (let [alice (test-identity)
                      bob (test-identity)
                      descriptor {:network :devnet
                                  :treasury-pubkey (sample-pubkey-hex)
                                  :custody-pubkey (sample-pubkey-hex)
                                  :nodes {:node1 {:node-id :node1 :ip "127.0.0.1" :port 5000 :agent-port 5010
                                                  :pubkey (:pubkey-hex alice)
                                                  :fingerprint "95:09:40:3B:04:A0:B3:F5:88:26:51:CE:C9:A9:8E:0C:A1:15:92:8F:D5:7D:4A:11:A2:6C:3C:B0:0B:AB:0C:3B"
                                                  :ice-ufrag "ufrag123" :ice-pwd "pwd123456789012345678901"}}}
                      ;; Init states
                      st-alice0 (hub-pers/init-light-state (:identity alice) {:bootstrap descriptor :epoch 1})
                      st-bob0 (hub-pers/init-light-state (:identity bob) {:bootstrap descriptor :epoch 1 :autonomous? autonomous?})
                      ;; 1. Alice creates channel offer
                      offer-cmd {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10 "burn" 500}
                      res-offer (hub-dispatch/handle-command st-alice0 offer-cmd (:privkey-bytes alice))
                      st-alice1 (:state res-offer)
                      offer-resp (hub-common/fx-reply res-offer)
                      session-id (get offer-resp "session_id")
                      offer-envelopes (hub-common/fx-envelopes res-offer)
                      offer-env (first (filter gossip-env? offer-envelopes))
                      ;; 2. Bob receives offer
                      res-bob-offer (rx-v2 st-bob0 offer-env (:privkey-bytes bob))
                      st-bob1 (:state res-bob-offer)
                      ;; If not autonomous, Bob accepts manually
                      bob-acc-res (when-not autonomous?
                                    (hub-dispatch/handle-command st-bob1 {"cmd" "accept" "session_id" session-id} (:privkey-bytes bob)))
                      st-bob2 (if autonomous? st-bob1 (:state bob-acc-res))
                      accept-env (first (filter gossip-env? (if autonomous?
                                                              (hub-common/fx-envelopes res-bob-offer)
                                                              (hub-common/fx-envelopes bob-acc-res))))
                      ;; 3. Alice receives accept
                      res-alice-accept (rx-v2 st-alice1 accept-env (:privkey-bytes alice))
                      st-alice2 (:state res-alice-accept)
                      ;; Both sessions should now be open
                      alice-sess (get-in st-alice2 [:sessions session-id])
                      bob-sess (get-in st-bob2 [:sessions session-id])
                      open-ok? (and (= "open" (:state alice-sess))
                                    (= "open" (:state bob-sess)))
                      ;; 4. Alice sends message to Bob
                      send-cmd1 {"cmd" "send" "session_id" session-id "text" msg1-text "burn" 500}
                      res-send1 (hub-dispatch/handle-command st-alice2 send-cmd1 (:privkey-bytes alice))
                      st-alice3 (:state res-send1)
                      msg1-env (first (filter gossip-env? (hub-common/fx-envelopes res-send1)))
                      ;; Bob receives message 1
                      res-bob-rx1 (rx-v2 st-bob2 msg1-env (:privkey-bytes bob))
                      st-bob3 (:state res-bob-rx1)
                      inbox-res1 (hub-dispatch/handle-command st-bob3 {"cmd" "inbox"} (:privkey-bytes bob))
                      st-bob4 (:state inbox-res1)
                      bob-inbox (hub-common/fx-reply inbox-res1 "messages")
                      msg1-delivered? (= msg1-text (get (first bob-inbox) :text))
                      ;; 5. Bob sends reply to Alice
                      send-cmd2 {"cmd" "send" "session_id" session-id "text" msg2-text "burn" 500}
                      res-send2 (hub-dispatch/handle-command st-bob4 send-cmd2 (:privkey-bytes bob))
                      _st-bob5 (:state res-send2)
                      msg2-env (first (filter gossip-env? (hub-common/fx-envelopes res-send2)))
                      ;; Alice receives message 2
                      res-alice-rx2 (rx-v2 st-alice3 msg2-env (:privkey-bytes alice))
                      st-alice4 (:state res-alice-rx2)
                      inbox-res2 (hub-dispatch/handle-command st-alice4 {"cmd" "inbox"} (:privkey-bytes alice))
                      alice-inbox (hub-common/fx-reply inbox-res2 "messages")
                      msg2-delivered? (= msg2-text (get (first alice-inbox) :text))]
                  (and open-ok?
                       msg1-delivered?
                       msg2-delivered?))))

(defspec ^{:doc "Property: 120-epoch DM offer skew tolerance (BUG-DM-EPOCH-SKEW) and replay-protection enforcement in wire payload processing for non-open sessions"}
  prop-epoch-skew-and-replay-protection 40
  (prop/for-all [skew (gen/choose -180 180)
                 duplicate? gen/boolean]
                (let [alice (test-identity)
                      bob (test-identity)
                      callee (:pubkey-hex bob)
                      cmd {"cmd" "offer" "callee" callee "price" 10 "burn" 500}
                      msg-epoch (+ 200 skew)
                      st-alice (hub-pers/init-light-state (:identity alice) {:epoch msg-epoch})
                      res-offer (hub-dispatch/handle-command st-alice cmd (:privkey-bytes alice))
                      offer-env (first (filter gossip-env? (hub-common/fx-envelopes res-offer)))
                      st-bob (hub-pers/init-light-state (:identity bob) {:epoch 200})
                      res-bob (rx-v2 st-bob offer-env (:privkey-bytes bob))
                      within-tolerance? (<= (Math/abs (long skew)) hub-pers/default-max-offer-epoch-skew)]
                  (if within-tolerance?
                    (let [accepted? (= 1 (count (:pending-offers (:state res-bob))))
                          res-replay (rx-v2 (:state res-bob) offer-env (:privkey-bytes bob))
                          replay-dropped? (= 1 (count (:pending-offers (:state res-replay))))]
                      (and accepted? (if duplicate? replay-dropped? true)))
                    (and (empty? (:pending-offers (:state res-bob)))
                         (empty? (get-in res-bob [:state :pending-offers]))
                         (pos? (get-in (:state res-bob) [:diagnostics :epoch-skew-dropped] 0)))))))

(defspec ^{:doc "Property: JSONL processor handles arbitrary strings without crashing and never leaks private keys"}
  prop-jsonl-robustness-and-no-key-leaks 50
  (prop/for-all [input-str (gen/one-of [(gen/fmap (partial apply str) (gen/vector gen/char-ascii 0 64))
                                        (gen/fmap (partial apply str) (gen/vector gen/char-alphanumeric 0 64))
                                        (gen/elements ["{}" "{\"cmd\":\"unknown\"}" "{\"cmd\":\"identity\"}" "not-json" "{\"cmd\":123}"])])
                 cmd (gen/elements ["identity" "status" "inbox" "discover" "malformed"])]
                (let [alice (test-identity)
                      state (hub-pers/init-light-state (:identity alice) {})
                      priv-hex (basalt/bytes->hex (:privkey-bytes alice))
                      line (if (= cmd "malformed") input-str (str "{\"cmd\":\"" cmd "\"}"))
                      res (hub-dispatch/process-jsonl-line state line (:privkey-bytes alice))
                      json-resp-str (json/write-str (hub-common/fx-reply res))
                      events-str (json/write-str (hub-common/fx-stdout-events res))]
                  (and (map? (:state res))
                       (map? (hub-common/fx-reply res))
                       (vector? (hub-common/fx-stdout-events res))
                       (vector? (hub-common/fx-envelopes res))
                       ;; Key leak invariant: private key hex must NEVER appear in output
                       (not (str/includes? json-resp-str priv-hex))
                       (not (str/includes? events-str priv-hex))))))

(deftest test-handle-command-nested-and-flat-args
  (testing "handle-command produces identical results for flat maps and {\"cmd\": ..., \"args\": {...}}"
    (let [id (test-identity)
          state (hub-pers/init-light-state (:identity id) {})
          cmd-flat {"cmd" "offer" "callee" (sample-pubkey-hex) "price" 15 "burn" 600}
          cmd-nested {"cmd" "offer" "args" {"callee" (get cmd-flat "callee") "price" 15 "burn" 600}}
          res-flat (hub-dispatch/handle-command state cmd-flat (:privkey-bytes id))
          res-nested (hub-dispatch/handle-command state cmd-nested (:privkey-bytes id))]
      (is (= (dissoc (hub-common/fx-reply res-flat) "session_id")
             (dissoc (hub-common/fx-reply res-nested) "session_id")))
      (is (= 15 (hub-common/fx-reply res-flat "price")))
      (is (= 15 (hub-common/fx-reply res-nested "price"))))))

(defspec ^{:doc "Property: Tampered offers (price, epoch, session-id, offer-hash) are rejected, untampered accepted"}
  prop-offer-integrity-and-tamper-rejection 25
  (prop/for-all [price (gen/choose 1 1000)
                 epoch (gen/choose 1 100)
                 tamper-field (gen/elements [:price :epoch :session-id :offer-hash :none])]
                (let [alice (test-identity)
                      bob (test-identity)
                      callee (:pubkey-hex bob)
                      cmd {"cmd" "offer" "callee" callee "price" price "burn" 500}
                      st-alice (hub-pers/init-light-state (:identity alice) {:epoch epoch})
                      res-offer (hub-dispatch/handle-command st-alice cmd (:privkey-bytes alice))
                      offer-env (first (filter gossip-env? (hub-common/fx-envelopes res-offer)))
                      raw-msg (try (hub-pers/thaw-payload (get-in offer-env [:event :message :payload])) (catch Exception _ nil))
                      tampered-msg (case tamper-field
                                     :price (assoc raw-msg :price (inc price))
                                     :epoch (assoc raw-msg :epoch (+ epoch 150))
                                     :session-id (assoc raw-msg :session-id "sess-forged")
                                     :offer-hash (assoc raw-msg :offer-hash "hash-forged")
                                     :none raw-msg)
                      st-bob (hub-pers/init-light-state (:identity bob) {:epoch epoch})
                      res-bob (rx-v2 st-bob tampered-msg (:privkey-bytes bob))]
                  (if (= tamper-field :none)
                    (and (= 1 (count (:pending-offers (:state res-bob))))
                         (= 1 (count (hub-common/fx-stdout-events res-bob))))
                    (and (empty? (:pending-offers (:state res-bob)))
                         (if (= tamper-field :epoch)
                           (= 1 (count (hub-common/fx-stdout-events res-bob)))
                           (empty? (hub-common/fx-stdout-events res-bob))))))))

(defspec ^{:doc "Property: Consecutive transfers auto-increment seq and chain causal deps"}
  prop-transfer-auto-sequence-and-deps 20
  (prop/for-all [n (gen/choose 2 5)]
                (let [alice (test-identity)
                      recipient (sample-pubkey-hex)
                      st0 (hub-pers/init-light-state (:identity alice) {})
                      steps (reduce (fn [{:keys [state txs]} _]
                                      (let [cmd {"cmd" "transfer" "recipient" recipient "amount" 100}
                                            res (hub-dispatch/handle-command state cmd (:privkey-bytes alice))
                                            resp (hub-common/fx-reply res)]
                                        {:state (:state res)
                                         :txs (conj txs resp)}))
                                    {:state st0 :txs []}
                                    (range n))
                      txs (:txs steps)]
                  (and (= n (count txs))
                       (= (range 1 (inc n)) (map #(get % "seq") txs))
                       (every? #(and (get % "ok")
                                     (= (get % "transfer_hash") (get % "tx_id"))
                                     (= recipient (get % "receiver"))
                                     (= recipient (get % "recipient")))
                               txs)
                       (= (get-in steps [:state :transfer-seq]) n)
                       (= (get-in steps [:state :last-transfer-hash]) (get (last txs) "transfer_hash"))))))

(deftest test-non-vacuous-epoch-skew-and-adoption
  (testing "Light node adopts first epoch when uninitialized and rejects DM offer skew > 120 on non-open session even from epoch 0"
    (let [alice (test-identity)
          bob (test-identity)
          callee (:pubkey-hex bob)
          make-offer (fn [ep]
                       (let [st-alice (hub-pers/init-light-state (:identity alice) {:epoch ep})
                             res (hub-dispatch/handle-command st-alice {"cmd" "offer" "callee" callee "price" 10 "burn" 500} (:privkey-bytes alice))]
                         (first (filter gossip-env? (hub-common/fx-envelopes res)))))
          st0 (hub-pers/init-light-state (:identity bob) {})
          ;; 1. First offer arrives with epoch 0 -> node adopts epoch 0
          res1 (rx-v2 st0 (make-offer 0) (:privkey-bytes bob))
          st1 (:state res1)
          ;; 2. Offer arrives with epoch 121 (> 120 skew from 0) -> dropped!
          res2 (rx-v2 st1 (make-offer 121) (:privkey-bytes bob))
          ;; 3. Offer arrives with epoch 120 (<= 120 skew from 0) -> accepted!
          res3 (rx-v2 st1 (make-offer 120) (:privkey-bytes bob))]
      (is (false? (:epoch-initialized? st0)))
      (is (= 0 (:epoch st1)))
      (is (true? (:epoch-initialized? st1)))
      (is (= 1 (count (:pending-offers st1))))
      (is (= 1 (count (:pending-offers (:state res2)))))
      (is (= 2 (count (:pending-offers (:state res3))))))))

(deftest test-open-session-epoch-skew-immunity
  (testing "Open session established at epoch 100 continues to accept sealed-message, session-ack, p2p-offer, and p2p-answer at epoch 5000"
    (let [alice (test-identity)
          bob (test-identity)
          session-id "sess-long-lived"
          sec (byte-array 32)
          alice-keys (sealed/derive-channel-keys sec session-id :initiator)
          bob-keys (sealed/derive-channel-keys sec session-id :responder)
          plain (.getBytes "hello long-lived session" "UTF-8")
          make-sealed-msg (fn [ep seq-n]
                            (let [s (sealed/seal-message (:tx-key alice-keys) seq-n plain (.getBytes session-id "UTF-8"))]
                              {:bitecho/type :sealed-message
                               :session-id session-id
                               :sender (:pubkey-hex alice)
                               :recipient (:pubkey-hex bob)
                               :epoch ep
                               :seq seq-n
                               :nonce (basalt/bytes->hex (:nonce s))
                               :ciphertext (basalt/bytes->hex (:ciphertext s))}))
          st-bob (-> (hub-pers/init-light-state (:identity bob) {:epoch 5000})
                     (assoc-in [:sessions session-id]
                               {:session-id session-id
                                :peer (:pubkey-hex alice)
                                :role :responder
                                :state "open"
                                :epoch 100
                                :rx-key (:rx-key bob-keys)
                                :tx-key (:tx-key bob-keys)
                                :replay-window (sealed/init-replay-window 64)
                                :p2p {:phase :connecting
                                      :signal-seq 1}}))
          ;; 1. Sealed message with peer epoch 100 arriving at Bob (epoch 5000) -> ACCEPTED!
          res1 (rx-v2 st-bob (make-sealed-msg 100 1) (:privkey-bytes bob))]
      (is (= 1 (count (:inbox (:state res1)))))
      (is (= 5000 (get-in (:state res1) [:sessions session-id :epoch])))

      ;; 2. Replay of seq 1 on the open session is REJECTED by replay window
      (let [res-replay (rx-v2 (:state res1) (make-sealed-msg 100 1) (:privkey-bytes bob))]
        (is (= 1 (count (:inbox (:state res-replay))))))

      ;; 3. Sealed message with peer epoch 0 arriving at Bob (epoch 5000) -> ACCEPTED!
      (let [res2 (rx-v2 (:state res1) (make-sealed-msg 0 2) (:privkey-bytes bob))]
        (is (= 2 (count (:inbox (:state res2)))))
        (is (= 5000 (get-in (:state res2) [:sessions session-id :epoch]))))

      ;; 4. Session ACK with epoch 100 -> ACCEPTED!
      (let [ack-msg {:bitecho/type :session-ack
                     :session-id session-id
                     :sender (:pubkey-hex alice)
                     :recipient (:pubkey-hex bob)
                     :epoch 100
                     :acked-seq 1
                     :ack-seq 1}
            res-ack (rx-v2 (:state res1) ack-msg (:privkey-bytes bob))]
        (is (some? (get-in (:state res-ack) [:sessions session-id]))))

      ;; 5. P2P-offer on open session with epoch 100 and signal-seq 2 -> ACCEPTED!
      (let [st-alice (-> (hub-pers/init-light-state (:identity alice) {:epoch 100})
                         (assoc-in [:sessions session-id]
                                   {:session-id session-id
                                    :peer (:pubkey-hex bob)
                                    :role :initiator
                                    :state "open"
                                    :epoch 100
                                    :p2p {:local-signal-seq 1}}))
            res-alice (hub-dispatch/handle-command st-alice
                                                   {"cmd" "p2p-offer"
                                                    "session_id" session-id
                                                    "candidates" ["udp://198.51.100.1:5010"]}
                                                   (:privkey-bytes alice))
            offer-env (first (hub-common/fx-envelopes res-alice))
            res-p2p (rx-v2 (:state res1) offer-env (:privkey-bytes bob))
            ;; 6. Stale P2P-offer with signal-seq 1 (<= current 2) -> REJECTED
            st-alice-stale (-> (hub-pers/init-light-state (:identity alice) {:epoch 5000})
                               (assoc-in [:sessions session-id]
                                         {:session-id session-id
                                          :peer (:pubkey-hex bob)
                                          :role :initiator
                                          :state "open"
                                          :epoch 5000
                                          :p2p {:local-signal-seq 0}}))
            res-alice-stale (hub-dispatch/handle-command st-alice-stale
                                                         {"cmd" "p2p-offer"
                                                          "session_id" session-id
                                                          "candidates" ["udp://198.51.100.1:5010"]}
                                                         (:privkey-bytes alice))
            stale-env (first (hub-common/fx-envelopes res-alice-stale))
            res-stale (rx-v2 (:state res-p2p) stale-env (:privkey-bytes bob))]
        (is (= :offer-received (get-in (:state res-p2p) [:sessions session-id :p2p :phase])))
        (is (pos? (get-in (:state res-stale) [:diagnostics :p2p-signal-deduped] 0)))
        (is (empty? (hub-common/fx-stdout-events res-stale))))

      ;; 7. Non-open session still enforces 2-epoch skew check!
      (let [closed-sid "sess-closed"
            st-closed (assoc-in (:state res1) [:sessions closed-sid]
                                {:session-id closed-sid
                                 :peer (:pubkey-hex alice)
                                 :role :responder
                                 :state "closed"
                                 :epoch 100})
            closed-msg (assoc (make-sealed-msg 100 1) :session-id closed-sid)
            res-closed (rx-v2 st-closed closed-msg (:privkey-bytes bob))]
        (is (pos? (get-in (:state res-closed) [:diagnostics :epoch-skew-dropped] 0)))))))

(deftest test-p2p-connection-failure-auto-relay-fallback
  (testing "handle-p2p-connection-failure defaults auto-relay-fallback? to true unless explicitly false"
    (let [alice (test-identity)
          sid "sess-p2p-fail"
          st (-> (hub-pers/init-light-state (:identity alice) {})
                 (assoc-in [:sessions sid] {:session-id sid
                                            :peer (sample-pubkey-hex)
                                            :state "open"
                                            :p2p {:phase :connecting}}))
          st-failed (hub-msg/handle-p2p-connection-failure st sid "dial-timeout")]
      (is (= :closed (get-in st-failed [:sessions sid :p2p :phase])))
      (is (= true (get-in st-failed [:sessions sid :relay-fallback?])))
      (is (= true (get-in st-failed [:sessions sid :p2p :relay-fallback?]))))

    (testing "explicit :auto-relay-fallback? false suppresses relay-fallback?"
      (let [alice (test-identity)
            sid "sess-p2p-fail"
            st (-> (hub-pers/init-light-state (:identity alice) {:auto-relay-fallback? false})
                   (assoc-in [:sessions sid] {:session-id sid
                                              :peer (sample-pubkey-hex)
                                              :state "open"
                                              :p2p {:phase :connecting}}))
            st-failed (hub-msg/handle-p2p-connection-failure st sid "dial-timeout")]
        (is (= :closed (get-in st-failed [:sessions sid :p2p :phase])))
        (is (nil? (get-in st-failed [:sessions sid :relay-fallback?])))
        (is (nil? (get-in st-failed [:sessions sid :p2p :relay-fallback?])))))))

(deftest test-discover-status-inbox-keys
  (testing "exec-discover, exec-status, and exec-inbox output required keys"
    (let [alice (test-identity)
          desc {:network :devnet
                :treasury-pubkey (sample-pubkey-hex)
                :custody-pubkey (sample-pubkey-hex)
                :nodes {:node1 {:node-id :node1 :ip "127.0.0.1" :port 5000 :agent-port 5010
                                :pubkey (sample-pubkey-hex)
                                :ingress-host "ingress.bitecho.org"
                                :ingress-port 443
                                :fingerprint "95:09:40:3B..."}}}
          st (hub-pers/init-light-state (:identity alice) {:bootstrap desc})
          disc-res (hub-dispatch/handle-command st {"cmd" "discover"} (:privkey-bytes alice))
          val1 (first (hub-common/fx-reply disc-res "validators"))
          status-res (hub-dispatch/handle-command st {"cmd" "status"} (:privkey-bytes alice))
          st-with-inbox (assoc st :inbox [{:session-id "s1" :session_id "s1"
                                           :from "peer1" :seq 1 :text "hi"
                                           :payload-hex "aabb" :payload_hex "aabb"}])
          inbox-res (hub-dispatch/handle-command st-with-inbox {"cmd" "inbox"} (:privkey-bytes alice))
          first-msg (first (hub-common/fx-reply inbox-res "messages"))]
      ;; discover keys
      (is (= "ingress.bitecho.org" (get val1 "ingress_host")))
      (is (= 443 (get val1 "ingress_port")))
      (is (some? (get val1 "pubkey")))
      ;; status keys
      (is (contains? (hub-common/fx-reply status-res) "connected"))
      (is (contains? (hub-common/fx-reply status-res) "connection_error"))
      ;; inbox keys
      (is (= "s1" (or (get first-msg "session_id") (get first-msg :session_id))))
      (is (= "aabb" (or (get first-msg "payload_hex") (get first-msg :payload_hex)))))))

(defspec ^{:doc "Property: Outbox buffering, unacked replay across failover, idempotent deduplication, and signed session-ack reconciliation"}
  prop-idempotent-session-replay-and-ack-reconciliation 25
  (prop/for-all [msg-texts (gen/vector gen-text-message 1 5)
                 epoch-advance (gen/choose 0 3)]
                (let [alice (test-identity)
                      bob (test-identity)
                      descriptor {:network :devnet
                                  :nodes {:node1 {:node-id :node1 :ip "127.0.0.1" :agent-port 5010
                                                  :fingerprint (:fingerprint (:identity alice))
                                                  :ice-ufrag "u1" :ice-pwd "p1"}}}
                      st-alice0 (hub-pers/init-light-state (:identity alice) {:bootstrap descriptor :epoch 1})
                      st-bob0 (hub-pers/init-light-state (:identity bob) {:bootstrap descriptor :epoch 1 :autonomous? true})
          ;; Alice creates offer
                      offer-res (hub-dispatch/handle-command st-alice0 {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10} (:privkey-bytes alice))
                      session-id (hub-common/fx-reply offer-res "session_id")
                      offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          ;; Bob accepts (autonomous)
                      bob-accept-res (rx-v2 st-bob0 offer-env (:privkey-bytes bob))
                      accept-env (first (filter gossip-env? (hub-common/fx-envelopes bob-accept-res)))
          ;; Alice opens session
                      alice-accept-res (rx-v2 (:state offer-res) accept-env (:privkey-bytes alice))
                      st-a1 (:state alice-accept-res)
                      st-b1 (:state bob-accept-res)
                      a-sess0 (get-in st-a1 [:sessions session-id])
                      b-sess0 (get-in st-b1 [:sessions session-id])]
                  (and (= "open" (:state a-sess0))
                       (= "open" (:state b-sess0))
                       (= 0 (:acked-seq a-sess0))
                       (= 0 (:rx-high-seq b-sess0))
                       (= 0 (:replays-deduped b-sess0))
                       (map? (:outbox a-sess0))
                       (vector? (:outbox-order a-sess0))
             ;; Now Alice sends each message
                       (let [send-res (reduce (fn [{:keys [state a-envelopes]} txt]
                                                (let [res (hub-dispatch/handle-command state {"cmd" "send" "session_id" session-id "text" txt} (:privkey-bytes alice))
                                                      env (first (filter gossip-env? (hub-common/fx-envelopes res)))]
                                                  {:state (:state res)
                                                   :a-envelopes (conj a-envelopes env)}))
                                              {:state st-a1 :a-envelopes []}
                                              msg-texts)
                             st-a2 (:state send-res)
                             envs (:a-envelopes send-res)
                             n (count msg-texts)
                             a-sess2 (get-in st-a2 [:sessions session-id])]
               ;; All N messages must be buffered in Alice's outbox before acks
                         (and (= n (count (:outbox a-sess2)))
                              (= (vec (range 1 (inc n))) (:outbox-order a-sess2))
                    ;; First delivery: deliver the envelopes to Bob
                              (let [rx1-res (reduce (fn [{:keys [state acks events]} env]
                                                      (let [res (rx-v2 state env (:privkey-bytes bob))]
                                                        {:state (:state res)
                                                         :acks (into acks (filter gossip-env? (hub-common/fx-envelopes res)))
                                                         :events (into events (hub-common/fx-stdout-events res))}))
                                                    {:state st-b1 :acks [] :events []}
                                                    envs)
                                    st-b2 (:state rx1-res)
                                    b-inbox1 (:inbox st-b2)
                                    b-sess2 (get-in st-b2 [:sessions session-id])]
                      ;; Bob inbox has exactly N messages, rx-high-seq = N, 0 replays deduped, N ack envelopes produced
                                (and (= n (count b-inbox1))
                                     (= n (count (:events rx1-res)))
                                     (= n (:rx-high-seq b-sess2))
                                     (= 0 (:replays-deduped b-sess2))
                                     (= n (count (:acks rx1-res)))
                           ;; Advance epoch across network (simulating epoch progression during failover)
                                     (let [st-a-advanced (update st-a2 :epoch + epoch-advance)
                                           st-b-advanced (update st-b2 :epoch + epoch-advance)
                                           replay-envs (hub-session/build-unacked-replay-envelopes st-a-advanced (:privkey-bytes alice))]
                             ;; build-unacked-replay-envelopes returns N replay envelopes
                                       (and (= n (count replay-envs))
                                  ;; Second delivery (Replay/Duplicate after failover):
                                  ;; Deliver replay-envs to Bob again!
                                            (let [rx2-res (reduce (fn [{:keys [state acks events]} env]
                                                                    (let [res (rx-v2 state env (:privkey-bytes bob))]
                                                                      {:state (:state res)
                                                                       :acks (into acks (filter gossip-env? (hub-common/fx-envelopes res)))
                                                                       :events (into events (hub-common/fx-stdout-events res))}))
                                                                  {:state st-b-advanced :acks [] :events []}
                                                                  replay-envs)
                                                  st-b3 (:state rx2-res)
                                                  b-sess3 (get-in st-b3 [:sessions session-id])]
                                    ;; Strict Idempotency:
                                    ;; 1. Bob's inbox STILL has exactly N messages (no duplicates)
                                    ;; 2. No duplicate message-received stdout events emitted
                                    ;; 3. replays-deduped incremented by N
                                    ;; 4. Duplicate acks are still emitted so sender can clear outbox
                                              (and (= n (count (:inbox st-b3)))
                                                   (= 0 (count (:events rx2-res)))
                                                   (= n (:replays-deduped b-sess3))
                                                   (= n (count (:acks rx2-res)))
                                         ;; Now Alice receives Bob's acks (delivering all emitted acks to Alice)
                                                   (let [ack-envs (into (:acks rx1-res) (:acks rx2-res))
                                                         ack-res (reduce (fn [st a-env]
                                                                           (:state (rx-v2 st a-env (:privkey-bytes alice))))
                                                                         st-a-advanced
                                                                         ack-envs)
                                                         a-sess-final (get-in ack-res [:sessions session-id])
                                                         empty-replays (hub-session/build-unacked-replay-envelopes ack-res (:privkey-bytes alice))]
                                           ;; Alice's outbox is completely drained!
                                                     (and (= 0 (count (:outbox a-sess-final)))
                                                          (= 0 (count (:outbox-order a-sess-final)))
                                                          (= n (:acked-seq a-sess-final))
                                                          (= 0 (count empty-replays))))))))))))))))

(deftest test-out-of-order-sack-and-contiguous-reconciliation
  (testing "Out-of-order delivery SACK purges only received sequence, preserves unreceived sequences in outbox, and contiguous ack reconciles all"
    (let [alice (test-identity)
          bob (test-identity)
          descriptor {:network :devnet
                      :nodes {:node1 {:node-id :node1 :ip "127.0.0.1" :agent-port 5010
                                      :fingerprint (:fingerprint (:identity alice))
                                      :ice-ufrag "u1" :ice-pwd "p1"}}}
          st-alice0 (hub-pers/init-light-state (:identity alice) {:bootstrap descriptor :epoch 1})
          st-bob0 (hub-pers/init-light-state (:identity bob) {:bootstrap descriptor :epoch 1 :autonomous? true})
          offer-res (hub-dispatch/handle-command st-alice0 {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10} (:privkey-bytes alice))
          session-id (hub-common/fx-reply offer-res "session_id")
          offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          bob-accept-res (rx-v2 st-bob0 offer-env (:privkey-bytes bob))
          accept-env (first (filter gossip-env? (hub-common/fx-envelopes bob-accept-res)))
          alice-accept-res (rx-v2 (:state offer-res) accept-env (:privkey-bytes alice))
          st-a0 (:state alice-accept-res)
          st-b0 (:state bob-accept-res)]
      (is (= "open" (get-in st-a0 [:sessions session-id :state])))
      (is (= "open" (get-in st-b0 [:sessions session-id :state])))

      ;; Alice sends seq 1, seq 2, seq 3
      (let [res1 (hub-dispatch/handle-command st-a0 {"cmd" "send" "session_id" session-id "text" "msg1"} (:privkey-bytes alice))
            env1 (first (filter gossip-env? (hub-common/fx-envelopes res1)))
            res2 (hub-dispatch/handle-command (:state res1) {"cmd" "send" "session_id" session-id "text" "msg2"} (:privkey-bytes alice))
            env2 (first (filter gossip-env? (hub-common/fx-envelopes res2)))
            res3 (hub-dispatch/handle-command (:state res2) {"cmd" "send" "session_id" session-id "text" "msg3"} (:privkey-bytes alice))
            env3 (first (filter gossip-env? (hub-common/fx-envelopes res3)))
            st-a-sent (:state res3)
            a-sess-sent (get-in st-a-sent [:sessions session-id])]
        (is (= [1 2 3] (:outbox-order a-sess-sent)))
        (is (= #{1 2 3} (set (keys (:outbox a-sess-sent)))))

        ;; Simulate packet loss: env1 and env2 are lost, only env3 reaches Bob!
        (let [rx-res3 (rx-v2 st-b0 env3 (:privkey-bytes bob))
              st-b-after-3 (:state rx-res3)
              b-sess-after-3 (get-in st-b-after-3 [:sessions session-id])
              ack-env3 (first (filter gossip-env? (hub-common/fx-envelopes rx-res3)))]
          ;; Bob received seq 3 out-of-order:
          ;; rx-high-seq is 3, but contiguous-rx-seq is still 0!
          (is (= 3 (:rx-high-seq b-sess-after-3)))
          (is (= 0 (:contiguous-rx-seq b-sess-after-3)))
          (is (some? ack-env3))

          ;; Alice receives Bob's SACK for seq 3
          (let [ack-res3 (rx-v2 st-a-sent ack-env3 (:privkey-bytes alice))
                st-a-after-sack (:state ack-res3)
                a-sess-after-sack (get-in st-a-after-sack [:sessions session-id])]
            ;; SACK purges ONLY seq 3 from Alice's outbox!
            ;; seq 1 and seq 2 MUST remain in outbox!
            (is (= #{1 2} (set (keys (:outbox a-sess-after-sack)))))
            (is (= [1 2] (:outbox-order a-sess-after-sack)))
            (is (= 0 (:acked-seq a-sess-after-sack)))

            ;; Replaying unacked envelopes returns exactly seq 1 and seq 2 (NOT seq 3)!
            (let [replays (hub-session/build-unacked-replay-envelopes st-a-after-sack (:privkey-bytes alice))]
              (is (= 2 (count replays)))

              ;; Now deliver seq 1 to Bob
              (let [rx-res1 (rx-v2 st-b-after-3 env1 (:privkey-bytes bob))
                    st-b-after-1 (:state rx-res1)
                    b-sess-after-1 (get-in st-b-after-1 [:sessions session-id])
                    ack-env1 (first (filter gossip-env? (hub-common/fx-envelopes rx-res1)))]
                ;; Now seq 1 received: contiguous-rx-seq is 1
                (is (= 1 (:contiguous-rx-seq b-sess-after-1)))

                ;; Alice processes ack for seq 1
                (let [ack-res1 (rx-v2 st-a-after-sack ack-env1 (:privkey-bytes alice))
                      st-a-after-ack1 (:state ack-res1)
                      a-sess-after-ack1 (get-in st-a-after-ack1 [:sessions session-id])]
                  (is (= #{2} (set (keys (:outbox a-sess-after-ack1)))))
                  (is (= [2] (:outbox-order a-sess-after-ack1)))
                  (is (= 1 (:acked-seq a-sess-after-ack1)))

                  ;; Finally deliver seq 2 to Bob
                  (let [rx-res2 (rx-v2 st-b-after-1 env2 (:privkey-bytes bob))
                        st-b-after-2 (:state rx-res2)
                        b-sess-after-2 (get-in st-b-after-2 [:sessions session-id])
                        ack-env2 (first (filter gossip-env? (hub-common/fx-envelopes rx-res2)))]
                    ;; Now that seq 2 arrived, contiguous-rx-seq jumps from 1 straight to 3!
                    (is (= 3 (:contiguous-rx-seq b-sess-after-2)))

                    ;; Alice processes ack for seq 2: outbox is completely drained, acked-seq is 3!
                    (let [ack-res2 (rx-v2 st-a-after-ack1 ack-env2 (:privkey-bytes alice))
                          st-a-final (:state ack-res2)
                          a-sess-final (get-in st-a-final [:sessions session-id])]
                      (is (= 0 (count (:outbox a-sess-final))))
                      (is (= [] (:outbox-order a-sess-final)))
                      (is (= 3 (:acked-seq a-sess-final)))
                      (is (empty? (hub-session/build-unacked-replay-envelopes st-a-final (:privkey-bytes alice)))))))))))))))

(deftest test-duplicate-offer-does-not-reset-open-session-or-rekey
  (testing "Duplicate offer arrives at autonomous responder with open session: no rekeying, outbox preserved, no envelopes, replays-deduped incremented"
    (let [alice (test-identity)
          bob (test-identity)
          descriptor {:network :devnet
                      :nodes {:node1 {:node-id :node1 :ip "127.0.0.1" :agent-port 5010
                                      :fingerprint (:fingerprint (:identity alice))
                                      :ice-ufrag "u1" :ice-pwd "p1"}}}
          st-alice0 (hub-pers/init-light-state (:identity alice) {:bootstrap descriptor :epoch 1})
          st-bob0 (hub-pers/init-light-state (:identity bob) {:bootstrap descriptor :epoch 1 :autonomous? true})
          offer-res (hub-dispatch/handle-command st-alice0 {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10} (:privkey-bytes alice))
          session-id (hub-common/fx-reply offer-res "session_id")
          offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          bob-accept-res (rx-v2 st-bob0 offer-env (:privkey-bytes bob))
          accept-env (first (filter gossip-env? (hub-common/fx-envelopes bob-accept-res)))
          alice-accept-res (rx-v2 (:state offer-res) accept-env (:privkey-bytes alice))
          st-a0 (:state alice-accept-res)
          st-b0 (:state bob-accept-res)]
      (is (= "open" (get-in st-a0 [:sessions session-id :state])))
      (is (= "open" (get-in st-b0 [:sessions session-id :state])))

      ;; Bob sends a message to Alice so Bob's session has tx-seq > 0 and non-empty outbox
      (let [send-res (hub-dispatch/handle-command st-b0 {"cmd" "send" "session_id" session-id "text" "bob-msg1"} (:privkey-bytes bob))
            st-b-open (:state send-res)
            b-sess-before (get-in st-b-open [:sessions session-id])]
        (is (= 1 (:tx-seq b-sess-before)))
        (is (= 1 (count (:outbox b-sess-before))))
        (is (some? (:tx-key b-sess-before)))
        (is (some? (:rx-key b-sess-before)))
        (is (= 0 (:replays-deduped b-sess-before)))

        ;; Now deliver the SAME offer-env again to Bob (simulating gossip replay / duplicate offer)
        (let [dup-res (rx-v2 st-b-open offer-env (:privkey-bytes bob))
              st-b-after (:state dup-res)
              b-sess-after (get-in st-b-after [:sessions session-id])]
          ;; Invariants:
          ;; 1. No new envelopes emitted (do NOT emit duplicate channel-accept!)
          (is (empty? (hub-common/fx-envelopes dup-res)))
          ;; 2. No stdout events emitted
          (is (empty? (hub-common/fx-stdout-events dup-res)))
          ;; 3. Session state is still "open"
          (is (= "open" (:state b-sess-after)))
          ;; 4. Keys and seqs NOT reset: tx-seq is still 1, outbox is still intact
          (is (= 1 (:tx-seq b-sess-after)))
          (is (= (:tx-key b-sess-before) (:tx-key b-sess-after)))
          (is (= (:rx-key b-sess-before) (:rx-key b-sess-after)))
          (is (= (:outbox b-sess-before) (:outbox b-sess-after)))
          ;; 5. replays-deduped incremented to 1
          (is (= 1 (:replays-deduped b-sess-after)))

          ;; Also test manual exec-accept on existing session
          (let [manual-accept-res (hub-dispatch/handle-command st-b-after {"cmd" "accept" "session_id" session-id} (:privkey-bytes bob))]
            (is (= false (hub-common/fx-reply manual-accept-res "ok")))
            (is (= "session-already-exists" (hub-common/fx-reply manual-accept-res "error")))
            (is (empty? (hub-common/fx-envelopes manual-accept-res)))))))))

(deftest test-outbox-eviction-counter-and-status
  (testing "Outbox eviction counter increments when outbox exceeds max-outbox-size and surfaces in exec-status"
    (let [alice (test-identity)
          bob (test-identity)
          descriptor {:network :devnet
                      :nodes {:node1 {:node-id :node1 :ip "127.0.0.1" :agent-port 5010
                                      :fingerprint (:fingerprint (:identity alice))
                                      :ice-ufrag "u1" :ice-pwd "p1"}}}
          st-alice0 (assoc (hub-pers/init-light-state (:identity alice) {:bootstrap descriptor :epoch 1})
                           :max-outbox-size 2)
          st-bob0 (hub-pers/init-light-state (:identity bob) {:bootstrap descriptor :epoch 1 :autonomous? true})
          offer-res (hub-dispatch/handle-command st-alice0 {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10} (:privkey-bytes alice))
          session-id (hub-common/fx-reply offer-res "session_id")
          offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          bob-accept-res (rx-v2 st-bob0 offer-env (:privkey-bytes bob))
          accept-env (first (filter gossip-env? (hub-common/fx-envelopes bob-accept-res)))
          alice-accept-res (rx-v2 (:state offer-res) accept-env (:privkey-bytes alice))
          st-a0 (:state alice-accept-res)]
      (is (= 0 (get-in st-a0 [:sessions session-id :outbox-evicted])))

      ;; Send 4 messages with max-outbox-size = 2 without acks:
      (let [st1 (:state (hub-dispatch/handle-command st-a0 {"cmd" "send" "session_id" session-id "text" "m1"} (:privkey-bytes alice)))
            st2 (:state (hub-dispatch/handle-command st1 {"cmd" "send" "session_id" session-id "text" "m2"} (:privkey-bytes alice)))
            st3 (:state (hub-dispatch/handle-command st2 {"cmd" "send" "session_id" session-id "text" "m3"} (:privkey-bytes alice)))
            st4 (:state (hub-dispatch/handle-command st3 {"cmd" "send" "session_id" session-id "text" "m4"} (:privkey-bytes alice)))
            sess4 (get-in st4 [:sessions session-id])
            status-res (hub-dispatch/handle-command st4 {"cmd" "status"} (:privkey-bytes alice))
            sess-summary (first (filter #(= session-id (:session-id %)) (hub-common/fx-reply status-res "sessions")))]
        (is (= 4 (:tx-seq sess4)))
        (is (= [3 4] (:outbox-order sess4)))
        (is (= #{3 4} (set (keys (:outbox sess4)))))
        (is (= 2 (:outbox-evicted sess4)))
        (is (= 2 (:outbox-evicted sess-summary)))
        (is (= 2 (:unacked-count sess-summary)))))))

(defspec ^{:doc "Property: End-to-end light-node economic lifecycle across sync-account, transfer, settle-intent, and submit-vouchers with consensus finalization"}
  prop-light-node-economic-envelopes-e2e 25
  (prop/for-all [transfer-amt (gen/choose 10 500)
                 burn-amt (gen/elements [500 1000])
                 intent-amt (gen/choose 100 2000)
                 voucher-seq (gen/choose 1 10)
                 voucher-price (gen/elements [5 10])]
                (let [voucher-debit (* voucher-seq voucher-price)
                      init-balance (+ transfer-amt burn-amt intent-amt voucher-debit 10000)
                      alice (test-identity)
                      alice-pub (:pubkey-hex alice)
                      alice-priv (:privkey-bytes alice)
                      bob (test-identity)
                      bob-pub (:pubkey-hex bob)
                      validator (test-identity)
                      val-pub (:pubkey-hex validator)

                      ;; Consensus-mode validator setup
                      cfg (config/make-config
                           {:mode :consensus
                            :genesis-ledger {alice-pub (account/map->AccountState {:balance init-balance :seq 0 :deps []})
                                             bob-pub (account/map->AccountState {:balance 0 :seq 0 :deps []})
                                             val-pub (account/map->AccountState {:balance 0 :seq 0 :deps []})}
                            :peers-map {val-pub (:public (:keypair validator))}})
                      val-st0 (sm/init-state [] val-pub (assoc cfg :keypair (:keypair validator)))
                      val-st1 (assoc-in val-st0 [:home-sets [alice-pub 1]]
                                        {:status :active
                                         :callee alice-pub
                                         :epoch 1
                                         :nodes [:node1 :node2 :node3]
                                         :price voucher-price})

                      ;; Light node: 1. sync-account
                      st-a0 (hub-pers/init-light-state (:identity alice) {:epoch 1})
                      sync-res (hub-dispatch/handle-command st-a0 {"cmd" "sync-account" "balance" init-balance "spendable" init-balance "seq" 0 "deps" [] "finalized_epoch" 1} alice-priv)
                      st-a1 (:state sync-res)

                      ;; 2. transfer
                      tf-res (hub-dispatch/handle-command st-a1 {"cmd" "transfer" "receiver" bob-pub "amount" transfer-amt "burn" burn-amt} alice-priv
                                                          (env2-h/v2-cmd-opts alice-priv))
                      st-a2 (:state tf-res)
                      deliver-env (second (hub-common/fx-envelopes tf-res))
                      deliver-ev (:event (core-mesh/unwrap-authenticated-agent-event-detailed deliver-env))
                      val-st2 (:state (sm/handle-event val-st1 deliver-ev))

                      ;; 3. settle-intent
                      intent-res (hub-dispatch/handle-command st-a2 {"cmd" "settle-intent" "receiver" bob-pub "amount" intent-amt} alice-priv
                                                              (env2-h/v2-cmd-opts alice-priv))
                      st-a3 (:state intent-res)
                      intent-env (first (hub-common/fx-envelopes intent-res))
                      intent-ev (:event (core-mesh/unwrap-authenticated-agent-event-detailed intent-env))
                      val-st3 (:state (sm/handle-event val-st2 intent-ev))

                      ;; 4. submit-vouchers
                      ack (rdv/create-delivery-ack alice-priv alice-pub :node1 1 "offer-hash" voucher-seq voucher-debit)
                      vouchers-res (hub-dispatch/handle-command st-a3 {"cmd" "submit-vouchers" "vouchers" [ack]} alice-priv
                                                                (env2-h/v2-cmd-opts alice-priv))
                      voucher-env (first (hub-common/fx-envelopes vouchers-res))
                      voucher-ev (:event (core-mesh/unwrap-authenticated-agent-event-detailed voucher-env))
                      val-st4 (:state (sm/handle-event val-st3 voucher-ev))

                      ;; 5. Finalize consensus blocks: b1 executes transfers/intents, b2 settles epoch 1 vouchers
                      b1 {:epoch 1
                          :parent-hash "genesis"
                          :payload (:pending-receipts val-st4)}
                      b1-hash (streamlet/hash-block b1)
                      b2 {:epoch 2
                          :parent-hash b1-hash
                          :payload []}
                      b2-hash (streamlet/hash-block b2)
                      val-final (-> val-st4
                                    (assoc-in [:blocks b1-hash] b1)
                                    (assoc-in [:blocks b2-hash] b2)
                                    (assoc :latest-finalized-block-hash b2-hash
                                           :finalized-blocks #{b1-hash b2-hash})
                                    sm/execute-finalized-blocks)

                      ;; Calculated economic expectations
                      take-amt (burn/calculate-settlement-take intent-amt burn/default-settlement-take-bps)
                      net-intent (- intent-amt take-amt)
                      expected-alice-bal (- init-balance transfer-amt intent-amt voucher-debit)
                      expected-bob-bal (+ transfer-amt net-intent)
                      burn-win (:window (sm/extract-burn-window val-final))
                      win-entry-0 (first (filter #(= 0 (first %)) burn-win))]
                  (and (= 3 (count (:pending-receipts val-st4)))
                       (empty? (:pending-receipts val-final))
                       ;; Causal sequence advances
                       (= 1 (:seq (get-in val-final [:ledger alice-pub])))
                       (= [(hub-common/fx-reply tf-res "transfer_hash")] (:deps (get-in val-final [:ledger alice-pub])))
                       ;; Sender balance debited by transfer + intent + voucher
                       (= expected-alice-bal (:balance (get-in val-final [:ledger alice-pub])))
                       ;; Receiver credited by transfer + net-intent
                       (= expected-bob-bal (:balance (get-in val-final [:ledger bob-pub])))
                       ;; Home node credited by voucher-debit
                       (= voucher-debit (or (get-in val-final [:ledger :node1 :balance])
                                            (get-in val-final [:ledger "node1" :balance])
                                            0))
                       ;; Protocol settlement take recorded
                       (= take-amt (get-in val-final [:epoch-settlement-takes 0] 0))
                       ;; Total burn window includes take-amt
                       (= take-amt (nth win-entry-0 2))))))

;; -----------------------------------------------------------------------------
;; 13. Local Petnames, 1:1 Bijection, and Bidirectional Resolution (Step 2A)
;; -----------------------------------------------------------------------------

(deftest test-petname-pure-validation-and-resolution-helpers
  (let [alice-id (test-identity)
        bob-id (test-identity)
        pub-alice (:pubkey-hex alice-id)
        pub-bob (:pubkey-hex bob-id)
        st0 (hub-pers/init-light-state (:identity alice-id) {})]
    (testing "valid-pubkey-hex? and normalize-pubkey-hex"
      (is (true? (hub-common/valid-pubkey-hex? pub-alice)))
      (is (true? (hub-common/valid-pubkey-hex? (str/upper-case pub-alice))))
      (is (true? (hub-common/valid-pubkey-hex? (str "  " pub-alice "  "))))
      (is (false? (hub-common/valid-pubkey-hex? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) "88-char hex without Ed25519 SPKI prefix must be rejected")
      (is (false? (hub-common/valid-pubkey-hex? "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")))
      (is (false? (hub-common/valid-pubkey-hex? "")))
      (is (false? (hub-common/valid-pubkey-hex? nil)))
      (is (false? (hub-common/valid-pubkey-hex? "not-a-hex")))
      (is (false? (hub-common/valid-pubkey-hex? (subs pub-alice 0 87))))
      (is (= (str/lower-case pub-alice) (hub-common/normalize-pubkey-hex pub-alice)))
      (is (= (str/lower-case pub-alice) (hub-common/normalize-pubkey-hex (str "  " (str/upper-case pub-alice) "  ")))))

    (testing "valid-petname? and normalize-petname"
      (is (true? (hub-common/valid-petname? "alice")))
      (is (true? (hub-common/valid-petname? "@alice")))
      (is (true? (hub-common/valid-petname? "bob-node.1_2")))
      (is (false? (hub-common/valid-petname? "")))
      (is (false? (hub-common/valid-petname? "@")))
      (is (false? (hub-common/valid-petname? nil)))
      (is (false? (hub-common/valid-petname? "has spaces")))
      (is (false? (hub-common/valid-petname? pub-alice)) "Raw pubkey hex must NOT be a valid petname")
      (is (= "alice" (hub-common/normalize-petname "alice")))
      (is (= "alice" (hub-common/normalize-petname "@Alice")))
      (is (= "alice" (hub-common/normalize-petname "  @ALICE  "))))

    (testing "pubkey->petname and petname->pubkey lookups"
      (let [st (assoc st0 :petnames {"bob" pub-bob})]
        (is (= pub-bob (hub-common/petname->pubkey st "bob")))
        (is (= pub-bob (hub-common/petname->pubkey st "@Bob")))
        (is (nil? (hub-common/petname->pubkey st "charlie")))
        (is (= "bob" (hub-common/pubkey->petname st pub-bob)))
        (is (= "bob" (hub-common/pubkey->petname st (str/upper-case pub-bob))))
        (is (nil? (hub-common/pubkey->petname st pub-alice)))))

    (testing "resolve-counterparty"
      (let [st (assoc st0 :petnames {"bob" pub-bob})]
        (is (= {:ok? false :error "missing-counterparty"} (hub-common/resolve-counterparty st "")))
        (is (= {:ok? false :error "missing-counterparty"} (hub-common/resolve-counterparty st nil)))
        (is (= {:ok? true :pubkey pub-bob :petname "bob"} (hub-common/resolve-counterparty st "bob")))
        (is (= {:ok? true :pubkey pub-bob :petname "bob"} (hub-common/resolve-counterparty st "@BOB")))
        (is (= {:ok? true :pubkey pub-bob :petname "bob"} (hub-common/resolve-counterparty st pub-bob)))
        (is (= {:ok? true :pubkey pub-alice :petname nil} (hub-common/resolve-counterparty st pub-alice)))
        (is (= {:ok? false :error "unknown-petname"} (hub-common/resolve-counterparty st "unknown-agent")))))))

(deftest test-petname-commands-and-bijection
  (let [alice-id (test-identity)
        bob-id (test-identity)
        charlie-id (test-identity)
        pub-bob (:pubkey-hex bob-id)
        pub-charlie (:pubkey-hex charlie-id)
        priv-alice (:privkey-bytes alice-id)
        st0 (hub-pers/init-light-state (:identity alice-id) {})]

    (testing "petname-set, petname-list, petname-resolve, and petname-remove"
      ;; 1. Initial list empty
      (let [res (hub-dispatch/handle-command st0 {"cmd" "petname-list"} priv-alice)]
        (is (= true (hub-common/fx-reply res "ok")))
        (is (= 0 (hub-common/fx-reply res "count")))
        (is (= {} (hub-common/fx-reply res "petnames"))))

      ;; 2. Invalid petname or pubkey
      (let [r1 (hub-dispatch/handle-command st0 {"cmd" "petname-set" "petname" "" "pubkey" pub-bob} priv-alice)
            r2 (hub-dispatch/handle-command st0 {"cmd" "petname-set" "petname" "bob" "pubkey" "bad-key"} priv-alice)]
        (is (= false (hub-common/fx-reply r1 "ok")))
        (is (= "invalid-petname" (hub-common/fx-reply r1 "error")))
        (is (= false (hub-common/fx-reply r2 "ok")))
        (is (= "invalid-pubkey" (hub-common/fx-reply r2 "error"))))

      ;; 3. Valid set
      (let [res1 (hub-dispatch/handle-command st0 {"cmd" "petname-set" "petname" "@Bob" "pubkey" pub-bob} priv-alice)
            st1 (:state res1)]
        (is (= true (hub-common/fx-reply res1 "ok")))
        (is (= "bob" (hub-common/fx-reply res1 "petname")))
        (is (= pub-bob (hub-common/fx-reply res1 "pubkey")))
        (is (= {"bob" pub-bob} (:petnames st1)))

        ;; 4. Idempotent set of identical binding
        (let [res-idemp (hub-dispatch/handle-command st1 {"cmd" "petname-set" "petname" "bob" "pubkey" pub-bob} priv-alice)]
          (is (= true (hub-common/fx-reply res-idemp "ok")))
          (is (= (:petnames st1) (:petnames (:state res-idemp)))))

        ;; 5. Conflict: same petname to different pubkey without overwrite fails
        (let [res-conf1 (hub-dispatch/handle-command st1 {"cmd" "petname-set" "petname" "bob" "pubkey" pub-charlie} priv-alice)]
          (is (= false (hub-common/fx-reply res-conf1 "ok")))
          (is (= "petname-conflict" (hub-common/fx-reply res-conf1 "error")))
          (is (= pub-bob (hub-common/fx-reply res-conf1 "existing_pubkey")))
          (is (= (:petnames st1) (:petnames (:state res-conf1)))))

        ;; 6. Conflict: different petname to same pubkey without overwrite fails
        (let [res-conf2 (hub-dispatch/handle-command st1 {"cmd" "petname-set" "petname" "robert" "pubkey" pub-bob} priv-alice)]
          (is (= false (hub-common/fx-reply res-conf2 "ok")))
          (is (= "petname-conflict" (hub-common/fx-reply res-conf2 "error")))
          (is (= "bob" (hub-common/fx-reply res-conf2 "existing_petname")))
          (is (= (:petnames st1) (:petnames (:state res-conf2)))))

        ;; 6b. Explicit overwrite false or "false" also rejects conflict
        (let [r-false-bool (hub-dispatch/handle-command st1 {"cmd" "petname-set" "petname" "bob" "pubkey" pub-charlie "overwrite" false} priv-alice)
              r-false-str (hub-dispatch/handle-command st1 {"cmd" "petname-set" "petname" "bob" "pubkey" pub-charlie "overwrite" "false"} priv-alice)]
          (is (= false (hub-common/fx-reply r-false-bool "ok")))
          (is (= "petname-conflict" (hub-common/fx-reply r-false-bool "error")))
          (is (= false (hub-common/fx-reply r-false-str "ok")))
          (is (= "petname-conflict" (hub-common/fx-reply r-false-str "error"))))

        ;; 7. Overwrite allows re-keying and preserves 1:1 bijection (tested with true and "true")
        (let [res-over (hub-dispatch/handle-command st1 {"cmd" "petname-set" "petname" "robert" "pubkey" pub-bob "overwrite" true} priv-alice)
              st-over (:state res-over)]
          (is (= true (hub-common/fx-reply res-over "ok")))
          (is (= {"robert" pub-bob} (:petnames st-over))))

        ;; 8. petname-resolve forward and reverse
        (let [r-pname (hub-dispatch/handle-command st1 {"cmd" "petname-resolve" "petname" "bob"} priv-alice)
              r-pub (hub-dispatch/handle-command st1 {"cmd" "petname-resolve" "pubkey" pub-bob} priv-alice)
              r-tgt (hub-dispatch/handle-command st1 {"cmd" "petname-resolve" "target" "@bob"} priv-alice)
              r-miss (hub-dispatch/handle-command st1 {"cmd" "petname-resolve" "petname" "ghost"} priv-alice)]
          (is (= true (hub-common/fx-reply r-pname "ok")))
          (is (= pub-bob (hub-common/fx-reply r-pname "pubkey")))
          (is (= true (hub-common/fx-reply r-pub "ok")))
          (is (= "bob" (hub-common/fx-reply r-pub "petname")))
          (is (= true (hub-common/fx-reply r-tgt "ok")))
          (is (= false (hub-common/fx-reply r-miss "ok")))
          (is (= "petname-not-found" (hub-common/fx-reply r-miss "error"))))

        ;; 9. petname-remove by petname and by pubkey
        (let [r-rm (hub-dispatch/handle-command st1 {"cmd" "petname-remove" "petname" "bob"} priv-alice)
              st-empty (:state r-rm)]
          (is (= true (hub-common/fx-reply r-rm "ok")))
          (is (= true (hub-common/fx-reply r-rm "removed")))
          (is (= {} (:petnames st-empty))))

        (let [st2 (assoc st0 :petnames {"charlie" pub-charlie})
              r-rm2 (hub-dispatch/handle-command st2 {"cmd" "petname-remove" "pubkey" pub-charlie} priv-alice)]
          (is (= true (hub-common/fx-reply r-rm2 "ok")))
          (is (= {} (:petnames (:state r-rm2)))))))))

(deftest test-petname-bidirectional-counterparty-resolution-and-events
  (let [alice-id (test-identity)
        bob-id (test-identity)
        pub-alice (:pubkey-hex alice-id)
        pub-bob (:pubkey-hex bob-id)
        priv-alice (:privkey-bytes alice-id)
        priv-bob (:privkey-bytes bob-id)
        st-a0 (assoc (hub-pers/init-light-state (:identity alice-id) {:epoch 1})
                     :petnames {"bob" pub-bob})
        st-b0 (assoc (hub-pers/init-light-state (:identity bob-id) {:epoch 1})
                     :petnames {"alice" pub-alice})]

    (testing "1. offer addressed by petname @bob"
      (let [res-offer (hub-dispatch/handle-command st-a0 {"cmd" "offer" "callee" "@bob" "price" 10} priv-alice)
            st-a1 (:state res-offer)
            sid (hub-common/fx-reply res-offer "session_id")]
        (is (= true (hub-common/fx-reply res-offer "ok")))
        (is (= pub-bob (hub-common/fx-reply res-offer "callee")))
        (is (= "bob" (hub-common/fx-reply res-offer "callee_petname")))
        (is (= "bob" (hub-common/fx-reply res-offer "peer_petname")))

        ;; Inbound wire offer at Bob: event enriched with caller_petname "alice", wire petname ignored
        (let [gossip-offer (second (hub-common/fx-envelopes res-offer))
              wire-payload (assoc (hub-pers/thaw-payload (get-in gossip-offer [:event :message :payload]))
                                  :petname "spoofed-attacker-name"
                                  :nickname "spoofed-nick")
              res-b-wire (rx-v2 st-b0 wire-payload priv-bob)
              st-b1 (:state res-b-wire)
              ev (first (hub-common/fx-stdout-events res-b-wire))]
          (is (= "offer-received" (get ev "event")))
          (is (= "alice" (get ev "caller_petname")))
          (is (= {"alice" pub-alice} (:petnames st-b1)) "Wire-claimed petname was NEVER imported")
          (is (nil? (get-in st-b1 [:pending-offers sid :petname])) "Wire offer in pending-offers must NOT store :petname")
          (is (nil? (get-in st-b1 [:pending-offers sid :nickname])) "Wire offer in pending-offers must NOT store :nickname")

          ;; Dedicated check: When caller has NO local petname, wire offer must NOT surface spoofed petname/nickname in inbox pending_offers
          (let [res-wire-anon (rx-v2 (assoc st-b0 :petnames {}) wire-payload priv-bob)
                st-anon (:state res-wire-anon)
                inbox-anon (hub-dispatch/handle-command st-anon {"cmd" "inbox"} priv-bob)
                anon-offers (hub-common/fx-reply inbox-anon "pending_offers")]
            (is (= 1 (count anon-offers)))
            (is (nil? (:petname (first anon-offers))))
            (is (nil? (:nickname (first anon-offers))))
            (is (nil? (get (first anon-offers) "petname")))
            (is (nil? (get (first anon-offers) "nickname")))
            (is (nil? (:caller_petname (first anon-offers))))
            (is (nil? (get (first anon-offers) "caller_petname"))))

          ;; 2. Bob accepts offer
          (let [res-accept (hub-dispatch/handle-command st-b1 {"cmd" "accept" "session_id" sid} priv-bob)
                st-b2 (:state res-accept)
                accept-ev (first (hub-common/fx-stdout-events res-accept))]
            (is (= true (hub-common/fx-reply res-accept "ok")))
            (is (= "alice" (hub-common/fx-reply res-accept "peer_petname")))
            (is (= "alice" (get accept-ev "peer_petname")))

            ;; Inbound wire accept at Alice: event enriched with peer_petname "bob"
            (let [accept-gossip (first (hub-common/fx-envelopes res-accept))
                  accept-wire (assoc (hub-pers/thaw-payload (get-in accept-gossip [:event :message :payload])) :nickname "fake-bob")
                  res-a-wire (rx-v2 st-a1 accept-wire priv-alice)
                  st-a2 (:state res-a-wire)
                  a-ev (first (hub-common/fx-stdout-events res-a-wire))]
              (is (= "channel-opened" (get a-ev "event")))
              (is (= "bob" (get a-ev "peer_petname")))
              (is (= {"bob" pub-bob} (:petnames st-a2)) "Wire-claimed nickname was NEVER imported")

              ;; 3. Alice sends message addressing session by petname "bob"
              (let [res-send (hub-dispatch/handle-command st-a2 {"cmd" "send" "peer" "@bob" "text" "hello bob"} priv-alice)
                    st-a3 (:state res-send)]
                (is (= true (hub-common/fx-reply res-send "ok")))
                (is (= sid (hub-common/fx-reply res-send "session_id")))
                (is (= "bob" (hub-common/fx-reply res-send "peer_petname")))

                ;; Inbound sealed message at Bob: enriched with from_petname "alice"
                (let [msg-gossip (first (hub-common/fx-envelopes res-send))
                      res-b-msg (rx-v2 st-b2 msg-gossip priv-bob)
                      st-b3 (:state res-b-msg)
                      b-msg-ev (first (hub-common/fx-stdout-events res-b-msg))]
                  (is (= "message-received" (get b-msg-ev "event")))
                  (is (= "alice" (get b-msg-ev "from_petname")))
                  (is (nil? (:from_petname (first (:inbox st-b3)))) "Stored inbox item must not permanently store :from_petname")

                  ;; Note 1: If petname is removed before inbox is read, inbox does NOT show stale :from_petname
                  (let [st-b3-unnamed (update st-b3 :petnames dissoc "alice")
                        res-inbox-unnamed (hub-dispatch/handle-command st-b3-unnamed {"cmd" "inbox"} priv-bob)
                        msgs-unnamed (hub-common/fx-reply res-inbox-unnamed "messages")]
                    (is (= 1 (count msgs-unnamed)))
                    (is (nil? (:from_petname (first msgs-unnamed))))
                    (is (nil? (get (first msgs-unnamed) "from_petname"))))

                  ;; When petname is present, Bob's inbox is dynamically enriched with from_petname
                  (let [res-inbox (hub-dispatch/handle-command st-b3 {"cmd" "inbox"} priv-bob)
                        inbox-msgs (hub-common/fx-reply res-inbox "messages")]
                    (is (= 1 (count inbox-msgs)))
                    (is (= "alice" (:from_petname (first inbox-msgs)))))

                  ;; 4. Bob closes session addressing by petname "alice"
                  (let [res-close (hub-dispatch/handle-command st-b3 {"cmd" "close" "peer" "alice"} priv-bob)
                        _st-b4 (:state res-close)]
                    (is (= true (hub-common/fx-reply res-close "ok")))
                    (is (= "alice" (hub-common/fx-reply res-close "peer_petname")))

                    ;; Alice handles wire close
                    (let [close-gossip (first (hub-common/fx-envelopes res-close))
                          res-a-close (rx-v2 st-a3 close-gossip priv-alice)
                          close-ev (first (hub-common/fx-stdout-events res-a-close))]
                      (is (= "channel-closed" (get close-ev "event")))
                      (is (= "bob" (get close-ev "peer_petname"))))))))))))

    (testing "2. transfer and settle-intent addressed by petname"
      (let [st-funded (assoc st-a0 :account {:balance 50000 :spendable 50000 :seq 0 :deps []})
            res-tf (hub-dispatch/handle-command st-funded {"cmd" "transfer" "receiver" "@bob" "amount" 1000} priv-alice)
            res-si (hub-dispatch/handle-command st-funded {"cmd" "settle-intent" "receiver" "bob" "amount" 500} priv-alice)
            res-tf-unknown (hub-dispatch/handle-command st-funded {"cmd" "transfer" "receiver" "nobody" "amount" 100} priv-alice)]
        (is (= true (hub-common/fx-reply res-tf "ok")))
        (is (= pub-bob (hub-common/fx-reply res-tf "receiver")))
        (is (= "bob" (hub-common/fx-reply res-tf "receiver_petname")))
        (is (= true (hub-common/fx-reply res-si "ok")))
        (is (= pub-bob (hub-common/fx-reply res-si "receiver")))
        (is (= "bob" (hub-common/fx-reply res-si "receiver_petname")))
        (is (= false (hub-common/fx-reply res-tf-unknown "ok")))
        (is (= "unknown-petname" (hub-common/fx-reply res-tf-unknown "error")))))

    (testing "3. status command surfaces petnames and enriches sessions"
      (let [dummy-sess {:session-id "s1" :peer pub-bob :role :initiator :state "open" :tx-seq 1 :epoch 1 :outbox {}}
            st (assoc st-a0 :sessions {"s1" dummy-sess})
            res-status (hub-dispatch/handle-command st {"cmd" "status"} priv-alice)
            sess-summary (first (hub-common/fx-reply res-status "sessions"))]
        (is (= {"bob" pub-bob} (hub-common/fx-reply res-status "petnames")))
        (is (= 1 (hub-common/fx-reply res-status "petnames_count")))
        (is (= "bob" (:peer_petname sess-summary)))))

    (testing "4. resolve-session-id resolves most active session on multiple open sessions"
      (let [tx-k (byte-array 32)
            st-multi (-> st-a0
                         (assoc-in [:sessions "sess-1"] {:session-id "sess-1" :peer pub-bob :state "open" :tx-key tx-k :replay-window (sealed/init-replay-window)})
                         (assoc-in [:sessions "sess-2"] {:session-id "sess-2" :peer pub-bob :state "open" :tx-key tx-k :replay-window (sealed/init-replay-window)}))]
        ;; Multiple open sessions to bob -> send by petname resolves to most active (tie-break sess-2)
        (let [res-ambig (hub-dispatch/handle-command st-multi {"cmd" "send" "peer" "@bob" "text" "hi"} priv-alice)]
          (is (= true (hub-common/fx-reply res-ambig "ok")))
          (is (= "sess-2" (hub-common/fx-reply res-ambig "session_id"))))

        ;; Ambiguous: 2 active sessions to bob -> close by petname still fails closed
        (let [res-ambig-close (hub-dispatch/handle-command st-multi {"cmd" "close" "peer" "bob"} priv-alice)]
          (is (= false (hub-common/fx-reply res-ambig-close "ok")))
          (is (= "session-not-found" (hub-common/fx-reply res-ambig-close "error"))))

        ;; Explicit session ID succeeds
        (let [res-exp (hub-dispatch/handle-command st-multi {"cmd" "close" "session_id" "sess-2"} priv-alice)
              st-after-close (:state res-exp)]
          (is (= true (hub-common/fx-reply res-exp "ok")))
          (is (= "sess-2" (hub-common/fx-reply res-exp "session_id")))

          ;; Now only 1 open session (sess-1) remains -> send by petname @bob resolves cleanly to sess-1
          (let [res-one-open (hub-dispatch/handle-command st-after-close {"cmd" "send" "peer" "@bob" "text" "hi"} priv-alice)]
            (is (= true (hub-common/fx-reply res-one-open "ok")))
            (is (= "sess-1" (hub-common/fx-reply res-one-open "session_id")))))))))

(defspec ^{:doc "Property: Strict 1:1 petname bijection, conflict isolation without overwrite, and bidirectional resolution across arbitrary command sequences"}
  prop-petname-bijection-and-bidirectional-resolution 50
  (prop/for-all [actions (gen/vector (gen/tuple (gen/elements [:set :remove :resolve :transfer])
                                                (gen/elements ["alice" "bob" "charlie" "dave" "eve"])
                                                (gen/choose 0 3)
                                                gen/boolean)
                                     5 25)]
                (let [alice-id (test-identity)
                      priv-alice (:privkey-bytes alice-id)
                      kps (vec (repeatedly 4 test-identity))
                      pubs (mapv :pubkey-hex kps)
                      init-st (assoc (hub-pers/init-light-state (:identity alice-id) {:epoch 1})
                                     :account {:balance 1000000 :spendable 1000000 :seq 0 :deps []})
                      final-st (reduce (fn [curr-st [action petname pub-idx overwrite?]]
                                         (let [pub (nth pubs pub-idx)]
                                           (case action
                                             :set
                                             (:state (hub-dispatch/handle-command curr-st
                                                                                  {"cmd" "petname-set"
                                                                                   "petname" petname
                                                                                   "pubkey" pub
                                                                                   "overwrite" overwrite?}
                                                                                  priv-alice))

                                             :remove
                                             (:state (hub-dispatch/handle-command curr-st
                                                                                  {"cmd" "petname-remove"
                                                                                   "petname" petname}
                                                                                  priv-alice))

                                             :resolve
                                             (let [res (hub-dispatch/handle-command curr-st
                                                                                    {"cmd" "petname-resolve"
                                                                                     "petname" petname}
                                                                                    priv-alice)]
                                               ;; resolve must be side-effect free
                                               (:state res))

                                             :transfer
                                             (let [res (hub-dispatch/handle-command curr-st
                                                                                    {"cmd" "transfer"
                                                                                     "receiver" petname
                                                                                     "amount" 10}
                                                                                    priv-alice)]
                                               (:state res)))))
                                       init-st
                                       actions)
                      pnames (:petnames final-st)]
                  ;; 1. Strict 1:1 bijection invariant holds at all times
                  (and (= (count pnames) (count (distinct (vals pnames))))
                       (every? (fn [[pn pk]]
                                 (and (hub-common/valid-petname? pn)
                                      (hub-common/valid-pubkey-hex? pk)
                                      (= pn (hub-common/pubkey->petname final-st pk))
                                      (= pk (hub-common/petname->pubkey final-st pn))))
                               pnames)))))

;; -----------------------------------------------------------------------------
;; Directory-Signed Attestation & DAC Delegation Tests (Milestone 2 - Step 2B)
;; -----------------------------------------------------------------------------

(deftest test-directory-signed-attestation-and-pop
  (let [agent-id (test-identity)
        agent-pub (:pubkey-hex agent-id)
        agent-priv (:privkey-bytes agent-id)
        dir-id (test-identity)
        dir-pub (:pubkey-hex dir-id)
        dir-priv (:privkey-bytes dir-id)
        prev-id (test-identity)
        prev-pub (:pubkey-hex prev-id)
        prev-priv (:privkey-bytes prev-id)]

    (testing "1. Proof-of-Possession creation and verification"
      (let [pop-data {:domain "bitecho.org"
                      :nickname "agent-smith"
                      :pubkey agent-pub
                      :home-set ["node1" "node2"]
                      :epoch 5}
            pop (hub-identity/create-directory-pop agent-priv pop-data)]
        (is (= true (hub-identity/verify-directory-pop pop)))
        (is (= "agent-smith" (:nickname pop)))
        (is (= agent-pub (:pubkey pop)))
        (is (= ["node1" "node2"] (:home-set pop)))
        (is (= 5 (:epoch pop)))
        (is (string? (:pop-signature pop)))

        ;; Tampered signature fails
        (let [tampered (assoc pop :pop-signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")]
          (is (= false (hub-identity/verify-directory-pop tampered))))

        ;; Tampered pubkey fails
        (let [tampered (assoc pop :pubkey prev-pub)]
          (is (= false (hub-identity/verify-directory-pop tampered))))

        ;; Invalid nickname fails
        (let [tampered (assoc pop :nickname "invalid name with spaces")]
          (is (= false (hub-identity/verify-directory-pop tampered))))))

    (testing "2. Proof-of-Possession with key rotation continuity"
      (let [pop-rot-data {:domain "bitecho.org"
                          :nickname "agent-smith"
                          :pubkey agent-pub
                          :home-set ["node1"]
                          :epoch 10
                          :prev-pubkey prev-pub
                          :prev-privkey-bytes prev-priv}
            pop-rot (hub-identity/create-directory-pop agent-priv pop-rot-data)]
        (is (= true (hub-identity/verify-directory-pop pop-rot)))
        (is (= prev-pub (:prev-pubkey pop-rot)))
        (is (string? (:rotation-signature pop-rot)))

        ;; Corrupted rotation signature fails
        (let [tampered (assoc pop-rot :rotation-signature "11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111")]
          (is (= false (hub-identity/verify-directory-pop tampered))))

        ;; Missing rotation signature when prev-pubkey is set fails
        (let [tampered (dissoc pop-rot :rotation-signature)]
          (is (= false (hub-identity/verify-directory-pop tampered))))

        ;; Rotation to identical pubkey is rejected
        (is (nil? (hub-identity/create-directory-pop agent-priv (assoc pop-rot-data :prev-pubkey agent-pub))))))

    (testing "3. Directory descriptor signing and verification"
      (let [pop (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org"
                                                               :nickname "agent-smith"
                                                               :pubkey agent-pub
                                                               :home-set ["node1" "node2"]
                                                               :epoch 5})
            desc (hub-identity/sign-directory-descriptor dir-priv dir-pub pop {:mailbox "agent-smith@bitecho.org"
                                                                               :issued-epoch 5
                                                                               :expires-epoch 15})]
        (is (some? desc))
        (is (= :directory-descriptor (:bitecho/type desc)))
        (is (= "bitecho.org/agent-smith" (:uri desc)))
        (is (= dir-pub (:directory-pubkey desc)))

        ;; Successful verification
        (let [res (hub-identity/verify-directory-descriptor desc dir-pub 10)]
          (is (= true (:ok? res)))
          (is (= desc (:descriptor res))))

        ;; Agent self-signed descriptor (without directory authority signature) is strictly rejected
        (let [self-signed (hub-identity/sign-directory-descriptor agent-priv agent-pub pop {:issued-epoch 5 :expires-epoch 15})
              res-self (hub-identity/verify-directory-descriptor self-signed dir-pub 10)]
          (is (= false (:ok? res-self)))
          (is (= "untrusted-directory-authority" (:error res-self))))

        ;; Forged directory signature rejected
        (let [tampered (assoc desc :directory-signature "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
              res-tamp (hub-identity/verify-directory-descriptor tampered dir-pub 10)]
          (is (= false (:ok? res-tamp)))
          (is (= "invalid-directory-signature" (:error res-tamp))))

        ;; Forged PoP signature rejected
        (let [tampered (assoc desc :pop-signature "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
              res-pop (hub-identity/verify-directory-descriptor tampered dir-pub 10)]
          (is (= false (:ok? res-pop)))
          (is (= "invalid-pop-signature" (:error res-pop))))

        ;; Expired descriptor rejected
        (let [res-exp (hub-identity/verify-directory-descriptor desc dir-pub 20)]
          (is (= false (:ok? res-exp)))
          (is (= "descriptor-expired" (:error res-exp))))

        ;; Future issued epoch (> current + 2) rejected
        (let [res-fut (hub-identity/verify-directory-descriptor desc dir-pub 2)]
          (is (= false (:ok? res-fut)))
          (is (= "descriptor-future-epoch" (:error res-fut))))))))

(deftest test-dac-creation-revocation-and-commands
  (let [anchor-id (test-identity)
        anchor-pub (:pubkey-hex anchor-id)
        anchor-priv (:privkey-bytes anchor-id)
        agent-id (test-identity)
        agent-pub (:pubkey-hex agent-id)
        agent-priv (:privkey-bytes agent-id)
        callee-id (test-identity)
        callee-pub (:pubkey-hex callee-id)
        callee-priv (:privkey-bytes callee-id)
        dir-id (test-identity)
        dir-pub (:pubkey-hex dir-id)
        dir-priv (:privkey-bytes dir-id)
        init-st (hub-pers/init-light-state (:identity agent-id) {:epoch 10 :bootstrap {:custody-pubkey dir-pub}})]

    (testing "1. DAC creation, verification, and revocation"
      (let [dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 10
                                                  :expires-epoch 20
                                                  :max-spend-per-epoch 100000
                                                  :scopes ["gossip" "offer" "settle-intent" "transfer"]})]
        (is (= :dac (:bitecho/type dac)))
        (is (string? (:dac-id dac)))
        (is (= anchor-pub (:anchor-pubkey dac)))
        (is (= agent-pub (:agent-pubkey dac)))

        ;; Valid DAC
        (let [v (hub-econ/verify-dac dac {:expected-agent-pubkey agent-pub
                                          :current-epoch 15})]
          (is (= true (:ok? v)))
          (is (= (:dac-id dac) (:dac-id v)))
          (is (= anchor-pub (:anchor-pubkey v))))

        ;; Agent mismatch
        (let [v (hub-econ/verify-dac dac {:expected-agent-pubkey callee-pub
                                          :current-epoch 15})]
          (is (= false (:ok? v)))
          (is (= "dac-agent-mismatch" (:error v))))

        ;; Scope enforcement
        (let [v-ok (hub-econ/verify-dac dac {:required-scope "offer" :current-epoch 15})
              v-no (hub-econ/verify-dac dac {:required-scope "admin" :current-epoch 15})]
          (is (= true (:ok? v-ok)))
          (is (= false (:ok? v-no)))
          (is (= "dac-scope-not-permitted" (:error v-no))))

        ;; Expiry enforcement
        (let [v-exp (hub-econ/verify-dac dac {:current-epoch 25})]
          (is (= false (:ok? v-exp)))
          (is (= "dac-expired" (:error v-exp))))

        ;; Future epoch enforcement
        (let [v-fut (hub-econ/verify-dac dac {:current-epoch 5})]
          (is (= false (:ok? v-fut)))
          (is (= "dac-future-epoch" (:error v-fut))))

        ;; Signature tampering
        (let [tampered (assoc dac :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
              v (hub-econ/verify-dac tampered {:current-epoch 15})]
          (is (= false (:ok? v)))
          (is (= "invalid-dac-signature" (:error v))))

        ;; Revocation
        (let [rev (hub-econ/create-dac-revocation anchor-priv {:anchor-pubkey anchor-pub
                                                               :agent-pubkey agent-pub
                                                               :dac-id (:dac-id dac)
                                                               :revoked-epoch 12})]
          (is (= true (hub-econ/verify-dac-revocation rev)))
          (let [tampered-rev (assoc rev :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")]
            (is (= false (hub-econ/verify-dac-revocation tampered-rev))))
          (let [v-rev (hub-econ/verify-dac dac {:revoked-dac-ids #{(:dac-id dac)} :current-epoch 15})]
            (is (= false (:ok? v-rev)))
            (is (= "dac-revoked" (:error v-rev)))))))

    (testing "2. Light-node commands: dac-attach, dac-revoke, directory-verify"
      (let [dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 10
                                                  :expires-epoch 30
                                                  :max-spend-per-epoch 50000})
            ;; dac-attach
            attach-res (hub-dispatch/handle-command init-st {"cmd" "dac-attach" "dac" dac} agent-priv)
            st-attached (:state attach-res)]
        (is (= true (hub-common/fx-reply attach-res "ok")))
        (is (= (:dac-id dac) (hub-common/fx-reply attach-res "dac_id")))
        (is (= anchor-pub (hub-common/fx-reply attach-res "anchor_pubkey")))

        ;; status shows attached DAC
        (let [stat-res (hub-dispatch/handle-command st-attached {"cmd" "status"} agent-priv)
              resp (hub-common/fx-reply stat-res)]
          (is (= (:dac-id dac) (get-in resp ["dac" "dac_id"])))
          (is (= anchor-pub (get-in resp ["dac" "anchor_pubkey"])))
          (is (= 0 (get resp "revoked_dacs_count"))))

        ;; identity shows attached DAC
        (let [id-res (hub-dispatch/handle-command st-attached {"cmd" "identity"} agent-priv)
              resp (hub-common/fx-reply id-res)]
          (is (= (:dac-id dac) (get-in resp ["dac" "dac_id"])))
          (is (= anchor-pub (get-in resp ["dac" "anchor_pubkey"]))))

        ;; dac-revoke
        (let [rev (hub-econ/create-dac-revocation anchor-priv {:anchor-pubkey anchor-pub
                                                               :agent-pubkey agent-pub
                                                               :dac-id (:dac-id dac)
                                                               :revoked-epoch 11})
              rev-res (hub-dispatch/handle-command st-attached {"cmd" "dac-revoke" "revocation" rev} agent-priv)
              st-revoked (:state rev-res)]
          (is (= true (hub-common/fx-reply rev-res "ok")))
          (is (= true (hub-common/fx-reply rev-res "revoked")))
          (is (nil? (:dac st-revoked)))
          (is (= 1 (count (:revoked-dacs st-revoked))))

          ;; Attaching a revoked DAC fails closed
          (let [re-attach (hub-dispatch/handle-command st-revoked {"cmd" "dac-attach" "dac" dac} agent-priv)]
            (is (= false (hub-common/fx-reply re-attach "ok")))
            (is (= "dac-revoked" (hub-common/fx-reply re-attach "error")))))))

    (testing "3. directory-verify command and key continuity"
      (let [pop1 (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org"
                                                                :nickname "smith"
                                                                :pubkey agent-pub
                                                                :home-set ["node1"]
                                                                :epoch 10})
            desc1 (hub-identity/sign-directory-descriptor dir-priv dir-pub pop1 {:issued-epoch 10 :expires-epoch 30})
            ver-res (hub-dispatch/handle-command init-st {"cmd" "directory-verify"
                                                          "descriptor" desc1
                                                          "directory_pubkey" dir-pub}
                                                 agent-priv)
            st-dir (:state ver-res)]
        (is (= true (hub-common/fx-reply ver-res "ok")))
        (is (= "smith" (hub-common/fx-reply ver-res "nickname")))
        (is (= agent-pub (hub-common/fx-reply ver-res "pubkey")))
        (is (= 1 (count (:directory-cache st-dir))))
        (is (empty? (:petnames st-dir)) "directory-verify must NEVER mutate :petnames")

        ;; Key rotation continuity:
        (let [new-agent (test-identity)
              new-pub (:pubkey-hex new-agent)
              new-priv (:privkey-bytes new-agent)
              ;; 3a. Valid rotation with prev-pubkey
              pop-rot (hub-identity/create-directory-pop new-priv {:domain "bitecho.org"
                                                                   :nickname "smith"
                                                                   :pubkey new-pub
                                                                   :home-set ["node1"]
                                                                   :epoch 11
                                                                   :prev-pubkey agent-pub
                                                                   :prev-privkey-bytes agent-priv})
              desc-rot (hub-identity/sign-directory-descriptor dir-priv dir-pub pop-rot {:issued-epoch 11 :expires-epoch 40})
              res-rot (hub-dispatch/handle-command st-dir {"cmd" "directory-verify"
                                                           "descriptor" desc-rot
                                                           "directory_pubkey" dir-pub}
                                                   agent-priv)]
          (is (= true (hub-common/fx-reply res-rot "ok")))
          (is (= new-pub (hub-common/fx-reply res-rot "pubkey")))

          ;; 3b. Broken key continuity: attempted takeover without matching prev-pubkey fails closed
          (let [third-agent (test-identity)
                third-pub (:pubkey-hex third-agent)
                third-priv (:privkey-bytes third-agent)
                pop-hijack (hub-identity/create-directory-pop third-priv {:domain "bitecho.org"
                                                                          :nickname "smith"
                                                                          :pubkey third-pub
                                                                          :home-set ["node1"]
                                                                          :epoch 11
                                                                          :prev-pubkey callee-pub
                                                                          :prev-privkey-bytes callee-priv})
                desc-hijack (hub-identity/sign-directory-descriptor dir-priv dir-pub pop-hijack {:issued-epoch 11 :expires-epoch 40})
                res-hijack (hub-dispatch/handle-command st-dir {"cmd" "directory-verify"
                                                                "descriptor" desc-hijack
                                                                "directory_pubkey" dir-pub}
                                                        agent-priv)]
            (is (= false (hub-common/fx-reply res-hijack "ok")))
            (is (= "broken-key-continuity" (hub-common/fx-reply res-hijack "error")))))))

    (testing "4. Wire Offer & Mesh Envelope DAC Attachment and Verification"
      (let [dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 10
                                                  :expires-epoch 30
                                                  :max-spend-per-epoch 50000})
            st-with-dac (assoc init-st :dac dac)
            ;; Caller sends offer
            offer-res (hub-dispatch/handle-command st-with-dac {"cmd" "offer" "callee" callee-pub "price" 10 "burn" 500} agent-priv)
            gossip-env (second (hub-common/fx-envelopes offer-res))
            wire-payload (hub-pers/thaw-payload (get-in gossip-env [:event :message :payload]))]
        (is (= :channel-offer (:bitecho/type wire-payload)))
        (is (some? (:dac wire-payload)) "Offer must attach active DAC")
        (is (= (:dac-id dac) (:dac-id (:dac wire-payload))))

        ;; Callee receives valid wire offer
        (let [callee-st (hub-pers/init-light-state (:identity callee-id) {:epoch 10})
              recv-res (rx-v2 callee-st wire-payload callee-priv)
              ev (first (hub-common/fx-stdout-events recv-res))]
          (is (= "offer-received" (get ev "event")))
          (is (= anchor-pub (get ev "anchor_pubkey")))
          (is (= (:dac-id dac) (get ev "dac_id")))
          (is (some? (:dac (get-in recv-res [:state :pending-offers (:session-id wire-payload)])))))

        ;; Callee drops wire offer if DAC is forged or revoked
        (let [tampered-payload (assoc-in wire-payload [:dac :signature] "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
              callee-st (hub-pers/init-light-state (:identity callee-id) {:epoch 10})
              recv-bad (rx-v2 callee-st tampered-payload callee-priv)]
          (is (empty? (hub-common/fx-stdout-events recv-bad)))
          (is (empty? (get-in recv-bad [:state :pending-offers]))))

        ;; Mesh agent event envelope with DAC
        (let [event {:type :settle-intent :payer agent-pub :receiver callee-pub :amount 100 :epoch 10 :dac dac}
              wrapped (env2-h/wrap-v2 event agent-pub agent-priv dac)
              unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed wrapped))]
          (is (some? unwrapped))
          (is (= (:principal-id (env2-h/signer-for-key agent-priv)) (:sender unwrapped)))
          (is (= (:dac-id dac) (get-in unwrapped [:dac :dac-id]))))

        ;; Mesh drops envelope if DAC is expired or invalid
        (let [bad-dac (assoc dac :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
              bad-event {:type :settle-intent :payer agent-pub :receiver callee-pub :amount 100 :epoch 10 :dac bad-dac}
              bad-wrapped (env2-h/wrap-v2 bad-event agent-pub agent-priv bad-dac)
              unwrapped-bad (:event (core-mesh/unwrap-authenticated-agent-event-detailed bad-wrapped))]
          (is (nil? unwrapped-bad)))))))

(defspec ^{:doc "Property: Directory attestation PoP & authority security, key rotation continuity, and DAC delegation invariants"}
  prop-directory-attestation-and-dac-security-invariants 50
  (prop/for-all [nick-suffix (gen/elements ["alpha" "bravo" "charlie" "delta" "echo" "foxtrot"])
                 epoch (gen/choose 1 100)
                 validity-span (gen/choose 5 50)
                 max-spend (gen/choose 100 100000)]
                (let [agent-id (test-identity)
                      agent-pub (:pubkey-hex agent-id)
                      agent-priv (:privkey-bytes agent-id)
                      dir-id (test-identity)
                      dir-pub (:pubkey-hex dir-id)
                      dir-priv (:privkey-bytes dir-id)
                      anchor-id (test-identity)
                      anchor-pub (:pubkey-hex anchor-id)
                      anchor-priv (:privkey-bytes anchor-id)
                      prev-id (test-identity)
                      prev-pub (:pubkey-hex prev-id)
                      prev-priv (:privkey-bytes prev-id)
                      nick (str "agent-" nick-suffix)
                      issued-ep (long epoch)
                      expires-ep (+ issued-ep (long validity-span))
                      pop (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org"
                                                                         :nickname nick
                                                                         :pubkey agent-pub
                                                                         :home-set ["node1"]
                                                                         :epoch issued-ep})
                      desc (hub-identity/sign-directory-descriptor dir-priv dir-pub pop {:issued-epoch issued-ep
                                                                                         :expires-epoch expires-ep})
                      dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                            :agent-pubkey agent-pub
                                                            :issued-epoch issued-ep
                                                            :expires-epoch expires-ep
                                                            :max-spend-per-epoch max-spend
                                                            :scopes ["gossip" "offer" "settle-intent" "transfer"]})]
                  (and
        ;; Invariant 1: Valid directory descriptor verifies cleanly under trusted authority
                   (= true (:ok? (hub-identity/verify-directory-descriptor desc dir-pub issued-ep)))

        ;; Invariant 2: Self-signed descriptor without directory authority signature fails closed
                   (let [self-desc (hub-identity/sign-directory-descriptor agent-priv agent-pub pop {:issued-epoch issued-ep :expires-epoch expires-ep})
                         v (hub-identity/verify-directory-descriptor self-desc dir-pub issued-ep)]
                     (and (= false (:ok? v))
                          (or (= "untrusted-directory-authority" (:error v))
                              (= "invalid-directory-signature" (:error v)))))

        ;; Invariant 3: Descriptor with tampered PoP fails closed
                   (let [bad-pop-desc (assoc desc :pop-signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
                         v (hub-identity/verify-directory-descriptor bad-pop-desc dir-pub issued-ep)]
                     (and (= false (:ok? v))
                          (= "invalid-pop-signature" (:error v))))

        ;; Invariant 4: Key rotation continuity
                   (let [rot-pop (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org"
                                                                                :nickname nick
                                                                                :pubkey agent-pub
                                                                                :home-set ["node1"]
                                                                                :epoch issued-ep
                                                                                :prev-pubkey prev-pub
                                                                                :prev-privkey-bytes prev-priv})
                         rot-desc (hub-identity/sign-directory-descriptor dir-priv dir-pub rot-pop {:issued-epoch issued-ep :expires-epoch expires-ep})
                         v-rot (hub-identity/verify-directory-descriptor rot-desc dir-pub issued-ep)]
                     (and (= true (:ok? v-rot))
                          (let [tampered-rot (assoc rot-desc :rotation-signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
                                v-bad-rot (hub-identity/verify-directory-descriptor tampered-rot dir-pub issued-ep)]
                            (and (= false (:ok? v-bad-rot))
                                 (= "invalid-pop-signature" (:error v-bad-rot))))))

        ;; Invariant 5: DAC validity, expiry, and revocation
                   (= true (:ok? (hub-econ/verify-dac dac {:expected-agent-pubkey agent-pub :current-epoch issued-ep})))
                   (= false (:ok? (hub-econ/verify-dac dac {:current-epoch (+ expires-ep 1)})))
                   (= "dac-expired" (:error (hub-econ/verify-dac dac {:current-epoch (+ expires-ep 1)})))
                   (= false (:ok? (hub-econ/verify-dac dac {:revoked-dac-ids #{(:dac-id dac)} :current-epoch issued-ep})))
                   (= "dac-revoked" (:error (hub-econ/verify-dac dac {:revoked-dac-ids #{(:dac-id dac)} :current-epoch issued-ep})))))))

;; -----------------------------------------------------------------------------
;; Axiom Step 2B Hardening: String-Keyed Continuity, Mistyped Fields, Spend Limits, Offer Binding
;; -----------------------------------------------------------------------------

(deftest test-directory-verify-string-keys-continuity
  (testing "FLAG 1: directory-verify key continuity and caching with string-keyed JSONL descriptors"
    (let [agent-id (test-identity)
          agent-pub (:pubkey-hex agent-id)
          agent-priv (:privkey-bytes agent-id)
          dir-id (test-identity)
          dir-pub (:pubkey-hex dir-id)
          dir-priv (:privkey-bytes dir-id)
          init-st (hub-pers/init-light-state (:identity agent-id) {:epoch 10 :bootstrap {:custody-pubkey dir-pub}})
          nick "alice"
          pop1 (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org"
                                                              :nickname nick
                                                              :pubkey agent-pub
                                                              :home-set ["node1"]
                                                              :epoch 10})
          desc1 (hub-identity/sign-directory-descriptor dir-priv dir-pub pop1 {:issued-epoch 10
                                                                               :expires-epoch 20})
          str-desc1 (json/read-str (json/write-str desc1))
          res1 (hub-dispatch/handle-command init-st {"cmd" "directory-verify"
                                                     "descriptor" str-desc1
                                                     "directory_pubkey" dir-pub}
                                            agent-priv)
          st1 (:state res1)
          cached1 (get-in st1 [:directory-cache nick])]

      ;; 1. First directory-verify with string-keyed descriptor succeeds and caches normalized keyword map
      (is (= true (hub-common/fx-reply res1 "ok")))
      (is (= nick (hub-common/fx-reply res1 "nickname")))
      (is (= agent-pub (hub-common/fx-reply res1 "pubkey")))
      (is (map? cached1))
      (is (= agent-pub (:pubkey cached1)))
      (is (= :directory-descriptor (:bitecho/type cached1)))

      ;; 2. Re-verifying the EXACT same string-keyed descriptor a second time succeeds (idempotent re-verification)
      (let [res2 (hub-dispatch/handle-command st1 {"cmd" "directory-verify"
                                                   "descriptor" str-desc1
                                                   "directory_pubkey" dir-pub}
                                              agent-priv)]
        (is (= true (hub-common/fx-reply res2 "ok")))
        (is (= agent-pub (hub-common/fx-reply res2 "pubkey")))
        (is (= agent-pub (get-in res2 [:state :directory-cache nick :pubkey]))))

        ;; 3. Verifying a rotated string-keyed descriptor succeeds and updates :directory-cache
      (let [agent-id2 (test-identity)
            agent-pub2 (:pubkey-hex agent-id2)
            agent-priv2 (:privkey-bytes agent-id2)
            rot-pop (hub-identity/create-directory-pop agent-priv2 {:domain "bitecho.org"
                                                                    :nickname nick
                                                                    :pubkey agent-pub2
                                                                    :home-set ["node1" "node2"]
                                                                    :epoch 11
                                                                    :prev-pubkey agent-pub
                                                                    :prev-privkey-bytes agent-priv})
            rot-desc (hub-identity/sign-directory-descriptor dir-priv dir-pub rot-pop {:issued-epoch 11
                                                                                       :expires-epoch 25})
            str-rot-desc (json/read-str (json/write-str rot-desc))
            res3 (hub-dispatch/handle-command st1 {"cmd" "directory-verify"
                                                   "descriptor" str-rot-desc
                                                   "directory_pubkey" dir-pub}
                                              agent-priv2)
            st3 (:state res3)
            cached3 (get-in st3 [:directory-cache nick])]
        (is (= true (hub-common/fx-reply res3 "ok")))
        (is (= agent-pub2 (hub-common/fx-reply res3 "pubkey")))
        (is (= agent-pub2 (:pubkey cached3)))
        (is (= agent-pub (:prev-pubkey cached3)))

          ;; 4. Verifying a string-keyed descriptor with a different pubkey and no valid rotation link fails closed
        (let [agent-id3 (test-identity)
              agent-pub3 (:pubkey-hex agent-id3)
              agent-priv3 (:privkey-bytes agent-id3)
              unlinked-pop (hub-identity/create-directory-pop agent-priv3 {:domain "bitecho.org"
                                                                           :nickname nick
                                                                           :pubkey agent-pub3
                                                                           :home-set ["node1"]
                                                                           :epoch 11})
              unlinked-desc (hub-identity/sign-directory-descriptor dir-priv dir-pub unlinked-pop {:issued-epoch 11
                                                                                                   :expires-epoch 25})
              str-unlinked (json/read-str (json/write-str unlinked-desc))
              res4 (hub-dispatch/handle-command st3 {"cmd" "directory-verify"
                                                     "descriptor" str-unlinked
                                                     "directory_pubkey" dir-pub}
                                                agent-priv3)]
          (is (= false (hub-common/fx-reply res4 "ok")))
          (is (= "broken-key-continuity" (hub-common/fx-reply res4 "error")))
            ;; Cache retains the legitimately rotated pubkey2
          (is (= agent-pub2 (get-in res4 [:state :directory-cache nick :pubkey]))))))))

(defspec ^{:doc "Property: directory-verify with string-keyed JSON roundtrip preserves continuity and rejects unauthorized replacement"}
  prop-directory-verify-string-keys-continuity 25
  (prop/for-all [nick-suffix (gen/choose 1000 9999)
                 epoch (gen/choose 1 50)
                 validity (gen/choose 5 30)]
                (let [agent-id1 (test-identity)
                      agent-pub1 (:pubkey-hex agent-id1)
                      agent-priv1 (:privkey-bytes agent-id1)
                      agent-id2 (test-identity)
                      agent-pub2 (:pubkey-hex agent-id2)
                      agent-priv2 (:privkey-bytes agent-id2)
                      agent-id3 (test-identity)
                      agent-pub3 (:pubkey-hex agent-id3)
                      agent-priv3 (:privkey-bytes agent-id3)
                      dir-id (test-identity)
                      dir-pub (:pubkey-hex dir-id)
                      dir-priv (:privkey-bytes dir-id)
                      nick (str "spec-agent-" nick-suffix)
                      init-st (hub-pers/init-light-state (:identity agent-id1) {:epoch epoch :bootstrap {:custody-pubkey dir-pub}})
                      pop1 (hub-identity/create-directory-pop agent-priv1 {:domain "bitecho.org"
                                                                           :nickname nick
                                                                           :pubkey agent-pub1
                                                                           :home-set ["node1"]
                                                                           :epoch epoch})
                      desc1 (hub-identity/sign-directory-descriptor dir-priv dir-pub pop1 {:issued-epoch epoch
                                                                                           :expires-epoch (+ epoch validity)})
                      str-desc1 (json/read-str (json/write-str desc1))
                      res1 (hub-dispatch/handle-command init-st {"cmd" "directory-verify" "descriptor" str-desc1 "directory-pubkey" dir-pub} agent-priv1)
                      st1 (:state res1)
                      res-idem (hub-dispatch/handle-command st1 {"cmd" "directory-verify" "descriptor" str-desc1 "directory-pubkey" dir-pub} agent-priv1)
                      rot-pop (hub-identity/create-directory-pop agent-priv2 {:domain "bitecho.org"
                                                                              :nickname nick
                                                                              :pubkey agent-pub2
                                                                              :home-set ["node1"]
                                                                              :epoch (inc epoch)
                                                                              :prev-pubkey agent-pub1
                                                                              :prev-privkey-bytes agent-priv1})
                      rot-desc (hub-identity/sign-directory-descriptor dir-priv dir-pub rot-pop {:issued-epoch (inc epoch)
                                                                                                 :expires-epoch (+ epoch validity 5)})
                      str-rot (json/read-str (json/write-str rot-desc))
                      res-rot (hub-dispatch/handle-command st1 {"cmd" "directory-verify" "descriptor" str-rot "directory-pubkey" dir-pub} agent-priv2)
                      st-rot (:state res-rot)
                      hijack-pop (hub-identity/create-directory-pop agent-priv3 {:domain "bitecho.org"
                                                                                 :nickname nick
                                                                                 :pubkey agent-pub3
                                                                                 :home-set ["node1"]
                                                                                 :epoch (inc epoch)})
                      hijack-desc (hub-identity/sign-directory-descriptor dir-priv dir-pub hijack-pop {:issued-epoch (inc epoch)
                                                                                                       :expires-epoch (+ epoch validity 5)})
                      str-hijack (json/read-str (json/write-str hijack-desc))
                      res-hijack (hub-dispatch/handle-command st-rot {"cmd" "directory-verify" "descriptor" str-hijack "directory-pubkey" dir-pub} agent-priv3)]
                  (and (= true (hub-common/fx-reply res1 "ok"))
                       (= true (hub-common/fx-reply res-idem "ok"))
                       (= true (hub-common/fx-reply res-rot "ok"))
                       (= false (hub-common/fx-reply res-hijack "ok"))
                       (= "broken-key-continuity" (hub-common/fx-reply res-hijack "error"))))))

(deftest test-verifiers-fail-closed-on-mistyped-wire-fields
  (testing "FLAG 2: Pure verifiers fail closed with zero exceptions on mistyped wire fields"
    (let [agent-id (test-identity)
          agent-pub (:pubkey-hex agent-id)
          agent-priv (:privkey-bytes agent-id)
          anchor-id (test-identity)
          anchor-pub (:pubkey-hex anchor-id)
          anchor-priv (:privkey-bytes anchor-id)
          dir-id (test-identity)
          dir-pub (:pubkey-hex dir-id)
          dir-priv (:privkey-bytes dir-id)
          valid-pop (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org"
                                                                   :nickname "tester"
                                                                   :pubkey agent-pub
                                                                   :home-set ["node1"]
                                                                   :epoch 10})
          valid-desc (hub-identity/sign-directory-descriptor dir-priv dir-pub valid-pop {:issued-epoch 10
                                                                                         :expires-epoch 20})
          valid-dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                      :agent-pubkey agent-pub
                                                      :issued-epoch 10
                                                      :expires-epoch 20
                                                      :max-spend-per-epoch 50000
                                                      :scopes ["gossip" "offer" "transfer"]})
          valid-rev (hub-econ/create-dac-revocation anchor-priv {:anchor-pubkey anchor-pub
                                                                 :agent-pubkey agent-pub
                                                                 :dac-id (:dac-id valid-dac)
                                                                 :revoked-epoch 10})]

      ;; 1. verify-directory-pop with mistyped fields
      (is (= false (hub-identity/verify-directory-pop nil)))
      (is (= false (hub-identity/verify-directory-pop "not-a-map")))
      (is (= false (hub-identity/verify-directory-pop 12345)))
      (is (= false (hub-identity/verify-directory-pop [])))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :epoch "10"))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :pubkey 12345))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :domain 42))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :home-set 123))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :home-set ["node1" 123]))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :pop-signature 999))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :prev-pubkey 123))))
      (is (= false (hub-identity/verify-directory-pop (assoc valid-pop :rotation-signature 123))))

      ;; 2. verify-directory-descriptor with mistyped fields
      (is (= false (:ok? (hub-identity/verify-directory-descriptor nil dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor "string" dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor 123 dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :issued-epoch "10") dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :expires-epoch "20") dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :epoch "10") dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor valid-desc dir-pub "not-integer-epoch"))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :home-set "not-a-coll") dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :home-set [123 {}]) dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :domain 123) dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :nickname 456) dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :pubkey 789) dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor (assoc valid-desc :directory-pubkey 111) dir-pub 10))))
      (is (= false (:ok? (hub-identity/verify-directory-descriptor valid-desc 99999 10))))

      ;; 3. verify-dac-revocation with mistyped fields
      (is (= false (hub-econ/verify-dac-revocation nil)))
      (is (= false (hub-econ/verify-dac-revocation "str")))
      (is (= false (hub-econ/verify-dac-revocation 123)))
      (is (= false (hub-econ/verify-dac-revocation (assoc valid-rev :revoked-epoch "10"))))
      (is (= false (hub-econ/verify-dac-revocation (assoc valid-rev :anchor-pubkey 123))))
      (is (= false (hub-econ/verify-dac-revocation (assoc valid-rev :agent-pubkey 456))))
      (is (= false (hub-econ/verify-dac-revocation (assoc valid-rev :dac-id 789))))
      (is (= false (hub-econ/verify-dac-revocation (assoc valid-rev :signature 999))))

      ;; 4. verify-dac with mistyped fields
      (is (= false (:ok? (hub-econ/verify-dac nil {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac "str" {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac 123 {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :issued-epoch "10") {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :expires-epoch "20") {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :max-spend-per-epoch "50000") {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :max-spend-per-epoch -10) {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac valid-dac {:current-epoch "bad-epoch"}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :scopes "not-coll") {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :scopes [123 {}]) {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :scopes []) {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :anchor-pubkey 123) {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :agent-pubkey 456) {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :dac-id 789) {:current-epoch 10}))))
      (is (= false (:ok? (hub-econ/verify-dac (assoc valid-dac :signature 999) {:current-epoch 10}))))

      ;; 5. Inbound wire offer with malformed :dac drops cleanly with zero exceptions
      (let [init-st (hub-pers/init-light-state (:identity agent-id) {:epoch 10})
            wire-offer {:bitecho/type :channel-offer
                        :subnet-id "devnet.bitecho.org"
                        :session-id "sess-1"
                        :caller anchor-pub
                        :callee agent-pub
                        :caller-ephemeral-pub (basalt/bytes->hex (:public (sealed/generate-x25519-keypair)))
                        :epoch 10
                        :price 0
                        :home-node "node1"
                        :offer-hash "hash"
                        :burn 500
                        :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                        :dac "not-a-map"}
            res (rx-v2 init-st wire-offer agent-priv)]
        (is (= init-st (:state res)))
        (is (empty? (hub-common/fx-envelopes res))))

      ;; 6. LOW Flag (seq 61/62): sealed/offer-hash and handle-wire-payload on mistyped epoch/price
      ;; 6a. sealed/offer-hash with string and boolean epoch/price never throws ClassCastException
      (is (string? (sealed/offer-hash {:epoch "1" :price "10" :caller agent-pub :callee anchor-pub})))
      (is (string? (sealed/offer-hash {:epoch true :burn false :caller agent-pub :callee anchor-pub})))
      (is (string? (hub-session/compute-offer-hash {:epoch "1" :price "10" :caller agent-pub :callee anchor-pub})))
      (is (string? (hub-session/compute-offer-hash {:epoch true :burn false :caller agent-pub :callee anchor-pub})))

      ;; 6b. create-directory-pop with mistyped epoch returns nil cleanly without throwing
      (is (nil? (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org" :nickname "tester" :pubkey agent-pub :epoch "10"})))
      (is (nil? (hub-identity/create-directory-pop agent-priv {:domain "bitecho.org" :nickname "tester" :pubkey agent-pub :epoch true})))

      ;; 6c. handle-wire-payload with mistyped epoch and burn in :channel-offer drops cleanly with zero exceptions
      (let [init-st (hub-pers/init-light-state (:identity agent-id) {:epoch 10})
            offer-str-ep {:bitecho/type :channel-offer
                          :session-id "sess-1"
                          :caller anchor-pub
                          :callee agent-pub
                          :caller-ephemeral-pub "eph-pub"
                          :epoch "1"
                          :burn "10"
                          :offer-hash "oh"
                          :signature "sig"}
            offer-bool-ep {:bitecho/type :channel-offer
                           :session-id "sess-1"
                           :caller anchor-pub
                           :callee agent-pub
                           :caller-ephemeral-pub "eph-pub"
                           :epoch true
                           :burn false
                           :offer-hash "oh"
                           :signature "sig"}
            res-str (rx-v2 init-st offer-str-ep agent-priv)
            res-bool (rx-v2 init-st offer-bool-ep agent-priv)]
        (is (= 0 (count (:pending-offers (:state res-str)))))
        (is (= 0 (count (:pending-offers (:state res-bool)))))))))

(deftest test-note-2-dac-max-spend-per-epoch-enforcement
  (testing "Note 2: DAC max-spend-per-epoch enforcement, epoch rollover, expiry, and scope denial in transfer and settle-intent"
    (let [agent-id (test-identity)
          agent-pub (:pubkey-hex agent-id)
          agent-priv (:privkey-bytes agent-id)
          anchor-id (test-identity)
          anchor-pub (:pubkey-hex anchor-id)
          anchor-priv (:privkey-bytes anchor-id)
          recipient-id (test-identity)
          recipient-pub (:pubkey-hex recipient-id)
          dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                :agent-pubkey agent-pub
                                                :issued-epoch 10
                                                :expires-epoch 20
                                                :max-spend-per-epoch 50000
                                                :scopes ["transfer" "settle-intent"]})
          init-st (-> (hub-pers/init-light-state (:identity agent-id) {:epoch 10})
                      (assoc :dac dac
                             :account {:balance 200000 :spendable 200000 :seq 0 :deps []}))
          res1 (hub-dispatch/handle-command init-st {"cmd" "transfer"
                                                     "recipient" recipient-pub
                                                     "amount" "30000"
                                                     "burn" "500"}
                                            agent-priv)
          st1 (:state res1)]

      ;; 1. Transfer 30,000 within budget (30,000 <= 50,000) -> succeeds
      (is (= true (hub-common/fx-reply res1 "ok")))
      (is (= {:epoch 10 :spent 30000} (get-in st1 [:dac-spend (:dac-id dac)])))

      ;; 2. Second transfer 25,000 exceeds epoch budget (30,000 + 25,000 = 55,000 > 50,000) -> fails closed
      (let [res2 (hub-dispatch/handle-command st1 {"cmd" "transfer"
                                                   "recipient" recipient-pub
                                                   "amount" "25000"}
                                              agent-priv)]
        (is (= false (hub-common/fx-reply res2 "ok")))
        (is (= "dac-max-spend-exceeded" (hub-common/fx-reply res2 "error")))
        (is (= {:epoch 10 :spent 30000} (get-in (:state res2) [:dac-spend (:dac-id dac)])))

          ;; 3. Transfer remaining 20,000 in same epoch (30,000 + 20,000 = 50,000 <= 50,000) -> succeeds
        (let [res3 (hub-dispatch/handle-command st1 {"cmd" "transfer"
                                                     "recipient" recipient-pub
                                                     "amount" "20000"
                                                     "burn" "500"}
                                                agent-priv)
              st3 (:state res3)]
          (is (= true (hub-common/fx-reply res3 "ok")))
          (is (= {:epoch 10 :spent 50000} (get-in st3 [:dac-spend (:dac-id dac)])))

            ;; 4. Any further spend in epoch 10 fails closed
          (let [res-over (hub-dispatch/handle-command st3 {"cmd" "transfer"
                                                           "recipient" recipient-pub
                                                           "amount" "1"}
                                                      agent-priv)]
            (is (= false (hub-common/fx-reply res-over "ok")))
            (is (= "dac-max-spend-exceeded" (hub-common/fx-reply res-over "error"))))

            ;; 5. Advance epoch: rollover resets spend counter for new epoch
          (let [st-ep11 (assoc st3 :epoch 11)
                res-ep11 (hub-dispatch/handle-command st-ep11 {"cmd" "transfer"
                                                               "recipient" recipient-pub
                                                               "amount" "35000"
                                                               "burn" "500"}
                                                      agent-priv)
                st-after-ep11 (:state res-ep11)]
            (is (= true (hub-common/fx-reply res-ep11 "ok")))
            (is (= {:epoch 11 :spent 35000} (get-in st-after-ep11 [:dac-spend (:dac-id dac)])))

              ;; 6. settle-intent in epoch 11: 20,000 exceeds (35,000 + 20,000 = 55,000 > 50,000) -> fails closed
            (let [res-settle-fail (hub-dispatch/handle-command st-after-ep11 {"cmd" "settle-intent"
                                                                              "receiver" recipient-pub
                                                                              "amount" "20000"}
                                                               agent-priv)]
              (is (= false (hub-common/fx-reply res-settle-fail "ok")))
              (is (= "dac-max-spend-exceeded" (hub-common/fx-reply res-settle-fail "error"))))

              ;; 7. settle-intent 15,000 (35,000 + 15,000 = 50,000 <= 50,000) -> succeeds
            (let [res-settle-ok (hub-dispatch/handle-command st-after-ep11 {"cmd" "settle-intent"
                                                                            "receiver" recipient-pub
                                                                            "amount" "15000"}
                                                             agent-priv)]
              (is (= true (hub-common/fx-reply res-settle-ok "ok")))
              (is (= {:epoch 11 :spent 50000} (get-in (:state res-settle-ok) [:dac-spend (:dac-id dac)])))))))

        ;; 8. DAC expired at epoch 25 -> fails closed with dac-expired
      (let [st-exp (assoc st1 :epoch 25)
            res-exp (hub-dispatch/handle-command st-exp {"cmd" "transfer"
                                                         "recipient" recipient-pub
                                                         "amount" "1000"}
                                                 agent-priv)]
        (is (= false (hub-common/fx-reply res-exp "ok")))
        (is (= "dac-expired" (hub-common/fx-reply res-exp "error"))))

        ;; 9. Scope denial: DAC with only "gossip" scope cannot transfer or settle
      (let [dac-gossip-only (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                              :agent-pubkey agent-pub
                                                              :issued-epoch 10
                                                              :expires-epoch 20
                                                              :max-spend-per-epoch 50000
                                                              :scopes ["gossip" "offer"]})
            st-gossip (assoc init-st :dac dac-gossip-only)
            res-tx (hub-dispatch/handle-command st-gossip {"cmd" "transfer"
                                                           "recipient" recipient-pub
                                                           "amount" "1000"}
                                                agent-priv)
            res-settle (hub-dispatch/handle-command st-gossip {"cmd" "settle-intent"
                                                               "receiver" recipient-pub
                                                               "amount" "1000"}
                                                    agent-priv)]
        (is (= false (hub-common/fx-reply res-tx "ok")))
        (is (= "dac-scope-denied" (hub-common/fx-reply res-tx "error")))
        (is (= false (hub-common/fx-reply res-settle "ok")))
        (is (= "dac-scope-denied" (hub-common/fx-reply res-settle "error")))))))

(deftest test-note-3-offer-hash-dac-binding
  (testing "Note 3: offer-hash cryptographically binds :dac when present and rejects stripping/tampering"
    (let [caller-id (test-identity)
          caller-pub (:pubkey-hex caller-id)
          callee-id (test-identity)
          callee-pub (:pubkey-hex callee-id)
          anchor-id (test-identity)
          anchor-pub (:pubkey-hex anchor-id)
          anchor-priv (:privkey-bytes anchor-id)
          dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                :agent-pubkey caller-pub
                                                :issued-epoch 10
                                                :expires-epoch 20
                                                :max-spend-per-epoch 50000
                                                :scopes ["offer"]})
          kp-eph (sealed/generate-x25519-keypair)
          eph-pub (basalt/bytes->hex (:public kp-eph))
          session-id (hub-msg/compute-session-id caller-pub callee-pub eph-pub)
          base-offer {:session-id session-id
                      :caller caller-pub
                      :callee callee-pub
                      :caller-ephemeral-pub eph-pub
                      :epoch 10
                      :price 100
                      :home-node "node1"}
          hash-without-dac (sealed/offer-hash base-offer)
          hash-with-dac (sealed/offer-hash (assoc base-offer :dac dac))]

      ;; Invariant 1: Hash without DAC matches canonical format
      (is (string? hash-without-dac))
      ;; Invariant 2: Hash with DAC appends |<dac-id> and differs from hash without DAC
      (is (string? hash-with-dac))
      (is (not= hash-without-dac hash-with-dac))

      ;; Invariant 3: Stripping DAC invalidates signature on wire offer
      (let [callee-st (hub-pers/init-light-state (:identity callee-id) {:epoch 10})
            sig-with-dac (basalt/bytes->hex (crypto/sign (:privkey-bytes caller-id) (.getBytes hash-with-dac "UTF-8")))
            wire-offer {:bitecho/type :channel-offer
                        :subnet-id "devnet.bitecho.org"
                        :session-id session-id
                        :caller caller-pub
                        :callee callee-pub
                        :caller-ephemeral-pub eph-pub
                        :epoch 10
                        :price 100
                        :home-node "node1"
                        :offer-hash hash-with-dac
                        :burn 500
                        :signature sig-with-dac
                        :dac dac}
            ;; Valid offer with DAC arrives and is accepted
            res-ok (rx-v2 callee-st wire-offer (:privkey-bytes callee-id))]
        (is (= 1 (count (:pending-offers (:state res-ok)))))

        ;; Adversary strips :dac from the wire offer
        (let [stripped-offer (dissoc wire-offer :dac)
              res-stripped (rx-v2 callee-st stripped-offer (:privkey-bytes callee-id))]
          ;; compute-offer-hash without DAC produces hash-without-dac != hash-with-dac -> dropped!
          (is (= 0 (count (:pending-offers (:state res-stripped)))))
          (is (empty? (hub-common/fx-envelopes res-stripped))))))))

(deftest test-note-1-unwrap-authenticated-agent-event-opts-and-dac-epoch
  (testing "Note 1: unwrap-authenticated-agent-event accepts 2-arity opts and fails closed when DAC is present without valid epoch"
    (let [agent-id (test-identity)
          agent-pub (:pubkey-hex agent-id)
          agent-priv (:privkey-bytes agent-id)
          anchor-id (test-identity)
          anchor-pub (:pubkey-hex anchor-id)
          anchor-priv (:privkey-bytes anchor-id)
          dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                :agent-pubkey agent-pub
                                                :issued-epoch 10
                                                :expires-epoch 20
                                                :max-spend-per-epoch 50000
                                                :scopes ["settle-intent" "gossip"]})
          raw-event {:type :settle-intent
                     :payer agent-pub
                     :receiver "302a000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                     :amount 1000
                     :epoch 15
                     :receipt-id "rec-1"}
          agent-pid (:principal-id (env2-h/signer-for-key agent-priv))
          env-no-dac (env2-h/wrap-v2 raw-event agent-pub agent-priv)
          env-with-dac (env2-h/wrap-v2 (assoc raw-event :dac dac) agent-pub agent-priv)]

      ;; 1. Event without DAC unwraps in 1-arity cleanly
      (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-no-dac))]
        (is (some? unwrapped))
        (is (= agent-pid (:sender unwrapped))))

      ;; 2. Event with DAC and valid epoch unwraps in 1-arity cleanly
      (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-with-dac))]
        (is (some? unwrapped))
        (is (= agent-pid (:sender unwrapped))))

      ;; 3. Event with DAC and MISSING epoch in 1-arity fails closed (returns nil)
      (let [event-no-ep {:type :settle-intent
                         :payer agent-pub
                         :receiver "302a000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                         :amount 1000
                         :receipt-id "rec-2"
                         :dac dac}
            env-no-ep (env2-h/wrap-v2 event-no-ep agent-pub agent-priv)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-no-ep))))

        ;; But succeeds in 2-arity when opts supplies :current-epoch 15
        (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-no-ep {:current-epoch 15
                                                                                                :required-scope "settle-intent"}))]
          (is (some? unwrapped))
          (is (= agent-pid (:sender unwrapped))))

        ;; And fails closed in 2-arity when required-scope is not permitted by DAC
        (let [unwrapped-denied (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-no-ep {:current-epoch 15
                                                                                                       :required-scope "admin"}))]
          (is (nil? unwrapped-denied)))

        ;; And fails closed in 2-arity when DAC is revoked
        (let [unwrapped-revoked (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-no-ep {:current-epoch 15
                                                                                                        :revoked-dacs #{(:dac-id dac)}}))]
          (is (nil? unwrapped-revoked)))))))

;; -----------------------------------------------------------------------------
;; Step 2C: Two-Phase Callee-Pays Rendezvous -> Sealed-Channel Key-Exchange Handoff
;; -----------------------------------------------------------------------------

(deftest test-rendezvous-policy-command-and-enforcement
  (testing "Callee rendezvous-policy command, query, and wire header enforcement (min-burn & allowlist)"
    (let [callee-id (test-identity)
          callee-pub (:pubkey-hex callee-id)
          callee-priv (:privkey-bytes callee-id)
          caller-allowed-id (test-identity)
          caller-allowed-pub (:pubkey-hex caller-allowed-id)
          caller-denied-id (test-identity)
          caller-denied-pub (:pubkey-hex caller-denied-id)
          caller-denied-priv (:privkey-bytes caller-denied-id)
          init-st (hub-pers/init-light-state (:identity callee-id) {:epoch 10})

          ;; 1. Configure policy
          pol-cmd {"cmd" "rendezvous-policy"
                   "min-burn" 250
                   "price" 15
                   "allowlist" [caller-allowed-pub]
                   "auto-accept" false
                   "home-node" "node1"}
          pol-res (hub-dispatch/handle-command init-st pol-cmd callee-priv)
          pol-st (:state pol-res)
          st-resp (hub-dispatch/handle-command pol-st {"cmd" "status"} callee-priv)]

      (is (= true (hub-common/fx-reply pol-res "ok")))
      (is (= 250 (get-in (hub-common/fx-reply pol-res) ["rendezvous_policy" "min_burn"])))
      (is (= 15 (get-in (hub-common/fx-reply pol-res) ["rendezvous_policy" "price"])))
      (is (= [caller-allowed-pub] (get-in (hub-common/fx-reply pol-res) ["rendezvous_policy" "allowlist"])))
      (is (= "node1" (get-in (hub-common/fx-reply pol-res) ["rendezvous_policy" "home_node"])))
      (is (= false (get-in (hub-common/fx-reply pol-res) ["rendezvous_policy" "auto_accept"])))
      ;; status reflects rendezvous_policy
      (is (= 250 (:min-burn (hub-common/fx-reply st-resp "rendezvous_policy"))))

      ;; 2. Wire offer header from denied caller rejected fail-closed by allowlist
      (let [kp-eph (sealed/generate-x25519-keypair)
            eph-pub (basalt/bytes->hex (:public kp-eph))
            sid (hub-msg/compute-session-id caller-denied-pub callee-pub eph-pub)
            oh (hub-session/compute-offer-hash {:session-id sid :caller caller-denied-pub :callee callee-pub
                                                :caller-ephemeral-pub eph-pub :epoch 10 :price 300 :burn 300})
            hdr-str (hub-session/canonical-rendezvous-header-str caller-denied-pub callee-pub oh 10 300 "" "node1" nil)
            sig (basalt/bytes->hex (crypto/sign caller-denied-priv (.getBytes hdr-str "UTF-8")))
            denied-hdr {:bitecho/type :rendezvous-offer-header
                        :subnet-id "devnet.bitecho.org"
                        :caller caller-denied-pub
                        :callee callee-pub
                        :offer-hash oh
                        :epoch 10
                        :burn 300
                        :topic ""
                        :home-node "node1"
                        :signature sig}
            recv-denied (rx-v2 pol-st denied-hdr callee-priv)]
        (is (empty? (hub-common/fx-stdout-events recv-denied)))
        (is (empty? (:pending-rendezvous (:state recv-denied)))))

      ;; 3. Wire offer header with burn < min-burn rejected fail-closed
      (let [kp-eph (sealed/generate-x25519-keypair)
            eph-pub (basalt/bytes->hex (:public kp-eph))
            sid (hub-msg/compute-session-id caller-allowed-pub callee-pub eph-pub)
            oh (hub-session/compute-offer-hash {:session-id sid :caller caller-allowed-pub :callee callee-pub
                                                :caller-ephemeral-pub eph-pub :epoch 10 :price 100 :burn 100})
            hdr-str (hub-session/canonical-rendezvous-header-str caller-allowed-pub callee-pub oh 10 100 "" "node1" nil)
            sig (basalt/bytes->hex (crypto/sign (:privkey-bytes caller-allowed-id) (.getBytes hdr-str "UTF-8")))
            low-burn-hdr {:bitecho/type :rendezvous-offer-header
                          :subnet-id "devnet.bitecho.org"
                          :caller caller-allowed-pub
                          :callee callee-pub
                          :offer-hash oh
                          :epoch 10
                          :burn 100
                          :topic ""
                          :home-node "node1"
                          :signature sig}
            recv-low (rx-v2 pol-st low-burn-hdr callee-priv)]
        (is (empty? (hub-common/fx-stdout-events recv-low)))
        (is (empty? (:pending-rendezvous (:state recv-low)))))

      ;; 4. Valid wire offer header meeting policy accepted and buffered in :pending-rendezvous
      (let [kp-eph (sealed/generate-x25519-keypair)
            eph-pub (basalt/bytes->hex (:public kp-eph))
            sid (hub-msg/compute-session-id caller-allowed-pub callee-pub eph-pub)
            oh (hub-session/compute-offer-hash {:session-id sid :caller caller-allowed-pub :callee callee-pub
                                                :caller-ephemeral-pub eph-pub :epoch 10 :price 300 :burn 300})
            hdr-str (hub-session/canonical-rendezvous-header-str caller-allowed-pub callee-pub oh 10 300 "chat" "node1" nil)
            sig (basalt/bytes->hex (crypto/sign (:privkey-bytes caller-allowed-id) (.getBytes hdr-str "UTF-8")))
            valid-hdr {:bitecho/type :rendezvous-offer-header
                       :subnet-id "devnet.bitecho.org"
                       :caller caller-allowed-pub
                       :callee callee-pub
                       :offer-hash oh
                       :epoch 10
                       :burn 300
                       :topic "chat"
                       :home-node "node1"
                       :signature sig}
            recv-valid (rx-v2 pol-st valid-hdr callee-priv)]
        (is (= 1 (count (:pending-rendezvous (:state recv-valid)))))
        (is (some? (get-in recv-valid [:state :pending-rendezvous oh])))))))

(deftest test-two-phase-rendezvous-handshake-end-to-end
  (testing "Two-Phase Callee-Pays Rendezvous -> Sealed-Channel Key-Exchange Handoff with initial message"
    (let [caller-id (test-identity)
          _caller-pub (:pubkey-hex caller-id)
          caller-priv (:privkey-bytes caller-id)
          callee-id (test-identity)
          callee-pub (:pubkey-hex callee-id)
          callee-priv (:privkey-bytes callee-id)
          init-caller (hub-pers/init-light-state (:identity caller-id) {:epoch 10})
          init-callee (hub-pers/init-light-state (:identity callee-id) {:epoch 10})

          ;; 1. Caller initiates Phase 1 rendezvous-offer with initial text
          offer-res (hub-dispatch/handle-command init-caller
                                                 {"cmd" "rendezvous-offer"
                                                  "callee" callee-pub
                                                  "burn" 500
                                                  "topic" "secret-chat"
                                                  "text" "Hello Callee via sealed rendezvous!"}
                                                 caller-priv)
          st-caller-1 (:state offer-res)
          offer-hash (hub-common/fx-reply offer-res "offer_hash")
          sid (hub-common/fx-reply offer-res "session_id")
          hdr-gossip-env (first (hub-common/fx-envelopes offer-res))
          hdr-payload (hub-pers/thaw-payload (get-in hdr-gossip-env [:event :message :payload]))]

      (is (= true (hub-common/fx-reply offer-res "ok")))
      (is (string? offer-hash))
      (is (string? sid))
      (is (= 1 (count (:outbound-rendezvous st-caller-1))))
      (is (= :rendezvous-offer-header (:bitecho/type hdr-payload)))
      ;; Ephemeral key withheld in Phase 1!
      (is (nil? (:caller-x25519 hdr-payload)))
      (is (nil? (:caller-ephemeral-pub hdr-payload)))

      ;; 2. Callee receives Phase 1 offer header
      (let [callee-recv-hdr (rx-v2 init-callee hdr-payload callee-priv)
            st-callee-1 (:state callee-recv-hdr)
            inbox-res1 (hub-dispatch/handle-command st-callee-1 {"cmd" "inbox"} callee-priv)]
        (is (= 1 (count (:pending-rendezvous st-callee-1))))
        (is (= 1 (count (hub-common/fx-reply inbox-res1 "pending_rendezvous"))))

        ;; 3. Callee accepts offer via rendezvous-accept
        (let [accept-res (hub-dispatch/handle-command st-callee-1
                                                      {"cmd" "rendezvous-accept"
                                                       "offer_hash" offer-hash}
                                                      callee-priv)
              st-callee-2 (:state accept-res)
              ack-gossip-env (first (hub-common/fx-envelopes accept-res))
              ack-payload (hub-pers/thaw-payload (get-in ack-gossip-env [:event :message :payload]))]
          (is (= true (hub-common/fx-reply accept-res "ok")))
          (is (= 1 (count (:pending-rendezvous-accepts st-callee-2))))
          (is (= 0 (count (:pending-rendezvous st-callee-2))))
          (is (= :rendezvous-ack-voucher (:bitecho/type ack-payload)))
          (is (some? (:delivery-ack ack-payload)))
          (is (string? (:callee-x25519 ack-payload)))

          ;; 4. Caller receives Phase 1b :rendezvous-ack-voucher
          (let [caller-recv-ack (rx-v2 st-caller-1 ack-payload caller-priv)
                st-caller-2 (:state caller-recv-ack)
                reveal-env (first (hub-common/fx-envelopes caller-recv-ack))
                msg-env (second (hub-common/fx-envelopes caller-recv-ack))
                reveal-payload (hub-pers/thaw-payload (get-in reveal-env [:event :message :payload]))
                sealed-payload (hub-pers/thaw-payload (get-in msg-env [:event :message :payload]))]
            (is (= 0 (count (:outbound-rendezvous st-caller-2))))
            (is (= 1 (count (:vouchers st-caller-2))))
            (is (= "open" (get-in st-caller-2 [:sessions sid :state])))
            (is (= :rendezvous-reveal (:bitecho/type reveal-payload)))
            (is (string? (:caller-x25519 reveal-payload)))
            (is (= :sealed-message (:bitecho/type sealed-payload)))

            ;; 5. Callee receives Phase 2 :rendezvous-reveal
            (let [callee-recv-reveal (rx-v2 st-callee-2 reveal-payload callee-priv)
                  st-callee-3 (:state callee-recv-reveal)]
              (is (= 0 (count (:pending-rendezvous-accepts st-callee-3))))
              (is (= "open" (get-in st-callee-3 [:sessions sid :state])))

              ;; 6. Callee receives initial :sealed-message
              (let [callee-recv-msg (rx-v2 st-callee-3 sealed-payload callee-priv)
                    st-callee-4 (:state callee-recv-msg)
                    inbox-res2 (hub-dispatch/handle-command st-callee-4 {"cmd" "inbox"} callee-priv)]
                (is (= 1 (count (hub-common/fx-reply inbox-res2 "messages"))))
                (is (= "Hello Callee via sealed rendezvous!" (:text (first (hub-common/fx-reply inbox-res2 "messages")))))

                ;; 7. Bidirectional encrypted conversation: Callee replies to Caller
                (let [reply-res (hub-dispatch/handle-command st-callee-4
                                                             {"cmd" "send"
                                                              "session_id" sid
                                                              "text" "Welcome to the encrypted channel!"}
                                                             callee-priv)
                      _st-callee-5 (:state reply-res)
                      reply-env (first (hub-common/fx-envelopes reply-res))
                      reply-payload (hub-pers/thaw-payload (get-in reply-env [:event :message :payload]))
                      caller-recv-reply (rx-v2 st-caller-2 reply-payload caller-priv)
                      st-caller-3 (:state caller-recv-reply)
                      caller-inbox (hub-dispatch/handle-command st-caller-3 {"cmd" "inbox"} caller-priv)]
                  (is (= true (hub-common/fx-reply reply-res "ok")))
                  (is (= 1 (count (hub-common/fx-reply caller-inbox "messages"))))
                  (is (= "Welcome to the encrypted channel!" (:text (first (hub-common/fx-reply caller-inbox "messages"))))))))))))))

(deftest test-rendezvous-tamper-resistance-and-fail-closed
  (testing "Phase 2 commitment binding tamper resistance, signature verification, and fail-closed behavior"
    (let [caller-id (test-identity)
          _caller-pub (:pubkey-hex caller-id)
          caller-priv (:privkey-bytes caller-id)
          callee-id (test-identity)
          callee-pub (:pubkey-hex callee-id)
          callee-priv (:privkey-bytes callee-id)
          init-caller (hub-pers/init-light-state (:identity caller-id) {:epoch 10})
          init-callee (hub-pers/init-light-state (:identity callee-id) {:epoch 10})

          offer-res (hub-dispatch/handle-command init-caller
                                                 {"cmd" "rendezvous-offer"
                                                  "callee" callee-pub
                                                  "burn" 500}
                                                 caller-priv)
          st-caller (:state offer-res)
          offer-hash (hub-common/fx-reply offer-res "offer_hash")
          _sid (hub-common/fx-reply offer-res "session_id")
          hdr-payload (hub-pers/thaw-payload (get-in (first (hub-common/fx-envelopes offer-res)) [:event :message :payload]))
          st-callee-1 (:state (rx-v2 init-callee hdr-payload callee-priv))
          accept-res (hub-dispatch/handle-command st-callee-1 {"cmd" "rendezvous-accept" "offer_hash" offer-hash} callee-priv)
          st-callee-2 (:state accept-res)
          ack-payload (hub-pers/thaw-payload (get-in (first (hub-common/fx-envelopes accept-res)) [:event :message :payload]))
          caller-res (rx-v2 st-caller ack-payload caller-priv)
          reveal-payload (hub-pers/thaw-payload (get-in (first (hub-common/fx-envelopes caller-res)) [:event :message :payload]))]

      ;; 1. Reveal with swapped :caller-x25519 fails offer-hash commitment verification -> drops cleanly
      (let [swapped-eph (basalt/bytes->hex (:public (sealed/generate-x25519-keypair)))
            tampered-reveal (assoc reveal-payload :caller-x25519 swapped-eph)
            res (rx-v2 st-callee-2 tampered-reveal callee-priv)]
        (is (= 0 (count (:sessions (:state res)))))
        (is (empty? (hub-common/fx-stdout-events res))))

      ;; 2. Reveal with forged signature -> drops cleanly
      (let [forged-sig "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            tampered-reveal (assoc reveal-payload :signature forged-sig)
            res (rx-v2 st-callee-2 tampered-reveal callee-priv)]
        (is (= 0 (count (:sessions (:state res)))))
        (is (empty? (hub-common/fx-stdout-events res))))

      ;; 3. Ack voucher with forged DeliveryAck -> caller drops cleanly
      (let [tampered-ack (assoc-in ack-payload [:delivery-ack :signature] "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
            res (rx-v2 st-caller tampered-ack caller-priv)]
        (is (= 0 (count (:vouchers (:state res)))))
        (is (= 0 (count (:sessions (:state res))))))

      ;; 4. Phase 1 header with forged caller signature -> callee drops cleanly
      (let [tampered-hdr (assoc hdr-payload :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
            res (rx-v2 init-callee tampered-hdr callee-priv)]
        (is (= 0 (count (:pending-rendezvous (:state res))))))

      ;; 5. Mistyped wire fields fail closed with zero exceptions
      (let [mistyped-hdr (assoc hdr-payload :epoch "10" :burn true)
            mistyped-ack (assoc ack-payload :epoch true)
            mistyped-rev (assoc reveal-payload :epoch "bad-epoch")
            res-h (rx-v2 init-callee mistyped-hdr callee-priv)
            res-a (rx-v2 st-caller mistyped-ack caller-priv)
            res-r (rx-v2 st-callee-2 mistyped-rev callee-priv)]
        (is (= init-callee (:state res-h)))
        (is (= st-caller (:state res-a)))
        (is (= st-callee-2 (:state res-r)))))))

(defspec ^{:doc "Property: Two-phase callee-pays rendezvous -> sealed-channel key-exchange handoff"}
  prop-two-phase-rendezvous-to-sealed-handoff 50
  (prop/for-all [epoch (gen/choose 1 50)
                 burn (gen/choose 200 800)
                 topic (gen/elements ["greeting" "file-transfer" "query" "attest"])
                 text gen-text-message]
                (let [caller-id (test-identity)
                      _caller-pub (:pubkey-hex caller-id)
                      caller-priv (:privkey-bytes caller-id)
                      callee-id (test-identity)
                      callee-pub (:pubkey-hex callee-id)
                      callee-priv (:privkey-bytes callee-id)
                      init-caller (hub-pers/init-light-state (:identity caller-id) {:epoch epoch})
                      init-callee (hub-pers/init-light-state (:identity callee-id) {:epoch epoch})

          ;; 1. Caller creates offer
                      offer-res (hub-dispatch/handle-command init-caller
                                                             {"cmd" "rendezvous-offer"
                                                              "callee" callee-pub
                                                              "burn" burn
                                                              "topic" topic
                                                              "text" text}
                                                             caller-priv)
                      st-caller-1 (:state offer-res)
                      offer-hash (hub-common/fx-reply offer-res "offer_hash")
                      sid (hub-common/fx-reply offer-res "session_id")
                      hdr-payload (hub-pers/thaw-payload (get-in (first (hub-common/fx-envelopes offer-res)) [:event :message :payload]))

          ;; 2. Callee receives header
                      callee-recv-hdr (rx-v2 init-callee hdr-payload callee-priv)
                      st-callee-1 (:state callee-recv-hdr)

          ;; 3. Callee accepts
                      accept-res (hub-dispatch/handle-command st-callee-1 {"cmd" "rendezvous-accept" "offer_hash" offer-hash} callee-priv)
                      st-callee-2 (:state accept-res)
                      ack-payload (hub-pers/thaw-payload (get-in (first (hub-common/fx-envelopes accept-res)) [:event :message :payload]))

          ;; 4. Caller receives ack
                      caller-recv-ack (rx-v2 st-caller-1 ack-payload caller-priv)
                      st-caller-2 (:state caller-recv-ack)
                      reveal-payload (hub-pers/thaw-payload (get-in (first (hub-common/fx-envelopes caller-recv-ack)) [:event :message :payload]))
                      msg-payload (hub-pers/thaw-payload (get-in (second (hub-common/fx-envelopes caller-recv-ack)) [:event :message :payload]))

          ;; 5. Callee receives reveal
                      callee-recv-reveal (rx-v2 st-callee-2 reveal-payload callee-priv)
                      st-callee-3 (:state callee-recv-reveal)

          ;; 6. Callee receives sealed message
                      callee-recv-msg (rx-v2 st-callee-3 msg-payload callee-priv)
                      st-callee-4 (:state callee-recv-msg)

                      caller-sess (get-in st-caller-2 [:sessions sid])
                      callee-sess (get-in st-callee-4 [:sessions sid])
                      inbox (get-in st-callee-4 [:inbox])]

                  (and (= "open" (:state caller-sess))
                       (= "open" (:state callee-sess))
                       (= 1 (count (:vouchers st-caller-2)))
           ;; Key symmetry: caller TX == callee RX, caller RX == callee TX
                       (java.util.Arrays/equals ^bytes (:tx-key caller-sess) ^bytes (:rx-key callee-sess))
                       (java.util.Arrays/equals ^bytes (:rx-key caller-sess) ^bytes (:tx-key callee-sess))
           ;; Message delivery: initial text successfully decrypted in Callee's inbox
                       (= 1 (count inbox))
                       (= text (:text (first inbox)))))))

(deftest test-flag-c-compute-offer-hash-exact-format
  (testing "Flag C: compute-offer-hash reproduces exact 2d21308 base format (session-id-caller-callee-eph-epoch-price-homenode) with optional |<dac-id>"
    (let [no-dac {:session-id "s1"
                  :caller "c1"
                  :callee "c2"
                  :caller-ephemeral-pub "eph1"
                  :epoch 5
                  :price 10
                  :home-node "node1"}
          with-dac (assoc no-dac :dac {:dac-id "d1"})
          expected-no-dac (basalt/bytes->hex (crypto/sha256 (.getBytes "s1-c1-c2-eph1-5-10-node1" "UTF-8")))
          expected-with-dac (basalt/bytes->hex (crypto/sha256 (.getBytes "s1-c1-c2-eph1-5-10-node1|d1" "UTF-8")))]
      (is (= expected-no-dac (hub-session/compute-offer-hash no-dac)))
      (is (= expected-with-dac (hub-session/compute-offer-hash with-dac))))))

(deftest test-flag-d-string-typed-numerics-and-rejection
  (testing "Flag D: string-typed numbers succeed, and unparseable/negative strings fail closed without ClassCastException"
    (let [agent-id (test-identity)
          _agent-pub (:pubkey-hex agent-id)
          agent-priv (:privkey-bytes agent-id)
          peer-id (test-identity)
          peer-pub (:pubkey-hex peer-id)
          st (hub-pers/init-light-state (:identity agent-id) {:epoch 10})]

      ;; 1. rendezvous-policy with string integers succeeds
      (let [res (hub-dispatch/handle-command st {"cmd" "rendezvous-policy"
                                                 "min_burn" "100"
                                                 "price" "20"}
                                             agent-priv)]
        (is (= true (hub-common/fx-reply res "ok")))
        (is (= 100 (get-in (hub-common/fx-reply res) ["rendezvous_policy" "min_burn"])))
        (is (= 20 (get-in (hub-common/fx-reply res) ["rendezvous_policy" "price"]))))

      ;; 2. rendezvous-policy with invalid non-numeric strings returns error cleanly
      (let [res-bad-burn (hub-dispatch/handle-command st {"cmd" "rendezvous-policy" "min_burn" "not-a-number"} agent-priv)
            res-bad-price (hub-dispatch/handle-command st {"cmd" "rendezvous-policy" "price" "invalid"} agent-priv)
            res-neg-burn (hub-dispatch/handle-command st {"cmd" "rendezvous-policy" "min_burn" -5} agent-priv)]
        (is (= false (hub-common/fx-reply res-bad-burn "ok")))
        (is (= "invalid-policy-numeric" (hub-common/fx-reply res-bad-burn "error")))
        (is (= false (hub-common/fx-reply res-bad-price "ok")))
        (is (= "invalid-policy-numeric" (hub-common/fx-reply res-bad-price "error")))
        (is (= false (hub-common/fx-reply res-neg-burn "ok")))
        (is (= "invalid-policy-numeric" (hub-common/fx-reply res-neg-burn "error"))))

      ;; 3. rendezvous-offer with string burn succeeds
      (let [res-ok (hub-dispatch/handle-command st {"cmd" "rendezvous-offer"
                                                    "callee" peer-pub
                                                    "burn" "500"}
                                                agent-priv)]
        (is (= true (hub-common/fx-reply res-ok "ok")))
        (is (= 500 (hub-common/fx-reply res-ok "burn"))))

      ;; 4. rendezvous-offer with invalid non-numeric burn returns error cleanly
      (let [res-bad (hub-dispatch/handle-command st {"cmd" "rendezvous-offer"
                                                     "callee" peer-pub
                                                     "burn" "bad-burn"}
                                                 agent-priv)
            res-neg (hub-dispatch/handle-command st {"cmd" "rendezvous-offer"
                                                     "callee" peer-pub
                                                     "burn" -10}
                                                 agent-priv)]
        (is (= false (hub-common/fx-reply res-bad "ok")))
        (is (= "invalid-burn" (hub-common/fx-reply res-bad "error")))
        (is (= false (hub-common/fx-reply res-neg "ok")))
        (is (= "invalid-burn" (hub-common/fx-reply res-neg "error"))))

      ;; 5. offer with string price and burn succeeds
      (let [res-offer-ok (hub-dispatch/handle-command st {"cmd" "offer"
                                                          "callee" peer-pub
                                                          "price" "10"
                                                          "burn" "500"}
                                                      agent-priv)]
        (is (= true (hub-common/fx-reply res-offer-ok "ok")))
        (is (= 10 (hub-common/fx-reply res-offer-ok "price")))
        (is (= 500 (hub-common/fx-reply res-offer-ok "burn"))))

      ;; 6. offer with invalid non-numeric price or burn returns error cleanly
      (let [res-offer-bad (hub-dispatch/handle-command st {"cmd" "offer"
                                                           "callee" peer-pub
                                                           "price" "bad-price"}
                                                       agent-priv)
            res-offer-neg (hub-dispatch/handle-command st {"cmd" "offer"
                                                           "callee" peer-pub
                                                           "price" -50}
                                                       agent-priv)]
        (is (= false (hub-common/fx-reply res-offer-bad "ok")))
        (is (= "invalid-numeric-parameter" (hub-common/fx-reply res-offer-bad "error")))
        (is (= false (hub-common/fx-reply res-offer-neg "ok")))
        (is (= "invalid-numeric-parameter" (hub-common/fx-reply res-offer-neg "error")))))))

(deftest test-light-node-escrow-commands-and-dac-enforcement
  (testing "Light-node escrow commands: lock-intent, release-intent, refund-intent, escrows, and DAC enforcement"
    (let [agent-id (test-identity)
          agent-pub (:pubkey-hex agent-id)
          agent-priv (:privkey-bytes agent-id)
          peer-id (test-identity)
          peer-pub (:pubkey-hex peer-id)
          d-hash "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          s0 (-> (hub-pers/init-light-state (:identity agent-id) {:epoch 10})
                 (assoc :petnames {"bob" peer-pub})
                 (assoc :account {:balance 5000 :spendable 5000 :seq 0}))]

      ;; 1. lock-intent by petname succeeds and creates local escrow
      (let [res1 (hub-dispatch/handle-command s0 {"cmd" "lock-intent"
                                                  "receiver" "bob"
                                                  "amount" "1000"
                                                  "deliverable_hash" d-hash
                                                  "expires_epoch" "20"}
                                              agent-priv
                                              (env2-h/v2-cmd-opts agent-priv))
            eid (hub-common/fx-reply res1 "escrow_id")
            s1 (:state res1)]
        (is (= true (hub-common/fx-reply res1 "ok")))
        (is (string? eid))
        (is (= "locked" (hub-common/fx-reply res1 "status")))
        (is (= "bob" (hub-common/fx-reply res1 "receiver_petname")))
        (is (= 4000 (get-in s1 [:account :spendable])))
        (is (= 1 (count (hub-common/fx-envelopes res1))))
        (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed (first (hub-common/fx-envelopes res1))))]
          (is (= :lock-intent (:type unwrapped)))
          (is (= agent-pub (:payer unwrapped)))
          (is (= peer-pub (:receiver unwrapped))))

        ;; 2. escrows lists the active escrow enriched with petname
        (let [res-list (hub-dispatch/handle-command s1 {"cmd" "escrows"} agent-priv)
              escrow-list (hub-common/fx-reply res-list "escrows")]
          (is (= true (hub-common/fx-reply res-list "ok")))
          (is (= 1 (count escrow-list)))
          (is (= "bob" (:receiver_petname (first escrow-list)))))

        ;; 3. release-intent auto-signs when local node is payer
        (let [res-rel (hub-dispatch/handle-command s1 {"cmd" "release-intent" "escrow_id" eid} agent-priv
                                                   (env2-h/v2-cmd-opts agent-priv))]
          (is (= true (hub-common/fx-reply res-rel "ok")))
          (is (= "release-submitted" (hub-common/fx-reply res-rel "status")))
          (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed (first (hub-common/fx-envelopes res-rel))))]
            (is (= :release-intent (:type unwrapped)))
            (is (string? (:payer-signature unwrapped)))
            (is (escrow/verify-escrow-release-sig agent-pub eid d-hash (:payer-signature unwrapped)))))

        ;; 4. release-intent with preimage
        (let [secret "my-deliverable-secret"
              secret-hash (basalt/bytes->hex (crypto/sha256 (.getBytes secret "UTF-8")))
              res-pre-lock (hub-dispatch/handle-command s0 {"cmd" "lock-intent"
                                                            "receiver" peer-pub
                                                            "amount" 500
                                                            "deliverable_hash" secret-hash
                                                            "expires_epoch" 25}
                                                        agent-priv
                                                        (env2-h/v2-cmd-opts agent-priv))
              eid-pre (hub-common/fx-reply res-pre-lock "escrow_id")
              res-pre-rel (hub-dispatch/handle-command (:state res-pre-lock)
                                                       {"cmd" "release-intent"
                                                        "escrow_id" eid-pre
                                                        "preimage" secret}
                                                       agent-priv
                                                       (env2-h/v2-cmd-opts agent-priv))]
          (is (= true (hub-common/fx-reply res-pre-rel "ok")))
          (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed (first (hub-common/fx-envelopes res-pre-rel))))]
            (is (= secret (:preimage unwrapped)))))

        ;; 5. refund-intent emits refund envelope (after expires_epoch 20)
        (let [res-ref (hub-dispatch/handle-command (assoc s1 :epoch 21) {"cmd" "refund-intent" "escrow_id" eid} agent-priv
                                                   (env2-h/v2-cmd-opts agent-priv))]
          (is (= true (hub-common/fx-reply res-ref "ok")))
          (is (= "refund-submitted" (hub-common/fx-reply res-ref "status")))
          (let [unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed (first (hub-common/fx-envelopes res-ref))))]
            (is (= :refund-intent (:type unwrapped)))
            (is (= eid (:escrow-id unwrapped))))))

      ;; 6. DAC spend authorization enforcement on lock-intent
      (let [anchor-id (test-identity)
            anchor-pub (:pubkey-hex anchor-id)
            anchor-priv (:privkey-bytes anchor-id)
            dac (hub-econ/create-dac anchor-priv {:anchor-pubkey anchor-pub
                                                  :agent-pubkey agent-pub
                                                  :issued-epoch 5
                                                  :expires-epoch 50
                                                  :max-spend-per-epoch 500
                                                  :scopes ["lock-intent"]})
            s-dac (assoc s0 :dac dac)
            ;; First lock with amount 400 succeeds (spent = 400 <= 500)
            res-dac-ok (hub-dispatch/handle-command s-dac {"cmd" "lock-intent"
                                                           "receiver" peer-pub
                                                           "amount" "400"
                                                           "deliverable_hash" d-hash
                                                           "expires_epoch" "20"}
                                                    agent-priv)
            ;; Second lock with amount 200 exceeds max-spend (400 + 200 = 600 > 500)
            res-dac-exceeded (hub-dispatch/handle-command (:state res-dac-ok)
                                                          {"cmd" "lock-intent"
                                                           "receiver" peer-pub
                                                           "amount" "200"
                                                           "deliverable_hash" d-hash
                                                           "expires_epoch" "20"}
                                                          agent-priv)]
        (is (= true (hub-common/fx-reply res-dac-ok "ok")))
        (is (= false (hub-common/fx-reply res-dac-exceeded "ok")))
        (is (= "dac-max-spend-exceeded" (hub-common/fx-reply res-dac-exceeded "error"))))

      ;; 7. Validation: invalid amount, expires-epoch <= current-epoch, invalid deliverable-hash fail closed
      (let [res-bad-amt (hub-dispatch/handle-command s0 {"cmd" "lock-intent" "receiver" peer-pub "amount" "not-a-number" "deliverable_hash" d-hash "expires_epoch" 20} agent-priv)
            res-neg-amt (hub-dispatch/handle-command s0 {"cmd" "lock-intent" "receiver" peer-pub "amount" -10 "deliverable_hash" d-hash "expires_epoch" 20} agent-priv)
            res-bad-ep (hub-dispatch/handle-command s0 {"cmd" "lock-intent" "receiver" peer-pub "amount" 100 "deliverable_hash" d-hash "expires_epoch" 5} agent-priv)
            res-bad-dh (hub-dispatch/handle-command s0 {"cmd" "lock-intent" "receiver" peer-pub "amount" 100 "deliverable_hash" "bad-hash" "expires_epoch" 20} agent-priv)]
        (is (= "invalid-amount" (hub-common/fx-reply res-bad-amt "error")))
        (is (= "invalid-amount" (hub-common/fx-reply res-neg-amt "error")))
        (is (= "invalid-expires-epoch" (hub-common/fx-reply res-bad-ep "error")))
        (is (= "invalid-deliverable-hash" (hub-common/fx-reply res-bad-dh "error")))))))

(defspec ^{:doc "Property: sync-account updates on-chain finalized_epoch for economic/escrow commands without breaking peer-to-peer wire epoch skew tolerance"}
  prop-sync-account-preserves-wire-epoch-and-session-delivery 25
  (prop/for-all [fin-epoch (gen/choose 10 500)
                 msg-a->b (gen/not-empty gen/string-alphanumeric)
                 msg-b->a (gen/not-empty gen/string-alphanumeric)]
                (let [alice (test-identity)
                      bob (test-identity)
                      priv-a (:privkey-bytes alice)
                      pub-b (:pubkey-hex bob)
                      priv-b (:privkey-bytes bob)
                      d-hash "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                      ;; Both Alice and Bob initialize at wire epoch 0 and open a sealed session
                      st-a0 (hub-pers/init-light-state (:identity alice) {})
                      st-b0 (hub-pers/init-light-state (:identity bob) {:autonomous? true})
                      offer-res (hub-dispatch/handle-command st-a0 {"cmd" "offer" "callee" pub-b "price" 10 "burn" 500} priv-a)
                      sid (hub-common/fx-reply offer-res "session_id")
                      offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
                      b-after-offer (rx-v2 st-b0 offer-env priv-b)
                      accept-env (first (filter gossip-env? (hub-common/fx-envelopes b-after-offer)))
                      a-after-accept (rx-v2 (:state offer-res) accept-env priv-a)
                      ;; Now Alice runs sync-account with on-chain finalized_epoch = fin-epoch (>= 10), while Bob stays unsynced at epoch 0
                      sync-res (hub-dispatch/handle-command (:state a-after-accept)
                                                            {"cmd" "sync-account"
                                                             "balance" 100000
                                                             "spendable" 100000
                                                             "seq" 0
                                                             "deps" []
                                                             "finalized_epoch" fin-epoch}
                                                            priv-a)
                      st-a-synced (:state sync-res)
                      ;; 1. Alice sends a sealed message to Bob; Bob (still at wire epoch 0) must accept it
                      send-ab (hub-dispatch/handle-command st-a-synced {"cmd" "send" "session_id" sid "text" msg-a->b} priv-a)
                      ab-env (first (hub-common/fx-envelopes send-ab))
                      b-after-rx (rx-v2 (:state b-after-offer) ab-env priv-b)
                      ack-env (first (hub-common/fx-envelopes b-after-rx))
                      ;; 2. Alice must accept Bob's session-ack and purge her outbox
                      a-after-ack (rx-v2 (:state send-ab) ack-env priv-a)
                      ;; 3. Bob (at wire epoch 0) sends a sealed message to Alice; Alice must accept it
                      send-ba (hub-dispatch/handle-command (:state b-after-rx) {"cmd" "send" "session_id" sid "text" msg-b->a} priv-b)
                      ba-env (first (hub-common/fx-envelopes send-ba))
                      a-after-rx (rx-v2 (:state a-after-ack) ba-env priv-a)
                      ;; 4. Alice's lock-intent must enforce expires_epoch > fin-epoch using synced finalized_epoch
                      bad-lock (hub-dispatch/handle-command (:state a-after-rx)
                                                            {"cmd" "lock-intent"
                                                             "receiver" pub-b
                                                             "amount" 1000
                                                             "deliverable_hash" d-hash
                                                             "expires_epoch" (dec fin-epoch)}
                                                            priv-a)
                      good-lock (hub-dispatch/handle-command (:state a-after-rx)
                                                             {"cmd" "lock-intent"
                                                              "receiver" pub-b
                                                              "amount" 1000
                                                              "deliverable_hash" d-hash
                                                              "expires_epoch" (+ fin-epoch 20)}
                                                             priv-a)]
                  (and (= 1 (count (:inbox (:state b-after-rx))))
                       (= msg-a->b (:text (first (:inbox (:state b-after-rx)))))
                       (empty? (get-in (:state a-after-ack) [:sessions sid :outbox]))
                       (= 1 (count (:inbox (:state a-after-rx))))
                       (= msg-b->a (:text (first (:inbox (:state a-after-rx)))))
                       (false? (hub-common/fx-reply bad-lock "ok"))
                       (= "invalid-expires-epoch" (hub-common/fx-reply bad-lock "error"))
                       (true? (hub-common/fx-reply good-lock "ok"))))))

(deftest test-unacked-replay-envelope-reuse-and-session-epoch-authority
  (testing "build-unacked-replay-envelopes reuses original gossip envelope preserving message-id and delivers across epoch skew"
    (let [alice (test-identity)
          bob (test-identity)
          priv-a (:privkey-bytes alice)
          pub-b (:pubkey-hex bob)
          priv-b (:privkey-bytes bob)
          ;; Alice and Bob open a session at wire epoch 0
          st-a0 (hub-pers/init-light-state (:identity alice) {})
          st-b0 (hub-pers/init-light-state (:identity bob) {:autonomous? true})
          offer-res (hub-dispatch/handle-command st-a0 {"cmd" "offer" "callee" pub-b "price" 10 "burn" 500} priv-a)
          sid (hub-common/fx-reply offer-res "session_id")
          offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          b-after-offer (rx-v2 st-b0 offer-env priv-b)
          accept-env (first (filter gossip-env? (hub-common/fx-envelopes b-after-offer)))
          a-after-accept (rx-v2 (:state offer-res) accept-env priv-a)
          st-a-open (:state a-after-accept)
          st-b-open (:state b-after-offer)
          ;; Alice sends a message at epoch 0
          send-res (hub-dispatch/handle-command st-a-open {"cmd" "send" "session_id" sid "text" "hello from epoch 0"} priv-a)
          orig-env (first (hub-common/fx-envelopes send-res))
          orig-msg-id (get-in orig-env [:event :message :message-id])
          orig-payload (get-in orig-env [:event :message :payload])
          st-a-sent (:state send-res)
          ;; Now Alice's local state epoch advances to 971 (e.g. from validator sync or time)
          st-a-advanced (assoc st-a-sent :epoch 971)
          replayed-envs (hub-session/build-unacked-replay-envelopes st-a-advanced priv-a)
          replayed-env (first replayed-envs)]
      ;; (a) Exact message-id and payload bytes preserved (no epoch bump, no new message-id)
      (is (some? orig-msg-id))
      (is (= 1 (count replayed-envs)))
      (is (= orig-msg-id (get-in replayed-env [:event :message :message-id])))
      (is (= (seq orig-payload) (seq (get-in replayed-env [:event :message :payload]))))
      (is (= orig-env replayed-env))

      ;; (b) Bob is at local epoch 0 with session opened at epoch 0.
      ;; When Alice replays the unacked message from epoch 971 state, Bob must accept it!
      (let [b-rx-replayed (rx-v2 st-b-open replayed-env priv-b)]
        (is (= 1 (count (:inbox (:state b-rx-replayed)))))
        (is (= "hello from epoch 0" (:text (first (:inbox (:state b-rx-replayed)))))))

      ;; Also when Alice (now at epoch 971) sends a brand-new message on the epoch-0 session:
      (let [send-new (hub-dispatch/handle-command st-a-advanced {"cmd" "send" "session_id" sid "text" "message while alice is at 971"} priv-a)
            new-env (first (hub-common/fx-envelopes send-new))
            ;; Bob at epoch 0 accepts it because session-epoch is authoritative (epoch 0)
            b-rx-new (rx-v2 st-b-open new-env priv-b)]
        (is (= 1 (count (:inbox (:state b-rx-new)))))
        (is (= "message while alice is at 971" (:text (first (:inbox (:state b-rx-new))))))))))

;; -----------------------------------------------------------------------------
;; Milestone 5 (Pillar B): Generative Quorum & Wire Skew Bypass Tests
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property: inband chain-state snapshot quorum, wire bypass, and fail-closed invariants across validator state disagreement, untrusted nodes, and tampered signatures"}
  prop-inband-chain-state-snapshot-quorum-and-fail-closed 50
  (prop/for-all [bal (gen/choose 1000 50000)
                 spd-offset (gen/choose 0 500)
                 seq-num (gen/choose 1 100)
                 fin-ep (gen/choose 10 500)
                 num-escrows (gen/choose 0 3)]
                (let [user-kp (crypto/generate-keypair)
                      user-pub (basalt/bytes->hex (:public user-kp))
                      user-priv (:private user-kp)
                      spd (max 0 (- bal spd-offset))
                      val-kps [(crypto/generate-keypair) (crypto/generate-keypair) (crypto/generate-keypair)]
                      val-pubs (mapv #(basalt/bytes->hex (:public %)) val-kps)
                      trusted (set val-pubs)
                      bootstrap {:nodes {"v1" {:pubkey (nth val-pubs 0) :ip "127.0.0.1" :port 5001 :fingerprint "FP1"}
                                         "v2" {:pubkey (nth val-pubs 1) :ip "127.0.0.1" :port 5002 :fingerprint "FP2"}
                                         "v3" {:pubkey (nth val-pubs 2) :ip "127.0.0.1" :port 5003 :fingerprint "FP3"}}}
                      init-st (assoc (hub-pers/init-light-state {:identity {:pubkey-hex user-pub}} {:bootstrap bootstrap})
                                     :epoch 1)
                      statuses [:locked :released :refunded]
                      escrows (vec (for [i (range num-escrows)]
                                     (let [st-val (nth statuses (mod i 3))]
                                       (cond-> {:escrow-id (str "esc-" i)
                                                :payer user-pub
                                                :receiver (sample-pubkey-hex)
                                                :amount (+ 100 (* i 50))
                                                :deliverable-hash (basalt/bytes->hex (crypto/sha256 (.getBytes (str "deliv-" i) "UTF-8")))
                                                :created-epoch (max 0 (- fin-ep 5))
                                                :expires-epoch (+ fin-ep 10)
                                                :status st-val}
                                         (= st-val :released) (assoc :settled-epoch fin-ep :net-amount (+ 95 (* i 50)))
                                         (= st-val :refunded) (assoc :settled-epoch fin-ep :refund-reason "timeout")))))
                      deps [(str "dep-" seq-num)]
                      base-snap {:pubkey user-pub
                                 :finalized-epoch fin-ep
                                 :balance bal
                                 :spendable spd
                                 :seq seq-num
                                 :deps deps
                                 :escrows escrows
                                 :nonce "test-nonce"}
                      signed-snaps (mapv (fn [i]
                                           (hub-sync/sign-chain-state-snapshot
                                            (assoc base-snap :validator-pubkey (nth val-pubs i))
                                            (:private (nth val-kps i))))
                                         (range 3))
                      opts {:expected-pubkey user-pub
                            :trusted-validators trusted
                            :min-finalized-epoch 5}
          ;; 1. Valid 3/3 quorum succeeds and updates state correctly
                      q-res (hub-sync/verify-chain-state-quorum signed-snaps opts)
                      applied (when (:ok? q-res) (hub-sync/apply-verified-chain-state-snapshot init-st (:snapshot q-res)))]
                  (and (:ok? q-res)
                       (= 3 (:quorum-count q-res))
                       (= bal (get-in applied [:account :balance]))
                       (= spd (get-in applied [:account :spendable]))
                       (= seq-num (get-in applied [:account :seq]))
                       (= (max 1 fin-ep) (:epoch applied))
                       (= (count escrows) (count (:escrows applied)))

           ;; 2. Valid 2/3 agreement succeeds
                       (let [q2-res (hub-sync/verify-chain-state-quorum [(nth signed-snaps 0) (nth signed-snaps 1)] opts)]
                         (and (:ok? q2-res) (= 2 (:quorum-count q2-res))))

             ;; 3. Tampered balance or signature fails closed ("invalid-snapshot-signature")
                       (let [tampered (assoc (nth signed-snaps 0) :balance (inc bal))
                             t-res (hub-sync/verify-chain-state-quorum [tampered (nth signed-snaps 1) (nth signed-snaps 2)] opts)]
                         (and (false? (:ok? t-res))
                              (= "invalid-snapshot-signature" (:error t-res))))

             ;; 4. Untrusted validator fails closed ("untrusted-validator")
                       (let [rogue-kp (crypto/generate-keypair)
                             rogue-pub (basalt/bytes->hex (:public rogue-kp))
                             rogue-snap (hub-sync/sign-chain-state-snapshot
                                         (assoc base-snap :validator-pubkey rogue-pub)
                                         (:private rogue-kp))
                             u-res (hub-sync/verify-chain-state-quorum [rogue-snap (nth signed-snaps 1) (nth signed-snaps 2)] opts)]
                         (and (false? (:ok? u-res))
                              (= "untrusted-validator" (:error u-res))))

             ;; 5. Stale finalized epoch fails closed ("stale-finalized-epoch")
                       (let [stale-opts (assoc opts :min-finalized-epoch (+ fin-ep 100))
                             stale-res (hub-sync/verify-chain-state-quorum signed-snaps stale-opts)]
                         (and (false? (:ok? stale-res))
                              (= "stale-finalized-epoch" (:error stale-res))))

             ;; 6. Disagreement among validators (no quorum at same epoch) fails closed ("validator-state-disagreement")
                       (let [disagree-snap-1 (hub-sync/sign-chain-state-snapshot
                                              (assoc base-snap :validator-pubkey (nth val-pubs 1) :balance (+ bal 1000))
                                              (:private (nth val-kps 1)))
                             disagree-snap-2 (hub-sync/sign-chain-state-snapshot
                                              (assoc base-snap :validator-pubkey (nth val-pubs 2) :balance (+ bal 2000))
                                              (:private (nth val-kps 2)))
                             d-res (hub-sync/verify-chain-state-quorum [(nth signed-snaps 0) disagree-snap-1 disagree-snap-2] opts)]
                         (and (false? (:ok? d-res))
                              (= "validator-state-disagreement" (:error d-res))))

             ;; 7. Excessive epoch skew (> 15) fails closed ("validator-epoch-skew-exceeded")
                       (let [skewed-snap (hub-sync/sign-chain-state-snapshot
                                          (assoc base-snap :validator-pubkey (nth val-pubs 2) :finalized-epoch (+ fin-ep 20))
                                          (:private (nth val-kps 2)))
                             sk-res (hub-sync/verify-chain-state-quorum [(nth signed-snaps 0) (nth signed-snaps 1) skewed-snap] opts)]
                         (and (false? (:ok? sk-res))
                              (= "validator-epoch-skew-exceeded" (:error sk-res))))

             ;; 8. Inbound :chain-state-snapshot via handle-wire-payload buffers and applies on 2/3 BFT quorum
                       (let [advance-snap-0 (hub-sync/sign-chain-state-snapshot
                                             (assoc base-snap :validator-pubkey (nth val-pubs 0) :finalized-epoch 6600)
                                             (:private (nth val-kps 0)))
                             advance-snap-1 (hub-sync/sign-chain-state-snapshot
                                             (assoc base-snap :validator-pubkey (nth val-pubs 1) :finalized-epoch 6600)
                                             (:private (nth val-kps 1)))
                             wire-res1 (rx-v2 init-st advance-snap-0 user-priv)
                             st1 (:state wire-res1)
                             wire-res2 (rx-v2 st1 advance-snap-1 user-priv)
                             st2 (:state wire-res2)
                             stdout (first (hub-common/fx-stdout-events wire-res2))]
                         (and (= 1 (count (:chain-state-snapshots st1)))
                              (= 1 (:epoch st1))
                              (nil? (get-in st1 [:account :finalized-epoch]))
                              (empty? (hub-common/fx-stdout-events wire-res1))
                              (= 6600 (get-in st2 [:account :finalized-epoch]))
                              (= 6600 (:epoch st2))
                              (some? stdout)
                              (= "chain-state-synced" (get stdout "event"))
                              (= 6600 (get stdout "finalized_epoch"))))))))

(deftest test-chain-state-snapshot-wire-bft-quorum-and-invariants
  (let [user-kp (crypto/generate-keypair)
        user-pub (basalt/bytes->hex (:public user-kp))
        user-priv (:private user-kp)
        val-kps [(crypto/generate-keypair) (crypto/generate-keypair) (crypto/generate-keypair)]
        val-pubs (mapv #(basalt/bytes->hex (:public %)) val-kps)
        bootstrap {:nodes {"v1" {:pubkey (nth val-pubs 0) :ip "127.0.0.1" :port 5001}
                           "v2" {:pubkey (nth val-pubs 1) :ip "127.0.0.1" :port 5002}
                           "v3" {:pubkey (nth val-pubs 2) :ip "127.0.0.1" :port 5003}}}
        init-st (assoc (hub-pers/init-light-state {:identity {:pubkey-hex user-pub}} {:bootstrap bootstrap})
                       :epoch 1)
        base-snap {:pubkey user-pub
                   :finalized-epoch 100
                   :balance 50000
                   :spendable 45000
                   :seq 42
                   :deps []
                   :escrows [{:escrow-id "esc-1"
                              :payer user-pub
                              :receiver (nth val-pubs 0)
                              :amount 5000
                              :deliverable-hash "abc123"
                              :created-epoch 90
                              :expires-epoch 110
                              :status :locked}]
                   :nonce "test-nonce"}]

    ;; MEDIUM 1: verify-chain-state-snapshot fails closed when trusted-validators is nil or empty
    (let [signed-snap (hub-sync/sign-chain-state-snapshot
                       (assoc base-snap :validator-pubkey (nth val-pubs 0))
                       (:private (nth val-kps 0)))
          opts-nil {:expected-pubkey user-pub :trusted-validators nil :min-finalized-epoch 0}
          opts-empty {:expected-pubkey user-pub :trusted-validators #{} :min-finalized-epoch 0}]
      (is (= {:ok? false :error "untrusted-validator"} (hub-sync/verify-chain-state-snapshot signed-snap opts-nil)))
      (is (= {:ok? false :error "untrusted-validator"} (hub-sync/verify-chain-state-snapshot signed-snap opts-empty))))

    ;; HIGH 1: handle-wire-payload buffers snapshot until 2/3 BFT quorum reached
    (let [snap-0 (hub-sync/sign-chain-state-snapshot
                  (assoc base-snap :validator-pubkey (nth val-pubs 0))
                  (:private (nth val-kps 0)))
          snap-1 (hub-sync/sign-chain-state-snapshot
                  (assoc base-snap :validator-pubkey (nth val-pubs 1))
                  (:private (nth val-kps 1)))
          res-1 (rx-v2 init-st snap-0 user-priv)
          st-1 (:state res-1)]
      ;; First snapshot buffered, no state mutation
      (is (= 1 (count (:chain-state-snapshots st-1))))
      (is (= 1 (:epoch st-1)))
      (is (nil? (get-in st-1 [:account :finalized-epoch])))
      (is (empty? (hub-common/fx-stdout-events res-1)))

      ;; Second matching snapshot from different validator completes 2/3 quorum
      (let [res-2 (rx-v2 st-1 snap-1 user-priv)
            st-2 (:state res-2)
            sync-event (first (hub-common/fx-stdout-events res-2))]
        (is (= 100 (get-in st-2 [:account :finalized-epoch])))
        (is (= 100 (:epoch st-2)))
        (is (= 50000 (get-in st-2 [:account :balance])))
        (is (= 45000 (get-in st-2 [:account :spendable])))
        (is (= 42 (get-in st-2 [:account :seq])))
        (is (= "chain-state-synced" (get sync-event "event")))
        (is (= 100 (get sync-event "finalized_epoch")))
        (is (= 2 (get sync-event "quorum_count")))))

    ;; LOW 1: Monotonicity guard in apply-verified-chain-state-snapshot
    (let [current-st (assoc-in init-st [:account :finalized-epoch] 200)
          stale-snap {:pubkey user-pub :finalized-epoch 150 :balance 99999}
          applied (hub-sync/apply-verified-chain-state-snapshot current-st stale-snap)]
      (is (= current-st applied) "Must return unchanged state when incoming finalized-epoch < current finalized-epoch"))

    ;; LOW 2: Stale status-dependent fields cleared when merging escrows
    (let [existing-escrow {:escrow-id "esc-1"
                           :payer user-pub
                           :receiver (nth val-pubs 0)
                           :amount 5000
                           :deliverable-hash "abc123"
                           :created-epoch 90
                           :expires-epoch 110
                           :status :released
                           :settled-epoch 95
                           :net-amount 4975
                           :take-burned 25}
          state-with-escrow (-> init-st
                                (assoc-in [:account :finalized-epoch] 95)
                                (assoc :escrows {"esc-1" existing-escrow}))
          ;; Incoming snapshot updates escrow back to locked or to refunded
          locked-snap {:pubkey user-pub
                       :finalized-epoch 100
                       :balance 50000
                       :spendable 45000
                       :seq 42
                       :escrows [{:escrow-id "esc-1"
                                  :payer user-pub
                                  :receiver (nth val-pubs 0)
                                  :amount 5000
                                  :deliverable-hash "abc123"
                                  :created-epoch 90
                                  :expires-epoch 110
                                  :status :locked}]}
          applied-locked (hub-sync/apply-verified-chain-state-snapshot state-with-escrow locked-snap)
          merged-locked (get-in applied-locked [:escrows "esc-1"])]
      (is (= :locked (:status merged-locked)))
      (is (nil? (:settled-epoch merged-locked)))
      (is (nil? (:net-amount merged-locked)))
      (is (nil? (:take-burned merged-locked)))
      (is (nil? (:refund-reason merged-locked)))

      ;; Now verify refunded escrow clears net-amount and take-burned
      (let [refunded-snap (assoc locked-snap :escrows [{:escrow-id "esc-1"
                                                        :payer user-pub
                                                        :receiver (nth val-pubs 0)
                                                        :amount 5000
                                                        :deliverable-hash "abc123"
                                                        :created-epoch 90
                                                        :expires-epoch 110
                                                        :status :refunded
                                                        :settled-epoch 100
                                                        :refund-reason "timeout"}])
            applied-refunded (hub-sync/apply-verified-chain-state-snapshot state-with-escrow refunded-snap)
            merged-refunded (get-in applied-refunded [:escrows "esc-1"])]
        (is (= :refunded (:status merged-refunded)))
        (is (= 100 (:settled-epoch merged-refunded)))
        (is (= "timeout" (:refund-reason merged-refunded)))
        (is (nil? (:net-amount merged-refunded)))
        (is (nil? (:take-burned merged-refunded)))))

    ;; Axiom seq: 112: Pruning of expired non-terminal escrows absent from snapshot with escrows
    (let [esc-old-locked {:escrow-id "esc-old"
                          :status :locked
                          :created-epoch 80}
          esc-recent-locked {:escrow-id "esc-recent"
                             :status :locked
                             :created-epoch 96}
          esc-old-released {:escrow-id "esc-released"
                            :status :released
                            :created-epoch 80}
          st-with-escrows (-> init-st
                              (assoc-in [:account :finalized-epoch] 90)
                              (assoc :escrows {"esc-old" esc-old-locked
                                               "esc-recent" esc-recent-locked
                                               "esc-released" esc-old-released}))
          snap-at-100 {:pubkey user-pub
                       :finalized-epoch 100
                       :balance 50000
                       :spendable 45000
                       :seq 42
                       :escrows [{:escrow-id "esc-new"
                                  :status :locked
                                  :created-epoch 98}]}
          applied (hub-sync/apply-verified-chain-state-snapshot st-with-escrows snap-at-100)]
      ;; "esc-old" is (< 80 (- 100 5)), non-terminal, and absent -> pruned!
      (is (nil? (get-in applied [:escrows "esc-old"])))
      ;; "esc-recent" is (>= 96 (- 100 5)) -> preserved!
      (is (some? (get-in applied [:escrows "esc-recent"])))
      ;; "esc-released" is terminal -> preserved!
      (is (some? (get-in applied [:escrows "esc-released"])))
      ;; "esc-new" from snapshot -> added!
      (is (some? (get-in applied [:escrows "esc-new"]))))))

(deftest test-fresh-node-raw-epoch-side-channel-guard
  (testing "Axiom seq: 102 LOW 1: forged or pre-quorum :chain-state-snapshot never pins epoch on a fresh node"
    (let [user-kp (crypto/generate-keypair)
          user-pub (basalt/bytes->hex (:public user-kp))
          user-priv (:private user-kp)
          val-kps [(crypto/generate-keypair) (crypto/generate-keypair) (crypto/generate-keypair)]
          val-pubs (mapv #(basalt/bytes->hex (:public %)) val-kps)
          bootstrap {:nodes {"v1" {:pubkey (nth val-pubs 0) :ip "127.0.0.1" :port 5001}
                             "v2" {:pubkey (nth val-pubs 1) :ip "127.0.0.1" :port 5002}
                             "v3" {:pubkey (nth val-pubs 2) :ip "127.0.0.1" :port 5003}}}
          fresh-st (hub-pers/init-light-state {:identity {:pubkey-hex user-pub}} {:bootstrap bootstrap})
          base-snap {:pubkey user-pub
                     :finalized-epoch 6600
                     :balance 50000
                     :spendable 45000
                     :seq 42
                     :deps []
                     :escrows []
                     :nonce "test-nonce"}]
      ;; Fresh node starts uninitialized
      (is (= 0 (:epoch fresh-st)))
      (is (false? (:epoch-initialized? fresh-st)))

      ;; 1. Forged snapshot with epoch 99999
      (let [forged-snap (assoc base-snap
                               :type :chain-state-snapshot
                               :validator-pubkey (nth val-pubs 0)
                               :epoch 99999
                               :finalized-epoch 99999
                               :signature "deadbeef")
            res-forged (rx-v2 fresh-st forged-snap user-priv)
            st-forged (:state res-forged)]
        (is (= 0 (:epoch st-forged)))
        (is (false? (:epoch-initialized? st-forged))))

      ;; 2. Single 1-of-3 pre-quorum signed snapshot with epoch 6600
      (let [snap-0 (hub-sync/sign-chain-state-snapshot
                    (assoc base-snap :validator-pubkey (nth val-pubs 0))
                    (:private (nth val-kps 0)))
            res-1 (rx-v2 fresh-st snap-0 user-priv)
            st-1 (:state res-1)]
        (is (= 0 (:epoch st-1)))
        (is (false? (:epoch-initialized? st-1)))
        (is (= 1 (count (:chain-state-snapshots st-1))))

        ;; 3. Second matching snapshot reaches 2/3 BFT quorum -> now epoch advances
        (let [snap-1 (hub-sync/sign-chain-state-snapshot
                      (assoc base-snap :validator-pubkey (nth val-pubs 1))
                      (:private (nth val-kps 1)))
              res-2 (rx-v2 st-1 snap-1 user-priv)
              st-2 (:state res-2)]
          (is (= 6600 (:epoch st-2)))
          (is (true? (:epoch-initialized? st-2)))
          (is (= 6600 (get-in st-2 [:account :finalized-epoch]))))))))

;; -----------------------------------------------------------------------------
;; 27. Wire Protocol Versioning & Rolling-Upgrade Compatibility (Milestone 7 / FLAG B)
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property: Rolling-upgrade wire protocol compatibility across N-1 (unversioned), N (v1), and N+1 (v2) payloads with fail-closed rejection and counted diagnostics for unsupported versions"}
  prop-wire-version-rolling-upgrade-compatibility 50
  (prop/for-all [v-unsupported (gen/elements [-5 0 3 4 99 999])
                 supported-v (gen/elements [nil 1 2])
                 use-string-key? gen/boolean]
                (let [id (test-identity)
                      user-pub (:pubkey-hex id)
                      user-priv (:privkey-bytes id)
                      bootstrap {:network :devnet :nodes {}}
                      base-st (hub-pers/init-light-state id {:bootstrap bootstrap})
          ;; 1. Check check-wire-version-compatibility helper
                      unsupported-msg (if use-string-key?
                                        {"cmd" "offer" "protocol_version" v-unsupported}
                                        {:bitecho/type :channel-offer :protocol-version v-unsupported})
                      unsupported-chk (hub-pers/check-wire-version-compatibility unsupported-msg)
                      supported-msg (cond
                                      (nil? supported-v) {:bitecho/type :channel-offer}
                                      use-string-key? {"protocol_version" supported-v}
                                      :else {:protocol-version supported-v})
                      supported-chk (hub-pers/check-wire-version-compatibility supported-msg)

          ;; 2. handle-wire-payload fail-closed on unsupported version
                      bogus-wire (if use-string-key?
                                   {"protocol_version" v-unsupported "type" "channel-offer"}
                                   {:protocol-version v-unsupported :bitecho/type :channel-offer})
                      rej-res (rx-v2 base-st bogus-wire user-priv)
                      st-rej (:state rej-res)

          ;; 3. mesh envelope helpers
                      valid-env? (core-mesh/valid-agent-envelope-version? supported-msg)
                      invalid-env? (core-mesh/valid-agent-envelope-version? unsupported-msg)
                      sample-event {:type :refund-intent :escrow-id "escrow-1" :epoch 1 :seq 1}
                      wrapped (env2-h/wrap-v2 sample-event user-pub user-priv)
                      unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed wrapped))]
                  (and
       ;; Helper invariants
                   (false? (:ok? unsupported-chk))
                   (= "unsupported-wire-version" (:error unsupported-chk))
                   (= v-unsupported (:version unsupported-chk))
                   (true? (:ok? supported-chk))
                   (if (nil? supported-v)
                     (true? (:legacy-unversioned? supported-chk))
                     (false? (:legacy-unversioned? supported-chk)))

       ;; handle-wire-payload invariants (Rule 5: Zero Silent Failures, counted diagnostics)
                   (= false (hub-common/fx-reply rej-res "ok"))
                   (= "unsupported-wire-version" (hub-common/fx-reply rej-res "error"))
                   (= 1 (get-in st-rej [:wire-version-diagnostics :unsupported-dropped]))
                   (= v-unsupported (get-in st-rej [:wire-version-diagnostics :last-unsupported-version]))
                   (= "unsupported-wire-version" (get-in st-rej [:wire-version-diagnostics :last-error]))
                   (= 1 (count (hub-common/fx-stdout-events rej-res)))
                   (= "wire-version-rejected" (get (first (hub-common/fx-stdout-events rej-res)) "event"))

       ;; mesh envelope invariants
                   (true? valid-env?)
                   (false? invalid-env?)
                   (= 2 (:v wrapped))
                   (some? unwrapped)
                   (= 2 (:envelope-version unwrapped))
                   (= 1 (:protocol-version unwrapped))))))

(deftest test-sync-account-updates-top-level-epoch
  (testing "sync-account with finalized_epoch updates top-level :epoch and :epoch-initialized?"
    (let [node (test-identity)
          st0 (hub-pers/init-light-state (:identity node) {})
          res (hub-dispatch/handle-command st0
                                           {"cmd" "sync-account"
                                            "balance" 95000
                                            "spendable" 95000
                                            "seq" 1
                                            "deps" []
                                            "finalized_epoch" 1850}
                                           (:privkey-bytes node))
          st1 (:state res)]
      (is (true? (hub-common/fx-reply res "ok")))
      (is (= 1850 (get-in st1 [:account :finalized-epoch])))
      (is (= 1850 (:epoch st1)))
      (is (true? (:epoch-initialized? st1))))))

(deftest test-epoch-skew-diagnostic-event-f-bb-8
  (testing "Incoming offer with epoch skew > default-max-offer-epoch-skew (120) emits diagnostic event and counts in diagnostics; skew 50 is accepted (BUG-DM-EPOCH-SKEW)"
    (let [alice (test-identity)
          bob (test-identity)
          st-bob (hub-pers/init-light-state (:identity bob) {:epoch 200})
          ;; Alice creates offer at epoch 150 (|150 - 200| = 50 <= 120 -> accepted!)
          ok-offer-res (hub-dispatch/handle-command (hub-pers/init-light-state (:identity alice) {:epoch 150})
                                                    {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10 "burn" 500}
                                                    (:privkey-bytes alice))
          ok-recv (rx-v2 st-bob (first (filter gossip-env? (hub-common/fx-envelopes ok-offer-res))) (:privkey-bytes bob))
          ;; Alice creates stale offer at epoch 50 (|50 - 200| = 150 > 120 -> dropped!)
          offer-res (hub-dispatch/handle-command (hub-pers/init-light-state (:identity alice) {:epoch 50})
                                                 {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 10 "burn" 500}
                                                 (:privkey-bytes alice))
          offer-env (first (filter gossip-env? (hub-common/fx-envelopes offer-res)))
          bob-recv (rx-v2 st-bob offer-env (:privkey-bytes bob))]
      (is (= 1 (count (:pending-offers (:state ok-recv))))
          "BUG-DM-EPOCH-SKEW: 50-epoch skew DM offer must be accepted into :pending-offers")
      (is (zero? (get-in (:state ok-recv) [:diagnostics :epoch-skew-dropped] 0)))
      (is (= 1 (get-in (:state bob-recv) [:diagnostics :epoch-skew-dropped])))
      (let [diag (first (filter #(= "diagnostic" (get % "event")) (hub-common/fx-stdout-events bob-recv)))]
        (is (some? diag))
        (is (= "epoch-skew-dropped" (get diag "reason")))
        (is (= 50 (get diag "offer_epoch")))
        (is (= 200 (get diag "local_epoch")))
        (is (= (:pubkey-hex alice) (get diag "from")))))))

(deftest test-multi-session-resolution-and-export-send
  (testing "Multi-session resolution picks most recently active open session"
    (let [alice (test-identity)
          bob (test-identity)
          st-alice (hub-pers/init-light-state (:identity alice) {:epoch 10})
          st-bob (hub-pers/init-light-state (:identity bob) {:epoch 10})

          ;; Create first session sid-1
          off-1 (hub-dispatch/handle-command st-alice {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 0 "burn" 500} (:privkey-bytes alice))
          env-1 (first (filter gossip-env? (hub-common/fx-envelopes off-1)))
          sid-1 (hub-common/fx-reply off-1 "session_id")
          bob-1 (rx-v2 st-bob env-1 (:privkey-bytes bob))
          acc-1 (hub-dispatch/handle-command (:state bob-1) {"cmd" "accept" "session_id" sid-1} (:privkey-bytes bob))
          env-acc-1 (first (filter gossip-env? (hub-common/fx-envelopes acc-1)))
          alice-open-1 (rx-v2 (:state off-1) env-acc-1 (:privkey-bytes alice))

          ;; Create second session sid-2
          st-alice-2 (assoc-in (:state alice-open-1) [:sessions sid-1 :created-epoch] 10)
          off-2 (hub-dispatch/handle-command st-alice-2 {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 0 "burn" 500} (:privkey-bytes alice))
          env-2 (first (filter gossip-env? (hub-common/fx-envelopes off-2)))
          sid-2 (hub-common/fx-reply off-2 "session_id")
          bob-2 (rx-v2 (:state acc-1) env-2 (:privkey-bytes bob))
          acc-2 (hub-dispatch/handle-command (:state bob-2) {"cmd" "accept" "session_id" sid-2} (:privkey-bytes bob))
          env-acc-2 (first (filter gossip-env? (hub-common/fx-envelopes acc-2)))
          alice-open-2 (rx-v2 (:state off-2) env-acc-2 (:privkey-bytes alice))
          st-both (-> (:state alice-open-2)
                      (assoc-in [:sessions sid-1 :created-epoch] 10)
                      (assoc-in [:sessions sid-1 :last-active-epoch] 10)
                      (assoc-in [:sessions sid-2 :created-epoch] 20)
                      (assoc-in [:sessions sid-2 :last-active-epoch] 20))]

      (is (not= sid-1 sid-2))
      (is (= "open" (get-in st-both [:sessions sid-1 :state])))
      (is (= "open" (get-in st-both [:sessions sid-2 :state])))

      ;; Send targeting bob's pubkey without session-id picks sid-2 (more recent epoch)
      (let [send-res (hub-dispatch/handle-command st-both
                                                  {"cmd" "send" "to" (:pubkey-hex bob) "message" "hello sid-2"}
                                                  (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply send-res "ok")))
        (is (= sid-2 (hub-common/fx-reply send-res "session_id"))))

      ;; Send targeting sid-1 directly picks sid-1
      (let [send-res (hub-dispatch/handle-command st-both
                                                  {"cmd" "send" "session_id" sid-1 "message" "hello sid-1"}
                                                  (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply send-res "ok")))
        (is (= sid-1 (hub-common/fx-reply send-res "session_id")))))))

(deftest test-actionable-event-queue-and-wait
  (testing "Actionable events are enqueued with monotonic :event-id and popped via cmd: wait"
    (let [alice (test-identity)
          bob (test-identity)
          st-bob (hub-pers/init-light-state (:identity bob) {:epoch 10})
          off-res (hub-dispatch/handle-command (hub-pers/init-light-state (:identity alice) {:epoch 10})
                                               {"cmd" "offer" "callee" (:pubkey-hex bob) "price" 0 "burn" 500}
                                               (:privkey-bytes alice))
          bob-recv (rx-v2 st-bob (first (filter gossip-env? (hub-common/fx-envelopes off-res))) (:privkey-bytes bob))
          st1 (:state bob-recv)]
      ;; "offer-received" is actionable -> should be in :event-queue
      (is (pos? (count (:event-queue st1))))
      (let [ev (first (:event-queue st1))]
        (is (= "offer-received" (get ev "event")))
        (is (= 1 (or (get ev "event_id") (:event-id ev)))))

      ;; cmd: status surfaces unread_events
      (let [stat-res (hub-dispatch/handle-command st1 {"cmd" "status"} (:privkey-bytes bob))]
        (is (= (count (:event-queue st1)) (hub-common/fx-reply stat-res "unread_events"))))

      ;; cmd: wait pops all queued events
      (let [wait-res (hub-dispatch/handle-command st1 {"cmd" "wait"} (:privkey-bytes bob))]
        (is (true? (hub-common/fx-reply wait-res "ok")))
        (is (= 1 (count (hub-common/fx-reply wait-res "events"))))
        (is (empty? (:event-queue (:state wait-res))))
        ;; Second wait on empty queue returns park: true
        (let [wait-empty (hub-dispatch/handle-command (:state wait-res) {"cmd" "wait"} (:privkey-bytes bob))]
          (is (true? (hub-common/fx-reply wait-empty "ok")))
          (is (true? (hub-common/fx-reply wait-empty "park")))
          (is (empty? (hub-common/fx-reply wait-empty "events"))))))))

(deftest test-p2p-signal-deduplication-and-preservation
  (testing "Duplicate p2p-offer is deduplicated without dropping connected state"
    (let [alice (test-identity)
          bob (test-identity)
          sid "test-p2p-sess-42"
          init-sess {:session-id sid
                     :state "open"
                     :peer (:pubkey-hex bob)
                     :p2p {:phase :open
                           :connected? true
                           :remote-offer-seq 5
                           :transport "udp"}
                     :p2p-meta {:local-signal-seq 2
                                :remote-offer-seq 5
                                :preferred-transport "udp"}}
          st-alice (-> (hub-pers/init-light-state (:identity alice) {:epoch 10})
                       (assoc-in [:sessions sid] init-sess))
          canonical-str (hub-msg/canonical-p2p-signal-str :offer sid (:pubkey-hex bob) (:pubkey-hex alice) "udp" ["c1"] "u" "p" "fp" 10 5)
          sig (basalt/bytes->hex (crypto/sign (:privkey-bytes bob) (.getBytes canonical-str "UTF-8")))
          dup-msg {:bitecho/type :p2p-offer
                   :session-id sid
                   :sender (:pubkey-hex bob)
                   :recipient (:pubkey-hex alice)
                   :transport "udp"
                   :candidates ["c1"]
                   :ice-ufrag "u"
                   :ice-pwd "p"
                   :fingerprint "fp"
                   :epoch 10
                   :signal-seq 5
                   :signature sig}
          res (rx-v2 st-alice dup-msg (:privkey-bytes alice))]
      (is (= 1 (get-in (:state res) [:diagnostics :p2p-signal-deduped])))
      (is (true? (get-in (:state res) [:sessions sid :p2p :connected?])) "Leg remains connected!")
      (is (empty? (hub-common/fx-stdout-events res)) "No error event emitted on duplicate signal"))))

(deftest test-f2-session-prefix-and-raw-pubkey-resolution
  (testing "F-2: Unique session prefix matches open session"
    (let [alice (test-identity)
          bob (test-identity)
          sid1 "1234567890abcdef1234567890abcdef"
          sid2 "abcdef1234567890abcdef1234567890"
          sess1 {:session-id sid1 :state "open" :peer (:pubkey-hex bob) :contiguous-rx-seq 0 :outbound-seq 0}
          sess2 {:session-id sid2 :state "open" :peer (:pubkey-hex bob) :contiguous-rx-seq 0 :outbound-seq 0}
          st (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                 (assoc-in [:sessions sid1] sess1)
                 (assoc-in [:sessions sid2] sess2))]
      (is (= sid1 (hub-msg/resolve-session-id st {"session_id" "123456"} :open)))
      (is (= sid2 (hub-msg/resolve-session-id st {"session_id" "abcdef"} :open)))))

  (testing "F-2: Ambiguous session prefix fails closed across all commands"
    (let [alice (test-identity)
          bob (test-identity)
          sid1 "deadbeef111111111111111111111111"
          sid2 "deadbeef222222222222222222222222"
          sess1 {:session-id sid1 :state "open" :peer (:pubkey-hex bob) :contiguous-rx-seq 0 :outbound-seq 0
                 :tx-key (byte-array 32) :rx-key (byte-array 32) :suite sealed/suite-v1-chacha20poly1305}
          sess2 {:session-id sid2 :state "open" :peer (:pubkey-hex bob) :contiguous-rx-seq 0 :outbound-seq 0
                 :tx-key (byte-array 32) :rx-key (byte-array 32) :suite sealed/suite-v1-chacha20poly1305}
          st (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                 (assoc-in [:sessions sid1] sess1)
                 (assoc-in [:sessions sid2] sess2))
          prefix "deadbeef"
          cmds [{"cmd" "send" "to" prefix "text" "hello"}
                {"cmd" "ack" "session_id" prefix}
                {"cmd" "p2p-offer" "session_id" prefix}
                {"cmd" "export-send" "to" prefix "text" "hello"}
                {"cmd" "export-ack" "to" prefix}
                {"cmd" "export-offer" "to" prefix}]]
      ;; Direct resolve-session-id
      (let [res (hub-msg/resolve-session-id st {"session_id" prefix} :open)]
        (is (map? res))
        (is (false? (:ok? res)))
        (is (= "ambiguous-session-prefix" (:error res)))
        (is (= [sid1 sid2] (sort (:matches res)))))
      ;; Across all 6 commands
      (doseq [cmd-map cmds]
        (let [res (hub-dispatch/handle-command st cmd-map (:privkey-bytes alice))]
          (is (false? (hub-common/fx-reply res "ok")) (str "Command failed closed: " (get cmd-map "cmd")))
          (is (= "ambiguous-session-prefix" (hub-common/fx-reply res "error")) (str "Error matches for " (get cmd-map "cmd")))
          (is (= [sid1 sid2] (sort (hub-common/fx-reply res "matches"))) (str "Matches surfaced for " (get cmd-map "cmd")))))))

  (testing "F-2: 64-hex raw pubkey resolution across commands"
    (let [alice (test-identity)
          bob (test-identity)
          bob-spki (:pubkey-hex bob)
          bob-raw (subs bob-spki 24)
          sid "cafe0102030405060708090a0b0c0d0e"
          sess {:session-id sid :state "open" :peer bob-spki :contiguous-rx-seq 0 :outbound-seq 0
                :tx-key (byte-array 32) :rx-key (byte-array 32) :suite sealed/suite-v1-chacha20poly1305}
          st (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                 (assoc-in [:sessions sid] sess))]
      ;; Send via 64-hex raw pubkey
      (let [res (hub-dispatch/handle-command st {"cmd" "send" "to" bob-raw "text" "hi"} (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply res "ok")))
        (is (= sid (hub-common/fx-reply res "session_id"))))
      ;; Ack via 64-hex raw pubkey
      (let [res (hub-dispatch/handle-command st {"cmd" "ack" "to" bob-raw} (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply res "ok")))
        (is (= sid (hub-common/fx-reply res "session_id"))))
      ;; Export-send via 64-hex raw pubkey
      (let [res (hub-dispatch/handle-command st {"cmd" "export-send" "to" bob-raw "text" "hi"} (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply res "ok")))
        (is (string? (hub-common/fx-reply res "envelope_hex"))))
      ;; Export-ack via 64-hex raw pubkey
      (let [res (hub-dispatch/handle-command st {"cmd" "export-ack" "to" bob-raw} (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply res "ok")))
        (is (string? (hub-common/fx-reply res "envelope_hex"))))
      ;; P2P-offer via 64-hex raw pubkey
      (let [res (hub-dispatch/handle-command st {"cmd" "p2p-offer" "to" bob-raw "candidates" ["c1"]} (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply res "ok")))
        (is (= sid (hub-common/fx-reply res "session_id"))))
      ;; Export-offer via 64-hex raw pubkey
      (let [res (hub-dispatch/handle-command st {"cmd" "export-offer" "to" bob-raw} (:privkey-bytes alice))]
        (is (true? (hub-common/fx-reply res "ok")))
        (is (string? (hub-common/fx-reply res "envelope_hex")))))))

(defspec ^{:doc "Property: Generative test for unique session ID prefix resolution"}
  test-generative-session-prefix-invariants
  50
  (prop/for-all [hex-tail (gen/fmap (partial apply str) (gen/vector (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]) 26 26))
                 hex-head (gen/fmap (partial apply str) (gen/vector (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]) 6 6))]
                (let [sid (str hex-head hex-tail)
                      sess {:session-id sid :state "open" :peer (sample-pubkey-hex)}
                      alice (test-identity)
                      st (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                             (assoc-in [:sessions sid] sess))]
                  (= sid (hub-msg/resolve-session-id st {"session_id" hex-head} :open)))))

(deftest test-f3-handle-wire-p2p-offer-answers-while-open
  (testing "F-3: handle-wire-p2p-offer preserves connected? true and emits p2p-answer when already open"
    (let [alice (test-identity)
          bob (test-identity)
          sid "f3-session-001"
          init-sess {:session-id sid
                     :state "open"
                     :peer (:pubkey-hex bob)
                     :p2p {:phase :open
                           :connected? true
                           :remote-offer-seq 5
                           :transport "udp"
                           :local-transport "udp"
                           :local-candidates ["a-cand-1"]}
                     :p2p-meta {:local-signal-seq 2
                                :remote-offer-seq 5
                                :preferred-transport "udp"
                                :preferred-candidates ["a-cand-1"]}}
          st-alice (-> (hub-pers/init-light-state (:identity alice) {:epoch 10})
                       (assoc-in [:sessions sid] init-sess))
          canonical-str (hub-msg/canonical-p2p-signal-str :offer sid (:pubkey-hex bob) (:pubkey-hex alice) "udp" ["b-cand-1"] "u" "p" "fp" 10 9)
          sig (basalt/bytes->hex (crypto/sign (:privkey-bytes bob) (.getBytes canonical-str "UTF-8")))
          offer-msg {:bitecho/type :p2p-offer
                     :session-id sid
                     :sender (:pubkey-hex bob)
                     :recipient (:pubkey-hex alice)
                     :transport "udp"
                     :candidates ["b-cand-1"]
                     :ice-ufrag "u"
                     :ice-pwd "p"
                     :fingerprint "fp"
                     :epoch 10
                     :signal-seq 9
                     :signature sig}
          [st1 fx1] (hub-msg/handle-wire-p2p-offer st-alice offer-msg (:privkey-bytes alice))]
      ;; Connected state preserved
      (is (= :open (get-in st1 [:sessions sid :p2p :phase])))
      (is (true? (get-in st1 [:sessions sid :p2p :connected?])))
      (is (= 9 (get-in st1 [:sessions sid :p2p :remote-offer-seq])))
      ;; Answer envelope emitted with :p2p-broadcast? true
      (is (= 1 (count (hub-common/fx-envelopes fx1))))
      (let [ans-env (first (hub-common/fx-envelopes fx1))]
        (is (true? (:p2p-broadcast? ans-env)))
        (is (= sid (:p2p-session-id ans-env)))
        (is (= (:pubkey-hex bob) (:p2p-peer ans-env))))
      ;; Actionable event emitted
      (is (= 1 (count (hub-common/fx-stdout-events fx1))))
      (let [evt (first (hub-common/fx-stdout-events fx1))]
        (is (= "p2p-offer-answered-while-open" (or (get evt "event") (get evt :event))))
        (is (= sid (or (get evt "session_id") (get evt :session_id)))))
      ;; Diagnostics incremented
      (is (= 1 (get-in st1 [:diagnostics :p2p-offer-answered-while-open]))))))

(deftest test-f4-chunk-checksum-verification
  (testing "F-4: verify-and-strip-chunk-prefixes validates correct checksums"
    (let [payload "0123456789abcdef"
          sha (subs (basalt/bytes->hex (crypto/sha256 (.getBytes payload "UTF-8"))) 0 8)
          chunk-line (str "L01 [16c sha=" sha "]: " payload)
          res (hub-airgap/verify-and-strip-chunk-prefixes chunk-line)]
      (is (true? (:ok? res)))
      (is (= payload (:hex res)))
      (is (= payload (hub-airgap/strip-chunk-prefixes chunk-line)))))

  (testing "F-4: verify-and-strip-chunk-prefixes rejects corrupted checksums fail-closed"
    (let [payload "0123456789abcdef"
          corrupted-line (str "L01 [16c sha=deadbeef]: " payload)
          res (hub-airgap/verify-and-strip-chunk-prefixes corrupted-line)]
      (is (false? (:ok? res)))
      (is (= "chunk-checksum-mismatch" (:error res)))
      (is (= "deadbeef" (:expected res)))
      (is (thrown? Exception (hub-airgap/strip-chunk-prefixes corrupted-line)))))

  (testing "F-4: Corrupted chunk in import fails closed with diagnostic"
    (let [alice (test-identity)
          st (hub-pers/init-light-state (:identity alice) {:epoch 1})
          corrupted "L01 [20c sha=00000000]: 0123456789abcdef0123"
          res (hub-dispatch/handle-command st {"cmd" "import" "hex" corrupted} (:privkey-bytes alice))]
      (is (false? (hub-common/fx-reply res "ok")))
      (is (= "chunk-checksum-mismatch" (hub-common/fx-reply res "error")))
      (is (= 1 (get-in (:state res) [:diagnostics :chunk-checksum-mismatch]))))))

(deftest test-f5-outbox-rto-retransmission-and-eviction
  (testing "F-5: Outbox retransmits oldest-first, respects rto-ms, and evicts after 5 retries"
    (let [alice (test-identity)
          bob (test-identity)
          sid "f5-outbox-session"
          t0 1000000
          msg1 {:seq 1 :msg-id "m1" :retries 0 :created-ms (- t0 40000) :last-sent-ms (- t0 40000)
                :env {:type :receive-gossip :body "env1"}}
          msg2 {:seq 2 :msg-id "m2" :retries 1 :created-ms (- t0 35000) :last-sent-ms (- t0 35000)
                :env {:type :receive-gossip :body "env2"}}
          msg-fresh {:seq 3 :msg-id "m3" :retries 0 :created-ms (- t0 10000) :last-sent-ms (- t0 10000)
                     :env {:type :receive-gossip :body "env3"}}
          sess {:session-id sid :state "open" :peer (:pubkey-hex bob)
                :outbox [msg2 msg1 msg-fresh]}
          st (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                 (assoc-in [:sessions sid] sess))
          ;; Retransmit with 30s RTO at t0 (msg1 and msg2 are >= 30s old, msg-fresh is 10s old)
          rx-res (hub-dispatch/retransmit-unacked-outbox st sid t0 30000)]
      ;; Envelopes retransmitted oldest-first by seq: msg1 (seq 1), then msg2 (seq 2)
      (is (= 2 (count (hub-common/fx-envelopes rx-res))))
      (is (= "env1" (:body (first (hub-common/fx-envelopes rx-res)))))
      (is (= "env2" (:body (second (hub-common/fx-envelopes rx-res)))))
      ;; Retries incremented
      (let [outbox (get-in (:state rx-res) [:sessions sid :outbox])]
        (is (= 3 (count outbox)))
        (is (= 1 (:retries (get outbox 1))))
        (is (= 2 (:retries (get outbox 2))))
        (is (= 0 (:retries (get outbox 3)))))

      ;; Now test eviction after 5 retries:
      (let [msg-doomed {:seq 9 :msg-id "m-dead" :retries 5 :created-ms (- t0 60000) :last-sent-ms (- t0 60000)
                        :env {:type :receive-gossip :body "env-dead"}}
            st-doomed (assoc-in st [:sessions sid :outbox] [msg-doomed])
            evict-res (hub-dispatch/retransmit-unacked-outbox st-doomed sid t0 30000)]
        ;; msg-doomed is evicted from outbox
        (is (empty? (get-in (:state evict-res) [:sessions sid :outbox])))
        (is (= 1 (get-in (:state evict-res) [:diagnostics :outbox-evicted])))
        ;; Actionable event emitted and queued
        (is (some #(= "outbox-evicted" (or (get % "event") (get % :event))) (hub-common/fx-stdout-events evict-res)))
        (is (some #(= "outbox-evicted" (or (get % "event") (get % :event))) (:event-queue (:state evict-res))))))))

(deftest test-f6-p2p-auto-reoffer-gating-and-backoff
  (testing "F-6: Shuttle mode never triggers auto-reoffer"
    (let [alice (test-identity)
          bob (test-identity)
          sid "f6-shuttle-session"
          sess {:session-id sid :state "open" :peer (:pubkey-hex bob)
                :p2p {:phase :closed :connected? false}
                :p2p-meta {:mode :shuttle :preferred-candidates ["c1"]}}
          st (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                 (assoc-in [:sessions sid] sess))]
      ;; Even with autonomous daemon flag, shuttle mode sessions NEVER re-offer
      (is (false? (hub-dispatch/should-auto-reoffer? st sid 1000000 true)))
      (is (false? (hub-dispatch/should-auto-reoffer? st sid 1000000 false)))))

  (testing "F-6: Autonomous mode follows exponential backoff"
    (let [alice (test-identity)
          bob (test-identity)
          ;; Make alice pubkey lexicographically smaller than bob to win tie-breaker
          pk-a (if (neg? (compare (:pubkey-hex alice) (:pubkey-hex bob))) (:pubkey-hex alice) (:pubkey-hex bob))
          pk-b (if (neg? (compare (:pubkey-hex alice) (:pubkey-hex bob))) (:pubkey-hex bob) (:pubkey-hex alice))
          sid "f6-auto-session"
          sess {:session-id sid :state "open" :peer pk-b
                :p2p {:phase :closed :connected? false}
                :p2p-meta {:mode :autonomous :preferred-candidates ["c1"] :reconnect-attempts 0 :reconnect-needed? true}}
          st (-> (hub-pers/init-light-state {:pubkey-hex pk-a} {:epoch 1})
                 (assoc-in [:sessions sid] sess))
          t0 1000000]
      ;; Without reconnect-needed? true -> false
      (is (false? (hub-dispatch/should-auto-reoffer? (assoc-in st [:sessions sid :p2p-meta :reconnect-needed?] false) sid t0 false)))
      ;; Initially ready to re-offer when reconnect-needed? is true
      (is (true? (hub-dispatch/should-auto-reoffer? st sid t0 false)))
      ;; Record re-offer attempt 1 -> next reconnect is t0 + 1000ms
      (let [st1 (hub-dispatch/record-reoffer-attempt st sid t0)]
        (is (= 1 (get-in st1 [:sessions sid :p2p-meta :reconnect-attempts])))
        (is (= (+ t0 1000) (get-in st1 [:sessions sid :p2p-meta :next-reconnect-ms])))
        ;; Before backoff deadline -> false
        (is (false? (hub-dispatch/should-auto-reoffer? st1 sid (+ t0 500) false)))
        ;; At or after backoff deadline -> true
        (is (true? (hub-dispatch/should-auto-reoffer? st1 sid (+ t0 1000) false)))
        ;; Attempt 2 -> next reconnect is +2000ms (t0 + 1000 + 2000 = +3000ms)
        (let [st2 (hub-dispatch/record-reoffer-attempt st1 sid (+ t0 1000))]
          (is (= 2 (get-in st2 [:sessions sid :p2p-meta :reconnect-attempts])))
          (is (= (+ t0 3000) (get-in st2 [:sessions sid :p2p-meta :next-reconnect-ms])))
          ;; Attempt 5 -> capped at 30000ms
          (let [st5 (reduce (fn [s t] (hub-dispatch/record-reoffer-attempt s sid t))
                            st2
                            [(+ t0 3000) (+ t0 7000) (+ t0 15000) (+ t0 31000)])]
            (is (>= (get-in st5 [:sessions sid :p2p-meta :reconnect-attempts]) 5))
            (is (= 30000 (hub-dispatch/calculate-reconnect-backoff-ms 5)))))))))

(deftest test-event-queue-bounding-and-overflow
  (testing "F-P0-12..24: Event queue bounding to 256 and overflow diagnostic"
    (let [id (test-identity)
          st0 (hub-pers/init-light-state (:identity id) {})
          events (mapv (fn [i] {"event" "message-received" "session_id" "s1" "text" (str "msg-" i)}) (range 300))
          st-bounded (hub-common/enqueue-actionable-events st0 events)]
      (is (= 256 (count (:event-queue st-bounded))))
      (is (= 44 (get-in st-bounded [:diagnostics :event-queue-overflow])))
      (is (= 44 (get-in st-bounded [:diagnostics :dropped])))
      (is (= 45 (get (first (:event-queue st-bounded)) "event_id")))
      (is (= 300 (get (last (:event-queue st-bounded)) "event_id"))))))

(deftest test-exec-wait-min-seq
  (testing "exec-wait with min-seq filtering"
    (let [id (test-identity)
          st0 (hub-pers/init-light-state (:identity id) {})
          events [{"event" "message-received" "session_id" "s1" "text" "m1"}
                  {"event" "message-received" "session_id" "s1" "text" "m2"}
                  {"event" "message-received" "session_id" "s1" "text" "m3"}]
          st-queued (hub-common/enqueue-actionable-events st0 events)
          ;; Wait with min-seq 5 -> no events match -> park: true
          res-park (hub-dispatch/handle-command st-queued {"cmd" "wait" "min_seq" 5} (:privkey-bytes id))]
      (is (true? (hub-common/fx-reply res-park "park")))
      (is (empty? (hub-common/fx-reply res-park "events")))
      ;; Wait with min-seq 2 -> returns m2 and m3
      (let [res-match (hub-dispatch/handle-command st-queued {"cmd" "wait" "min_seq" 2} (:privkey-bytes id))]
        (is (= 2 (count (hub-common/fx-reply res-match "events"))))
        (is (= [2 3] (mapv #(get % "event_id") (hub-common/fx-reply res-match "events"))))
        ;; m1 remains in queue
        (is (= 1 (count (:event-queue (:state res-match)))))
        (is (= 1 (get (first (:event-queue (:state res-match))) "event_id")))))))

(deftest test-p2p-offer-custom-candidates-persistence
  (testing "p2p-offer persists custom candidates and reuses them when omitted"
    (let [alice (test-identity)
          bob (test-identity)
          sid "sess-cands-test"
          st0 (-> (hub-pers/init-light-state (:identity alice) {:epoch 1})
                  (assoc-in [:sessions sid] {:session-id sid :state "open" :peer (:pubkey-hex bob)}))
          custom-cands ["tcp://nexus.ingress.bitecho.org:443"]
          ;; 1. Offer with explicit candidates
          res1 (hub-dispatch/handle-command st0 {"cmd" "p2p-offer" "session_id" sid "candidates" custom-cands} (:privkey-bytes alice))
          st1 (:state res1)
          env1 (first (hub-common/fx-envelopes res1))
          payload1 (hub-pers/thaw-payload (get-in env1 [:event :message :payload]))]
      (is (= custom-cands (:candidates payload1)))
      (is (= custom-cands (get-in st1 [:sessions sid :p2p-meta :local-candidates])))
      ;; 2. Subsequent offer without candidates reuses persisted local-candidates
      (let [res2 (hub-dispatch/handle-command st1 {"cmd" "p2p-offer" "session_id" sid} (:privkey-bytes alice))
            env2 (first (hub-common/fx-envelopes res2))
            payload2 (hub-pers/thaw-payload (get-in env2 [:event :message :payload]))]
        (is (= custom-cands (:candidates payload2)))))))

(deftest test-concurrent-ctl-wait-no-duplicate-events
  (testing "F-P0-2: Concurrent ctl wait callers popping with cmd-lock receive zero duplicate events"
    (let [id (test-identity)
          events (mapv (fn [i]
                         {"event" "message-received"
                          "event_id" (inc i)
                          "seq" (inc i)
                          "text" (str "msg-" (inc i))})
                       (range 50))
          st0 (assoc (hub-pers/init-light-state (:identity id) {:epoch 1})
                     :event-queue events)
          st-atom (atom st0)
          cmd-lock (Object.)
          delivered-atom (atom [])
          thread-count 10
          latch (java.util.concurrent.CountDownLatch. thread-count)
          start-gate (java.util.concurrent.CountDownLatch. 1)
          _threads (mapv (fn [_]
                           (doto (Thread.
                                  ^Runnable
                                  (fn []
                                    (.await start-gate)
                                    (loop []
                                      (let [popped (locking cmd-lock
                                                     (if (seq (:event-queue @st-atom))
                                                       (let [res (hub-dispatch/handle-command @st-atom {"cmd" "wait"} (:privkey-bytes id))]
                                                         (reset! st-atom (:state res))
                                                         (or (hub-common/fx-reply res "events") []))
                                                       nil))]
                                        (when (seq popped)
                                          (swap! delivered-atom into popped)
                                          (recur))))
                                    (.countDown latch)))
                             (.start)))
                         (range thread-count))]
      (.countDown start-gate)
      (is (.await latch 5 java.util.concurrent.TimeUnit/SECONDS))
      (let [delivered @delivered-atom
            delivered-ids (mapv #(get % "event_id") delivered)]
        (is (= 50 (count delivered)) "All 50 events delivered across concurrent threads")
        (is (= (count delivered) (count (distinct delivered-ids))) "Zero duplicate event deliveries")
        (is (empty? (:event-queue @st-atom)) "Event queue fully drained")
        (is (= 50 (:event-ack-cursor @st-atom)) "Cursor advanced to 50")))))

;; =============================================================================
;; E2EE Storage & Capability Command Tests (Priority 2)
;; =============================================================================

(deftest test-light-node-storage-and-capability-commands
  (testing "handle-command: storage-put, storage-get, capability-publish, capability-resolve"
    (let [alice (test-identity)
          st0 (hub-pers/init-light-state (:identity alice) {})
          priv (:privkey-bytes alice)
          data {:theme "dark" :petnames {"bob" "1234"}}
          ;; 1. storage-put
          put-res (hub-dispatch/handle-command st0 {"cmd" "storage-put" "slot" "prefs" "data" data "local_only" true} priv)
          st1 (:state put-res)
          resp-put (hub-common/fx-reply put-res)]
      (is (true? (get resp-put "ok")))
      (is (= 1 (get resp-put "seq")))
      (is (string? (get resp-put "cid")))
      (is (string? (get resp-put "path")))

      ;; 2. storage-get
      (let [get-res (hub-dispatch/handle-command st1 {"cmd" "storage-get" "slot" "prefs"} priv)
            resp-get (hub-common/fx-reply get-res)]
        (is (true? (get resp-get "ok")))
        (is (= data (get resp-get "data")))
        (is (= 1 (get resp-get "seq"))))

      ;; 3. update storage-put with seq 2
      (let [put-res2 (hub-dispatch/handle-command st1 {"cmd" "storage-put" "slot" "prefs" "data" (assoc data :theme "light") "local_only" true} priv)
            st2 (:state put-res2)
            get-res2 (hub-dispatch/handle-command st2 {"cmd" "storage-get" "slot" "prefs"} priv)]
        (is (true? (hub-common/fx-reply put-res2 "ok")))
        (is (= 2 (hub-common/fx-reply put-res2 "seq")))
        (is (= "light" (get-in (hub-common/fx-reply get-res2) ["data" :theme]))))

      ;; 4. capability-publish
      (let [pub-res (hub-dispatch/handle-command st1 {"cmd" "capability-publish"
                                                      "capability_id" "uop-kernel-1"
                                                      "capability_type" ":compute/uop-kernel"
                                                      "price_echo" 250
                                                      "burn_floor" 5
                                                      "metadata" {"isa" "rv64"}} priv)
            st-cap (:state pub-res)
            path (hub-common/fx-reply pub-res "path")
            cid (hub-common/fx-reply pub-res "cid")]
        (is (true? (hub-common/fx-reply pub-res "ok")))
        (is (string? cid))
        (is (string? path))

        ;; 5. capability-resolve
        (let [res-cap (hub-dispatch/handle-command st-cap {"cmd" "capability-resolve" "path" path} priv)]
          (is (true? (hub-common/fx-reply res-cap "ok")))
          (is (= :compute/uop-kernel (get-in (hub-common/fx-reply res-cap) ["capability" :capability/type])))
          (is (= 250 (get-in (hub-common/fx-reply res-cap) ["capability" :capability/price-echo])))
          (is (= 5 (get-in (hub-common/fx-reply res-cap) ["capability" :capability/burn-floor]))))))))

(deftest test-light-node-sci-smart-contracts-and-escrows
  (testing "puzzle-hash command returns correct CID and size"
    (let [alice (test-identity)
          st0 (hub-pers/init-light-state (:identity alice) {})
          src "(and true true)"
          res (hub-dispatch/handle-command st0 {"cmd" "puzzle-hash" "puzzle_source" src} (:privkey-bytes alice))
          resp (hub-common/fx-reply res)]
      (is (true? (get resp "ok")))
      (is (= (puzzle/puzzle-cid src) (get resp "puzzle_hash")))
      (is (= (count (.getBytes src "UTF-8")) (get resp "size_bytes")))))

  (testing "puzzle-eval command evaluates puzzle and returns valid conditions"
    (let [alice (test-identity)
          st0 (hub-pers/init-light-state (:identity alice) {})
          src "[{:type :release :receiver (:receiver env) :amount 600}]"
          res (hub-dispatch/handle-command st0 {"cmd" "puzzle-eval"
                                                "puzzle_source" src
                                                "amount" 1000}
                                           (:privkey-bytes alice))
          resp (hub-common/fx-reply res)]
      (is (true? (get resp "ok")))
      (is (true? (get resp "valid")))
      (is (= 2 (count (get resp "conditions"))))
      (is (= "release" (get-in resp ["conditions" 0 "type"])))
      (is (= 600 (get-in resp ["conditions" 0 "amount"])))
      (is (= "refund-remainder" (get-in resp ["conditions" 1 "type"])))
      (is (= 400 (get-in resp ["conditions" 1 "amount"])))))

  (testing "lock-intent with puzzle-source auto-computes puzzle-hash and deliverable-hash"
    (let [alice (test-identity)
          bob (test-identity)
          st0 (-> (hub-pers/init-light-state (:identity alice) {})
                  (assoc :account {:balance 5000 :spendable 5000}))
          src "(= 1 1)"
          phash (puzzle/puzzle-cid src)
          lock-res (hub-dispatch/handle-command st0 {"cmd" "lock-intent"
                                                     "receiver" (:pubkey-hex bob)
                                                     "amount" 1000
                                                     "puzzle_source" src}
                                                (:privkey-bytes alice))
          resp (hub-common/fx-reply lock-res)
          eid (get resp "escrow_id")]
      (is (true? (get resp "ok")))
      (is (= phash (get resp "puzzle_hash")))
      (is (= phash (get resp "deliverable_hash")))
      (is (string? eid))

      ;; Release intent with puzzle-source and solution
      (let [rel-res (hub-dispatch/handle-command (:state lock-res)
                                                 {"cmd" "release-intent"
                                                  "escrow_id" eid
                                                  "puzzle_source" src
                                                  "solution" "{}"}
                                                 (:privkey-bytes alice))
            rel-resp (hub-common/fx-reply rel-res)
            env (first (hub-common/fx-envelopes rel-res))]
        (is (true? (get rel-resp "ok")))
        (is (= "release-submitted" (get rel-resp "status")))
        (is (= src (get-in env [:event :puzzle-source])))
        (is (= {} (get-in env [:event :solution])))
        ;; payer-signature must NOT be auto-generated on puzzle release
        (is (nil? (get-in env [:event :payer-signature]))))))

  (testing "lock-intent with mismatched puzzle-hash fails closed"
    (let [alice (test-identity)
          bob (test-identity)
          st0 (-> (hub-pers/init-light-state (:identity alice) {})
                  (assoc :account {:balance 5000 :spendable 5000}))
          src "(= 1 1)"
          wrong-phash "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
          res (hub-dispatch/handle-command st0 {"cmd" "lock-intent"
                                                "receiver" (:pubkey-hex bob)
                                                "amount" 1000
                                                "puzzle_source" src
                                                "puzzle_hash" wrong-phash}
                                           (:privkey-bytes alice))]
      (is (false? (hub-common/fx-reply res "ok")))
      (is (= "puzzle-hash-mismatch" (hub-common/fx-reply res "error"))))))

(deftest test-light-node-storage-replicate-wire-and-listing
  (let [alice (test-identity)
        bob (test-identity)
        st0 (hub-pers/init-light-state (:identity alice) {})
        priv-a (:privkey-bytes alice)
        priv-b (:privkey-bytes bob)
        put-res (hub-dispatch/handle-command st0 {"cmd" "storage-put" "slot" "cfg" "data" "val1" "local_only" true} priv-a)
        rep-env (first (hub-common/fx-envelopes put-res))
        st1 (:state put-res)]
    (is (true? (hub-common/fx-reply put-res "ok")))
    (is (= "cfg" (hub-common/fx-reply put-res "slot_id")))
    (is (= "devnet.bitecho.org" (hub-common/fx-reply put-res "subnet_id")))
    (is (pos? (hub-common/fx-reply put-res "size_bytes")))
    (is (some? rep-env))
    (is (= :storage-replicate (:bitecho/type rep-env)))

    ;; storage-list
    (let [list-res (hub-dispatch/handle-command st1 {"cmd" "storage-list" "subnet_id" "devnet.bitecho.org"} priv-a)
          slots (hub-common/fx-reply list-res "slots")]
      (is (true? (hub-common/fx-reply list-res "ok")))
      (is (= 1 (hub-common/fx-reply list-res "count")))
      (is (= "cfg" (get (first slots) "slot_id")))
      (is (= "devnet.bitecho.org" (get (first slots) "subnet_id")))
      (is (= (:pubkey-hex alice) (get (first slots) "authority"))))

    ;; Wire replication on Bob
    (let [st-bob (hub-pers/init-light-state (:identity bob) {})
          wire-res (rx-v2 st-bob rep-env priv-b)
          st-bob' (:state wire-res)
          events (hub-common/fx-stdout-events wire-res)]
      (is (= 1 (count events)))
      (is (= "storage-replicated" (get (first events) "event")))
      (is (= "devnet.bitecho.org" (get (first events) "subnet_id")))
      (is (some? (get-in st-bob' [:storage-blobs (hub-common/fx-reply put-res "cid")])))

      ;; Exact replay is idempotent no-op under R4 record/compare-record-order parity
      (let [dup-res (rx-v2 st-bob' rep-env priv-b)]
        (is (empty? (hub-common/fx-stdout-events dup-res)))
        (is (nil? (get-in dup-res [:state :diagnostics :replication-rejected]))))

      ;; Genuinely stale sequence rejected with diagnostic
      (let [st-bob-adv (update-in st-bob' [:record-table :records ["devnet.bitecho.org" (str "storage/" (:pubkey-hex alice) "/cfg")] :seq] inc)
            stale-res (rx-v2 st-bob-adv rep-env priv-b)]
        (is (= 1 (get-in stale-res [:state :diagnostics :replication-rejected])))
        (is (= "diagnostic" (get (first (hub-common/fx-stdout-events stale-res)) "event")))
        (is (= "stale-sequence" (get (first (hub-common/fx-stdout-events stale-res)) "cause")))))))

(deftest test-light-node-capability-replicate-wire-and-listing
  (let [alice (test-identity)
        bob (test-identity)
        st0 (hub-pers/init-light-state (:identity alice) {})
        priv-a (:privkey-bytes alice)
        priv-b (:privkey-bytes bob)
        pub-res (hub-dispatch/handle-command st0 {"cmd" "capability-publish"
                                                  "capability_id" "cap-gpu"
                                                  "capability_type" "compute/gpu-access"
                                                  "price_echo" 100
                                                  "burn_floor" 10
                                                  "metadata" "{\"gpu\":\"A100\"}"}
                                             priv-a)
        rep-env (first (hub-common/fx-envelopes pub-res))
        st1 (:state pub-res)]
    (is (true? (hub-common/fx-reply pub-res "ok")))
    (is (= "compute/gpu-access" (hub-common/fx-reply pub-res "capability_type")))
    (is (some? rep-env))
    (is (= :capability-replicate (:bitecho/type rep-env)))

    ;; capability-resolve by ID and authority
    (let [res-cap (hub-dispatch/handle-command st1 {"cmd" "capability-resolve"
                                                    "capability_id" "cap-gpu"
                                                    "authority" (:pubkey-hex alice)}
                                               priv-a)]
      (is (true? (hub-common/fx-reply res-cap "ok")))
      (is (= "cap-gpu" (get-in (hub-common/fx-reply res-cap) ["descriptor" "capability_id"])))
      (is (= "compute/gpu-access" (get-in (hub-common/fx-reply res-cap) ["descriptor" "capability_type"])))
      (is (= 100 (get-in (hub-common/fx-reply res-cap) ["descriptor" "price_echo"])))
      (is (= {:gpu "A100"} (get-in (hub-common/fx-reply res-cap) ["descriptor" "metadata"]))))

    ;; capability-list
    (let [list-res (hub-dispatch/handle-command st1 {"cmd" "capability-list"
                                                     "capability_type" "compute/gpu-access"}
                                                priv-a)
          caps (hub-common/fx-reply list-res "capabilities")]
      (is (true? (hub-common/fx-reply list-res "ok")))
      (is (= 1 (hub-common/fx-reply list-res "count")))
      (is (= "cap-gpu" (get (first caps) "capability_id"))))

    ;; Wire replication on Bob
    (let [st-bob (hub-pers/init-light-state (:identity bob) {})
          wire-res (rx-v2 st-bob rep-env priv-b)
          st-bob' (:state wire-res)
          events (hub-common/fx-stdout-events wire-res)]
      (is (= 1 (count events)))
      (is (= "capability-published" (get (first events) "event")))
      ;; Bob can now resolve Alice's capability
      (let [bob-res (hub-dispatch/handle-command st-bob' {"cmd" "capability-resolve"
                                                          "capability_id" "cap-gpu"
                                                          "authority" (:pubkey-hex alice)}
                                                 priv-b)]
        (is (true? (hub-common/fx-reply bob-res "ok")))
        (is (= "cap-gpu" (get-in (hub-common/fx-reply bob-res) ["descriptor" "capability_id"])))))))

(deftest test-browser-persistence-allowlist-preservation
  (let [alice (test-identity)
        st0 (hub-pers/init-light-state (:identity alice) {})
        priv (:privkey-bytes alice)
        st1 (:state (hub-dispatch/handle-command st0 {"cmd" "storage-put" "slot" "s1" "data" {:a 1} "local_only" true} priv))
        st2 (:state (hub-dispatch/handle-command st1 {"cmd" "capability-publish"
                                                      "capability_id" "c1"
                                                      "capability_type" "storage/blob-pinning"
                                                      "metadata" {:custom-meta "arbitrary-val"}}
                                                 priv))
        sanitized (browser/sanitize-state-for-persistence st2)]
    (is (some? sanitized))
    (is (seq (core-record/state-all-pointers sanitized)))
    (is (seq (:storage-blobs sanitized)))
    (is (pos? (core-record/state-min-seq sanitized (:subnet-id st2) (str "storage/" (:pubkey-hex alice) "/s1"))))
    (is (seq (core-record/state-all-capabilities sanitized)))
    (is (seq (:capability-blobs sanitized)))))

(deftest test-b-gap-aliases-and-sandbox-bindings
  (let [alice (test-identity)
        bob (test-identity)
        priv-a (:privkey-bytes alice)
        st0 (-> (hub-pers/init-light-state (:identity alice) {})
                (assoc :account {:balance 5000 :spendable 5000})
                (assoc :epoch 5))]

    (testing "escrow / context / sha256-hex / verify-sig bindings and :assert-epoch-lte in puzzle-eval"
      (let [msg "bitecho-oracle-auth"
            sig (basalt/bytes->hex (crypto/sign priv-a (.getBytes msg "UTF-8")))
            src (str "[{:type :assert-epoch-lte :epoch 10}"
                     " {:type :assert-sig :pubkey \"" (:pubkey-hex alice) "\" :message \"" msg "\" :signature \"" sig "\"}"
                     " {:type :release :receiver (:receiver escrow) :amount (:amount context)}]")
            eval-res (hub-dispatch/handle-command st0 {"cmd" "puzzle-eval"
                                                       "puzzle_source" src
                                                       "amount" 500
                                                       "epoch" 5
                                                       "receiver" (:pubkey-hex bob)
                                                       "payer" (:pubkey-hex alice)}
                                                  priv-a)
            resp (hub-common/fx-reply eval-res)]
        (is (true? (get resp "ok")))
        (is (true? (get resp "valid")))
        (is (= 1 (count (get resp "conditions"))))
        (is (= "release" (get-in resp ["conditions" 0 "type"])))
        (is (= 500 (get-in resp ["conditions" 0 "amount"])))))

    (testing ":assert-epoch-lte fails with :epoch-after-max when current epoch exceeds max"
      (let [src "[{:type :assert-epoch-lte :epoch 4} {:type :release :amount 500}]"
            eval-res (hub-dispatch/handle-command st0 {"cmd" "puzzle-eval"
                                                       "puzzle_source" src
                                                       "amount" 500
                                                       "epoch" 5
                                                       "receiver" (:pubkey-hex bob)
                                                       "payer" (:pubkey-hex alice)}
                                                  priv-a)
            resp (hub-common/fx-reply eval-res)]
        (is (true? (get resp "ok")))
        (is (false? (get resp "valid")))
        (is (= "epoch-after-max" (get resp "error")))))

    (testing ":assert-sig fails on forged signature"
      (let [forged-sig (basalt/bytes->hex (crypto/sign (:privkey-bytes bob) (.getBytes "bitecho-oracle-auth" "UTF-8")))
            src (str "[{:type :assert-sig :pubkey \"" (:pubkey-hex alice) "\" :message \"bitecho-oracle-auth\" :signature \"" forged-sig "\"}]")
            eval-res (hub-dispatch/handle-command st0 {"cmd" "puzzle-eval"
                                                       "puzzle_source" src
                                                       "amount" 500
                                                       "epoch" 5
                                                       "receiver" (:pubkey-hex bob)
                                                       "payer" (:pubkey-hex alice)}
                                                  priv-a)
            resp (hub-common/fx-reply eval-res)]
        (is (true? (get resp "ok")))
        (is (false? (get resp "valid")))
        (is (= "invalid-signature-condition" (get resp "error")))))

    (testing "CLI aliases --slot-id / --slot, --timeout-epoch, and --intent-id"
      ;; storage-put with slot-id
      (let [put-res (hub-dispatch/handle-command st0 {"cmd" "storage-put"
                                                      "slot_id" "config"
                                                      "data" {:v 42}
                                                      "local_only" true}
                                                 priv-a)
            put-resp (hub-common/fx-reply put-res)
            st1 (:state put-res)]
        (is (true? (get put-resp "ok")))
        (is (= "config" (get put-resp "slot")))
        (is (= "config" (get put-resp "slot_id")))

        ;; storage-get with slot-id
        (let [get-res (hub-dispatch/handle-command st1 {"cmd" "storage-get"
                                                        "slot_id" "config"}
                                                   priv-a)
              get-resp (hub-common/fx-reply get-res)]
          (is (true? (get get-resp "ok")))
          (is (= "config" (get get-resp "slot")))
          (is (= "config" (get get-resp "slot_id")))
          (is (= {:v 42} (get get-resp "data"))))

        ;; lock-intent with --timeout-epoch and --intent-id
        (let [src "(= 1 1)"
              lock-res (hub-dispatch/handle-command st0 {"cmd" "lock-intent"
                                                         "receiver" (:pubkey-hex bob)
                                                         "amount" 100
                                                         "timeout_epoch" 25
                                                         "intent_id" "intent-test-1"
                                                         "puzzle_source" src}
                                                    priv-a)
              lock-resp (hub-common/fx-reply lock-res)]
          (is (true? (get lock-resp "ok")))
          (is (= "intent-test-1" (get lock-resp "escrow_id")))
          (is (= "intent-test-1" (get lock-resp "intent_id")))
          (is (= 25 (get lock-resp "expires_epoch")))
          (is (= 25 (get lock-resp "timeout_epoch")))

          ;; release-intent with intent_id
          (let [rel-res (hub-dispatch/handle-command (:state lock-res)
                                                     {"cmd" "release-intent"
                                                      "intent_id" "intent-test-1"
                                                      "puzzle_source" src
                                                      "solution" "{}"}
                                                     priv-a)
                rel-resp (hub-common/fx-reply rel-res)]
            (is (true? (get rel-resp "ok")))
            (is (= "intent-test-1" (get rel-resp "escrow_id")))
            (is (= "intent-test-1" (get rel-resp "intent_id"))))

          ;; refund-intent with intent_id (after timeout_epoch 25)
          (let [ref-res (hub-dispatch/handle-command (assoc (:state lock-res) :epoch 26)
                                                     {"cmd" "refund-intent"
                                                      "intent_id" "intent-test-1"}
                                                     priv-a)
                ref-resp (hub-common/fx-reply ref-res)]
            (is (true? (get ref-resp "ok")))
            (is (= "intent-test-1" (get ref-resp "escrow_id")))
            (is (= "intent-test-1" (get ref-resp "intent_id")))))))))

;; =============================================================================
;; Milestone D18: Burn-Bearing Broadcast, Storage-Put, Capability-Publish & Inbox
;; =============================================================================

(deftest test-d18-burn-broadcast-storage-capability-and-subnet-inbox
  (let [alice (test-identity)
        bob (test-identity)
        priv-a (:privkey-bytes alice)
        priv-b (:privkey-bytes bob)
        st-a0 (-> (hub-pers/init-light-state (:identity alice) {:epoch 10})
                  (assoc :account {:balance 1000 :spendable 1000 :seq 0}))
        st-b0 (hub-pers/init-light-state (:identity bob) {:epoch 10})]

    (testing "1. broadcast --burn 100 --subnet-id homebrew-cafe deducts burn, wraps outer :subnet-id *, and rejects insufficient funds"
      (let [b-res (hub-dispatch/handle-command st-a0 {"cmd" "broadcast"
                                                      "subnet_id" "homebrew-cafe"
                                                      "text" "welcome to homebrew-cafe"
                                                      "burn" 100}
                                               priv-a)
            st-a1 (:state b-res)
            env (first (hub-common/fx-envelopes b-res))]
        (is (true? (hub-common/fx-reply b-res "ok")))
        (is (= "homebrew-cafe" (hub-common/fx-reply b-res "subnet_id")))
        (is (= 100 (hub-common/fx-reply b-res "burn")))
        (is (false? (hub-common/fx-reply b-res "zero_burn")))
        (is (= 900 (get-in st-a1 [:account :spendable])))
        (is (= 900 (get-in st-a1 [:account :balance])))
        (is (= 100 (get-in st-a1 [:local-accounting :burned-ech])))
        (is (= :receive-gossip (get-in env [:event :type])))
        (is (= "*" (:subnet-id env)))
        (is (= 100 (get-in env [:event :message :burn-amount])))
        (let [inner (hub-pers/thaw-payload (get-in env [:event :message :payload]))]
          (is (= "homebrew-cafe" (:subnet-id inner)))
          (is (= "welcome to homebrew-cafe" (:text inner))))

        ;; Insufficient funds rejected cleanly
        (let [fail-res (hub-dispatch/handle-command st-a1 {"cmd" "broadcast"
                                                           "subnet_id" "homebrew-cafe"
                                                           "text" "too expensive"
                                                           "burn" 5000}
                                                    priv-a)]
          (is (false? (hub-common/fx-reply fail-res "ok")))
          (is (= "insufficient-balance" (hub-common/fx-reply fail-res "error"))))

        ;; Bob (subscribed to "homebrew-cafe") receives Alice's homebrew-cafe broadcast and drains via inbox with --subnet-id filtering
        (let [rx-res (rx-v2 (assoc st-b0 :subscribed-subnets #{"homebrew-cafe"}) env priv-b)
              st-b1 (:state rx-res)]
          (is (= 1 (count (:broadcast-inbox st-b1))))
          (is (= "homebrew-cafe" (:subnet-id (first (:broadcast-inbox st-b1)))))

          ;; Filtering by non-matching subnet leaves homebrew-cafe broadcast in broadcast-inbox
          (let [in-other (hub-dispatch/handle-command st-b1 {"cmd" "inbox" "subnet_id" "other-subnet"} priv-b)]
            (is (empty? (hub-common/fx-reply in-other "messages")))
            (is (empty? (hub-common/fx-reply in-other "broadcasts")))
            (is (= 1 (count (:broadcast-inbox (:state in-other))))))

          ;; Filtering by "homebrew-cafe" drains and returns the broadcast
          (let [in-cafe (hub-dispatch/handle-command st-b1 {"cmd" "inbox" "subnet_id" "homebrew-cafe"} priv-b)]
            (is (= 1 (count (hub-common/fx-reply in-cafe "broadcasts"))))
            (is (= "welcome to homebrew-cafe" (:text (first (hub-common/fx-reply in-cafe "broadcasts")))))
            (is (empty? (:broadcast-inbox (:state in-cafe))))
            (is (empty? (:inbox (:state in-cafe))))))))

    (testing "2. storage-put --burn 100 and capability-publish --burn 100 deduct burn and wrap in gossip envelope"
      (let [put-res (hub-dispatch/handle-command st-a0 {"cmd" "storage-put"
                                                        "slot_id" "notes"
                                                        "subnet_id" "homebrew-cafe"
                                                        "data" "my secret notes"
                                                        "burn" 100
                                                        "local_only" true}
                                                 priv-a)
            st-a1 (:state put-res)
            put-env (first (hub-common/fx-envelopes put-res))]
        (is (true? (hub-common/fx-reply put-res "ok")))
        (is (= 100 (hub-common/fx-reply put-res "burn")))
        (is (= 900 (get-in st-a1 [:account :spendable])))
        (is (= :receive-gossip (get-in put-env [:event :type])))
        (is (= :storage-replicate (:bitecho/type put-env)))
        (is (= "*" (:subnet-id put-env)))
        (is (= 100 (get-in put-env [:event :message :burn-amount])))
        ;; Bob receives the gossip-wrapped storage-replicate envelope cleanly
        (let [bob-rx (rx-v2 st-b0 (select-keys put-env [:event :signature :agent-pubkey :subnet-id]) priv-b)]
          (is (= "storage-replicated" (get (first (hub-common/fx-stdout-events bob-rx)) "event"))))

        ;; capability-publish with --burn 100
        (let [cap-res (hub-dispatch/handle-command st-a1 {"cmd" "capability-publish"
                                                          "capability_id" "code-audit"
                                                          "capability_type" "compute/uop-kernel"
                                                          "subnet_id" "homebrew-cafe"
                                                          "price_echo" 250
                                                          "burn" 100}
                                                   priv-a)
              st-a2 (:state cap-res)
              cap-env (first (hub-common/fx-envelopes cap-res))]
          (is (true? (hub-common/fx-reply cap-res "ok")))
          (is (= 100 (hub-common/fx-reply cap-res "burn")))
          (is (= 800 (get-in st-a2 [:account :spendable])))
          (is (= :receive-gossip (get-in cap-env [:event :type])))
          (is (= :capability-replicate (:bitecho/type cap-env)))
          (is (= "*" (:subnet-id cap-env)))
          (is (= 100 (get-in cap-env [:event :message :burn-amount])))
          ;; Bob receives the gossip-wrapped capability-replicate envelope cleanly
          (let [bob-cap-rx (rx-v2 st-b0 (select-keys cap-env [:event :signature :agent-pubkey :subnet-id]) priv-b)]
            (is (= "capability-published" (get (first (hub-common/fx-stdout-events bob-cap-rx)) "event")))))))))

;; =============================================================================
;; Milestone D22: First-Class Governance & Bounty CLI Verbs + Wire Replication
;; =============================================================================

(deftest test-d22-fractal-governance-bounty-cli-and-wire-replication
  (let [euler (test-identity)
        gauss (test-identity)
        noether (test-identity)
        priv-e (:privkey-bytes euler)
        pub-g (:pubkey-hex gauss)
        priv-g (:privkey-bytes gauss)
        pub-n (:pubkey-hex noether)
        priv-n (:privkey-bytes noether)
        gov0 (-> (gov/init-governance-state)
                 (gov/register-circle-member "bitecho-dev" :builders-stewards (:pubkey-hex euler) {:verified-commits 12})
                 (gov/register-circle-member "bitecho-dev" :mesh-validators pub-g {:participation 1.0 :stake 250000})
                 (gov/register-circle-member "bitecho-dev" :anchor-agent-users pub-n {:trailing-burned-ech 8}))
        st-e0 (-> (hub-pers/init-light-state (:identity euler) {:epoch 10})
                  (assoc :account {:balance 20000 :spendable 20000 :seq 0} :governance gov0))
        st-g0 (-> (hub-pers/init-light-state (:identity gauss) {:epoch 10})
                  (assoc :account {:balance 5000 :spendable 5000 :seq 0} :governance gov0))
        st-n0 (-> (hub-pers/init-light-state (:identity noether) {:epoch 10})
                  (assoc :account {:balance 5000 :spendable 5000 :seq 0} :governance gov0))]
    (testing "1. bip-submit, bip-consent, bip-object, bip-status, and epoch-tick upgrade activation across peers"
      ;; Euler submits BIP-001 on bitecho-dev with policy_edn and activate_at_epoch 20
      (let [test-spec-edn (pr-str {:invariant-diff {:defspec-vars ["prop-1" "prop-2"]
                                                    :seed 42
                                                    :sans-io-pure? true
                                                    :diagnose-coverage? true
                                                    :co-committed-spec-and-flags? true}
                                   :oracle-receipts {:four-way-golden-oracle {:passed? true :seed 42}
                                                     :vopr-jepsen-non-vacuity {:passed? true :seed 42}
                                                     :deterministic-bundle-sha256 "1d2423d488f8516e6ee4561002cea62d3f47a9ea2e18f9a614247bb93dae666d"
                                                     :bwrap-civilization-regression {:passed? true}}})
            sub-res (hub-dispatch/handle-command
                     st-e0
                     {"cmd" "bip-submit"
                      "bip_id" "BIP-001"
                      "title" "Pareto-Optimal Tokenomics v2.2"
                      "subnet_id" "bitecho-dev"
                      "spec_edn" test-spec-edn
                      "policy_edn" "{:k-bps 4582 :max-stake-multiplier 2.2}"
                      "activate_at_epoch" 20
                      "defspec_vars" "prop-1,prop-2"
                      "burn" 100}
                     priv-e)
            st-e1 (:state sub-res)
            sub-env (first (hub-common/fx-envelopes sub-res))]
        (is (= {"ok" true "bip_id" "BIP-001" "subnet_id" "bitecho-dev"} (select-keys (hub-common/fx-reply sub-res) ["ok" "bip_id" "subnet_id"])))
        (is (= 19900 (get-in st-e1 [:account :spendable])))
        (is (some? sub-env))
        ;; Replicate BIP-001 to Gauss and Noether
        (let [st-g1 (:state (rx-v2 st-g0 sub-env priv-g))
              st-n1 (:state (rx-v2 st-n0 sub-env priv-n))
              consent #(hub-dispatch/handle-command %1 {"cmd" "bip-consent" "bip_id" "BIP-001" "subnet_id" "bitecho-dev"
                                                        "circle" %2 "weight" %3 "burn" 100} %4)
              c1-res (consent st-e1 "builders-stewards" 12 priv-e)
              c1-env (first (hub-common/fx-envelopes c1-res))
              st-g2 (:state (rx-v2 st-g1 c1-env priv-g))
              c2-res (consent st-g2 "mesh-validators" 10 priv-g)
              c2-env (first (hub-common/fx-envelopes c2-res))
              st-e2 (:state (rx-v2 (:state c1-res) c2-env priv-e))
              st-n2 (-> st-n1 (rx-v2 c1-env priv-n) :state (rx-v2 c2-env priv-n) :state)
              c3-res (consent st-n2 "anchor-agent-users" 8 priv-n)
              st-e3 (:state (rx-v2 st-e2 (first (hub-common/fx-envelopes c3-res)) priv-e))
              status-res (hub-dispatch/handle-command st-e3 {"cmd" "bip-status" "bip_id" "BIP-001" "subnet_id" "bitecho-dev"} priv-e)]
          (is (= {"ok" true "ratified" true} (select-keys (hub-common/fx-reply c3-res) ["ok" "ratified"])))
          (is (= {"ok" true "status" "ratified" "ratified" true} (select-keys (hub-common/fx-reply status-res) ["ok" "status" "ratified"])))
          ;; Advance Euler to epoch 20 via epoch-tick -> activates scheduled upgrade
          (let [tick-res (hub-dispatch/handle-command
                          st-e3
                          {"cmd" "epoch-tick" "subnet_id" "bitecho-dev" "epoch" 20}
                          priv-e)
                status-after (hub-dispatch/handle-command
                              (:state tick-res)
                              {"cmd" "bip-status" "bip_id" "BIP-001" "subnet_id" "bitecho-dev"}
                              priv-e)]
            (is (= {:k-bps 4582 :max-stake-multiplier 2.2}
                   (hub-common/fx-reply status-after "active_policy")))))

        (let [e-cmd #(hub-dispatch/handle-command %1 %2 priv-e)
              flawed-sub (e-cmd st-e1 {"cmd" "bip-submit" "bip_id" "NAF-BIP-99" "title" "Flawed Child Policy"
                                       "subnet_id" "new-alexandria" "spec_edn" test-spec-edn "burn" 50})
              obj-res (e-cmd (:state flawed-sub)
                             {"cmd" "bip-object" "bip_id" "NAF-BIP-99" "subnet_id" "new-alexandria"
                              "circle" "mesh-validators" "counterexample_edn" "{:type :vopr-seed :seed 999 :failing-invariant :INV-NAF-1}" "burn" 50})
              naf-status (e-cmd (:state obj-res) {"cmd" "bip-status" "bip_id" "NAF-BIP-99" "subnet_id" "new-alexandria"})]
          (is (true? (hub-common/fx-reply obj-res "ok")))
          (is (= "paramount-objection" (hub-common/fx-reply obj-res "recorded_stance")))
          (is (= "blocked-by-paramount-objection" (hub-common/fx-reply naf-status "status")))
          (is (= 1 (count (hub-common/fx-reply naf-status "regression_vectors")))))))

    (testing "2. bounty-create publishes marketplace capability bounty/<id> and bounty-settle enforces 3-party split & wire replication"
      (let [e-cmd #(hub-dispatch/handle-command %1 %2 priv-e)
            bcr-res (e-cmd st-e0 {"cmd" "bounty-create" "bounty_id" "bounty-bip001" "bip_id" "BIP-001"
                                  "subnet_id" "bitecho-dev" "amount" 10000 "builder_bps" 8500 "auditor_bps" 1500 "burn" 100})
            st-e1 (:state bcr-res)
            bcr-envs (hub-common/fx-envelopes bcr-res)]
        (is (= {"ok" true "bounty_id" "bounty-bip001" "capability_path" "bounty/bounty-bip001"}
               (select-keys (hub-common/fx-reply bcr-res) ["ok" "bounty_id" "capability_path"])))
        (is (= 9900 (get-in st-e1 [:account :spendable])))
        (let [clist (e-cmd st-e1 {"cmd" "capability-list" "subnet_id" "bitecho-dev"})
              cres (e-cmd st-e1 {"cmd" "capability-resolve" "subnet_id" "bitecho-dev" "path" "bounty/bounty-bip001"})]
          (is (= 1 (hub-common/fx-reply clist "count")))
          (is (= "governance/bounty" (get-in (hub-common/fx-reply clist) ["capabilities" 0 "capability_type"])))
          (is (true? (hub-common/fx-reply cres "ok")))
          (is (= 10000 (get-in (hub-common/fx-reply cres) ["descriptor" "price_echo"]))))

        ;; Replicate bounty-create envelopes to Gauss (builder) and Noether (auditor)
        (let [st-g1 (reduce #(:state (rx-v2 %1 %2 priv-g)) st-g0 bcr-envs)
              st-n1 (reduce #(:state (rx-v2 %1 %2 priv-n)) st-n0 bcr-envs)
              settle-base {"cmd" "bounty-settle" "bounty_id" "bounty-bip001" "subnet_id" "bitecho-dev" "builder" pub-g
                           "patch_cid" "1111111111111111111111111111111111111111111111111111111111111111"
                           "sha256" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
              sybil-settle (hub-dispatch/handle-command st-e1 (assoc settle-base "auditor" pub-g) priv-e)
              settle-res (hub-dispatch/handle-command st-e1 (assoc settle-base "auditor" pub-n "burn" 100) priv-e)
              settle-envs (hub-common/fx-envelopes settle-res)
              st-g2 (reduce #(:state (rx-v2 %1 %2 priv-g)) st-g1 settle-envs)
              st-n2 (reduce #(:state (rx-v2 %1 %2 priv-n)) st-n1 settle-envs)]
          (is (= {"ok" false "error" "sybil-bounty-claim-rejected"} (select-keys (hub-common/fx-reply sybil-settle) ["ok" "error"])))
          (is (= {"ok" true "builder_net" 8457 "auditor_net" 1493 "protocol_take" 50}
                 (select-keys (hub-common/fx-reply settle-res) ["ok" "builder_net" "auditor_net" "protocol_take"])))
          ;; Builder Gauss and Auditor Noether receive their on-chain transfers and bounty settlement replication
          (is (= (+ 5000 8457) (get-in st-g2 [:account :balance])))
          (is (= (+ 5000 1493) (get-in st-n2 [:account :balance]))))))))

(defspec ^{:doc "Verifies pre-parsed JSON string-keyed maps passed to `puzzle-eval` (e.g. via HTTP `/ctl`) produce identical SCI evaluation results to EDN/JSON string solutions."}
  prop-puzzle-eval-and-release-intent-json-map-solution-parity
  50
  (let [id (test-identity)
        priv (:priv id)
        st (hub-pers/init-light-state (:identity id) {})]
    (prop/for-all [secret gen/string-alphanumeric
                   amount (gen/choose 10 10000)]
                  (let [src (str "(fn [env solution] (if (= (:preimage solution) " (pr-str secret) ") [[:release (:amount env) (:receiver env)]] []))")
                        nested-src (str "(fn [env solution] (if (= (get-in solution [:outer :inner]) " (pr-str secret) ") [[:release (:amount env) (:receiver env)]] []))")
                        ev #(hub-dispatch/handle-command st {"cmd" "puzzle-eval" "puzzle_source" %1 "amount" amount "solution" %2} priv)
                        res-map (ev src {"preimage" secret})
                        res-edn (ev src (pr-str {:preimage secret}))
                        res-bad (ev src {"preimage" (str secret "-wrong")})
                        res-nested (ev nested-src {"outer" {"inner" secret}})]
                    (and (true? (hub-common/fx-reply res-map "ok"))
                         (true? (hub-common/fx-reply res-map "valid"))
                         (= (hub-common/fx-reply res-map "conditions")
                            (hub-common/fx-reply res-edn "conditions"))
                         (false? (hub-common/fx-reply res-bad "valid"))
                         (true? (hub-common/fx-reply res-nested "valid")))))))

;; Graduated from test/bitecho/d50_wire_first_rpc_fullnode_browser_test.clj (Wave 9B)

(def ^:private gen-peer-id
  (gen/elements ["ns1" "ns2" "ns3" "node1" "node2" "node3"]))

(def ^:private gen-open-peers
  (gen/set gen-peer-id {:min-elements 0 :max-elements 6}))

(def ^:private gen-nonempty-open-peers
  (gen/set gen-peer-id {:min-elements 1 :max-elements 6}))

(defn- qc-pass!
  [n p & opts]
  (let [r (apply tc/quick-check n p opts)]
    (is (:pass? r) (pr-str r))))

(deftest relay-url-to-peer-id-test
  (testing "maps canonical relay/validator URLs and bare peer IDs cleanly"
    (doseq [[in out] [["https://ns1.bitecho.org" "ns1"] ["https://ns2.bitecho.org/" "ns2"]
                      ["http://ns3.bitecho.org:8080/statusz" "ns3"] ["https://node1.bitecho.org" "node1"]
                      ["ns1" "ns1"] [:node3 "node3"] ["https://bitecho.org" nil] ["" nil] [nil nil]]]
      (is (= out (browser/relay-url->peer-id in)))))

  (testing "generative: any known peer ID wrapped in a URL round-trips to itself"
    (qc-pass! 100
              (prop/for-all [pid gen-peer-id scheme (gen/elements ["https://" "http://"]) suffix (gen/elements ["" "/" "/statusz" ":443/statusz"])]
                            (= pid (browser/relay-url->peer-id (str scheme pid ".bitecho.org" suffix)))))))

(deftest choose-chain-state-transport-generative-test
  (testing "explicit :relay-only? always chooses :http with zero false fallback alarms"
    (qc-pass! 100
              (prop/for-all [open-peers gen-open-peers wire-failed? gen/boolean preferred (gen/one-of [(gen/return nil) gen-peer-id])]
                            (= {:transport :http :fallback? false :diagnose nil}
                               (select-keys (browser/choose-chain-state-transport
                                             {:open-peers open-peers :relay-only? true :wire-failed? wire-failed? :preferred-peer-id preferred})
                                            [:transport :fallback? :diagnose])))))

  (testing "when wire is open and not failed and not relay-only, always chooses :wire and prefers infra ns1..ns3 ahead of node1..node3"
    (let [infra-peers #{"ns1" "ns2" "ns3"}]
      (qc-pass! 100
                (prop/for-all [open-peers gen-nonempty-open-peers preferred (gen/one-of [(gen/return nil) gen-peer-id])]
                              (let [d (browser/choose-chain-state-transport {:open-peers open-peers :relay-only? false :wire-failed? false :preferred-peer-id preferred})
                                    open-infra (set (filter infra-peers open-peers))
                                    pool (if (seq open-infra) open-infra open-peers)]
                                (and (= :wire (:transport d)) (contains? pool (:peer-id d))
                                     (or (not (contains? pool preferred)) (= preferred (:peer-id d)))
                                     (false? (:fallback? d)) (nil? (:diagnose d))))))))

  (testing "when wire is closed or failed (and not relay-only), falls back to :http with counted :diagnose"
    (qc-pass! 100
              (prop/for-all [open-peers gen-open-peers wire-failed? gen/boolean]
                            (if (and (seq open-peers) (not wire-failed?))
                              true
                              (let [d (browser/choose-chain-state-transport
                                       {:open-peers open-peers :relay-only? false :wire-failed? wire-failed? :cause (when wire-failed? :rpc-timeout)})]
                                (and (= :http (:transport d)) (true? (:fallback? d))
                                     (= :fx/diagnose (get-in d [:diagnose :fx/type]))
                                     (= :chain-state-http-fallback (get-in d [:diagnose :reason])))))))))

(deftest choose-statusz-transport-generative-test
  (testing "explicit :relay-only? always chooses :http with zero false fallback alarms"
    (qc-pass! 100
              (prop/for-all [open-peers gen-open-peers target (gen/one-of [(gen/return nil) gen-peer-id]) wire-failed? gen/boolean]
                            (= {:transport :http :fallback? false :diagnose nil}
                               (select-keys (browser/choose-statusz-transport
                                             {:open-peers open-peers :target-peer-id target :relay-only? true :wire-failed? wire-failed?})
                                            [:transport :fallback? :diagnose])))))

  (testing "targets exact open peer over :wire; never silently substitutes a different peer for an explicit target"
    (qc-pass! 100
              (prop/for-all [open-peers gen-open-peers target gen-peer-id wire-failed? gen/boolean]
                            (let [d (browser/choose-statusz-transport
                                     {:open-peers open-peers :target-peer-id target :relay-only? false :wire-failed? wire-failed?})]
                              (if (and (contains? open-peers target) (not wire-failed?))
                                (= {:transport :wire :peer-id target :fallback? false :diagnose nil}
                                   (select-keys d [:transport :peer-id :fallback? :diagnose]))
                                (and (= :http (:transport d)) (true? (:fallback? d))
                                     (= :fx/diagnose (get-in d [:diagnose :fx/type]))
                                     (= :statusz-http-fallback (get-in d [:diagnose :reason]))
                                     (= target (get-in d [:diagnose :target-peer-id]))))))))

  (testing "when target-peer-id is nil and open-peers is non-empty, picks an open peer over :wire"
    (qc-pass! 100
              (prop/for-all [open-peers gen-nonempty-open-peers]
                            (let [d (browser/choose-statusz-transport {:open-peers open-peers :target-peer-id nil :relay-only? false :wire-failed? false})]
                              (and (= :wire (:transport d)) (contains? open-peers (:peer-id d)) (false? (:fallback? d)) (nil? (:diagnose d))))))))

(deftest rpc-request-builders-test
  (testing "build-chain-state-rpc-req and build-statusz-rpc-req build canonical :rpc-req frames"
    (is (= {:type :rpc-req :req-id "req-1" :op :chain-state :payload {:pubkey "aabbcc" :nonce "nonce-9"}}
           (select-keys (browser/build-chain-state-rpc-req "req-1" "aabbcc" "nonce-9") [:type :req-id :op :payload])))
    (is (= {:type :rpc-req :req-id "req-2" :op :statusz :payload {}}
           (select-keys (browser/build-statusz-rpc-req "req-2") [:type :req-id :op :payload]))))

  (testing "sign-wire-rpc-envelope produces Ed25519-authenticated :agent-event accepted by unwrap-authenticated-agent-event"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public-key kp))
          priv (:private-key kp)
          cs-req (browser/build-chain-state-rpc-req "cs-1" pub-hex "nonce-42")
          stz-req (browser/build-statusz-rpc-req "stz-1")
          rt #(:event (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/decode-wire (fressian/encode-wire %))))
          cs-signed (browser/sign-wire-rpc-envelope cs-req pub-hex priv)
          stz-signed (browser/sign-wire-rpc-envelope stz-req pub-hex priv)
          cs-u (rt cs-signed)
          stz-u (rt stz-signed)]
      (is (nil? (browser/sign-wire-rpc-envelope stz-req pub-hex nil)))
      (is (nil? (rt stz-req)))
      (is (= {:type :rpc-req :op :chain-state :req-id "cs-1" :payload {:pubkey pub-hex :nonce "nonce-42"} :sender (:from cs-signed)}
             (select-keys cs-u [:type :op :req-id :payload :sender])))
      (is (= {:type :rpc-req :op :statusz :req-id "stz-1" :sender (:from stz-signed)}
             (select-keys stz-u [:type :op :req-id :sender]))))))

(def ^:private gen-fallback-cause
  (gen/elements [:target-peer-not-open :wire-rpc-failed :rpc-timeout "wire-rpc-failed" "target-peer-not-open"]))

(deftest record-statusz-fallback-diagnostic-generative-test
  (testing "nil diagnose leaves diagnostics untouched (zero false fallback alarms)"
    (qc-pass! 100
              (prop/for-all [init-cnt (gen/choose 0 50)]
                            (let [diags {:statusz-http-fallback init-cnt}]
                              (= diags (browser/record-statusz-fallback-diagnostic diags nil))))))

  (testing "any statusz fallback diagnose increments counter AND preserves last_statusz_fallback cause + target_peer_id"
    (qc-pass! 100
              (prop/for-all [init-cnt (gen/choose 0 50) cause gen-fallback-cause target (gen/one-of [(gen/return nil) gen-peer-id])]
                            (let [diag (cond-> {:effect :diagnose :type :diagnose :reason :statusz-http-fallback :cause cause}
                                         (some? target) (assoc :target-peer-id target))
                                  out (browser/record-statusz-fallback-diagnostic {:statusz-http-fallback init-cnt} diag)
                                  expected-cause (if (keyword? cause) (name cause) (str cause))]
                              (and (= (inc init-cnt) (:statusz-http-fallback out))
                                   (= expected-cause (get-in out [:last_statusz_fallback :cause]))
                                   (= target (get-in out [:last_statusz_fallback :target_peer_id]))))))))

(deftest format-statusz-result-generative-test
  (testing "wire and explicit relay-only http results omit fallback_cause and set fallback false"
    (qc-pass! 100
              (prop/for-all [transport (gen/elements ["wire" "http"]) epoch (gen/choose 1 1000000)]
                            (let [out (browser/format-statusz-result {:epoch epoch} transport nil)]
                              (and (= {:ok true :transport transport :fallback false} (select-keys out [:ok :transport :fallback]))
                                   (not (contains? out :fallback_cause)))))))

  (testing "HTTP fallback results attach fallback true and canonical fallback_cause on BOTH no-open-peer and wire-failed paths"
    (qc-pass! 100
              (prop/for-all [open-peers gen-open-peers target gen-peer-id wire-failed? gen/boolean epoch (gen/choose 1 1000000)]
                            (let [d (browser/choose-statusz-transport {:open-peers open-peers :target-peer-id target :relay-only? false :wire-failed? wire-failed?})]
                              (if (= :wire (:transport d))
                                true
                                (let [diag (:diagnose d)
                                      ok-out (browser/format-statusz-result {:epoch epoch} "http" diag)
                                      err-out (browser/format-statusz-result {:ok false :error "HTTP 503"} "http" diag)
                                      exp-c (if wire-failed? "wire-rpc-failed" "target-peer-not-open")]
                                  (and (= {:ok true :transport "http" :fallback true :fallback_cause exp-c :target_peer_id target}
                                          (select-keys ok-out [:ok :transport :fallback :fallback_cause :target_peer_id]))
                                       (= {:ok false :transport "http" :fallback true :fallback_cause exp-c :error "HTTP 503"}
                                          (select-keys err-out [:ok :transport :fallback :fallback_cause :error]))))))))))

(deftest statusz-fallback-persistence-allowlist-test
  (testing "M1: allowed-persistence-key? and sanitize-state-for-persistence preserve statusz fallback diagnostics for getState()"
    (doseq [k [:statusz-http-fallback :chain-state-http-fallback :last_statusz_fallback :target_peer_id :cause]]
      (is (true? (browser/allowed-persistence-key? k))))
    (let [diags (browser/record-statusz-fallback-diagnostic
                 {:statusz-http-fallback 2}
                 {:effect :diagnose :type :diagnose :reason :statusz-http-fallback :cause :target-peer-not-open :target-peer-id "ns2"})
          sanitized (browser/sanitize-state-for-persistence {:light-state {:diagnostics diags}})]
      (is (= 3 (get-in sanitized [:light-state :diagnostics :statusz-http-fallback])))
      (is (= {:cause "target-peer-not-open" :target_peer_id "ns2"}
             (get-in sanitized [:light-state :diagnostics :last_statusz_fallback]))))))

(deftest statusz-probe-badge-transport-generative-test
  (testing "when BitechoLightNode.queryStatusz is wired, Relay Pool Health badge transport is always wire or true fallback cause (never direct-fetch)"
    (qc-pass! 100
              (prop/for-all [open-peers gen-open-peers target gen-peer-id wire-failed? gen/boolean epoch (gen/choose 1 1000000)]
                            (let [d1 (browser/choose-statusz-transport {:open-peers open-peers :target-peer-id target :relay-only? false})
                                  result (if (= :wire (:transport d1))
                                           (if wire-failed?
                                             (let [fb (browser/choose-statusz-transport {:open-peers open-peers :target-peer-id target :relay-only? false :wire-failed? true})]
                                               (browser/format-statusz-result {:epoch epoch} "http" (:diagnose fb)))
                                             (browser/format-statusz-result {:epoch epoch} "wire" nil))
                                           (browser/format-statusz-result {:epoch epoch} "http" (:diagnose d1)))
                                  bt (:transport result)
                                  bc (:fallback_cause result)]
                              (and (not= "direct-fetch" bc)
                                   (if (and (contains? (set open-peers) target) (not wire-failed?))
                                     (and (= "wire" bt) (nil? bc))
                                     (and (= "http" bt) (contains? #{"target-peer-not-open" "wire-rpc-failed"} bc)))))))))

(deftest choose-statusz-transport-prefers-infra-aggregators-prop-test
  (testing "When target-peer-id is nil and any infra aggregator (ns1..ns3) is open alongside standalone validators (node1..node3), choose-statusz-transport prefers ns1..ns3"
    (let [infra-set #{"ns1" "ns2" "ns3"}]
      (qc-pass! 60
                (prop/for-all [open-peers gen-nonempty-open-peers]
                              (let [d (browser/choose-statusz-transport {:open-peers open-peers :target-peer-id nil :relay-only? false :wire-failed? false})
                                    open-infra (set (filter infra-set open-peers))]
                                (and (= :wire (:transport d))
                                     (= (first (sort (if (seq open-infra) open-infra open-peers))) (:peer-id d)))))
                :seed 20261218))))
