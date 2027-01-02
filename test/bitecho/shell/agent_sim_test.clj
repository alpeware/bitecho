(ns bitecho.shell.agent-sim-test
  "Tests for the Light Agent Swarm Simulator pure builders and CLI parsers."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.envelope :as env2]
            [bitecho.shell.agent-sim :as sim]
            [bitecho.shell.mesh :as mesh]
            [bitecho.state-machine :as sm]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.core.async :as async]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.api :as api]))

(defn- setup-test-state
  "Constructs a clean state-machine test state with funded sender."
  [node-hex sender-hex initial-balance]
  (let [view (basalt/init-view [] 10 (java.util.Random. 42))
        cfg config/devnet-config]
    {:epoch 1
     :config cfg
     :node-pubkey node-hex
     :basalt-view view
     :ledger {sender-hex (account/map->AccountState {:balance initial-balance :seq 0 :deps []})}
     :epoch-burns {}
     :messages {}
     :message-epochs {}
     :epoch-to-messages {}
     :epoch-to-message-roles {}
     :contagion-known-ids #{}
     :delivered-set #{}
     :local-ready-set #{}
     :sieve-delivered-set #{}
     :received-echoes {}
     :received-readies {}
     :echo-vote-counts {}
     :ready-vote-counts {}
     :delivery-vote-counts {}
     :murmur-cache {:set #{} :queue clojure.lang.PersistentQueue/EMPTY}}))

(defspec ^{:doc "Property: build-gossip-envelope produces valid signed agent envelopes that survive serialization and deduct signaling burn from funded sender."}
  test-prop-gossip-envelope-roundtrip 50
  (prop/for-all [burn (gen/choose 100 2000)
                 payload-str (gen/not-empty gen/string-alphanumeric)]
                (let [sender-kp (crypto/generate-keypair)
                      sender-pub-hex (basalt/bytes->hex (:public sender-kp))
                      sender-priv-bytes (:private sender-kp)
                      node-kp (crypto/generate-keypair)
                      node-pub-hex (basalt/bytes->hex (:public node-kp))
                      payload-bytes (.getBytes ^String payload-str "UTF-8")
                      initial-bal 50000

                      envelope (sim/build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn)
                      frozen (fressian/encode-wire envelope)
                      thawed (fressian/decode-wire frozen)
                      unwrapped (:event (env2/unwrap-authenticated-agent-event-detailed thawed))

                      state (setup-test-state node-pub-hex sender-pub-hex initial-bal)
                      res (sm/handle-event state unwrapped)
                      st' (:state res)
                      msg-id (get-in unwrapped [:message :message-id])]
                  (and (some? unwrapped)
                       (= :receive-gossip (:type unwrapped))
                       (string? msg-id)
                       (not (str/blank? msg-id))
                       (= (get-in st' [:epoch-burns 1]) burn)
                       (= (get-in st' [:ledger sender-pub-hex :balance]) (- initial-bal burn))
                       (contains? (:contagion-known-ids st') msg-id)))))

(deftest test-multiple-gossip-envelopes-distinct-ids-accumulate-burn
  (testing "Multiple distinct gossip envelopes produce distinct message-ids, accept all into contagion-known-ids, and accumulate epoch burns"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub-hex (basalt/bytes->hex (:public sender-kp))
          sender-priv-bytes (:private sender-kp)
          node-kp (crypto/generate-keypair)
          node-pub-hex (basalt/bytes->hex (:public node-kp))
          burn 500
          initial-bal 50000
          init-st (setup-test-state node-pub-hex sender-pub-hex initial-bal)
          envelopes (mapv (fn [i]
                            (let [p (.getBytes (str "test-payload-" i) "UTF-8")]
                              (sim/build-gossip-envelope sender-pub-hex sender-priv-bytes p burn)))
                          (range 5))
          unwrapped-events (mapv #(:event (env2/unwrap-authenticated-agent-event-detailed (fressian/encode-wire %))) envelopes)
          msg-ids (mapv #(get-in % [:message :message-id]) unwrapped-events)]
      ;; 5 distinct non-blank message-ids
      (is (= 5 (count (distinct msg-ids))))
      (is (every? #(and (string? %) (not (str/blank? %))) msg-ids))
      ;; sequentially process all 5 events
      (let [final-st (reduce (fn [st evt]
                               (:state (sm/handle-event st evt)))
                             init-st
                             unwrapped-events)]
        (is (and (= (* 5 burn) (get-in final-st [:epoch-burns 1]))
                 (= (- initial-bal (* 5 burn)) (get-in final-st [:ledger sender-pub-hex :balance]))
                 (every? #(contains? (:contagion-known-ids final-st) %) msg-ids)))))))

(deftest test-transfer-gossip-envelope-e2e
  (testing "build-transfer-gossip-envelope produces valid transfer delivered via on-deliver"
    (let [sender-kp (crypto/generate-keypair)
          sender-pub-hex (basalt/bytes->hex (:public sender-kp))
          sender-priv-bytes (:private sender-kp)
          receiver-kp (crypto/generate-keypair)
          receiver-pub-hex (basalt/bytes->hex (:public receiver-kp))
          node-kp (crypto/generate-keypair)
          node-pub-hex (basalt/bytes->hex (:public node-kp))
          burn-amt 500
          transfer-amt 1000
          initial-bal 20000

          transfer-opts {:receiver receiver-pub-hex
                         :amount transfer-amt
                         :seq 1
                         :deps []
                         :network-uri "devnet.bitecho.org"}
          transfer-pack (sim/build-transfer-gossip-envelope sender-pub-hex sender-priv-bytes transfer-opts burn-amt)
          envelope (:envelope transfer-pack)
          signed-transfer (:transfer transfer-pack)
          thash (:transfer-hash transfer-pack)]

      (is (map? envelope))
      (is (= thash (account/transfer-hash signed-transfer)))

      ;; 1. Unpack envelope via mesh
      (let [unwrapped (:event (env2/unwrap-authenticated-agent-event-detailed (fressian/encode-wire envelope)))]
        (is (some? unwrapped))
        (is (= :receive-gossip (:type unwrapped)))

        ;; 2. Ingest gossip into state-machine (burn deducted)
        (let [st0 (setup-test-state node-pub-hex sender-pub-hex initial-bal)
              res1 (sm/handle-event st0 unwrapped)
              st1 (:state res1)
              msg-id (get-in unwrapped [:message :message-id])]
          (is (= (get-in st1 [:ledger sender-pub-hex :balance]) (- initial-bal burn-amt)))
          (is (= (get-in st1 [:epoch-burns 1]) burn-amt))

          ;; 3. Contagion delivery applies transfer to ledger
          (let [res2 (sm/handle-event st1 {:type :on-deliver
                                           :payload (get-in unwrapped [:message :payload])
                                           :message-id msg-id})
                st2 (:state res2)]
            (is (and (= (get-in st2 [:ledger receiver-pub-hex :balance]) transfer-amt)
                     (= (get-in st2 [:ledger sender-pub-hex :balance]) (- initial-bal burn-amt transfer-amt))
                     (= (get-in st2 [:ledger sender-pub-hex :seq]) 1)))
            (is (= (get-in st2 [:ledger sender-pub-hex :deps]) [thash]))))))))

(deftest test-home-set-envelope-roundtrip
  (testing "build-home-set-envelope produces valid signed agent registration"
    (let [agent-kp (crypto/generate-keypair)
          agent-pub-hex (basalt/bytes->hex (:public agent-kp))
          agent-priv-bytes (:private agent-kp)
          node-kp (crypto/generate-keypair)
          node-pub-hex (basalt/bytes->hex (:public node-kp))
          candidates [{:node-id "node-cand-1" :price 200}
                      {:node-id "node-cand-2" :price 200}
                      {:node-id "node-cand-3" :price 250}]
          price 250
          epoch 5
          envelope (sim/build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch)
          unwrapped (:event (env2/unwrap-authenticated-agent-event-detailed (fressian/encode-wire envelope)))
          st0 (assoc (setup-test-state node-pub-hex agent-pub-hex 10000)
                     :rotation-registry (env2-h/rot-reg-for {:pubkey-hex agent-pub-hex :privkey-bytes agent-priv-bytes}))
          res (sm/handle-event st0 unwrapped)
          st1 (:state res)]
      (is (and (some? unwrapped)
               (= :register-home-set (:type unwrapped))
               (= agent-pub-hex (:callee unwrapped))
               (= candidates (:candidates unwrapped))
               (= price (:price unwrapped))))
      (is (contains? (:home-sets st1) [agent-pub-hex epoch])))))

(deftest test-home-set-envelope-carries-ice-credentials-and-populates-handler
  (testing "build-home-set-envelope carries :ice-ufrag and :ice-pwd, verified by unwrap-authenticated-agent-event and populated on agent connection handler"
    (let [agent-kp (crypto/generate-keypair)
          agent-pub-hex (basalt/bytes->hex (:public agent-kp))
          agent-priv-bytes (:private agent-kp)
          candidates [{:node-id "node-cand-1" :price 200}]
          price 200
          epoch 1
          ufrag "agent-ice-ufrag"
          pwd "agent-ice-pwd"
          envelope (sim/build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch ufrag pwd)
          frozen (fressian/encode-wire envelope)
          unwrapped (:event (env2/unwrap-authenticated-agent-event-detailed frozen))]
      (is (and (some? unwrapped)
               (= :register-home-set (:type unwrapped))
               (= ufrag (:ice-ufrag unwrapped))
               (= pwd (:ice-pwd unwrapped))))
      ;; Test agent connection handler updates peer-ice-pwds atom and sets credentials on child node
      (let [shell-in (async/chan 10)
            shell-node {:network-in shell-in
                        :state-atom (atom {})}
            agent-conns (atom {})
            peer-ice-pwds (atom {})
            handler (mesh/make-agent-connection-handler shell-node agent-conns peer-ice-pwds)
            child-state (atom {:remote-ice-ufrag nil :remote-ice-pwd nil})
            child-callbacks (atom nil)
            mock-agent-node {:state-atom child-state
                             :callbacks child-callbacks
                             :running (atom true)}]
        (with-redefs [api/set-callbacks! (fn [_ cbs] (reset! child-callbacks cbs))
                      api/set-remote-ice-credentials! (fn [node u p]
                                                        (swap! (:state-atom node) assoc :remote-ice-ufrag u :remote-ice-pwd p))]
          (handler mock-agent-node)
          (let [on-msg (:on-message @child-callbacks)]
            (is (fn? on-msg))
            (on-msg {:payload frozen :channel-id 0})
            (is (= pwd (get @peer-ice-pwds ufrag)) "peer-ice-pwds atom must be updated with agent credentials")
            (is (= (:sender unwrapped) (get @peer-ice-pwds [:owner ufrag])) "peer-ice-pwds must record owner sender pubkey")
            (is (= ufrag (:remote-ice-ufrag @child-state)) "child node state must have remote-ice-ufrag")
            (is (= pwd (:remote-ice-pwd @child-state)) "child node state must have remote-ice-pwd")

            ;; 1. Non-:register-home-set event (e.g. :settle-intent with spoofed credentials) does NOT ingest
            (let [spoofed-ufrag "spoofed-ufrag"
                  spoofed-pwd "spoofed-pwd"
                  settle-payload {:type :settle-intent :payer agent-pub-hex :receiver "rec-pubkey" :amount 10
                                  :ice-ufrag spoofed-ufrag :ice-pwd spoofed-pwd}
                  settle-env (env2-h/wrap-v2 settle-payload agent-pub-hex agent-priv-bytes)]
              (on-msg {:payload (fressian/encode-wire settle-env) :channel-id 0})
              (is (nil? (get @peer-ice-pwds spoofed-ufrag)) "Non-:register-home-set event must NOT ingest credentials into peer-ice-pwds"))

            ;; 2. A second agent cannot overwrite/poison an existing ufrag owned by the first agent
            (let [agent2-kp (crypto/generate-keypair)
                  agent2-pub (basalt/bytes->hex (:public agent2-kp))
                  agent2-priv (:private agent2-kp)
                  malicious-env (sim/build-home-set-envelope agent2-pub agent2-priv candidates price epoch ufrag "poisoned-pwd")]
              (on-msg {:payload (fressian/encode-wire malicious-env) :channel-id 0})
              (is (= pwd (get @peer-ice-pwds ufrag)) "Second agent must NOT overwrite existing ufrag credentials")
              (is (= (:sender unwrapped) (get @peer-ice-pwds [:owner ufrag])) "Ownership must remain with first agent"))))))))

(deftest test-parse-sim-args
  (testing "parse-sim-args applies defaults when flags omitted"
    (let [args ["devnet/bootstrap.edn" ".ssh/keypair.edn"]
          parsed (sim/parse-sim-args args)]
      (is (and (= "devnet/bootstrap.edn" (:bootstrap-file parsed))
               (= ".ssh/keypair.edn" (:keypair-file parsed))
               (= 10 (get-in parsed [:opts :agents]))
               (= 30 (get-in parsed [:opts :messages]))))
      (is (= 500 (get-in parsed [:opts :burn])))))

  (testing "parse-sim-args parses explicit flags"
    (let [args ["bootstrap.edn" "keypair.edn" "--agents" "5" "--messages" "50" "--burn" "750"]
          parsed (sim/parse-sim-args args)]
      (is (and (= "bootstrap.edn" (:bootstrap-file parsed))
               (= "keypair.edn" (:keypair-file parsed))
               (= 5 (get-in parsed [:opts :agents]))
               (= 50 (get-in parsed [:opts :messages]))))
      (is (= 750 (get-in parsed [:opts :burn])))))

  (testing "parse-sim-args throws ex-info on missing positional arguments"
    (is (thrown? Exception (sim/parse-sim-args [])))
    (is (thrown? Exception (sim/parse-sim-args ["only-one.edn"])))))

(deftest test-parse-fund-args
  (testing "parse-fund-args applies defaults when optional flags are omitted"
    (let [args ["devnet/bootstrap.edn" ".ssh/custody.edn" "target-pubkey-hex" "1000000"]
          parsed (sim/parse-fund-args args)]
      (is (and (and (= "devnet/bootstrap.edn" (:bootstrap-file parsed))
                    (= ".ssh/custody.edn" (:keypair-file parsed))
                    (= "target-pubkey-hex" (:recipient parsed)))
               (and (= 1000000 (:amount parsed))
                    (= 1 (get-in parsed [:opts :seq]))
                    (= [] (get-in parsed [:opts :deps])))
               (= 100 (get-in parsed [:opts :burn]))))))

  (testing "parse-fund-args parses explicit flags"
    (let [args ["bootstrap.edn" "keypair.edn" "target-hex" "50000"
                "--seq" "3" "--deps" "[\"hash-1\" \"hash-2\"]" "--burn" "250"]
          parsed (sim/parse-fund-args args)]
      (is (and (= "bootstrap.edn" (:bootstrap-file parsed))
               (= "keypair.edn" (:keypair-file parsed))
               (= "target-hex" (:recipient parsed))
               (= 50000 (:amount parsed))
               (= 3 (get-in parsed [:opts :seq]))
               (= ["hash-1" "hash-2"] (get-in parsed [:opts :deps]))))
      (is (= 250 (get-in parsed [:opts :burn])))))

  (testing "parse-fund-args parses short flags"
    (let [args ["bootstrap.edn" "keypair.edn" "target-hex" "20000"
                "-s" "7" "-d" "[\"hash-prev\"]" "-b" "150"]
          parsed (sim/parse-fund-args args)]
      (is (and (= 7 (get-in parsed [:opts :seq]))
               (= ["hash-prev"] (get-in parsed [:opts :deps]))
               (= 150 (get-in parsed [:opts :burn]))))))

  (testing "parse-fund-args throws ex-info on missing positional arguments"
    (is (thrown? Exception (sim/parse-fund-args [])))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn"])))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn"])))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn" "target-hex"]))))

  (testing "parse-fund-args throws ex-info on invalid amount or flags"
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn" "target-hex" "not-a-number"])))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn" "target-hex" "-100"])))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn" "target-hex" "1000" "--unknown" "foo"])))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn" "target-hex" "1000" "--seq"]))))

  (testing "parse-fund-args auto-decodes ech1 Bech32m address to SPKI hex and rejects invalid ech1 address"
    (let [parsed (sim/parse-fund-args ["b.edn" "k.edn"
                                       "ech1y0eqznlurppea0u8xxa8jphsxc5vxd4jyvnlj8c7epeemrjhps7sjwt8xg"
                                       "100000"])]
      (is (= "302a300506032b657003210023f2014ffc18439ebf8731ba7906f03628c336b22327f91f1ec8739d8e570c3d"
             (:recipient parsed)))
      (is (= 100000 (:amount parsed))))
    (is (thrown? Exception (sim/parse-fund-args ["b.edn" "k.edn" "ech1invalidchecksum000" "100000"])))))
