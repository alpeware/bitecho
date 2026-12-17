(ns bitecho.bip-a-wave1b-relay-hardening-test
  "BIP-A Wave 1b (`U6`, `U7`, `U13`) — Strict TDD RED->GREEN Acceptance Suite (Rules 1, 2, 5, 6):
   1. `U6-1`: 3-tier broadcast ring isolation (`:tier/circle`, `:tier/paid`, `:tier/lobby`) so lobby floods
      evict 0 Circle/Paid broadcasts, plus `<= 16 KiB` lobby payload cap.
   2. `U6-2`: Separate `:inboxes` byte ceiling vs broadcast tiers so stranger inbox floods cannot evict
      Circle/Paid broadcasts.
   3. `U6-3`: Strictly bounded `:seen-ids` (`<= :max-seen-ids`) with O(1) FIFO eviction + counted
      `:seen-ids-evicted` diagnostic.
   4. `U7-1`: Relay balance pre-check + per-epoch `:pending-burn-by-sender` reservation stopping 0-ECH
      forged `:burn-amount 100` and same-epoch balance double-spend bursts, plus post-faucet lag fallback.
   5. `U7-2`: Non-`:receive-gossip` consensus event allowlist (rejects arbitrary unknown event types).
   6. `U7-3`: Unsolicited `p2p-relay-eligible?` (`:p2p-offer`, `:sealed-message`) stranger burst cap.
   7. `U13-1`: Shell ingress rate-limiting parity on `POST /relay/v1/send` and `GET /statusz`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-core]
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]))

(defn- make-test-identity
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :privkey-bytes (:private-key kp)}))

(defn- make-signed-broadcast-gossip
  [sender-id subnet-id burn-amt text]
  (let [st0 (-> (light-core/init-light-state (:identity sender-id)
                                             {:subnet-id subnet-id
                                              :epoch 10
                                              :economy-enabled? false})
                (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
        res (light-core/prepare-broadcast st0
                                          {"subnet_id" subnet-id
                                           "text" text
                                           "burn" burn-amt}
                                          (:privkey-bytes sender-id))]
    (first (:net-envelopes res))))

(defn- make-signed-p2p-offer
  [sender-id recipient-hex seq-n payload-pad]
  (let [inner {:bitecho/type :p2p-offer
               :type :p2p-offer
               :sender (:pubkey-hex sender-id)
               :recipient recipient-hex
               :session-id (str "sess-" seq-n)
               :pad payload-pad}
        inner-bytes (fressian/encode-canonical inner)
        ev {:type :receive-gossip
            :message {:sender (:pubkey-hex sender-id)
                      :recipient recipient-hex
                      :payload inner-bytes
                      :burn-amount 0
                      :message-id (basalt/bytes->hex (crypto/sha256 inner-bytes))}}
        sig-bytes (crypto/sign (:privkey-bytes sender-id)
                               (crypto/canonical-signing-bytes [(:pubkey-hex sender-id)
                                                                (crypto/canonicalize-agent-event ev)]))]
    {:agent-pubkey (:pubkey-hex sender-id)
     :sender (:pubkey-hex sender-id)
     :recipient recipient-hex
     :event ev
     :signature (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))}))

(defn- make-signed-unknown-event
  [sender-id seq-n]
  (let [ev {:type :arbitrary-unfunded-spam
            :nonce seq-n
            :data "zero-burn-validator-amplification"}
        sig-bytes (crypto/sign (:privkey-bytes sender-id)
                               (crypto/canonical-signing-bytes [(:pubkey-hex sender-id)
                                                                (crypto/canonicalize-agent-event ev)]))]
    {:agent-pubkey (:pubkey-hex sender-id)
     :sender (:pubkey-hex sender-id)
     :event ev
     :signature (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))}))

(deftest u6-1-three-tier-broadcast-ring-isolation-and-lobby-payload-cap-test
  (testing "U6-1: 300-message zero-burn lobby flood evicts 0 Circle or Paid broadcasts"
    (let [circle-member (make-test-identity "u6-circle-member")
          paid-member (make-test-identity "u6-paid-member")
          st0 (relay/init-relay-state {:max-broadcast-size 256
                                       :max-circle-broadcast-size 64
                                       :max-paid-broadcast-size 64
                                       :max-lobby-broadcast-size 32
                                       :max-lobby-payload-bytes 16384
                                       :subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                                             :allowlist #{(:pubkey-hex circle-member)}}}})
          st1 (reduce (fn [st i]
                        (let [env (make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 (str "circle-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 1000 i)})]
                          (is (:ok? r))
                          (:state r)))
                      st0
                      (range 10))
          st2 (reduce (fn [st i]
                        (let [env (make-signed-broadcast-gossip paid-member "devnet.bitecho.org" 100 (str "paid-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 2000 i)})]
                          (is (:ok? r))
                          (:state r)))
                      st1
                      (range 10))
          st3 (reduce (fn [st i]
                        (let [stranger (make-test-identity (str "u6-stranger-" i))
                              env (make-signed-broadcast-gossip stranger "bitecho.org/welcome-01" 0 (str "lobby-flood-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 3000 i)})]
                          (:state r)))
                      st2
                      (range 300))
          all-bcasts (or (when (map? (:broadcast-tiers st3))
                           (concat (get-in st3 [:broadcast-tiers :tier/circle] [])
                                   (get-in st3 [:broadcast-tiers :tier/paid] [])
                                   (get-in st3 [:broadcast-tiers :tier/lobby] [])))
                         (:broadcasts st3))
          circle-kept (filter #(= "bitecho.org/team" (:subnet-id %)) all-bcasts)
          paid-kept (filter #(= "devnet.bitecho.org" (:subnet-id %)) all-bcasts)
          lobby-kept (filter #(= "bitecho.org/welcome-01" (:subnet-id %)) all-bcasts)]
      (is (= 10 (count circle-kept)) "Lobby flood MUST evict 0 Circle broadcasts")
      (is (= 10 (count paid-kept)) "Lobby flood MUST evict 0 Paid broadcasts")
      (is (<= (count lobby-kept) 32) "Lobby ring MUST stay bounded to its own tier cap")))

  (testing "U6-1b: Lobby broadcasts exceeding 16 KiB fail closed with :lobby-payload-too-large"
    (let [stranger (make-test-identity "u6-oversize-lobby")
          st0 (relay/init-relay-state {:max-lobby-payload-bytes 16384})
          inner {:bitecho/type :p2p-broadcast
                 :type :p2p-broadcast
                 :subnet-id "bitecho.org/welcome-01"
                 :sender (:pubkey-hex stranger)
                 :seq 1
                 :text (apply str (repeat 20000 "x"))}
          inner-bytes (fressian/encode-canonical inner)
          ev {:type :receive-gossip
              :subnet-id "bitecho.org/welcome-01"
              :message {:sender (:pubkey-hex stranger)
                        :payload inner-bytes
                        :burn-amount 0
                        :message-id (basalt/bytes->hex (crypto/sha256 inner-bytes))}}
          sig-bytes (crypto/sign (:privkey-bytes stranger)
                                 (crypto/canonical-signing-bytes [(:pubkey-hex stranger)
                                                                  (crypto/canonicalize-agent-event ev)]))
          env {:agent-pubkey (:pubkey-hex stranger)
               :sender (:pubkey-hex stranger)
               :subnet-id "bitecho.org/welcome-01"
               :event ev
               :signature (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))}
          r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 5000})]
      (is (false? (:ok? r)))
      (is (= :lobby-payload-too-large (:error r)))
      (is (some #(= :lobby-payload-too-large (:reason %)) (:effects r))))))

(deftest u6-2-separate-inbox-byte-ceiling-does-not-evict-broadcasts-test
  (testing "U6-2: Stranger inbox byte flood evicts 0 Circle/Paid broadcasts"
    (let [circle-member (make-test-identity "u6-2-circle")
          recipient (make-test-identity "u6-2-victim")
          st0 (relay/init-relay-state {:max-total-queued-bytes 8192
                                       :max-inbox-queued-bytes 4096
                                       :max-unsolicited-p2p-per-sender 100
                                       :subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                                             :allowlist #{(:pubkey-hex circle-member)}}}})
          circle-env (make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 "important-circle-msg")
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope circle-env :now-ms 1000})
          _ (is (:ok? r1))
          st2 (reduce (fn [st i]
                        (let [sender (make-test-identity (str "u6-2-inbox-flood-" i))
                              offer (make-signed-p2p-offer sender (:pubkey-hex recipient) i (apply str (repeat 1200 "a")))
                              r (relay/reduce-relay st {:type :relay-submit :envelope offer :now-ms (+ 2000 i)})]
                          (:state r)))
                      (:state r1)
                      (range 12))
          circle-kept (if (map? (:broadcast-tiers st2))
                        (get-in st2 [:broadcast-tiers :tier/circle] [])
                        (filter #(= "bitecho.org/team" (:subnet-id %)) (:broadcasts st2)))]
      (is (= 1 (count circle-kept)) "Inbox byte cap pressure MUST NOT evict Circle broadcasts"))))

(deftest u6-3-bounded-seen-ids-and-counted-evictions-test
  (testing "U6-3: :seen-ids and :seen-id-order stay <= :max-seen-ids and count :seen-ids-evicted"
    (let [st0 (relay/init-relay-state {:max-seen-ids 32})
          st1 (reduce (fn [st i]
                        (let [sender (make-test-identity (str "u6-3-s-" i))
                              env (make-signed-broadcast-gossip sender "bitecho.org/welcome-01" 0 (str "m-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 1000 i)})]
                          (:state r)))
                      st0
                      (range 60))]
      (is (<= (count (:seen-ids st1)) 32))
      (is (<= (count (:seen-id-order st1)) 32))
      (is (pos? (get-in st1 [:diagnostics :seen-ids-evicted] 0))))))

(deftest u7-1-relay-balance-precheck-and-pending-burn-reservation-test
  (testing "U7-1a: 0-ECH stranger forging :burn-amount 100 is rejected at relay with 0 replication/validator forward"
    (let [stranger (make-test-identity "u7-zero-bal-stranger")
          st0 (relay/init-relay-state {:cached-chain-state {:epoch 10
                                                            :balances {(:pubkey-hex stranger) 0}}})
          env (make-signed-broadcast-gossip stranger "devnet.bitecho.org" 100 "forged-burn-spam")
          r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 10000})]
      (is (false? (:ok? r)))
      (is (= :insufficient-balance-at-relay (:error r)))
      (is (not (relay/should-replicate-to-peers? r {:replicated? false})))
      (is (not-any? #(= :forward-to-validators (:effect %)) (:effects r)))
      (is (not-any? #(= :forward-to-agents (:effect %)) (:effects r)))
      (is (some #(= :insufficient-balance-at-relay (:reason %)) (:effects r)))))

  (testing "U7-1b: Same-epoch pending-burn reservation blocks 100-ECH sender from firing 3x concurrent 100-ECH bursts"
    (let [funded (make-test-identity "u7-100-ech-sender")
          st0 (relay/init-relay-state {:cached-chain-state {:epoch 10
                                                            :balances {(:pubkey-hex funded) 100}}})
          env1 (make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-1")
          env2 (make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-2")
          env3 (make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-3")
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope env1 :now-ms 10001})
          r2 (relay/reduce-relay (:state r1) {:type :relay-submit :envelope env2 :now-ms 10002})
          r3 (relay/reduce-relay (:state r2) {:type :relay-submit :envelope env3 :now-ms 10003})]
      (is (true? (:ok? r1)) "1st 100-ECH burn should succeed")
      (is (false? (:ok? r2)) "2nd concurrent 100-ECH burn in same epoch MUST fail closed")
      (is (= :insufficient-balance-at-relay (:error r2)))
      (is (false? (:ok? r3)) "3rd concurrent 100-ECH burn in same epoch MUST fail closed")
      ;; Once finalized chain-state advances to epoch 11 with refreshed balance, pending burn clears
      (let [st-ep11 (assoc (:state r3) :cached-chain-state {:epoch 11
                                                            :balances {(:pubkey-hex funded) 100}})
            env4 (make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-4-ep11")
            r4 (relay/reduce-relay st-ep11 {:type :relay-submit :envelope env4 :now-ms 10004})]
        (is (true? (:ok? r4)) "After epoch advances, refreshed balance admits new burn"))))

  (testing "U7-1c: Post-faucet lag fallback admits sender when Spend-DAC / balance proof is present"
    (let [newcomer (make-test-identity "u7-faucet-newcomer")
          st0 (relay/init-relay-state {:cached-chain-state {:epoch 10
                                                            :balances {(:pubkey-hex newcomer) 0}}})
          env (make-signed-broadcast-gossip newcomer "devnet.bitecho.org" 100 "post-faucet-msg")
          r (relay/reduce-relay st0 {:type :relay-submit
                                     :envelope env
                                     :balance-proof-verified? true
                                     :now-ms 10005})]
      (is (true? (:ok? r)) "Verified balance-proof / Spend-DAC fallback admits post-faucet newcomer"))))

(deftest u7-2-non-gossip-event-allowlist-test
  (testing "U7-2: Arbitrary unknown non-gossip event type fails closed and NEVER forwards to validators"
    (let [stranger (make-test-identity "u7-unknown-ev-stranger")
          st0 (relay/init-relay-state)
          env (make-signed-unknown-event stranger 1)
          r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 10000})]
      (is (false? (:ok? r)))
      (is (= :unsupported-relay-event-type (:error r)))
      (is (not-any? #(= :forward-to-validators (:effect %)) (:effects r)))
      (is (some #(= :unsupported-relay-event-type (:reason %)) (:effects r)))))

  (testing "U7-2b: Live light-node/consensus event types (:register-home-set, :query-chain-state, :receive-offer-header) are allowlisted"
    (doseq [ev-type [:register-home-set :query-chain-state :receive-offer-header
                     :vault-create :vault-spend-dac-issue :bounty-create :lock-intent :p2p-encrypted-broadcast]]
      (is (contains? relay/allowed-relay-event-types ev-type)
          (str "Expected allowlisted event type: " ev-type)))))

(deftest u7-3-unsolicited-p2p-stranger-burst-cap-test
  (testing "U7-3: Unsolicited :p2p-offer flood from 0-ECH stranger is capped at :max-unsolicited-p2p-per-sender"
    (let [stranger (make-test-identity "u7-p2p-flooder")
          target (make-test-identity "u7-p2p-target")
          st0 (relay/init-relay-state {:max-unsolicited-p2p-per-sender 4
                                       :unsolicited-p2p-window-ms 60000})
          results (loop [i 0 st st0 acc []]
                    (if (= i 8)
                      acc
                      (let [offer (make-signed-p2p-offer stranger (:pubkey-hex target) i "hi")
                            r (relay/reduce-relay st {:type :relay-submit :envelope offer :now-ms (+ 10000 i)})]
                        (recur (inc i) (:state r) (conj acc r)))))
          accepted (count (filter :ok? results))
          rejected (filter #(not (:ok? %)) results)]
      (is (= 4 accepted) "Exactly 4 unsolicited P2P offers allowed in window")
      (is (= 4 (count rejected)) "Excess unsolicited P2P offers rejected fail-closed")
      (is (every? #(= :unsolicited-p2p-rate-limited (:error %)) rejected))))

  (testing "U7-3b (Axiom 1b M1): :unsolicited-p2p-counts stays strictly <= :max-tracked-p2p-senders under Sybil keypair rotation"
    (let [target (make-test-identity "u7-sybil-target")
          st0 (relay/init-relay-state {:max-unsolicited-p2p-per-sender 4
                                       :max-tracked-p2p-senders 8
                                       :unsolicited-p2p-window-ms 60000})
          st1 (reduce (fn [st i]
                        (let [sybil (make-test-identity (str "u7-sybil-" i))
                              offer (make-signed-p2p-offer sybil (:pubkey-hex target) i "hi")
                              r (relay/reduce-relay st {:type :relay-submit :envelope offer :now-ms (+ 10000 i)})]
                          (:state r)))
                      st0
                      (range 24))]
      (is (<= (count (:unsolicited-p2p-counts st1)) 8))
      (is (<= (count (:unsolicited-p2p-order st1)) 8))
      (is (pos? (get-in st1 [:diagnostics :unsolicited-p2p-senders-evicted] 0))))))

#?(:clj
   (deftest u13-1-full-node-send-and-statusz-rate-limit-wiring-test
     (testing "U13-1: full_node_main.cljs wires rate limiting on both POST /relay/v1/send and GET /statusz"
       (let [src (slurp "src/bitecho/full_node_main.cljs")
             send-idx (.indexOf src "(= clean-path \"/relay/v1/send\")")
             poll-idx (.indexOf src "(= clean-path \"/relay/v1/poll\")")
             send-block (when (and (pos? send-idx) (> poll-idx send-idx))
                          (.substring src send-idx poll-idx))
             statusz-idx (.indexOf src "(= clean-path \"/statusz\")")
             status-idx (.indexOf src "(= clean-path \"/status\")")
             statusz-block (when (and (pos? statusz-idx) (> status-idx statusz-idx))
                             (.substring src statusz-idx status-idx))]
         (is (some? send-block))
         (is (str/includes? (str send-block) "defense/evaluate-request")
             "POST /relay/v1/send MUST call defense/evaluate-request")
         (is (some? statusz-block))
         (is (or (str/includes? (str statusz-block) "defense/evaluate-request")
                 (str/includes? (str statusz-block) "check-status-rate-limit"))
             "GET /statusz MUST be rate-limited")))))

(deftest prop-u6-lobby-flood-never-evicts-circle-broadcasts
  (testing "Generative U6 invariant: arbitrary lobby floods never evict Circle broadcasts"
    (let [res (tc/quick-check
               20
               (prop/for-all
                [n-circle (gen/choose 1 8)
                 n-lobby (gen/choose 10 40)]
                (let [member (make-test-identity "prop-u6-member")
                      st0 (relay/init-relay-state {:max-circle-broadcast-size 16
                                                   :max-lobby-broadcast-size 8
                                                   :max-broadcast-size 16
                                                   :subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                                                         :allowlist #{(:pubkey-hex member)}}}})
                      st1 (reduce (fn [st i]
                                    (:state (relay/reduce-relay st {:type :relay-submit
                                                                    :envelope (make-signed-broadcast-gossip member "bitecho.org/team" 0 (str "c-" i))
                                                                    :now-ms (+ 1000 i)})))
                                  st0
                                  (range n-circle))
                      st2 (reduce (fn [st i]
                                    (let [s (make-test-identity (str "prop-u6-l-" i))]
                                      (:state (relay/reduce-relay st {:type :relay-submit
                                                                      :envelope (make-signed-broadcast-gossip s "bitecho.org/welcome-01" 0 (str "l-" i))
                                                                      :now-ms (+ 5000 i)}))))
                                  st1
                                  (range n-lobby))
                      circle-kept (if (map? (:broadcast-tiers st2))
                                    (get-in st2 [:broadcast-tiers :tier/circle] [])
                                    (filter #(= "bitecho.org/team" (:subnet-id %)) (:broadcasts st2)))]
                  (= n-circle (count circle-kept)))))]
      (is (:pass? res) (pr-str res)))))
