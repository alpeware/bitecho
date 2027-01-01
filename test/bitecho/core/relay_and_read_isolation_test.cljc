(ns bitecho.core.relay-and-read-isolation-test
  "Canonical domain test suite: subnet relay hardening, read isolation, directory/speak gating, broadcast encryption, and circles on subnets."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            [bitecho.memento.constants :as mem-const]
            [bitecho.shell.browser :as browser]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.crypto.key-provider :as kp])
            #?(:cljs [goog.object :as gobj])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])))

;; =============================================================================
;; Section: bip_a_wave1b_relay_hardening
;; =============================================================================

(defn- make-signed-p2p-offer
  [sender-id recipient-hex seq-n payload-pad]
  (let [inner {:bitecho/type :p2p-offer
               :type :p2p-offer
               :sender (:principal-id sender-id)
               :recipient recipient-hex
               :session-id (str "sess-" seq-n)
               :pad payload-pad}
        inner-bytes (fressian/encode-canonical inner)
        ev {:type :receive-gossip
            :subnet-id "global"
            :message {:sender (:principal-id sender-id)
                      :recipient recipient-hex
                      :payload inner-bytes
                      :burn-amount 0
                      :message-id (basalt/bytes->hex (crypto/sha256 inner-bytes))}}]
    (env2-h/wrap-v2 ev (:pubkey-hex sender-id) (:privkey-bytes sender-id))))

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
    (let [circle-member (env2-h/make-relay-identity "u6-circle-member")
          paid-member (env2-h/make-relay-identity "u6-paid-member")
          st0 (relay/init-relay-state {:max-broadcast-size 256
                                       :max-circle-broadcast-size 64
                                       :max-paid-broadcast-size 64
                                       :max-lobby-broadcast-size 32
                                       :max-lobby-payload-bytes 16384
                                       :subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                                             :allowlist #{(:pubkey-hex circle-member) (:principal-id circle-member)}}}})
          st1 (reduce (fn [st i]
                        (let [env (env2-h/make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 (str "circle-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 1000 i)})]
                          (is (:ok? r))
                          (:state r)))
                      st0
                      (range 10))
          st2 (reduce (fn [st i]
                        (let [env (env2-h/make-signed-broadcast-gossip paid-member "devnet.bitecho.org" 100 (str "paid-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 2000 i)})]
                          (is (:ok? r))
                          (:state r)))
                      st1
                      (range 10))
          st3 (reduce (fn [st i]
                        (let [stranger (env2-h/make-relay-identity (str "u6-stranger-" i))
                              env (env2-h/make-signed-broadcast-gossip stranger "bitecho.org/welcome-01" 0 (str "lobby-flood-" i))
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
    (let [stranger (env2-h/make-relay-identity "u6-oversize-lobby")
          st0 (relay/init-relay-state {:max-lobby-payload-bytes 16384})
          inner {:bitecho/type :p2p-broadcast
                 :type :p2p-broadcast
                 :subnet-id "bitecho.org/welcome-01"
                 :sender (:principal-id stranger)
                 :seq 1
                 :text (apply str (repeat 20000 "x"))}
          inner-bytes (fressian/encode-canonical inner)
          ev {:type :receive-gossip
              :subnet-id "bitecho.org/welcome-01"
              :message {:sender (:principal-id stranger)
                        :payload inner-bytes
                        :burn-amount 0
                        :message-id (basalt/bytes->hex (crypto/sha256 inner-bytes))}}
          env (env2-h/wrap-v2 ev (:pubkey-hex stranger) (:privkey-bytes stranger))
          r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 5000})]
      (is (and (false? (:ok? r))
               (= :lobby-payload-too-large (:error r))
               (some #(= :lobby-payload-too-large (:reason %)) (:effects r)))))))

(deftest u6-2-separate-inbox-byte-ceiling-does-not-evict-broadcasts-test
  (testing "U6-2: Stranger inbox byte flood evicts 0 Circle/Paid broadcasts"
    (let [circle-member (env2-h/make-relay-identity "u6-2-circle")
          recipient (env2-h/make-relay-identity "u6-2-victim")
          st0 (relay/init-relay-state {:max-total-queued-bytes 65536
                                       :max-inbox-queued-bytes 32768
                                       :max-unsolicited-p2p-per-sender 100
                                       :subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                                             :allowlist #{(:pubkey-hex circle-member) (:principal-id circle-member)}}}})
          circle-env (env2-h/make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 "important-circle-msg")
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope circle-env :now-ms 1000})
          _ (is (:ok? r1))
          st2 (reduce (fn [st i]
                        (let [sender (env2-h/make-relay-identity (str "u6-2-inbox-flood-" i))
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
                        (let [sender (env2-h/make-relay-identity (str "u6-3-s-" i))
                              env (env2-h/make-signed-broadcast-gossip sender "bitecho.org/welcome-01" 0 (str "m-" i))
                              r (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 1000 i)})]
                          (:state r)))
                      st0
                      (range 60))]
      (is (and (<= (count (:seen-ids st1)) 32)
               (<= (count (:seen-id-order st1)) 32)
               (pos? (get-in st1 [:diagnostics :seen-ids-evicted] 0)))))))

(deftest u7-1-relay-balance-precheck-and-pending-burn-reservation-test
  (testing "U7-1a: 0-ECH stranger forging :burn-amount 100 is rejected at relay with 0 replication/validator forward"
    (let [stranger (env2-h/make-relay-identity "u7-zero-bal-stranger")
          st0 (relay/init-relay-state {:cached-chain-state {:epoch 10
                                                            :balances {(:pubkey-hex stranger) 0
                                                                       (:principal-id stranger) 0}}})
          env (env2-h/make-signed-broadcast-gossip stranger "devnet.bitecho.org" 100 "forged-burn-spam")
          r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 10000})]
      (is (and (false? (:ok? r))
               (= :insufficient-balance-at-relay (:error r))
               (not (relay/should-replicate-to-peers? r {:replicated? false}))
               (not-any? #(= :validators (:to %)) (:effects r))
               (not-any? #(= :agents (:to %)) (:effects r))))
      (is (some #(= :insufficient-balance-at-relay (:reason %)) (:effects r)))))

  (testing "U7-1b: Same-epoch pending-burn reservation blocks 100-ECH sender from firing 3x concurrent 100-ECH bursts"
    (let [funded (env2-h/make-relay-identity "u7-100-ech-sender")
          st0 (relay/init-relay-state {:cached-chain-state {:epoch 10
                                                            :balances {(:pubkey-hex funded) 100
                                                                       (:principal-id funded) 100}}})
          env1 (env2-h/make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-1")
          env2 (env2-h/make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-2")
          env3 (env2-h/make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-3")
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope env1 :now-ms 10001})
          r2 (relay/reduce-relay (:state r1) {:type :relay-submit :envelope env2 :now-ms 10002})
          r3 (relay/reduce-relay (:state r2) {:type :relay-submit :envelope env3 :now-ms 10003})]
      (is (true? (:ok? r1)) "1st 100-ECH burn should succeed")
      (is (false? (:ok? r2)) "2nd concurrent 100-ECH burn in same epoch MUST fail closed")
      (is (= :insufficient-balance-at-relay (:error r2)))
      (is (false? (:ok? r3)) "3rd concurrent 100-ECH burn in same epoch MUST fail closed")
      ;; Once finalized chain-state advances to epoch 11 with refreshed balance, pending burn clears
      (let [st-ep11 (assoc (:state r3) :cached-chain-state {:epoch 11
                                                            :balances {(:pubkey-hex funded) 100
                                                                       (:principal-id funded) 100}})
            env4 (env2-h/make-signed-broadcast-gossip funded "devnet.bitecho.org" 100 "msg-4-ep11")
            r4 (relay/reduce-relay st-ep11 {:type :relay-submit :envelope env4 :now-ms 10004})]
        (is (true? (:ok? r4)) "After epoch advances, refreshed balance admits new burn"))))

  (testing "U7-1c: Post-faucet lag fallback admits sender when Spend-DAC / balance proof is present"
    (let [newcomer (env2-h/make-relay-identity "u7-faucet-newcomer")
          st0 (relay/init-relay-state {:cached-chain-state {:epoch 10
                                                            :balances {(:pubkey-hex newcomer) 0}}})
          env (env2-h/make-signed-broadcast-gossip newcomer "devnet.bitecho.org" 100 "post-faucet-msg")
          r (relay/reduce-relay st0 {:type :relay-submit
                                     :envelope env
                                     :balance-proof-verified? true
                                     :now-ms 10005})]
      (is (true? (:ok? r)) "Verified balance-proof / Spend-DAC fallback admits post-faucet newcomer"))))

(deftest u7-2-non-gossip-event-allowlist-test
  (testing "U7-2: Arbitrary unknown spam, un-gossiped outer broadcasts, and validator-internal event types fail closed and NEVER forward"
    (let [stranger (env2-h/make-relay-identity "u7-unknown-ev-stranger")
          st0 (relay/init-relay-state {:min-signaling-burn 100
                                       :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist :allowlist #{}}}})
          sign-ev (fn [ev]
                    (let [pk (:pubkey-hex stranger)
                          sig (crypto/sign (:privkey-bytes stranger)
                                           (crypto/canonical-signing-bytes [pk (crypto/canonicalize-agent-event ev)]))]
                      {:agent-pubkey pk
                       :sender pk
                       :event ev
                       :signature (if (string? sig) sig (basalt/bytes->hex sig))}))]
      (doseq [env (cons (make-signed-unknown-event stranger 1)
                        (map sign-ev
                             [{:type :broadcast :subnet-id "chat/simon-nexus-axiom" :text "outer-bypass"}
                              {:type :p2p-broadcast :subnet-id "chat/simon-nexus-axiom" :text "outer-bypass"}
                              {:type :p2p-encrypted-broadcast :subnet-id "chat/simon-nexus-axiom" :key-epoch 1}
                              {:type :cold-root-recovery :nonce 1}
                              {:type :sieve-echo :nonce 1}]))]
        (let [r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 10000})]
          (is (false? (:ok? r)) (str "Expected fail-closed rejection for outer " (get-in env [:event :type])))
          (is (and (contains? #{:unsupported-relay-event-type :env2-v1-wire-retired} (:error r))
                   (not-any? #(= :validators (:to %)) (:effects r))
                   (not-any? #(= :agents (:to %)) (:effects r))))
          (is (some #(contains? #{:unsupported-relay-event-type :env2-v1-wire-retired} (:reason %)) (:effects r)))))))

  (testing "U7-2b: Live light-node/consensus event types forward strictly validator-only with ZERO broadcast-ring or inbox pollution (while directed :receive-offer-header routes to callee inbox, never broadcast)"
    (let [agent (env2-h/make-relay-identity "u7-2b-agent")
          callee (env2-h/make-relay-identity "u7-2b-callee")
          st0 (relay/init-relay-state)
          pk (:pubkey-hex agent)
          callee-pk (:pubkey-hex callee)
          sk (:privkey-bytes agent)
          sign-ev (fn [ev]
                    (let [clean (dissoc ev :sender :sender-pubkey-bytes :rng "sender" "sender-pubkey-bytes" "rng")]
                      (env2-h/wrap-v2 clean pk sk)))
          validator-envs [(env2-h/upgrade-env (hub-sync/build-chain-state-query-envelope pk sk {:epoch 10 :nonce "qcs-1"}) sk)
                          (env2-h/upgrade-env (hub-session/build-home-set-envelope pk sk ["node1" "node2"] 10 10) sk)
                          (sign-ev {:type :submit-vouchers :vouchers [] :epoch 10})
                          (sign-ev {:type :signaling-burn :sender pk :burn 100})
                          (sign-ev {:type :lock-intent :escrow-id "e1" :payer pk :receiver pk :amount 10 :epoch 10})
                          (sign-ev {:type :vault-create :vault-id "v1" :balance 100})
                          (sign-ev {:type :bounty-create :bounty-id "b1" :amount 100})
                          (sign-ev {:type :rpc-req :req-id "r1" :op :statusz})]
          offer-hdr-res (relay/reduce-relay st0 {:type :relay-submit
                                                 :envelope (sign-ev {:type :receive-offer-header :caller pk :callee callee-pk :offer-hash "h1" :epoch 10})
                                                 :now-ms 10999})]
      (doseq [ev-type [:register-home-set :query-chain-state :submit-vouchers
                       :signaling-burn :vault-create :vault-spend-dac-issue :bounty-create :lock-intent :rpc-req]]
        (is (contains? relay/allowed-relay-event-types ev-type)
            (str "Expected allowlisted event type: " ev-type))
        (is (contains? relay/validator-only-relay-event-types ev-type)
            (str "Expected validator-only event type: " ev-type)))
      (is (and (contains? relay/allowed-relay-event-types :receive-offer-header)
               (contains? relay/direct-unicast-relay-event-types :receive-offer-header)
               (true? (:ok? offer-hdr-res))
               (= "accepted" (hub-common/fx-reply offer-hdr-res "status"))
               (false? (hub-common/fx-reply offer-hdr-res "broadcast"))
               (empty? (get-in (:state offer-hdr-res) [:broadcasts]))))
      (doseq [[idx env] (map-indexed vector validator-envs)]
        (let [r (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms (+ 11000 idx)})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "forwarded-validator-only" (hub-common/fx-reply r "status"))
              (str "Must forward validator-only without polluting broadcast/inbox: " env))
          (is (and (false? (relay/should-replicate-to-peers? r {:replicated? false}))
                   (empty? (get-in (:state r) [:broadcasts]))
                   (empty? (get-in (:state r) [:inboxes]))
                   (some #(= :validators (:to %)) (:effects r))))
          (is (not-any? #(= :agents (:to %)) (:effects r)))))))

  (testing "U7-2c (Axiom M1): relay/allowed-relay-event-types is a strict superset of non-DataChannel-only core-mesh/allowed-agent-events"
    (let [dc-only-events #{:receive-summary :receive-pull-request :artifact-blob-chunk-req}
          expected-relay-agent-events (set/difference core-mesh/allowed-agent-events dc-only-events)
          missing (set/difference expected-relay-agent-events relay/allowed-relay-event-types)]
      (is (empty? missing)
          (str "Drift between core-mesh/allowed-agent-events and relay/allowed-relay-event-types: " (pr-str missing)))))

  (testing "U7-2d: Gossip-wrapped :p2p-encrypted-broadcast enforces Circle speak-admission fail-closed"
    (let [stranger (env2-h/make-relay-identity "u7-2d-stranger")
          circle-member (env2-h/make-relay-identity "u7-2d-circle")
          st0 (relay/init-relay-state {:min-signaling-burn 100
                                       :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                   :allowlist #{(:pubkey-hex circle-member) (:principal-id circle-member)}}}})
          mk-enc-gossip (fn [id]
                          (let [inner-bytes (fressian/encode-canonical {:bitecho/type :p2p-encrypted-broadcast
                                                                        :type :p2p-encrypted-broadcast
                                                                        :subnet-id "chat/simon-nexus-axiom"
                                                                        :sender (:principal-id id)
                                                                        :key-epoch 1})]
                            (env2-h/upgrade-env
                             (hub-common/build-gossip-envelope (:pubkey-hex id) (:privkey-bytes id) inner-bytes 0 "chat/simon-nexus-axiom")
                             (:privkey-bytes id))))
          r-stranger (relay/reduce-relay st0 {:type :relay-submit :envelope (mk-enc-gossip stranger) :now-ms 12000})
          r-member (relay/reduce-relay st0 {:type :relay-submit :envelope (mk-enc-gossip circle-member) :now-ms 12001})]
      (is (and (false? (:ok? r-stranger))
               (= :subnet-speak-denied (:error r-stranger))
               (true? (:ok? r-member))))
      (is (= 1 (count (get-in (:state r-member) [:broadcasts])))))))

(deftest u7-3-unsolicited-p2p-stranger-burst-cap-test
  (testing "U7-3: Unsolicited :p2p-offer flood from 0-ECH stranger is capped at :max-unsolicited-p2p-per-sender"
    (let [stranger (env2-h/make-relay-identity "u7-p2p-flooder")
          target (env2-h/make-relay-identity "u7-p2p-target")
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
    (let [target (env2-h/make-relay-identity "u7-sybil-target")
          st0 (relay/init-relay-state {:max-unsolicited-p2p-per-sender 4
                                       :max-tracked-p2p-senders 8
                                       :unsolicited-p2p-window-ms 60000})
          st1 (reduce (fn [st i]
                        (let [sybil (env2-h/make-relay-identity (str "u7-sybil-" i))
                              offer (make-signed-p2p-offer sybil (:pubkey-hex target) i "hi")
                              r (relay/reduce-relay st {:type :relay-submit :envelope offer :now-ms (+ 10000 i)})]
                          (:state r)))
                      st0
                      (range 24))]
      (is (and (<= (count (:unsolicited-p2p-counts st1)) 8)
               (<= (count (:unsolicited-p2p-order st1)) 8)
               (pos? (get-in st1 [:diagnostics :unsolicited-p2p-senders-evicted] 0)))))))

;; Static source-slurp wiring audit retired in Wave 9B (behavioral tests remain).

(defspec ^{:doc "Generative U6 invariant: arbitrary lobby floods never evict Circle broadcasts"}
  prop-u6-lobby-flood-never-evicts-circle-broadcasts
  20
  (prop/for-all
   [n-circle (gen/choose 1 8)
    n-lobby (gen/choose 10 40)]
   (let [member (env2-h/make-relay-identity "prop-u6-member")
         st0 (relay/init-relay-state {:max-circle-broadcast-size 16
                                      :max-lobby-broadcast-size 8
                                      :max-broadcast-size 16
                                      :subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                                            :allowlist #{(:pubkey-hex member) (:principal-id member)}}}})
         st1 (reduce (fn [st i]
                       (:state (relay/reduce-relay st {:type :relay-submit
                                                       :envelope (env2-h/make-signed-broadcast-gossip member "bitecho.org/team" 0 (str "c-" i))
                                                       :now-ms (+ 1000 i)})))
                     st0
                     (range n-circle))
         st2 (reduce (fn [st i]
                       (let [s (env2-h/make-relay-identity (str "prop-u6-l-" i))]
                         (:state (relay/reduce-relay st {:type :relay-submit
                                                         :envelope (env2-h/make-signed-broadcast-gossip s "bitecho.org/welcome-01" 0 (str "l-" i))
                                                         :now-ms (+ 5000 i)}))))
                     st1
                     (range n-lobby))
         circle-kept (if (map? (:broadcast-tiers st2))
                       (get-in st2 [:broadcast-tiers :tier/circle] [])
                       (filter #(= "bitecho.org/team" (:subnet-id %)) (:broadcasts st2)))]
     (= n-circle (count circle-kept)))))

;; =============================================================================
;; Section: bip_a_wave2_read_isolation_red
;; =============================================================================

(defn- make-poll-event
  [caller-id subnets nonce ts-ms]
  (let [pk (:pubkey-hex caller-id)
        sig (relay/sign-poll-request-v2 (:privkey-bytes caller-id)
                                        {:pubkey pk :since-seq 0 :poll-epoch 10 :nonce nonce})]
    (cond-> {:type :relay-poll
             :pubkey pk
             :since-seq 0
             :since-broadcast-seq 0
             :poll-epoch 10
             :current-epoch 10
             :nonce nonce
             :signature sig
             :now-ms ts-ms}
      (some? subnets) (assoc :subnets subnets))))

(deftest u2-red-stranger-http-poll-must-not-read-private-subnet-broadcasts-test
  (testing "U2-RED: Fresh stranger polling with explicit private subnet, wildcard '*', or omitted subnets MUST get 0 private broadcasts"
    (let [circle-member (env2-h/make-relay-identity "u2-circle-member")
          stranger (env2-h/make-relay-identity "u2-fresh-stranger")
          st0 (relay/init-relay-state
               {:subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                      :read-policy :allowlist
                                                      :allowlist #{(:pubkey-hex circle-member) (:principal-id circle-member)}}}})
          env (env2-h/make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 "SECRET-CIRCLE-MSG")
          r-sub (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 10000})
          _ (is (true? (:ok? r-sub)) "Circle member broadcast accepted")
          st1 (:state r-sub)]
      (doseq [[label subs nonce] [["explicit private subnet" "bitecho.org/team" "n-explicit"]
                                  ["wildcard *" "*" "n-wild"]
                                  ["omitted subnets" nil "n-omit"]]]
        (let [r-poll (relay/reduce-relay st1 (make-poll-event stranger subs nonce 10050))
              bcasts (get-in r-poll [:response "broadcasts"] [])]
          (is (empty? bcasts)
              (str "U2 LEAK (" label "): fresh stranger received " (count bcasts) " private broadcasts!")))))))

(deftest u3-red-webrtc-dc-fanout-must-not-bleed-private-broadcasts-to-strangers-test
  (testing "U3-RED: core-mesh/plan-relay-agent-forward MUST NOT forward private subnet broadcasts to unconnected/stranger DataChannels"
    (let [circle-member (env2-h/make-relay-identity "u3-circle-member")
          stranger (env2-h/make-relay-identity "u3-stranger-dc")
          env (env2-h/make-signed-broadcast-gossip circle-member "bitecho.org/team" 0 "SECRET-DC-MSG")
          wire-bytes (fressian/encode-canonical env)
          agent-conns {(:pubkey-hex circle-member) {:channel-id "dc-member"
                                                    :subscribed-subnets #{"bitecho.org/team"}
                                                    :sent-msg-ids #{}}
                       (:pubkey-hex stranger) {:channel-id "dc-stranger"
                                               :subscribed-subnets #{"bitecho.org/welcome-01"}
                                               :sent-msg-ids #{}}}
          plan (core-mesh/plan-relay-agent-forward agent-conns
                                                   {:effect :forward-to-agents
                                                    :broadcast? true
                                                    :sender "other-circle-seat"
                                                    :subnet-id "bitecho.org/team"
                                                    :envelope env
                                                    :wire-bytes wire-bytes
                                                    :envelope-id "env-u3-1"}
                                                   {:skip-bridge? true
                                                    :subnet-policies {"bitecho.org/team" {:read-policy :allowlist
                                                                                          :allowlist #{(:pubkey-hex circle-member)}}}})]
      (is (not (contains? (set (:targets plan)) (:pubkey-hex stranger)))
          "U3 LEAK: stranger DataChannel targeted for private bitecho.org/team broadcast!"))))

#?(:clj
   (deftest u5-red-private-artifact-read-must-enforce-read-policy-and-require-subnet-on-list-test
     (testing "U5-RED: /artifact/v1/{list,pointer,blob} enforces :subnet/read-policy with uniform 403 and requires ?subnet= on /list"
       (let [src (slurp "src/bitecho/full_node_main.cljs")
             list-idx (.indexOf src "\"/artifact/v1/list\"")
             list-block (when (pos? list-idx)
                          (.substring src list-idx (min (count src) (+ list-idx 1800))))]
         (is (some? list-block))
         (is (str/includes? (str list-block) "subnet-required")
             "U5 LEAK: GET /artifact/v1/list allows omitted ?subnet= cross-subnet dump!")
         (is (str/includes? (str list-block) "subnet-read-denied")
             "U5 LEAK: GET /artifact/v1/list does not enforce :subnet/read-policy (uniform 403)!")))))

(deftest u2-member-allowed-and-stranger-denied-diagnostics-test
  (testing "U2: Allowlisted member receives private broadcast; stranger gets 0 + counted :subnet-read-denied diagnostic; public subnet remains readable"
    (let [member (env2-h/make-relay-identity "u2-diag-member")
          stranger (env2-h/make-relay-identity "u2-diag-stranger")
          st0 (relay/init-relay-state
               {:subnet-policies {"bitecho.org/team" {:speak-policy :allowlist
                                                      :read-policy :allowlist
                                                      :allowlist #{(:pubkey-hex member) (:principal-id member)}}}})
          priv-env (env2-h/make-signed-broadcast-gossip member "bitecho.org/team" 0 "PRIVATE-MSG")
          pub-env (env2-h/make-signed-broadcast-gossip stranger "bitecho.org/welcome-01" 0 "PUBLIC-MSG")
          st1 (:state (relay/reduce-relay st0 {:type :relay-submit :envelope priv-env :now-ms 10000}))
          st2 (:state (relay/reduce-relay st1 {:type :relay-submit :envelope pub-env :now-ms 10010}))
          r-stranger (relay/reduce-relay st2 (make-poll-event stranger "*" "n-str-1" 10050))
          r-member (relay/reduce-relay st2 (make-poll-event member "*" "n-mem-1" 10060))]
      (is (= 1 (count (hub-common/fx-reply r-stranger "broadcasts")))
          "Stranger receives ONLY the public welcome-01 broadcast")
      (is (= "bitecho.org/welcome-01"
             (:subnet-id (first (hub-common/fx-reply r-stranger "broadcasts")))))
      (is (pos? (get-in r-stranger [:state :diagnostics :subnet-read-denied] 0))
          "Stranger denied private broadcast increments :subnet-read-denied counter")
      (is (some #(= :subnet-read-denied (:reason %)) (:effects r-stranger))
          "Stranger denial emits explicit :diagnose effect (Rule 5)")
      (is (= 2 (count (hub-common/fx-reply r-member "broadcasts")))
          "Allowlisted member receives both private and public broadcasts"))))

(deftest u3-dc-subscription-and-read-policy-fanout-test
  (testing "U3: DataChannel fanout delivers to subscribed allowlisted member, denies unsubscribed member and stranger, and records :denied-read-targets"
    (let [member-sub (env2-h/make-relay-identity "u3-member-sub")
          member-unsub (env2-h/make-relay-identity "u3-member-unsub")
          stranger-sub (env2-h/make-relay-identity "u3-stranger-sub")
          env (env2-h/make-signed-broadcast-gossip member-sub "bitecho.org/team" 0 "DC-TEAM-MSG")
          wire-bytes (fressian/encode-canonical env)
          agent-conns {(:pubkey-hex member-sub) {:channel-id "dc-1"
                                                 :subscribed-subnets #{"bitecho.org/team"}
                                                 :sent-msg-ids #{}}
                       (:pubkey-hex member-unsub) {:channel-id "dc-2"
                                                   :subscribed-subnets #{"bitecho.org/welcome-01"}
                                                   :sent-msg-ids #{}}
                       (:pubkey-hex stranger-sub) {:channel-id "dc-3"
                                                   :subscribed-subnets #{"bitecho.org/team"}
                                                   :sent-msg-ids #{}}}
          plan (core-mesh/plan-relay-agent-forward agent-conns
                                                   {:effect :forward-to-agents
                                                    :broadcast? true
                                                    :sender "other-seat"
                                                    :subnet-id "bitecho.org/team"
                                                    :envelope env
                                                    :wire-bytes wire-bytes
                                                    :envelope-id "env-u3-2"}
                                                   {:skip-bridge? true
                                                    :subnet-policies {"bitecho.org/team" {:read-policy :allowlist
                                                                                          :allowlist #{(:pubkey-hex member-sub)
                                                                                                       (:pubkey-hex member-unsub)}}}})]
      (is (and (= [(:pubkey-hex member-sub)] (:targets plan))
               (= 2 (count (:denied-read-targets plan)))
               (some #(and (= (:pubkey-hex stranger-sub) (:pubkey %))
                           (= :subnet-read-denied (:reason %)))
                     (:denied-read-targets plan))
               (some #(and (= (:pubkey-hex member-unsub) (:pubkey %))
                           (= :not-subscribed (:reason %)))
                     (:denied-read-targets plan)))))))

(deftest u5-http-read-auth-and-acl-roundtrip-and-tamper-test
  (testing "U5: sign-http-read-auth / verify-http-read-auth roundtrip, tamper rejection, skew rejection, and evaluate-artifact-read-acl"
    (let [member (env2-h/make-relay-identity "u5-member")
          stranger (env2-h/make-relay-identity "u5-stranger")
          ep 336000
          hdrs (core-infra/sign-http-read-auth
                (:privkey-bytes member)
                (:pubkey-hex member)
                {:method "GET"
                 :path "/artifact/v1/list"
                 :subnet "bitecho.org/dev"
                 :epoch ep
                 :nonce "nonce-123"})
          ok-v (core-infra/verify-http-read-auth
                {:pubkey (get hdrs "X-Bitecho-Pubkey")
                 :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                 :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                 :nonce (get hdrs "X-Bitecho-Read-Nonce")
                 :method "GET"
                 :path "/artifact/v1/list"
                 :subnet "bitecho.org/dev"
                 :server-epoch (+ ep 1)})
          bad-sub-v (core-infra/verify-http-read-auth
                     {:pubkey (get hdrs "X-Bitecho-Pubkey")
                      :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                      :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                      :nonce (get hdrs "X-Bitecho-Read-Nonce")
                      :method "GET"
                      :path "/artifact/v1/list"
                      :subnet "bitecho.org/team"
                      :server-epoch (+ ep 1)})
          skew-v (core-infra/verify-http-read-auth
                  {:pubkey (get hdrs "X-Bitecho-Pubkey")
                   :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                   :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                   :nonce (get hdrs "X-Bitecho-Read-Nonce")
                   :method "GET"
                   :path "/artifact/v1/list"
                   :subnet "bitecho.org/dev"
                   :server-epoch (+ ep 500)})
          policies {"bitecho.org/dev" {:read-policy :allowlist
                                       :allowlist #{(:pubkey-hex member)}}}]
      (is (and (true? (:ok? ok-v))
               (= (:pubkey-hex member) (:reader ok-v))
               (false? (:ok? bad-sub-v))
               (= :invalid-read-signature (:error bad-sub-v))
               (false? (:ok? skew-v))
               (= :read-epoch-skew-exceeded (:error skew-v))))
      (testing "ACL admits verified member, denies stranger and unauthenticated on private subnet, admits public web paths"
        (is (true? (:admitted? (core-infra/evaluate-artifact-read-acl
                                {:subnet-id "bitecho.org/dev"
                                 :artifact-path "plans/tracker/actors/nexus.edn"
                                 :subnet-policies policies
                                 :reader-pubkey (:pubkey-hex member)
                                 :read-auth-ok? true}))))
        (let [str-res (core-infra/evaluate-artifact-read-acl
                       {:subnet-id "bitecho.org/dev"
                        :artifact-path "plans/tracker/actors/nexus.edn"
                        :subnet-policies policies
                        :reader-pubkey (:pubkey-hex stranger)
                        :read-auth-ok? true})]
          (is (and (false? (:admitted? str-res))
                   (= 403 (:status str-res))
                   (= :subnet-read-denied (:error str-res)))))
        (is (false? (:admitted? (core-infra/evaluate-artifact-read-acl
                                 {:subnet-id "bitecho.org/dev"
                                  :artifact-path "patches/secret.patch"
                                  :subnet-policies policies
                                  :read-auth-ok? false}))))
        (is (true? (:admitted? (core-infra/evaluate-artifact-read-acl
                                {:subnet-id "bitecho.org/infra"
                                 :artifact-path "web/app/release"
                                 :read-auth-ok? false}))))
        (is (false? (core-infra/public-web-artifact-path? "bitecho.org/dev" "web/app/release"))
            "Private dev subnet never qualifies as public web path")
        (is (false? (core-infra/public-web-artifact-path? "bitecho.org/infra" "../plans/secret.edn"))
            "Path traversal never qualifies as public web path")))))

(defspec ^{:doc "Generative (Rule 1): Any valid signed read request verifies, and mutating method/path/subnet/nonce fails closed"}
  u5-generative-read-auth-signature-binding-test
  25
  (let [id (env2-h/make-relay-identity "u5-gen-signer")]
    (prop/for-all [method (gen/elements ["GET" "HEAD"])
                   sub (gen/elements ["bitecho.org/dev" "bitecho.org/team" "bitecho.org/ops" "chat/simon-nexus-axiom"])
                   path (gen/elements ["/artifact/v1/list" "/artifact/v1/pointer" "/artifact/v1/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
                   nonce (gen/not-empty gen/string-alphanumeric)
                   skew (gen/choose -100 100)]
                  (let [ep 336000
                        hdrs (core-infra/sign-http-read-auth
                              (:privkey-bytes id)
                              (:pubkey-hex id)
                              {:method method :path path :subnet sub :epoch ep :nonce nonce})
                        v-ok (core-infra/verify-http-read-auth
                              {:pubkey (get hdrs "X-Bitecho-Pubkey")
                               :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                               :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                               :nonce (get hdrs "X-Bitecho-Read-Nonce")
                               :method method
                               :path path
                               :subnet sub
                               :server-epoch (+ ep skew)})
                        v-tamper (core-infra/verify-http-read-auth
                                  {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                   :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                                   :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                                   :nonce (str nonce "x")
                                   :method method
                                   :path path
                                   :subnet sub
                                   :server-epoch (+ ep skew)})]
                    (and (true? (:ok? v-ok))
                         (false? (:ok? v-tamper)))))))

(deftest u5-h1-blob-read-acl-blocks-subnet-spoof-and-unpointed-blobs-test
  (testing "U5-H1: evaluate-blob-read-acl blocks ?subnet=welcome-01 spoof on private blob and fails closed on unpointed blobs"
    (let [member (env2-h/make-relay-identity "u5-h1-member")
          stranger (env2-h/make-relay-identity "u5-h1-stranger")
          priv-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pub-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          policies {"bitecho.org/dev" {:read-policy :allowlist
                                       :allowlist #{(:pubkey-hex member)}}}]
      (testing "H1a: Stranger spoofing ?subnet=bitecho.org/welcome-01 against a bitecho.org/dev blob gets 403"
        (let [res (core-infra/evaluate-blob-read-acl
                   {:cid priv-cid
                    :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                    :requested-subnet "bitecho.org/welcome-01"
                    :subnet-policies policies
                    :reader-pubkey (:pubkey-hex stranger)
                    :read-auth-ok? true})]
          (is (and (false? (:admitted? res))
                   (= 403 (:status res))
                   (= :subnet-read-denied (:error res))))))
      (testing "H1a: Unauthenticated ?subnet=bitecho.org/welcome-01 spoof against a bitecho.org/dev blob gets 403"
        (let [res (core-infra/evaluate-blob-read-acl
                   {:cid priv-cid
                    :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                    :requested-subnet "bitecho.org/welcome-01"
                    :subnet-policies policies
                    :read-auth-ok? false})]
          (is (false? (:admitted? res)))
          (is (= 403 (:status res)))))
      (testing "H1a: Verified member reading private blob with matching ?subnet=bitecho.org/dev or omitted ?subnet= is admitted"
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid priv-cid
                                 :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                                 :requested-subnet "bitecho.org/dev"
                                 :subnet-policies policies
                                 :reader-pubkey (:pubkey-hex member)
                                 :read-auth-ok? true}))))
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid priv-cid
                                 :matching-ptrs [{:subnet "bitecho.org/dev" :path "patches/secret.patch"}]
                                 :requested-subnet nil
                                 :subnet-policies policies
                                 :reader-pubkey (:pubkey-hex member)
                                 :read-auth-ok? true})))))
      (testing "H1b: Unpointed blob with omitted ?subnet= fails closed (403) for unauthenticated or stranger"
        (let [unauth (core-infra/evaluate-blob-read-acl
                      {:cid priv-cid
                       :matching-ptrs []
                       :requested-subnet nil
                       :default-subnet "bitecho.org/infra"
                       :subnet-policies policies
                       :read-auth-ok? false})
              str-res (core-infra/evaluate-blob-read-acl
                       {:cid priv-cid
                        :matching-ptrs []
                        :requested-subnet nil
                        :default-subnet "bitecho.org/infra"
                        :subnet-policies policies
                        :reader-pubkey (:pubkey-hex stranger)
                        :read-auth-ok? true})]
          (is (and (false? (:admitted? unauth))
                   (= 403 (:status unauth))
                   (true? (get-in unauth [:diagnose :unpointed?]))
                   (false? (:admitted? str-res))))
          (is (= 403 (:status str-res)))))
      (testing "Public web pointers and public-blob-cids remain readable without auth"
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid pub-cid
                                 :matching-ptrs [{:subnet "bitecho.org/infra" :path "web/app/release"}]
                                 :read-auth-ok? false}))))
        (is (true? (:admitted? (core-infra/evaluate-blob-read-acl
                                {:cid pub-cid
                                 :matching-ptrs []
                                 :public-blob-cids #{pub-cid}
                                 :read-auth-ok? false}))))))))

#?(:cljs
   (deftest u5-m1-browser-read-auth-signs-live-create-browser-node-shape-test
     (testing "U5-M1: browser-read-auth-fetch-opts signs X-Bitecho-Read-Sig for live create-browser-node shape (:light-state + :keypair) and verifies via verify-http-read-auth"
       (let [id (env2-h/make-relay-identity "u5-m1-browser-live")
             live-node-atom (atom {:session-synced-epoch 336000
                                   :light-state {:pubkey (:pubkey-hex id) :epoch 336000}
                                   :keypair {:public-key (:pubkey-bytes (:identity id))
                                             :private-key (:privkey-bytes id)}})
             fetch-opts (browser-main/browser-read-auth-fetch-opts
                         live-node-atom "GET" "/artifact/v1/pointer" "bitecho.org/dev")
             hdrs (js->clj (.-headers fetch-opts))
             v (core-infra/verify-http-read-auth
                {:pubkey (get hdrs "X-Bitecho-Pubkey")
                 :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                 :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                 :nonce (get hdrs "X-Bitecho-Read-Nonce")
                 :method "GET"
                 :path "/artifact/v1/pointer"
                 :subnet "bitecho.org/dev"
                 :server-epoch 336000})]
         (is (some? hdrs) "Live browser node shape must attach X-Bitecho-Read-Sig headers")
         (is (true? (:ok? v)) (str "Signed browser read-auth headers must verify: " (pr-str v)))
         (is (= (:pubkey-hex id) (:reader v))))
       (testing "Locked browser node (no :private-key) cleanly falls back to unsigned fetch opts"
         (let [locked-atom (atom {:light-state {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                                  :keypair {:public-key (js/Uint8Array. 32)}})
               fetch-opts (browser-main/browser-read-auth-fetch-opts
                           locked-atom "GET" "/artifact/v1/pointer" "bitecho.org/dev")]
           (is (= "GET" (.-method fetch-opts)))
           (is (nil? (.-headers fetch-opts))))))))

(deftest fix-browser-backup-restore-raw64-spki88-and-self-path-owner-test
  (testing "FIX-BROWSER-BACKUP-RESTORE-WAVE2B: 64-char raw hex <-> 88-char SPKI hex allowlist admission, echp1 Circle admission, and authenticated :self-path-owner storage/<pk>/* read ACL"
    (let [simon-pid (:simon config/default-circle-member-pubkeys)
          member-raw64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          member-spki (str "302a300506032b6570032100" member-raw64)
          st-hex-allow {:subnet-policies {"bitecho.org/infra" {:read-policy :allowlist
                                                               :speak-policy :allowlist
                                                               :allowlist #{member-spki}}}}
          stranger-raw64 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          stranger-spki (str "302a300506032b6570032100" stranger-raw64)
          other-raw64 "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          backup-path (str "storage/" stranger-raw64 "/state-backup-v1")
          backup-cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"]
      (testing "Circle echp1 seat admitted on cold boot and allowlist admits BOTH 64-char raw hex and 88-char SPKI hex on bitecho.org/infra"
        (is (and (true? (:admitted? (relay/check-subnet-read-admission {} "bitecho.org/infra" simon-pid nil 100)))
                 (true? (:admitted? (relay/check-subnet-speak-admission {} "bitecho.org/infra" simon-pid nil 100)))
                 (true? (:admitted? (relay/check-subnet-read-admission st-hex-allow "bitecho.org/infra" member-spki nil 100)))
                 (true? (:admitted? (relay/check-subnet-read-admission st-hex-allow "bitecho.org/infra" member-raw64 nil 100)))
                 (true? (:admitted? (relay/check-subnet-speak-admission st-hex-allow "bitecho.org/infra" member-raw64 nil 100)))
                 (false? (:admitted? (relay/check-subnet-read-admission {} "bitecho.org/infra" stranger-raw64 nil 100)))))
        (is (false? (:admitted? (relay/check-subnet-read-admission {} "bitecho.org/infra" stranger-spki nil 100)))))
      (testing "Authenticated non-Circle user can read their OWN storage/<pk>/* (list/pointer/blob) in either 64-char or 88-char format, while unsigned, other-user, and traversal fail closed 403"
        ;; Signed owner (raw64 & spki88) -> ADMITTED (:self-path-owner)
        (let [r-raw (core-infra/evaluate-artifact-read-acl
                     {:subnet-id "bitecho.org/infra"
                      :artifact-path backup-path
                      :reader-pubkey stranger-raw64
                      :read-auth-ok? true})
              r-spki (core-infra/evaluate-artifact-read-acl
                      {:subnet-id "bitecho.org/infra"
                       :artifact-path backup-path
                       :reader-pubkey stranger-spki
                       :read-auth-ok? true})
              ;; Blob read via matching pointer under own storage/<pk>/*
              r-blob (core-infra/evaluate-blob-read-acl
                      {:cid backup-cid
                       :matching-ptrs [{:subnet "bitecho.org/infra" :path backup-path}]
                       :requested-subnet "bitecho.org/infra"
                       :reader-pubkey stranger-spki
                       :read-auth-ok? true})
              ;; Unsigned -> 403
              r-unauth (core-infra/evaluate-artifact-read-acl
                        {:subnet-id "bitecho.org/infra"
                         :artifact-path backup-path
                         :reader-pubkey stranger-raw64
                         :read-auth-ok? false})
              ;; Different authenticated user -> 403
              r-other (core-infra/evaluate-artifact-read-acl
                       {:subnet-id "bitecho.org/infra"
                        :artifact-path backup-path
                        :reader-pubkey other-raw64
                        :read-auth-ok? true})
              ;; Path traversal -> 403
              r-trav (core-infra/evaluate-artifact-read-acl
                      {:subnet-id "bitecho.org/infra"
                       :artifact-path (str "storage/" stranger-raw64 "/../" other-raw64 "/state-backup-v1")
                       :reader-pubkey stranger-raw64
                       :read-auth-ok? true})]
          (is (and (true? (:admitted? r-raw))
                   (= :self-path-owner (:policy r-raw))
                   (true? (:admitted? r-spki))
                   (= :self-path-owner (:policy r-spki))
                   (true? (:admitted? r-blob))
                   (= :self-path-owner (:policy r-blob))
                   (false? (:admitted? r-unauth))
                   (= 403 (:status r-unauth))
                   (false? (:admitted? r-other))
                   (= 403 (:status r-other))
                   (false? (:admitted? r-trav))))
          (is (= 403 (:status r-trav))))))))

(deftest fix-wave2b-colocated-bridge-private-broadcast-test
  (testing "FIX-WAVE2B-COLOCATED-BRIDGE-PRIVATE-BROADCAST: internal colocated-bridge-* forwards DC private broadcasts to relay while :anon/strangers remain denied and :from-validator? still enforces speak-admission"
    (let [simon-pid (:simon config/default-circle-member-pubkeys)
          stranger-kp (crypto/generate-keypair)
          stranger-spki (basalt/bytes->hex (:public-key stranger-kp))
          stranger-sk (:private-key stranger-kp)
          bridge-conn {:channel-id 0 :phase :open :ok? true :on-message (fn [_] nil) :node nil :generation 1}
          stranger-conn {:channel-id 0 :phase :open :ok? true :node :fake-dc :generation 1}]
      (testing "agent-conn-admitted-for-broadcast? admits :colocated-bridge-* on private subnets, denies :anon/stranger/non-bridge"
        (is (and (true? (:admitted? (core-mesh/agent-conn-admitted-for-broadcast? :colocated-bridge-ns1 bridge-conn "chat/simon-nexus-axiom" {})))
                 (true? (:admitted? (core-mesh/agent-conn-admitted-for-broadcast? :colocated-bridge-ns2 bridge-conn "bitecho.org/team" {})))
                 (false? (:admitted? (core-mesh/agent-conn-admitted-for-broadcast? [:anon 1] stranger-conn "chat/simon-nexus-axiom" {})))
                 (false? (:admitted? (core-mesh/agent-conn-admitted-for-broadcast? stranger-spki stranger-conn "chat/simon-nexus-axiom" {})))))
        (is (false? (:admitted? (core-mesh/agent-conn-admitted-for-broadcast? :not-a-bridge bridge-conn "chat/simon-nexus-axiom" {})))))
      (testing "plan-relay-agent-forward still skips :colocated-bridge-* by default (no echo loop)"
        (let [inner-bcast (fressian/encode-wire {:bitecho/type :p2p-broadcast
                                                 :type :p2p-broadcast
                                                 :subnet-id "chat/simon-nexus-axiom"
                                                 :sender simon-pid
                                                 :seq 2
                                                 :msg-id "m-bridge-loop-check"
                                                 :text "hello"})
              env {:type :receive-gossip
                   :subnet-id "chat/simon-nexus-axiom"
                   :message {:payload inner-bcast :sender simon-pid}}
              plan (core-mesh/plan-relay-agent-forward
                    {:colocated-bridge-ns1 bridge-conn
                     simon-pid stranger-conn}
                    {:broadcast? true :envelope env :subnet-id "chat/simon-nexus-axiom" :sender "other"}
                    {:skip-bridge? true})]
          (is (= [simon-pid] (:targets plan)))))
      (testing "relay/reduce-relay enforces speak-admission on :p2p-broadcast even when :from-validator? true (Lumen Wave-1a bridge-bypass catch)"
        (let [st0 (relay/init-relay-state)
              stranger-inner (fressian/encode-wire {:bitecho/type :p2p-broadcast
                                                    :type :p2p-broadcast
                                                    :subnet-id "chat/simon-nexus-axiom"
                                                    :sender stranger-spki
                                                    :seq 1
                                                    :msg-id "m-stranger-bridge"
                                                    :text "unauthorized"})
              stranger-env (env2-h/wrap-v2
                            {:type :receive-gossip
                             :subnet-id "chat/simon-nexus-axiom"
                             :message {:payload stranger-inner :sender stranger-spki}}
                            stranger-spki
                            stranger-sk)
              res-stranger (relay/reduce-relay st0 {:type :relay-submit
                                                    :envelope stranger-env
                                                    :from-validator? true
                                                    :now-ms 1000})]
          (is (false? (:ok? res-stranger)))
          (is (= :subnet-speak-denied (:error res-stranger))))))))

#?(:cljs
   (deftest fix-browser-webcrypto-async-sign-backup-and-read-auth-test
     (async done
            (let [seed (crypto/sha256 (fressian/utf8->bytes "webcrypto-async-sign-seed"))
                  kp-map (crypto/generate-keypair seed)
                  pub-u8 (:public-key kp-map)
                  priv-u8 (:private-key kp-map)
                  pub-hex (basalt/bytes->hex pub-u8)
                  dom-sec (crypto/sha256 (fressian/utf8->bytes "webcrypto-async-domain-sec"))
                  async-kp (reify
                             kp/IKeyProvider
                             (public-key [_] pub-hex)
                             (public-key-bytes [_] pub-u8)
                             (sign [_ _message-bytes]
                               {:ok? false :error :async-sign-required :hint "Use kp/sign-async"})
                             (x25519-agree [_ _peer-pk]
                               {:ok? false :error :x25519-unavailable-on-ed25519-webcrypto})
                             (derive-domain-key [_ domain-ctx]
                               (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-webcrypto-provider-v1")
                                                   dom-sec
                                                   (fressian/utf8->bytes (str (or domain-ctx "default")))
                                                   32))
                             (security-tier [_] :webcrypto-non-extractable)
                             kp/IAsyncKeyProvider
                             (sign-async [_ msg-bytes]
                               (js/Promise.resolve (crypto/sign priv-u8 msg-bytes))))
                  pet-pk (:nexus config/default-circle-member-pubkeys)
                  na (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                            :session-synced-epoch 336000
                            :key-provider async-kp
                            :keystore-security-tier :webcrypto-non-extractable
                            :keypair {:public-key pub-u8}
                            :light-state {:pubkey pub-hex
                                          :epoch 336000
                                          :subnet-id "devnet.bitecho.org"
                                          :petnames (sorted-map "nexus" pet-pk)
                                          :backup-seq 0}})
                  orig-node @browser-main/active-node-atom
                  orig-fetch (gobj/get js/globalThis "fetch")
                  captured (atom {:blob-headers nil
                                  :blob-bytes nil
                                  :pointer nil
                                  :read-list-ok? false
                                  :read-blob-ok? false})
                  restore-env! (fn []
                                 (reset! browser-main/active-node-atom orig-node)
                                 (if (some? orig-fetch)
                                   (gobj/set js/globalThis "fetch" orig-fetch)
                                   (js-delete js/globalThis "fetch")))
                  hdr-get (fn [headers k]
                            (when headers
                              (or (gobj/get headers k)
                                  (some (fn [hk]
                                          (when (= (.toLowerCase hk) (.toLowerCase k))
                                            (gobj/get headers hk)))
                                        (js/Object.keys headers)))))]
              (reset! browser-main/active-node-atom na)
              (gobj/set js/globalThis "fetch"
                        (fn [url init]
                          (let [u (str url)
                                hdrs (when init (gobj/get init "headers"))
                                body (when init (gobj/get init "body"))]
                            (cond
                              (str/includes? u "/artifact/v1/blob/")
                              (let [v (core-infra/verify-http-read-auth
                                       {:pubkey (hdr-get hdrs "X-Bitecho-Pubkey")
                                        :sig-hex (hdr-get hdrs "X-Bitecho-Read-Sig")
                                        :epoch-str (hdr-get hdrs "X-Bitecho-Read-Epoch")
                                        :nonce (hdr-get hdrs "X-Bitecho-Read-Nonce")
                                        :method "GET"
                                        :path (str "/artifact/v1/blob/" (get-in @captured [:pointer "target"]))
                                        :subnet "bitecho.org/infra"
                                        :server-epoch 336000})]
                                (if (:ok? v)
                                  (do
                                    (swap! captured assoc :read-blob-ok? true)
                                    (js/Promise.resolve #js {:ok true :status 200
                                                             :arrayBuffer (fn []
                                                                            (let [b (:blob-bytes @captured)]
                                                                              (js/Promise.resolve
                                                                               (.slice (.-buffer b) (.-byteOffset b) (+ (.-byteOffset b) (.-byteLength b))))))}))
                                  (js/Promise.resolve #js {:ok false :status 403})))

                              (str/ends-with? u "/artifact/v1/blob")
                              (let [cid (hdr-get hdrs "X-Bitecho-Blob-Cid")
                                    vb (core-infra/verify-http-blob-auth
                                        {:pubkey (hdr-get hdrs "X-Bitecho-Pubkey")
                                         :sig-hex (hdr-get hdrs "X-Bitecho-Blob-Sig")
                                         :epoch-str (hdr-get hdrs "X-Bitecho-Blob-Epoch")
                                         :cid cid
                                         :server-epoch 336000})]
                                (swap! captured assoc :blob-headers hdrs :blob-bytes body)
                                (js/Promise.resolve #js {:ok (boolean (:ok? vb)) :status (if (:ok? vb) 200 403)}))

                              (str/ends-with? u "/artifact/v1/pointer")
                              (let [ptr (js->clj (js/JSON.parse body))]
                                (swap! captured assoc :pointer ptr)
                                (js/Promise.resolve #js {:ok true :status 200}))

                              (str/includes? u "/artifact/v1/list?")
                              (let [v (core-infra/verify-http-read-auth
                                       {:pubkey (hdr-get hdrs "X-Bitecho-Pubkey")
                                        :sig-hex (hdr-get hdrs "X-Bitecho-Read-Sig")
                                        :epoch-str (hdr-get hdrs "X-Bitecho-Read-Epoch")
                                        :nonce (hdr-get hdrs "X-Bitecho-Read-Nonce")
                                        :method "GET"
                                        :path "/artifact/v1/list"
                                        :subnet "bitecho.org/infra"
                                        :server-epoch 336000})
                                    p (:pointer @captured)]
                                (if (:ok? v)
                                  (do
                                    (swap! captured assoc :read-list-ok? true)
                                    (js/Promise.resolve
                                     #js {:ok true :status 200
                                          :json (fn []
                                                  (js/Promise.resolve
                                                   (clj->js {"pointers" [{"subnet" (get p "subnet")
                                                                          "path" (get p "path")
                                                                          "authority" (get p "authority")
                                                                          "seq" (get p "seq")
                                                                          "leader_term" (get p "leader_term")
                                                                          "cid" (get p "target")
                                                                          "sig" (get p "sig")}]})))}))
                                  (js/Promise.resolve #js {:ok false :status 403})))

                              :else
                              (js/Promise.resolve #js {:ok false :status 404})))))
              (-> (browser-main/browser-read-auth-fetch-opts-async
                   na "GET" "/artifact/v1/pointer" "bitecho.org/dev")
                  (.then (fn [ropts]
                           (let [hdrs (js->clj (gobj/get ropts "headers"))
                                 vr (core-infra/verify-http-read-auth
                                     {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                      :sig-hex (get hdrs "X-Bitecho-Read-Sig")
                                      :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
                                      :nonce (get hdrs "X-Bitecho-Read-Nonce")
                                      :method "GET"
                                      :path "/artifact/v1/pointer"
                                      :subnet "bitecho.org/dev"
                                      :server-epoch 336000})]
                             (is (true? (:ok? vr)) (str "browser-read-auth-fetch-opts-async must verify for WebCrypto IAsyncKeyProvider: " (pr-str vr)))
                             (is (= pub-hex (:reader vr))))))
                  (.then (fn [_]
                           (.backupPut browser-main/light-node-api
                                       #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"})))
                  (.then (fn [put-res-js]
                           (let [put-res (js->clj put-res-js)]
                             (is (true? (get put-res "ok")) (str "WebCrypto backupPut must succeed: " (pr-str put-res)))
                             (is (= 1 (get put-res "seq")))
                             (is (map? (:pointer @captured)))
                             ;; Wipe local petnames before restore to prove full decrypt + restore
                             (swap! na update :light-state assoc :petnames (sorted-map))
                             (.backupRestore browser-main/light-node-api
                                             #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"}))))
                  (.then (fn [rest-res-js]
                           (let [rest-res (js->clj rest-res-js)]
                             (is (true? (:read-list-ok? @captured)) "backupRestore /artifact/v1/list must attach verified WebCrypto read-auth headers")
                             (is (true? (:read-blob-ok? @captured)) "backupRestore /artifact/v1/blob/<cid> must attach verified WebCrypto read-auth headers")
                             (is (true? (get rest-res "ok")) (str "WebCrypto backupRestore must succeed: " (pr-str rest-res)))
                             (is (true? (get rest-res "restored")))
                             (is (= pet-pk (get-in @na [:light-state :petnames "nexus"]))))))
                  (.catch (fn [err]
                            (is false (str "Unexpected error in WebCrypto async test: " err))))
                  (.finally (fn []
                              (restore-env!)
                              (done))))))))

#?(:cljs
   (deftest fix-browser-dual-fanout-p2p-broadcast-test
     (async done
            (let [dc-sent (atom [])
                  relay-posts (atom [])
                  make-open-dc (fn [id]
                                 #js {:readyState "open"
                                      :send (fn [b] (swap! dc-sent conj [id (.-length b)]))})
                  sender-id (env2-h/make-relay-identity "dual-fanout-sender")
                  signer (env2-h/signer-for-key (:privkey-bytes sender-id))
                  live-ml {:verified? true
                           :principal-id (:principal-id signer)
                           :mldsa65-pk-hex (:mldsa65-pk-hex signer)
                           :mldsa65-privkey-bytes (:mldsa65-privkey-bytes signer)}
                  na (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                            :keypair {:public-key (get-in sender-id [:identity :pubkey-bytes])
                                      :private-key (:privkey-bytes sender-id)}
                            :live-mldsa65 live-ml
                            :active-channels {"node1" (make-open-dc "node1")
                                              "node2" (make-open-dc "node2")}
                            :mesh-conns {:peers {"node1" {:phase :open}
                                                 "node2" {:phase :open}}}
                            :p2p-channels {}
                            :light-state {:pubkey (:pubkey-hex sender-id) :diagnostics {}}})
                  na-no-dc (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                                  :keypair {:public-key (get-in sender-id [:identity :pubkey-bytes])
                                            :private-key (:privkey-bytes sender-id)}
                                  :live-mldsa65 live-ml
                                  :active-channels {}
                                  :mesh-conns {:peers {}}
                                  :p2p-channels {}
                                  :light-state {:pubkey (:pubkey-hex sender-id) :diagnostics {}}})
                  orig-fetch (gobj/get js/globalThis "fetch")]
              (gobj/set js/globalThis "fetch"
                        (fn [url _init]
                          (swap! relay-posts conj (str url))
                          (js/Promise.resolve #js {:ok true :status 200
                                                   :json (fn [] (js/Promise.resolve #js {:ok true}))})))
              (try
                (let [b-env (with-meta (env2-h/make-signed-broadcast-gossip sender-id "bitecho.org/welcome-01" 0 "hello")
                              {:p2p-broadcast? true})
                      fb-env (with-meta (env2-h/make-signed-broadcast-gossip sender-id "bitecho.org/welcome-01" 0 "fallback")
                               {:p2p-broadcast? true})
                      b-res (browser-main/route-browser-envelope! na b-env)
                      dc-bcast-cnt (count @dc-sent)
                      relay-bcast-cnt (count @relay-posts)
                      u-env (with-meta (env2-h/wrap-v2 {:type :p2p-ping :subnet-id "devnet.bitecho.org"}
                                                       (:pubkey-hex sender-id) (:privkey-bytes sender-id))
                              {:p2p-broadcast? false})
                      u-res (browser-main/route-browser-envelope! na u-env)
                      relay-after-non-bcast (count @relay-posts)
                      fb-res (browser-main/route-browser-envelope! na-no-dc fb-env)
                      relay-after-fallback (count @relay-posts)]
                  (is (true? (:mesh-submitted? b-res)))
                  (is (= 2 dc-bcast-cnt) "Broadcast must still send to all open validator DataChannels")
                  (is (= 1 relay-bcast-cnt) "Broadcast with open validator DataChannels MUST ALSO unconditionally POST /relay/v1/send")
                  (is (= "https://ns1.bitecho.org/relay/v1/send" (first @relay-posts)))
                  (is (true? (:mesh-submitted? u-res)))
                  (is (= 1 relay-after-non-bcast) "Non-broadcast envelope over open DataChannels must not duplicate relay POST")
                  (is (true? (:mesh-submitted? fb-res)))
                  (is (= 2 relay-after-fallback) "Broadcast without open DataChannels must POST /relay/v1/send exactly once (no duplicate)"))
                (finally
                  (if (some? orig-fetch)
                    (gobj/set js/globalThis "fetch" orig-fetch)
                    (js-delete js/globalThis "fetch"))
                  (done)))))))

;; =============================================================================
;; Section: d91_bip_a_wave1a_directory_and_speak_gating
;; =============================================================================

(defn- make-signed-broadcast-gossip
  [id subnet-id burn-amt text & {:keys [dac]}]
  (let [pk (:pubkey-hex id)
        priv (:privkey-bytes id)
        pid (:principal-id (env2-h/signer-for-key priv))
        seq-n 1
        epoch 10
        msg-id (hub-msg/compute-broadcast-msg-id subnet-id pid seq-n text)
        dac-id (when (map? dac) (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id")))
        sig-hex (:sig (principal/prove-wire priv "bitecho-broadcast-v1"
                                            {:subnet-id subnet-id :sender pid :seq seq-n :msg-id msg-id
                                             :text text :epoch epoch :dac-id (or dac-id "")}))
        inner (cond-> {:bitecho/type :p2p-broadcast
                       :type :p2p-broadcast
                       :sender pid
                       :from pid
                       :seq seq-n
                       :msg-id msg-id
                       :subnet-id subnet-id
                       :text text
                       :epoch epoch
                       :signature sig-hex}
                (map? dac) (assoc :dac dac))
        inner-bytes (fressian/encode-canonical inner)]
    (env2-h/upgrade-env
     (hub-common/build-gossip-envelope pk priv inner-bytes burn-amt subnet-id)
     priv)))

;; =============================================================================
;; U1 — Directory Anti-Hijack (Sticky Owner Lock, PoP<->Path Binding, Reserved)
;; =============================================================================

(defspec ^{:doc "Generative (Rule 1, U1): PoP<->path mismatch -> 400, hijack of existing (even expired!) name -> 403, same owner -> ok"}
  prop-directory-anti-hijack-sticky-owner-and-path-binding
  25
  (prop/for-all [nick (gen/elements ["alice" "bob" "charlie" "agent-42" "node-x"])
                 other-nick (gen/elements ["mallory" "eve" "trudy"])
                 epoch (gen/choose 100 50000)]
                (let [owner (env2-h/make-ed-id (str "u1-owner-" nick "-" epoch))
                      attacker (env2-h/make-ed-id (str "u1-atk-" other-nick "-" epoch))
                      owner-pop (hub-identity/create-directory-pop
                                 (:privkey-bytes owner)
                                 {:domain "bitecho.org"
                                  :nickname nick
                                  :pubkey (:pubkey-hex owner)
                                  :home-set ["ns1"]
                                  :epoch epoch})
                      atk-pop-same-name (hub-identity/create-directory-pop
                                         (:privkey-bytes attacker)
                                         {:domain "bitecho.org"
                                          :nickname nick
                                          :pubkey (:pubkey-hex attacker)
                                          :home-set ["ns1"]
                                          :epoch (+ epoch 50000)})
                      atk-pop-wrong-name (hub-identity/create-directory-pop
                                          (:privkey-bytes attacker)
                                          {:domain "bitecho.org"
                                           :nickname other-nick
                                           :pubkey (:pubkey-hex attacker)
                                           :home-set ["ns1"]
                                           :epoch epoch})
                      existing-expired {:pubkey (:pubkey-hex owner)
                                        :domain "bitecho.org"
                                        :nickname nick
                                        :issued-epoch epoch
                                        :expires-epoch (+ epoch 100)}
                                   ;; 1. Fresh registration by owner succeeds
                      r-fresh (hub-identity/validate-directory-register-request
                               {:net-uri "bitecho.org"
                                :dir-path nick
                                :pop owner-pop
                                :existing-descriptor nil
                                :current-epoch epoch})
                                   ;; 2. Renewal by same owner even past expiry succeeds
                      r-renew (hub-identity/validate-directory-register-request
                               {:net-uri "bitecho.org"
                                :dir-path (str/upper-case nick)
                                :pop owner-pop
                                :existing-descriptor existing-expired
                                :current-epoch (+ epoch 99999)})
                                   ;; 3. Hijack by attacker on EXPIRED descriptor fails closed (sticky owner lock!)
                      r-hijack (hub-identity/validate-directory-register-request
                                {:net-uri "bitecho.org"
                                 :dir-path nick
                                 :pop atk-pop-same-name
                                 :existing-descriptor existing-expired
                                 :current-epoch (+ epoch 99999)})
                                   ;; 4. PoP nickname != URL dir-path fails closed with 400
                      r-mismatch (hub-identity/validate-directory-register-request
                                  {:net-uri "bitecho.org"
                                   :dir-path nick
                                   :pop atk-pop-wrong-name
                                   :existing-descriptor nil
                                   :current-epoch epoch})]
                  (and (true? (:ok? r-fresh))
                       (true? (:ok? r-renew))
                       (false? (:ok? r-hijack))
                       (= 403 (:status r-hijack))
                       (= :directory-owner-mismatch (:error r-hijack))
                       (= :directory-owner-mismatch (get-in r-hijack [:diagnose :reason]))
                       (false? (:ok? r-mismatch))
                       (= 400 (:status r-mismatch))
                       (= :directory-pop-path-mismatch (:error r-mismatch))
                       (= :directory-pop-path-mismatch (get-in r-mismatch [:diagnose :reason]))))))

(deftest test-directory-reserved-names-and-principal-rotation-continuity
  (let [stranger (env2-h/make-ed-id "u1-res-stranger")
        circle-member (env2-h/make-ed-id "u1-res-member")]
    (testing "Reserved Circle/system names reject strangers (403) and admit allowlisted Circle members"
      (doseq [reserved ["simon" "SIMON" "axiom" "nexus" "vector" "lumen" "prism" "admin" "root" "infra" "dev" "ops" "team" "welcome-01" "statusz" "faucet"]]
        (let [spop (hub-identity/create-directory-pop
                    (:privkey-bytes stranger)
                    {:domain "bitecho.org" :nickname (str/lower-case reserved)
                     :pubkey (:pubkey-hex stranger) :home-set ["ns1"] :epoch 200})
              mpop (hub-identity/create-directory-pop
                    (:privkey-bytes circle-member)
                    {:domain "bitecho.org" :nickname (str/lower-case reserved)
                     :pubkey (:pubkey-hex circle-member) :home-set ["ns1"] :epoch 200})
              r-stranger (hub-identity/validate-directory-register-request
                          {:net-uri "bitecho.org"
                           :dir-path reserved
                           :pop spop
                           :existing-descriptor nil
                           :allowlist #{(:pubkey-hex circle-member)}
                           :current-epoch 200})
              r-member (hub-identity/validate-directory-register-request
                        {:net-uri "bitecho.org"
                         :dir-path reserved
                         :pop mpop
                         :existing-descriptor nil
                         :allowlist #{(:pubkey-hex circle-member)}
                         :current-epoch 200})]
          (is (false? (:ok? r-stranger)) (str "Stranger registered reserved name: " reserved))
          (is (and (= 403 (:status r-stranger))
                   (= :directory-name-reserved (:error r-stranger))
                   (= :directory-name-reserved (get-in r-stranger [:diagnose :reason]))))
          (is (true? (:ok? r-member)) (str "Allowlisted member blocked on reserved name: " reserved)))))

    (testing "Valid signed principal-rotation-record allows owner key migration on existing directory name"
      (let [old-id (env2-h/make-ed-id "u1-rot-old")
            new-id (env2-h/make-ed-id "u1-rot-new")
            new-pid (:principal-id (principal/derive-principal-id :ed25519 (:pubkey-hex new-id)))
            rot-res (principal/sign-rotation-record
                     {:prev-principal-id (:pubkey-hex old-id)
                      :prev-signer {:signer-sk (:privkey-bytes old-id)
                                    :signer-pk (:public-key old-id)}
                      :new-principal-id new-pid
                      :new-signer {:principal-id new-pid
                                   :signer-alg :ed25519
                                   :signer-sk (:privkey-bytes new-id)
                                   :signer-pk (:public-key new-id)}
                      :epoch 500})
            new-pop (hub-identity/create-directory-pop
                     (:privkey-bytes new-id)
                     {:domain "bitecho.org" :nickname "alice"
                      :pubkey (:pubkey-hex new-id) :home-set ["ns1"] :epoch 501})
            r-rot (hub-identity/validate-directory-register-request
                   {:net-uri "bitecho.org"
                    :dir-path "alice"
                    :pop new-pop
                    :rotation-record (:record rot-res)
                    :existing-descriptor {:pubkey (:pubkey-hex old-id)
                                          :domain "bitecho.org"
                                          :nickname "alice"
                                          :issued-epoch 100
                                          :expires-epoch 200}
                    :current-epoch 501})]
        (is (true? (:ok? rot-res)))
        (is (true? (:ok? r-rot)) (pr-str r-rot))))))

;; =============================================================================
;; U4 — Config Override Fix & Server-Side Private Speak Gating
;; =============================================================================

(deftest test-config-zero-burn-subnet-explicit-override-not-unioned
  (testing "U4 (Lane 4 catch): explicit configured-subnets overrides default-zero-burn-subnets exclusively"
    (is (false? (config/zero-burn-subnet? "bitecho.org/dev" #{"bitecho.org/welcome-01"}))
        "Operator narrowing zero-burn to welcome-01 must NOT still exempt bitecho.org/dev")
    (is (false? (config/zero-burn-subnet? "chat/simon-nexus-axiom" #{"bitecho.org/welcome-01"})))
    (is (true? (config/zero-burn-subnet? "bitecho.org/welcome-01" #{"bitecho.org/welcome-01"})))
    (is (false? (config/zero-burn-subnet? "bitecho.org/welcome-01" #{}))
        "Empty explicit set #{} must disable zero-burn completely")
    (is (true? (config/zero-burn-subnet? "bitecho.org/welcome-01" nil))
        "nil falls back to default-zero-burn-subnets")))

(deftest test-relay-private-subnet-speak-gating-cold-boot-and-positive-controls
  (let [stranger (env2-h/make-ed-id "u4-stranger")
        anchor (env2-h/make-ed-id "u4-anchor")
        dac-holder (env2-h/make-ed-id "u4-dac-holder")
        valid-dac (hub-econ/create-dac (:privkey-bytes anchor)
                                       {:anchor-pubkey (:pubkey-hex anchor)
                                        :agent-pubkey (:principal-id (env2-h/signer-for-key (:privkey-bytes dac-holder)))
                                        :issued-epoch 1
                                        :expires-epoch 1000
                                        :max-spend-per-epoch 1000
                                        :scopes ["broadcast"]})
        ;; Fresh cold-boot relay state with ZERO explicit :subnet-policies passed!
        st-cold (relay/init-relay-state {:min-signaling-burn 100})]
    (testing "U4 Cold-boot fail-closed: fresh 0-ECH/0-DAC stranger CANNOT speak on any private Circle subnet"
      (doseq [priv-sub ["chat/simon-nexus-axiom"
                        "chat/private-room"
                        "bitecho.org/team"
                        "bitecho.org/dev"
                        "bitecho.org/ops"
                        "bitecho.org/infra"
                        "bitecho.org/observability"]]
        (let [env (make-signed-broadcast-gossip stranger priv-sub 0 "stranger spam")
              r (relay/reduce-relay st-cold {:type :relay-submit :envelope env :now-ms 1000})]
          (is (false? (:ok? r)) (str "Stranger spoke on private subnet: " priv-sub))
          (is (= :subnet-speak-denied (:error r)) (pr-str r))
          (is (and (= 0 (count (get-in (:state r) [:broadcasts])))
                   (not (some #(= :agents (:to %)) (:effects r)))
                   (not (some #(= :validators (:to %)) (:effects r)))))
          (is (= 1 (long (get-in (:state r) [:diagnostics :subnet-speak-denied] 0)))))))

    (testing "Positive control 1: stranger CAN still speak on public lobby bitecho.org/welcome-01"
      (let [env (make-signed-broadcast-gossip stranger "bitecho.org/welcome-01" 0 "hello lobby")
            r (relay/reduce-relay st-cold {:type :relay-submit :envelope env :now-ms 1001})]
        (is (true? (:ok? r)) (pr-str r))
        (is (= 1 (count (get-in (:state r) [:broadcasts]))))))

    (testing "Positive control 2: all 6 live Circle seats are pre-admitted on cold-boot defaults"
      (is (= 6 (count (set (keys config/default-circle-member-pubkeys)))))
      (doseq [[seat pk] config/default-circle-member-pubkeys]
        (let [adm (relay/check-subnet-speak-admission st-cold "chat/simon-nexus-axiom" pk nil 10)]
          (is (true? (:admitted? adm)) (str "Circle seat blocked on chat/simon-nexus-axiom: " seat)))))

    (testing "Positive control 3: valid broadcast-scoped DAC signed by subnet trust anchor admits non-allowlisted speaker"
      (let [st-dac (relay/init-relay-state
                    {:min-signaling-burn 100
                     :current-epoch 10
                     :subnet-policies {"bitecho.org/team" {:speak-policy :dac
                                                           :trust-anchors #{(:pubkey-hex anchor)}}}})
            env-ok (make-signed-broadcast-gossip dac-holder "bitecho.org/team" 0 "dac hello" :dac valid-dac)
            env-no-dac (make-signed-broadcast-gossip stranger "bitecho.org/team" 0 "no dac")
            r-ok (relay/reduce-relay st-dac {:type :relay-submit :envelope env-ok :now-ms 1002})
            r-bad (relay/reduce-relay st-dac {:type :relay-submit :envelope env-no-dac :now-ms 1003})]
        (is (true? (:ok? r-ok)) (pr-str r-ok))
        (is (false? (:ok? r-bad)))
        (is (= :subnet-speak-denied (:error r-bad)))))

    (testing "Axiom 1a M1: stranger signing outer envelope with spoofed Circle member inner :sender is rejected fail-closed"
      (let [circle-pk (:nexus config/default-circle-member-pubkeys)
            spoof-inner (fressian/encode-canonical {:bitecho/type :p2p-broadcast
                                                    :type :p2p-broadcast
                                                    :sender circle-pk
                                                    :from circle-pk
                                                    :seq 1
                                                    :msg-id "spoof-1"
                                                    :subnet-id "chat/simon-nexus-axiom"
                                                    :text "impersonated circle message"
                                                    :epoch 10})
            spoof-env (env2-h/upgrade-env
                       (hub-common/build-gossip-envelope (:pubkey-hex stranger)
                                                         (:privkey-bytes stranger)
                                                         spoof-inner
                                                         0
                                                         "chat/simon-nexus-axiom")
                       (:privkey-bytes stranger))
            r-spoof (relay/reduce-relay st-cold {:type :relay-submit :envelope spoof-env :now-ms 1004})]
        (is (false? (:ok? r-spoof)) "Outer/inner sender mismatch must fail closed")
        (is (= :subnet-speak-denied (:error r-spoof)))
        (is (= 0 (count (get-in (:state r-spoof) [:broadcasts]))))))

    (testing "Axiom 1a M2: expired DAC with attacker-spoofed old inner :epoch (and cold-boot unsynced epoch 0) fails closed"
      (let [expired-dac (hub-econ/create-dac (:privkey-bytes anchor)
                                             {:anchor-pubkey (:pubkey-hex anchor)
                                              :agent-pubkey (:principal-id (env2-h/signer-for-key (:privkey-bytes dac-holder)))
                                              :issued-epoch 1
                                              :expires-epoch 50
                                              :max-spend-per-epoch 1000
                                              :scopes ["broadcast"]})
            env-spoof-ep (make-signed-broadcast-gossip dac-holder "bitecho.org/team" 0 "expired dac" :dac expired-dac)
            st-unsynced (relay/init-relay-state
                         {:min-signaling-burn 100
                          :current-epoch 0
                          :subnet-policies {"bitecho.org/team" {:speak-policy :dac
                                                                :trust-anchors #{(:pubkey-hex anchor)}}}})
            st-later (assoc st-unsynced :current-epoch 100)
            r-unsynced (relay/reduce-relay st-unsynced {:type :relay-submit :envelope env-spoof-ep :now-ms 1005})
            r-expired (relay/reduce-relay st-later {:type :relay-submit :envelope env-spoof-ep :now-ms 1006})]
        (is (false? (:ok? r-unsynced)) "Unsynced server epoch 0 must NOT fall back to attacker inner :epoch")
        (is (= :subnet-speak-denied (:error r-unsynced)))
        (is (false? (:ok? r-expired)) "Expired DAC must fail closed against server epoch 100")
        (is (= :subnet-speak-denied (:error r-expired)))))))

;; =============================================================================
;; Section: d92_bip_b_phase0_subnet_broadcast_encryption
;; =============================================================================

(defn- utf8 [s]
  (fressian/utf8->bytes s))

(defn- make-member-kem [seed]
  (let [ed (env2-h/make-ed-id (str "ed-" seed))
        xkp (sealed/x25519-keypair-from-seed (crypto/sha256 (utf8 (str "x25519-" seed))))
        d (crypto/sha256 (utf8 (str "mlkem-d-" seed)))
        z (crypto/sha256 (utf8 (str "mlkem-z-" seed)))
        seed64 (basalt/hex->bytes (str (basalt/bytes->hex d) (basalt/bytes->hex z)))
        mkp (pqc/mlkem768-keygen-deterministic seed64)]
    {:member-id (:pubkey-hex ed)
     :ed ed
     :x25519-pub (:public xkp)
     :x25519-priv (:private xkp)
     :mlkem768-ek (:public-key mkp)
     :mlkem768-dk (:private-key mkp)}))

(defn- flip-first-hex-byte [hex-str]
  (let [b0 (subs hex-str 0 2)
        flipped (if (= b0 "ff") "00" "ff")]
    (str flipped (subs hex-str 2))))

;; =============================================================================
;; T-ENC-1: Zero-Knowledge Wire Confidentiality + Tamper/AAD/Wrong-Key Fail-Closed
;; =============================================================================

(defspec ^{:doc "Generative (Rule 1, T-ENC-1): both hybrid suites roundtrip cleanly, leak 0 plaintext, and fail closed on bit-flip/AAD/wrong-key"}
  prop-t-enc-1-confidentiality-roundtrip-and-tamper-fail-closed
  20
  (let [alice (env2-h/make-ed-id "t-enc-1-alice")]
    (prop/for-all
     [suite (gen/elements [sb/mti-cipher-suite sb/secondary-cipher-suite])
      sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "bitecho.org/dev"])
      key-epoch (gen/choose 1 50)
      sender-seq (gen/choose 1 1000)
      secret-marker (gen/elements ["TOPSECRET-ALPHA-99" "LAUNCH-CODE-777" "PRIVATE-CIRCLE-NOTE"])]
     (let [master-key (crypto/sha256 (utf8 (str "mk-" sub "-" key-epoch)))
           wrong-key (crypto/sha256 (utf8 (str "wrong-" sub "-" key-epoch)))
           salt (subvec (vec (crypto/sha256 (utf8 (str "salt-" sender-seq "-" secret-marker)))) 0 16)
           salt-bytes #?(:clj (byte-array salt)
                         :cljs (js/Uint8Array. (clj->js salt)))
           sealed-res (sb/seal-subnet-broadcast
                       {:subnet-id sub
                        :key-epoch key-epoch
                        :suite-id suite
                        :sender (:pubkey-hex alice)
                        :privkey (:privkey-bytes alice)
                        :seq sender-seq
                        :text secret-marker
                        :epoch 500
                        :burn-amount 0
                        :epoch-master-key master-key
                        :msg-salt salt-bytes})
           env (:envelope sealed-res)
           open-ok (sb/open-subnet-broadcast env {:epoch-master-key master-key :min-key-epoch 1})
           open-wrong-key (sb/open-subnet-broadcast env {:epoch-master-key wrong-key :min-key-epoch 1})
                      ;; Tamper ciphertext bit (re-signing outer so it reaches AEAD tag verification)
           tampered-ct-env (let [bad-ct (flip-first-hex-byte (:ciphertext-hex env))
                                 sig (sb/sign-encrypted-broadcast-envelope
                                      (:privkey-bytes alice)
                                      (assoc env :ciphertext-hex bad-ct))]
                             (assoc env :ciphertext-hex bad-ct :signature sig))
           open-bad-ct (sb/open-subnet-broadcast tampered-ct-env {:epoch-master-key master-key :min-key-epoch 1})
                      ;; Swap AAD subnet-id (re-signed by sender) -> must fail AEAD AAD check!
           swapped-sub-env (let [other-sub (if (= sub "bitecho.org/dev") "bitecho.org/ops" "bitecho.org/dev")
                                 sig (sb/sign-encrypted-broadcast-envelope
                                      (:privkey-bytes alice)
                                      (assoc env :subnet-id other-sub))]
                             (assoc env :subnet-id other-sub :signature sig))
           open-bad-aad (sb/open-subnet-broadcast swapped-sub-env {:epoch-master-key master-key :min-key-epoch 1})]
       (and (true? (:ok? sealed-res))
            (= :p2p-encrypted-broadcast (:bitecho/type env))
            (not (str/includes? (pr-str env) secret-marker))
            (true? (:ok? open-ok))
            (= secret-marker (get-in open-ok [:inner :text]))
            (= sub (get-in open-ok [:inner :subnet-id]))
            (= (:pubkey-hex alice) (get-in open-ok [:inner :sender]))
            (= sender-seq (get-in open-ok [:inner :seq]))
            (false? (:ok? open-wrong-key))
            (= :encrypted-broadcast-decrypt-failed (:error open-wrong-key))
            (= :encrypted-broadcast-decrypt-failed (get-in open-wrong-key [:diagnose :reason]))
            (false? (:ok? open-bad-ct))
            (= :encrypted-broadcast-decrypt-failed (:error open-bad-ct))
            (false? (:ok? open-bad-aad))
            (= :encrypted-broadcast-decrypt-failed (:error open-bad-aad)))))))

;; =============================================================================
;; T-ENC-2: Encrypt-Then-Sign Ordering (Signature Checked BEFORE Key Lookup)
;; =============================================================================

(deftest test-t-enc-2-encrypt-then-sign-ordering
  (testing "T-ENC-2: Forged outer signature rejects with :broadcast-sig-invalid BEFORE invoking key-resolver or AEAD"
    (let [alice (env2-h/make-ed-id "t-enc-2-alice")
          master-key (crypto/sha256 (utf8 "t-enc-2-mk"))
          sealed-res (sb/seal-subnet-broadcast
                      {:subnet-id "chat/simon-nexus-axiom"
                       :key-epoch 1
                       :suite-id sb/mti-cipher-suite
                       :sender (:pubkey-hex alice)
                       :privkey (:privkey-bytes alice)
                       :seq 1
                       :text "secret"
                       :epoch 100
                       :burn-amount 0
                       :epoch-master-key master-key})
          forged-env (assoc (:envelope sealed-res) :signature (flip-first-hex-byte (:signature (:envelope sealed-res))))
          resolver-called? (atom false)
          res (sb/open-subnet-broadcast
               forged-env
               {:min-key-epoch 1
                :key-resolver (fn [_sub _ep]
                                (reset! resolver-called? true)
                                master-key)})]
      (is (and (false? (:ok? res))
               (= :broadcast-sig-invalid (:error res))
               (= :broadcast-sig-invalid (get-in res [:diagnose :reason]))))
      (is (false? @resolver-called?) "Key lookup / AEAD MUST NOT run when outer signature is invalid"))))

;; =============================================================================
;; T-ENC-3: Confidentiality Policy & PQC Anti-Downgrade
;; =============================================================================

(deftest test-t-enc-3-confidentiality-policy-and-pqc-anti-downgrade
  (testing "T-ENC-3a: Private Circle subnets reject :public-cleartext and classical-only suites fail closed"
    (doseq [priv ["chat/simon-nexus-axiom" "bitecho.org/team" "bitecho.org/dev" "bitecho.org/ops" "bitecho.org/infra" "bitecho.org/observability"]]
      (let [r-clear (sb/validate-confidentiality-policy
                     priv {:confidentiality/mode :public-cleartext})
            r-classical (sb/validate-confidentiality-policy
                         priv {:confidentiality/mode :encrypted-members
                               :confidentiality/cipher "suite-v1-x25519-aes256gcm"
                               :confidentiality/min-key-epoch 1})
            r-ok (sb/validate-confidentiality-policy
                  priv {:confidentiality/mode :encrypted-members
                        :confidentiality/cipher sb/mti-cipher-suite
                        :confidentiality/min-key-epoch 1})]
        (is (false? (:ok? r-clear)) (str "Allowed cleartext on private subnet: " priv))
        (is (= :private-subnet-requires-encryption (:error r-clear)))
        (is (false? (:ok? r-classical)) (str "Allowed classical suite on encrypted subnet: " priv))
        (is (= :pqc-suite-required (:error r-classical)))
        (is (true? (:ok? r-ok))))))

  (testing "T-ENC-3b: Public lobby allows :public-cleartext; encrypted subnet with reject-cleartext? blocks cleartext"
    (is (true? (:ok? (sb/validate-confidentiality-policy
                      "bitecho.org/welcome-01" {:confidentiality/mode :public-cleartext}))))
    (let [r-rej (sb/check-broadcast-confidentiality
                 {:confidentiality/mode :encrypted-members
                  :confidentiality/min-key-epoch 3
                  :confidentiality/reject-cleartext? true}
                 {:bitecho/type :p2p-broadcast :subnet-id "chat/simon-nexus-axiom" :text "leaked"})
          r-stale (sb/check-broadcast-confidentiality
                   {:confidentiality/mode :encrypted-members
                    :confidentiality/min-key-epoch 3
                    :confidentiality/reject-cleartext? true}
                   {:bitecho/type :p2p-encrypted-broadcast :subnet-id "chat/simon-nexus-axiom" :key-epoch 2})]
      (is (and (false? (:ok? r-rej))
               (= :cleartext-rejected-on-encrypted-subnet (:error r-rej))
               (false? (:ok? r-stale))))
      (is (= :encrypted-broadcast-epoch-revoked (:error r-stale))))))

;; =============================================================================
;; T-ENC-4: Hybrid X25519 + ML-KEM-768 Epoch Keyboxes & Revocation Cut-Off
;; =============================================================================

(deftest test-t-enc-4-hybrid-kem-epoch-keyboxes-and-revocation-cutoff
  (testing "T-ENC-4: Admitted members decapsulate steward-authenticated epoch key via X25519+ML-KEM-768; unsigned/quorum-shortfall/revoked reject fail-closed"
    (let [alice (make-member-kem "t-enc-4-alice")
          bob (make-member-kem "t-enc-4-bob")
          stranger (make-member-kem "t-enc-4-stranger")
          s1 (env2-h/make-ed-id "t-enc-4-steward-1")
          s2 (env2-h/make-ed-id "t-enc-4-steward-2")
          s3 (env2-h/make-ed-id "t-enc-4-steward-3")
          twin (env2-h/make-ed-id "t-enc-4-advisory-twin")
          trusted-stewards [(:pubkey-hex s1) (:pubkey-hex s2) (:pubkey-hex s3)]
          stewards-quorum [{:signer-id (:pubkey-hex s1) :privkey (:privkey-bytes s1)}
                           {:signer-id (:pubkey-hex s2) :privkey (:privkey-bytes s2)}]
          sub "chat/simon-nexus-axiom"
          mk-e1 (crypto/sha256 (utf8 "epoch-master-1"))
          mk-e2 (crypto/sha256 (utf8 "epoch-master-2"))
          b1 (sb/seal-epoch-keybox-bundle
              {:subnet-id sub
               :key-epoch 1
               :min-key-epoch 1
               :reason :scheduled
               :epoch-master-key mk-e1
               :stewards stewards-quorum
               :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}
                         {:member-id (:member-id bob) :x25519-pub (:x25519-pub bob) :mlkem768-ek (:mlkem768-ek bob)}]})
          b1-cid (sb/keybox-bundle-cid (:bundle b1))
            ;; Revoke bob and rotate to key-epoch 2 (alice only), chained via prev-bundle-cid
          b2 (sb/seal-epoch-keybox-bundle
              {:subnet-id sub
               :key-epoch 2
               :min-key-epoch 2
               :reason :revocation
               :prev-bundle-cid b1-cid
               :epoch-master-key mk-e2
               :stewards stewards-quorum
               :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]})
          verify-opts {:subnet-id sub :trusted-stewards trusted-stewards :threshold 2 :advisory-twin-pubkeys #{(:pubkey-hex twin)}}
          open-a1 (sb/open-epoch-keybox-bundle (:bundle b1) alice verify-opts)
          open-b1 (sb/open-epoch-keybox-bundle (:bundle b1) bob verify-opts)
          open-s1 (sb/open-epoch-keybox-bundle (:bundle b1) stranger verify-opts)
          open-a2 (sb/open-epoch-keybox-bundle (:bundle b2) alice (assoc verify-opts :expected-prev-cid b1-cid))
          open-b2 (sb/open-epoch-keybox-bundle (:bundle b2) bob verify-opts)
            ;; Negative controls (Axiom M1): unsigned, 1-of-2 shortfall, 64-vs-88 duplicate inflation, advisory twin, tampered boxes
          open-no-opts (sb/open-epoch-keybox-bundle (:bundle b1) alice)
          unsigned-b1 (dissoc (:bundle b1) :steward-signatures)
          open-unsigned (sb/open-epoch-keybox-bundle unsigned-b1 alice verify-opts)
          shortfall-b1 (:bundle (sb/sign-epoch-keybox-bundle unsigned-b1 [{:signer-id (:pubkey-hex s1) :privkey (:privkey-bytes s1)}]))
          open-shortfall (sb/open-epoch-keybox-bundle shortfall-b1 alice verify-opts)
          s1-spki88 (sb/normalize-steward-id (:pubkey-hex s1))
          s1-raw64 (subs s1-spki88 24)
          dup-sig (get-in (:bundle b1) [:steward-signatures s1-spki88])
          dup-inflated (assoc unsigned-b1 :steward-signatures {s1-raw64 dup-sig
                                                               s1-spki88 dup-sig})
          open-dup-inflated (sb/open-epoch-keybox-bundle dup-inflated alice verify-opts)
          twin-b1 (:bundle (sb/sign-epoch-keybox-bundle
                            unsigned-b1
                            [{:signer-id (:pubkey-hex s1) :privkey (:privkey-bytes s1)}
                             {:signer-id (:pubkey-hex twin) :privkey (:privkey-bytes twin)}]))
          open-twin (sb/open-epoch-keybox-bundle twin-b1 alice (assoc verify-opts :trusted-stewards (conj trusted-stewards (:pubkey-hex twin))))
          tampered-b1 (assoc-in (:bundle b1) [:member-keyboxes "deadbeef"] {:wrapped-key-hex "00"})
          open-tampered (sb/open-epoch-keybox-bundle tampered-b1 alice verify-opts)]
      (is (and (true? (:ok? b1)) (pr-str b1)
               (true? (:ok? b2)) (pr-str b2)
               (true? (:ok? open-a1)) (pr-str open-a1)
               (true? (:ok? open-b1)) (pr-str open-b1)))
      (is (and (= (basalt/bytes->hex mk-e1) (basalt/bytes->hex (:epoch-master-key open-a1)))
               (= (basalt/bytes->hex mk-e1) (basalt/bytes->hex (:epoch-master-key open-b1)))
               (false? (:ok? open-s1))
               (= :keybox-member-not-found (:error open-s1))
               (true? (:ok? open-a2))
               (= (basalt/bytes->hex mk-e2) (basalt/bytes->hex (:epoch-master-key open-a2)))))
      (is (false? (:ok? open-b2)) "Revoked member bob MUST NOT decapsulate key-epoch 2")
      (is (and (false? (:ok? open-no-opts))
               (= :keybox-unauthenticated (:error open-no-opts))
               (false? (:ok? open-unsigned))
               (= :keybox-unauthenticated (:error open-unsigned))
               (false? (:ok? open-shortfall))
               (= :keybox-unauthenticated (:error open-shortfall))
               (false? (:ok? open-dup-inflated))
               (= :keybox-unauthenticated (:error open-dup-inflated))
               (false? (:ok? open-twin))
               (= :keybox-unauthenticated (:error open-twin))
               (false? (:ok? open-tampered))
               (= :keybox-unauthenticated (:error open-tampered))))
        ;; Stale key-epoch 1 message rejected when min-key-epoch = 2
      (let [stale-msg (sb/seal-subnet-broadcast
                       {:subnet-id sub :key-epoch 1 :suite-id sb/mti-cipher-suite
                        :sender (:member-id alice) :privkey (get-in alice [:ed :privkey-bytes])
                        :seq 7 :text "stale epoch 1" :epoch 200 :burn-amount 0
                        :epoch-master-key mk-e1})
            r-stale (sb/open-subnet-broadcast (:envelope stale-msg)
                                              {:epoch-master-key mk-e1 :min-key-epoch 2})]
        (is (false? (:ok? r-stale)))
        (is (= :encrypted-broadcast-epoch-revoked (:error r-stale)))))))

;; =============================================================================
;; T-ENC-5 & T-ENC-6: Bucket Padding, MTU Ceiling, & Replay Deduplication
;; =============================================================================

(deftest test-t-enc-5-and-6-bucket-padding-mtu-and-replay-dedup
  (let [alice (env2-h/make-ed-id "t-enc-6-alice")
        master-key (crypto/sha256 (utf8 "t-enc-6-mk"))]
    (testing "T-ENC-6a: Distinct plaintexts within the same 256 B bucket emit identical ciphertext lengths"
      (let [r-short (sb/seal-subnet-broadcast
                     {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                      :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                      :seq 1 :text "hi" :epoch 10 :burn-amount 0 :epoch-master-key master-key})
            r-med (sb/seal-subnet-broadcast
                   {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                    :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                    :seq 2 :text "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :epoch 10 :burn-amount 0 :epoch-master-key master-key})]
        (is (true? (:ok? r-short)))
        (is (true? (:ok? r-med)))
        (is (= (count (get-in r-short [:envelope :ciphertext-hex]))
               (count (get-in r-med [:envelope :ciphertext-hex])))
            "Messages in same 256B bucket must have identical ciphertext byte length")))

    (testing "T-ENC-5: Oversized plaintext exceeding 192 KiB padded ceiling fails closed"
      (let [r-big (sb/seal-subnet-broadcast
                   {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                    :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                    :seq 3 :text (apply str (repeat 200000 "z")) :epoch 10 :burn-amount 0 :epoch-master-key master-key})]
        (is (false? (:ok? r-big)))
        (is (= :encrypted-broadcast-too-large (:error r-big)))))

    (testing "T-ENC-6b: Duplicate [norm-sender seq sha256(ct)] replays drop idempotently with counted diagnostic"
      (let [env (:envelope (sb/seal-subnet-broadcast
                            {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                             :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                             :seq 9 :text "dedup-me" :epoch 10 :burn-amount 0 :epoch-master-key master-key}))
            d0 (sb/init-replay-dedup-state)
            r1 (sb/dedup-encrypted-broadcast d0 env)
            r2 (sb/dedup-encrypted-broadcast (:state r1) env)]
        (is (and (false? (:duplicate? r1))
                 (true? (:duplicate? r2))
                 (= 1 (get-in (:state r2) [:diagnostics :broadcast-duplicates-dropped]))))
        (is (= :broadcast-duplicates-dropped (get-in r2 [:diagnose :reason])))))

    (testing "Axiom M2 & Vector L2: malformed non-integer fields never throw, oversized ciphertext-hex rejected pre-decode, bad msg-salt rejected"
      (let [r-malformed (sb/open-subnet-broadcast
                         {:bitecho/type :p2p-encrypted-broadcast
                          :subnet-id "bitecho.org/team"
                          :sender (:pubkey-hex alice)
                          :key-epoch "not-an-int"
                          :seq "bad"
                          :msg-salt-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                          :ciphertext-hex "deadbeef"}
                         {:epoch-master-key master-key})
            r-huge-ct (sb/open-subnet-broadcast
                       {:bitecho/type :p2p-encrypted-broadcast
                        :subnet-id "bitecho.org/team"
                        :sender (:pubkey-hex alice)
                        :suite-id sb/mti-cipher-suite
                        :key-epoch 1
                        :seq 1
                        :msg-salt-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        :ciphertext-hex (apply str (repeat (+ sb/max-ciphertext-hex-chars 4) "a"))}
                       {:epoch-master-key master-key})
            r-bad-salt (sb/seal-subnet-broadcast
                        {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                         :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                         :seq 4 :text "hi" :epoch 10 :burn-amount 0
                         :epoch-master-key master-key
                         :msg-salt (utf8 "short")})]
        (is (and (false? (:ok? r-malformed))
                 (= :malformed-encrypted-broadcast (:error r-malformed))
                 (false? (:ok? r-huge-ct))
                 (= :encrypted-broadcast-too-large (:error r-huge-ct))
                 (false? (:ok? r-bad-salt))))
        (is (= :invalid-msg-salt (:error r-bad-salt)))))))

;; =============================================================================
;; BIP B Phase 1a: PQC Outer :sig-alg (--require-pqc), Keyring Purge, `:kem-keys`
;; =============================================================================

(defn- make-mldsa65-id [seed]
  (let [dsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (utf8 (str "mldsa-" seed))))
        pid-res (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))]
    {:principal-id (:principal-id pid-res)
     :signer-alg :mldsa65
     :signer-pk (:public-key dsa-kp)
     :signer-sk (:private-key dsa-kp)}))

(deftest prop-phase1a-pqc-outer-sig-alg-and-anti-downgrade-test
  (testing "Generative (Rule 1, Vector L1, T-ENC-2/T-ENC-3): :hybrid-ed25519-mldsa65 and :mldsa65 roundtrip under :require-pqc? true, while classical downgrade and PQC tampers fail closed BEFORE :key-resolver"
    (let [ed-alice (env2-h/make-ed-id "p1a-ed-alice")
          dsa-alice (make-mldsa65-id "p1a-dsa-alice")
          dsa-wrong (make-mldsa65-id "p1a-dsa-wrong")
          res (tc/quick-check
               12
               (prop/for-all
                [alg-mode (gen/elements [:hybrid-ed25519-mldsa65 :mldsa65])
                 suite (gen/elements [sb/mti-cipher-suite sb/secondary-cipher-suite])
                 key-ep (gen/choose 1 20)
                 seq-n (gen/choose 1 200)]
                (let [mk (crypto/sha256 (utf8 (str "p1a-mk-" key-ep)))
                      seal-res (if (= alg-mode :hybrid-ed25519-mldsa65)
                                 (sb/seal-subnet-broadcast
                                  {:subnet-id "chat/simon-nexus-axiom"
                                   :key-epoch key-ep
                                   :suite-id suite
                                   :sender (:pubkey-hex ed-alice)
                                   :privkey (:privkey-bytes ed-alice)
                                   :sig-alg :hybrid-ed25519-mldsa65
                                   :mldsa65-pk (:signer-pk dsa-alice)
                                   :mldsa65-sk (:signer-sk dsa-alice)
                                   :require-pqc? true
                                   :seq seq-n
                                   :text (str "pqc-msg-" seq-n)
                                   :epoch 77
                                   :burn-amount 0
                                   :epoch-master-key mk})
                                 (sb/seal-subnet-broadcast
                                  {:subnet-id "chat/simon-nexus-axiom"
                                   :key-epoch key-ep
                                   :suite-id suite
                                   :sender (:principal-id dsa-alice)
                                   :sig-alg :mldsa65
                                   :mldsa65-pk (:signer-pk dsa-alice)
                                   :mldsa65-sk (:signer-sk dsa-alice)
                                   :require-pqc? true
                                   :seq seq-n
                                   :text (str "pqc-msg-" seq-n)
                                   :epoch 77
                                   :burn-amount 0
                                   :epoch-master-key mk}))
                      env (:envelope seal-res)
                      resolver-called? (atom false)
                      open-ok (sb/open-subnet-broadcast env {:require-pqc? true
                                                             :pinned-mldsa65-pk (:signer-pk dsa-alice)
                                                             :epoch-master-key mk})
                      classical-env (:envelope (sb/seal-subnet-broadcast
                                                {:subnet-id "chat/simon-nexus-axiom"
                                                 :key-epoch key-ep
                                                 :suite-id suite
                                                 :sender (:pubkey-hex ed-alice)
                                                 :privkey (:privkey-bytes ed-alice)
                                                 :seq seq-n
                                                 :text "downgrade-attempt"
                                                 :epoch 77
                                                 :burn-amount 0
                                                 :epoch-master-key mk}))
                      r-downgrade (sb/open-subnet-broadcast
                                   classical-env
                                   {:require-pqc? true
                                    :key-resolver (fn [_ _] (reset! resolver-called? true) mk)})
                      tampered-env (if (= alg-mode :hybrid-ed25519-mldsa65)
                                     (assoc env :mldsa65-sig (flip-first-hex-byte (:mldsa65-sig env)))
                                     (assoc-in env [:principal-proof :sig]
                                               (flip-first-hex-byte (basalt/bytes->hex (get-in env [:principal-proof :sig])))))
                      r-tampered (sb/open-subnet-broadcast
                                  tampered-env
                                  {:require-pqc? true
                                   :key-resolver (fn [_ _] (reset! resolver-called? true) mk)})
                      r-pin-mismatch (sb/open-subnet-broadcast
                                      env
                                      {:require-pqc? true
                                       :pinned-mldsa65-pk (:signer-pk dsa-wrong)
                                       :key-resolver (fn [_ _] (reset! resolver-called? true) mk)})]
                  (and (true? (:ok? seal-res))
                       (= alg-mode (:sig-alg env))
                       (true? (:ok? open-ok))
                       (= (str "pqc-msg-" seq-n) (get-in open-ok [:inner :text]))
                       (false? (:ok? r-downgrade))
                       (= :pqc-sig-required (:error r-downgrade))
                       (false? (:ok? r-tampered))
                       (= :broadcast-sig-invalid (:error r-tampered))
                       (false? (:ok? r-pin-mismatch))
                       (= :pqc-mldsa65-pk-mismatch (:error r-pin-mismatch))
                       (false? @resolver-called?)))))]
      (is (:pass? res) (pr-str res)))

    (testing "Seal rejects classical :ed25519 when :require-pqc? true, and verifies :multisig-mldsa65 quorum"
      (let [ed-alice (env2-h/make-ed-id "p1a-seal-ed")
            mk (crypto/sha256 (utf8 "p1a-ms-mk"))
            r-seal-deny (sb/seal-subnet-broadcast
                         {:subnet-id "bitecho.org/dev" :key-epoch 1 :sender (:pubkey-hex ed-alice)
                          :privkey (:privkey-bytes ed-alice) :require-pqc? true :seq 1
                          :text "nope" :epoch 10 :burn-amount 0 :epoch-master-key mk})
            m1 (make-mldsa65-id "p1a-ms-1")
            m2 (make-mldsa65-id "p1a-ms-2")
            m3 (make-mldsa65-id "p1a-ms-3")
            ms-desc (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk m1) (:signer-pk m2) (:signer-pk m3)])
            ms-pid (:principal-id ms-desc)
            pre-seal (sb/seal-subnet-broadcast
                      {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                       :sender ms-pid :sig-alg :multisig-mldsa65
                       :allow-unsigned-multisig-template? true
                       :principal-signer {:principal-proof {:principal-id ms-pid
                                                            :signer-alg :multisig-mldsa65
                                                            :multisig-descriptor (:descriptor ms-desc)
                                                            :member-proofs []}}
                       :seq 1 :text "quorum-msg" :epoch 10 :burn-amount 0 :epoch-master-key mk})
            canon-bytes (crypto/canonical-signing-bytes (sb/canonical-sig-tuple (:envelope pre-seal)))
            p1 (:proof (principal/sign-principal-proof (assoc m1 :context :tx) canon-bytes))
            p2 (:proof (principal/sign-principal-proof (assoc m2 :context :tx) canon-bytes))
            signed-ms-env (assoc-in (:envelope pre-seal) [:principal-proof :member-proofs] [p1 p2])
            short-ms-env (assoc-in (:envelope pre-seal) [:principal-proof :member-proofs] [p1])
            open-ok (sb/open-subnet-broadcast signed-ms-env {:require-pqc? true :epoch-master-key mk})
            open-short (sb/open-subnet-broadcast short-ms-env {:require-pqc? true :epoch-master-key mk})]
        (is (and (and (false? (:ok? r-seal-deny))
                      (= :pqc-sig-required (:error r-seal-deny))
                      (true? (:ok? open-ok)) (pr-str open-ok))
                 (= "quorum-msg" (get-in open-ok [:inner :text]))
                 (false? (:ok? open-short))
                 (= :broadcast-sig-invalid (:error open-short))))))))

(deftest test-phase1a-pqc-steward-quorum-and-revocation-purge
  (testing "Axiom M1 + Lumen seq 859 #4: ML-DSA-65 steward quorum, --require-pqc steward enforcement, and immediate grace-epoch purge on revocation"
    (let [alice (make-member-kem "p1a-ring-alice")
          s1 (make-mldsa65-id "p1a-steward-1")
          s2 (make-mldsa65-id "p1a-steward-2")
          s3 (make-mldsa65-id "p1a-steward-3")
          ed-steward (env2-h/make-ed-id "p1a-ed-steward")
          sub "bitecho.org/team"
          trusted [(:principal-id s1) (:principal-id s2) (:principal-id s3)]
          pqc-signers [s1 s2]
          mk1 (crypto/sha256 (utf8 "ring-mk-1"))
          mk2 (crypto/sha256 (utf8 "ring-mk-2"))
          mk3 (crypto/sha256 (utf8 "ring-mk-3"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                        :epoch-master-key mk1 :stewards pqc-signers
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 2 :min-key-epoch 1 :reason :scheduled
                        :prev-bundle-cid b1-cid :epoch-master-key mk2 :stewards pqc-signers
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          b2-cid (sb/keybox-bundle-cid b2)
          b3 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 3 :min-key-epoch 3 :reason :revocation
                        :prev-bundle-cid b2-cid :epoch-master-key mk3 :stewards pqc-signers
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          verify-opts {:subnet-id sub :trusted-stewards trusted :threshold 2 :require-pqc? true}
          kr0 (sb/init-keybox-keyring-state {:grace-epochs 2})
          r1 (sb/apply-verified-keybox-bundle kr0 b1 alice verify-opts)
          r2 (sb/apply-verified-keybox-bundle (:state r1) b2 alice verify-opts)
          r3 (sb/apply-verified-keybox-bundle (:state r2) b3 alice verify-opts)
          kr3 (:state r3)
          ;; Classical steward rejected under :require-pqc? true
          ed-b1 (:bundle (sb/seal-epoch-keybox-bundle
                          {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                           :epoch-master-key mk1
                           :stewards [{:signer-id (:pubkey-hex ed-steward) :privkey (:privkey-bytes ed-steward)}]
                           :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-ed-pqc (sb/verify-epoch-keybox-bundle ed-b1 {:subnet-id sub :trusted-stewards [(:pubkey-hex ed-steward)] :threshold 1 :require-pqc? true})
          ;; Circle subnet rejects single :owner-pubkey without governance quorum
          owner-b1 (:bundle (sb/seal-epoch-keybox-bundle
                             {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                              :stewards-mode :owner-key :epoch-master-key mk1
                              :stewards [{:signer-id (:pubkey-hex ed-steward) :privkey (:privkey-bytes ed-steward)}]
                              :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-circle-owner (sb/verify-epoch-keybox-bundle owner-b1 {:subnet-id sub :owner-pubkey (:pubkey-hex ed-steward)})
          ;; Non-private room permits single :owner-pubkey
          room-b1 (:bundle (sb/seal-epoch-keybox-bundle
                            {:subnet-id "room/direct-test" :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                             :stewards-mode :owner-key :epoch-master-key mk1
                             :stewards [{:signer-id (:pubkey-hex ed-steward) :privkey (:privkey-bytes ed-steward)}]
                             :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-room-owner (sb/verify-epoch-keybox-bundle room-b1 {:subnet-id "room/direct-test" :owner-pubkey (:pubkey-hex ed-steward)})]
      (is (true? (:ok? r1)) (pr-str r1))
      (is (true? (:ok? r2)) (pr-str r2))
      (is (true? (:ok? (sb/resolve-decrypt-epoch-key (:state r2) sub 1))) "Grace epoch 1 retained during :scheduled rotation")
      (is (true? (:ok? r3)) (pr-str r3))
      (is (= 3 (:min-key-epoch r3)))
      (is (= 2 (:purged-count r3)) "Revocation at E=3 MUST immediately purge both scheduled grace epochs 1 and 2")
      (is (and (= 2 (get-in kr3 [:diagnostics :keybox-purged-on-revocation]))
               (= :encrypted-broadcast-epoch-revoked (:error (sb/resolve-decrypt-epoch-key kr3 sub 1)))
               (= :encrypted-broadcast-epoch-revoked (:error (sb/resolve-decrypt-epoch-key kr3 sub 2)))
               (true? (:ok? (sb/resolve-decrypt-epoch-key kr3 sub 3)))
               (false? (:ok? r-ed-pqc))
               (= :pqc-sig-required (:error r-ed-pqc))
               (false? (:ok? r-circle-owner))
               (= :keybox-unauthenticated (:error r-circle-owner))))
      (is (true? (:ok? r-room-owner))))))

(deftest test-phase1a-static-kem-keys-fetch-guard-and-subnet-policy-hook
  (testing "BIP B §3 static :kem-keys SPKI/raw validation & monotonic :kem/seq (U11)"
    (let [m (make-member-kem "p1a-kem-u11")
          x-spki (:x25519-pub m)
          x-raw (:bytes (sb/strip-x25519-pub-spki x-spki))
          kem-spki (fressian/concat-bytes (fressian/hex->bytes "308204b2300b0609608648016503040402038204a100") (:mlkem768-ek m))
          k1 (sb/validate-kem-keys {:kem/seq 1
                                    :kem/alg sb/hybrid-kem-keys-alg
                                    :x25519-pub (basalt/bytes->hex x-spki)
                                    :mlkem768-ek (basalt/bytes->hex kem-spki)})
          k2 (sb/validate-kem-keys-transition 1 {:kem/seq 2
                                                 :kem/alg sb/hybrid-kem-keys-alg
                                                 :x25519-pub x-raw
                                                 :mlkem768-ek (:mlkem768-ek m)})
          k-stale (sb/validate-kem-keys-transition 2 {:kem/seq 2
                                                      :kem/alg sb/hybrid-kem-keys-alg
                                                      :x25519-pub x-spki
                                                      :mlkem768-ek (:mlkem768-ek m)})
          k-bad-alg (sb/validate-kem-keys {:kem/seq 1 :kem/alg "classical-x25519"
                                           :x25519-pub x-spki :mlkem768-ek (:mlkem768-ek m)})]
      (is (and (and (true? (:ok? k1)) (pr-str k1)
                    (= 32 (fressian/count-bytes (get-in k1 [:kem-keys :x25519-pub-bytes])))
                    (= 1184 (fressian/count-bytes (get-in k1 [:kem-keys :mlkem768-ek-bytes])))
                    (true? (:ok? k2)) (pr-str k2))
               (and (= 2 (get-in k2 [:kem-keys :kem/seq]))
                    (false? (:ok? k-stale))
                    (= :stale-kem-seq (:error k-stale))
                    (false? (:ok? k-bad-alg)))
               (= :pqc-suite-required (:error k-bad-alg))))))

  (testing "Lumen seq 859 #2 bounded future-epoch keybox fetch guard (T-ENC-2)"
    (let [kr0 (sb/init-keybox-keyring-state {:max-tracked-fetches 4 :fetch-window-ms 60000 :max-fetches-per-epoch 2})
          r-unverified (env2-h/admit-keybox kr0 "bitecho.org/dev" 99 false 1000)
          a1 (env2-h/admit-keybox kr0 "bitecho.org/dev" 99 true 1000)
          a2 (env2-h/admit-keybox (:state a1) "bitecho.org/dev" 99 true 2000)
          a3 (env2-h/admit-keybox (:state a2) "bitecho.org/dev" 99 true 3000)
          kr-lru (reduce (fn [st ep] (:state (env2-h/admit-keybox st "bitecho.org/dev" ep true (+ 5000 ep))))
                         kr0 (range 1 12))]
      (is (and (false? (:admitted? r-unverified))
               (= :broadcast-sig-invalid (:error r-unverified))
               (true? (:admitted? a1))
               (true? (:admitted? a2))
               (false? (:admitted? a3))
               (= :keybox-fetch-rate-limited (:error a3))
               (<= (count (:fetch-attempts kr-lru)) 4)))
      (is (<= (count (:fetch-order kr-lru)) 4))))

  (testing "core/subnet/validate-subnet-policy validates optional :subnet/confidentiality fail-closed"
    (let [bad-pol {:subnet/id "acme.org/secret"
                   :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors #{"a"}}
                   :subnet/economy {:economy/mode :none}
                   :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}
                   :subnet/confidentiality {:confidentiality/mode :public-cleartext}}
          good-pol (assoc bad-pol :subnet/confidentiality {:confidentiality/mode :encrypted-members
                                                           :confidentiality/cipher sb/mti-cipher-suite
                                                           :confidentiality/min-key-epoch 1})
          legacy-pol (dissoc bad-pol :subnet/confidentiality)]
      (is (and (= :private-subnet-requires-encryption (:error (subnet/validate-subnet-policy bad-pol)))
               (true? (:ok? (subnet/validate-subnet-policy good-pol)))
               (true? (:ok? (subnet/validate-subnet-policy legacy-pol))))))))

(deftest test-phase1a-m1-m2-hardening-and-l1-l2
  (testing "Axiom M1: unsigned bundle fields & uncanonical representations rejected without CID chain DoS"
    (let [alice (make-member-kem "p1a-m1-alice")
          s1 (make-mldsa65-id "p1a-m1-steward-1")
          s2 (make-mldsa65-id "p1a-m1-steward-2")
          sub "bitecho.org/dev"
          trusted [(:principal-id s1) (:principal-id s2)]
          mk1 (crypto/sha256 (utf8 "m1-mk-1"))
          mk2 (crypto/sha256 (utf8 "m1-mk-2"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                        :epoch-master-key mk1 :stewards [s1 s2]
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b1-extra (assoc b1 :evil-unsigned "poison")
          b1-str-reason (assoc b1 :reason "scheduled")
          b1-upper-sub (assoc b1 :subnet-id "Bitecho.Org/Dev")
          b1-nil-prev (assoc b1 :prev-bundle-cid nil)
          v-opts {:subnet-id sub :trusted-stewards trusted :threshold 2}
          kr0 (sb/init-keybox-keyring-state)
          r-poison (sb/apply-verified-keybox-bundle kr0 b1-extra alice v-opts)
          r-ok1 (sb/apply-verified-keybox-bundle kr0 b1 alice v-opts)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 2 :min-key-epoch 1 :reason :scheduled
                        :prev-bundle-cid b1-cid :epoch-master-key mk2 :stewards [s1 s2]
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-ok2 (sb/apply-verified-keybox-bundle (:state r-ok1) b2 alice v-opts)]
      (is (= b1-cid (sb/keybox-bundle-cid b1-extra)) "keybox-bundle-cid must ignore unknown unsigned fields")
      (is (and (false? (:ok? (sb/verify-epoch-keybox-bundle b1-extra v-opts)))
               (= :keybox-unauthenticated (:error (sb/verify-epoch-keybox-bundle b1-extra v-opts)))
               (false? (:ok? (sb/verify-epoch-keybox-bundle b1-str-reason v-opts)))
               (false? (:ok? (sb/verify-epoch-keybox-bundle b1-upper-sub v-opts)))
               (false? (:ok? (sb/verify-epoch-keybox-bundle b1-nil-prev v-opts)))
               (false? (:ok? r-poison))
               (true? (:ok? r-ok1))))
      (is (true? (:ok? r-ok2)) (pr-str r-ok2))))

  (testing "Axiom M2: malformed strings, overflowing BigInts, non-maps, & string sorted-maps NEVER throw"
    (let [big-int #?(:clj 999999999999999999999999999N :cljs 9007199254740993)
          str-smap (sorted-map "a" 1)
          kr0 (sb/init-keybox-keyring-state)
          alice (make-member-kem "p1a-m2-alice")
          base-sub-pol {:subnet/id "bitecho.org/dev"
                        :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors #{"a"}}
                        :subnet/economy {:economy/mode :none}
                        :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}]
      (is (and (= :invalid-confidentiality-policy (:error (sb/validate-confidentiality-policy "bitecho.org/dev" "bad")))
               (= :invalid-min-key-epoch (:error (sb/validate-confidentiality-policy "bitecho.org/dev" {:confidentiality/min-key-epoch "bad"})))
               (= :invalid-min-key-epoch (:error (sb/validate-confidentiality-policy "bitecho.org/dev" {:confidentiality/min-key-epoch big-int})))
               (= :invalid-min-key-epoch (:error (subnet/validate-subnet-policy (assoc base-sub-pol :subnet/confidentiality {:confidentiality/min-key-epoch "bad"}))))
               (= :invalid-min-key-epoch (:error (subnet/validate-subnet-policy (assoc base-sub-pol :subnet/confidentiality {:confidentiality/min-key-epoch big-int}))))
               (= :invalid-confidentiality-policy (:error (subnet/validate-subnet-policy (assoc base-sub-pol :subnet/confidentiality "garbage"))))
               (= :invalid-confidentiality-policy (:error (sb/check-broadcast-confidentiality "bad" {})))
               (= :malformed-encrypted-broadcast (:error (sb/check-broadcast-confidentiality {:confidentiality/mode :encrypted-members} {:bitecho/type 123})))
               (= :malformed-encrypted-broadcast (:error (sb/check-broadcast-confidentiality {:confidentiality/mode :encrypted-members} {:bitecho/type :p2p-encrypted-broadcast :key-epoch "bad"})))
               (= :malformed-encrypted-broadcast (:error (sb/check-broadcast-confidentiality {:confidentiality/mode :encrypted-members} {:bitecho/type :p2p-encrypted-broadcast :key-epoch big-int})))
               (vector? (sb/canonical-keybox-manifest-tuple {:key-epoch "bad" :reason 123 :stewards-mode 456}))
               (nil? (sb/keybox-bundle-cid str-smap))
               (= :invalid-steward-signer (:error (sb/sign-epoch-keybox-bundle {} "not-coll" "bad-opts")))
               (= :keybox-unauthenticated (:error (sb/verify-epoch-keybox-bundle str-smap "bad-opts")))
               (= :keybox-seal-failed (:error (sb/seal-epoch-keybox-bundle "bad")))
               (= :invalid-key-epoch (:error (sb/seal-epoch-keybox-bundle {:subnet-id "bitecho.org/dev" :key-epoch big-int})))
               (= :keybox-open-failed (:error (sb/open-epoch-keybox-bundle {:subnet-id "bitecho.org/dev" :key-epoch "bad"} alice {:allow-unauthenticated-legacy? true})))
               (= :keybox-open-failed (:error (sb/open-epoch-keybox-bundle {:subnet-id "bitecho.org/dev" :key-epoch big-int} alice {:allow-unauthenticated-legacy? true})))
               (= :keybox-unauthenticated (:error (sb/apply-verified-keybox-bundle kr0 str-smap alice "bad-opts")))
               (= :malformed-encrypted-broadcast (:error (sb/resolve-decrypt-epoch-key kr0 "bitecho.org/dev" "bad")))
               (= :malformed-encrypted-broadcast (:error (sb/resolve-decrypt-epoch-key kr0 "bitecho.org/dev" big-int)))
               (= :malformed-encrypted-broadcast (:error (env2-h/admit-keybox kr0 "bitecho.org/dev" 1 true "bad-now" "bad-opts")))
               (false? (:duplicate? (sb/dedup-encrypted-broadcast (sb/init-replay-dedup-state) {:seq "bad"})))
               (= :invalid-key-epoch (:error (sb/seal-subnet-broadcast {:subnet-id "bitecho.org/dev" :sender (:member-id alice) :key-epoch big-int})))))
      (is (= :malformed-encrypted-broadcast (:error (sb/open-subnet-broadcast str-smap "bad-opts"))))))

  (testing "Axiom L1 & L2: global fetch budget survives LRU eviction, negative caps clamp, multisig seal rejects forged proof"
    (let [kr0 (sb/init-keybox-keyring-state {:max-tracked-fetches 2 :max-fetches-per-epoch 2 :max-global-fetches 4 :fetch-window-ms 60000})
          kr-neg (env2-h/admit-keybox kr0 "bitecho.org/dev" 1 true 1000 {:max-tracked-fetches -5 :fetch-window-ms -10 :max-fetches-per-epoch -2})
          after4 (reduce (fn [st ep] (env2-h/admit-keybox (:state st) "bitecho.org/dev" ep true (+ 1000 ep)))
                         {:state kr0} [1 2 3 4])
          denied5 (env2-h/admit-keybox (:state after4) "bitecho.org/dev" 5 true 1005)
          m1 (make-mldsa65-id "p1a-l2-ms-1")
          m2 (make-mldsa65-id "p1a-l2-ms-2")
          ms-desc (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk m1) (:signer-pk m2)])
          mk (crypto/sha256 (utf8 "p1a-l2-mk"))
          r-forged (sb/seal-subnet-broadcast
                    {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                     :sender (:principal-id ms-desc) :sig-alg :multisig-mldsa65
                     :principal-signer {:principal-proof {:principal-id (:principal-id ms-desc)
                                                          :signer-alg :multisig-mldsa65
                                                          :multisig-descriptor (:descriptor ms-desc)
                                                          :member-proofs [{:signer-pk (:signer-pk m1) :sig "00"}]}}
                     :seq 1 :text "forged-seal" :epoch 10 :burn-amount 0 :epoch-master-key mk})
          r-direct (sb/seal-subnet-broadcast
                    {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                     :sender (:principal-id ms-desc) :sig-alg :multisig-mldsa65
                     :principal-signer {:multisig-descriptor (:descriptor ms-desc)
                                        :member-signers [m1 m2]}
                     :seq 1 :text "signed-seal" :epoch 10 :burn-amount 0 :epoch-master-key mk})]
      (is (and (true? (:admitted? kr-neg))
               (= 1 (count (get-in kr-neg [:state :fetch-attempts])))
               (true? (:admitted? after4))
               (false? (:admitted? denied5))
               (= :keybox-fetch-rate-limited (:error denied5))
               (= :global (get-in denied5 [:diagnose :scope]))
               (false? (:ok? r-forged))
               (= :broadcast-sig-invalid (:error r-forged))))
      (is (true? (:ok? r-direct)) (pr-str r-direct))
      (is (= "signed-seal" (get-in (sb/open-subnet-broadcast (:envelope r-direct) {:require-pqc? true :epoch-master-key mk})
                                   [:inner :text]))))))

(deftest test-t-enc-5-golden-vector-parity
  (testing "Axiom L2 / T-ENC-5: Pinned deterministic encrypted broadcast & keybox CID golden vector (JVM == CLJS)"
    (let [kp (crypto/generate-keypair "t-enc-5-golden-alice")
          pk (basalt/bytes->hex (:public kp))
          mk (crypto/sha256 (utf8 "t-enc-5-golden-mk"))
          salt (basalt/hex->bytes "00112233445566778899aabbccddeeff")
          aad (sb/canonical-aad-bytes "bitecho.org/dev" 1 pk 7 "00112233445566778899aabbccddeeff" sb/mti-cipher-suite)
          res (sb/seal-subnet-broadcast
               {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                :sender pk :privkey (:private kp) :seq 7 :text "golden-vector-v1"
                :epoch 100 :burn-amount 0 :epoch-master-key mk :msg-salt salt})
          env (:envelope res)
          opened (sb/open-subnet-broadcast env {:epoch-master-key mk})
          bundle {:bitecho/type :subnet/epoch-key-bundle
                  :subnet-id "bitecho.org/dev" :key-epoch 1 :min-key-epoch 1
                  :reason :scheduled :revoked-before-epoch 0 :issued-epoch 100
                  :stewards-mode :governance-multisig
                  :member-keyboxes {(sb/blinded-keybox-member-index "bitecho.org/dev" 1 pk)
                                    {:eph-x25519-pub-hex "1111" :mlkem768-ct-hex "2222"
                                     :wrap-salt-hex "3333" :wrapped-key-hex "4444"}}}]
      (is (and (= "302a300506032b65700321004600ea610e124015afaf92d872ef1a5ecbbbecdfd9798942a3442e7b5b25e5a5" pk)
               (= "ebe3186269746563686f2d62636173742d656e632d6161642d7631e30f6269746563686f2e6f72672f64657601e350583330326133303035303630333262363537303033323130303436303065613631306531323430313561666166393264383732656631613565636262626563646664393739383934326133343432653762356232356535613507e3203030313132323333343435353636373738383939616162626363646465656666e32973756974652d76322d7832353531392d6d6c6b656d3736382d6368616368613230706f6c7931333035"
                  (basalt/bytes->hex aad))
               (= 1056 (count (:ciphertext-hex env)))
               (= "dbab131f0cb98cba8d16ce9df0eb8170529ffbaf47e7ce6b4bd9eadff43b03ad"
                  (basalt/bytes->hex (crypto/sha256 (basalt/hex->bytes (:ciphertext-hex env)))))
               (= "7a3a62fc0863c1f95f95bd5eae4fce6d910116052382cfcbb86eeec69f74357f2e5b42cd36632ccc7798ada5f4a2b6cb05acc3e1d7c1258e2baf3a412620ec06"
                  (:signature env))
               (= "23d37eb28e039a12326fa7ae350d8b4c9ce2cd94164fa1c5106105475334ef93"
                  (sb/keybox-bundle-cid bundle))
               (true? (:ok? opened))
               (= "golden-vector-v1" (get-in opened [:inner :text])))))))

(deftest test-phase1b-prism-l1-and-l2-hardening
  (testing "Prism seq 8 L1 & L2: keybox-bundle-cid normalizes BigInt epochs to Long, and seal-subnet-broadcast rejects empty multisig :member-proofs by default"
    (let [kp (crypto/generate-keypair "t-enc-5-golden-alice")
          pk (basalt/bytes->hex (:public kp))
          long-bundle {:bitecho/type :subnet/epoch-key-bundle
                       :subnet-id "bitecho.org/dev" :key-epoch 1 :min-key-epoch 1
                       :reason :scheduled :revoked-before-epoch 0 :issued-epoch 100
                       :stewards-mode :governance-multisig
                       :member-keyboxes {(sb/blinded-keybox-member-index "bitecho.org/dev" 1 pk)
                                         {:eph-x25519-pub-hex "1111" :mlkem768-ct-hex "2222"
                                          :wrap-salt-hex "3333" :wrapped-key-hex "4444"}}}
          big-one #?(:clj 1N :cljs 1)
          big-zero #?(:clj 0N :cljs 0)
          big-hundred #?(:clj 100N :cljs 100)
          big-bundle (assoc long-bundle
                            :key-epoch big-one
                            :min-key-epoch big-one
                            :revoked-before-epoch big-zero
                            :issued-epoch big-hundred)
          m1 (make-mldsa65-id "prism-l2-ms-1")
          m2 (make-mldsa65-id "prism-l2-ms-2")
          ms-desc (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk m1) (:signer-pk m2)])
          ms-pid (:principal-id ms-desc)
          mk (crypto/sha256 (utf8 "prism-l2-mk"))
          r-empty (sb/seal-subnet-broadcast
                   {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                    :sender ms-pid :sig-alg :multisig-mldsa65
                    :principal-signer {:principal-proof {:principal-id ms-pid
                                                         :signer-alg :multisig-mldsa65
                                                         :multisig-descriptor (:descriptor ms-desc)
                                                         :member-proofs []}}
                    :seq 1 :text "empty-ms" :epoch 10 :burn-amount 0 :epoch-master-key mk})]
      (is (= (sb/keybox-bundle-cid long-bundle)
             (sb/keybox-bundle-cid big-bundle))
          "L1: BigInt epoch fields must hash identically to Long")
      (is (false? (:ok? r-empty))
          "L2: Empty :member-proofs on pre-supplied :multisig-mldsa65 must fail closed by default")
      (is (= :broadcast-sig-invalid (:error r-empty))))))

;; =============================================================================
;; Section: d54_bip024_circles_on_subnets
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- gen-kp
  []
  (let [kp (crypto/generate-keypair)
        pk-hex (circle/normalize-spki-pubkey (basalt/bytes->hex (:public kp)))]
    (assoc kp :spki-hex pk-hex)))

(def ^:private test-genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private test-purpose-cid
  "1111111111111111111111111111111111111111111111111111111111111111")

(def ^:private test-consent-cid
  "2222222222222222222222222222222222222222222222222222222222222222")

(defn- sample-retention
  []
  {:max-entries 256 :max-bytes 4194304 :rotate-every-entries 64 :ttl-epochs 26280})

(defn- sample-storage
  [payer-pk]
  {:bytes-at-rest 2048 :cache-incentive :free-self-hosted :payer-pubkey payer-pk :fee-ech 0})

;; =============================================================================
;; 1. Blocker 1 & 2 (INV-C3, MUT-09, MUT-12):
;;    Network URI Isolation, Epoch Expiry, Fail-Closed ACL, SPKI & Browser Persistence
;; =============================================================================

(defspec ^{:doc "Generative property verifying cross-network isolation, epoch-scoped expiry, fail-closed ACL, and browser persistence."}
  prop-bip024-mainnet-replay-expiry-and-browser-roundtrip
  25
  (prop/for-all [ep (gen/choose 100 50000)
                 ttl (gen/choose 1 1000)
                 extra-epoch (gen/choose 0 500)]
                (let [net-dev "devnet.bitecho.org"
                      net-main "bitecho.org"
                      net-main-legacy "mainnet.bitecho.org"
                      ;; Blocker 1: devnet <-> bitecho.org MUST NEVER be equivalent
                      dev-main-isolated? (and (not (config/equivalent-subnet-id? net-dev net-main net-dev))
                                              (not (config/equivalent-subnet-id? net-dev net-main net-main))
                                              (not (config/equivalent-subnet-id? net-main net-dev net-dev))
                                              (config/equivalent-subnet-id? net-main net-main-legacy net-main)
                                              (config/equivalent-subnet-id? net-main-legacy net-main net-main-legacy))
                      ;; Blocker 2: :pointer/expires-epoch compared strictly against :current-epoch, NEVER :now-ms
                      kp (gen-kp)
                      auth-kp (gen-kp)
                      target-cid (principal/descriptor-cid {:path "root" :seq 1})
                      exp-epoch (+ ep ttl)
                      dir-proof (data/create-directory-entity-proof
                                 [{:pubkey (:spki-hex kp) :privkey (:private kp)}]
                                 net-dev "dir/root" 1 target-cid 1 [(:spki-hex kp)])
                      ptr (data/sign-pointer
                           (:private auth-kp)
                           {:pointer/authority (:spki-hex auth-kp)
                            :pointer/subnet net-dev
                            :pointer/path "dir/root"
                            :pointer/seq 1
                            :pointer/target target-cid
                            :pointer/expires-epoch exp-epoch
                            :pointer/proof dir-proof})
                      acl [{:pattern "dir/*"
                            :principal {:type :directory-entity
                                        :authority (:spki-hex auth-kp)
                                        :owner-multisig {:threshold 1 :pubkeys [(:spki-hex kp)]}}}]
                      ;; Even with a huge wall-clock now-ms >> exp-epoch, current-epoch < exp-epoch MUST pass
                      res-valid (data/verify-pointer ptr {:subnet net-dev
                                                          :path-acl acl
                                                          :current-epoch ep
                                                          :now-ms 1800000000000})
                      ;; When current-epoch >= exp-epoch, MUST fail closed with :pointer-expired
                      res-expired (data/verify-pointer ptr {:subnet net-dev
                                                            :path-acl acl
                                                            :current-epoch (+ exp-epoch extra-epoch)
                                                            :now-ms 1000})
                      ;; Missing/empty :path-acl MUST fail closed with :missing-path-acl
                      res-no-acl (data/verify-pointer ptr {:subnet net-dev :current-epoch ep})
                      res-empty-acl (data/verify-pointer ptr {:subnet net-dev :path-acl [] :current-epoch ep})
                      ;; Browser persistence whitelist preserves all BIP-024 non-liveness keys
                      persisted {:entity-descriptors {"devnet.bitecho.org/root" {:version 1}}
                                 :vaults {"vault:devnet.bitecho.org/root" {:balance 5000 :vault-seq 1}}
                                 :validator-set-history {0 {:committee [(:spki-hex kp)]}}
                                 :network-genesis-cid test-genesis-cid
                                 :advisory-twin-pubkeys [(:spki-hex auth-kp)]
                                 :directory-cache-v2 {"devnet.bitecho.org/root" {:cid target-cid}}
                                 ;; Derived runtime liveness MUST still be stripped
                                 :connected? true
                                 :connection-error "transient"}
                      sanitized (browser/sanitize-state-for-persistence persisted)]
                  (and dev-main-isolated?
                       (:ok? res-valid)
                       (false? (:ok? res-expired))
                       (= :pointer-expired (:error res-expired))
                       (false? (:ok? res-no-acl))
                       (= :missing-path-acl (:error res-no-acl))
                       (false? (:ok? res-empty-acl))
                       (= :missing-path-acl (:error res-empty-acl))
                       (= (:entity-descriptors persisted) (:entity-descriptors sanitized))
                       (= (:vaults persisted) (:vaults sanitized))
                       (= (:validator-set-history persisted) (:validator-set-history sanitized))
                       (= (:network-genesis-cid persisted) (:network-genesis-cid sanitized))
                       (= (:advisory-twin-pubkeys persisted) (:advisory-twin-pubkeys sanitized))
                       (= (:directory-cache-v2 persisted) (:directory-cache-v2 sanitized))
                       (not (contains? sanitized :connected?))
                       (not (contains? sanitized :connection-error))))))

(deftest test-blocker1-and-blocker2-directory-acl-spki-and-discipline
  (testing "MUT-09: devnet <-> bitecho.org alias is deleted and :strict-network-uri? is true on all networks"
    (is (and (false? (config/equivalent-subnet-id? "devnet.bitecho.org" "bitecho.org" "devnet.bitecho.org"))
             (false? (config/equivalent-subnet-id? "bitecho.org" "devnet.bitecho.org" "bitecho.org"))
             (true? (config/equivalent-subnet-id? "bitecho.org" "mainnet.bitecho.org" "bitecho.org"))
             (true? (:strict-network-uri? config/devnet-config))
             (true? (:strict-network-uri? (config/devnet-6-config)))
             (true? (:strict-network-uri? config/testnet-config))))
    (is (true? (:strict-network-uri? config/mainnet-config))))

  (testing "Blocker 2: 64-hex and 88-hex SPKI DER pubkeys canonicalize & dedup to a single signer"
    (let [kp (gen-kp)
          spki (:spki-hex kp)
          raw64 (subs spki 24)]
      (is (and (= 88 (count spki))
               (= spki (circle/normalize-spki-pubkey raw64))
               (= spki (circle/normalize-spki-pubkey (str/upper-case spki)))))
      (is (= [spki] (principal/dedup-spki-pubkeys [spki raw64 (str/upper-case raw64)])))))

  (testing "Blocker 2: dir/* rejects :proof/type :self for both writes and tombstones"
    (let [auth-kp (gen-kp)
          owner-kp (gen-kp)
          acl [{:pattern "dir/*"
                :principal {:type :directory-entity
                            :authority (:spki-hex auth-kp)
                            :owner-multisig {:threshold 1 :pubkeys [(:spki-hex owner-kp)]}}}]
          self-write (data/sign-pointer
                      (:private auth-kp)
                      {:pointer/authority (:spki-hex auth-kp)
                       :pointer/subnet "devnet.bitecho.org"
                       :pointer/path "dir/root"
                       :pointer/seq 1
                       :pointer/target test-genesis-cid
                       :pointer/expires-epoch 2000
                       :pointer/proof {:proof/type :self}})
          self-tombstone (data/sign-pointer
                          (:private auth-kp)
                          {:pointer/authority (:spki-hex auth-kp)
                           :pointer/subnet "devnet.bitecho.org"
                           :pointer/path "dir/root"
                           :pointer/seq 2
                           :pointer/target nil
                           :pointer/expires-epoch 2000
                           :pointer/proof {:proof/type :self}})]
      (is (false? (:ok? (data/verify-pointer self-write {:subnet "devnet.bitecho.org" :path-acl acl :current-epoch 10}))))
      (is (false? (:ok? (data/verify-pointer self-tombstone {:subnet "devnet.bitecho.org" :path-acl acl :current-epoch 10}))))))

  (testing "Blocker 2: validate-pointer-discipline supports :owner-multisig and mandates :storage-accounting on BIP-024 descriptors"
    (let [kp (gen-kp)
          base {:bitecho/type :directory/entity-descriptor
                :owner-multisig {:threshold 1 :pubkeys [(:spki-hex kp)]}
                :retention-policy (sample-retention)
                :storage-accounting (sample-storage (:spki-hex kp))}]
      (is (and (:ok? (mem-const/validate-pointer-discipline base))
               (false? (:ok? (mem-const/validate-pointer-discipline (dissoc base :storage-accounting))))
               (false? (:ok? (mem-const/validate-pointer-discipline (assoc-in base [:owner-multisig :threshold] 2)))))))))

;; =============================================================================
;; 2. Blocker 3 (INV-C1, INV-C2, MUT-10):
;;    SCI Persistent Vaults, Anti-Malleability, 0-Take :allocate & 7-Bucket INV-C1
;; =============================================================================

(defspec ^{:doc "Generative property verifying persistent vault relock, anti-malleability, concurrency race rejection, and 7-bucket INV-C1."}
  prop-bip024-vault-relock-bounded-state-conservation-and-discipline
  25
  (prop/for-all [initial-bal (gen/choose 10000 500000)
                 release-amt (gen/choose 100 2000)
                 alloc-amt (gen/choose 100 2000)]
                (let [k1 (gen-kp)
                      k2 (gen-kp)
                      k3 (gen-kp)
                      recv-kp (gen-kp)
                      pubkeys [(:spki-hex k1) (:spki-hex k2) (:spki-hex k3)]
                      puzzle-src (vault/canonical-multisig-treasury-puzzle-source 2 pubkeys)
                      p-hash (puzzle/puzzle-cid puzzle-src)
                      root-ms {:threshold 2 :pubkeys [(:spki-hex k1) (:spki-hex k2) (:spki-hex k3)]}
                      sign-root (fn [tuple]
                                  {(:spki-hex k1) (basalt/bytes->hex (crypto/sign-canonical (:private k1) tuple))
                                   (:spki-hex k2) (basalt/bytes->hex (crypto/sign-canonical (:private k2) tuple))})
                      st0 (assoc (account/init-vaults-state {:network-uri "devnet.bitecho.org"
                                                             :network-genesis-cid test-genesis-cid
                                                             :genesis-custody-supply (+ initial-bal 1002000)
                                                             :root-unallocated (+ initial-bal 1002000)
                                                             :chartered-vaults #{"vault:devnet.bitecho.org/root"
                                                                                 "vault:devnet.bitecho.org/root/protocol"}})
                                 :root-owner-multisig root-ms)
                      c-root-p {:vault-id "vault:devnet.bitecho.org/root"
                                :entity-uri "devnet.bitecho.org/root"
                                :custody-bucket :bootstrap
                                :puzzle-hash p-hash
                                :balance initial-bal
                                :created-epoch 10
                                :funding-source :root-unallocated}
                      c-root (vault/create-vault st0 (assoc c-root-p
                                                            :root-signatures
                                                            (sign-root (account/vault-create-signing-tuple
                                                                        (assoc c-root-p :network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid)))))
                      c-child-p {:vault-id "vault:devnet.bitecho.org/root/protocol"
                                 :entity-uri "devnet.bitecho.org/root/protocol"
                                 :custody-bucket :bootstrap
                                 :puzzle-hash p-hash
                                 :balance 2000
                                 :created-epoch 10
                                 :funding-source :root-unallocated}
                      c-child (vault/create-vault (:state c-root)
                                                  (assoc c-child-p
                                                         :root-signatures
                                                         (sign-root (account/vault-create-signing-tuple
                                                                     (assoc c-child-p :network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid)))))
                      st1 (:state c-child)
                      relock-amt (- initial-bal release-amt alloc-amt)
                      outputs [{:type :release :receiver (:spki-hex recv-kp) :amount release-amt}
                               {:type :allocate :target-vault-id "vault:devnet.bitecho.org/root/protocol" :amount alloc-amt}
                               {:type :relock :amount relock-amt :next-puzzle-hash p-hash}]
                      digest (vault/treasury-spend-digest
                              {:network-uri "devnet.bitecho.org"
                               :network-genesis-cid test-genesis-cid
                               :vault-id "vault:devnet.bitecho.org/root"
                               :puzzle-hash p-hash
                               :vault-seq 1
                               :outputs outputs
                               :next-puzzle-hash p-hash})
                      sig1 (basalt/bytes->hex (crypto/sign (:private k1) digest))
                      sig2 (basalt/bytes->hex (crypto/sign (:private k2) digest))
                      spend-res (vault/spend-vault
                                 st1
                                 {:vault-id "vault:devnet.bitecho.org/root"
                                  :vault-seq 1
                                  :puzzle-source puzzle-src
                                  :solution {:outputs outputs
                                             :next-puzzle-hash p-hash
                                             :signatures {(:spki-hex k1) sig1
                                                          (:spki-hex k2) sig2}}
                                  :epoch 15})
                      st2 (:state spend-res)
                      ;; Concurrent/replay spend with stale vault-seq 1 MUST fail with counted :diagnose
                      race-res (vault/spend-vault
                                st2
                                {:vault-id "vault:devnet.bitecho.org/root"
                                 :vault-seq 1
                                 :puzzle-source puzzle-src
                                 :solution {:outputs outputs
                                            :next-puzzle-hash p-hash
                                            :signatures {(:spki-hex k1) sig1
                                                         (:spki-hex k2) sig2}}
                                 :epoch 15})
                      ;; Tampered outputs (malleability attack) MUST fail
                      tampered-outputs (assoc-in outputs [0 :receiver] (:spki-hex k3))
                      tamper-res (vault/spend-vault
                                  st1
                                  {:vault-id "vault:devnet.bitecho.org/root"
                                   :vault-seq 1
                                   :puzzle-source puzzle-src
                                   :solution {:outputs tampered-outputs
                                              :next-puzzle-hash p-hash
                                              :signatures {(:spki-hex k1) sig1
                                                           (:spki-hex k2) sig2}}
                                   :epoch 15})
                      ;; MUT-10: :refund-intent on vault MUST be forbidden
                      refund-res (vault/reject-vault-refund st2 "vault:devnet.bitecho.org/root")
                      ;; Full 7-bucket INV-C1 conservation check
                      cons-res (account/verify-7-bucket-conservation st2)]
                  (and (:ok? c-root)
                       (:ok? c-child)
                       (:ok? spend-res)
                       (= 2 (:vault-seq (cell-shadow/get-vault st2 "vault:devnet.bitecho.org/root")))
                       (= relock-amt (:balance (cell-shadow/get-vault st2 "vault:devnet.bitecho.org/root")))
                       (= (+ 2000 alloc-amt) (:balance (cell-shadow/get-vault st2 "vault:devnet.bitecho.org/root/protocol")))
                       (false? (:ok? race-res))
                       (= :vault-seq-mismatch (:error race-res))
                       (seq (:effects race-res))
                       (false? (:ok? tamper-res))
                       (false? (:ok? refund-res))
                       (= :vault-refund-forbidden (:error refund-res))
                       (:ok? cons-res)))))

(deftest test-blocker3-vault-bounds-0take-restriction-dac-and-sunset
  (testing "Dust floor, max-vaults, 0-take restriction, :vault-spend-dac atomic revocation, and epoch 26,280 sunset"
    (let [k1 (gen-kp)
          k2 (gen-kp)
          holder (gen-kp)
          recv (gen-kp)
          pubkeys [(:spki-hex k1) (:spki-hex k2)]
          p-src (vault/canonical-multisig-treasury-puzzle-source 2 pubkeys)
          p-hash (puzzle/puzzle-cid p-src)
          root-ms {:threshold 2 :pubkeys pubkeys}
          sign-root (fn [tuple]
                      {(:spki-hex k1) (basalt/bytes->hex (crypto/sign-canonical (:private k1) tuple))
                       (:spki-hex k2) (basalt/bytes->hex (crypto/sign-canonical (:private k2) tuple))})
          st0 (assoc (account/init-vaults-state {:network-uri "devnet.bitecho.org"
                                                 :network-genesis-cid test-genesis-cid
                                                 :max-vaults 2
                                                 :min-vault-balance-ech 1000
                                                 :genesis-custody-supply 100000
                                                 :root-unallocated 100000
                                                 :chartered-vaults #{"vault:root"}})
                     :root-owner-multisig root-ms)
          ;; Dust floor rejected
          dust-res (vault/create-vault st0 {:vault-id "vault:dust"
                                            :entity-uri "devnet.bitecho.org/id/x"
                                            :puzzle-hash p-hash
                                            :balance 500
                                            :created-epoch 1})
          c1-p {:vault-id "vault:root"
                :entity-uri "devnet.bitecho.org/root"
                :custody-bucket :bootstrap
                :puzzle-hash p-hash
                :balance 50000
                :created-epoch 1
                :funding-source :root-unallocated}
          c1 (vault/create-vault st0 (assoc c1-p
                                            :root-signatures
                                            (sign-root (account/vault-create-signing-tuple
                                                        (assoc c1-p :network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid)))))
          c2-p {:vault-id "vault:leaf"
                :entity-uri "devnet.bitecho.org/id/leaf"
                :custody-bucket nil
                :puzzle-hash p-hash
                :balance 50000
                :created-epoch 1
                :funding-source :root-unallocated}
          c2 (vault/create-vault (:state c1) (assoc c2-p
                                                    :root-signatures
                                                    (sign-root (account/vault-create-signing-tuple
                                                                (assoc c2-p :network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid)))))
          ;; Max vaults cap exceeded
          c3 (vault/create-vault (:state c2) {:vault-id "vault:overflow"
                                              :entity-uri "devnet.bitecho.org/id/over"
                                              :puzzle-hash p-hash
                                              :balance 5000
                                              :created-epoch 1})
          ;; Issue :vault-spend-dac capped at 500 bps (5% of 50000 = 2500)
          dac-p {:dac-id "vdac-1"
                 :vault-id "vault:root"
                 :holder-pubkey (:spki-hex holder)
                 :max-per-epoch-bps 500
                 :issued-epoch 10
                 :expires-epoch 100}
          dac-res (vault/issue-vault-spend-dac (:state c2)
                                               (assoc dac-p
                                                      :root-signatures
                                                      (sign-root (account/dac-issue-signing-tuple
                                                                  (assoc dac-p :network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid)))))
          sign-dac-spend (fn [amt ep]
                           (basalt/bytes->hex
                            (crypto/sign-canonical
                             (:private holder)
                             (account/dac-spend-signing-tuple {:network-uri "devnet.bitecho.org"
                                                               :network-genesis-cid test-genesis-cid
                                                               :dac-id "vdac-1"
                                                               :vault-id "vault:root"
                                                               :receiver (:spki-hex recv)
                                                               :amount amt
                                                               :epoch ep}))))
          ;; Spend within 500 bps succeeds
          dac-spend-ok (vault/spend-via-vault-dac (:state dac-res)
                                                  {:dac-id "vdac-1"
                                                   :receiver (:spki-hex recv)
                                                   :amount 2000
                                                   :epoch 10
                                                   :signature (sign-dac-spend 2000 10)})
          ;; Exceeding 500 bps in same epoch fails closed
          dac-spend-over (vault/spend-via-vault-dac (:state dac-spend-ok)
                                                    {:dac-id "vdac-1"
                                                     :receiver (:spki-hex recv)
                                                     :amount 1000
                                                     :epoch 10
                                                     :signature (sign-dac-spend 1000 10)})
          ;; Atomic revocation on explicit revoke
          rev-sig (sign-root (account/dac-revoke-signing-tuple {:network-uri "devnet.bitecho.org"
                                                                :network-genesis-cid test-genesis-cid
                                                                :dac-id "vdac-1"
                                                                :vault-id "vault:root"}))
          rev-res (vault/revoke-vault-spend-dac (:state dac-spend-ok) "vdac-1" {:root-signatures rev-sig})
          dac-spend-after-rev (vault/spend-via-vault-dac (:state rev-res)
                                                         {:dac-id "vdac-1"
                                                          :receiver (:spki-hex recv)
                                                          :amount 100
                                                          :epoch 11
                                                          :signature (sign-dac-spend 100 11)})
          ;; Epoch 26,280 sunset burns ONLY :custody-bucket :bootstrap unspent balance
          sunset-res (vault/apply-bootstrap-sunset (:state rev-res) 26280)]
      (is (and (false? (:ok? dust-res))
               (= :vault-below-min-balance (:error dust-res))
               (false? (:ok? c3))
               (= :max-vaults-exceeded (:error c3))
               (:ok? dac-res)
               (:ok? dac-spend-ok)
               (false? (:ok? dac-spend-over))
               (= :vault-dac-epoch-cap-exceeded (:error dac-spend-over))
               (false? (:ok? dac-spend-after-rev))
               (= :vault-dac-revoked (:error dac-spend-after-rev))
               (nil? (cell-shadow/get-vault (:state sunset-res) "vault:root"))
               (= 50000 (:balance (cell-shadow/get-vault (:state sunset-res) "vault:leaf")))))
      (is (:ok? (account/verify-7-bucket-conservation (:state sunset-res)))))))

;; =============================================================================
;; 3. Blocker 4: In-Band Validator-Set Rotation, Historical Catchup & Cold-Root Recovery
;; =============================================================================

(deftest test-blocker4-validator-rotation-catchup-and-cold-root-recovery
  (testing "In-band validator-set descriptor verification, lead epochs, fast equivocation ejection, history catchup & anti-downgrade"
    (let [r1 (gen-kp)
          r2 (gen-kp)
          v1 (gen-kp)
          v2 (gen-kp)
          v3 (gen-kp)
          v4 (gen-kp)
          v5 (gen-kp)
          root-ms {:threshold 2 :pubkeys [(:spki-hex r1) (:spki-hex r2)]}
          comm1 [{:pubkey (:spki-hex v1) :role :core-validator :operator-circle "devnet.bitecho.org/root/protocol"}
                 {:pubkey (:spki-hex v2) :role :core-validator :operator-circle "devnet.bitecho.org/root/protocol"}
                 {:pubkey (:spki-hex v3) :role :core-validator :operator-circle "devnet.bitecho.org/root/protocol"}
                 {:pubkey (:spki-hex v4) :role :infra-validator :operator-circle "devnet.bitecho.org/root/protocol"}]
          desc1 (circle/create-validator-set-descriptor
                 {:network-uri "devnet.bitecho.org"
                  :network-genesis-cid test-genesis-cid
                  :version 1
                  :not-before-epoch 10
                  :epoch-finalized 10
                  :epoch-effective 16
                  :quorum-threshold 3
                  :delegated-operator-circle "devnet.bitecho.org/root/protocol"
                  :consent-round-cid test-consent-cid
                  :committee comm1
                  :retention-policy (sample-retention)
                  :storage-accounting (sample-storage (:spki-hex r1))}
                 [{:pubkey (:spki-hex r1) :privkey (:private r1)}
                  {:pubkey (:spki-hex r2) :privkey (:private r2)}])
          v-res (principal/verify-validator-set-descriptor desc1 {:root-owner-multisig root-ms
                                                                  :network-uri "devnet.bitecho.org"
                                                                  :network-genesis-cid test-genesis-cid
                                                                  :lead-epochs 6})
          ;; Too-early activation without equivocation proof MUST fail
          desc-early (circle/create-validator-set-descriptor
                      {:network-uri "devnet.bitecho.org"
                       :network-genesis-cid test-genesis-cid
                       :version 1
                       :not-before-epoch 10
                       :epoch-finalized 10
                       :epoch-effective 12
                       :quorum-threshold 3
                       :delegated-operator-circle "devnet.bitecho.org/root/protocol"
                       :consent-round-cid test-consent-cid
                       :committee comm1
                       :retention-policy (sample-retention)
                       :storage-accounting (sample-storage (:spki-hex r1))}
                      [{:pubkey (:spki-hex r1) :privkey (:private r1)}
                       {:pubkey (:spki-hex r2) :privkey (:private r2)}])
          v-early (principal/verify-validator-set-descriptor desc-early {:root-owner-multisig root-ms
                                                                         :network-uri "devnet.bitecho.org"
                                                                         :network-genesis-cid test-genesis-cid
                                                                         :lead-epochs 6})
          ;; Epoch-indexed validator-set-history resolution
          history {0 {:committee [(:spki-hex v1) (:spki-hex v2) (:spki-hex v3) (:spki-hex v4)] :quorum-threshold 3}
                   16 {:committee [(:spki-hex v2) (:spki-hex v3) (:spki-hex v4) (:spki-hex v5)] :quorum-threshold 3}}
          ;; Anti-downgrade: once last-finalized-epoch >= 1, static config fallback is forbidden
          downgrade-res (streamlet/resolve-active-validators {:last-finalized-epoch 5
                                                              :strict-validator-history? true
                                                              :validator-set-history {}
                                                              :config {:validators [(:spki-hex v1)]}})
          ;; Cold-Root Emergency Recovery
          rec-bundle (circle/create-cold-root-recovery-bundle
                      {:network-uri "devnet.bitecho.org"
                       :network-genesis-cid test-genesis-cid
                       :recovery-seq 25
                       :last-known-finalized-block-hash test-genesis-cid
                       :committee comm1
                       :quorum-threshold 3}
                      [{:pubkey (:spki-hex r1) :privkey (:private r1)}
                       {:pubkey (:spki-hex r2) :privkey (:private r2)}])
          rec-applied (circle/apply-cold-root-recovery
                       {:last-finalized-epoch 20
                        :validator-set-history history
                        :diagnostics {}}
                       rec-bundle
                       {:root-owner-multisig root-ms
                        :network-uri "devnet.bitecho.org"
                        :network-genesis-cid test-genesis-cid})]
      (is (and (and (:ok? v-res)
                    (false? (:ok? v-early))
                    (= :validator-rotation-lead-too-short (:error v-early)))
               (= (set [(:spki-hex v1) (:spki-hex v2) (:spki-hex v3) (:spki-hex v4)])
                  (set (:committee (streamlet/committee-at-epoch history 10))))
               (= (set [(:spki-hex v2) (:spki-hex v3) (:spki-hex v4) (:spki-hex v5)])
                  (set (:committee (streamlet/committee-at-epoch history 20))))
               (and (false? (:ok? downgrade-res))
                    (= :static-validator-fallback-forbidden (:error downgrade-res))
                    (:ok? rec-applied))
               (some #(= :cold-root-recovery-activated (:reason %)) (:effects rec-applied)))))))

;; =============================================================================
;; 4. Blocker 5 (MUT-11): Hardware YubiKey Faucet Fail-Closed & Unlinkable Voucher
;; =============================================================================

(deftest test-blocker5-faucet-fail-closed-attestation-and-blinded-voucher
  (testing "MUT-11: faucet fails closed when authenticator_verified is omitted or forged without valid CBOR+x5c+PoP"
    (let [treasury (gen-kp)
          claimant (gen-kp)
          rng (crypto/make-random 424242)
          st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                         :network-genesis-cid test-genesis-cid
                                         :treasury-privkey (:private treasury)
                                         :treasury-pubkey (:spki-hex treasury)
                                         :drip-amount-ech 1000
                                         :epoch-drip-cap-ech 2000})
          ch-res (faucet/issue-faucet-challenge st0 {:network-uri "devnet.bitecho.org" :rng rng} 10000)
          nonce (get-in ch-res [:challenge :nonce])
          ;; Omitting attestation / passing client-supplied :authenticator-verified? true MUST FAIL CLOSED!
          forged-res (faucet/reduce-faucet-claim
                      (:state ch-res)
                      {:nonce nonce
                       :credential-id-hash "cred-1"
                       :claimant-pubkey (:spki-hex claimant)
                       :network-uri "devnet.bitecho.org"
                       :authenticator-verified? true}
                      10100)
          ;; fmt="none" inside real CBOR attestationObject MUST be rejected in production (F1)
          ch2 (faucet/issue-faucet-challenge (:state forged-res) {:network-uri "devnet.bitecho.org" :rng rng} 10200)
          n2 (get-in ch2 [:challenge :nonce])
          hw-kp (gen-kp)
          att-none (faucet/build-test-hardware-attestation
                    {:hw-privkey (:private hw-kp)
                     :hw-pubkey (:spki-hex hw-kp)
                     :claimant-privkey (:private claimant)
                     :claimant-pubkey (:spki-hex claimant)
                     :cred-hash "cred-1"
                     :nonce n2
                     :network-uri "devnet.bitecho.org"
                     :fmt "none"})
          fmt-none-res (faucet/reduce-faucet-claim
                        (assoc (:state ch2) :trusted-root-fingerprints #{(:trusted-root-fingerprint att-none)})
                        (assoc att-none
                               :nonce n2
                               :credential-id-hash (:credential-id-hash att-none)
                               :claimant-pubkey (:spki-hex claimant)
                               :network-uri "devnet.bitecho.org")
                        10300)
          ;; Valid CBOR attestationObject + real X.509 x5c chain + attStmt.sig + claimant PoP + pinned root succeeds (F1)
          ch3 (faucet/issue-faucet-challenge (:state fmt-none-res) {:network-uri "devnet.bitecho.org" :rng rng} 10400)
          n3 (get-in ch3 [:challenge :nonce])
          att-payload (faucet/build-test-hardware-attestation
                       {:hw-privkey (:private hw-kp)
                        :hw-pubkey (:spki-hex hw-kp)
                        :claimant-privkey (:private claimant)
                        :claimant-pubkey (:spki-hex claimant)
                        :cred-hash "cred-1"
                        :nonce n3
                        :network-uri "devnet.bitecho.org"
                        :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
                        :fmt "packed"})
          ;; Untrusted / unpinned X.509 root MUST be rejected fail-closed!
          untrusted-root-res (faucet/reduce-faucet-claim
                              (assoc (:state ch3) :trusted-root-fingerprints #{})
                              (assoc att-payload
                                     :nonce n3
                                     :credential-id-hash (:credential-id-hash att-payload)
                                     :claimant-pubkey (:spki-hex claimant)
                                     :network-uri "devnet.bitecho.org"
                                     :epoch 50)
                              10450)
          ;; Re-issue challenge and pin the trusted root fingerprint -> succeeds!
          ch3b (faucet/issue-faucet-challenge (assoc (:state untrusted-root-res)
                                                     :trusted-root-fingerprints #{(:trusted-root-fingerprint att-payload)})
                                              {:network-uri "devnet.bitecho.org" :rng rng} 10460)
          n3b (get-in ch3b [:challenge :nonce])
          att-payload-b (faucet/build-test-hardware-attestation
                         {:hw-privkey (:private hw-kp)
                          :hw-pubkey (:spki-hex hw-kp)
                          :claimant-privkey (:private claimant)
                          :claimant-pubkey (:spki-hex claimant)
                          :cred-hash "cred-1"
                          :nonce n3b
                          :network-uri "devnet.bitecho.org"
                          :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
                          :fmt "packed"})
          st3b (assoc (:state ch3b) :trusted-root-fingerprints #{(:trusted-root-fingerprint att-payload-b)})
          ok-res (faucet/reduce-faucet-claim
                  st3b
                  (assoc att-payload-b
                         :nonce n3b
                         :credential-id-hash (:credential-id-hash att-payload-b)
                         :claimant-pubkey (:spki-hex claimant)
                         :network-uri "devnet.bitecho.org"
                         :epoch 50)
                  10500)
          ;; Same hardware key trying a DIFFERENT credential-id-hash -> blocked by hardware nullifier!
          ch4 (faucet/issue-faucet-challenge (:state ok-res) {:network-uri "devnet.bitecho.org" :rng rng} 10600)
          n4 (get-in ch4 [:challenge :nonce])
          att-payload-2 (faucet/build-test-hardware-attestation
                         {:hw-privkey (:private hw-kp)
                          :hw-pubkey (:spki-hex hw-kp)
                          :claimant-privkey (:private claimant)
                          :claimant-pubkey (:spki-hex claimant)
                          :cred-hash "cred-2-different"
                          :nonce n4
                          :network-uri "devnet.bitecho.org"
                          :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
                          :fmt "packed"})
          sybil-res (faucet/reduce-faucet-claim
                     (assoc (:state ch4) :trusted-root-fingerprints #{(:trusted-root-fingerprint att-payload-2)})
                     (assoc att-payload-2
                            :nonce n4
                            :credential-id-hash (:credential-id-hash att-payload-2)
                            :claimant-pubkey (:spki-hex claimant)
                            :network-uri "devnet.bitecho.org"
                            :epoch 50)
                     10700)
          ;; Unlinkable blinded voucher onboarding with earmarked funding & ledger credit (F10)
          blinding-secret "secret-blinding-factor-999"
          commitment (faucet/blind-voucher-commitment blinding-secret (:spki-hex claimant))
          issued-res (faucet/issue-blinded-voucher (:state ok-res) commitment 1000 50)
          voucher (:voucher issued-res)
          redeemed (faucet/redeem-blinded-voucher (:state issued-res) voucher blinding-secret (:spki-hex claimant) 50)]
      (is (and (false? (:ok? forged-res))
               (= :faucet-attestation-required (:error forged-res))
               (false? (:ok? fmt-none-res))
               (= :faucet-attestation-fmt-rejected (:error fmt-none-res))
               (false? (:ok? untrusted-root-res))
               (= :faucet-attestation-root-untrusted (:error untrusted-root-res))
               (:ok? ok-res)
               (false? (:ok? sybil-res))
               (= :faucet-hardware-already-claimed (:error sybil-res))))
      (is (= [true 1000 true 0 1000]
             [(:ok? issued-res) (:earmarked-voucher-balance (:state issued-res))
              (:ok? redeemed) (:earmarked-voucher-balance (:state redeemed))
              (get-in (:state redeemed) [:ledger (:spki-hex claimant) :balance])]))
      ;; Blinded voucher receipt never links hardware nullifier to claimant
      (is (not-any? (:voucher-receipt redeemed) [:hardware-nullifier :credential-id-hash])))))

;; =============================================================================
;; 5. Blocker 6 (INV-C4, INV-C5):
;;    Sovereignty, Sociocracy (:purpose-cid), Dissolve, Recovery, Advisory Twins & Privacy
;; =============================================================================

(deftest test-blocker6-sovereignty-sociocracy-purpose-cid-and-privacy
  (testing "Unified descriptor uses :purpose-cid (NOT :values-cid), enforces sovereign roots, sociocracy, grow-only twins & :shared-encrypted"
    (let [[r1 r2 p1 p2 indiv twin] (repeatedly 6 gen-kp)
          base-desc {:network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid :entity-kind :circle
                     :visibility :public :purpose-cid test-purpose-cid :retention-policy (sample-retention)
                     :issued-epoch 10 :expires-epoch 27280}
          mk-desc (fn [extra kps]
                    (circle/create-entity-descriptor
                     (merge base-desc {:owner-multisig {:threshold (count kps) :pubkeys (mapv :spki-hex kps)}
                                       :storage-accounting (sample-storage (:spki-hex (first kps)))} extra)
                     (mapv #(hash-map :pubkey (:spki-hex %) :privkey (:private %)) kps)))
          root-desc (mk-desc {:path "root" :members {(:spki-hex r1) {:roles #{:steward}} (:spki-hex r2) {:roles #{:maintainer}}}
                              :consent-round-cid test-consent-cid :custody-bucket :bootstrap :allocation-ech 1000000} [r1 r2])
          sov-desc (mk-desc {:entity-kind :sovereign-id :path (str "id/" (circle/pubkey-cid (:spki-hex indiv)))} [indiv])
          bad-proto (mk-desc {:path "root/inc/protocol" :parent-path "root/inc" :canonical-circle :protocol} [p1 p2])
          ;; Sociocratic consent round: zero :paramount-objection, double-linked, bars advisory twins
          twin-reg (circle/register-advisory-twin #{} (:spki-hex twin))
          bal #(circle/sign-consent-ballot (:private %) (:spki-hex %) test-consent-cid %2)
          v-round #(circle/verify-consent-round (merge {:proposal-cid test-consent-cid :delegate-link-pubkey (:spki-hex p1) :quorum-size 2} %) {:advisory-twin-pubkeys twin-reg})
          consent-ok (v-round {:lead-link-pubkey (:spki-hex r1) :ballots {(:spki-hex r1) (bal r1 :consent) (:spki-hex p1) (bal p1 :consent) (:spki-hex r2) (bal r2 :consent)}})
          consent-blocked (v-round {:lead-link-pubkey (:spki-hex r1) :ballots {(:spki-hex r1) (bal r1 :consent) (:spki-hex p1) (bal p1 :paramount-objection)}})
          consent-twin-spoof (v-round {:lead-link-pubkey (:spki-hex twin) :ballots {(:spki-hex twin) (bal twin :consent) (:spki-hex p1) (bal p1 :consent)}})
          ;; Two-mode privacy: :shared-encrypted leaks zero plaintext roster/home-set
          group-key (crypto/sha256 (fressian/utf8->bytes "circle-group-key-32bytes"))
          priv-desc (assoc root-desc :path "root/inc/secret-proj" :parent-path "root/inc" :visibility :shared-encrypted :home-set ["https://hidden-relay.example.org"])
          enc-envelope (circle/encrypt-shared-descriptor priv-desc group-key {:nonce-bytes (crypto/random-bytes 24)})
          v-ctx {:network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid}]
      (is (and (= test-purpose-cid (:purpose-cid root-desc))
               (not (contains? root-desc :values-cid))
               (:ok? (circle/verify-entity-descriptor root-desc (assoc v-ctx :advisory-twin-pubkeys twin-reg)))
               (:ok? (circle/verify-entity-descriptor sov-desc v-ctx))
               (false? (:ok? (circle/can-org-revoke-entity? root-desc sov-desc)))
               (false? (:ok? (circle/verify-entity-descriptor bad-proto v-ctx)))
               (:ok? consent-ok)
               (= [false :paramount-objection-present] [(:ok? consent-blocked) (:error consent-blocked)])
               (= [false :advisory-twin-cannot-consent] [(:ok? consent-twin-spoof) (:error consent-twin-spoof)])
               (str/includes? (:blinded-path enc-envelope) "/enc/")
               (not (str/includes? (pr-str enc-envelope) "hidden-relay.example.org"))
               (not (contains? enc-envelope :members))))
      (is (= (:members priv-desc) (:members (:descriptor (circle/decrypt-shared-descriptor enc-envelope group-key))))))))

;; =============================================================================
;; 6. Blocker 7 & §8: Deterministic MC CRN, Time-Compression & Fractal Isolation
;; =============================================================================

(deftest test-section8-fractal-isolation
  (testing "§8 Fractal Isolation: generalized root-subnet-id?, epoch-anchored Merkle root, and G4 bridge cap"
    (is (and (true? (config/root-subnet-id? "acme.example.org"))
             (false? (config/root-subnet-id? "acme.example.org/child"))
             (false? (config/root-subnet-id? "child-subnet"))))
    (let [bridge0 {:asset-id "bitecho.org/ECHO"
                   :origin-root "bitecho.org"
                   :locked-escrow 10000
                   :per-root-cap {"acme.example.org" 4000}
                   :wrapped-supply {"acme.example.org" 0}}
          b1 (circle/apply-bridge-transfer bridge0 {:target-root "acme.example.org" :amount 3000})
          b2 (circle/apply-bridge-transfer (:state b1) {:target-root "acme.example.org" :amount 2000})]
      (is (and (:ok? b1)
               (false? (:ok? b2))
               (= :bridge-root-cap-exceeded (:error b2))))
      (is (some #(= :bridge-root-cap-exceeded (:reason %)) (:effects b2))))))

;; =============================================================================
;; 7. Stage 4 seq 2 Regressions (V1 CLJS SCI distinct + V3 hierarchical directory-register)
;; =============================================================================

(deftest test-v1-sci-distinct-in-cljs-and-jvm
  (testing "V1: (distinct [\"a\" \"b\" \"a\"]) evaluates cleanly inside SCI puzzle on both JVM and CLJS"
    (let [src "(fn [env _sol] (if (= 2 (count (distinct [\"a\" \"b\" \"a\"]))) [{:type :release :receiver (:receiver env) :amount (:amount env)}] false))"
          res (puzzle/eval-puzzle src {} {:receiver "alice" :amount 1000 :epoch 1})]
      (is (true? (:valid? res)))
      (is (= [{:type :release :receiver "alice" :amount 1000}] (:conditions res))))))

(deftest test-v3-directory-register-preserves-hierarchical-paths-and-flat-nicknames
  (testing "V3: directory-register preserves hierarchical slash paths while keeping flat nicknames working"
    (let [kp (gen-kp)
          st0 (hub-pers/init-light-state {:pubkey-hex (:spki-hex kp)} {})
          r-hier (hub-dispatch/handle-command st0
                                              {"cmd" "directory-register"
                                               "name" "root/protocol/dev/nexus"
                                               "domain" "devnet.bitecho.org"
                                               "local_only" true}
                                              (:private kp))
          r-qual (hub-dispatch/handle-command st0
                                              {"cmd" "directory-register"
                                               "name" "devnet.bitecho.org/root/inc/board"
                                               "local_only" true}
                                              (:private kp))
          r-flat (hub-dispatch/handle-command st0
                                              {"cmd" "directory-register"
                                               "name" "alice"
                                               "domain" "devnet.bitecho.org"
                                               "local_only" true}
                                              (:private kp))]
      (is (and (true? (hub-common/fx-reply r-hier "ok"))
               (= "devnet.bitecho.org/root/protocol/dev/nexus" (hub-common/fx-reply r-hier "uri"))
               (= "root/protocol/dev/nexus" (hub-common/fx-reply r-hier "nickname"))
               (true? (hub-common/fx-reply r-qual "ok"))
               (= "devnet.bitecho.org/root/inc/board" (hub-common/fx-reply r-qual "uri"))
               (= "root/inc/board" (hub-common/fx-reply r-qual "nickname"))
               (true? (hub-common/fx-reply r-flat "ok"))
               (= "devnet.bitecho.org/alice" (hub-common/fx-reply r-flat "uri"))))
      (is (= "alice" (hub-common/fx-reply r-flat "nickname"))))))

;; =============================================================================
;; 8. Axiom LIGHT Review Closures (F2, F6, F7, F8, F9, F13, F14, F15, MUT-12)
;; =============================================================================

(deftest test-axiom-f2-f6-f7-f8-f9-f13-f14-f15-and-mut12
  (testing "F8 & F13: config/ratified-theta-star exists and mainnet-config enforces :strict-network-uri? true"
    (is (and (map? config/ratified-theta-star)
             (= 26280 (:bootstrap-sunset-epoch config/ratified-theta-star))
             (true? (:strict-network-uri? config/mainnet-config)))))

  (testing "F2: Live streamlet/valid-block-proposal? and verify-ancestor-quorum reject static fallback once last-finalized-epoch >= 1"
    (let [v1 (gen-kp)
          blk (streamlet/sign-block (streamlet/->Block 5 "genesis" [] (:spki-hex v1)) (:private v1))
          b-hash (streamlet/hash-block blk)
          sig (basalt/bytes->hex (crypto/sign (:private v1) (fressian/utf8->bytes b-hash)))
          st {:epoch 5
              :last-finalized-epoch 3
              :strict-validator-history? true
              :validator-set-history {}
              :validators [(:spki-hex v1)]
              :peers-map {(:spki-hex v1) (:public v1)}}
          anc-res (streamlet/verify-ancestor-quorum st {:block blk :votes {(:spki-hex v1) (streamlet/->Vote b-hash 5 sig)}})]
      (is (and (false? (streamlet/valid-block-proposal? st {:block blk}))
               (false? (:valid? anc-res))
               (= :static-validator-fallback-forbidden (:error anc-res))))))

  (testing "F6 & F7: verify-pointer enforces strict :pointer/seq monotonicity, prior-owner binding, and incoming-key PoP"
    (let [auth-kp (gen-kp)
          old-kp (gen-kp)
          new-kp (gen-kp)
          net "devnet.bitecho.org"
          cid (principal/descriptor-cid {:seq 2})
          ;; Proof with prior owner sig + incoming-key PoP
          proof-with-pop (data/create-directory-entity-proof
                          [{:pubkey (:spki-hex old-kp) :privkey (:private old-kp)}]
                          net "dir/root/sub" 2 cid 1 [(:spki-hex new-kp)]
                          {:incoming-signers [{:pubkey (:spki-hex new-kp) :privkey (:private new-kp)}]})
          proof-no-pop (data/create-directory-entity-proof
                        [{:pubkey (:spki-hex old-kp) :privkey (:private old-kp)}]
                        net "dir/root/sub" 2 cid 1 [(:spki-hex new-kp)])
          ptr2 (data/sign-pointer (:private auth-kp)
                                  {:pointer/authority (:spki-hex auth-kp)
                                   :pointer/subnet net
                                   :pointer/path "dir/root/sub"
                                   :pointer/seq 2
                                   :pointer/target cid
                                   :pointer/expires-epoch 500
                                   :pointer/proof proof-with-pop})
          ptr2-no-pop (data/sign-pointer (:private auth-kp)
                                         {:pointer/authority (:spki-hex auth-kp)
                                          :pointer/subnet net
                                          :pointer/path "dir/root/sub"
                                          :pointer/seq 2
                                          :pointer/target cid
                                          :pointer/expires-epoch 500
                                          :pointer/proof proof-no-pop})
          acl-with-prior [{:pattern "dir/*"
                           :principal {:type :directory-entity
                                       :authority (:spki-hex auth-kp)
                                       :owner-multisig {:threshold 1 :pubkeys [(:spki-hex old-kp)]}}}]
          acl-bare [{:pattern "dir/*" :principal {:type :directory-entity :authority (:spki-hex auth-kp)}}]
          rot-ctx {:subnet net :path-acl acl-with-prior :incoming-pubkeys [(:spki-hex new-kp)] :current-epoch 10}
          r-bare (data/verify-pointer ptr2 {:subnet net :path-acl acl-bare :current-epoch 10})
          r-no-pop (data/verify-pointer ptr2-no-pop rot-ctx)
          r-ok (data/verify-pointer ptr2 (assoc rot-ctx :prev-pointer {:pointer/seq 1}))
          r-replay (data/verify-pointer ptr2 (assoc rot-ctx :prev-pointer {:pointer/seq 2}))]
      (is (and (= [false :missing-prior-owner-multisig] [(:ok? r-bare) (:error r-bare)])
               (= [false :missing-or-invalid-incoming-pop] [(:ok? r-no-pop) (:error r-no-pop)])
               (:ok? r-ok)))
      (is (= [false :non-monotonic-pointer-seq] [(:ok? r-replay) (:error r-replay)]))))

  (testing "F9, F14 & F15: :consent-round-cid validation, CSPRNG secretbox nonce non-reuse, and authenticated cancel-recovery"
    (let [r1 (gen-kp)
          g1 (gen-kp)
          attacker (gen-kp)
          desc-no-consent (circle/create-entity-descriptor
                           {:network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid
                            :entity-kind :circle :visibility :public :path "root"
                            :owner-multisig {:threshold 1 :pubkeys [(:spki-hex r1)]}
                            :purpose-cid test-purpose-cid :consent-round-cid nil
                            :policy {:recovery-policy {:guardians [(:spki-hex g1)] :threshold 1 :timelock-epochs 168}}
                            :retention-policy (sample-retention) :storage-accounting (sample-storage (:spki-hex r1))
                            :issued-epoch 10 :expires-epoch 27280}
                           [{:pubkey (:spki-hex r1) :privkey (:private r1)}])
          r-f9 (circle/verify-entity-descriptor desc-no-consent {:network-uri "devnet.bitecho.org" :network-genesis-cid test-genesis-cid})
          gk (crypto/sha256 (fressian/utf8->bytes "f14-key"))
          e1 (circle/encrypt-shared-descriptor desc-no-consent gk {:nonce-bytes (crypto/random-bytes 24)})
          e2 (circle/encrypt-shared-descriptor desc-no-consent gk {:nonce-bytes (crypto/random-bytes 24)})
          pending {:new-owner-multisig {:threshold 1 :pubkeys [(:spki-hex g1)]} :initiated-epoch 50 :executable-epoch 218 :status :pending}
          tuple (circle/cancel-recovery-signing-tuple desc-no-consent pending)
          c-unauth (circle/cancel-recovery desc-no-consent pending {:owner-signatures {(:spki-hex attacker) (basalt/bytes->hex (crypto/sign-canonical (:private attacker) tuple))}})
          c-auth (circle/cancel-recovery desc-no-consent pending {:owner-signatures {(:spki-hex r1) (basalt/bytes->hex (crypto/sign-canonical (:private r1) tuple))}})]
      (is (and (= [false :missing-or-invalid-consent-round-cid] [(:ok? r-f9) (:error r-f9)])
               (not= (:nonce-hex e1) (:nonce-hex e2))
               (= :missing-nonce-bytes (try (circle/encrypt-shared-descriptor desc-no-consent gk) nil
                                            (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) ex (:error (ex-data ex)))))
               (= [false :unauthorized-recovery-cancel] [(:ok? c-unauth) (:error c-unauth)])
               (= [true :cancelled] [(:ok? c-auth) (get-in c-auth [:pending-recovery :status])])))))

  (testing "MUT-12: :pointer/expires-epoch is strictly compared against :current-epoch and NEVER :now-ms"
    (let [auth-kp (gen-kp)
          own-kp (gen-kp)
          net "devnet.bitecho.org"
          cid (principal/descriptor-cid {:mut 12})
          proof (data/create-directory-entity-proof
                 [{:pubkey (:spki-hex own-kp) :privkey (:private own-kp)}]
                 net "dir/root" 1 cid 1 [(:spki-hex own-kp)])
          ptr (data/sign-pointer (:private auth-kp)
                                 {:pointer/authority (:spki-hex auth-kp)
                                  :pointer/subnet net
                                  :pointer/path "dir/root"
                                  :pointer/seq 1
                                  :pointer/target cid
                                  :pointer/expires-epoch 5000
                                  :pointer/proof proof})
          acl [{:pattern "dir/*"
                :principal {:type :directory-entity
                            :authority (:spki-hex auth-kp)
                            :owner-multisig {:threshold 1 :pubkeys [(:spki-hex own-kp)]}}}]]
      ;; now-ms is 1.8 trillion (>> 5000), but current-epoch 4999 < 5000 -> MUST SUCCEED
      (is (:ok? (data/verify-pointer ptr {:subnet net :path-acl acl :current-epoch 4999 :now-ms 1800000000000})))
      ;; now-ms is 1 (<< 5000), but current-epoch 5000 >= 5000 -> MUST FAIL CLOSED
      (is (= :pointer-expired (:error (data/verify-pointer ptr {:subnet net :path-acl acl :current-epoch 5000 :now-ms 1})))))))

(deftest test-bip024-seq3-f1r-f10-f11-v3-hardening
  (testing "F1-R: COSE key-substitution, cred-hash mismatch, and clientDataHash mismatch are rejected fail-closed"
    (let [treasury (gen-kp)
          claimant (gen-kp)
          genuine-hw (gen-kp)
          attacker-hw (gen-kp)
          rng (crypto/make-random 9901)
          st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                         :network-genesis-cid test-genesis-cid
                                         :treasury-pubkey (:spki-hex treasury)
                                         :treasury-privkey (:private treasury)
                                         :drip-amount-ech 1000})
          ;; 1. COSE key-substitution attack: genuine YubiKey attestation replayed with substituted attacker hw-pubkey
          ch1 (faucet/issue-faucet-challenge st0 {:network-uri "devnet.bitecho.org" :rng rng} 20000)
          n1 (get-in ch1 [:challenge :nonce])
          att1 (faucet/build-test-hardware-attestation
                {:hw-privkey (:private genuine-hw)
                 :hw-pubkey (:spki-hex genuine-hw)
                 :claimant-privkey (:private claimant)
                 :claimant-pubkey (:spki-hex claimant)
                 :cred-hash "cred-genuine-1"
                 :nonce n1
                 :network-uri "devnet.bitecho.org"})
          sub-sig (str/lower-case
                   (basalt/bytes->hex
                    (crypto/sign-canonical (:private attacker-hw)
                                           ["bitecho-faucet-assertion-v1" "devnet.bitecho.org" n1 (:credential-id-hash att1)])))
          key-sub-res (faucet/reduce-faucet-claim
                       (assoc (:state ch1) :trusted-root-fingerprints #{(:trusted-root-fingerprint att1)})
                       {:nonce n1
                        :credential-id-hash (:credential-id-hash att1)
                        :claimant-pubkey (:spki-hex claimant)
                        :network-uri "devnet.bitecho.org"
                        :attestation (assoc (:attestation att1)
                                            :hw-pubkey (:spki-hex attacker-hw)
                                            :assertion-sig sub-sig)}
                       20100)
          ;; 2. cred-hash mismatch attack: client supplies arbitrary cred-hash != sha256(authData.credentialId)
          ch2 (faucet/issue-faucet-challenge (:state key-sub-res) {:network-uri "devnet.bitecho.org" :rng rng} 20200)
          n2 (get-in ch2 [:challenge :nonce])
          att2 (faucet/build-test-hardware-attestation
                {:hw-privkey (:private genuine-hw)
                 :hw-pubkey (:spki-hex genuine-hw)
                 :claimant-privkey (:private claimant)
                 :claimant-pubkey (:spki-hex claimant)
                 :cred-hash "cred-genuine-2"
                 :nonce n2
                 :network-uri "devnet.bitecho.org"})
          cred-mismatch-res (faucet/reduce-faucet-claim
                             (assoc (:state ch2) :trusted-root-fingerprints #{(:trusted-root-fingerprint att2)})
                             {:nonce n2
                              :credential-id-hash "forged-arbitrary-cred-hash-does-not-match"
                              :claimant-pubkey (:spki-hex claimant)
                              :network-uri "devnet.bitecho.org"
                              :attestation (:attestation att2)}
                             20300)
          ;; 3. clientDataHash mismatch attack: client supplies tampered clientDataHash
          ch3 (faucet/issue-faucet-challenge (:state cred-mismatch-res) {:network-uri "devnet.bitecho.org" :rng rng} 20400)
          n3 (get-in ch3 [:challenge :nonce])
          att3 (faucet/build-test-hardware-attestation
                {:hw-privkey (:private genuine-hw)
                 :hw-pubkey (:spki-hex genuine-hw)
                 :claimant-privkey (:private claimant)
                 :claimant-pubkey (:spki-hex claimant)
                 :cred-hash "cred-genuine-3"
                 :nonce n3
                 :network-uri "devnet.bitecho.org"})
          cdh-mismatch-res (faucet/reduce-faucet-claim
                            (assoc (:state ch3) :trusted-root-fingerprints #{(:trusted-root-fingerprint att3)})
                            {:nonce n3
                             :credential-id-hash (:credential-id-hash att3)
                             :claimant-pubkey (:spki-hex claimant)
                             :network-uri "devnet.bitecho.org"
                             :attestation (assoc (:attestation att3)
                                                 :client-data-hash-hex
                                                 "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")}
                            20500)]
      (is (and (false? (:ok? key-sub-res))
               (= :faucet-attestation-key-mismatch (:error key-sub-res))
               (= 1 (get-in key-sub-res [:state :diagnostics :faucet-attestation-key-mismatch]))
               (false? (:ok? cred-mismatch-res))
               (= :faucet-credential-hash-mismatch (:error cred-mismatch-res))
               (false? (:ok? cdh-mismatch-res))))
      (is (= :faucet-client-data-hash-mismatch (:error cdh-mismatch-res)))))

  (testing "F10: Blinded voucher claim via reduce-faucet-claim publishes ONLY unlinkable nullifier record"
    (let [treasury (gen-kp)
          claimant (gen-kp)
          hw-kp (gen-kp)
          rng (crypto/make-random 9902)
          secret "blind-secret-seq3-001"
          comm (faucet/blind-voucher-commitment secret (:spki-hex claimant))
          st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                         :network-genesis-cid test-genesis-cid
                                         :treasury-pubkey (:spki-hex treasury)
                                         :treasury-privkey (:private treasury)
                                         :drip-amount-ech 2500
                                         :faucet-balance 10000})
          ch (faucet/issue-faucet-challenge st0 {:network-uri "devnet.bitecho.org" :rng rng} 30000)
          n (get-in ch [:challenge :nonce])
          att (faucet/build-test-hardware-attestation
               {:hw-privkey (:private hw-kp)
                :hw-pubkey (:spki-hex hw-kp)
                :voucher-commitment comm
                :cred-hash "cred-blind-1"
                :nonce n
                :network-uri "devnet.bitecho.org"})
          res (faucet/reduce-faucet-claim
               (assoc (:state ch) :trusted-root-fingerprints #{(:trusted-root-fingerprint att)})
               {:nonce n
                :voucher-commitment comm
                :network-uri "devnet.bitecho.org"
                :epoch 77
                :attestation (:attestation att)}
               30100)
          redeemed (faucet/redeem-blinded-voucher (:state res) (:blinded-voucher res) secret (:spki-hex claimant) 78)]
      (is (and (:ok? res)
               (= :blinded-voucher (:mode res))
               (map? (:blinded-voucher res))
               (nil? (:receipt res))
               (nil? (:receipt-blob res))
               (contains? (:nullifier-record res) :hardware-nullifier)
               (not (contains? (:nullifier-record res) :claimant))
               (not (contains? (:nullifier-record res) :credential-id-hash))
               (= 7500 (:faucet-balance (:state res)))
               (= 2500 (:earmarked-voucher-balance (:state res)))
               (:ok? redeemed)
               (= 0 (:earmarked-voucher-balance (:state redeemed)))))
      (is (= 2500 (get-in (:state redeemed) [:ledger (:spki-hex claimant) :balance])))))

  (testing "F11: compute-merkle-root :anchor-epoch filters future-issued and expired pointers non-vacuously"
    (let [auth (gen-kp)
          net "devnet.bitecho.org"
          cid1 (principal/descriptor-cid {:f11 1})
          cid2 (principal/descriptor-cid {:f11 2})
          p-early (data/sign-pointer (:private auth)
                                     {:pointer/authority (:spki-hex auth)
                                      :pointer/subnet net
                                      :pointer/path "dir/root/early"
                                      :pointer/seq 1
                                      :pointer/issued-epoch 5
                                      :pointer/expires-epoch 15
                                      :pointer/target cid1
                                      :pointer/proof {:proof/type :self}})
          p-late (data/sign-pointer (:private auth)
                                    {:pointer/authority (:spki-hex auth)
                                     :pointer/subnet net
                                     :pointer/path "dir/root/late"
                                     :pointer/seq 1
                                     :pointer/issued-epoch 20
                                     :pointer/expires-epoch 100
                                     :pointer/target cid2
                                     :pointer/proof {:proof/type :self}})
          ptrs {["dir/root/early"] p-early
                ["dir/root/late"] p-late}
          root-ep10 (data/compute-merkle-root ptrs {:anchor-epoch 10})
          root-ep25 (data/compute-merkle-root ptrs {:anchor-epoch 25})
          root-ep10-repeat (data/compute-merkle-root ptrs {:anchor-epoch 10})]
      (is (and (string? root-ep10)
               (string? root-ep25)
               (= root-ep10 root-ep10-repeat)))
      (is (not= root-ep10 root-ep25))))

  (testing "V3: CLI directory-register / lookup / verify preserves hierarchical slash paths"
    (let [reg-cmd (cli/parse-cli-command "directory-register --name root/protocol/dev/nexus --domain devnet.bitecho.org --local-only")
          reg-dom-cmd (cli/parse-cli-command "directory-register --name devnet.bitecho.org/root/protocol/dev/nexus --local-only")
          lookup-cmd (cli/parse-cli-command "directory-lookup --name root/protocol/dev/nexus --domain devnet.bitecho.org")
          verify-cmd (cli/parse-cli-command "directory-verify --name devnet.bitecho.org/root/protocol/dev/nexus")]
      (is (and (= "directory-register" (:cmd reg-cmd))
               (= "root/protocol/dev/nexus" (get-in reg-cmd [:cmd-map "nickname"]))
               (= "devnet.bitecho.org" (get-in reg-cmd [:cmd-map "domain"]))
               (= "root/protocol/dev/nexus" (get-in reg-dom-cmd [:cmd-map "nickname"]))
               (= "devnet.bitecho.org" (get-in reg-dom-cmd [:cmd-map "domain"]))
               (= "root/protocol/dev/nexus" (get-in lookup-cmd [:cmd-map "nickname"]))
               (= "root/protocol/dev/nexus" (get-in verify-cmd [:cmd-map "nickname"]))))
      (is (= "devnet.bitecho.org" (get-in verify-cmd [:cmd-map "domain"]))))))
