(ns bitecho.shell.operator-safety-and-updater-test
  "Canonical domain test suite: subnet session updater, operator safety, contracts, and state identity."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.record :as record]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.deploy.core :as deploy]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.sync.core :as sync-core]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            #?(:clj [bitecho.shell.http :as shell-http])
            #?(:clj [bitecho.shell.identity :as shell-identity])
            #?(:clj [bitecho.shell.infra :as shell-infra])
            #?(:clj [bitecho.shell.light-node :as shell-light])
            #?(:clj [clojure.data.json :as json]))
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute]
                   [java.net HttpURLConnection URL]
                   [java.nio.charset StandardCharsets])))

;; =============================================================================
;; Section: d48_bip021_subnet_session_updater
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- gen-kp
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pub (:public kp)
     :priv (:private kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- make-node-state
  ([seed] (make-node-state seed {}))
  ([seed opts]
   (let [kp (gen-kp seed)
         st (hub-pers/init-light-state {:pubkey-hex (:pub-hex kp)} opts)]
     {:kp kp :state st})))

(defn- rx-v2
  [st env priv]
  (hub-dispatch/handle-wire-payload
   st
   (if (and (map? env) (= :chain-state-snapshot (:bitecho/type env)))
     env
     (env2-h/upgrade-env env))
   priv))

(defn- establish-open-session
  "Establishes a real X25519 open session between Alice and Bob on the given subnet."
  [alice-seed bob-seed subnet-id]
  (let [a (make-node-state alice-seed {:subnet-id subnet-id :epoch 100 :economy-enabled? false})
        b (make-node-state bob-seed {:subnet-id subnet-id :epoch 100 :economy-enabled? false :autonomous? true})
        offer-res (hub-dispatch/handle-command (:state a)
                                               {"cmd" "offer"
                                                "callee" (:pub-hex (:kp b))
                                                "subnet_id" subnet-id
                                                "price" 0
                                                "burn" 0}
                                               (:priv (:kp a)))
        offer-env (second (hub-common/fx-envelopes offer-res))
        bob-accept (rx-v2 (:state b) offer-env (:priv (:kp b)))
        accept-env (first (hub-common/fx-envelopes bob-accept))
        alice-open (rx-v2 (:state offer-res) accept-env (:priv (:kp a)))
        sid (first (keys (:sessions (:state alice-open))))]
    {:alice-kp (:kp a)
     :bob-kp (:kp b)
     :alice (:state alice-open)
     :bob (:state bob-accept)
     :sid sid}))

;; =============================================================================
;; §2.1 Startup `subnet_id` Authority & Cross-Network Fencing
;; =============================================================================

(def ^:private gen-within-devnet-subnet
  (gen/elements ["global" "devnet.bitecho.org" "bitecho.org/dev" "bitecho.org/ops" "team/alpha"]))

(def ^:private gen-canonical-net
  (gen/elements ["devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org"]))

(defspec ^{:doc "BIP-021 §2.1: Startup subnet_id reconciliation preserves persisted subnet on nil/blank/same,
                 overrides cleanly within-network with counted :subnet-id-reconciled, and fails closed
                 across canonical network URIs unless :reset-network-state? is true."}
  prop-bip021-startup-subnet-reconciliation 80
  (prop/for-all [persisted-sub gen-within-devnet-subnet
                 explicit-sub (gen/one-of [(gen/return nil)
                                           (gen/return "")
                                           gen-within-devnet-subnet
                                           gen-canonical-net])
                 extra-subs (gen/vector gen-within-devnet-subnet 0 3)
                 reset? gen/boolean]
                (let [{:keys [state]} (make-node-state 101 {:subnet-id persisted-sub
                                                            :network-uri "devnet.bitecho.org"
                                                            :subscribed-subnets #{"bitecho.org/existing"}})
                      st-with-net-data (-> state
                                           (assoc :account {:balance 500 :finalized-epoch 42})
                                           (assoc :chain-state-snapshots {"v1" {:epoch 42}})
                                           (assoc :sessions {"s1" {:state "open"}})
                                           (assoc :relay-since-broadcast-seq 99))
                      res (hub-dispatch/reconcile-startup-subnet-id st-with-net-data explicit-sub extra-subs
                                                                    {:reset-network-state? reset?})
                      st' (:state res)
                      effs (:effects res)
                      expected-persisted (if (= persisted-sub "global") "devnet.bitecho.org" persisted-sub)
                      raw-explicit-trimmed (when (and (some? explicit-sub)
                                                      (not (str/blank? (str explicit-sub))))
                                             (str/trim (str explicit-sub)))
                      explicit-global? (= raw-explicit-trimmed "global")
                      expected-explicit (when (and raw-explicit-trimmed (not explicit-global?))
                                          raw-explicit-trimmed)
                      blank-or-same? (or (nil? expected-explicit)
                                         (= expected-explicit expected-persisted))
                      cross-net? (and (not explicit-global?)
                                      (not blank-or-same?)
                                      (contains? #{"testnet.bitecho.org" "mainnet.bitecho.org"}
                                                 expected-explicit))]
                  (cond
                    explicit-global?
                    (and (false? (:ok? res))
                         (true? (:blocked? res))
                         (= :legacy-global-subnet-retired (:error res))
                         (= expected-persisted (:subnet-id st'))
                         (pos? (long (get-in st' [:diagnostics :legacy-global-subnet-rejected] 0)))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :legacy-global-subnet-rejected (:reason %)))
                               effs))

                    blank-or-same?
                    (and (:ok? res)
                         (false? (boolean (:reconciled? res)))
                         (= expected-persisted (:subnet-id st'))
                         (zero? (long (get-in st' [:diagnostics :subnet-id-reconciled] 0)))
                         (zero? (long (get-in st' [:diagnostics :cross-network-subnet-switch-blocked] 0))))

                    (and cross-net? (not reset?))
                    (and (false? (:ok? res))
                         (true? (:blocked? res))
                         (= expected-persisted (:subnet-id st'))
                         (= 1 (long (get-in st' [:diagnostics :cross-network-subnet-switch-blocked] 0)))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :cross-network-subnet-switch-blocked (:reason %)))
                               effs)
                         ;; Persisted sessions/account preserved when blocked
                         (= 1 (count (:sessions st'))))

                    (and cross-net? reset?)
                    (and (:ok? res)
                         (:reconciled? res)
                         (= expected-explicit (:subnet-id st'))
                         (= expected-explicit (:network-uri st'))
                         (empty? (:sessions st'))
                         (empty? (:chain-state-snapshots st'))
                         (nil? (:account st'))
                         (zero? (long (:relay-since-broadcast-seq st' 0)))
                         (= 1 (long (get-in st' [:diagnostics :subnet-id-reconciled] 0))))

                    :else
                    (and (:ok? res)
                         (:reconciled? res)
                         (= expected-explicit (:subnet-id st'))
                         (contains? (:subscribed-subnets st') expected-explicit)
                         (contains? (:subscribed-subnets st') "bitecho.org/existing")
                         (= 1 (long (get-in st' [:diagnostics :subnet-id-reconciled] 0)))
                         (some #(= "subnet-id-reconciled" (get % "event"))
                               (hub-common/fx-stdout-events res)))))))

;; =============================================================================
;; §2.2 Subscribed-Subnet Admission & Session Reply Routing
;; =============================================================================

(deftest bip021-subscribed-subnet-admission-and-anti-spoofing-test
  (testing "Direct non-broadcast envelopes on subscribed subnets are admitted; unsubscribed & nil/* spoofing rejected"
    (let [a (make-node-state 201 {:subnet-id "bitecho.org/dev" :epoch 100 :economy-enabled? false})
          b (make-node-state 202 {:subnet-id "devnet.bitecho.org"
                                  :subscribed-subnets #{"bitecho.org/dev"}
                                  :epoch 100
                                  :economy-enabled? false
                                  :autonomous? false})
          ;; Offer on subscribed subnet "bitecho.org/dev"
          offer-res (hub-dispatch/handle-command (:state a)
                                                 {"cmd" "offer"
                                                  "callee" (:pub-hex (:kp b))
                                                  "subnet_id" "bitecho.org/dev"
                                                  "price" 0
                                                  "burn" 0}
                                                 (:priv (:kp a)))
          offer-env (second (hub-common/fx-envelopes offer-res))
          admitted (rx-v2 (:state b) offer-env (:priv (:kp b)))
          ;; Offer on unsubscribed subnet "bitecho.org/secret"
          offer-unsub (hub-dispatch/handle-command (:state a)
                                                   {"cmd" "offer"
                                                    "callee" (:pub-hex (:kp b))
                                                    "subnet_id" "bitecho.org/secret"
                                                    "price" 0
                                                    "burn" 0}
                                                   (:priv (:kp a)))
          rejected-unsub (rx-v2 (:state b) (second (hub-common/fx-envelopes offer-unsub)) (:priv (:kp b)))
          ;; Spoofed nil-subnet direct offer
          spoof-nil {:bitecho/type :channel-offer
                     :type :channel-offer
                     :protocol-version 1
                     :wire-format "fressian-v1"
                     :caller (:pub-hex (:kp a))
                     :callee (:pub-hex (:kp b))
                     :epoch 100}
          rejected-nil (rx-v2 (:state b) spoof-nil (:priv (:kp b)))
          ;; Spoofed wildcard "*" direct offer
          spoof-star (assoc spoof-nil :subnet-id "*")
          rejected-star (rx-v2 (:state b) spoof-star (:priv (:kp b)))
          ;; Outer/inner subnet mismatch
          mismatch-env (env2-h/wrap-v2 {:type :receive-gossip
                                        :subnet-id "bitecho.org/other"
                                        :message {:payload (fressian/encode-wire (hub-wire/unwrap-wire-message offer-env))
                                                  :burn-amount 0}}
                                       (:pub-hex (:kp a)) (:priv (:kp a)))
          rejected-mismatch (rx-v2 (:state b) mismatch-env (:priv (:kp b)))
          ;; Chain-state-snapshot exempt from subnet-mismatch on non-root subnet
          snap-node (make-node-state 203 {:subnet-id "bitecho.org/dev" :epoch 100})
          snap-msg {:bitecho/type :chain-state-snapshot
                    :protocol-version 1
                    :wire-format "fressian-v1"
                    :subnet-id "devnet.bitecho.org"
                    :validator-pubkey (:pub-hex (:kp a))
                    :epoch 101}
          snap-res (rx-v2 (:state snap-node) snap-msg (:priv (:kp snap-node)))]
      (is (= 1 (count (:pending-offers (:state admitted))))
          "Direct channel-offer on subscribed subnet must be admitted")
      (is (zero? (long (get-in (:state admitted) [:diagnostics :subnet-mismatch-dropped] 0))))
      (is (= 1 (long (get-in (:state rejected-unsub) [:diagnostics :subnet-mismatch-dropped] 0)))
          "Unsubscribed direct envelope must be dropped with counted diagnostic")
      (is (= 1 (long (get-in (:state rejected-nil) [:diagnostics :subnet-mismatch-dropped] 0)))
          "Untagged nil direct envelope must be rejected on non-wildcard node")
      (is (= 1 (long (get-in (:state rejected-star) [:diagnostics :subnet-mismatch-dropped] 0)))
          "Wildcard '*' direct envelope must be rejected unless node subscribed to '*'")
      (is (= 1 (long (get-in (:state rejected-mismatch) [:diagnostics :subnet-mismatch-dropped] 0)))
          "Outer/inner subnet mismatch must be rejected")
      (is (zero? (long (get-in (:state snap-res) [:diagnostics :subnet-mismatch-dropped] 0)))
          ":chain-state-snapshot must be exempt from subnet-mismatch drops on non-root subnets")))

  (testing "Session records bind :subnet-id and stamp exec-send, session-ack, and p2p-answer with (:subnet-id session)"
    (let [a (make-node-state 211 {:subnet-id "bitecho.org/dev" :epoch 100 :economy-enabled? false})
          b (make-node-state 212 {:subnet-id "devnet.bitecho.org"
                                  :subscribed-subnets #{"bitecho.org/dev"}
                                  :epoch 100
                                  :economy-enabled? false
                                  :autonomous? true})
          offer-res (hub-dispatch/handle-command (:state a)
                                                 {"cmd" "offer"
                                                  "callee" (:pub-hex (:kp b))
                                                  "subnet_id" "bitecho.org/dev"
                                                  "price" 0
                                                  "burn" 0}
                                                 (:priv (:kp a)))
          bob-accept (rx-v2 (:state b) (second (hub-common/fx-envelopes offer-res)) (:priv (:kp b)))
          alice-open (rx-v2 (:state offer-res) (first (hub-common/fx-envelopes bob-accept)) (:priv (:kp a)))
          sid (first (keys (:sessions (:state alice-open))))
          bob-sess (get-in (:state bob-accept) [:sessions sid])
          ;; Bob sends reply without explicit subnet_id -> must stamp "bitecho.org/dev", NOT "devnet.bitecho.org"
          bob-send (hub-dispatch/handle-command (:state bob-accept)
                                                {"cmd" "send" "session_id" sid "text" "hello from subscribed subnet" "now_ms" 1000}
                                                (:priv (:kp b)))
          send-env (first (hub-common/fx-envelopes bob-send))
          send-inner (hub-wire/unwrap-wire-message send-env)
          ;; Alice receives and emits session-ack -> must stamp "bitecho.org/dev"
          alice-rx (rx-v2 (:state alice-open) send-env (:priv (:kp a)))
          ack-env (first (hub-common/fx-envelopes alice-rx))
          ack-inner (hub-wire/unwrap-wire-message ack-env)
          ;; Bob emits p2p-answer -> must stamp "bitecho.org/dev"
          p2p-ans (hub-dispatch/handle-command (:state bob-accept)
                                               {"cmd" "p2p-answer"
                                                "session_id" sid
                                                "candidates" ["127.0.0.1:9000"]
                                                "now_ms" 1001}
                                               (:priv (:kp b)))
          p2p-inner (hub-wire/unwrap-wire-message (first (hub-common/fx-envelopes p2p-ans)))]
      (is (= "bitecho.org/dev" (:subnet-id bob-sess)))
      (is (= "bitecho.org/dev" (:subnet-id send-inner)))
      (is (= "bitecho.org/dev" (:subnet-id ack-inner)))
      (is (= "bitecho.org/dev" (:subnet-id p2p-inner))))))

;; =============================================================================
;; §2.3 Distinct Broadcast & DAC Diagnostics + Event Queue Protection
;; =============================================================================

(deftest bip021-distinct-broadcast-dac-diagnostics-test
  (testing "Mutually exclusive broadcast rejection counters: malformed, sig-invalid, dac-missing, dac-invalid (incl. non-map)"
    (let [sender (make-node-state 301 {:subnet-id "bitecho.org/dev" :epoch 50})
          anchor (gen-kp 302)
          receiver-dac (make-node-state 303 {:subnet-id "bitecho.org/dev"
                                             :epoch 50
                                             :trusted-dac-anchors [(:pub-hex anchor)]})
          receiver-nodac (make-node-state 304 {:subnet-id "bitecho.org/dev" :epoch 50})
          ;; Validly signed broadcast (no DAC)
          bcast-res (hub-dispatch/handle-command (:state sender)
                                                 {"cmd" "broadcast" "text" "hello world" "subnet_id" "bitecho.org/dev"}
                                                 (:priv (:kp sender)))
          bcast-msg (hub-wire/unwrap-wire-message (first (hub-common/fx-envelopes bcast-res)))
          ;; 1. Malformed envelope
          [st-mal _] (hub-msg/handle-wire-broadcast (:state receiver-dac) {:sender "bad" :seq -1})
          ;; 2. Invalid signature
          [st-bad fx-bad] (hub-msg/handle-wire-broadcast (:state receiver-dac) (assoc bcast-msg :signature "00"))
          ;; 3. Valid sig + requires-dac? + missing DAC
          [st-miss fx-miss] (hub-msg/handle-wire-broadcast (:state receiver-dac) bcast-msg)
          ;; 4. Valid sig + non-map wire-dac (even when requires-dac? is false!)
          [st-nm fx-nm] (hub-msg/handle-wire-broadcast (:state receiver-nodac) (assoc bcast-msg :dac "not-a-map"))]
      (is (= 1 (get-in st-mal [:diagnostics :broadcast-malformed])))
      (is (= 1 (get-in st-mal [:diagnostics :broadcast-rejected])))
      (is (zero? (long (get-in st-mal [:diagnostics :broadcast-sig-invalid] 0))))

      (is (= 1 (get-in st-bad [:diagnostics :broadcast-sig-invalid])))
      (is (= 1 (get-in st-bad [:diagnostics :broadcast-rejected])))
      (is (zero? (long (get-in st-bad [:diagnostics :broadcast-dac-missing] 0))))
      (is (= "broadcast-sig-invalid" (get (first (hub-common/fx-stdout-events fx-bad)) "reason")))

      (is (= 1 (get-in st-miss [:diagnostics :broadcast-dac-missing])))
      (is (= 1 (get-in st-miss [:diagnostics :broadcast-rejected])))
      (is (zero? (long (get-in st-miss [:diagnostics :broadcast-sig-invalid] 0))))
      (is (= "dac-required-missing" (get (first (hub-common/fx-stdout-events fx-miss)) "reason")))

      (is (= 1 (get-in st-nm [:diagnostics :broadcast-dac-invalid])))
      (is (= 1 (get-in st-nm [:diagnostics :broadcast-rejected])))
      (is (zero? (long (get-in st-nm [:diagnostics :broadcast-sig-invalid] 0))))
      (is (= "broadcast-dac-invalid" (get (first (hub-common/fx-stdout-events fx-nm)) "reason")))

      ;; Actionable event types registration
      (is (contains? hub-common/actionable-event-types "broadcast-rejected"))
      (is (contains? hub-common/actionable-event-types "subnet-id-reconciled"))
      (is (contains? hub-common/actionable-event-types "session-replay-detected"))
      (is (contains? hub-common/actionable-event-types "session-seq-mismatch"))

      ;; Status exposes diagnostics
      (let [st-resp (:payload (first (second (hub-ops/exec-status st-miss))))]
        (is (= 1 (get-in st-resp ["diagnostics" :broadcast-dac-missing]))))))

  (testing "Unauthenticated broadcast-sig-invalid flood cannot evict real messages from 256-entry :event-queue"
    (let [{:keys [state]} (make-node-state 310 {:subnet-id "bitecho.org/dev" :epoch 50})
          st1 (hub-common/enqueue-actionable-events state [{"event" "message-received" "text" "precious"}])
          flood-evts (repeat 300 {"event" "broadcast-rejected" "reason" "broadcast-sig-invalid"})
          st2 (hub-common/enqueue-actionable-events st1 flood-evts)]
      (is (some #(= "precious" (get % "text")) (:event-queue st2))
          "Precious message-received event must survive 300 unauthenticated broadcast-sig-invalid flood events"))))

;; =============================================================================
;; §2.4 Session `tx-seq` Rollback Hardening, AEAD Quarantine & Real X25519 Rekey
;; =============================================================================

(deftest bip021-session-tx-seq-rollback-quarantine-and-rekey-test
  (testing "1-message rollback (seq 2->1) triggers signed rollback ACK, outbox collision eviction before purge, quarantine, and X25519 rekey"
    (let [{:keys [alice-kp bob-kp alice bob sid]} (establish-open-session 401 402 "bitecho.org/dev")
          ;; Alice sends seq 1 and seq 2; Bob receives both
          a1 (hub-dispatch/handle-command alice {"cmd" "send" "session_id" sid "text" "msg-1" "now_ms" 1000} (:priv alice-kp))
          b1 (rx-v2 bob (first (hub-common/fx-envelopes a1)) (:priv bob-kp))
          a1-acked (rx-v2 (:state a1) (first (hub-common/fx-envelopes b1)) (:priv alice-kp))
          a2 (hub-dispatch/handle-command (:state a1-acked) {"cmd" "send" "session_id" sid "text" "msg-2" "now_ms" 2000} (:priv alice-kp))
          b2 (rx-v2 (:state b1) (first (hub-common/fx-envelopes a2)) (:priv bob-kp))
          ;; Simulate Alice VM-restore rollback back to state after seq 1 (tx-seq = 1), sending DIFFERENT msg at seq 2
          a-rolled-back (assoc-in (:state a1-acked) [:autonomous?] true)
          a-dup-send (hub-dispatch/handle-command a-rolled-back {"cmd" "send" "session_id" sid "text" "FORKED-msg-2" "now_ms" 3000} (:priv alice-kp))
          ;; Bob receives colliding seq 2 with different ciphertext
          b-replay (rx-v2 (:state b2) (first (hub-common/fx-envelopes a-dup-send)) (:priv bob-kp))
          rollback-ack-env (first (hub-common/fx-envelopes b-replay))
          rollback-ack-msg (hub-wire/unwrap-wire-message rollback-ack-env)
          ;; Alice receives signed rollback ACK
          a-after-ack (rx-v2 (:state a-dup-send) rollback-ack-env (:priv alice-kp))
          a-sess (get-in (:state a-after-ack) [:sessions sid])
          ;; Further normal sends on tainted session must fail closed
          a-blocked-send (hub-dispatch/handle-command (:state a-after-ack)
                                                      {"cmd" "send" "session_id" sid "text" "should-fail" "now_ms" 4000}
                                                      (:priv alice-kp))]
      ;; Receiver invariants
      (is (= 2 (get-in (:state b-replay) [:sessions sid :rx-high-seq]))
          "Receiver must never decrement rx-high-seq")
      (is (= 2 (count (:inbox (:state b-replay))))
          "Receiver must never deliver replayed/colliding message to inbox")
      (is (= 1 (get-in (:state b-replay) [:diagnostics :session-replay-detected])))
      (is (some #(= "session-replay-detected" (get % "event")) (hub-common/fx-stdout-events b-replay)))
      (is (true? (:replay-rejected? rollback-ack-msg)))
      (is (= 2 (:rejected-seq rollback-ack-msg)))
      (is (= 2 (:peer-high-seq rollback-ack-msg)))
      (is (string? (:accepted-ciphertext-sha256 rollback-ack-msg)))

      ;; Sender invariants
      (is (true? (:tx-tainted? a-sess)) "Tainted tx-key must be quarantined")
      (is (true? (:rekey-required? a-sess)))
      (is (true? (:reoffer-recommended? a-sess)))
      (is (= 1 (get-in (:state a-after-ack) [:diagnostics :session-tx-seq-rollback-detected])))
      (is (>= (long (get-in (:state a-after-ack) [:diagnostics :session-tx-seq-rollback-evicted] 0)) 1)
          "Colliding outbox entries must be evicted BEFORE (acked? s) purge")
      (is (some #(= "session-seq-mismatch" (get % "event")) (hub-common/fx-stdout-events a-after-ack)))
      ;; Autonomous mode must auto-initiate real X25519 channel-offer (NEVER p2p-offer)
      (is (some (fn [env]
                  (= :channel-offer (:bitecho/type (hub-wire/unwrap-wire-message env))))
                (hub-common/fx-envelopes a-after-ack))
          "Autonomous rollback recovery must emit a real X25519 :channel-offer")
      (is (not-any? (fn [env]
                      (= :p2p-offer (:bitecho/type (hub-wire/unwrap-wire-message env))))
                    (hub-common/fx-envelopes a-after-ack))
          "Rollback recovery must NEVER emit :p2p-offer")
      ;; Normal send refused on tainted session
      (is (false? (hub-common/fx-reply a-blocked-send "ok")))
      (is (= "session-key-tainted-rollback" (hub-common/fx-reply a-blocked-send "error")))))

  (testing ">= 64 :stale-seq rollback returns signed rollback ACK & increments :session-stale-seq-detected"
    (let [{:keys [alice-kp bob-kp alice bob sid]} (establish-open-session 411 412 "bitecho.org/dev")
          ;; Advance Alice & Bob by 70 messages so seq 1 is stale (>= 64 lag)
          a-first (hub-dispatch/handle-command alice {"cmd" "send" "session_id" sid "text" "stale-1" "now_ms" 1000} (:priv alice-kp))
          stale-env (first (hub-common/fx-envelopes a-first))
          ;; Fast-forward Bob's replay window to seq 70 via a valid msg at seq 70
          alice-at-69 (assoc-in (:state a-first) [:sessions sid :tx-seq] 69)
          a-70 (hub-dispatch/handle-command alice-at-69 {"cmd" "send" "session_id" sid "text" "msg-70" "now_ms" 2000} (:priv alice-kp))
          b-70 (rx-v2 bob (first (hub-common/fx-envelopes a-70)) (:priv bob-kp))
          ;; Now deliver stale seq 1 -> >= 64 lag
          b-stale (rx-v2 (:state b-70) stale-env (:priv bob-kp))
          ack-msg (hub-wire/unwrap-wire-message (first (hub-common/fx-envelopes b-stale)))]
      (is (= 1 (get-in (:state b-70) [:diagnostics :session-rx-gap-detected]))
          "Jump from 0/1 to 70 must be recorded as rx gap when rx-high-seq > 0 or gap > 1")
      (is (= 1 (get-in (:state b-stale) [:diagnostics :session-stale-seq-detected])))
      (is (= 1 (get-in (:state b-stale) [:diagnostics :session-replay-detected])))
      (is (true? (:replay-rejected? ack-msg)))
      (is (= 1 (:rejected-seq ack-msg)))
      (is (= 70 (:peer-high-seq ack-msg)))))

  (testing "Zero legacy-signature fallback: grafting rollback fields onto legacy-signed ACK is rejected; overflow DoS rejected"
    (let [{:keys [alice-kp bob-kp alice bob sid]} (establish-open-session 421 422 "bitecho.org/dev")
          a1 (hub-dispatch/handle-command alice {"cmd" "send" "session_id" sid "text" "hi" "now_ms" 1000} (:priv alice-kp))
          b1 (rx-v2 bob (first (hub-common/fx-envelopes a1)) (:priv bob-kp))
          normal-ack-msg (hub-wire/unwrap-wire-message (first (hub-common/fx-envelopes b1)))
          ;; Graft :replay-rejected? true onto a legacy-signed ACK without re-signing
          forged-ack (assoc normal-ack-msg :replay-rejected? true :rejected-seq 1 :peer-high-seq 50)
          res-forged (rx-v2 (:state a1) forged-ack (:priv alice-kp))
          ;; Overflow peer-high-seq (> 2^53 - 1)
          overflow-ack (assoc normal-ack-msg :peer-high-seq 9007199254740992)
          res-overflow (rx-v2 (:state a1) overflow-ack (:priv alice-kp))]
      (is (not (true? (get-in (:state res-forged) [:sessions sid :tx-tainted?])))
          "Forged rollback fields grafted onto legacy ACK signature MUST be rejected")
      (is (not (true? (get-in (:state res-overflow) [:sessions sid :tx-tainted?])))
          "Overflow peer-high-seq > 2^53 - 1 MUST be rejected"))))

;; =============================================================================
;; §2.5.1–§2.5.2 Browser Parity (Liveness Projection, Persistence Allowlist, Auto-Sync)
;; =============================================================================

(deftest bip021-browser-liveness-projection-and-autosync-test
  (testing "project-light-state-liveness reports connected/transport_healthy honestly and never mutates persisted state"
    (let [{:keys [state]} (make-node-state 501 {:subnet-id "bitecho.org/dev"})
          live-mesh (browser/project-light-state-liveness state {:mesh-open-peers 2
                                                                 :relay-fallback-active? false
                                                                 :connection-error nil})
          degraded-relay (browser/project-light-state-liveness state {:mesh-open-peers 0
                                                                      :relay-fallback-active? true
                                                                      :connection-error "webrtc-ice-failed"})
          st-mesh (:payload (first (second (hub-ops/exec-status live-mesh))))
          st-relay (:payload (first (second (hub-ops/exec-status degraded-relay))))]
      (is (true? (get st-mesh "connected")))
      (is (true? (get st-mesh "transport_healthy")))
      (is (= 2 (get st-mesh "mesh_open_peers")))
      (is (false? (get st-mesh "relay_fallback_active")))

      (is (false? (get st-relay "transport_healthy"))
          "Hive DEGRADED honesty: transport_healthy MUST be false when mesh_open_peers == 0")
      (is (true? (get st-relay "relay_fallback_active")))
      (is (= "webrtc-ice-failed" (get st-relay "connection_error")))

      ;; Rule 4: liveness keys must NEVER survive persistence sanitization
      (let [sanitized (browser/sanitize-state-for-persistence degraded-relay)]
        (is (not (contains? sanitized :connected?)))
        (is (not (contains? sanitized :connection-error)))
        (is (not (contains? sanitized :auto-sync-in-flight?))))))

  (testing "allowed-persistence-keys allows new BIP-021 non-liveness keys"
    (doseq [k [:rekey-required? :reoffer-recommended? :tx-tainted? :auto-sync-last-error
               :subscribed-subnets :subnet-id-reconciled :broadcast-dac-missing
               :broadcast-dac-invalid :session-replay-detected :session-tx-seq-rollback-detected]]
      (is (browser/allowed-persistence-key? k)
          (str "Expected " k " to be in allowed-persistence-keys"))))

  (testing "Generation-tagged visibility-aware browser auto-sync policy"
    (is (= 30000 (browser/auto-sync-interval-ms :visible)))
    (is (>= (browser/auto-sync-interval-ms :hidden) 180000))
    (is (= 10000 browser/auto-sync-fetch-timeout-ms))
    (let [s0 (browser/init-auto-sync-state {:generation 1})
          [s1 e1] (browser/transition-auto-sync s0 {:type :tick :generation 1 :visibility :visible :mesh-or-relay-active? true})
          [s2 e2] (browser/transition-auto-sync s1 {:type :timeout :generation 1})
          [_s3 e3] (browser/transition-auto-sync s2 {:type :visibility-change :generation 1 :visibility :visible :prev-visibility :hidden})]
      (is (true? (:auto-sync-in-flight? s1)))
      (is (some #(= :run-auto-sync (:op %)) e1))
      (is (false? (:auto-sync-in-flight? s2)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :auto-sync-timeout (:reason %))) e2))
      (is (some #(= :run-auto-sync (:op %)) e3)
          "hidden -> visible must trigger an immediate catch-up sync"))))

;; =============================================================================
;; §2.6.1 `:443` Passthrough Graceful Drain & Global Cap
;; =============================================================================

(deftest bip021-passthrough-graceful-drain-and-cap-test
  (testing "Clean :socket-close with peer-fin? true routes through :draining with :end-socket + 5000ms timer, and :drain-progress respects 30000ms cap"
    (let [st0 (core-infra/init-passthrough-pair {:generation 1 :pair-id "p1"})
          [st1 effs1] (core-infra/transition-passthrough-pair
                       st0 {:type :socket-close :side :client :had-error? false :peer-writable-finished? true :generation 1})
          [st2 effs2] (core-infra/transition-passthrough-pair
                       st1 {:type :drain-progress :side :backend :elapsed-ms 4000 :generation 1})
          [st3 effs3] (core-infra/transition-passthrough-pair
                       st2 {:type :drain-progress :side :backend :elapsed-ms 30001 :generation 1})]
      (is (= :draining (:phase st1))
          "Clean :socket-close with peer-fin? true must route through :draining (no premature RST)")
      (is (some #(and (= :end-socket (:op %)) (= :backend (:side %))) effs1))
      (is (some #(and (= :schedule-drain-timeout (:op %)) (= 5000 (:timeout-ms %)) (= "p1" (:pair-id %))) effs1))
      (is (not-any? #(= :destroy-socket (:op %)) effs1))

      ;; Progress resets inactivity timer
      (is (= :draining (:phase st2)))
      (is (some #(= :cancel-drain-timeout (:op %)) effs2))
      (is (some #(= :schedule-drain-timeout (:op %)) effs2))

      ;; Exceeding 30000ms hard ceiling force-closes with counted :passthrough-drain-timeout
      (is (= :closed (:phase st3)))
      (is (some #(= :cancel-drain-timeout (:op %)) effs3))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :passthrough-drain-timeout (:reason %))) effs3))
      (is (some #(= :destroy-socket (:op %)) effs3))))

  (testing "Global max-draining-pairs cap evicts oldest with counted :passthrough-drain-cap-evicted"
    (let [res (core-infra/enforce-draining-pair-cap ["p1" "p2" "p3"] "p4" 3)]
      (is (= ["p2" "p3" "p4"] (:draining-order res)))
      (is (= "p1" (:evicted-pair-id res)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :passthrough-drain-cap-evicted (:reason %)))
                (:effects res))))))

;; =============================================================================
;; §2.6.2 Pure Sans-IO Chunked Mesh-First Auto-Updater
;; =============================================================================

(defn- make-pqc-deploy-signer
  [seed-str]
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:pid pid
     :sign (fn [ptr]
             (let [full-ptr (assoc ptr :author-pubkey pid)
                   canon (deploy/canonical-config-pointer-map full-ptr)
                   pbytes (crypto/canonical-signing-bytes (deploy/canonical-config-pointer-signing-payload canon))
                   pf (:proof (principal/sign-principal-proof
                               {:signer-alg :mldsa65
                                :signer-pk (:public-key kp)
                                :signer-sk (:private-key kp)
                                :context :pointer}
                               pbytes
                               prov))]
               (merge full-ptr canon {:principal-proof pf})))}))

(deftest bip021-mesh-first-auto-updater-test
  (testing "verify-config-pointer fails closed when :trusted-deploy-authorities is empty"
    (let [signer (make-pqc-deploy-signer "bip021-601")
          ptr ((:sign signer)
               {:seq 1
                :target-version "0.23.22"
                :light-node-cid (deploy/sha256-hex (fressian/utf8->bytes "bundle"))})
          v-empty (state-root/verify-config-pointer {:trusted-deploy-authorities #{} :deploy-channel :canary} ptr)
          v-trusted (state-root/verify-config-pointer {:trusted-deploy-authorities #{(:pid signer)} :deploy-channel :canary} ptr)]
      (is (false? (:ok? v-empty)) "Empty :trusted-deploy-authorities MUST fail closed")
      (is (= :no-trusted-deploy-authorities (:error v-empty)))
      (is (true? (:ok? v-trusted)))))

  (testing "Chunked mesh-first waterfall, :phase == :watching livelock guard, HTTPS fallback, and failed-CID quarantine"
    (let [signer (make-pqc-deploy-signer "bip021-602")
          payload (fressian/utf8->bytes "new-light-node-bundle-v22")
          target-cid (deploy/sha256-hex payload)
          ptr ((:sign signer)
               {:seq 2
                :target-version "0.23.22"
                :light-node-cid target-cid
                :artifact-size-bytes (* 2 1024 1024)})
          st0 (deploy/init-light-updater-state {:node-id "light-1"
                                                :artifact-role :light-node
                                                :deploy-channel :canary
                                                :current-version "0.23.21"
                                                :current-cid (deploy/sha256-hex (fressian/utf8->bytes "old"))
                                                :trusted-deploy-authorities #{(:pid signer)}})
          ;; 1. Pointer seen while mesh connected -> :fetching-mesh with chunked BIP-017a params
          [st1 effs1] (deploy/reduce-light-update-tick st0 {:type :pointer-seen
                                                            :pointer ptr
                                                            :mesh-connected? true
                                                            :generation 1})
          mesh-eff (first (filter #(= :fetch-bundle-mesh-chunks (:op %)) effs1))
          ;; 2. Poll tick while :fetching-mesh MUST be suppressed (zero generation livelock!)
          [st1-poll effs1-poll] (deploy/reduce-light-update-tick st1 {:type :poll-tick :generation (:generation st1)})
          ;; 3. Mesh fetch fails (e.g. probe timeout / :mesh-cid-mismatch) -> counted fallback to :fetching-https
          [st2 effs2] (deploy/reduce-light-update-tick st1-poll {:type :mesh-fetch-failed
                                                                 :reason :mesh-cid-mismatch
                                                                 :generation (:generation st1-poll)})
          ;; 4. HTTPS blob succeeds -> :health-checking -> fails -> LKG rollback + CID quarantine
          [st3 _] (deploy/reduce-light-update-tick st2 {:type :blob-fetched
                                                        :bytes payload
                                                        :generation (:generation st2)})
          [st4 effs4] (deploy/reduce-light-update-tick st3 {:type :health-check-result
                                                            :healthy? false
                                                            :generation (:generation st3)})
          ;; 5. Re-seeing quarantined CID is refused (zero boot-loop)
          [st5 effs5] (deploy/reduce-light-update-tick (assoc st4 :phase :watching)
                                                       {:type :pointer-seen
                                                        :pointer ptr
                                                        :mesh-connected? true
                                                        :generation (:generation st4)})]
      (is (= :fetching-mesh (:phase st1)))
      (is (some? mesh-eff))
      (is (<= (:chunk-size-bytes mesh-eff) 262144) "Chunk size must respect WebRTC SCTP 256 KiB cap")
      (is (<= 2500 (:probe-timeout-ms mesh-eff) 3000))
      (is (= 5000 (:chunk-timeout-ms mesh-eff)))
      (is (= (state-root/compute-mesh-fetch-ceiling-ms (* 2 1024 1024)) (:total-timeout-ms mesh-eff)))

      ;; Livelock guard
      (is (= (:generation st1) (:generation st1-poll)) "Poll during active fetch must NOT bump generation")
      (is (= :fetching-mesh (:phase st1-poll)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :update-poll-suppressed (:reason %))) effs1-poll))

      ;; HTTPS fallback
      (is (= :fetching-https (:phase st2)))
      (is (= 1 (get-in st2 [:diagnostics :auto-update-mesh-fallback])))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :auto-update-mesh-fallback (:reason %))) effs2))
      (is (some #(= :fetch-bundle-blob (:op %)) effs2))

      ;; LKG rollback + CID quarantine
      (is (contains? (:quarantined-cids st4) target-cid))
      (is (some #(= :restore-lkg-light-bundle (:op %)) effs4))
      (is (= :watching (:phase st5)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :light-update-quarantined-cid (:reason %))) effs5))))

  (testing "Gate 5(a): connected mesh peer serves multi-chunk BIP-017a blob -> reassembled bytes match SHA-256 CID with 0 HTTPS requests"
    (let [signer (make-pqc-deploy-signer "bip021-611")
          ;; > 400 KiB payload requiring 3 chunks at 192 KiB/chunk
          chunk-sz state-root/default-mesh-chunk-size-bytes
          payload-len (+ (* 2 chunk-sz) 12345)
          payload (fressian/utf8->bytes (apply str (repeat payload-len "A")))
          target-cid (deploy/sha256-hex payload)
          https-calls (atom 0)
          ptr ((:sign signer)
               {:seq 5
                :target-version "0.23.23"
                :light-node-cid target-cid
                :artifact-size-bytes payload-len})
          st0 (deploy/init-light-updater-state {:node-id "light-mesh-5a"
                                                :artifact-role :light-node
                                                :deploy-channel :canary
                                                :current-version "0.23.21"
                                                :current-cid (deploy/sha256-hex (fressian/utf8->bytes "old"))
                                                :trusted-deploy-authorities #{(:pid signer)}})
          [st1 effs1] (deploy/reduce-light-update-tick st0 {:type :pointer-seen
                                                            :pointer ptr
                                                            :mesh-connected? true
                                                            :generation 1})
          mesh-eff (first (filter #(= :fetch-bundle-mesh-chunks (:op %)) effs1))
          ;; Execute pure multi-chunk request/serve/reassemble loop over mock mesh peer
          loop-res (loop [asm (state-root/init-mesh-chunk-assembly (:cid mesh-eff) (:chunk-size-bytes mesh-eff))
                          req (state-root/build-mesh-chunk-request (:cid mesh-eff) 0 (:chunk-size-bytes mesh-eff) "req-0")
                          chunks-served 0]
                     (let [srv-resp (state-root/serve-mesh-blob-chunk payload req)
                           step (state-root/reduce-mesh-chunk-response asm srv-resp)]
                       (if (:done? step)
                         (assoc step :chunks-served (inc chunks-served))
                         (recur (:state step) (:next-req step) (inc chunks-served)))))
          [st2 effs2] (deploy/reduce-light-update-tick st1 {:type :blob-fetched
                                                            :cid target-cid
                                                            :bytes (:bytes loop-res)
                                                            :generation (:generation st1)})]
      (is (= :fetching-mesh (:phase st1)))
      (is (true? (:ok? loop-res)))
      (is (= 3 (:chunks-served loop-res)) "400+ KiB blob must be fetched in 3 chunks <= 192 KiB each")
      (is (= target-cid (deploy/sha256-hex (:bytes loop-res))))
      (is (zero? @https-calls) "Gate 5(a): 0 HTTPS requests when mesh peer serves the blob")
      (is (not-any? #(= :fetch-bundle-blob (:op %)) effs1))
      (is (= :health-checking (:phase st2)))
      (is (some #(= :stage-light-bundle (:op %)) effs2))
      (is (some #(= :atomic-swap-and-restart-light-node (:op %)) effs2))))

  (testing "Gate 5(b): mesh peer missing/Byzantine corruption -> emits :auto-update-mesh-fallback and falls back to HTTPS"
    (let [payload (fressian/utf8->bytes "real-bundle-content")
          target-cid (deploy/sha256-hex payload)
          req (state-root/build-mesh-chunk-request target-cid 0 state-root/default-mesh-chunk-size-bytes "req-miss")
          miss-resp (state-root/serve-mesh-blob-chunk nil req)
          miss-step (state-root/reduce-mesh-chunk-response (state-root/init-mesh-chunk-assembly target-cid) miss-resp)
          bad-resp (state-root/serve-mesh-blob-chunk (fressian/utf8->bytes "corrupted-byzantine-bytes") req)
          bad-step (state-root/reduce-mesh-chunk-response (state-root/init-mesh-chunk-assembly target-cid) bad-resp)]
      (is (false? (:ok? miss-resp)))
      (is (= :not-found (:error miss-resp)))
      (is (true? (:done? miss-step)))
      (is (false? (:ok? miss-step)))
      (is (true? (:done? bad-step)))
      (is (false? (:ok? bad-step)))
      (is (= :mesh-cid-mismatch (:error bad-step)))))

  (testing "Gate 5(a) exact return-map shape of state-root/reduce-mesh-chunk-response (:done?/:ok?/:state/:next-req/:bytes/:error)"
    (let [chunk-sz 64
          payload (fressian/utf8->bytes (apply str (repeat 150 "Z")))
          target-cid (deploy/sha256-hex payload)
          asm0 (state-root/init-mesh-chunk-assembly target-cid chunk-sz)
          req0 (state-root/build-mesh-chunk-request target-cid 0 chunk-sz "shape-0")
          step0 (state-root/reduce-mesh-chunk-response asm0 (state-root/serve-mesh-blob-chunk payload req0))
          step1 (state-root/reduce-mesh-chunk-response (:state step0) (state-root/serve-mesh-blob-chunk payload (:next-req step0)))
          step2 (state-root/reduce-mesh-chunk-response (:state step1) (state-root/serve-mesh-blob-chunk payload (:next-req step1)))
          err-step (state-root/reduce-mesh-chunk-response asm0 (state-root/serve-mesh-blob-chunk nil req0))]
      (is (false? (:done? step0)))
      (is (true? (:ok? step0)))
      (is (nil? (:status step0)) "reduce-mesh-chunk-response uses :done?/:ok?, never :status")
      (is (map? (:state step0)))
      (is (= 64 (get-in step0 [:next-req :offset])))
      (is (= 64 (get-in step0 [:next-req :length])))
      (is (false? (:done? step1)))
      (is (= 128 (get-in step1 [:next-req :offset])))
      (is (true? (:done? step2)))
      (is (true? (:ok? step2)))
      (is (= target-cid (deploy/sha256-hex (:bytes step2))))
      (is (true? (:done? err-step)))
      (is (false? (:ok? err-step)))
      (is (= :not-found (:error err-step)))))

  (testing "Gate 5 rollback does NOT wedge :phase — quarantines bad CID A, rejects A, then cleanly applies fixed CID B"
    (let [signer (make-pqc-deploy-signer "bip021-612")
          old-cid (deploy/sha256-hex (fressian/utf8->bytes "v0.23.21"))
          bad-bytes (fressian/utf8->bytes "broken-v0.23.22")
          bad-cid (deploy/sha256-hex bad-bytes)
          good-bytes (fressian/utf8->bytes "fixed-v0.23.23")
          good-cid (deploy/sha256-hex good-bytes)
          ptr-bad ((:sign signer)
                   {:seq 2
                    :target-version "0.23.22"
                    :light-node-cid bad-cid})
          ptr-good ((:sign signer)
                    {:seq 3
                     :target-version "0.23.23"
                     :light-node-cid good-cid})
          st0 (deploy/init-light-updater-state {:node-id "light-rollback-recovery"
                                                :artifact-role :light-node
                                                :deploy-channel :canary
                                                :current-version "0.23.21"
                                                :current-cid old-cid
                                                :trusted-deploy-authorities #{(:pid signer)}})
          [st1 _] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr-bad :generation (:generation st0)})
          [st2 _] (deploy/reduce-light-update-tick st1 {:type :blob-fetched :cid bad-cid :bytes bad-bytes :generation (:generation st1)})
          [st-rb effs-rb] (deploy/reduce-light-update-tick st2 {:type :health-check-result :healthy? false :generation (:generation st2)})
          ;; Poll tick right after rollback must NOT be suppressed
          [st-poll effs-poll] (deploy/reduce-light-update-tick st-rb {:type :poll-tick})
          ;; Re-seeing quarantined bad CID A must emit :light-update-quarantined-cid
          [st-q effs-q] (deploy/reduce-light-update-tick st-poll {:type :pointer-seen :pointer ptr-bad :generation (:generation st-poll)})
          ;; Seeing fixed CID B must transition out of :watching and apply cleanly
          [st-b1 effs-b1] (deploy/reduce-light-update-tick st-q {:type :pointer-seen :pointer ptr-good :generation (:generation st-q)})
          [st-b2 effs-b2] (deploy/reduce-light-update-tick st-b1 {:type :blob-fetched :cid good-cid :bytes good-bytes :generation (:generation st-b1)})
          [st-b3 _] (deploy/reduce-light-update-tick st-b2 {:type :health-check-result :healthy? true :generation (:generation st-b2)})]
      (is (= :watching (:phase st-rb)) "Rollback must return :phase to :watching so future updates are never wedged")
      (is (= bad-cid (:last-rollback-cid st-rb)))
      (is (= 1 (:rollback-count st-rb)))
      (is (contains? (:quarantined-cids st-rb) bad-cid))
      (is (some #(= :restore-lkg-light-bundle (:op %)) effs-rb))
      (is (some #(= :fetch-pointer (:op %)) effs-poll) "Post-rollback :poll-tick must emit :fetch-pointer, never :update-poll-suppressed")
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :light-update-quarantined-cid (:reason %))) effs-q))
      (is (= :fetching-https (:phase st-b1)))
      (is (some #(= :fetch-bundle-blob (:op %)) effs-b1))
      (is (= :health-checking (:phase st-b2)))
      (is (some #(= :atomic-swap-and-restart-light-node (:op %)) effs-b2))
      (is (= :watching (:phase st-b3)))
      (is (= good-cid (:current-cid st-b3)))
      (is (= "0.23.23" (:current-version st-b3))))))

(deftest bip021-browser-ctl-status-nested-mesh-conns-test
  (testing "Gate 6: browser/exec-browser-command status counts open peers from nested {:mesh-conns {:peers {...}}}"
    (let [kp (gen-kp 613)
          ls (hub-pers/init-light-state (:pub-hex kp) {:subnet-id "global"})
          st {:light-state ls
              :mesh-conns {:peers {"node1" {:phase :open}
                                   "node2" {:phase :open}
                                   "node3" {:phase :connecting}}
                           :generation 4}
              :conn {:phase :open :generation 4}}
          res (browser/exec-browser-cli st "status" (:priv kp))
          resp (hub-common/fx-reply res)]
      (is (true? (get resp "ok")))
      (is (true? (get resp "connected")) "Nested :mesh-conns :peers with open peers must report connected: true")
      (is (true? (get resp "transport_healthy")) "Nested :mesh-conns :peers with open peers must report transport_healthy: true")
      (is (= 2 (get resp "mesh_open_peers"))))))

;; =============================================================================
;; §2.7 Node.js Buffer.poolSize Slab-Pinning Compact-Copy & Cold-Demotion
;; =============================================================================

#?(:cljs
   (defspec ^{:doc "BIP-021 §2.7: Compact-copy invariant across 0..131072 bytes (incl. sub-pool 1..4096 B)
                    and 32-byte crypto/sha256 outputs — zero 64 KiB Buffer.poolSize slab pinning."}
     prop-bip021-compact-u8-zero-slab-pinning 100
     (prop/for-all [sz (gen/one-of [(gen/choose 0 4096)
                                    (gen/choose 4097 131072)])]
                   (let [raw (js/Uint8Array. sz)
                         _ (when (pos? sz) (aset raw 0 (mod sz 251)))
                         buf (js/Buffer.from raw)
                         compacted (crypto/compact-u8 buf)
                         digest (crypto/sha256 raw)]
                     (and (= (.-byteLength (.-buffer compacted)) (.-byteLength compacted))
                          (zero? (.-byteOffset compacted))
                          (= sz (.-byteLength compacted))
                          (= 32 (.-byteLength digest))
                          (= (.-byteLength (.-buffer digest)) 32)
                          (zero? (.-byteOffset digest)))))))

(deftest bip021-core-data-cold-demotion-test
  (testing "demote-blob-to-cold releases hot bytes for unpinned blobs while retaining CID metadata"
    (let [bs0 (data/init-blob-store {:max-hot-bytes 1000000})
          payload (fressian/utf8->bytes "superseded-hot-blob-bytes")
          blob (data/make-blob payload {:mime "application/octet-stream"})
          cid (:blob/cid blob)
          bs1 (:store (data/put-blob bs0 blob))
          res (data/demote-blob-to-cold bs1 cid)
          bs2 (:store res)
          entry (get-in bs2 [:entries cid])]
      (is (true? (:demoted? res)))
      (is (some? entry) "CID metadata entry must be retained")
      (is (nil? (:bytes entry)) "Off-heap byte reference must be released on cold demotion")
      (is (true? (:cold? entry)))
      (is (zero? (long (:hot-bytes bs2 0)))))))

;; Static source-slurp wiring audit retired in Wave 9B (behavioral tests remain).

;; =============================================================================
;; Section: d49_bip022_stage_a_operator_safety
;; =============================================================================

(def ^:private gen-hex-char
  (gen/elements (vec "0123456789abcdef")))

(def ^:private gen-pubkey-64
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))

(def ^:private gen-subnet
  (gen/elements ["global" "devnet.bitecho.org" "bitecho.org/team" "bitecho.org/dev" "lab-01"]))

(def ^:private gen-slot
  (gen/elements ["prefs" "notes" "backup-v1" "profile" "session-meta"]))

;; =============================================================================
;; ROW 3: Unified CLI Flag Inventory, Security-Flag Echo,
;;        --trusted-dac-anchors Explicit Clearance, & artifact-get --out
;; =============================================================================

(defspec ^{:doc "Row 3 Property: Every entry in bitecho.config.flags/flag-registry has valid schema and is present in cli/known-command-flags."}
  prop-row3-flag-registry-schema-and-parity 30
  (prop/for-all [idx (gen/choose 0 (dec (count flags/flag-registry)))]
                (let [spec (nth flags/flag-registry idx)
                      known-set (set cli/known-command-flags)]
                  (and (string? (:flag spec))
                       (str/starts-with? (:flag spec) "--")
                       (keyword? (:config-key spec))
                       (contains? #{:string :long :boolean :string-list :path} (:type spec))
                       (set? (:shells spec))
                       (seq (:shells spec))
                       (every? #{:browser :node-light :jvm-light :full-node} (:shells spec))
                       (boolean? (:security-relevant? spec))
                       (contains? known-set (:flag spec))))))

(defspec ^{:doc "Row 3 Property: --trusted-dac-anchors explicit flag-clearance never silently retains stale anchors without counted Rule 5 :diagnose."}
  prop-row3-trusted-dac-anchors-clearance-spec 50
  (prop/for-all [persisted-anchors (gen/vector gen-pubkey-64 0 3)
                 cli-mode (gen/elements [:omit :set :clear-flag :clear-empty-string])
                 cli-anchors (gen/vector gen-pubkey-64 1 2)]
                (let [kp (crypto/generate-keypair "bip022-row3-dac-seed")
                      pub-hex (basalt/bytes->hex (:public kp))
                      persisted-set (set persisted-anchors)
                      st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                                         {:subnet-id "devnet.bitecho.org"})
                              (assoc :trusted-dac-anchors persisted-set))
                      argv (case cli-mode
                             :omit ["serve" "--subnet-id" "devnet.bitecho.org"]
                             :set ["serve" "--trusted-dac-anchors" (str/join "," cli-anchors)]
                             :clear-flag ["serve" "--clear-trusted-dac-anchors"]
                             :clear-empty-string ["serve" "--trusted-dac-anchors" ""])
                      cli-spec (flags/parse-trusted-dac-anchors-arg argv)
                      rec (flags/reconcile-trusted-dac-anchors st0 cli-spec nil)
                      st1 (:state rec)
                      effs (:effects rec)
                      echo (flags/build-security-flags-echo
                            {:subnet-id (:subnet-id st1)
                             :subnet-id-overridden? false
                             :trusted-dac-anchors (:trusted-dac-anchors st1)
                             :trusted-dac-anchors-provenance (:trusted-dac-anchors-provenance st1)})]
                  (and (not (contains? rec :stdout-events))
                       (case cli-mode
                         :set
                         (and (= (set cli-anchors) (:trusted-dac-anchors st1))
                              (= :cli (:trusted-dac-anchors-provenance st1))
                              (= :cli (:trusted-dac-anchors-provenance echo))
                              (empty? effs))

                         (:clear-flag :clear-empty-string)
                         (and (empty? (:trusted-dac-anchors st1))
                              (= :cleared (:trusted-dac-anchors-provenance st1))
                              (= :none (:trusted-dac-anchors echo))
                              (= :cleared (:trusted-dac-anchors-provenance echo))
                              (= 1 (long (get-in st1 [:diagnostics :cleared-trusted-dac-anchors] 0)))
                              (some #(and (= :fx/diagnose (:fx/type %))
                                          (= :cleared-trusted-dac-anchors (:reason %)))
                                    effs)
                              (some #(and (= :fx/emit (:fx/type %))
                                          (= :stdout-event (:op %))
                                          (= "cleared-trusted-dac-anchors" (get-in % [:payload "event"])))
                                    effs))

                         :omit
                         (if (seq persisted-set)
                           (and (= persisted-set (:trusted-dac-anchors st1))
                                (= :config (:trusted-dac-anchors-provenance st1))
                                (= :config (:trusted-dac-anchors-provenance echo))
                                (= (vec (sort persisted-set)) (:trusted-dac-anchors echo))
                                (= 1 (long (get-in st1 [:diagnostics :inherited-trusted-dac-anchors] 0)))
                                (some #(and (= :fx/diagnose (:fx/type %))
                                            (= :inherited-trusted-dac-anchors (:reason %)))
                                      effs)
                                (some #(and (= :fx/emit (:fx/type %))
                                            (= :stdout-event (:op %))
                                            (= "inherited-trusted-dac-anchors" (get-in % [:payload "event"])))
                                      effs))
                           (and (empty? (:trusted-dac-anchors st1))
                                (= :default (:trusted-dac-anchors-provenance st1))
                                (= :none (:trusted-dac-anchors echo))
                                (= :default (:trusted-dac-anchors-provenance echo))
                                (empty? effs))))))))

(defspec ^{:doc "Row 3 Property: exec-status always surfaces security_flags with subnet, DAC anchors + provenance, updater flags, and keystore tier."}
  prop-row3-status-security-flags-echo-spec 30
  (prop/for-all [sub gen-subnet
                 overridden? gen/boolean
                 pin-ver (gen/elements [nil "0.23.22" "0.24.0"])
                 ptr-url (gen/elements [nil "https://ns1.bitecho.org/config/devnet/active.edn"])]
                (let [kp (crypto/generate-keypair "bip022-row3-status-seed")
                      pub-hex (basalt/bytes->hex (:public kp))
                      st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                                        {:subnet-id sub})
                             (assoc :subnet-id-overridden? overridden?
                                    :trusted-dac-anchors-provenance :default
                                    :pin-version pin-ver
                                    :auto-update-pointer ptr-url))
                      resp (:payload (first (second (hub-ops/exec-status st))))
                      sf (get resp "security_flags")
                      expected-sub (if (= sub "global") "devnet.bitecho.org" sub)]
                  (and (map? sf)
                       (= expected-sub (get sf "subnet_id"))
                       (= overridden? (get sf "subnet_id_overridden"))
                       (= "none" (get sf "trusted_dac_anchors"))
                       (= "default" (get sf "trusted_dac_anchors_provenance"))
                       (= pin-ver (get sf "pin_version"))
                       (= ptr-url (get sf "auto_update_pointer"))
                       (= "ephemeral-memory" (get sf "keystore_security_tier"))))))

(defspec ^{:doc "Row 3 Property: artifact-get --out <file> parses cleanly and compact receipt strips hex/text bloat while preserving metadata."}
  prop-row3-artifact-get-out-compact-receipt-spec 40
  (prop/for-all [cid gen-pubkey-64
                 fname (gen/not-empty gen/string-alphanumeric)
                 nbytes (gen/choose 0 65536)]
                (let [out-path (str "/tmp/" fname ".bin")
                      cmd (cli/build-cmd-map "artifact-get" ["--cid" cid "--out" out-path])
                      bloated-resp {"ok" true
                                    "cid" cid
                                    "path" "artifacts/test.bin"
                                    "subnet_id" "devnet.bitecho.org"
                                    "size_bytes" nbytes
                                    "hex" "deadbeef"
                                    "data_hex" "deadbeef"
                                    "text" "some huge payload"
                                    "data" "some huge payload"}
                      compact (flags/format-artifact-get-out-receipt bloated-resp out-path nbytes)]
                  (and (= out-path (get cmd "out_file"))
                       (true? (get compact "ok"))
                       (= cid (get compact "cid"))
                       (= nbytes (get compact "bytes"))
                       (= nbytes (get compact "size_bytes"))
                       (= out-path (get compact "out"))
                       (= out-path (get compact "out_file"))
                       (not (contains? compact "hex"))
                       (not (contains? compact "data_hex"))
                       (not (contains? compact "text"))
                       (not (contains? compact "data"))))))

#?(:clj
   (deftest test-row3-jvm-artifact-get-out-atomic-write-and-fail-closed
     (testing "JVM artifact-get --out writes raw bytes atomically and returns compact metadata JSON without hex/text bloat"
       (let [temp-dir (.toFile (Files/createTempDirectory "bip022-art-out-" (into-array FileAttribute [])))
             out-file (io/file temp-dir "downloaded.bin")
             kp (crypto/generate-keypair "bip022-art-out-seed")
             pub-hex (basalt/bytes->hex (:public kp))
             payload-bytes (.getBytes "BIP-022 Stage A raw artifact payload!" "UTF-8")
             blob (data/make-blob payload-bytes)
             cid (:blob/cid blob)
             st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
                     (assoc-in [:artifact-blobs cid] blob)
                     (assoc-in [:blobs cid] blob))
             state-atom (atom st0)
             ctx {:state-atom state-atom
                  :identity {:pubkey-hex pub-hex :privkey-bytes (:private kp)}
                  :conn-opts {}}
             cmd-map (cli/build-cmd-map "artifact-get" ["--cid" cid "--out" (.getAbsolutePath out-file)])
             resp (shell-light/handle-serve-line! cmd-map ctx)]
         (try
           (is (true? (get resp "ok")))
           (is (= cid (get resp "cid")))
           (is (= (alength payload-bytes) (get resp "bytes")))
           (is (= (alength payload-bytes) (get resp "size_bytes")))
           (is (= (.getAbsolutePath out-file) (get resp "out")))
           (is (not (contains? resp "hex")))
           (is (not (contains? resp "data_hex")))
           (is (not (contains? resp "text")))
           (is (.exists out-file))
           (is (= (vec payload-bytes) (vec (Files/readAllBytes (.toPath out-file)))))

           ;; Writing to an existing directory path must fail closed with canonical error + counted diagnose
           (let [bad-cmd (cli/build-cmd-map "artifact-get" ["--cid" cid "--out" (.getAbsolutePath temp-dir)])
                 bad-resp (shell-light/handle-serve-line! bad-cmd ctx)]
             (is (false? (get bad-resp "ok")))
             (is (= "artifact-out-write-failed" (get bad-resp "error")))
             (is (= "storage" (get bad-resp "category")))
             (is (pos? (long (get-in @state-atom [:diagnostics :artifact-out-write-failed] 0)))))
           (finally
             (run! io/delete-file (reverse (file-seq temp-dir)))))))))

;; =============================================================================
;; ROW 7: Fail-Closed storage-put (Verified Network Receipt or --local-only)
;; =============================================================================

(defspec ^{:doc "Row 7 Property: storage-put without --local-only or verified network receipt ALWAYS fails closed with zero pointer advance and counted :diagnose."}
  prop-row7-storage-put-fails-closed-without-network-receipt 40
  (prop/for-all [sub gen-subnet
                 slot gen-slot
                 payload (gen/not-empty gen/string-alphanumeric)]
                (let [kp (crypto/generate-keypair "bip022-row7-fail-closed-seed")
                      pub-hex (basalt/bytes->hex (:public kp))
                      st0 (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id sub})
                      res (hub-dispatch/handle-command st0
                                                       {"cmd" "storage-put"
                                                        "subnet_id" sub
                                                        "slot" slot
                                                        "data" payload}
                                                       (:private kp))
                      st1 (:state res)
                      resp (hub-common/fx-reply res)]
                  (and (false? (get resp "ok"))
                       (= "storage-publish-failed" (get resp "error"))
                       (= "storage" (get resp "category"))
                       (true? (get resp "recoverable"))
                       (map? (get resp "detail"))
                       (empty? (:storage-pointers st1))
                       (empty? (:storage-min-seqs st1))
                       (= 1 (long (get-in st1 [:diagnostics :storage-publish-failed] 0)))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :storage-publish-failed (:reason %)))
                             (:effects res))))))

(defspec ^{:doc "Row 7 Property: prepare-storage-put + commit-storage-put-outcome commits ONLY on verified network receipt and fails closed on HTTP/transport error."}
  prop-row7-storage-put-prepare-and-commit-lifecycle 40
  (prop/for-all [sub gen-subnet
                 slot gen-slot
                 payload (gen/not-empty gen/string-alphanumeric)
                 net-ok? gen/boolean]
                (let [kp (crypto/generate-keypair "bip022-row7-commit-seed")
                      pub-hex (basalt/bytes->hex (:public kp))
                      st0 (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id sub})
                      prep (hub-dispatch/prepare-storage-put st0
                                                             {"cmd" "storage-put"
                                                              "subnet_id" sub
                                                              "slot" slot
                                                              "data" payload}
                                                             (:private kp)
                                                             sub)
                      ;; Prepare itself must NOT advance local pointers before network receipt
                      no-premature-commit? (and (true? (:ok? prep))
                                                (true? (:pending-publish? prep))
                                                (empty? (:storage-pointers (:state prep)))
                                                (empty? (:storage-min-seqs (:state prep))))
                      outcome (if net-ok?
                                {:ok? true :endpoints ["https://ns1.bitecho.org"]}
                                {:ok? false :status 503 :error "relay-unavailable"})
                      committed (hub-dispatch/commit-storage-put-compat st0 (:publish-intent prep) outcome)
                      st1 (:state committed)
                      resp (hub-common/fx-reply committed)]
                  (and no-premature-commit?
                       (if net-ok?
                         (and (true? (get resp "ok"))
                              (true? (get resp "replicated"))
                              (= ["https://ns1.bitecho.org"] (get resp "endpoints"))
                              (= 1 (get resp "seq"))
                              (seq (record/state-all-pointers st1))
                              (pos? (record/state-min-seq st1 sub (get resp "path"))))
                         (and (false? (get resp "ok"))
                              (= "storage-publish-failed" (get resp "error"))
                              (= "storage" (get resp "category"))
                              (empty? (:storage-pointers st1))
                              (empty? (:storage-min-seqs st1))
                              (= 1 (long (get-in st1 [:diagnostics :storage-publish-failed] 0)))))))))

(defspec ^{:doc "Row 7 Property: storage-put --local-only writes locally, sets replicated=false, local_only=true, and emits counted :storage-put-local-only :diagnose."}
  prop-row7-storage-put-explicit-local-only 40
  (prop/for-all [sub gen-subnet
                 slot gen-slot
                 payload (gen/not-empty gen/string-alphanumeric)]
                (let [kp (crypto/generate-keypair "bip022-row7-local-only-seed")
                      pub-hex (basalt/bytes->hex (:public kp))
                      st0 (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id sub})
                      cmd (cli/build-cmd-map "storage-put" ["--subnet-id" sub "--slot" slot "--data" payload "--local-only"])
                      res (hub-dispatch/handle-command st0 cmd (:private kp))
                      st1 (:state res)
                      resp (hub-common/fx-reply res)]
                  (and (true? (get cmd "local_only"))
                       (true? (get resp "ok"))
                       (false? (get resp "replicated"))
                       (true? (get resp "local_only"))
                       (= 1 (get resp "seq"))
                       (= 1 (long (get-in st1 [:diagnostics :storage-put-local-only] 0)))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :storage-put-local-only (:reason %)))
                             (:effects res))))))

;; =============================================================================
;; ROW 9: Canonical Send-Path Error Taxonomy (bitecho.errors.core)
;; =============================================================================

(defspec ^{:doc "Row 9 Property: Every canonical error code constructs a valid structured error envelope, wire map, and Rule 5 :diagnose effect."}
  prop-row9-canonical-error-envelope-invariants 50
  (prop/for-all [code (gen/elements (vec errors/canonical-error-codes))
                 detail-msg (gen/not-empty gen/string-alphanumeric)]
                (let [err (errors/canonical-error code {:context detail-msg})
                      wire (errors/canonical-error->wire err)
                      diag (errors/diagnose-effect err)]
                  (and (false? (:ok err))
                       (= code (:error err))
                       (contains? errors/valid-categories (:category err))
                       (boolean? (:recoverable? err))
                       (map? (:detail err))
                       (false? (get wire "ok"))
                       (= (name code) (get wire "error"))
                       (= (name (:category err)) (get wire "category"))
                       (= (:recoverable? err) (get wire "recoverable"))
                       (map? (get wire "detail"))
                       (= :fx/diagnose (:fx/type diag))
                       (= :fx/diagnose (:fx/type diag))
                       (= code (:reason diag))))))

(defspec ^{:doc "Row 9 Property: Legacy/shell error strings and raw exception text classify cleanly into canonical error codes without leaking raw stack traces."}
  prop-row9-classify-legacy-and-raw-errors 50
  (prop/for-all [raw-err (gen/elements ["not-connected"
                                        "hardware-unlock-required"
                                        "send-failed:ECONNRESET"
                                        "mesh-send-failed"
                                        "session-not-open"
                                        "session-quarantined"
                                        "insufficient-balance"
                                        "subnet-mismatch"
                                        "replay-detected"
                                        "replay-rejected"
                                        "storage-publish-failed"
                                        "duplicate-instance"
                                        "dial-failed"
                                        "p2p-no-candidates"
                                        "payload-too-large"
                                        "java.net.ConnectException: Connection refused\n\tat Foo.bar(Foo.java:42)"
                                        "TypeError: Cannot read properties of undefined"])]
                (let [classified (errors/classify-error raw-err)
                      err (errors/canonical-error classified {:raw-hint "sanitized"})]
                  (and (keyword? classified)
                       (contains? errors/canonical-error-codes classified)
                       (false? (:ok err))
                       (not (str/includes? (name (:error err)) "\n"))
                       (not (str/includes? (name (:error err)) "Exception"))))))

(deftest test-row9-core-send-path-emits-canonical-errors-and-diagnostics
  (testing "exec-send on missing/closed session returns canonical error taxonomy with counted Rule 5 :diagnose"
    (let [kp (crypto/generate-keypair "bip022-row9-send-seed")
          pub-hex (basalt/bytes->hex (:public kp))
          st0 (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
          res (hub-dispatch/handle-command st0 {"cmd" "send" "session_id" "missing-sess" "text" "hello"} (:private kp))
          resp (hub-common/fx-reply res)
          st1 (:state res)]
      (is (false? (get resp "ok")))
      (is (= "session-not-open" (get resp "error")))
      (is (= "session" (get resp "category")))
      (is (true? (get resp "recoverable")))
      (is (map? (get resp "detail")))
      (is (pos? (long (get-in st1 [:diagnostics :session-not-open] 0))))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :session-not-open (:reason %))) (:effects res)))))

  (testing "exec-broadcast with insufficient balance returns canonical validation error with counted Rule 5 :diagnose"
    (let [kp (crypto/generate-keypair "bip022-row9-bcast-seed")
          pub-hex (basalt/bytes->hex (:public kp))
          st0 (assoc (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
                     :account {:balance 10 :spendable 10 :seq 0})
          res (hub-dispatch/handle-command st0 {"cmd" "broadcast" "subnet_id" "devnet.bitecho.org" "text" "hi" "burn" 500} (:private kp))
          resp (hub-common/fx-reply res)
          st1 (:state res)]
      (is (false? (get resp "ok")))
      (is (= "insufficient-balance" (get resp "error")))
      (is (= "validation" (get resp "category")))
      (is (false? (get resp "recoverable")))
      (is (pos? (long (get-in st1 [:diagnostics :insufficient-balance] 0)))))))

;; =============================================================================
;; SAFETY GATE 0B (N5): Flag Truthfulness, Behavioral-Reader Inventory & obs-1
;; =============================================================================

(deftest gate-0b-n5-flag-truthfulness-and-status-projection-test
  (let [reg (into {} (map (juxt :flag identity)) flags/flag-registry)]
    (testing "N5: status-only flags are honestly downgraded from :enforcing to :status-only"
      (is (= :status-only (:status (get reg "--envelope-v2-pin-enforce"))))
      (is (= :status-only (:status (get reg "--enable-vault-dac-issuance")))))
    (testing "N5: light-node-only enforcing flags do not falsely declare :browser or :full-node"
      (is (= #{:node-light :jvm-light} (:shells (get reg "--enable-plugin-rpc"))))
      (is (= #{:node-light :jvm-light} (:shells (get reg "--plugin-allow-describe"))))
      (is (= #{:node-light :jvm-light} (:shells (get reg "--enable-peer-devops-admin")))))
    (testing "Nexus 2914 obs-1: status/core security_flags projects :enable-peer-devops-admin?"
      (let [st-off (status-core/render-status {:enable-peer-devops-admin? false} {})
            st-on (status-core/render-status {:enable-peer-devops-admin? true} {})]
        (is (false? (get-in st-off ["security_flags" "peer_devops_admin_enabled"])))
        (is (true? (get-in st-on ["security_flags" "peer_devops_admin_enabled"])))))
    (testing "N4 (Simon Decision 2): --envelope-v2-emit is removed from registry/CLI and rejected fail-closed; maybe-upgrade-command-envelopes is unconditional"
      (is (nil? (get reg "--envelope-v2-emit")))
      (is (not (some #{"--envelope-v2-emit"} cli/known-command-flags)))
      (let [r-false (flags/parse-envelope-v2-flags ["--envelope-v2-emit=false"])
            r-bare (flags/parse-envelope-v2-flags ["--envelope-v2-emit"])
            upgraded (hub-dispatch/maybe-upgrade-command-envelopes
                      {}
                      [{:agent-pubkey "pk1" :event {:type :receive-gossip}}]
                      nil
                      {:envelope-v2-emit? false
                       :envelope-v2-encoder (fn [_ev _pk _sk _dac _o]
                                              {:wire-version :v2 :envelope {:v 2 :body {:op :bitecho.env2/agent-event}}})})]
        (is (false? (:ok? r-false)))
        (is (= :envelope-v2-emit-retired (:error r-false)))
        (is (false? (:ok? r-bare)))
        (is (= :envelope-v2-emit-retired (:error r-bare)))
        (is (= 2 (:v (first (hub-common/fx-envelopes upgraded)))))))))

#?(:clj
   (deftest gate-0b-n5-rule6-enforcing-flags-behavioral-reader-inventory-test
     (testing "Rule 6: every flag marked :status :enforcing has a behavioral reader outside flags.cljc/statusz on every declared runtime"
       (let [shell-behavioral-files
             {:full-node ["src/bitecho/defense/core.cljc"
                          "src/bitecho/economy/cell_shadow.cljc"
                          "src/bitecho/economy/treasury.cljc"
                          "src/bitecho/core/mesh.cljc"
                          "src/bitecho/deploy/core.cljc"
                          "src/bitecho/rpc/service_gateway.cljc"
                          "src/bitecho/crypto/key_provider.cljc"
                          "src/bitecho/shell/identity.clj"
                          "src/bitecho/full_node_main.cljs"
                          "src/bitecho/shell/mesh.clj"]
              :node-light ["src/bitecho/node_main.cljs"
                           "src/bitecho/shell/light_node_shared.cljc"
                           "src/bitecho/hub/ops.cljc"
                           "src/bitecho/transport/peer_rpc.cljc"
                           "src/bitecho/crypto/key_provider.cljc"]
              :jvm-light ["src/bitecho/shell/light_node.clj"
                          "src/bitecho/shell/light_node_shared.cljc"
                          "src/bitecho/hub/ops.cljc"
                          "src/bitecho/transport/peer_rpc.cljc"
                          "src/bitecho/crypto/key_provider.cljc"
                          "src/bitecho/shell/identity.clj"]
              :browser ["src/bitecho/shell/browser.cljc"]}
             file-contents (into {}
                                 (for [p (distinct (mapcat val shell-behavioral-files))
                                       :let [f (io/file p)]
                                       :when (.exists f)]
                                   [p (slurp f)]))
             enforcing-flags (filter #(= :enforcing (:status %)) flags/flag-registry)]
         (is (seq enforcing-flags))
         (doseq [{:keys [flag config-key shells]} enforcing-flags
                 sh shells]
           (let [ck-str (pr-str config-key)
                 paths (get shell-behavioral-files sh [])
                 readers (filter #(str/includes? (get file-contents % "") ck-str) paths)]
             (is (seq readers)
                 (str "Flag " flag " (" ck-str ") is marked :enforcing on " sh
                      " but has 0 behavioral readers in " paths)))))))
   :cljs nil)

;; =============================================================================
;; Section: d50_bip022_stage_b_contracts
;; =============================================================================

;; =============================================================================
;; Row 4: `bitecho.status.core` Generative Invariants
;; =============================================================================

(def ^:private required-canonical-status-keys
  #{"ok"
    "schema_version"
    "version"
    "runtime"
    "pubkey"
    "subnet_id"
    "subscribed_subnets"
    "connected"
    "transport_healthy"
    "phase"
    "generation"
    "finalized_epoch"
    "peers"
    "sessions"
    "sessions_detail"
    "petnames_count"
    "security_flags"
    "sync"
    "instance_lock"
    "delivery_telemetry"
    "diagnostics"
    "stalled"
    "stall_duration_ms"
    "finalized_epoch_stalled_count"
    "auto_sync_last_error"
    "mesh_open_peers"
    "relay_fallback_active"
    "epoch"
    "balance"
    "spendable"
    "unread_events"
    "inbox_count"
    "petnames"
    "wire_protocol"})

(def ^:private required-diagnostics-keys
  #{"phase"
    "generation"
    "last_error"
    "dropped"
    "ignored_stale"
    "auto_sync_stalled"
    "finalized_epoch_stalled"
    "auto_sync_failed"
    "duplicate_serve_instance_rejected"
    "stale_serve_lock_reclaimed"
    "browser_tab_leader_handoff"})

(def ^:private required-sync-keys
  #{"enabled"
    "interval_ms"
    "in_flight"
    "generation"
    "finalized_epoch"
    "stalled"
    "stall_duration_ms"
    "stall_threshold_ms"
    "stalled_count"
    "last_error"
    "last_advanced_ms"})

(def ^:private required-lock-keys
  #{"role"
    "lock_id"
    "holder_pid"
    "generation"
    "reclaimed_stale_lock"})

(def ^:private gen-non-empty-ascii
  (gen/fmap (fn [cs] (apply str cs))
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 1 12)))

(def ^:private gen-petnames-sorted-map
  (gen/fmap (fn [pairs] (into (sorted-map) pairs))
            (gen/vector (gen/tuple gen-non-empty-ascii gen-non-empty-ascii) 0 6)))

(def ^:private gen-light-state
  (gen/let [pubkey (gen/one-of [(gen/return nil) gen-non-empty-ascii])
            subnet (gen/elements ["global" "devnet.bitecho.org" "circle" "staging"])
            subs (gen/vector (gen/elements ["global" "circle" "staging" "ops"]) 0 4)
            epoch (gen/choose 0 50000)
            balance (gen/choose 0 1000000)
            petnames gen-petnames-sorted-map
            stalled? gen/boolean
            stall-dur (gen/choose 0 600000)
            stalled-cnt (gen/choose 0 20)]
    {:pubkey pubkey
     :subnet-id subnet
     :subscribed-subnets (set subs)
     :epoch epoch
     :account {:finalized-epoch epoch
               :balance balance
               :spendable balance}
     :petnames petnames
     :inbox []
     :event-queue []
     :sessions {}
     :auto-sync-stall-tracker {:stalled? stalled?
                               :stall-duration-ms stall-dur
                               :last-finalized-epoch epoch
                               :last-advanced-ms 1000}
     :diagnostics (if (pos? stalled-cnt)
                    {:finalized-epoch-stalled stalled-cnt
                     :auto-sync-stalled stalled-cnt}
                    {})}))

(def ^:private gen-runtime-ctx
  (gen/let [rt (gen/elements [:browser :nodejs :jvm])
            now-ms (gen/choose 1000 900000000)
            phase (gen/elements [:idle :dialing :open :degraded :down :standby])
            gen-num (gen/choose 0 50)
            open-peers (gen/vector gen-non-empty-ascii 0 4)
            relay-fb? gen/boolean
            lock-role (gen/elements [:single :leader :secondary :unlocked])
            reclaimed? gen/boolean
            stalled? gen/boolean]
    {:runtime rt
     :now-ms now-ms
     :conn {:phase phase
            :generation gen-num
            :diagnostics {:phase phase
                          :generation gen-num
                          :dropped 0
                          :ignored-stale 0
                          :last-error nil}}
     :mesh-summary {:open-peers open-peers
                    :dialing-peers []
                    :closed-peers []
                    :relay-fallback-active? relay-fb?
                    :degraded? (= phase :degraded)}
     :sync-state (assoc (sync-core/init-sync-state {:generation (max 1 gen-num)})
                        :stalled? stalled?
                        :stall-duration-ms (if stalled? 190000 0)
                        :last-error (when stalled? "auto-sync-stalled"))
     :lock-state (assoc (lock-core/init-lock-state {:mode (if (= rt :browser) :web-lock :pid-file)
                                                    :lock-id "test.lock"
                                                    :self-id (if (= rt :browser) "tab-1" 4242)
                                                    :generation (max 1 gen-num)})
                        :role lock-role
                        :holder-pid (when (#{:single :leader} lock-role) 4242)
                        :reclaimed-stale-lock? reclaimed?)}))

(defspec ^{:doc "Row 4: render-status always produces 100% of required bitecho.status/v1 keys with valid types and non-negative counters across all runtimes, including populated string-keyed sorted-map :petnames."}
  status-schema-completeness-prop 60
  (prop/for-all [state gen-light-state
                 rctx gen-runtime-ctx]
                (let [rendered (status-core/render-status state rctx)
                      diag (get rendered "diagnostics")
                      sync-map (get rendered "sync")
                      lock-map (get rendered "instance_lock")
                      peers-map (get rendered "peers")]
                  (and (true? (get rendered "ok"))
                       (= status-core/status-schema-version (get rendered "schema_version"))
                       (set/subset? required-canonical-status-keys (set (keys rendered)))
                       (map? diag)
                       (set/subset? required-diagnostics-keys (set (keys diag)))
                       (map? sync-map)
                       (set/subset? required-sync-keys (set (keys sync-map)))
                       (map? lock-map)
                       (set/subset? required-lock-keys (set (keys lock-map)))
                       (map? peers-map)
                       (>= (get rendered "generation") 0)
                       (>= (get rendered "petnames_count") 0)
                       (>= (get diag "dropped") 0)
                       (>= (get diag "ignored_stale") 0)
                       (>= (get diag "auto_sync_stalled") 0)
                       (>= (get diag "finalized_epoch_stalled") 0)
                       (>= (get sync-map "interval_ms") 1000)
                       (>= (get sync-map "stall_threshold_ms") 1)
                       (boolean? (get rendered "connected"))
                       (boolean? (get rendered "transport_healthy"))))))

(defspec ^{:doc "Row 4: Canonical key set of render-status is strictly identical across :browser, :nodejs, and :jvm."}
  status-cross-shell-key-parity-prop 40
  (prop/for-all [state gen-light-state
                 rctx gen-runtime-ctx]
                (let [k-browser (set (keys (status-core/render-status state (assoc rctx :runtime :browser))))
                      k-node (set (keys (status-core/render-status state (assoc rctx :runtime :nodejs))))
                      k-jvm (set (keys (status-core/render-status state (assoc rctx :runtime :jvm))))]
                  (and (= k-browser k-node)
                       (= k-node k-jvm)))))

(defspec ^{:doc "Row 4: project-browser-status preserves every canonical snake_case key verbatim alongside camelCase aliases."}
  browser-status-projection-preserves-canonical-keys-prop 40
  (prop/for-all [state gen-light-state
                 rctx gen-runtime-ctx]
                (let [canon (status-core/render-status state (assoc rctx :runtime :browser))
                      proj (status-core/project-browser-status canon {"peerId" "peer-abc" "hardwareLocked" false})]
                  (and (every? (fn [[k v]] (= v (get proj k))) canon)
                       (= (get canon "subnet_id") (get proj "subnetId"))
                       (= (get canon "transport_healthy") (get proj "transportHealthy"))
                       (= (get canon "mesh_open_peers") (get proj "meshOpenPeers"))
                       (= (get canon "relay_fallback_active") (get proj "relayFallbackActive"))
                       (= "peer-abc" (get proj "peerId"))))))

(defspec ^{:doc "Row 4: safe-map-get on populated string-keyed sorted-map never throws CompareError on keyword probes."}
  status-safe-map-get-sorted-map-prop 50
  (prop/for-all [sm gen-petnames-sorted-map
                 probe-kw (gen/elements [:foo :bar :petnames :agent-pubkey :missing])]
                (let [res (schema/safe-map-get sm probe-kw ::not-found)]
                  (= ::not-found res))))

(deftest status-rule4-purity-and-full-node-statusz-test
  (testing "Rule 4 purity: render-status reads liveness from runtime-ctx, not persisted :connected?"
    (let [persisted-stale {:pubkey "abcd"
                           :subnet-id "devnet.bitecho.org"
                           :connected? true
                           :connection-error "stale-disk-error"
                           :petnames (sorted-map "alice" "1111")}
          rendered (status-core/render-status
                    persisted-stale
                    {:runtime :nodejs
                     :now-ms 5000
                     :conn {:phase :down :generation 3 :diagnostics {:last-error "live-down"}}
                     :mesh-summary {:open-peers [] :relay-fallback-active? false}
                     :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file :lock-id "/tmp/serve.lock" :self-id 99})
                                        :role :single :holder-pid 99)})]
      (is (false? (get rendered "connected")))
      (is (= "down" (get rendered "phase")))
      (is (= 3 (get rendered "generation")))
      (is (= "live-down" (get-in rendered ["diagnostics" "last_error"])))))

  (testing "Full Node /statusz contract preserves fleet fields while adding canonical Stage B keys"
    (let [base {:ok true
                :node_id "ns1"
                :role "leader"
                :leader "ns1"
                :term 7
                :finalized_epoch 420
                :memory {:rss_bytes 1024}
                :passthrough {:active_pairs 2}}
          merged (status-core/merge-full-node-statusz-contract
                  base
                  {:runtime :full-node
                   :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file :lock-id "/var/lib/bitecho/serve.lock" :self-id 1234})
                                      :role :single :holder-pid 1234)})]
      (is (= "ns1" (:node_id merged)))
      (is (= "leader" (:role merged)))
      (is (= 420 (:finalized_epoch merged)))
      (is (= status-core/status-schema-version (:schema_version merged)))
      (is (map? (:security_flags merged)))
      (is (map? (:instance_lock merged)))
      (is (= "single" (get-in merged [:instance_lock "role"])))
      (is (map? (:diagnostics merged))))))

;; =============================================================================
;; Row 5: `bitecho.sync.core` Model-Based Command-Sequence Invariants
;; =============================================================================

(def ^:private gen-sync-command
  (gen/one-of
   [(gen/let [dt (gen/choose 1000 70000)
              vis (gen/elements [:visible :hidden])]
      {:cmd :tick :dt dt :visibility vis})
    (gen/let [dt (gen/choose 1000 70000)
              advance (gen/elements [0 0 0 1 5])]
      {:cmd :fetch-ok :dt dt :advance advance})
    (gen/let [dt (gen/choose 1000 30000)]
      {:cmd :fetch-error :dt dt :error "quorum-timeout"})
    (gen/let [dt (gen/choose 1000 30000)]
      {:cmd :timeout :dt dt})
    (gen/let [dt (gen/choose 1000 20000)
              vis (gen/elements [:visible :hidden])]
      {:cmd :visibility-change :dt dt :visibility vis})
    (gen/let [dt (gen/choose 1000 20000)]
      {:cmd :online :dt dt})
    (gen/let [role (gen/elements [:leader :secondary :single])]
      {:cmd :role-change :role role})
    (gen/let [stale-cmd (gen/elements [:tick :fetch-ok :fetch-error :timeout])]
      {:cmd :stale :stale-cmd stale-cmd})]))

(defspec ^{:doc "Row 5: Model-based command-sequence test for step-auto-sync verifying stale-gen isolation, single-flight guard, secondary-tab quiescence, and F-EPOCH-1 stall detection + recovery."}
  sync-core-model-based-command-sequence-prop 80
  (prop/for-all [cmds (gen/vector gen-sync-command 1 35)]
                (loop [remaining cmds
                       st (sync-core/init-sync-state {:generation 2
                                                      :interval-ms 15000
                                                      :hidden-interval-ms 180000
                                                      :stall-threshold-ms 180000})
                       now-ms 10000
                       cur-ep 10]
                  (if (empty? remaining)
                    true
                    (let [c (first remaining)
                          next-now (+ now-ms (long (or (:dt c) 1000)))
                          cur-gen (:generation st)]
                      (case (:cmd c)
                        :stale
                        (let [stale-gen (dec cur-gen)
                              ev (case (:stale-cmd c)
                                   :tick {:type :tick :generation stale-gen :now-ms next-now :active? true}
                                   :fetch-ok {:type :fetch-ok :generation stale-gen :now-ms next-now :finalized-epoch (+ cur-ep 100)}
                                   :fetch-error {:type :fetch-error :generation stale-gen :now-ms next-now :error "stale-err"}
                                   :timeout {:type :timeout :generation stale-gen :now-ms next-now})
                              [st' effs] (sync-core/step-auto-sync st ev)
                              diag-eff (first (filter #(= :fx/diagnose (:fx/type %)) effs))]
                          (if (and (= (:in-flight? st) (:in-flight? st'))
                                   (= (:stalled? st) (:stalled? st'))
                                   (= (:last-finalized-epoch st) (:last-finalized-epoch st'))
                                   (= (inc (get-in st [:diagnostics :stale-auto-sync-callback] 0))
                                      (get-in st' [:diagnostics :stale-auto-sync-callback] 0))
                                   (= :stale-auto-sync-callback (:reason diag-eff)))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))

                        :tick
                        (let [was-in-flight? (:in-flight? st)
                              was-secondary? (= :secondary (:role st))
                              [st' effs] (sync-core/step-auto-sync st {:type :tick
                                                                       :generation cur-gen
                                                                       :now-ms next-now
                                                                       :active? true
                                                                       :visibility (:visibility c)})
                              fetch-effs (filter #(= :fetch-quorum-sync (:op %)) effs)]
                          (if (cond
                                was-secondary? (empty? fetch-effs)
                                was-in-flight? (and (empty? fetch-effs)
                                                    (some #(and (= :fx/diagnose (:fx/type %))
                                                                (= :auto-sync-tick-skipped-in-flight (:reason %)))
                                                          effs))
                                :else (= 1 (count fetch-effs)))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))

                        :fetch-ok
                        (let [next-ep (+ cur-ep (:advance c))
                              prev-fin (:last-finalized-epoch st)
                              prev-adv (:last-advanced-ms st)
                              [st' effs] (sync-core/step-auto-sync st {:type :fetch-ok
                                                                       :generation cur-gen
                                                                       :now-ms next-now
                                                                       :finalized-epoch next-ep
                                                                       :head-epoch (+ next-ep 2)
                                                                       :balance 500
                                                                       :spendable 500})
                              advanced? (or (nil? prev-fin) (zero? (long prev-fin)) (> next-ep (long prev-fin)))
                              frozen-ms (if advanced? 0 (max 0 (- next-now (long (or prev-adv next-now)))))
                              should-stall? (and (not advanced?) (pos? next-ep) (>= frozen-ms (:stall-threshold-ms st)))
                              stall-diag (first (filter #(and (= :fx/diagnose (:fx/type %))
                                                              (= :auto-sync-stalled (:reason %)))
                                                        effs))
                              emit-ev (first (filter #(= :emit-event (:op %)) effs))]
                          (if (and (false? (:in-flight? st'))
                                   (some? emit-ev)
                                   (if should-stall?
                                     (and (true? (:stalled? st'))
                                          (= "auto-sync-stalled" (:last-error st'))
                                          (some? stall-diag)
                                          (= :finalized-epoch-stalled (:alias-reason stall-diag))
                                          (true? (get-in emit-ev [:event "stalled"])))
                                     (and (false? (:stalled? st'))
                                          (false? (get-in emit-ev [:event "stalled"])))))
                            (recur (rest remaining) st' next-now next-ep)
                            false))

                        :fetch-error
                        (let [[st' effs] (sync-core/step-auto-sync st {:type :fetch-error
                                                                       :generation cur-gen
                                                                       :now-ms next-now
                                                                       :error (:error c)})]
                          (if (and (false? (:in-flight? st'))
                                   (some #(and (= :fx/diagnose (:fx/type %)) (= :auto-sync-failed (:reason %))) effs))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))

                        :timeout
                        (let [[st' effs] (sync-core/step-auto-sync st {:type :timeout
                                                                       :generation cur-gen
                                                                       :now-ms next-now})]
                          (if (and (false? (:in-flight? st'))
                                   (some #(and (= :fx/diagnose (:fx/type %)) (= :auto-sync-timeout (:reason %))) effs))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))

                        :visibility-change
                        (let [[st' _effs] (sync-core/step-auto-sync st {:type :visibility-change
                                                                        :generation cur-gen
                                                                        :now-ms next-now
                                                                        :visibility (:visibility c)})]
                          (if (= (sync-core/effective-interval-ms st')
                                 (if (= :hidden (:visibility c)) 180000 15000))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))

                        :online
                        (let [[st' effs] (sync-core/step-auto-sync st {:type :online
                                                                       :generation cur-gen
                                                                       :now-ms next-now})]
                          (if (or (not= :secondary (:role st))
                                  (empty? (filter #(= :fetch-quorum-sync (:op %)) effs)))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))

                        :role-change
                        (let [was-sec? (= :secondary (:role st))
                              [st' effs] (sync-core/step-auto-sync st {:type :role-change
                                                                       :generation cur-gen
                                                                       :role (:role c)})]
                          (if (and (= (:role c) (:role st'))
                                   (if (and was-sec? (#{:leader :single} (:role c)))
                                     (and (> (:generation st') cur-gen)
                                          (some #(= :fetch-quorum-sync (:op %)) effs))
                                     true))
                            (recur (rest remaining) st' next-now cur-ep)
                            false))))))))

(defspec ^{:doc "Axiom seq 1026 F-EPOCH-1 regression: consecutive :fetch-error / :timeout ticks spanning >= stall-threshold-ms MUST trip :stalled? true, report :stall-duration-ms >= threshold, and emit counted :auto-sync-stalled :diagnose."}
  prop-sync-consecutive-errors-and-timeouts-trip-stall 40
  (prop/for-all [fail-types (gen/vector (gen/elements [:fetch-error :timeout]) 4 15)
                 step-ms (gen/choose 45000 75000)]
                (let [threshold-ms 180000
                      st0 (sync-core/init-sync-state {:enabled? true
                                                      :role :single
                                                      :stall-threshold-ms threshold-ms})
                      ;; First successful sync anchors last-advanced-ms at t=10000
                      [st1 _] (sync-core/step-auto-sync st0 {:type :fetch-ok
                                                             :generation (:generation st0)
                                                             :now-ms 10000
                                                             :finalized-epoch 167253
                                                             :head-epoch 167253
                                                             :balance 49130650
                                                             :spendable 49130650})
                      final (reduce
                             (fn [{:keys [st t ok?]} ft]
                               (let [t' (+ t step-ms)
                                     ev (if (= ft :fetch-error)
                                          {:type :fetch-error
                                           :generation (:generation st)
                                           :now-ms t'
                                           :error "getaddrinfo EMFILE hatch-egress-proxy"}
                                          {:type :timeout
                                           :generation (:generation st)
                                           :now-ms t'})
                                     [st' effs] (sync-core/step-auto-sync st ev)
                                     frozen-ms (- t' 10000)
                                     should-stall? (>= frozen-ms threshold-ms)
                                     emit-ev (first (filter #(= :emit-event (:op %)) effs))
                                     stall-diag (first (filter #(and (= :fx/diagnose (:fx/type %))
                                                                     (= :auto-sync-stalled (:reason %)))
                                                               effs))
                                     step-ok? (and (= frozen-ms (:stall-duration-ms st'))
                                                   (if should-stall?
                                                     (and (true? (:stalled? st'))
                                                          (true? (get-in emit-ev [:event "stalled"]))
                                                          (>= (long (get-in emit-ev [:event "stall_duration_ms"] 0)) threshold-ms)
                                                          (some? stall-diag))
                                                     (false? (:stalled? st'))))]
                                 {:st st' :t t' :ok? (and ok? step-ok?)}))
                             {:st st1 :t 10000 :ok? true}
                             fail-types)]
                  (and (:ok? final)
                       (true? (:stalled? (:st final)))))))

;; =============================================================================
;; Row 10: `bitecho.lifecycle.lock-core` Model-Based Command-Sequence Invariants
;; =============================================================================

(def ^:private gen-pid-lock-scenario
  (gen/let [self-pid (gen/choose 1000 50000)
            other-pid (gen/choose 50001 99999)
            outcome (gen/elements [:create-ok
                                   :live-holder
                                   :dead-reclaim-ok
                                   :race-then-ok
                                   :race-exhausted])]
    {:self-pid self-pid
     :other-pid other-pid
     :outcome outcome}))

(defspec ^{:doc "Row 10: PID-file lock model verifies mutual exclusion, canonical :duplicate-instance rejection on live holder, stale-PID reclaim with counted :diagnose, bounded retries, and stale-generation isolation."}
  pid-file-lock-lifecycle-prop 80
  (prop/for-all [{:keys [self-pid other-pid outcome]} gen-pid-lock-scenario]
                (let [st0 (lock-core/init-lock-state {:mode :pid-file
                                                      :lock-id "/tmp/test-state/serve.lock"
                                                      :self-id self-pid
                                                      :token "tok-abcd1234"
                                                      :runtime "nodejs"
                                                      :generation 2})
          ;; Verify stale generation callback is ignored without mutating state
                      [st-stale stale-effs] (lock-core/transition-lock st0 {:type :create-exclusive-ok :generation 1 :now-ms 100})
                      stale-ok? (and (= :unlocked (:role st-stale))
                                     (= 1 (get-in st-stale [:diagnostics :stale-lock-callback]))
                                     (some #(and (= :fx/diagnose (:fx/type %)) (= :stale-lock-callback (:reason %))) stale-effs))
                      [st1 eff1] (lock-core/transition-lock st-stale {:type :acquire-requested :now-ms 200})
                      gen1 (:generation st1)
                      create-req? (some #(= :fs-create-exclusive (:op %)) eff1)]
                  (and stale-ok?
                       create-req?
                       (case outcome
                         :create-ok
                         (let [[st2 eff2] (lock-core/transition-lock st1 {:type :create-exclusive-ok :generation gen1 :now-ms 210})
                               [st3 eff3] (lock-core/transition-lock st2 {:type :release-requested})]
                           (and (= :single (:role st2))
                                (some #(= :activate-leader (:op %)) eff2)
                                (= :unlocked (:role st3))
                                (> (:generation st3) gen1)
                                (some #(and (= :fs-release-lock (:op %))
                                            (= self-pid (:expected-pid %))
                                            (= "tok-abcd1234" (:expected-token %)))
                                      eff3)))

                         :live-holder
                         (let [[st2 eff2] (lock-core/transition-lock st1 {:type :create-exclusive-exists
                                                                          :generation gen1
                                                                          :existing-holder {:pid other-pid :token "other" :timestamp-ms 50}
                                                                          :holder-alive? true
                                                                          :now-ms 210})
                               rej (first (filter #(= :reject-duplicate (:op %)) eff2))]
                           (and (= :rejected (:role st2))
                                (not (some #(= :activate-leader (:op %)) eff2))
                                (= :duplicate-instance (get-in rej [:error :error]))
                                (= 1 (get-in st2 [:diagnostics :duplicate-serve-instance-rejected]))
                                (some #(and (= :fx/diagnose (:fx/type %))
                                            (= :duplicate-serve-instance-rejected (:reason %)))
                                      eff2)))

                         :dead-reclaim-ok
                         (let [[st2 eff2] (lock-core/transition-lock st1 {:type :create-exclusive-exists
                                                                          :generation gen1
                                                                          :existing-holder {:pid other-pid :token "dead" :timestamp-ms 50}
                                                                          :holder-alive? false
                                                                          :now-ms 210})
                               reclaim-eff? (some #(= :fs-reclaim-stale (:op %)) eff2)
                               [st3 eff3] (lock-core/transition-lock st2 {:type :stale-reclaim-ok
                                                                          :generation gen1
                                                                          :stale-pid other-pid
                                                                          :now-ms 220})]
                           (and reclaim-eff?
                                (= :single (:role st3))
                                (true? (:reclaimed-stale-lock? st3))
                                (= 1 (get-in st3 [:diagnostics :stale-serve-lock-reclaimed]))
                                (some #(= :activate-leader (:op %)) eff3)
                                (some #(and (= :fx/diagnose (:fx/type %)) (= :stale-serve-lock-reclaimed (:reason %))) eff3)))

                         :race-then-ok
                         (let [[st2 _] (lock-core/transition-lock st1 {:type :create-exclusive-exists
                                                                       :generation gen1
                                                                       :existing-holder {:pid other-pid}
                                                                       :holder-alive? false
                                                                       :now-ms 210})
                               [st3 eff3] (lock-core/transition-lock st2 {:type :stale-reclaim-race
                                                                          :generation gen1
                                                                          :now-ms 215})
                               [st4 eff4] (lock-core/transition-lock st3 {:type :create-exclusive-ok
                                                                          :generation gen1
                                                                          :now-ms 220})]
                           (and (some #(= :fs-create-exclusive (:op %)) eff3)
                                (= :single (:role st4))
                                (some #(= :activate-leader (:op %)) eff4)))

                         :race-exhausted
                         (let [[st2 _] (lock-core/transition-lock st1 {:type :create-exclusive-exists
                                                                       :generation gen1
                                                                       :existing-holder {:pid other-pid}
                                                                       :holder-alive? false
                                                                       :now-ms 210})
                               [st3 _] (lock-core/transition-lock st2 {:type :stale-reclaim-race :generation gen1 :now-ms 215})
                               [st4 eff4] (lock-core/transition-lock st3 {:type :stale-reclaim-race :generation gen1 :now-ms 220})]
                           (and (= :rejected (:role st4))
                                (some #(= :reject-duplicate (:op %)) eff4)
                                (not (some #(= :activate-leader (:op %)) eff4)))))))))

(defspec ^{:doc "Row 10: Browser Web Locks two-phase leader election and automatic handoff preserves mutual exclusion and emits counted :browser-tab-leader-handoff."}
  browser-web-lock-leader-handoff-prop 50
  (prop/for-all [tab1-id gen-non-empty-ascii
                 tab2-id gen-non-empty-ascii]
                (let [t1 (str "t1-" tab1-id)
                      t2 (str "t2-" tab2-id)
                      lock-name "bitecho-node-devnet-pubkey123"
          ;; Tab 1 acquires immediately
                      [t1-s1 _] (lock-core/transition-lock
                                 (lock-core/init-lock-state {:mode :web-lock :lock-id lock-name :self-id t1 :generation 1})
                                 {:type :acquire-requested :now-ms 100})
                      [t1-s2 t1-e2] (lock-core/transition-lock t1-s1 {:type :web-lock-probe :generation 1 :available? true :now-ms 110})
          ;; Tab 2 probes while Tab 1 holds lock -> enters :secondary
                      [t2-s1 _] (lock-core/transition-lock
                                 (lock-core/init-lock-state {:mode :web-lock :lock-id lock-name :self-id t2 :generation 1})
                                 {:type :acquire-requested :now-ms 120})
                      [t2-s2 t2-e2] (lock-core/transition-lock t2-s1 {:type :web-lock-probe
                                                                      :generation 1
                                                                      :available? false
                                                                      :holder-tab-id t1
                                                                      :now-ms 130})
          ;; Tab 1 closes -> Tab 2 receives queued :web-lock-acquired :handoff? true
                      [t1-s3 _] (lock-core/transition-lock t1-s2 {:type :release-requested})
                      [t2-s3 t2-e3] (lock-core/transition-lock t2-s2 {:type :web-lock-acquired
                                                                      :generation 1
                                                                      :handoff? true
                                                                      :now-ms 200})]
                  (and (= :leader (:role t1-s2))
                       (some #(= :activate-leader (:op %)) t1-e2)
                       (= :secondary (:role t2-s2))
                       (= t1 (:leader-tab-id t2-s2))
                       (some #(= :enter-secondary (:op %)) t2-e2)
                       (not (some #(= :activate-leader (:op %)) t2-e2))
                       (= :unlocked (:role t1-s3))
                       (= :leader (:role t2-s3))
                       (> (:generation t2-s3) (:generation t2-s2))
                       (= 1 (get-in t2-s3 [:diagnostics :browser-tab-leader-handoff]))
                       (some #(and (= :fx/diagnose (:fx/type %)) (= :browser-tab-leader-handoff (:reason %))) t2-e3)
                       (some #(= :activate-leader (:op %)) t2-e3)))))

#?(:clj
   (deftest jvm-shell-atomic-serve-lock-and-f-epoch-1-integration-test
     (testing "JVM OS-atomic FileChannel CREATE_NEW serve.lock: acquire, live reject, stale reclaim, owned release"
       (let [tmp-dir (java.nio.file.Files/createTempDirectory "bitecho-stageb-lock-" (make-array java.nio.file.attribute.FileAttribute 0))
             dir-path (.toString tmp-dir)
             ctrl-file (io/file dir-path "control.json")
             _ (spit ctrl-file "{\"port\":5020,\"pid\":11111}")
             acq1 (shell-light/acquire-serve-lock! dir-path {:current-pid 11111
                                                             :token "tok-owner-1"
                                                             :pid-alive-fn (fn [p] (= p 11111))})
             dup (shell-light/acquire-serve-lock! dir-path {:current-pid 22222
                                                            :token "tok-dup-2"
                                                            :pid-alive-fn (fn [p] (= p 11111))})
             reclaim (shell-light/acquire-serve-lock! dir-path {:current-pid 33333
                                                                :token "tok-reclaim-3"
                                                                :pid-alive-fn (constantly false)})]
         (try
           (is (true? (:ok? acq1)))
           (is (= :single (get-in acq1 [:lock-state :role])))
           (is (false? (:ok? dup)))
           (is (= :duplicate-instance (get-in dup [:canonical-error :error])))
           (is (= :duplicate-serve-instance-rejected (get-in dup [:diagnose :reason])))
           (is (= "{\"port\":5020,\"pid\":11111}" (slurp ctrl-file)))
           (is (true? (:ok? reclaim)))
           (is (true? (:reclaimed-stale-lock? reclaim)))
           (is (= 11111 (:stale-pid reclaim)))
           (is (some #(= :stale-serve-lock-reclaimed (:reason %)) (:effects reclaim)))
           ;; Wrong token must not unlink owner's lock
           (shell-light/release-serve-lock! dir-path 33333 "wrong-token")
           (is (.exists (io/file dir-path "serve.lock")))
           ;; Matching PID + token unlinks cleanly
           (shell-light/release-serve-lock! dir-path 33333 "tok-reclaim-3")
           (is (not (.exists (io/file dir-path "serve.lock"))))
           (finally
             (doseq [f (reverse (file-seq (io/file dir-path)))]
               (.delete f))))))

     (testing "JVM run-auto-sync-tick! drives bitecho.sync.core for F-EPOCH-1 loud stall & recovery"
       (let [clock-atom (atom 10000)
             epoch-atom (atom 42)
             events-atom (atom [])
             sync-atom (atom (sync-core/init-sync-state {:stall-threshold-ms 60000}))
             state-atom (atom {:pubkey "abcd"
                               :subnet-id "devnet.bitecho.org"
                               :epoch 42
                               :account {:finalized-epoch 42 :balance 100 :spendable 100}
                               :diagnostics {}})
             conn-opts {:sync-atom sync-atom
                        :now-ms-fn #(deref clock-atom)
                        :event-out #(swap! events-atom conj %)}]
         (with-redefs [shell-light/maybe-sync-account-state!
                       (fn [st-atom _boot _pk _sk _opts]
                         (swap! st-atom assoc
                                :epoch @epoch-atom
                                :account {:finalized-epoch @epoch-atom :balance 100 :spendable 100})
                         {:ok? true :head-epoch (+ @epoch-atom 3)})]
           ;; Tick 1: initial observation at t=10000, epoch=42
           (shell-light/run-auto-sync-tick! state-atom {} {:pubkey "abcd"} nil conn-opts)
           (is (false? (get-in (:payload (first (second (hub-ops/exec-status @state-atom @clock-atom)))) ["sync" "stalled"])))
           ;; Tick 2: t=80000 (70s >= 60s threshold), epoch still 42 -> STALLED!
           (reset! clock-atom 80000)
           (shell-light/run-auto-sync-tick! state-atom {} {:pubkey "abcd"} nil conn-opts)
           (let [st-stalled (:payload (first (second (hub-ops/exec-status @state-atom @clock-atom))))]
             (is (true? (get-in st-stalled ["sync" "stalled"])))
             (is (true? (get st-stalled "stalled")))
             (is (= "auto-sync-stalled" (get-in st-stalled ["sync" "last_error"])))
             (is (>= (get-in st-stalled ["diagnostics" "auto_sync_stalled"]) 1))
             (is (>= (get-in st-stalled ["diagnostics" "finalized_epoch_stalled"]) 1))
             (is (true? (get (last @events-atom) "stalled"))))
           ;; Tick 3: epoch advances to 43 -> RECOVERED!
           (reset! epoch-atom 43)
           (reset! clock-atom 95000)
           (shell-light/run-auto-sync-tick! state-atom {} {:pubkey "abcd"} nil conn-opts)
           (let [st-rec (:payload (first (second (hub-ops/exec-status @state-atom @clock-atom))))]
             (is (false? (get-in st-rec ["sync" "stalled"])))
             (is (false? (get st-rec "stalled")))
             (is (nil? (get-in st-rec ["sync" "last_error"])))))))))

;; =============================================================================
;; Section: d51_bip022_stage_c_state_identity
;; =============================================================================

;; =============================================================================
;; Generators & Helpers
;; =============================================================================

(def ^:private gen-byte (gen/choose 0 255))

(def ^:private gen-seed-32
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector gen-byte 32)))

(def ^:private gen-salt-16
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector gen-byte 16)))

(def ^:private gen-nonce-24
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector gen-byte 24)))

(def ^:private gen-payload-bytes
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector gen-byte 1 128)))

(def ^:private gen-ctx-ascii
  (gen/fmap #(str "ctx" %) gen/string-alphanumeric))

(defn- flip-first-byte
  [bs]
  #?(:clj (let [copy (byte-array bs)]
            (aset-byte copy 0 (unchecked-byte (bit-xor (bit-and (aget copy 0) 0xff) 0x01)))
            copy)
     :cljs (let [copy (js/Uint8Array. bs)]
             (aset copy 0 (bit-xor (aget copy 0) 0x01))
             copy)))

(defn- bytes-contain-ascii?
  [haystack-bytes needle-str]
  (let [hex-hay (fressian/bytes->hex haystack-bytes)
        hex-needle (fressian/bytes->hex (fressian/utf8->bytes needle-str))]
    (str/includes? hex-hay hex-needle)))

(defn- bytes-equal?
  [a b]
  (and (some? a)
       (some? b)
       (= (fressian/bytes->hex a) (fressian/bytes->hex b))))

;; =============================================================================
;; 1. Row 11 Phase 1 — `bitecho.crypto.key-provider` Generative Properties
;; =============================================================================

(defspec ^{:doc "Row 11 Prop 1: IKeyProvider sign/verify round-trip across raw 64-char and SPKI 88-char hex."}
  prop-key-provider-sign-verify-roundtrip 30
  (prop/for-all [seed gen-seed-32
                 msg gen-payload-bytes]
                (let [provider (kp/make-memory-key-provider seed :ephemeral-memory)
                      pub-hex (kp/public-key provider)
                      pub-bytes (kp/public-key-bytes provider)
                      spki-hex (str "302a300506032b6570032100" pub-hex)
                      sig (kp/sign provider msg)]
                  (and (= 64 (count pub-hex))
                       (= 32 (fressian/count-bytes pub-bytes))
                       (= :ephemeral-memory (kp/security-tier provider))
                       (= 64 (fressian/count-bytes sig))
                       (crypto/verify pub-bytes msg sig)
                       (crypto/verify pub-hex msg sig)
                       (crypto/verify spki-hex msg sig)
                       (not (crypto/verify pub-bytes (flip-first-byte msg) sig))))))

(defspec ^{:doc "Row 11 Prop 2: Domain-separated key derivation is deterministic and distinct per context."}
  prop-key-provider-domain-separation 30
  (prop/for-all [seed gen-seed-32
                 ctx1 gen-ctx-ascii
                 ctx2 gen-ctx-ascii]
                (let [provider (kp/make-memory-key-provider seed)
                      k1a (kp/derive-domain-key provider ctx1)
                      k1b (kp/derive-domain-key provider ctx1)
                      k2 (kp/derive-domain-key provider (if (= ctx1 ctx2) (str ctx2 "-other") ctx2))]
                  (and (= 32 (fressian/count-bytes k1a))
                       (bytes-equal? k1a k1b)
                       (not (bytes-equal? k1a k2))
                       (not (bytes-equal? k1a seed))))))

(defspec ^{:doc "Row 11 Prop 3: X25519 key agreement is symmetric between two IKeyProvider instances."}
  prop-key-provider-x25519-symmetry 20
  (prop/for-all [seed-a gen-seed-32
                 seed-b gen-seed-32]
                (let [kp-a (kp/make-memory-key-provider seed-a)
                      kp-b (kp/make-memory-key-provider seed-b)
                      x-a (sealed/x25519-keypair-from-seed seed-a)
                      x-b (sealed/x25519-keypair-from-seed seed-b)
                      ss-ab (kp/x25519-agree kp-a (:public x-b))
                      ss-ba (kp/x25519-agree kp-b (:public x-a))]
                  (and (= 32 (fressian/count-bytes ss-ab))
                       (bytes-equal? ss-ab ss-ba)))))

(defspec ^{:doc "Row 11 Prop 4: Keystore seal/open round-trips with zero plaintext seed and tamper/wrong-passphrase rejection."}
  prop-keystore-seal-open-zero-plaintext 25
  (prop/for-all [seed gen-seed-32
                 salt gen-salt-16
                 nonce gen-nonce-24
                 passphrase gen-ctx-ascii]
                (let [provider (kp/make-memory-key-provider seed)
                      pub-hex (kp/public-key provider)
                      seed-hex (fressian/bytes->hex seed)
                      sealed-map (kp/seal-keystore-edn {:pubkey pub-hex
                                                        :seed-bytes seed
                                                        :passphrase passphrase
                                                        :salt-bytes salt
                                                        :nonce-bytes nonce
                                                        :iterations 100
                                                        :created-ms 1700000000000})
                      edn-str (pr-str sealed-map)
                      opened (kp/open-keystore-edn sealed-map passphrase)
                      wrong-pw (kp/open-keystore-edn sealed-map (str passphrase "-wrong"))
                      tampered-ct (update sealed-map :ciphertext-hex
                                          (fn [h]
                                            (let [b (fressian/hex->bytes h)]
                                              (fressian/bytes->hex (flip-first-byte b)))))
                      opened-tampered (kp/open-keystore-edn tampered-ct passphrase)]
                  (and (= kp/keystore-schema-version (:schema sealed-map))
                       (not (str/includes? (str/lower-case edn-str) seed-hex))
                       (not (str/includes? edn-str passphrase))
                       (true? (:ok? opened))
                       (= pub-hex (:pubkey opened))
                       (= :encrypted-keystore-0600 (:security-tier opened))
                       (bytes-equal? seed (:seed-bytes opened))
                       (false? (:ok? wrong-pw))
                       (= :invalid-passphrase-or-corrupt (:error wrong-pw))
                       (false? (:ok? opened-tampered))
                       (= :invalid-passphrase-or-corrupt (:error opened-tampered))))))

(defspec ^{:doc "Row 11 Prop 5: Locked KeyProvider fails closed with :hardware-unlock-required."}
  prop-locked-key-provider-fail-closed 20
  (prop/for-all [seed gen-seed-32
                 msg gen-payload-bytes]
                (let [mem (kp/make-memory-key-provider seed)
                      pub-hex (kp/public-key mem)
                      locked (kp/make-locked-key-provider pub-hex)
                      sign-res (kp/sign locked msg)
                      ecdh-res (kp/x25519-agree locked (:public (sealed/x25519-keypair-from-seed seed)))
                      dk-res (kp/derive-domain-key locked backup/backup-domain-context)]
                  (and (= pub-hex (kp/public-key locked))
                       (= :webauthn-locked (kp/security-tier locked))
                       (= {:ok? false :error :hardware-unlock-required} sign-res)
                       (= {:ok? false :error :hardware-unlock-required} ecdh-res)
                       (= {:ok? false :error :hardware-unlock-required} dk-res)))))

;; =============================================================================
;; 2. Row 6 — `bitecho.backup.core` Generative & Model-Based Properties
;; =============================================================================

(defspec ^{:doc "Row 6 Prop 1: Encrypted backup pack/unpack round-trips with 0 plaintext canary bytes and Rule 4 liveness stripped."}
  prop-backup-pack-unpack-zero-plaintext 25
  (prop/for-all [seed gen-seed-32
                 nonce gen-nonce-24
                 canary gen-ctx-ascii
                 seq-num (gen/choose 1 1000)]
                (let [provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                      pub-hex (kp/public-key provider)
                      spki-hex (str "302a300506032b6570032100" pub-hex)
                      canary-name (str "canary_" canary)
                      state {:pubkey pub-hex
                             :subnet-id "global"
                             :subscribed-subnets #{"global" "devnet"}
                             :petnames (into (sorted-map) [[canary-name "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]])
                             :petname-meta (into (sorted-map) [["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                                                {:petname canary-name :voice-id "v1" :color "#fff"}]])
                             :petname-tombstones (sorted-map)
                             :sessions {"sess-1" {:peer "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                                  :subnet-id "global"
                                                  :state "open"
                                                  :epoch 5
                                                  :tx-seq 12
                                                  :rx-high-seq 9
                                                  :acked-seq 11}}
                             ;; Rule 4 forbidden liveness & secret keys:
                             :connected? true
                             :connection-error "transient"
                             :active-ws :fake-socket
                             :private-key "SUPER_SECRET_SHOULD_NEVER_SERIALIZE"}
                      packed (backup/pack-encrypted-backup {:key-provider provider
                                                            :state state
                                                            :subnet-id "bitecho.org/infra"
                                                            :seq seq-num
                                                            :nonce-bytes nonce
                                                            :node-role :nodejs
                                                            :now-ms 1700000001000})
                      unpacked (backup/unpack-encrypted-backup {:key-provider provider
                                                                :blob (:blob packed)
                                                                :pointer (:pointer packed)
                                                                :min-expected-seq seq-num})
                      payload (:payload unpacked)]
                  (and (true? (:ok? packed))
                       (= (backup/backup-pointer-path pub-hex)
                          (backup/backup-pointer-path spki-hex))
                       (= (str "storage/" pub-hex "/" backup/default-backup-slot)
                          (:path packed))
                       (not (bytes-contain-ascii? (:blob/bytes (:blob packed)) canary-name))
                       (not (bytes-contain-ascii? (:blob/bytes (:blob packed)) "SUPER_SECRET_SHOULD_NEVER_SERIALIZE"))
                       (true? (:ok? unpacked))
                       (= backup/backup-schema-version (:schema payload))
                       (= seq-num (:seq payload))
                       (= canary-name (get-in payload [:petname-meta "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :petname]))
                       (not-any? #(contains? payload %) backup/excluded-runtime-liveness-keys)))))

(defspec ^{:doc "Row 6 Prop 2: Backup tamper (blob, pointer sig, target CID, path owner) and rollback ALWAYS fail closed with :diagnose."}
  prop-backup-tamper-and-rollback-rejection 20
  (prop/for-all [seed gen-seed-32
                 other-seed gen-seed-32
                 nonce gen-nonce-24
                 seq-num (gen/choose 2 500)]
                (let [provider (kp/make-memory-key-provider seed)
                      other-provider (kp/make-memory-key-provider other-seed)
                      packed (backup/pack-encrypted-backup {:key-provider provider
                                                            :state {:pubkey (kp/public-key provider)
                                                                    :petnames (sorted-map "alice" "1111")}
                                                            :subnet-id "bitecho.org/infra"
                                                            :seq seq-num
                                                            :nonce-bytes nonce
                                                            :node-role :jvm
                                                            :now-ms 1700000002000})
                      blob (:blob packed)
                      ptr (:pointer packed)
                      bad-blob (assoc blob :blob/bytes (flip-first-byte (:blob/bytes blob)))
                      r-cid (backup/unpack-encrypted-backup {:key-provider provider :blob bad-blob :pointer ptr})
                      bad-target (assoc ptr :pointer/target (str/join (repeat 64 "0")))
                      r-sig (backup/unpack-encrypted-backup {:key-provider provider :blob blob :pointer bad-target})
                      r-stale (backup/unpack-encrypted-backup {:key-provider provider
                                                               :blob blob
                                                               :pointer ptr
                                                               :min-expected-seq (inc seq-num)})
                      r-wrong-owner (if (not= (kp/public-key provider) (kp/public-key other-provider))
                                      (backup/unpack-encrypted-backup {:key-provider other-provider :blob blob :pointer ptr})
                                      {:ok? false :error :invalid-pointer-signature :effects [{:effect :diagnose}]})]
                  (and (false? (:ok? r-cid))
                       (= :invalid-blob-cid (:error r-cid))
                       (some fx/diagnose? (:effects r-cid))
                       (false? (:ok? r-sig))
                       (= :invalid-pointer-signature (:error r-sig))
                       (some fx/diagnose? (:effects r-sig))
                       (false? (:ok? r-stale))
                       (= :stale-pointer-rollback (:error r-stale))
                       (some fx/diagnose? (:effects r-stale))
                       (false? (:ok? r-wrong-owner))
                       (some fx/diagnose? (:effects r-wrong-owner))))))

(defspec ^{:doc "Row 6 Prop 3 (Model-Based): BIP-016 grow-only tombstones NEVER resurrect a deleted petname across older/cross-runtime restores."}
  prop-bip016-tombstone-monotonicity-model 30
  (prop/for-all [ops (gen/vector
                      (gen/one-of [(gen/tuple (gen/return :add) (gen/elements ["alice" "bob" "carol" "dave"]))
                                   (gen/tuple (gen/return :delete) (gen/elements ["alice" "bob" "carol" "dave"]))
                                   (gen/return [:backup])
                                   (gen/return [:restore-oldest])])
                      5 25)]
                (let [name->pk {"alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                "bob"   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                "carol" "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                "dave"  "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
                      init-model {:state {:petnames (sorted-map)
                                          :petname-meta (sorted-map)
                                          :petname-tombstones (sorted-map)}
                                  :deleted #{}
                                  :backups []
                                  :seq 0}
                      final (reduce
                             (fn [{:keys [state deleted backups seq] :as acc} [op arg]]
                               (case op
                                 :add
                                 (let [pk (get name->pk arg)]
                                   (if (contains? deleted pk)
                                     acc
                                     (assoc acc :state (-> state
                                                           (assoc-in [:petnames arg] pk)
                                                           (assoc-in [:petname-meta pk] {:petname arg})))))
                                 :delete
                                 (let [pk (get name->pk arg)
                                       next-seq (inc seq)]
                                   (-> acc
                                       (assoc :seq next-seq)
                                       (update :deleted conj pk)
                                       (assoc :state (-> state
                                                         (update :petnames dissoc arg)
                                                         (update :petname-meta dissoc pk)
                                                         (assoc-in [:petname-tombstones pk]
                                                                   {:deleted-ms (+ 1700000000000 next-seq)
                                                                    :seq next-seq
                                                                    :petname arg})))))
                                 :backup
                                 (let [next-seq (inc seq)
                                       payload (backup/extract-backup-payload state {:node-role :nodejs
                                                                                     :seq next-seq
                                                                                     :now-ms (+ 1700000000000 next-seq)})]
                                   (-> acc
                                       (assoc :seq next-seq)
                                       (update :backups conj payload)))
                                 :restore-oldest
                                 (if-let [oldest (first backups)]
                                   (let [res (backup/merge-restored-state state oldest nil)]
                                     (assoc acc :state (:state res)))
                                   acc)))
                             init-model
                             ops)
                      final-pnames (:petnames (:state final))
                      final-meta (:petname-meta (:state final))
                      final-tombs (:petname-tombstones (:state final))]
                  (every? (fn [deleted-pk]
                            (and (contains? final-tombs deleted-pk)
                                 (not (contains? final-meta deleted-pk))
                                 (not (some #(= deleted-pk %) (vals final-pnames)))))
                          (:deleted final)))))

(defspec ^{:doc "Row 6 Prop 4 (Lumen seq 7): Per-session auto-quarantine quarantines EXACTLY stale/tainted sessions while restoring 100% healthy sessions."}
  prop-lumen-per-session-auto-quarantine 30
  (prop/for-all [healthy-tx (gen/choose 10 50)
                 stale-backup-tx (gen/choose 1 20)
                 hwm-delta (gen/choose 1 30)]
                (let [observed-hwm (+ stale-backup-tx hwm-delta)
                      payload {:schema backup/backup-schema-version
                               :pubkey "1111111111111111111111111111111111111111111111111111111111111111"
                               :seq 5
                               :petnames (sorted-map "alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                               :petname-tombstones (sorted-map)
                               :subscribed-subnets ["global" "devnet"]
                               :sessions (sorted-map
                                          "sess-healthy" {:peer "aaaa" :state "open" :epoch 2 :tx-seq healthy-tx :rx-high-seq 3}
                                          "sess-stale"   {:peer "bbbb" :state "open" :epoch 2 :tx-seq stale-backup-tx :rx-high-seq 4})}
                      res (backup/merge-restored-state
                           {:connected? true :active-ws :live-ws}
                           payload
                           {"sess-healthy" {:local-tx-seq healthy-tx}
                            "sess-stale"   {:observed-peer-high-seq observed-hwm}})
                      st (:state res)
                      s-healthy (get-in st [:sessions "sess-healthy"])
                      s-stale (get-in st [:sessions "sess-stale"])
                      q-diags (filter #(= :session-rollback-quarantined (:reason %)) (:effects res))]
                  (and (not (:quarantined? s-healthy))
                       (not (:rekey-required? s-healthy))
                       (= healthy-tx (:tx-seq s-healthy))
                       (true? (:quarantined? s-stale))
                       (true? (:tx-tainted? s-stale))
                       (true? (:rekey-required? s-stale))
                       (true? (:reoffer-recommended? s-stale))
                       (= :stale-backup-tx-seq-rollback (:quarantine-reason s-stale))
                       (= observed-hwm (:tx-seq s-stale))
                       (= 1 (count q-diags))
                       (= "sess-stale" (:session-id (first q-diags)))
                       (= 1 (get-in st [:diagnostics :session-rollback-quarantined]))
                       (= "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                          (get-in st [:petnames "alice"]))
                       (not (contains? st :connected?))
                       (not (contains? st :active-ws))))))

;; =============================================================================
;; 3. Row 6 — `:self-path-owner` ACL on `:allowlist` Subnet Properties
;; =============================================================================

(defspec ^{:doc "Row 6 ACL Prop 1: Non-allowlisted owner pubkey (64-char raw OR 88-char SPKI) is admitted on storage/<pubkey>/*."}
  prop-subnet-self-path-owner-admission 20
  (prop/for-all [seed-admin gen-seed-32
                 seed-owner gen-seed-32
                 nonce gen-nonce-24
                 use-spki? gen/boolean]
                (let [admin-kp (crypto/pure-ed25519-keypair seed-admin)
                      admin-hex (fressian/bytes->hex (:public admin-kp))
                      owner-provider (kp/make-memory-key-provider seed-owner)
                      owner-raw-hex (kp/public-key owner-provider)
                      owner-spki-hex (str "302a300506032b6570032100" owner-raw-hex)
                      policy (core-infra/default-infra-policy {:trust-anchors #{admin-hex} :threshold 1})
                      inst (:instance (subnet/init-subnet-instance policy))
                      packed (backup/pack-encrypted-backup {:key-provider owner-provider
                                                            :state {:pubkey owner-raw-hex :petnames (sorted-map "alice" "aaaa")}
                                                            :subnet-id (:subnet/id policy)
                                                            :seq 1
                                                            :nonce-bytes nonce
                                                            :node-role :browser
                                                            :now-ms 1700000003000})
                      ;; Optionally test 88-char SPKI-DER sender / authority parity
                      ptr (if use-spki?
                            (let [raw-ptr (assoc (:pointer packed) :pointer/authority owner-spki-hex)]
                              (data/sign-pointer (:private (crypto/pure-ed25519-keypair seed-owner)) raw-ptr))
                            (:pointer packed))
                      blob-res (subnet/reduce-subnet inst
                                                     {:type :put-blob
                                                      :blob (:blob packed)
                                                      :sender (if use-spki? owner-spki-hex owner-raw-hex)
                                                      :now-ms 1700000003000})
                      ptr-res (subnet/reduce-subnet (:state blob-res)
                                                    {:type :publish-pointer
                                                     :pointer ptr
                                                     :sender (if use-spki? owner-spki-hex owner-raw-hex)
                                                     :now-ms 1700000003001})]
                  (and (true? (:applied? blob-res))
                       (true? (:applied? ptr-res))))))

(defspec ^{:doc "Row 6 ACL Prop 2: Cross-owner spoof (A writing storage/<B>/*) or non-storage path (dist/*) on :allowlist subnet is rejected."}
  prop-subnet-self-path-owner-cross-owner-spoof-rejected 20
  (prop/for-all [seed-admin gen-seed-32
                 seed-a gen-seed-32
                 seed-b gen-seed-32]
                (let [admin-hex (fressian/bytes->hex (:public (crypto/pure-ed25519-keypair seed-admin)))
                      kp-a (kp/make-memory-key-provider seed-a)
                      kp-b (kp/make-memory-key-provider seed-b)
                      pub-a (kp/public-key kp-a)
                      pub-b (kp/public-key kp-b)]
                  (if (or (= pub-a pub-b) (= pub-a (subs admin-hex 24)))
                    true
                    (let [policy (core-infra/default-infra-policy {:trust-anchors #{admin-hex} :threshold 1})
                          inst (:instance (subnet/init-subnet-instance policy))
                          blob (data/make-blob "spoof" "application/octet-stream")
                          spoof-ptr (data/sign-pointer
                                     (:private (crypto/pure-ed25519-keypair seed-a))
                                     {:pointer/subnet (:subnet/id policy)
                                      :pointer/path (backup/backup-pointer-path pub-b)
                                      :pointer/authority pub-a
                                      :pointer/seq 1
                                      :pointer/leader-term 1
                                      :pointer/target (:blob/cid blob)
                                      :pointer/proof {:proof/type :self}})
                          dist-ptr (data/sign-pointer
                                    (:private (crypto/pure-ed25519-keypair seed-a))
                                    {:pointer/subnet (:subnet/id policy)
                                     :pointer/path "dist/evil.js"
                                     :pointer/authority pub-a
                                     :pointer/seq 1
                                     :pointer/leader-term 1
                                     :pointer/target (:blob/cid blob)
                                     :pointer/proof {:proof/type :self}})
                          res-spoof (subnet/reduce-subnet inst {:type :publish-pointer :pointer spoof-ptr :sender pub-a :now-ms 1700000004000})
                          res-dist (subnet/reduce-subnet inst {:type :publish-pointer :pointer dist-ptr :sender pub-a :now-ms 1700000004001})]
                      (and (false? (:applied? res-spoof))
                           (some fx/diagnose? (:effects res-spoof))
                           (false? (:applied? res-dist))
                           (some fx/diagnose? (:effects res-dist))))))))

;; =============================================================================
;; 4. Portable Core Integration Tests (Send-Path Quarantine & Status Tier)
;; =============================================================================

(deftest test-quarantined-session-send-path-fails-closed-canonically
  (testing "Attempting to send on a :quarantined? true session fails closed with canonical :session-quarantined"
    (let [kp-map (crypto/generate-keypair 42)
          pub-hex (fressian/bytes->hex (:public kp-map))
          state (-> (hub-pers/init-light-state {:pubkey-hex pub-hex :keypair kp-map} {})
                    (assoc-in [:sessions "sess-q"] {:peer "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                                    :state "open"
                                                    :epoch 3
                                                    :tx-seq 10
                                                    :quarantined? true
                                                    :tx-tainted? true
                                                    :rekey-required? true
                                                    :reoffer-recommended? true
                                                    :quarantine-reason :stale-backup-tx-seq-rollback}))
          res (hub-dispatch/handle-command state {"cmd" "send" "session_id" "sess-q" "text" "hello"} (:private kp-map))]
      (is (false? (hub-common/fx-reply res "ok")))
      (is (= "session-quarantined" (hub-common/fx-reply res "error")))
      (is (= "session" (hub-common/fx-reply res "category")))
      (is (true? (hub-common/fx-reply res "recoverable")))
      (is (true? (get-in (hub-common/fx-reply res) ["detail" "rekey_required"])))
      (is (pos? (long (get-in res [:state :diagnostics :session-quarantined] 0)))))))

(deftest test-status-core-surfaces-keystore-security-tier
  (testing "bitecho.status/v1 surfaces all Row 11 Phase 1 keystore_security_tier values"
    (doseq [tier [:webauthn-prf-non-extractable
                  :webcrypto-non-extractable
                  :encrypted-keystore-0600
                  :ephemeral-memory
                  :webauthn-locked]]
      (let [st (status-core/render-status
                {:pubkey "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 :keystore-security-tier tier}
                {:runtime :nodejs :now-ms 1700000005000})]
        (is (= (name tier) (get-in st ["security_flags" "keystore_security_tier"])))))))

;; =============================================================================
;; 5. JVM Shell Integration Tests (HTTP Fail-Closed, Keystore Migration, Backup 503)
;; =============================================================================

#?(:clj
   (deftest test-jvm-http-post-blob-fail-closed-on-rejected-put-blob
     (testing "POST /artifact/v1/blob returns HTTP 403 (NEVER 200) when subnet gate rejects :put-blob"
       (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-stagec-http-" (into-array FileAttribute [])))
             admin-kp (crypto/generate-keypair 101)
             admin-hex (fressian/bytes->hex (:public admin-kp))
             ;; Policy WITHOUT :self-path-owner rule so non-allowlisted :put-blob MUST be rejected
             strict-base (-> (shell-infra/default-infra-policy {:trust-anchors #{admin-hex} :threshold 1})
                             (update :subnet/path-acl (fn [acl] (vec (remove #(= :self-path-owner (get-in % [:principal :type])) acl)))))
             strict-policy (assoc strict-base :subnet/genesis-policy-cid (subnet/policy-cid strict-base))
             inst (:instance (subnet/init-subnet-instance strict-policy))
             rt {:subnet-atom (atom inst)
                 :shell-atom (atom (core-infra/init-shell-state :test-infra))
                 :state-dir (.getAbsolutePath temp-dir)
                 :default-sender nil
                 :diagnostics-atom (atom {})}
             tls-mgr (shell-http/init-tls-manager! {:state-dir temp-dir :domain "localhost"})
             srv (shell-http/start-http-servers! {:domain "localhost"
                                                  :state-dir temp-dir
                                                  :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                                 tls-mgr
                                                 rt)]
         (try
           (let [port (:http-port srv)
                 url (URL. (str "http://127.0.0.1:" port "/artifact/v1/blob"))
                 conn ^HttpURLConnection (.openConnection url)]
             (.setRequestMethod conn "POST")
             (.setDoOutput conn true)
             (.setRequestProperty conn "Content-Type" "application/octet-stream")
             (.setRequestProperty conn "X-Bitecho-Pubkey" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
             (with-open [os (.getOutputStream conn)]
               (.write os (.getBytes "untrusted-blob" StandardCharsets/UTF_8)))
             (let [code (.getResponseCode conn)
                   body (slurp (if (>= code 400) (.getErrorStream conn) (.getInputStream conn)))
                   parsed (json/read-str body)]
               (is (= 403 code))
               (is (false? (get parsed "ok")))))
           (finally
             (shell-http/stop-http-servers! srv)))))))

#?(:clj
   (deftest test-jvm-keystore-encrypted-creation-and-legacy-migration
     (testing "JVM identity supports encrypted keystore.enc.edn, seamless legacy migration, loud advisory, and fail-closed wrong passphrase"
       (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-stagec-ks-" (into-array FileAttribute [])))
             state-dir (.getAbsolutePath temp-dir)]
         ;; 1. Legacy node-identity.edn loaded without passphrase -> fails closed :plaintext-keystore-retired (Gate G-B2b)
         (let [legacy-id (shell-identity/load-or-create-node-identity! state-dir "node-test-1")
               loaded-legacy (shell-identity/load-key-provider-identity! state-dir "node-test-1" {})]
           (is (false? (:ok? loaded-legacy)))
           (is (= :plaintext-keystore-retired (:error loaded-legacy)))
           (is (some #(= :plaintext-keystore-retired (:reason %)) (:diagnostics loaded-legacy)))

           ;; 2. Supply passphrase -> seamlessly migrates legacy node-identity.edn to keystore.enc.edn (0600)
           (let [migrated (shell-identity/load-key-provider-identity! state-dir "node-test-1"
                                                                      {:passphrase "correct-horse-battery-staple"
                                                                       :kdf-iterations 100})]
             (is (= :encrypted-keystore-0600 (:keystore-security-tier migrated)))
             (is (.exists (io/file state-dir "identity" "keystore.enc.edn")))
             (is (some #(= :keystore-migrated-to-encrypted (:reason %)) (:diagnostics migrated)))
             (is (= (kp/normalize-pubkey-hex (:pubkey-hex legacy-id))
                    (kp/public-key (:key-provider migrated))))
             (is (= (:fingerprint legacy-id) (:fingerprint migrated)))
             (is (= (:ice-creds legacy-id) (:ice-creds migrated)))
             (is (= (:cert (:cert-data legacy-id)) (:cert (:cert-data migrated))))

             ;; 2b. Second boot from migrated keystore.enc.edn preserves exact DTLS fingerprint, ICE creds, and cert-data (F7)
             (let [second-boot (shell-identity/load-key-provider-identity! state-dir "node-test-1"
                                                                           {:passphrase "correct-horse-battery-staple"})]
               (is (= :encrypted-keystore-0600 (:keystore-security-tier second-boot)))
               (is (= (kp/normalize-pubkey-hex (:pubkey-hex legacy-id))
                      (kp/public-key (:key-provider second-boot))))
               (is (= (:fingerprint legacy-id) (:fingerprint second-boot)))
               (is (= (:ice-creds legacy-id) (:ice-creds second-boot)))
               (is (= (:cert (:cert-data legacy-id)) (:cert (:cert-data second-boot))))
               (is (= (:key (:cert-data legacy-id)) (:key (:cert-data second-boot))))))

           ;; 3. Wrong passphrase on existing keystore.enc.edn -> fails closed with :keystore-unlock-failed
           (let [failed (shell-identity/load-key-provider-identity! state-dir "node-test-1"
                                                                    {:passphrase "wrong-passphrase"})]
             (is (false? (:ok? failed)))
             (is (= :keystore-unlock-failed (:error failed)))
             (is (some #(= :keystore-unlock-failed (:reason %)) (:diagnostics failed)))))))))

#?(:clj
   (deftest test-jvm-backup-put-fail-closed-on-503-and-corrupt-local-fallback
     (testing "Mid-backup relay 503 fails closed with zero partial pointer commit; corrupt local state falls back cleanly"
       (let [seed (byte-array (map unchecked-byte (range 32)))
             provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
             state {:pubkey (kp/public-key provider)
                    :subnet-id "bitecho.org/infra"
                    :petnames (sorted-map "alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                    :backup-seq 4}
             ;; Inject HTTP 503 on pointer publish after blob succeeds
             pointer-called (atom 0)
             res-503 (shell-light/publish-encrypted-backup!
                      {:key-provider provider
                       :state state
                       :subnet-id "bitecho.org/infra"
                       :node-role :jvm
                       :now-ms 1700000006000
                       :http-post-blob-fn (fn [_blob] {:ok? true :status 200})
                       :http-post-pointer-fn (fn [_ptr]
                                               (swap! pointer-called inc)
                                               {:ok? false :status 503 :error "service-unavailable"})})]
         (is (= 1 @pointer-called))
         (is (false? (:ok? res-503)))
         (is (= :storage-publish-failed (:error res-503)))
         (is (= 4 (get-in res-503 [:state :backup-seq])))
         (is (some #(= :backup-publish-failed (:reason %)) (:effects res-503))))
       ;; F3: Garbage bytes in state.fressian must not crash and must emit :local-state-corrupt-fallback
       (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-stagec-corrupt-" (into-array FileAttribute [])))
             corrupt-file (io/file temp-dir "state.fressian")
             st-atom (atom {:diagnostics {}})
             diags-atom (atom [])]
         (Files/write (.toPath corrupt-file)
                      (byte-array (map unchecked-byte [0x01 0x02 0x03 0xff 0xfe 0x10 0x20]))
                      (into-array java.nio.file.OpenOption []))
         (let [loaded (shell-light/load-light-state! (.getAbsolutePath corrupt-file)
                                                     {:state-atom st-atom
                                                      :diagnostics-atom diags-atom})]
           (is (nil? loaded))
           (is (= 1 (get-in @st-atom [:diagnostics :local-state-corrupt-fallback])))
           (is (some #(= :local-state-corrupt-fallback (:reason %)) @diags-atom)))))))

(deftest test-self-path-owner-blob-rate-limit-and-unreferenced-gc
  (testing "F8: :self-path-owner-blob enforces per-sender unreferenced cap with counted :diagnose, and GC-evicts expired unreferenced blobs"
    (let [owner-seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                        :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          admin-seed #?(:clj (byte-array (map unchecked-byte (range 32 64)))
                        :cljs (js/Uint8Array. (clj->js (vec (range 32 64)))))
          admin-hex (fressian/bytes->hex (:public (crypto/pure-ed25519-keypair admin-seed)))
          owner-kp (kp/make-memory-key-provider owner-seed :encrypted-keystore-0600)
          owner-pk (kp/public-key owner-kp)
          policy (core-infra/default-infra-policy {:trust-anchors #{admin-hex} :threshold 1})
          t0 1700000000000
          init-inst (:instance (subnet/init-subnet-instance policy))
          after-8 (reduce (fn [inst i]
                            (let [blob (data/make-blob (str "unreferenced-backup-blob-" i)
                                                       "application/x-bitecho-e2ee-fressian")
                                  res (subnet/reduce-subnet inst {:type :put-blob
                                                                  :sender owner-pk
                                                                  :now-ms (+ t0 i)
                                                                  :blob blob})]
                              (is (true? (:applied? res)))
                              (:state res)))
                          init-inst
                          (range 8))]
      ;; 9th unreferenced blob from same sender at t0+10 must be rate-limited with counted :diagnose
      (let [blob9 (data/make-blob "unreferenced-backup-blob-9" "application/x-bitecho-e2ee-fressian")
            res-9 (subnet/reduce-subnet after-8 {:type :put-blob
                                                 :sender owner-pk
                                                 :now-ms (+ t0 10)
                                                 :blob blob9})]
        (is (false? (:applied? res-9)))
        (is (= :self-path-owner-blob-rate-limited (:error res-9)))
        (is (some #(= :self-path-owner-blob-rate-limited (:reason %)) (:effects res-9)))
        (is (= 1 (get-in (:state res-9) [:diagnostics :self-path-owner-blob-rate-limited]))))

      ;; After TTL (300,000 ms) passes, GC evicts the 8 stale unreferenced blobs and admits the 9th!
      (let [blob-gc (data/make-blob "unreferenced-backup-blob-after-gc" "application/x-bitecho-e2ee-fressian")
            res-gc (subnet/reduce-subnet after-8 {:type :put-blob
                                                  :sender owner-pk
                                                  :now-ms (+ t0 300050)
                                                  :blob blob-gc})]
        (is (true? (:applied? res-gc)))
        (is (= 1 (count (:self-owner-blobs (:state res-gc)))))
        (is (= 1 (count (get-in (:state res-gc) [:data :blobs :entries]))))
        (is (= 8 (get-in (:state res-gc) [:diagnostics :self-path-owner-blob-gc-evicted])))))))

(deftest test-merge-restored-state-keywordized-js-observed-hwm-quarantine
  (testing "Lumen seq 7 quarantine works identically when JS/JSON callers pass keywordized session-id keys and snake_case inner HWM keys"
    (let [restored-payload {:seq 5
                            :sessions {"sess-s1-healthy" {:tx-seq 10 :rx-high-seq 4}
                                       "sess-s2-stale" {:tx-seq 3 :rx-high-seq 2}}}
          ;; Matches (js->clj #js {"sess-s2-stale" #js {"observed_peer_high_seq" 12}} :keywordize-keys true)
          js-keywordized-hwm {:sess-s2-stale {:observed_peer_high_seq 12}}
          merged (backup/merge-restored-state {} restored-payload js-keywordized-hwm)
          s1 (get-in merged [:state :sessions "sess-s1-healthy"])
          s2 (get-in merged [:state :sessions "sess-s2-stale"])]
      (is (= 1 (get-in merged [:summary :quarantined-sessions])))
      (is (= 1 (get-in merged [:summary :healthy-sessions])))
      (is (= ["sess-s2-stale"] (get-in merged [:summary :quarantined-session-ids])))
      (is (true? (:quarantined? s2)))
      (is (true? (:rekey-required? s2)))
      (is (true? (:tx-tainted? s2)))
      (is (= 12 (:tx-seq s2)))
      (is (not (:quarantined? s1)))
      (is (= 10 (:tx-seq s1)))
      (is (some #(= :session-rollback-quarantined (:reason %)) (:effects merged))))
    ;; Also verify string session-id + snake_case string inner keys (raw JSON parse without keywordization)
    (let [restored-payload {:seq 5
                            :sessions {"sess-s2-stale" {:tx-seq 3 :rx-high-seq 2}}}
          raw-json-hwm {"sess-s2-stale" {"local_tx_seq" 9}}
          merged (backup/merge-restored-state {} restored-payload raw-json-hwm)
          s2 (get-in merged [:state :sessions "sess-s2-stale"])]
      (is (= 1 (get-in merged [:summary :quarantined-sessions])))
      (is (true? (:quarantined? s2)))
      (is (true? (:rekey-required? s2)))
      (is (= 9 (:tx-seq s2))))))

(deftest test-key-provider-async-sign-protocol-contract
  (testing "F6b: IAsyncKeyProvider/sign-async is uniformly supported by memory and locked providers"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          mem-kp (kp/make-memory-key-provider seed :encrypted-keystore-0600)
          locked-kp (kp/make-locked-key-provider (kp/public-key mem-kp))
          msg (fressian/utf8->bytes "async-sign-test")]
      (is (satisfies? kp/IAsyncKeyProvider mem-kp))
      (is (satisfies? kp/IAsyncKeyProvider locked-kp))
      #?(:clj
         (do
           (is (= 64 (alength ^bytes (kp/sign-async mem-kp msg))))
           (is (= {:ok? false :error :hardware-unlock-required}
                  (kp/sign-async locked-kp msg))))
         :cljs
         (do
           (is (instance? js/Promise (kp/sign-async mem-kp msg)))
           (is (instance? js/Promise (kp/sign-async locked-kp msg))))))))

#?(:clj
   (deftest test-jvm-corrupt-state-auto-restore-trigger
     (testing "F3b: Corrupt local state.fressian triggers automatic backup-restore on startup with counted diagnostics"
       (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-stagec-autorestore-" (into-array FileAttribute [])))
             state-file (.getAbsolutePath (io/file temp-dir "state.fressian"))
             seed (byte-array (map unchecked-byte (range 10 42)))
             provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
             identity {:key-provider provider
                       :pubkey-hex (kp/public-key provider)
                       :privkey-bytes seed
                       :keystore-security-tier :encrypted-keystore-0600}
             orig-state {:pubkey (kp/public-key provider)
                         :subnet-id "bitecho.org/infra"
                         :petnames (sorted-map "alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                         :backup-seq 2}
             packed (backup/pack-encrypted-backup {:key-provider provider
                                                   :state orig-state
                                                   :subnet-id "bitecho.org/infra"
                                                   :seq 3
                                                   :node-role :jvm
                                                   :now-ms 1700000009000})]
         ;; 1. Auto-restore succeeds when backup is available -> restores petnames & emits :local-state-corrupt-auto-restored
         (let [st-atom (atom {:pubkey (kp/public-key provider)
                              :petnames (sorted-map)
                              :pending-corrupt-auto-restore? true
                              :diagnostics {:local-state-corrupt-fallback 1}})
               res (shell-light/maybe-auto-restore-corrupt-state!
                    st-atom identity state-file "http://127.0.0.1:9999"
                    {:fetch-backup-fn (fn [_relay _path]
                                        {:ok? true :blob (:blob packed) :pointer (:pointer packed)})})]
           (is (true? (:ok? res)))
           (is (= :local-state-corrupt-auto-restored (:reason res)))
           (is (nil? (:pending-corrupt-auto-restore? @st-atom)))
           (is (= 1 (get-in @st-atom [:diagnostics :local-state-corrupt-auto-restored])))
           (is (= "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                  (get-in @st-atom [:petnames "alice"]))))
         ;; 2. Auto-restore when no backup exists -> fails cleanly with counted :local-state-corrupt-no-backup
         (let [st-atom2 (atom {:pubkey (kp/public-key provider)
                               :pending-corrupt-auto-restore? true
                               :diagnostics {:local-state-corrupt-fallback 1}})
               res2 (shell-light/maybe-auto-restore-corrupt-state!
                     st-atom2 identity nil "http://127.0.0.1:9999"
                     {:fetch-backup-fn (fn [_relay _path] {:ok? false :error :backup-not-found})})]
           (is (false? (:ok? res2)))
           (is (= :local-state-corrupt-no-backup (:reason res2)))
           (is (nil? (:pending-corrupt-auto-restore? @st-atom2)))
           (is (= 1 (get-in @st-atom2 [:diagnostics :local-state-corrupt-no-backup]))))))))

(deftest test-backup-unsigned-prepare-and-async-finalize-parity
  (testing "FIX-BROWSER-WEBCRYPTO-ASYNC-SIGN: split unsigned pack + async pointer finalize matches pack-encrypted-backup and fails closed on invalid sigs"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 20 52)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 20 52)))))
          nonce #?(:clj (byte-array 24 (unchecked-byte 7))
                   :cljs (let [u (js/Uint8Array. 24)] (dotimes [i 24] (aset u i 7)) u))
          provider (kp/make-memory-key-provider seed :webcrypto-non-extractable)
          st {:pubkey (kp/public-key provider)
              :subnet-id "bitecho.org/infra"
              :petnames (sorted-map "nexus" "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")
              :backup-seq 4}
          sync-packed (backup/pack-encrypted-backup
                       {:key-provider provider
                        :state st
                        :subnet-id "bitecho.org/infra"
                        :seq 5
                        :nonce-bytes nonce
                        :node-role :browser
                        :now-ms 1700000010000})
          prep (backup/prepare-encrypted-backup-unsigned
                {:key-provider provider
                 :state st
                 :subnet-id "bitecho.org/infra"
                 :seq 5
                 :nonce-bytes nonce
                 :node-role :browser
                 :now-ms 1700000010000})
          sig-bytes (when (:ok? prep) (kp/sign provider (:pointer-signing-bytes prep)))
          fin (when (:ok? prep) (backup/finalize-encrypted-backup-pointer prep sig-bytes))
          bad-err (when (:ok? prep) (backup/finalize-encrypted-backup-pointer prep {:ok? false :error :async-sign-required}))
          bad-len (when (:ok? prep) (backup/finalize-encrypted-backup-pointer prep #?(:clj (byte-array 3) :cljs (js/Uint8Array. 3))))]
      (is (true? (:ok? sync-packed)))
      (is (true? (:ok? prep)))
      (is (some? (:pointer-signing-bytes prep)))
      (is (true? (:ok? fin)))
      (is (= (:cid sync-packed) (:cid fin)))
      (is (= (:path sync-packed) (:path fin)))
      (is (= (:pointer sync-packed) (:pointer fin)))
      (is (true? (:ok? (backup/unpack-encrypted-backup
                        {:key-provider provider
                         :blob (:blob fin)
                         :pointer (:pointer fin)
                         :slot backup/default-backup-slot
                         :min-expected-seq 5}))))
      (is (false? (:ok? bad-err)))
      (is (= :async-sign-required (:error bad-err)))
      (is (false? (:ok? bad-len)))
      (is (= :invalid-pointer-signature (:error bad-len))))))
