(ns bitecho.core.protocol.relay-test
  "Cross-platform generative and invariant test suite for HTTP Gateway Relay (`bitecho.core.protocol.relay`).
   Covers Rule 1 (Strict TDD & Generative Invariants), Rule 2 (Pure Sans-IO), Rule 5 (Zero Silent Failures)."
  (:require [bitecho.basalt.core :as basalt]
            #?(:clj [bitecho.core.data :as core-data])
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            #?(:clj [bitecho.economy.spend-dac :as spend-dac])
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            #?(:clj [bitecho.shell.http :as jvm-http])
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.sieve.core :as sieve]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.data.json :as json])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            #?(:clj [clojure.test.check.properties :as prop :refer [for-all]]
               :cljs [clojure.test.check.properties :as prop :refer-macros [for-all]]))
  #?(:clj (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
                   [java.net InetSocketAddress URI]
                   [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
                   [java.nio.charset StandardCharsets])))

;; -----------------------------------------------------------------------------
;; Helpers
;; -----------------------------------------------------------------------------

(defn- sign-v2-event
  [kp event]
  (let [signer (env2-h/signer-for-key (:private kp))
        env0 (-> (env2/sample-envelope-v2 :rpc/call {:from (:principal-id signer) :epoch 100})
                 (assoc :net env2/default-net-uri
                        :body {:id "call-001"
                               :op :bitecho.env2/agent-event
                               :payload {:event event}}))]
    (:envelope (env2/sign-envelope-v2 env0 signer))))

(defn- make-signed-envelope
  [kp recipient text]
  (let [sender (basalt/bytes->hex (:public kp))
        payload (fressian/utf8->bytes text)]
    (sign-v2-event kp {:type :sealed-message
                       :recipient recipient
                       :sender sender
                       :payload payload})))

(defn- sign-v2-gossip
  [kp msg]
  (let [signer (env2-h/signer-for-key (:private kp))
        cid (env2/canonical-gossip-content-id msg)
        base (env2/sample-envelope-v2 :gossip/msg {:from (:principal-id signer) :epoch 100})
        env0 (assoc base
                    :id cid
                    :net env2/default-net-uri
                    :body {:kind :receive-gossip
                           :subnet "global"
                           :msg-id cid
                           :seq 1
                           :body msg})]
    (:envelope (env2/sign-envelope-v2 env0 signer))))

(defn- make-signed-gossip-envelope
  [kp text burn-amt msg-id]
  (let [payload (fressian/utf8->bytes text)
        msg (cond-> (sieve/wrap-message payload (:private kp) (:public kp) burn-amt)
              msg-id (assoc :message-id msg-id))]
    (sign-v2-gossip kp msg)))

;; -----------------------------------------------------------------------------
;; 1. Generative Property: Deduplication & Monotonic Delivery
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property 1: Valid signed envelopes submitted to relay are routed to recipient inboxes and deduplicated deterministically by SHA-256 ID."}
  prop-envelope-submission-and-deduplication 50
  (for-all [text gen/string-alphanumeric]
           (let [kp-sender (crypto/generate-keypair)
                 kp-recip (crypto/generate-keypair)
                 recip-pub (basalt/bytes->hex (:public kp-recip))
                 env (make-signed-envelope kp-sender recip-pub (str "msg-" text))
                 st0 (relay/init-relay-state)
                 r1 (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 1000})
                 st1 (:state r1)
                 r2 (relay/reduce-relay st1 {:type :relay-submit :envelope env :now-ms 2000})
                 st2 (:state r2)]
             (and (true? (:ok? r1))
                  (false? (:duplicate? r1))
                  (= 1 (count (get-in st1 [:inboxes recip-pub])))
                  (true? (:ok? r2))
                  (true? (:duplicate? r2))
                  (= 1 (count (get-in st2 [:inboxes recip-pub])))
                  (= 1 (get-in st2 [:diagnostics :duplicates]))))))

;; -----------------------------------------------------------------------------
;; 2. Generative Property: Proof-of-Possession Poll & Replay Rejection
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property 2: Proof-of-Possession (PoP) verify-poll-request strictly authenticates key possession, rejects epoch skew > max-skew-epochs, and rejects nonce replay fail-closed."}
  prop-poll-proof-of-possession-and-replay 50
  (for-all [since-seq gen/nat
            skew-delta (gen/choose 1 60)]
           (let [kp (crypto/generate-keypair)
                 pub (basalt/bytes->hex (:public kp))
                 now-ms 1000000
                 srv-ep 1000
                 ep-valid (+ srv-ep skew-delta)
                 ep-expired (+ srv-ep 500)
                 nonce-1 "test-nonce-1"
                 sig-valid (relay/sign-poll-request-v2 (:private kp) {:pubkey pub :since-seq since-seq :poll-epoch ep-valid :nonce nonce-1})
                 sig-expired (relay/sign-poll-request-v2 (:private kp) {:pubkey pub :since-seq since-seq :poll-epoch ep-expired :nonce "nonce-skew"})
                 st0 (relay/init-relay-state {:current-epoch srv-ep})
          ;; Valid poll
                 r1 (relay/reduce-relay st0 {:type :relay-poll
                                             :pubkey pub
                                             :since-seq since-seq
                                             :poll-epoch ep-valid
                                             :current-epoch srv-ep
                                             :nonce nonce-1
                                             :signature sig-valid
                                             :now-ms now-ms})
          ;; Replay with same nonce
                 r-replay (relay/reduce-relay (:state r1) {:type :relay-poll
                                                           :pubkey pub
                                                           :since-seq since-seq
                                                           :poll-epoch ep-valid
                                                           :current-epoch srv-ep
                                                           :nonce nonce-1
                                                           :signature sig-valid
                                                           :now-ms now-ms})
          ;; Epoch skew exceeded
                 r-skew (relay/reduce-relay st0 {:type :relay-poll
                                                 :pubkey pub
                                                 :since-seq since-seq
                                                 :poll-epoch ep-expired
                                                 :current-epoch srv-ep
                                                 :nonce "nonce-skew"
                                                 :signature sig-expired
                                                 :now-ms now-ms})]
             (and (true? (:ok? r1))
                  (= pub (get-in r1 [:response "pubkey"]))
                  (false? (:ok? r-replay))
                  (= :poll-replay-rejected (:error r-replay))
                  (false? (:ok? r-skew))
                  (= :poll-skew-exceeded (:error r-skew))))))

;; -----------------------------------------------------------------------------
;; 3. Generative Property: Bounded Inbox Eviction & Ack Pruning
;; -----------------------------------------------------------------------------

(defspec ^{:doc "Property 3: Inboxes strictly enforce :max-inbox-size bounds and prune entries up to ack-seq on :relay-ack."}
  prop-bounded-inbox-and-ack-pruning 30
  (for-all [total-count (gen/choose 10 25)]
           (let [max-inbox 5
                 st0 (relay/init-relay-state {:max-inbox-size max-inbox})
                 kp-sender (crypto/generate-keypair)
                 kp-recip (crypto/generate-keypair)
                 recip-pub (basalt/bytes->hex (:public kp-recip))
          ;; Submit multiple envelopes
                 final-st (reduce (fn [st idx]
                                    (let [env (make-signed-envelope kp-sender recip-pub (str "msg-" idx))
                                          res (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 1000 idx)})]
                                      (:state res)))
                                  st0
                                  (range total-count))
                 inbox (get-in final-st [:inboxes recip-pub])
                 max-seq (long (:relay-seq (last inbox)))
                 ack-target (- max-seq 2)
          ;; Send ack for ack-target
                 ack-nonce (str "ack-nonce-" total-count)
                 ack-sig (relay/sign-poll-request-v2 (:private kp-recip) {:pubkey recip-pub :since-seq ack-target :poll-epoch 100 :nonce ack-nonce})
                 ack-res (relay/reduce-relay final-st {:type :relay-ack
                                                       :pubkey recip-pub
                                                       :ack-seq ack-target
                                                       :poll-epoch 100
                                                       :current-epoch 100
                                                       :nonce ack-nonce
                                                       :signature ack-sig
                                                       :now-ms 2000})
                 remaining-inbox (get-in (:state ack-res) [:inboxes recip-pub])]
             (and (<= (count inbox) max-inbox)
                  (true? (:ok? ack-res))
                  (= (count remaining-inbox) 2)
                  (every? #(> (long (:relay-seq %)) ack-target) remaining-inbox)))))

;; -----------------------------------------------------------------------------
;; 4. Unit Tests: Fail-Closed Enforcements (Rule 5)
;; -----------------------------------------------------------------------------

(deftest test-oversized-payload-rejection
  (testing "Payloads exceeding :max-payload-bytes are rejected fail-closed with counted :diagnose effect"
    (let [max-bytes 1024
          st0 (relay/init-relay-state {:max-payload-bytes max-bytes})
          kp (crypto/generate-keypair)
          huge-text (apply str (repeat 2048 "x"))
          env (make-signed-envelope kp (basalt/bytes->hex (:public kp)) huge-text)
          res (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 1000})]
      (is (false? (:ok? res)))
      (is (= :payload-too-large (:error res)))
      (is (= 1 (get-in (:state res) [:diagnostics :too-large])))
      (is (= 1 (get-in (:state res) [:diagnostics :rejected])))
      (is (= 1 (count (:effects res))))
      (is (= :fx/diagnose (:fx/type (first (:effects res))))))))

(deftest test-invalid-signature-rejection
  (testing "Envelopes with tampered signatures or malformed payloads are rejected fail-closed"
    (let [st0 (relay/init-relay-state)
          kp (crypto/generate-keypair)
          env0 (make-signed-envelope kp (basalt/bytes->hex (:public kp)) "tampered")
          orig-hex (get-in env0 [:proof :sig])
          bad-sig (str (if (= \0 (first orig-hex)) "1" "0") (subs orig-hex 1))
          env (assoc-in env0 [:proof :sig] bad-sig)
          res (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 1000})]
      (is (false? (:ok? res)))
      (is (= :invalid-signature (:error res)))
      (is (= 1 (get-in (:state res) [:diagnostics :invalid-sig])))
      (is (= 1 (get-in (:state res) [:diagnostics :rejected])))
      (is (= :fx/diagnose (:fx/type (first (:effects res))))))))

(deftest test-broadcast-ring-delivery
  (testing "Broadcast envelopes with recipient '*' or nil are appended to broadcast ring buffer"
    (let [st0 (relay/init-relay-state {:max-broadcast-size 2})
          kp (crypto/generate-keypair)
          env1 (make-signed-envelope kp "*" "bcast-1")
          env2 (make-signed-envelope kp "*" "bcast-2")
          env3 (make-signed-envelope kp "*" "bcast-3")
          s1 (:state (relay/reduce-relay st0 {:type :relay-submit :envelope env1 :now-ms 1000}))
          s2 (:state (relay/reduce-relay s1 {:type :relay-submit :envelope env2 :now-ms 2000}))
          s3 (:state (relay/reduce-relay s2 {:type :relay-submit :envelope env3 :now-ms 3000}))
          bcasts (:broadcasts s3)]
      (is (= 2 (count bcasts)) "Broadcast ring buffer bounded to max 2 entries")
      (is (= 3 (long (:next-broadcast-seq s3))) "Broadcast counter advanced to 3")
      (is (= 2 (long (:broadcast-seq (first bcasts)))) "Oldest broadcast evicted"))))

(deftest test-normalize-relay-base-url
  (testing "F-Relay-2: normalize-relay-base-url strips trailing slashes, /relay/v1 suffix, and any subpaths under /relay/v1"
    (is (nil? (relay/normalize-relay-base-url nil)))
    (is (nil? (relay/normalize-relay-base-url "")))
    (is (nil? (relay/normalize-relay-base-url "   ")))
    (is (= "https://bitecho.org" (relay/normalize-relay-base-url "https://bitecho.org")))
    (is (= "https://bitecho.org" (relay/normalize-relay-base-url "https://bitecho.org/")))
    (is (= "https://bitecho.org" (relay/normalize-relay-base-url "https://bitecho.org///")))
    (is (= "https://bitecho.org" (relay/normalize-relay-base-url "https://bitecho.org/relay/v1")))
    (is (= "https://bitecho.org" (relay/normalize-relay-base-url "https://bitecho.org/relay/v1/")))
    (is (= "http://127.0.0.1:8080" (relay/normalize-relay-base-url "http://127.0.0.1:8080/relay/v1/   ")))
    (is (= "http://127.0.0.1:8080" (relay/normalize-relay-base-url "http://127.0.0.1:8080/relay/v1/poll")))
    (is (= "http://127.0.0.1:8080" (relay/normalize-relay-base-url "http://127.0.0.1:8080/relay/v1/send/")))
    (is (= "http://127.0.0.1:8080" (relay/normalize-relay-base-url "http://127.0.0.1:8080/relay/v1/ack")))
    (is (= "http://127.0.0.1:8080" (relay/normalize-relay-base-url "http://127.0.0.1:8080/relay/v1/chain-state")))))

(deftest test-validator-only-ledger-dispatch
  (testing "F-Relay-7: Validator-only ledger transactions are forwarded without polluting chat inboxes/broadcast ring"
    (let [st0 (relay/init-relay-state)
          kp (crypto/generate-keypair)
          pub (basalt/bytes->hex (:public kp))
          payload (fressian/utf8->bytes "tx-payload")
          env (sign-v2-event kp {:type :lock-intent
                                 :sender pub
                                 :payload payload})
          res (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms 1000})]
      (is (true? (:ok? res)))
      (is (= "forwarded-validator-only" (get-in res [:response "status"])))
      (is (empty? (get-in (:state res) [:inboxes])))
      (is (empty? (get-in (:state res) [:broadcasts])))
      (is (= 1 (count (:effects res))))
      (is (= :forward-to-validators (:op (first (:effects res))))))))

(deftest test-broadcast-ttl-eviction
  (testing "F-Relay-6: Broadcasts older than 24h TTL are evicted on submit and filtered on poll"
    (let [st0 (relay/init-relay-state {:ttl-ms 1000 :current-epoch 100})
          kp (crypto/generate-keypair)
          pub (basalt/bytes->hex (:public kp))
          env1 (make-signed-envelope kp "*" "bcast-old")
          env2 (make-signed-envelope kp "*" "bcast-fresh")
          s1 (:state (relay/reduce-relay st0 {:type :relay-submit :envelope env1 :now-ms 1000}))
          ;; 2000ms later (> ttl 1000ms), submit second broadcast
          s2 (:state (relay/reduce-relay s1 {:type :relay-submit :envelope env2 :now-ms 3000}))
          ;; Poll at now-ms 3500
          sig (relay/sign-poll-request-v2 (:private kp) {:pubkey pub :since-seq 0 :poll-epoch 100 :nonce "nonce-poll"})
          poll-res (relay/reduce-relay s2 {:type :relay-poll
                                           :pubkey pub
                                           :since-seq 0
                                           :since-broadcast-seq 0
                                           :poll-epoch 100
                                           :current-epoch 100
                                           :nonce "nonce-poll"
                                           :signature sig
                                           :now-ms 3500})
          bcasts (get-in poll-res [:response "broadcasts"])]
      (is (= 1 (count (:broadcasts s2))) "Old broadcast evicted on submit")
      (is (= 1 (count bcasts)) "Only fresh broadcast returned on poll"))))

(deftest test-poll-skew-and-nonce-rate-limiting
  (testing "F-Relay-7: missing poll-epoch rejected with :legacy-wallclock-auth-retired, active nonces >= max-nonces rejected with :poll-rate-limited"
    (let [st0 (relay/init-relay-state {:max-nonces 2 :max-skew-epochs 10 :current-epoch 100})
          kp (crypto/generate-keypair)
          pub (basalt/bytes->hex (:public kp))
          now-ms 1000000
          ;; 1. missing poll-epoch -> retired
          r0 (relay/reduce-relay st0 {:type :relay-poll :pubkey pub :timestamp-ms 0 :nonce "n0" :signature "00" :now-ms now-ms})
          ;; 2. poll 1 and poll 2
          sig1 (relay/sign-poll-request-v2 (:private kp) {:pubkey pub :since-seq 0 :poll-epoch 100 :nonce "n1"})
          r1 (relay/reduce-relay st0 {:type :relay-poll :pubkey pub :poll-epoch 100 :current-epoch 100 :nonce "n1" :signature sig1 :now-ms now-ms})
          sig2 (relay/sign-poll-request-v2 (:private kp) {:pubkey pub :since-seq 0 :poll-epoch 100 :nonce "n2"})
          r2 (relay/reduce-relay (:state r1) {:type :relay-poll :pubkey pub :poll-epoch 100 :current-epoch 100 :nonce "n2" :signature sig2 :now-ms now-ms})
          ;; 3. poll 3 exceeds capacity 2
          sig3 (relay/sign-poll-request-v2 (:private kp) {:pubkey pub :since-seq 0 :poll-epoch 100 :nonce "n3"})
          r3 (relay/reduce-relay (:state r2) {:type :relay-poll :pubkey pub :poll-epoch 100 :current-epoch 100 :nonce "n3" :signature sig3 :now-ms now-ms})]
      (is (false? (:ok? r0)))
      (is (= :legacy-wallclock-auth-retired (:error r0)))
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (false? (:ok? r3)))
      (is (= :poll-rate-limited (:error r3))))))

(deftest test-global-queued-bytes-cap-and-eviction
  (testing "F-Rem-2: Global queued bytes limit evicts oldest messages and emits :queued-bytes-evicted diagnose effects"
    (let [kp (crypto/generate-keypair)
          recip1 (basalt/bytes->hex (:public (crypto/generate-keypair)))
          recip2 (basalt/bytes->hex (:public (crypto/generate-keypair)))
          env1 (make-signed-envelope kp recip1 "first-msg-payload")
          sz1 (fressian/count-bytes (fressian/encode-canonical env1))
          ;; Cap to allow exactly ~2 messages
          max-cap (+ (* 2 sz1) 10)
          st0 (relay/init-relay-state {:max-total-queued-bytes max-cap})
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope env1 :now-ms 1000})
          st1 (:state r1)
          env2 (make-signed-envelope kp recip2 "second-msg-payload")
          r2 (relay/reduce-relay st1 {:type :relay-submit :envelope env2 :now-ms 2000})
          st2 (:state r2)
          env3 (make-signed-envelope kp recip1 "third-msg-payload")
          r3 (relay/reduce-relay st2 {:type :relay-submit :envelope env3 :now-ms 3000})
          st3 (:state r3)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (true? (:ok? r3)))
      ;; Total queued bytes must remain <= max-cap
      (is (<= (relay/total-queued-bytes st3) max-cap))
      ;; Diagnostic counter for evicted must be at least 1
      (is (pos? (get-in st3 [:diagnostics :evicted] 0)))
      ;; r3 must have emitted a :queued-bytes-evicted diagnose effect
      (let [evicted-eff (first (filter #(= :queued-bytes-evicted (:reason %)) (:effects r3)))]
        (is (some? evicted-eff))
        (is (= :fx/diagnose (:fx/type evicted-eff)))
        (is (pos? (:evicted-bytes evicted-eff))))
      ;; First message must be gone from recip1's inbox, leaving only the third message
      (is (= 1 (count (get-in st3 [:inboxes recip1]))))
      (is (= 1 (count (get-in st3 [:inboxes recip2]))))
      ;; Submitting a single message that exceeds max-total-queued-bytes must be rejected immediately
      (let [huge-text (apply str (repeat (inc max-cap) "x"))
            huge-env (make-signed-envelope kp recip1 huge-text)
            r-huge (relay/reduce-relay st3 {:type :relay-submit :envelope huge-env :now-ms 4000})]
        (is (false? (:ok? r-huge)))
        (is (= :payload-too-large (:error r-huge)))))))

(defspec ^{:doc "Property: Total queued bytes across inboxes and broadcasts strictly satisfies global cap invariant"}
  prop-global-queued-bytes-invariant 25
  (for-all [msg-count (gen/choose 3 8)]
           (let [kp (crypto/generate-keypair)
                 recip (basalt/bytes->hex (:public (crypto/generate-keypair)))
                 st0 (relay/init-relay-state {:max-total-queued-bytes 20000})
                 final-st (reduce (fn [st idx]
                                    (let [env (make-signed-envelope kp recip (str "msg-" idx "-" (apply str (repeat 20 "a"))))
                                          res (relay/reduce-relay st {:type :relay-submit :envelope env :now-ms (+ 1000 idx)})]
                                      (:state res)))
                                  st0
                                  (range msg-count))]
             (and (<= (relay/total-queued-bytes final-st) 20000)
                  (pos? (get-in final-st [:diagnostics :submitted] 0))))))

(deftest test-signaling-burn-floor-and-gossip-deduplication
  (testing "Rejects :receive-gossip envelope with burn-amount < min-signaling-burn"
    (let [st0 (relay/init-relay-state {:min-signaling-burn 100})
          kp (crypto/generate-keypair)
          env-0 (make-signed-gossip-envelope kp "burn-test" 0 "gossip-mid-1")
          r0 (relay/reduce-relay st0 {:type :relay-submit :envelope env-0 :now-ms 1000})]
      (is (false? (:ok? r0)))
      (is (= :insufficient-burn (:error r0)))
      (is (= 1 (get-in (:state r0) [:diagnostics :insufficient-burn])))
      (is (= 1 (get-in (:state r0) [:diagnostics :rejected])))))

  (testing "Accepts :receive-gossip with burn-amount >= min-signaling-burn and deduplicates by message-id"
    (let [st0 (relay/init-relay-state {:min-signaling-burn 100})
          kp (crypto/generate-keypair)
          kp2 (crypto/generate-keypair)
          msg-id "canonical-gossip-mid-42"
          env1 (make-signed-gossip-envelope kp "valid-burn" 100 msg-id)
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope env1 :now-ms 1000})
          st1 (:state r1)]
      (is (true? (:ok? r1)))
      (is (false? (:duplicate? r1)))
      (is (= 1 (count (:broadcasts st1))))

      ;; Re-submit same gossip message wrapped in another agent envelope (e.g. forwarded by validator)
      (let [gossip-msg (get-in env1 [:body :body])
            env2 (sign-v2-gossip kp2 gossip-msg)
            r2 (relay/reduce-relay st1 {:type :relay-submit :envelope env2 :from-validator? true :now-ms 2000})]
        (is (true? (:ok? r2)))
        (is (true? (:duplicate? r2)))
        (is (= msg-id (:envelope-id r2)))
        (is (= 1 (count (:broadcasts (:state r2)))) "Duplicate is not appended to broadcasts")))))

(deftest test-relay-validator-chain-state-snapshot-routing-f-bb-8
  (testing "F-Bb-8: Validator-signed :chain-state-snapshot envelopes are verified and routed to queried pubkey inbox"
    (let [st0 (relay/init-relay-state)
          kp-val (crypto/generate-keypair)
          kp-user (crypto/generate-keypair)
          val-pub (basalt/bytes->hex (:public kp-val))
          user-pub (basalt/bytes->hex (:public kp-user))
          base-snap {:type :chain-state-snapshot
                     :bitecho/type :chain-state-snapshot
                     :validator-pubkey val-pub
                     :pubkey user-pub
                     :finalized-epoch 42
                     :balance 100000
                     :spendable 95000
                     :seq 7
                     :deps []
                     :escrows []
                     :nonce "qcs-42-nonce"}
          canonical-str (relay/canonical-chain-state-snapshot-str base-snap)
          sig (crypto/sign (:private kp-val) (fressian/utf8->bytes canonical-str))
          signed-snap (assoc base-snap :signature (basalt/bytes->hex sig))]

      ;; 1. Signature verification
      (is (true? (relay/verify-chain-state-snapshot-signature signed-snap)))
      ;; Alter balance -> signature invalid
      (let [forged (assoc signed-snap :balance 999999)]
        (is (false? (relay/verify-chain-state-snapshot-signature forged))))

      ;; 2. Relay submission routes into user-pub inbox
      (let [r1 (relay/reduce-relay st0 {:type :relay-submit :envelope signed-snap :from-validator? true :now-ms 1000})]
        (is (true? (:ok? r1)))
        (is (= user-pub (get-in r1 [:response "recipient"])))
        (is (false? (get-in r1 [:response "broadcast"])))
        (is (empty? (:effects r1)) "No forwarding effects for incoming validator snapshot")
        (let [st1 (:state r1)
              user-inbox (get-in st1 [:inboxes user-pub])]
          (is (= 1 (count user-inbox)))
          (is (= 1 (:relay-seq (first user-inbox))))

          ;; 3. Poll by user delivers the validator snapshot envelope
          (let [nonce "poll-nonce-1"
                sig-poll (relay/sign-poll-request-v2 (:private kp-user)
                                                     {:pubkey user-pub
                                                      :since-seq 0
                                                      :poll-epoch 42
                                                      :nonce nonce})
                poll-res (relay/reduce-relay st1 {:type :relay-poll
                                                  :pubkey user-pub
                                                  :since-seq 0
                                                  :poll-epoch 42
                                                  :current-epoch 42
                                                  :nonce nonce
                                                  :signature sig-poll
                                                  :now-ms 1050})]
            (is (true? (:ok? poll-res)))
            (let [msgs (get-in poll-res [:response "messages"])]
              (is (= 1 (count msgs)))
              (is (= user-pub (:recipient (first msgs))))))))

      ;; 4. Forged snapshot is rejected fail-closed
      (let [forged-snap (assoc signed-snap :balance 999999)
            r-bad (relay/reduce-relay st0 {:type :relay-submit :envelope forged-snap :now-ms 1100})]
        (is (false? (:ok? r-bad)))
        (is (= :invalid-signature (:error r-bad))))

      ;; 5. F-P0-9: Known-validators allowlist rejection
      (let [kp-other (crypto/generate-keypair)
            other-pub (basalt/bytes->hex (:public kp-other))
            st-with-known (assoc st0 :known-validators {:primary other-pub})
            r-rejected (relay/reduce-relay st-with-known {:type :relay-submit :envelope signed-snap :from-validator? true :now-ms 1200})]
        (is (false? (:ok? r-rejected)) "Snapshot signed by unknown validator must be rejected")
        (is (= :unknown-validator (:error r-rejected)))
        (is (some #(= :unknown-validator (:reason %)) (:effects r-rejected)) "Emits :unknown-validator diagnostic")
        (is (empty? (get-in (:state r-rejected) [:inboxes user-pub])) "Inbox remains empty on unknown validator rejection"))

      ;; 6. F-P0-9: Known-validators allowlist acceptance when matching
      (let [st-with-val (assoc st0 :known-validators {:primary val-pub})
            r-accepted (relay/reduce-relay st-with-val {:type :relay-submit :envelope signed-snap :from-validator? true :now-ms 1300})]
        (is (true? (:ok? r-accepted)) "Snapshot signed by authorized validator in allowlist must be accepted")
        (is (= 1 (count (get-in (:state r-accepted) [:inboxes user-pub]))))))))

(deftest test-valid-chain-state-pubkey-and-echp1-parity
  (testing "Fold 39 Residual: HTTP /relay/v1/chain-state pubkey validator accepts nil, 64/88-hex, and checksum-verified echp1 principals while rejecting malformed echp1"
    (let [echp-lower "echp1xme8p24m3rr4j7ezpqx85qdpl68ehm48jpyp7vy0jgpxahkvx9tsea4m8q"
          echp-upper (str/upper-case echp-lower)
          echp-bad-checksum "echp1xme8p24m3rr4j7ezpqx85qdpl68ehm48jpyp7vy0jgpxahkvx9tsea4m8r"
          hex64 (apply str (repeat 64 "a"))
          hex88 (str "302a300506032b6570032100" hex64)]
      (is (true? (relay/valid-chain-state-pubkey? nil)))
      (is (true? (relay/valid-chain-state-pubkey? hex64)))
      (is (true? (relay/valid-chain-state-pubkey? hex88)))
      (is (true? (relay/valid-chain-state-pubkey? echp-lower)))
      (is (true? (relay/valid-chain-state-pubkey? (str "  " echp-upper "  "))))
      (is (false? (relay/valid-chain-state-pubkey? echp-bad-checksum)))
      (is (false? (relay/valid-chain-state-pubkey? "")))
      (is (false? (relay/valid-chain-state-pubkey? "not-a-pubkey")))
      (is (= echp-lower (relay/normalize-chain-state-pubkey (str "  " echp-upper "  "))))
      (is (= hex64 (relay/normalize-chain-state-pubkey (str " " hex64 " ")))))))

;; Graduated from test/bitecho/wave9c_relay_poll_cursor_test.cljc (Wave 9B)

(defn- reference-linear-select-poll-broadcasts
  "Verbatim `648a5e3` linear-scan reference oracle for `:relay-poll` broadcast selection."
  [state raw-since-bseq now-ms sub-filter-set]
  (let [max-bcast-seq (long (get state :next-broadcast-seq 0))
        since-bseq (if (> (long raw-since-bseq) max-bcast-seq) 0 (long raw-since-bseq))
        ttl-ms (long (get state :ttl-ms 86400000))
        cutoff-ms (- (long now-ms) ttl-ms)
        retained-bcasts (filterv (fn [e]
                                   (or (<= (long now-ms) 0)
                                       (>= (long (:received-at e 0)) cutoff-ms)))
                                 (get state :broadcasts []))
        min-avail-bseq (if (seq retained-bcasts)
                         (long (apply min (map :broadcast-seq retained-bcasts)))
                         (if (pos? max-bcast-seq) (inc max-bcast-seq) 0))
        all-bcasts (filterv (fn [e] (> (long (:broadcast-seq e)) since-bseq))
                            retained-bcasts)
        max-bseq (if (seq all-bcasts)
                   (long (apply max (map :broadcast-seq all-bcasts)))
                   since-bseq)
        filtered-bcasts (if (seq sub-filter-set)
                          (filterv (fn [e]
                                     (let [esub (str (or (:subnet-id e) (:subnet_id e) (get e "subnet_id") "global"))]
                                       (or (contains? sub-filter-set esub)
                                           (contains? sub-filter-set "*"))))
                                   all-bcasts)
                          all-bcasts)]
    {:eff-since-bseq since-bseq
     :min-available-broadcast-seq min-avail-bseq
     :last-broadcast-seq max-bseq
     :all-bcasts all-bcasts
     :filtered-bcasts filtered-bcasts}))

(defn- sign-poll
  [kp pub-hex since-seq poll-epoch nonce]
  (relay/sign-poll-request-v2 (:private kp)
                              {:pubkey pub-hex
                               :since-seq since-seq
                               :poll-epoch poll-epoch
                               :nonce nonce}))

(def ^:private gen-subnet
  (gen/elements ["global" "bitecho.org/dev" "bitecho.org/welcome-01" "chat/team"]))

(def ^:private gen-sub-filter
  (gen/elements [nil
                 #{"bitecho.org/dev"}
                 #{"chat/team" "bitecho.org/welcome-01"}
                 #{"nonexistent/subnet"}
                 #{"*"}]))

(defspec ^{:doc "Axiom 2920 M1/L1 + Lumen 487: O(log N)/O(1) select-poll-broadcasts matches verbatim linear scan across sorted, TTL-expired, all-expired, subnet-filtered, caught-up, reset, and unsorted synthetic states."}
  prop-select-poll-broadcasts-exact-linear-parity 80
  (prop/for-all [deltas (gen/vector (gen/choose 0 5000) 0 40)
                 subs (gen/vector gen-subnet 40)
                 ttl-ms (gen/elements [1000 5000 20000 86400000])
                 now-offset (gen/choose -5000 120000)
                 raw-since (gen/choose 0 55)
                 sub-filter gen-sub-filter
                 sorted-flag? gen/boolean
                 mono-flag? gen/boolean
                 zero-now? gen/boolean]
                (let [base-ts 1000000
                      entries (loop [idx 0
                                     ts base-ts
                                     acc []]
                                (if (>= idx (count deltas))
                                  acc
                                  (let [next-ts (+ ts (nth deltas idx))
                                        bseq (inc idx)
                                        sub (nth subs idx)]
                                    (recur (inc idx)
                                           next-ts
                                           (conj acc {:broadcast-seq bseq
                                                      :received-at next-ts
                                                      :subnet-id sub})))))
          ;; Optionally scramble entries when sorted-flag? is false to test synthetic fallback
                      bcasts (if sorted-flag?
                               entries
                               (vec (reverse entries)))
                      max-bseq (if (seq entries) (long (:broadcast-seq (peek entries))) 0)
                      last-ts (if (seq entries) (long (:received-at (peek entries))) base-ts)
                      now-ms (if zero-now? 0 (+ last-ts now-offset))
                      st {:broadcasts bcasts
                          :broadcasts-sorted? sorted-flag?
                          :broadcasts-ts-monotonic? (and sorted-flag? mono-flag?)
                          :next-broadcast-seq max-bseq
                          :ttl-ms ttl-ms}
                      expected (reference-linear-select-poll-broadcasts st raw-since now-ms sub-filter)
                      actual (relay/select-poll-broadcasts st raw-since now-ms sub-filter)]
                  (= expected actual))))

(deftest wave9c-select-poll-broadcasts-edge-cases-test
  (testing "Axiom 2920 M1: oldest entries TTL-expired + disjoint subnet filter preserves exact min_available_broadcast_seq"
    (let [st {:broadcasts [{:broadcast-seq 10 :received-at 1000 :subnet-id "a"}
                           {:broadcast-seq 11 :received-at 2000 :subnet-id "a"}
                           {:broadcast-seq 12 :received-at 9000 :subnet-id "a"}
                           {:broadcast-seq 13 :received-at 9500 :subnet-id "b"}]
              :broadcasts-sorted? true
              :broadcasts-ts-monotonic? true
              :next-broadcast-seq 13
              :ttl-ms 5000}
          ;; now-ms = 10000 => cutoff = 5000 => seq 10 & 11 expired, 12 & 13 retained
          res (relay/select-poll-broadcasts st 13 10000 #{"other"})]
      (is (= 13 (:eff-since-bseq res)))
      (is (= 12 (:min-available-broadcast-seq res)))
      (is (= 13 (:last-broadcast-seq res)))
      (is (= [] (:all-bcasts res)))
      (is (= [] (:filtered-bcasts res)))))

  (testing "All entries expired returns (inc next-broadcast-seq) for min_available_broadcast_seq"
    (let [st {:broadcasts [{:broadcast-seq 1 :received-at 1000 :subnet-id "a"}
                           {:broadcast-seq 2 :received-at 2000 :subnet-id "a"}]
              :broadcasts-sorted? true
              :broadcasts-ts-monotonic? true
              :next-broadcast-seq 5
              :ttl-ms 1000}
          res (relay/select-poll-broadcasts st 0 10000 nil)]
      (is (= 6 (:min-available-broadcast-seq res)))
      (is (= 0 (:last-broadcast-seq res)))
      (is (= [] (:filtered-bcasts res)))))

  (testing "Axiom 2920 L1: init-relay-state initializes sorted + monotonic invariants for O(1)/O(log N) path"
    (let [st (relay/init-relay-state)]
      (is (true? (:broadcasts-sorted? st)))
      (is (true? (:broadcasts-ts-monotonic? st))))))

(defspec ^{:doc "Axiom 2920 M1: O(1) used-poll-nonces-v2 replay protection and amortized pruning never open a replay window, never evict fresh nonces at cap, fail closed with :poll-rate-limited, and bound map size <= max-nonces."}
  prop-poll-nonce-replay-and-rate-limit-cap-invariant 60
  (prop/for-all [max-n (gen/choose 2 6)
                 steps (gen/vector
                        (gen/tuple
                         (gen/choose 0 5) ;; nonce idx (creates deliberate replays!)
                         (gen/choose 0 180)) ;; dt-ep advance
                        4 25)]
                (let [kp (crypto/generate-keypair)
                      pub-hex (basalt/bytes->hex (:public kp))
                      max-skew 120
                      init-st (assoc (relay/init-relay-state)
                                     :max-nonces max-n
                                     :max-skew-epochs max-skew)]
                  (loop [st init-st
                         oracle-nonces {}
                         cur-ep 1000
                         rem steps]
                    (if (empty? rem)
                      (<= (count (:used-poll-nonces-v2 st)) max-n)
                      (let [[n-idx dt-ep] (first rem)
                            ep (+ cur-ep (long dt-ep))
                            cutoff (- ep max-skew)
                            nonce (str "n-" n-idx)
                            sig (sign-poll kp pub-hex 0 ep nonce)
                            ev {:type :relay-poll
                                :pubkey pub-hex
                                :since-seq 0
                                :since-broadcast-seq 0
                                :poll-epoch ep
                                :current-epoch ep
                                :nonce nonce
                                :signature sig
                                :now-ms (* ep 1000)}
                            oracle-active (into {} (filter (fn [[_ e]] (>= (long e) cutoff))) oracle-nonces)
                            oracle-err (cond
                                         (contains? oracle-active [pub-hex nonce]) :poll-replay-rejected
                                         (>= (count oracle-active) max-n) :poll-rate-limited
                                         :else nil)
                            res (relay/reduce-relay st ev)
                            next-st (:state res)
                            next-oracle (if (nil? oracle-err)
                                          (assoc oracle-active [pub-hex nonce] ep)
                                          oracle-active)]
                        (if (and (= (nil? oracle-err) (true? (:ok? res)))
                                 (= oracle-err (:error res))
                                 (<= (count (:used-poll-nonces-v2 next-st)) max-n))
                          (recur next-st next-oracle ep (rest rem))
                          false)))))))

(deftest wave9c-poll-nonce-cap-fail-closed-and-post-expiry-recovery-test
  (testing "At max-nonces cap with fresh nonces, fails closed :poll-rate-limited without evicting fresh nonces; after epoch expiry, prunes and admits cleanly"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          st0 (assoc (relay/init-relay-state) :max-nonces 3 :max-skew-epochs 10)
          do-poll (fn [st nonce ep]
                    (relay/reduce-relay
                     st
                     {:type :relay-poll
                      :pubkey pub-hex
                      :since-seq 0
                      :since-broadcast-seq 0
                      :poll-epoch ep
                      :current-epoch ep
                      :nonce nonce
                      :signature (sign-poll kp pub-hex 0 ep nonce)
                      :now-ms (* ep 1000)}))
          r1 (do-poll st0 "a" 100)
          r2 (do-poll (:state r1) "b" 101)
          r3 (do-poll (:state r2) "c" 102)
          ;; 4th fresh nonce within 10-epoch window MUST fail closed :poll-rate-limited
          r4 (do-poll (:state r3) "d" 103)
          ;; Replay of "a" within window MUST still fail :poll-replay-rejected (was NOT evicted!)
          r-rep (do-poll (:state r4) "a" 104)
          ;; Advance past 10-epoch skew for "a" (100 < 111 - 10 = 101) -> "a" expired, "d" now admitted!
          r5 (do-poll (:state r-rep) "d" 111)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (true? (:ok? r3)))
      (is (false? (:ok? r4)))
      (is (= :poll-rate-limited (:error r4)))
      (is (false? (:ok? r-rep)))
      (is (= :poll-replay-rejected (:error r-rep)))
      (is (true? (:ok? r5)))
      (is (<= (count (:used-poll-nonces-v2 (:state r5))) 3)))))

;; Graduated from test/bitecho/wave46b_relay_poll_backoff_test.cljc (Wave 9B)

(deftest build-relay-poll-request-wait-ms-alias-test
  (testing "build-relay-poll-request emits timeout_ms and X-Bitecho-Wait-Ms for both :timeout-ms and legacy :wait-ms"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          res (tc/quick-check
               50
               (prop/for-all [ms (gen/choose 250 10000)]
                             (let [r-timeout (relay/build-relay-poll-request
                                              "https://bitecho.org/relay/v1" pk-hex priv
                                              {:since-seq 0 :timeout-ms ms :timestamp-ms 1700000000000 :nonce "n1"})
                                   r-wait (relay/build-relay-poll-request
                                           "https://bitecho.org/relay/v1" pk-hex priv
                                           {:since-seq 0 :wait-ms ms :timestamp-ms 1700000000000 :nonce "n2"})
                                   r-both (relay/build-relay-poll-request
                                           "https://bitecho.org/relay/v1" pk-hex priv
                                           {:since-seq 0 :timeout-ms ms :wait-ms 99999 :timestamp-ms 1700000000000 :nonce "n3"})]
                               (and (str/includes? (:url r-timeout) (str "timeout_ms=" ms))
                                    (str/includes? (:url r-wait) (str "timeout_ms=" ms))
                                    (= (str ms) (get-in r-wait [:headers "X-Bitecho-Wait-Ms"]))
                                    (str/includes? (:url r-both) (str "timeout_ms=" ms))
                                    (not (str/includes? (:url r-both) "timeout_ms=99999"))))))]
      (is (:pass? res) (pr-str res)))))

(deftest compute-relay-poll-delay-ms-generative-test
  (testing "compute-relay-poll-delay-ms backs off exponentially on errors/429, honors retry-after variants, caps at max-delay-ms, and resets on ok"
    (let [res (tc/quick-check
               100
               (prop/for-all [base-ms (gen/choose 200 2000)
                              max-ms (gen/choose 5000 60000)
                              consec (gen/choose 0 10)
                              retry-sec (gen/choose 1 45)]
                             (let [ok-out (relay/compute-relay-poll-delay-ms
                                           {:poll-res {:ok true :messages [] :broadcasts []}
                                            :consecutive-errors consec
                                            :base-delay-ms base-ms
                                            :max-delay-ms max-ms})
                                   err-out (relay/compute-relay-poll-delay-ms
                                            {:poll-res {:ok false :status 429 :error "rate-limited"}
                                             :consecutive-errors consec
                                             :base-delay-ms base-ms
                                             :max-delay-ms max-ms})
                                   err-next (relay/compute-relay-poll-delay-ms
                                             {:poll-res nil
                                              :consecutive-errors (:consecutive-errors err-out)
                                              :base-delay-ms base-ms
                                              :max-delay-ms max-ms})
                                   ra-out (relay/compute-relay-poll-delay-ms
                                           {:poll-res {"ok" false "status" 429 "retry_after" retry-sec}
                                            :consecutive-errors 0
                                            :base-delay-ms base-ms
                                            :max-delay-ms max-ms})
                                   ra-sec-out (relay/compute-relay-poll-delay-ms
                                               {:poll-res {:ok false :status 429 :retry_after_sec retry-sec}
                                                :consecutive-errors 0
                                                :base-delay-ms base-ms
                                                :max-delay-ms max-ms})
                                   ;; Lumen 765 M1: Node http-get-json! failure maps omit :ok
                                   timeout-408 (relay/compute-relay-poll-delay-ms
                                                {:poll-res {:status 408 :error "timeout"}
                                                 :consecutive-errors consec
                                                 :base-delay-ms base-ms
                                                 :max-delay-ms max-ms})
                                   raw-502 (relay/compute-relay-poll-delay-ms
                                            {:poll-res {:status 502 :raw-body "<html>502</html>"}
                                             :consecutive-errors consec
                                             :base-delay-ms base-ms
                                             :max-delay-ms max-ms})
                                   expected-min-ra (min max-ms (max 1000 (* 1000 retry-sec)))]
                               (and (zero? (:consecutive-errors ok-out))
                                    (= base-ms (:delay-ms ok-out))
                                    (false? (:rate-limited? ok-out))
                                    (= (inc consec) (:consecutive-errors err-out))
                                    (<= 1000 (:delay-ms err-out) max-ms)
                                    (true? (:rate-limited? err-out))
                                    (>= (:delay-ms err-next) (:delay-ms err-out))
                                    (<= (:delay-ms err-next) max-ms)
                                    (>= (:delay-ms ra-out) expected-min-ra)
                                    (<= (:delay-ms ra-out) max-ms)
                                    (>= (:delay-ms ra-sec-out) expected-min-ra)
                                    (<= (:delay-ms ra-sec-out) max-ms)
                                    (= (inc consec) (:consecutive-errors timeout-408))
                                    (<= 1000 (:delay-ms timeout-408) max-ms)
                                    (= (inc consec) (:consecutive-errors raw-502))
                                    (<= 1000 (:delay-ms raw-502) max-ms)))))]
      (is (:pass? res) (pr-str res)))))

(deftest extract-authenticated-relay-poll-source-epoch-skew-isolation-test
  (testing "validly signed v2 polls with transient unsynced/bounded-skew epochs stay in principal bucket while forged/replayed/stale/ancient fail closed"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          now-ms 1798251000000
          remote-ip "198.51.100.77"
          res (tc/quick-check
               40
               (prop/for-all [srv-ep (gen/choose 2000 400000)
                              skew (gen/choose (inc relay/default-max-poll-skew-epochs) 400)
                              nonce-num (gen/choose 1 1000000)]
                             (let [poll-ep (- srv-ep skew)
                                   nonce (str "nonce-" nonce-num)
                                   sig (relay/sign-poll-request
                                        priv {:pubkey pk-hex :since-seq 0 :poll-epoch poll-ep :nonce nonce})
                                   skew-req {:type :relay-poll :pubkey pk-hex :since-seq 0
                                             :poll-epoch poll-ep :current-epoch srv-ep
                                             :timestamp-ms now-ms :now-ms now-ms
                                             :nonce nonce :signature sig}
                                   unsynced-req (assoc skew-req :current-epoch 0)
                                   forged-req (assoc skew-req :signature (apply str (repeat 128 "0")))
                                   stale-ts-req (assoc skew-req :timestamp-ms (- now-ms 600000))
                                   zero-ts-req (assoc skew-req :timestamp-ms 0)
                                   ancient-ep 1
                                   ancient-sig (relay/sign-poll-request
                                                priv {:pubkey pk-hex :since-seq 0 :poll-epoch ancient-ep :nonce (str "anc-" nonce-num)})
                                   ancient-req (assoc skew-req :poll-epoch ancient-ep :nonce (str "anc-" nonce-num) :signature ancient-sig)
                                   used-state {:relay-id "relay-default"
                                               :used-poll-nonces-v2 {[pk-hex :poll-v2 "relay-default" nonce] srv-ep}}
                                   r-skew (relay/extract-authenticated-relay-poll-source {} skew-req remote-ip)
                                   r-unsynced (relay/extract-authenticated-relay-poll-source {} unsynced-req remote-ip)
                                   r-forged (relay/extract-authenticated-relay-poll-source {} forged-req remote-ip)
                                   r-stale (relay/extract-authenticated-relay-poll-source {} stale-ts-req remote-ip)
                                   r-zero-ts (relay/extract-authenticated-relay-poll-source {} zero-ts-req remote-ip)
                                   r-ancient (relay/extract-authenticated-relay-poll-source {} ancient-req remote-ip)
                                   r-replay (relay/extract-authenticated-relay-poll-source used-state skew-req remote-ip)
                                   ;; Verify downstream reduce-relay STILL rejects skewed/unsynced (zero auth bypass!)
                                   d-skew (relay/reduce-relay (relay/init-relay-state) skew-req)
                                   d-unsync (relay/reduce-relay (relay/init-relay-state) unsynced-req)]
                               (and (true? (:authenticated? r-skew))
                                    (= :zero-burn-relay-authenticated (:traffic-class r-skew))
                                    (= (str "principal:" pk-hex) (:source-id r-skew))
                                    (true? (:authenticated? r-unsynced))
                                    (= :zero-burn-relay-authenticated (:traffic-class r-unsynced))
                                    (= (str "principal:" pk-hex) (:source-id r-unsynced))
                                    (false? (:authenticated? r-forged))
                                    (= remote-ip (:source-id r-forged))
                                    (false? (:authenticated? r-stale))
                                    (= remote-ip (:source-id r-stale))
                                    (false? (:authenticated? r-zero-ts))
                                    (= remote-ip (:source-id r-zero-ts))
                                    (false? (:authenticated? r-ancient))
                                    (= remote-ip (:source-id r-ancient))
                                    (false? (:authenticated? r-replay))
                                    (= remote-ip (:source-id r-replay))
                                    (false? (:ok? d-skew))
                                    (= :poll-skew-exceeded (:error d-skew))
                                    (false? (:ok? d-unsync))
                                    (= :poll-epoch-unsynced (:error d-unsync))))))]
      (is (:pass? res) (pr-str res)))))

(deftest should-fallback-and-retry-after-invariants-test
  (testing "compute-defense-retry-after returns bounded positive retry-after-ms and retry-after-sec"
    (let [now 1798251000000
          ban-r (relay/compute-defense-retry-after {:action :ban :ban-until-ms (+ now 45000)} now)
          drop-r (relay/compute-defense-retry-after {:action :drop} now)
          cap-r (relay/compute-defense-retry-after {:action :ban :ban-until-ms (+ now 9999999)} now)]
      (is (= 45000 (:retry-after-ms ban-r)))
      (is (= 45 (:retry-after-sec ban-r)))
      (is (= 1000 (:retry-after-ms drop-r)))
      (is (= 1 (:retry-after-sec drop-r)))
      (is (= 300000 (:retry-after-ms cap-r)))
      (is (= 300 (:retry-after-sec cap-r))))))

(deftest resolve-passthrough-client-ip-test
  (testing "loopback passthrough resolves real client IP by local port; non-loopback ignores map and strips ::ffff:"
    (let [res (tc/quick-check
               50
               (prop/for-all [port (gen/choose 1024 65535)
                              o1 (gen/choose 1 223)
                              o2 (gen/choose 0 255)
                              o3 (gen/choose 0 255)
                              o4 (gen/choose 1 254)]
                             (let [real-ip (str o1 "." o2 "." o3 "." o4)
                                   fwd {port (str "::ffff:" real-ip)}]
                               (and (= real-ip (server-shared/resolve-passthrough-client-ip "127.0.0.1" port fwd))
                                    (= real-ip (server-shared/resolve-passthrough-client-ip "::ffff:127.0.0.1" port fwd))
                                    (= real-ip (server-shared/resolve-passthrough-client-ip "::1" port fwd))
                                    (= "127.0.0.1" (server-shared/resolve-passthrough-client-ip "127.0.0.1" (inc port) fwd))
                                    (= "198.51.100.9" (server-shared/resolve-passthrough-client-ip "198.51.100.9" port fwd))
                                    (= "198.51.100.9" (server-shared/resolve-passthrough-client-ip "::ffff:198.51.100.9" port fwd))
                                    (= "unknown" (server-shared/resolve-passthrough-client-ip nil port fwd))))))]
      (is (:pass? res) (pr-str res)))))

;; Graduated from d82_bip039_wave_e_rpc_over_relay_test.cljc (Wave 9B)
;; =============================================================================
;; Gate 1: Payload Cap >= 262144 (Above 192 KiB :blob-get-chunk MTU)
;; =============================================================================

(deftest wave-e-gate1-relay-payload-cap-test
  (testing "init-relay-state defaults :max-payload-bytes >= 262144 (above 192 KiB chunk MTU)"
    (let [st (relay/init-relay-state)
          cap (:max-payload-bytes st)]
      (is (>= cap 262144))
      (is (> cap rpc/max-blob-chunk-bytes))))

  (testing "signed Fressian :rpc-req envelopes up to 192 KiB payload fit within default relay cap"
    (let [agent (env2-h/gen-kp-hex)
          cap (:max-payload-bytes (relay/init-relay-state))
          res (tc/quick-check
               15
               (prop/for-all
                [sz (gen/elements [0 1024 65536 131072 rpc/max-blob-chunk-bytes])]
                (let [blob-bytes #?(:clj (byte-array sz)
                                    :cljs (js/Uint8Array. sz))
                      req (rpc/make-rpc-req (str "put-" sz) :blob-put {:bytes blob-bytes})
                      env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent))
                      wire-bytes (fressian/encode-wire env)]
                  (<= (alength ^bytes wire-bytes) cap))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; Gate 2: Permanent /relay/v1/{send,poll,ack} Sunset Exemption & Route Target
;; =============================================================================

(deftest wave-e-gate2-permanent-relay-tunnel-exemption-prop-test
  (testing "/relay/v1/{send,poll,ack} are permanently exempt from L4 sunset; legacy routes still 410"
    (let [res (tc/quick-check
               50
               (prop/for-all
                [sunset-ep (gen/choose 100 500)
                 extra-ep (gen/choose 0 500)
                 tunnel-path (gen/elements ["/relay/v1/send" "/relay/v1/poll" "/relay/v1/ack"])
                 legacy-path (gen/elements ["/relay/v1/chain-state"
                                            "/artifact/v1/blob/abc"
                                            "/artifact/v1/pointer/x"
                                            "/artifact/v1/list"
                                            "/directory/v1/bitecho.org/nexus"])]
                (let [cur-ep (+ sunset-ep extra-ep)
                      opts {:legacy-http-sunset-enforced? true
                            :legacy-http-sunset-epoch sunset-ep
                            :current-epoch cur-ep
                            :paid-reads-enabled? true}
                      r-tunnel (rpc/legacy-http-route-allowed? tunnel-path opts)
                      r-legacy (rpc/legacy-http-route-allowed? legacy-path opts)]
                  (and (true? (:allowed? r-tunnel))
                       (true? (:exempt? r-tunnel))
                       (false? (:allowed? r-legacy))
                       (= 410 (:status r-legacy))
                       (= :legacy-http-sunset (:error r-legacy))
                       (= :fx/diagnose (get-in r-legacy [:diagnose :fx/type]))))))]
      (is (:pass? res) (pr-str res))))

  (testing "select-transport-route targets /relay/v1/send (not /rpc/v1) for HTTP fallback"
    (let [r-http (rpc/select-transport-route {:wire-open? false :http-url "https://ns1.bitecho.org/"})
          r-relay-only (rpc/select-transport-route {:wire-open? true :relay-only? true :http-url "https://ns1.bitecho.org"})]
      (is (= :http (:route r-http)))
      (is (= "https://ns1.bitecho.org/relay/v1/send" (:endpoint r-http)))
      (is (= :http (:route r-relay-only)))
      (is (= "https://ns1.bitecho.org/relay/v1/send" (:endpoint r-relay-only))))))

;; =============================================================================
;; Gate 3: Strict Inline XOR Async /poll Dispatch + No Peer Replication + Loopback
;; =============================================================================

(deftest wave-e-gate3-inline-xor-poll-pure-prop-test
  (testing "try-dispatch-relay-rpc-envelope enforces strict inline XOR async /poll and never replicates"
    (let [agent (env2-h/gen-kp-hex)
          ctx {:chain-state-fn (fn [_] {:ok? true :data {:epoch 999}})
               :directory-lookup-fn (fn [_] {:ok? true :data {:descriptor {:uri "bitecho.org/nexus"}}})}
          res (tc/quick-check
               30
               (prop/for-all
                [req-n gen/nat
                 async? gen/boolean
                 op (gen/elements [:chain-state :directory-lookup])]
                (let [req (rpc/make-rpc-req (str "r-" req-n) op {:name "bitecho.org/nexus"})
                      env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent))
                      wire-bytes (fressian/encode-wire env)
                      out (rpc/try-dispatch-relay-rpc-envelope wire-bytes ctx {:async? async?})]
                  (and (true? (:handled? out))
                       (false? (:replicate? out))
                       (= (:principal-id (env2-h/signer-for-key (:privkey-bytes agent))) (:sender out))
                       (= 200 (:status out))
                       (true? (get-in out [:rpc-res :ok?]))
                       (= (str "r-" req-n) (get-in out [:rpc-res :req-id]))
                       ;; Strict inline XOR async /poll
                       (if async?
                         (and (false? (:inline? out))
                              (true? (:enqueue-poll? out))
                              (nil? (:rpc-res-hex out)))
                         (and (true? (:inline? out))
                              (false? (:enqueue-poll? out))
                              (string? (:rpc-res-hex out))
                              (let [decoded (rpc/decode-rpc-res-wire (basalt/hex->bytes (:rpc-res-hex out)))]
                                (= (:rpc-res out) decoded))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "non-:rpc-req signed envelopes return {:handled? false} so normal relay traffic is untouched"
    (let [agent (env2-h/gen-kp-hex)
          chat-env (env2-h/wrap-v2 {:type :chat-broadcast :text "hi"}
                                   (:pubkey-hex agent) (:privkey-bytes agent))
          out (rpc/try-dispatch-relay-rpc-envelope (fressian/encode-wire chat-env) {} {})]
      (is (false? (:handled? out))))))

#?(:clj
   (deftest wave-e-gate3-loopback-one-shot-relay-rpc-test
     (testing "127.0.0.1:0 loopback POST /relay/v1/send: 1-RTT inline settlement, 192 KiB chunk, Spend-DAC 402/200, 413 cap, /rpc/v1 404"
       (let [agent (env2-h/gen-kp-hex)
             issuer (env2-h/gen-kp-hex)
             issuer-pub (:pubkey-hex issuer)
             valid-dac (spend-dac/issue-spend-dac
                        issuer-pub (:privkey-bytes issuer)
                        {:dac-id "dac-wave-e-1" :holder (:principal-id (env2-h/signer-for-key (:privkey-bytes agent))) :cap 500 :issued-epoch 10 :expiry-epoch 100})
             chunk-192k (byte-array rpc/max-blob-chunk-bytes)
             _ (dotimes [i 16] (aset-byte chunk-192k i (byte i)))
             replicated-count (atom 0)
             poll-enqueued-count (atom 0)
             rpc-ctx {:paid-reads-enabled? true
                      :current-epoch 50
                      :trusted-dac-anchors #{issuer-pub}
                      :revoked-dacs #{}
                      :directory-lookup-fn (fn [p] {:ok? true :data {:descriptor {:uri (:name p) :pubkey (:pubkey-hex agent)}}})
                      :chain-state-fn (fn [_] {:ok? true :data {:epoch 50 :node_id "loopback-ns1"}})
                      :blob-put-fn (fn [p] {:ok? true :data {:size_bytes (alength ^bytes (:bytes p))}})
                      :blob-get-chunk-fn (fn [p] {:ok? true :data {:cid (:cid p) :offset (:offset p) :bytes chunk-192k}})}
             relay-atom (atom (relay/init-relay-state {:rotation-registry (env2-h/rot-reg-for agent)}))
             server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress server))
             http-client (HttpClient/newHttpClient)
             post-json! (fn [path body-map]
                          (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port path)))
                                        (.header "Content-Type" "application/json")
                                        (.POST (HttpRequest$BodyPublishers/ofString (json/write-str body-map) StandardCharsets/UTF_8))
                                        (.build))
                                resp (.send http-client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                            {:status (.statusCode resp)
                             :body (try (json/read-str (.body resp)) (catch Exception _ (.body resp)))}))
             post-binary! (fn [path ^bytes body-bytes]
                            (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port path)))
                                          (.header "Content-Type" "application/octet-stream")
                                          (.POST (HttpRequest$BodyPublishers/ofByteArray body-bytes))
                                          (.build))
                                  resp (.send http-client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                              {:status (.statusCode resp)
                               :body (try (json/read-str (.body resp)) (catch Exception _ (.body resp)))}))]
         (try
           (.createContext server "/relay/v1/send"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     body-bytes (.readAllBytes (.getRequestBody ex))
                                     max-cap (:max-payload-bytes @relay-atom)]
                                 (if (> (alength body-bytes) max-cap)
                                   (let [out (.getBytes (json/write-str {"ok" false "error" "payload-too-large"}) StandardCharsets/UTF_8)]
                                     (.sendResponseHeaders ex 413 (alength out))
                                     (with-open [os (.getResponseBody ex)] (.write os out)))
                                   (let [ct (str (or (.getFirst (.getRequestHeaders ex) "Content-Type") ""))
                                         json? (or (.contains (.toLowerCase ct) "application/json")
                                                   (and (pos? (alength body-bytes)) (= 0x7B (aget body-bytes 0))))
                                         m (when json? (json/read-str (String. body-bytes StandardCharsets/UTF_8)))
                                         env (if (map? m) (or (get m "envelope_hex") (get m "envelope") m) body-bytes)
                                         async? (boolean (and (map? m) (get m "async")))
                                         r (rpc/try-dispatch-relay-rpc-envelope env rpc-ctx {:async? async?})]
                                     (when (:replicate? r) (swap! replicated-count inc))
                                     (when (:enqueue-poll? r)
                                       (swap! poll-enqueued-count inc)
                                       (swap! relay-atom
                                              (fn [st]
                                                (:state (relay/enqueue-rpc-res-item
                                                         st (:sender r) (:rpc-res-bytes r)
                                                         (get-in r [:rpc-res :req-id]) 10000)))))
                                     (let [payload (if (:handled? r)
                                                     (cond-> {"ok" (boolean (get-in r [:rpc-res :ok?]))
                                                              "req_id" (get-in r [:rpc-res :req-id])}
                                                       (:inline? r) (assoc "rpc_res_hex" (:rpc-res-hex r))
                                                       (:enqueue-poll? r) (assoc "queued" true "async" true)
                                                       (get-in r [:rpc-res :error]) (assoc "error" (name (get-in r [:rpc-res :error]))))
                                                     {"ok" true})
                                           out (.getBytes (json/write-str payload) StandardCharsets/UTF_8)]
                                       (.sendResponseHeaders ex (int (or (:status r) 200)) (alength out))
                                       (with-open [os (.getResponseBody ex)] (.write os out))))))
                               (.close ex))))
           (.start server)

           ;; 1. One-shot :directory-lookup settles in 1 RTT via inline rpc_res_hex, 0 poll enqueue, 0 replication
           (let [req (rpc/make-rpc-req "dir-1" :directory-lookup {:name "bitecho.org/nexus"})
                 wire-bytes (fressian/encode-wire (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent)))
                 [st1 _] (rpc/reduce-rpc-client (rpc/init-rpc-client-state)
                                                {:type :send-req :req-id "dir-1" :op :directory-lookup :route :http :now-ms 1000 :timeout-ms 5000})
                 resp (post-binary! "/relay/v1/send" wire-bytes)
                 decoded (rpc/decode-rpc-res-wire (basalt/hex->bytes (get-in resp [:body "rpc_res_hex"])))
                 [st2 _] (rpc/reduce-rpc-client st1 {:type :recv-res :gen (:generation st1) :res decoded})]
             (is (= [200 true "bitecho.org/nexus" true 0 0]
                    [(:status resp) (:ok? decoded) (get-in decoded [:data :descriptor :uri])
                     (empty? (:pending st2)) @replicated-count @poll-enqueued-count])))

           ;; 2. M1: 192 KiB :blob-put via raw binary application/octet-stream fits <= 262144 (200); > 262144 fails closed (413)
           (let [put-req (rpc/make-rpc-req "put-192k" :blob-put {:bytes chunk-192k})
                 put-wire (fressian/encode-wire (env2-h/wrap-v2 put-req (:pubkey-hex agent) (:privkey-bytes agent)))
                 resp-put (post-binary! "/relay/v1/send" put-wire)
                 dec-put (rpc/decode-rpc-res-wire (basalt/hex->bytes (get-in resp-put [:body "rpc_res_hex"])))
                 resp-413 (post-binary! "/relay/v1/send" (byte-array 270000))]
             (is (= 200 (:status resp-put)))
             (is (true? (:ok? dec-put)))
             (is (= rpc/max-blob-chunk-bytes (get-in dec-put [:data :size_bytes])))
             (is (= 413 (:status resp-413))))

           ;; 3. Paid-read :blob-get-chunk (192 KiB): 402 without voucher, 200 with valid Spend-DAC
           (let [sample-cid (apply str (repeat 64 "a"))
                 req-no-v (rpc/make-rpc-req "blk-1" :blob-get-chunk {:cid sample-cid :offset 0 :length rpc/max-blob-chunk-bytes})
                 wire-no-v (fressian/encode-wire (env2-h/wrap-v2 req-no-v (:pubkey-hex agent) (:privkey-bytes agent)))
                 resp-402 (post-binary! "/relay/v1/send" wire-no-v)
                 req-v (rpc/make-rpc-req "blk-2" :blob-get-chunk {:cid sample-cid :offset 0 :length rpc/max-blob-chunk-bytes} valid-dac)
                 wire-v (fressian/encode-wire (env2-h/wrap-v2 req-v (:pubkey-hex agent) (:privkey-bytes agent)))
                 resp-200 (post-binary! "/relay/v1/send" wire-v)
                 dec-200 (rpc/decode-rpc-res-wire (basalt/hex->bytes (get-in resp-200 [:body "rpc_res_hex"])))]
             (is (= 402 (:status resp-402)))
             (is (= 200 (:status resp-200)))
             (is (true? (:ok? dec-200)))
             (is (= rpc/max-blob-chunk-bytes (alength ^bytes (get-in dec-200 [:data :bytes])))))

           ;; 4. M2: async? true enqueues canonical relay inbox item readable via relay/reduce-relay :relay-poll
           (let [req-async (rpc/make-rpc-req "cs-async-1" :chain-state {})
                 hex-async (basalt/bytes->hex (fressian/encode-wire (env2-h/wrap-v2 req-async (:pubkey-hex agent) (:privkey-bytes agent))))
                 resp-async (post-json! "/relay/v1/send" {"envelope_hex" hex-async "async" true})
                 poll-sig (relay/sign-poll-request (:privkey-bytes agent)
                                                   {:pubkey (:pubkey-hex agent)
                                                    :since-seq 0
                                                    :poll-epoch 50
                                                    :nonce "n-async-1"})
                 poll-res (relay/reduce-relay (assoc @relay-atom :finalized-epoch 50)
                                              {:type :relay-poll
                                               :pubkey (:pubkey-hex agent)
                                               :since-seq 0
                                               :nonce "n-async-1"
                                               :poll-epoch 50
                                               :current-epoch 50
                                               :signature poll-sig
                                               :now-ms 10050})
                 polled-items (get-in poll-res [:response "messages"])
                 polled-res (when-let [item (first polled-items)]
                              (rpc/decode-rpc-res-wire (basalt/hex->bytes (or (:envelope item) (get item "envelope")))))]
             (is (= [200 true nil true 1 "cs-async-1" 50]
                    [(:status resp-async) (get-in resp-async [:body "async"]) (get-in resp-async [:body "rpc_res_hex"])
                     (:ok? poll-res) (count polled-items) (:req-id polled-res) (get-in polled-res [:data :epoch])])))

           ;; 5. POST /rpc/v1 is retired (404)
           (let [resp-404 (post-json! "/rpc/v1" {"op" "chain-state"})]
             (is (= 404 (:status resp-404))))
           (finally
             (.stop server 0)))))))

#?(:clj
   (deftest wave-e-production-jvm-handle-relay-send-test
     (testing "Axiom H1 + L4 + Lumen M1: production bitecho.shell.http/handle-relay-send auto-builds JVM rpc-ctx against a real subnet-runtime"
       (let [agent (env2-h/gen-kp-hex)
             sid "bitecho.org/infra"
             sample-bytes (.getBytes "hello-wave-e-jvm-blob" StandardCharsets/UTF_8)
             sample-cid (basalt/bytes->hex (crypto/sha256 sample-bytes))
             dir-desc-json (json/write-str {"uri" "bitecho.org/nexus"
                                            "pubkey" (:pubkey-hex agent)
                                            "nickname" "nexus"})
             dir-bytes (.getBytes dir-desc-json StandardCharsets/UTF_8)
             dir-cid (basalt/bytes->hex (crypto/sha256 dir-bytes))
             store0 (core-data/init-blob-store {:max-bytes 1048576})
             store1 (:store (core-data/put-blob store0
                                                {:blob/cid sample-cid :blob/bytes sample-bytes :blob/media-type "text/plain"}
                                                {:subnet sid :now-ms 1000}))
             store2 (:store (core-data/put-blob store1
                                                {:blob/cid dir-cid :blob/bytes dir-bytes :blob/media-type "application/json"}
                                                {:subnet sid :now-ms 1000}))
             subnet-rt {:subnet-id sid
                        :subnet-atom (atom {:subnet-id sid
                                            :epoch 777
                                            :data {:blobs store2
                                                   :pointers {[sid "web/hello.txt"] {:pointer/subnet sid
                                                                                     :pointer/path "web/hello.txt"
                                                                                     :pointer/target sample-cid
                                                                                     :pointer/seq 1}
                                                              [sid "dir/bitecho.org/nexus"] {:pointer/subnet sid
                                                                                             :pointer/path "dir/bitecho.org/nexus"
                                                                                             :pointer/target dir-cid
                                                                                             :pointer/seq 1}}}})}
             relay-atom (atom (relay/init-relay-state {:rotation-registry (env2-h/rot-reg-for agent)}))
             waiters-atom (atom {})
             server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress server))
             http-client (HttpClient/newHttpClient)
             call-rpc! (fn [rpc-req]
                         (let [wire-bytes (fressian/encode-wire (env2-h/wrap-v2 rpc-req (:pubkey-hex agent) (:privkey-bytes agent)))
                               http-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/relay/v1/send")))
                                            (.header "Content-Type" "application/octet-stream")
                                            (.POST (HttpRequest$BodyPublishers/ofByteArray wire-bytes))
                                            (.build))
                               resp (.send http-client http-req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                               body (json/read-str (.body resp))]
                           {:status (.statusCode resp)
                            :body body
                            :res (when-let [hx (get body "rpc_res_hex")]
                                   (rpc/decode-rpc-res-wire (basalt/hex->bytes hx)))}))]
         (try
           (.createContext server "/relay/v1/send"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     req {:request/method :POST
                                          :request/path "/relay/v1/send"
                                          :request/headers {:header/content-type [(or (.getFirst (.getRequestHeaders ex) "Content-Type")
                                                                                      "application/octet-stream")]}}]
                                 (#'jvm-http/handle-relay-send ex req relay-atom waiters-atom {:current-epoch 777} subnet-rt)))))
           (.start server)

           ;; 1. :chain-state
           (let [{:keys [status res]} (call-rpc! (rpc/make-rpc-req "jvm-prod-1" :chain-state {}))]
             (is (= 200 status))
             (is (true? (:ok? res)))
             (is (= 777 (get-in res [:data :epoch])))
             (is (= "jvm" (get-in res [:data :runtime]))))

           ;; 2. :blob-get-chunk via infra/resolve-cid-blob!
           (let [{:keys [status res]} (call-rpc! (rpc/make-rpc-req "jvm-prod-2" :blob-get-chunk {:cid sample-cid :offset 0 :length 1024}))]
             (is (= 200 status))
             (is (true? (:ok? res)))
             (is (= "hello-wave-e-jvm-blob" (String. ^bytes (get-in res [:data :bytes]) StandardCharsets/UTF_8))))

           ;; 3. :pointer-get & :pointer-list via [:data :pointers [sid path]]
           (let [{s-get :status r-get :res} (call-rpc! (rpc/make-rpc-req "jvm-prod-3" :pointer-get {:subnet-id sid :path "web/hello.txt"}))
                 {s-list :status r-list :res} (call-rpc! (rpc/make-rpc-req "jvm-prod-4" :pointer-list {:subnet-id sid :prefix "web/"}))]
             (is (= 200 s-get))
             (is (= sample-cid (get-in r-get [:data :pointer :pointer/target])))
             (is (= 200 s-list))
             (is (= 1 (get-in r-list [:data :count]))))

           ;; 4. :directory-lookup via dir/<domain>/<nick> + infra/resolve-path-blob!
           (let [{:keys [status res]} (call-rpc! (rpc/make-rpc-req "jvm-prod-5" :directory-lookup {:name "bitecho.org/nexus"}))]
             (is (= 200 status))
             (is (true? (:ok? res)))
             (is (= (:pubkey-hex agent) (or (get-in res [:data :descriptor :pubkey])
                                            (get-in res [:data :descriptor "pubkey"])))))
           (finally
             (.stop server 0)))))))

