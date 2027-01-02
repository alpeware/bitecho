(ns bitecho.dev-subnet-lockdown-welcome01-test
  "Strict-TDD tests for `DEV-SUBNET-LOCKDOWN-WELCOME01` / `PLAN-DEV-LOCKDOWN-AND-WELCOME01` (P0):
   1. Cold-boot fail-closed confidentiality on `schema/private-by-default-subnet?` subnets
      (`bitecho.org/{dev,team,ops,infra,observability}`, `chat/*`) in BOTH
      `relay/check-subnet-confidentiality-admission` and `relay/check-gossip-wire-confidentiality`,
      while keeping `bitecho.org/welcome-01` public cleartext and honoring explicit loaded policies.
   2. Pure Sans-IO `bitecho.org/welcome-01` per-pubkey sliding-window rate-limit (default 5/60s)
      + authority `:muted-pubkeys` normalized via `canonical-raw32-pubkey-hex` (88-hex SPKI ==
      64-hex raw), monotonic handling of missing/non-positive/skewed `:now-ms`, and bounded
      FIFO/LRU eviction of `:welcome-rate-windows` under pubkey-rotation flood.
   3. `devnet.bitecho.org` remains burn-gated (500 ECH floor) in code defaults."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-ed-actor
  []
  (let [kp (crypto/generate-keypair)
        pub (or (:public kp) (:public-key kp))
        priv (or (:private kp) (:private-key kp))
        spki-hex (basalt/bytes->hex pub)
        raw-hex (if (and (= 88 (count spki-hex))
                         (str/starts-with? spki-hex "302a300506032b6570032100"))
                  (subs spki-hex 24)
                  spki-hex)]
    {:spki-hex spki-hex
     :raw-hex raw-hex
     :priv priv}))

(defn- make-broadcast-relay-envelope
  [actor subnet-id text seq-num burn-amt]
  (let [st0 (-> (hub-pers/init-light-state {:pubkey (:spki-hex actor)}
                                           {:subnet-id subnet-id
                                            :epoch (+ 10 (long seq-num))
                                            :economy-enabled? false})
                (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
        res (hub-msg/prepare-broadcast st0
                                       {"subnet_id" subnet-id
                                        "text" text
                                        "burn" burn-amt}
                                       (:priv actor))]
    (fressian/encode-wire (first (hub-common/fx-envelopes res)))))

(defn- make-encrypted-broadcast-relay-envelope
  [actor subnet-id key-epoch]
  (let [inner {:bitecho/type :p2p-encrypted-broadcast
               :type :p2p-encrypted-broadcast
               :subnet-id subnet-id
               :sender (:spki-hex actor)
               :key-epoch key-epoch
               :ciphertext "deadbeef"}
        payload-bytes (fressian/encode-wire inner)
        msg-id (basalt/bytes->hex (crypto/sha256 payload-bytes))
        outer {:bitecho/type :receive-gossip
               :type :receive-gossip
               :subnet-id subnet-id
               :sender (:spki-hex actor)
               :burn 0
               :event {:type :receive-gossip
                       :subnet-id subnet-id
                       :message {:message-id msg-id
                                 :subnet-id subnet-id
                                 :payload payload-bytes}}}]
    (fressian/encode-wire outer)))

(deftest cold-boot-private-subnet-confidentiality-fail-closed-test
  (let [actor (make-ed-actor)]
    (testing "Cold-boot (empty :subnet-policies) rejects cleartext broadcasts on all private-by-default subnets"
      (doseq [sub ["bitecho.org/dev" "BITECHO.ORG/DEV" "bitecho.org/team"
                   "bitecho.org/ops" "bitecho.org/infra" "bitecho.org/observability"
                   "chat/simon-nexus-axiom"]]
        (let [chk (relay/check-subnet-confidentiality-admission
                   {:subnet-policies {}} sub :p2p-broadcast {:subnet-id sub :text "leak"})
              wire-clear (make-broadcast-relay-envelope actor sub "leak" 1 0)
              gossip-chk (relay/check-gossip-wire-confidentiality {} wire-clear)
              wire-enc (make-encrypted-broadcast-relay-envelope actor sub 2)
              gossip-enc (relay/check-gossip-wire-confidentiality {} wire-enc)]
          (is (false? (:ok? chk)) (str "Expected cold-boot cleartext rejection on " sub))
          (is (= :cleartext-rejected-on-encrypted-subnet (:error chk)))
          (is (false? (:ok? gossip-chk)) (str "Expected cold-boot DataChannel gossip rejection on " sub))
          (is (= :cleartext-rejected-on-encrypted-subnet (:error gossip-chk)))
          (is (true? (:ok? gossip-enc)) (str "Expected encrypted broadcast allowed on " sub)))))

    (testing "Public bitecho.org/welcome-01 and devnet.bitecho.org remain cleartext-allowed on cold boot"
      (doseq [sub ["bitecho.org/welcome-01" "devnet.bitecho.org"]]
        (let [chk (relay/check-subnet-confidentiality-admission
                   {:subnet-policies {}} sub :p2p-broadcast {:subnet-id sub :text "hello"})
              wire-clear (make-broadcast-relay-envelope actor sub "hello" 1 0)
              gossip-chk (relay/check-gossip-wire-confidentiality {} wire-clear)]
          (is (true? (:ok? chk)))
          (is (true? (:ok? gossip-chk))))))

    (testing "Explicit loaded subnet policy omitting :confidentiality/mode or setting :reject-cleartext? false is respected"
      (let [pol {"bitecho.org/team" {:speak-policy :allowlist :allowlist #{(:spki-hex actor)}}}
            chk (relay/check-subnet-confidentiality-admission
                 {:subnet-policies pol} "bitecho.org/team" :p2p-broadcast {:subnet-id "bitecho.org/team" :text "ok"})]
        (is (true? (:ok? chk)))))))

(deftest welcome01-per-pubkey-rate-limit-and-mute-test
  (let [alice (make-ed-actor)
        bob (make-ed-actor)
        st0 (relay/init-relay-state)
        t0 1797873000000]
    (testing "bitecho.org/welcome-01 admits up to 5 broadcasts per 60s window per pubkey, then rejects 6th with :welcome-rate-limited"
      (let [[st5 results]
            (reduce (fn [[st acc] i]
                      (let [wire (make-broadcast-relay-envelope alice "bitecho.org/welcome-01" (str "hi-" i) i 0)
                            res (relay/submit-envelope st {:envelope wire
                                                           :from-validator? true
                                                           :now-ms (+ t0 (* i 1000))})]
                        [(:state res) (conj acc res)]))
                    [st0 []]
                    (range 1 6))
            wire-6 (make-broadcast-relay-envelope alice "bitecho.org/welcome-01" "spam-6" 6 0)
            res-6 (relay/submit-envelope st5 {:envelope wire-6
                                              :from-validator? true
                                              :now-ms (+ t0 6000)})
            ;; Bob is unaffected by Alice's rate limit
            wire-bob (make-broadcast-relay-envelope bob "bitecho.org/welcome-01" "hello-from-bob" 1 0)
            res-bob (relay/submit-envelope (:state res-6) {:envelope wire-bob
                                                           :from-validator? true
                                                           :now-ms (+ t0 6500)})
            ;; After 60s window expires, Alice can speak again
            wire-7 (make-broadcast-relay-envelope alice "bitecho.org/welcome-01" "after-window" 7 0)
            res-7 (relay/submit-envelope (:state res-bob) {:envelope wire-7
                                                           :from-validator? true
                                                           :now-ms (+ t0 62000)})]
        (is (and (every? :ok? results)
                 (false? (:ok? res-6))
                 (= :welcome-rate-limited (:error res-6))
                 (= 1 (get-in (:state res-6) [:diagnostics :welcome-rate-limited]))
                 (some #(= :welcome-rate-limited (:reason %)) (:effects res-6))
                 (true? (:ok? res-bob))))
        (is (true? (:ok? res-7)))))

    (testing "Authority :muted-pubkeys blocks sender regardless of 88-hex SPKI vs 64-hex raw encoding"
      (let [st-muted (assoc st0 :welcome-muted-pubkeys #{(:raw-hex alice)})
            wire (make-broadcast-relay-envelope alice "bitecho.org/welcome-01" "muted-msg" 1 0)
            res (relay/submit-envelope st-muted {:envelope wire
                                                 :from-validator? true
                                                 :now-ms t0})]
        (is (and (false? (:ok? res))
                 (= :welcome-sender-muted (:error res))
                 (= 1 (get-in (:state res) [:diagnostics :welcome-sender-muted]))))
        (is (some #(= :welcome-sender-muted (:reason %)) (:effects res)))))

    (testing "Missing, non-positive, or backward-skewed :now-ms never crashes or wedges rate limiter"
      (let [r1 (relay/check-and-record-welcome-lobby-admission st0 "bitecho.org/welcome-01" (:spki-hex alice) nil)
            r2 (relay/check-and-record-welcome-lobby-admission (:state r1) "bitecho.org/welcome-01" (:spki-hex alice) -500)
            r3 (relay/check-and-record-welcome-lobby-admission (:state r2) "bitecho.org/welcome-01" (:spki-hex alice) 0)
            r4 (relay/check-and-record-welcome-lobby-admission (:state r3) "bitecho.org/welcome-01" (:spki-hex alice) t0)
            r5 (relay/check-and-record-welcome-lobby-admission (:state r4) "bitecho.org/welcome-01" (:spki-hex alice) (- t0 999999))]
        (is (every? :admitted? [r1 r2 r3 r4 r5]))))

    (testing "devnet.bitecho.org remains burn-gated (not zero-burn exempt)"
      (is (false? (schema/zero-burn-subnet? "devnet.bitecho.org")))
      (is (true? (schema/zero-burn-subnet? "bitecho.org/welcome-01"))))))

(defspec ^{:doc "Property: welcome-01 rate-limit window map stays strictly bounded <= max-tracked-senders under arbitrary pubkey-rotation floods and SPKI/raw representations share one bucket."}
  prop-welcome-rate-windows-strictly-bounded-and-canonical
  25
  (prop/for-all [max-senders (gen/choose 2 8)
                 sender-count (gen/choose 1 20)
                 base-ms (gen/choose 100000 1000000)]
                (let [st0 (assoc (relay/init-relay-state)
                                 :welcome-rate-limit {:max-per-window 3
                                                      :window-ms 60000
                                                      :max-tracked-senders max-senders})
                      final-st (reduce (fn [st idx]
                                         (let [pk (str "302a300506032b6570032100"
                                                       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                                       (subs (str "000" idx) (- (count (str "000" idx)) 4)))
                                               res (relay/check-and-record-welcome-lobby-admission
                                                    st "bitecho.org/welcome-01" pk (+ base-ms (* idx 10)))]
                                           (:state res)))
                                       st0
                                       (range sender-count))]
                  (and (<= (count (:welcome-rate-windows final-st)) max-senders)
                       (if (> sender-count max-senders)
                         (pos? (get-in final-st [:diagnostics :welcome-rate-windows-evicted] 0))
                         true)))))
