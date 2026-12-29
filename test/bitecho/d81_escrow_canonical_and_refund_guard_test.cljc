(ns bitecho.d81-escrow-canonical-and-refund-guard-test
  "Follow-up hardening tests:
   1. Canonical escrow snapshot parity when :refund-reason is keyword vs string
      across relay.cljc (validator signer) and light_node/core.cljc (verifier).
   2. Local expiry guard on exec-refund-intent (spend --refund) matching
      state_machine.cljc consensus rules (payer requires current-epoch > expires-epoch;
      receiver voluntary refund allowed at any epoch; unknown local escrow allowed)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- test-id []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- jsonize-escrow
  "Simulates JSON wire roundtrip of an escrow map: keyword keys -> snake_case
   strings, keyword values -> string names (no leading colon)."
  [esc]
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

(deftest canonical-escrow-refund-reason-wire-parity-prop-test
  (testing "relay and light-node canonical escrow strings agree for keyword vs string :refund-reason"
    (let [val-id (test-id)
          payer-id (test-id)
          recv-id (test-id)
          res (tc/quick-check
               50
               (prop/for-all
                [eid (gen/fmap #(str "esc-" %) gen/nat)
                 amt (gen/choose 1 100000)
                 cr-ep (gen/choose 1 500)
                 delta (gen/choose 1 200)
                 settled-delta (gen/choose 0 50)
                 reason-kw (gen/elements [:timeout :receiver-voluntary])]
                (let [exp-ep (+ cr-ep delta)
                      settled-ep (+ exp-ep settled-delta)
                      kw-escrow {:escrow-id eid
                                 :payer (:pubkey-hex payer-id)
                                 :receiver (:pubkey-hex recv-id)
                                 :amount amt
                                 :deliverable-hash "deadbeef"
                                 :created-epoch cr-ep
                                 :expires-epoch exp-ep
                                 :status :refunded
                                 :settled-epoch settled-ep
                                 :refund-reason reason-kw}
                      str-escrow (jsonize-escrow kw-escrow)
                      base-snap {:validator-pubkey (:pubkey-hex val-id)
                                 :pubkey (:pubkey-hex payer-id)
                                 :finalized-epoch settled-ep
                                 :balance 10000
                                 :spendable 10000
                                 :seq 1
                                 :deps []
                                 :escrows [kw-escrow]
                                 :nonce "n-1"}
                      relay-kw-str (relay/canonical-chain-state-snapshot-str base-snap)
                      relay-json-str (relay/canonical-chain-state-snapshot-str (assoc base-snap :escrows [str-escrow]))
                      light-kw-str (hub-sync/canonical-chain-state-snapshot-str base-snap)
                      light-json-str (hub-sync/canonical-chain-state-snapshot-str (assoc base-snap :escrows [str-escrow]))
                      sig (basalt/bytes->hex (crypto/sign (:privkey-bytes val-id)
                                                          (fressian/utf8->bytes relay-kw-str)))
                      signed-json-snap (assoc base-snap
                                              :escrows [str-escrow]
                                              :signature sig)]
                  (and (= relay-kw-str relay-json-str)
                       (= relay-kw-str light-kw-str)
                       (= relay-kw-str light-json-str)
                       (= (name reason-kw)
                          (last (str/split (relay/canonical-escrow-entry-str kw-escrow) #":" -1)))
                       (not (str/includes? relay-kw-str (str ":::" (name reason-kw))))
                       (true? (:ok? (hub-sync/verify-chain-state-snapshot
                                     signed-json-snap
                                     {:trusted-validators [(:pubkey-hex val-id)]})))))))]
      (is (:pass? res) (pr-str res)))))

(deftest refund-intent-expiry-guard-prop-test
  (testing "payer refund-intent fails closed before expires-epoch, succeeds after; receiver voluntary refund always succeeds"
    (let [payer-id (test-id)
          recv-id (test-id)
          res (tc/quick-check
               50
               (prop/for-all
                [created-ep (gen/choose 1 500)
                 ttl (gen/choose 1 200)
                 offset (gen/choose -50 50)]
                (let [expires-ep (+ created-ep ttl)
                      current-ep (max 1 (+ expires-ep offset))
                      eid (str "esc-" created-ep "-" expires-ep)
                      escrow {:escrow-id eid
                              :payer (:pubkey-hex payer-id)
                              :receiver (:pubkey-hex recv-id)
                              :amount 250
                              :deliverable-hash "abcd"
                              :created-epoch created-ep
                              :expires-epoch expires-ep
                              :status :locked}
                      payer-state (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex payer-id)} {:epoch current-ep})
                                      (assoc :finalized-epoch current-ep
                                             :escrows {eid escrow}))
                      recv-state (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-id)} {:epoch current-ep})
                                     (assoc :finalized-epoch current-ep
                                            :escrows {eid escrow}))
                      payer-res (hub-dispatch/handle-command payer-state
                                                             {"cmd" "refund-intent" "escrow_id" eid}
                                                             (:privkey-bytes payer-id))
                      recv-res (hub-dispatch/handle-command recv-state
                                                            {"cmd" "refund-intent" "escrow_id" eid}
                                                            (:privkey-bytes recv-id))]
                  (and
                   ;; Receiver voluntary refund is ALWAYS permitted regardless of expiry
                   (true? (get-in recv-res [:response "ok"]))
                   (= "refund-submitted" (get-in recv-res [:response "status"]))
                   (= 1 (count (:net-envelopes recv-res)))
                   ;; Payer refund requires strictly current-ep > expires-ep
                   (if (> current-ep expires-ep)
                     (and (true? (get-in payer-res [:response "ok"]))
                          (= "refund-submitted" (get-in payer-res [:response "status"]))
                          (= 1 (count (:net-envelopes payer-res)))
                          (= :refund-submitted (get-in payer-res [:state :escrows eid :status])))
                     (and (false? (get-in payer-res [:response "ok"]))
                          (= "escrow-not-expired" (get-in payer-res [:response "error"]))
                          (= current-ep (get-in payer-res [:response "current_epoch"]))
                          (= expires-ep (get-in payer-res [:response "expires_epoch"]))
                          (empty? (:net-envelopes payer-res))
                          (= :locked (get-in payer-res [:state :escrows eid :status]))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "blind refund-intent for escrow not present in local :escrows still emits envelope"
    (let [payer-id (test-id)
          st (hub-pers/init-light-state {:pubkey (:pubkey-hex payer-id)} {:epoch 10})
          res (hub-dispatch/handle-command st
                                           {"cmd" "refund-intent" "escrow_id" "esc-unknown-1"}
                                           (:privkey-bytes payer-id))]
      (is (true? (get-in res [:response "ok"])))
      (is (= "refund-submitted" (get-in res [:response "status"])))
      (is (= 1 (count (:net-envelopes res)))))))
