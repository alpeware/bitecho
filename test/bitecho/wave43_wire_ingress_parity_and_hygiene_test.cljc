(ns bitecho.wave43-wire-ingress-parity-and-hygiene-test
  "Gate G-A (Wave 49b) updated suite (formerly Wave 43 wire-ingress parity):
   - Signed `:v 2` wire frames increment `:env2-rx-count` and surface in `hub-ops/exec-status`.
   - All `:v 1` agent wire frames (valid or tampered) unconditionally reject fail-closed with
     `:env2-v1-wire-retired`, incrementing `:env2-rejected-count` & `:env2-v1-wire-retired`.
   - Generative `test.check` invariant verifying exact conservation across `:v 2` and `:v 1` sequences."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.sieve.core :as sieve]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-seat
  [seed-str]
  (let [ed-kp (crypto/generate-keypair)
        ed-pk-hex (basalt/bytes->hex (:public-key ed-kp))
        ed-sk (:private-key ed-kp)
        dsa-prov (pqc/default-mldsa65-provider)
        dsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pid-res (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))
        pid (:principal-id pid-res)
        rot-reg {:aliases {ed-pk-hex pid}}]
    {:ed-pk-hex ed-pk-hex
     :ed-sk ed-sk
     :principal-id pid
     :mldsa-signer {:signer-alg :mldsa65
                    :principal-id pid
                    :signer-pk (:public-key dsa-kp)
                    :signer-sk (:private-key dsa-kp)
                    :dsa-provider dsa-prov}
     :rot-reg rot-reg}))

(defn- make-gossip-event
  [seat seq-n]
  (let [inner {:type :broadcast
               :subnet-id "chat/simon-nexus-axiom"
               :ciphertext "aabb"
               :nonce "ccdd"
               :key-epoch 2
               :suite-id "suite-v2-x25519-mlkem768-chacha20poly1305"
               :seq seq-n}
        payload-bs (fressian/encode-canonical inner)
        sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)]
    {:type :receive-gossip
     :subnet-id "chat/simon-nexus-axiom"
     :message (assoc sieve-msg :message-id (basalt/bytes->hex (crypto/sha256 payload-bs)))}))

(defn- make-v1-wire
  [seat seq-n]
  (let [env {:agent-pubkey (:ed-pk-hex seat)
             :event {:type :receive-offer-header :session-id (str "s-w43-" seq-n) :seq seq-n}
             :signature (basalt/hex->bytes (apply str (repeat 128 "0")))}]
    {:envelope env
     :bytes (fressian/encode-wire env)}))

(defn- make-v2-wire
  [seat seq-n]
  (let [w (core-mesh/wrap-agent-event-detailed
           (make-gossip-event seat seq-n) (:ed-pk-hex seat) (:ed-sk seat) nil
           {:envelope-v2-emit? true
            :mldsa65-signer (:mldsa-signer seat)
            :epoch (+ 360600 seq-n)})]
    (core-mesh/encode-agent-envelope-wire (:envelope w))))

(deftest d1-wire-ingress-v2-admit-and-v1-retired-parity-test
  (let [seat-a (make-test-seat "w43-seat-a")
        seat-b (make-test-seat "w43-seat-b")
        base-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                 :epoch 360600
                 :subscribed-subnets #{"chat/simon-nexus-axiom"}
                 :rotation-registry {:aliases (merge (:aliases (:rot-reg seat-a))
                                                     (:aliases (:rot-reg seat-b)))}}]
    (testing "Gate G-A: signed :v 2 increments :env2-rx-count; all :v 1 agent frames increment :env2-rejected-count & :env2-v1-wire-retired"
      (let [v1-a (make-v1-wire seat-a 1)
            st1 (:state (hub-wire/handle-wire-payload base-st (:bytes v1-a) 1798196001000))
            st2 (:state (hub-wire/handle-wire-payload st1 (make-v2-wire seat-b 2) 1798196003000))
            v1-b (make-v1-wire seat-b 3)
            st3 (:state (hub-wire/handle-wire-payload st2 (:bytes v1-b) 1798196004000))
            e2-status (get-in (hub-ops/exec-status st3 1798196005000) [:response "envelope_v2"])]
        (is (= 1 (long (get-in st1 [:diagnostics :env2-rejected-count] 0))))
        (is (= 1 (long (get-in st1 [:diagnostics :env2-v1-wire-retired] 0))))
        (is (= 1 (long (get-in st2 [:diagnostics :env2-rx-count] 0))))
        (is (= 2 (get e2-status "env2_rejected_count")))
        (is (= 2 (get e2-status "env2_v1_wire_retired_count")))
        (is (= 1 (get e2-status "env2_rx_count")))))))

(defspec ^{:doc "Generative invariant: :v2 admissions and :v1 retired rejections conserve exact counts across wire-ingress & exec-status."}
  prop-wire-ingress-v2-and-v1-retired-partition 20
  (let [seat-a (make-test-seat "w43-prop-a")
        seat-b (make-test-seat "w43-prop-b")
        v1-a (:bytes (make-v1-wire seat-a 1))
        v2-b (make-v2-wire seat-b 3)
        v1-b (:bytes (make-v1-wire seat-b 4))]
    (prop/for-all [ops (gen/vector (gen/elements [:v1-a :v2-b :v1-b]) 1 12)]
                  (let [init-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                                 :epoch 360600
                                 :subscribed-subnets #{"chat/simon-nexus-axiom"}
                                 :rotation-registry {:aliases (merge (:aliases (:rot-reg seat-a))
                                                                     (:aliases (:rot-reg seat-b)))}}
                        {:keys [st exp-ret exp-rx]}
                        (reduce
                         (fn [{:keys [st exp-ret exp-rx ts]} op]
                           (case op
                             :v1-a {:st (:state (hub-wire/handle-wire-payload st v1-a ts))
                                    :exp-ret (inc exp-ret) :exp-rx exp-rx :ts (+ ts 100)}
                             :v2-b {:st (:state (hub-wire/handle-wire-payload st v2-b ts))
                                    :exp-ret exp-ret :exp-rx (inc exp-rx) :ts (+ ts 100)}
                             :v1-b {:st (:state (hub-wire/handle-wire-payload st v1-b ts))
                                    :exp-ret (inc exp-ret) :exp-rx exp-rx :ts (+ ts 100)}))
                         {:st init-st :exp-ret 0 :exp-rx 0 :ts 1798196100000}
                         ops)
                        e2 (get-in (hub-ops/exec-status st 1798196200000) [:response "envelope_v2"])]
                    (and (= exp-rx (get e2 "env2_rx_count"))
                         (= exp-ret (get e2 "env2_rejected_count"))
                         (= exp-ret (get e2 "env2_v1_wire_retired_count")))))))
