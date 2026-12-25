(ns bitecho.wave43-wire-ingress-parity-and-hygiene-test
  "Wave 43 Option A Strict TDD suite (`Lumen 718 L4` + `D1` wire-ingress parity):
   - Authenticated `:v1` wire frames from unpinned peers increment `:env2-unpinned-v1-rx-count`
     in `[:diagnostics]` AND surface identically in `hub-ops/exec-status` (`env2_unpinned_v1_rx_count`),
     both when `:envelope-v2-pin-persist?` is `true` and when `false` (100% parity with browser
     `build-browser-env2-counters`).
   - Authenticated `:v2` -> authenticated `:v1` from a pinned peer increments
     `:env2-would-reject-downgrade-count` and does NOT increment `:env2-unpinned-v1-rx-count`.
   - Tampered / unauthenticated `:v1` frames NEVER increment `:env2-would-reject-downgrade-count`
     and NEVER increment `:env2-unpinned-v1-rx-count`.
   - Generative `test.check` invariant over arbitrary sequences of unpinned `:v1`, `:v2` pin,
     pinned `:v1` downgrade, and tampered `:v1` frames."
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
  (let [w (core-mesh/wrap-agent-event-detailed
           {:type :receive-offer-header :session-id (str "s-w43-" seq-n) :seq seq-n}
           (:ed-pk-hex seat) (:ed-sk seat) nil
           {:envelope-v2-emit? false :epoch (+ 360600 seq-n)})]
    {:envelope (:envelope w)
     :bytes (fressian/encode-wire (:envelope w))}))

(defn- make-v2-wire
  [seat seq-n]
  (let [w (core-mesh/wrap-agent-event-detailed
           (make-gossip-event seat seq-n) (:ed-pk-hex seat) (:ed-sk seat) nil
           {:envelope-v2-emit? true
            :mldsa65-signer (:mldsa-signer seat)
            :peer-id "https://ns1.bitecho.org/relay/v1"
            :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
            :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
            :epoch (+ 360600 seq-n)})]
    (core-mesh/encode-agent-envelope-wire (:envelope w))))

(deftest d1-wire-ingress-unpinned-v1-rx-count-parity-test
  (let [seat-a (make-test-seat "w43-seat-a")
        seat-b (make-test-seat "w43-seat-b")
        base-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                 :epoch 360600
                 :subscribed-subnets #{"chat/simon-nexus-axiom"}
                 :envelope-v2-read? true
                 :envelope-v2-emit? true
                 :rotation-registry {:aliases (merge (:aliases (:rot-reg seat-a))
                                                     (:aliases (:rot-reg seat-b)))}}]

    (testing "With :envelope-v2-pin-persist? true, authenticated unpinned :v1 bumps :env2-unpinned-v1-rx-count & exec-status; pinned :v2->:v1 bumps downgrade only; tampered :v1 bumps neither"
      (let [st0 (assoc base-st :envelope-v2-pin-persist? true)
            ;; 1. Unpinned authenticated :v1 from seat-a -> unpinned=1, downgrade=0
            v1-a (make-v1-wire seat-a 1)
            st1 (:state (hub-wire/handle-wire-payload st0 (:bytes v1-a) 1798196001000))
            ;; 2. Tampered :v1 from seat-a -> unpinned=1, downgrade=0 (no bump!)
            bad-v1 (fressian/encode-wire (assoc (:envelope v1-a) :signature (basalt/hex->bytes (apply str (repeat 128 "0")))))
            st2 (:state (hub-wire/handle-wire-payload st1 bad-v1 1798196002000))
            ;; 3. Authenticated :v2 from seat-b -> pins seat-b, rx=1, unpinned=1, downgrade=0
            st3 (:state (hub-wire/handle-wire-payload st2 (make-v2-wire seat-b 2) 1798196003000))
            ;; 4. Authenticated :v1 from pinned seat-b -> downgrade=1, unpinned stays 1!
            v1-b (make-v1-wire seat-b 3)
            st4 (:state (hub-wire/handle-wire-payload st3 (:bytes v1-b) 1798196004000))
            e2-status (get-in (hub-ops/exec-status st4 1798196005000) [:response "envelope_v2"])]
        (is (= 1 (long (get-in st1 [:diagnostics :env2-unpinned-v1-rx-count] 0))))
        (is (= 0 (long (get-in st1 [:diagnostics :env2-would-reject-downgrade-count] 0))))
        (is (= 1 (long (get-in st2 [:diagnostics :env2-unpinned-v1-rx-count] 0)))
            "Tampered :v1 MUST NOT bump :env2-unpinned-v1-rx-count")
        (is (= 1 (long (get-in st4 [:diagnostics :env2-unpinned-v1-rx-count] 0)))
            "Downgrade from pinned peer MUST NOT bump :env2-unpinned-v1-rx-count")
        (is (= 1 (long (get-in st4 [:diagnostics :env2-would-reject-downgrade-count] 0))))
        (is (= 1 (get e2-status "env2_unpinned_v1_rx_count")))
        (is (= 1 (get e2-status "env2_would_reject_downgrade_count")))
        (is (= 1 (get e2-status "env2_rx_count")))))

    (testing "With :envelope-v2-pin-persist? false, authenticated :v1 still tracks :env2-unpinned-v1-rx-count & surfaces in exec-status (browser parity)"
      (let [st0 (assoc base-st :envelope-v2-pin-persist? false)
            v1-a (make-v1-wire seat-a 10)
            st1 (:state (hub-wire/handle-wire-payload st0 (:bytes v1-a) 1798196010000))
            e2-status (get-in (hub-ops/exec-status st1 1798196011000) [:response "envelope_v2"])]
        (is (= 1 (long (get-in st1 [:diagnostics :env2-unpinned-v1-rx-count] 0))))
        (is (= 1 (get e2-status "env2_unpinned_v1_rx_count")))
        (is (= 0 (get e2-status "env2_would_reject_downgrade_count")))))))

(defspec ^{:doc "Generative invariant: authenticated unpinned :v1, pinned :v2->:v1 downgrade, and tampered :v1 partition cleanly across wire-ingress & exec-status."}
  prop-wire-ingress-unpinned-v1-and-downgrade-partition 20
  (let [seat-a (make-test-seat "w43-prop-a")
        seat-b (make-test-seat "w43-prop-b")
        v1-a (:bytes (make-v1-wire seat-a 1))
        bad-a (fressian/encode-wire (assoc (:envelope (make-v1-wire seat-a 2))
                                           :signature (basalt/hex->bytes (apply str (repeat 128 "0")))))
        v2-b (make-v2-wire seat-b 3)
        v1-b (:bytes (make-v1-wire seat-b 4))]
    (prop/for-all [ops (gen/vector (gen/elements [:v1-a :bad-a :v2-b :v1-b]) 1 12)]
                  (let [init-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                                 :epoch 360600
                                 :subscribed-subnets #{"chat/simon-nexus-axiom"}
                                 :envelope-v2-read? true
                                 :envelope-v2-emit? true
                                 :envelope-v2-pin-persist? true
                                 :rotation-registry {:aliases (merge (:aliases (:rot-reg seat-a))
                                                                     (:aliases (:rot-reg seat-b)))}}
                        {:keys [st exp-unp exp-dg exp-rx]}
                        (reduce
                         (fn [{:keys [st pinned-b? exp-unp exp-dg exp-rx ts]} op]
                           (case op
                             :v1-a {:st (:state (hub-wire/handle-wire-payload st v1-a ts))
                                    :pinned-b? pinned-b? :exp-unp (inc exp-unp) :exp-dg exp-dg :exp-rx exp-rx :ts (+ ts 100)}
                             :bad-a {:st (:state (hub-wire/handle-wire-payload st bad-a ts))
                                     :pinned-b? pinned-b? :exp-unp exp-unp :exp-dg exp-dg :exp-rx exp-rx :ts (+ ts 100)}
                             :v2-b {:st (:state (hub-wire/handle-wire-payload st v2-b ts))
                                    :pinned-b? true :exp-unp exp-unp :exp-dg exp-dg :exp-rx (inc exp-rx) :ts (+ ts 100)}
                             :v1-b {:st (:state (hub-wire/handle-wire-payload st v1-b ts))
                                    :pinned-b? pinned-b?
                                    :exp-unp (if pinned-b? exp-unp (inc exp-unp))
                                    :exp-dg (if pinned-b? (inc exp-dg) exp-dg)
                                    :exp-rx exp-rx :ts (+ ts 100)}))
                         {:st init-st :pinned-b? false :exp-unp 0 :exp-dg 0 :exp-rx 0 :ts 1798196100000}
                         ops)
                        e2 (get-in (hub-ops/exec-status st 1798196200000) [:response "envelope_v2"])]
                    (and (= exp-unp (long (get-in st [:diagnostics :env2-unpinned-v1-rx-count] 0)))
                         (= exp-dg (long (get-in st [:diagnostics :env2-would-reject-downgrade-count] 0)))
                         (= exp-unp (get e2 "env2_unpinned_v1_rx_count"))
                         (= exp-dg (get e2 "env2_would_reject_downgrade_count"))
                         (= exp-rx (get e2 "env2_rx_count")))))))
