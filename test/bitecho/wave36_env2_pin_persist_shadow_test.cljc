(ns bitecho.wave36-env2-pin-persist-shadow-test
  "Gate G-A (Wave 49b) updated regression suite (formerly Wave 36 shadow-pin tests):
   - Unconditional `:v 2` defaults at `t=0` (`:envelope-v2-read? true`, `:envelope-v2-emit? true`,
     `:envelope-v2-pin-enforce? true`, `env2_pin_status = \"enforcing\"`).
   - Rolling-upgrade backwards-compatibility: `--envelope-v2-pin-persist=true` is accepted as
     a deprecated no-op without failing policy resolution.
   - `hub/persistence` strictly strips any legacy `:env2-persisted-pins` on save.
   - `hub/wire-ingress` admits signed `:v 2` agent frames cleanly and unconditionally rejects
     `:v 1` agent wire frames fail-closed with `:env2-v1-wire-retired`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-persist]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.sieve.core :as sieve]
            [clojure.test :refer [deftest is testing]]))

(defn- make-rotated-seat []
  (let [ed (crypto/generate-keypair)
        ed-pk-hex (basalt/bytes->hex (:public ed))
        ed-sk (:private ed)
        prov (pqc/default-mldsa65-provider)
        mldsa-kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key mldsa-kp)))
        rot-rec (principal/sign-rotation-record
                 {:prev-principal-id ed-pk-hex
                  :prev-signer {:signer-alg :ed25519
                                :signer-pk (:public ed)
                                :signer-sk ed-sk}
                  :new-principal-id pid
                  :new-signer {:signer-alg :mldsa65
                               :signer-pk (:public-key mldsa-kp)
                               :signer-sk (:private-key mldsa-kp)}
                  :epoch 348000}
                 prov)
        _ (assert (:ok? rot-rec) (pr-str rot-rec))
        reg-res (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rot-rec) prov)
        _ (assert (:ok? reg-res) (pr-str reg-res))]
    {:ed-pk-hex ed-pk-hex
     :ed-sk ed-sk
     :principal-id pid
     :mldsa-signer {:signer-alg :mldsa65
                    :signer-pk (:public-key mldsa-kp)
                    :signer-sk (:private-key mldsa-kp)
                    :principal-id pid}
     :rot-reg (:registry reg-res)}))

(deftest wave36-flags-and-enforce-fail-closed-test
  (testing "Gate G-A (Wave 49b): defaults are unconditionally :v 2 enforcing; --envelope-v2-pin-persist=true is deprecated no-op"
    (let [parsed-def (flags/parse-envelope-v2-flags [])
          eff-def (flags/resolve-effective-envelope-v2-policy parsed-def {})
          wire-def (flags/security-flags->wire (flags/build-security-flags-echo eff-def))
          eff-compat (flags/resolve-effective-envelope-v2-policy
                      (flags/parse-envelope-v2-flags ["--envelope-v2-emit=true" "--envelope-v2-pin-persist=true"])
                      {})
          wire-compat (flags/security-flags->wire (flags/build-security-flags-echo eff-compat))]
      (is (true? (:ok? eff-def)))
      (is (true? (:envelope-v2-read? eff-def)))
      (is (true? (:envelope-v2-emit? eff-def)))
      (is (true? (:envelope-v2-pin-enforce? eff-def)))
      (is (= :enforcing (:pin-status eff-def)))
      (is (= "enforcing" (get wire-def "env2_pin_status")))
      (is (true? (get wire-def "env2_read")))
      (is (true? (get wire-def "env2_emit")))
      (is (true? (get wire-def "env2_pin_enforce")))
      (is (empty? flags/unwired-envelope-v2-pin-flags))
      (is (true? (:ok? eff-compat)))
      (is (true? (:envelope-v2-pin-enforce? eff-compat)))
      (is (= "enforcing" (get wire-compat "env2_pin_status"))))))

(deftest wave36-persistence-strips-legacy-pins-and-status-truth-test
  (testing "Gate G-A: hub/persistence always strips legacy :env2-persisted-pins and hub/ops renders enforcing status"
    (let [seat (make-rotated-seat)
          pid (:principal-id seat)
          [san _] (hub-persist/sanitize-core-state-for-persistence
                   {:pubkey (:ed-pk-hex seat)
                    :envelope-v2-emit? true
                    :env2-persisted-pins {:schema :env2-peer-pins/v1 :tier-b-pins {"p1" {:version :v2}}}})
          status-res (hub-ops/exec-status
                      {:pubkey (:ed-pk-hex seat)
                       :principal-id pid
                       :sig-alg :mldsa65
                       :diagnostics {:env2-rx-count 3 :env2-rejected-count 1 :env2-v1-wire-retired 1}}
                      1798076000000
                      {:connected? true :phase :open})
          resp (:response status-res)]
      (is (nil? (:env2-persisted-pins san)) "Gate G-A: shadow pins must never persist to disk")
      (is (= "enforcing" (get-in resp ["security_flags" "env2_pin_status"])))
      (is (true? (get-in resp ["security_flags" "env2_pin_enforce"])))
      (is (= 3 (get-in resp ["envelope_v2" "env2_rx_count"])))
      (is (= 1 (get-in resp ["envelope_v2" "env2_rejected_count"])))
      (is (= 1 (get-in resp ["envelope_v2" "env2_v1_wire_retired_count"]))))))

(deftest wave36-wire-ingress-v2-admit-and-v1-retired-e2e-test
  (testing "hub/wire-ingress admits signed :v 2 agent frames and unconditionally rejects :v 1 agent wire frames with :env2-v1-wire-retired"
    (let [seat (make-rotated-seat)
          inner-bcast {:bitecho/type :p2p-encrypted-broadcast
                       :subnet-id "chat/simon-nexus-axiom"
                       :sender (:ed-pk-hex seat)
                       :ciphertext "aabb"
                       :nonce "ccdd"
                       :key-epoch 2
                       :suite-id "suite-v2-x25519-mlkem768-chacha20poly1305"
                       :seq 1}
          payload-bs (fressian/encode-canonical inner-bcast)
          sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
          ev {:type :receive-gossip
              :subnet-id "chat/simon-nexus-axiom"
              :message (assoc sieve-msg :message-id (basalt/bytes->hex (crypto/sha256 payload-bs)))}
          w-v2 (core-mesh/wrap-agent-event-detailed
                ev (:ed-pk-hex seat) (:ed-sk seat) nil
                {:envelope-v2-emit? true
                 :mldsa65-signer (:mldsa-signer seat)
                 :epoch 348600})
          wire-v2 (core-mesh/encode-agent-envelope-wire (:envelope w-v2))
          st0 {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
               :epoch 348600
               :subscribed-subnets #{"chat/simon-nexus-axiom"}
               :rotation-registry (:rot-reg seat)}
          res-v2 (hub-wire/handle-wire-payload st0 wire-v2 1798076000000)
          st1 (:state res-v2)
          wire-v1 (fressian/encode-wire
                   {:agent-pubkey (:ed-pk-hex seat)
                    :event {:type :receive-offer-header :session-id "s-w36-retired" :seq 1}
                    :signature (basalt/hex->bytes (apply str (repeat 128 "0")))})
          res-v1 (hub-wire/handle-wire-payload st1 wire-v1 1798076005000)
          st2 (:state res-v1)]
      (is (= 1 (get-in st1 [:diagnostics :env2-rx-count])))
      (is (= 1 (get-in st2 [:diagnostics :env2-rejected-count])))
      (is (= 1 (get-in st2 [:diagnostics :env2-v1-wire-retired]))))))
