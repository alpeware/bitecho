(ns bitecho.wave46-gate3-pin-enforce-wiring-test
  "Wave 46 (Finding G): Strict TDD RED-first generative tests verifying end-to-end
   Gate 3 `--envelope-v2-pin-enforce=true` wiring across flags, server_shared,
   hub/wire_ingress, and browser policy mirrors."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.http :as shell-http])
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.data.json :as json])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-64
  (gen/fmap (fn [v] (apply str v))
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-ed25519-spki-hex
  (gen/fmap #(str "302a300506032b6570032100" %) gen-hex-64))

(def ^:private gen-echp1-id
  (gen/fmap (fn [cs] (str "echp1" (apply str cs)))
            (gen/vector (gen/elements (seq "qpzry9x8gf2tvdw0s3jn54khce6mua7l")) 58)))

(def ^:private gen-epoch
  (gen/choose 100 500000))

(deftest prop-wave46-flags-policy-pin-enforce-wiring
  (testing "Rule 6 flag registry advertises --envelope-v2-pin-enforce as wired"
    (is (empty? flags/unwired-envelope-v2-pin-flags))
    (is (some #{"--envelope-v2-pin-enforce"} (flags/active-cli-flag-names))))
  (testing "Generative policy resolution & wire formatting for Gate 3 pin enforcement"
    (let [res (tc/quick-check
               20
               (prop/for-all [emit? gen/boolean
                              pin-persist? gen/boolean
                              pin-enforce? gen/boolean
                              via-ptr? gen/boolean]
                             (let [cli (if via-ptr?
                                         {}
                                         {:envelope-v2-emit? emit?
                                          :envelope-v2-pin-persist? pin-persist?
                                          :envelope-v2-pin-enforce? pin-enforce?})
                                   opts (if via-ptr?
                                          {:explicit-cli-keys #{}
                                           :config-pointer-override {:envelope-v2-emit? emit?
                                                                     :envelope-v2-pin-persist? pin-persist?
                                                                     :envelope-v2-pin-enforce? pin-enforce?}}
                                          {:explicit-cli-keys #{:envelope-v2-emit?
                                                                :envelope-v2-pin-persist?
                                                                :envelope-v2-pin-enforce?}})
                                   pol (flags/resolve-effective-envelope-v2-policy cli opts)]
                               (cond
                                 (and (or pin-enforce? pin-persist?) (not emit?))
                                 (and (false? (:ok? pol))
                                      (= :envelope-v2-pin-requires-emit (:error pol))
                                      (false? (:envelope-v2-pin-enforce? pol))
                                      (= :shadow-disabled (:pin-status pol)))

                                 pin-enforce?
                                 (let [echo (flags/build-security-flags-echo pol)
                                       wire (flags/security-flags->wire echo)]
                                   (and (true? (:ok? pol))
                                        (true? (:envelope-v2-pin-enforce? pol))
                                        (= :enforcing (:pin-status pol))
                                        (true? (:envelope-v2-pin-enforce? echo))
                                        (= :enforcing (:envelope-v2-pin-status echo))
                                        (true? (get wire "env2_pin_enforce"))
                                        (= "enforcing" (get wire "env2_pin_status"))))

                                 :else
                                 (let [echo (flags/build-security-flags-echo pol)
                                       wire (flags/security-flags->wire echo)
                                       exp-kw (if pin-persist? :shadow-active :shadow-disabled)
                                       exp-str (name exp-kw)]
                                   (and (true? (:ok? pol))
                                        (false? (:envelope-v2-pin-enforce? pol))
                                        (= exp-kw (:pin-status pol))
                                        (false? (get wire "env2_pin_enforce"))
                                        (= exp-str (get wire "env2_pin_status"))))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest prop-wave46-server-enforce-rejects-pinned-unicast-allows-unpinned-and-mixed-gossip
  (testing "Generative server-shared enforcement: rejects pinned v1 unicast (incl. alias), allows mixed gossip / unpinned / unpin-epoch / shadow"
    (let [res (tc/quick-check
               20
               (prop/for-all [legacy-pk gen-ed25519-spki-hex
                              pqc-pid gen-echp1-id
                              unpinned-pk gen-ed25519-spki-hex
                              ep gen-epoch]
                             (if (= legacy-pk unpinned-pk)
                               true
                               (let [rot-reg {:aliases {legacy-pk pqc-pid}}
                                     enf-pol {:pin-persist? true
                                              :pin-enforce? true
                                              :epoch ep
                                              :alias-registry rot-reg}
                                     sh-pol (assoc enf-pol :pin-enforce? false)
                                     unpin-pol (assoc enf-pol :unpin-epoch ep)
                                     m0 (server-shared/init-server-env2-metrics)
                         ;; 1. Pin pqc-pid via authenticated :rx-v2
                                     r-v2 (server-shared/record-server-env2-metric-detailed
                                           m0 {:type :rx-v2 :peer-id pqc-pid :authenticated? true} enf-pol)
                                     m1 (:metrics r-v2)
                         ;; 2. Shadow mode observes downgrade WITHOUT rejecting
                                     r-sh (server-shared/record-server-env2-metric-detailed
                                           m1 {:type :rx-v1 :peer-id legacy-pk :authenticated? true :event-type :sealed-message} sh-pol)
                         ;; 3. Enforce mode REJECTS pinned v1 unicast across rotated alias + bumps :env2-rejected-count
                                     r-enf (server-shared/record-server-env2-metric-detailed
                                            m1 {:type :rx-v1 :peer-id legacy-pk :authenticated? true :event-type :sealed-message} enf-pol)
                         ;; 4. Enforce mode ALLOWS mixed-subnet v1 gossip from same pinned peer
                                     r-gossip (server-shared/record-server-env2-metric-detailed
                                               m1 {:type :rx-v1 :peer-id legacy-pk :authenticated? true
                                                   :v1-mixed-subnet-gossip? true :subnet-id "chat/simon-nexus-axiom"
                                                   :event-type :receive-gossip} enf-pol)
                         ;; 5. Enforce mode ALLOWS unpinned v1 unicast (Browser /app/ seq 133 compatibility)
                                     r-unp (server-shared/record-server-env2-metric-detailed
                                            m1 {:type :rx-v1 :peer-id unpinned-pk :authenticated? true :event-type :sealed-message} enf-pol)
                         ;; 6. Unpin-epoch >= pinned epoch clears pin and ALLOWS v1 unicast
                                     r-unpin (server-shared/record-server-env2-metric-detailed
                                              m1 {:type :rx-v1 :peer-id legacy-pk :authenticated? true :event-type :sealed-message} unpin-pol)]
                                 (and (false? (:downgrade-rejected? r-v2))
                                      (false? (:downgrade-rejected? r-sh))
                                      (= 0 (:env2-rejected-count (:metrics r-sh)))
                                      (true? (:downgrade-rejected? r-enf))
                                      (= 1 (:env2-rejected-count (:metrics r-enf)))
                                      (= :env2-downgrade-rejected (get-in r-enf [:downgrade-diag :reason]))
                                      (true? (:downgrade-rejected? r-gossip))
                                      (= 1 (:env2-rejected-count (:metrics r-gossip)))
                                      (true? (:downgrade-rejected? r-unp))
                                      (= 1 (:env2-rejected-count (:metrics r-unp)))
                                      (true? (:downgrade-rejected? r-unpin))
                                      (= 1 (:env2-rejected-count (:metrics r-unpin))))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest prop-wave46-light-node-wire-ingress-enforces-pinned-unicast-downgrade
  (testing "Light-node hub/wire-ingress drops pinned v1 unicast fail-closed when :envelope-v2-pin-enforce? true"
    (let [kp-pinned (crypto/generate-keypair)
          pk-pinned (basalt/bytes->hex (:public-key kp-pinned))
          kp-unp (crypto/generate-keypair)
          pk-unp (basalt/bytes->hex (:public-key kp-unp))
          v1-pinned-env (core-mesh/wrap-agent-event
                         {:type :register-home-set :nodes []}
                         pk-pinned (:private-key kp-pinned))
          v1-unp-env (core-mesh/wrap-agent-event
                      {:type :register-home-set :nodes []}
                      pk-unp (:private-key kp-unp))
          v1-gossip-env (core-mesh/wrap-agent-event
                         {:type :receive-gossip :subnet-id "chat/simon-nexus-axiom"
                          :message {:payload {:type :p2p-broadcast :subnet-id "chat/simon-nexus-axiom" :seq 1}}}
                         pk-pinned (:private-key kp-pinned))
          [pinned-e2 _] (env2/record-shadow-pin-observation
                         (env2/init-peer-wire-caps {:pin-persist? true})
                         {:peer-id pk-pinned :wire-version :v2 :authenticated? true :epoch 500 :pin-persist? true})
          base-st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000000"
                   :epoch 501
                   :finalized-epoch 501
                   :envelope-v2-emit? true
                   :envelope-v2-pin-persist? true
                   :envelope-v2-pin-enforce? true
                   :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}
                   :env2-state pinned-e2
                   :diagnostics {}
                   :sessions {}}
          cbs {:check-wire-version-fn (fn [_] {:ok? true})
               :check-wire-format-fn (fn [_] {:ok? true})
               :effective-subscribed-subnets-fn (fn [_] #{"chat/simon-nexus-axiom"})
               :effective-skew-limit-fn (fn [_] 100)
               :enqueue-events-fn (fn [s _] s)
               :handle-peer-rpc-frame-fn (fn [s _ _] {:state s :net-envelopes [] :stdout-events []})
               :bump-peer-rpc-generation-fn (fn [s _] s)
               :retransmit-fn (fn [s _] {:state s :net-envelopes [] :stdout-events []})
               :dispatch-wire-payload-fn nil}
          res-pinned (hub-wire/handle-wire-payload base-st v1-pinned-env nil {:transport :relay} cbs)
          res-unp (hub-wire/handle-wire-payload base-st v1-unp-env nil {:transport :relay} cbs)
          res-gossip (hub-wire/handle-wire-payload base-st v1-gossip-env nil {:transport :relay} cbs)]
      (is (= 1 (get-in res-pinned [:state :diagnostics :env2-rejected-count])))
      (is (= "env2-downgrade-rejected" (get (first (:stdout-events res-pinned)) "reason")))
      (is (= 1 (long (or (get-in res-unp [:state :diagnostics :env2-rejected-count]) 0))))
      (is (= "env2-v1-wire-retired" (get (first (:stdout-events res-unp)) "reason")))
      (is (= 1 (long (or (get-in res-gossip [:state :diagnostics :env2-rejected-count]) 0))))
      (is (= "env2-downgrade-rejected" (get (first (:stdout-events res-gossip)) "reason"))))))

(deftest wave46-browser-policy-alignment-test
  (testing "Browser policy aligns with Gate 3 enforcing status while default stays shadow-disabled / emit=false"
    (let [def-pol (browser/resolve-browser-env2-policy {:light-state {}})
          enf-pol (browser/resolve-browser-env2-policy
                   {:light-state {:envelope-v2-emit? true
                                  :envelope-v2-pin-persist? true
                                  :envelope-v2-pin-enforce? true}
                    :explicit-env2-keys #{:envelope-v2-emit? :envelope-v2-pin-persist? :envelope-v2-pin-enforce?}})
          bad-pol (browser/resolve-browser-env2-policy
                   {:light-state {:envelope-v2-emit? false
                                  :envelope-v2-pin-enforce? true}
                    :explicit-env2-keys #{:envelope-v2-emit? :envelope-v2-pin-enforce?}})
          cnt (browser/build-browser-env2-counters
               {:envelope-v2-emit? true
                :envelope-v2-pin-persist? true
                :envelope-v2-pin-enforce? true})]
      (is (false? (:envelope-v2-emit? def-pol)))
      (is (false? (:envelope-v2-pin-enforce? def-pol)))
      (is (= "shadow-disabled" (:env2-pin-status def-pol)))
      (is (true? (:envelope-v2-pin-enforce? enf-pol)))
      (is (= "enforcing" (:env2-pin-status enf-pol)))
      (is (false? (:envelope-v2-pin-enforce? bad-pol)))
      (is (= :envelope-v2-pin-requires-emit (:policy-error bad-pol)))
      (is (= "enforcing" (get cnt "env2_pin_status"))))))

#?(:clj
   (deftest wave46-jvm-send-http-err-kvs-test
     (testing "Lumen 752 H1: send-http-err! handles 0, 2, and 4 extra key-value pairs cleanly without ClassCastException"
       (let [captured (atom [])]
         (with-redefs [shell-http/send-response (fn [_ resp] (swap! captured conj resp))]
           (#'shell-http/send-http-err! nil 403 "env2-downgrade-rejected")
           (#'shell-http/send-http-err! nil 403 "missing-pop-headers" "status" "rejected")
           (#'shell-http/send-http-err! nil 429 "too-many-client-waiters" "status" "rejected" "reason" "too-many-client-waiters"))
         (is (= [403 403 429] (mapv :response/status @captured)))
         (is (= {"ok" false "error" "env2-downgrade-rejected"}
                (json/read-str (:response/body (nth @captured 0)))))
         (is (= {"ok" false "error" "missing-pop-headers" "status" "rejected"}
                (json/read-str (:response/body (nth @captured 1)))))
         (is (= {"ok" false "error" "too-many-client-waiters" "status" "rejected" "reason" "too-many-client-waiters"}
                (json/read-str (:response/body (nth @captured 2)))))))))
