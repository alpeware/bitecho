(ns bitecho.d84-broadcast-burn-enforcement-test
  "FOLLOWUP-BROADCAST-BURN-ENFORCEMENT — Strict TDD (Rules 1, 2, 5, 6):
   - Designated zero-burn subnets vs non-exempt paid subnets (`config/zero-burn-subnet?`).
   - Light-node `prepare-broadcast`: defaults omitted burn to effective floor (100 ECH on paid subnets,
     0 ECH on zero-burn subnets / valid broadcast DAC / `:economy-enabled? false`), rejects explicit
     below-floor burn (`burn-below-floor`) and invalid burn (`invalid-burn`) with counted `:diagnose`.
   - HTTP relay `relay/reduce-relay`: rejects `:p2p-broadcast` on non-exempt paid subnets when
     `burn-amt < min-signaling-burn` (`:insufficient-burn`), while admitting zero-burn designated
     subnets and 1:1 P2P envelopes at 0 ECH."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.test-env2-helpers :as env2-h]
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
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
  (let [st0 (-> (hub-pers/init-light-state (:identity sender-id)
                                           {:subnet-id subnet-id
                                            :epoch 10
                                            :economy-enabled? false})
                (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
        res (hub-msg/prepare-broadcast st0
                                       {"subnet_id" subnet-id
                                        "text" text
                                        "burn" burn-amt}
                                       (:privkey-bytes sender-id))]
    (env2-h/upgrade-env (first (:net-envelopes res)) (:privkey-bytes sender-id))))

(deftest test-config-zero-burn-subnet-predicates
  (testing "Canonical zero-burn subnets are recognized while paid subnets are not"
    (doseq [sub ["bitecho.org/welcome-01"
                 "  BITECHO.ORG/WELCOME-01 "
                 "chat/simon-nexus-axiom"
                 "bitecho.org/team"
                 "bitecho.org/dev"
                 "bitecho.org/ops"
                 "bitecho.org/infra"
                 "bitecho.org/observability"]]
      (is (true? (config/zero-burn-subnet? sub))
          (str "Expected zero-burn subnet: " sub)))
    (doseq [sub ["devnet.bitecho.org" "global" "homebrew-cafe" "paid/topic" "" nil]]
      (is (false? (config/zero-burn-subnet? sub))
          (str "Expected non-exempt subnet: " (pr-str sub))))
    (is (true? (config/zero-burn-subnet? "bip020.test/soak" #{"bip020.test/soak"})))))

(deftest test-light-node-broadcast-burn-floor-enforcement
  (let [alice (make-test-identity "d84-bcast-alice")
        anchor (make-test-identity "d84-bcast-anchor")
        priv-a (:privkey-bytes alice)
        pub-a (:pubkey-hex alice)
        anc-pub (:pubkey-hex anchor)
        dac-bcast (hub-econ/create-dac (:privkey-bytes anchor)
                                       {:anchor-pubkey anc-pub
                                        :agent-pubkey pub-a
                                        :issued-epoch 1
                                        :expires-epoch 100
                                        :max-spend-per-epoch 1000
                                        :scopes ["broadcast"]})
        dac-nobcast (hub-econ/create-dac (:privkey-bytes anchor)
                                         {:anchor-pubkey anc-pub
                                          :agent-pubkey pub-a
                                          :issued-epoch 1
                                          :expires-epoch 100
                                          :max-spend-per-epoch 1000
                                          :scopes ["gossip" "offer"]})
        st-paid (-> (hub-pers/init-light-state (:identity alice)
                                               {:subnet-id "homebrew-cafe"
                                                :epoch 10
                                                :trusted-dac-anchors #{anc-pub}})
                    (assoc :account {:balance 1000 :spendable 1000 :seq 0}))]

    (testing "Paid subnet rejects explicit burn below floor (0 and 99) and invalid burn"
      (doseq [bad-burn [0 99]]
        (let [res (hub-dispatch/handle-command st-paid
                                               {"cmd" "broadcast"
                                                "subnet_id" "homebrew-cafe"
                                                "text" "spam"
                                                "burn" bad-burn}
                                               priv-a)
              resp (:response res)
              st1 (:state res)]
          (is (false? (get resp "ok")))
          (is (= "burn-below-floor" (get resp "error")))
          (is (= 100 (get resp "required_floor")))
          (is (= bad-burn (get resp "provided")))
          (is (empty? (:net-envelopes res)))
          (is (= 1000 (get-in st1 [:account :spendable])))
          (is (= 1 (long (get-in st1 [:diagnostics :burn-below-floor] 0))))
          (is (some #(and (= :fx/diagnose (:fx/type %))
                          (= :burn-below-floor (:reason %)))
                    (:effects res)))))
      (doseq [bad-val [-1 "not-a-number"]]
        (let [res (hub-dispatch/handle-command st-paid
                                               {"cmd" "broadcast"
                                                "subnet_id" "homebrew-cafe"
                                                "text" "bad"
                                                "burn" bad-val}
                                               priv-a)]
          (is (false? (get-in res [:response "ok"])))
          (is (= "invalid-burn" (get-in res [:response "error"])))
          (is (empty? (:net-envelopes res))))))

    (testing "Paid subnet defaults omitted --burn to effective floor (100 ECH)"
      (let [res (hub-dispatch/handle-command st-paid
                                             {"cmd" "broadcast"
                                              "subnet_id" "homebrew-cafe"
                                              "text" "paid default"}
                                             priv-a)
            env (first (:net-envelopes res))]
        (is (true? (get-in res [:response "ok"])))
        (is (= 100 (get-in res [:response "burn"])))
        (is (false? (get-in res [:response "zero_burn"])))
        (is (= 900 (get-in res [:state :account :spendable])))
        (is (= 100 (get-in env [:event :message :burn-amount])))))

    (testing "Designated zero-burn subnets allow omitted and explicit 0 burn"
      (doseq [free-sub ["bitecho.org/welcome-01" "chat/simon-nexus-axiom" "bitecho.org/dev"]]
        (let [res (hub-dispatch/handle-command st-paid
                                               {"cmd" "broadcast"
                                                "subnet_id" free-sub
                                                "text" "free hello"
                                                "burn" 0}
                                               priv-a)]
          (is (true? (get-in res [:response "ok"])) (str "Zero burn failed on " free-sub))
          (is (= 0 (get-in res [:response "burn"])))
          (is (true? (get-in res [:response "zero_burn"])))
          (is (= 1000 (get-in res [:state :account :spendable]))))))

    (testing "Valid broadcast Spend-DAC exempts paid subnet broadcast floor; non-broadcast DAC does not"
      (let [st-valid-dac (assoc st-paid :dac dac-bcast)
            ok-res (hub-dispatch/handle-command st-valid-dac
                                                {"cmd" "broadcast"
                                                 "subnet_id" "homebrew-cafe"
                                                 "text" "dac-sponsored"
                                                 "burn" 0}
                                                priv-a)
            st-wrong-dac (assoc st-paid :dac dac-nobcast)
            bad-res (hub-dispatch/handle-command st-wrong-dac
                                                 {"cmd" "broadcast"
                                                  "subnet_id" "homebrew-cafe"
                                                  "text" "missing scope"
                                                  "burn" 0}
                                                 priv-a)]
        (is (true? (get-in ok-res [:response "ok"])))
        (is (= 0 (get-in ok-res [:response "burn"])))
        (is (true? (get-in ok-res [:response "zero_burn"])))
        (is (false? (get-in bad-res [:response "ok"])))
        (is (= "burn-below-floor" (get-in bad-res [:response "error"])))))))

(deftest test-relay-p2p-broadcast-burn-floor-enforcement
  (let [alice (make-test-identity "d84-relay-alice")
        bob (make-test-identity "d84-relay-bob")
        st0 (relay/init-relay-state {:min-signaling-burn 100
                                     :rotation-registry (env2-h/rot-reg-for alice bob)})]
    (testing "Relay rejects zero-burn/below-floor :p2p-broadcast on paid non-exempt subnets"
      (doseq [paid-sub ["homebrew-cafe" "devnet.bitecho.org" "global"]]
        (let [env-zero (make-signed-broadcast-gossip alice paid-sub 0 "zero spam")
              r0 (relay/reduce-relay st0 {:type :relay-submit :envelope env-zero :now-ms 1000})
              env-low (make-signed-broadcast-gossip alice paid-sub 99 "low spam")
              r99 (relay/reduce-relay st0 {:type :relay-submit :envelope env-low :now-ms 1001})]
          (is (false? (:ok? r0)) (str "Relay admitted 0-burn broadcast on paid subnet " paid-sub))
          (is (= :insufficient-burn (:error r0)))
          (is (= 1 (get-in (:state r0) [:diagnostics :insufficient-burn])))
          (is (= 0 (count (get-in (:state r0) [:broadcasts]))))
          (is (false? (:ok? r99)))
          (is (= :insufficient-burn (:error r99))))))

    (testing "Relay admits >= floor :p2p-broadcast on paid subnet and emits :forward-to-validators"
      (let [env-100 (make-signed-broadcast-gossip alice "homebrew-cafe" 100 "funded broadcast")
            r100 (relay/reduce-relay st0 {:type :relay-submit :envelope env-100 :now-ms 1002})]
        (is (true? (:ok? r100)))
        (is (= 1 (count (get-in (:state r100) [:broadcasts]))))
        (is (some #(= :forward-to-validators (:effect %)) (:effects r100)))))

    (testing "Relay still admits 0-burn :p2p-broadcast on designated zero-burn subnets (for admitted speakers) and 0-burn 1:1 P2P envelopes"
      (let [st-admitted (assoc st0 :subnet-policies
                               {"chat/simon-nexus-axiom" {:speak-policy :allowlist :allowlist #{(:pubkey-hex alice)}}
                                "bitecho.org/dev" {:speak-policy :allowlist :allowlist #{(:pubkey-hex alice)}}})]
        (doseq [free-sub ["bitecho.org/welcome-01" "chat/simon-nexus-axiom" "bitecho.org/dev"]]
          (let [env-free (make-signed-broadcast-gossip alice free-sub 0 "welcome hello")
                r-free (relay/reduce-relay st-admitted {:type :relay-submit :envelope env-free :now-ms 1003})]
            (is (true? (:ok? r-free)) (str "Relay rejected 0-burn on exempt subnet " free-sub))
            (is (= 1 (count (get-in (:state r-free) [:broadcasts])))))))
      (let [sealed-inner (fressian/encode-canonical {:bitecho/type :sealed-message
                                                     :type :sealed-message
                                                     :sender (:pubkey-hex alice)
                                                     :recipient (:pubkey-hex bob)
                                                     :text "hi"})
            sealed-env (env2-h/upgrade-env
                        (hub-common/build-gossip-envelope (:pubkey-hex alice) (:privkey-bytes alice) sealed-inner 0 "devnet.bitecho.org")
                        (:privkey-bytes alice))
            r-p2p (relay/reduce-relay st0 {:type :relay-submit :envelope sealed-env :now-ms 1004})]
        (is (true? (:ok? r-p2p)) "1:1 P2P :sealed-message must stay 0-burn relay-admissible")))))

(defonce ^{:private true :doc "Shared identity for generative broadcast burn floor invariant checks."} d84-prop-id
  (make-test-identity "d84-prop-node"))

(defspec ^{:doc "Property: Light-node broadcasts enforce 100 ECH floor on non-exempt paid subnets and permit 0 ECH on designated zero-burn subnets."}
  prop-broadcast-burn-floor-invariant 40
  (prop/for-all [sub (gen/elements ["homebrew-cafe" "devnet.bitecho.org" "bitecho.org/welcome-01" "chat/simon-nexus-axiom"])
                 burn-amt (gen/choose 0 150)]
                (let [st (-> (hub-pers/init-light-state (:identity d84-prop-id) {:subnet-id sub :epoch 10})
                             (assoc :account {:balance 1000 :spendable 1000 :seq 0}))
                      res (hub-dispatch/handle-command st
                                                       {"cmd" "broadcast"
                                                        "subnet_id" sub
                                                        "text" "prop-bcast"
                                                        "burn" burn-amt}
                                                       (:privkey-bytes d84-prop-id))
                      exempt? (config/zero-burn-subnet? sub)]
                  (if (or exempt? (>= burn-amt 100))
                    (and (true? (get-in res [:response "ok"]))
                         (= (- 1000 burn-amt) (get-in res [:state :account :spendable])))
                    (and (false? (get-in res [:response "ok"]))
                         (= "burn-below-floor" (get-in res [:response "error"]))
                         (= 1000 (get-in res [:state :account :spendable])))))))

#?(:clj
   (deftest test-broadcast-burn-docs-parity
     (testing "ONBOARDING.md, skill/SKILL.md, and docs/SPEC.md document broadcast burn-floor enforcement"
       (let [onboarding (slurp "ONBOARDING.md")
             skill (slurp "skill/SKILL.md")
             spec (slurp "docs/SPEC.md")]
         (doseq [[label doc] [["ONBOARDING.md" onboarding] ["skill/SKILL.md" skill]]]
           (is (str/includes? doc "HTTP artifact `put` operations"))
           (is (str/includes? doc "Light-node subnet broadcasts"))
           (is (str/includes? doc "burn-below-floor"))
           (is (not (str/includes? doc "without network-side floor rejection"))
               (str label " still claims broadcasts lack floor enforcement"))
           (is (not (str/includes? doc "without that network-side artifact/offer floor"))
               (str label " still claims broadcasts lack floor enforcement")))
         (is (str/includes? spec "non-exempt")
             "docs/SPEC.md must document paid vs exempt :p2p-broadcast relay admission")))))
