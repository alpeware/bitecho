(ns bitecho.cold-start-keybox-hydration-test
  "Strict-TDD generative & regression suite for cold-start keybox hydration
   (Vector seq 1268 restart observation):
   - After restart (when `:keybox-keyring` is stripped by persistence sanitizer),
     any subnet tracked in `:keybox-known-epochs` or `:subnet-policies` (`:encrypted-members`)
     MUST resolve as `:missing-key` (NEVER `nil` / cleartext downgrade) even when
     `:reject-cleartext?` is locally false.
   - `prepare-broadcast` MUST fail closed with `:encrypted-broadcast-missing-key` (zero
     burn deducted, zero cleartext envelopes emitted) AND emit a rate-limited
     `:http/fetch-keybox-bundle` effect to immediately hydrate the missing epoch key."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-cold-state
  [sub-id known-epoch]
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        st (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id sub-id})]
    (-> st
        (assoc :balance 10000
               :keybox-known-epochs {(str/lower-case (str/trim sub-id))
                                     {:key-epoch known-epoch :min-key-epoch 1}})
        (dissoc :keybox-keyring))))

(deftest cold-start-keybox-never-downgrades-to-cleartext-prop-test
  (testing "Generative: persisted :keybox-known-epochs prevents cleartext downgrade across restarts and triggers bounded keybox fetch"
    (let [res (tc/quick-check
               40
               (prop/for-all [ep (gen/choose 1 50)
                              suffix (gen/fmap #(str "chat/team-" %) (gen/choose 1 999))]
                             (let [st (make-cold-state suffix ep)
                                   resolved (hub-msg/resolve-outbound-broadcast-epoch-key st suffix)
                                   prep (hub-dispatch/prepare-broadcast-compat
                                         st
                                         {"subnet_id" suffix
                                          "message" "hello after restart"
                                          "now_ms" 1797720000000}
                                         {:now-ms 1797720000000})
                                   fetch-fx (filter #(= :http/fetch-keybox-bundle (:op %)) (:effects prep))
                                   diag-fx (filter #(= :fx/diagnose (:fx/type %)) (:effects prep))]
                               (and (= :missing-key (:status resolved))
                                    (= ep (:key-epoch resolved))
                                    (false? (:ok? prep))
                                    (= "encrypted-broadcast-missing-key" (get-in prep [:response "error"]))
                                    (empty? (:net-envelopes prep))
                                    (= 10000 (:balance (:state prep)))
                                    (= 1 (count diag-fx))
                                    (= 1 (count fetch-fx))
                                    (= ep (:key-epoch (first fetch-fx)))
                                    (= :outbound-missing-key (:trigger (first fetch-fx)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest cold-start-policy-encrypted-members-and-cleartext-subnet-parity-test
  (testing "Subnet with :confidentiality/mode :encrypted-members (even with :reject-cleartext? false) fails closed on cold start"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          sub "chat/simon-nexus-axiom"
          st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id sub})
                 (assoc :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                               :confidentiality/reject-cleartext? false
                                               :confidentiality/min-key-epoch 2}})
                 (dissoc :keybox-keyring :keybox-known-epochs))
          resolved (hub-msg/resolve-outbound-broadcast-epoch-key st sub)]
      (is (= :missing-key (:status resolved)))
      (is (= 2 (:key-epoch resolved)))))

  (testing "Unencrypted public subnet with neither :keybox-keyring nor :keybox-known-epochs still resolves nil (cleartext allowed)"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          sub "bitecho.org/welcome-01"
          st (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id sub})]
      (is (nil? (hub-msg/resolve-outbound-broadcast-epoch-key st sub))))))
