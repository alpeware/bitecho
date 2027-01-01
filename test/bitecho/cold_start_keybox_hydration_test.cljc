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
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.crypto :as crypto]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.identity :as hub-identity]
               [bitecho.hub.messaging :as hub-msg]
               [bitecho.hub.persistence :as hub-pers]
               [clojure.string :as str]
               [clojure.test :refer [deftest is testing]]
               #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
                  :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop]))

(defn- make-cold-state
  [sub-id known-epoch]
  (let [st (hub-pers/init-light-state {:pubkey-hex (basalt/bytes->hex (:public (crypto/generate-keypair)))} {:subnet-id sub-id})]
    (cond-> (dissoc st :keybox-keyring)
      known-epoch (assoc :balance 10000 :keybox-known-epochs {(str/lower-case (str/trim sub-id)) {:key-epoch known-epoch :min-key-epoch 1}}))))

(defspec ^{:doc "Generative: persisted :keybox-known-epochs prevents cleartext downgrade across restarts and triggers bounded keybox fetch"}
  cold-start-keybox-never-downgrades-to-cleartext-prop-test 40
  (prop/for-all [ep (gen/choose 1 50)
                 n (gen/choose 1 999)]
                (let [s (str "chat/team-" n)
                      st (make-cold-state s ep)
                      r (hub-msg/resolve-outbound-broadcast-epoch-key st s)
                      p (hub-common/fx-pending (hub-msg/prepare-broadcast st {"subnet_id" s "message" "hello" "now_ms" 1797720000000} nil {:now-ms 1797720000000}))
                      ffx (filter #(= :fetch-keybox-bundle (:action %)) (:effects p))
                      dfx (filter #(= :fx/diagnose (:fx/type %)) (:effects p))]
                  (= [:missing-key ep false "encrypted-broadcast-missing-key" true 10000 1 1 ep :outbound-missing-key]
                     [(:status r) (:key-epoch r) (:ok? p) (hub-common/fx-reply p "error") (empty? (hub-common/fx-envelopes p))
                      (:balance (:state p)) (count dfx) (count ffx) (:key-epoch (first ffx)) (:trigger (first ffx))]))))

(deftest cold-start-policy-encrypted-members-and-cleartext-subnet-parity-test
  (testing "Subnet with :confidentiality/mode :encrypted-members (even with :reject-cleartext? false) fails closed on cold start"
    (let [sub "chat/simon-nexus-axiom"
          st (-> (make-cold-state sub nil)
                 (assoc :subnet-policies {sub {:confidentiality/mode :encrypted-members :confidentiality/reject-cleartext? false :confidentiality/min-key-epoch 2}})
                 (dissoc :keybox-known-epochs))
          r (hub-msg/resolve-outbound-broadcast-epoch-key st sub)]
      (is (= [:missing-key 2] [(:status r) (:key-epoch r)]))))
  (testing "Unencrypted public subnet with neither :keybox-keyring nor :keybox-known-epochs still resolves nil (cleartext allowed)"
    (is (nil? (hub-msg/resolve-outbound-broadcast-epoch-key (make-cold-state "bitecho.org/welcome-01" nil) "bitecho.org/welcome-01")))))

(defspec ^{:doc "BIP-081-W7.2: Proactive boot/subscribe keybox hydration covers private-by-default & :extra-subnets, skips public/explicit-cleartext/already-ready."}
  prop-w7-2-keybox-boot-and-subscribe-hydration-invariants 30
  (prop/for-all [n (gen/choose 1 500)
                 pub-sub (gen/elements ["bitecho.org/welcome-01" "public/demo"])]
                (let [p (str "chat/circle-" n)
                      kp (crypto/generate-keypair)
                      st0 (dissoc (hub-pers/init-light-state {:pubkey-hex (basalt/bytes->hex (:public kp))} {})
                                  :keybox-keyring :keybox-known-epochs :subnet-policies)
                      f1 (:effects (hub-msg/plan-keybox-boot-hydration st0 {:now-ms 1000000 :extra-subnets [p pub-sub]}))
                      [_ f2] (hub-identity/exec-subscribe-subnets st0 {"subnets" [p pub-sub] "now_ms" 2000000})
                      f3 (:effects (hub-msg/plan-keybox-boot-hydration (assoc-in st0 [:subnet-policies p :confidentiality/mode] :public-cleartext) {:now-ms 3000000 :extra-subnets [p]}))
                      f4 (:effects (hub-msg/plan-keybox-boot-hydration (assoc-in st0 [:keybox-keyring :subnets p] {:current-key-epoch 1 :keys {1 {:epoch-master-key (crypto/sha256 (:public kp))}}}) {:now-ms 4000000 :extra-subnets [p]}))]
                  (and (= #{p} (set (map :subnet-id f1)))
                       (= #{p} (set (keep #(when (= :fetch-keybox-bundle (:action %)) (:subnet-id %)) f2)))
                       (empty? f3)
                       (empty? f4)))))
