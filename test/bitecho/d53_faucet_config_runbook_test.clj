(ns bitecho.d53-faucet-config-runbook-test
  "Strict-TDD generative + contract tests for GAP-FAUCET-CONFIG-RUNBOOK
   (post-02ee159 faucet config defaults, canonical invite hashing, and operator runbook)."
  (:require [bitecho.core.protocol.faucet :as faucet]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest build-faucet-invite-config-entry-generative-test
  (testing "canonical invite config entry never leaks plaintext and round-trips through init-faucet-state"
    (let [gen-code (gen/fmap (fn [s] (str "bitecho-alpha-" s))
                             (gen/not-empty gen/string-alphanumeric))
          res (tc/quick-check
               100
               (prop/for-all [code gen-code
                              exp (gen/one-of [(gen/return nil) (gen/choose 1000 500000)])
                              cap (gen/one-of [(gen/return nil) (gen/choose 1000 10000000)])
                              bps (gen/one-of [(gen/return nil) (gen/choose 1 10000)])]
                             (let [r (faucet/build-faucet-invite-config-entry
                                      {:invite-code code
                                       :expires-epoch exp
                                       :max-cap-ech cap
                                       :max-per-epoch-bps bps})
                                   expected-hash (faucet/hash-faucet-invite code)
                                   edn-str (pr-str (:edn-pair r))
                                   parsed (edn/read-string edn-str)
                                   [k v] parsed
                                   st (faucet/init-faucet-state {:invites {k v}})]
                               (and (:ok? r)
                                    (= expected-hash (:invite-hash r))
                                    (= expected-hash k)
                                    (= expected-hash (:invite-hash v))
                                    (false? (:revoked? v))
                                    (false? (:claimed? v))
                                    (not (str/includes? edn-str code))
                                    (= v (get-in st [:invites expected-hash]))))))]
      (is (:pass? res) (pr-str res))))

  (testing "blank invite code fails closed with counted :diagnose effect"
    (let [r (faucet/build-faucet-invite-config-entry {:invite-code "   "})]
      (is (false? (:ok? r)))
      (is (= :invalid-invite-code (:error r)))
      (is (some #(= :invalid-invite-code (:reason %)) (:effects r))))))

(deftest default-standalone-faucet-config-test
  (testing "safe standalone faucet defaults match init-faucet-state and post-02ee159 epoch sync"
    (let [cfg (faucet/default-standalone-faucet-config)
          st (faucet/init-faucet-state cfg)]
      (is (true? (:enabled? cfg)))
      (is (true? (:spend-dac-endpoint-enabled? cfg)))
      (is (= 15000 (:epoch-sync-interval-ms cfg)))
      (is (vector? (:validator-urls cfg)))
      (is (= 3 (count (:validator-urls cfg))))
      (is (= 1000000 (:spend-dac-max-cap-ech st)))
      (is (= 500 (:spend-dac-max-per-epoch-bps st)))
      (is (= 720 (:spend-dac-max-ttl-epochs st)))
      (is (= 100000000 (:epoch-spend-dac-cap-ech st)))
      (is (= {} (:invites st))))))

(deftest faucet-runbook-and-script-inventory-test
  (testing "GAP-FAUCET-CONFIG-RUNBOOK doc and invite-minting ops script exist with loud preconditions"
    (let [doc-f (io/file "docs/runbooks/faucet-invite-and-config.md")
          script-f (io/file "scripts/faucet-mint-invite.sh")]
      (is (.exists doc-f) "docs/runbooks/faucet-invite-and-config.md must exist")
      (is (.exists script-f) "scripts/faucet-mint-invite.sh must exist")
      (when (.exists doc-f)
        (let [doc-txt (slurp doc-f)]
          (is (str/includes? doc-txt "hash-faucet-invite"))
          (is (str/includes? doc-txt "/etc/bitecho-faucet/config.edn"))
          (is (str/includes? doc-txt "faucet-mint-invite.sh"))
          (is (str/includes? doc-txt "/healthz"))))
      (when (.exists script-f)
        (let [sh-txt (slurp script-f)]
          (is (str/includes? sh-txt "set -euo pipefail"))
          (is (str/includes? sh-txt "bitecho.core.protocol.faucet"))
          (is (str/includes? sh-txt "build-faucet-invite-config-entry")))))))
