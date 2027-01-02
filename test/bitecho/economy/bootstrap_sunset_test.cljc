(ns bitecho.economy.bootstrap-sunset-test
  "Strict-TDD generative and unit tests for epoch-duration-aware `:bootstrap-sunset-epoch`
   defaults, explicit override preservation, and `rebind-restored-state` stale-snapshot guardrails."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.treasury :as treasury]
            [bitecho.schema :as schema]
            [bitecho.state-machine :as sm]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private three-years-ms
  (* 26280 3600000))

(defspec ^{:doc "Property: For any epoch-length-ms in [1000..3600000], effective-bootstrap-sunset-epoch preserves >= 3y wall-clock duration with ceiling minimality."}
  effective-bootstrap-sunset-epoch-preserves-3y-duration-prop 100
  (prop/for-all [epoch-length-ms (gen/choose 1000 3600000)]
                (let [sunset (treasury/effective-bootstrap-sunset-epoch nil epoch-length-ms)]
                  (and (pos? sunset)
                       (>= (* sunset epoch-length-ms) three-years-ms)
                       (< (* (dec sunset) epoch-length-ms) three-years-ms)))))

(defspec ^{:doc "Property: Explicit positive :bootstrap-sunset-epoch overrides are always honored verbatim."}
  explicit-bootstrap-sunset-epoch-honored-verbatim-prop 100
  (prop/for-all [explicit (gen/choose 1 100000000)
                 epoch-length-ms (gen/choose 1000 3600000)]
                (and (= explicit (treasury/effective-bootstrap-sunset-epoch explicit epoch-length-ms))
                     (= explicit (treasury/effective-bootstrap-sunset-epoch
                                  {:bootstrap-sunset-epoch explicit
                                   :epoch-length-ms epoch-length-ms})))))

(deftest epoch-duration-aware-defaults-test
  (testing "Known epoch-length-ms scaling points"
    (is (and (= 26280 (treasury/effective-bootstrap-sunset-epoch nil 3600000))
             (= 9460800 (treasury/effective-bootstrap-sunset-epoch nil 10000))
             (= 7884000 (treasury/effective-bootstrap-sunset-epoch nil 12000))
             (= 26280 (treasury/effective-bootstrap-sunset-epoch nil nil))
             (= 9460800 (treasury/effective-bootstrap-sunset-epoch {:epoch-length-ms 10000}))
             (= 9460800 (treasury/effective-bootstrap-sunset-epoch {:tick-interval-ms 10000}))
             (= 7884000 (treasury/effective-bootstrap-sunset-epoch {:config {:epoch-length-ms 12000}}))
             (= 5 (treasury/effective-bootstrap-sunset-epoch 5 10000))))
    (is (= 100 (treasury/effective-bootstrap-sunset-epoch {:bootstrap-sunset-epoch 100 :epoch-length-ms 10000}))))

  (testing "Config presets preserve 1h mainnet default and scale 10s devnet/testnet presets"
    (is (and (= 26280 (:bootstrap-sunset-epoch schema/default-config))
             (= 26280 (:bootstrap-sunset-epoch schema/mainnet-config))
             (= 9460800 (:bootstrap-sunset-epoch schema/devnet-config))
             (= 9460800 (:bootstrap-sunset-epoch (schema/devnet-6-config)))
             (= 50 (:bootstrap-sunset-epoch (schema/devnet-6-config {:bootstrap-sunset-epoch 50})))
             (= 7884000 (:bootstrap-sunset-epoch (schema/devnet-6-config {:epoch-length-ms 12000})))
             (= 9460800 (:bootstrap-sunset-epoch schema/testnet-config))
             (= 9460800 (:bootstrap-sunset-epoch (schema/make-config {:epoch-length-ms 10000})))))
    (is (= 5 (:bootstrap-sunset-epoch (schema/make-config {:epoch-length-ms 10000 :bootstrap-sunset-epoch 5}))))))

(deftest devnet-ep-253600-does-not-burn-custody-test
  (let [custody-pk "echp1clyrykludlw6crqdmvq4ml6lggjq5gka2lxhqnq3nw0zas323pvq5ceqkf"
        bal 4200000000
        base-cfg (dissoc schema/default-config :bootstrap-sunset-epoch)]
    (testing "Treasury boundary at devnet ep 253600 with 10s epochs does NOT burn custody balance"
      (let [s0 (sm/init-state [] "node-1"
                              (assoc base-cfg
                                     :epoch-length-ms 10000
                                     :custody-pubkey custody-pk
                                     :genesis-ledger {custody-pk {:balance bal :seq 0 :deps []}}))
            s1 (sm/apply-epoch-treasury-boundary s0 253600)]
        (is (= bal (get-in s1 [:ledger custody-pk :balance])))
        (is (= 0 (:sunset-custody-burned s1)))))

    (testing "Explicit small :bootstrap-sunset-epoch override still burns at configured epoch"
      (let [s0 (sm/init-state [] "node-1"
                              (assoc base-cfg
                                     :epoch-length-ms 10000
                                     :bootstrap-sunset-epoch 5
                                     :custody-pubkey custody-pk
                                     :genesis-ledger {custody-pk {:balance bal :seq 0 :deps []}}))
            s1 (sm/apply-epoch-treasury-boundary s0 5)]
        (is (= 0 (get-in s1 [:ledger custody-pk :balance])))
        (is (= bal (:sunset-custody-burned s1)))))

    (testing "vault/apply-bootstrap-sunset respects epoch-length-ms scaling when sunset is unset"
      (let [v-state {:config {:epoch-length-ms 10000}
                     :sunset-custody-burned 0
                     :vaults {"v-boot" {:vault-id "v-boot"
                                        :custody-bucket :bootstrap
                                        :balance 100000
                                        :status :active}}}
            res (vault/apply-bootstrap-sunset v-state 253600)]
        (is (and (:ok? res)
                 (= 0 (:burned res))
                 (= 100000 (get-in res [:state :vaults "v-boot" :balance]))))
        (is (= :active (get-in res [:state :vaults "v-boot" :status])))))))

(defn- make-test-identity []
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))]
    {:node-id :node1
     :pubkey-hex pub-hex
     :keypair kp}))

(deftest rebind-restored-state-overwrites-stale-sunset-test
  (let [ident (make-test-identity)
        custody-pk "echp1clyrykludlw6crqdmvq4ml6lggjq5gka2lxhqnq3nw0zas323pvq5ceqkf"
        bal 4200000000
        loaded-state (-> (sm/init-state [] (:pubkey-hex ident)
                                        (assoc schema/default-config
                                               :epoch-length-ms 10000
                                               :tick-interval-ms 10000
                                               :bootstrap-sunset-epoch 26280
                                               :custody-pubkey custody-pk))
                         (assoc :bootstrap-sunset-epoch 26280
                                :custody-pubkey custody-pk
                                :ledger {custody-pk (account/map->AccountState {:balance bal :seq 0 :deps []})}))
        active-devnet-cfg {:node/id :node1
                           :network :devnet
                           :protocol {:epoch-length-ms 10000
                                      :tick-interval-ms 10000}
                           :cluster {:network :devnet
                                     :custody-pubkey custody-pk
                                     :nodes {:node1 {:pubkey (:pubkey-hex ident)}}}}
        explicit-cfg (assoc-in active-devnet-cfg [:protocol :bootstrap-sunset-epoch] 500000)]

    (testing "core/core-mesh/rebind-restored-state overwrites stale top-level and :config :bootstrap-sunset-epoch 26280"
      (let [rebound (core-mesh/rebind-restored-state loaded-state active-devnet-cfg ident)
            after-tick (sm/apply-epoch-treasury-boundary rebound 253600)]
        (is (and (= 9460800 (:bootstrap-sunset-epoch rebound))
                 (= 9460800 (get-in rebound [:config :bootstrap-sunset-epoch]))
                 (= bal (get-in after-tick [:ledger custody-pk :balance]))))
        (is (= 0 (:sunset-custody-burned after-tick)))))

    (testing "core/core-mesh/rebind-restored-state honors explicit :bootstrap-sunset-epoch override in active config"
      (let [rebound (core-mesh/rebind-restored-state loaded-state explicit-cfg ident)]
        (is (= 500000 (:bootstrap-sunset-epoch rebound)))
        (is (= 500000 (get-in rebound [:config :bootstrap-sunset-epoch])))))

    #?(:clj
       (testing "shell/core-mesh/rebind-restored-state overwrites stale top-level and :config :bootstrap-sunset-epoch 26280"
         (let [rebound (core-mesh/rebind-restored-state loaded-state active-devnet-cfg ident)
               after-tick (sm/apply-epoch-treasury-boundary rebound 253600)]
           (is (and (= 9460800 (:bootstrap-sunset-epoch rebound))
                    (= 9460800 (get-in rebound [:config :bootstrap-sunset-epoch]))
                    (= bal (get-in after-tick [:ledger custody-pk :balance]))))
           (is (= 0 (:sunset-custody-burned after-tick))))))

    #?(:clj
       (testing "shell/core-mesh/rebind-restored-state honors explicit :bootstrap-sunset-epoch override in active config"
         (let [rebound (core-mesh/rebind-restored-state loaded-state explicit-cfg ident)]
           (is (= 500000 (:bootstrap-sunset-epoch rebound)))
           (is (= 500000 (get-in rebound [:config :bootstrap-sunset-epoch]))))))))
