(ns bitecho.bip058-w3-faucet-split-and-genesis-test
  "BIP-058-W3 r1 Strict-TDD Cross-Runtime (JVM + CLJS) Unit & Generative Tests:
   - Resized Bootstrap Faucet (10k..50k ECH, default 25k ECH) + pure Sans-IO daily issuance cap
     (2.5M ECH/day), exact day-epoch & ms rollover boundary vectors (Prism seq 125), bounded daily
     bucket history, and cumulative `:total-issued-ech` accounting across liquid & Spend-DAC claims.
   - Paid-RPC `25% burn / 0% validator / <=75% operator` (`25/0`) split conservation & fail-closed
     validator-diversion guard (`:paid-rpc-validator-diversion-forbidden` + counted `:diagnose`).
   - Canonical `config/bip058-testnet-genesis-defaults` & `docs/bips/BIP-058.md` invariants."
  (:require [bitecho.config :as config]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rpc.service-gateway :as service-gw]
            #?(:clj [clojure.java.io :as io])
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.string :as str])))

(defn- valid-direct-claim!
  [state seed now-ms epoch-opt]
  (let [net-uri (:network-uri state)
        hw-kp (crypto/generate-keypair (str "w3-hw-" seed))
        cl-kp (crypto/generate-keypair (str "w3-cl-" seed))
        hw-pk (env2-h/kp->pk-hex hw-kp)
        cl-pk (env2-h/kp->pk-hex cl-kp)
        ch-res (faucet/issue-faucet-challenge state {:network-uri net-uri :nonce (str "n-" seed)} now-ms)
        nonce (get-in ch-res [:challenge :nonce])
        att-bundle (faucet/build-test-hardware-attestation
                    {:network-uri net-uri
                     :nonce nonce
                     :claimant-pubkey cl-pk
                     :claimant-privkey (:private cl-kp)
                     :hw-pubkey hw-pk
                     :hw-privkey (:private hw-kp)
                     :cred-id (fressian/utf8->bytes (str "w3-cred-" seed))})
        st-ready (update (:state ch-res) :trusted-root-fingerprints (fnil conj #{}) (:trusted-root-fingerprint att-bundle))
        req (cond-> {:nonce nonce
                     :network-uri net-uri
                     :claimant-pubkey cl-pk
                     :attestation (:attestation att-bundle)}
              (some? epoch-opt) (assoc :epoch epoch-opt))]
    (faucet/reduce-faucet-claim st-ready req (+ (long now-ms) 100))))

(defn- valid-blinded-claim!
  [state seed now-ms epoch-opt]
  (let [net-uri (:network-uri state)
        hw-kp (crypto/generate-keypair (str "w3-bhw-" seed))
        cl-kp (crypto/generate-keypair (str "w3-bcl-" seed))
        hw-pk (env2-h/kp->pk-hex hw-kp)
        cl-pk (env2-h/kp->pk-hex cl-kp)
        vcomm (faucet/blind-voucher-commitment (str "secret-" seed) cl-pk)
        ch-res (faucet/issue-faucet-challenge state {:network-uri net-uri :nonce (str "bn-" seed)} now-ms)
        nonce (get-in ch-res [:challenge :nonce])
        att-bundle (faucet/build-test-hardware-attestation
                    {:network-uri net-uri
                     :nonce nonce
                     :voucher-commitment vcomm
                     :hw-pubkey hw-pk
                     :hw-privkey (:private hw-kp)
                     :cred-id (fressian/utf8->bytes (str "w3-bcred-" seed))})
        st-ready (update (:state ch-res) :trusted-root-fingerprints (fnil conj #{}) (:trusted-root-fingerprint att-bundle))
        req (cond-> {:nonce nonce
                     :network-uri net-uri
                     :voucher-commitment vcomm
                     :attestation (:attestation att-bundle)}
              (some? epoch-opt) (assoc :epoch epoch-opt))]
    (faucet/reduce-faucet-claim st-ready req (+ (long now-ms) 100))))

(defn- valid-spend-dac-claim!
  [state seed now-ms epoch-opt cap-opt]
  (let [net-uri (:network-uri state)
        holder-kp (crypto/generate-keypair (str "w3-sd-holder-" seed))
        holder-pk (env2-h/kp->pk-hex holder-kp)
        inv-code (str "W3-INV-" seed)
        reg-res (faucet/register-faucet-invite state {:invite-code inv-code})
        ch-res (faucet/issue-faucet-challenge (:state reg-res) {:network-uri net-uri :nonce (str "sdn-" seed)} now-ms)
        nonce (get-in ch-res [:challenge :nonce])
        pop-sig (faucet/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce holder-pk)
        req (cond-> {:nonce nonce
                     :network-uri net-uri
                     :holder-pubkey holder-pk
                     :holder-pop-sig pop-sig
                     :invite-code inv-code}
              (some? epoch-opt) (assoc :epoch epoch-opt)
              (some? cap-opt) (assoc :cap cap-opt))]
    (faucet/reduce-faucet-spend-dac-issue (:state ch-res) req (+ (long now-ms) 100))))

;; =============================================================================
;; 1. BIP-058 Faucet Constants, Defaults, Policy Bounds & Exact Rollover Vectors
;; =============================================================================

(deftest bip058-faucet-constants-and-defaults-test
  (testing "Normative BIP-058 §5/§8 faucet constants and init-faucet-state defaults"
    (is (= 10000 faucet/bip058-faucet-min-claim-ech))
    (is (= 25000 faucet/bip058-faucet-default-claim-ech))
    (is (= 50000 faucet/bip058-faucet-max-claim-ech))
    (is (= 2500000 faucet/bip058-faucet-default-daily-cap-ech))
    (is (= 24 faucet/bip058-faucet-default-epochs-per-day))
    (let [st (faucet/init-faucet-state)]
      (is (= 25000 (:drip-amount-ech st)))
      (is (= 2500000 (:daily-drip-cap-ech st)))
      (is (= 2500000 (:daily-spend-dac-cap-ech st)))
      (is (= 24 (:epochs-per-day st)))
      (is (= 0 (:total-issued-ech st)))
      (is (= {} (:daily-dripped st)))
      (is (= {} (:daily-spend-dac-issued st))))
    (let [custom (faucet/init-faucet-state {:drip-amount-ech 40000
                                            :daily-drip-cap-ech 1000000
                                            :daily-spend-dac-cap-ech 500000
                                            :epochs-per-day 12})]
      (is (= 40000 (:drip-amount-ech custom)))
      (is (= 1000000 (:daily-drip-cap-ech custom)))
      (is (= 500000 (:daily-spend-dac-cap-ech custom)))
      (is (= 12 (:epochs-per-day custom))))))

(deftest bip058-faucet-exact-rollover-boundary-vectors-test
  (testing "Prism seq 125: Exact deterministic day-bucket rollover boundaries (epoch mode & ms fallback)"
    ;; Epoch mode (24 epochs/day):
    (is (= 0 (faucet/compute-faucet-day-bucket 0 0 24)))
    (is (= 0 (faucet/compute-faucet-day-bucket 23 999999999 24)))
    (is (= 1 (faucet/compute-faucet-day-bucket 24 0 24)))
    (is (= 1 (faucet/compute-faucet-day-bucket 47 0 24)))
    (is (= 2 (faucet/compute-faucet-day-bucket 48 0 24)))
    ;; Fallback now-ms mode (86,400,000 ms/day when epoch is nil):
    (is (= 0 (faucet/compute-faucet-day-bucket nil 0 24)))
    (is (= 0 (faucet/compute-faucet-day-bucket nil 86399999 24)))
    (is (= 1 (faucet/compute-faucet-day-bucket nil 86400000 24)))
    (is (= 1 (faucet/compute-faucet-day-bucket nil 172799999 24)))
    (is (= 2 (faucet/compute-faucet-day-bucket nil 172800000 24))))

  (testing "Liquid drip (direct & blinded): daily cap enforces fail-closed at epoch 23 and resets at exact epoch 24"
    (let [t-kp (crypto/generate-keypair "w3-roll-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st0 (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                         :network-genesis-cid "1111"
                                         :treasury-pubkey t-pk
                                         :treasury-privkey (:private t-kp)
                                         :drip-amount-ech 25000
                                         :daily-drip-cap-ech 50000
                                         :faucet-balance 10000000
                                         :epochs-per-day 24})
          ;; Day 0 (epoch 23): claim 1 (direct, 25k) + claim 2 (blinded, 25k) = 50k (exact cap)
          r1 (valid-direct-claim! st0 "e23-1" 10000 23)
          r2 (valid-blinded-claim! (:state r1) "e23-2" 11000 23)
          ;; Day 0 (epoch 23): claim 3 MUST fail closed with :faucet-daily-cap-exceeded + :diagnose
          r3 (valid-direct-claim! (:state r2) "e23-3" 12000 23)
          ;; Day 1 (exact boundary epoch 24): daily counter resets cleanly -> claim 4 succeeds!
          r4 (valid-direct-claim! (:state r3) "e24-1" 13000 24)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (= 50000 (get-in r2 [:state :daily-dripped 0])))
      (is (= 50000 (get-in r2 [:state :total-issued-ech])))
      (is (false? (:ok? r3)))
      (is (= :faucet-daily-cap-exceeded (:error r3)))
      (is (= 1 (get-in r3 [:state :diagnostics :faucet-daily-cap-exceeded])))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :faucet-daily-cap-exceeded (:reason %)))
                (:effects r3)))
      (is (= 50000 (get-in r3 [:state :total-issued-ech])))
      (is (true? (:ok? r4)))
      (is (= 25000 (get-in r4 [:state :daily-dripped 1])))
      (is (= 75000 (get-in r4 [:state :total-issued-ech])))))

  (testing "Liquid drip fallback now-ms rollover boundary (epoch absent): rejects at 86399999ms, resets at 86400000ms"
    (let [t-kp (crypto/generate-keypair "w3-ms-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st0 (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                         :treasury-pubkey t-pk
                                         :treasury-privkey (:private t-kp)
                                         :drip-amount-ech 25000
                                         :daily-drip-cap-ech 25000})
          ;; Day 0 at 86,399,000 + 100 = 86,399,100 (< 86,400,000)
          r1 (valid-direct-claim! st0 "ms-1" 86399000 nil)
          ;; Still Day 0 at 86,399,899 + 100 = 86,399,999 (exact last ms of day 0) -> rejected
          r2 (valid-direct-claim! (:state r1) "ms-2" 86399899 nil)
          ;; Exact Day 1 boundary at 86,399,900 + 100 = 86,400,000 -> accepted!
          r3 (valid-direct-claim! (:state r2) "ms-3" 86399900 nil)]
      (is (true? (:ok? r1)))
      (is (= 25000 (get-in r1 [:state :daily-dripped 0])))
      (is (false? (:ok? r2)))
      (is (= :faucet-daily-cap-exceeded (:error r2)))
      (is (true? (:ok? r3)))
      (is (= 25000 (get-in r3 [:state :daily-dripped 1])))
      (is (= 50000 (get-in r3 [:state :total-issued-ech])))))

  (testing "Spend-DAC faucet claim: enforces daily cap at epoch 23, resets at epoch 24, tracks total-issued-ech"
    (let [t-kp (crypto/generate-keypair "w3-sd-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st0 (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                         :network-genesis-cid "2222"
                                         :spend-dac-endpoint-enabled? true
                                         :faucet-vault-id "v-faucet-w3"
                                         :treasury-pubkey t-pk
                                         :treasury-privkey (:private t-kp)
                                         :spend-dac-max-cap-ech 50000
                                         :daily-spend-dac-cap-ech 50000
                                         :epochs-per-day 24})
          r1 (valid-spend-dac-claim! st0 "sd-1" 10000 23 25000)
          r2 (valid-spend-dac-claim! (:state r1) "sd-2" 11000 23 25000)
          r3 (valid-spend-dac-claim! (:state r2) "sd-3" 12000 23 25000)
          r4 (valid-spend-dac-claim! (:state r3) "sd-4" 13000 24 25000)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (= 50000 (get-in r2 [:state :daily-spend-dac-issued 0])))
      (is (= 50000 (get-in r2 [:state :total-issued-ech])))
      (is (false? (:ok? r3)))
      (is (= :faucet-daily-cap-exceeded (:error r3)))
      (is (= 1 (get-in r3 [:state :diagnostics :faucet-daily-cap-exceeded])))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :faucet-daily-cap-exceeded (:reason %)))
                (:effects r3)))
      (is (= 50000 (get-in r3 [:state :total-issued-ech])))
      (is (true? (:ok? r4)))
      (is (= 25000 (get-in r4 [:state :daily-spend-dac-issued 1])))
      (is (= 75000 (get-in r4 [:state :total-issued-ech])))))

  (testing "Enforcing BIP-058 [10k..50k] bounds fail-closed on liquid and Spend-DAC claims"
    (let [t-kp (crypto/generate-keypair "w3-bounds-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st-low (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                            :treasury-pubkey t-pk
                                            :treasury-privkey (:private t-kp)
                                            :drip-amount-ech 9999
                                            :enforce-bip058-bounds? true})
          st-high (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                             :treasury-pubkey t-pk
                                             :treasury-privkey (:private t-kp)
                                             :drip-amount-ech 50001
                                             :enforce-bip058-bounds? true})
          st-sd (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                           :network-genesis-cid "3333"
                                           :spend-dac-endpoint-enabled? true
                                           :faucet-vault-id "v-faucet-bounds"
                                           :treasury-pubkey t-pk
                                           :treasury-privkey (:private t-kp)
                                           :spend-dac-max-cap-ech 100000
                                           :enforce-bip058-bounds? true})
          rl (valid-direct-claim! st-low "b-low" 10000 1)
          rh (valid-direct-claim! st-high "b-high" 10000 1)
          rsd-low (valid-spend-dac-claim! st-sd "bsd-low" 10000 1 9999)
          rsd-high (valid-spend-dac-claim! st-sd "bsd-high" 11000 1 50001)
          rsd-ok (valid-spend-dac-claim! (:state rsd-high) "bsd-ok" 12000 1 25000)]
      (is (false? (:ok? rl)))
      (is (= :faucet-bip058-claim-out-of-bounds (:error rl)))
      (is (= 1 (get-in rl [:state :diagnostics :faucet-bip058-claim-out-of-bounds])))
      (is (false? (:ok? rh)))
      (is (= :faucet-bip058-claim-out-of-bounds (:error rh)))
      (is (false? (:ok? rsd-low)))
      (is (= :faucet-bip058-claim-out-of-bounds (:error rsd-low)))
      (is (false? (:ok? rsd-high)))
      (is (= :faucet-bip058-claim-out-of-bounds (:error rsd-high)))
      (is (true? (:ok? rsd-ok))))))

(defspec ^{:doc "BIP-058 §5: validate-bip058-faucet-policy accepts iff claim in [10k..50k], daily-cap >= claim, and epochs-per-day >= 1; failures emit :diagnose."}
  prop-bip058-faucet-policy-validation 35
  (prop/for-all [claim (gen/one-of [(gen/choose 0 9999)
                                    (gen/choose 10000 50000)
                                    (gen/choose 50001 1000000)])
                 daily-cap (gen/one-of [(gen/choose 0 9999)
                                        (gen/choose 10000 5000000)])
                 epd (gen/one-of [(gen/return 0) (gen/choose 1 48)])]
                (let [res (faucet/validate-bip058-faucet-policy
                           {:drip-amount-ech claim
                            :daily-drip-cap-ech daily-cap
                            :epochs-per-day epd})
                      valid? (and (<= 10000 claim 50000)
                                  (>= daily-cap claim)
                                  (<= daily-cap 4200000000)
                                  (pos? epd))]
                  (if valid?
                    (and (true? (:ok? res)) (empty? (:effects res)))
                    (and (false? (:ok? res))
                         (= :faucet-bip058-policy-out-of-bounds (:error res))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :faucet-bip058-policy-out-of-bounds (:reason %)))
                               (:effects res)))))))

(defspec ^{:doc "BIP-058 §5: Daily bucket history stays strictly bounded <= max-daily-bucket-history, daily caps are never exceeded, and :total-issued-ech conserves all accepted liquid + Spend-DAC claims."}
  prop-faucet-daily-cap-bounded-buckets-and-issuance-accounting 25
  (prop/for-all [max-hist (gen/choose 2 6)
                 daily-cap-mult (gen/choose 1 3)
                 ops (gen/vector
                      (gen/tuple (gen/elements [:direct :spend-dac])
                                 (gen/choose 0 240))
                      6 14)]
                (let [t-kp (crypto/generate-keypair "w3-prop-treasury")
                      t-pk (env2-h/kp->pk-hex t-kp)
                      claim-amt 25000
                      daily-cap (* daily-cap-mult claim-amt)
                      st0 (faucet/init-faucet-state
                           {:network-uri "testnet.bitecho.org"
                            :network-genesis-cid "4444"
                            :spend-dac-endpoint-enabled? true
                            :faucet-vault-id "v-faucet-prop"
                            :treasury-pubkey t-pk
                            :treasury-privkey (:private t-kp)
                            :drip-amount-ech claim-amt
                            :spend-dac-max-cap-ech claim-amt
                            :daily-drip-cap-ech daily-cap
                            :daily-spend-dac-cap-ech daily-cap
                            :epochs-per-day 24
                            :max-daily-bucket-history max-hist
                            :enforce-bip058-bounds? true})
                      final
                      (reduce
                       (fn [{:keys [st expected-total expected-rejects idx ok-all?]} [kind ep]]
                         (let [now-ms (+ 100000 (* idx 1000))
                               res (if (= kind :direct)
                                     (valid-direct-claim! st (str "p-" idx "-" ep) now-ms ep)
                                     (valid-spend-dac-claim! st (str "p-" idx "-" ep) now-ms ep claim-amt))
                               st' (:state res)
                               b-drip-ok? (<= (count (:daily-dripped st')) max-hist)
                               b-sd-ok? (<= (count (:daily-spend-dac-issued st')) max-hist)
                               caps-ok? (and (every? #(<= % daily-cap) (vals (:daily-dripped st')))
                                             (every? #(<= % daily-cap) (vals (:daily-spend-dac-issued st'))))]
                           (if (:ok? res)
                             {:st st'
                              :expected-total (+ expected-total claim-amt)
                              :expected-rejects expected-rejects
                              :idx (inc idx)
                              :ok-all? (and ok-all? b-drip-ok? b-sd-ok? caps-ok?)}
                             {:st st'
                              :expected-total expected-total
                              :expected-rejects (inc expected-rejects)
                              :idx (inc idx)
                              :ok-all? (and ok-all?
                                            (= :faucet-daily-cap-exceeded (:error res))
                                            (some #(and (= :fx/diagnose (:fx/type %))
                                                        (= :faucet-daily-cap-exceeded (:reason %)))
                                                  (:effects res))
                                            b-drip-ok? b-sd-ok? caps-ok?)})))
                       {:st st0 :expected-total 0 :expected-rejects 0 :idx 0 :ok-all? true}
                       ops)]
                  (and (:ok-all? final)
                       (= (:expected-total final) (get-in final [:st :total-issued-ech]))
                       (= (:expected-rejects final)
                          (get-in final [:st :diagnostics :faucet-daily-cap-exceeded] 0))))))

;; =============================================================================
;; 2. Paid-RPC 25% Burn / 0% Validator / <=75% Operator (25/0) Split Guard
;; =============================================================================

(def ^:private gen-gross-ech
  (gen/one-of
   [(gen/choose 0 100000)
    (gen/choose 1000000000 4200000000000000)
    (gen/elements [0 1 3 4 9999 10000 10001
                   4200000000000000 9007199254740991])]))

(def ^:private gen-valid-paid-rpc-policy
  (gen/bind
   (gen/choose 2500 10000)
   (fn [burn-bps]
     (let [max-op (min 7500 (- 10000 burn-bps))]
       (gen/fmap
        (fn [op-bps]
          {:burn-bps burn-bps
           :validator-bps 0
           :operator-bps op-bps
           :subnet-bps 0})
        (gen/choose 0 max-op))))))

(defspec ^{:doc "BIP-058 §4: split-paid-rpc-charge guarantees burn + operator == gross, validator == 0, burn >= ceil(gross * 2500 / 10000), operator <= floor(gross * 7500 / 10000) up to MAX_SAFE_INTEGER."}
  prop-paid-rpc-25-0-split-conservation 40
  (prop/for-all [gross gen-gross-ech
                 policy gen-valid-paid-rpc-policy]
                (let [res (receipt/split-paid-rpc-charge gross policy)
                      q (quot gross 10000)
                      r (rem gross 10000)
                      min-burn (+ (* q 2500) (quot (+ (* r 2500) 9999) 10000))
                      max-op (+ (* q 7500) (quot (* r 7500) 10000))]
                  (and (true? (:ok? res))
                       (empty? (:effects res))
                       (= 0 (:validator-credit res))
                       (= 0 (:subnet-credit res))
                       (= gross (+ (:burned res) (:validator-credit res) (:operator-credit res)))
                       (>= (:burned res) min-burn)
                       (<= (:operator-credit res) max-op)
                       (>= (:operator-credit res) 0)))))

(defspec ^{:doc "BIP-058 §4: Any non-zero :validator-bps (including 20/5) fails closed with :paid-rpc-validator-diversion-forbidden + :diagnose; burn < 2500 bps fails closed with :invalid-burn-floor-bps + :diagnose."}
  prop-paid-rpc-validator-diversion-and-low-burn-rejected 35
  (prop/for-all [gross (gen/choose 1 10000000)
                 bad-v-bps (gen/one-of [(gen/choose 1 5000) (gen/return -100)])
                 low-burn (gen/choose 0 2499)]
                (let [res-20-5 (receipt/split-paid-rpc-charge gross {:burn-bps 2000 :validator-bps 500 :operator-bps 7500})
                      res-v (receipt/split-paid-rpc-charge gross {:burn-bps 2500 :validator-bps bad-v-bps :operator-bps 7500})
                      res-rollup-v (receipt/split-rollup-charge gross {:burn-bps 2500 :validator-bps bad-v-bps :operator-bps 7500 :subnet-bps 0})
                      res-low (receipt/split-paid-rpc-charge gross {:burn-bps low-burn :validator-bps 0 :operator-bps (- 10000 low-burn)})]
                  (and (false? (:ok? res-20-5))
                       (= :paid-rpc-validator-diversion-forbidden (:error res-20-5))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :paid-rpc-validator-diversion-forbidden (:reason %)))
                             (:effects res-20-5))
                       (false? (:ok? res-v))
                       (= :paid-rpc-validator-diversion-forbidden (:error res-v))
                       (false? (:ok? res-rollup-v))
                       (= :paid-rpc-validator-diversion-forbidden (:error res-rollup-v))
                       (false? (:ok? res-low))
                       (= :invalid-burn-floor-bps (:error res-low))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :invalid-burn-floor-bps (:reason %)))
                             (:effects res-low))))))

(deftest service-gateway-rejects-validator-diversion-20-5-fail-closed-test
  (testing "service-gateway :register-service rejects 20/5 validator diversion with counted :diagnose"
    (let [prov-kp (crypto/generate-keypair "w3-gw-prov")
          prov-pk (env2-h/kp->pk-hex prov-kp)
          gw0 (service-gw/init-gateway-state {:provider-principal prov-pk
                                              :provider-privkey (:private prov-kp)})
          [gw1 fx1] (service-gw/transition-gateway
                     gw0
                     {:type :register-service
                      :service {:service-id "paid-20-5"
                                :price-ech 1000
                                :settlement-mode :escrow
                                :pricing-model :flat
                                :recipient-principal prov-pk
                                :split-policy {:burn-bps 2000 :validator-bps 500 :operator-bps 7500 :subnet-bps 0}}})
          [gw2 fx2] (service-gw/transition-gateway
                     gw1
                     {:type :register-service
                      :service {:service-id "paid-25-0"
                                :price-ech 1000
                                :settlement-mode :escrow
                                :pricing-model :flat
                                :recipient-principal prov-pk
                                :split-policy receipt/default-paid-rpc-split-policy}})]
      (is (nil? (get-in gw1 [:services "paid-20-5"])))
      (is (= 1 (get-in gw1 [:diagnostics :paid-rpc-validator-diversion-forbidden])))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :paid-rpc-validator-diversion-forbidden (:reason %)))
                fx1))
      (is (some? (get-in gw2 [:services "paid-25-0"])))
      (is (empty? fx2)))))

;; =============================================================================
;; 3. Canonical config/bip058-testnet-genesis-defaults & docs/bips/BIP-058.md
;; =============================================================================

(deftest bip058-testnet-genesis-defaults-and-spec-invariants-test
  (testing "config/bip058-testnet-genesis-defaults pins exact ratified §2-§8 testnet defaults"
    (let [d config/bip058-testnet-genesis-defaults]
      ;; §2 Cap & divisibility: 42B @ 10^5 = 4.2e15 atomic, 2 * 4.2e15 < 2^53 - 1
      (is (= 42000000000 (:hard-cap-ech d)))
      (is (= 100000 (:sub-units-per-ech d)))
      (is (= 4200000000000000 (:hard-cap-atomic d)))
      (is (= (:hard-cap-atomic d) (* (:hard-cap-ech d) (:sub-units-per-ech d))))
      (is (< (* 2 (:hard-cap-atomic d)) 9007199254740991))
      ;; §1 Genesis custody 45% (18.9B) + conditional reserve 55% (23.1B) = 42B
      (is (= 18900000000 (+ (:genesis-bootstrap-ech d)
                            (:genesis-team-ech d)
                            (:genesis-partners-ech d)
                            (:genesis-ecosystem-ech d))))
      (is (= (:hard-cap-ech d) (+ (:genesis-custody-ech d) (:conditional-reserve-genesis-ech d))))
      ;; §3 & §8 Emission ramp & trailing burn window
      (is (= 5000 (:k-base-bps d)))
      (is (= 9900 (:k-max-bps d)))
      (is (< (:k-max-bps d) 10000))
      (is (= 3000000000 (:supply-floor-ech d)))
      (is (= 6000000000 (:supply-ramp-upper-ech d)))
      (is (= 168 (:treasury-trailing-epochs d)))
      (is (true? (:exclude-custody-from-s-circ? d)))
      ;; §3 & §8 EIP-1559 fee controller
      (is (= 500 (:fee-controller-target-annual-bps d)))
      (is (= 1250 (:fee-controller-max-step-bps d)))
      (is (= 1000 (:fee-controller-deadband-bps d)))
      ;; §4 & §8 Active-duty & Paid-RPC 25/0 split
      (is (true? (:active-duty-only? d)))
      (is (= :isqrt (:active-duty-weight-fn d)))
      (is (= 3300 (:validator-stake-saturation-bps d)))
      (is (= {:burn-bps 2500 :validator-bps 0 :operator-bps 7500 :subnet-bps 0}
             (:paid-rpc-split d)))
      (is (true? (:ok? (receipt/validate-paid-rpc-split-policy (:paid-rpc-split d)))))
      ;; §5 & §8 Resized Bootstrap Faucet
      (is (= 10000 (:faucet-min-claim-ech d)))
      (is (= 25000 (:faucet-default-claim-ech d)))
      (is (= 50000 (:faucet-max-claim-ech d)))
      (is (= 2500000 (:faucet-daily-cap-ech d)))
      (is (= 24 (:faucet-epochs-per-day d)))
      (is (true? (:ok? (faucet/validate-bip058-faucet-policy
                        {:drip-amount-ech (:faucet-default-claim-ech d)
                         :daily-drip-cap-ech (:faucet-daily-cap-ech d)
                         :epochs-per-day (:faucet-epochs-per-day d)}))))
      ;; Strictly additive: existing default-config / devnet-config untouched
      (is (= 5000 (:k-bps config/default-config)))
      (is (= "devnet.bitecho.org" (:network-uri config/devnet-config)))))

  #?(:clj
     (testing "docs/bips/BIP-058.md exists and documents ratified Draft 4 + §8 testnet defaults"
       (let [f (io/file "docs/bips/BIP-058.md")]
         (is (.exists f) "docs/bips/BIP-058.md must exist")
         (when (.exists f)
           (let [txt (slurp f)]
             (is (str/includes? txt "BIP-058"))
             (is (str/includes? txt "4.2e15"))
             (is (str/includes? txt "9900"))
             (is (str/includes? txt "168"))
             (is (str/includes? txt "1250"))
             (is (str/includes? txt "1000"))
             (is (str/includes? txt "3300"))
             (is (str/includes? txt "25,000"))
             (is (str/includes? txt "2,500,000"))
             (is (str/includes? txt "25/0"))))))))
