(ns bitecho.d87-chain-state-vdac-snapshot-test
  "BUG-CHAIN-STATE-VDAC-STRIP — Strict TDD (Rules 1, 2):
   Verifies `relay/normalize-verified-chain-state-snapshot` preserves `:vault-spend-dacs`
   across EDN/Fressian (keyword-keyed), HTTP JSON (string-keyed kebab-case), and snake_case
   representations while fail-closing on any signature or `:vault-spend-dacs` tampering."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [bitecho.shell.infra :as infra])
            #?(:clj [clojure.data.json :as json])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-validator-identity
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)
     :keypair kp}))

(defn- json-roundtrip
  [m]
  #?(:clj (json/read-str (json/write-str m))
     :cljs (js->clj (js/JSON.parse (js/JSON.stringify (clj->js m))))))

(defn- snapshot->snake-case-json-map
  [snap]
  (let [vdacs (when (seq (:vault-spend-dacs snap))
                (mapv (fn [d]
                        (cond-> {"dac_id" (:dac-id d)
                                 "vault_id" (:vault-id d)
                                 "holder_pubkey" (:holder-pubkey d)
                                 "max_per_epoch_bps" (:max-per-epoch-bps d)
                                 "issued_epoch" (:issued-epoch d)
                                 "expires_epoch" (:expires-epoch d)
                                 "revoked" (boolean (:revoked? d))}
                          (map? (:epoch-spent d))
                          (assoc "epoch_spent"
                                 (into {}
                                       (map (fn [[k v]] [(str k) v]))
                                       (:epoch-spent d)))))
                      (:vault-spend-dacs snap)))]
    (cond-> {"type" "chain-state-snapshot"
             "validator_pubkey" (:validator-pubkey snap)
             "pubkey" (:pubkey snap)
             "finalized_epoch" (:finalized-epoch snap)
             "balance" (:balance snap)
             "spendable" (:spendable snap)
             "seq" (:seq snap)
             "deps" (vec (:deps snap))
             "escrows" (vec (:escrows snap))
             "nonce" (:nonce snap)
             "signature" (:signature snap)}
      (seq vdacs)
      (assoc "vault_spend_dacs" vdacs))))

(def ^:private gen-non-empty-id
  (gen/fmap (fn [s] (str "id-" s))
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-epoch-spent
  (gen/map (gen/choose 1 500000) (gen/choose 0 100000) {:max-elements 3}))

(defn- gen-vdac
  [holder-pk]
  (gen/let [dac-id gen-non-empty-id
            vault-id gen-non-empty-id
            bps (gen/choose 1 10000)
            issued-ep (gen/choose 1 300000)
            delta-ep (gen/choose 1 50000)
            revoked? gen/boolean
            epoch-spent gen-epoch-spent]
    {:dac-id dac-id
     :vault-id vault-id
     :holder-pubkey holder-pk
     :max-per-epoch-bps bps
     :issued-epoch issued-ep
     :expires-epoch (+ issued-ep delta-ep)
     :epoch-spent epoch-spent
     :revoked? revoked?}))

(deftest prop-normalize-verified-chain-state-snapshot-vdacs-roundtrip-test
  (testing "Generative invariant: 0..N vault-spend-dacs pass normalize-verified-chain-state-snapshot across EDN, JSON, and snake_case JSON"
    (let [val-id (make-validator-identity)
          holder-id (make-validator-identity)
          holder-pk (:pubkey-hex holder-id)
          res (tc/quick-check
               40
               (prop/for-all [bal (gen/choose 0 1000000)
                              sq (gen/choose 0 500)
                              fin-ep (gen/choose 1 400000)
                              nonce gen/string-alphanumeric
                              vdacs (gen/vector (gen-vdac holder-pk) 0 4)]
                             (let [uniq-vdacs (vals (into {} (map (fn [d] [(:dac-id d) d]) vdacs)))
                                   vdac-map (into {} (map (fn [d] [(:dac-id d) d]) uniq-vdacs))
                                   st {:ledger {holder-pk {:balance bal :spendable bal :seq sq :deps []}}
                                       :last-executed-finalized-epoch fin-ep
                                       :escrows {}
                                       :vaults {}
                                       :vault-spend-dacs vdac-map}
                                   signed (core-mesh/build-validator-chain-state-snapshot st val-id holder-pk nonce)
                                   edn-norm (relay/normalize-verified-chain-state-snapshot signed)
                                   json-norm (relay/normalize-verified-chain-state-snapshot (json-roundtrip signed))
                                   snake-norm (relay/normalize-verified-chain-state-snapshot (snapshot->snake-case-json-map signed))
                                   expected-vdacs (when (seq uniq-vdacs)
                                                    (vec (sort-by :dac-id uniq-vdacs)))]
                               (and (some? signed)
                                    (some? edn-norm)
                                    (some? json-norm)
                                    (some? snake-norm)
                                    (= (relay/canonical-chain-state-snapshot-str signed)
                                       (relay/canonical-chain-state-snapshot-str edn-norm)
                                       (relay/canonical-chain-state-snapshot-str json-norm)
                                       (relay/canonical-chain-state-snapshot-str snake-norm))
                                    (= expected-vdacs
                                       (when (seq (:vault-spend-dacs edn-norm))
                                         (vec (sort-by :dac-id (:vault-spend-dacs edn-norm)))))
                                    (= expected-vdacs
                                       (when (seq (:vault-spend-dacs json-norm))
                                         (vec (sort-by :dac-id (:vault-spend-dacs json-norm)))))
                                    (= expected-vdacs
                                       (when (seq (:vault-spend-dacs snake-norm))
                                         (vec (sort-by :dac-id (:vault-spend-dacs snake-norm)))))))))]
      (is (:pass? res) (str "Property failed: " (pr-str res))))))

(deftest prop-tampering-vdac-fields-fails-verification-test
  (testing "Tampering with any signed vault-spend-dac field or stripping/injecting vdacs returns nil"
    (let [val-id (make-validator-identity)
          holder-id (make-validator-identity)
          holder-pk (:pubkey-hex holder-id)
          res (tc/quick-check
               25
               (prop/for-all [vdac (gen-vdac holder-pk)
                              fin-ep (gen/choose 1 400000)]
                             (let [st {:ledger {holder-pk {:balance 0 :spendable 0 :seq 0 :deps []}}
                                       :last-executed-finalized-epoch fin-ep
                                       :escrows {}
                                       :vaults {}
                                       :vault-spend-dacs {(:dac-id vdac) vdac}}
                                   signed (core-mesh/build-validator-chain-state-snapshot st val-id holder-pk "n-tamper")
                                   tampered-bps (assoc-in signed [:vault-spend-dacs 0 :max-per-epoch-bps]
                                                          (inc (:max-per-epoch-bps vdac)))
                                   tampered-revoked (assoc-in signed [:vault-spend-dacs 0 :revoked?]
                                                              (not (:revoked? vdac)))
                                   tampered-dac-id (assoc-in signed [:vault-spend-dacs 0 :dac-id]
                                                             (str (:dac-id vdac) "-evil"))
                                   tampered-vault-id (assoc-in signed [:vault-spend-dacs 0 :vault-id]
                                                               (str (:vault-id vdac) "-evil"))
                                   tampered-holder (assoc-in signed [:vault-spend-dacs 0 :holder-pubkey]
                                                             (str holder-pk "00"))
                                   tampered-issued (assoc-in signed [:vault-spend-dacs 0 :issued-epoch]
                                                             (inc (:issued-epoch vdac)))
                                   tampered-expires (assoc-in signed [:vault-spend-dacs 0 :expires-epoch]
                                                              (inc (:expires-epoch vdac)))
                                   stripped (dissoc signed :vault-spend-dacs)
                                   injected (update signed :vault-spend-dacs conj (assoc vdac :dac-id "vdac-injected"))]
                               (and (some? (relay/normalize-verified-chain-state-snapshot signed))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-bps))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-revoked))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-dac-id))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-vault-id))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-holder))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-issued))
                                    (nil? (relay/normalize-verified-chain-state-snapshot tampered-expires))
                                    (nil? (relay/normalize-verified-chain-state-snapshot stripped))
                                    (nil? (relay/normalize-verified-chain-state-snapshot injected))))))]
      (is (:pass? res) (str "Tamper property failed: " (pr-str res))))))

(deftest prism-faucet-vdac-snapshot-regression-test
  (testing "Prism exact snapshot shape (0 balance, 1 vdac-faucet-* with epoch-spent {}, revoked? false)"
    (let [val-id (make-validator-identity)
          prism-id (make-validator-identity)
          prism-pk (:pubkey-hex prism-id)
          faucet-vdac {:dac-id "vdac-faucet-prism-001"
                       :vault-id "vault-faucet-genesis"
                       :holder-pubkey prism-pk
                       :max-per-epoch-bps 500
                       :issued-epoch 285630
                       :expires-epoch 315630
                       :epoch-spent {}
                       :revoked? false}
          st {:ledger {prism-pk {:balance 0 :spendable 0 :seq 0 :deps []}}
              :last-executed-finalized-epoch 285631
              :escrows {}
              :vaults {}
              :vault-spend-dacs {(:dac-id faucet-vdac) faucet-vdac}}
          signed (core-mesh/build-validator-chain-state-snapshot st val-id prism-pk "prism-nonce-1")
          edn-norm (relay/normalize-verified-chain-state-snapshot signed)
          json-norm (relay/normalize-verified-chain-state-snapshot (json-roundtrip signed))
          snake-norm (relay/normalize-verified-chain-state-snapshot (snapshot->snake-case-json-map signed))]
      (is (some? signed))
      (is (some? edn-norm))
      (is (some? json-norm))
      (is (some? snake-norm))
      (is (= 0 (:balance json-norm)))
      (is (= 0 (:spendable json-norm)))
      (is (= [faucet-vdac] (:vault-spend-dacs edn-norm)))
      (is (= [faucet-vdac] (:vault-spend-dacs json-norm)))
      (is (= [faucet-vdac] (:vault-spend-dacs snake-norm)))
      (is (nil? (relay/normalize-verified-chain-state-snapshot nil)))
      (is (nil? (relay/normalize-verified-chain-state-snapshot "not-a-map")))
      (is (nil? (relay/normalize-verified-chain-state-snapshot (dissoc signed :signature))))
      #?(:clj
         (testing "JVM shell infra/normalize-http-chain-state-snapshot delegates cleanly to relay"
           (let [infra-fn @#'infra/normalize-http-chain-state-snapshot
                 infra-res (infra-fn (json-roundtrip signed))]
             (is (some? infra-res))
             (is (= [faucet-vdac] (:vault-spend-dacs infra-res)))))))))
