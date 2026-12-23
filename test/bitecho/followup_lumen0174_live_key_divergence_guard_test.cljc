(ns bitecho.followup-lumen0174-live-key-divergence-guard-test
  "Strict-TDD tests for `FOLLOWUP-LUMEN0174-LIVE-KEY-DIVERGENCE-GUARD` (`MILESTONE-TESTNET` P0):
   Verifies fail-closed divergence detection, zero silent key substitution, and counted
   `:diagnose` emission when derived/cached `:live-mldsa65` key material diverges from rotated
   on-chain `[:light-state :principal-id]` across both JVM (`shell.browser`) and CLJS
   (`browser-main/hydrate-browser-live-mldsa65!` & `get-status`)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer [deftest is testing async]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.shell.browser :as browser]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.crypto.key-provider :as kp])
            #?(:cljs [bitecho.webauthn :as webauthn])
            #?(:cljs [goog.object :as gobj])))

(defn- deterministic-dsa-pair
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "lumen0174|" label)))
        res (pqc/mldsa65-keygen-deterministic seed)
        pk-hex (str/lower-case (basalt/bytes->hex (:public-key res)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk-hex))]
    {:seed seed
     :principal-id pid
     :live {:mldsa65-pk-hex pk-hex
            :mldsa65-privkey-bytes (:private-key res)}}))

(deftest shell-browser-live-mldsa65-divergence-guard-test
  (let [k1 (deterministic-dsa-pair "primary")
        k2 (deterministic-dsa-pair "rotated-prf")
        ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|ed"))
        ed-kp (crypto/generate-keypair ed-seed)
        ed-hex (str/lower-case (basalt/bytes->hex (:public-key ed-kp)))
        hyb-pid (:principal-id (principal/derive-principal-id
                                :hybrid-ed25519-mldsa65
                                {:ed25519-pk ed-hex
                                 :mldsa65-pk (get-in k1 [:live :mldsa65-pk-hex])}))]
    (testing "Unrotated legacy account (nil or v0 principal-id) continues allowing ephemeral :live-mldsa65"
      (let [r-nil (browser/verify-live-mldsa65-principal-binding nil (:live k1) ed-hex)
            r-v0 (browser/verify-live-mldsa65-principal-binding ed-hex (:live k1) ed-hex)]
        (is (true? (:ok? r-nil)))
        (is (false? (:bound? r-nil)))
        (is (= (:live k1) (:live r-nil)))
        (is (true? (:ok? r-v0)))
        (is (false? (:bound? r-v0)))))

    (testing "Matching rotated :mldsa65 OR :hybrid-ed25519-mldsa65 principal-id binds cleanly"
      (let [r-dsa (browser/verify-live-mldsa65-principal-binding (:principal-id k1) (:live k1) ed-hex)
            r-hyb (browser/verify-live-mldsa65-principal-binding hyb-pid (:live k1) ed-hex)]
        (is (true? (:ok? r-dsa)))
        (is (true? (:bound? r-dsa)))
        (is (= (:principal-id k1) (get-in r-dsa [:live :principal-id])))
        (is (true? (:ok? r-hyb)))
        (is (true? (:bound? r-hyb)))
        (is (= hyb-pid (get-in r-hyb [:live :principal-id])))))

    (testing "Divergent rotated principal-id fails closed with counted :diagnose and strips :live-mldsa65"
      (let [node {:light-state {:pubkey ed-hex
                                :principal-id (:principal-id k2)
                                :diagnostics {}}
                  :live-mldsa65 (:live k1)}
            v (browser/verify-live-mldsa65-principal-binding (:principal-id k2) (:live k1) ed-hex)
            guarded (browser/guard-browser-live-mldsa65-node node (:live k1))]
        (is (false? (:ok? v)))
        (is (= :live-mldsa65-principal-divergence (:error v)))
        (is (= :diagnose (get-in v [:diagnose :effect])))
        (is (= :live-mldsa65-principal-divergence (get-in v [:diagnose :reason])))
        (is (= (:principal-id k2) (get-in v [:diagnose :expected-principal-id])))
        (is (= (:principal-id k1) (get-in v [:diagnose :derived-principal-id])))
        (is (false? (:ok? guarded)))
        (is (nil? (:live guarded)))
        (is (nil? (get-in guarded [:node :live-mldsa65])))
        (is (= 1 (get-in guarded [:node :light-state :diagnostics :live-mldsa65-principal-divergence])))))

    (testing "Malformed echp1..., non-string principal-id, and invalid/malformed ML-DSA-65 public keys fail closed"
      (let [bad-pid (browser/verify-live-mldsa65-principal-binding "echp1invalidchecksum" (:live k1) ed-hex)
            num-pid (browser/verify-live-mldsa65-principal-binding 12345 (:live k1) ed-hex)
            kw-pid (browser/verify-live-mldsa65-principal-binding :bad-pid (:live k1) ed-hex)
            map-pid (browser/verify-live-mldsa65-principal-binding {:bad true} (:live k1) ed-hex)
            bad-pk (browser/verify-live-mldsa65-principal-binding (:principal-id k1) {:mldsa65-pk-hex "00"} ed-hex)
            num-pk (browser/verify-live-mldsa65-principal-binding (:principal-id k1) {:mldsa65-pk-hex 12345} ed-hex)
            vec-pk (browser/verify-live-mldsa65-principal-binding (:principal-id k1) {:mldsa65-pk-hex [:bad]} 999)]
        (is (false? (:ok? bad-pid)))
        (is (= :diagnose (get-in bad-pid [:diagnose :effect])))
        (doseq [res [num-pid kw-pid map-pid]]
          (is (false? (:ok? res)))
          (is (= :invalid-expected-principal-id (:error res)))
          (is (= :diagnose (get-in res [:diagnose :effect]))))
        (doseq [res [bad-pk num-pk vec-pk]]
          (is (false? (:ok? res)))
          (is (= :live-mldsa65-principal-divergence (:error res))))))))

(deftest rotated-echp1-broadcast-no-ed25519-downgrade-test
  (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|bcast-ed"))
        ed-kp (crypto/generate-keypair ed-seed)
        ed-hex (str/lower-case (basalt/bytes->hex (:public-key ed-kp)))
        ed-priv (:private-key ed-kp)
        k1 (deterministic-dsa-pair "bcast-pqc")
        sub "chat/simon-nexus-axiom"
        ep-key (crypto/sha256 (fressian/utf8->bytes "lumen0174|ep2"))
        kr (assoc-in (sb/init-keybox-keyring-state)
                     [:subnets sub]
                     {:min-key-epoch 1
                      :current-key-epoch 2
                      :last-bundle-cid "63865c6302b59dc865cb14dbe62abe25c83a5459aa8c5d918ceeda02361dd543"
                      :keys {2 {:epoch-master-key ep-key :key-epoch 2}}})
        st-rot-enc (-> (hub-pers/init-light-state {:pubkey ed-hex
                                                     :principal-id (:principal-id k1)
                                                     :sig-alg :mldsa65}
                                                    {:subnet-id sub :epoch 10 :require-pqc? false})
                       (assoc :keybox-keyring kr)
                       (assoc-in [:account :balance] 5000)
                       (assoc-in [:account :spendable] 5000))
        st-rot-clear (-> (hub-pers/init-light-state {:pubkey ed-hex
                                                       :principal-id (:principal-id k1)
                                                       :sig-alg :mldsa65}
                                                      {:subnet-id "global" :epoch 10 :require-pqc? false})
                         (assoc-in [:account :balance] 5000)
                         (assoc-in [:account :spendable] 5000))
        pqc-opts {:mldsa65-pk-hex (get-in k1 [:live :mldsa65-pk-hex])
                  :mldsa65-privkey-bytes (get-in k1 [:live :mldsa65-privkey-bytes])}]
    (testing "Rotated echp1 prepare-broadcast and handle-command reject nil PQC opts on encrypted subnet even when :require-pqc? false (no Ed25519 downgrade, zero burn deducted)"
      (let [prep-fail (hub-msg/prepare-broadcast st-rot-enc
                                                    {"subnet_id" sub "text" "must-not-downgrade" "burn" 100 "now_ms" 1797567000000}
                                                    ed-priv
                                                    nil)
            cmd-fail (hub-dispatch/handle-command st-rot-enc
                                                {"cmd" "broadcast" "subnet_id" sub "text" "must-not-downgrade" "burn" 100 "now_ms" 1797567000000}
                                                ed-priv
                                                nil)
            ed-downgrade (hub-msg/prepare-broadcast st-rot-enc
                                                       {"subnet_id" sub "text" "downgrade" "burn" 100 "now_ms" 1797567000000}
                                                       ed-priv
                                                       (assoc pqc-opts :sig-alg :ed25519))]
        (doseq [res [prep-fail cmd-fail ed-downgrade]]
          (is (false? (get-in res [:response "ok"])))
          (is (= "missing-mldsa65-keypair" (get-in res [:response "error"])))
          (is (empty? (:net-envelopes res)))
          (is (= 5000 (get-in res [:state :account :spendable])))
          (is (= 1 (get-in res [:state :diagnostics :broadcast-missing-mldsa65-keypair]))))))

    (testing "Rotated echp1 also refuses cleartext Ed25519 fallback when ML-DSA-65 credentials are nil"
      (let [clear-fail (hub-msg/prepare-broadcast st-rot-clear
                                                     {"subnet_id" "global" "text" "no-clear-downgrade" "burn" 100 "now_ms" 1797567000000}
                                                     ed-priv
                                                     nil)]
        (is (false? (:ok? clear-fail)))
        (is (= "missing-mldsa65-keypair" (get-in clear-fail [:response "error"])))
        (is (empty? (:net-envelopes clear-fail)))
        (is (= 5000 (get-in clear-fail [:state :account :spendable])))))

    (testing "Rotated echp1 with valid ML-DSA-65 credentials seals Hybrid Ed25519+ML-DSA-65 cleanly"
      (let [ok-prep (hub-msg/prepare-broadcast st-rot-enc
                                                  {"subnet_id" sub "text" "valid-pqc" "now_ms" 1797567000000}
                                                  ed-priv
                                                  pqc-opts)
            wire-env (first (:net-envelopes ok-prep))
            inner (when wire-env (hub-wire/unwrap-wire-message wire-env))]
        (is (true? (:ok? ok-prep)))
        (is (= :p2p-encrypted-broadcast (:bitecho/type inner)))
        (is (= :hybrid-ed25519-mldsa65 (:sig-alg inner)))))))

#?(:cljs
   (deftest browser-hydrate-live-mldsa65-divergence-guard-test
     (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|cljs-ed"))
           ed-kp (crypto/pure-ed25519-keypair ed-seed)
           ed-spki-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
           prf-out (crypto/sha256 (fressian/utf8->bytes "lumen0174|yubikey-prf"))
           prf-derived (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out})
           prf-pid (:principal-id prf-derived)
           seed-v2-kp (let [provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
                            dsa-seed (kp/derive-domain-key provider "bitecho-bip047-mldsa65-seed-v2")]
                        (pqc/mldsa65-keygen-deterministic dsa-seed))
           seed-v2-pk-hex (str/lower-case (basalt/bytes->hex (:public-key seed-v2-kp)))
           seed-v2-pid (:principal-id (principal/derive-principal-id :mldsa65 seed-v2-pk-hex))]
       (is (not= prf-pid seed-v2-pid) "Test fixture must use distinct WebAuthn PRF and HKDF seed-v2 principals")

       (testing "Reloaded node rotated to WebAuthn PRF fails closed on hydrate-browser-live-mldsa65! with counted :diagnose and honest hybrid_broadcast_pqc=false"
         (let [na (atom {:keypair {:public-key (:public ed-kp) :private-key nil}
                         :key-provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
                         :webauthn {:hardware-unlocked? true :prf-active? true}
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :light-state {:pubkey ed-spki-hex
                                       :principal-id prf-pid
                                       :sig-alg "mldsa65"
                                       :subnet-id "devnet.bitecho.org"
                                       :diagnostics {}}})
               live (browser-main/hydrate-browser-live-mldsa65! na)
               st-js (browser-main/get-status na)]
           (is (nil? live) "Divergent seed-v2 ML-DSA-65 key MUST NOT be hydrated when principal-id belongs to rotated PRF key")
           (is (nil? (:live-mldsa65 @na)))
           (is (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence])))
           (is (false? (gobj/get st-js "hybrid_broadcast_pqc")))
           (is (= prf-pid (gobj/get st-js "principal_id")))))

       (testing "Stale divergent :live-mldsa65 already present in node atom is evicted fail-closed and not reported by get-status"
         (let [na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                         :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :live-mldsa65 {:mldsa65-pk-hex seed-v2-pk-hex
                                        :mldsa65-privkey-bytes (:private-key seed-v2-kp)}
                         :light-state {:pubkey ed-spki-hex
                                       :principal-id prf-pid
                                       :sig-alg "mldsa65"
                                       :subnet-id "devnet.bitecho.org"
                                       :diagnostics {}}})
               st-before (browser-main/get-status na)
               live-after (browser-main/hydrate-browser-live-mldsa65! na)]
           (is (false? (gobj/get st-before "hybrid_broadcast_pqc")))
           (is (nil? live-after))
           (is (nil? (:live-mldsa65 @na)))
           (is (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence])))))

       (testing "Matching rotated seed-v2 principal-id hydrates cleanly with zero divergence diagnostic"
         (let [na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                         :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :light-state {:pubkey ed-spki-hex
                                       :principal-id seed-v2-pid
                                       :sig-alg "mldsa65"
                                       :subnet-id "devnet.bitecho.org"
                                       :diagnostics {}}})
               live (browser-main/hydrate-browser-live-mldsa65! na)
               st-js (browser-main/get-status na)]
           (is (map? live))
           (is (= seed-v2-pk-hex (:mldsa65-pk-hex live)))
           (is (= seed-v2-pid (:principal-id live)))
           (is (true? (gobj/get st-js "hybrid_broadcast_pqc")))
           (is (zero? (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence] 0)))))

       (testing "broadcast-message on divergent rotated echp1 node with unlocked Ed25519 keypair fails closed without Ed25519 downgrade"
         (let [st0 (assoc (hub-pers/init-light-state {:pubkey ed-spki-hex
                                                        :principal-id prf-pid
                                                        :sig-alg :mldsa65}
                                                       {:subnet-id "devnet.bitecho.org" :require-pqc? false})
                          :account {:balance 5000 :spendable 5000})
               na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                         :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :chat-history []
                         :light-state st0})
               res-js (browser-main/broadcast-message na "must-not-downgrade" "devnet.bitecho.org")]
           (is (false? (gobj/get res-js "ok")))
           (is (= "live-mldsa65-principal-divergence" (gobj/get res-js "error")))
           (is (= 0 (gobj/get res-js "envelopesSent")))
           (is (empty? (:chat-history @na)))
           (is (= 5000 (get-in @na [:light-state :account :spendable])))
           (is (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence])))
           (is (= 1 (get-in @na [:light-state :diagnostics :broadcast-missing-mldsa65-keypair]))))))))

#?(:cljs
   (deftest browser-send-broadcast-v1-divergence-no-downgrade-test
     (async done
            (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|cljs-v1-ed"))
                  ed-kp (crypto/pure-ed25519-keypair ed-seed)
                  ed-spki-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
                  prf-out (crypto/sha256 (fressian/utf8->bytes "lumen0174|cljs-v1-prf"))
                  prf-pid (:principal-id (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out}))
                  st0 (assoc (hub-pers/init-light-state {:pubkey ed-spki-hex
                                                           :principal-id prf-pid
                                                           :sig-alg :mldsa65}
                                                          {:subnet-id "devnet.bitecho.org" :require-pqc? false})
                             :account {:balance 5000 :spendable 5000})
                  na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                            :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                            :active-channels {}
                            :mesh-conns {:peers {}}
                            :chat-history []
                            :light-state st0})]
              (-> (browser-main/send-broadcast-v1 "devnet.bitecho.org" "must-not-downgrade-v1" {:node-atom na})
                  (.then (fn [res-js]
                           (is (false? (gobj/get res-js "ok")))
                           (is (= "live-mldsa65-principal-divergence" (gobj/get res-js "error")))
                           (is (false? (gobj/get res-js "meshSubmitted")))
                           (is (nil? (gobj/get res-js "seq")))
                           (is (empty? (:chat-history @na)))
                           (is (= 5000 (get-in @na [:light-state :account :spendable])))
                           (is (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence])))
                           (is (= 1 (get-in @na [:light-state :diagnostics :broadcast-missing-mldsa65-keypair])))
                           (done)))
                  (.catch (fn [e]
                            (is false (str "Unexpected rejection: " e))
                            (done))))))))

(defspec ^{:doc "Property: Guarding a node against mismatched :live-mldsa65 vs rotated :principal-id fails closed, evicts :live-mldsa65, and increments diagnostics."}
  prop-live-mldsa65-divergence-always-fails-closed
  20
  (prop/for-all [label-a (gen/not-empty gen/string-alphanumeric)
                 label-b (gen/not-empty gen/string-alphanumeric)]
                (let [a (deterministic-dsa-pair (str "pa-" label-a))
                      b (deterministic-dsa-pair (str "pb-" label-b))
                      node {:light-state {:principal-id (:principal-id b)
                                          :diagnostics {}}
                            :live-mldsa65 (:live a)}
                      res (browser/guard-browser-live-mldsa65-node node (:live a))]
                  (if (= (:principal-id a) (:principal-id b))
                    (and (true? (:ok? res))
                         (= (:principal-id b) (get-in res [:node :live-mldsa65 :principal-id])))
                    (and (false? (:ok? res))
                         (nil? (:live res))
                         (nil? (get-in res [:node :live-mldsa65]))
                         (= 1 (get-in res [:node :light-state :diagnostics :live-mldsa65-principal-divergence])))))))
