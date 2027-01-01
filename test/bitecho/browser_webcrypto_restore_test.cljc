(ns bitecho.browser-webcrypto-restore-test
  (:require #?(:cljs [bitecho.browser-ui :as browser-ui])
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.string :as str]
            #?(:cljs [cljs.test :refer [deftest is testing async]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:cljs [bitecho.basalt.core :as basalt])
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.crypto :as crypto])
            #?(:cljs [bitecho.crypto.key-provider :as kp])
            #?(:cljs [bitecho.fressian :as fressian])
            #?(:cljs [goog.object :as gobj])))

(defspec ^{:doc "Invoking signing verbs with nil privkey-bytes fails closed with keystore-locked + accurate tier & hint (incl. string tier coercion)"}
  prop-nil-privkey-surfaces-accurate-tier-and-hint-test
  50
  (let [verbs ["transfer" "offer" "broadcast" "send" "spend-dac-spend" "vault-create" "close"]
        tiers [:ephemeral-readonly-orphaned "ephemeral-readonly-orphaned"
               :webcrypto-non-extractable :webauthn-locked :ephemeral-memory]
        pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    (prop/for-all [verb (gen/elements verbs)
                   tier (gen/elements tiers)]
                  (let [st (hub-pers/init-light-state {:pubkey-hex pk :keystore-security-tier tier} {})
                        out (hub-dispatch/handle-command st {"cmd" verb} nil)
                        resp (hub-common/fx-reply out)
                        diag (some #(when (= :fx/diagnose (:fx/type %)) %) (:effects out))
                        exp-tier-str (if (keyword? tier) (name tier) tier)]
                    (and (false? (get resp "ok"))
                         (= "keystore-locked" (get resp "error"))
                         (= exp-tier-str (get resp "keystore_security_tier"))
                         (string? (get resp "hint"))
                         (not (str/blank? (get resp "hint")))
                         (if (= exp-tier-str "ephemeral-readonly-orphaned")
                           (str/includes? (str/lower-case (get resp "hint")) "ephemeral")
                           true)
                         (= :keystore-locked-write-rejected (:reason diag))
                         (= 1 (get-in (:state out) [:diagnostics :keystore-locked-write-rejected])))))))

#?(:cljs
   (defn- make-mock-idb
     "In-memory IndexedDB mock supporting open/objectStoreNames/createObjectStore/transaction/put/get."
     []
     (let [stores (atom {})]
       #js {"open"
            (fn [db-name _version]
              (let [req #js {}]
                (js/setTimeout
                 (fn []
                   (let [db-stores (get @stores db-name {})
                         db #js {"objectStoreNames"
                                 #js {"contains" (fn [s] (contains? (get @stores db-name {}) s))}
                                 "createObjectStore"
                                 (fn [s]
                                   (swap! stores assoc-in [db-name s] {})
                                   #js {})
                                 "transaction"
                                 (fn [s _mode]
                                   (let [sname (if (array? s) (aget s 0) s)
                                         tx #js {}]
                                     (gobj/set tx "objectStore"
                                               (fn [ostore]
                                                 (let [st-key (or ostore sname)]
                                                   #js {"put" (fn [v k]
                                                                (let [preq #js {}]
                                                                  (swap! stores assoc-in [db-name st-key k] v)
                                                                  (js/setTimeout
                                                                   (fn []
                                                                     (when-let [cb (gobj/get preq "onsuccess")] (cb #js {"target" preq}))
                                                                     (when-let [cb (gobj/get tx "oncomplete")] (cb #js {})))
                                                                   0)
                                                                  preq))
                                                        "get" (fn [k]
                                                                (let [greq #js {}]
                                                                  (js/setTimeout
                                                                   (fn []
                                                                     (gobj/set greq "result" (get-in @stores [db-name st-key k]))
                                                                     (when-let [cb (gobj/get greq "onsuccess")]
                                                                       (cb #js {"target" greq})))
                                                                   0)
                                                                  greq))})))
                                     tx))}]
                     (when (empty? db-stores)
                       (when-let [on-upg (gobj/get req "onupgradeneeded")]
                         (on-upg #js {"target" #js {"result" db}})))
                     (when-let [on-ok (gobj/get req "onsuccess")]
                       (on-ok #js {"target" #js {"result" db}}))))
                 0)
                req))})))

#?(:cljs
   (deftest browser-webcrypto-idb-refresh-restore-and-spend-after-refresh-test
     (testing "BROWSER-WEBCRYPTO-EPHEMERAL-GAP r2: SPKI/raw normalization (M1), wrapped-seed spend-after-refresh (M2), deterministic domain-sec (L1), and pubkey mismatch fail-closed"
       (async done
              (let [orig-idb (gobj/get js/globalThis "indexedDB")
                    mock-idb (make-mock-idb)
                    kp-ed (crypto/generate-keypair)
                    spki-hex (basalt/bytes->hex (:public kp-ed))
                    raw-hex (subs spki-hex 24) ;; 64-hex raw Ed25519 pubkey
                    other-kp (crypto/generate-keypair)
                    other-spki (basalt/bytes->hex (:public other-kp))
                    dom-sec (js/Uint8Array. 32)
                    _ (dotimes [i 32] (aset dom-sec i (+ 7 i)))
                    na-refresh (atom {:pubkey spki-hex
                                      :keypair {:public-key (:public kp-ed) :private-key nil}
                                      :key-provider nil
                                      :keystore-security-tier :ephemeral-readonly-orphaned
                                      :light-state (assoc (hub-pers/init-light-state {:pubkey-hex spki-hex
                                                                                      :keystore-security-tier :ephemeral-readonly-orphaned}
                                                                                     {})
                                                          :account {:balance 10000 :spendable 10000})})
                    na-mismatch (atom {:pubkey other-spki
                                       :key-provider nil
                                       :keystore-security-tier :ephemeral-readonly-orphaned
                                       :light-state (hub-pers/init-light-state {:pubkey-hex other-spki
                                                                                :keystore-security-tier :ephemeral-readonly-orphaned}
                                                                               {})})]
                ;; M1: raw 64-hex normalizes to canonical 88-hex SPKI; malformed non-hex returns nil (L1)
                (is (and (= spki-hex (browser-ui/normalize-ed25519-spki-hex raw-hex))
                         (= spki-hex (browser-ui/normalize-ed25519-spki-hex spki-hex))
                         (nil? (browser-ui/normalize-ed25519-spki-hex "not-hex-garbage!"))))
                (gobj/set js/globalThis "indexedDB" mock-idb)
                ;; Production wiring check (Axiom M1): save-state-to-indexed-db wraps active seed into IDB
                (let [na-live (atom {:pubkey spki-hex
                                     :keypair {:public-key (:public kp-ed) :private-key (:private kp-ed)}
                                     :webcrypto-domain-secret dom-sec
                                     :light-state (hub-pers/init-light-state {:pubkey-hex spki-hex} {})})]
                  (-> (browser-main/save-identity-v11 {:node-atom na-live})
                      (.then (fn [save-res]
                               (is (true? (gobj/get save-res "ok"))
                                   (str "save-identity-v11 failed: " (js/JSON.stringify save-res)))
                               (is (= spki-hex (gobj/get save-res "pubkey")))
                               (is (true? (gobj/get save-res "idb_wrapped"))
                                   (str "save-res was: " (js/JSON.stringify save-res)))
                               (browser-main/restore-webcrypto-key-provider-from-idb! na-refresh)))
                      (.then (fn [res]
                               (is (true? (:ok? res)) (pr-str res))
                               (is (and (= :wrapped-seed (:mode res))
                                        (= spki-hex (:pubkey res))
                                        (= :webcrypto-non-extractable (:keystore-security-tier @na-refresh))
                                        (= :webcrypto-non-extractable (get-in @na-refresh [:light-state :keystore-security-tier]))
                                        (= :webcrypto-non-extractable (kp/security-tier (:key-provider @na-refresh)))))
                             ;; L1: domain-sec unwrapped identically across reload
                               (is (= (fressian/bytes->hex dom-sec)
                                      (fressian/bytes->hex (:domain-secret res))))
                             ;; M2: spend-after-refresh synchronous transfer SUCCEEDS!
                               (let [restored-priv (get-in @na-refresh [:keypair :private-key])
                                     tx-res (hub-dispatch/handle-command (:light-state @na-refresh)
                                                                         {"cmd" "transfer"
                                                                          "receiver" other-spki
                                                                          "amount" 100}
                                                                         restored-priv)]
                                 (is (some? restored-priv))
                                 (is (true? (hub-common/fx-reply tx-res "ok")) (pr-str (hub-common/fx-reply tx-res)))
                                 (is (pos? (count (hub-common/fx-envelopes tx-res)))))
                             ;; Mismatched pubkey fails closed with counted diagnostic
                               (browser-main/restore-webcrypto-key-provider-from-idb! na-mismatch)))
                      (.then (fn [res-mis]
                               (is (and (false? (:ok? res-mis))
                                        (= :webcrypto-idb-pubkey-mismatch (:error res-mis))
                                        (nil? (:key-provider @na-mismatch))))
                               (is (= 1 (get-in @na-mismatch [:light-state :diagnostics :webcrypto-idb-pubkey-mismatch])))))
                      (.catch (fn [e]
                                (is false (str "Unexpected error: " e))))
                      (.finally (fn []
                                  (if (some? orig-idb)
                                    (gobj/set js/globalThis "indexedDB" orig-idb)
                                    (js-delete js/globalThis "indexedDB"))
                                  (done))))))))))
