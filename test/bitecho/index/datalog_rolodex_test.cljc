(ns bitecho.index.datalog-rolodex-test
  "BIP-034 PR 2 (Wave 6 A2) — Strict TDD generative & unit tests for the derived
   Petnames & Rolodex Bidirectional AVET Read Index (`bitecho.index.datalog`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as didx]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-pubkeys
  ["302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
   "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
   "302a300506032b6570032100cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
   "302a300506032b6570032100dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"])

(def ^:private sample-petnames
  ["alice" "bob" "carol" "dave"])

(def ^:private sample-actions
  [:transfer :broadcast :send :escrow-release :governance-vote])

(def ^:private gen-rolodex-op
  (gen/one-of
   [(gen/tuple (gen/return :upsert)
               (gen/elements sample-petnames)
               (gen/elements sample-pubkeys)
               gen/boolean
               (gen/vector (gen/elements sample-actions) 0 4)
               (gen/vector (gen/elements sample-actions) 0 2))
    (gen/tuple (gen/return :revoke)
               (gen/elements sample-petnames)
               (gen/vector (gen/elements sample-actions) 1 3))
    (gen/tuple (gen/return :tombstone)
               (gen/elements sample-petnames))
    (gen/tuple (gen/return :remove)
               (gen/elements sample-petnames))]))

(deftest prop-rolodex-avet-equivalence-and-revocation-retraction-test
  (testing "BIP-034 PR 2 (Rule 1): AVET rolodex index matches native reference model across upsert/revoke/tombstone/remove with zero stale revoked actions"
    (let [res (tc/quick-check
               50
               (prop/for-all [ops (gen/vector gen-rolodex-op 1 20)]
                             (let [{:keys [ri ref]}
                                   (reduce
                                    (fn [{:keys [ri ref]} op]
                                      (case (first op)
                                        :upsert
                                        (let [[_ pname pk twin? allowed revoked] op
                                              eff-allowed (set/difference (set allowed) (set revoked))
                                              entry {:pubkey pk
                                                     :advisory-twin? twin?
                                                     :allowed-actions (set allowed)
                                                     :revoked-actions (set revoked)
                                                     :tombstoned? false}]
                                          {:ri (didx/upsert-contact ri pname entry)
                                           :ref (assoc ref pname {:pubkey (str/lower-case pk)
                                                                  :advisory-twin? twin?
                                                                  :allowed-actions eff-allowed
                                                                  :tombstoned? false})})

                                        :revoke
                                        (let [[_ pname rev-acts] op]
                                          (if (contains? ref pname)
                                            {:ri (didx/revoke-contact-actions ri pname rev-acts)
                                             :ref (update-in ref [pname :allowed-actions]
                                                             #(set/difference (or % #{}) (set rev-acts)))}
                                            {:ri (didx/revoke-contact-actions ri pname rev-acts)
                                             :ref ref}))

                                        :tombstone
                                        (let [[_ pname] op]
                                          (if-let [cur (get ref pname)]
                                            {:ri (didx/upsert-contact ri pname (assoc cur :tombstoned? true))
                                             :ref (assoc-in ref [pname :tombstoned?] true)}
                                            {:ri ri :ref ref}))

                                        :remove
                                        (let [[_ pname] op]
                                          {:ri (didx/retract-contact ri pname)
                                           :ref (dissoc ref pname)})))
                                    {:ri (didx/init-read-index) :ref {}}
                                    ops)
                                   live-ref (into {} (remove (fn [[_ v]] (:tombstoned? v))) ref)
                                   ;; Verify every live contact matches contact-by-petname AND allowed-actions exactly
                                   contacts-ok?
                                   (every? (fn [[pname expected]]
                                             (let [got (didx/query-contact-by-petname ri pname)]
                                               (and (some? got)
                                                    (= (:pubkey expected) (:contact/pubkey got))
                                                    (= (:advisory-twin? expected) (:contact/advisory-twin? got))
                                                    (= (:allowed-actions expected) (:contact/allowed-actions got))
                                                    (false? (:contact/tombstoned? got)))))
                                           live-ref)
                                   ;; Verify O(log N) reverse pubkey->petname lookup matches live-ref
                                   reverse-ok?
                                   (every? (fn [pk]
                                             (let [norm-pk (str/lower-case pk)
                                                   expected-pnames (set (keep (fn [[p v]] (when (= norm-pk (:pubkey v)) p)) live-ref))
                                                   got (didx/query-petname-by-pubkey ri pk)]
                                               (if (empty? expected-pnames)
                                                 (nil? got)
                                                 (contains? expected-pnames got))))
                                           sample-pubkeys)
                                   ;; Verify query-contacts count matches live-ref count
                                   list-ok? (= (set (keys live-ref))
                                               (set (map :contact/petname (didx/query-contacts ri {}))))]
                               (and contacts-ok? reverse-ok? list-ok?))))]
      (is (:pass? res) (pr-str res)))))

(deftest rolodex-secrets-boundary-and-light-node-pubkey-lookup-test
  (testing "BIP-034 PR 2: secrets are never transacted into contact datoms and light-node pubkey->petname uses AVET index cleanly"
    (let [kp (crypto/generate-keypair "bip034-pr2-node")
          pub-hex (str/lower-case (fressian/bytes->hex (:public kp)))
          peer-kp (crypto/generate-keypair "bip034-pr2-peer")
          peer-hex (str/lower-case (fressian/bytes->hex (:public peer-kp)))
          st0 (hub-pers/init-light-state {:pubkey pub-hex} {:subnet-id "bitecho.org/dev" :epoch 10})
          set-res (hub-dispatch/handle-command st0
                                             {"cmd" "petname-set"
                                              "name" "nexus"
                                              "pubkey" peer-hex}
                                             (:private kp))
          st1 (:state set-res)
          st1-hyd (assoc st1 :read-index (didx/hydrate-read-index st1))
          ;; Reverse lookup hits O(log N) AVET index
          _ (is (= "nexus" (hub-common/pubkey->petname st1-hyd peer-hex)))
          _ (is (= "nexus" (didx/query-petname-by-pubkey (:read-index st1-hyd) peer-hex)))
          ;; Removing petname invalidates AVET immediately
          rm-res (hub-dispatch/handle-command st1-hyd
                                            {"cmd" "petname-remove"
                                             "name" "nexus"}
                                            (:private kp))
          st2 (:state rm-res)
          st2-hyd (assoc st2 :read-index (didx/ensure-read-index st2))]
      (is (nil? (hub-common/pubkey->petname st2-hyd peer-hex)))
      (is (nil? (didx/query-petname-by-pubkey (:read-index st2-hyd) peer-hex))))

    ;; Secrets boundary: private key fields on contact map must never be transacted
    (let [ri (didx/upsert-contact (didx/init-read-index)
                                  "secret-peer"
                                  {:pubkey (first sample-pubkeys)
                                   :privkey "deadbeef"
                                   :ephemeral-priv "secret"
                                   :ratchet "secret"
                                   :allowed-actions #{:send}})
          got (didx/query-contact-by-petname ri "secret-peer")]
      (is (= (first sample-pubkeys) (:contact/pubkey got)))
      (is (not (contains? got :privkey)))
      (is (not (contains? got :ephemeral-priv)))
      (is (not (contains? got :ratchet))))))
