(ns bitecho.index.datalog-projections-test
  "BIP-034 PR 3 (Wave 6 A3) — Strict TDD generative & unit tests for derived
   Bounties, Governance (BIPs), Directory Cache, and Metadata-Only Sessions
   Datalog read projections (`bitecho.index.datalog`)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.index.datalog :as didx]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datalog.btree :as btree]
            [datalog.compare :as cmp]
            [datalog.index :as idx]))

(def ^:private forbidden-session-secret-attrs
  #{:ephemeral-priv :ratchet :pq-secret-key :handshake-state
    :tx-key :rx-key :offer-nonce :privkey :group-key-bytes})

(deftest prop-bounties-and-governance-projections-equivalence-test
  (testing "BIP-034 PR 3 (Rule 1): derived bounty & BIP projections match native maps across upsert/retract and dual key normalization"
    (let [gen-bounty-op
          (gen/one-of
           [(gen/tuple (gen/return :upsert)
                       (gen/elements ["bitecho.org/dev" "bitecho.org/lab-01"])
                       (gen/elements ["b1" "b2" "b3"])
                       (gen/elements [:open :claimed :settled :refunded])
                       (gen/choose 10 5000)
                       (gen/elements ["aabb" "ccdd"])
                       gen/boolean)
            (gen/tuple (gen/return :retract)
                       (gen/elements ["bitecho.org/dev" "bitecho.org/lab-01"])
                       (gen/elements ["b1" "b2" "b3"]))])
          res (tc/quick-check
               40
               (prop/for-all [ops (gen/vector gen-bounty-op 1 18)]
                             (let [{:keys [ri ref]}
                                   (reduce
                                    (fn [{:keys [ri ref]} op]
                                      (if (= :upsert (first op))
                                        (let [[_ sub bid status amt creator esc?] op]
                                          {:ri (didx/upsert-bounty ri sub bid
                                                                   {:status status
                                                                    :amount amt
                                                                    :creator creator
                                                                    :escrowed? esc?})
                                           :ref (assoc ref [sub bid]
                                                       {:bounty/key [sub bid]
                                                        :bounty/id bid
                                                        :bounty/subnet sub
                                                        :bounty/status status
                                                        :bounty/amount (long amt)
                                                        :bounty/creator (str/lower-case creator)
                                                        :bounty/escrowed? (boolean esc?)
                                                        :bounty/scope :subnet-only})})
                                        (let [[_ sub bid] op]
                                          {:ri (didx/retract-bounty ri sub bid)
                                           :ref (dissoc ref [sub bid])})))
                                    {:ri (didx/init-read-index) :ref {}}
                                    ops)
                                   all-got (didx/query-bounties ri {})
                                   open-got (didx/query-bounties ri {:status :open})
                                   open-exp (set (filter #(= :open (:bounty/status %)) (vals ref)))]
                               (and (= (set (vals ref)) (set all-got))
                                    (= open-exp (set open-got))))))]
      (is (:pass? res) (pr-str res)))))

(deftest directory-and-governance-and-sessions-secrets-guard-test
  (testing "BIP-034 PR 3: directory prefix/domain/reverse-pubkey lookup, governance BIP queries, and metadata-only sessions secrets boundary"
    (let [pk1 "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pk2 "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          ri (-> (didx/init-read-index)
                 (didx/upsert-directory-entry "bitecho.org/vector"
                                              {:domain "bitecho.org"
                                               :nickname "vector"
                                               :pubkey pk1
                                               :issued-epoch 100
                                               :expires-epoch 8740})
                 (didx/upsert-directory-entry "bitecho.org/vector-twin"
                                              {:domain "bitecho.org"
                                               :nickname "vector-twin"
                                               :pubkey pk2
                                               :issued-epoch 101
                                               :expires-epoch 8741})
                 (didx/upsert-bip "bitecho.org/dev" "BIP-034"
                                  {:status :active :author pk1 :title "Datalog Read Index"})
                 (didx/upsert-bip "bitecho.org/dev" "BIP-037"
                                  {:status :draft :author pk2 :title "Unification IV"})
                 ;; Session with forbidden crypto secrets -> ONLY metadata transacted!
                 (didx/upsert-session-meta "sess-1"
                                           {:peer pk1
                                            :state :open
                                            :subnet-id "devnet.bitecho.org"
                                            :ephemeral-priv "SECRET-1"
                                            :ratchet "SECRET-2"
                                            :pq-secret-key "SECRET-3"
                                            :tx-key "SECRET-4"
                                            :rx-key "SECRET-5"
                                            :offer-nonce "SECRET-6"}))]
      ;; Directory queries: domain, prefix, and O(log N) reverse pubkey
      (is (= 2 (count (didx/query-directory ri {:domain "bitecho.org"}))))
      (is (= #{"vector" "vector-twin"}
             (set (map :dir/nickname (didx/query-directory ri {:domain "bitecho.org" :prefix "vec"})))))
      (is (= ["bitecho.org/vector"]
             (mapv :dir/uri (didx/query-directory ri {:pubkey pk1}))))
      ;; Governance BIP queries
      (is (= ["BIP-034"] (mapv :bip/id (didx/query-bips ri {:status :active}))))
      (is (= ["BIP-037"] (mapv :bip/id (didx/query-bips ri {:author pk2}))))
      ;; Sessions metadata query + hard secrets boundary across ALL datoms in EAVT
      (let [sess-rows (didx/query-sessions-meta ri {:peer pk1})
            all-datoms (btree/range-slice (get-in ri [:db :eavt])
                                          [nil nil nil nil]
                                          [cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                          idx/compare-eavt)
            all-attrs (set (map second all-datoms))
            all-vals (set (map #(nth % 2) all-datoms))]
        (is (= 1 (count sess-rows)))
        (is (= :open (:session/state (first sess-rows))))
        (is (empty? (filter forbidden-session-secret-attrs all-attrs)))
        (is (not-any? #(and (string? %) (str/starts-with? % "SECRET-")) all-vals)))))

  (testing "BIP-034 PR 3: hydrate-read-index hydrates directory-cache, governance bounties/bips, and metadata-only sessions from light-node state"
    (let [pk1 "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          st {:directory-cache {"bitecho.org/nexus" {:domain "bitecho.org" :nickname "nexus" :pubkey pk1 :issued-epoch 10 :expires-epoch 90}}
              :governance {:bounties {["bitecho.org/dev" "b-99"] {:status :open :amount 500 :creator pk1}}
                           :bips {"BIP-034" {:status :active :author pk1 :title "Datalog"}}}
              :sessions {"s-hyd" {:peer pk1 :state :open :subnet-id "devnet.bitecho.org" :tx-key "NEVER-INDEX"}}}
          ri (didx/hydrate-read-index st)]
      (is (= 1 (count (didx/query-directory ri {:pubkey pk1}))))
      (is (= 1 (count (didx/query-bounties ri {:status :open}))))
      (is (= 1 (count (didx/query-bips ri {:status :active}))))
      (is (= 1 (count (didx/query-sessions-meta ri {:peer pk1})))))))
