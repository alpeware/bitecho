(ns bitecho.index.entity-envelope-test
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.bech32m :as bech32m]
            [bitecho.index.entity-envelope :as ee]
            [clojure.string :as str]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pk-a "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private pk-b "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private cid-1 "1111111111111111111111111111111111111111111111111111111111111111")
(def ^:private cid-2 "2222222222222222222222222222222222222222222222222222222222222222")

(def ^:private gen-envelope
  (gen/let [id (gen/elements ["ent-1" "ent-2" "ent-3" "ent-4"])
            etype (gen/elements [:artifact :capability :bounty :tracker-item])
            subnet (gen/elements ["bitecho.org/dev" "bitecho.org/infra" "devnet.bitecho.org"])
            auth (gen/elements [pk-a pk-b])
            seq-n (gen/choose 1 20)
            cid (gen/elements [cid-1 cid-2])
            status (gen/elements [:active :closed :revoked])
            tags (gen/set (gen/elements [:pqc :datalog :mcp :eval]) {:max-elements 3})
            ts (gen/choose 1797000000000 1797400000000)]
    {:schema ee/envelope-schema
     :entity/id id
     :entity/type etype
     :entity/subnet subnet
     :entity/authority auth
     :entity/seq seq-n
     :entity/cid cid
     :entity/status status
     :entity/tags tags
     :entity/refs []
     :entity/updated-at-ms ts
     :entity/payload {:note (str "v" seq-n)}}))

(defspec ^{:doc "BIP-UNIFIED-ENTITY-ENVELOPE: fold-envelopes is permutation-invariant, keeps highest :entity/seq, and enforces prev-seqs rollback guard"}
  prop-fold-envelopes-order-independence-and-monotonicity-test
  50
  (prop/for-all [envs (gen/vector gen-envelope 1 25)
                 min-seq (gen/choose 1 10)]
                (let [f1 (ee/fold-envelopes envs)
                      f2 (ee/fold-envelopes (reverse envs))
                      by-key1 (:by-key f1)
                      by-key2 (:by-key f2)
                      prev-seqs (into {} (map (fn [k] [k min-seq]) (keys by-key1)))
                      f-guarded (ee/fold-envelopes envs {:prev-seqs prev-seqs})]
                  (and (true? (:ok? f1))
                       (= by-key1 by-key2)
                       (every? (fn [[_k env]]
                                 (>= (:entity/seq env) min-seq))
                               (:by-key f-guarded))
                       (every? (fn [d] (= :fx/diagnose (:fx/type d))) (:diagnostics f-guarded))))))

(deftest authority-pinning-and-fail-closed-validation-test
  (testing "Spoofed authorities and malformed envelopes fail closed with counted :diagnose"
    (let [good {:schema ee/envelope-schema
                :entity/id "bounty-1"
                :entity/type :bounty
                :entity/subnet "bitecho.org/dev"
                :entity/authority pk-a
                :entity/seq 2
                :entity/cid cid-1
                :entity/status :active
                :entity/tags #{:datalog}
                :entity/refs []
                :entity/updated-at-ms 1797380000000
                :entity/payload {:amount 100}}
          spoof (assoc good :entity/authority pk-b :entity/seq 99)
          malformed {:schema "wrong/v0" :entity/id ""}
          folded (ee/fold-envelopes [good spoof malformed]
                                    {:pinned-authorities {["bitecho.org/dev" :bounty "bounty-1"] pk-a}})]
      (is (and (true? (:ok? folded))
               (= 1 (count (:entities folded)))
               (= pk-a (:entity/authority (first (:entities folded))))
               (= 2 (:entity/seq (first (:entities folded))))))
      (is (= #{:entity-authority-mismatch :malformed-entity-envelope}
             (set (map :reason (:diagnostics folded))))))))

(deftest cross-entity-datalog-join-and-adapters-test
  (testing "Pure adapters lift tracker-item, bounty, and capability into one unified clj-datalog index supporting cross-entity joins"
    (let [e-bip (ee/tracker-item->envelope
                 {:item-id "BIP-UNIFIED-ENTITY-ENVELOPE"
                  :state :open
                  :priority :p1
                  :owner :vector
                  :last-ts-ms 1797380000000}
                 {:subnet "bitecho.org/dev" :authority pk-a :seq 1 :cid cid-1})
          e-bounty (ee/bounty->envelope
                    {:bounty-id "bounty-042"
                     :bip-id "BIP-UNIFIED-ENTITY-ENVELOPE"
                     :amount 500
                     :status :active
                     :updated-at-ms 1797380001000}
                    {:subnet "bitecho.org/dev" :authority pk-a :seq 1 :cid cid-2})
          e-cap (ee/capability->envelope
                 {:capability-id "cap-datalog-query"
                  :capability-type "datalog-query"
                  :status :active
                  :updated-at-ms 1797380002000}
                 {:subnet "bitecho.org/infra" :authority pk-a :seq 1 :cid cid-1})
          e-revoked (assoc e-cap :entity/id "cap-old" :entity/status :revoked)
          folded (ee/fold-envelopes [e-bip e-bounty e-cap e-revoked])
          db (ee/envelopes->db folded)
          ;; Cross-entity join: find all active bounties referencing an open tracker item
          q-join (ee/query-entities
                  db
                  '[:find ?bounty-id ?bip-id
                    :where
                    [?b :entity/type :bounty]
                    [?b :entity/status :active]
                    [?b :entity/id ?bounty-id]
                    [?b :entity/ref-target ?bip-id]
                    [?t :entity/type :tracker-item]
                    [?t :entity/id ?bip-id]
                    [?t :entity/status :active]])
          ;; Active-only capability query excludes :revoked
          q-caps (ee/query-entities
                  db
                  '[:find ?cid
                    :where
                    [?c :entity/type :capability]
                    [?c :entity/status :active]
                    [?c :entity/id ?cid]])]
      (is (and (true? (:ok? folded))
               (empty? (:diagnostics folded))
               (= 1 (:revoked-count folded))
               (true? (:ok? q-join))
               (= #{["bounty-042" "BIP-UNIFIED-ENTITY-ENVELOPE"]} (:rows q-join))
               (true? (:ok? q-caps))
               (= #{["cap-datalog-query"]} (:rows q-caps))))
      (testing "malformed Datalog query fails closed with :diagnose"
        (let [bad-q (ee/query-entities db "not-a-vector")]
          (is (and (false? (:ok? bad-q))
                   (= :invalid-datalog-query (:error bad-q))
                   (= :fx/diagnose (:fx/type (first (:diagnostics bad-q)))))))))))

(deftest pqc-authority-collection-guards-and-query-bounds-test
  (testing "r2: valid-authority? accepts ML-DSA-65 hex (3904/3948) and checksum-verified echp1, rejects forged echp1"
    (let [mldsa-raw (apply str (repeat 3904 "a"))
          mldsa-spki (apply str (repeat 3948 "b"))
          valid-echp1 (:principal-id (bech32m/principal->bech32m cid-1))
          forged-echp1 "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqbadchk"
          base {:schema ee/envelope-schema
                :entity/id "pqc-1"
                :entity/type :artifact
                :entity/subnet "bitecho.org/dev"
                :entity/seq 1
                :entity/cid cid-1
                :entity/status :active
                :entity/tags #{:pqc}
                :entity/refs []
                :entity/updated-at-ms 1797380000000}]
      (is (and (true? (ee/valid-envelope? (assoc base :entity/authority mldsa-raw)))
               (true? (ee/valid-envelope? (assoc base :entity/authority mldsa-spki)))
               (true? (ee/valid-envelope? (assoc base :entity/authority valid-echp1)))
               (false? (ee/valid-envelope? (assoc base :entity/authority forged-echp1)))))
      (is (false? (ee/valid-envelope? (assoc base :entity/authority "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")))))
    (testing "r2: valid-envelope? enforces set? on :entity/tags and vector? of valid maps on :entity/refs"
      (let [base {:schema ee/envelope-schema
                  :entity/id "guard-1"
                  :entity/type :artifact
                  :entity/subnet "bitecho.org/dev"
                  :entity/authority pk-a
                  :entity/seq 1
                  :entity/cid cid-1
                  :entity/status :active
                  :entity/updated-at-ms 1797380000000}]
        (is (and (true? (ee/valid-envelope? (assoc base :entity/tags #{:ok "tag"} :entity/refs [{:rel :refs :target-id "x"}])))
                 (false? (ee/valid-envelope? (assoc base :entity/tags [:not-a-set])))
                 (false? (ee/valid-envelope? (assoc base :entity/tags #{123})))
                 (false? (ee/valid-envelope? (assoc base :entity/refs {:not "a-vector"})))))
        (is (false? (ee/valid-envelope? (assoc base :entity/refs [{:rel :refs :target-id ""}]))))))
    (testing "r2: query-entities caps result rows with counted :diagnose and rejects excessive :where clauses"
      (let [envs (mapv (fn [i]
                         {:schema ee/envelope-schema
                          :entity/id (str "item-" i)
                          :entity/type :artifact
                          :entity/subnet "bitecho.org/dev"
                          :entity/authority pk-a
                          :entity/seq 1
                          :entity/cid cid-1
                          :entity/status :active
                          :entity/tags #{:bulk}
                          :entity/refs []
                          :entity/updated-at-ms (+ 1797380000000 i)})
                       (range 10))
            db (ee/envelopes->db envs)
            q-cap (ee/query-entities db '[:find ?id :where [?e :entity/id ?id]] {:max-rows 3})
            too-many-where (into [:find '?id :where]
                                 (repeat 30 '[?e :entity/id ?id]))
            q-clauses (ee/query-entities db too-many-where)]
        (is (and (true? (:ok? q-cap))
                 (= 3 (count (:rows q-cap)))
                 (true? (:truncated? q-cap))
                 (= 10 (:total-rows q-cap))
                 (= :datalog-query-rows-truncated (:reason (first (:diagnostics q-cap))))
                 (false? (:ok? q-clauses))))
        (is (= :invalid-datalog-query (:error q-clauses)))))))

(deftest r3-multi-ref-fidelity-deep-where-in-and-payload-caps-test
  (testing "r3: per-ref sub-entities preserve exact [rel target subnet] pairs without cross-product"
    (let [multi {:schema ee/envelope-schema
                 :entity/id "task-multi"
                 :entity/type :tracker-item
                 :entity/subnet "bitecho.org/dev"
                 :entity/authority pk-a
                 :entity/seq 1
                 :entity/cid cid-1
                 :entity/status :active
                 :entity/tags #{:p1}
                 :entity/refs [{:rel :blocked-by :target-id "GATE-A" :target-subnet "bitecho.org/ops"}
                               {:rel :references-bip :target-id "BIP-047" :target-subnet "bitecho.org/dev"}]
                 :entity/updated-at-ms 1797380000000
                 :entity/payload {:title "multi-ref"}}
          db (ee/envelopes->db [multi])
          q-refs (ee/query-entities
                  db
                  '[:find ?rel ?tid ?sub
                    :where
                    [?e :entity/id "task-multi"]
                    [?e :entity/ref ?r]
                    [?r :ref/rel ?rel]
                    [?r :ref/target ?tid]
                    [?r :ref/subnet ?sub]])]
      (is (true? (:ok? q-refs)))
      (is (= #{[:blocked-by "GATE-A" "bitecho.org/ops"]
               [:references-bip "BIP-047" "bitecho.org/dev"]}
             (:rows q-refs)))))

  (testing "r3: recursive :where clause counter rejects nested (or ...) exceeding max-query-clauses and rejects unsupported :in"
    (let [db (ee/envelopes->db [])
          nested-or (list* 'or (repeat 28 '[?e :entity/id ?id]))
          q-nested [:find '?id :where nested-or]
          q-bad-in '[:find ?id :in $ ?fn :where [?e :entity/id ?id]]
          q-ok-in '[:find ?id :in $ :where [?e :entity/id ?id]]
          r-nested (ee/query-entities db q-nested)
          r-bad-in (ee/query-entities db q-bad-in)
          r-ok-in (ee/query-entities db q-ok-in)]
      (is (and (false? (:ok? r-nested))
               (= :invalid-datalog-query (:error r-nested))
               (false? (:ok? r-bad-in))
               (= :invalid-datalog-query (:error r-bad-in))))
      (is (true? (:ok? r-ok-in)))))

  (testing "r3: valid-envelope? rejects overly deep or oversized :entity/payload"
    (let [base {:schema ee/envelope-schema
                :entity/id "payload-cap"
                :entity/type :artifact
                :entity/subnet "bitecho.org/dev"
                :entity/authority pk-a
                :entity/seq 1
                :entity/cid cid-1
                :entity/status :active
                :entity/tags #{}
                :entity/refs []
                :entity/updated-at-ms 1797380000000}
          deep-payload (reduce (fn [acc _] {:nested acc}) {:leaf 1} (range 12))
          huge-payload {:blob (apply str (repeat (+ ee/max-payload-chars 100) "x"))}]
      (is (and (true? (ee/valid-envelope? (assoc base :entity/payload {:ok true})))
               (false? (ee/valid-envelope? (assoc base :entity/payload deep-payload)))
               (false? (ee/valid-envelope? (assoc base :entity/payload huge-payload)))))
      ;; M2: pre-serialization node-count cap rejects wide flat collections without stringifying
      (is (false? (ee/valid-envelope? (assoc base :entity/payload {:wide (vec (range (+ ee/max-payload-nodes 50)))}))))))

  (testing "Stage-2 M1: :require-pinned-authority? fails closed on missing pin and supports set-valued multi-seat pins"
    (let [env-a {:schema ee/envelope-schema
                 :entity/id "m1-a"
                 :entity/type :artifact
                 :entity/subnet "bitecho.org/dev"
                 :entity/authority pk-a
                 :entity/seq 1
                 :entity/cid cid-1
                 :entity/status :active
                 :entity/tags #{}
                 :entity/refs []
                 :entity/updated-at-ms 1797380000000}
          env-b (assoc env-a :entity/id "m1-b" :entity/authority pk-b)
          env-unpinned (assoc env-a :entity/id "m1-c" :entity/subnet "unknown.org/sub")
          ;; Strict mode rejects unpinned subnet
          f-strict (ee/fold-envelopes [env-a env-b env-unpinned]
                                      {:require-pinned-authority? true
                                       :pinned-authorities {"bitecho.org/dev" #{pk-a pk-b}}})]
      (is (and (= 2 (:entity-count f-strict))
               (= #{"m1-a" "m1-b"} (set (map :entity/id (:entities f-strict))))
               (some #(= :entity-authority-pin-required (:reason %)) (:diagnostics f-strict))))))

  (testing "Stage-2 L1/L2/L3: keyword :capability-type preserved, mixed-case Bech32m rejected, not-join/or-join bounded"
    (let [cap-env (ee/capability->envelope {:capability-id "cap-kw"
                                            :capability-type :capability/research
                                            :price-echo 10
                                            :burn-floor 100
                                            :updated-at-ms 1797380000000}
                                           {:subnet "bitecho.org/infra" :authority pk-a :seq 1 :cid cid-1})
          mixed-bech32m (str "Echp1" (subs (:principal-id (bech32m/principal->bech32m cid-1)) 5))
          bad-auth-env (assoc cap-env :entity/authority mixed-bech32m)
          db (ee/envelopes->db [cap-env])
          nested-not-join (list* 'not-join '[?e] (repeat 28 '[?e :entity/id ?id]))
          nested-or-join (list* 'or-join '[?e] (repeat 28 '[?e :entity/id ?id]))]
      (is (and (contains? (:entity/tags cap-env) :capability/research)
               (not-any? #(and (keyword? %) (str/starts-with? (name %) ":")) (:entity/tags cap-env))
               (false? (ee/valid-envelope? bad-auth-env))
               (false? (:ok? (ee/query-entities db [:find '?id :where nested-not-join])))))
      (is (false? (:ok? (ee/query-entities db [:find '?id :where nested-or-join])))))))
