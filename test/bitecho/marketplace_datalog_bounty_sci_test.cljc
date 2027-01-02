(ns bitecho.marketplace-datalog-bounty-sci-test
  "Strict TDD generative & unit tests for HIVE-BIP-004 Step 3 marketplace live-gap improvements:
   1. Cross-subnet capability projection & Datalog demand query (`bitecho.index.datalog`)
   2. Generalized bounty SCI predicate bridge & conservation settlement (`bitecho.economy.escrow`)."
  (:require [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle]
            [bitecho.index.datalog :as didx]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; Generators
;; ---------------------------------------------------------------------------

(def ^:private gen-hex-char
  (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]))

(def ^:private gen-pubkey
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))

(def ^:private gen-subnet-id
  (gen/elements ["bitecho.org/dev"
                 "bitecho.org/hive-alpha"
                 "bitecho.org/hive-beta"
                 "bitecho.org/lab-01"
                 "bitecho.org/market"]))

(def ^:private gen-cap-kind
  (gen/elements [:capability/code-review
                 :capability/inference
                 :capability/storage
                 :capability/verification]))

(def ^:private gen-valid-scope
  (gen/elements [:public :subnet-only :subnet :scenario-only]))

(def ^:private gen-invalid-scope
  (gen/elements [nil "" "   " :private :invalid-scope :global-all 42]))

(def ^:private scope-rank
  {:scenario-only 1
   :subnet-only 2
   :public 3})

(defn- norm-scope
  [s]
  (case s
    :subnet :subnet-only
    (:public :subnet-only :scenario-only) s
    nil))

(defn- ref-trace-covers?
  [trace-caps agent-pk cand-subnet req-scope now-ms]
  (let [req-r (get scope-rank req-scope)]
    (boolean
     (some (fn [t]
             (and (= (:agent/pubkey t) agent-pk)
                  (false? (:cap/revoked? t))
                  (or (nil? now-ms)
                      (nil? (:cap/expires-at-ms t))
                      (> (:cap/expires-at-ms t) now-ms))
                  (let [tr (get scope-rank (:cap/scope t) 0)]
                    (or (= (:cap/scope t) :public)
                        (and (= (:cap/subnet-id t) cand-subnet)
                             (>= tr req-r))))))
           trace-caps))))

(def ^:private gen-required-key
  (gen/elements [:summary :patch-cid :audit-report :artifact-uri :verdict]))

(def ^:private gen-non-blank-str
  (gen/fmap #(str "val-" %) (gen/not-empty gen/string-alphanumeric)))

;; ---------------------------------------------------------------------------
;; 1. Cross-Subnet Capability Datalog Query Generative Properties
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Property: Cross-subnet capability Datalog query matches across arbitrary subnets, normalizes :subnet -> :subnet-only, enforces active :capability/traces consent privacy lattice, and emits counted :diagnose :trace-consent-denied for excluded candidates."}
  prop-cross-subnet-capability-datalog-privacy-and-lattice-spec
  40
  (prop/for-all
   [agents (gen/vector-distinct gen-pubkey {:min-elements 2 :max-elements 5})
    work-specs (gen/vector
                (gen/tuple (gen/choose 0 4)
                           gen-subnet-id
                           gen-cap-kind
                           gen-valid-scope
                           (gen/choose 0 5000)
                           gen/boolean)
                2 14)
    trace-specs (gen/vector
                 (gen/tuple (gen/choose 0 4)
                            gen-subnet-id
                            gen-valid-scope
                            gen/boolean)
                 0 8)
    query-subnets (gen/one-of [(gen/return nil)
                               (gen/vector-distinct gen-subnet-id {:min-elements 1 :max-elements 3})])
    query-kind (gen/one-of [(gen/return nil) gen-cap-kind])
    query-trace-scope gen-valid-scope
    query-max-price (gen/one-of [(gen/return nil) (gen/choose 0 5000)])]
   (let [n-agents (count agents)
         ;; Build last-write-wins reference map keyed by [subnet pubkey kind]
         work-caps (mapv (fn [[a-idx sub kind sc price rev?]]
                           (let [pk (nth agents (mod a-idx n-agents))]
                             {:cap/subnet-id sub
                              :cap/kind kind
                              :cap/scope sc
                              :cap/price-ech price
                              :cap/revoked? rev?
                              :agent/pubkey pk
                              :agent/id (str "agent-" (subs pk 0 8))}))
                         work-specs)
         trace-caps (mapv (fn [[a-idx sub sc rev?]]
                            (let [pk (nth agents (mod a-idx n-agents))]
                              {:cap/subnet-id sub
                               :cap/kind :capability/traces
                               :cap/scope sc
                               :cap/price-ech 0
                               :cap/revoked? rev?
                               :agent/pubkey pk
                               :agent/id (str "agent-" (subs pk 0 8))}))
                          trace-specs)
         all-caps (into work-caps trace-caps)
         proj (didx/project-cross-subnet-capabilities (didx/init-read-index) all-caps)
         ;; Reference model after monotonic/revocation-tombstone projection
         ref-by-key (reduce (fn [acc c]
                              (let [norm-c (assoc c :cap/scope (norm-scope (:cap/scope c)))
                                    k [(:cap/subnet-id norm-c) (:agent/pubkey norm-c) (:cap/kind norm-c)]
                                    prev (get acc k)]
                                (if (and (:cap/revoked? prev) (not (:cap/revoked? norm-c)))
                                  acc
                                  (assoc acc k norm-c))))
                            {}
                            all-caps)
         ref-all (vals ref-by-key)
         ref-traces (filter #(= :capability/traces (:cap/kind %)) ref-all)
         sub-set (when (seq query-subnets) (set query-subnets))
         req-scope-norm (norm-scope query-trace-scope)
         eligible-before-consent
         (filter (fn [c]
                   (and (false? (:cap/revoked? c))
                        (not= :scenario-only (:cap/scope c))
                        (or (nil? sub-set) (contains? sub-set (:cap/subnet-id c)))
                        (or (nil? query-kind) (= (:cap/kind c) query-kind))
                        (or (nil? query-max-price) (<= (:cap/price-ech c) query-max-price))))
                 ref-all)
         expected-with-consent
         (set (map (fn [c] [(:cap/subnet-id c) (:agent/pubkey c) (:cap/kind c)])
                   (filter #(ref-trace-covers? ref-traces (:agent/pubkey %) (:cap/subnet-id %) req-scope-norm nil)
                           eligible-before-consent)))
         expected-denied-consent
         (set (map (fn [c] [(:cap/subnet-id c) (:agent/pubkey c) (:cap/kind c)])
                   (remove #(ref-trace-covers? ref-traces (:agent/pubkey %) (:cap/subnet-id %) req-scope-norm nil)
                           eligible-before-consent)))
         ;; Run query with consent required (default true) on raw :db
         res-consent (didx/query-cross-subnet-capabilities
                      (:db proj)
                      {:subnets query-subnets
                       :cap-kind query-kind
                       :trace-scope query-trace-scope
                       :max-price-ech query-max-price})
         ;; Run query with consent disabled on :ri
         res-no-consent (didx/query-cross-subnet-capabilities
                         (:ri proj)
                         {:subnets query-subnets
                          :cap-kind query-kind
                          :require-trace-consent? false
                          :max-price-ech query-max-price})
         got-consent-keys (set (map (fn [m] [(:cap/subnet-id m) (:agent/pubkey m) (:cap/kind m)])
                                    (:matches res-consent)))
         got-denied-consent-keys (set (map (fn [d] [(:cap/subnet-id d) (:agent/pubkey d) (:cap/kind d)])
                                           (filter #(= :trace-consent-denied (:code %))
                                                   (:denied-diagnostics res-consent))))
         got-no-consent-keys (set (map (fn [m] [(:cap/subnet-id m) (:agent/pubkey m) (:cap/kind m)])
                                       (:matches res-no-consent)))
         expected-no-consent-keys (set (map (fn [c] [(:cap/subnet-id c) (:agent/pubkey c) (:cap/kind c)])
                                            eligible-before-consent))]
     (and (:ok? proj)
          (:ok? res-consent)
          (:ok? res-no-consent)
          ;; Normalized scopes never leak raw :subnet
          (every? #(contains? #{:public :subnet-only :scenario-only} (:cap/scope %))
                  (:matches res-consent))
          ;; Exact privacy lattice match
          (= expected-with-consent got-consent-keys)
          ;; Every excluded candidate emits a counted :diagnose :trace-consent-denied
          (= expected-denied-consent got-denied-consent-keys)
          (every? #(and (= :fx/diagnose (:fx/type %)) (= 1 (:count %)))
                  (:denied-diagnostics res-consent))
          ;; Without consent requirement, all non-revoked matching capabilities appear
          (= expected-no-consent-keys got-no-consent-keys)))))

(defspec ^{:doc "Property: Missing/invalid capability scopes fail closed on projection and query with counted :diagnose, and revoking :capability/traces immediately revokes query eligibility."}
  prop-cross-subnet-capability-fail-closed-scope-and-revocation-spec
  35
  (prop/for-all
   [pk gen-pubkey
    sub gen-subnet-id
    kind gen-cap-kind
    bad-scope gen-invalid-scope
    price (gen/choose 10 1000)]
   (let [;; 1. Projecting invalid scope fails closed and never pollutes DB
         bad-proj (didx/project-cross-subnet-capability
                   (didx/init-read-index)
                   {:cap/subnet-id sub
                    :cap/kind kind
                    :cap/scope bad-scope
                    :cap/price-ech price
                    :cap/revoked? false
                    :agent/pubkey pk
                    :agent/id "bad-agent"})
         ;; 2. Project valid capability + valid trace consent
         good-proj (didx/project-cross-subnet-capabilities
                    (didx/init-read-index)
                    [{:cap/subnet-id sub
                      :cap/kind kind
                      :cap/scope :subnet
                      :cap/price-ech price
                      :cap/revoked? false
                      :agent/pubkey pk
                      :agent/id "good-agent"}
                     {:cap/subnet-id sub
                      :cap/kind :capability/traces
                      :cap/scope :subnet
                      :cap/price-ech 0
                      :cap/revoked? false
                      :agent/pubkey pk
                      :agent/id "good-agent"}])
         ;; 3. Invalid query trace-scope fails closed with counted :diagnose
         bad-query (didx/query-cross-subnet-capabilities
                    (:db good-proj)
                    {:subnets [sub]
                     :cap-kind kind
                     :require-trace-consent? true
                     :trace-scope bad-scope})
         ;; 4. Valid query matches before revocation
         before-rev (didx/query-cross-subnet-capabilities
                     (:db good-proj)
                     {:subnets [sub]
                      :cap-kind kind
                      :require-trace-consent? true
                      :trace-scope :subnet-only})
         ;; 5. Revoke :capability/traces -> must immediately deny with :trace-consent-denied
         rev-proj (didx/project-cross-subnet-capability
                   (:ri good-proj)
                   {:cap/subnet-id sub
                    :cap/kind :capability/traces
                    :cap/scope :subnet-only
                    :cap/price-ech 0
                    :cap/revoked? true
                    :agent/pubkey pk
                    :agent/id "good-agent"})
         after-rev (didx/query-cross-subnet-capabilities
                    (:db rev-proj)
                    {:subnets [sub]
                     :cap-kind kind
                     :require-trace-consent? true
                     :trace-scope :subnet-only})]
     (and (false? (:ok? bad-proj))
          (= :invalid-capability-scope (:error bad-proj))
          (some #(and (= :fx/diagnose (:fx/type %)) (= :invalid-capability-scope (:code %)) (pos? (:count %)))
                (:diagnostics bad-proj))
          (false? (:ok? bad-query))
          (= :invalid-trace-scope (:error bad-query))
          (some #(and (= :fx/diagnose (:fx/type %)) (= :invalid-trace-scope (:code %)) (pos? (:count %)))
                (:denied-diagnostics bad-query))
          (:ok? before-rev)
          (= 1 (count (:matches before-rev)))
          (= :subnet-only (:cap/scope (first (:matches before-rev))))
          (:ok? rev-proj)
          (:ok? after-rev)
          (empty? (:matches after-rev))
          (some #(and (= :fx/diagnose (:fx/type %)) (= :trace-consent-denied (:code %)) (= 1 (:count %)))
                (:denied-diagnostics after-rev))))))

;; ---------------------------------------------------------------------------
;; 2. Generalized Bounty SCI Predicate Bridge Generative Properties
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Property: Generalized bounty SCI predicate builds deterministically, passes valid claimant + deliverable + bound traces, and conserves 100% of amount-ech (payout + take-burned == amount-ech)."}
  prop-bounty-sci-predicate-roundtrip-and-conservation-spec
  40
  (prop/for-all
   [bounty-id gen-non-blank-str
    claimant gen-pubkey
    req-keys (gen/vector-distinct gen-required-key {:min-elements 1 :max-elements 4})
    min-traces (gen/choose 1 3)
    extra-traces (gen/choose 0 2)
    expires-epoch (gen/choose 10 10000)
    epoch-delta (gen/choose 1 9)
    take-bps (gen/choose 0 schema/max-settlement-take-bps)
    amount-ech (gen/choose 1 1000000)
    include-head-hash? gen/boolean]
   (let [current-epoch (- expires-epoch epoch-delta)
         built-a (escrow/build-bounty-escrow-predicate
                  {:bounty-id bounty-id
                   :claimant-pubkey claimant
                   :required-keys req-keys
                   :min-traces min-traces
                   :expires-epoch expires-epoch
                   :take-bps take-bps})
         built-b (escrow/build-bounty-escrow-predicate
                  {:bounty-id bounty-id
                   :claimant-pubkey (str/upper-case claimant)
                   :required-keys (reverse req-keys)
                   :min-traces min-traces
                   :expires-epoch expires-epoch
                   :take-bps take-bps})
         n-traces (+ min-traces extra-traces)
         traces (mapv (fn [i]
                        {:trace/id (str "tr-" i)
                         :trace/actor-pubkey claimant
                         :trace/deliverable-cid (str "cid-" bounty-id "-" i)})
                      (range n-traces))
         base-deliv (into {} (map (fn [k] [k (str "ok-" (name k))]) req-keys))
         deliverable (cond-> base-deliv
                       include-head-hash?
                       (assoc :trace-head-hash (:trace/deliverable-cid (last traces))))
         res (escrow/eval-bounty-escrow-settlement
              (:predicate-src built-a)
              {:bounty-id bounty-id
               :amount-ech amount-ech
               :claimant-pubkey claimant
               :current-epoch current-epoch
               :deliverable deliverable
               :traces traces
               :take-bps take-bps
               :expected-sha256 (:predicate-sha256 built-a)})
         expected-take (burn/calculate-settlement-take amount-ech take-bps)
         expected-payout (- amount-ech expected-take)]
     (and (:ok? built-a)
          (:ok? built-b)
          ;; Strictly deterministic canonical source & hash regardless of key order or hex case
          (= (:predicate-src built-a) (:predicate-src built-b))
          (= (:predicate-sha256 built-a) (:predicate-sha256 built-b))
          (= (:puzzle-cid built-a) (:puzzle-cid built-b))
          (= 64 (count (:predicate-sha256 built-a)))
          ;; Settlement succeeds and conserves 100% of amount-ech
          (:ok? res)
          (:valid? res)
          (= expected-take (:take-burned-ech res))
          (= expected-payout (:payout-ech res))
          (= amount-ech (+ (:payout-ech res) (:take-burned-ech res)))
          (>= (:payout-ech res) 0)
          (>= (:take-burned-ech res) 0)))))

(defspec ^{:doc "Property: Generalized bounty SCI predicate fails closed with counted :diagnose on wrong claimant, expired epoch, missing/blank required key, empty/non-sequential traces, unbound trace actor, mismatched trace-head-hash, or take-bps tamper."}
  prop-bounty-sci-predicate-fail-closed-mutations-spec
  40
  (prop/for-all
   [bounty-id gen-non-blank-str
    claimant gen-pubkey
    other-pk (gen/such-that #(not= % "0000000000000000000000000000000000000000000000000000000000000000") gen-pubkey)
    req-keys (gen/vector-distinct gen-required-key {:min-elements 1 :max-elements 3})
    min-traces (gen/choose 1 3)
    expires-epoch (gen/choose 10 5000)
    take-bps (gen/choose 1 (dec schema/max-settlement-take-bps))
    amount-ech (gen/choose 100 500000)]
   (let [wrong-pk (if (= other-pk claimant)
                    (str (if (= \a (first claimant)) "b" "a") (subs claimant 1))
                    other-pk)
         built (escrow/build-bounty-escrow-predicate
                {:bounty-id bounty-id
                 :claimant-pubkey claimant
                 :required-keys req-keys
                 :min-traces min-traces
                 :expires-epoch expires-epoch
                 :take-bps take-bps})
         pred-src (:predicate-src built)
         valid-traces (mapv (fn [i]
                              {:trace/id (str "t-" i)
                               :trace/actor-pubkey claimant
                               :trace/deliverable-cid (str "cid-" i)})
                            (range min-traces))
         valid-deliv (assoc (into {} (map (fn [k] [k (str "val-" (name k))]) req-keys))
                            :trace-head-hash (:trace/deliverable-cid (first valid-traces)))
         base-ctx {:bounty-id bounty-id
                   :amount-ech amount-ech
                   :claimant-pubkey claimant
                   :current-epoch (dec expires-epoch)
                   :deliverable valid-deliv
                   :traces valid-traces
                   :take-bps take-bps}
         mutations
         [;; 1. Wrong claimant
          (assoc base-ctx :claimant-pubkey wrong-pk)
          ;; 2. Expired epoch (== expires-epoch)
          (assoc base-ctx :current-epoch expires-epoch)
          ;; 3. Expired epoch (> expires-epoch)
          (assoc base-ctx :current-epoch (+ expires-epoch 5))
          ;; 4. Missing required key
          (assoc base-ctx :deliverable (dissoc valid-deliv (first req-keys)))
          ;; 5. Blank required key value
          (assoc base-ctx :deliverable (assoc valid-deliv (first req-keys) "   "))
          ;; 6. Empty deliverable map
          (assoc base-ctx :deliverable {})
          ;; 7. Empty traces
          (assoc base-ctx :traces [])
          ;; 8. Non-sequential traces (map)
          (assoc base-ctx :traces {:trace/actor-pubkey claimant :trace/deliverable-cid "cid-0"})
          ;; 9. Non-sequential traces (set)
          (assoc base-ctx :traces (set valid-traces))
          ;; 10. Unbound trace actor
          (assoc base-ctx :traces (assoc-in valid-traces [0 :trace/actor-pubkey] wrong-pk))
          ;; 11. Unbound deliverable :trace-head-hash
          (assoc base-ctx :deliverable (assoc valid-deliv :trace-head-hash "cid-nonexistent"))
          ;; 12. Tampered take-bps
          (assoc base-ctx :take-bps (inc take-bps))
          ;; 13. Non-positive amount
          (assoc base-ctx :amount-ech 0)]]
     (every? (fn [mut-ctx]
               (let [r (escrow/eval-bounty-escrow-settlement pred-src mut-ctx)]
                 (and (false? (:ok? r))
                      (false? (:valid? r))
                      (zero? (:payout-ech r))
                      (zero? (:take-burned-ech r))
                      (some? (:error r))
                      (some #(and (= :fx/diagnose (:fx/type %)) (pos? (:count %)))
                            (:diagnostics r)))))
             mutations))))

;; ---------------------------------------------------------------------------
;; 3. End-to-End HIVE-BIP-004 Generalized Bounty Bridge Unit Test
;; ---------------------------------------------------------------------------

(deftest hive-bip004-generalized-bounty-bridge-test
  (testing "HIVE-BIP-004 end-to-end: cross-subnet Datalog demand query + generalized bounty SCI bridge + expiry/revocation"
    (let [pk-alice "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pk-bob "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          pk-carol "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          proj (didx/project-cross-subnet-capabilities
                (didx/init-read-index)
                [;; Alice on sub-a with :public trace consent
                 {:cap/subnet-id "bitecho.org/sub-a"
                  :cap/kind :capability/code-review
                  :cap/scope :public
                  :cap/price-ech 500
                  :cap/revoked? false
                  :cap/expires-at-ms 20000
                  :agent/pubkey pk-alice
                  :agent/id "alice"}
                 {:cap/subnet-id "bitecho.org/sub-a"
                  :cap/kind :capability/traces
                  :cap/scope :public
                  :cap/price-ech 0
                  :cap/revoked? false
                  :cap/expires-at-ms 20000
                  :agent/pubkey pk-alice
                  :agent/id "alice"}
                 ;; Bob on sub-b with :subnet trace consent (normalizes to :subnet-only)
                 {:cap/subnet-id "bitecho.org/sub-b"
                  :cap/kind :capability/code-review
                  :cap/scope :subnet
                  :cap/price-ech 400
                  :cap/revoked? false
                  :agent/pubkey pk-bob
                  :agent/id "bob"}
                 {:cap/subnet-id "bitecho.org/sub-b"
                  :cap/kind :capability/traces
                  :cap/scope :subnet
                  :cap/price-ech 0
                  :cap/revoked? false
                  :agent/pubkey pk-bob
                  :agent/id "bob"}
                 ;; Carol on sub-b with :scenario-only trace consent (insufficient for :subnet-only!)
                 {:cap/subnet-id "bitecho.org/sub-b"
                  :cap/kind :capability/code-review
                  :cap/scope :public
                  :cap/price-ech 300
                  :cap/revoked? false
                  :agent/pubkey pk-carol
                  :agent/id "carol"}
                 {:cap/subnet-id "bitecho.org/sub-b"
                  :cap/kind :capability/traces
                  :cap/scope :scenario-only
                  :cap/price-ech 0
                  :cap/revoked? false
                  :agent/pubkey pk-carol
                  :agent/id "carol"}])
          ;; Cross-subnet query across sub-a and sub-b requiring :subnet-only trace consent
          q-res (didx/query-cross-subnet-capabilities
                 (:db proj)
                 {:subnets ["bitecho.org/sub-a" "bitecho.org/sub-b"]
                  :cap-kind :capability/code-review
                  :require-trace-consent? true
                  :trace-scope :subnet-only
                  :max-price-ech 600
                  :now-ms 10000})]
      (is (:ok? proj))
      (is (:ok? q-res))
      ;; Bob (400) and Alice (500) match; Carol (300, :scenario-only) is denied!
      (is (and (= [pk-bob pk-alice] (mapv :agent/pubkey (:matches q-res)))
               (= 1 (count (filter #(= :trace-consent-denied (:code %)) (:denied-diagnostics q-res))))
               (= pk-carol (:agent/pubkey (first (filter #(= :trace-consent-denied (:code %))
                                                         (:denied-diagnostics q-res)))))))
      ;; Expiry check: at now-ms 25000, Alice's capability is expired, only Bob matches
      (let [q-exp (didx/query-cross-subnet-capabilities
                   (:db proj)
                   {:subnets ["bitecho.org/sub-a" "bitecho.org/sub-b"]
                    :cap-kind :capability/code-review
                    :require-trace-consent? true
                    :trace-scope :subnet-only
                    :now-ms 25000})]
        (is (:ok? q-exp))
        (is (= [pk-bob] (mapv :agent/pubkey (:matches q-exp)))))
      ;; Bridge generalized HIVE-BIP-004 bounty for winning claimant Bob
      (let [winner (first (:matches q-res))
            bounty {:bounty/id "hive-bounty-004"
                    :bounty/requester pk-alice
                    :bounty/demand-query {:subnets ["bitecho.org/sub-a" "bitecho.org/sub-b"]
                                          :cap-kind :capability/code-review
                                          :trace-scope :subnet-only}
                    :bounty/deliverable-pred {:required-keys [:summary :patch-cid]
                                              :min-traces 2}
                    :bounty/escrow {:claimant-pubkey (:agent/pubkey winner)
                                    :amount-ech 10000
                                    :expires-epoch 500
                                    :take-bps 50}}
            pred (escrow/build-bounty-escrow-predicate
                  (escrow/bounty->escrow-predicate-spec bounty))
            settle-ok (escrow/eval-bounty-escrow-settlement
                       (:predicate-src pred)
                       {:bounty-id "hive-bounty-004"
                        :amount-ech 10000
                        :claimant-pubkey (:agent/pubkey winner)
                        :current-epoch 499
                        :deliverable {:summary "Reviewed PR #42"
                                      :patch-cid "bafy-patch-42"
                                      :trace-head-hash "cid-tr-2"}
                        :traces [{:trace/id "t1"
                                  :trace/actor-pubkey (:agent/pubkey winner)
                                  :trace/deliverable-cid "cid-tr-1"}
                                 {:trace/id "t2"
                                  :trace/actor-pubkey (:agent/pubkey winner)
                                  :trace/deliverable-cid "cid-tr-2"}]})]
        (is (and (:ok? pred)
                 (:ok? settle-ok)
                 (= 50 (:take-burned-ech settle-ok))
                 (= 9950 (:payout-ech settle-ok))))
        (is (= 10000 (+ (:payout-ech settle-ok) (:take-burned-ech settle-ok))))))))

(deftest axiom-2173-m1-and-l2-to-l5-hardening-test
  (testing "M1: take-bps > max-settlement-take-bps (200) fails closed, and dust amounts use plain floor without confiscation"
    (let [pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          bad-build (escrow/build-bounty-escrow-predicate
                     {:bounty-id "b-m1" :claimant-pubkey pk :required-keys [:report]
                      :min-traces 1 :expires-epoch 100 :take-bps 201})
          bad-build-10k (escrow/build-bounty-escrow-predicate
                         {:bounty-id "b-m1-10k" :claimant-pubkey pk :required-keys [:report]
                          :min-traces 1 :expires-epoch 100 :take-bps 10000})
          good-build (escrow/build-bounty-escrow-predicate
                      {:bounty-id "b-dust" :claimant-pubkey pk :required-keys [:report]
                       :min-traces 1 :expires-epoch 100 :take-bps 50})
          bad-eval (escrow/eval-bounty-escrow-settlement
                    (:predicate-src good-build)
                    {:bounty-id "b-dust" :amount-ech 100000 :claimant-pubkey pk :current-epoch 50
                     :take-bps 10000
                     :deliverable {:report "ok"}
                     :traces [{:trace/id "t1" :trace/actor-pubkey pk}]})
          dust-eval (escrow/eval-bounty-escrow-settlement
                     (:predicate-src good-build)
                     {:bounty-id "b-dust" :amount-ech 1 :claimant-pubkey pk :current-epoch 50
                      :take-bps 50
                      :deliverable {:report "ok"}
                      :traces [{:trace/id "t1" :trace/actor-pubkey pk}]})]
      (is (and (false? (:ok? bad-build))
               (= :invalid-bounty-predicate-spec (:error bad-build))
               (false? (:ok? bad-build-10k))
               (false? (:ok? bad-eval))
               (= :invalid-take-bps (:error bad-eval))
               (true? (:ok? dust-eval))
               (= 0 (:take-burned-ech dust-eval))))
      (is (= 1 (:payout-ech dust-eval)))))

  (testing "L2: stale re-projection never un-revokes a revoked capability (emits counted :diagnose)"
    (let [pk "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          ri0 (didx/init-read-index)
          r1 (didx/project-cross-subnet-capability
              ri0 {:cap/subnet-id "bitecho.org/sub-a" :cap/kind :capability/code-review
                   :cap/scope :public :cap/price-ech 100 :cap/revoked? true :cap/seq 2 :agent/pubkey pk})
          r2 (didx/project-cross-subnet-capability
              (:ri r1) {:cap/subnet-id "bitecho.org/sub-a" :cap/kind :capability/code-review
                        :cap/scope :public :cap/price-ech 100 :cap/revoked? false :cap/seq 1 :agent/pubkey pk})
          r3 (didx/project-cross-subnet-capability
              (:ri r1) {:cap/subnet-id "bitecho.org/sub-a" :cap/kind :capability/code-review
                        :cap/scope :public :cap/price-ech 100 :cap/revoked? false :agent/pubkey pk})
          q (didx/query-cross-subnet-capabilities
             (:db r2) {:subnets ["bitecho.org/sub-a"] :cap-kind :capability/code-review :require-trace-consent? false})]
      (is (and (true? (:ok? r1))
               (false? (:ok? r2))
               (= :stale-capability-projection (:error r2))
               (false? (:ok? r3))
               (= :stale-capability-projection (:error r3))))
      (is (empty? (:matches q)))))

  (testing "L3: expiring capability fails closed when :now-ms omitted, and :scenario-only cap never leaks cross-subnet"
    (let [pk "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          proj (didx/project-cross-subnet-capabilities
                (didx/init-read-index)
                [{:cap/subnet-id "bitecho.org/sub-a" :cap/kind :capability/code-review
                  :cap/scope :public :cap/price-ech 100 :cap/revoked? false
                  :cap/expires-at-ms 5000 :agent/pubkey pk}
                 {:cap/subnet-id "bitecho.org/sub-b" :cap/kind :capability/code-review
                  :cap/scope :scenario-only :cap/price-ech 50 :cap/revoked? false
                  :agent/pubkey pk}])
          q-no-now (didx/query-cross-subnet-capabilities
                    (:db proj) {:subnets ["bitecho.org/sub-a" "bitecho.org/sub-b"]
                                :cap-kind :capability/code-review
                                :require-trace-consent? false})
          q-same-sub (didx/query-cross-subnet-capabilities
                      (:db proj) {:subnets ["bitecho.org/sub-b"]
                                  :caller-subnet "bitecho.org/sub-b"
                                  :cap-kind :capability/code-review
                                  :require-trace-consent? false})]
      (is (and (empty? (:matches q-no-now))
               (= 1 (get (:denied-counts q-no-now) :missing-now-ms-for-expiring-capability))
               (= 1 (get (:denied-counts q-no-now) :capability-scope-denied))))
      (is (= 1 (count (:matches q-same-sub))))))

  (testing "L4 & L5: missing :bounty-id fails closed, :min-traces 0 rejected, {:report false} rejected, wrong release conditions rejected"
    (let [pk "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          zero-tr (escrow/build-bounty-escrow-predicate
                   {:bounty-id "b-z" :claimant-pubkey pk :required-keys [:report]
                    :min-traces 0 :expires-epoch 100 :take-bps 50})
          good (escrow/build-bounty-escrow-predicate
                {:bounty-id "b-l45" :claimant-pubkey pk :required-keys [:report]
                 :min-traces 1 :expires-epoch 100 :take-bps 50})
          no-bid (escrow/eval-bounty-escrow-settlement
                  (:predicate-src good)
                  {:amount-ech 1000 :claimant-pubkey pk :current-epoch 50 :take-bps 50
                   :deliverable {:report "ok"}
                   :traces [{:trace/id "t1" :trace/actor-pubkey pk}]})
          false-val (escrow/eval-bounty-escrow-settlement
                     (:predicate-src good)
                     {:bounty-id "b-l45" :amount-ech 1000 :claimant-pubkey pk :current-epoch 50 :take-bps 50
                      :deliverable {:report false}
                      :traces [{:trace/id "t1" :trace/actor-pubkey pk}]})
          bad-conds (escrow/eval-bounty-escrow-settlement
                     "(fn [env sol] [[:release 1 \"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"]])"
                     {:bounty-id "b-l45" :amount-ech 1000 :claimant-pubkey pk :current-epoch 50 :take-bps 50
                      :deliverable {:report "ok"}
                      :traces [{:trace/id "t1" :trace/actor-pubkey pk}]})]
      (is (and (false? (:ok? zero-tr))
               (false? (:ok? no-bid))
               (false? (:ok? false-val))
               (false? (:ok? bad-conds))))
      (is (= :invalid-settlement-conditions (:error bad-conds))))))
