(ns bitecho.wave11c-datalog-telemetry-hydration-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 11C (`BIP-050-DATALOG-TELEMETRY-HYDRATION`):
   - Zero raw IPv4/IPv6 leakage across `digest->telemetry-facts` and direct `index/datalog` upserts.
   - Locked `Nexus 2325` `:daily-rollups` contract normalization (`:day-utc`, `:observed-ms`,
     `:stall-ms`, `:deploy-ms`, `:crash-ms`, `:stall-count`, `:max-stall-ms`,
     `:first-sample-ms`, `:last-sample-ms`) without CLJS `{:keys [foo-bar foo_bar]}` shadowing.
   - Idempotent monotonic upsert/retraction & strict bounded per-node caps (`<= 64` stalls,
     `<= 40` daily rollups, `<= 16 KiB` pre-seal cap).
   - Honest SLA time-travel slicing (`:coverage-ratio` in `[0.0, 1.0]`, `:availability nil`
     when unobserved, planned `:deploy-ms` excluded from unplanned downtime).
   - `ensure-read-index` preservation of `:telemetry/*` entities across unrelated state mutations.
   - End-to-end `seal-telemetry-snapshot` -> `exec-telemetry-reconstruct` -> `exec-datalog-query`
     round-trip and ephemeral-node hydration skip."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as ops]
            [bitecho.index.datalog :as read-index]
            [bitecho.observability.core :as obs]
            [bitecho.observability.telemetry-archive :as tarchive]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datalog.query :as dq]))

(def ^:private day-ms 86400000)
(def ^:private base-ts 1797000000000)

(defn- make-ed-kp [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:alg :ed25519
     :public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-kem-member [seed]
  (let [ed (make-ed-kp (str "ed-" seed))
        xkp (sealed/x25519-keypair-from-seed (crypto/sha256 (fressian/utf8->bytes (str "x-" seed))))
        d (crypto/sha256 (fressian/utf8->bytes (str "md-" seed)))
        z (crypto/sha256 (fressian/utf8->bytes (str "mz-" seed)))
        mkp (pqc/mlkem768-keygen-deterministic (fressian/concat-bytes d z))]
    {:member-id (:pub-hex ed)
     :ed ed
     :x25519-pub (:public xkp)
     :x25519-priv (:private xkp)
     :mlkem768-ek (:public-key mkp)
     :mlkem768-dk (:private-key mkp)}))

(defn- make-signed-qc [net-uri val-kps epoch]
  (let [qc-hash (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes (str "qc-" epoch))))
        tuple (cap-dl/chain-state-qc-signing-tuple net-uri epoch)]
    {:source :validator
     :verified? true
     :epoch epoch
     :qc-hash qc-hash
     :signatures (mapv (fn [kp]
                         {:pubkey (:pub-hex kp)
                          :sig-alg (:alg kp)
                          :sig (witness/sign-canonical-witness kp tuple)})
                       val-kps)}))

(defn- make-witness-fixture []
  (let [v1 (make-ed-kp "w11c-v1")
        v2 (make-ed-kp "w11c-v2")
        v3 (make-ed-kp "w11c-v3")
        val-pks [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
        gen-cid (apply str (repeat 64 "a"))
        net-uri "devnet.bitecho.org"
        subnet-id "bitecho.org/observability"
        make-cand (fn [seed ecid created expires]
                    (let [kp (make-ed-kp seed)
                          base {:schema "bitecho.witness-candidate/v1"
                                :entity/type :witness/candidate
                                :network-uri net-uri
                                :pubkey (:pub-hex kp)
                                :sig-alg :ed25519
                                :operator-id (str "op-" seed)
                                :controller-prefix (str "ctrl-" seed)
                                :bond-proof {:asset :ECHO
                                             :amount 10000
                                             :escrow-cid ecid
                                             :locked-until-epoch expires}
                                :disjoint-from-commercial-operators #{:carrier :relay :indexer}
                                :commercial-affiliation :none
                                :registered-epoch created}
                          esc {:escrow-id ecid
                               :payer (:pub-hex kp)
                               :receiver witness/canonical-witness-slash-sink
                               :amount 10000
                               :deliverable-hash (witness/slash-puzzle-cid)
                               :puzzle-hash (witness/slash-puzzle-cid)
                               :created-epoch created
                               :expires-epoch expires
                               :status :locked}]
                      {:kp kp
                       :cand (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base)))
                       :esc esc}))
        batch (mapv #(make-cand (str "w11c-c-" %) (str "w11c-esc-" %) 313200 313400) (range 5))
        kps-by-pub (into {} (map (fn [{:keys [kp]}] [(:pub-hex kp) kp]) batch))
        qc1 (make-signed-qc net-uri [v1 v2] 313200)
        e1 (witness/derive-elected-witness-committee
            (mapv :cand batch)
            {:network-uri net-uri :subnet-id subnet-id :final-qc qc1 :genesis-cid gen-cid :desired-k 5})
        d1 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id subnet-id
             :committee-epoch 1
             :prev-descriptor-cid nil
             :epoch-finalized 313200
             :qc-hash (:qc-hash qc1)
             :candidate-pool-cid (:candidate-pool-cid e1)
             :not-before-epoch 313203
             :epoch-effective 313206
             :valid-from-epoch 313206
             :valid-until-epoch 313334
             :min-key-epoch 1
             :quorum-threshold 4
             :committee (:committee e1)
             :ejected-members []
             :election-seed (:election-seed e1)
             :equivocation-proof nil}
            [v1 v2])]
    {:net-uri net-uri
     :norm-sub subnet-id
     :v-kps [v1 v2 v3]
     :val-pks val-pks
     :kps-by-pub kps-by-pub
     :qc1 qc1
     :d1 d1}))

(defn- day-str [n]
  (let [d (inc (mod (long n) 28))
        mo (inc (mod (quot (long n) 28) 12))]
    (str "2026-" (when (< mo 10) "0") mo "-" (when (< d 10) "0") d)))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 254)
                       (gen/choose 0 255)
                       (gen/choose 0 255)
                       (gen/choose 1 254))))

(def ^:private gen-ipv6
  (gen/elements ["2001:db8::1"
                 "fe80::1ff:fe23:4567:890a"
                 "::1"
                 "2001:0db8:0000:0000:0000:0000:0000:0001"
                 "::ffff:192.0.2.128"]))

;; ---------------------------------------------------------------------------
;; 1. Zero Raw IP Leakage (test.check)
;; ---------------------------------------------------------------------------

(deftest prop-zero-raw-ip-leakage-test
  (testing "digest->telemetry-facts and index/datalog strip forbidden IP keys and redact IPv4/IPv6 literals"
    (let [res (tc/quick-check
               40
               (prop/for-all [ip4 gen-ipv4
                              ip6 gen-ipv6
                              node-suffix (gen/choose 1 99)]
                             (let [digest {:schema "bitecho-telemetry-digest-v1"
                                           :node-id (str "ns" node-suffix "-from-" ip4)
                                           :version (str "0.23.30-" ip6)
                                           :head-epoch 313220
                                           :finalized-epoch 313218
                                           :client-ip ip4
                                           "client_ip" ip4
                                           :peer_ip ip6
                                           :remote-addr ip4
                                           :runtime-summary {:lag-p99-ms 12.5
                                                             :rss-bytes 104857600
                                                             :source-ip ip4
                                                             :note (str "peer " ip6 " timed out")}
                                           :downtime-events [{:cause (str "stall-near-" ip4 "-" ip6)
                                                              :started-ms (+ base-ts 1000)
                                                              :ended-ms (+ base-ts 62000)
                                                              :remote_ip ip4}]
                                           :daily-rollups [{:day-utc "2026-12-20"
                                                            :observed-ms 86400000
                                                            :stall-ms 61000
                                                            :deploy-ms 15000
                                                            :crash-ms 0
                                                            :stall-count 1
                                                            :max-stall-ms 61000
                                                            :first-sample-ms base-ts
                                                            :last-sample-ms (+ base-ts day-ms)
                                                            :raw-ip ip6}]}
                                   norm (tarchive/digest->telemetry-facts digest {:subnet-id "bitecho.org/observability"})
                                   rendered (pr-str (:facts norm))
                                   ri1 (-> (read-index/init-read-index)
                                           (read-index/hydrate-telemetry-digests [norm])
                                           (read-index/upsert-telemetry-digest
                                            {:telemetry/key ["digest" "direct" "bitecho.org/observability" "latest"]
                                             :telemetry/node-id (str "direct-" ip4)
                                             :telemetry/kind :digest
                                             :telemetry/version (str "v-" ip6)
                                             :telemetry/epoch 10
                                             :telemetry/finalized-epoch 9
                                             :telemetry/head-epoch 10
                                             :client-ip ip4
                                             :secret-token "must-not-enter"}))
                                   db-rows (read-index/db->mode-b-datoms (:db ri1) 512)
                                   db-str (pr-str db-rows)]
                               (and (true? (:ok? norm))
                                    (pos? (long (:redacted-ip-count norm)))
                                    (not (str/includes? rendered ip4))
                                    (not (str/includes? rendered ip6))
                                    (not (str/includes? db-str ip4))
                                    (not (str/includes? db-str ip6))
                                    (not (str/includes? db-str "must-not-enter"))
                                    (not (str/includes? db-str ":client-ip"))))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; 2. Idempotency, Bounds & Oversized Rejection (test.check)
;; ---------------------------------------------------------------------------

(deftest prop-idempotent-upsert-and-bounds-test
  (testing "Repeated upserts are idempotent, per-node caps hold (<=64 stalls, <=40 rollups), and >16KiB fails closed"
    (let [res (tc/quick-check
               25
               (prop/for-all [obs1 (gen/choose 1000 40000000)
                              obs2 (gen/choose 40000001 86400000)
                              reps (gen/choose 2 5)]
                             (let [rollup-v1 {:telemetry/key ["daily-rollup" "ns1" "2026-12-20"]
                                              :telemetry/node-id "ns1"
                                              :telemetry/kind :daily-rollup
                                              :telemetry/day-utc "2026-12-20"
                                              :telemetry/observed-ms obs1
                                              :telemetry/stall-ms 1000
                                              :telemetry/deploy-ms 0
                                              :telemetry/crash-ms 0
                                              :telemetry/stall-count 1
                                              :telemetry/max-stall-ms 1000
                                              :telemetry/first-sample-ms base-ts
                                              :telemetry/last-sample-ms (+ base-ts obs1)}
                                   rollup-v2 (assoc rollup-v1
                                                    :telemetry/observed-ms obs2
                                                    :telemetry/last-sample-ms (+ base-ts obs2))
                                   ri1 (reduce (fn [acc _] (read-index/upsert-telemetry-daily-rollup acc rollup-v1))
                                               (read-index/init-read-index)
                                               (range reps))
                                   ri2 (read-index/upsert-telemetry-daily-rollup ri1 rollup-v2)
                                   rows1 (dq/q (:db ri1)
                                               {:find ['?obs]
                                                :where [['?e :telemetry/kind :daily-rollup]
                                                        ['?e :telemetry/node-id "ns1"]
                                                        ['?e :telemetry/observed-ms '?obs]]}
                                               {:allow-partial? true :allow-full-scan? true})
                                   rows2 (dq/q (:db ri2)
                                               {:find ['?obs]
                                                :where [['?e :telemetry/kind :daily-rollup]
                                                        ['?e :telemetry/node-id "ns1"]
                                                        ['?e :telemetry/observed-ms '?obs]]}
                                               {:allow-partial? true :allow-full-scan? true})]
                               (and (:ok? rows1)
                                    (:ok? rows2)
                                    (= [[(long obs1)]] (:results rows1))
                                    (= [[(long obs2)]] (:results rows2))))))]
      (is (:pass? res) (pr-str res)))

    (testing "Strict per-node eviction bounds: <= 64 stalls and <= 40 daily rollups"
      (let [stalls (mapv (fn [i]
                           {:cause :event-loop-stall
                            :started-ms (+ base-ts (* i 100000))
                            :ended-ms (+ base-ts (* i 100000) 65000)})
                         (range 80))
            rollups (mapv (fn [i]
                            {:day-utc (day-str i)
                             :observed-ms 86400000
                             :stall-ms 1000
                             :deploy-ms 0
                             :crash-ms 0
                             :stall-count 1
                             :max-stall-ms 1000
                             :first-sample-ms (+ base-ts (* i day-ms))
                             :last-sample-ms (+ base-ts (* (inc i) day-ms))})
                          (range 50))
            norm (tarchive/digest->telemetry-facts
                  {:node-id "ns2"
                   :head-epoch 100
                   :finalized-epoch 99
                   :downtime-events stalls
                   :daily-rollups rollups})
            ri (-> (read-index/init-read-index)
                   (read-index/hydrate-telemetry-digests [norm]))
            stall-q (dq/q (:db ri)
                          {:find ['?e]
                           :where [['?e :telemetry/kind :stall]
                                   ['?e :telemetry/node-id "ns2"]]}
                          {:allow-partial? true :allow-full-scan? true})
            rollup-q (dq/q (:db ri)
                           {:find ['?d]
                            :where [['?e :telemetry/kind :daily-rollup]
                                    ['?e :telemetry/node-id "ns2"]
                                    ['?e :telemetry/day-utc '?d]]}
                           {:allow-partial? true :allow-full-scan? true})
            ;; Push 25 more distinct stalls directly to prove index-level eviction too
            ri-more (reduce (fn [acc i]
                              (read-index/upsert-telemetry-stall-event
                               acc
                               {:telemetry/key ["stall" "ns2" (+ base-ts (* i 100000)) (+ base-ts (* i 100000) 65000) "event-loop-stall"]
                                :telemetry/node-id "ns2"
                                :telemetry/kind :stall
                                :telemetry/cause :event-loop-stall
                                :telemetry/started-ms (+ base-ts (* i 100000))
                                :telemetry/ended-ms (+ base-ts (* i 100000) 65000)
                                :telemetry/duration-ms 65000}))
                            ri
                            (range 80 105))
            stall-q2 (dq/q (:db ri-more)
                           {:find ['?e]
                            :where [['?e :telemetry/kind :stall]
                                    ['?e :telemetry/node-id "ns2"]]}
                           {:allow-partial? true :allow-full-scan? true})]
        (is (true? (:ok? norm)))
        (is (= 16 (:truncated-stalls norm)))
        (is (= 10 (:truncated-rollups norm)))
        (is (= 64 (count (:results stall-q))))
        (is (= 40 (count (:results rollup-q))))
        (is (= 64 (count (:results stall-q2))))))

    (testing "Oversized > 16 KiB digest fails closed with :telemetry-digest-too-large"
      (let [huge {:node-id "ns3"
                  :runtime-summary {:blob (apply str (repeat 20000 "x"))}}
            res (tarchive/digest->telemetry-facts huge)]
        (is (false? (:ok? res)))
        (is (= :telemetry-digest-too-large (:error res)))))))

;; ---------------------------------------------------------------------------
;; 3. Honest SLA & Time-Travel Slicing (test.check)
;; ---------------------------------------------------------------------------

(deftest prop-honest-sla-and-time-travel-slicing-test
  (testing "Coverage ratio stays in [0.0, 1.0], unobserved returns nil availability, deploy-ms excluded"
    (let [empty-sla (read-index/query-telemetry-sla (read-index/init-read-index)
                                                    {:node-id "ns1" :window-ms (* 7 day-ms)})]
      (is (true? (:ok? empty-sla)))
      (is (= 0 (:observed-ms empty-sla)))
      (is (= 0.0 (:coverage-ratio empty-sla)))
      (is (nil? (:availability empty-sla)))
      (is (false? (:window-complete? empty-sla))))

    (let [stall-only-norm (tarchive/digest->telemetry-facts
                           {:node-id "ns-stall-only"
                            :head-epoch 50
                            :finalized-epoch 49
                            :downtime-events [{:cause :event-loop-stall
                                               :started-ms (+ base-ts 1000)
                                               :ended-ms (+ base-ts 66000)}]})
          stall-only-ri (read-index/hydrate-telemetry-digests (read-index/init-read-index) [stall-only-norm])
          stall-only-sla (read-index/query-telemetry-sla stall-only-ri {:node-id "ns-stall-only" :window-ms day-ms})]
      (is (= 0 (:observed-ms stall-only-sla)))
      (is (= 0.0 (:coverage-ratio stall-only-sla)))
      (is (nil? (:availability stall-only-sla)))
      (is (= 65000 (:stall-ms stall-only-sla)))
      (is (= 1 (:stall-count stall-only-sla))))

    (let [res (tc/quick-check
               30
               (prop/for-all [obs-d1 (gen/choose 1000000 day-ms)
                              stall-d1 (gen/choose 0 500000)
                              deploy-d1 (gen/choose 0 500000)
                              crash-d1 (gen/choose 0 200000)]
                             (let [eff-stall (min stall-d1 obs-d1)
                                   eff-crash (min crash-d1 (max 0 (- obs-d1 eff-stall)))
                                   norm (tarchive/digest->telemetry-facts
                                         {:node-id "ns1"
                                          :head-epoch 100
                                          :finalized-epoch 99
                                          :daily-rollups [{:day-utc "2026-12-20"
                                                           :observed-ms obs-d1
                                                           :stall-ms eff-stall
                                                           :deploy-ms deploy-d1
                                                           :crash-ms eff-crash
                                                           :stall-count (if (pos? eff-stall) 1 0)
                                                           :max-stall-ms eff-stall
                                                           :first-sample-ms base-ts
                                                           :last-sample-ms (+ base-ts day-ms)}
                                                          {:day-utc "2026-12-21"
                                                           :observed-ms day-ms
                                                           :stall-ms 0
                                                           :deploy-ms 120000
                                                           :crash-ms 0
                                                           :stall-count 0
                                                           :max-stall-ms 0
                                                           :first-sample-ms (+ base-ts day-ms)
                                                           :last-sample-ms (+ base-ts (* 2 day-ms))}]})
                                   ri (read-index/hydrate-telemetry-digests (read-index/init-read-index) [norm])
                                   sla-7d (read-index/query-telemetry-sla ri {:node-id "ns1" :window-ms (* 7 day-ms)})
                                   sla-d1 (read-index/query-telemetry-sla ri {:node-id "ns1"
                                                                              :since-ms base-ts
                                                                              :until-ms (+ base-ts day-ms)})
                                   expected-unplanned (+ eff-stall eff-crash)
                                   expected-avail (/ (double (max 0 (- obs-d1 expected-unplanned))) (double obs-d1))]
                               (and (<= 0.0 (:coverage-ratio sla-7d) 1.0)
                                    (< (:coverage-ratio sla-7d) 0.35)
                                    (false? (:window-complete? sla-7d))
                                    (= obs-d1 (:observed-ms sla-d1))
                                    (= expected-unplanned (:unplanned-downtime-ms sla-d1))
                                    (= deploy-d1 (:deploy-ms sla-d1))
                                    (< (Math/abs (- expected-avail (double (:availability sla-d1)))) 1e-9)))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; 4. Preservation Across Unrelated State Mutations
;; ---------------------------------------------------------------------------

(deftest ensure-read-index-preserves-telemetry-test
  (testing "Mutating unrelated state maps rebuilds :read-index without dropping hydrated :telemetry/* entities"
    (let [norm (tarchive/digest->telemetry-facts
                {:node-id "ns1"
                 :head-epoch 42
                 :finalized-epoch 41
                 :daily-rollups [{:day-utc "2026-12-21"
                                  :observed-ms day-ms
                                  :stall-ms 60000
                                  :deploy-ms 0
                                  :crash-ms 0
                                  :stall-count 1
                                  :max-stall-ms 60000
                                  :first-sample-ms base-ts
                                  :last-sample-ms (+ base-ts day-ms)}]})
          st0 {:petnames {"alice" "pk-alice"}}
          ri0 (-> (read-index/ensure-read-index st0)
                  (read-index/hydrate-telemetry-digests [norm])
                  (read-index/with-source-refs st0))
          st1 (-> st0
                  (assoc :read-index ri0)
                  (assoc :petnames {"alice" "pk-alice" "bob" "pk-bob"}))
          ri1 (read-index/ensure-read-index st1)
          tel-q (dq/q (:db ri1)
                      {:find ['?n '?d]
                       :where [['?e :telemetry/kind :daily-rollup]
                               ['?e :telemetry/node-id '?n]
                               ['?e :telemetry/day-utc '?d]]}
                      {:allow-partial? true :allow-full-scan? true})
          pet-q (read-index/query-petname-by-pubkey ri1 "pk-bob")]
      (is (= "bob" pet-q))
      (is (= [["ns1" "2026-12-21"]] (:results tel-q))))))

;; ---------------------------------------------------------------------------
;; 5. End-to-End telemetry-reconstruct -> datalog-query + Ephemeral Guard
;; ---------------------------------------------------------------------------

(deftest end-to-end-reconstruct-to-datalog-query-and-ephemeral-test
  (testing "exec-telemetry-reconstruct hydrates :telemetry/* facts queryable via exec-datalog-query; ephemeral skips"
    (let [fix (make-witness-fixture)
          subnet-id (:norm-sub fix)
          d1 (:d1 fix)
          reader (make-kem-member "w11c-reader")
          author (make-ed-kp "w11c-author")
          mk1 (crypto/sha256 (fressian/utf8->bytes "w11c-mk-1"))
          digest (assoc (obs/build-telemetry-digest
                         {:node-id "ns1"
                          :version "0.23.30"
                          :head-epoch 313215
                          :finalized-epoch 313214
                          :runtime-summary {:lag-p99-ms 8.2 :rss-bytes 52428800}
                          :downtime-events [{:cause :event-loop-stall
                                             :started-ms (+ base-ts 5000)
                                             :ended-ms (+ base-ts 67000)
                                             :client-ip "203.0.113.9"}]})
                        :daily-rollups [{:day-utc "2026-12-21"
                                         :observed-ms 86400000
                                         :stall-ms 62000
                                         :deploy-ms 10000
                                         :crash-ms 0
                                         :stall-count 1
                                         :max-stall-ms 62000
                                         :first-sample-ms base-ts
                                         :last-sample-ms (+ base-ts day-ms)}]
                        :note "seen from 198.51.100.42")
          snap (tarchive/seal-telemetry-snapshot
                {:subnet-id subnet-id
                 :key-epoch 1
                 :epoch-finalized 313214
                 :witness-epoch 313215
                 :prev-cid nil
                 :digest digest
                 :reader reader})
          store {(:snapshot-cid snap) snap}
          ptr0 {:pointer/subnet subnet-id
                :pointer/path (str "telemetry/archive/313214/" (:snapshot-cid snap))
                :pointer/target (:snapshot-cid snap)
                :pointer/authority (:pub-hex author)
                :pointer/leader-term 1
                :pointer/seq 1
                :pointer/timestamp 1797720000000
                :pointer/proof {:proof/type :self}}
          ptr1 (assoc ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private author) (data/canonical-pointer-signing-payload (data/canonical-pointer-map ptr0)))))
          dst1 (assoc-in (data/init-data-state) [:pointers [subnet-id (:pointer/path ptr1)]] ptr1)
          mp1 (data/generate-merkle-proof dst1 subnet-id (:pointer/path ptr1))
          wtup1 (cap-dl/witness-signing-tuple subnet-id 313215 (:root mp1))
          wsigs1 (mapv (fn [m]
                         (let [kp (get (:kps-by-pub fix) (:pubkey m))]
                           {:pubkey (:pub-hex kp)
                            :sig-alg (:alg kp)
                            :sig (witness/sign-canonical-witness kp wtup1)}))
                       (take (:quorum-threshold d1) (:committee d1)))
          ent (tarchive/sign-reader-entitlement (:ed reader)
                                                {:subnet-id subnet-id :epoch-range [1 2] :nonce "w11c-n-1" :expires-at-epoch 313500})
          arch-proof {:epoch-keybox {:subnet-id subnet-id :key-epoch 1}
                      :rotation-anchor {:min-key-epoch 1
                                        :committee-epoch (:committee-epoch d1)
                                        :descriptor-cid (:descriptor-cid d1)
                                        :valid-from-epoch (:valid-from-epoch d1)
                                        :valid-until-epoch (:valid-until-epoch d1)}
                      :witness-batch {:subnet-id subnet-id :witness-epoch 313215 :merkle-root (:root mp1)}
                      :quorum-proof {:signatures wsigs1}
                      :merkle-proof mp1}
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned :gate/trust-anchors #{(:pub-hex (:ed reader))}}}
          qc-w (assoc (:qc1 fix) :epoch 313220 :signatures
                      (mapv (fn [kp]
                              {:pubkey (:pub-hex kp)
                               :sig-alg (:alg kp)
                               :sig (witness/sign-canonical-witness kp (cap-dl/chain-state-qc-signing-tuple (:net-uri fix) 313220))})
                            (take 2 (:v-kps fix))))
          base-st {:epoch 313215
                   :subnet-id subnet-id
                   :subnet-policies {subnet-id policy}
                   :witness-chain [d1]
                   :chain-state-qc qc-w
                   :trusted-root-anchors {:network-uri (:net-uri fix)
                                          :genesis-validator-committee (:val-pks fix)}
                   :archival-keyboxes {subnet-id {1 {:epoch-master-key mk1}}}
                   :telemetry-snapshot-store store
                   :diagnostics {}}
          rec-res (ops/exec-telemetry-reconstruct
                   base-st
                   {"cmd" "telemetry-reconstruct"
                    "subnet_id" subnet-id
                    "head_cid" (:snapshot-cid snap)
                    "reader_pubkey" (:pub-hex (:ed reader))
                    "reader" reader
                    "reader_entitlement" ent
                    "archival_proof" arch-proof
                    "skip_witness_verify" true
                    "key_epoch" 1
                    "max_snapshots" 10})
          dl-res (ops/exec-datalog-query
                  (:state rec-res)
                  {"query" (pr-str {:find ['?n '?day '?obs '?stall]
                                    :where [['?e :telemetry/kind :daily-rollup]
                                            ['?e :telemetry/node-id '?n]
                                            ['?e :telemetry/day-utc '?day]
                                            ['?e :telemetry/observed-ms '?obs]
                                            ['?e :telemetry/stall-ms '?stall]]})})
          ephem-h (ops/hydrate-telemetry-into-read-index
                   (assoc base-st :ephemeral-node? true)
                   subnet-id
                   [{:snapshot-cid (:snapshot-cid snap)
                     :epoch-finalized 313214
                     :witness-epoch 313215
                     :digest digest}])
          sla (read-index/query-telemetry-sla (get-in rec-res [:state :read-index])
                                              {:node-id "ns1" :window-ms day-ms})
          ri-str (pr-str (read-index/db->mode-b-datoms (get-in rec-res [:state :read-index :db]) 512))]
      (is (true? (get-in rec-res [:response "ok"])) (pr-str (:response rec-res)))
      (is (= 3 (get-in rec-res [:response "indexed_telemetry_count"])))
      (is (true? (get-in dl-res [:response "ok"])) (pr-str (:response dl-res)))
      (is (= [["ns1" "2026-12-21" 86400000 62000]] (get-in dl-res [:response "results"])))
      (is (= 1 (:indexed-count (ops/hydrate-telemetry-into-read-index base-st subnet-id [{:snapshot-cid (:snapshot-cid snap) :epoch-finalized 313214 :witness-epoch 313215 :digest {:node-id "ns-extra"}}]))))
      (is (= 0 (:indexed-count ephem-h)))
      (is (nil? (:read-index (:state ephem-h))))
      (is (= 86400000 (:observed-ms sla)))
      (is (= 62000 (:stall-ms sla)))
      (is (not (str/includes? ri-str "203.0.113.9")))
      (is (not (str/includes? ri-str "198.51.100.42"))))))
