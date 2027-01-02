(ns bitecho.cap.status-test
  "Canonical telemetry retention, stall accumulation, Datalog telemetry hydration, and attribution test suite (graduated from D71 & Waves 11b–11c)."
  (:require [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.status :as status]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.persistence :as hub-pers]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datalog.query :as dq]))

;; =============================================================================
;; Graduated from wave11b_telemetry_retention_and_stall_acc_test.cljc
;; =============================================================================

(def ^:private day-ms 86400000)

(defspec ^{:doc "Wave 11B: epoch-ms->day-utc emits valid YYYY-MM-DD strings, is monotonic, and advances exactly across UTC midnight."}
  prop-epoch-ms->day-utc-valid-and-monotonic 80
  (prop/for-all [base-days (gen/choose 19000 22000)
                 offset-ms (gen/choose 0 (dec day-ms))
                 extra-days (gen/choose 1 40)]
                (let [t0 (+ (* (long base-days) day-ms) (long offset-ms))
                      t1 (+ t0 (* (long extra-days) day-ms))
                      d0 (status/epoch-ms->day-utc t0)
                      d1 (status/epoch-ms->day-utc t1)]
                  (and (string? d0)
                       (string? d1)
                       (boolean (re-matches #"\d{4}-\d{2}-\d{2}" d0))
                       (boolean (re-matches #"\d{4}-\d{2}-\d{2}" d1))
                       (neg? (compare d0 d1))))))

(defspec ^{:doc "Wave 11B: record-stall-sample detects joint head==finalized freezes via default :max-frozen-ms (60000ms) at 10s resolution and closes cleanly when finalized advances."}
  prop-record-stall-sample-detects-joint-freeze-at-10s 60
  (prop/for-all [frozen-ticks (gen/choose 7 18)
                 base-epoch (gen/choose 100000 400000)]
                (let [t0 1797897600000
                      l0 (status/record-startup-event nil {:node-id "node1" :now-ms t0})
                      ;; Baseline sample at t0 establishes finalized-epoch = base-epoch
                      l1 (status/record-stall-sample l0 {:node-id "node1"
                                                         :now-ms t0
                                                         :head-epoch base-epoch
                                                         :finalized-epoch base-epoch})
                      ;; Feed frozen-ticks 10s samples where head == finalized == base-epoch (0 lag, joint freeze!)
                      [l-frozen t-end]
                      (reduce (fn [[acc _] idx]
                                (let [ts (+ t0 (* (long idx) 10000))]
                                  [(status/record-stall-sample acc {:node-id "node1"
                                                                    :now-ms ts
                                                                    :head-epoch base-epoch
                                                                    :finalized-epoch base-epoch})
                                   ts]))
                              [l1 t0]
                              (range 1 (inc frozen-ticks)))
                      ;; At tick 6 (t0 + 60000ms), freeze must have opened :active-stall-started-ms = t0 + 60000
                      opened-at (:active-stall-started-ms l-frozen)
                      ;; Advance finalized-epoch at next 10s tick -> closes stall
                      t-rec (+ t-end 10000)
                      l-rec (status/record-stall-sample l-frozen {:node-id "node1"
                                                                  :now-ms t-rec
                                                                  :head-epoch (inc base-epoch)
                                                                  :finalized-epoch (inc base-epoch)})
                      stall-ev (last (filter #(= :finalization-stall (:cause %)) (:downtime-events l-rec)))
                      expected-dur (- t-rec (+ t0 status/default-max-frozen-ms))]
                  (and (= (+ t0 status/default-max-frozen-ms) opened-at)
                       (nil? (:active-stall-started-ms l-rec))
                       (some? stall-ev)
                       (= expected-dur (:duration-ms stall-ev))))))

(defspec ^{:doc "Wave 11B: daily SLA rollups retain up to 35 UTC days in ascending order, match the locked Nexus 2325 / 11C contract verbatim, and keep build-telemetry-digest <= 16 KiB with zero raw IPs."}
  prop-daily-rollup-retention-35d-and-digest-cap 40
  (prop/for-all [num-days (gen/choose 1 42)
                 samples-per-day (gen/choose 2 6)]
                (let [t-base 1795046400000 ;; 2026-11-19T00:00:00Z
                      l0 (status/record-startup-event nil {:node-id "ns1" :now-ms t-base})
                      final-ledger
                      (reduce
                       (fn [acc d]
                         (let [day-start (+ t-base (* (long d) day-ms))]
                           (reduce
                            (fn [l s]
                              (let [ts (+ day-start (* (long s) 10000))
                                    ep (+ 300000 (* d 100) s)]
                                (status/record-stall-sample l {:node-id "ns1"
                                                               :now-ms ts
                                                               :head-epoch ep
                                                               :finalized-epoch ep})))
                            acc
                            (range samples-per-day))))
                       l0
                       (range num-days))
                      rollups (:daily-rollups final-ledger)
                      days (mapv :day-utc rollups)
                      pub (status/prepare-telemetry-publication
                           {:node-id "ns1"
                            :version "0.23.28"
                            :bundle-sha256 "abcd1234"
                            :uptime-ms 60000
                            :restart-count (:restart-count final-ledger)
                            :restart-causes (:restart-causes final-ledger)
                            :downtime-events (status/effective-downtime-events final-ledger (+ t-base (* (long num-days) day-ms)))
                            :daily-rollups rollups
                            :head-epoch 335000
                            :finalized-epoch 335000
                            :runtime-summary {:rss-bytes 100000000 :client-ip "198.51.100.7"}})
                      digest (:digest pub)]
                  (and (= (min num-days status/default-daily-rollup-retention-days) (count rollups))
                       (= days (vec (sort days)))
                       (every? (fn [r]
                                 (and (string? (:day-utc r))
                                      (<= 0 (:observed-ms r) day-ms)
                                      (<= 0 (:stall-ms r) day-ms)
                                      (<= 0 (:deploy-ms r) day-ms)
                                      (<= 0 (:crash-ms r) day-ms)
                                      (>= (:stall-count r) 0)
                                      (>= (:max-stall-ms r) 0)
                                      (<= (:first-sample-ms r) (:last-sample-ms r))))
                               rollups)
                       (= (count rollups) (count (:daily-rollups digest)))
                       (<= (:byte-size pub) status/default-network-digest-max-bytes)
                       (not (str/includes? (:edn-str pub) "198.51.100.7"))
                       (nil? (get-in digest [:runtime-summary :client-ip]))))))

(defspec ^{:doc "Wave 11B: compute-multi-window-sla reports honest observed-ms & coverage-ratio in [0,1] for 24h/7d/30d and never invents unobserved history."}
  prop-multi-window-sla-honest-coverage 50
  (prop/for-all [observed-days (gen/choose 1 10)
                 stall-per-day (gen/choose 0 300000)
                 deploy-per-day (gen/choose 0 60000)]
                (let [t-now 1797897600000
                      rollups (mapv (fn [i]
                                      (let [d-start (- t-now (* (long (inc i)) day-ms))
                                            d-end (+ d-start (- day-ms 1000))]
                                        {:day-utc (status/epoch-ms->day-utc d-start)
                                         :observed-ms day-ms
                                         :stall-ms stall-per-day
                                         :deploy-ms deploy-per-day
                                         :crash-ms 0
                                         :stall-count (if (pos? stall-per-day) 1 0)
                                         :max-stall-ms stall-per-day
                                         :first-sample-ms d-start
                                         :last-sample-ms d-end}))
                                    (reverse (range observed-days)))
                      digest (status/build-telemetry-digest {:node-id "ns1"
                                                             :head-epoch 336000
                                                             :finalized-epoch 336000
                                                             :daily-rollups rollups})
                      mw (status/compute-multi-window-sla [digest] {:now-ms t-now})
                      w24 (get-in mw [:windows :24h])
                      w7 (get-in mw [:windows :7d])
                      w30 (get-in mw [:windows :30d])]
                  (and (<= 0.0 (:coverage-ratio w24) 1.0)
                       (<= 0.0 (:coverage-ratio w7) 1.0)
                       (<= 0.0 (:coverage-ratio w30) 1.0)
                       ;; 30d window with <= 10 observed days can NEVER claim >= 0.5 coverage or complete!
                       (< (:coverage-ratio w30) 0.5)
                       (false? (:window-complete? w30))
                       ;; Unobserved 30d window with empty digests must report :availability nil (never fake 100%!)
                       (nil? (:availability (get-in (status/compute-multi-window-sla [] {:now-ms t-now}) [:windows :30d])))
                       ;; Planned deploy-ms must NOT reduce unplanned availability when stall-per-day == 0
                       (if (zero? stall-per-day)
                         (= 1.0 (:availability w30))
                         (< (:availability w30) 1.0))))))

(deftest telemetry-index-and-sla-publication-contract-test
  (testing "prepare-telemetry-index-publication and prepare-sla-publication expose multi-window SLA & index cleanly"
    (let [t-now 1797897600000
          d1 (status/build-telemetry-digest {:node-id "node1" :version "0.23.28" :bundle-sha256 "sha1"
                                             :head-epoch 336010 :finalized-epoch 336009
                                             :daily-rollups [{:day-utc "2026-12-21" :observed-ms 43200000
                                                              :stall-ms 60000 :deploy-ms 5000 :crash-ms 0
                                                              :stall-count 1 :max-stall-ms 60000
                                                              :first-sample-ms (- t-now 43200000)
                                                              :last-sample-ms t-now}]})
          d2 (status/build-telemetry-digest {:node-id "ns1" :version "0.23.28" :bundle-sha256 "sha1"
                                             :head-epoch 336010 :finalized-epoch 336010
                                             :daily-rollups [{:day-utc "2026-12-21" :observed-ms 43200000
                                                              :stall-ms 0 :deploy-ms 0 :crash-ms 0
                                                              :stall-count 0 :max-stall-ms 0
                                                              :first-sample-ms (- t-now 43200000)
                                                              :last-sample-ms t-now}]})
          idx-pub (status/prepare-telemetry-index-publication [d2 d1] {:now-ms t-now :subnet "bitecho.org/infra"})
          sla-pub (status/prepare-sla-publication [d1 d2] {:window-ms day-ms :now-ms t-now})]
      (is (and (= "telemetry/index.edn" (:path idx-pub))
               (= "bitecho.org/infra" (:subnet idx-pub))
               (<= (:byte-size idx-pub) status/default-network-digest-max-bytes)
               (= ["node1" "ns1"] (mapv :node-id (get-in idx-pub [:index :nodes])))
               (= "telemetry/node1/digest.edn" (:digest-path (first (get-in idx-pub [:index :nodes]))))))
      ;; sla/latest.edn keeps backwards-compatible keys AND adds :windows {:24h :7d :30d}
      (is (and (= "sla/latest.edn" (:path sla-pub))
               (map? (get-in sla-pub [:sla :windows :24h]))
               (map? (get-in sla-pub [:sla :windows :7d]))
               (map? (get-in sla-pub [:sla :windows :30d]))))
      (is (< (get-in sla-pub [:sla :windows :30d :coverage-ratio]) 0.1)))))

;; =============================================================================
;; Graduated from wave11c_datalog_telemetry_hydration_test.cljc
;; =============================================================================

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* cap-dl/read-index-ops] (f))))

(def ^:private base-ts 1797000000000)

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

(defspec ^{:doc "digest->telemetry-facts and index/datalog strip forbidden IP keys and redact IPv4/IPv6 literals"}
  prop-zero-raw-ip-leakage-test 40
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
                      norm (status/digest->telemetry-facts digest {:subnet-id "bitecho.org/observability"})
                      rendered (pr-str (:facts norm))
                      ri1 (-> (cap-dl/init-read-index)
                              (cap-dl/hydrate-telemetry-digests [norm])
                              (cap-dl/upsert-telemetry-digest
                               {:telemetry/key ["digest" "direct" "bitecho.org/observability" "latest"]
                                :telemetry/node-id (str "direct-" ip4)
                                :telemetry/kind :digest
                                :telemetry/version (str "v-" ip6)
                                :telemetry/epoch 10
                                :telemetry/finalized-epoch 9
                                :telemetry/head-epoch 10
                                :client-ip ip4
                                :secret-token "must-not-enter"}))
                      db-rows (cap-dl/db->mode-b-datoms (:db ri1) 512)
                      db-str (pr-str db-rows)]
                  (and (true? (:ok? norm))
                       (pos? (long (:redacted-ip-count norm)))
                       (not (str/includes? rendered ip4))
                       (not (str/includes? rendered ip6))
                       (not (str/includes? db-str ip4))
                       (not (str/includes? db-str ip6))
                       (not (str/includes? db-str "must-not-enter"))
                       (not (str/includes? db-str ":client-ip"))))))

(defspec ^{:doc "Repeated telemetry upserts are idempotent, per-node caps hold (<=64 stalls, <=40 rollups), and >16KiB fails closed."}
  prop-idempotent-upsert-and-bounds 25
  (prop/for-all [obs1 (gen/choose 1000 40000000)
                 obs2 (gen/choose 40000001 86400000)
                 reps (gen/choose 2 5)]
                (let [r1 {:telemetry/key ["daily-rollup" "ns1" "2026-12-20"] :telemetry/node-id "ns1" :telemetry/kind :daily-rollup
                          :telemetry/day-utc "2026-12-20" :telemetry/observed-ms obs1 :telemetry/stall-ms 1000 :telemetry/deploy-ms 0
                          :telemetry/crash-ms 0 :telemetry/stall-count 1 :telemetry/max-stall-ms 1000
                          :telemetry/first-sample-ms base-ts :telemetry/last-sample-ms (+ base-ts obs1)}
                      ri1 (reduce (fn [acc _] (cap-dl/upsert-telemetry-daily-rollup acc r1)) (cap-dl/init-read-index) (range reps))
                      ri2 (cap-dl/upsert-telemetry-daily-rollup ri1 (assoc r1 :telemetry/observed-ms obs2 :telemetry/last-sample-ms (+ base-ts obs2)))
                      q-obs #(dq/q (:db %) {:find ['?obs] :where [['?e :telemetry/kind :daily-rollup] ['?e :telemetry/node-id "ns1"] ['?e :telemetry/observed-ms '?obs]]}
                                   {:allow-partial? true :allow-full-scan? true})
                      norm (status/digest->telemetry-facts
                            {:node-id "ns2" :head-epoch 100 :finalized-epoch 99
                             :downtime-events (mapv #(hash-map :cause :event-loop-stall :started-ms (+ base-ts (* % 100000)) :ended-ms (+ base-ts (* % 100000) 65000)) (range 80))
                             :daily-rollups (mapv #(hash-map :day-utc (day-str %) :observed-ms day-ms :stall-ms 1000 :deploy-ms 0 :crash-ms 0 :stall-count 1 :max-stall-ms 1000
                                                             :first-sample-ms (+ base-ts (* % day-ms)) :last-sample-ms (+ base-ts (* (inc %) day-ms))) (range 50))})
                      ri-b (cap-dl/hydrate-telemetry-digests (cap-dl/init-read-index) [norm])
                      huge (status/digest->telemetry-facts {:node-id "ns3" :runtime-summary {:blob (apply str (repeat 20000 "x"))}})]
                  (and (= [[(long obs1)]] (:results (q-obs ri1)))
                       (= [[(long obs2)]] (:results (q-obs ri2)))
                       (:ok? norm) (= [16 10] [(:truncated-stalls norm) (:truncated-rollups norm)])
                       (= 64 (count (:results (dq/q (:db ri-b) {:find ['?e] :where [['?e :telemetry/kind :stall] ['?e :telemetry/node-id "ns2"]]} {:allow-partial? true :allow-full-scan? true}))))
                       (= 40 (count (:results (dq/q (:db ri-b) {:find ['?d] :where [['?e :telemetry/kind :daily-rollup] ['?e :telemetry/node-id "ns2"] ['?e :telemetry/day-utc '?d]]} {:allow-partial? true :allow-full-scan? true}))))
                       (= :telemetry-digest-too-large (:error huge))))))

(defspec ^{:doc "Coverage ratio stays in [0.0, 1.0], unobserved returns nil availability, and deploy-ms is excluded from unplanned downtime."}
  prop-honest-sla-and-time-travel-slicing 30
  (prop/for-all [obs-d1 (gen/choose 1000000 day-ms)
                 stall-d1 (gen/choose 0 500000)
                 deploy-d1 (gen/choose 0 500000)
                 crash-d1 (gen/choose 0 200000)]
                (let [eff-stall (min stall-d1 obs-d1)
                      eff-crash (min crash-d1 (max 0 (- obs-d1 eff-stall)))
                      empty-sla (cap-dl/query-telemetry-sla (cap-dl/init-read-index) {:node-id "ns1" :window-ms (* 7 day-ms)})
                      norm (status/digest->telemetry-facts
                            {:node-id "ns1" :head-epoch 100 :finalized-epoch 99
                             :daily-rollups [{:day-utc "2026-12-20" :observed-ms obs-d1 :stall-ms eff-stall :deploy-ms deploy-d1 :crash-ms eff-crash
                                              :stall-count (if (pos? eff-stall) 1 0) :max-stall-ms eff-stall :first-sample-ms base-ts :last-sample-ms (+ base-ts day-ms)}
                                             {:day-utc "2026-12-21" :observed-ms day-ms :stall-ms 0 :deploy-ms 120000 :crash-ms 0
                                              :stall-count 0 :max-stall-ms 0 :first-sample-ms (+ base-ts day-ms) :last-sample-ms (+ base-ts (* 2 day-ms))}]})
                      ri (cap-dl/hydrate-telemetry-digests (cap-dl/init-read-index) [norm])
                      sla-7d (cap-dl/query-telemetry-sla ri {:node-id "ns1" :window-ms (* 7 day-ms)})
                      sla-d1 (cap-dl/query-telemetry-sla ri {:node-id "ns1" :since-ms base-ts :until-ms (+ base-ts day-ms)})
                      unplanned (+ eff-stall eff-crash)
                      exp-avail (/ (double (max 0 (- obs-d1 unplanned))) (double obs-d1))]
                  (and (nil? (:availability empty-sla)) (zero? (:observed-ms empty-sla))
                       (<= 0.0 (:coverage-ratio sla-7d) 0.35) (false? (:window-complete? sla-7d))
                       (= [obs-d1 unplanned deploy-d1] [(:observed-ms sla-d1) (:unplanned-downtime-ms sla-d1) (:deploy-ms sla-d1)])
                       (< (Math/abs (- exp-avail (double (:availability sla-d1)))) 1e-9)))))

(deftest ensure-read-index-preserves-telemetry-test
  (testing "Mutating unrelated state maps rebuilds :read-index without dropping hydrated :telemetry/* entities"
    (let [norm (status/digest->telemetry-facts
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
          ri0 (-> (cap-dl/ensure-read-index st0)
                  (cap-dl/hydrate-telemetry-digests [norm])
                  (cap-dl/with-source-refs st0))
          st1 (-> st0
                  (assoc :read-index ri0)
                  (assoc :petnames {"alice" "pk-alice" "bob" "pk-bob"}))
          ri1 (cap-dl/ensure-read-index st1)
          tel-q (dq/q (:db ri1)
                      {:find ['?n '?d]
                       :where [['?e :telemetry/kind :daily-rollup]
                               ['?e :telemetry/node-id '?n]
                               ['?e :telemetry/day-utc '?d]]}
                      {:allow-partial? true :allow-full-scan? true})
          pet-q (cap-dl/query-petname-by-pubkey ri1 "pk-bob")]
      (is (= "bob" pet-q))
      (is (= [["ns1" "2026-12-21"]] (:results tel-q))))))

;; =============================================================================
;; Graduated from d71_bip033_pr2_telemetry_and_attribution_test.cljc
;; =============================================================================

(deftest item5-auto-update-status-visibility-test
  (testing "ctl status surfaces explicit auto_update block when disabled and when enabled"
    (let [disabled-status (status/render-status
                           {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                           {:runtime :node-light-node :now-ms 1796320000000})
          au-off (get disabled-status "auto_update")]
      (is (and (map? au-off)
               (false? (get au-off "enabled"))
               (nil? (get au-off "pointer"))
               (= 0 (get au-off "trusted_authorities_count"))
               (nil? (get au-off "last_check_ms"))
               (nil? (get au-off "last_error"))))
      (is (= "opt-in-flags-not-set" (get au-off "disabled_reason"))))
    (let [enabled-status (status/render-status
                          {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                          {:runtime :node-light-node
                           :now-ms 1796320000000
                           :auto-update {:enabled? true
                                         :pointer "https://bitecho.org/releases/canary.edn"
                                         :trusted-authorities-count 3
                                         :last-check-ms 1796319995000
                                         :last-error nil}})
          au-on (get enabled-status "auto_update")]
      (is (and (true? (get au-on "enabled"))
               (= "https://bitecho.org/releases/canary.edn" (get au-on "pointer"))
               (= 3 (get au-on "trusted_authorities_count"))
               (= 1796319995000 (get au-on "last_check_ms"))
               (nil? (get au-on "last_error"))))
      (is (nil? (get au-on "disabled_reason"))))))

(defspec ^{:doc "Generative invariant (Gate 3): `transport_healthy` recovers to true once live transport is healthy even when historical `:last-error` is non-nil, while preserving `diagnostics.last_error`."}
  item7-gate3-transport-healthy-non-sticky-prop 50
  (prop/for-all [hist-err (gen/elements ["relay-timeout" "ws-reset" "transient-502" "dial-failed"])
                 open-peers (gen/choose 0 5)
                 relay-fallback? gen/boolean
                 degraded? gen/boolean
                 sync-stalled? gen/boolean]
                (let [live-path? (or (pos? open-peers) relay-fallback?)
                      open-peer-vec (mapv #(str "peer-" %) (range open-peers))
                      rctx {:runtime :node-light-node
                            :now-ms 1796320000000
                            :mesh-summary {:open-peers open-peer-vec
                                           :relay-fallback-active? relay-fallback?
                                           :degraded? degraded?
                                           :phase (if live-path? :open :down)
                                           :last-error hist-err}
                            :sync-state {:stalled? sync-stalled?
                                         :finalized-epoch 100
                                         :last-sync-ms 1796319999000}}
                      rendered (status/render-status
                                {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                                rctx)
                      expected-healthy? (and live-path? (not degraded?) (not sync-stalled?))]
                  (and (= expected-healthy? (get rendered "transport_healthy"))
                       (= hist-err (get-in rendered ["diagnostics" "last_error"]))))))

(defspec ^{:doc "Generative invariant (Item 8): `peers.p2p_open_count` and `peers.session_open_count` are coherent and `phase` is never \"idle\" while connected with relay-fallback or open sessions."}
  item8-coherent-peers-sessions-and-phase-prop 50
  (prop/for-all [p2p-count (gen/choose 0 4)
                 open-sess-count (gen/choose 1 6)
                 closed-sess-count (gen/choose 0 3)
                 relay-fallback? gen/boolean]
                (let [open-sessions (into {}
                                          (for [i (range open-sess-count)]
                                            [(str "s-open-" i)
                                             {:session-id (str "s-open-" i)
                                              :peer (str "peer-" i)
                                              :state :open
                                              :p2p {:connected? (< i p2p-count)
                                                    :transport (if (< i p2p-count) "https" "mesh")}}]))
                      closed-sessions (into {}
                                            (for [i (range closed-sess-count)]
                                              [(str "s-closed-" i)
                                               {:session-id (str "s-closed-" i)
                                                :peer (str "cpeer-" i)
                                                :state :closed}]))
                      rendered (status/render-status
                                {:pubkey "pk-test"
                                 :subnet-id "devnet.bitecho.org"
                                 :sessions (merge open-sessions closed-sessions)}
                                {:runtime :node-light-node
                                 :now-ms 1796320000000
                                 :mesh-summary {:open-peers (mapv #(str "peer-" %) (range p2p-count))
                                                :relay-fallback-active? relay-fallback?
                                                :phase :idle}})
                      peers-map (get rendered "peers")]
                  (and (= p2p-count (get peers-map "p2p_open_count"))
                       (= open-sess-count (get peers-map "session_open_count"))
                       (if (or (pos? p2p-count) relay-fallback? (pos? open-sess-count))
                         (= "open" (get rendered "phase"))
                         true)))))

(defspec ^{:doc "Generative invariant (Gate 4): `monotonic-delta-ms` converts monotonic ns deltas accurately, clamps negative deltas to 0, and `ctl-latency-excluded-cmd?` excludes wait/wait-event."}
  item9-gate4-monotonic-latency-and-long-poll-exclusion-prop 100
  (prop/for-all [t0 (gen/choose 0 1000000000000)
                 delta-ms (gen/choose -5000 60000)]
                (let [t1 (+ t0 (* delta-ms 1000000))
                      computed (status/monotonic-delta-ms t0 t1)]
                  (and (= (max 0 delta-ms) computed)
                       (>= computed 0)
                       (true? (status/ctl-latency-excluded-cmd? "wait"))
                       (true? (status/ctl-latency-excluded-cmd? :wait))
                       (true? (status/ctl-latency-excluded-cmd? "wait-event"))
                       (true? (status/ctl-latency-excluded-cmd? :wait-event))
                       (false? (status/ctl-latency-excluded-cmd? "status"))
                       (false? (status/ctl-latency-excluded-cmd? "broadcast"))))))

(deftest item12-gate6-ab-attribution-and-gc-mode-test
  (testing "Off-heap attribution surfaces gc_attribution_mode, scratch & tls buffers, and achieves <= 5% unattributed ABs"
    (let [mem-acct (status/compute-memory-accounting
                    {:rss-bytes (* 120 1024 1024)
                     :heap-used-bytes (* 40 1024 1024)
                     :heap-total-bytes (* 60 1024 1024)
                     :external-bytes (* 12 1024 1024)
                     :array-buffers-bytes (* 10 1024 1024)}
                    {:hot-blob-cache-bytes (* 1 1024 1024)
                     :snapshot-scratch-ab-bytes (* 2 1024 1024)
                     :state-machine-ab-bytes (* 1 1024 1024)
                     :datachannel-session-ab-bytes (* 512 1024)
                     :tls-http-static-ab-bytes (* 512 1024)
                     :node-runtime-baseline-ab-bytes (* 4 1024 1024)
                     :v8-pending-gc-ab-bytes (* 768 1024)})
          rendered (status/render-status
                    {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                    {:runtime :node-light-node
                     :now-ms 1796320000000
                     :off-heap-attribution (assoc mem-acct
                                                  :snapshot-scratch-ab-bytes (* 2 1024 1024)
                                                  :tls-http-static-ab-bytes (* 512 1024)
                                                  :gc-attribution-mode "expose-gc")})
          oha (get rendered "off_heap_attribution")]
      (is (and (<= (:unattributed-ab-pct mem-acct) 5.0)
               (= "expose-gc" (get oha "gc_attribution_mode"))
               (= (* 2 1024 1024) (get oha "snapshot_scratch_ab_bytes"))))
      (is (= (* 512 1024) (get oha "tls_http_static_ab_bytes"))))))

(defspec ^{:doc "Generative invariant (BIP-033 M2): `record-auto-update-check` updates `:last-check-ms` monotonically and sets/clears `:last-error` without losing config fields."}
  prop-item5-record-auto-update-check-monotonic-and-clears-error 50
  (prop/for-all [ticks (gen/vector
                        (gen/tuple
                         (gen/choose 1700000000000 1800000000000)
                         (gen/one-of [(gen/return nil)
                                      (gen/return "")
                                      (gen/elements ["fetch-pointer-failed"
                                                     "malformed-pointer-edn"
                                                     "http-503"
                                                     "mesh-chunk-timeout"])]))
                        1 20)]
                (let [init {:enabled? true
                            :pointer "https://bitecho.org/config/devnet/canary.edn"
                            :trusted-authorities-count 2
                            :last-check-ms 1700000000000
                            :last-error nil
                            :disabled-reason nil}
                      final-au (reduce (fn [au [ts err]]
                                         (let [au' (status/record-auto-update-check au ts err)]
                                           (assert (>= (:last-check-ms au') (:last-check-ms au)))
                                           (assert (= (:pointer au') (:pointer au)))
                                           (assert (= (:enabled? au') (:enabled? au)))
                                           au'))
                                       init
                                       ticks)
                      [_ last-err] (last ticks)]
                  (and (= (:enabled? final-au) true)
                       (= (:pointer final-au) "https://bitecho.org/config/devnet/canary.edn")
                       (= (:trusted-authorities-count final-au) 2)
                       (>= (:last-check-ms final-au) (apply max (map first ticks)))
                       (if (or (nil? last-err) (= "" last-err))
                         (nil? (:last-error final-au))
                         (= last-err (:last-error final-au)))))))

(defspec ^{:doc "Generative invariant (BIP-033 M1): `encode-light-state` with `:reusable-writer` round-trips identically to fresh encoding while keeping scratch capacity bounded."}
  prop-item12-reusable-writer-light-state-roundtrip-and-bounded-cap 30
  (prop/for-all [n-msgs (gen/choose 1 12)
                 salt gen/string-alphanumeric]
                (let [rw (fressian/make-reusable-writer 65536)
                      mk-state (fn [idx]
                                 {:pubkey (str "pk-" idx "-" salt)
                                  :subnet-id "devnet.bitecho.org"
                                  :epoch (+ 100 idx)
                                  :broadcast-inbox (mapv (fn [j]
                                                           {:msg-id (str "m-" idx "-" j)
                                                            :seq j
                                                            :subnet-id "chat/simon-nexus-axiom"
                                                            :text (str "payload-" idx "-" j "-" salt)})
                                                         (range n-msgs))
                                  :pointers {"a/b" {:pointer/path "a/b" :pointer/cid (str "cid-" idx)}}})
                      st1 (mk-state 1)
                      st2 (mk-state 2)
                      b1-reused (hub-pers/encode-light-state st1 {:reusable-writer rw})
                      cap1 (fressian/writer-capacity-bytes rw)
                      ;; Consume/decode b1-reused before reusing rw (zero-copy view on CLJS, guarded in shell)
                      dec1 (hub-pers/decode-light-state b1-reused)
                      b2-reused (hub-pers/encode-light-state st2 {:reusable-writer rw})
                      cap2 (fressian/writer-capacity-bytes rw)
                      b2-fresh (hub-pers/encode-light-state st2)
                      dec2-reused (hub-pers/decode-light-state b2-reused)
                      dec2-fresh (hub-pers/decode-light-state b2-fresh)]
                  (and (pos? cap1)
                       (>= cap2 cap1)
                       (<= cap2 (* 4 (max 65536 (fressian/count-bytes b2-fresh))))
                       (= (:pubkey dec1) (:pubkey st1))
                       (= (:epoch dec2-reused) (:epoch dec2-fresh))
                       (= (:broadcast-inbox dec2-reused) (:broadcast-inbox dec2-fresh))
                       (= (:pointers dec2-reused) (:pointers dec2-fresh))))))

#?(:clj
   (deftest ops-publish-and-bump-pointer-scripts-preconditions-test
     (testing "publish-dist-bundle.sh and bump-pointer.sh enforce 3-relay verification and reference bitecho.cap.updater"
       (let [read-utf8 #(String. (java.nio.file.Files/readAllBytes (.toPath (io/file %))) java.nio.charset.StandardCharsets/UTF_8)
             pub-f (io/file "scripts/publish-dist-bundle.sh")
             bump-f (io/file "scripts/bump-pointer.sh")
             pub-c (read-utf8 "scripts/publish-dist-bundle.sh")
             bump-c (read-utf8 "scripts/bump-pointer.sh")]
         (is (and (.exists pub-f) (.canExecute pub-f) (.exists bump-f) (.canExecute bump-f)))
         (is (every? #(.contains pub-c %) [".sha256" "ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org" "set -euo pipefail" "MAX_VERIFY_ATTEMPTS"]))
         (is (every? #(.contains bump-c %) ["set -euo pipefail" "canary.edn" "active.edn" "Canary must never fall behind active"
                                            "ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org" "bitecho.cap.updater"]))))))

(defspec ^{:doc "BIP-082-W4a: Unified cap/status safely renders string-keyed sorted-map :petnames without CompareError, classifies send errors deterministically, and bounds public /status rate limiting."}
  prop-status-sorted-map-petnames-and-error-taxonomy-invariants 50
  (prop/for-all
   [pets (gen/map (gen/not-empty gen/string-alphanumeric) (gen/not-empty gen/string-alphanumeric) {:min-elements 0 :max-elements 8})
    err-code (gen/elements [:peer-unreachable :session-closed :insufficient-balance :invalid-signature :rate-limited])
    req-cnt (gen/choose 1 5)]
   (let [sorted-pets (into (sorted-map) pets)
         rendered (status/render-status {:pubkey "pk-sorted" :subnet-id "devnet.bitecho.org" :petnames sorted-pets}
                                        {:runtime :browser-light-node :now-ms 1796320000000})
         err-obj (status/canonical-error err-code {:peer "pk-1"})
         wire-err (status/canonical-error->wire err-obj)
         snap (status/build-status-snapshot {:finalized-epoch 42 :release-seq 7 :updated-at-ms 1796320000000})
         rl (reduce (fn [acc i]
                      (status/check-status-rate-limit (:state acc) "198.51.100.7" (+ 1796320000000 (* i 10))))
                    {:state (status/init-status-rate-limiter {:limit 3 :window-ms 60000})}
                    (range req-cnt))]
     (and (= (count sorted-pets) (get rendered "petnames_count"))
          (false? (get wire-err "ok"))
          (string? (get wire-err "error"))
          (string? (get wire-err "category"))
          (boolean? (get wire-err "recoverable"))
          (= 42 (:finalized_epoch snap))
          (if (> req-cnt 3)
            (and (false? (:allowed? rl)) (some? (:diagnose rl)))
            (true? (:allowed? rl)))))))

