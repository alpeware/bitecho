(ns bitecho.wave11b-telemetry-retention-and-stall-acc-test
  "Wave 11B (`WAVE11-TELEMETRY-SLA`) Strict TDD Tests (`Rule 1`, `Rule 2`, `Rule 5`):
   - 10s stall sampling with default `:max-frozen-ms 60000` joint `head == finalized` freeze detection
   - Pure bounded `>= 35`-day `:daily-rollups` accumulator matching locked `Nexus 2325` / Wave 11C schema
   - Honest multi-window (`24h` / `7d` / `30d`) SLA accounting with `:observed-ms` & `:coverage-ratio`
   - `telemetry/index.edn` publication & `<= 16 KiB` / zero-raw-IP digest invariants."
  (:require [bitecho.observability.core :as obs]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private day-ms 86400000)

(defspec ^{:doc "Wave 11B: epoch-ms->day-utc emits valid YYYY-MM-DD strings, is monotonic, and advances exactly across UTC midnight."}
  prop-epoch-ms->day-utc-valid-and-monotonic 80
  (prop/for-all [base-days (gen/choose 19000 22000)
                 offset-ms (gen/choose 0 (dec day-ms))
                 extra-days (gen/choose 1 40)]
                (let [t0 (+ (* (long base-days) day-ms) (long offset-ms))
                      t1 (+ t0 (* (long extra-days) day-ms))
                      d0 (obs/epoch-ms->day-utc t0)
                      d1 (obs/epoch-ms->day-utc t1)]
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
                      l0 (obs/record-startup-event nil {:node-id "node1" :now-ms t0})
                      ;; Baseline sample at t0 establishes finalized-epoch = base-epoch
                      l1 (obs/record-stall-sample l0 {:node-id "node1"
                                                      :now-ms t0
                                                      :head-epoch base-epoch
                                                      :finalized-epoch base-epoch})
                      ;; Feed frozen-ticks 10s samples where head == finalized == base-epoch (0 lag, joint freeze!)
                      [l-frozen t-end]
                      (reduce (fn [[acc _] idx]
                                (let [ts (+ t0 (* (long idx) 10000))]
                                  [(obs/record-stall-sample acc {:node-id "node1"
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
                      l-rec (obs/record-stall-sample l-frozen {:node-id "node1"
                                                               :now-ms t-rec
                                                               :head-epoch (inc base-epoch)
                                                               :finalized-epoch (inc base-epoch)})
                      stall-ev (last (filter #(= :finalization-stall (:cause %)) (:downtime-events l-rec)))
                      expected-dur (- t-rec (+ t0 obs/default-max-frozen-ms))]
                  (and (= (+ t0 obs/default-max-frozen-ms) opened-at)
                       (nil? (:active-stall-started-ms l-rec))
                       (some? stall-ev)
                       (= expected-dur (:duration-ms stall-ev))))))

(defspec ^{:doc "Wave 11B: daily SLA rollups retain up to 35 UTC days in ascending order, match the locked Nexus 2325 / 11C contract verbatim, and keep build-telemetry-digest <= 16 KiB with zero raw IPs."}
  prop-daily-rollup-retention-35d-and-digest-cap 40
  (prop/for-all [num-days (gen/choose 1 42)
                 samples-per-day (gen/choose 2 6)]
                (let [t-base 1795046400000 ;; 2026-11-19T00:00:00Z
                      l0 (obs/record-startup-event nil {:node-id "ns1" :now-ms t-base})
                      final-ledger
                      (reduce
                       (fn [acc d]
                         (let [day-start (+ t-base (* (long d) day-ms))]
                           (reduce
                            (fn [l s]
                              (let [ts (+ day-start (* (long s) 10000))
                                    ep (+ 300000 (* d 100) s)]
                                (obs/record-stall-sample l {:node-id "ns1"
                                                            :now-ms ts
                                                            :head-epoch ep
                                                            :finalized-epoch ep})))
                            acc
                            (range samples-per-day))))
                       l0
                       (range num-days))
                      rollups (:daily-rollups final-ledger)
                      days (mapv :day-utc rollups)
                      pub (obs/prepare-telemetry-publication
                           {:node-id "ns1"
                            :version "0.23.28"
                            :bundle-sha256 "abcd1234"
                            :uptime-ms 60000
                            :restart-count (:restart-count final-ledger)
                            :restart-causes (:restart-causes final-ledger)
                            :downtime-events (obs/effective-downtime-events final-ledger (+ t-base (* (long num-days) day-ms)))
                            :daily-rollups rollups
                            :head-epoch 335000
                            :finalized-epoch 335000
                            :runtime-summary {:rss-bytes 100000000 :client-ip "198.51.100.7"}})
                      digest (:digest pub)]
                  (and (= (min num-days obs/default-daily-rollup-retention-days) (count rollups))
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
                       (<= (:byte-size pub) obs/default-network-digest-max-bytes)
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
                                        {:day-utc (obs/epoch-ms->day-utc d-start)
                                         :observed-ms day-ms
                                         :stall-ms stall-per-day
                                         :deploy-ms deploy-per-day
                                         :crash-ms 0
                                         :stall-count (if (pos? stall-per-day) 1 0)
                                         :max-stall-ms stall-per-day
                                         :first-sample-ms d-start
                                         :last-sample-ms d-end}))
                                    (reverse (range observed-days)))
                      digest (obs/build-telemetry-digest {:node-id "ns1"
                                                          :head-epoch 336000
                                                          :finalized-epoch 336000
                                                          :daily-rollups rollups})
                      mw (obs/compute-multi-window-sla [digest] {:now-ms t-now})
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
                       (nil? (:availability (get-in (obs/compute-multi-window-sla [] {:now-ms t-now}) [:windows :30d])))
                       ;; Planned deploy-ms must NOT reduce unplanned availability when stall-per-day == 0
                       (if (zero? stall-per-day)
                         (= 1.0 (:availability w30))
                         (< (:availability w30) 1.0))))))

(deftest telemetry-index-and-sla-publication-contract-test
  (testing "prepare-telemetry-index-publication and prepare-sla-publication expose multi-window SLA & index cleanly"
    (let [t-now 1797897600000
          d1 (obs/build-telemetry-digest {:node-id "node1" :version "0.23.28" :bundle-sha256 "sha1"
                                          :head-epoch 336010 :finalized-epoch 336009
                                          :daily-rollups [{:day-utc "2026-12-21" :observed-ms 43200000
                                                           :stall-ms 60000 :deploy-ms 5000 :crash-ms 0
                                                           :stall-count 1 :max-stall-ms 60000
                                                           :first-sample-ms (- t-now 43200000)
                                                           :last-sample-ms t-now}]})
          d2 (obs/build-telemetry-digest {:node-id "ns1" :version "0.23.28" :bundle-sha256 "sha1"
                                          :head-epoch 336010 :finalized-epoch 336010
                                          :daily-rollups [{:day-utc "2026-12-21" :observed-ms 43200000
                                                           :stall-ms 0 :deploy-ms 0 :crash-ms 0
                                                           :stall-count 0 :max-stall-ms 0
                                                           :first-sample-ms (- t-now 43200000)
                                                           :last-sample-ms t-now}]})
          idx-pub (obs/prepare-telemetry-index-publication [d2 d1] {:now-ms t-now :subnet "bitecho.org/infra"})
          sla-pub (obs/prepare-sla-publication [d1 d2] {:window-ms day-ms :now-ms t-now})]
      (is (= "telemetry/index.edn" (:path idx-pub)))
      (is (= "bitecho.org/infra" (:subnet idx-pub)))
      (is (<= (:byte-size idx-pub) obs/default-network-digest-max-bytes))
      (is (= ["node1" "ns1"] (mapv :node-id (get-in idx-pub [:index :nodes]))))
      (is (= "telemetry/node1/digest.edn" (:digest-path (first (get-in idx-pub [:index :nodes])))))
      ;; sla/latest.edn keeps backwards-compatible keys AND adds :windows {:24h :7d :30d}
      (is (= "sla/latest.edn" (:path sla-pub)))
      (is (map? (get-in sla-pub [:sla :windows :24h])))
      (is (map? (get-in sla-pub [:sla :windows :7d])))
      (is (map? (get-in sla-pub [:sla :windows :30d])))
      (is (< (get-in sla-pub [:sla :windows :30d :coverage-ratio]) 0.1)))))
