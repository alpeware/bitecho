(ns bitecho.d64-fd-diagnostics-test
  "Strict TDD generative tests for uniform FD diagnostics & >= 75% FD-pressure
   Rule 5 `:fd-pressure-high` telemetry across full-node `/statusz` and
   light-node `ctl status` + `auto-sync`."
  (:require [bitecho.status.core :as status-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- assert-prop-ok!
  [prop-name num-tests prop-val]
  (let [res (tc/quick-check num-tests prop-val)]
    (is (:pass? res)
        (str prop-name " failed: " (pr-str res)))))

(deftest prop-parse-proc-self-limits-nofile-roundtrip
  (testing "parse-proc-self-limits-nofile extracts soft & hard limits accurately and handles unlimited/malformed inputs"
    (assert-prop-ok!
     "parse-proc-self-limits-nofile"
     80
     (prop/for-all [soft (gen/one-of [(gen/choose 16 1048576) (gen/return :unlimited)])
                    hard (gen/one-of [(gen/choose 16 1048576) (gen/return :unlimited)])]
                   (let [soft-str (if (= soft :unlimited) "unlimited" (str soft))
                         hard-str (if (= hard :unlimited) "unlimited" (str hard))
                         txt (str "Limit                     Soft Limit           Hard Limit           Units     \n"
                                  "Max cpu time              unlimited            unlimited            seconds   \n"
                                  "Max open files            " soft-str "                 " hard-str "                 files     \n"
                                  "Max processes             62539                62539                processes \n")
                         parsed (status-core/parse-proc-self-limits-nofile txt)]
                     (and (= (:soft parsed) (when (number? soft) (long soft)))
                          (= (:hard parsed) (when (number? hard) (long hard)))))))
    (is (= {:soft nil :hard nil} (status-core/parse-proc-self-limits-nofile nil)))
    (is (= {:soft nil :hard nil} (status-core/parse-proc-self-limits-nofile "")))
    (is (= {:soft nil :hard nil} (status-core/parse-proc-self-limits-nofile "garbage\nno limits here")))))

(deftest prop-compute-fd-utilization-pct-bounds-and-monotonicity
  (testing "compute-fd-utilization-pct is non-negative, monotonic, exact at 75% boundary, and nil on missing/invalid inputs"
    (assert-prop-ok!
     "compute-fd-utilization-pct"
     100
     (prop/for-all [limit (gen/choose 1 65536)
                    fds-a (gen/choose 0 65536)
                    fds-b (gen/choose 0 65536)]
                   (let [lo (min fds-a fds-b)
                         hi (max fds-a fds-b)
                         pct-lo (status-core/compute-fd-utilization-pct lo limit)
                         pct-hi (status-core/compute-fd-utilization-pct hi limit)
                         pct-0 (status-core/compute-fd-utilization-pct 0 limit)
                         exact-hi (* 100.0 (/ (double hi) (double limit)))
                         diff-hi #?(:clj (Math/abs (- pct-hi exact-hi))
                                    :cljs (js/Math.abs (- pct-hi exact-hi)))]
                     (and (number? pct-lo)
                          (number? pct-hi)
                          (>= pct-lo 0.0)
                          (<= pct-lo pct-hi)
                          (= 0.0 pct-0)
                          (<= diff-hi 0.0051)))))
    (is (nil? (status-core/compute-fd-utilization-pct nil 4096)))
    (is (nil? (status-core/compute-fd-utilization-pct 24 nil)))
    (is (nil? (status-core/compute-fd-utilization-pct 24 0)))
    (is (nil? (status-core/compute-fd-utilization-pct 24 -10)))
    (is (= 75.0 (status-core/compute-fd-utilization-pct 3072 4096)))))

(deftest prop-evaluate-os-thresholds-fd-pressure-invariant
  (testing "evaluate-os-thresholds latches :fd-pressure-high at >= 75.0%, stays latched until < 60.0%, and counts per-episode without flapping"
    (assert-prop-ok!
     "evaluate-os-thresholds-fd-pressure"
     80
     (prop/for-all [limit (gen/choose 100 8192)
                    ratios (gen/vector (gen/choose 0 110) 1 16)]
                   (let [t0 (status-core/init-os-threshold-state)
                         {:keys [state expected-episodes all-ok?]}
                         (reduce (fn [{:keys [state prev-active? expected-episodes all-ok?]} pct-int]
                                   (let [fds (long #?(:clj (Math/floor (/ (* pct-int limit) 100.0))
                                                      :cljs (js/Math.floor (/ (* pct-int limit) 100.0))))
                                         util (status-core/compute-fd-utilization-pct fds limit)
                                         next-active? (cond
                                                        (not (number? util)) false
                                                        (>= util 75.0) true
                                                        (and prev-active? (>= util 60.0)) true
                                                        :else false)
                                         should-fire? (and (not prev-active?) next-active?)
                                         [st' effs] (status-core/evaluate-os-thresholds
                                                     state
                                                     {:close_wait 0
                                                      :cpu_steal_pct 0.0
                                                      :open_fds fds
                                                      :fd_limit_soft limit
                                                      :disk_free_bytes (* 2 1024 1024 1024)
                                                      :swap_used_bytes 0})
                                         fp-eff (first (filter #(= :fd-pressure-high (:reason %)) effs))
                                         ok? (and (= should-fire? (boolean fp-eff))
                                                  (= next-active? (boolean (get-in st' [:active :fd_pressure_high])))
                                                  (if should-fire?
                                                    (and (= :fx/diagnose (:fx/type fp-eff))
                                                         (= fds (:open-fds fp-eff))
                                                         (= limit (:fd-limit-soft fp-eff))
                                                         (= 75.0 (:threshold fp-eff)))
                                                    true))]
                                     {:state st'
                                      :prev-active? next-active?
                                      :expected-episodes (if should-fire? (inc expected-episodes) expected-episodes)
                                      :all-ok? (and all-ok? ok?)}))
                                 {:state t0 :prev-active? false :expected-episodes 0 :all-ok? true}
                                 ratios)]
                     (and all-ok?
                          (= expected-episodes (get-in state [:counts :fd_pressure_high]))))))
    (testing "explicit 75.1 -> 74.9 -> 60.0 -> 59.9 -> 75.0 hysteresis cycle does not flap and counts 2 episodes"
      (let [t0 (status-core/init-os-threshold-state)
            [t1 e1] (status-core/evaluate-os-thresholds t0 {:open_fds 751 :fd_limit_soft 1000})
            [t2 e2] (status-core/evaluate-os-thresholds t1 {:open_fds 749 :fd_limit_soft 1000})
            [t3 e3] (status-core/evaluate-os-thresholds t2 {:open_fds 600 :fd_limit_soft 1000})
            [t4 e4] (status-core/evaluate-os-thresholds t3 {:open_fds 599 :fd_limit_soft 1000})
            [t5 e5] (status-core/evaluate-os-thresholds t4 {:open_fds 750 :fd_limit_soft 1000})]
        (is (some #(= :fd-pressure-high (:reason %)) e1))
        (is (true? (get-in t1 [:active :fd_pressure_high])))
        (is (empty? (filter #(= :fd-pressure-high (:reason %)) e2)))
        (is (true? (get-in t2 [:active :fd_pressure_high])))
        (is (empty? (filter #(= :fd-pressure-high (:reason %)) e3)))
        (is (true? (get-in t3 [:active :fd_pressure_high])))
        (is (empty? (filter #(= :fd-pressure-high (:reason %)) e4)))
        (is (false? (get-in t4 [:active :fd_pressure_high])))
        (is (some #(= :fd-pressure-high (:reason %)) e5))
        (is (true? (get-in t5 [:active :fd_pressure_high])))
        (is (= 2 (get-in t5 [:counts :fd_pressure_high])))))
    (testing "missing fd_limit_soft does not spuriously fire :fd-pressure-high"
      (let [t0 (status-core/init-os-threshold-state)
            [t1 effs] (status-core/evaluate-os-thresholds t0 {:open_fds 900})]
        (is (not (some #(= :fd-pressure-high (:reason %)) effs)))
        (is (= 0 (get-in t1 [:counts :fd_pressure_high])))
        (is (false? (get-in t1 [:active :fd_pressure_high])))))))

(deftest prop-status-contracts-surface-fd-telemetry-and-pressure
  (testing "full-node merge-full-node-statusz-contract and light-node render-status surface uniform os FD fields and diagnostics.fd_pressure_high"
    (let [t0 (status-core/init-os-threshold-state)
          [t1 _] (status-core/evaluate-os-thresholds t0 {:open_fds 3200 :fd_limit_soft 4096})
          full-st (status-core/merge-full-node-statusz-contract
                   {:ok true :node_id "ns1"}
                   {:runtime :full-node
                    :os {:open_fds 3200
                         :fd_limit_soft 4096
                         :thresholds (:active t1)}
                    :os-threshold-counts (:counts t1)})
          light-st (status-core/render-status
                    {:pubkey "abc" :subnet-id "devnet.bitecho.org" :diagnostics {:fd-pressure-high 2}}
                    {:runtime :node
                     :os {:open_fds 3200
                          :fd_limit_soft 4096
                          :thresholds (:active t1)}})
          browser-st (status-core/render-status
                      {:pubkey "abc" :subnet-id "devnet.bitecho.org"}
                      {:runtime :browser})]
      (is (= 3200 (get-in full-st [:os "open_fds"])))
      (is (= 4096 (get-in full-st [:os "fd_limit_soft"])))
      (is (= 78.13 (get-in full-st [:os "fd_utilization_pct"])))
      (is (true? (get-in full-st [:os "fd_pressure"])))
      (is (= 1 (get-in full-st [:diagnostics :fd_pressure_high])))

      (is (= 3200 (get-in light-st ["os" "open_fds"])))
      (is (= 4096 (get-in light-st ["os" "fd_limit_soft"])))
      (is (= 78.13 (get-in light-st ["os" "fd_utilization_pct"])))
      (is (true? (get-in light-st ["os" "fd_pressure"])))
      (is (= 2 (get-in light-st ["diagnostics" "fd_pressure_high"])))

      (is (not (contains? browser-st "os")))))

  (testing "build-fd-pressure-event emits structured auto-sync JSONL event iff pressure >= threshold"
    (let [ev-high (status-core/build-fd-pressure-event {:open_fds 3072 :fd_limit_soft 4096})
          ev-low (status-core/build-fd-pressure-event {:open_fds 24 :fd_limit_soft 4096})
          ev-nil (status-core/build-fd-pressure-event {:open_fds 24 :fd_limit_soft nil})]
      (is (= "fd-pressure-high" (get ev-high "event")))
      (is (= 3072 (get ev-high "open_fds")))
      (is (= 4096 (get ev-high "fd_limit_soft")))
      (is (= 75.0 (get ev-high "fd_utilization_pct")))
      (is (= 75.0 (get ev-high "threshold_pct")))
      (is (nil? ev-low))
      (is (nil? ev-nil)))))
