(ns bitecho.ab-dedup-cache-test
  (:require [bitecho.status.core :as status-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest ab-dedup-cache-first-boot-and-ttl-boundaries-test
  (testing "First-boot baseline guard bypasses cache even when populated"
    (let [st0 (status-core/init-full-node-runtime-metrics {})
          st1 (status-core/transition-full-node-runtime-metrics
               st0
               {:type :ab-dedup-cache-store
                :st-ab-bytes 12345
                :dc-total-ab-bytes 67890
                :now-ms 100000})
          res-pre-boot (status-core/resolve-ab-dedup-cache st1 100500)]
      (is (= false (:hit? res-pre-boot)))
      (is (= :first-boot-baseline (:reason res-pre-boot)))
      (is (= 1 (get-in st1 [:ab-dedup-cache :misses])))
      (is (= 1 (get-in st1 [:diagnostics :ab-dedup-cache-misses])))))

  (testing "Once runtime-baseline-ab is initialized, fresh lookups hit and exact TTL boundary expires"
    (let [st0 (-> (status-core/init-full-node-runtime-metrics {})
                  (status-core/transition-full-node-runtime-metrics
                   {:type :sample-runtime-baseline-ab
                    :current-ab 500000
                    :app-buckets-bytes 200000
                    :now-ms 100000}))
          res-empty (status-core/resolve-ab-dedup-cache st0 100000)
          st1 (status-core/transition-full-node-runtime-metrics
               st0
               {:type :ab-dedup-cache-store
                :st-ab-bytes 4096
                :dc-total-ab-bytes 8192
                :now-ms 100000})
          res-hit (status-core/resolve-ab-dedup-cache st1 109999)
          res-exact-exp (status-core/resolve-ab-dedup-cache st1 110000)
          res-backwards (status-core/resolve-ab-dedup-cache st1 99999)
          res-bypass (status-core/resolve-ab-dedup-cache st1 100500 {:bypass? true})
          st2 (status-core/transition-full-node-runtime-metrics st1 {:type :ab-dedup-cache-hit})]
      (is (= {:hit? false :reason :empty} res-empty))
      (is (= {:hit? true :st-ab-bytes 4096 :dc-total-ab-bytes 8192 :age-ms 9999} res-hit))
      (is (= false (:hit? res-exact-exp)))
      (is (= :expired (:reason res-exact-exp)))
      (is (= false (:hit? res-backwards)))
      (is (= :clock-backwards (:reason res-backwards)))
      (is (= {:hit? false :reason :bypassed} res-bypass))
      (is (= 1 (get-in st2 [:ab-dedup-cache :hits])))
      (is (= 1 (get-in st2 [:diagnostics :ab-dedup-cache-hits])))))

  (testing "Negative byte measurements clamp safely to 0"
    (let [st (-> (status-core/init-full-node-runtime-metrics {})
                 (status-core/transition-full-node-runtime-metrics
                  {:type :sample-runtime-baseline-ab
                   :current-ab 100000
                   :app-buckets-bytes 50000
                   :now-ms 1000})
                 (status-core/transition-full-node-runtime-metrics
                  {:type :ab-dedup-cache-store
                   :st-ab-bytes -50
                   :dc-total-ab-bytes -10
                   :now-ms 1000}))
          res (status-core/resolve-ab-dedup-cache st 1500)]
      (is (= true (:hit? res)))
      (is (= 0 (:st-ab-bytes res)))
      (is (= 0 (:dc-total-ab-bytes res))))))

(deftest active-conn-entries-filtering-test
  (testing "Skips closed connections and nil nodes while retaining live connections"
    (let [n1 {:id :n1}
          n2 {:id :n2}
          n3 {:id :n3}
          conns {:a {:phase :open :node n1}
                 :b {:phase :closed :node n2}
                 :c {:phase :open :node nil}
                 :d {:phase :connecting :node n3}
                 :e nil}
          active (status-core/active-conn-entries conns)]
      (is (= #{n1 n3} (set (map :node active))))
      (is (= [] (status-core/active-conn-entries nil)))
      (is (= [] (status-core/active-conn-entries {}))))))

(def ^:private gen-ab-op
  (gen/one-of
   [(gen/tuple (gen/return :init-baseline)
               (gen/choose 1 1000000))
    (gen/tuple (gen/return :query-and-update)
               (gen/choose 1 50000)
               (gen/choose -100 500000)
               (gen/choose -100 500000)
               gen/boolean)
    (gen/tuple (gen/return :query-clock-backwards)
               (gen/choose 1 5000))]))

(deftest prop-ab-dedup-cache-state-machine-invariants-test
  (let [ttl status-core/default-ab-dedup-ttl-ms
        res (tc/quick-check
             100
             (prop/for-all [ops (gen/vector gen-ab-op 1 40)]
                           (loop [st (status-core/init-full-node-runtime-metrics {})
                                  rem-ops ops
                                  t 100000
                                  baseline? false
                                  last-store nil
                                  exp-hits 0
                                  exp-misses 0]
                             (if (empty? rem-ops)
                               (and (= exp-hits (get-in st [:ab-dedup-cache :hits]))
                                    (= exp-hits (get-in st [:diagnostics :ab-dedup-cache-hits]))
                                    (= exp-misses (get-in st [:ab-dedup-cache :misses]))
                                    (= exp-misses (get-in st [:diagnostics :ab-dedup-cache-misses])))
                               (let [op (first rem-ops)]
                                 (case (first op)
                                   :init-baseline
                                   (let [[_ cur-ab] op
                                         st' (status-core/transition-full-node-runtime-metrics
                                              st
                                              {:type :sample-runtime-baseline-ab
                                               :current-ab cur-ab
                                               :app-buckets-bytes 0
                                               :now-ms t})]
                                     (recur st' (rest rem-ops) (+ t 10) true last-store exp-hits exp-misses))

                                   :query-and-update
                                   (let [[_ dt st-b dc-b bypass?] op
                                         now-ms (+ t dt)
                                         q (status-core/resolve-ab-dedup-cache st now-ms {:ttl-ms ttl :bypass? bypass?})
                                         should-hit? (and (not bypass?)
                                                          baseline?
                                                          (some? last-store)
                                                          (< (- now-ms (:t last-store)) ttl))]
                                     (if (not= should-hit? (boolean (:hit? q)))
                                       false
                                       (if should-hit?
                                         (if (and (= (:st last-store) (:st-ab-bytes q))
                                                  (= (:dc last-store) (:dc-total-ab-bytes q)))
                                           (let [st' (status-core/transition-full-node-runtime-metrics
                                                      st {:type :ab-dedup-cache-hit})]
                                             (recur st' (rest rem-ops) now-ms baseline? last-store (inc exp-hits) exp-misses))
                                           false)
                                         (let [st' (status-core/transition-full-node-runtime-metrics
                                                    st {:type :ab-dedup-cache-store
                                                        :st-ab-bytes st-b
                                                        :dc-total-ab-bytes dc-b
                                                        :now-ms now-ms})]
                                           (recur st' (rest rem-ops) now-ms baseline?
                                                  {:t now-ms :st (max 0 (long st-b)) :dc (max 0 (long dc-b))}
                                                  exp-hits (inc exp-misses))))))

                                   :query-clock-backwards
                                   (let [[_ back-dt] op
                                         back-ms (if last-store (- (:t last-store) back-dt) (- t back-dt))
                                         q (status-core/resolve-ab-dedup-cache st back-ms {:ttl-ms ttl})]
                                     (if (:hit? q)
                                       false
                                       (recur st (rest rem-ops) t baseline? last-store exp-hits exp-misses)))))))))]
    (is (:pass? res) (str "Property failed: " (pr-str res)))))
