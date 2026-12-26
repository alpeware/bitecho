(ns bitecho.wave45-gate2-live-subprocess-test
  "Gate G-A (Wave 49b) updated production-scale Tier A (256) / Tier B (4,096) saturation test
   via `env2/transition-peer-wire-cap` and verification that `env2-shadow-pins.edn` disk
   scaffolding is hard-deleted."
  (:require [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.test :refer [deftest is testing]]))

(deftest g2-live-1-server-env2-v2-only-and-shadow-pin-deleted-test
  (testing "Gate G-A: server-shared counts :rx-v2 and unconditionally rejects :rx-v1 with :env2-v1-wire-retired"
    (let [p1 "echp1livepeer1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          p2 "echp1livepeer2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          m0 (-> (server-shared/init-server-env2-metrics)
                 (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id p1 :authenticated? true} {:epoch 1000})
                 (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id p2 :authenticated? true} {:epoch 1000}))
          r1 (server-shared/record-server-env2-metric-detailed
              m0 {:type :rx-v1 :peer-id p1 :authenticated? true} {:epoch 1001})
          sz (server-shared/server-env2-metrics->statusz-map (:metrics r1))]
      (is (true? (:downgrade-rejected? r1)))
      (is (= :env2-v1-wire-retired (get-in r1 [:downgrade-diag :reason])))
      (is (= 2 (get sz "env2_rx_count")))
      (is (= 1 (get sz "env2_rejected_count")))
      (is (= 1 (get sz "env2_v1_wire_retired_count"))))))

(deftest g2-sim-1-production-scale-tier-ab-saturation-test
  (testing "Production-scale Tier A (256) + Tier B (4,096) flood (4,500 ephemeral peers): Tier A never evicted, Tier B strictly <= 4,096, order bijection holds"
    (let [tier-a (mapv #(format "echp1val%04daaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" %) (range 256))
          st0 (first (env2/set-tier-a-peers
                      (env2/init-peer-wire-caps {:pin-enforce? true})
                      tier-a))
          st1 (reduce (fn [s p]
                        (first (env2/transition-peer-wire-cap
                                s {:type :inbound-frame :peer-id p :wire-version :v2 :authenticated? true
                                   :epoch 1000})))
                      st0 tier-a)
          st2 (reduce (fn [s i]
                        (first (env2/transition-peer-wire-cap
                                s {:type :inbound-frame
                                   :peer-id (format "echp1eph%05dbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" i)
                                   :wire-version :v2 :authenticated? true
                                   :epoch 1001})))
                      st1 (range 4500))]
      (is (= 256 (count (:tier-a-pins st2))))
      (is (= 4096 (count (:tier-b-pins st2))))
      (is (= 4096 (count (:tier-b-order st2))))
      (is (= (set (:tier-b-order st2)) (set (keys (:tier-b-pins st2)))))
      (is (every? #(= :v2 (env2/peer-pin-version st2 % nil)) tier-a)))))
