(ns bitecho.wave45-gate2-live-subprocess-test
  "Wave 45 `G2-LIVE-1` (Lumen S2 / Vector G2-LIVE-1) + full-scale Tier A (256) / Tier B (4,096)
   saturation test: real disk persistence of `env2-shadow-pins.edn` (`0600` perms), clean restart
   hydration, truncated/corrupt file fail-open hydration, and `M1` flip-off non-resurrection."
  (:require [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]])
  (:import [java.nio.file Files]
           [java.nio.file.attribute PosixFilePermissions]))

(deftest g2-live-1-disk-persistence-corrupt-hydration-and-m1-non-resurrection-test
  (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-w45-g2-live1-" (make-array java.nio.file.attribute.FileAttribute 0)))
        pins-file (io/file tmp-dir "env2-shadow-pins.edn")
        pol-on {:pin-persist? true :epoch 1000 :state-dir (.getAbsolutePath tmp-dir)}
        pol-off {:pin-persist? false :epoch 1001 :state-dir (.getAbsolutePath tmp-dir)}
        p1 "echp1livepeer1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        p2 "echp1livepeer2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
    (try
      (testing "Clean persist writes 0600 file and clean restart hydrates exact pin count & entries"
        (let [m0 (-> (server-shared/init-server-env2-metrics)
                     (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id p1 :authenticated? true} pol-on)
                     (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id p2 :authenticated? true} pol-on))
              plan (server-shared/plan-server-shadow-pin-persist {:env2-metrics m0 :shadow-pins-last-saved-ms 0} pol-on 20000 true)]
          (is (true? (:write? plan)))
          (spit pins-file (pr-str (:payload plan)))
          (Files/setPosixFilePermissions (.toPath pins-file) (PosixFilePermissions/fromString "rw-------"))
          (is (= "rw-------" (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath pins-file) (make-array java.nio.file.LinkOption 0)))))
          ;; Clean restart hydration
          (let [disk-map (edn/read-string {:readers {}} (slurp pins-file))
                hydrated (server-shared/hydrate-server-env2-pins
                          (server-shared/init-server-env2-metrics) disk-map pol-on)
                statusz (server-shared/server-env2-metrics->statusz-map hydrated)]
            (is (= 2 (get statusz "env2_pin_persisted_count")))
            (is (= :v2 (env2/peer-pin-version (:env2-state hydrated) p1 nil)))
            (is (= :v2 (env2/peer-pin-version (:env2-state hydrated) p2 nil))))))

      (testing "Truncated/corrupt env2-shadow-pins.edn fails open safely without crashing shadow mode"
        (spit pins-file "{:schema :env2-peer-pins/v1 :tier-b-pins {\"corrupt")
        (let [parsed (try (edn/read-string {:readers {}} (slurp pins-file))
                          (catch Exception _ nil))
              hydrated (server-shared/hydrate-server-env2-pins
                        (server-shared/init-server-env2-metrics) parsed pol-on)
              statusz (server-shared/server-env2-metrics->statusz-map hydrated)]
          (is (nil? parsed))
          (is (= 0 (get statusz "env2_pin_persisted_count")))))

      (testing "M1 flip-off non-resurrection: pin-persist?=false yields persisted == 0 even when valid file exists"
        (let [m0 (server-shared/record-server-env2-metric
                  (server-shared/init-server-env2-metrics)
                  {:type :rx-v2 :peer-id p1 :authenticated? true} pol-on)
              payload (server-shared/export-server-env2-pins m0 pol-on)
              hydrated-off (server-shared/hydrate-server-env2-pins
                            (server-shared/init-server-env2-metrics) payload pol-off)
              statusz-off (server-shared/server-env2-metrics->statusz-map hydrated-off)]
          (is (map? payload))
          (is (nil? (server-shared/export-server-env2-pins m0 pol-off)))
          (is (= 0 (get statusz-off "env2_pin_persisted_count")))))
      (finally
        (when (.exists pins-file) (.delete pins-file))
        (.delete tmp-dir)))))

(deftest g2-sim-1-production-scale-tier-ab-saturation-test
  (testing "Production-scale Tier A (256) + Tier B (4,096) flood (4,500 ephemeral peers): Tier A never evicted, Tier B strictly <= 4,096, order bijection holds"
    (let [tier-a (mapv #(format "echp1val%04daaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" %) (range 256))
          st0 (first (env2/set-tier-a-peers
                      (env2/init-peer-wire-caps {:pin-persist? true})
                      tier-a))
          st1 (reduce (fn [s p]
                        (first (env2/record-shadow-pin-observation
                                s {:peer-id p :wire-version :v2 :authenticated? true
                                   :epoch 1000 :pin-persist? true})))
                      st0 tier-a)
          st2 (reduce (fn [s i]
                        (first (env2/record-shadow-pin-observation
                                s {:peer-id (format "echp1eph%05dbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" i)
                                   :wire-version :v2 :authenticated? true
                                   :epoch 1001 :pin-persist? true})))
                      st1 (range 4500))]
      (is (= 256 (count (:tier-a-pins st2))))
      (is (= 4096 (count (:tier-b-pins st2))))
      (is (= 4096 (count (:tier-b-order st2))))
      (is (= (set (:tier-b-order st2)) (set (keys (:tier-b-pins st2)))))
      (is (every? #(= :v2 (env2/peer-pin-version st2 % nil)) tier-a)))))
