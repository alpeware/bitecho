(ns bitecho.wave32b-pre-c1-polish-test
  "Wave 32B (strictly default-OFF) TDD suite:
   1. `hub/common.cljc` v1-compat bounded decode (`default-v1-compat-decode-opts`, zero silent drops).
   2. `light_node_shared.cljc` (`31B L2`) monotonic `:seq` replay guard on `apply-config-pointer-env2-override`.
   3. `light_node/cli.cljc` (`31B L1`) CLI `--help` wired to `flags/active-cli-flag-names` (hiding unwired pin flags)."
  (:require [bitecho.config.flags :as flags]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. hub/common.cljc v1-compat bounded decode (Wave 32B)
;; =============================================================================

(deftest hub-common-v1-compat-bounded-decode-test
  (testing "accepts legitimate v1 payloads exceeding strict v2 4096-node / 1024-coll caps"
    (let [large-vec (vec (range 2500))
          payload {:type :chain-state-sync
                   :epoch 345389
                   :items large-vec
                   :sym-val 'bitecho/v1-sym}
          ba (hub-common/freeze-payload payload)
          res (hub-common/thaw-payload-detailed ba)]
      (is (true? (:ok? res)) (str "Expected v1-compat decode to succeed, got: " (pr-str res)))
      (is (= 345389 (get-in res [:value :epoch])))
      (is (= 2500 (count (get-in res [:value :items]))))
      (is (= 'bitecho/v1-sym (get-in res [:value :sym-val])))))

  (testing "still strictly blocks depth bombs (>64) and emits counted :diagnose"
    (let [deep-payload (reduce (fn [acc _] [acc]) :leaf (range 75))
          ba (hub-common/freeze-payload deep-payload)
          res (hub-common/thaw-payload-detailed ba)]
      (is (false? (:ok? res)))
      (is (= :wire-depth-exceeded (:error res)))
      (is (= :diagnose (get-in res [:diagnose :type])))
      (is (= :wire-depth-exceeded (get-in res [:diagnose :reason])))))

  (testing "explicit caller opts override (e.g. strict v2 bounds) remain respected"
    (let [medium-vec (vec (range 1200))
          ba (hub-common/freeze-payload {:items medium-vec})
          res-strict-v2 (hub-common/thaw-payload-detailed ba fressian/default-bounded-decode-opts)
          res-coll-cap (hub-common/thaw-payload-detailed ba {:max-collection-len 1024})]
      (is (false? (:ok? res-strict-v2)))
      (is (contains? #{:wire-collection-len-exceeded :env2-forbidden-wire-backref}
                     (:error res-strict-v2)))
      (is (false? (:ok? res-coll-cap)))
      (is (= :wire-collection-len-exceeded (:error res-coll-cap)))))

  (testing "generative (Rule 1): arbitrary v1 maps round-trip through freeze-payload -> thaw-payload-detailed"
    (let [gen-v1-map (gen/hash-map
                      :type (gen/elements [:broadcast :query-chain-state :sync-reply :ping])
                      :epoch (gen/choose 0 500000)
                      :entries (gen/vector (gen/choose 0 10000) 0 40)
                      :tag (gen/elements ["v1" "devnet" "bitecho.org/dev"]))
          result (tc/quick-check
                  30
                  (prop/for-all [m gen-v1-map]
                                (let [ba (hub-common/freeze-payload m)
                                      res (hub-common/thaw-payload-detailed ba)]
                                  (and (true? (:ok? res))
                                       (= m (:value res))))))]
      (is (:pass? result) (pr-str result)))))

;; =============================================================================
;; 2. 31B L2: Monotonic :seq replay guard on apply-config-pointer-env2-override
;; =============================================================================

(deftest config-pointer-env2-monotonic-seq-guard-test
  (testing "strictly rejects stale/replayed pointers (<= prev-seq or missing :seq) with counted diagnostic"
    (let [st0 {}
          st1 (ln-shared/apply-config-pointer-env2-override
               st0 {:seq 10 :domains {:envelope-v2 {:envelope-v2-emit? true}}})
          ;; Replay with same seq=10 trying to flip back to false -> ignored & diagnosed
          st2 (ln-shared/apply-config-pointer-env2-override
               st1 {:seq 10 :domains {:envelope-v2 {:envelope-v2-emit? false}}})
          ;; Stale seq=9 trying to clear override -> ignored & diagnosed
          st3 (ln-shared/apply-config-pointer-env2-override
               st2 {:seq 9 :domains {}})
          ;; Missing :seq after sequenced pointer -> ignored & diagnosed
          st4 (ln-shared/apply-config-pointer-env2-override
               st3 {:domains {:envelope-v2 {:envelope-v2-emit? false}}})
          ;; Strictly newer seq=11 -> accepted & updates override
          st5 (ln-shared/apply-config-pointer-env2-override
               st4 {:seq 11 :domains {:envelope-v2 {:envelope-v2-emit? false}}})]
      (is (= 10 (:config-pointer-env2-seq st1)))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override st1)))
      (is (= 10 (:config-pointer-env2-seq st2)))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override st2)))
      (is (= 1 (get-in st2 [:diagnostics :config-pointer-env2-stale-seq])))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override st3)))
      (is (= 2 (get-in st3 [:diagnostics :config-pointer-env2-stale-seq])))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override st4)))
      (is (= 3 (get-in st4 [:diagnostics :config-pointer-env2-stale-seq])))
      (is (= 11 (:config-pointer-env2-seq st5)))
      (is (= {:envelope-v2-emit? false} (:config-pointer-env2-override st5)))
      (is (= 3 (get-in st5 [:diagnostics :config-pointer-env2-stale-seq])))))

  (testing "state-atom wrapper apply-config-pointer-env2-override! (updater.clj hook) enforces monotonic :seq"
    (let [sa (atom {})]
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 171 :domains {:envelope-v2 {:envelope-v2-emit? true}}})
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 170 :domains {:envelope-v2 {:envelope-v2-emit? false}}})
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 171 :domains {}})
      (is (= 171 (:config-pointer-env2-seq @sa)))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 2 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 172 :domains {}})
      (is (= 172 (:config-pointer-env2-seq @sa)))
      (is (nil? (:config-pointer-env2-override @sa)))
      (is (= 2 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))))

  (testing "generative (Rule 1): arbitrary pointer seq streams preserve monotonic max-seq & exact stale count"
    (let [gen-ptr (gen/let [seq-val (gen/one-of [(gen/choose 1 25) (gen/return nil)])
                            emit? (gen/elements [true false nil])]
                    (cond-> {:domains (if (some? emit?)
                                        {:envelope-v2 {:envelope-v2-emit? emit?}}
                                        {})}
                      (some? seq-val) (assoc :seq seq-val)))
          result (tc/quick-check
                  60
                  (prop/for-all [ptrs (gen/vector gen-ptr 1 30)]
                                (let [model (reduce
                                             (fn [{:keys [max-seq ov stale]} ptr]
                                               (let [s (:seq ptr)
                                                     raw-ov (get-in ptr [:domains :envelope-v2])
                                                     norm-ov (when (and (map? raw-ov) (seq raw-ov)) raw-ov)
                                                     idem? (and (number? max-seq)
                                                                (number? s)
                                                                (= (long s) (long max-seq))
                                                                (= norm-ov ov))
                                                     stale? (and (number? max-seq)
                                                                 (not idem?)
                                                                 (or (not (number? s))
                                                                     (<= (long s) (long max-seq))))]
                                                 (cond
                                                   idem? {:max-seq max-seq :ov ov :stale stale}
                                                   stale? {:max-seq max-seq :ov ov :stale (inc stale)}
                                                   :else {:max-seq (if (number? s) (long s) max-seq)
                                                          :ov norm-ov
                                                          :stale stale})))
                                             {:max-seq nil :ov nil :stale 0}
                                             ptrs)
                                      final-st (reduce ln-shared/apply-config-pointer-env2-override {} ptrs)]
                                  (and (= (:max-seq model) (:config-pointer-env2-seq final-st))
                                       (= (:ov model) (:config-pointer-env2-override final-st))
                                       (= (:stale model)
                                          (long (or (get-in final-st [:diagnostics :config-pointer-env2-stale-seq]) 0)))))))]
      (is (:pass? result) (pr-str result)))))

;; =============================================================================
;; 3. 31B L1: CLI --help hides unwired pin flags via flags/active-cli-flag-names
;; =============================================================================

(deftest cli-public-help-hides-unwired-pin-flags-test
  (testing "public-help-payload excludes all unwired (:wired? false) pin flags"
    (let [hp (cli/public-help-payload)
          help-flags (set (get hp "flags"))
          unwired-reg (into #{}
                            (comp (filter #(false? (:wired? %)))
                                  (map :flag))
                            flags/flag-registry)]
      (is (seq help-flags))
      (doseq [f (into flags/unwired-envelope-v2-pin-flags unwired-reg)]
        (is (not (contains? help-flags f))
            (str "Unwired flag must be hidden from public-help-payload: " f)))
      ;; Wired envelope-v2 flags remain advertised
      (is (contains? help-flags "--envelope-v2-read"))
      (is (contains? help-flags "--envelope-v2-emit"))
      (is (contains? help-flags "--require-pqc"))))

  (testing "ctl-allowed-flags-set still recognizes unwired pin flags so explicit CLI calls fail closed"
    (doseq [f flags/unwired-envelope-v2-pin-flags]
      (is (contains? cli/ctl-allowed-flags-set f)
          (str "Flag must remain known to parser for fail-closed rejection: " f)))))
