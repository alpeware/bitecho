(ns bitecho.wave33-pre-c1-flip-readiness-test
  "Wave 33 (strictly default-OFF) RED-first TDD suite for pre-C1 flip readiness:
   - P1: `src/bitecho/node_main.cljs` passes `:state-atom state-atom` into
         `start-light-node-auto-updater!` so verified 2-of-3 `W4_MS` `:domains :envelope-v2`
         overrides reach live Node.js light-node `state-atom`.
   - P2: `light_node_shared/apply-config-pointer-env2-override` treats steady-state 60s
         re-polls (same `:seq` + identical normalized `:domains :envelope-v2`) as an
         idempotent 0-diagnostic no-op, while strictly rejecting & counting regressions
         (`< prev-seq`), missing `:seq`, and same-`:seq` equivocation (different `:domains`)."
  (:require [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

#?(:clj
   (deftest wave33-p1-node-main-auto-updater-wires-state-atom-test
     (testing "P1: node_main.cljs caller passes (assoc opts :state-atom state-atom) into start-light-node-auto-updater!"
       (let [src (slurp "src/bitecho/node_main.cljs")]
         (is (re-find #"\(start-light-node-auto-updater!\s+\(assoc\s+opts\s+:state-atom\s+state-atom\)" src)
             "start-light-node-auto-updater! caller must pass (assoc opts :state-atom state-atom) so canary.edn :domains :envelope-v2 reaches state-atom")
         (is (re-find #"\(ln-shared/apply-config-pointer-env2-override!\s+\(:state-atom\s+opts\)\s+(?:ptr|pointer)\)" src)
             "start-light-node-auto-updater! must invoke ln-shared/apply-config-pointer-env2-override! with (:state-atom opts)")))))

(deftest wave33-p2-idempotent-same-seq-vs-equivocation-and-regression-test
  (testing "P2: steady-state 60s re-poll (same :seq + identical :domains :envelope-v2) is an idempotent 0-diag no-op"
    (let [sa (atom {})
          ptr-empty {:seq 1798044679 :domains {}}
          ptr-on {:seq 1798045000 :domains {:envelope-v2 {:envelope-v2-emit? true}}}]
      ;; Initial empty domains pointer + 3 steady-state 60s re-polls -> 0 stale diagnostics
      (dotimes [_ 4]
        (ln-shared/apply-config-pointer-env2-override! sa ptr-empty))
      (is (= 1798044679 (:config-pointer-env2-seq @sa)))
      (is (nil? (:config-pointer-env2-override @sa)))
      (is (= 0 (long (or (get-in @sa [:diagnostics :config-pointer-env2-stale-seq]) 0))))

      ;; Flip pointer (higher :seq) + 3 steady-state 60s re-polls -> override active, 0 stale diagnostics
      (dotimes [_ 4]
        (ln-shared/apply-config-pointer-env2-override! sa ptr-on))
      (is (= 1798045000 (:config-pointer-env2-seq @sa)))
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 0 (long (or (get-in @sa [:diagnostics :config-pointer-env2-stale-seq]) 0))))

      ;; Same :seq with DIFFERENT :domains (equivocation!) -> rejected & counted (+1)
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 1798045000 :domains {:envelope-v2 {:envelope-v2-emit? false}}})
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 1 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))

      ;; Strict regression (< prev-seq) -> rejected & counted (+1)
      (ln-shared/apply-config-pointer-env2-override! sa ptr-empty)
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 2 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))

      ;; Missing :seq after sequenced pointer -> rejected & counted (+1)
      (ln-shared/apply-config-pointer-env2-override! sa {:domains {}})
      (is (= {:envelope-v2-emit? true} (:config-pointer-env2-override @sa)))
      (is (= 3 (get-in @sa [:diagnostics :config-pointer-env2-stale-seq])))))

  (testing "P2 generative (Rule 1): arbitrary streams distinguish idempotent same-seq re-polls from equivocation/regressions"
    (let [gen-ptr (gen/let [seq-val (gen/one-of [(gen/choose 1 15) (gen/return nil)])
                            emit? (gen/elements [true false nil])]
                    (cond-> {:domains (if (some? emit?)
                                        {:envelope-v2 {:envelope-v2-emit? emit?}}
                                        {})}
                      (some? seq-val) (assoc :seq seq-val)))
          res (tc/quick-check
               80
               (prop/for-all [ptrs (gen/vector gen-ptr 1 35)]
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
      (is (:pass? res) (pr-str res)))))
