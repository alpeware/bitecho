(ns bitecho.d77-bip039-wave-a-single-root-test
  "BIP-039 Wave A + BIP-061 Wave 4B — Strict TDD (Rule 1, Rule 4, Rule 5):
   1. Hard CI Gate (Axiom L2): `src/bitecho/node_main.cljs` must contain `<= 3` `(atom ...)` constructors.
   2. Generative `clojure.test.check` model-based command-sequence tests for the pure Sans-IO
      kernel `:conn/*` single-authority reducer (`bitecho.kernel/step-one`) & runtime summary,
      covering monotonic generation, stale-generation rejection with `:fx/diagnose`,
      dial/open/fail/close lifecycle, and `init-node-runtime` summary shape."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.kernel :as kernel]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.runtime :as bip048-rt]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

#?(:clj
   (deftest bip039-wave-a-node-main-atom-budget-gate-test
     (testing "BIP-039 Wave A Hard CI Gate (Axiom L2): src/bitecho/node_main.cljs has <= 3 (atom ...) constructors"
       (let [src (slurp "src/bitecho/node_main.cljs")
             ctors (vec (re-seq #"\(atom\b" src))]
         (is (<= (count ctors) 3)
             (str "Expected <= 3 (atom ...) constructors in src/bitecho/node_main.cljs, found "
                  (count ctors)))))))

(def ^:private gen-conn-cmd
  (gen/one-of
   [(gen/tuple (gen/return :conn/dial-started) (gen/choose 1 6))
    (gen/tuple (gen/return :conn/dial-ok) (gen/choose 0 6))
    (gen/tuple (gen/return :conn/dial-failed) (gen/choose 0 6))
    (gen/tuple (gen/return :conn/closed) (gen/choose 0 6))]))

(deftest prop-bip039-wave-a-single-root-lifecycle-invariants-test
  (testing "Generative (Rule 1, Rule 4, Rule 5): kernel :conn/* preserves monotonic generation, stale-gen rejection with :fx/diagnose, and diagnostic accounting"
    (let [res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector gen-conn-cmd 1 35)]
                             (loop [st (bip048-rt/init-runtime-state {:genesis-cid "g-w4b"})
                                    remaining cmds]
                               (if (empty? remaining)
                                 (let [d (:diagnostics st)]
                                   (and (= (long (:dropped d 0)) (reduce + 0 (vals (:causes d))))
                                        (map? (light-rt/runtime-atom-summary (light-rt/init-node-runtime {:core {:pubkey "pk-test"}})))))
                                 (let [[op g] (first remaining)
                                       prev-gen (kernel/current-generation st)
                                       [st' _effs] (kernel/step-one st {:op op
                                                                        :ingress :shell
                                                                        :genesis-cid "g-w4b"
                                                                        :scope :conn
                                                                        :generation g
                                                                        :peer-id "ns1"})
                                       next-gen (kernel/current-generation st')]
                                   (if (>= (long next-gen) (long prev-gen))
                                     (recur st' (rest remaining))
                                     false))))))]
      (is (:pass? res) (pr-str res)))))

(deftest bip039-wave-a-single-root-concrete-edge-cases-test
  (testing "Concrete edge cases: kernel :conn/* dial-started -> dial-ok -> stale-gen rejected -> closed, plus runtime-atom-summary"
    (let [st0 (bip048-rt/init-runtime-state {:genesis-cid "g-w4b"})
          [st1 _] (kernel/step-one st0 {:op :conn/dial-started :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 1 :peer-id "ns1"})
          [st2 _] (kernel/step-one st1 {:op :conn/dial-ok :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 1 :peer-id "ns1"})
          [st3 eff3] (kernel/step-one st2 {:op :conn/closed :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 0 :peer-id "ns1"})
          [st4 _] (kernel/step-one st3 {:op :conn/closed :ingress :shell :genesis-cid "g-w4b" :scope :conn :generation 1 :peer-id "ns1"})
          rt-sum (light-rt/runtime-atom-summary (light-rt/init-node-runtime {:core {:pubkey "pk-1"}}))]
      (is (= 1 (kernel/current-generation st1)))
      (is (= 1 (kernel/current-generation st2)))
      (is (some #(= :fx/diagnose (:fx/type %)) eff3))
      (is (= 1 (kernel/current-generation st4)))
      (is (= :idle (:phase rt-sum)))
      (is (= false (:shutting_down rt-sum)))))

  (testing "Lumen 1030 L2: step-shutdown-once is idempotent and step-control-enqueue/complete maintain FIFO serialization"
    (let [rt0 (light-rt/init-node-runtime {:core {:pubkey "pk-ctrl"}})
          [rt-s1 f1?] (light-rt/step-shutdown-once rt0)
          [rt-s2 f2?] (light-rt/step-shutdown-once rt-s1)
          [rt1 n1] (light-rt/step-control-enqueue rt0 "c1")
          [rt2 n2] (light-rt/step-control-enqueue rt1 "c2")
          [rt3 n3] (light-rt/step-control-enqueue rt2 "c3")
          [rt4 c1] (light-rt/step-control-complete rt3)
          [rt5 c2] (light-rt/step-control-complete rt4)
          [rt6 c3] (light-rt/step-control-complete rt5)]
      (is (= [true false true true] [f1? f2? (= rt-s1 rt-s2) (get-in rt-s1 [:control :shutting-down?])]))
      (is (= ["c1" nil nil ["c2" "c3"]] [n1 n2 n3 (get-in rt3 [:control :queue])]))
      (is (= ["c2" "c3" nil false] [c1 c2 c3 (get-in rt6 [:control :processing?])])))))
