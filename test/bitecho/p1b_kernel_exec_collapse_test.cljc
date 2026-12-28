(ns bitecho.p1b-kernel-exec-collapse-test
  "Slice P1-B Strict TDD tests (`AGENTS.md` Rules 1, 2, 4, 5):
   Generative `clojure.test.check` proofs for `bitecho.shell.kernel-exec`:
   1. Unknown effect types ALWAYS emit counted `:unknown-effect-type` diagnose (zero silent drops).
   2. Throwing handlers ALWAYS emit counted `:effect-handler-threw` diagnose and isolate remaining effects.
   3. Re-entrant drain cap (`:max-depth`) ALWAYS terminates and emits `:kernel-exec-drain-cap-exceeded`.
   4. `:persist-barrier-fn` ALWAYS executes strictly BEFORE outbound `:fx/net`/`:fx/send` effects
      and aborts ALL outbound sends when the barrier fails.
   5. Zero `(atom ...)` in `src/bitecho/shell/kernel_exec.cljc` and lossless payload preservation."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.shell :as shell]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [clojure.test.check.clojure-test :refer [#?(:clj defspec)]
             #?@(:cljs [:refer-macros [defspec]])]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-unknown-tag
  (gen/elements [:fx/mystery :fx/rogue :unknown-op :bogus/action :noop/unhandled]))

(defspec ^{:fast true
           :doc "Unknown effect types always emit counted :unknown-effect-type diagnose."}
  prop-unknown-effect-types-always-emit-counted-diagnose 50
  (prop/for-all [known-n (gen/choose 0 6)
                 unknown-tags (gen/vector gen-unknown-tag 1 8)]
                (let [seen-known (atom 0)
                      seen-diags (atom [])
                      known-fx (vec (repeat known-n {:fx/type :fx/emit :op :ping :payload 1}))
                      unknown-fx (mapv (fn [t] {:effect t :data 42}) unknown-tags)
                      all-fx (into known-fx unknown-fx)
                      res (kernel-exec/exec-effects!
                           all-fx
                           {:fx/emit (fn [_] (swap! seen-known inc))}
                           {:on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      unk-diags (filterv #(= :unknown-effect-type (:reason %)) @seen-diags)]
                  (and (= known-n @seen-known)
                       (= known-n (:executed res))
                       (= (count unknown-tags) (:unknown res))
                       (= (count unknown-tags) (count unk-diags))
                       (every? #(= :fx/diagnose (:fx/type %)) unk-diags)
                       (every? #(= :unknown-effect-type (:code %)) unk-diags)))))

(defspec ^{:fast true
           :doc "Throwing handlers always emit :effect-handler-threw and isolate remaining effects."}
  prop-throwing-handlers-always-diagnose-and-isolate 50
  (prop/for-all [flags (gen/not-empty (gen/vector gen/boolean 1 12))]
                (let [ok-count (atom 0)
                      seen-diags (atom [])
                      effs (mapv (fn [i fail?]
                                   {:fx/type :fx/emit :id i :fail? fail?})
                                 (range (count flags))
                                 flags)
                      res (kernel-exec/exec-effects!
                           effs
                           {:fx/emit (fn [fx]
                                       (if (:fail? fx)
                                         (throw (ex-info "boom" {:id (:id fx)}))
                                         (swap! ok-count inc)))}
                           {:on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      expected-fail (count (filter true? flags))
                      expected-ok (count (filter false? flags))
                      threw-diags (filterv #(= :effect-handler-threw (:reason %)) @seen-diags)]
                  (and (= expected-ok @ok-count)
                       (= expected-ok (:executed res))
                       (= expected-fail (:errors res))
                       (= expected-fail (count threw-diags))
                       (every? #(= :fx/diagnose (:fx/type %)) threw-diags)
                       (every? #(= :effect-handler-threw (:code %)) threw-diags)))))

(defspec ^{:fast true
           :doc "Re-entrant drain cap always terminates and emits :kernel-exec-drain-cap-exceeded."}
  prop-reentrant-drain-cap-always-terminates-and-diagnoses 40
  (prop/for-all [max-depth (gen/choose 1 16)
                 extra-hops (gen/choose 1 10)]
                (let [total-requested (+ max-depth extra-hops)
                      root (atom {:count 0})
                      seen-diags (atom [])
                      step-fn (fn [st _ev]
                                (let [n (inc (:count st))]
                                  [(assoc st :count n)
                                   (if (< n total-requested)
                                     [{:fx/type :fx/emit :next-ev {:hop n}}]
                                     [])]))
                      res (kernel-exec/step-and-exec!
                           root
                           step-fn
                           {:hop 0}
                           {:fx/emit (fn [fx]
                                       {:follow-up-events [(:next-ev fx)]})}
                           {:max-depth max-depth
                            :on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      cap-diags (filterv #(= :kernel-exec-drain-cap-exceeded (:reason %)) @seen-diags)]
                  (and (true? (:cap-exceeded? res))
                       (= max-depth (:steps res))
                       (= max-depth (:count @root))
                       (= 1 (count cap-diags))
                       (= :fx/diagnose (:fx/type (first cap-diags)))
                       (= :kernel-exec-drain-cap-exceeded (:code (first cap-diags)))))))

(defspec ^{:fast true
           :doc "Persist barrier always executes strictly before outbound sends and aborts on failure."}
  prop-persist-barrier-strictly-before-outbound-sends 50
  (prop/for-all [barrier-mode (gen/elements [:ok-true :ok-map :fail-false :fail-map :fail-throw])
                 send-kind (gen/elements [:fx/send :fx/net :net-envelope :send-vote])
                 n-sends (gen/choose 1 5)
                 n-local (gen/choose 0 3)]
                (let [trace (atom [])
                      seen-diags (atom [])
                      rolled-back? (atom false)
                      fail? (contains? #{:fail-false :fail-map :fail-throw} barrier-mode)
                      local-fx (vec (for [i (range n-local)] {:fx/type :fx/emit :id i}))
                      send-fx (vec (for [i (range n-sends)]
                                     (if (contains? #{:fx/send :fx/net} send-kind)
                                       {:fx/type send-kind :id i}
                                       {:effect send-kind :id i})))
                      all-fx (into local-fx send-fx)
                      barrier-fn (fn []
                                   (swap! trace conj :barrier)
                                   (case barrier-mode
                                     :ok-true true
                                     :ok-map {:ok? true}
                                     :fail-false false
                                     :fail-map {:ok? false :error :fsync-failed}
                                     :fail-throw (throw (ex-info "disk-full" {:code :disk-full}))))
                      send-handler (fn [fx] (swap! trace conj [:send (:id fx)]))
                      res (kernel-exec/exec-effects!
                           all-fx
                           {:fx/emit (fn [fx] (swap! trace conj [:emit (:id fx)]))
                            :fx/send send-handler
                            :fx/net send-handler
                            :net-envelope send-handler
                            :send-vote send-handler}
                           {:persist-barrier-fn barrier-fn
                            :on-barrier-rollback! (fn [_] (reset! rolled-back? true))
                            :on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      tr @trace
                      barrier-idx (first (keep-indexed (fn [i x] (when (= :barrier x) i)) tr))
                      send-indices (keep-indexed (fn [i x] (when (and (vector? x) (= :send (first x))) i)) tr)]
                  (if fail?
                    (and (true? (:barrier-failed? res))
                         (true? @rolled-back?)
                         (= n-sends (:aborted-sends res))
                         (empty? send-indices)
                         (some #(= :persist-barrier-failed (:reason %)) @seen-diags))
                    (and (false? (:barrier-failed? res))
                         (false? @rolled-back?)
                         (= 0 (:aborted-sends res))
                         (= n-sends (count send-indices))
                         (some? barrier-idx)
                         (every? #(> % barrier-idx) send-indices))))))

(deftest ^:fast kernel-exec-zero-atoms-and-lossless-dispatch-test
  #?(:clj
     (testing "src/bitecho/shell/kernel_exec.cljc has ZERO (atom ...) declarations"
       (let [src (slurp "src/bitecho/shell/kernel_exec.cljc")]
         (is (not (re-find #"\(atom\b" src))
             "kernel_exec.cljc must have 0 atoms"))))

  (testing "Domain-specific legacy handlers receive lossless unstripped effect maps (R5)"
    (let [received (atom nil)
          res (kernel-exec/exec-effects!
               [{:effect :diagnose :reason :custom-r5-reason :detail "preserved"}]
               {:diagnose (fn [eff] (reset! received eff))}
               {})]
      (is (= 1 (:executed res)))
      (is (= :custom-r5-reason (:reason @received)))
      (is (= "preserved" (:detail @received)))
      (is (= :diagnose (:effect @received)))))

  (testing "runtime-adapter/make-platform-shell delegates through kernel-exec with 100% contract parity"
    (let [seen (atom [])
          enq (atom [])
          adapter (rt-adapter/make-platform-shell
                   {:stream (fn [fx _] (swap! seen conj (:fx/type fx)))
                    :telemetry (fn [fx _] (swap! seen conj (:fx/type fx)))})
          summary (shell/exec-effects!
                   adapter
                   [{:fx/type :fx/stream :op :send}
                    {:fx/type :fx/telemetry :op :emit}
                    {:fx/type :fx/timer :op :set}]
                   #(swap! enq into %))]
      (is (= 2 (:executed summary)))
      (is (= 1 (:unhandled summary)))
      (is (= [:fx/stream :fx/telemetry] @seen))
      (is (= 1 (count (filter #(= :unhandled-shell-effect (:code %)) @enq)))))))
