(ns bitecho.d60-bip028-phase4-accountability-test
  "Strict-TDD generative and scenario tests for BIP-028 Phase 4:
   - Complete non-overlapping off-heap ArrayBuffer bucket accounting + unattributed_ab_pct (<= 5% target)
   - Rule 5 :offheap-attribution-gap-high diagnostic
   - Single-flight reusable scratch buffer guard preventing torn writes (§2.1)
   - Reusable writer chunked Fressian encode parity & zero-reallocation
   - Full light-node ctl status memory + off_heap_attribution parity"
  (:require [bitecho.fressian :as fressian]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [fressian.core :as fcore]))

(defspec ^{:doc "BIP-028 Phase 4: Off-heap ArrayBuffer accounting conserves bytes, clamps runtime baseline, computes exact unattributed_ab_pct, and fires Rule 5 diagnostic when > 5%."}
  prop-offheap-attribution-conservation-and-pct 50
  (prop/for-all [ab (gen/choose 0 50000000)
                 hot (gen/choose 0 5000000)
                 relay (gen/choose 0 1000000)
                 dc-q (gen/choose 0 1000000)
                 scratch (gen/choose 0 8000000)
                 st-ab (gen/choose 0 5000000)
                 dc-sess (gen/choose 0 5000000)
                 tls-ab (gen/choose 0 500000)
                 baseline (gen/choose 0 500000)
                 pending-gc (gen/choose 0 10000000)]
                (let [acct (state-root/compute-memory-accounting
                            {:rss-bytes (+ ab 100000000)
                             :heap-total-bytes 50000000
                             :external-bytes (+ ab 5000000)
                             :array-buffers-bytes ab}
                            {:hot-blob-cache-bytes hot
                             :relay-queue-bytes relay
                             :datachannel-queue-bytes dc-q
                             :snapshot-scratch-ab-bytes scratch
                             :state-machine-ab-bytes st-ab
                             :datachannel-session-ab-bytes dc-sess
                             :tls-http-static-ab-bytes tls-ab
                             :node-runtime-baseline-ab-bytes baseline
                             :v8-pending-gc-ab-bytes pending-gc})
                      clamped-base (min baseline ab)
                      expected-attr (+ hot relay dc-q scratch st-ab dc-sess tls-ab clamped-base)
                      expected-unattr (max 0 (- ab expected-attr pending-gc))
                      expected-pct (if (pos? ab)
                                     (/ (Math/round (* 10000.0 (/ (double expected-unattr) (double ab)))) 100.0)
                                     0.0)
                      has-high-diag? (boolean (some #(= :offheap-attribution-gap-high (:reason %)) (:effects acct)))]
                  (and (= expected-attr (:attributed-array-buffers-bytes acct))
                       (= expected-unattr (:unattributed-array-buffers-bytes acct))
                       (= pending-gc (:v8-pending-gc-ab-bytes acct))
                       (= expected-pct (:unattributed-ab-pct acct))
                       (<= 0.0 (:unattributed-ab-pct acct) 100.0)
                       (= (> expected-pct 5.0) has-high-diag?)))))

(defspec ^{:doc "BIP-028 Phase 4 §2.1: Single-flight scratch buffer guard prevents overlapping re-encodes from mutating in-flight writeFile views (zero torn writes) and counts stale releases."}
  prop-single-flight-scratch-guard-prevents-torn-writes 50
  (prop/for-all [cmds (gen/vector
                       (gen/one-of
                        [(gen/fmap (fn [v] {:cmd :acquire :payload v}) (gen/choose 1 999))
                         (gen/fmap (fn [g] {:cmd :release :gen g}) (gen/choose 0 8))])
                       1 40)]
                (let [w (fressian/make-reusable-writer 1024)
                      final
                      (reduce
                       (fn [{:keys [guard prev-gen active-bytes ok?]} c]
                         (case (:cmd c)
                           :acquire
                           (let [[guard' res effs] (state-root/transition-scratch-buffer-guard
                                                    guard {:type :acquire-scratch})
                                 gen-mono? (>= (:generation guard') prev-gen)]
                             (if (:acquired? res)
                               ;; Guard granted exclusive ownership -> safe to encode into reusable writer
                               (let [view (fressian/encode-with-writer! w {:v (:payload c)})
                                     snap-hex (fcore/bytes->hex view)]
                                 {:guard guard'
                                  :prev-gen (:generation guard')
                                  :active-bytes {:view view :expected-hex snap-hex :gen (:generation guard')}
                                  :ok? (and ok? gen-mono? (not (:in-flight? guard)))})
                               ;; Guard rejected overlap -> MUST emit :snapshot-scratch-busy-fallback AND active view MUST NOT be mutated!
                               (let [diag-ok? (some #(= :snapshot-scratch-busy-fallback (:reason %)) effs)
                                     untorn? (if active-bytes
                                               (= (:expected-hex active-bytes)
                                                  (fcore/bytes->hex (:view active-bytes)))
                                               true)]
                                 {:guard guard'
                                  :prev-gen (:generation guard')
                                  :active-bytes active-bytes
                                  :ok? (and ok? gen-mono? (:in-flight? guard) diag-ok? untorn?)})))

                           :release
                           (let [[guard' _ effs] (state-root/transition-scratch-buffer-guard
                                                  guard {:type :release-scratch :generation (:gen c)})
                                 matching? (and (:in-flight? guard) (= (:gen c) (:generation guard)))
                                 stale-counted? (if matching?
                                                  (not (:in-flight? guard'))
                                                  (and (> (:stale-releases guard') (:stale-releases guard))
                                                       (some #(= :fx/diagnose (:fx/type %)) effs)))
                                 untorn? (if (and matching? active-bytes)
                                           (= (:expected-hex active-bytes)
                                              (fcore/bytes->hex (:view active-bytes)))
                                           true)]
                             {:guard guard'
                              :prev-gen (:generation guard')
                              :active-bytes (if matching? nil active-bytes)
                              :ok? (and ok? stale-counted? untorn?)})))
                       {:guard (state-root/init-scratch-buffer-guard)
                        :prev-gen 0
                        :active-bytes nil
                        :ok? true}
                       cmds)]
                  (:ok? final))))

(deftest test-chunked-encode-reusable-writer-matches-standard-and-avoids-chunks
  (testing "BIP-028 Phase 4: init-chunked-encode with :reusable-writer writes directly into scratch buffer, avoids :chunks allocation, and matches encode byte-for-byte"
    (let [w (fressian/make-reusable-writer 4096)
          payload {:epoch 160951
                   :ledger {"alice" {:balance 49130650 :seq 9 :deps ["abc"]}
                            "bob" {:balance 815800 :seq 3 :deps []}}
                   :blocks {"b1" {:epoch 160951 :parent-hash "b0" :txs [1 2 3]}}}
          run-enc (fn [p]
                    (loop [st (fressian/init-chunked-encode p {:max-items-per-step 4
                                                               :reusable-writer w})]
                      (if (:done? st)
                        st
                        (recur (fressian/encode-step st)))))
          run-std (fn [p]
                    (loop [st (fressian/init-chunked-encode p {:max-items-per-step 4})]
                      (if (:done? st)
                        (fressian/finalize-chunked-encode st)
                        (recur (fressian/encode-step st)))))
          st1 (run-enc payload)
          b1 (fressian/finalize-chunked-encode st1)
          h1 (fressian/bytes->hex b1)
          d1 (fressian/decode b1)
          #?@(:cljs [buf1 (.-buffer b1)])
          st2 (run-enc (assoc payload :epoch 160952))
          b2 (fressian/finalize-chunked-encode st2)
          h2 (fressian/bytes->hex b2)
          d2 (fressian/decode b2)
          #?@(:cljs [buf2 (.-buffer b2)])]
      (is (empty? (:chunks st1)))
      (is (= h1 (fressian/bytes->hex (run-std payload))))
      (is (= h2 (fressian/bytes->hex (run-std (assoc payload :epoch 160952)))))
      (is (= payload d1))
      (is (= (assoc payload :epoch 160952) d2))
      #?(:cljs (is (identical? buf1 buf2))))))

(deftest test-light-node-render-status-exposes-memory-and-offheap-attribution
  (testing "BIP-028 Phase 4: light-node ctl status exposes identical memory + off_heap_attribution contract with unattributed_ab_pct"
    (let [mem-wire {:rss_bytes 94000000
                    :heap_used_bytes 14000000
                    :heap_total_bytes 24000000
                    :external_bytes 5000000
                    :array_buffers_bytes 220000}
          acct (state-root/compute-memory-accounting
                {:rss-bytes 94000000
                 :heap-total-bytes 24000000
                 :external-bytes 5000000
                 :array-buffers-bytes 220000}
                {:node-runtime-baseline-ab-bytes 216000})
          oha {:node-runtime-baseline-ab-bytes 216000
               :array-buffers-bytes 220000
               :external-bytes 5000000
               :attributed-array-buffers-bytes (:attributed-array-buffers-bytes acct)
               :unattributed-array-buffers-bytes (:unattributed-array-buffers-bytes acct)
               :unattributed-ab-pct (:unattributed-ab-pct acct)
               :v8-pending-gc-ab-bytes 0}
          rendered (status-core/render-status
                    {:pubkey "302a3005" :epoch 10}
                    {:memory mem-wire
                     :off-heap-attribution oha})
          out-mem (get rendered "memory")
          out-oha (get rendered "off_heap_attribution")]
      (is (map? out-mem))
      (is (= 220000 (get out-mem "array_buffers_bytes")))
      (is (map? out-oha))
      (is (= 216000 (get out-oha "attributed_array_buffers_bytes")))
      (is (= 4000 (get out-oha "unattributed_array_buffers_bytes")))
      (is (<= (get out-oha "unattributed_ab_pct") 5.0)))))

(defspec ^{:doc "BIP-028 Phase 4 (Axiom L4): Post-GC anchor v8-pending-gc-ab-bytes never masks a real retained leak surviving GC."}
  prop-v8-pending-gc-never-masks-live-leak 50
  (prop/for-all [attr (gen/choose 100000 5000000)
                 leak (gen/choose 500000 10000000)
                 transient-burst (gen/choose 0 2000000)]
                (let [;; After a periodic GC, `leak` survived GC -> post-GC anchor = attr + leak!
                      post-gc-ab (+ attr leak)
                      anchor {:last-post-gc-ab post-gc-ab :last-post-gc-attr attr}
                      ;; Right at anchor: pending-gc MUST be 0 and 100% of `leak` is unattributed!
                      pending-at-anchor (state-root/compute-v8-pending-gc-ab-bytes post-gc-ab attr anchor)
                      acct-at-anchor (state-root/compute-memory-accounting
                                      {:rss-bytes (+ post-gc-ab 50000000)
                                       :heap-total-bytes 20000000
                                       :external-bytes (+ post-gc-ab 1000000)
                                       :array-buffers-bytes post-gc-ab}
                                      {:state-machine-ab-bytes attr
                                       :v8-pending-gc-ab-bytes pending-at-anchor})
                      ;; Mid-interval transient burst above post-GC anchor is attributed to pending-gc,
                      ;; while the surviving `leak` STILL stays 100% unattributed!
                      mid-ab (+ post-gc-ab transient-burst)
                      pending-mid (state-root/compute-v8-pending-gc-ab-bytes mid-ab attr anchor)
                      acct-mid (state-root/compute-memory-accounting
                                {:rss-bytes (+ mid-ab 50000000)
                                 :heap-total-bytes 20000000
                                 :external-bytes (+ mid-ab 1000000)
                                 :array-buffers-bytes mid-ab}
                                {:state-machine-ab-bytes attr
                                 :v8-pending-gc-ab-bytes pending-mid})
                      ;; Without anchor (--expose-gc unavailable): fail-closed 0
                      pending-no-anchor (state-root/compute-v8-pending-gc-ab-bytes mid-ab attr nil)]
                  (and (= 0 pending-at-anchor)
                       (= leak (:unattributed-array-buffers-bytes acct-at-anchor))
                       (= transient-burst pending-mid)
                       (= leak (:unattributed-array-buffers-bytes acct-mid))
                       (= 0 pending-no-anchor)))))

(deftest test-attribution-gap-hysteresis
  (testing "BIP-028 Phase 4 (Axiom L1): hysteresis triggers at >5.0%, suppresses spam while high, resets at <=3.0%"
    (let [s1 (state-root/evaluate-attribution-gap-hysteresis false 4.9)
          s2 (state-root/evaluate-attribution-gap-hysteresis (:high? s1) 5.1)
          s3 (state-root/evaluate-attribution-gap-hysteresis (:high? s2) 6.5)
          s4 (state-root/evaluate-attribution-gap-hysteresis (:high? s3) 3.5)
          s5 (state-root/evaluate-attribution-gap-hysteresis (:high? s4) 3.0)
          s6 (state-root/evaluate-attribution-gap-hysteresis (:high? s5) 5.2)]
      (is (= {:high? false :emit-diag? false} s1))
      (is (= {:high? true :emit-diag? true} s2))
      (is (= {:high? true :emit-diag? false} s3))
      (is (= {:high? true :emit-diag? false} s4))
      (is (= {:high? false :emit-diag? false} s5))
      (is (= {:high? true :emit-diag? true} s6)))))
