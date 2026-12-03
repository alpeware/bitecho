(ns bitecho.d71-bip033-pr2-telemetry-and-attribution-test
  "Strict-TDD generative & regression test suite for BIP-033 PR 2 (Items 5, 6, 7, 8, 9, 12):
   - Item 5: Explicit `auto_update` status block in `ctl status` (`bitecho.status/v1`).
   - Item 6: Atomic `.sha256` dist bundle publish script (`scripts/publish-dist-bundle.sh`) fail-closed 3/3 check.
   - Item 7 (Gate 3): Non-sticky `status/compute-transport-healthy?` decoupled from historical `:last-error`.
   - Item 8: Coherent `peers.p2p_open_count` vs `peers.session_open_count` and live `phase: \"open\"`.
   - Item 9 (Gate 4): Monotonic `status/monotonic-delta-ms` + `status/ctl-latency-excluded-cmd?`.
   - Item 12 (Gate 6): Off-heap AB attribution (`snapshot_scratch_ab_bytes`, `gc_attribution_mode`, `<= 5%` gate)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-core]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])))

;; =============================================================================
;; Item 5: Auto-Update Status Visibility
;; =============================================================================

(deftest item5-auto-update-status-visibility-test
  (testing "ctl status surfaces explicit auto_update block when disabled and when enabled"
    (let [disabled-status (status-core/render-status
                           {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                           {:runtime :node-light-node :now-ms 1796320000000})
          au-off (get disabled-status "auto_update")]
      (is (map? au-off))
      (is (false? (get au-off "enabled")))
      (is (nil? (get au-off "pointer")))
      (is (= 0 (get au-off "trusted_authorities_count")))
      (is (nil? (get au-off "last_check_ms")))
      (is (nil? (get au-off "last_error")))
      (is (= "opt-in-flags-not-set" (get au-off "disabled_reason"))))
    (let [enabled-status (status-core/render-status
                          {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                          {:runtime :node-light-node
                           :now-ms 1796320000000
                           :auto-update {:enabled? true
                                         :pointer "https://bitecho.org/releases/canary.edn"
                                         :trusted-authorities-count 3
                                         :last-check-ms 1796319995000
                                         :last-error nil}})
          au-on (get enabled-status "auto_update")]
      (is (true? (get au-on "enabled")))
      (is (= "https://bitecho.org/releases/canary.edn" (get au-on "pointer")))
      (is (= 3 (get au-on "trusted_authorities_count")))
      (is (= 1796319995000 (get au-on "last_check_ms")))
      (is (nil? (get au-on "last_error")))
      (is (nil? (get au-on "disabled_reason"))))))

;; =============================================================================
;; Item 7 (Gate 3): Non-Sticky transport_healthy
;; =============================================================================

(defspec ^{:doc "Generative invariant (Gate 3): `transport_healthy` recovers to true once live transport is healthy even when historical `:last-error` is non-nil, while preserving `diagnostics.last_error`."}
  item7-gate3-transport-healthy-non-sticky-prop 50
  (prop/for-all [hist-err (gen/elements ["relay-timeout" "ws-reset" "transient-502" "dial-failed"])
                 open-peers (gen/choose 0 5)
                 relay-fallback? gen/boolean
                 degraded? gen/boolean
                 sync-stalled? gen/boolean]
                (let [live-path? (or (pos? open-peers) relay-fallback?)
                      open-peer-vec (mapv #(str "peer-" %) (range open-peers))
                      rctx {:runtime :node-light-node
                            :now-ms 1796320000000
                            :mesh-summary {:open-peers open-peer-vec
                                           :relay-fallback-active? relay-fallback?
                                           :degraded? degraded?
                                           :phase (if live-path? :open :down)
                                           :last-error hist-err}
                            :sync-state {:stalled? sync-stalled?
                                         :finalized-epoch 100
                                         :last-sync-ms 1796319999000}}
                      rendered (status-core/render-status
                                {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                                rctx)
                      expected-healthy? (and live-path? (not degraded?) (not sync-stalled?))]
                  (and (= expected-healthy? (get rendered "transport_healthy"))
                       (= hist-err (get-in rendered ["diagnostics" "last_error"]))))))

;; =============================================================================
;; Item 8: Coherent peers vs sessions & phase View
;; =============================================================================

(defspec ^{:doc "Generative invariant (Item 8): `peers.p2p_open_count` and `peers.session_open_count` are coherent and `phase` is never \"idle\" while connected with relay-fallback or open sessions."}
  item8-coherent-peers-sessions-and-phase-prop 50
  (prop/for-all [p2p-count (gen/choose 0 4)
                 open-sess-count (gen/choose 1 6)
                 closed-sess-count (gen/choose 0 3)
                 relay-fallback? gen/boolean]
                (let [open-sessions (into {}
                                          (for [i (range open-sess-count)]
                                            [(str "s-open-" i)
                                             {:session-id (str "s-open-" i)
                                              :peer (str "peer-" i)
                                              :state :open
                                              :p2p {:connected? (< i p2p-count)
                                                    :transport (if (< i p2p-count) "https" "mesh")}}]))
                      closed-sessions (into {}
                                            (for [i (range closed-sess-count)]
                                              [(str "s-closed-" i)
                                               {:session-id (str "s-closed-" i)
                                                :peer (str "cpeer-" i)
                                                :state :closed}]))
                      rendered (status-core/render-status
                                {:pubkey "pk-test"
                                 :subnet-id "devnet.bitecho.org"
                                 :sessions (merge open-sessions closed-sessions)}
                                {:runtime :node-light-node
                                 :now-ms 1796320000000
                                 :mesh-summary {:open-peers (mapv #(str "peer-" %) (range p2p-count))
                                                :relay-fallback-active? relay-fallback?
                                                :phase :idle}})
                      peers-map (get rendered "peers")]
                  (and (= p2p-count (get peers-map "p2p_open_count"))
                       (= open-sess-count (get peers-map "session_open_count"))
                       (if (or (pos? p2p-count) relay-fallback? (pos? open-sess-count))
                         (= "open" (get rendered "phase"))
                         true)))))

;; =============================================================================
;; Item 9 (Gate 4): Monotonic Clock Delta & Long-Poll Exclusion
;; =============================================================================

(defspec ^{:doc "Generative invariant (Gate 4): `monotonic-delta-ms` converts monotonic ns deltas accurately, clamps negative deltas to 0, and `ctl-latency-excluded-cmd?` excludes wait/wait-event."}
  item9-gate4-monotonic-latency-and-long-poll-exclusion-prop 100
  (prop/for-all [t0 (gen/choose 0 1000000000000)
                 delta-ms (gen/choose -5000 60000)]
                (let [t1 (+ t0 (* delta-ms 1000000))
                      computed (status-core/monotonic-delta-ms t0 t1)]
                  (and (= (max 0 delta-ms) computed)
                       (>= computed 0)
                       (true? (status-core/ctl-latency-excluded-cmd? "wait"))
                       (true? (status-core/ctl-latency-excluded-cmd? :wait))
                       (true? (status-core/ctl-latency-excluded-cmd? "wait-event"))
                       (true? (status-core/ctl-latency-excluded-cmd? :wait-event))
                       (false? (status-core/ctl-latency-excluded-cmd? "status"))
                       (false? (status-core/ctl-latency-excluded-cmd? "broadcast"))))))

;; =============================================================================
;; Item 12 (Gate 6): Off-Heap AB Attribution & gc_attribution_mode
;; =============================================================================

(deftest item12-gate6-ab-attribution-and-gc-mode-test
  (testing "Off-heap attribution surfaces gc_attribution_mode, scratch & tls buffers, and achieves <= 5% unattributed ABs"
    (let [mem-acct (state-root/compute-memory-accounting
                    {:rss-bytes (* 120 1024 1024)
                     :heap-used-bytes (* 40 1024 1024)
                     :heap-total-bytes (* 60 1024 1024)
                     :external-bytes (* 12 1024 1024)
                     :array-buffers-bytes (* 10 1024 1024)}
                    {:hot-blob-cache-bytes (* 1 1024 1024)
                     :snapshot-scratch-ab-bytes (* 2 1024 1024)
                     :state-machine-ab-bytes (* 1 1024 1024)
                     :datachannel-session-ab-bytes (* 512 1024)
                     :tls-http-static-ab-bytes (* 512 1024)
                     :node-runtime-baseline-ab-bytes (* 4 1024 1024)
                     :v8-pending-gc-ab-bytes (* 768 1024)})
          rendered (status-core/render-status
                    {:pubkey "pk-test" :subnet-id "devnet.bitecho.org"}
                    {:runtime :node-light-node
                     :now-ms 1796320000000
                     :off-heap-attribution (assoc mem-acct
                                                  :snapshot-scratch-ab-bytes (* 2 1024 1024)
                                                  :tls-http-static-ab-bytes (* 512 1024)
                                                  :gc-attribution-mode "expose-gc")})
          oha (get rendered "off_heap_attribution")]
      (is (<= (:unattributed-ab-pct mem-acct) 5.0))
      (is (= "expose-gc" (get oha "gc_attribution_mode")))
      (is (= (* 2 1024 1024) (get oha "snapshot_scratch_ab_bytes")))
      (is (= (* 512 1024) (get oha "tls_http_static_ab_bytes"))))))

;; =============================================================================
;; Item 6: Atomic .sha256 Dist Publish Script Preconditions
;; =============================================================================

#?(:clj
   (deftest item6-atomic-sha256-dist-publish-script-test
     (testing "scripts/publish-dist-bundle.sh exists, is executable, and enforces fail-closed 3-relay .sha256 verification"
       (let [f (io/file "scripts/publish-dist-bundle.sh")]
         (is (.exists f))
         (is (.canExecute f))
         (let [content (slurp f)]
           (is (.contains content ".sha256"))
           (is (.contains content "ns1.bitecho.org"))
           (is (.contains content "ns2.bitecho.org"))
           (is (.contains content "ns3.bitecho.org"))
           (is (.contains content "set -euo pipefail"))
           (is (.contains content "MAX_VERIFY_ATTEMPTS")))))))

;; =============================================================================
;; BIP-033 Follow-Up (M1, M2, Canary/Active Bump Helper)
;; =============================================================================

(defspec ^{:doc "Generative invariant (BIP-033 M2): `record-auto-update-check` updates `:last-check-ms` monotonically and sets/clears `:last-error` without losing config fields."}
  prop-item5-record-auto-update-check-monotonic-and-clears-error 50
  (prop/for-all [ticks (gen/vector
                        (gen/tuple
                         (gen/choose 1700000000000 1800000000000)
                         (gen/one-of [(gen/return nil)
                                      (gen/return "")
                                      (gen/elements ["fetch-pointer-failed"
                                                     "malformed-pointer-edn"
                                                     "http-503"
                                                     "mesh-chunk-timeout"])]))
                        1 20)]
                (let [init {:enabled? true
                            :pointer "https://bitecho.org/config/devnet/canary.edn"
                            :trusted-authorities-count 2
                            :last-check-ms 1700000000000
                            :last-error nil
                            :disabled-reason nil}
                      final-au (reduce (fn [au [ts err]]
                                         (let [au' (status-core/record-auto-update-check au ts err)]
                                           (assert (>= (:last-check-ms au') (:last-check-ms au)))
                                           (assert (= (:pointer au') (:pointer au)))
                                           (assert (= (:enabled? au') (:enabled? au)))
                                           au'))
                                       init
                                       ticks)
                      [_ last-err] (last ticks)]
                  (and (= (:enabled? final-au) true)
                       (= (:pointer final-au) "https://bitecho.org/config/devnet/canary.edn")
                       (= (:trusted-authorities-count final-au) 2)
                       (>= (:last-check-ms final-au) (apply max (map first ticks)))
                       (if (or (nil? last-err) (= "" last-err))
                         (nil? (:last-error final-au))
                         (= last-err (:last-error final-au)))))))

(defspec ^{:doc "Generative invariant (BIP-033 M1): `encode-light-state` with `:reusable-writer` round-trips identically to fresh encoding while keeping scratch capacity bounded."}
  prop-item12-reusable-writer-light-state-roundtrip-and-bounded-cap 30
  (prop/for-all [n-msgs (gen/choose 1 12)
                 salt gen/string-alphanumeric]
                (let [rw (fressian/make-reusable-writer 65536)
                      mk-state (fn [idx]
                                 {:pubkey (str "pk-" idx "-" salt)
                                  :subnet-id "devnet.bitecho.org"
                                  :epoch (+ 100 idx)
                                  :broadcast-inbox (mapv (fn [j]
                                                           {:msg-id (str "m-" idx "-" j)
                                                            :seq j
                                                            :subnet-id "chat/simon-nexus-axiom"
                                                            :text (str "payload-" idx "-" j "-" salt)})
                                                         (range n-msgs))
                                  :pointers {"a/b" {:pointer/path "a/b" :pointer/cid (str "cid-" idx)}}})
                      st1 (mk-state 1)
                      st2 (mk-state 2)
                      b1-reused (light-core/encode-light-state st1 {:reusable-writer rw})
                      cap1 (fressian/writer-capacity-bytes rw)
                      ;; Consume/decode b1-reused before reusing rw (zero-copy view on CLJS, guarded in shell)
                      dec1 (light-core/decode-light-state b1-reused)
                      b2-reused (light-core/encode-light-state st2 {:reusable-writer rw})
                      cap2 (fressian/writer-capacity-bytes rw)
                      b2-fresh (light-core/encode-light-state st2)
                      dec2-reused (light-core/decode-light-state b2-reused)
                      dec2-fresh (light-core/decode-light-state b2-fresh)]
                  (and (pos? cap1)
                       (>= cap2 cap1)
                       (<= cap2 (* 4 (max 65536 (fressian/count-bytes b2-fresh))))
                       (= (:pubkey dec1) (:pubkey st1))
                       (= (:epoch dec2-reused) (:epoch dec2-fresh))
                       (= (:broadcast-inbox dec2-reused) (:broadcast-inbox dec2-fresh))
                       (= (:pointers dec2-reused) (:pointers dec2-fresh))))))

#?(:clj
   (deftest item6-bump-pointer-script-preconditions-test
     (testing "scripts/bump-pointer.sh exists, is executable, enforces two-sided canary>=active guardrail and 3/3 relay verification"
       (let [f (io/file "scripts/bump-pointer.sh")]
         (is (.exists f))
         (is (.canExecute f))
         (let [content (slurp f)]
           (is (.contains content "set -euo pipefail"))
           (is (.contains content "canary.edn"))
           (is (.contains content "active.edn"))
           (is (.contains content "Canary must never fall behind active"))
           (is (.contains content "ns1.bitecho.org"))
           (is (.contains content "ns2.bitecho.org"))
           (is (.contains content "ns3.bitecho.org")))))))
