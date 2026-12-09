(ns bitecho.d63-bip030-phase2-cookie-backpressure-test
  "Strict-TDD generative + wiring tests for BIP-030-PHASE-2
   (Stateless DTLS/UDP pre-auth cookies & adaptive backpressure state machine)."
  (:require [bitecho.defense.core :as defense]
            [bitecho.status.core :as status-core]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest pre-auth-cookie-generative-test
  (testing "stateless pre-auth cookies bind to IP + time bucket, accept current & previous bucket, reject expired/wrong-IP"
    (let [gen-ip (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
                           (gen/tuple (gen/choose 1 254) (gen/choose 0 255) (gen/choose 0 255) (gen/choose 1 254)))
          res (tc/quick-check
               100
               (prop/for-all [ip gen-ip
                              other-ip gen-ip
                              secret (gen/not-empty gen/string-alphanumeric)
                              now-ms (gen/choose 100000 1000000000)]
                             (let [win 30000
                                   c1 (defense/compute-pre-auth-cookie secret ip now-ms win)
                                   c2 (defense/compute-pre-auth-cookie secret ip now-ms win)
                                   ok-same? (defense/verify-pre-auth-cookie secret ip c1 now-ms win)
                                   ok-prev-bucket? (defense/verify-pre-auth-cookie secret ip c1 (+ now-ms win) win)
                                   expired? (defense/verify-pre-auth-cookie secret ip c1 (+ now-ms (* 2 win) 1) win)
                                   wrong-ip? (if (= ip other-ip)
                                               false
                                               (defense/verify-pre-auth-cookie secret other-ip c1 now-ms win))]
                               (and (= c1 c2)
                                    (= 32 (count c1))
                                    (true? ok-same?)
                                    (true? ok-prev-bucket?)
                                    (false? expired?)
                                    (false? wrong-ip?)
                                    (false? (defense/verify-pre-auth-cookie secret ip nil now-ms win))
                                    (false? (defense/verify-pre-auth-cookie secret ip "deadbeef" now-ms win))))))]
      (is (:pass? res) (pr-str res)))))

(deftest adaptive-backpressure-hysteresis-generative-test
  (testing "escalates immediately on relay/lag/FD spikes, holds during hysteresis window, steps down after hold-ms"
    (let [res (tc/quick-check
               100
               (prop/for-all [max-legs (gen/choose 10 200)
                              now-ms (gen/choose 100000 1000000)]
                             (let [st0 (defense/init-defense-state {:enabled? true
                                                                    :max-concurrent-relay-legs max-legs
                                                                    :pressure-hold-ms 10000})
                                   ;; Nominal
                                   [st1 p1 e1] (defense/update-adaptive-pressure st0 {:relay-legs-active 0 :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms now-ms})
                                   ;; Escalate to :shedding (>= 95% legs)
                                   [st2 p2 e2] (defense/update-adaptive-pressure st1 {:relay-legs-active max-legs :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms (+ now-ms 1000)})
                                   ;; Still within 10s hysteresis hold -> remains :shedding even when legs drop
                                   [st3 p3 _] (defense/update-adaptive-pressure st2 {:relay-legs-active 0 :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms (+ now-ms 5000)})
                                   ;; After hold expires -> steps down to :nominal
                                   [st4 p4 e4] (defense/update-adaptive-pressure st3 {:relay-legs-active 0 :event-loop-lag-ms 5 :fd-utilization-pct 10.0 :now-ms (+ now-ms 12000)})]
                               (and (= :nominal (:pressure-state p1))
                                    (= 0 (:backoff-ms p1))
                                    (false? (:cookie-required? p1))
                                    (empty? e1)
                                    (= :shedding (:pressure-state p2))
                                    (pos? (:backoff-ms p2))
                                    (true? (:cookie-required? p2))
                                    (some #(= :defense-pressure-transition (:reason %)) e2)
                                    (= :shedding (:pressure-state p3))
                                    (= :nominal (:pressure-state p4))
                                    (some #(= :defense-pressure-transition (:reason %)) e4)
                                    (= 2 (get-in st4 [:counters :pressure-transitions]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest dtls-pre-auth-cookie-admission-and-wiring-test
  (testing "H2: default shadow/observe mode (:pre-auth-cookie-enforce? false) never locks out legitimate peers under elevated pressure"
    (let [now 500000
          ip "203.0.113.42"
          st0 (defense/init-defense-state {:enabled? true
                                           :cookie-secret "test-secret-phase2"
                                           :max-concurrent-relay-legs 10})
          [st1 _ _] (defense/update-adaptive-pressure st0 {:relay-legs-active 8 :now-ms (+ now 100)})
          [st2 d-sh e-sh] (defense/evaluate-dtls-pre-auth-cookie st1 {:transport-ip ip :now-ms (+ now 200)})]
      (is (= :allow (:action d-sh)))
      (is (true? (:shadow-challenge? d-sh)))
      (is (false? (:enforced? d-sh)))
      (is (= 32 (count (:cookie d-sh))))
      (is (some #(= :dtls-pre-auth-cookie-shadow-challenged (:reason %)) e-sh))
      (is (= 1 (get-in st2 [:counters :pre-auth-challenged])))))

  (testing "enforced mode (:pre-auth-cookie-enforce? true): nominal passes through; elevated challenges then admits valid stateless cookie"
    (let [now 500000
          ip "203.0.113.42"
          st0 (defense/init-defense-state {:enabled? true
                                           :pre-auth-cookie-enforce? true
                                           :cookie-secret "test-secret-phase2"
                                           :max-concurrent-relay-legs 10})
          ;; Under nominal pressure: passes through without requiring cookie
          [st1 d-nom e-nom] (defense/evaluate-dtls-pre-auth-cookie st0 {:transport-ip ip :now-ms now})
          ;; Escalate to elevated pressure (80% legs)
          [st2 _ _] (defense/update-adaptive-pressure st1 {:relay-legs-active 8 :now-ms (+ now 100)})
          ;; Missing cookie -> challenged with fresh cookie + counted :diagnose
          [st3 d-ch e-ch] (defense/evaluate-dtls-pre-auth-cookie st2 {:transport-ip ip :now-ms (+ now 200)})
          fresh-cookie (:cookie d-ch)
          ;; Bad cookie -> rejected with :diagnose
          [st4 d-bad e-bad] (defense/evaluate-dtls-pre-auth-cookie st3 {:transport-ip ip :cookie "00000000000000000000000000000000" :now-ms (+ now 250)})
          ;; Valid cookie -> allowed + verified counter incremented
          [st5 d-ok e-ok] (defense/evaluate-dtls-pre-auth-cookie st4 {:transport-ip ip :cookie fresh-cookie :now-ms (+ now 300)})
          summary (defense/defense-status-summary st5 {:relay-legs-active 8 :now-ms (+ now 300)})
          wire (status-core/merge-full-node-statusz-contract {"ok" true} {:defense summary})]
      (is (= :allow (:action d-nom)))
      (is (false? (:cookie-required? d-nom)))
      (is (empty? e-nom))
      (is (= :challenge (:action d-ch)))
      (is (true? (:cookie-required? d-ch)))
      (is (= 32 (count fresh-cookie)))
      (is (some #(= :dtls-pre-auth-cookie-challenged (:reason %)) e-ch))
      (is (= :challenge (:action d-bad)))
      (is (some #(= :dtls-pre-auth-cookie-rejected (:reason %)) e-bad))
      (is (= :allow (:action d-ok)))
      (is (empty? e-ok))
      (is (= 1 (get-in summary [:phase2 :pre_auth_challenged])))
      (is (= 1 (get-in summary [:phase2 :pre_auth_rejected])))
      (is (= 1 (get-in summary [:phase2 :pre_auth_verified])))
      (is (true? (get-in summary [:phase2 :cookie_required])))
      (is (true? (get-in summary [:phase2 :enforce])))
      ;; M2: /statusz contract preserves defense.phase2 intact
      (is (= 1 (get-in wire ["defense" "phase2" "pre_auth_challenged"])))
      (is (= 1 (get-in wire ["defense" "phase2" "pre_auth_rejected"])))
      (is (= 1 (get-in wire ["defense" "phase2" "pre_auth_verified"])))
      (is (true? (get-in wire ["defense" "phase2" "cookie_required"])))
      (is (true? (get-in wire ["defense" "phase2" "enforce"])))))

  (testing "M1: missing :cookie-secret under enforce mode fails closed with :missing-cookie-secret :diagnose"
    (let [st0 (defense/init-defense-state {:enabled? true
                                           :pre-auth-cookie-enforce? true
                                           :max-concurrent-relay-legs 10})
          [st1 _ _] (defense/update-adaptive-pressure st0 {:relay-legs-active 9 :now-ms 500000})
          [_ dec effs] (defense/evaluate-dtls-pre-auth-cookie st1 {:transport-ip "203.0.113.1" :now-ms 500100})]
      (is (= :drop (:action dec)))
      (is (= :missing-cookie-secret (:reason dec)))
      (is (some #(= :missing-cookie-secret (:reason %)) effs))))

  (testing "H1 + M1 + L2: defense/core.cljc uses CLJS .charCodeAt and full_node_main.cljs wires CSPRNG :cookie-secret + non-allow short-circuit"
    (let [def-src (slurp "src/bitecho/defense/core.cljc")
          fn-src (slurp "src/bitecho/full_node_main.cljs")]
      (is (str/includes? def-src ".charCodeAt"))
      (is (not (str/includes? def-src "bip030-default-cookie-secret")))
      (is (str/includes? fn-src "defense/update-adaptive-pressure"))
      (is (str/includes? fn-src "defense/evaluate-dtls-pre-auth-cookie"))
      (is (str/includes? fn-src "(if (not= :allow (:action ck-dec))"))
      (is (str/includes? fn-src ":cookie-secret (.toString (.randomBytes node-crypto 32)")))))
