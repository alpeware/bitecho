(ns bitecho.wave16b-defense-and-env2-flip-prep-test
  "Strict-TDD generative & regression tests for Wave 16B:
   1. Fail-closed finite `[0.0, 100.0]` sanitization of `fd-utilization-pct` (`NaN`/Inf/neg/non-numeric -> 100.0).
   2. `:dtls-pre-auth-cookie-shadow-challenged` stderr log sampling with 100% exact Rule 5 counters & zero raw IPs.
   3. JVM `shell/http.clj` `:public` read-tier parity with `full_node_main.cljs`.
   4. `--envelope-v2-emit` flag + config-pointer policy resolution parity (defaults strictly OFF; fail-closed on malformed/invalid transitions)."
  (:require [bitecho.config.flags :as flags]
            [bitecho.core.infra :as core-infra]
            [bitecho.defense.core :as defense]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; 1. Fail-Closed FD Utilization Finite Clamp (Axiom 2972 / Prism 194 L1)
;; ---------------------------------------------------------------------------

(def ^:private gen-malformed-fd
  (gen/elements [##NaN ##Inf ##-Inf -0.001 -50.0 "99" :high {} [] true false]))

(defspec ^{:doc "Validates fail-closed finite [0.0, 100.0] sanitization of fd-utilization-pct across defense and HTTP pressure gates."}
  prop-fd-utilization-sanitize-fail-closed-and-bounds 100
  (prop/for-all [valid-fd (gen/double* {:min 0.0 :max 100.0 :NaN? false :infinite? false})
                 over-fd (gen/double* {:min 100.001 :max 10000.0 :NaN? false :infinite? false})
                 bad-fd gen-malformed-fd
                 tier-req (gen/elements [{:method :POST :replicated? true :peer-auth-verified? true}
                                         {:method :GET :replicated? false :public-read-tier? true}])]
                (let [san-nil (defense/sanitize-fd-utilization-pct nil)
                      san-valid (defense/sanitize-fd-utilization-pct valid-fd)
                      san-over (defense/sanitize-fd-utilization-pct over-fd)
                      san-bad (defense/sanitize-fd-utilization-pct bad-fd)
                      ;; Under :shedding, ANY bad/malformed/NaN/Inf/negative FD MUST fail closed 503
                      shed-bad (core-infra/evaluate-artifact-http-pressure
                                (merge {:pressure-state :shedding
                                        :backoff-ms 1000
                                        :fd-utilization-pct bad-fd}
                                       tier-req))
                      ;; In compute-adaptive-pressure, malformed FD MUST escalate fail-closed to :shedding
                      press-bad (defense/compute-adaptive-pressure
                                 defense/default-defense-policy
                                 {:relay-legs-active 0
                                  :event-loop-lag-ms 0
                                  :fd-utilization-pct bad-fd})]
                  (and (= 0.0 san-nil)
                       (= (double valid-fd) san-valid)
                       (>= san-valid 0.0)
                       (<= san-valid 100.0)
                       (= 100.0 san-over)
                       (= 100.0 san-bad)
                       (false? (:admitted? shed-bad))
                       (= 503 (:status shed-bad))
                       (= :shedding (:pressure-state press-bad))))))

;; ---------------------------------------------------------------------------
;; 2. Shadow Pre-Auth Cookie Log Sampling (Nexus 2391) — Exact Rule 5 Counters
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Validates stderr log sampling for :dtls-pre-auth-cookie-shadow-challenged with exact Rule 5 counters and zero raw IPs."}
  prop-shadow-pre-auth-cookie-log-sampling-exact-counters-and-zero-ip 80
  (prop/for-all [burst-n (gen/choose 2 40)
                 a (gen/choose 1 223)
                 b (gen/choose 0 255)
                 c (gen/choose 0 255)
                 d (gen/choose 1 254)]
                (let [raw-ip (str a "." b "." c "." d)
                      st0 (-> (defense/init-defense-state {:cookie-secret "wave16b-test-secret"
                                                           :pre-auth-cookie-enforce? false})
                              (assoc :pressure-state :elevated :pressure-backoff-ms 250))
                      res (reduce (fn [{:keys [def-st sampler emitted suppressed]} i]
                                    (let [t (+ 1000 (* i 20))
                                          [d' dec effs] (defense/evaluate-dtls-pre-auth-cookie
                                                         def-st {:transport-ip raw-ip :cookie nil :now-ms t})
                                          [s' em' sup'] (reduce (fn [[sm em su] eff]
                                                                  (let [[sm' sd] (defense/sample-banned-source-log
                                                                                  sm (assoc eff :now-ms t)
                                                                                  {:sample-window-ms 10000
                                                                                   :max-entries 32})]
                                                                    [sm'
                                                                     (if (:emit? sd) (conj em (:diag-out sd)) em)
                                                                     (if (:emit? sd) su (inc su))]))
                                                                [sampler emitted suppressed]
                                                                effs)]
                                      {:def-st d' :dec dec :sampler s' :emitted em' :suppressed sup'}))
                                  {:def-st st0 :sampler {} :emitted [] :suppressed 0}
                                  (range burst-n))
                      ;; One more event after the 10s window elapses emits rollup with exact :suppressed_logs
                      t-after (+ 1000 (* burst-n 20) 15000)
                      [d-after _ effs-after] (defense/evaluate-dtls-pre-auth-cookie
                                              (:def-st res) {:transport-ip raw-ip :cookie nil :now-ms t-after})
                      [s-after dec-after] (defense/sample-banned-source-log
                                           (:sampler res)
                                           (assoc (first effs-after) :now-ms t-after)
                                           {:sample-window-ms 10000 :max-entries 32})
                      serialized (str (pr-str (:sampler res)) " " (pr-str (:emitted res)) " " (pr-str (:diag-out dec-after)) " " (pr-str s-after))]
                  (and (= :allow (:action (:dec res)))
                       (true? (:shadow-challenge? (:dec res)))
                       ;; Rule 5 counters MUST remain 100% exact (burst-n + 1)
                       (= (inc burst-n) (long (get-in d-after [:counters :pre-auth-challenged] 0)))
                       (= (inc burst-n) (long (get-in d-after [:diagnostics :dtls-pre-auth-cookie-shadow-challenged] 0)))
                       ;; Only 1 stderr log emitted during burst, (burst-n - 1) suppressed
                       (= 1 (count (:emitted res)))
                       (= (dec burst-n) (:suppressed res))
                       (true? (:emit? dec-after))
                       (= (dec burst-n) (long (get-in dec-after [:diag-out :suppressed_logs] 0)))
                       ;; Zero raw IP leakage anywhere
                       (not (str/includes? serialized raw-ip))))))

;; ---------------------------------------------------------------------------
;; 3. --envelope-v2-emit Flag & Config-Pointer Parity (Default Strictly OFF)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Validates --envelope-v2-emit flag and config-pointer resolution parity, default OFF holds, and fail-closed pin gating."}
  prop-envelope-v2-effective-policy-defaults-off-and-fail-closed 100
  (prop/for-all [cli-emit (gen/elements [nil false true])
                 ptr-emit (gen/elements [nil false true])
                 ptr-pin-enf (gen/elements [nil false true])
                 ptr-pin-per (gen/elements [nil false true])]
                (let [cli-args (cond-> []
                                 (some? cli-emit) (conj (str "--envelope-v2-emit=" cli-emit)))
                      cli-parsed (flags/parse-envelope-v2-flags cli-args)
                      ptr-domains (cond-> {}
                                    (some? ptr-emit) (assoc :envelope-v2-emit? ptr-emit)
                                    (some? ptr-pin-enf) (assoc :envelope-v2-pin-enforce? ptr-pin-enf)
                                    (some? ptr-pin-per) (assoc :envelope-v2-pin-persist? ptr-pin-per))
                      eff (flags/resolve-effective-envelope-v2-policy
                           cli-parsed
                           {:explicit-cli-keys (if (some? cli-emit) #{:envelope-v2-emit?} #{})
                            :config-pointer-override ptr-domains})
                      expected-emit (cond
                                      (some? cli-emit) cli-emit
                                      (some? ptr-emit) ptr-emit
                                      :else false)]
                  (cond
                    ;; Wave 36 (Rule 6): pin-enforce remains strictly unwired fail-closed
                    (true? ptr-pin-enf)
                    (and (false? (:ok? eff))
                         (= :envelope-v2-pinning-not-yet-wired (:error eff)))

                    ;; Wave 36: pin-persist shadow requires emit=true
                    (and (true? ptr-pin-per) (not expected-emit))
                    (and (false? (:ok? eff))
                         (= :envelope-v2-pin-requires-emit (:error eff)))

                    :else
                    (and (true? (:ok? eff))
                         (= true (:envelope-v2-read? eff))
                         (= expected-emit (:envelope-v2-emit? eff))
                         (false? (:envelope-v2-pin-enforce? eff))
                         (= (boolean ptr-pin-per) (:envelope-v2-pin-persist? eff)))))))

(deftest envelope-v2-policy-rejects-malformed-config-overrides-test
  (testing "Malformed non-boolean config-pointer overrides fail closed and default holds remain OFF"
    (let [default-res (flags/resolve-effective-envelope-v2-policy (flags/parse-envelope-v2-flags []) nil)
          bad-emit (flags/resolve-effective-envelope-v2-policy
                    (flags/parse-envelope-v2-flags [])
                    {:config-pointer-override {:envelope-v2-emit? "yes"}})
          bad-unpin (flags/resolve-effective-envelope-v2-policy
                     (flags/parse-envelope-v2-flags [])
                     {:config-pointer-override {:envelope-v2-unpin-epoch -5}})]
      (is (true? (:ok? default-res)))
      (is (true? (:envelope-v2-read? default-res)))
      (is (false? (:envelope-v2-emit? default-res)))
      (is (false? (:envelope-v2-pin-enforce? default-res)))
      (is (false? (:envelope-v2-pin-persist? default-res)))
      (is (false? (:ok? bad-emit)))
      (is (= :invalid-envelope-v2-config-override (:error bad-emit)))
      (is (false? (:ok? bad-unpin)))
      (is (= :invalid-envelope-v2-config-override (:error bad-unpin))))))

;; ---------------------------------------------------------------------------
;; 4. JVM Parity Wiring Guard (Axiom 2972 / Prism 194 L2)
;; ---------------------------------------------------------------------------

#?(:clj
   (deftest wave16b-jvm-http-public-read-tier-parity-test
     (testing "shell/http.clj aligns public-read-tier? with full_node_main.cljs (including :public read-acl policy)"
       (let [http-src (slurp "src/bitecho/shell/http.clj")
             srv-shared-src (slurp "src/bitecho/shell/server_shared.cljc")
             get-idx (str/index-of http-src "(str/starts-with? clean-path \"/artifact/v1/blob/\")")
             get-slice (when get-idx (subs http-src get-idx (min (count http-src) (+ get-idx 10000))))]
         (is (some? get-slice))
         (is (or (str/includes? get-slice "(= :public (:policy")
                 (and (str/includes? get-slice "server-shared/evaluate-blob-get-enforcement")
                      (str/includes? srv-shared-src "(= :public policy)")))
             "shell/http.clj must include (= :public policy) in public-read-tier? (directly or via server-shared/evaluate-blob-get-enforcement)")
         (is (str/includes? get-slice ":public-read-tier? public-read-tier?")
             "shell/http.clj must pass :public-read-tier? to evaluate-artifact-http-pressure")))))
