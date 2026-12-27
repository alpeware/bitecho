(ns bitecho.wave15b-relay-shedding-hysteresis-and-read-tier-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 15B (`FEAT-RELAY-SHEDDING-HYSTERESIS-AND-READ-TIER`):
   - 2-tick lag hysteresis for `:shedding` (`defense/effective-sustained-lag-ms`):
     - Isolated single-tick `>= 500ms` spikes from `:nominal` or `:elevated` cap at `:elevated`
       (never flapping `:nominal <-> :shedding`).
     - 2 consecutive `>= 500ms` ticks immediately enter `:shedding` (zero delay under sustained lag).
     - Already-`:shedding` state refreshes on alternating `>= 500ms` ticks without premature cooldown.
   - Read-only public `/artifact/v1/blob/*` GET & authenticated peer-replication tiering
     (`core-infra/evaluate-artifact-http-pressure`):
     - Under `:shedding` (`fd-utilization-pct < 95.0`): admits ONLY verified peer-replication `:POST`
       (`replicated?` AND `peer-auth-verified?`) and already-ACL-admitted public read-only `:GET`
       (`public-read-tier?`), each with a counted Rule 5 `:diagnose`; fails closed (`503`) on
       client `:POST`, unverified/spoofed `replicated?` claims, non-public `:GET`, or FD `>= 95.0`.
   - Banned-source stderr log sampling (`defense/sample-banned-source-log`):
     - Emits first ban log per hashed `:source-hash`, suppresses repeats within `:sample-window-ms`,
       attaches exact `:suppressed_logs` on next sample, bounds table `<= :max-entries`, never
       suppresses non-ban diagnostics, preserves 100% exact Rule 5 counters, and leaks zero raw IPs."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.infra :as core-infra]
            [bitecho.defense.core :as defense]
            [bitecho.observability.core :as obs]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; 1. 2-Tick Lag Hysteresis for :shedding (No Flapping, Zero Delay on Sustained)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 15B: Isolated single-tick >=shedding spikes cap at :elevated (never :shedding), while 2 consecutive >=shedding ticks escalate immediately to :shedding and already-shedding refreshes cleanly."}
  prop-two-tick-shedding-lag-hysteresis 80
  (prop/for-all [low-ms (gen/choose 0 90)
                 spike-ms (gen/choose 500 950)
                 cycles (gen/choose 3 7)]
                (let [init (defense/init-defense-state {:pressure-hold-ms 10000})
                      ;; A. Isolated single-tick >= 500ms spikes separated by low ticks -> NEVER :shedding
                      isolated
                      (reduce
                       (fn [{:keys [dst samples ever-shed?]} [idx lag]]
                         (let [now (+ 1000 (* idx 1000))
                               prev-tier (or (:pressure-state dst) :nominal)
                               eff (defense/effective-sustained-lag-ms samples lag prev-tier)
                               [dst' _ _] (defense/update-adaptive-pressure dst {:event-loop-lag-ms eff :now-ms now})]
                           {:dst dst'
                            :samples (conj samples lag)
                            :ever-shed? (or ever-shed? (= :shedding (:pressure-state dst')))}))
                       {:dst init :samples [] :ever-shed? false}
                       (map-indexed vector (mapcat (fn [_] [low-ms spike-ms low-ms]) (range cycles))))
                      ;; B. 2 consecutive >= 500ms ticks -> tick 1 caps at :elevated, tick 2 enters :shedding immediately!
                      eff1 (defense/effective-sustained-lag-ms [low-ms] spike-ms :nominal)
                      [dst-t1 _ _] (defense/update-adaptive-pressure init {:event-loop-lag-ms eff1 :now-ms 1000})
                      eff2 (defense/effective-sustained-lag-ms [low-ms spike-ms] spike-ms (:pressure-state dst-t1))
                      [dst-t2 _ _] (defense/update-adaptive-pressure dst-t1 {:event-loop-lag-ms eff2 :now-ms 2000})
                      ;; C. Already :shedding alternating [low spike] within 10s hold -> stays :shedding throughout!
                      shed-hold
                      (reduce
                       (fn [{:keys [dst samples all-shed?]} [idx lag]]
                         (let [now (+ 3000 (* idx 1000))
                               prev-tier (or (:pressure-state dst) :nominal)
                               eff (defense/effective-sustained-lag-ms samples lag prev-tier)
                               [dst' _ _] (defense/update-adaptive-pressure dst {:event-loop-lag-ms eff :now-ms now})]
                           {:dst dst'
                            :samples (conj samples lag)
                            :all-shed? (and all-shed? (= :shedding (:pressure-state dst')))}))
                       {:dst dst-t2 :samples [low-ms spike-ms spike-ms] :all-shed? (= :shedding (:pressure-state dst-t2))}
                       (map-indexed vector (mapcat (fn [_] [low-ms spike-ms]) (range cycles))))]
                  (and (false? (:ever-shed? isolated))
                       (= :elevated (:pressure-state dst-t1))
                       (= :shedding (:pressure-state dst-t2))
                       (true? (:all-shed? shed-hold))))))

;; ---------------------------------------------------------------------------
;; 2. Read-Only Public GET & Authenticated Peer-Replication Tiering (Fail-Closed)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 15B: evaluate-artifact-http-pressure admits verified peer replication and ACL-admitted public GET under :shedding (with counted :diagnose) when FD < 95%, and fails closed 503 on client POST, spoofed replicated? claims, non-public GET, or FD >= 95%."}
  prop-artifact-http-pressure-read-and-peer-tiering-fail-closed 100
  (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                 method (gen/elements [:POST :GET])
                 replicated? gen/boolean
                 peer-auth-verified? gen/boolean
                 public-read-tier? gen/boolean
                 fd-pct (gen/elements [10.0 50.0 85.0 94.9 95.0 99.0])
                 backoff-ms (gen/elements [0 500 1000 3000])]
                (let [res (core-infra/evaluate-artifact-http-pressure
                           {:pressure-state tier
                            :backoff-ms backoff-ms
                            :method method
                            :replicated? replicated?
                            :peer-auth-verified? peer-auth-verified?
                            :public-read-tier? public-read-tier?
                            :fd-utilization-pct fd-pct})
                      verified-peer-post? (and (= method :POST) (true? replicated?) (true? peer-auth-verified?))
                      public-get? (and (= method :GET) (true? public-read-tier?))
                      severe-fd? (>= fd-pct 95.0)]
                  (cond
                    (= tier :nominal)
                    (true? (:admitted? res))

                    (= tier :shedding)
                    (cond
                      (and (not severe-fd?) verified-peer-post?)
                      (and (true? (:admitted? res))
                           (= :authenticated-peer-replication (:tier-exempt res))
                           (= :artifact-http-shed-peer-replication-admitted (get-in res [:diagnose :reason])))

                      (and (not severe-fd?) public-get?)
                      (and (true? (:admitted? res))
                           (= :public-read-get (:tier-exempt res))
                           (= :artifact-http-shed-read-tier-admitted (get-in res [:diagnose :reason])))

                      :else
                      (and (false? (:admitted? res))
                           (= 503 (:status res))
                           (>= (long (:retry-after-sec res)) 1)
                           (= :artifact-http-shed-pressure (get-in res [:diagnose :reason]))))

                    (and (= tier :elevated) (= method :POST) (not verified-peer-post?))
                    (and (false? (:admitted? res))
                         (= 429 (:status res))
                         (>= (long (:retry-after-sec res)) 1)
                         (= :artifact-http-backpressure (get-in res [:diagnose :reason])))

                    :else
                    (true? (:admitted? res))))))

;; ---------------------------------------------------------------------------
;; 3. Banned-Source Stderr Log Sampling (Exact Counters, Bounded, Zero Raw IPs)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 15B: sample-banned-source-log emits 1st ban log per source-hash, suppresses repeats in window with exact suppressed_logs reporting, never suppresses non-ban diagnostics, bounds table <= max-entries, and leaks zero raw IPs."}
  prop-banned-source-log-sampling-exact-counters-and-zero-ip 60
  (prop/for-all [octet (gen/choose 2 250)
                 burst-n (gen/choose 2 20)
                 sample-win-ms (gen/choose 1000 15000)
                 reason (gen/elements [:defense-ban-enforced :defense-ban :dtls-ingress-connect-rejected])]
                (let [raw-ip (str "198.51.100." octet)
                      sh (obs/hash-source-id raw-ip "bitecho-defense-v1")
                      base-diag (cond-> {:effect :diagnose
                                         :type :diagnose
                                         :reason reason
                                         :source-hash sh}
                                  (= reason :dtls-ingress-connect-rejected) (assoc :action :ban))
                      opts {:sample-window-ms sample-win-ms :max-entries 4}
                      ;; Fire `burst-n` identical ban diagnostics within 100ms
                      burst
                      (reduce
                       (fn [{:keys [st emitted suppressed]} i]
                         (let [[st' dec] (defense/sample-banned-source-log
                                          st (assoc base-diag :now-ms (+ 10000 (* i 5))) opts)]
                           {:st st'
                            :emitted (if (:emit? dec) (conj emitted (:diag-out dec)) emitted)
                            :suppressed (if (:emit? dec) suppressed (inc suppressed))}))
                       {:st {} :emitted [] :suppressed 0}
                       (range burst-n))
                      ;; Fire a non-ban diagnostic during the same window -> MUST always emit!
                      non-ban-diag {:effect :diagnose :type :diagnose :reason :defense-pressure-transition :from :nominal :to :elevated :now-ms 10500}
                      [st-nb dec-nb] (defense/sample-banned-source-log (:st burst) non-ban-diag opts)
                      ;; Fire 1 more ban diagnostic AFTER sample-window-ms -> MUST emit with exact :suppressed_logs!
                      [st-after dec-after] (defense/sample-banned-source-log
                                            st-nb (assoc base-diag :now-ms (+ 10000 sample-win-ms 100)) opts)
                      ;; Fill beyond :max-entries (4) with distinct source hashes -> table stays <= 4
                      st-bounded (reduce (fn [acc j]
                                           (first (defense/sample-banned-source-log
                                                   acc (assoc base-diag :source-hash (str "sh-" j) :now-ms (+ 50000 j)) opts)))
                                         st-after
                                         (range 10))
                      serialized (str (pr-str st-bounded) " " (pr-str (:emitted burst)) " " (pr-str (:diag-out dec-after)))]
                  (and (= 1 (count (:emitted burst)))
                       (= (dec burst-n) (:suppressed burst))
                       (= (dec burst-n) (long (:total-suppressed (:st burst) 0)))
                       (true? (:emit? dec-nb))
                       (true? (:emit? dec-after))
                       (= (dec burst-n) (long (get-in dec-after [:diag-out :suppressed_logs] 0)))
                       (<= (count (:entries st-bounded)) 4)
                       (not (str/includes? serialized raw-ip))))))

;; ---------------------------------------------------------------------------
;; 4. Unit Regressions & Shell / Spec Wiring Verification
;; ---------------------------------------------------------------------------

(deftest banned-source-counters-stay-exact-under-log-sampling-test
  (testing "Defense state counters increment on EVERY ban while log sampler throttles repeat stderr writes"
    (let [st0 (defense/init-defense-state {:ban-threshold 4 :ban-duration-ms 300000 :dtls-connect-bucket-capacity 2 :dtls-connect-refill-per-sec 0.0})
          raw-ip "203.0.113.88"
          ;; Ban source via 2 connects + 2 rate-exceeded strikes (weight 2 each = 4)
          res (reduce (fn [{:keys [def-st sampler emitted-bans]} i]
                        (let [[d' _ effs] (defense/evaluate-dtls-ingress-connect
                                           def-st {:transport-ip raw-ip :now-ms (+ 1000 (* i 10))})
                              [s' em'] (reduce (fn [[sm em] eff]
                                                 (let [[sm' dec] (defense/sample-banned-source-log
                                                                  sm (assoc eff :now-ms (+ 1000 (* i 10)))
                                                                  {:sample-window-ms 10000})]
                                                   [sm' (if (and (:emit? dec) (= :ban (:action eff)))
                                                          (inc em)
                                                          em)]))
                                               [sampler emitted-bans]
                                               effs)]
                          {:def-st d' :sampler s' :emitted-bans em'}))
                      {:def-st st0 :sampler {} :emitted-bans 0}
                      (range 15))
          banned-counter (long (get-in res [:def-st :counters :banned] 0))]
      ;; 15 attempts: 2 allowed, 1 drop (2 strikes), 12 bans -> exact counter 12, but only 1 stderr ban log emitted!
      (is (= 12 banned-counter))
      (is (= 1 (:emitted-bans res)))
      (is (= 11 (long (get-in res [:sampler :total-suppressed] 0)))))))

#?(:clj
   (deftest wave15b-shell-wiring-and-spec-test
     (testing "full_node_main.cljs wires 2-tick lag hysteresis in BOTH sampler & check-artifact-http-pressure!, rate-bounds GET /artifact/v1/blob/* via eval-http-defense!, verifies peer HMAC before peer-replication tiering, and samples banned stderr logs"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             check-idx (str/index-of fn-src "(defn- check-artifact-http-pressure!")
             check-end (when check-idx (str/index-of fn-src "\n(defn" (+ check-idx 10)))
             check-slice (when (and check-idx check-end) (subs fn-src check-idx check-end))
             log-idx (str/index-of fn-src "(defn- log-diagnostic!")
             log-end (when log-idx (str/index-of fn-src "\n(defn" (+ log-idx 10)))
             log-slice (when (and log-idx log-end) (subs fn-src log-idx log-end))
             blob-get-idx (str/index-of fn-src "(str/starts-with? clean-path \"/artifact/v1/blob/\")")
             blob-get-slice (when blob-get-idx (subs fn-src blob-get-idx (min (count fn-src) (+ blob-get-idx 4200))))]
         (is (some? check-slice))
         (is (str/includes? check-slice "defense/effective-sustained-lag-ms")
             "check-artifact-http-pressure! must filter lag through effective-sustained-lag-ms")
         (is (str/includes? check-slice ":peer-auth-verified?")
             "check-artifact-http-pressure! must forward :peer-auth-verified?")
         (is (str/includes? check-slice ":public-read-tier?")
             "check-artifact-http-pressure! must forward :public-read-tier?")
         (is (str/includes? check-slice ":fd_utilization_pct")
             "check-artifact-http-pressure! must forward live :fd_utilization_pct for fail-closed >=95% ceiling")
         (is (some? log-slice))
         (is (str/includes? log-slice "defense/sample-banned-source-log")
             "log-diagnostic! must sample repeat banned-source stderr logs")
         (is (some? blob-get-slice))
         (is (str/includes? blob-get-slice "eval-http-defense!")
             "GET /artifact/v1/blob/* must enforce per-source-hash rate limiting via eval-http-defense!")
         (is (str/includes? blob-get-slice ":public-read-tier?")
             "GET /artifact/v1/blob/* must pass :public-read-tier? only after read-acl + enf-gate")))

     (testing "shell/http.clj enforces JVM parity for fail-closed :peer-auth-verified? and :public-read-tier? under :shedding"
       (let [http-src (slurp "src/bitecho/shell/http.clj")
             shared-src (slurp "src/bitecho/shell/server_shared.cljc")]
         (is (or (str/includes? http-src "defer-peer-pressure?")
                 (and (str/includes? http-src "server-shared/execute-artifact-blob-post!")
                      (str/includes? shared-src "defer-peer-pressure?")))
             "http.clj (or shared execute-artifact-blob-post!) must defer peer pressure check until HMAC is verified")
         (is (re-find #":peer-auth-verified\?\s+peer-(?:auth-)?ok\?" http-src)
             "http.clj must pass verified :peer-auth-verified? to evaluate-artifact-http-pressure")
         (is (str/includes? http-src ":public-read-tier? public-read-tier?")
             "http.clj must pass :public-read-tier? post-enf-gate on GET /artifact/v1/blob/*")))

     (testing "docs/SPEC.md documents Wave 15B 2-tick shedding hysteresis, read/peer tiering, and banned-source log sampling"
       (let [spec (slurp "docs/SPEC.md")]
         (is (str/includes? spec "Wave 15B"))
         (is (str/includes? spec "artifact-http-shed-read-tier-admitted"))
         (is (str/includes? spec "sample-banned-source-log"))))))
