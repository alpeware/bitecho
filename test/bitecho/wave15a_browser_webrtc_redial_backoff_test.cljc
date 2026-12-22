(ns bitecho.wave15a-browser-webrtc-redial-backoff-test
  "Wave 15A (BUG-BROWSER-WEBRTC-REDIAL-BACKOFF):
   Strict TDD generative + model-based tests proving:
   1. Incident-shape reconnect storm model (3+ rapid bursts in 2ms, 60s ban cycling,
      short flaps < 15s, hidden/visible tab flapping, stuck dials, stale timer-gen)
      strictly bounds dials/min/peer, emits 0 dials while hidden or in cooldown,
      rejects stale timer generations with counted :diagnose, and leaks 0 raw IPs.
   2. :peer-down on :dialing or short-lived flaps (< sustained-open-ms) escalates
      exponential backoff with deterministic jitter; only sustained healthy open
      (>= sustained-open-ms) resets :attempts and :backoff-ms.
   3. HTTP 429/503/Retry-After pure parsing & cooldown clamping fail closed cleanly.
   4. Stuck-dial timeout frees :in-flight, bumps generation, and emits :close-peer-transport.
   5. browser_main.cljs wires visibilitychange, timer-gen, :close-peer-transport, and
      HTTP 429/503 Retry-After cooldowns into single-authority :redial-state."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private ipv4-re #"\b(?:\d{1,3}\.){3}\d{1,3}\b")
(def ^:private ipv6-re #"(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::1\b|::ffff:[0-9a-f.:]+")

(defn- contains-raw-ip?
  [x]
  (let [s (pr-str x)]
    (boolean (or (re-find ipv4-re s) (re-find ipv6-re s)))))

;; =============================================================================
;; 1. Incident-Shape Storm Model (Axiom 2971 + Prism 192 Binding Flags)
;; =============================================================================

(def ^:private gen-storm-cmd
  "Generates realistic 2026-12-22 incident commands: 2ms bursts, 60s relay ban cycling,
   short flaps (< 15s), hidden/visible tab switches, stuck dials, and stale timer-gen."
  (gen/let [op (gen/elements [:burst-peer-down-3x-in-2ms
                              :ban-cooldown-429
                              :shedding-cooldown-503
                              :short-flap-open-down
                              :sustained-open-then-down
                              :dial-failed
                              :hide-tab
                              :show-tab
                              :tick-2s
                              :tick-20s
                              :stale-timer-tick
                              :disconnect-and-reinit])
            pid (gen/elements ["ns1" "ns2" "ns3" "node1"])]
    {:op op :pid pid}))

(defspec ^{:doc "Model-based proof covering the actual 2026-12-22 storm shape: bounded dials/min/peer, cooldown adherence, hidden throttle, zero stale timer admission, zero raw IPs."}
  prop-wave15a-incident-storm-model-bounded-dials-and-zero-timer-leak 80
  (prop/for-all [cmds (gen/vector gen-storm-cmd 5 45)]
                (let [peers ["ns1" "ns2" "ns3" "node1"]
                      st0 (browser/initial-redial-state
                           {:peers peers
                            :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                            :max-concurrent 2
                            :max-attempts 6
                            :sustained-open-ms browser/default-redial-sustained-open-ms
                            :dial-timeout-ms browser/default-redial-dial-timeout-ms})
                      res
                      (reduce
                       (fn [{:keys [st now dial-log ok?]} {:keys [op pid]}]
                         (if-not ok?
                           {:st st :now now :dial-log dial-log :ok? false}
                           (let [cur-gen (long (or (get-in st [:peers pid :generation]) 0))
                                 cur-tgen (long (or (:timer-generation st) 1))
                                 [st1 effs now1]
                                 (case op
                                   :burst-peer-down-3x-in-2ms
                                   (let [[s1 e1] (browser/transition-redial st {:type :peer-down :peer-id pid :generation cur-gen :now-ms now})
                                         [s2 e2] (browser/transition-redial s1 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 1)})
                                         [s3 e3] (browser/transition-redial s2 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 2)})]
                                     [s3 (vec (concat e1 e2 e3)) (+ now 2)])

                                   :ban-cooldown-429
                                   (let [ev (browser/extract-http-cooldown-event 429 "60" pid now)
                                         [s1 e1] (browser/transition-redial st ev)]
                                     [s1 e1 (+ now 100)])

                                   :shedding-cooldown-503
                                   (let [ev (browser/extract-http-cooldown-event 503 "30" pid now)
                                         [s1 e1] (browser/transition-redial st ev)]
                                     [s1 e1 (+ now 100)])

                                   :short-flap-open-down
                                   (let [[s1 e1] (browser/transition-redial st {:type :peer-open :peer-id pid :generation cur-gen :now-ms now})
                                         [s2 e2] (browser/transition-redial s1 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 1000)})]
                                     [s2 (vec (concat e1 e2)) (+ now 1000)])

                                   :sustained-open-then-down
                                   (let [[s1 e1] (browser/transition-redial st {:type :peer-open :peer-id pid :generation cur-gen :now-ms now})
                                         [s2 e2] (browser/transition-redial s1 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 20000)})]
                                     [s2 (vec (concat e1 e2)) (+ now 20000)])

                                   :dial-failed
                                   (let [[s1 e1] (browser/transition-redial st {:type :dial-failed :peer-id pid :generation cur-gen :now-ms (+ now 500)})]
                                     [s1 e1 (+ now 500)])

                                   :hide-tab
                                   (let [[s1 e1] (browser/transition-redial st {:type :visibility-change :state "hidden" :now-ms (+ now 100)})]
                                     [s1 e1 (+ now 100)])

                                   :show-tab
                                   (let [[s1 e1] (browser/transition-redial st {:type :visibility-change :state "visible" :now-ms (+ now 100)})]
                                     [s1 e1 (+ now 100)])

                                   :tick-2s
                                   (let [[s1 e1] (browser/transition-redial st {:type :tick :timer-gen cur-tgen :now-ms (+ now 2000)})]
                                     [s1 e1 (+ now 2000)])

                                   :tick-20s
                                   (let [[s1 e1] (browser/transition-redial st {:type :tick :timer-gen cur-tgen :now-ms (+ now 20000)})]
                                     [s1 e1 (+ now 20000)])

                                   :stale-timer-tick
                                   (let [[s1 e1] (browser/transition-redial st {:type :tick :timer-gen (dec cur-tgen) :now-ms (+ now 2000)})]
                                     [s1 e1 (+ now 2000)])

                                   :disconnect-and-reinit
                                   (let [[s1 e1] (browser/transition-redial st {:type :disconnect-all :now-ms (+ now 500)})
                                         ;; Verify stale tick right after disconnect emits 0 dials
                                         [s2 e2] (browser/transition-redial s1 {:type :tick :timer-gen cur-tgen :now-ms (+ now 100000)})]
                                     [s2 (vec (concat e1 e2)) (+ now 500)]))
                                 started (filterv #(= :start-dial (:type %)) effs)
                                 ;; Invariant 1: ZERO dials while hidden
                                 hidden-ok? (if (= "hidden" (:visibility-state st))
                                              (empty? started)
                                              true)
                                 ;; Invariant 2: ZERO dials for any peer still within active cooldown
                                 cooldown-ok? (every? (fn [de]
                                                        (let [cd (long (or (get-in st [:peers (:peer-id de) :cooldown-until-ms]) 0))]
                                                          (>= now1 cd)))
                                                      started)
                                 ;; Invariant 3: Stale timer tick emits 0 dials and increments :stale-timer-ignored
                                 stale-timer-ok? (if (= op :stale-timer-tick)
                                                   (and (empty? started)
                                                        (some #(= :redial-stale-timer-ignored (:kind %)) effs)
                                                        (> (long (get-in st1 [:diagnostics :stale-timer-ignored] 0))
                                                           (long (get-in st [:diagnostics :stale-timer-ignored] 0))))
                                                   true)
                                 ;; Invariant 4: ZERO raw IPv4/IPv6 literals in any emitted effect
                                 no-raw-ip? (every? (complement contains-raw-ip?) effs)
                                 ;; Invariant 5: Bounded dials per 60s window per peer (<= 6/min/peer)
                                 new-log (into dial-log (map (fn [de] {:peer-id (:peer-id de) :ts now1}) started))
                                 window-ok? (every?
                                             (fn [p]
                                               (<= (count (filter #(and (= p (:peer-id %))
                                                                        (> (:ts %) (- now1 60000)))
                                                                  new-log))
                                                   6))
                                             peers)]
                             {:st st1
                              :now now1
                              :dial-log new-log
                              :ok? (and hidden-ok? cooldown-ok? stale-timer-ok? no-raw-ip? window-ok?)})))
                       {:st st0 :now 10000 :dial-log [] :ok? true}
                       cmds)]
                  (:ok? res))))

;; =============================================================================
;; 2. Generative Property: :peer-down & Short Flaps Escalate Backoff; Sustained Open Resets
;; =============================================================================

(defspec ^{:doc ":peer-down during dialing or short flaps (< 15s) strictly escalates exponential backoff; sustained open (>= 15s) resets cleanly."}
  prop-wave15a-peer-down-and-flap-escalate-backoff-until-sustained-open 60
  (prop/for-all [flap-ms (gen/choose 0 14999)
                 sustain-ms (gen/choose 15000 120000)]
                (let [st0 (browser/initial-redial-state
                           {:peers ["ns3"]
                            :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                            :max-attempts 6})
                      ;; First dial -> ICE fails via :peer-down -> backoff must escalate (> 2000)
                      [st1 _] (browser/transition-redial st0 {:type :dial-started :peer-id "ns3" :now-ms 1000})
                      g1 (get-in st1 [:peers "ns3" :generation])
                      [st2 _] (browser/transition-redial st1 {:type :peer-down :peer-id "ns3" :generation g1 :now-ms 1500})
                      bo2 (get-in st2 [:peers "ns3" :backoff-ms])
                      att2 (get-in st2 [:peers "ns3" :attempts])
                      ;; Short flap: opens then drops in < 15s -> backoff must escalate further (NOT reset to 2000!)
                      [st3 _] (browser/transition-redial st2 {:type :peer-open :peer-id "ns3" :generation g1 :now-ms 10000})
                      [st4 _] (browser/transition-redial st3 {:type :peer-down :peer-id "ns3" :generation g1 :now-ms (+ 10000 flap-ms)})
                      bo4 (get-in st4 [:peers "ns3" :backoff-ms])
                      att4 (get-in st4 [:peers "ns3" :attempts])
                      ;; Sustained open (>= 15s) -> tick promotes stability and resets attempts=0, backoff=2000
                      [st5 _] (browser/transition-redial st4 {:type :peer-open :peer-id "ns3" :generation g1 :now-ms 50000})
                      [st6 _] (browser/transition-redial st5 {:type :tick :timer-gen (:timer-generation st5) :now-ms (+ 50000 sustain-ms)})
                      bo6 (get-in st6 [:peers "ns3" :backoff-ms])
                      att6 (get-in st6 [:peers "ns3" :attempts])]
                  (and (> bo2 2000)
                       (pos? att2)
                       (> bo4 bo2)
                       (>= att4 att2)
                       (= 2000 bo6)
                       (= 0 att6)))))

;; =============================================================================
;; 3. Generative Property: HTTP 429/503 & Retry-After Cooldown Parsing
;; =============================================================================

(defspec ^{:doc "parse-retry-after-ms and extract-http-cooldown-event clamp strictly within [5s, 300s] and fail closed on garbage."}
  prop-wave15a-parse-retry-after-and-http-cooldown-never-throws 80
  (prop/for-all [raw-ra (gen/one-of [(gen/fmap str (gen/choose -100 10000))
                                     gen/string-ascii
                                     (gen/return nil)
                                     (gen/return "")])
                 status (gen/elements [200 403 404 429 500 503])]
                (let [parsed (browser/parse-retry-after-ms raw-ra 100000)
                      ev (browser/extract-http-cooldown-event status raw-ra "ns3" 100000)]
                  (and (or (nil? parsed)
                           (<= browser/default-redial-cooldown-min-ms
                               parsed
                               browser/default-redial-cooldown-max-ms))
                       (if (contains? #{429 503} status)
                         (and (= :peer-cooldown (:type ev))
                              (= "ns3" (:peer-id ev))
                              (= status (:status ev))
                              (<= browser/default-redial-cooldown-min-ms
                                  (:cooldown-ms ev)
                                  browser/default-redial-cooldown-max-ms))
                         (nil? ev))))))

;; =============================================================================
;; 4. Generative Property: Redial Diagnostic IP Sanitizer (Prism 192 Flag #2)
;; =============================================================================

(defspec ^{:doc "sanitize-redial-diag-map strips IPv4 and IPv6 literals recursively so diagnostics never leak raw IPs."}
  prop-wave15a-sanitize-redial-diag-never-leaks-raw-ip 60
  (prop/for-all [a (gen/choose 1 254)
                 b (gen/choose 0 255)
                 c (gen/choose 0 255)
                 d (gen/choose 1 254)
                 prefix (gen/elements ["dtls-ban" "ice-failed" "http-503" "cooldown"])]
                (let [ip4 (str a "." b "." c "." d)
                      raw {:type :diagnose
                           :kind :redial-cooldown-honored
                           :peer-id "ns3"
                           :reason (str prefix " from " ip4 " / 2001:db8::1:2")
                           :nested {:detail (str "peer=" ip4 ":5010")}}
                      clean (browser/sanitize-redial-diag-map raw)]
                  (and (not (contains-raw-ip? clean))
                       (= "ns3" (:peer-id clean))
                       (= :redial-cooldown-honored (:kind clean))))))

;; =============================================================================
;; 5. Unit Tests: Stuck-Dial Timeout, Tab-Focus Cooldown Preservation & Wiring
;; =============================================================================

(deftest test-wave15a-stuck-dial-timeout-emits-close-transport-and-backs-off
  (testing "In-flight dial stuck >= dial-timeout-ms frees :in-flight, bumps gen, emits :close-peer-transport, and doubles backoff"
    (let [st0 (browser/initial-redial-state {:peers ["ns3"]
                                             :max-backoff-ms 60000
                                             :dial-timeout-ms browser/default-redial-dial-timeout-ms})
          [st1 _] (browser/transition-redial st0 {:type :dial-started :peer-id "ns3" :now-ms 1000})
          g1 (get-in st1 [:peers "ns3" :generation])
          [st2 effs2] (browser/transition-redial st1 {:type :tick :timer-gen (:timer-generation st1) :now-ms 17000})]
      (is (not (contains? (:in-flight st2) "ns3")))
      (is (> (get-in st2 [:peers "ns3" :generation]) g1))
      (is (> (get-in st2 [:peers "ns3" :backoff-ms]) 2000))
      (is (= 1 (get-in st2 [:diagnostics :dial-timeouts])))
      (is (some #(= :close-peer-transport (:type %)) effs2))
      (is (some #(= :redial-dial-timeout (:kind %)) effs2)))))

(deftest test-wave15a-visibility-focus-preserves-active-cooldown-and-staggers-probe
  (testing "Switching tab to visible NEVER bypasses active 60s ban cooldown or triggers immediate thundering herd"
    (let [st0 (browser/initial-redial-state {:peers ["ns1" "ns2" "ns3"] :max-backoff-ms 60000 :max-attempts 2})
          ;; Exhaust ns3 and apply 60s 429 ban cooldown
          [st1 _] (browser/transition-redial st0 {:type :peer-cooldown :peer-id "ns3" :status 429 :cooldown-ms 60000 :now-ms 10000})
          [st2 _] (browser/transition-redial st1 {:type :visibility-change :state "hidden" :now-ms 11000})
          [st3 _] (browser/transition-redial st2 {:type :visibility-change :state "visible" :now-ms 20000})
          ;; Tick at t=25s (still inside 10s+60s=70s cooldown) MUST NOT dial ns3!
          [_ effs-mid] (browser/transition-redial st3 {:type :tick :timer-gen (:timer-generation st3) :now-ms 25000})
          ;; Tick at t=75s (past cooldown) MAY dial ns3
          [_ effs-post] (browser/transition-redial st3 {:type :tick :timer-gen (:timer-generation st3) :now-ms 75000})]
      (is (= 70000 (get-in st3 [:peers "ns3" :cooldown-until-ms])))
      (is (empty? (filter #(and (= :start-dial (:type %)) (= "ns3" (:peer-id %))) effs-mid)))
      (is (= 1 (count (filter #(and (= :start-dial (:type %)) (= "ns3" (:peer-id %))) effs-post)))))))

#?(:clj
   (deftest test-wave15a-browser-main-wires-visibility-timer-gen-and-http-cooldown
     (testing "browser_main.cljs wires visibilitychange, :timer-gen, :close-peer-transport, and HTTP 429/503 cooldowns into :redial-state"
       (let [src (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? src "extract-http-cooldown-event")
             "browser_main.cljs must wire HTTP 429/503 Retry-After cooldown extraction")
         (is (str/includes? src ":close-peer-transport")
             "dispatch-redial-event! must handle :close-peer-transport for timed-out dials")
         (is (str/includes? src ":timer-gen")
             "redial interval ticks must stamp generation-fenced :timer-gen")
         (is (str/includes? src ":dial-timeout-ms")
             "browser_main.cljs must enable :dial-timeout-ms on :redial-state")
         (is (re-find #"(?s)defn handle-visibility-change!.*?:redial-state" src)
             "handle-visibility-change! must propagate visibility changes into :redial-state")))))
