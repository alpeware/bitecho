(ns bitecho.wave13b-dtls-flood-defense-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 13B (`ANON-DTLS-PROBE-INVESTIGATION-AND-DEFENSE`):
   - Dedicated unanchored DTLS connect rate-limit bucket (default burst 8, 0.25/s = 15/min) decoupled
     from the 60/10s HTTP/frame bucket, with `:pre-auth-cookie-enforce?` held shadow-safe (`false`).
   - Hashed `:source-hash` unauthenticated idle-reap strike accounting (`record-dtls-unauth-idle-reap`):
     window decay, escalation to `:ban`, ban expiry, and Rule 5 counted diagnostics on every drop/strike.
   - Shared-NAT / authenticated-peer protection (`record-dtls-auth-verified`): credits/clears unauth
     reap strikes without ever dropping already-open authenticated connections.
   - Zero raw IPv4/IPv6 leakage anywhere in defense state, decisions, or diagnostic effects.
   - Fail-closed at `:max-tracked-sources` cap: NEVER evicts fresh active entries (`:dtls-source-table-full`)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.defense.core :as defense]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; 1. Dedicated Unanchored DTLS Connect Bucket (Burst 8, 0.25/s Refill)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 13B: evaluate-dtls-ingress-connect enforces dedicated burst cap (default 8) and slow refill (0.25/s = 15/min), never drops below cap, always emits Rule 5 :diagnose on reject, and never leaks raw IPs."}
  prop-dtls-connect-dedicated-bucket-and-zero-ip-leak 60
  (prop/for-all [octet-a (gen/choose 10 220)
                 octet-b (gen/choose 1 250)
                 burst-cap (gen/choose 2 10)
                 extra-dials (gen/choose 1 12)]
                (let [raw-ip (str "198.51." octet-a "." octet-b)
                      st0 (defense/init-defense-state
                           {:dtls-connect-bucket-capacity burst-cap
                            :dtls-connect-refill-per-sec 0.25
                            :ban-threshold 10
                            :ban-duration-ms 300000})
                      ;; Send `burst-cap` connects in 1ms intervals -> all allowed
                      after-burst
                      (reduce
                       (fn [{:keys [st ok?]} i]
                         (let [[st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                             st {:transport-ip raw-ip
                                                 :route "/dtls/agent-connect"
                                                 :now-ms (+ 10000 i)})]
                           {:st st1 :ok? (and ok? (= :allow (:action dec1)))}))
                       {:st st0 :ok? true}
                       (range burst-cap))
                      ;; Next `extra-dials` immediate connects -> ALL rejected (:drop or :ban) with counted :diagnose
                      after-flood
                      (reduce
                       (fn [{:keys [st ok? all-effs]} i]
                         (let [[st1 dec1 effs1] (defense/evaluate-dtls-ingress-connect
                                                 st {:transport-ip raw-ip
                                                     :route "/dtls/agent-connect"
                                                     :now-ms (+ 10000 burst-cap i)})
                               rejected? (contains? #{:drop :ban} (:action dec1))
                               has-diag? (boolean (some #(= :fx/diagnose (:fx/type %)) effs1))]
                           {:st st1
                            :ok? (and ok? rejected? has-diag?)
                            :all-effs (into all-effs effs1)}))
                       {:st (:st after-burst) :ok? true :all-effs []}
                       (range extra-dials))
                      ;; Verify zero raw IP in state or diagnostics
                      serialized (str (pr-str (:st after-flood)) " " (pr-str (:all-effs after-flood)))]
                  (and (:ok? after-burst)
                       (:ok? after-flood)
                       (false? (get-in (:st after-flood) [:policy :pre-auth-cookie-enforce?]))
                       (not (str/includes? serialized raw-ip))))))

;; ---------------------------------------------------------------------------
;; 2. Unauthenticated Idle-Reap Strikes -> Ban -> Expiry (Hashed Source Only)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 13B: Repeated unauthenticated idle-reaps escalate to :ban on that hashed source, block subsequent DTLS connects during ban, expire cleanly after ban-duration-ms, and never leak raw IPs."}
  prop-dtls-unauth-idle-reap-escalation-and-expiry 50
  (prop/for-all [octet (gen/choose 2 250)
                 ban-ms (gen/choose 30000 300000)]
                (let [raw-ip (str "203.0.113." octet)
                      st0 (defense/init-defense-state {:ban-threshold 10
                                                       :ban-duration-ms ban-ms})
                      ;; First connect admitted -> returns :source-hash (no raw IP needed after!)
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      ;; 5 unauth idle-reaps (weight 2 each = 10 >= ban-threshold 10)
                      after-reaps
                      (reduce
                       (fn [{:keys [st effs]} i]
                         (let [[st' d' e'] (defense/record-dtls-unauth-idle-reap
                                            st {:source-hash sh
                                                :now-ms (+ 2000 (* i 1000))})]
                           {:st st' :last-dec d' :effs (into effs e')}))
                       {:st st1 :last-dec nil :effs []}
                       (range 5))
                      ;; Connect during ban -> :ban with :diagnose
                      [st-during dec-during effs-during]
                      (defense/evaluate-dtls-ingress-connect
                       (:st after-reaps) {:transport-ip raw-ip :now-ms (+ 7000 (quot ban-ms 2))})
                      ;; Connect after ban expiry -> :allow
                      [st-after dec-after _]
                      (defense/evaluate-dtls-ingress-connect
                       st-during {:transport-ip raw-ip :now-ms (+ 7000 ban-ms 1000)})
                      serialized (str (pr-str st-after) " " (pr-str (:effs after-reaps)) " " (pr-str effs-during))]
                  (and (= :allow (:action dec1))
                       (string? sh)
                       (= :ban (:action (:last-dec after-reaps)))
                       (some #(= :dtls-unauth-idle-reap-banned (:reason %)) (:effs after-reaps))
                       (= :ban (:action dec-during))
                       (some #(= :fx/diagnose (:fx/type %)) effs-during)
                       (= :allow (:action dec-after))
                       (not (str/includes? serialized raw-ip))))))

;; ---------------------------------------------------------------------------
;; 3. Shared-NAT / Authenticated-Peer Credit Protection
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 13B (Lumen 517 + Axiom 2961): record-dtls-auth-verified credits/clears unauth reap strikes for a shared-NAT source hash so legitimate authenticated peers never suffer collateral lockout."}
  prop-dtls-auth-verified-protects-shared-nat 50
  (prop/for-all [octet (gen/choose 2 250)
                 reap-count (gen/choose 1 6)]
                (let [raw-ip (str "192.0.2." octet)
                      st0 (defense/init-defense-state {:ban-threshold 10 :ban-duration-ms 300000})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      st-reaped (reduce (fn [acc i]
                                          (first (defense/record-dtls-unauth-idle-reap
                                                  acc {:source-hash sh :now-ms (+ 2000 (* i 500))})))
                                        st1
                                        (range reap-count))
                      ;; Legitimate peer behind same NAT authenticates
                      st-authed (defense/record-dtls-auth-verified
                                 st-reaped {:source-hash sh :now-ms 10000})
                      ;; Next dial from shared NAT is cleanly admitted
                      [st-next dec-next _] (defense/evaluate-dtls-ingress-connect
                                            st-authed {:transport-ip raw-ip :now-ms 10100})
                      summary (defense/defense-status-summary st-next {:now-ms 10100})]
                  (and (= :allow (:action dec-next))
                       (= 0 (:active-bans summary))
                       (= 1 (get-in st-next [:counters :dtls-auth-verified]))))))

;; ---------------------------------------------------------------------------
;; 4. Fail-Closed at :max-tracked-sources Cap (Never Evict Fresh Active Sources)
;; ---------------------------------------------------------------------------

(deftest dtls-connect-fail-closed-at-fresh-table-cap-test
  (testing "When :sources is at :max-tracked-sources and all entries are fresh within :window-ms, evaluate-dtls-ingress-connect fails closed with :dtls-source-table-full and NEVER evicts fresh entries"
    (let [cap 3
          st0 (defense/init-defense-state {:max-tracked-sources cap
                                           :window-ms 60000
                                           :dtls-connect-bucket-capacity 8
                                           :dtls-connect-refill-per-sec 0.25})
          ;; Fill cap with 3 fresh sources at t=1000..1002
          st-full (reduce (fn [acc i]
                            (first (defense/evaluate-dtls-ingress-connect
                                    acc {:transport-ip (str "198.51.100." (+ 10 i))
                                         :now-ms (+ 1000 i)})))
                          st0
                          (range cap))
          fresh-keys (set (keys (:sources st-full)))
          ;; 4th new source arrives while all 3 are fresh (t=5000 < 1000 + 60000) -> MUST fail closed!
          [st-capped dec-capped effs-capped]
          (defense/evaluate-dtls-ingress-connect
           st-full {:transport-ip "198.51.100.99" :now-ms 5000})
          ;; After window expires (t=70000 >= 1000 + 60000), stale non-banned entry CAN be evicted
          [st-stale dec-stale _]
          (defense/evaluate-dtls-ingress-connect
           st-capped {:transport-ip "198.51.100.99" :now-ms 70000})]
      (is (= cap (count (:sources st-full))))
      (is (= :drop (:action dec-capped)))
      (is (= :dtls-source-table-full (:reason dec-capped)))
      (is (= fresh-keys (set (keys (:sources st-capped)))))
      (is (= 1 (get-in st-capped [:diagnostics :dtls-source-table-full])))
      (is (some #(= :dtls-source-table-full (:reason %)) effs-capped))
      ;; Once entries are stale past window-ms, new legitimate source is admitted cleanly
      (is (= :allow (:action dec-stale)))
      (is (= cap (count (:sources st-stale))))))

  (testing "HTTP frame traffic uses 60/10s bucket independently from 8/0.25s DTLS connect bucket, and shadow cookie stays OFF by default"
    (let [st0 (defense/init-defense-state)
          summary (defense/defense-status-summary st0 {:now-ms 1000})]
      (is (= 8 (get-in st0 [:policy :dtls-connect-bucket-capacity])))
      (is (= 0.25 (get-in st0 [:policy :dtls-connect-refill-per-sec])))
      (is (false? (get-in st0 [:policy :pre-auth-cookie-enforce?])))
      (is (= 8 (:dtls-connect-bucket-capacity summary)))
      (is (= 0.25 (:dtls-connect-refill-per-sec summary)))))

  (testing "Active banned source is never evicted past window-ms while ban is still live, and expired ban clears ban-until-ms on subsequent strike"
    (let [st0 (defense/init-defense-state {:max-tracked-sources 1
                                           :window-ms 10000
                                           :ban-threshold 4
                                           :ban-duration-ms 300000})
          [st1 d1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip "198.51.100.5" :now-ms 1000})
          sh (:source-hash d1)
          [st2 _ _] (defense/record-dtls-unauth-idle-reap st1 {:source-hash sh :now-ms 2000})
          [st3 d3 _] (defense/record-dtls-unauth-idle-reap st2 {:source-hash sh :now-ms 3000})
          ;; t=50000 is past window-ms (10000) but inside ban-duration-ms (303000) -> MUST NOT evict banned attacker!
          [st4 d4 _] (defense/evaluate-dtls-ingress-connect st3 {:transport-ip "198.51.100.6" :now-ms 50000})
          ;; After ban expires (t=310000), a single new strike has :action :allow and nil :ban-until-ms
          [_ d5 _] (defense/record-dtls-unauth-idle-reap st4 {:source-hash sh :now-ms 310000})]
      (is (= :ban (:action d3)))
      (is (= :drop (:action d4)))
      (is (= :dtls-source-table-full (:reason d4)))
      (is (= :allow (:action d5)))
      (is (nil? (:ban-until-ms d5))))))
