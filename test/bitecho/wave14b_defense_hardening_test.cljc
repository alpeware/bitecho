(ns bitecho.wave14b-defense-hardening-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 14B (`WAVE14B-DEFENSE-HARDENING`):
   - Scoped shared-NAT auth credit (`Lumen 519 L1`, `Prism 183 L1`):
     - Separates unauth DTLS strikes/bans (`:dtls-connect-rate-exceeded`, `:dtls-unauth-idle-reap`)
       from signed/frame-abuse strikes/bans (`:invalid-sig`, `:auth-failed`, `:malformed`,
       `:oversize-frame`, `:relay-loop-or-ttl`, `:unpermitted-relay-target`, `:rate-exceeded`).
     - `record-dtls-auth-verified` / `record-dtls-auth-verified-with-effects` ONLY clears unauth DTLS
       strikes/bans and credits connect tokens — NEVER wiping signed/frame-abuse strikes or bans!
     - Enforces a per-window auth-credit cap (`:dtls-auth-credit-cap-per-window`, default `4`) with
       counted Rule 5 `:dtls-auth-credit-capped` diagnostics and window reset.
   - Unified fail-closed fresh source-table cap (`Axiom 2963 L1/L2`, `d61` F2 addendum):
     - HTTP `:unauthenticated-ingress` uses fail-closed fresh insertion (never evicts fresh `< window-ms`
       or live-banned entries; fails closed with counted `:defense-source-table-full`).
     - Non-HTTP `evaluate-request` classes NEVER evict fresh or live-banned DTLS-tracked entries,
       failing closed with `:defense-source-table-full` if no unprotected slot exists, while preserving
       `d61` §2.1.1/F2 anti-amnesia soonest-expiring ban eviction on pure non-DTLS relay tables.
   - Pressure harmonization (`Prism 183 L2`):
     - Source-table utilization harmonizes with `compute-adaptive-pressure`, `update-adaptive-pressure`,
       and `defense-status-summary` while keeping `:pre-auth-cookie-enforce?` strictly `false`."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.defense.core :as defense]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; 1. Scoped Shared-NAT Auth Credit Never Wipes Signed/Frame Abuse Strikes/Bans
;; ---------------------------------------------------------------------------

(def ^{:doc "Generator for signed/frame-abuse violation keywords."} gen-abuse-violation
  (gen/elements [:invalid-sig :auth-failed :malformed :oversize-frame]))

(defspec ^{:doc "Wave 14B: record-dtls-auth-verified clears ONLY unauth DTLS strikes/bans and NEVER wipes signed/frame-abuse strikes or bans, with zero raw IP leakage."}
  prop-auth-credit-never-wipes-signed-abuse-strikes-or-bans 60
  (prop/for-all [octet (gen/choose 2 250)
                 abuse-viol gen-abuse-violation
                 abuse-count (gen/choose 1 4)
                 reap-count (gen/choose 1 5)]
                (let [raw-ip (str "198.51.100." octet)
                      st0 (defense/init-defense-state {:ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :window-ms 60000
                                                       :dtls-auth-credit-cap-per-window 4})
                      ;; Initial DTLS connect registers hashed source
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      bucket-key [:zero-burn-relay-unanchored sh]
                      ;; Record unauth DTLS idle-reap strikes
                      st-reaped (reduce (fn [acc i]
                                          (first (defense/record-dtls-unauth-idle-reap
                                                  acc {:source-hash sh :now-ms (+ 1100 (* i 50))})))
                                        st1
                                        (range reap-count))
                      ;; Record signed/frame-abuse strikes on the SAME source
                      st-abused (reduce (fn [acc i]
                                          (first (defense/evaluate-request
                                                  acc {:source-id raw-ip
                                                       :traffic-class :zero-burn-relay-unanchored
                                                       :authenticated? false
                                                       :violation abuse-viol
                                                       :now-ms (+ 2000 (* i 50))})))
                                        st-reaped
                                        (range abuse-count))
                      entry-before (get-in st-abused [:sources bucket-key])
                      abuse-strikes-before (long (:abuse-strikes entry-before 0))
                      abuse-ban-before (long (:abuse-ban-until-ms entry-before 0))
                      ;; Legitimate co-tenant authenticates behind the same shared NAT
                      [st-authed auth-dec auth-effs]
                      (defense/record-dtls-auth-verified-with-effects
                       st-abused {:source-hash sh :now-ms 5000})
                      entry-after (get-in st-authed [:sources bucket-key])
                      abuse-strikes-after (long (:abuse-strikes entry-after 0))
                      abuse-ban-after (long (:abuse-ban-until-ms entry-after 0))
                      unauth-strikes-after (long (:dtls-unauth-strikes entry-after 0))
                      unauth-ban-after (long (:dtls-unauth-ban-until-ms entry-after 0))
                      ;; Check next DTLS connect decision
                      [st-next dec-next effs-next]
                      (defense/evaluate-dtls-ingress-connect
                       st-authed {:transport-ip raw-ip :now-ms 5100})
                      abuse-banned? (> abuse-ban-before 5100)
                      serialized (str (pr-str st-next) " " (pr-str auth-dec) " " (pr-str auth-effs) " " (pr-str effs-next))]
                  (and (true? (:credited? auth-dec))
                       ;; Unauth DTLS lane is cleanly cleared
                       (= 0 unauth-strikes-after)
                       (= 0 unauth-ban-after)
                       ;; Signed/frame-abuse lane is STRICTLY preserved
                       (pos? abuse-strikes-before)
                       (= abuse-strikes-before abuse-strikes-after)
                       (= abuse-ban-before abuse-ban-after)
                       (= abuse-strikes-after (long (:strikes entry-after 0)))
                       (= abuse-ban-after (long (:ban-until-ms entry-after 0)))
                       ;; If abuse-banned, co-tenant auth NEVER unbans the attacker; otherwise connect is allowed
                       (if abuse-banned?
                         (= :ban (:action dec-next))
                         (= :allow (:action dec-next)))
                       ;; Zero raw IP leakage
                       (not (str/includes? serialized raw-ip))))))

;; ---------------------------------------------------------------------------
;; 2. Per-Window Shared-NAT Auth-Credit Cap & Window Reset
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 14B: Shared-NAT auth credit enforces :dtls-auth-credit-cap-per-window with counted Rule 5 :dtls-auth-credit-capped diagnostics and resets cleanly after :window-ms."}
  prop-auth-credit-per-window-cap-and-reset 50
  (prop/for-all [octet (gen/choose 2 250)
                 credit-cap (gen/choose 1 5)
                 extra-calls (gen/choose 1 4)]
                (let [raw-ip (str "203.0.113." octet)
                      win-ms 60000
                      st0 (defense/init-defense-state {:window-ms win-ms
                                                       :ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :dtls-auth-credit-cap-per-window credit-cap})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      ;; First `credit-cap` auth credits within window -> ALL credited
                      after-allowed
                      (reduce (fn [{:keys [st ok?]} i]
                                (let [t (+ 2000 (* i 200))
                                      [st-r _ _] (defense/record-dtls-unauth-idle-reap st {:source-hash sh :now-ms t})
                                      [st-a dec-a effs-a] (defense/record-dtls-auth-verified-with-effects
                                                           st-r {:source-hash sh :now-ms (+ t 50)})]
                                  {:st st-a
                                   :ok? (and ok?
                                             (true? (:credited? dec-a))
                                             (empty? effs-a))}))
                              {:st st1 :ok? true}
                              (range credit-cap))
                      ;; Next `extra-calls` within same window -> ALL capped, strikes NOT wiped, counted :diagnose emitted
                      after-capped
                      (reduce (fn [{:keys [st ok? effs]} i]
                                (let [t (+ 10000 (* i 200))
                                      [st-r _ _] (defense/record-dtls-unauth-idle-reap st {:source-hash sh :now-ms t})
                                      strikes-before (long (get-in st-r [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))
                                      [st-a dec-a effs-a] (defense/record-dtls-auth-verified-with-effects
                                                           st-r {:source-hash sh :now-ms (+ t 50)})
                                      strikes-after (long (get-in st-a [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))]
                                  {:st st-a
                                   :ok? (and ok?
                                             (false? (:credited? dec-a))
                                             (= :dtls-auth-credit-capped (:reason dec-a))
                                             (= strikes-before strikes-after)
                                             (some #(= :dtls-auth-credit-capped (:reason %)) effs-a))
                                   :effs (into effs effs-a)}))
                              {:st (:st after-allowed) :ok? true :effs []}
                              (range extra-calls))
                      ;; After window elapses -> credit resets and succeeds cleanly
                      [st-reset dec-reset effs-reset]
                      (defense/record-dtls-auth-verified-with-effects
                       (:st after-capped) {:source-hash sh :now-ms (+ 2000 win-ms 1000)})
                      serialized (str (pr-str st-reset) " " (pr-str (:effs after-capped)))]
                  (and (:ok? after-allowed)
                       (:ok? after-capped)
                       (= extra-calls (get-in (:st after-capped) [:counters :dtls-auth-credit-capped]))
                       (= extra-calls (get-in (:st after-capped) [:diagnostics :dtls-auth-credit-capped]))
                       (true? (:credited? dec-reset))
                       (empty? effs-reset)
                       (not (str/includes? serialized raw-ip))))))

;; ---------------------------------------------------------------------------
;; 3. Unified Fail-Closed Fresh Source-Table Cap (Protects DTLS + Preserves d61 F2)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 14B: HTTP :unauthenticated-ingress and non-HTTP evaluate-request NEVER evict fresh or live-banned DTLS-tracked entries, failing closed with counted :defense-source-table-full."}
  prop-unified-fail-closed-fresh-source-cap-protects-dtls 60
  (prop/for-all [cap (gen/choose 2 8)
                 http-flood-n (gen/choose 2 10)
                 relay-flood-n (gen/choose 2 8)]
                (let [win-ms 60000
                      st0 (defense/init-defense-state {:max-tracked-sources cap
                                                       :window-ms win-ms
                                                       :ban-threshold 4
                                                       :ban-duration-ms 300000})
                      ;; Fill entire source table with `cap` fresh DTLS-tracked sources (make first one live-banned too)
                      st-dtls (reduce (fn [acc i]
                                        (first (defense/evaluate-dtls-ingress-connect
                                                acc {:transport-ip (str "198.51.100." (+ 10 i))
                                                     :now-ms (+ 1000 i)})))
                                      st0
                                      (range cap))
                      dtls-keys (set (keys (:sources st-dtls)))
                      ;; Flood with HTTP :unauthenticated-ingress while DTLS entries are fresh -> MUST fail closed!
                      after-http
                      (reduce (fn [{:keys [st ok?]} i]
                                (let [[st1 dec1 effs1] (defense/evaluate-request
                                                        st {:source-id (str "192.0.2." (+ 10 i))
                                                            :traffic-class :unauthenticated-ingress
                                                            :authenticated? false
                                                            :route "/relay/v1/gossip"
                                                            :now-ms (+ 5000 i)})]
                                  {:st st1
                                   :ok? (and ok?
                                             (= :drop (:action dec1))
                                             (= :defense-source-table-full (:reason dec1))
                                             (some #(= :defense-source-table-full (:reason %)) effs1)
                                             (= dtls-keys (set (keys (:sources st1)))))}))
                              {:st st-dtls :ok? true}
                              (range http-flood-n))
                      ;; Flood with :zero-burn-relay-unanchored while ALL entries are fresh DTLS -> MUST ALSO fail closed!
                      after-relay
                      (reduce (fn [{:keys [st ok?]} i]
                                (let [[st1 dec1 effs1] (defense/evaluate-request
                                                        st {:source-id (str "203.0.113." (+ 10 i))
                                                            :traffic-class :zero-burn-relay-unanchored
                                                            :authenticated? false
                                                            :route "/p2p-hub-relay"
                                                            :now-ms (+ 6000 i)})]
                                  {:st st1
                                   :ok? (and ok?
                                             (= :drop (:action dec1))
                                             (= :defense-source-table-full (:reason dec1))
                                             (some #(= :defense-source-table-full (:reason %)) effs1)
                                             (= dtls-keys (set (keys (:sources st1)))))}))
                              {:st (:st after-http) :ok? true}
                              (range relay-flood-n))
                      final-st (:st after-relay)]
                  (and (:ok? after-http)
                       (:ok? after-relay)
                       (= cap (count (:sources final-st)))
                       (= (+ http-flood-n relay-flood-n)
                          (long (get-in final-st [:diagnostics :defense-source-table-full] 0)))))))

;; ---------------------------------------------------------------------------
;; 4. Pressure Harmonization & Shadow-Only Pre-Auth Cookie Hold
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 14B: Source-table saturation harmonizes with adaptive pressure (>=80% :elevated, >=95% :shedding) and defense-status-summary while keeping :pre-auth-cookie-enforce? strictly false."}
  prop-source-table-pressure-harmonization-and-shadow-hold 50
  (prop/for-all [cap (gen/choose 20 40)]
                (let [elev-n (int (Math/ceil (* 0.80 cap)))
                      shed-n (int (Math/ceil (* 0.95 cap)))
                      st0 (defense/init-defense-state {:max-tracked-sources cap
                                                       :window-ms 60000
                                                       :pressure-hold-ms 10000})
                      ;; Low utilization (1 source) -> :nominal
                      [st-low _ _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip "198.51.100.1" :now-ms 1000})
                      [st-low-p p-low _] (defense/update-adaptive-pressure
                                          st-low {:relay-legs-active 0 :now-ms 1100})
                      ;; Fill to elevated threshold (>= 80% and < 95%)
                      st-elev (reduce (fn [acc i]
                                        (first (defense/evaluate-dtls-ingress-connect
                                                acc {:transport-ip (str "198.51.100." (+ 2 i))
                                                     :now-ms (+ 2000 i)})))
                                      st-low-p
                                      (range (dec elev-n)))
                      [st-elev-p p-elev e-elev] (defense/update-adaptive-pressure
                                                 st-elev {:relay-legs-active 0 :now-ms 3000})
                      ;; Fill to shedding threshold (>= 95%)
                      st-shed (reduce (fn [acc i]
                                        (first (defense/evaluate-dtls-ingress-connect
                                                acc {:transport-ip (str "198.51.101." (+ 1 i))
                                                     :now-ms (+ 4000 i)})))
                                      st-elev-p
                                      (range (- shed-n elev-n)))
                      [st-shed-p p-shed e-shed] (defense/update-adaptive-pressure
                                                 st-shed {:relay-legs-active 0 :now-ms 5000})
                      summary (defense/defense-status-summary st-shed-p {:relay-legs-active 0 :now-ms 5000})]
                  (and (= :nominal (:pressure-state p-low))
                       (= :elevated (:pressure-state p-elev))
                       (some #(= :defense-pressure-transition (:reason %)) e-elev)
                       (= :shedding (:pressure-state p-shed))
                       (some #(= :defense-pressure-transition (:reason %)) e-shed)
                       (= :shedding (:pressure-state summary))
                       (>= (:source-table-utilization-pct summary) 95)
                       (false? (get-in st-shed-p [:policy :pre-auth-cookie-enforce?]))
                       (false? (get-in summary [:phase2 :enforce]))))))

;; ---------------------------------------------------------------------------
;; 5. Targeted Unit Regressions & Shell/Spec Wiring Checks
;; ---------------------------------------------------------------------------

(deftest http-fresh-cap-and-mixed-table-d61-parity-test
  (testing "HTTP :unauthenticated-ingress fails closed on fresh HTTP entries and admits once stale past :window-ms"
    (let [st0 (defense/init-defense-state {:max-tracked-sources 2 :window-ms 10000})
          [st1 d1 _] (defense/evaluate-request st0 {:source-id "192.0.2.1" :traffic-class :unauthenticated-ingress :now-ms 1000})
          [st2 d2 _] (defense/evaluate-request st1 {:source-id "192.0.2.2" :traffic-class :unauthenticated-ingress :now-ms 1100})
          [st3 d3 effs3] (defense/evaluate-request st2 {:source-id "192.0.2.3" :traffic-class :unauthenticated-ingress :now-ms 5000})
          [st4 d4 _] (defense/evaluate-request st3 {:source-id "192.0.2.3" :traffic-class :unauthenticated-ingress :now-ms 15000})]
      (is (= :allow (:action d1)))
      (is (= :allow (:action d2)))
      (is (= :drop (:action d3)))
      (is (= :defense-source-table-full (:reason d3)))
      (is (some #(= :defense-source-table-full (:reason %)) effs3))
      (is (= :allow (:action d4)))
      (is (= 2 (count (:sources st4))))))

  (testing "Mixed table: non-HTTP relay traffic evicts non-DTLS slots per d61 F2 while NEVER evicting live-banned or fresh DTLS entries"
    (let [st0 (defense/init-defense-state {:max-tracked-sources 2
                                           :window-ms 10000
                                           :ban-threshold 4
                                           :ban-duration-ms 300000})
          ;; Slot 1: live-banned DTLS entry
          [st1 d1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip "198.51.100.5" :now-ms 1000})
          sh-dtls (:source-hash d1)
          [st2 _ _] (defense/record-dtls-unauth-idle-reap st1 {:source-hash sh-dtls :now-ms 1100})
          [st3 d3 _] (defense/record-dtls-unauth-idle-reap st2 {:source-hash sh-dtls :now-ms 1200})
          ;; Slot 2: non-DTLS relay entry
          [st4 _ _] (defense/evaluate-request st3 {:source-id "203.0.113.10"
                                                   :traffic-class :zero-burn-relay-unanchored
                                                   :violation :invalid-sig
                                                   :now-ms 1300})
          ;; New non-DTLS relay entry at t=50000 (past window-ms, but DTLS ban still live until 301200) ->
          ;; MUST evict slot 2 (non-DTLS) and NEVER evict live-banned DTLS slot 1!
          [st5 d5 _] (defense/evaluate-request st4 {:source-id "203.0.113.11"
                                                    :traffic-class :zero-burn-relay-unanchored
                                                    :violation :invalid-sig
                                                    :now-ms 50000})
          dtls-bucket [:zero-burn-relay-unanchored sh-dtls]]
      (is (= :ban (:action d3)))
      (is (= :ban (:action d5)))
      (is (contains? (:sources st5) dtls-bucket))
      (is (= 2 (count (:sources st5))))))

  (testing "Defense status summary exposes Wave 14B counters & cap fields"
    (let [st0 (defense/init-defense-state)
          summary (defense/defense-status-summary st0 {:now-ms 1000})]
      (is (= 4 (:dtls-auth-credit-cap-per-window summary)))
      (is (= 0 (:dtls-auth-credit-capped summary)))
      (is (= 0 (:defense-source-table-full summary)))
      (is (= 0 (:source-table-utilization-pct summary)))
      (is (false? (get-in summary [:phase2 :enforce]))))))

#?(:clj
   (deftest wave14b-shell-wiring-and-spec-test
     (testing "full_node_main.cljs triggers record-dtls-auth-verified ONLY on established sender rebind (never ephemeral RPCs) and logs HTTP defense effects"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             mesh-sh-src (slurp "src/bitecho/shell/server_shared.cljc")
             rebind-in-fn (str/index-of fn-src "(when (and sender (not ephemeral-rpc?) (core-mesh/anon-conn-key? @conn-key) (not= sender @conn-key))")
             rebind-in-sh (and (str/includes? fn-src "server-shared/make-shared-agent-connection-handler")
                               (str/includes? fn-src ":on-auth-rebound!")
                               (str/index-of mesh-sh-src "(when (and sender (not ephemeral-rpc?) (core-mesh/anon-conn-key? @conn-key) (not= sender @conn-key))")
                               (str/index-of mesh-sh-src "(on-auth-rebound!"))
             auth-idx (str/index-of fn-src "defense/record-dtls-auth-verified-with-effects")
             http-def-idx (str/index-of fn-src "(defn- eval-http-defense!")
             next-defn-idx (when http-def-idx (str/index-of fn-src "\n(defn" (+ http-def-idx 10)))
             http-def-slice (when (and http-def-idx next-defn-idx)
                              (subs fn-src http-def-idx next-defn-idx))]
         (is (or (some? rebind-in-fn) (some? rebind-in-sh)) "established sender rebind block must exist")
         (is (some? auth-idx) "full_node_main.cljs must use record-dtls-auth-verified-with-effects")
         (is (if (some? rebind-in-fn)
               (< rebind-in-fn auth-idx)
               (and (str/includes? fn-src ":on-auth-rebound!")
                    (< (str/index-of fn-src ":on-auth-rebound!") auth-idx)
                    (< (str/index-of mesh-sh-src "(when (and sender (not ephemeral-rpc?) (core-mesh/anon-conn-key? @conn-key) (not= sender @conn-key))")
                       (str/index-of mesh-sh-src "(on-auth-rebound!"))))
             "auth credit must run strictly inside established sender rebind, NOT before ephemeral-rpc? check")
         (is (nil? (str/index-of fn-src "defense/record-dtls-auth-verified\n")) "no legacy unconditional record-dtls-auth-verified call")
         (is (some? http-def-slice))
         (is (str/includes? http-def-slice "log-diagnostic!") "eval-http-defense! must log defense effects outside swap!")))

     (testing "docs/SPEC.md documents Wave 14B scoped shared-NAT auth credit and unified fail-closed fresh source-table cap"
       (let [spec (slurp "docs/SPEC.md")]
         (is (str/includes? spec "Wave 14B"))
         (is (str/includes? spec "dtls-auth-credit-cap-per-window"))
         (is (str/includes? spec "defense-source-table-full"))))))
