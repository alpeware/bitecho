(ns bitecho.wave37-e2-micro-cpu-resilience-test
  "Wave 37 Strict TDD (Rule 1) tests for ns1..ns3 e2-micro CPU & resilience hardening:
   - Fix 2.1: peer-heartbeat-probe adaptive backoff & negative clock-delta safety
   - Fix 2.2: peer-artifact-replicate permanent-4xx cooldown & earliest multi-peer drain
   - Fix 2.3: shedding peer-replication pacing & atomic slot acquire/release
   - Fix 2.4: bounded-concurrency async cold-blob write queue with CID dedup
   - Fix 2.5: calibrated snapshot_encode CPU/wall throttle ratio telemetry"
  (:require
   [bitecho.core.infra :as core-infra]
   [bitecho.core.subnet :as subnet]
   [bitecho.shell.server-shared :as server-shared]
   [bitecho.status.core :as status-core]
   [clojure.test :refer [deftest is testing]]
   [clojure.test.check :as tc]
   [clojure.test.check.generators :as gen]
   [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Fix 2.1: Peer Heartbeat Probe Adaptive Backoff
;; =============================================================================

(deftest wave37-peer-heartbeat-backoff-unit-test
  (testing "Nominal + 0 failures probes at exact base-interval-ms"
    (let [r1 (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :nominal :consecutive-failures 0
               :base-interval-ms 5000 :last-probe-ms 10000 :now-ms 14999})
          r2 (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :nominal :consecutive-failures 0
               :base-interval-ms 5000 :last-probe-ms 10000 :now-ms 15000})]
      (is (false? (:probe? r1)))
      (is (= 5000 (:effective-interval-ms r1)))
      (is (= :peer-heartbeat-probe-backed-off (get-in r1 [:effects 0 :reason])))
      (is (true? (:probe? r2)))
      (is (empty? (:effects r2)))))

  (testing "Elevated (>=10s / 2x) and shedding (>=20s / 4x) back off cleanly"
    (let [re (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :elevated :consecutive-failures 0
               :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 19999})
          re-ok (core-infra/plan-peer-heartbeat-probe
                 {:pressure-state :elevated :consecutive-failures 0
                  :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 20000})
          rs (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :shedding :consecutive-failures 0
               :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 29999})
          rs-ok (core-infra/plan-peer-heartbeat-probe
                 {:pressure-state :shedding :consecutive-failures 0
                  :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 30000})]
      (is (= 10000 (:effective-interval-ms re)))
      (is (false? (:probe? re)))
      (is (true? (:probe? re-ok)))
      (is (= 20000 (:effective-interval-ms rs)))
      (is (false? (:probe? rs)))
      (is (true? (:probe? rs-ok)))))

  (testing "Consecutive failures apply exponential backoff capped at 30s and reset on 200 OK"
    (let [s1 (core-infra/record-peer-heartbeat-outcome {} :ns2 false 1000)
          s2 (core-infra/record-peer-heartbeat-outcome s1 :ns2 false 2000)
          s3 (core-infra/record-peer-heartbeat-outcome s2 :ns2 false 3000)
          s4 (core-infra/record-peer-heartbeat-outcome s3 :ns2 false 4000)
          s5 (core-infra/record-peer-heartbeat-outcome s4 :ns2 false 5000)
          r-fail (core-infra/plan-peer-heartbeat-probe
                  {:pressure-state :nominal
                   :consecutive-failures (get-in s5 [:ns2 :consecutive-failures])
                   :base-interval-ms 5000 :last-probe-ms 5000 :now-ms 34999})
          s-ok (core-infra/record-peer-heartbeat-outcome s5 :ns2 true 35000)
          r-reset (core-infra/plan-peer-heartbeat-probe
                   {:pressure-state :nominal
                    :consecutive-failures (get-in s-ok [:ns2 :consecutive-failures])
                    :base-interval-ms 5000 :last-probe-ms 35000 :now-ms 40000})]
      (is (= 5 (get-in s5 [:ns2 :consecutive-failures])))
      (is (= 30000 (:effective-interval-ms r-fail)))
      (is (false? (:probe? r-fail)))
      (is (= 0 (get-in s-ok [:ns2 :consecutive-failures])))
      (is (= 5000 (:effective-interval-ms r-reset)))
      (is (true? (:probe? r-reset)))))

  (testing "Prism L1: negative clock delta (now-ms < last-probe-ms) never stalls probes"
    (let [r (core-infra/plan-peer-heartbeat-probe
             {:pressure-state :shedding :consecutive-failures 3
              :base-interval-ms 5000 :last-probe-ms 50000 :now-ms 40000})]
      (is (true? (:probe? r)))))

  (testing "Prism L1: base-interval-ms > 7500 preserves pressure interval without shrinking"
    (let [r (core-infra/plan-peer-heartbeat-probe
             {:pressure-state :shedding :consecutive-failures 5
              :base-interval-ms 10000 :last-probe-ms 0 :now-ms 1000})]
      (is (= 40000 (:effective-interval-ms r))))))

(deftest wave37-peer-heartbeat-backoff-prop-test
  (let [res (tc/quick-check
             50
             (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                            fails (gen/choose 0 10)
                            base (gen/choose 1000 10000)
                            last-ms (gen/choose 0 100000)
                            delta (gen/choose -5000 60000)]
                           (let [now-ms (+ last-ms delta)
                                 r (core-infra/plan-peer-heartbeat-probe
                                    {:pressure-state tier :consecutive-failures fails
                                     :base-interval-ms base :last-probe-ms last-ms :now-ms now-ms})
                                 eff (:effective-interval-ms r)]
                             (and (>= eff base)
                                  (if (neg? delta)
                                    (true? (:probe? r))
                                    (= (:probe? r) (>= delta eff)))
                                  (if (:probe? r)
                                    (empty? (:effects r))
                                    (= :peer-heartbeat-probe-backed-off (get-in r [:effects 0 :reason])))))))]
    (is (:pass? res) (pr-str res))))

(deftest wave37-heartbeat-pressure-quorum-stability-test
  (testing "Vector 1891 H1: 120s of :elevated and :shedding backoff with healthy peers NEVER drops quorum or bumps :term"
    (doseq [tier [:elevated :shedding]]
      (let [hb-ms 5000
            base-to 6000
            eff-to (core-infra/effective-heartbeat-timeout-ms
                    {:pressure-state tier :base-interval-ms hb-ms :base-timeout-ms base-to})
            le0 (subnet/init-leader-election {:node-id :ns1
                                              :all-nodes #{:ns1 :ns2 :ns3}
                                              :heartbeat-interval-ms hb-ms
                                              :heartbeat-timeout-ms base-to})
            ;; Initial heartbeats at t=0 establish leader :ns1 and initial :term
            le1 (:state (subnet/step-leader-election le0 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1} 0))
            le2 (:state (subnet/step-leader-election le1 {:type :heartbeat :from :ns3 :term 1 :leader-id :ns1} 0))
            init-term (:term le2)
            hb0 {:ns2 {:consecutive-failures 0 :last-probe-ms 0}
                 :ns3 {:consecutive-failures 0 :last-probe-ms 0}}]
        (is (= :ns1 (:leader-id le2)))
        (loop [t 5000
               le le2
               hb hb0]
          (when (<= t 120000)
            (let [le-tick (:state (subnet/step-leader-election
                                   le {:type :tick :effective-timeout-ms eff-to} t))
                  [le' hb']
                  (reduce
                   (fn [[acc-le acc-hb] pid]
                     (let [p-rec (get acc-hb pid)
                           plan (core-infra/plan-peer-heartbeat-probe
                                 {:pressure-state tier
                                  :consecutive-failures (long (or (:consecutive-failures p-rec) 0))
                                  :base-interval-ms hb-ms
                                  :last-probe-ms (:last-probe-ms p-rec)
                                  :now-ms t})]
                       (if (:probe? plan)
                         [(:state (subnet/step-leader-election
                                   acc-le {:type :heartbeat :from pid :term (:term acc-le)
                                           :leader-id (:leader-id acc-le)
                                           :effective-timeout-ms eff-to} t))
                          (core-infra/record-peer-heartbeat-outcome acc-hb pid true t)]
                         [acc-le acc-hb])))
                   [le-tick hb]
                   [:ns2 :ns3])]
              (is (= :ns1 (:leader-id le')) (str "tier=" tier " t=" t))
              (is (= #{:ns1 :ns2 :ns3} (:healthy-nodes le')) (str "tier=" tier " t=" t))
              (is (= init-term (:term le')) (str "tier=" tier " t=" t))
              (recur (+ t hb-ms) le' hb')))))))

  (testing "Vector 1892 H1-recovery: :shedding -> :nominal recovery tick before async /healthz completion preserves quorum and :term"
    (let [hb-ms 5000
          base-to 15000
          le0 (subnet/init-leader-election {:node-id :ns1 :all-nodes #{:ns1 :ns2 :ns3}
                                            :heartbeat-interval-ms hb-ms :heartbeat-timeout-ms base-to})
          le1 (:state (subnet/step-leader-election le0 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1} 0))
          le2 (:state (subnet/step-leader-election le1 {:type :heartbeat :from :ns3 :term 1 :leader-id :ns1} 0))
          init-term (:term le2)
          ;; t=5000, 10000, 15000 under :shedding -> probes skipped, :backed-off-interval-ms recorded as 20000
          hb-shed (-> {:ns2 {:consecutive-failures 0 :last-probe-ms 0}
                       :ns3 {:consecutive-failures 0 :last-probe-ms 0}}
                      (core-infra/record-peer-heartbeat-backoff :ns2 20000)
                      (core-infra/record-peer-heartbeat-backoff :ns3 20000))
          ;; t=20000: recovered to :nominal, synchronous :tick fires BEFORE async /healthz returns
          max-bo (reduce (fn [acc [_ v]] (max acc (long (or (:backed-off-interval-ms v) 0)))) 0 hb-shed)
          eff-to-rec (core-infra/effective-heartbeat-timeout-ms
                      {:pressure-state :nominal :base-interval-ms hb-ms :base-timeout-ms base-to
                       :max-backed-off-interval-ms max-bo})
          le-rec-tick (:state (subnet/step-leader-election le2 {:type :tick :effective-timeout-ms eff-to-rec} 20000))
          ;; Async /healthz returns 200 OK at t=20010 for ns2, fails for ns3
          hb-after (-> hb-shed
                       (core-infra/record-peer-heartbeat-outcome :ns2 true 20010)
                       (core-infra/record-peer-heartbeat-outcome :ns3 false 20010))
          le-after-hb (:state (subnet/step-leader-election le-rec-tick {:type :heartbeat :from :ns2 :term init-term
                                                                        :leader-id :ns1 :effective-timeout-ms eff-to-rec} 20010))
          ;; Next :nominal tick at t=25000: :backed-off-interval-ms is now 0 -> base-to (15000) applies, dead ns3 expires cleanly!
          max-bo2 (reduce (fn [acc [_ v]] (max acc (long (or (:backed-off-interval-ms v) 0)))) 0 hb-after)
          eff-to-norm (core-infra/effective-heartbeat-timeout-ms
                       {:pressure-state :nominal :base-interval-ms hb-ms :base-timeout-ms base-to
                        :max-backed-off-interval-ms max-bo2})
          le-next-tick (:state (subnet/step-leader-election le-after-hb {:type :tick :effective-timeout-ms eff-to-norm} 25000))]
      (is (= 45000 eff-to-rec))
      (is (= :ns1 (:leader-id le-rec-tick)))
      (is (= #{:ns1 :ns2 :ns3} (:healthy-nodes le-rec-tick)))
      (is (= init-term (:term le-rec-tick)))
      (is (= init-term (:term le-after-hb)))
      (is (= 0 max-bo2))
      (is (= 15000 eff-to-norm))
      (is (= #{:ns1 :ns2} (:healthy-nodes le-next-tick)))
      (is (= :ns1 (:leader-id le-next-tick)))))

  (testing "Genuinely dead peer STILL expires cleanly under :shedding after effective-timeout-ms"
    (let [eff-to (core-infra/effective-heartbeat-timeout-ms
                  {:pressure-state :shedding :base-interval-ms 5000 :base-timeout-ms 6000})
          le0 (subnet/init-leader-election {:node-id :ns1 :all-nodes #{:ns1 :ns2 :ns3}
                                            :heartbeat-interval-ms 5000 :heartbeat-timeout-ms 6000})
          le1 (:state (subnet/step-leader-election le0 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1} 0))
          le2 (:state (subnet/step-leader-election le1 {:type :heartbeat :from :ns3 :term 1 :leader-id :ns1} 0))
          ;; ns2 keeps refreshing at 20s and 40s, ns3 stops responding after t=0
          le3 (:state (subnet/step-leader-election le2 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1 :effective-timeout-ms eff-to} 40000))
          le4 (:state (subnet/step-leader-election le3 {:type :tick :effective-timeout-ms eff-to} (+ eff-to 1000)))]
      (is (= #{:ns1 :ns2} (:healthy-nodes le4)))
      (is (= :ns1 (:leader-id le4))))))

;; =============================================================================
;; Fix 2.2: Peer Artifact Replication Perm-4xx Cooldown & Multi-Peer Drain Delay
;; =============================================================================

(deftest wave37-peer-replication-perm-4xx-and-backoff-test
  (testing "Permanent 403 applies 30s cooldown, emits Rule 5 diagnose, and does not starve healthy peers"
    (let [q0 (core-infra/init-peer-replication-queue {:default-backoff-ms 2000
                                                      :perm-4xx-backoff-ms 30000
                                                      :max-backoff-ms 60000})
          e1 (core-infra/enqueue-peer-replication q0 :ns2 {:id :a} 1000)
          e2 (core-infra/enqueue-peer-replication (:queue e1) :ns2 {:id :b} 1000)
          e3 (core-infra/enqueue-peer-replication (:queue e2) :ns3 {:id :c} 1000)
          e4 (core-infra/enqueue-peer-replication (:queue e3) :ns3 {:id :d} 1000)
          req-ns2 (get-in e1 [:effects 0 :req-id])
          req-ns3 (get-in e3 [:effects 0 :req-id])
          c-403 (core-infra/complete-peer-replication
                 (:queue e4) :ns2 req-ns2 {:ok? false :status 403 :error "http-403"} 2000)
          c-503 (core-infra/complete-peer-replication
                 (:queue c-403) :ns3 req-ns3 {:ok? false :status 503 :error "http-503"} 2000)
          q-after (:queue c-503)]
      (is (some #(= :peer-artifact-replicate-perm-rejected (:reason %)) (:effects c-403)))
      (is (= 32000 (get-in q-after [:peers :ns2 :backoff-until-ms])))
      (is (= 4000 (get-in q-after [:peers :ns3 :backoff-until-ms])))
      ;; Lumen #1 / Prism L2: earliest runnable delay across peers must pick ns3 (2000ms), NOT ns2 (30000ms)!
      (is (= 2000 (core-infra/next-peer-replication-drain-delay-ms q-after 2000)))))

  (testing "Transient failures back off exponentially up to max-backoff-ms and reset on ok?"
    (let [q0 (core-infra/init-peer-replication-queue {:default-backoff-ms 2000 :max-backoff-ms 60000})
          [q-end backoffs]
          (loop [i 0 q q0 now 1000 acc []]
            (if (= i 6)
              [q acc]
              (let [enq (core-infra/enqueue-peer-replication q :ns2 {:id i} now)
                    rid (get-in enq [:effects 0 :req-id])
                    comp (core-infra/complete-peer-replication
                          (:queue enq) :ns2 rid {:ok? false :status 503 :error "timeout"} now)
                    until-ms (get-in comp [:queue :peers :ns2 :backoff-until-ms])
                    delay (- until-ms now)]
                (recur (inc i) (:queue comp) until-ms (conj acc delay)))))]
      (is (= [2000 4000 8000 16000 32000 60000] backoffs))
      (let [enq-ok (core-infra/enqueue-peer-replication q-end :ns2 {:id :ok} 100000)
            rid-ok (get-in enq-ok [:effects 0 :req-id])
            comp-ok (core-infra/complete-peer-replication
                     (:queue enq-ok) :ns2 rid-ok {:ok? true :status 200} 100000)]
        (is (= 0 (get-in comp-ok [:queue :peers :ns2 :consecutive-errors])))
        (is (= 0 (get-in comp-ok [:queue :peers :ns2 :backoff-until-ms])))))))

;; =============================================================================
;; Fix 2.3: Shedding Peer-Replication Pacing & Atomic Slot Acquire/Release
;; =============================================================================

(deftest wave37-shedding-peer-repl-pacing-test
  (testing "Under shedding, verified peer POST is paced by max-in-flight and min-interval-ms"
    (let [admitted (core-infra/evaluate-artifact-http-pressure
                    {:pressure-state :shedding :backoff-ms 2000 :method :POST
                     :replicated? true :peer-auth-verified? true
                     :peer-repl-in-flight 0 :peer-repl-shed-max-in-flight 1
                     :peer-repl-last-admitted-ms 1000 :now-ms 1500
                     :peer-repl-shed-min-interval-ms 500})
          paced-inf (core-infra/evaluate-artifact-http-pressure
                     {:pressure-state :shedding :backoff-ms 2000 :method :POST
                      :replicated? true :peer-auth-verified? true
                      :peer-repl-in-flight 1 :peer-repl-shed-max-in-flight 1
                      :peer-repl-last-admitted-ms 1000 :now-ms 5000
                      :peer-repl-shed-min-interval-ms 500})
          paced-int (core-infra/evaluate-artifact-http-pressure
                     {:pressure-state :shedding :backoff-ms 2000 :method :POST
                      :replicated? true :peer-auth-verified? true
                      :peer-repl-in-flight 0 :peer-repl-shed-max-in-flight 1
                      :peer-repl-last-admitted-ms 1000 :now-ms 1250
                      :peer-repl-shed-min-interval-ms 500})
          spoofed (core-infra/evaluate-artifact-http-pressure
                   {:pressure-state :shedding :backoff-ms 2000 :method :POST
                    :replicated? true :peer-auth-verified? false
                    :peer-repl-in-flight 0 :peer-repl-shed-max-in-flight 1
                    :peer-repl-last-admitted-ms 0 :now-ms 5000})]
      (is (true? (:admitted? admitted)))
      (is (= :artifact-http-shed-peer-replication-admitted (get-in admitted [:diagnose :reason])))
      (is (false? (:admitted? paced-inf)))
      (is (= 503 (:status paced-inf)))
      (is (= :artifact-http-shed-peer-replication-paced (get-in paced-inf [:diagnose :reason])))
      (is (false? (:admitted? paced-int)))
      (is (= 503 (:status paced-int)))
      (is (= :artifact-http-shed-peer-replication-paced (get-in paced-int [:diagnose :reason])))
      ;; Fail closed on unverified spoofed replicated? header
      (is (false? (:admitted? spoofed)))
      (is (= 503 (:status spoofed)))
      (is (= :artifact-http-shed-pressure (get-in spoofed [:diagnose :reason])))))

  (testing "Prism M1 / Vector L2: atomic slot acquire/release never wedges or goes negative"
    (let [m0 {:peer-repl-in-flight 0 :peer-repl-last-admitted-ms 0}
          [m1 g1] (core-infra/evaluate-and-acquire-peer-repl-pressure
                   m0 {:pressure-state :shedding :backoff-ms 2000 :method :POST
                       :replicated? true :peer-auth-verified? true :now-ms 10000})
          [m2 g2] (core-infra/evaluate-and-acquire-peer-repl-pressure
                   m1 {:pressure-state :shedding :backoff-ms 2000 :method :POST
                       :replicated? true :peer-auth-verified? true :now-ms 20000})
          m3 (core-infra/release-peer-repl-slot m2)
          m4 (core-infra/release-peer-repl-slot m3)]
      (is (true? (:admitted? g1)))
      (is (true? (:slot-acquired? g1)))
      (is (= 1 (:peer-repl-in-flight m1)))
      (is (= 10000 (:peer-repl-last-admitted-ms m1)))
      (is (false? (:admitted? g2)))
      (is (false? (:slot-acquired? g2)))
      (is (= 1 (:peer-repl-in-flight m2)))
      (is (= 0 (:peer-repl-in-flight m3)))
      (is (= 0 (:peer-repl-in-flight m4))))))

;; =============================================================================
;; Fix 2.4: Bounded-Concurrency Async Cold-Blob Write Queue
;; =============================================================================

(deftest wave37-cold-blob-write-queue-prop-test
  (testing "Command-sequence invariants: in-flight <= 2, pending <= 64, CID dedup, counted overflow"
    (let [res (tc/quick-check
               50
               (prop/for-all [ops (gen/vector
                                   (gen/one-of
                                    [(gen/tuple (gen/return :enqueue) (gen/choose 1 90))
                                     (gen/tuple (gen/return :complete) (gen/choose 1 90))])
                                   1 150)]
                             (loop [q (core-infra/init-cold-blob-write-queue {:max-in-flight 2 :max-pending 64})
                                    rem-ops ops]
                               (if (empty? rem-ops)
                                 (and (<= (count (:in-flight q)) 2)
                                      (<= (count (:pending q)) 64)
                                      (= (count (:pending q)) (count (:pending-cids q))))
                                 (let [[op n] (first rem-ops)
                                       cid (str "cid-" n)]
                                   (case op
                                     :enqueue
                                     (let [r (core-infra/enqueue-cold-blob-write q cid {:cid cid})
                                           q' (:queue r)
                                           ok-inv? (and (<= (count (:in-flight q')) 2)
                                                        (<= (count (:pending q')) 64)
                                                        (= (count (:pending q')) (count (:pending-cids q')))
                                                        (if (:accepted? r)
                                                          true
                                                          (= :cold-blob-write-queue-full (get-in r [:effects 0 :reason]))))]
                                       (if ok-inv? (recur q' (rest rem-ops)) false))

                                     :complete
                                     (let [r (core-infra/complete-cold-blob-write q cid)
                                           q' (:queue r)
                                           ok-inv? (and (<= (count (:in-flight q')) 2)
                                                        (<= (count (:pending q')) 64)
                                                        (not (contains? (:in-flight q') cid)))]
                                       (if ok-inv? (recur q' (rest rem-ops)) false))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "CID deduplication coalesces waiters and resolves all waiters only on actual completion (Lumen/Vector M1)"
    (let [q0 (core-infra/init-cold-blob-write-queue {:max-in-flight 2 :max-pending 2})
          r1 (core-infra/enqueue-cold-blob-write q0 "aaa" {:id 1 :waiter :w1})
          r1-dup (core-infra/enqueue-cold-blob-write (:queue r1) "aaa" {:id 1 :waiter :w2})
          r2 (core-infra/enqueue-cold-blob-write (:queue r1-dup) "bbb" {:id 2 :waiter :w-b})
          r3 (core-infra/enqueue-cold-blob-write (:queue r2) "ccc" {:id 3 :waiter :w3})
          r3-dup (core-infra/enqueue-cold-blob-write (:queue r3) "ccc" {:id 3 :waiter :w4})
          r4 (core-infra/enqueue-cold-blob-write (:queue r3-dup) "ddd" {:id 4 :waiter :w-d})
          r5 (core-infra/enqueue-cold-blob-write (:queue r4) "eee" {:id 5 :waiter :w-e})
          done1 (core-infra/complete-cold-blob-write (:queue r5) "aaa")
          done-c (core-infra/complete-cold-blob-write (:queue done1) "ccc")]
      (is (true? (:accepted? r1)))
      (is (= 1 (count (:effects r1))))
      (is (true? (:deduped? r1-dup)))
      (is (true? (:coalesced? r1-dup)))
      (is (empty? (:effects r1-dup)))
      (is (true? (:queued? r3)))
      (is (true? (:deduped? r3-dup)))
      (is (true? (:coalesced? r3-dup)))
      (is (false? (:accepted? r5)))
      (is (= :cold-blob-write-queue-full (get-in r5 [:effects 0 :reason])))
      (is (= [:w1 :w2] (:completed-waiters done1)))
      (is (nil? (get-in (:queue done1) [:waiters "aaa"])))
      (is (= "ccc" (get-in done1 [:effects 0 :cid])))
      (is (= [:w3 :w4] (:completed-waiters done-c)))
      (is (nil? (get-in (:queue done-c) [:waiters "ccc"]))))))

;; =============================================================================
;; Fix 2.5: Calibrated CPU/Wall Ratio Telemetry
;; =============================================================================

(deftest wave37-cpu-wall-ratio-telemetry-test
  (testing "Calibrated to observed e2-micro healthy (~0.21-0.24) vs throttled (0.050-0.072)"
    (let [healthy (status-core/evaluate-cpu-wall-ratio 49 207)
          throttled-ns2 (status-core/evaluate-cpu-wall-ratio 266 3687)
          throttled-ns3 (status-core/evaluate-cpu-wall-ratio 250 4734)
          short-wall (status-core/evaluate-cpu-wall-ratio 10 150)
          zero-wall (status-core/evaluate-cpu-wall-ratio 0 0)
          neg-inputs (status-core/evaluate-cpu-wall-ratio -5 500)
          neg-wall (status-core/evaluate-cpu-wall-ratio 10 -100)]
      (is (= 0.237 (:ratio healthy)))
      (is (false? (:cpu-throttle-suspected? healthy)))
      (is (empty? (:effects healthy)))
      (is (= 0.072 (:ratio throttled-ns2)))
      (is (true? (:cpu-throttle-suspected? throttled-ns2)))
      (is (= :host-cpu-throttle-detected (get-in throttled-ns2 [:effects 0 :reason])))
      (is (= 0.053 (:ratio throttled-ns3)))
      (is (true? (:cpu-throttle-suspected? throttled-ns3)))
      ;; Below min-throttle-wall-ms (200ms) never false-alarms
      (is (= 0.067 (:ratio short-wall)))
      (is (false? (:cpu-throttle-suspected? short-wall)))
      ;; Prism L4: zero/negative/nil inputs safely yield nil ratio, false, zero throw
      (is (nil? (:ratio zero-wall)))
      (is (false? (:cpu-throttle-suspected? zero-wall)))
      (is (nil? (:ratio neg-inputs)))
      (is (nil? (:ratio neg-wall)))))

  (testing "server-shared runtime summary propagates snapshot_encode_cpu_wall_ratio & cpu_throttle_suspected"
    (let [sum (server-shared/build-node-telemetry-runtime-summary
               {:rss-bytes 100 :heap-used-bytes 50 :heap-total-bytes 80
                :heap-slope-bytes-per-min 0 :v8-heap-headroom-pct 50.0
                :lag-samples [1 2 3]
                :rtm {:last-snapshot-encode-ms 3687
                      :snapshot-encode-cpu-ms 266
                      :snapshot-encode-wall-ms 3687}})]
      (is (= 0.072 (:snapshot-encode-cpu-wall-ratio sum)))
      (is (true? (:cpu-throttle-suspected? sum))))))
