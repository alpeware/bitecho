(ns bitecho.wave13a-browser-disconnect-and-backoff-test
  "Wave 13A (BUG-BROWSER-DISCONNECT-WEBRTC-LEAK-AND-BACKOFF + Live P2P Browser Fixes):
   Strict TDD generative + unit tests proving:
   1. Zero leaked mesh RTCPeerConnections / RTCDataChannels under connect/disconnect/re-dial
      storms and stale-gen callbacks (Rules 4 & 5).
   2. Single-in-flight dial cap per peer, bounded deterministic exponential backoff with jitter
      (2s -> 60s), and clean :disconnect-all timer/redial cancellation.
   3. :session-ack and non-reply frames NEVER arm :unacked-since-ms or trigger false-positive
      asymmetric-stall failover on healthy P2P channels, while unacked :session-message still does.
   4. Pure wire :stdout-events -> emit-browser-event! bridge for p2p-offer-received, p2p-connected,
      p2p-disconnected, and rendezvous-offer-header (fixing chat.js Accept P2P / status updates)."
  (:require [bitecho.browser-cli :as browser-cli]
            [bitecho.shell.browser :as browser]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Model Test: Zero Leaked Mesh Transports/Channels (Rules 4 & 5)
;; =============================================================================

(def ^:private gen-mesh-conn-cmd
  "Generator for mesh connection lifecycle commands including stale-gen and terminal ICE events."
  (gen/elements [:dial
                 :attach-transport
                 :open
                 :ice-failed
                 :ice-closed
                 :conn-failed
                 :dial-failed
                 :close
                 :stale-attach
                 :stale-open
                 :stale-close]))

(defspec ^{:doc "Model-based property proving zero leaked mesh transports/channels under connect/disconnect/re-dial storms."}
  prop-mesh-conn-zero-leaked-transports-under-storms 80
  (prop/for-all [cmds (gen/vector gen-mesh-conn-cmd 1 35)]
                (let [init-conn (browser/initial-conn-state {:peer-id "ns1" :subnet-id "devnet.bitecho.org"})
                      result
                      (reduce
                       (fn [{:keys [conn live-handles handle-seq ok?]} cmd]
                         (if-not ok?
                           {:conn conn :live-handles live-handles :handle-seq handle-seq :ok? false}
                           (let [cur-gen (long (or (:generation conn) 0))
                                 [ev created-handles next-hseq]
                                 (case cmd
                                   :dial
                                   [{:type :dial :peer-id "ns1" :target-url "rtc://ns1:5010" :timestamp-ms 1000}
                                    [] handle-seq]

                                   :attach-transport
                                   (let [pc-id [:pc handle-seq]
                                         dc-id [:dc handle-seq]]
                                     [{:type :attach-transport
                                       :generation cur-gen
                                       :peer-id "ns1"
                                       :transport pc-id
                                       :channel dc-id
                                       :timestamp-ms 1001}
                                      [pc-id dc-id]
                                      (inc handle-seq)])

                                   :open
                                   (let [pc-id (or (:transport conn) [:pc handle-seq])
                                         dc-id (or (:channel conn) [:dc handle-seq])
                                         new-hs (if (and (:transport conn) (:channel conn)) [] [pc-id dc-id])
                                         next-s (if (seq new-hs) (inc handle-seq) handle-seq)]
                                     [{:type :open
                                       :generation cur-gen
                                       :peer-id "ns1"
                                       :transport pc-id
                                       :channel dc-id
                                       :timestamp-ms 1002}
                                      new-hs
                                      next-s])

                                   :ice-failed
                                   [{:type :ice-state-change :generation cur-gen :ice-state "failed" :timestamp-ms 1003}
                                    [] handle-seq]

                                   :ice-closed
                                   [{:type :ice-state-change :generation cur-gen :ice-state "closed" :timestamp-ms 1004}
                                    [] handle-seq]

                                   :conn-failed
                                   [{:type :connection-state-change :generation cur-gen :connection-state "failed" :timestamp-ms 1005}
                                    [] handle-seq]

                                   :dial-failed
                                   [{:type :dial-failed :generation cur-gen :error "dtls-timeout" :timestamp-ms 1006}
                                    [] handle-seq]

                                   :close
                                   [{:type :close :generation (inc cur-gen) :cause "user-disconnect" :timestamp-ms 1007}
                                    [] handle-seq]

                                   :stale-attach
                                   (let [stale-gen (dec cur-gen)
                                         pc-id [:pc handle-seq]
                                         dc-id [:dc handle-seq]]
                                     [{:type :attach-transport
                                       :generation stale-gen
                                       :peer-id "ns1"
                                       :transport pc-id
                                       :channel dc-id
                                       :timestamp-ms 1008}
                                      [pc-id dc-id]
                                      (inc handle-seq)])

                                   :stale-open
                                   [{:type :open
                                     :generation (dec cur-gen)
                                     :peer-id "ns1"
                                     :transport [:stale-pc handle-seq]
                                     :channel [:stale-dc handle-seq]
                                     :timestamp-ms 1009}
                                    [] handle-seq]

                                   :stale-close
                                   [{:type :close
                                     :generation (dec cur-gen)
                                     :cause "stale-close"
                                     :timestamp-ms 1010}
                                    [] handle-seq])
                     ;; Only attach-transport on non-idle/non-closed gen when we actually dial/attach;
                     ;; even if phase is :idle/:closed, stale/rejected attach must close created handles!
                                 live1 (into live-handles created-handles)
                                 [conn1 effs] (browser/transition-conn conn ev)
                                 closed-set (reduce (fn [s eff]
                                                      (if (= :close-transport (:type eff))
                                                        (cond-> s
                                                          (:transport eff) (conj (:transport eff))
                                                          (:channel eff) (conj (:channel eff)))
                                                        s))
                                                    #{}
                                                    effs)
                                 live2 (reduce disj live1 closed-set)
                     ;; Invariants:
                     ;; 1. If phase is :closed or :idle, ZERO live handles may remain!
                                 zero-when-closed? (if (contains? #{:closed :idle} (:phase conn1))
                                                     (empty? live2)
                                                     true)
                     ;; 2. At most ONE [pc dc] pair (<= 2 handles) may ever be live for a peer!
                                 bounded-live? (<= (count live2) 2)
                     ;; 3. If conn1 holds a transport/channel, they must be in live2 (not closed)
                                 attached-live? (and (or (nil? (:transport conn1))
                                                         (contains? live2 (:transport conn1)))
                                                     (or (nil? (:channel conn1))
                                                         (contains? live2 (:channel conn1))))
                     ;; 4. Stale events must emit counted :ignored-stale
                                 stale-ok? (if (and (contains? #{:stale-attach :stale-open :stale-close} cmd)
                                                    (pos? cur-gen))
                                             (and (some #(= :ignored-stale (:kind %)) effs)
                                                  (> (long (get-in conn1 [:diagnostics :ignored-stale] 0))
                                                     (long (get-in conn [:diagnostics :ignored-stale] 0))))
                                             true)]
                             {:conn conn1
                              :live-handles live2
                              :handle-seq next-hseq
                              :ok? (and zero-when-closed? bounded-live? attached-live? stale-ok?)})))
                       {:conn init-conn :live-handles #{} :handle-seq 1 :ok? true}
                       cmds)
          ;; Final user disconnect MUST release every single handle to 0!
                      final-conn (:conn result)
                      final-gen (inc (long (or (:generation final-conn) 0)))
                      [closed-conn final-effs] (browser/transition-conn final-conn
                                                                        {:type :close
                                                                         :generation final-gen
                                                                         :cause "final-disconnect"
                                                                         :timestamp-ms 9999})
                      final-closed (reduce (fn [s eff]
                                             (if (= :close-transport (:type eff))
                                               (cond-> s
                                                 (:transport eff) (conj (:transport eff))
                                                 (:channel eff) (conj (:channel eff)))
                                               s))
                                           #{}
                                           final-effs)
                      remaining (reduce disj (:live-handles result) final-closed)]
                  (and (:ok? result)
                       (= :closed (:phase closed-conn))
                       (empty? remaining)))))

;; =============================================================================
;; 2. Generative Model Test: Single-In-Flight Dial Cap, 2s->60s Backoff & Cancel
;; =============================================================================

(def ^:private gen-redial-cmd
  "Generator for redial state-machine commands covering single-in-flight cap, backoff, and disconnect."
  (gen/let [op (gen/elements [:dial-started :peer-down :dial-failed :peer-open :tick :disconnect-all :stale-failed])
            pid (gen/elements ["node1" "node2" "ns1" "ns2"])
            dt (gen/elements [1000 2000 5000 15000 60000])]
    {:op op :pid pid :dt dt}))

(defspec ^{:doc "Model-based property proving single-in-flight dial cap, 2s->60s bounded backoff, and disconnect cancellation."}
  prop-redial-single-in-flight-backoff-and-disconnect-cancel 80
  (prop/for-all [cmds (gen/vector gen-redial-cmd 1 35)]
                (let [init-st (browser/initial-redial-state
                               {:peers ["node1" "node2" "ns1" "ns2"]
                                :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                :max-concurrent 2
                                :max-attempts 6})
                      res
                      (reduce
                       (fn [{:keys [st now ok?]} {:keys [op pid dt]}]
                         (if-not ok?
                           {:st st :now now :ok? false}
                           (let [now1 (+ now dt)
                                 cur-gen (long (or (get-in st [:peers pid :generation]) 0))
                                 was-in-flight? (contains? (:in-flight st) pid)
                                 ev (case op
                                      :dial-started {:type :dial-started :peer-id pid :now-ms now1}
                                      :peer-down {:type :peer-down :peer-id pid :now-ms now1}
                                      :dial-failed {:type :dial-failed :peer-id pid :generation cur-gen :now-ms now1}
                                      :peer-open {:type :peer-open :peer-id pid :generation cur-gen :now-ms now1}
                                      :tick {:type :tick :now-ms now1}
                                      :disconnect-all {:type :disconnect-all :now-ms now1}
                                      :stale-failed {:type :dial-failed :peer-id pid :generation (dec cur-gen) :now-ms now1})
                                 [st1 effs] (browser/transition-redial st ev)
                     ;; Invariant A: duplicate :dial-started while already in-flight must be suppressed & counted!
                                 dup-ok? (if (and (= op :dial-started) was-in-flight?)
                                           (and (some #(= :redial-duplicate-suppressed (:kind %)) effs)
                                                (not (some #(= :start-dial (:type %)) effs)))
                                           true)
                     ;; Invariant B: :tick never starts a dial when already at/over :max-concurrent,
                     ;; and never increases :in-flight past :max-concurrent
                                 conc-ok? (if (= op :tick)
                                            (let [prev-if (count (:in-flight st))
                                                  new-if (count (:in-flight st1))
                                                  started (count (filter #(= :start-dial (:type %)) effs))]
                                              (if (>= prev-if (:max-concurrent st1))
                                                (and (zero? started) (= new-if prev-if))
                                                (<= new-if (:max-concurrent st1))))
                                            true)
                     ;; Invariant C: every peer backoff strictly within [base, 60000]
                                 bo-ok? (every? (fn [[_ p]]
                                                  (let [bo (long (or (:backoff-ms p) 0))]
                                                    (and (>= bo (:base-backoff-ms st1))
                                                         (<= bo 60000))))
                                                (:peers st1))
                     ;; Invariant D: after :disconnect-all, 0 in-flight and immediate :tick emits 0 dials
                                 disc-ok? (if (= op :disconnect-all)
                                            (let [[_ tick-effs] (browser/transition-redial st1 {:type :tick :now-ms (+ now1 120000)})]
                                              (and (empty? (:in-flight st1))
                                                   (empty? (filter #(= :start-dial (:type %)) tick-effs))))
                                            true)
                     ;; Invariant E: stale :dial-failed is ignored and counted
                                 stale-ok? (if (and (= op :stale-failed) (pos? cur-gen))
                                             (some #(= :ignored-stale (:kind %)) effs)
                                             true)]
                             {:st st1 :now now1 :ok? (and dup-ok? conc-ok? bo-ok? disc-ok? stale-ok?)})))
                       {:st init-st :now 1000 :ok? true}
                       cmds)]
                  (:ok? res))))

;; =============================================================================
;; 3. Generative Property: :session-ack Never Arms Asymmetric Stall Failover
;; =============================================================================

(def ^:private gen-non-ack-expecting-env
  "Generator for outbound direct P2P frames that do not expect a peer reply."
  (gen/elements [{:type :session-ack :session-id "sid-1" :seq 2}
                 {:bitecho/type :session-ack :session-id "sid-1" :seq 3}
                 {"type" "session-ack" "session_id" "sid-1" "seq" 4}
                 {:type :ack :session-id "sid-1" :seq 5}
                 {:type :p2p-link-bind :session-id "sid-1"}
                 {:type :p2p-offer :session-id "sid-1"}
                 {:type :p2p-answer :session-id "sid-1"}
                 {:type :broadcast :subnet-id "chat/simon-nexus-axiom"}
                 {:type :subnet-broadcast :subnet-id "chat/simon-nexus-axiom"}
                 {:type :rpc-res :req-id "r-1" :ok? true}]))

(def ^:private gen-ack-expecting-env
  "Generator for outbound direct P2P frames that expect a peer ACK/reply."
  (gen/elements [{:type :sealed-message :session-id "sid-1" :seq 1}
                 {:bitecho/type :sealed-message :session-id "sid-1" :seq 2}
                 {:type :session-message :session-id "sid-1" :seq 3}
                 {:type :channel-message :session-id "sid-1" :seq 4}
                 {:type :direct-message :session-id "sid-1" :seq 5}
                 {:bitecho/type :session-message :session-id "sid-1" :seq 6}
                 {:type :rpc-req :req-id "r-2"}]))

(defspec ^{:doc "Generative property proving :session-ack and non-reply frames never trigger false asymmetric-stall failovers."}
  prop-p2p-session-ack-never-triggers-false-asymmetric-stall 80
  (prop/for-all [ack-envs (gen/vector gen-non-ack-expecting-env 1 15)
                 wait-ms (gen/choose 15000 180000)]
                (let [[st0 _] (browser/transition-p2p-liveness
                               (browser/initial-p2p-liveness-state)
                               {:type :p2p-open :peer-pk "peer-a" :session-id "sid-1" :generation 1 :now-ms 1000})
                      [st1 _] (reduce
                               (fn [[s idx] env]
                                 (let [expects? (browser/p2p-tx-expects-ack? env)
                                       [s' _] (browser/transition-p2p-liveness
                                               s
                                               {:type :p2p-tx
                                                :peer-pk "peer-a"
                                                :session-id "sid-1"
                                                :generation 1
                                                :expects-ack? expects?
                                                :now-ms (+ 2000 (* idx 1000))})]
                                   [s' (inc idx)]))
                               [st0 0]
                               ack-envs)
                      [st2 effs2] (browser/transition-p2p-liveness
                                   st1
                                   {:type :tick :now-ms (+ 20000 wait-ms)})]
                  (and (every? #(false? (browser/p2p-tx-expects-ack? %)) ack-envs)
                       (= :open (get-in st2 [:peers "peer-a" :phase]))
                       (zero? (long (get-in st2 [:peers "peer-a" :unacked-count] 0)))
                       (nil? (get-in st2 [:peers "peer-a" :unacked-since-ms]))
                       (zero? (long (get-in st2 [:diagnostics :asymmetric-stall-failovers] 0)))
                       (empty? effs2)))))

(defspec ^{:doc "Generative property proving unacked reply-expecting P2P frames still trigger asymmetric-stall failover."}
  prop-p2p-reply-expecting-tx-still-triggers-asymmetric-stall 40
  (prop/for-all [msg-env gen-ack-expecting-env
                 wait-ms (gen/choose 15000 60000)]
                (let [[st0 _] (browser/transition-p2p-liveness
                               (browser/initial-p2p-liveness-state)
                               {:type :p2p-open :peer-pk "peer-a" :session-id "sid-1" :generation 1 :now-ms 1000})
                      expects? (browser/p2p-tx-expects-ack? msg-env)
                      [st1 _] (browser/transition-p2p-liveness
                               st0
                               {:type :p2p-tx
                                :peer-pk "peer-a"
                                :session-id "sid-1"
                                :generation 1
                                :expects-ack? expects?
                                :now-ms 2000})
                      [st2 effs2] (browser/transition-p2p-liveness
                                   st1
                                   {:type :tick :now-ms (+ 2000 wait-ms)})]
                  (and (true? expects?)
                       (= :closed (get-in st2 [:peers "peer-a" :phase]))
                       (= 1 (long (get-in st2 [:diagnostics :asymmetric-stall-failovers] 0)))
                       (some #(= :close-p2p-peer (:effect %)) effs2)
                       (some #(= :downgrade-to-mesh (:effect %)) effs2)
                       (some #(= :p2p-asymmetric-stall-failover (:reason %)) effs2)))))

;; =============================================================================
;; 4. Unit Tests: Deterministic Backoff/Jitter, Event Bridge, Teardown Plan
;; =============================================================================

(deftest test-deterministic-redial-jitter-and-60s-ceiling
  (testing "Browser mesh redial ceiling is 60s and deterministic jitter is pure & bounded"
    (is (= 60000 browser/browser-mesh-redial-max-backoff-ms))
    (let [j1 (browser/deterministic-redial-jitter-ms "ns1" 1 2000)
          j2 (browser/deterministic-redial-jitter-ms "ns1" 1 2000)
          j3 (browser/deterministic-redial-jitter-ms "ns2" 3 2000)]
      (is (= j1 j2))
      (is (<= 0 j1 1000))
      (is (<= 0 j3 1000)))
    (let [st0 (browser/initial-redial-state {:peers ["ns1"]
                                             :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                             :max-attempts 10})
          [st1 _] (browser/transition-redial st0 {:type :dial-started :peer-id "ns1" :now-ms 1000})
          ;; 6 consecutive failures should climb 2s -> 4s+j -> ... -> capped at 60000ms
          st-final (reduce (fn [s i]
                             (let [gen-i (long (or (get-in s [:peers "ns1" :generation]) 0))
                                   [s' _] (browser/transition-redial s {:type :dial-failed
                                                                        :peer-id "ns1"
                                                                        :generation gen-i
                                                                        :now-ms (+ 2000 (* i 65000))})]
                               s'))
                           st1
                           (range 6))]
      (is (= 60000 (get-in st-final [:peers "ns1" :backoff-ms]))))))

(deftest test-normalize-wire-stdout-browser-event-bridge
  (testing "End-to-end bridge: normalize-wire-stdout-browser-event -> browser-cli/normalize-browser-event -> event->js-map preserves type and all chat.js fields"
    (let [pipe-js (fn [raw-ev now-ms]
                    (when-let [bridged (browser/normalize-wire-stdout-browser-event raw-ev now-ms)]
                      (-> (browser-cli/normalize-browser-event {} bridged)
                          (browser-cli/event->js-map))))
          offer-js (pipe-js {"event" "p2p-offer-received"
                             "session_id" "b13d4367"
                             "from" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                             "from_petname" "vector"
                             "transport" "webrtc"
                             "candidates" ["udp://192.0.2.10:5011"]
                             "timestamp_ms" 1797962218696}
                            1797962219000)
          conn-js (pipe-js {"event" "p2p-connected"
                            "session_id" "b13d4367"
                            "peer" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            "peer_petname" "vector"
                            "transport" "webrtc"
                            "zero_burn" true}
                           1797962219100)
          disc-js (pipe-js {"event" "p2p-disconnected"
                            "session_id" "b13d4367"
                            "peer" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            "reason" "channel-closed"
                            "relay_fallback" true}
                           1797962268348)
          rdv-hdr-js (pipe-js {"event" "rendezvous-header-received"
                               "offer_hash" "deadbeef01234567"
                               "subnet_id" "bitecho.org/welcome-01"
                               "from" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               "from_petname" "vector"
                               "burn" 100
                               "topic" "chat"}
                              1797962269000)
          rdv-rev-js (pipe-js {"event" "rendezvous-reveal-received"
                               "offer_hash" "deadbeef01234567"
                               "session_id" "b13d4367"}
                              1797962269500)
          ignored (pipe-js {"event" "auto-sync" "finalized_epoch" 337500} 1797962270000)]
      (is (= "p2p-offer-received" (get offer-js "type")))
      (is (= "b13d4367" (get offer-js "sessionId")))
      (is (= "webrtc" (get offer-js "transport")))
      (is (= ["udp://192.0.2.10:5011"] (get offer-js "candidates")))
      (is (= "vector" (get offer-js "fromPetname")))
      (is (= "p2p-connected" (get conn-js "type")))
      (is (true? (get conn-js "zeroBurn")))
      (is (= "webrtc" (get conn-js "transport")))
      (is (= "vector" (get conn-js "peerPetname")))
      (is (= "p2p-disconnected" (get disc-js "type")))
      (is (= "channel-closed" (get disc-js "reason")))
      (is (true? (get disc-js "relayFallback")))
      (is (= "rendezvous-header-received" (get rdv-hdr-js "type")))
      (is (= "deadbeef01234567" (get rdv-hdr-js "offerHash")))
      (is (= 100 (get rdv-hdr-js "burn")))
      (is (= "chat" (get rdv-hdr-js "topic")))
      (is (= "bitecho.org/welcome-01" (get rdv-hdr-js "subnetId")))
      (is (= "rendezvous-reveal-received" (get rdv-rev-js "type")))
      (is (= "deadbeef01234567" (get rdv-rev-js "offerHash")))
      (is (= "b13d4367" (get rdv-rev-js "sessionId")))
      (is (nil? ignored)))))

(deftest test-plan-mesh-disconnect-events-bumps-generation-for-all-peers
  (testing "Single-authority mesh teardown plan emits bumped-gen :close for every tracked peer"
    (let [mesh-conns {:peers {"ns1" {:generation 2 :phase :dialing :transport :pc1 :channel :dc1}
                              "ns2" {:generation 4 :phase :open :transport :pc2 :channel :dc2}
                              "node1" {:generation 1 :phase :closed :transport nil :channel nil}}}
          plan (browser/plan-mesh-disconnect-events mesh-conns "user-disconnect" 12345)]
      (is (= 3 (count plan)))
      (is (= #{"ns1" "ns2" "node1"} (set (map :peer-id plan))))
      (let [by-pid (into {} (map (juxt :peer-id identity) plan))]
        (is (= 3 (get-in by-pid ["ns1" :event :generation])))
        (is (= 5 (get-in by-pid ["ns2" :event :generation])))
        (is (= 2 (get-in by-pid ["node1" :event :generation])))
        (is (= :close (get-in by-pid ["ns1" :event :type])))
        (is (= "user-disconnect" (get-in by-pid ["ns1" :event :cause])))))))
