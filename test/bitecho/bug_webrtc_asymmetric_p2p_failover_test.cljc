(ns bitecho.bug-webrtc-asymmetric-p2p-failover-test
  "BUG-WEBRTC-ASYMMETRIC-P2P-FAILOVER — Strict-TDD model-based `test.check` command-sequence
   tests for single-authority P2P liveness, asymmetric unacked-TX stall failover, ICE disconnect
   grace failover, stale-generation callback rejection, and reconnect teardown (Rules 1, 2, 4, 5)."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Command-Sequence Model: Asymmetric Stall, ICE, Stale Gen & Reconnect
;; =============================================================================

(def ^:private gen-p2p-cmd
  (gen/one-of
   [(gen/tuple (gen/return :p2p-open) (gen/elements ["peer-a" "peer-b"]) (gen/choose 1 4))
    (gen/tuple (gen/return :p2p-tx) (gen/elements ["peer-a" "peer-b"]) (gen/choose 1 4))
    (gen/tuple (gen/return :p2p-rx) (gen/elements ["peer-a" "peer-b"]) (gen/choose 1 4))
    (gen/tuple (gen/return :p2p-ice-state)
               (gen/elements ["peer-a" "peer-b"])
               (gen/choose 1 4)
               (gen/elements ["connected" "disconnected" "failed" "closed"]))
    (gen/tuple (gen/return :tick) (gen/choose 1000 25000))
    (gen/return [:reconnect-teardown])]))

(defspec ^{:doc "Rule 1/4/5: Every stale-generation P2P callback is ignored with counted :diagnose; reconnect teardown closes all open peers and bumps generation."}
  prop-p2p-liveness-single-authority-and-stale-gen-model 50
  (prop/for-all
   [cmds (gen/vector gen-p2p-cmd 1 30)]
   (let [init (browser/initial-p2p-liveness-state)
         final
         (reduce
          (fn [{:keys [st now-ms ok?]} cmd]
            (let [op (first cmd)]
              (case op
                :tick
                (let [next-now (+ now-ms (second cmd))
                      [st' effs] (browser/transition-p2p-liveness st {:type :tick :now-ms next-now})]
                  {:st st'
                   :now-ms next-now
                   :ok? (and ok?
                             (every? #(or (= :fx/diagnose (:fx/type %)) (contains? #{:close-p2p-peer :downgrade-to-mesh} (:effect %))) effs))})

                :reconnect-teardown
                (let [open-before (count (filter #(= :open (:phase %)) (vals (:peers st))))
                      [st' effs] (browser/transition-p2p-liveness st {:type :reconnect-teardown :now-ms now-ms})
                      open-after (count (filter #(= :open (:phase %)) (vals (:peers st'))))
                      close-effs (count (filter #(= :close-p2p-peer (:effect %)) effs))
                      down-effs (count (filter #(= :downgrade-to-mesh (:effect %)) effs))]
                  {:st st'
                   :now-ms (+ now-ms 100)
                   :ok? (and ok?
                             (zero? open-after)
                             (= open-before close-effs)
                             (= open-before down-effs))})

                (let [[_ pid gen-n extra] cmd
                      prev-gen (long (or (get-in st [:peers pid :generation]) 0))
                      ev (cond-> {:type op
                                  :peer-pk pid
                                  :session-id (str "sess-" pid)
                                  :generation gen-n
                                  :now-ms now-ms}
                           (= op :p2p-ice-state) (assoc :state extra))
                      [st' effs] (browser/transition-p2p-liveness st ev)
                      stale? (< (long gen-n) prev-gen)
                      stale-diag? (some #(and (= :fx/diagnose (:fx/type %))
                                              (= :ignored-stale (:reason %)))
                                        effs)]
                  {:st st'
                   :now-ms (+ now-ms 500)
                   :ok? (and ok?
                             (if stale?
                               (and stale-diag?
                                    (> (get-in st' [:diagnostics :ignored-stale] 0)
                                       (get-in st [:diagnostics :ignored-stale] 0)))
                               true))}))))
          {:st init :now-ms 1000000 :ok? true}
          cmds)]
     (:ok? final))))

;; =============================================================================
;; 2. Deterministic Asymmetric Stall Failover & ICE Disconnect Grace Tests
;; =============================================================================

(deftest test-asymmetric-unacked-tx-stall-triggers-failover-to-mesh
  (testing "Half-open P2P datachannel (readyState open, unacked TX >= stall-timeout-ms) fails over cleanly to mesh with counted :diagnose"
    (let [s0 (browser/initial-p2p-liveness-state)
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open
                                                      :peer-pk "peer-vector"
                                                      :session-id "sess-1"
                                                      :generation 1
                                                      :now-ms 10000})
          ;; Outbound message sent over half-open P2P channel
          [s2 _] (browser/transition-p2p-liveness s1 {:type :p2p-tx
                                                      :peer-pk "peer-vector"
                                                      :session-id "sess-1"
                                                      :generation 1
                                                      :now-ms 11000})
          ;; Before threshold (5s elapsed): stays :open
          [s3 effs3] (browser/transition-p2p-liveness s2 {:type :tick :now-ms 16000})
          ;; Past 15s stall threshold (16s elapsed): fails over to mesh!
          [s4 effs4] (browser/transition-p2p-liveness s3 {:type :tick :now-ms 27000})]
      (is (= :open (get-in s3 [:peers "peer-vector" :phase])))
      (is (empty? effs3))
      (is (= :closed (get-in s4 [:peers "peer-vector" :phase])))
      (is (= 1 (get-in s4 [:diagnostics :asymmetric-stall-failovers])))
      (is (some #(= :close-p2p-peer (:effect %)) effs4))
      (is (some #(and (= :downgrade-to-mesh (:effect %)) (= "sess-1" (:session-id %))) effs4))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :p2p-asymmetric-stall-failover (:reason %))) effs4))))

  (testing "Inbound :p2p-rx clears unacked stall timer so healthy traffic never false-triggers failover"
    (let [s0 (browser/initial-p2p-liveness-state)
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open :peer-pk "peer-v" :session-id "sess-2" :generation 1 :now-ms 10000})
          [s2 _] (browser/transition-p2p-liveness s1 {:type :p2p-tx :peer-pk "peer-v" :session-id "sess-2" :generation 1 :now-ms 11000})
          [s3 _] (browser/transition-p2p-liveness s2 {:type :p2p-rx :peer-pk "peer-v" :session-id "sess-2" :generation 1 :now-ms 12000})
          [s4 effs4] (browser/transition-p2p-liveness s3 {:type :tick :now-ms 600000})]
      (is (= :open (get-in s4 [:peers "peer-v" :phase])))
      (is (zero? (get-in s4 [:peers "peer-v" :unacked-count])))
      (is (empty? effs4)))))

(deftest test-ice-disconnect-grace-and-immediate-failed-failover
  (testing "ICE 'failed' immediately fails over; ICE 'disconnected' fails over after grace timeout"
    (let [s0 (browser/initial-p2p-liveness-state)
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open :peer-pk "p1" :session-id "s1" :generation 1 :now-ms 1000})
          [s2 _] (browser/transition-p2p-liveness s1 {:type :p2p-ice-state :peer-pk "p1" :session-id "s1" :generation 1 :state "disconnected" :now-ms 2000})
          [s3 effs3] (browser/transition-p2p-liveness s2 {:type :tick :now-ms 4000})
          [s4 effs4] (browser/transition-p2p-liveness s3 {:type :tick :now-ms 8000})]
      (is (= :open (get-in s3 [:peers "p1" :phase])))
      (is (empty? effs3))
      (is (= :closed (get-in s4 [:peers "p1" :phase])))
      (is (= 1 (get-in s4 [:diagnostics :ice-failovers])))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :p2p-ice-failover (:reason %))) effs4)))))

(deftest test-post-teardown-redial-preserves-monotonic-generation-and-failover
  (testing "H1 regression: open -> reconnect-teardown (channel dissoc) -> next-p2p-peer-generation -> re-dial stays tracked and rejects stale pre-teardown callbacks"
    (let [s0 (browser/initial-p2p-liveness-state)
          ch0 {}
          gen1 (browser/next-p2p-peer-generation ch0 s0 "peer-x")
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open :peer-pk "peer-x" :session-id "sess-1" :generation gen1 :now-ms 1000})
          ;; Reconnect teardown bumps liveness generation (1 -> 2) and closes/dissocs :p2p-channels entry
          [s2 td-effs] (browser/transition-p2p-liveness s1 {:type :reconnect-teardown :now-ms 2000})
          ch-after-teardown {}
          ;; Re-dial computes generation from BOTH :p2p-channels (empty) and :p2p-liveness (gen 2) -> gen 3!
          gen-redial (browser/next-p2p-peer-generation ch-after-teardown s2 "peer-x")
          [s3 open-effs] (browser/transition-p2p-liveness s2 {:type :p2p-open :peer-pk "peer-x" :session-id "sess-2" :generation gen-redial :now-ms 3000})
          ;; Stale callback from pre-teardown gen 1 MUST still be rejected with :ignored-stale
          [s4 stale-effs] (browser/transition-p2p-liveness s3 {:type :p2p-tx :peer-pk "peer-x" :session-id "sess-1" :generation gen1 :now-ms 3500})
          ;; Active post-redial TX at gen 3 MUST be tracked and trigger asymmetric stall failover on tick!
          [s5 _] (browser/transition-p2p-liveness s4 {:type :p2p-tx :peer-pk "peer-x" :session-id "sess-2" :generation gen-redial :now-ms 4000})
          [s6 stall-effs] (browser/transition-p2p-liveness s5 {:type :tick :now-ms 20000})]
      (is (= 1 gen1))
      (is (some #(= :close-p2p-peer (:effect %)) td-effs))
      (is (= 3 gen-redial) "Post-teardown re-dial must advance past bumped liveness generation (2 -> 3)")
      (is (empty? open-effs))
      (is (= :open (get-in s3 [:peers "peer-x" :phase])))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :ignored-stale (:reason %))) stale-effs))
      (is (= 1 (get-in s4 [:diagnostics :ignored-stale])))
      (is (= :closed (get-in s6 [:peers "peer-x" :phase])))
      (is (= 1 (get-in s6 [:diagnostics :asymmetric-stall-failovers])))
      (is (some #(and (= :downgrade-to-mesh (:effect %)) (= "sess-2" (:session-id %))) stall-effs)))))

#?(:clj
   (deftest test-browser-main-wires-p2p-liveness-and-reconnect-teardown
     (testing "browser_main.cljs wires transition-p2p-liveness, next-p2p-peer-generation, and reconnect teardown cleanly"
       (let [src (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? src "browser/transition-p2p-liveness"))
         (is (str/includes? src "browser/next-p2p-peer-generation"))
         (is (str/includes? src "reconnect-browser-node!"))
         (is (str/includes? src ":reconnect-teardown"))
         (is (str/includes? src ":p2p-tx"))
         (is (str/includes? src ":p2p-rx"))))))
