(ns bitecho.wave18c-browser-disconnect-and-dtls-test
  "Wave 18C Strict TDD tests (Lumen):
   - BUG-BROWSER-DISCONNECT-STUCK-AND-HTTP-FALLBACK:
     * `status/core.cljc` honors `:user-disconnected? true` (never resurrects `open`/`connected`
       via `:p2p-sess-peers`, `mesh-summary`, or `:relay-fallback-active?`).
     * `browser/select-effective-browser-transport` returns `disconnected` when `:user-disconnected? true`.
     * `browser/disconnect-sessions-p2p` clears stale `:p2p {:connected? true}` claims.
   - Browser side of BUG-DTLS-DROP-ZOMBIE-DEADLOCK-AND-BROWSER-RPC-STALL:
     * `browser/record-peer-rpc-timeout` & `browser/reset-peer-rpc-timeouts` (unit + `test.check`
       property verifying exact threshold=3 redial trigger and per-peer isolation).
   - CHORE-WAVE18-DELETE-LIGHT-CORE-SHIM:
     * Verifies `src/bitecho/light_node/core.cljc` is deleted and `browser_main.cljs` wires
       `:p2p-open`, disconnect-before-teardown, hardware-lock dial guard, and timeout redial."
  (:require [bitecho.shell.browser :as browser]
            [bitecho.status.core :as status-core]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]))

(deftest test-status-core-honors-user-disconnected
  (testing "user-disconnected? forces closed/disconnected even with open p2p session & relay-fallback"
    (let [st {:pubkey "pk-self"
              :subnet-id "devnet.bitecho.org"
              :sessions {"sid-1" {:peer "pk-peer"
                                  :state "open"
                                  :p2p {:connected? true :phase :open :transport :webrtc}}}}
          rctx {:runtime :browser
                :user-disconnected? true
                :connected? true
                :relay-fallback-active? true
                :mesh-summary {:user-disconnected? true
                               :phase :open
                               :open-peers ["node1" "ns1"]
                               :dialing-peers ["ns2"]
                               :relay-fallback-active? true
                               :degraded? true}}
          rendered (status-core/render-status st rctx)]
      (is (false? (get rendered "connected")))
      (is (= "closed" (get rendered "phase")))
      (is (= 0 (get rendered "mesh_open_peers")))
      (is (false? (get rendered "relay_fallback_active")))
      (is (empty? (get rendered "open_peers"))))))

(deftest test-select-effective-browser-transport-disconnected
  (testing "user-disconnected? returns disconnected even when relay-url is configured"
    (is (= "disconnected"
           (browser/select-effective-browser-transport
            {:open-peer-count 0
             :relay-fallback-active? true
             :conn-transport "webrtc"
             :relay-url "https://ns1.bitecho.org/relay/v1"
             :user-disconnected? true})))
    (is (= "webrtc"
           (browser/select-effective-browser-transport
            {:open-peer-count 2
             :relay-fallback-active? false
             :conn-transport "webrtc"
             :relay-url "https://ns1.bitecho.org/relay/v1"
             :user-disconnected? false})))))

(deftest test-disconnect-sessions-p2p
  (testing "Clears :p2p :connected? and :phase :closed while leaving non-p2p sessions intact"
    (let [out (browser/disconnect-sessions-p2p
               {"s1" {:peer "a" :state "open" :p2p {:connected? true :phase :open :transport :webrtc}}
                "s2" {:peer "b" :state "open"}})]
      (is (false? (get-in out ["s1" :p2p :connected?])))
      (is (= :closed (get-in out ["s1" :p2p :phase])))
      (is (= "open" (get-in out ["s1" :state])))
      (is (= {:peer "b" :state "open"} (get out "s2"))))))

(deftest test-consecutive-rpc-timeout-tracker
  (testing "Triggers redial on 3rd consecutive timeout and resets cleanly on response"
    (let [r1 (browser/record-peer-rpc-timeout {} "ns1")
          r2 (browser/record-peer-rpc-timeout (:counts r1) "ns1")
          r2-reset (browser/reset-peer-rpc-timeouts (:counts r2) "ns1")
          r1-again (browser/record-peer-rpc-timeout r2-reset "ns1")
          r2-again (browser/record-peer-rpc-timeout (:counts r1-again) "ns1")
          r3 (browser/record-peer-rpc-timeout (:counts r2-again) "ns1")]
      (is (false? (:redial? r1)))
      (is (false? (:redial? r2)))
      (is (false? (:redial? r1-again)))
      (is (false? (:redial? r2-again)))
      (is (true? (:redial? r3)))
      (is (= 0 (get (:counts r3) "ns1"))))))

(defspec ^{:doc "Generative proof that peer timeout redial fires iff consecutive streak hits threshold without contaminating other peers."}
  prop-peer-rpc-timeout-threshold-and-isolation 40
  (prop/for-all
   [ops (gen/vector
         (gen/hash-map
          :peer (gen/elements ["ns1" "ns2" "ns3"])
          :kind (gen/elements [:timeout :ok]))
         1 40)]
   (let [final (reduce
                (fn [{:keys [counts model ok-acc]} {:keys [peer kind]}]
                  (if (= :ok kind)
                    {:counts (browser/reset-peer-rpc-timeouts counts peer)
                     :model (assoc model peer 0)
                     :ok-acc ok-acc}
                    (let [res (browser/record-peer-rpc-timeout counts peer 3)
                          exp-n (inc (long (get model peer 0)))
                          exp-redial? (>= exp-n 3)
                          next-model (assoc model peer (if exp-redial? 0 exp-n))]
                      {:counts (:counts res)
                       :model next-model
                       :ok-acc (and ok-acc
                                    (= exp-redial? (:redial? res))
                                    (= (get next-model peer) (get (:counts res) peer)))})))
                {:counts {} :model {} :ok-acc true}
                ops)]
     (:ok-acc final))))

#?(:clj
   (deftest test-light-core-deleted-and-browser-wiring
     (testing "light_node/core.cljc is deleted and browser_main.cljs contains Wave 18C wiring"
       (is (not (.exists (io/file "src/bitecho/light_node/core.cljc"))))
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))]
         (is (str/includes? bm ":type :p2p-open"))
         (is (str/includes? bm "browser/disconnect-sessions-p2p"))
         (is (str/includes? bm ":dtls-dial-deferred-hardware-locked"))
         (is (str/includes? bm ":rpc-timeout-redial-triggered"))
         (is (str/includes? bm "consecutive-wire-rpc-timeout"))))))
