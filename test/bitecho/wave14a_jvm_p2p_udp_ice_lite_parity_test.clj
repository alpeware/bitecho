(ns bitecho.wave14a-jvm-p2p-udp-ice-lite-parity-test
  "Wave 14A (`GAP-JVM-P2P-UDP-ICE-LITE-PARITY`):
   Strict-TDD generative + live JVM loopback tests proving:
   1. Pure port resolution decouples `:p2p-udp-port` from `:ingress-tcp-port`, rejects
      out-of-range ports and reserved mesh/DTLS UDP port collisions with counted diagnostics.
   2. JVM `start-ingress-tcp-listener!` starts a UDP-only ICE-lite listener when
      `:ingress-tcp-port 0` and `:p2p-udp-port <N>`, and JVM `dial-p2p-peer!` connects
      over direct UDP (`:transport \"udp\"`) delivering zero-burn E2EE DMs end-to-end.
   3. JVM `probe-stun-srflx!` succeeds against a real RFC 5389 UDP STUN responder and
      fails closed on timeout with counted `:stun-gather-failed` and ZERO raw IPs."
  (:require [bitecho.core.protocol.stun :as stun]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.light-node :as light-shell]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [java.net DatagramPacket DatagramSocket InetAddress]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]))

;; =============================================================================
;; 1. Generative Property: Decoupled Port Resolution & Collision Guard
;; =============================================================================

(defspec ^{:doc "Wave 14A: resolve-p2p-ingress-ports decouples UDP from TCP, guards reserved UDP collisions, and rejects out-of-range ports cleanly."}
  prop-resolve-p2p-ingress-ports-decoupled-and-collision-safe 80
  (prop/for-all [tcp-in (gen/one-of [(gen/return nil) (gen/return 0) (gen/choose 1024 60000) (gen/choose -5 -1) (gen/choose 65536 70000)])
                 udp-in (gen/one-of [(gen/return nil) (gen/return 0) (gen/choose 1024 60000) (gen/choose -5 -1) (gen/choose 65536 70000)])
                 reserved-port (gen/choose 5010 5020)]
                (let [opts (cond-> {:reserved-udp-ports #{reserved-port}}
                             (some? tcp-in) (assoc :ingress-tcp-port tcp-in)
                             (some? udp-in) (assoc :p2p-udp-port udp-in))
                      res (light-shell/resolve-p2p-ingress-ports opts)
                      tp (:tcp-port res)
                      up (:udp-port res)
                      diags (:diagnostics res)
                      valid-port? (fn [p] (and (integer? p) (<= 0 p 65535)))
                      ;; If udp-in is explicitly 0, UDP must stay 0 even when tcp-in is positive
                      explicit-zero-ok? (if (= 0 udp-in) (zero? up) true)
                      ;; If udp-in is positive & valid & not reserved, up == udp-in independently of tcp-in
                      decoupled-ok? (if (and (integer? udp-in) (<= 1 udp-in 65535) (not= udp-in reserved-port))
                                      (= up udp-in)
                                      true)
                      ;; Reserved UDP port must NEVER be selected and MUST emit :udp-port-collision
                      collision-ok? (let [effective-raw (if (some? udp-in) udp-in tcp-in)]
                                      (if (= effective-raw reserved-port)
                                        (and (zero? up)
                                             (some #(= :udp-port-collision (:reason %)) diags))
                                        true))
                      ;; Out-of-range explicit UDP port must clamp to 0 and emit :udp-port-invalid
                      invalid-udp-ok? (if (and (integer? udp-in) (or (< udp-in 0) (> udp-in 65535)))
                                        (and (zero? up)
                                             (some #(= :udp-port-invalid (:reason %)) diags))
                                        true)]
                  (and (valid-port? tp)
                       (valid-port? up)
                       explicit-zero-ok?
                       decoupled-ok?
                       collision-ok?
                       invalid-udp-ok?))))

;; =============================================================================
;; 2. Generative Property: STUN Candidate Assembly & Zero-IP Diagnostics
;; =============================================================================

(defspec ^{:doc "Wave 14A: STUN diagnostic payload builder never leaks raw IPv4/IPv6 addresses."}
  prop-stun-diagnostic-never-leaks-raw-ip 50
  (prop/for-all [octet (gen/choose 2 250)
                 port (gen/choose 1024 65535)
                 err-kw (gen/elements [:stun-gather-failed :stun-timeout :stun-socket-error :udp-listen-failed])]
                (let [raw-ip (str "198.51.100." octet)
                      info (light-shell/sanitize-p2p-diagnostic-info
                            {:host raw-ip :port port :servers 3 :error (str "connect " raw-ip ":" port " failed")})
                      serialized (pr-str {:reason err-kw :info info})]
                  (and (not (str/includes? serialized raw-ip))
                       (= 3 (:servers info))
                       (= port (:port info))))))

;; =============================================================================
;; 3. Live Loopback JVM UDP-Only ICE-Lite P2P Handshake + Zero-Burn E2EE DM
;; =============================================================================

(defn- alloc-free-udp-port []
  (with-open [s (DatagramSocket. 0)]
    (.getLocalPort s)))

(defn- make-temp-identity []
  (let [dir (.toString (Files/createTempDirectory "bitecho-w14a-" (make-array FileAttribute 0)))]
    (light-shell/load-or-create-light-identity! dir {:ephemeral-keystore? true})))

(deftest test-jvm-decoupled-udp-only-listener-and-zero-burn-p2p-dm
  (testing "start-ingress-tcp-listener! binds UDP-only when :ingress-tcp-port 0 and :p2p-udp-port > 0, and dial-p2p-peer! completes direct UDP zero-burn DM with :transport \"udp\""
    (let [id-a (make-temp-identity)
          id-b (make-temp-identity)
          port-a (alloc-free-udp-port)
          state-a0 (hub-pers/init-light-state id-a {:subnet-id "devnet.bitecho.org"})
          state-b0 (hub-pers/init-light-state id-b {:subnet-id "devnet.bitecho.org"})
          off-res (hub-dispatch/handle-command state-a0 {"cmd" "offer" "to" (:pubkey-hex id-b)} (:privkey-bytes id-a)
                                               (env2-h/v2-cmd-opts (:privkey-bytes id-a)))
          sid (get-in off-res [:response "session_id"])
          state-a-off (:state off-res)
          b-off-res (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:privkey-bytes id-b))))
                            state-b0
                            (:net-envelopes off-res))
          b-acc-res (hub-dispatch/handle-command b-off-res {"cmd" "accept" "session_id" sid} (:privkey-bytes id-b)
                                                 (env2-h/v2-cmd-opts (:privkey-bytes id-b)))
          state-b-open (:state b-acc-res)
          state-a-open (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (:privkey-bytes id-a))))
                               state-a-off
                               (:net-envelopes b-acc-res))
          state-atom-a (atom state-a-open)
          state-atom-b (atom state-b-open)
          p2p-peers-a (atom {})
          ingress-peers-a (atom {})
          events-a (atom [])
          p2p-peers-b (atom {})
          ingress-peers-b (atom {})
          events-b (atom [])
          listener (light-shell/start-ingress-tcp-listener!
                    id-a
                    {:ingress-tcp-port 0
                     :p2p-udp-port port-a
                     :state-atom state-atom-a
                     :p2p-peers-atom p2p-peers-a
                     :ingress-peers-atom ingress-peers-a
                     :event-out #(swap! events-a conj %)})]
      (try
        (is (some? listener) "Listener map returned for UDP-only mode")
        (is (nil? (:listener listener)) "TCP listener is nil when :ingress-tcp-port is 0")
        (is (some? (:udp-listener listener)) "UDP ICE-lite listener is active when :p2p-udp-port > 0")
        (is (= 0 (:tcp-port listener)))
        (is (= port-a (:udp-port listener)))

        ;; Register UDP offer candidate on A and dial from B over UDP ONLY
        (let [p2p-off (hub-dispatch/handle-command @state-atom-a
                                                   {"cmd" "p2p-offer"
                                                    "session_id" sid
                                                    "candidates" [(str "udp://127.0.0.1:" port-a)]}
                                                   (:privkey-bytes id-a))]
          (reset! state-atom-a (:state p2p-off)))
        (let [dial-info {:peer (:pubkey-hex id-a)
                         :session-id sid
                         :role :initiator
                         :transport :udp
                         :remote-candidates [(str "udp://127.0.0.1:" port-a)]}]
          (light-shell/dial-p2p-peer! state-atom-b p2p-peers-b ingress-peers-b (atom {}) (:privkey-bytes id-b) #(swap! events-b conj %) dial-info)
          (let [deadline (+ (System/currentTimeMillis) 4000)]
            (while (and (< (System/currentTimeMillis) deadline)
                        (not (and (true? (get-in @state-atom-b [:sessions sid :p2p :connected?]))
                                  (true? (get-in @state-atom-a [:sessions sid :p2p :connected?])))))
              (Thread/sleep 50)))
          (is (true? (get-in @state-atom-b [:sessions sid :p2p :connected?])) "Node B direct UDP P2P connected")
          (is (true? (get-in @state-atom-a [:sessions sid :p2p :connected?])) "Node A direct UDP P2P connected via :p2p-link-bind")
          (is (= "udp" (get-in @p2p-peers-b [(:pubkey-hex id-a) :transport]))
              "dial-p2p-peer! records :transport \"udp\" in p2p-peers-atom")
          (is (some #(= "p2p-connected" (get % "event")) @events-b))
          (is (some #(= "p2p-connected" (get % "event")) @events-a))

          ;; Send zero-burn direct encrypted DM over UDP DataChannel
          (let [send-res (hub-dispatch/handle-command @state-atom-b
                                                      {"cmd" "send" "session_id" sid "text" "wave14a direct udp zero burn"}
                                                      (:privkey-bytes id-b))]
            (is (= 0 (get-in send-res [:response "burn"])))
            (is (true? (get-in send-res [:response "p2p"])))
            (reset! state-atom-b (:state send-res))
            (light-shell/route-net-envelope! (first (:net-envelopes send-res)) nil p2p-peers-b ingress-peers-b state-atom-b (:privkey-bytes id-b))
            (let [deadline (+ (System/currentTimeMillis) 4000)]
              (while (and (< (System/currentTimeMillis) deadline)
                          (empty? (:inbox @state-atom-a)))
                (Thread/sleep 50)))
            (is (= 1 (count (:inbox @state-atom-a))))
            (is (= "wave14a direct udp zero burn" (:text (first (:inbox @state-atom-a)))))))
        (finally
          (when-let [stop! (:stop! listener)] (stop!))
          (doseq [[_ entry] @p2p-peers-b]
            (when-let [cf (:close-fn entry)] (try (cf) (catch Exception _ nil)))))))))

;; =============================================================================
;; 4. Live Loopback JVM STUN Probe: Success + Fail-Closed Diagnostic (Zero IP)
;; =============================================================================

(deftest test-jvm-probe-stun-srflx-success-and-fail-closed-diagnostic
  (testing "probe-stun-srflx! decodes RFC 5389 XOR-MAPPED-ADDRESS from a real UDP STUN responder"
    (with-open [srv (DatagramSocket. 0 (InetAddress/getByName "127.0.0.1"))]
      (.setSoTimeout srv 3000)
      (let [stun-port (.getLocalPort srv)
            srv-fut (future
                      (let [buf (byte-array 512)
                            pkt (DatagramPacket. buf (alength buf))]
                        (.receive srv pkt)
                        (let [req-bytes (java.util.Arrays/copyOf (.getData pkt) (.getLength pkt))
                              handled (stun/handle-stun-binding-request req-bytes {:ip "198.51.100.42" :port 41234})]
                          (when (:ok? handled)
                            (let [^bytes resp-bytes (:response handled)
                                  resp-pkt (DatagramPacket. resp-bytes (alength resp-bytes) (.getAddress pkt) (.getPort pkt))]
                              (.send srv resp-pkt))))))
            st-atom (atom (hub-pers/init-light-state (make-temp-identity) {}))
            res (light-shell/probe-stun-srflx! [{:host "127.0.0.1" :port stun-port}]
                                               {:state-atom st-atom :timeout-ms 1500})]
        @srv-fut
        (is (true? (:ok? res)))
        (is (= "198.51.100.42" (:ip res)))
        (is (= 41234 (:port res)))
        (is (zero? (long (get-in @st-atom [:diagnostics :stun-gather-failed] 0)))))))

  (testing "probe-stun-srflx! fails closed with counted :stun-gather-failed and ZERO raw IPs on timeout"
    (let [dead-port (alloc-free-udp-port)
          st-atom (atom (hub-pers/init-light-state (make-temp-identity) {}))
          res (light-shell/probe-stun-srflx! [{:host "127.0.0.1" :port dead-port}]
                                             {:state-atom st-atom :timeout-ms 150})
          diag-str (pr-str (:diagnostics @st-atom))]
      (is (false? (:ok? res)))
      (is (= :stun-gather-failed (:error res)))
      (is (= 1 (long (get-in @st-atom [:diagnostics :stun-gather-failed] 0))))
      (is (not (str/includes? diag-str "127.0.0.1")) "Diagnostics must never leak raw IP"))))
