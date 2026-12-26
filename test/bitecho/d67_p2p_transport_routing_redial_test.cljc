(ns bitecho.d67-p2p-transport-routing-redial-test
  "Strict-TDD (`Rule 1`) generative & regression suite (`d67`) for the P2P
   consolidation patch (Items 1, 2, 6a, 6b — `Axiom seq 1073 / 1074`):
   - Item 1: Real dialed transport reporting (`https`/`tcp`/`udp`) in `p2p-channel-state`
     & `status-core/render-status` `peers.open_count` including live P2P/HTTPS legs.
   - Item 2: Directed `exec-send` routing consults live `@p2p-peers-atom` state
     (`live_p2p_peers`) so HTTPS legs route `p2p-direct? true`, `burn 0`, `transport \"https\"`.
   - Item 6a (Lumen #6): Explicit `ctl p2p-offer` on an already-connected session sets
     `:force-redial? true` and propagates it through `handle-wire-p2p-answer` -> `:p2p-dial`.
   - Item 6b (Vector #6): Dynamic host LAN IP + UDP/TCP candidate refresh across network roam."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.status.core :as status-core]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- kp->pk-hex
  [kp]
  (let [pk (:public kp)]
    (if (string? pk) pk (basalt/bytes->hex pk))))

(defn- make-open-session-state
  [self-kp peer-kp sid]
  (let [self-pk (kp->pk-hex self-kp)
        peer-pk (kp->pk-hex peer-kp)
        tx-key (basalt/hex->bytes (crypto/sha256-hex (str "tx-" sid)))
        rx-key (basalt/hex->bytes (crypto/sha256-hex (str "rx-" sid)))]
    (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {:subnet-id "devnet.bitecho.org"})
        (assoc :epoch 100
               :account {:balance 100000 :spendable 100000 :seq 1}
               :sessions {sid {:session-id sid
                               :peer peer-pk
                               :role :initiator
                               :state "open"
                               :subnet-id "devnet.bitecho.org"
                               :tx-key tx-key
                               :rx-key rx-key
                               :tx-seq 0
                               :rx-high-seq 0
                               :epoch 100}}))))

;; =============================================================================
;; Item 1: Transport Reporting & peers.open_count
;; =============================================================================

(defspec ^{:doc "Item 1: resolve-effective-p2p-transport & p2p-channel-state report exact dialed transport (https/tcp/udp) and render-status reflects live P2P peers in peers.open_count."}
  prop-item1-p2p-transport-reporting-and-status-peers 30
  (prop/for-all [tr-kw (gen/elements [:https :tcp :udp])
                 sid-num (gen/choose 1 100000)]
                (let [sid (str "sid-tr-" sid-num)
                      self-kp (crypto/generate-keypair (str "d67-self-" sid-num))
                      peer-kp (crypto/generate-keypair (str "d67-peer-" sid-num))
                      peer-pk (kp->pk-hex peer-kp)
                      st0 (make-open-session-state self-kp peer-kp sid)
                      eff-tr (hub-msg/resolve-effective-p2p-transport {:transport tr-kw} (= :https tr-kw))
                      res (hub-dispatch/handle-command st0
                                                       {"cmd" "p2p-channel-state"
                                                        "session_id" sid
                                                        "connected" true
                                                        "transport" eff-tr}
                                                       (:private self-kp))
                      st1 (:state res)
                      evt (first (:stdout-events res))
                      rendered-from-sess (status-core/render-status st1 {})
                      rendered-from-rctx (status-core/render-status st0 {:p2p-open-peers [peer-pk]})]
                  (and (= (name tr-kw) eff-tr)
                       (true? (get-in res [:response "ok"]))
                       (= (name tr-kw) (get-in res [:response "transport"]))
                       (= (name tr-kw) (get evt "transport"))
                       (= (name tr-kw) (get-in st1 [:sessions sid :p2p :transport]))
                       (= 1 (get-in rendered-from-sess ["peers" "open_count"]))
                       (some #(= peer-pk %) (get-in rendered-from-sess ["peers" "open"]))
                       (= 1 (get-in rendered-from-rctx ["peers" "open_count"]))
                       (some #(= peer-pk %) (get-in rendered-from-rctx ["peers" "open"]))))))

;; =============================================================================
;; Item 2: Directed Send Routing on Live HTTPS / P2P Legs
;; =============================================================================

(defspec ^{:doc "Item 2 (Lumen seq 202/203): exec-send consults live_p2p_peers even if session [:p2p :connected?] is false, routing p2p-direct? true with burn 0 and exact live transport."}
  prop-item2-directed-send-uses-live-p2p-peers-and-transport 30
  (prop/for-all [tr-str (gen/elements ["https" "tcp" "udp"])
                 msg-num (gen/choose 1 100000)]
                (let [sid (str "sid-send-" msg-num)
                      self-kp (crypto/generate-keypair (str "d67-s-self-" msg-num))
                      peer-kp (crypto/generate-keypair (str "d67-s-peer-" msg-num))
                      peer-pk (kp->pk-hex peer-kp)
                      ;; Session intentionally has [:p2p :connected?] = false (reproducing Lumen seq 203!)
                      st0 (assoc-in (make-open-session-state self-kp peer-kp sid)
                                    [:sessions sid :p2p]
                                    {:connected? false :phase :offered :transport "udp"})
                      res (hub-dispatch/handle-command st0
                                                       {"cmd" "send"
                                                        "session_id" sid
                                                        "text" (str "hello-" msg-num)
                                                        "live_p2p_peers" {peer-pk {:transport tr-str}}}
                                                       (:private self-kp))
                      env (first (:net-envelopes res))
                      intent (:fanout-intent res)]
                  (and (true? (get-in res [:response "ok"]))
                       (true? (:p2p-direct? env))
                       (zero? (long (:burn intent -1)))
                       (true? (:p2p-open? intent))
                       (= tr-str (:transport intent))))))

;; =============================================================================
;; Item 6a (Lumen #6): Explicit p2p-offer Forces Clean Redial on Connected Peer
;; =============================================================================

(defspec ^{:doc "Item 6a (Lumen #6): Explicit p2p-offer on an already-connected session sets :force-redial? true and handle-wire-p2p-answer emits :p2p-dial with :force-redial? true instead of swallowing as already-connected."}
  prop-item6a-explicit-p2p-offer-sets-force-redial 25
  (prop/for-all [idx (gen/choose 1 10000)]
                (let [sid (str "sid-redial-" idx)
                      self-kp (crypto/generate-keypair (str "d67-r-self-" idx))
                      peer-kp (crypto/generate-keypair (str "d67-r-peer-" idx))
                      new-cand "https://nexus.ingress.bitecho.org/relay/v1"
                      st0 (assoc-in (make-open-session-state self-kp peer-kp sid)
                                    [:sessions sid :p2p]
                                    {:connected? true :phase :open :transport "https"
                                     :local-candidates ["https://ns1.bitecho.org/relay/v1"]})
                      offer-res (hub-dispatch/handle-command st0
                                                             {"cmd" "p2p-offer"
                                                              "session_id" sid
                                                              "transport" "https"
                                                              "candidates" [new-cand]}
                                                             (:private self-kp))
                      st1 (:state offer-res)
                      ;; Peer sends signed p2p-answer with the new candidate
                      peer-st0 (make-open-session-state peer-kp self-kp sid)
                      ans-cmd (hub-dispatch/handle-command peer-st0
                                                           {"cmd" "p2p-answer"
                                                            "session_id" sid
                                                            "transport" "https"
                                                            "candidates" [new-cand]}
                                                           (:private peer-kp))
                      ans-env (env2-h/upgrade-env (first (:net-envelopes ans-cmd)) (:private peer-kp))
                      ans-res (hub-dispatch/handle-wire-payload st1 ans-env (:private self-kp))
                      dial-info (:p2p-dial ans-res)]
                  (and (true? (get-in offer-res [:response "ok"]))
                       (true? (get-in st1 [:sessions sid :p2p :force-redial?]))
                       (false? (get-in st1 [:sessions sid :p2p :connected?]))
                       (some? dial-info)
                       (true? (:force-redial? dial-info))
                       (= [new-cand] (:remote-candidates dial-info))
                       (not (true? (get-in ans-res [:state :sessions sid :p2p :force-redial?])))))))

;; =============================================================================
;; Item 6b (Vector #6): Dynamic Host LAN IP & UDP/TCP Candidate Refresh
;; =============================================================================

(defspec ^{:doc "Item 6b (Vector #6): refresh-host-p2p-candidates replaces stale LAN IP with live interface IP and emits UDP/TCP + mDNS candidates cleanly."}
  prop-item6b-dynamic-host-p2p-candidate-refresh 30
  (prop/for-all [a (gen/choose 1 254)
                 b (gen/choose 1 254)
                 tcp-port (gen/choose 5000 5999)
                 udp-port (gen/choose 6000 6999)]
                (let [new-ip (str "192.168." a "." b)
                      mdns "abc123.local"
                      st0 {:lan-ip "192.168.1.54"
                           :mdns-hostname mdns
                           :default-p2p-candidates ["tcp://abc123.local:5011" "tcp://192.168.1.54:5011"]}
                      st1 (hub-msg/refresh-host-p2p-candidates st0
                                                               {:lan-ip new-ip
                                                                :mdns-hostname mdns
                                                                :ingress-tcp-port tcp-port
                                                                :udp-port udp-port})
                      cands (set (:default-p2p-candidates st1))]
                  (and (= new-ip (:lan-ip st1))
                       (contains? cands (str "udp://" mdns ":" udp-port))
                       (contains? cands (str "udp://" new-ip ":" udp-port))
                       (contains? cands (str "tcp://" mdns ":" tcp-port))
                       (contains? cands (str "tcp://" new-ip ":" tcp-port))
                       (not (some #(re-find #"192\.168\.1\.54" %) cands))))))
