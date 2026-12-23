(ns bitecho.wave20c-relay-codecs-and-browser-atoms-test
  "Wave 20C (Northstar S2/S4/S6): RED-first generative parity tests for pure relay HTTP client
   request builders in `bitecho.core.protocol.relay` and static ratchet verifying
   `browser_main.cljs` delegates to them and collapses `(atom ...)` from 7 -> <= 2."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]])
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave20c-ed25519-seed"))))

(def ^:private test-pk-hex
  (basalt/bytes->hex (:public test-kp)))

(def ^:private test-sk
  (:private test-kp))

(def ^:private gen-relay-url
  (gen/elements ["https://ns1.bitecho.org"
                 "https://ns2.bitecho.org/"
                 "https://ns3.bitecho.org/relay/v1"
                 "https://ns1.bitecho.org/relay/v1/"]))

(def ^:private gen-nonce
  (gen/fmap (fn [s] (str "n-" s))
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-epoch
  (gen/one-of [(gen/return nil)
               (gen/return 0)
               (gen/choose 1 500000)]))

(defspec ^{:doc "Wave 20C: build-relay-poll-request and build-relay-ack-request emit deterministic URLs, exact v1/v2 PoP epoch gating, and headers verifiable by server-side relay/verify-poll-request."}
  prop-relay-poll-and-ack-request-builders-parity 40
  (prop/for-all [rurl gen-relay-url
                 since-seq (gen/choose 0 5000)
                 bseq (gen/choose 0 5000)
                 nonce gen-nonce
                 poll-ep gen-epoch
                 force-v1? gen/boolean
                 include-subnets? gen/boolean
                 now-ms (gen/choose 1700000000000 1800000000000)]
                (let [opts (cond-> {:since-seq since-seq
                                    :since-broadcast-seq bseq
                                    :timestamp-ms now-ms
                                    :nonce nonce
                                    :force-v1? force-v1?
                                    :poll-epoch poll-ep
                                    :limit 25
                                    :timeout-ms 1500}
                             include-subnets? (assoc :subnets ["chat/simon-nexus-axiom" "bitecho.org/dev"]))
                      poll-req (relay/build-relay-poll-request rurl test-pk-hex test-sk opts)
                      ack-req (relay/build-relay-ack-request rurl test-pk-hex test-sk since-seq
                                                             {:timestamp-ms now-ms
                                                              :nonce (str nonce "-a")
                                                              :force-v1? force-v1?
                                                              :poll-epoch poll-ep
                                                              :ack-broadcast-seq bseq})
                      expect-v2? (and (not force-v1?) (integer? poll-ep) (pos? poll-ep))
                      p-hdr (:headers poll-req)
                      a-hdr (:headers ack-req)
                      a-body (:body-map ack-req)
                      poll-url (:url poll-req)
                      subnets-encoded? (or (not include-subnets?)
                                           (and (re-find #"subnets=" poll-url)
                                                (re-find #"chat%2Fsimon-nexus-axiom" poll-url)
                                                (re-find #"bitecho\.org%2Fdev" poll-url)))
                      verify-state (cond-> {}
                                     expect-v2? (assoc :current-epoch poll-ep))
                      p-ver (relay/verify-poll-request
                             verify-state
                             (cond-> {:pubkey test-pk-hex
                                      :since-seq since-seq
                                      :timestamp-ms now-ms
                                      :nonce nonce
                                      :signature (get p-hdr "X-Bitecho-Signature")}
                               (:ep-used poll-req) (assoc :poll-epoch (:ep-used poll-req)))
                             now-ms)
                      a-ver (relay/verify-poll-request
                             verify-state
                             (cond-> {:pubkey test-pk-hex
                                      :since-seq since-seq
                                      :timestamp-ms now-ms
                                      :nonce (str nonce "-a")
                                      :signature (get a-hdr "X-Bitecho-Signature")}
                               (:ep-used ack-req) (assoc :poll-epoch (:ep-used ack-req)))
                             now-ms)]
                  (and (= "GET" (:method poll-req))
                       (= "POST" (:method ack-req))
                       (not (re-find #"//relay/v1" poll-url))
                       subnets-encoded?
                       (= (if expect-v2? :v2 :v1) (:auth-version poll-req))
                       (= (if expect-v2? :v2 :v1) (:auth-version ack-req))
                       (= (boolean expect-v2?) (contains? p-hdr "X-Bitecho-Poll-Epoch"))
                       (= (boolean expect-v2?) (contains? a-hdr "X-Bitecho-Poll-Epoch"))
                       (= (boolean expect-v2?) (contains? a-body "poll_epoch"))
                       (= since-seq (get a-body "ack_seq"))
                       (= since-seq (get a-body "up_to_seq"))
                       (= (str bseq) (get a-hdr "X-Bitecho-Ack-Broadcast-Seq"))
                       (= (str bseq) (get p-hdr "X-Bitecho-Since-Broadcast-Seq"))
                       (:ok? p-ver)
                       (:ok? a-ver)))))

(defspec ^{:doc "Wave 20C: build-relay-submit-request and build-relay-chain-state-request produce normalized URLs and canonical envelopes/params."}
  prop-relay-submit-and-chain-state-request-builders 25
  (prop/for-all [rurl gen-relay-url
                 env-hex (gen/fmap #(str "deadbeef" %) (gen/not-empty gen/string-alphanumeric))
                 nonce gen-nonce]
                (let [sub (relay/build-relay-submit-request rurl env-hex)
                      cs (relay/build-relay-chain-state-request rurl {:pubkey test-pk-hex :nonce nonce})]
                  (and (= "POST" (:method sub))
                       (not (re-find #"//relay/v1" (:url sub)))
                       (re-find #"/relay/v1/send$" (:url sub))
                       (= {"Content-Type" "application/json"} (:headers sub))
                       (= {"envelope_hex" env-hex} (:body-map sub))
                       (= "GET" (:method cs))
                       (re-find #"/relay/v1/chain-state\?" (:url cs))
                       (re-find (re-pattern (str "nonce=" nonce)) (:url cs))))))

(defspec ^{:doc "Wave 20C r2 (Axiom M1): dispatch-p2p-dial-conn-event! preserves monotonic generations across redials, rejects stale callbacks from dial1 without touching dial2, atomically dissocs on terminal close, ignores post-dissoc stale events, and bounds active entries."}
  prop-p2p-dial-conn-monotonic-gen-and-stale-isolation 40
  (prop/for-all [peer-suffix (gen/not-empty gen/string-alphanumeric)
                 max-conns (gen/choose 1 4)
                 extra-peers (gen/choose 1 5)]
                (let [peer-pk (str "peer-" peer-suffix)
                      node-atom (atom {:subnet-id "global" :light-state {:diagnostics {}}})
                      closed (atom [])
                      exec-eff! (fn [eff]
                                  (when (= :close-transport (:type eff))
                                    (swap! closed conj [(:transport eff) (:channel eff)])))
                      ;; Dial 1: attach & open
                      d1-effs (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :dial :target-url "udp://1"} exec-eff! {:max-conns max-conns})
                      g1 (:generation (some #(when (= :dial (:type %)) %) d1-effs))
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :attach-transport :generation g1 :transport :tp1 :channel :dc1} exec-eff! {:max-conns max-conns})
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :open :generation g1 :transport :tp1 :channel :dc1} exec-eff! {:max-conns max-conns})
                      ;; Redial same peer (Dial 2): must increment gen and close Dial 1 transport
                      d2-effs (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :dial :target-url "udp://2"} exec-eff! {:max-conns max-conns})
                      g2 (:generation (some #(when (= :dial (:type %)) %) d2-effs))
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :attach-transport :generation g2 :transport :tp2 :channel :dc2} exec-eff! {:max-conns max-conns})
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :open :generation g2 :transport :tp2 :channel :dc2} exec-eff! {:max-conns max-conns})
                      ;; Stale Dial 1 callbacks must NOT close or mutate Dial 2
                      s-fail (browser/dispatch-p2p-dial-conn-event!
                              node-atom peer-pk {:type :dial-failed :generation g1 :error "late-d1"} exec-eff! {:max-conns max-conns})
                      s-close (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :close :generation g1 :cause "late-d1"} exec-eff! {:max-conns max-conns})
                      s-ice (browser/dispatch-p2p-dial-conn-event!
                             node-atom peer-pk {:type :ice-state-change :generation g1 :ice-state "failed"} exec-eff! {:max-conns max-conns})
                      _ (browser/cleanup-p2p-dial-conn! node-atom peer-pk g1)
                      d2-live (get-in @node-atom [:p2p-dial-conns peer-pk])
                      ;; Close Dial 2: must dissoc entry while preserving high-water gen-seq
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :close :generation g2 :cause "normal"} exec-eff! {:max-conns max-conns})
                      after-close (get-in @node-atom [:p2p-dial-conns peer-pk])
                      seq-after-close (long (:p2p-dial-gen-seq @node-atom))
                      ;; Post-dissoc stale callback must NEVER re-create entry & must close stray handles
                      post-effs (browser/dispatch-p2p-dial-conn-event!
                                 node-atom peer-pk {:type :attach-transport :generation g1 :transport :tp-stray :channel :dc-stray} exec-eff! {:max-conns max-conns})
                      after-post (get-in @node-atom [:p2p-dial-conns peer-pk])
                      ;; Redial after dissoc: must get strictly higher gen (> g2)
                      d3-effs (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :dial :target-url "udp://3"} exec-eff! {:max-conns max-conns})
                      g3 (:generation (some #(when (= :dial (:type %)) %) d3-effs))
                      ;; Bounded cap across distinct peers
                      _ (doseq [i (range (+ max-conns extra-peers))]
                          (browser/dispatch-p2p-dial-conn-event!
                           node-atom (str "flood-" i) {:type :dial :target-url "udp://f"} exec-eff! {:max-conns max-conns}))
                      bounded-cnt (count (:p2p-dial-conns @node-atom))]
                  (and (= 1 g1)
                       (> g2 g1)
                       (some #(= [:tp1 :dc1] %) @closed)
                       (every? #(= :ignored-stale (:kind %)) (concat s-fail s-close s-ice))
                       (= :open (:phase d2-live))
                       (= :tp2 (:transport d2-live))
                       (= :dc2 (:channel d2-live))
                       (= g2 (:generation d2-live))
                       (nil? after-close)
                       (>= seq-after-close g2)
                       (some #(= :ignored-stale (:kind %)) post-effs)
                       (some #(= [:tp-stray :dc-stray] %) @closed)
                       (nil? after-post)
                       (> g3 g2)
                       (<= bounded-cnt max-conns)))))

#?(:clj
   (deftest wave20c-browser-main-atoms-and-relay-codecs-ratchet-test
     (testing "Wave 20C ratchet: browser_main.cljs collapses (atom ...) to <= 2, uses all 4 pure relay request builders, and delegates P2P dial lifecycle safely"
       (let [src (slurp (io/file "src/bitecho/browser_main.cljs"))
             atom-count (count (re-seq #"\(atom\b" src))]
         (is (<= atom-count 2)
             (str "Expected <= 2 (atom ...) in browser_main.cljs, got " atom-count))
         (doseq [fn-name ["relay/build-relay-submit-request"
                          "relay/build-relay-poll-request"
                          "relay/build-relay-ack-request"
                          "relay/build-relay-chain-state-request"
                          "browser/dispatch-p2p-dial-conn-event!"
                          "browser/cleanup-p2p-dial-conn!"]]
           (is (str/includes? src fn-name)
               (str "Expected browser_main.cljs to call " fn-name)))
         (is (not (re-find #"assoc-in\s+\[:p2p-dial-conns[^\n]*initial-conn-state" src))
             "browser_main.cljs must not reset [:p2p-dial-conns ...] to generation-0 initial-conn-state")))))
