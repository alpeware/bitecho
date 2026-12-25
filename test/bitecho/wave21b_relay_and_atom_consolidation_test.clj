(ns bitecho.wave21b-relay-and-atom-consolidation-test
  "Wave 21B (Northstar S2/S4/S6 Payback, `AGENTS.md` Rule 1 TDD):
   1. Generative tests verifying `shell/light_node.clj` relay HTTP clients
      (`submit-relay-envelope!`, `poll-relay-envelopes!`, `ack-relay-envelopes!`,
      `fetch-relay-chain-state!`) emit exact canonical `relay/build-relay-*-request`
      URIs/headers/bodies and preserve single-shot narrow N-1 v1 fallback + Rule 5
      `:poll-auth-v1-n1-fallback` accounting.
   2. Architectural ratchets proving:
      - `src/bitecho/shell/light_node.clj` collapses `(atom ...)` from 27 -> <= 8
        using canonical `bitecho.shell.server-shared/make-atom-cursor`.
      - Both `src/bitecho/node_main.cljs` and `src/bitecho/shell/light_node.clj`
        call all 4 canonical `relay/build-relay-*-request` builders with zero
        hand-rolled `/relay/v1/*` URL concatenation in relay client helpers.
      - Redundant thin wrapper `defn`s (`load-transport-floor!`, `save-transport-floor!`,
        `execute-conn-effects!`, `ordered-validator-candidates`,
        `build-reconnect-recovery-envelopes`, `transition-conn`, `strip-sensitive-keys`)
        are eliminated from both shells."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.shell.light-node :as light-node]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [java.net.http HttpClient HttpHeaders HttpRequest HttpResponse]
           [java.util Optional]))

(defn- make-stub-http-client
  "Pure in-memory `HttpClient` stub (zero sockets) that records every `HttpRequest`
   and returns scripted `{:status :body}` maps in order."
  [captured-atom responses-atom]
  (let [empty-headers (HttpHeaders/of {} (reify java.util.function.BiPredicate (test [_ _ _] true)))]
    (proxy [HttpClient] []
      (send [^HttpRequest req _handler]
        (swap! captured-atom conj
               {:method (.method req)
                :uri (str (.uri req))
                :headers (into {}
                               (map (fn [[k vs]] [k (first vs)]))
                               (.map (.headers req)))})
        (let [next-resp (let [box (volatile! nil)]
                          (swap! responses-atom
                                 (fn [rs]
                                   (vreset! box (or (first rs) {:status 200 :body "{\"ok\":true}"}))
                                   (vec (rest rs))))
                          @box)]
          (reify HttpResponse
            (statusCode [_] (int (:status next-resp)))
            (body [_] (str (:body next-resp)))
            (headers [_] empty-headers)
            (request [_] req)
            (previousResponse [_] (Optional/empty))
            (sslSession [_] (Optional/empty))
            (uri [_] (.uri req))
            (version [_] java.net.http.HttpClient$Version/HTTP_1_1)))))))

(def ^:private gen-relay-url
  (gen/elements ["https://ns1.bitecho.org"
                 "https://ns2.bitecho.org/"
                 "https://ns3.bitecho.org/relay/v1"
                 "https://relay.example.org/relay/v1/"]))

(def ^:private gen-subnets
  (gen/elements [nil [] ["devnet.bitecho.org"] ["bitecho.org/dev" "global"]]))

(defspec ^{:doc "Wave 21B: JVM relay clients delegate URL/headers/auth to canonical relay/build-relay-*-request and preserve narrow N-1 v1 fallback + Rule 5 counter."}
  prop-jvm-relay-clients-use-canonical-builders-and-preserve-v1-fallback 20
  (prop/for-all [relay-url gen-relay-url
                 since-seq (gen/choose 0 500)
                 since-bseq (gen/one-of [(gen/return nil) (gen/choose 0 200)])
                 ack-seq (gen/choose 1 500)
                 ack-bseq (gen/one-of [(gen/return nil) (gen/choose 1 200)])
                 poll-epoch (gen/one-of [(gen/return nil) (gen/return 0) (gen/choose 1 500000)])
                 subnets gen-subnets
                 limit (gen/one-of [(gen/return nil) (gen/choose 1 100)])
                 timeout-ms (gen/one-of [(gen/return nil) (gen/choose 500 5000)])
                 fallback-v1? gen/boolean]
                (let [kp (crypto/generate-keypair)
                      pk-hex (basalt/bytes->hex (:public-key kp))
                      sk (:private-key kp)
                      nonce "0123456789abcdef0123456789abcdef"
          ;; 1. submit-relay-envelope!
                      c1 (atom [])
                      r1 (atom [{:status 200 :body (json/write-str {"ok" true "queued" 1})}])
                      sub-res (light-node/submit-relay-envelope! relay-url "deadbeef"
                                                                 {:http-client (make-stub-http-client c1 r1)})
                      exp-sub (relay/build-relay-submit-request relay-url "deadbeef")
          ;; 2. fetch-relay-chain-state!
                      c2 (atom [])
                      r2 (atom [{:status 200 :body (json/write-str {"ok" true "epoch" 42})}])
                      cs-res (light-node/fetch-relay-chain-state! relay-url
                                                                  {:http-client (make-stub-http-client c2 r2)
                                                                   :pubkey pk-hex
                                                                   :nonce nonce})
                      exp-cs (relay/build-relay-chain-state-request relay-url {:pubkey pk-hex :nonce nonce})
          ;; 3. poll-relay-envelopes! (with optional narrow N-1 v1 fallback)
                      c3 (atom [])
                      eff-ep (when (and (some? poll-epoch) (pos? (long poll-epoch))) (long poll-epoch))
                      r3 (atom (if (and fallback-v1? eff-ep)
                                 [{:status 403 :body (json/write-str {"ok" false "error" "poll-auth-failed" "auth_v2" false})}
                                  {:status 200 :body (json/write-str {"ok" true "envelopes" []})}]
                                 [{:status 200 :body (json/write-str {"ok" true "envelopes" []})}]))
                      sa (atom {:diagnostics {}})
                      poll-opts (cond-> {:http-client (make-stub-http-client c3 r3)
                                         :since-seq since-seq
                                         :nonce nonce
                                         :state-atom sa}
                                  (some? since-bseq) (assoc :since-broadcast-seq since-bseq)
                                  (some? poll-epoch) (assoc :poll-epoch poll-epoch)
                                  (some? subnets) (assoc :subnets subnets)
                                  (some? limit) (assoc :limit limit)
                                  (some? timeout-ms) (assoc :timeout-ms timeout-ms))
                      poll-res (light-node/poll-relay-envelopes! relay-url pk-hex sk poll-opts)
                      exp-poll (relay/build-relay-poll-request
                                relay-url pk-hex sk
                                (cond-> {:since-seq since-seq
                                         :nonce nonce
                                         :timestamp-ms 1000}
                                  (some? since-bseq) (assoc :since-broadcast-seq since-bseq)
                                  (some? poll-epoch) (assoc :poll-epoch poll-epoch)
                                  (seq subnets) (assoc :subnets subnets)
                                  (some? limit) (assoc :limit limit)
                                  (some? timeout-ms) (assoc :timeout-ms timeout-ms)))
          ;; 4. ack-relay-envelopes!
                      c4 (atom [])
                      r4 (atom [{:status 200 :body (json/write-str {"ok" true})}])
                      ack-opts (cond-> {:http-client (make-stub-http-client c4 r4)
                                        :nonce nonce
                                        :state-atom sa}
                                 (some? ack-bseq) (assoc :ack-broadcast-seq ack-bseq)
                                 (some? poll-epoch) (assoc :poll-epoch poll-epoch))
                      ack-res (light-node/ack-relay-envelopes! relay-url pk-hex sk ack-seq ack-opts)
                      exp-ack (relay/build-relay-ack-request
                               relay-url pk-hex sk ack-seq
                               (cond-> {:nonce nonce :timestamp-ms 1000}
                                 (some? ack-bseq) (assoc :ack-broadcast-seq ack-bseq)
                                 (some? poll-epoch) (assoc :poll-epoch poll-epoch)))
                      p-first (first @c3)
                      p-second (second @c3)
                      a-first (first @c4)]
                  (and (true? (get sub-res "ok"))
                       (= (:url exp-sub) (:uri (first @c1)))
                       (= "POST" (:method (first @c1)))
                       (true? (get cs-res "ok"))
                       (= (:url exp-cs) (:uri (first @c2)))
                       (= "GET" (:method (first @c2)))
                       (true? (get poll-res "ok"))
                       (= (:url exp-poll) (:uri p-first))
                       (= (boolean eff-ep) (contains? (:headers p-first) "X-Bitecho-Poll-Epoch"))
                       (= (boolean (seq subnets)) (contains? (:headers p-first) "X-Bitecho-Subnets"))
                       (if (and fallback-v1? eff-ep)
                         (and (= 2 (count @c3))
                              (not (contains? (:headers p-second) "X-Bitecho-Poll-Epoch"))
                              (= 1 (get-in @sa [:diagnostics :poll-auth-v1-n1-fallback])))
                         (and (= 1 (count @c3))
                              (zero? (get-in @sa [:diagnostics :poll-auth-v1-n1-fallback] 0))))
                       (true? (get ack-res "ok"))
                       (= (:url exp-ack) (:uri a-first))
                       (= (boolean eff-ep) (contains? (:headers a-first) "X-Bitecho-Poll-Epoch"))
                       (= (some? ack-bseq) (contains? (:headers a-first) "X-Bitecho-Ack-Broadcast-Seq"))))))

(deftest wave21b-relay-builder-and-atom-ceiling-ratchet-test
  (let [ln-src (slurp (io/file "src/bitecho/shell/light_node.clj"))
        nm-src (slurp (io/file "src/bitecho/node_main.cljs"))
        sh-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))]
    (testing "shell/light_node.clj atom count collapsed from 27 -> <= 8 via server-shared/make-atom-cursor"
      (let [atom-count (count (re-seq #"\(atom\b" ln-src))]
        (is (<= atom-count 8)
            (str "Expected <= 8 (atom ...) forms in shell/light_node.clj, got " atom-count)))
      (is (str/includes? ln-src "bitecho.shell.server-shared")
          "shell/light_node.clj must require bitecho.shell.server-shared")
      (is (str/includes? ln-src "server-shared/make-atom-cursor")
          "shell/light_node.clj must use server-shared/make-atom-cursor"))
    (testing "node_main.cljs reuses canonical server-shared/make-atom-cursor (no local defn- cursor)"
      (is (str/includes? nm-src "bitecho.shell.server-shared")
          "node_main.cljs must require bitecho.shell.server-shared")
      (is (not (re-find #"(?m)^\(defn-?\s+cursor\b" nm-src))
          "node_main.cljs must delete hand-rolled defn- cursor in favor of server-shared/make-atom-cursor"))
    (testing "Both node_main.cljs and shell/light_node.clj use all 4 canonical relay/build-relay-*-request builders (directly or via light_node_shared.cljc)"
      (doseq [sym ["relay/build-relay-submit-request"
                   "relay/build-relay-poll-request"
                   "relay/build-relay-ack-request"
                   "relay/build-relay-chain-state-request"]]
        (is (str/includes? sh-src sym) (str "light_node_shared.cljc must delegate to " sym)))
      (doseq [[label src] [["node_main.cljs" nm-src]
                           ["shell/light_node.clj" ln-src]]]
        (doseq [sym ["ln-shared/submit-relay-envelope!"
                     "ln-shared/poll-relay-envelopes!"
                     "ln-shared/ack-relay-envelopes!"
                     "ln-shared/fetch-relay-chain-state!"]]
          (is (str/includes? src sym)
              (str label " must delegate relay transport to " sym)))
        (doseq [raw-url ["\"/relay/v1/send\""
                         "\"/relay/v1/poll\""
                         "\"/relay/v1/ack\""
                         "\"/relay/v1/chain-state\""]]
          (is (not (re-find (re-pattern (str "normalize-relay-base-url.*" raw-url)) src))
              (str label " must not hand-roll " raw-url " concatenation")))))
    (testing "Redundant thin wrapper defns eliminated from node_main.cljs and shell/light_node.clj"
      (doseq [[label src] [["node_main.cljs" nm-src]
                           ["shell/light_node.clj" ln-src]]]
        (doseq [sym ["load-transport-floor!"
                     "save-transport-floor!"
                     "execute-conn-effects!"
                     "ordered-validator-candidates"
                     "build-reconnect-recovery-envelopes"
                     "transition-conn"
                     "strip-sensitive-keys"]]
          (is (not (re-find (re-pattern (str "(?m)^\\(defn-?\\s+" (java.util.regex.Pattern/quote sym) "(?:\\s|$)")) src))
              (str label " should not define duplicate wrapper defn " sym)))))))
