(ns bitecho.wave15c-webapp-p2p-badge-test
  "Wave 15C tests:
   - Map-candidate key/string-value length caps & scalar-only validation in
     `bitecho.browser-cli/normalize-browser-event` (closes Vector 1642 L2).
   - `classifySessionP2pLeg` contract assertions in `resources/public/chat.js`
     (closes BUG-WEBAPP-P2P-BADGE-MESH-METERED + Axiom 2971 both-direction truthfulness)."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.browser-cli :as browser-cli]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-str-of-len
  (gen/fmap
   (fn [[n ch]] (apply str (repeat n ch)))
   (gen/tuple (gen/choose 0 900) (gen/elements [\a \b \x \0 \f]))))

(def ^:private gen-map-candidate
  (gen/one-of
   [(gen/return {"candidate" "candidate:1 1 udp 2122260287 192.0.2.1 54400 typ host"
                 "sdpMid" "0"
                 "sdpMLineIndex" 0})
    (gen/return {:type :host :port 5015 :protocol "udp"})
    (gen/fmap (fn [s] {"candidate" s}) gen-str-of-len)
    (gen/fmap (fn [k] {k "ok"}) gen-str-of-len)
    (gen/return {"nested" {"big" (apply str (repeat 700 "x"))}})
    (gen/return {"arr" [1 2 3]})
    (gen/return {"" "blank-key"})
    (gen/return {123 "non-str-key"})
    (gen/return (into {} (map (fn [i] [(str "k" i) "v"]) (range 20))))]))

(defspec ^{:doc "Generative proof that map ICE candidates enforce key-len, string-value-len, key-count, and scalar-only bounds."}
  prop-map-candidate-bounds-enforced 80
  (prop/for-all [cands (gen/vector gen-map-candidate 0 45)]
                (let [norm (browser-cli/normalize-browser-event
                            {}
                            {"type" "p2p-offer-received"
                             "sessionId" "sess-w15c"
                             "candidates" cands})
                      out (:candidates norm)]
                  (and (<= (count out) browser-cli/max-browser-event-candidates)
                       (every? (fn [m]
                                 (and (map? m)
                                      (<= (count m) browser-cli/max-browser-event-candidate-map-keys)
                                      (every? (fn [[k v]]
                                                (and (cond
                                                       (string? k) (and (pos? (count k))
                                                                        (<= (count k) browser-cli/max-browser-event-candidate-key-len))
                                                       (keyword? k) (<= (count (name k)) browser-cli/max-browser-event-candidate-key-len)
                                                       :else false)
                                                     (cond
                                                       (nil? v) true
                                                       (boolean? v) true
                                                       (number? v) true
                                                       (string? v) (<= (count v) browser-cli/max-browser-event-candidate-str-len)
                                                       (keyword? v) (<= (count (name v)) browser-cli/max-browser-event-candidate-key-len)
                                                       :else false)))
                                              m)))
                               out)))))

(deftest test-map-candidate-oversized-values-and-nested-blobs-dropped
  (testing "Drops oversized string values, oversized keys, nested maps/vectors, while keeping valid scalar maps"
    (let [good {"candidate" "candidate:1 1 udp 1 192.0.2.1 5015 typ host" "sdpMid" "0" "sdpMLineIndex" 0}
          huge-val {"candidate" (apply str (repeat 600 "x"))}
          huge-key {(apply str (repeat 80 "k")) "ok"}
          nested {"nested" {"inner" "x"}}
          norm (browser-cli/normalize-browser-event
                {}
                {"type" "p2p-offer-received"
                 "sessionId" "sess-w15c-unit"
                 "candidates" [good huge-val huge-key nested]})]
      (is (= [good] (:candidates norm))))))

#?(:clj
   (deftest test-chat-js-classify-session-p2p-leg-contract
     (testing "chat.js checks flat p2p_connected variants and guards stale/explicit-false/handshaking/terminal phases"
       (let [src (slurp (io/file "resources/public/chat.js"))]
         (is (str/includes? src "s.p2p_connected === true"))
         (is (str/includes? src "s.p2pConnected === true"))
         (is (str/includes? src "s[\"p2p-connected?\"] === true"))
         (is (str/includes? src "p2p.connected === false"))
         (is (str/includes? src "const terminalPhase"))
         (is (str/includes? src "!explicitlyDisconnected && !stale && !connecting && !terminalPhase && hasConnectedSignal"))))))
