(ns bitecho.d50-wire-first-rpc-fullnode-browser-test
  "Strict-TDD generative & wiring tests for Patch 2:
   Wire-first `:chain-state` & `:statusz` RPCs across Browser light-node
   (`bitecho.shell.browser`, `browser_main.cljs`) and Full-Node RPC dispatch
   (`full_node_main.cljs`, `shell/http.clj`).

   Rules enforced:
   - Rule 1 (Strict TDD): Generative `clojure.test.check` invariants written first.
   - Rule 2 (Pure Sans-IO): All transport selection and frame construction in `.cljc`.
   - Rule 5 (Zero Silent Failures): Every wire->HTTP fallback emits a counted
     `:diagnose` (`:chain-state-http-fallback` / `:statusz-http-fallback`);
     explicit `--relay-only` emits no false fallback alarm."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-peer-id
  (gen/elements ["ns1" "ns2" "ns3" "node1" "node2" "node3"]))

(def ^:private gen-open-peers
  (gen/set gen-peer-id {:min-elements 0 :max-elements 6}))

(def ^:private gen-nonempty-open-peers
  (gen/set gen-peer-id {:min-elements 1 :max-elements 6}))

;; =============================================================================
;; 1. Pure `.cljc` `relay-url->peer-id` Mapping Invariants
;; =============================================================================

(deftest relay-url-to-peer-id-test
  (testing "maps canonical relay/validator URLs and bare peer IDs cleanly"
    (is (= "ns1" (browser/relay-url->peer-id "https://ns1.bitecho.org")))
    (is (= "ns2" (browser/relay-url->peer-id "https://ns2.bitecho.org/")))
    (is (= "ns3" (browser/relay-url->peer-id "http://ns3.bitecho.org:8080/statusz")))
    (is (= "node1" (browser/relay-url->peer-id "https://node1.bitecho.org")))
    (is (= "ns1" (browser/relay-url->peer-id "ns1")))
    (is (= "node3" (browser/relay-url->peer-id :node3)))
    (is (nil? (browser/relay-url->peer-id "https://bitecho.org")))
    (is (nil? (browser/relay-url->peer-id "")))
    (is (nil? (browser/relay-url->peer-id nil))))

  (testing "generative: any known peer ID wrapped in a URL round-trips to itself"
    (let [res (tc/quick-check
               100
               (prop/for-all [pid gen-peer-id
                              scheme (gen/elements ["https://" "http://"])
                              suffix (gen/elements ["" "/" "/statusz" ":443/statusz"])]
                             (= pid (browser/relay-url->peer-id (str scheme pid ".bitecho.org" suffix)))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Generative `choose-chain-state-transport` Invariants
;; =============================================================================

(deftest choose-chain-state-transport-generative-test
  (testing "explicit :relay-only? always chooses :http with zero false fallback alarms"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-open-peers
                              wire-failed? gen/boolean
                              preferred (gen/one-of [(gen/return nil) gen-peer-id])]
                             (let [decision (browser/choose-chain-state-transport
                                             {:open-peers open-peers
                                              :relay-only? true
                                              :wire-failed? wire-failed?
                                              :preferred-peer-id preferred})]
                               (and (= :http (:transport decision))
                                    (false? (:fallback? decision))
                                    (nil? (:diagnose decision))))))]
      (is (:pass? res) (pr-str res))))

  (testing "when wire is open and not failed and not relay-only, always chooses :wire and prefers infra ns1..ns3 ahead of node1..node3"
    (let [infra-peers #{"ns1" "ns2" "ns3"}
          res (tc/quick-check
               100
               (prop/for-all [open-peers gen-nonempty-open-peers
                              preferred (gen/one-of [(gen/return nil) gen-peer-id])]
                             (let [decision (browser/choose-chain-state-transport
                                             {:open-peers open-peers
                                              :relay-only? false
                                              :wire-failed? false
                                              :preferred-peer-id preferred})
                                   open-infra (set (filter infra-peers open-peers))]
                               (and (= :wire (:transport decision))
                                    (contains? open-peers (:peer-id decision))
                                    (if (seq open-infra)
                                      (and (contains? open-infra (:peer-id decision))
                                           (if (contains? open-infra preferred)
                                             (= preferred (:peer-id decision))
                                             true))
                                      (if (contains? open-peers preferred)
                                        (= preferred (:peer-id decision))
                                        true))
                                    (false? (:fallback? decision))
                                    (nil? (:diagnose decision))))))]
      (is (:pass? res) (pr-str res))))

  (testing "when wire is closed or failed (and not relay-only), falls back to :http with counted :diagnose"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-open-peers
                              wire-failed? gen/boolean]
                             (if (and (seq open-peers) (not wire-failed?))
                               true
                               (let [decision (browser/choose-chain-state-transport
                                               {:open-peers open-peers
                                                :relay-only? false
                                                :wire-failed? wire-failed?
                                                :cause (when wire-failed? :rpc-timeout)})]
                                 (and (= :http (:transport decision))
                                      (true? (:fallback? decision))
                                      (= :diagnose (get-in decision [:diagnose :effect]))
                                      (= :chain-state-http-fallback (get-in decision [:diagnose :reason])))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 3. Generative `choose-statusz-transport` Invariants
;; =============================================================================

(deftest choose-statusz-transport-generative-test
  (testing "explicit :relay-only? always chooses :http with zero false fallback alarms"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-open-peers
                              target (gen/one-of [(gen/return nil) gen-peer-id])
                              wire-failed? gen/boolean]
                             (let [decision (browser/choose-statusz-transport
                                             {:open-peers open-peers
                                              :target-peer-id target
                                              :relay-only? true
                                              :wire-failed? wire-failed?})]
                               (and (= :http (:transport decision))
                                    (false? (:fallback? decision))
                                    (nil? (:diagnose decision))))))]
      (is (:pass? res) (pr-str res))))

  (testing "targets exact open peer over :wire; never silently substitutes a different peer for an explicit target"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-open-peers
                              target gen-peer-id
                              wire-failed? gen/boolean]
                             (let [decision (browser/choose-statusz-transport
                                             {:open-peers open-peers
                                              :target-peer-id target
                                              :relay-only? false
                                              :wire-failed? wire-failed?})]
                               (if (and (contains? open-peers target) (not wire-failed?))
                                 (and (= :wire (:transport decision))
                                      (= target (:peer-id decision))
                                      (false? (:fallback? decision))
                                      (nil? (:diagnose decision)))
                                 (and (= :http (:transport decision))
                                      (true? (:fallback? decision))
                                      (= :diagnose (get-in decision [:diagnose :effect]))
                                      (= :statusz-http-fallback (get-in decision [:diagnose :reason]))
                                      (= target (get-in decision [:diagnose :target-peer-id])))))))]
      (is (:pass? res) (pr-str res))))

  (testing "when target-peer-id is nil and open-peers is non-empty, picks an open peer over :wire"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-nonempty-open-peers]
                             (let [decision (browser/choose-statusz-transport
                                             {:open-peers open-peers
                                              :target-peer-id nil
                                              :relay-only? false
                                              :wire-failed? false})]
                               (and (= :wire (:transport decision))
                                    (contains? open-peers (:peer-id decision))
                                    (false? (:fallback? decision))
                                    (nil? (:diagnose decision))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 4. Pure `:rpc-req` Frame Builders
;; =============================================================================

(deftest rpc-request-builders-test
  (testing "build-chain-state-rpc-req builds canonical :rpc-req frame"
    (let [req (browser/build-chain-state-rpc-req "req-1" "aabbcc" "nonce-9")]
      (is (= :rpc-req (:type req)))
      (is (= "req-1" (:req-id req)))
      (is (= :chain-state (:op req)))
      (is (= {:pubkey "aabbcc" :nonce "nonce-9"} (:payload req)))))

  (testing "build-statusz-rpc-req builds canonical :rpc-req frame"
    (let [req (browser/build-statusz-rpc-req "req-2")]
      (is (= :rpc-req (:type req)))
      (is (= "req-2" (:req-id req)))
      (is (= :statusz (:op req)))
      (is (= {} (:payload req)))))

  (testing "sign-wire-rpc-envelope produces Ed25519-authenticated :agent-event accepted by unwrap-authenticated-agent-event"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public-key kp))
          priv (:private-key kp)
          cs-req (browser/build-chain-state-rpc-req "cs-1" pub-hex "nonce-42")
          stz-req (browser/build-statusz-rpc-req "stz-1")
          cs-signed (browser/sign-wire-rpc-envelope cs-req pub-hex priv)
          stz-signed (browser/sign-wire-rpc-envelope stz-req pub-hex priv)
          cs-wire (fressian/decode-wire (fressian/encode-wire cs-signed))
          stz-wire (fressian/decode-wire (fressian/encode-wire stz-signed))
          cs-unwrapped (core-mesh/unwrap-authenticated-agent-event cs-wire)
          stz-unwrapped (core-mesh/unwrap-authenticated-agent-event stz-wire)]
      (is (nil? (browser/sign-wire-rpc-envelope stz-req pub-hex nil))
          "missing privkey must fail closed returning nil")
      (is (nil? (core-mesh/unwrap-authenticated-agent-event (fressian/decode-wire (fressian/encode-wire stz-req))))
          "unsigned raw :rpc-req is rejected by full-node envelope auth")
      (is (= :rpc-req (:type cs-unwrapped)))
      (is (= :chain-state (:op cs-unwrapped)))
      (is (= "cs-1" (:req-id cs-unwrapped)))
      (is (= {:pubkey pub-hex :nonce "nonce-42"} (:payload cs-unwrapped)))
      (is (= pub-hex (:sender cs-unwrapped)))
      (is (= :rpc-req (:type stz-unwrapped)))
      (is (= :statusz (:op stz-unwrapped)))
      (is (= "stz-1" (:req-id stz-unwrapped)))
      (is (= pub-hex (:sender stz-unwrapped))))))

;; =============================================================================
;; 5. Full-Node & Browser Wiring Verification
;; =============================================================================

(deftest fullnode-and-browser-wiring-test
  (let [full-src (slurp "src/bitecho/full_node_main.cljs")
        http-src (slurp "src/bitecho/shell/http.clj")
        browser-src (slurp "src/bitecho/browser_main.cljs")]
    (testing "full_node_main.cljs wires :statusz RPC handler and async :chain-state snapshots over wire"
      (is (str/includes? full-src ":statusz")
          "full_node_main.cljs must register :statusz handler in RPC ctx")
      (is (re-find #"\(= \(:op unwrapped\) :chain-state\)" full-src)
          "full_node_main.cljs wire RPC handler must support async :chain-state snapshot aggregation"))

    (testing "shell/http.clj registers :statusz handler in JVM RPC ctx"
      (is (re-find #":statusz\s+\(fn" http-src)
          "shell/http.clj build-jvm-rpc-ctx must register :statusz handler"))

    (testing "browser_main.cljs wires wire-first chain-state, queryStatusz, signed :rpc-req, and :rpc-res correlation"
      (is (str/includes? browser-src "browser/sign-wire-rpc-envelope")
          "browser_main.cljs send-wire-rpc! must sign outbound :rpc-req envelopes")
      (is (str/includes? browser-src "browser/choose-chain-state-transport")
          "browser_main.cljs must route chain-state through choose-chain-state-transport")
      (is (str/includes? browser-src "browser/choose-statusz-transport")
          "browser_main.cljs must route statusz through choose-statusz-transport")
      (is (str/includes? browser-src ":rpc-res")
          "browser_main.cljs must handle incoming :rpc-res frames on WebRTC DataChannels")
      (is (str/includes? browser-src "\"queryStatusz\"")
          "browser_main.cljs must export queryStatusz on BitechoLightNode"))))
