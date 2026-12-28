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
                                      (= :fx/diagnose (get-in decision [:diagnose :fx/type]))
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
                                      (= :fx/diagnose (get-in decision [:diagnose :fx/type]))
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
      (is (= (:from cs-signed) (:sender cs-unwrapped)))
      (is (= :rpc-req (:type stz-unwrapped)))
      (is (= :statusz (:op stz-unwrapped)))
      (is (= "stz-1" (:req-id stz-unwrapped)))
      (is (= (:from stz-signed) (:sender stz-unwrapped))))))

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

    (testing "shell/http.clj wires :statusz-fn into shared rpc/server_ctx.cljc :statusz handler"
      (let [ctx-src (slurp "src/bitecho/rpc/server_ctx.cljc")]
        (is (re-find #":statusz-fn\s+\(fn" http-src)
            "shell/http.clj build-jvm-rpc-ctx must wire :statusz-fn")
        (is (str/includes? ctx-src ":statusz")
            "rpc/server_ctx.cljc must register :statusz handler")))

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
          "browser_main.cljs must export queryStatusz on BitechoLightNode")
      (is (str/includes? browser-src "browser/record-statusz-fallback-diagnostic")
          "browser_main.cljs query-statusz! must record fallback counter and last_statusz_fallback via pure helper")
      (is (str/includes? browser-src "browser/format-statusz-result")
          "browser_main.cljs query-statusz! must format wire/http results and fallback_cause via pure helper"))))

;; =============================================================================
;; 6. Generative `record-statusz-fallback-diagnostic` & `format-statusz-result`
;; =============================================================================

(def ^:private gen-fallback-cause
  (gen/elements [:target-peer-not-open :wire-rpc-failed :rpc-timeout "wire-rpc-failed" "target-peer-not-open"]))

(deftest record-statusz-fallback-diagnostic-generative-test
  (testing "nil diagnose leaves diagnostics untouched (zero false fallback alarms)"
    (let [res (tc/quick-check
               100
               (prop/for-all [init-cnt (gen/choose 0 50)]
                             (let [diags {:statusz-http-fallback init-cnt}
                                   out (browser/record-statusz-fallback-diagnostic diags nil)]
                               (= diags out))))]
      (is (:pass? res) (pr-str res))))

  (testing "any statusz fallback diagnose increments counter AND preserves last_statusz_fallback cause + target_peer_id"
    (let [res (tc/quick-check
               100
               (prop/for-all [init-cnt (gen/choose 0 50)
                              cause gen-fallback-cause
                              target (gen/one-of [(gen/return nil) gen-peer-id])]
                             (let [diag (cond-> {:effect :diagnose
                                                 :type :diagnose
                                                 :reason :statusz-http-fallback
                                                 :cause cause}
                                          (some? target) (assoc :target-peer-id target))
                                   out (browser/record-statusz-fallback-diagnostic
                                        {:statusz-http-fallback init-cnt}
                                        diag)
                                   expected-cause (if (keyword? cause) (name cause) (str cause))]
                               (and (= (inc init-cnt) (:statusz-http-fallback out))
                                    (= expected-cause (get-in out [:last_statusz_fallback :cause]))
                                    (= target (get-in out [:last_statusz_fallback :target_peer_id]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest format-statusz-result-generative-test
  (testing "wire and explicit relay-only http results omit fallback_cause and set fallback false"
    (let [res (tc/quick-check
               100
               (prop/for-all [transport (gen/elements ["wire" "http"])
                              epoch (gen/choose 1 1000000)]
                             (let [out (browser/format-statusz-result {:epoch epoch} transport nil)]
                               (and (true? (:ok out))
                                    (= transport (:transport out))
                                    (false? (:fallback out))
                                    (not (contains? out :fallback_cause))))))]
      (is (:pass? res) (pr-str res))))

  (testing "HTTP fallback results attach fallback true and canonical fallback_cause on BOTH no-open-peer and wire-failed paths"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-open-peers
                              target gen-peer-id
                              wire-failed? gen/boolean
                              epoch (gen/choose 1 1000000)]
                             (let [decision (browser/choose-statusz-transport
                                             {:open-peers open-peers
                                              :target-peer-id target
                                              :relay-only? false
                                              :wire-failed? wire-failed?})]
                               (if (= :wire (:transport decision))
                                 true
                                 (let [diag (:diagnose decision)
                                       ok-out (browser/format-statusz-result {:epoch epoch} "http" diag)
                                       err-out (browser/format-statusz-result {:ok false :error "HTTP 503"} "http" diag)
                                       expected-cause (if wire-failed? "wire-rpc-failed" "target-peer-not-open")]
                                   (and (true? (:ok ok-out))
                                        (= "http" (:transport ok-out))
                                        (true? (:fallback ok-out))
                                        (= expected-cause (:fallback_cause ok-out))
                                        (= target (:target_peer_id ok-out))
                                        (false? (:ok err-out))
                                        (= "http" (:transport err-out))
                                        (true? (:fallback err-out))
                                        (= expected-cause (:fallback_cause err-out))
                                        (= "HTTP 503" (:error err-out))))))))]
      (is (:pass? res) (pr-str res)))))

(deftest statusz-fallback-persistence-allowlist-test
  (testing "M1: allowed-persistence-key? and sanitize-state-for-persistence preserve statusz fallback diagnostics for getState()"
    (doseq [k [:statusz-http-fallback :chain-state-http-fallback
               :last_statusz_fallback :target_peer_id :cause]]
      (is (true? (browser/allowed-persistence-key? k))
          (str "expected allowed-persistence-key? true for " k)))
    (let [diags (browser/record-statusz-fallback-diagnostic
                 {:statusz-http-fallback 2}
                 {:effect :diagnose
                  :type :diagnose
                  :reason :statusz-http-fallback
                  :cause :target-peer-not-open
                  :target-peer-id "ns2"})
          sanitized (browser/sanitize-state-for-persistence {:light-state {:diagnostics diags}})]
      (is (= 3 (get-in sanitized [:light-state :diagnostics :statusz-http-fallback])))
      (is (= {:cause "target-peer-not-open" :target_peer_id "ns2"}
             (get-in sanitized [:light-state :diagnostics :last_statusz_fallback]))))))

;; =============================================================================
;; 7. `BitechoLightNode` Facade `queryStatusz` Export & Probe-Path Invariant
;; =============================================================================

(deftest light-node-facade-exposes-query-statusz-test
  (let [browser-src (slurp "src/bitecho/browser_main.cljs")
        build-script (slurp "scripts/build-browser-bundle.sh")
        facade-start (.indexOf browser-src "(defn build-light-node-api")
        facade-end (.indexOf browser-src "(def light-node-api" facade-start)
        facade-body (when (and (>= facade-start 0) (> facade-end facade-start))
                      (subs browser-src facade-start facade-end))]
    (testing "build-light-node-api explicitly exposes queryStatusz on the window.BitechoLightNode facade"
      (is (some? facade-body)
          "browser_main.cljs must define build-light-node-api before light-node-api")
      (is (and (some? facade-body)
               (boolean (re-find #"\"queryStatusz\"\s+query-statusz!" facade-body)))
          "build-light-node-api must attach \"queryStatusz\" -> query-statusz! on the BitechoLightNode facade"))
    (testing "build-browser-bundle.sh pure-browser :advanced smoke check verifies BitechoLightNode.queryStatusz"
      (is (str/includes? build-script "'queryStatusz'")
          "scripts/build-browser-bundle.sh must assert BitechoLightNode.queryStatusz is a function on the :advanced bundle")
      (is (str/includes? build-script "LN.queryStatusz")
          "scripts/build-browser-bundle.sh must invoke LN.queryStatusz on the :advanced bundle"))))

(deftest statusz-probe-badge-transport-generative-test
  (testing "when BitechoLightNode.queryStatusz is wired, Relay Pool Health badge transport is always wire or true fallback cause (never direct-fetch)"
    (let [res (tc/quick-check
               100
               (prop/for-all [open-peers gen-open-peers
                              target gen-peer-id
                              wire-failed? gen/boolean
                              epoch (gen/choose 1 1000000)]
                             (let [d1 (browser/choose-statusz-transport
                                       {:open-peers open-peers
                                        :target-peer-id target
                                        :relay-only? false})
                                   result (if (= :wire (:transport d1))
                                            (if wire-failed?
                                              (let [fb (browser/choose-statusz-transport
                                                        {:open-peers open-peers
                                                         :target-peer-id target
                                                         :relay-only? false
                                                         :wire-failed? true})]
                                                (browser/format-statusz-result {:epoch epoch} "http" (:diagnose fb)))
                                              (browser/format-statusz-result {:epoch epoch} "wire" nil))
                                            (browser/format-statusz-result {:epoch epoch} "http" (:diagnose d1)))
                                   badge-transport (:transport result)
                                   badge-cause (:fallback_cause result)]
                               (and (not= "direct-fetch" badge-cause)
                                    (if (and (contains? (set open-peers) target) (not wire-failed?))
                                      (and (= "wire" badge-transport) (nil? badge-cause))
                                      (and (= "http" badge-transport)
                                           (contains? #{"target-peer-not-open" "wire-rpc-failed"} badge-cause)))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 8. FOLLOWUP-BROWSER-WEBRTC-RPC-TIMEOUT-FALLBACK (Lumen seq 127)
;; =============================================================================

(deftest choose-statusz-transport-prefers-infra-aggregators-prop-test
  (testing "When target-peer-id is nil and any infra aggregator (ns1..ns3) is open alongside standalone validators (node1..node3), choose-statusz-transport prefers ns1..ns3"
    (let [infra-set #{"ns1" "ns2" "ns3"}
          res (tc/quick-check
               60
               (prop/for-all [open-peers gen-nonempty-open-peers]
                             (let [decision (browser/choose-statusz-transport
                                             {:open-peers open-peers
                                              :target-peer-id nil
                                              :relay-only? false
                                              :wire-failed? false})
                                   open-infra (set (filter infra-set open-peers))]
                               (and (= :wire (:transport decision))
                                    (if (seq open-infra)
                                      (= (first (sort open-infra)) (:peer-id decision))
                                      (= (first (sort open-peers)) (:peer-id decision))))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest standalone-validator-rpc-nil-guard-and-browser-trigger-wiring-test
  (testing "full_node_main.cljs nil-guards :epoch-atom in current-finalized-epoch, wraps :rpc-req dispatch in try/catch with :wire-rpc-dispatch-failed, and browser_main.cljs triggers chain-state RPC on infra aggregator open"
    (let [fnm (slurp "src/bitecho/full_node_main.cljs")
          bmain (slurp "src/bitecho/browser_main.cljs")]
      (is (str/includes? fnm "(when-let [ea (:epoch-atom rt)] @ea)"))
      (is (str/includes? fnm ":wire-rpc-dispatch-failed"))
      (is (str/includes? bmain "(contains? #{\"ns1\" \"ns2\" \"ns3\"} nid)")))))
