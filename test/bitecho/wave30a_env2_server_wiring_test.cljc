(ns bitecho.wave30a-env2-server-wiring-test
  "Wave 30A (Stage C Preflight W1/W2/W5) Strict TDD tests for server-side Envelope v2
   outbound/inbound wiring, N-1 fallback, CLI > config-pointer precedence, and /statusz
   live counters across `server_shared.cljc`, `full_node_main.cljs`, and `shell/http.clj`.
   Strictly default-OFF (`env2_emit=false`, `env2_pin_persist=false`, `env2_pin_enforce=false`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defonce ^:private test-ed-kp
  (let [seed #?(:clj (byte-array (map unchecked-byte (range 1 33)))
                :cljs (js/Uint8Array. (clj->js (vec (range 1 33)))))]
    (crypto/pure-ed25519-keypair seed)))

(defonce ^:private test-ed-pub-hex
  (str/lower-case (basalt/bytes->hex (:public test-ed-kp))))

(defonce ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(defonce ^:private test-dsa-kp
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        derived (principal/derive-principal-id :mldsa65 (:public-key kp))]
    (assoc kp :principal-id (:principal-id derived))))

(def ^:private test-identity-with-mldsa
  {:pubkey-hex test-ed-pub-hex
   :privkey-bytes test-ed-priv-bytes
   :principal-id (:principal-id test-dsa-kp)
   :mldsa65-keypair {:public-key (:public-key test-dsa-kp)
                     :private-key (:private-key test-dsa-kp)
                     :principal-id (:principal-id test-dsa-kp)}})

(def ^:private test-identity-legacy-ed25519
  {:pubkey-hex test-ed-pub-hex
   :privkey-bytes test-ed-priv-bytes})

(def ^:private gen-peer-id
  (gen/fmap #(str "echp1peer" %) (gen/such-that seq gen/string-alphanumeric)))

(def ^:private gen-sample-event
  (gen/fmap
   (fn [[req-suffix ep]]
     {:type :rpc-req
      :req-id (str "val-tel-" req-suffix)
      :op :pointer-put
      :subnet-id "bitecho.org/infra"
      :payload {:path (str "telemetry/node-" req-suffix "/digest.edn")
                :seq (inc (long ep))}
      :epoch (inc (long ep))})
   (gen/tuple (gen/such-that seq gen/string-alphanumeric)
              (gen/large-integer* {:min 1 :max 500000}))))

(defspec ^{:doc "Default-OFF invariant: without explicit opt-in, server always emits v1 with 0 env2 tx/fallback counts and all holds OFF."}
  prop-default-off-never-emits-v2 20
  (prop/for-all [ev gen-sample-event
                 peer-id gen-peer-id]
                (let [wrap-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt {}
                                  :live-state {}
                                  :cfg {}
                                  :identity test-identity-with-mldsa
                                  :peer-id peer-id
                                  :peer-supports-v2? true
                                  :env2-metrics (server-shared/init-server-env2-metrics)
                                  :epoch (:epoch ev)})
                      res (server-shared/wrap-server-agent-event-and-track
                           ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)
                      m (server-shared/record-server-env2-metric
                         (server-shared/init-server-env2-metrics) (:metric-event res))
                      sz (server-shared/server-env2-metrics->statusz-map m)]
                  (and (false? (:envelope-v2-emit? wrap-opts))
                       (false? (:envelope-v2-pin-enforce? wrap-opts))
                       (false? (:envelope-v2-pin-persist? wrap-opts))
                       (= :v1 (:wire-version res))
                       (nil? (:metric-event res))
                       (zero? (get sz "env2_tx_count"))
                       (zero? (get sz "env2_fallback_v1_count"))))))

(defspec ^{:doc "Rollback precedence: explicit CLI --envelope-v2-emit=false ALWAYS beats live config-pointer :domains :envelope-v2 {:envelope-v2-emit? true}."}
  prop-explicit-cli-false-beats-config-pointer-true 20
  (prop/for-all [ev gen-sample-event
                 peer-id gen-peer-id]
                (let [rt {:envelope-v2-emit? false
                          :explicit-cli-keys #{:envelope-v2-emit?}}
                      live-st {:config {:domains {:envelope-v2 {:envelope-v2-emit? true}}}}
                      wrap-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt rt
                                  :live-state live-st
                                  :cfg {}
                                  :identity test-identity-with-mldsa
                                  :peer-id peer-id
                                  :peer-supports-v2? true
                                  :env2-metrics (server-shared/init-server-env2-metrics)
                                  :epoch (:epoch ev)})
                      res (server-shared/wrap-server-agent-event-and-track
                           ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)]
                  (and (false? (:envelope-v2-emit? wrap-opts))
                       (= :v1 (:wire-version res))
                       (nil? (:metric-event res))))))

(defspec ^{:doc "Opt-in v2 emission with unlocked ML-DSA-65 signer and v2-capable peer emits canonical v2 bytes, increments tx/rx counters, and records authenticated peer cap."}
  prop-opt-in-emits-canonical-v2-and-roundtrips 10
  (prop/for-all [ev gen-sample-event
                 peer-id gen-peer-id]
                (let [wrap-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt {:envelope-v2-emit? true
                                       :explicit-cli-keys #{:envelope-v2-emit?}}
                                  :live-state {}
                                  :cfg {}
                                  :identity test-identity-with-mldsa
                                  :peer-id peer-id
                                  :peer-supports-v2? true
                                  :env2-metrics (server-shared/init-server-env2-metrics)
                                  :epoch (:epoch ev)})
                      tx-res (server-shared/wrap-server-agent-event-and-track
                              ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)
                      m1 (server-shared/record-server-env2-metric
                          (server-shared/init-server-env2-metrics) (:metric-event tx-res))
                      rx-res (server-shared/unwrap-server-agent-event-and-track
                              (:wire-bytes tx-res)
                              (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
                      m2 (server-shared/record-server-env2-metric m1 (:metric-event rx-res))
                      sz (server-shared/server-env2-metrics->statusz-map m2)
                      sender-id (get-in rx-res [:unwrapped :sender])]
                  (and (= :v2 (:wire-version tx-res))
                       (= 2 (get-in tx-res [:envelope :v]))
                       (fressian/bytes? (:wire-bytes tx-res))
                       (= :v2 (:wire-version rx-res))
                       (map? (:unwrapped rx-res))
                       (= 2 (get-in rx-res [:unwrapped :envelope-version]))
                       (= (:principal-id test-dsa-kp) sender-id)
                       (= 1 (get sz "env2_tx_count"))
                       (= 1 (get sz "env2_rx_count"))
                       (= 0 (get sz "env2_fallback_v1_count"))
                       (= 0 (get sz "env2_rejected_count"))
           ;; Authenticated inbound v2 records peer capability in memory (zero pin persist)
                       (= {:min-v 1 :max-v 2}
                          (get-in m2 [:env2-peer-caps (str/lower-case (str/trim sender-id))]))))))

(defspec ^{:doc "N-1 safety: opt-in emit=true degrades deterministically to v1 with counted fallback & Rule 5 diagnose for unknown/v1 peers or legacy Ed25519-only signers."}
  prop-n-minus-1-fallback-counted-and-diagnosed 15
  (prop/for-all [ev gen-sample-event
                 peer-id gen-peer-id
                 missing-signer? gen/boolean]
                (let [ident (if missing-signer? test-identity-legacy-ed25519 test-identity-with-mldsa)
                      peer-v2? (boolean missing-signer?)
                      wrap-opts (server-shared/build-server-env2-wrap-opts
                                 {:rt {:envelope-v2-emit? true
                                       :explicit-cli-keys #{:envelope-v2-emit?}}
                                  :live-state {}
                                  :cfg {}
                                  :identity ident
                                  :peer-id peer-id
                                  :peer-supports-v2? peer-v2?
                                  :env2-metrics (server-shared/init-server-env2-metrics)
                                  :epoch (:epoch ev)})
                      res (server-shared/wrap-server-agent-event-and-track
                           ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)
                      m (server-shared/record-server-env2-metric
                         (server-shared/init-server-env2-metrics) (:metric-event res))
                      sz (server-shared/server-env2-metrics->statusz-map m)]
                  (and (= :v1 (:wire-version res))
                       (= :fallback-v1 (get-in res [:metric-event :type]))
                       (= :fx/diagnose (get-in res [:diagnose :fx/type]))
                       (= 0 (get sz "env2_tx_count"))
                       (= 1 (get sz "env2_fallback_v1_count"))))))

(deftest test-inbound-v2-rejections-and-statusz-formatting
  (testing "Tampered v2 envelope & wire-bounds-exceeded increment env2_rejected_count without polluting peer-caps"
    (let [ev {:type :rpc-req
              :req-id "val-tel-tamper-1"
              :op :pointer-put
              :subnet-id "bitecho.org/infra"
              :payload {:path "telemetry/node1/digest.edn" :seq 42}
              :epoch 42}
          wrap-opts (server-shared/build-server-env2-wrap-opts
                     {:rt {:envelope-v2-emit? true :explicit-cli-keys #{:envelope-v2-emit?}}
                      :identity test-identity-with-mldsa
                      :peer-id "ns1.bitecho.org"
                      :peer-supports-v2? true
                      :epoch 42})
          tx-res (server-shared/wrap-server-agent-event-and-track
                  ev test-ed-pub-hex test-ed-priv-bytes nil wrap-opts)
          tampered (assoc-in (:envelope tx-res) [:body :payload :seq] 999999)
          tampered-bytes (core-mesh/encode-agent-envelope-wire tampered)
          rx-tampered (server-shared/unwrap-server-agent-event-and-track
                       tampered-bytes (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
          m1 (server-shared/record-server-env2-metric
              (server-shared/init-server-env2-metrics) (:metric-event rx-tampered))
          ;; Simulate backref and sign-failed and wire-bounds metric events
          m2 (-> m1
                 (server-shared/record-server-env2-metric {:type :rejected-v2 :error :env2-forbidden-wire-backref})
                 (server-shared/record-server-env2-metric {:type :rejected-v2 :error :wire-bounds-exceeded})
                 (server-shared/record-server-env2-metric {:type :fallback-v1 :reason :env2-sign-failed}))
          sz (server-shared/server-env2-metrics->statusz-map m2)
          txt (server-shared/format-validator-env2-statusz-suffix m2)]
      (is (nil? (:unwrapped rx-tampered)))
      (is (= :rejected-v2 (get-in rx-tampered [:metric-event :type])))
      (is (empty? (:env2-peer-caps m2)))
      (is (= 3 (get sz "env2_rejected_count")))
      (is (= 1 (get sz "env2_forbidden_wire_backref")))
      (is (= 1 (get sz "wire_bounds_exceeded")))
      (is (= 1 (get sz "env2_sign_failed")))
      (is (= 1 (get sz "env2_fallback_v1_count")))
      (is (str/includes? txt "env2_tx_count=0"))
      (is (str/includes? txt "env2_rx_count=0"))
      (is (str/includes? txt "env2_fallback_v1_count=1"))
      (is (str/includes? txt "env2_rejected_count=3"))
      (is (str/includes? txt "env2_forbidden_wire_backref=1"))
      (is (str/includes? txt "env2_sign_failed=1"))
      (is (str/includes? txt "wire_bounds_exceeded=1")))))

(deftest test-production-shape-hostname-and-node-id-peer-cap-resolution
  (testing "Axiom M1 regression: production-shaped hostname (ns1.bitecho.org) & node-id (node1) resolve to rx-v2 learned principal-id with NO :peer-supports-v2?"
    (let [ev {:type :rpc-req
              :req-id "val-tel-prod-shape-1"
              :op :pointer-put
              :subnet-id "bitecho.org/infra"
              :payload {:path "telemetry/node1/digest.edn" :seq 99}
              :epoch 99}
          ;; Step 1: Produce a genuine signed v2 frame from test-dsa-kp and learn its cap via rx-v2
          seed-opts (server-shared/build-server-env2-wrap-opts
                     {:rt {:envelope-v2-emit? true :explicit-cli-keys #{:envelope-v2-emit?}}
                      :identity test-identity-with-mldsa
                      :peer-id "bootstrap-seed"
                      :peer-supports-v2? true
                      :epoch 99})
          seed-tx (server-shared/wrap-server-agent-event-and-track
                   ev test-ed-pub-hex test-ed-priv-bytes nil seed-opts)
          rx-res (server-shared/unwrap-server-agent-event-and-track
                  (:wire-bytes seed-tx) (server-shared/build-agent-unwrap-opts {:envelope-v2-read? true}))
          learned-metrics (server-shared/record-server-env2-metric
                           (server-shared/init-server-env2-metrics) (:metric-event rx-res))
          target-pid (:principal-id test-dsa-kp)

          ;; Case A: Validator telemetry passing hostname "ns1.bitecho.org" with NO :peer-supports-v2?
          cfg-a {:envelope-v2-emit? true
                 :explicit-cli-keys #{:envelope-v2-emit?}
                 :nodes {:ns1 {:host "ns1.bitecho.org" :principal-id target-pid}}}
          opts-a (server-shared/build-server-env2-wrap-opts
                  {:rt cfg-a :cfg cfg-a :identity test-identity-with-mldsa
                   :peer-id "ns1.bitecho.org" :env2-metrics learned-metrics :epoch 99})
          tx-a (server-shared/wrap-server-agent-event-and-track
                ev test-ed-pub-hex test-ed-priv-bytes nil opts-a)
          m-a (server-shared/record-server-env2-metric learned-metrics (:metric-event tx-a))

          ;; Case B: JVM HTTP bridge passing "node1" with :validator-keys in live-state and NO :peer-supports-v2?
          cfg-b {:envelope-v2-emit? true :explicit-cli-keys #{:envelope-v2-emit?}}
          live-b {:validator-keys {"node1" {:principal-id target-pid}}}
          opts-b (server-shared/build-server-env2-wrap-opts
                  {:rt cfg-b :cfg cfg-b :live-state live-b :identity test-identity-with-mldsa
                   :peer-id "node1" :env2-metrics learned-metrics :epoch 99})
          tx-b (server-shared/wrap-server-agent-event-and-track
                ev test-ed-pub-hex test-ed-priv-bytes nil opts-b)
          m-b (server-shared/record-server-env2-metric learned-metrics (:metric-event tx-b))

          ;; Case C: Unknown destination "ns9.bitecho.org" with NO :peer-supports-v2? -> counted v1 fallback
          opts-c (server-shared/build-server-env2-wrap-opts
                  {:rt cfg-a :cfg cfg-a :identity test-identity-with-mldsa
                   :peer-id "ns9.bitecho.org" :env2-metrics learned-metrics :epoch 99})
          tx-c (server-shared/wrap-server-agent-event-and-track
                ev test-ed-pub-hex test-ed-priv-bytes nil opts-c)
          m-c (server-shared/record-server-env2-metric learned-metrics (:metric-event tx-c))]
      (is (nil? (:peer-supports-v2? opts-a)))
      (is (= target-pid (:peer-id opts-a)))
      (is (= :v2 (:wire-version tx-a)))
      (is (= 1 (get (server-shared/server-env2-metrics->statusz-map m-a) "env2_tx_count")))
      (is (= 0 (get (server-shared/server-env2-metrics->statusz-map m-a) "env2_fallback_v1_count")))
      (is (nil? (:peer-supports-v2? opts-b)))
      (is (= target-pid (:peer-id opts-b)))
      (is (= :v2 (:wire-version tx-b)))
      (is (= 1 (get (server-shared/server-env2-metrics->statusz-map m-b) "env2_tx_count")))
      (is (= :v1 (:wire-version tx-c)))
      (is (= :fx/diagnose (get-in tx-c [:diagnose :fx/type])))
      (is (= 1 (get (server-shared/server-env2-metrics->statusz-map m-c) "env2_fallback_v1_count"))))))

#?(:clj
   (deftest test-wave30a-static-northstar-ratchets
     (let [fnm (slurp "src/bitecho/full_node_main.cljs")
           http (slurp "src/bitecho/shell/http.clj")
           shared (slurp "src/bitecho/shell/server_shared.cljc")]
       (testing "server_shared.cljc stays 100% browser-safe (0 node:* imports, 0 atoms)"
         (is (not (re-find #"node:" shared)))
         (is (zero? (count (re-seq #"\(atom\s" shared)))))
       (testing "0 new atoms added to shell/http.clj (stays <= 4)"
         (is (<= (count (re-seq #"\(atom\s" http)) 4)))
       (testing "full_node_main.cljs & shell/http.clj wire server-shared env2 helpers and /statusz counters"
         (is (str/includes? fnm "server-shared/wrap-server-agent-event-and-track"))
         (is (str/includes? fnm "server-shared/unwrap-server-agent-event-and-track"))
         (is (or (str/includes? fnm "server-shared/server-env2-metrics->statusz-map")
                 (and (str/includes? fnm "server-shared/build-full-node-statusz-payload")
                      (str/includes? shared "server-env2-metrics->statusz-map"))))
         (is (str/includes? fnm "server-shared/format-validator-env2-statusz-suffix"))
         (is (str/includes? http "server-shared/wrap-server-agent-event-and-track"))
         (is (or (str/includes? http "server-shared/unwrap-server-agent-event-and-track")
                 (and (str/includes? http "server-shared/forward-colocated-validator-envelope!")
                      (str/includes? shared "unwrap-server-agent-event-and-track"))))
         (is (str/includes? http "server-shared/server-env2-metrics->statusz-map"))
         (is (str/includes? http "server-shared/format-validator-env2-statusz-suffix"))
         (is (not (str/includes? fnm "(core-mesh/wrap-agent-event b-req auth-pub auth-priv)")))
         (is (not (str/includes? fnm "(core-mesh/wrap-agent-event p-req auth-pub auth-priv)")))))))
