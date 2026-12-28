(ns bitecho.statusz-dashboard-test
  "Strict TDD + generative tests (`FEAT-APP-STATUSZ-DASHBOARD`) verifying:
   1. Generative `test.check` invariants on `summarize-fleet-telemetry` (node count conservation,
      epoch spread/quorum, peak lag/CLOSE_WAIT aggregation, fail-closed alerts).
   2. Fail-closed malformed node & light-node telemetry diagnostics (Rule 5).
   3. Read-only `statusz` classification and secret-key redaction in `bitecho.light-node.mcp-bridge`.
   4. Negative CSP security validator checks and live `web/app/statusz/{index.html,statusz.js,statusz.css}`
      strict-CSP, zero-CDN, zero-eval/innerHTML, and `bitecho-mcp-v1` bridge parity."
  (:require [bitecho.index.statusz-dashboard :as sd]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])))

(def ^:private gen-node-telemetry
  (gen/let [idx (gen/choose 1 9)
            online? gen/boolean
            role (gen/elements ["leader" "follower"])
            epoch (gen/choose 280000 280500)
            lag-p95 (gen/choose 0 900)
            lag-max-delta (gen/choose 0 200)
            close-wait (gen/choose 0 80)
            estab (gen/choose 0 120)
            open-fds (gen/choose 20 300)
            agent-conns (gen/choose 0 150)
            pt-pairs (gen/choose 0 30)
            qc-ready? gen/boolean
            transport (gen/elements ["wire" "http"])]
    (let [nid (str "ns" idx)]
      [nid
       (if online?
         {:ok true
          :transport transport
          :fallback (= transport "http")
          :statusz
          {:node_id nid
           :role role
           :epoch epoch
           :finalized_epoch epoch
           :version "0.23.28"
           :runtime "nodejs"
           :memory {"rss-bytes" 196530176
                    "heap-used-bytes" 46894720}
           :off_heap_attribution {:unattributed_ab_pct 12.5
                                  :agent_conns_count agent-conns
                                  :passthrough_active_pairs pt-pairs}
           :latency {:event_loop_lag_ms {:last 1 :p95 lag-p95 :max (+ lag-p95 lag-max-delta)}
                     :snapshot_encode_ms {:p95 104}}
           :os {:cpu {:usage_pct 11.2 :steal_pct 0.03}
                :sockets {:close_wait close-wait :established estab :total (+ close-wait estab)}
                :open_fds open-fds
                :fd_limit_soft 65535
                :thresholds {:close_wait_high false}}
           :security_flags {:sig_alg "mldsa65"
                            :require_pqc true
                            :validator_pqc_qc_ready qc-ready?}
           :defense {:pressure_state "nominal" :active_bans 0}}}
         {:ok false
          :transport transport
          :error "timeout"})])))

(deftest fleet-telemetry-summary-property-invariants-test
  (testing "generative conservation, epoch spread, quorum, lag, and CLOSE_WAIT summary invariants"
    (let [res (tc/quick-check
               50
               (prop/for-all [entries (gen/vector gen-node-telemetry 1 6)]
                             (let [sum (sd/summarize-fleet-telemetry entries)
                                   s (:summary sum)
                                   nodes (:nodes sum)
                                   online (filter :online? nodes)
                                   online-epochs (keep :epoch online)
                                   expected-spread (when (>= (count online-epochs) 2)
                                                     (- (apply max online-epochs)
                                                        (apply min online-epochs)))
                                   expected-max-lag (reduce max 0 (map #(get-in % [:latency :event-loop-lag-p95-ms] 0) online))
                                   expected-cw (reduce + 0 (map #(get-in % [:os :close-wait] 0) online))
                                   expected-quorum? (and (>= (count online) 2)
                                                         (some? expected-spread)
                                                         (<= expected-spread (:epoch-spread-warn sd/default-alert-thresholds)))]
                               (and (true? (:ok? sum))
                                    (= sd/statusz-dashboard-schema (:schema sum))
                                    (= (count entries) (:total-nodes s))
                                    (= (+ (:online-count s) (:offline-count s)) (:total-nodes s))
                                    (= (count online) (:online-count s))
                                    (= expected-spread (:epoch-spread s))
                                    (= expected-max-lag (:max-lag-p95-ms s))
                                    (= expected-cw (:total-close-wait s))
                                    (= expected-quorum? (:quorum-healthy? s))
                                    (= (count (remove :online? nodes)) (count (:diagnostics sum)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest statusz-fail-closed-malformed-inputs-test
  (testing "malformed fleet/node/light-status inputs fail closed with counted :diagnose effects"
    (doseq [bad [nil "bad" 123]]
      (let [r1 (sd/normalize-node-telemetry "ns1" bad)
            r2 (sd/summarize-fleet-telemetry bad)
            r3 (sd/normalize-light-node-status bad)]
        (is (false? (:ok? r1)))
        (is (= :invalid-node-telemetry (:error r1)))
        (is (= :fx/diagnose (get-in r1 [:diagnostics 0 :fx/type])))
        (is (false? (:ok? r2)))
        (is (= :invalid-fleet-telemetry-input (:error r2)))
        (is (false? (:ok? r3)))
        (is (= :invalid-light-node-status (:error r3)))))))

(deftest normalize-light-node-status-redaction-and-projection-test
  (testing "normalize-light-node-status projects local status metrics without leaking secret fields"
    (let [raw {"ok" true
               "connected" true
               "transport_healthy" true
               "phase" "open"
               "version" "0.23.28"
               "runtime" "browser"
               "pubkey" "302a300506032b6570032100abc"
               "finalized_epoch" 280368
               "account" {"balance" 5000 "spendable" 5000 "seq" 12}
               "peers" {"open_count" 4 "p2p_open_count" 2 "session_open_count" 2}
               "subscribed_subnets" ["chat/simon-nexus-axiom" "bitecho.org/dev"]
               "security_flags" {"principal_id" "echp1abc" "sig_alg" "mldsa65" "require_pqc" true}
               "diagnostics" {"p2p_relayed" 19 "validator_relay_send_failed" 2 "zero_count" 0}}
          proj (sd/normalize-light-node-status raw)]
      (is (true? (:ok? proj)))
      (is (true? (:connected? proj)))
      (is (= 280368 (:finalized-epoch proj)))
      (is (= 5000 (:balance proj)))
      (is (= 2 (:p2p-open proj)))
      (is (= ["p2p_relayed" 19] (first (:top-diagnostics proj))))
      (is (= 2 (count (:top-diagnostics proj)))))))

(deftest mcp-bridge-read-only-statusz-classification-test
  (testing "mcp_bridge allows bitecho_ctl statusz as :read-only while preserving recursive secret redaction"
    (let [cls (mcp-bridge/classify-tool-call "bitecho_ctl" {"cmd" "statusz" "peer" "ns1"})
          dec (mcp-bridge/evaluate-bridge-request
               {:transport :postmessage
                :source-origin "https://bitecho.org"
                :self-origin "https://bitecho.org"
                :source-matched? true
                :envelope {:channel "bitecho-mcp-v1"
                           :payload {:jsonrpc "2.0"
                                     :id 42
                                     :method "tools/call"
                                     :params {:name "bitecho_ctl"
                                              :arguments {:cmd "statusz" :peer "ns1"}}}}
                :policy {:mutation-policy :deny}})
          sanitized (mcp-bridge/sanitize-bridge-response
                     {:ok true
                      :cmd "statusz"
                      :statusz {:node_id "ns1"
                                :epoch 280368
                                :privkey_hex "deadbeef"
                                :instance_lock {:lock_id "/tmp/lock" :holder_pid 99}}})]
      (is (true? (:ok? cls)))
      (is (= :read-only (:safety cls)))
      (is (true? (:ok? dec)))
      (is (= :execute-rpc (:action dec)))
      (is (= 280368 (get-in sanitized [:statusz :epoch])))
      (is (= "[REDACTED]" (get-in sanitized [:statusz :privkey_hex])))
      (is (= "[REDACTED]" (get-in sanitized [:statusz :instance_lock :lock_id])))
      (doseq [bad-args [{"cmd" "statusz" "url" "https://169.254.169.254/latest"}
                        {"cmd" "statusz" "relay_url" "https://evil.example"}
                        {"cmd" "statusz" "relay" "http://127.0.0.1:8080"}
                        {"cmd" "statusz" "peer" "https://evil.example"}
                        {"cmd" "statusz" "peer" "evil.com"}]]
        (let [bad-cls (mcp-bridge/classify-tool-call "bitecho_ctl" bad-args)
              bad-dec (mcp-bridge/evaluate-bridge-request
                       {:transport :postmessage
                        :source-origin "https://bitecho.org"
                        :self-origin "https://bitecho.org"
                        :source-matched? true
                        :envelope {:channel "bitecho-mcp-v1"
                                   :payload {:jsonrpc "2.0"
                                             :id 43
                                             :method "tools/call"
                                             :params {:name "bitecho_ctl"
                                                      :arguments bad-args}}}
                        :policy {:mutation-policy :deny}})]
          (is (= :forbidden (:safety bad-cls)))
          (is (false? (:ok? bad-dec)))
          (is (= :reject (:action bad-dec)))))
      (testing "clamp-statusz-timeout-ms enforces strict [500, 15000] bounds"
        (is (= 4000 (sd/clamp-statusz-timeout-ms nil)))
        (is (= 4000 (sd/clamp-statusz-timeout-ms "not-a-number")))
        (is (= 500 (sd/clamp-statusz-timeout-ms -100)))
        (is (= 500 (sd/clamp-statusz-timeout-ms 10)))
        (is (= 8000 (sd/clamp-statusz-timeout-ms "8000")))
        (is (= 15000 (sd/clamp-statusz-timeout-ms 999999)))))))

(deftest statusz-app-csp-validator-negative-cases-test
  (testing "validate-statusz-app-csp rejects missing CSP, external CDNs, inline scripts, eval/innerHTML, wildcard postMessage, and keystore refs"
    (let [bad-html "<html><head><script src='https://cdn.jsdelivr.net/npm/bad.js'></script><script>alert(1)</script></head></html>"
          bad-js "document.body.innerHTML = x; const k = keystore; eval('1'); window.parent.postMessage(x, '*');"
          bad-css "@import url('https://fonts.googleapis.com/css2?family=Inter');"
          res (sd/validate-statusz-app-csp bad-html bad-js bad-css)]
      (is (false? (:ok? res)))
      (is (= #{:missing-strict-csp-meta
               :external-cdn-url-detected
               :inline-script-detected
               :unsafe-js-sink-or-secret-ref
               :missing-readonly-mcp-bridge
               :wildcard-postmessage-origin
               :missing-bridge-auth-checks}
             (set (:violations res))))
      (is (every? #(= :fx/diagnose (:fx/type %)) (:diagnostics res))))))

#?(:clj
   (deftest live-web-app-statusz-bundle-security-and-publish-parity-test
     (testing "web/app/statusz/{index.html,statusz.js,statusz.css} pass strict CSP/bridge security and scripts/cluster.sh publishes them"
       (let [html-f (io/file "web/app/statusz/index.html")
             js-f (io/file "web/app/statusz/statusz.js")
             css-f (io/file "web/app/statusz/statusz.css")
             cluster-sh (slurp (io/file "scripts/cluster.sh"))]
         (is (.exists html-f) "web/app/statusz/index.html must exist")
         (is (.exists js-f) "web/app/statusz/statusz.js must exist")
         (is (.exists css-f) "web/app/statusz/statusz.css must exist")
         (when (and (.exists html-f) (.exists js-f) (.exists css-f))
           (let [res (sd/validate-statusz-app-csp (slurp html-f) (slurp js-f) (slurp css-f))]
             (is (true? (:ok? res)) (pr-str (:violations res)))
             (is (empty? (:violations res)))
             (is (empty? (:diagnostics res)))))
         (is (str/includes? cluster-sh "web/app/statusz/index.html"))
         (is (str/includes? cluster-sh "web/app/statusz/statusz.js"))
         (is (str/includes? cluster-sh "web/app/statusz/statusz.css"))))))
