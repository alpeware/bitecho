(ns bitecho.d54-standalone-mcp-http-and-bun-test
  "Strict-TDD generative + wiring tests for ONBOARDING-DAVE-BUN-MCP
   (Standalone Streamable HTTP MCP server + Bun self-contained macOS executable)."
  (:require [bitecho.config.flags :as flags]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest validate-mcp-http-bind-generative-test
  (testing "accepts strictly loopback hosts with valid ports 0..65535"
    (let [res (tc/quick-check
               100
               (prop/for-all [host (gen/elements ["127.0.0.1" "::1" "localhost" " 127.0.0.1 " nil])
                              port (gen/choose 0 65535)]
                             (let [r (mcp/validate-mcp-http-bind host port)]
                               (and (:ok? r)
                                    (contains? #{"127.0.0.1" "::1" "localhost"} (:host r))
                                    (= port (:port r))
                                    (empty? (:effects r))))))]
      (is (:pass? res) (pr-str res))))

  (testing "fails closed with counted :diagnose on non-loopback hosts or out-of-range ports"
    (let [res (tc/quick-check
               100
               (prop/for-all [bad-host (gen/elements ["0.0.0.0" "::" "192.168.1.5" "10.0.0.1" "evil.example.com" "127.0.0.2"])
                              port (gen/choose 1 65535)]
                             (let [r (mcp/validate-mcp-http-bind bad-host port)]
                               (and (false? (:ok? r))
                                    (= :non-loopback-mcp-bind-rejected (:error r))
                                    (some #(= :non-loopback-mcp-bind-rejected (:reason %)) (:effects r))))))]
      (is (:pass? res) (pr-str res)))

    (let [neg (mcp/validate-mcp-http-bind "127.0.0.1" -1)
          hi (mcp/validate-mcp-http-bind "127.0.0.1" 70000)]
      (is (false? (:ok? neg)))
      (is (= :invalid-mcp-port (:error neg)))
      (is (some #(= :invalid-mcp-port (:reason %)) (:effects neg)))
      (is (false? (:ok? hi)))
      (is (= :invalid-mcp-port (:error hi))))))

(deftest validate-mcp-http-request-generative-test
  (testing "validates loopback Origin, body ceiling, and canonical routes (/mcp, /healthz)"
    (let [res (tc/quick-check
               100
               (prop/for-all [origin (gen/elements [nil "" "null" "http://127.0.0.1:7878" "http://localhost:3000" "http://[::1]:7878"])
                              body-len (gen/choose 0 mcp/max-mcp-http-body-bytes)]
                             (let [r (mcp/validate-mcp-http-request
                                      {:method "POST"
                                       :path "/mcp"
                                       :origin origin
                                       :body-bytes body-len})]
                               (and (:ok? r)
                                    (= :mcp-rpc (:route r))
                                    (empty? (:effects r))))))]
      (is (:pass? res) (pr-str res))))

  (testing "rejects non-loopback Origin (DNS-rebinding guard) with 403 + :diagnose"
    (let [res (tc/quick-check
               50
               (prop/for-all [bad-origin (gen/elements ["https://evil.com" "http://192.168.1.10:8080" "http://localhost.evil.com" "https://127.0.0.1.attacker.tld"])]
                             (let [r (mcp/validate-mcp-http-request
                                      {:method "POST"
                                       :path "/mcp"
                                       :origin bad-origin
                                       :body-bytes 128})]
                               (and (false? (:ok? r))
                                    (= 403 (:status r))
                                    (= :mcp-http-origin-rejected (:error r))
                                    (some #(= :mcp-http-origin-rejected (:reason %)) (:effects r))))))]
      (is (:pass? res) (pr-str res))))

  (testing "rejects oversized body (> max-mcp-http-body-bytes) with 413 + :diagnose and supports GET /healthz & OPTIONS /mcp"
    (let [big (mcp/validate-mcp-http-request {:method "POST" :path "/mcp" :body-bytes (inc mcp/max-mcp-http-body-bytes)})
          hz (mcp/validate-mcp-http-request {:method "GET" :path "/healthz" :body-bytes 0})
          opt (mcp/validate-mcp-http-request {:method "OPTIONS" :path "/mcp" :origin "http://localhost:3000" :body-bytes 0})
          bad-path (mcp/validate-mcp-http-request {:method "GET" :path "/unknown" :body-bytes 0})]
      (is (false? (:ok? big)))
      (is (= 413 (:status big)))
      (is (= :mcp-http-body-too-large (:error big)))
      (is (some #(= :mcp-http-body-too-large (:reason %)) (:effects big)))
      (is (:ok? hz))
      (is (= :healthz (:route hz)))
      (is (:ok? opt))
      (is (= :cors-preflight (:route opt)))
      (is (false? (:ok? bad-path)))
      (is (= 404 (:status bad-path))))))

(deftest build-claude-mcp-config-snippet-test
  (testing "generates ready-to-paste Claude HTTP and stdio MCP config maps"
    (let [snip (mcp/build-claude-mcp-config-snippet {:host "127.0.0.1" :port 7878 :binary-path "/Applications/bitecho-mcp-darwin-arm64"})]
      (is (= "http://127.0.0.1:7878/mcp" (:url snip)))
      (is (= "http://127.0.0.1:7878/mcp" (get-in snip [:http-config "mcpServers" "bitecho" "url"])))
      (is (= "/Applications/bitecho-mcp-darwin-arm64" (get-in snip [:stdio-config "mcpServers" "bitecho" "command"]))))))

(deftest mcp-http-flags-wiring-and-bun-packaging-test
  (testing "--mcp-port and --mcp-host parse cleanly and are registered in flag inventories"
    (let [parsed (light-args/parse-light-node-args ["light-node" "mcp" "--mcp-port" "7878" "--mcp-host" "127.0.0.1" "--state-dir" "/tmp/dave"]
                                                   {:default-state-dir "/tmp/dave"})
          flag-names (set (map :flag flags/flag-registry))]
      (is (= :mcp (:mode parsed)))
      (is (= 7878 (:mcp-port parsed)))
      (is (= "127.0.0.1" (:mcp-host parsed)))
      (is (contains? (set cli/known-command-flags) "--mcp-port"))
      (is (contains? (set cli/known-command-flags) "--mcp-host"))
      (is (contains? flag-names "--mcp-port"))
      (is (contains? flag-names "--mcp-host"))))

  (testing "node_main.cljs wires run-mcp-http! and Bun packaging script, launcher & onboarding runbook exist"
    (let [node-src (slurp "src/bitecho/node_main.cljs")
          shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
          build-sh (io/file "scripts/build-bun-mcp.sh")
          launcher (io/file "scripts/bun-mcp-launcher.cjs")
          doc-f (io/file "docs/runbooks/dave-macos-mcp-onboarding.md")]
      (is (str/includes? node-src "run-mcp-http!"))
      (is (str/includes? node-src "mcp/validate-mcp-http-bind"))
      (is (or (str/includes? node-src "mcp/validate-mcp-http-request")
              (str/includes? shared-src "mcp/validate-mcp-http-request")))
      (is (.exists build-sh) "scripts/build-bun-mcp.sh must exist")
      (is (.exists launcher) "scripts/bun-mcp-launcher.cjs must exist")
      (is (.exists doc-f) "docs/runbooks/dave-macos-mcp-onboarding.md must exist")
      (when (.exists build-sh)
        (let [txt (slurp build-sh)]
          (is (str/includes? txt "set -euo pipefail"))
          (is (str/includes? txt "darwin-arm64"))
          (is (str/includes? txt "bun-${t}"))
          (is (str/includes? txt "bun-mcp-launcher.cjs")))))))
