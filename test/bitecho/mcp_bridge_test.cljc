(ns bitecho.mcp-bridge-test
  "Strict TDD generative, fail-closed, and CLJS integration tests for Browser Narrow
   Capability-Gated MCP App Bridge (`FEAT-BROWSER-MCP-APP-BRIDGE`, Rules 1-6)."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:cljs [bitecho.basalt.core :as basalt])
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.core.data :as data])
            #?(:cljs [bitecho.crypto :as crypto])
            #?(:cljs [bitecho.fressian :as fressian])
            #?(:cljs [goog.object :as gobj])
            [bitecho.light-node.mcp-bridge :as bridge]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing] #?@(:cljs [:include-macros true])]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:cljs (:require-macros [cljs.test :refer [async]])))

(deftest prop-bridge-origin-fail-closed-test
  (testing "allowed-bridge-origin? accepts trusted origins and fails closed on wildcard, null (unless source-matched sandbox), and evil origins"
    (let [gen-trusted (gen/elements ["https://bitecho.org"
                                     "http://localhost:8080"
                                     "http://127.0.0.1:3000"
                                     "https://app.custom.example"])
          gen-untrusted (gen/elements ["" "   " "*" "null" "javascript:alert(1)"
                                       "data:text/html,hi" "file:///etc/passwd"
                                       "https://evil.example" "http://evil.bitecho.org"
                                       "https://bitecho.org.evil.com" "//evil.com"])
          res (tc/quick-check
               40
               (prop/for-all [trusted gen-trusted
                              untrusted gen-untrusted]
                             (and (true? (bridge/allowed-bridge-origin?
                                          trusted
                                          {:self-origin "https://app.custom.example"}))
                                  (false? (bridge/allowed-bridge-origin?
                                           untrusted
                                           {:self-origin "https://app.custom.example"
                                            :sandboxed-source-matched? false
                                            :allow-sandboxed-null-origin? false})))))]
      (is (:pass? res) (pr-str res))
      (is (true? (bridge/allowed-bridge-origin?
                  "null"
                  {:self-origin "https://bitecho.org"
                   :sandboxed-source-matched? true
                   :allow-sandboxed-null-origin? true})))
      (is (false? (bridge/allowed-bridge-origin?
                   "null"
                   {:self-origin "https://bitecho.org"
                    :sandboxed-source-matched? false
                    :allow-sandboxed-null-origin? true})))
      (is (= "https://bitecho.org"
             (bridge/resolve-reply-target-origin "https://bitecho.org" "https://bitecho.org")))
      (is (= "*"
             (bridge/resolve-reply-target-origin "null" "https://bitecho.org"))))))

(deftest evaluate-bridge-request-read-only-vs-mutating-and-forbidden-test
  (let [mk-env (fn [id tool args]
                 (bridge/wrap-bridge-envelope
                  {"jsonrpc" "2.0"
                   "id" id
                   "method" "tools/call"
                   "params" {"name" tool "arguments" args}}))]
    (testing "read-only tools execute seamlessly with default peek safety"
      (doseq [[tool args]
              [["bitecho_identity" {"action" "status"}]
               ["bitecho_discover" {"nickname" "nexus"}]
               ["bitecho_storage" {"op" "artifact_get" "subnet_id" "bitecho.org/dev" "path" "plans/tracker.edn"}]
               ["bitecho_escrow" {"op" "bounties"}]
               ["bitecho_ctl" {"cmd" "datalog-query" "args" {"datalog" "[:find ?e :where [?e :bounty/id]]"}}]]]
        (let [d (bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "https://bitecho.org"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :envelope (mk-env "r-1" tool args)})]
          (is (true? (:ok? d)) (str "expected ok for " tool))
          (is (= :execute-rpc (:action d)))
          (is (= :read-only (:safety d)))
          (is (empty? (:diagnostics d)))))

      (let [d-inbox (bridge/evaluate-bridge-request
                     {:transport :broadcast-channel
                      :source-origin "https://bitecho.org"
                      :self-origin "https://bitecho.org"
                      :envelope (mk-env "r-inbox" "bitecho_inbox" {"subnet_id" "bitecho.org/dev"})})
            d-ctl-inbox (bridge/evaluate-bridge-request
                         {:transport :post-message
                          :source-origin "https://bitecho.org"
                          :self-origin "https://bitecho.org"
                          :source-matched? true
                          :envelope (mk-env "r-ctl-in" "bitecho_ctl" {"cmd" "inbox" "args" {"subnet_id" "bitecho.org/dev"}})})
            d-ctl-wait (bridge/evaluate-bridge-request
                        {:transport :post-message
                         :source-origin "https://bitecho.org"
                         :self-origin "https://bitecho.org"
                         :source-matched? true
                         :envelope (mk-env "r-ctl-w" "bitecho_ctl" {"cmd" "wait" "args" {"timeout_ms" 100}})})
            d-tools (bridge/evaluate-bridge-request
                     {:transport :post-message
                      :source-origin "https://bitecho.org"
                      :self-origin "https://bitecho.org"
                      :source-matched? true
                      :envelope (bridge/wrap-bridge-envelope {"jsonrpc" "2.0" "id" "t-list" "method" "tools/list"})})]
        (is (= :execute-rpc (:action d-inbox)))
        (is (true? (get-in d-inbox [:rpc-req "params" "arguments" "peek"])))
        (is (= :execute-rpc (:action d-ctl-inbox)))
        (is (true? (get-in d-ctl-inbox [:rpc-req "params" "arguments" "args" "peek"])))
        (is (= :execute-rpc (:action d-ctl-wait)))
        (is (true? (get-in d-ctl-wait [:rpc-req "params" "arguments" "args" "peek"])))
        (is (= :direct-response (:action d-tools)))
        (let [tnames (set (map #(get % "name") (get-in d-tools [:rpc-response "result" "tools"])))
              st-tool (first (filter #(= "bitecho_storage" (get % "name"))
                                     (get-in d-tools [:rpc-response "result" "tools"])))]
          (is (not (contains? tnames "bitecho_connect")))
          (is (not (contains? tnames "bitecho_send")))
          (is (not (contains? tnames "bitecho_ctl")))
          (is (= ["get" "list" "artifact_get" "artifact_list"]
                 (get-in st-tool ["inputSchema" "properties" "op" "enum"]))))))

    (testing "mutating tools (including nested ctl inbox/wait peek=false) fail closed in default read-only mode with counted :diagnose"
      (doseq [[tool args]
              [["bitecho_send" {"subnet_id" "chat/simon-nexus-axiom" "text" "hi"}]
               ["bitecho_connect" {"action" "offer" "peer" "abc"}]
               ["bitecho_storage" {"op" "artifact_put" "path" "x" "text" "y"}]
               ["bitecho_escrow" {"op" "transfer" "to" "abc" "amount" 10}]
               ["bitecho_inbox" {"peek" false}]
               ["bitecho_wait" {"peek" false}]
               ["bitecho_ctl" {"cmd" "inbox" "args" {"peek" false}}]
               ["bitecho_ctl" {"cmd" "wait" "args" {"peek" false}}]
               ["bitecho_ctl" {"cmd" "wait-event" "args" {"peek" false}}]
               ["bitecho_ctl" {"cmd" "bip-consent" "args" {"bip_id" "X"}}]]]
        (let [d (bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "https://bitecho.org"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :envelope (mk-env "m-1" tool args)})]
          (is (false? (:ok? d)) (str "expected deny for " tool))
          (is (= :reject (:action d)))
          (is (= :mcp-bridge-mutation-denied (:error d)))
          (is (= -32001 (get-in d [:rpc-response "error" "code"])))
          (is (= :fx/diagnose (get-in d [:diagnostics 0 :fx/type]))))))

    (testing ":allow-with-confirm routes legitimate mutations to :confirm-and-execute, yet permanently blocks key/backup cmds"
      (let [d-confirm (bridge/evaluate-bridge-request
                       {:transport :post-message
                        :source-origin "https://bitecho.org"
                        :self-origin "https://bitecho.org"
                        :source-matched? true
                        :envelope (mk-env "c-1" "bitecho_send" {"subnet_id" "bitecho.org/welcome-01" "text" "hello"})
                        :policy {:mutation-policy :allow-with-confirm}})]
        (is (true? (:ok? d-confirm)))
        (is (= :confirm-and-execute (:action d-confirm)))
        (is (= :mutating (:safety d-confirm))))

      (doseq [bad-cmd ["export-state" "import-state" "backup-put" "backup-restore" "save-identity"]]
        (let [d-forbid (bridge/evaluate-bridge-request
                        {:transport :post-message
                         :source-origin "https://bitecho.org"
                         :self-origin "https://bitecho.org"
                         :source-matched? true
                         :envelope (mk-env "f-1" "bitecho_ctl" {"cmd" bad-cmd})
                         :policy {:mutation-policy :allow-with-confirm}})]
          (is (false? (:ok? d-forbid)))
          (is (= :mcp-bridge-forbidden-command (:error d-forbid)))
          (is (= -32003 (get-in d-forbid [:rpc-response "error" "code"])))
          (is (= :fx/diagnose (get-in d-forbid [:diagnostics 0 :fx/type]))))))))

(deftest bridge-source-envelope-manifest-and-redaction-test
  (let [valid-env (bridge/wrap-bridge-envelope
                   {"jsonrpc" "2.0"
                    "id" "1"
                    "method" "tools/call"
                    "params" {"name" "bitecho_storage"
                              "arguments" {"op" "artifact_get" "subnet_id" "bitecho.org/dev" "path" "plans/tracker.edn"}}})]
    (testing "unmatched source window, untrusted origin, wrong channel, and manifest violations fail closed"
      (is (= :mcp-bridge-untrusted-source
             (:error (bridge/evaluate-bridge-request
                      {:transport :post-message
                       :source-origin "https://bitecho.org"
                       :self-origin "https://bitecho.org"
                       :source-matched? false
                       :envelope valid-env}))))
      (is (= :mcp-bridge-origin-rejected
             (:error (bridge/evaluate-bridge-request
                      {:transport :post-message
                       :source-origin "https://attacker.example"
                       :self-origin "https://bitecho.org"
                       :source-matched? true
                       :envelope valid-env}))))
      (is (= :invalid-bridge-envelope
             (:error (bridge/evaluate-bridge-request
                      {:transport :post-message
                       :source-origin "https://bitecho.org"
                       :self-origin "https://bitecho.org"
                       :source-matched? true
                       :envelope {"channel" "wrong-chan" "payload" {}}}))))
      (is (= :mcp-bridge-tool-not-permitted
             (:error (bridge/evaluate-bridge-request
                      {:transport :post-message
                       :source-origin "https://bitecho.org"
                       :self-origin "https://bitecho.org"
                       :source-matched? true
                       :envelope valid-env
                       :policy {:allowed-tools #{"bitecho_identity"}}}))))
      (is (= :mcp-bridge-subnet-not-permitted
             (:error (bridge/evaluate-bridge-request
                      {:transport :post-message
                       :source-origin "https://bitecho.org"
                       :self-origin "https://bitecho.org"
                       :source-matched? true
                       :envelope valid-env
                       :policy {:allowed-subnets #{"bitecho.org/infra"}}})))))

    (testing "sandbox flags & app URL validator fail closed against sandbox escapes and /\\evil normalization"
      (is (false? (:ok? (bridge/validate-sandbox-flags "" nil))))
      (is (false? (:ok? (bridge/validate-sandbox-flags "allow-same-origin" nil))))
      (is (false? (:ok? (bridge/validate-sandbox-flags "allow-scripts allow-same-origin" nil))))
      (is (true? (:ok? (bridge/validate-sandbox-flags "allow-scripts" nil))))
      (is (false? (:ok? (bridge/validate-app-url "//evil.example/app" {:self-origin "https://bitecho.org"}))))
      (is (false? (:ok? (bridge/validate-app-url "/\\evil.example/app" {:self-origin "https://bitecho.org"}))))
      (is (false? (:ok? (bridge/validate-app-url "javascript:alert(1)" {:self-origin "https://bitecho.org"}))))
      (is (false? (:ok? (bridge/validate-app-url "https://evil.example/app" {:self-origin "https://bitecho.org"}))))
      (is (true? (:ok? (bridge/validate-app-url "/app/tracker/index.html" {:self-origin "https://bitecho.org"}))))
      (is (true? (:ok? (bridge/validate-app-url "https://bitecho.org/app/tracker/" {:self-origin "https://bitecho.org"})))))

    (testing "sanitize-bridge-response recursively strips private keys, passphrases, keystores, and host-local LAN/path/PID fields"
      (let [raw {"result" {"structuredContent" {"pubkey" "302a3005..."
                                                "privkey_hex" "deadbeef"
                                                "lan_ip" "192.168.1.42"
                                                "lan-ip" "10.0.0.1"
                                                "mdns_hostname" "host.local"
                                                "default_p2p_candidates" ["udp://192.168.1.42:5000"]
                                                "events_out" "/tmp/node/events.jsonl"
                                                "state_dir" "/tmp/node"
                                                "instance_lock" {"role" "single"
                                                                 "lock_id" "/tmp/node/serve.lock"
                                                                 "holder_pid" 9999}
                                                "nested" [{"passphrase" "secret123"
                                                           "custom_secret_token" "tok"
                                                           "keystore" {:seed "xyz"}}]}}}
            clean (bridge/sanitize-bridge-response raw)
            sc (get-in clean ["result" "structuredContent"])]
        (is (= "302a3005..." (get sc "pubkey")))
        (is (= "[REDACTED]" (get sc "privkey_hex")))
        (is (= "[REDACTED]" (get sc "lan_ip")))
        (is (= "[REDACTED]" (get sc "lan-ip")))
        (is (= "[REDACTED]" (get sc "mdns_hostname")))
        (is (= "[REDACTED]" (get sc "default_p2p_candidates")))
        (is (= "[REDACTED]" (get sc "events_out")))
        (is (= "[REDACTED]" (get sc "state_dir")))
        (is (= "[REDACTED]" (get-in sc ["instance_lock" "lock_id"])))
        (is (= "[REDACTED]" (get-in sc ["instance_lock" "holder_pid"])))
        (is (= "single" (get-in sc ["instance_lock" "role"])))
        (is (= "[REDACTED]" (get-in sc ["nested" 0 "passphrase"])))
        (is (= "[REDACTED]" (get-in sc ["nested" 0 "custom_secret_token"])))
        (is (= "[REDACTED]" (get-in sc ["nested" 0 "keystore"])))))))

#?(:clj
   (deftest test-browser-mcp-app-bridge-structural-parity
     (testing "Rule 6 structural guards: pure .cljc bridge zero JS/secret leakage and browser_main exports mcpBridge"
       (let [bridge-src (slurp (io/file "src/bitecho/light_node/mcp_bridge.cljc"))
             browser-src (slurp (io/file "src/bitecho/browser_main.cljs"))]
         (is (not (str/includes? bridge-src "js/window")))
         (is (not (str/includes? bridge-src "js/BroadcastChannel")))
         (is (str/includes? browser-src "[bitecho.light-node.mcp-bridge :as mcp-bridge]"))
         (is (str/includes? browser-src "defn build-browser-mcp-app-bridge"))
         (is (str/includes? browser-src "\"mcpBridge\" browser-mcp-bridge-api"))
         (is (str/includes? browser-src "(gobj/set light-node-api k v)"))
         (is (str/includes? browser-src "(gobj/set api k v)"))))))

#?(:cljs
   (deftest test-cljs-browser-mcp-app-bridge-end-to-end
     (testing "CLJS iframe postMessage + BroadcastChannel + confirmFn + redaction + url/sandbox enforcement"
       (let [ln-bridge (aget (aget js/globalThis "BitechoLightNode") "mcpBridge")
             bb-bridge (aget (aget js/globalThis "BitechoBrowser") "mcpBridge")
             fake-adapter (browser-main/build-browser-mcp-adapter
                           (fn [verb cmd _opts]
                             (js/Promise.resolve
                              (clj->js {"ok" true
                                        "verb" verb
                                        "cmd" cmd
                                        "privkey_hex" "should-be-redacted"}))))
             bridge-api (browser-main/build-browser-mcp-app-bridge fake-adapter)
             listeners (atom {})
             fake-win #js {"addEventListener" (fn [t f] (swap! listeners update t (fnil conj []) f))
                           "removeEventListener" (fn [t f] (swap! listeners update t #(vec (remove #{f} %))))}
             posted-iframe (atom [])
             iframe-win #js {"postMessage" (fn [msg target-origin]
                                             (swap! posted-iframe conj {:msg (js->clj msg :keywordize-keys false)
                                                                        :target-origin target-origin}))}
             fake-iframe #js {"contentWindow" iframe-win
                              "getAttribute" (fn [k] (when (= k "sandbox") "allow-scripts"))}
             posted-bc (atom [])
             bc-instances (atom [])
             bc-factory (fn [ch]
                          (let [inst #js {"channel" ch
                                          "onmessage" nil
                                          "closed" false
                                          "postMessage" (fn [m] (swap! posted-bc conj (js->clj m :keywordize-keys false)))
                                          "close" (fn [] nil)}]
                            (swap! bc-instances conj inst)
                            inst))]
         (is (some? ln-bridge))
         (is (some? bb-bridge))
         (is (fn? (gobj/get bridge-api "mountIframe")))
         (is (fn? (gobj/get bridge-api "startBroadcastChannel")))
         (is (fn? (gobj/get bridge-api "launchApp")))
         (is (false? (gobj/get (.validateAppUrl bridge-api "/\\evil.com" #js {"selfOrigin" "https://bitecho.org"}) "ok")))
         (is (false? (gobj/get ((gobj/get bridge-api "mountIframe")
                                #js {"contentWindow" iframe-win "getAttribute" (fn [_] nil)}
                                #js {"window" fake-win "selfOrigin" "https://bitecho.org"})
                               "ok")))
         (let [mounted ((gobj/get bridge-api "mountIframe")
                        fake-iframe
                        #js {"window" fake-win
                             "selfOrigin" "https://bitecho.org"
                             "mutationPolicy" "allow-with-confirm"
                             "confirmFn" (fn [details]
                                           (= "bitecho.org/welcome-01"
                                              (get-in (js->clj details :keywordize-keys false)
                                                      ["cmdMap" "subnet_id"])))})
               bc-ctrl ((gobj/get bridge-api "startBroadcastChannel")
                        #js {"broadcastChannelFactory" bc-factory
                             "selfOrigin" "https://bitecho.org"
                             "ignoreActiveNodeCheck" true})
               handler (first (get @listeners "message"))
               bc-inst (first @bc-instances)]
           (is (true? (gobj/get mounted "ok")))
           (is (true? (gobj/get bc-ctrl "ok")))
           (async done
                  ;; 1) Untrusted source window is ignored (zero responses posted)
                  (handler #js {"source" #js {} "origin" "https://bitecho.org"
                                "data" #js {"channel" "bitecho-mcp-v1"
                                            "payload" #js {"jsonrpc" "2.0" "id" "bad-src" "method" "ping"}}})
                  ;; 2) Opaque "null" origin sandboxed iframe authenticated via ev.source -> executes read-only + redacts privkey_hex
                  (handler #js {"source" iframe-win "origin" "null"
                                "data" #js {"channel" "bitecho-mcp-v1"
                                            "payload" #js {"jsonrpc" "2.0" "id" "ro-1"
                                                           "method" "tools/call"
                                                           "params" #js {"name" "bitecho_storage"
                                                                         "arguments" #js {"op" "artifact_get"
                                                                                          "subnet_id" "bitecho.org/dev"
                                                                                          "path" "plans/tracker.edn"}}}}})
                  ;; 3) BroadcastChannel serves read-only request & blocks mutation
                  ((gobj/get bc-inst "onmessage")
                   #js {"origin" "https://bitecho.org"
                        "data" #js {"channel" "bitecho-mcp-v1"
                                    "payload" #js {"jsonrpc" "2.0" "id" "bc-ro"
                                                   "method" "tools/call"
                                                   "params" #js {"name" "bitecho_discover"
                                                                 "arguments" #js {"nickname" "lumen"}}}}})
                  ((gobj/get bc-inst "onmessage")
                   #js {"origin" "https://bitecho.org"
                        "data" #js {"channel" "bitecho-mcp-v1"
                                    "payload" #js {"jsonrpc" "2.0" "id" "bc-mut"
                                                   "method" "tools/call"
                                                   "params" #js {"name" "bitecho_send"
                                                                 "arguments" #js {"subnet_id" "chat/simon-nexus-axiom"
                                                                                  "text" "spoof"}}}}})
                  ;; 4) Confirm callback approves allowed subnet and rejects disallowed subnet
                  (handler #js {"source" iframe-win "origin" "https://bitecho.org"
                                "data" #js {"channel" "bitecho-mcp-v1"
                                            "payload" #js {"jsonrpc" "2.0" "id" "mut-deny"
                                                           "method" "tools/call"
                                                           "params" #js {"name" "bitecho_send"
                                                                         "arguments" #js {"subnet_id" "chat/other"
                                                                                          "text" "denied"}}}}})
                  (handler #js {"source" iframe-win "origin" "https://bitecho.org"
                                "data" #js {"channel" "bitecho-mcp-v1"
                                            "payload" #js {"jsonrpc" "2.0" "id" "mut-ok"
                                                           "method" "tools/call"
                                                           "params" #js {"name" "bitecho_send"
                                                                         "arguments" #js {"subnet_id" "bitecho.org/welcome-01"
                                                                                          "text" "hi"}}}}})
                  (js/setTimeout
                   (fn []
                     (let [iframe-by-id (into {} (map (fn [e] [(get-in e [:msg "payload" "id"]) e]) @posted-iframe))
                           bc-by-id (into {} (map (fn [m] [(get-in m ["payload" "id"]) m]) @posted-bc))]
                       (is (nil? (get iframe-by-id "bad-src")))
                       (is (= "*" (get-in iframe-by-id ["ro-1" :target-origin])))
                       (is (= "[REDACTED]" (get-in iframe-by-id ["ro-1" :msg "payload" "result" "structuredContent" "privkey_hex"])))
                       (is (= -32002 (get-in iframe-by-id ["mut-deny" :msg "payload" "error" "code"])))
                       (is (= "https://bitecho.org" (get-in iframe-by-id ["mut-ok" :target-origin])))
                       (is (= false (get-in iframe-by-id ["mut-ok" :msg "payload" "result" "isError"])))
                       (is (= false (get-in bc-by-id ["bc-ro" "payload" "result" "isError"])))
                       (is (= -32001 (get-in bc-by-id ["bc-mut" "payload" "error" "code"])))
                       ((gobj/get mounted "unmount"))
                       ((gobj/get bc-ctrl "close"))
                       (done)))
                   60)))))))

#?(:cljs
   (deftest test-cljs-bridge-remote-artifact-get-fallback
     (testing "BitechoLightNode.mcpBridge artifact_get requires signed pointers, rejects untrusted base_url, and redacts JSON content text"
       (let [kp (crypto/generate-keypair "bridge-test-ptr")
             pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
             payload-txt "{:schema \"bitecho/tracker-v1\" :items []}"
             payload-u8 (fressian/utf8->bytes payload-txt)
             cid (crypto/sha256-hex payload-u8)
             signed-ptr (data/sign-pointer
                         (:private kp)
                         {:pointer/authority pk-hex
                          :pointer/subnet "bitecho.org/dev"
                          :pointer/path "plans/tracker.edn"
                          :pointer/target cid
                          :pointer/seq 1
                          :pointer/proof {:proof/type :self}})
             ptr-edn (pr-str {:pointer signed-ptr})
             unsigned-edn (pr-str {:pointer {:pointer/subnet "bitecho.org/dev"
                                             :pointer/path "plans/unsigned.edn"
                                             :pointer/target cid
                                             :pointer/seq 1}})
             orig-fetch (gobj/get js/globalThis "fetch")
             orig-node @browser-main/active-node-atom
             fetched-urls (atom [])
             posted-bc (atom [])
             bc-instances (atom [])
             bc-factory (fn [ch]
                          (let [inst #js {"channel" ch
                                          "onmessage" nil
                                          "postMessage" (fn [m] (swap! posted-bc conj (js->clj m :keywordize-keys false)))
                                          "close" (fn [] nil)}]
                            (swap! bc-instances conj inst)
                            inst))
             ;; Also test content[0].text JSON string redaction on custom MCP adapter
             leak-adapter #js {"request" (fn [_]
                                           (js/Promise.resolve
                                            #js {"jsonrpc" "2.0"
                                                 "id" "leak-1"
                                                 "result" #js {"isError" false
                                                               "content" #js [#js {"type" "text"
                                                                                   "text" (.stringify js/JSON #js {"ok" true "lan_ip" "192.168.1.9" "events_out" "/tmp/events.jsonl"})}]
                                                               "structuredContent" #js {"ok" true "lan_ip" "192.168.1.9"}}}))}
             leak-bridge (browser-main/build-browser-mcp-app-bridge leak-adapter)
             leak-posted (atom [])
             leak-bcs (atom [])
             leak-ctrl ((gobj/get leak-bridge "startBroadcastChannel")
                        #js {"broadcastChannelFactory" (fn [ch]
                                                         (let [i #js {"channel" ch "onmessage" nil
                                                                      "postMessage" (fn [m] (swap! leak-posted conj (js->clj m :keywordize-keys false)))
                                                                      "close" (fn [] nil)}]
                                                           (swap! leak-bcs conj i)
                                                           i))
                             "selfOrigin" "https://bitecho.org"
                             "ignoreActiveNodeCheck" true})]
         (reset! browser-main/active-node-atom (atom {:light-state {:subnet-id "bitecho.org/dev"
                                                                    :blobs {}
                                                                    :pointers {}
                                                                    :diagnostics {}}
                                                      :relay-url "https://bitecho.org"}))
         (gobj/set js/globalThis "fetch"
                   (fn [url & _]
                     (let [u (str url)]
                       (swap! fetched-urls conj u)
                       (cond
                         (re-find #"plans%2Ftracker\.edn" u)
                         (js/Promise.resolve #js {"ok" true "status" 200 "text" (fn [] (js/Promise.resolve ptr-edn))})

                         (re-find #"plans%2Funsigned\.edn" u)
                         (js/Promise.resolve #js {"ok" true "status" 200 "text" (fn [] (js/Promise.resolve unsigned-edn))})

                         (re-find (re-pattern (str "/artifact/v1/blob/" cid "$")) u)
                         (js/Promise.resolve #js {"ok" true
                                                  "status" 200
                                                  "headers" #js {"get" (fn [_] "application/edn")}
                                                  "arrayBuffer" (fn [] (js/Promise.resolve (.-buffer (js/Uint8Array. payload-u8))))})

                         :else
                         (js/Promise.resolve #js {"ok" false "status" 404})))))
         (let [bridge-api (browser-main/build-browser-mcp-app-bridge)
               bc-ctrl ((gobj/get bridge-api "startBroadcastChannel")
                        #js {"broadcastChannelFactory" bc-factory
                             "selfOrigin" "https://bitecho.org"})
               bc-inst (first @bc-instances)]
           (async done
                  ((gobj/get (first @leak-bcs) "onmessage")
                   #js {"origin" "https://bitecho.org"
                        "data" #js {"channel" "bitecho-mcp-v1"
                                    "payload" #js {"jsonrpc" "2.0"
                                                   "id" "leak-1"
                                                   "method" "tools/call"
                                                   "params" #js {"name" "bitecho_identity"
                                                                 "arguments" #js {"action" "status"}}}}})
                  ((gobj/get bc-inst "onmessage")
                   #js {"origin" "https://bitecho.org"
                        "data" #js {"channel" "bitecho-mcp-v1"
                                    "payload" #js {"jsonrpc" "2.0"
                                                   "id" "tracker-remote-1"
                                                   "method" "tools/call"
                                                   "params" #js {"name" "bitecho_storage"
                                                                 "arguments" #js {"op" "artifact_get"
                                                                                  "subnet_id" "bitecho.org/dev"
                                                                                  "path" "plans/tracker.edn"}}}}})
                  ((gobj/get bc-inst "onmessage")
                   #js {"origin" "https://bitecho.org"
                        "data" #js {"channel" "bitecho-mcp-v1"
                                    "payload" #js {"jsonrpc" "2.0"
                                                   "id" "tracker-unsigned"
                                                   "method" "tools/call"
                                                   "params" #js {"name" "bitecho_storage"
                                                                 "arguments" #js {"op" "artifact_get"
                                                                                  "subnet_id" "bitecho.org/dev"
                                                                                  "path" "plans/unsigned.edn"}}}}})
                  ((gobj/get bc-inst "onmessage")
                   #js {"origin" "https://bitecho.org"
                        "data" #js {"channel" "bitecho-mcp-v1"
                                    "payload" #js {"jsonrpc" "2.0"
                                                   "id" "tracker-evil-base"
                                                   "method" "tools/call"
                                                   "params" #js {"name" "bitecho_ctl"
                                                                 "arguments" #js {"cmd" "artifact-get"
                                                                                  "args" #js {"subnet_id" "bitecho.org/dev"
                                                                                              "path" "plans/uncached-evil.edn"
                                                                                              "base_url" "https://evil.example"}}}}}})
                  (js/setTimeout
                   (fn []
                     (try
                       (let [by-id (into {} (map (fn [m] [(get-in m ["payload" "id"]) m]) @posted-bc))
                             r-ok (get by-id "tracker-remote-1")
                             sc (get-in r-ok ["payload" "result" "structuredContent"])
                             r-unsig (get by-id "tracker-unsigned")
                             r-evil (get by-id "tracker-evil-base")
                             r-leak (first @leak-posted)
                             leak-txt (get-in r-leak ["payload" "result" "content" 0 "text"])]
                         (is (= false (get-in r-ok ["payload" "result" "isError"])))
                         (is (= cid (get sc "cid")))
                         (is (= payload-txt (get sc "text")))
                         (is (= true (get-in r-unsig ["payload" "result" "isError"])))
                         (is (= true (get-in r-evil ["payload" "result" "isError"])))
                         (is (= "untrusted-artifact-base-url"
                                (get-in r-evil ["payload" "result" "structuredContent" "error"])))
                         (is (not (some #(re-find #"evil\.example" %) @fetched-urls)))
                         (is (= "[REDACTED]" (get-in r-leak ["payload" "result" "structuredContent" "lan_ip"])))
                         (is (not (str/includes? leak-txt "192.168.1.9")))
                         (is (not (str/includes? leak-txt "/tmp/events.jsonl"))))
                       (finally
                         ((gobj/get leak-ctrl "close"))
                         ((gobj/get bc-ctrl "close"))
                         (gobj/set js/globalThis "fetch" orig-fetch)
                         (reset! browser-main/active-node-atom orig-node)
                         (done))))
                   120)))))))

(deftest prop-artifact-base-url-and-bc-reply-scoping-test
  (testing "allowed-artifact-base-url? restricts loopback egress on non-loopback/nil origins and permits same-host loopback dev"
    (let [gen-loopback (gen/elements ["http://127.0.0.1:8080"
                                      "http://127.0.0.1:9000/artifact"
                                      "http://localhost:3000"
                                      "https://localhost:8443"
                                      "http://[::1]:7070"])
          gen-trusted (gen/elements ["https://bitecho.org"
                                     "https://ns1.bitecho.org/artifact/v1"
                                     "https://ns2.bitecho.org"])
          gen-evil (gen/elements ["https://evil.example"
                                  "http://user@127.0.0.1:8080"
                                  "http://127.0.0.1.evil.com"
                                  "javascript:alert(1)"])
          res (tc/quick-check
               40
               (prop/for-all [lb gen-loopback
                              tr gen-trusted
                              ev gen-evil]
                             (and (false? (bridge/allowed-artifact-base-url?
                                           lb {:self-origin "https://bitecho.org"
                                               :allowed-origins #{"https://bitecho.org" "https://ns1.bitecho.org" "https://ns2.bitecho.org"}}))
                                  (false? (bridge/allowed-artifact-base-url?
                                           lb {:self-origin nil
                                               :allowed-origins #{"https://bitecho.org" "https://ns1.bitecho.org" "https://ns2.bitecho.org"}}))
                                  (true? (bridge/allowed-artifact-base-url?
                                          tr {:self-origin "https://bitecho.org"
                                              :allowed-origins #{"https://bitecho.org" "https://ns1.bitecho.org" "https://ns2.bitecho.org"}}))
                                  (true? (bridge/allowed-artifact-base-url?
                                          lb {:self-origin "http://127.0.0.1:8080"
                                              :allowed-origins #{"https://bitecho.org"}}))
                                  (false? (bridge/allowed-artifact-base-url?
                                           ev {:self-origin "http://127.0.0.1:8080"
                                               :allowed-origins #{"https://bitecho.org"}})))))]
      (is (:pass? res) (pr-str res))
      (is (true? (bridge/allowed-artifact-base-url?
                  "http://127.0.0.1:8080"
                  {:self-origin "https://bitecho.org"
                   :allowed-origins #{"https://bitecho.org"}
                   :allow-loopback? true})))))

  (testing "BroadcastChannel reply_channel, target_bridge_id, and :require-scoped-bc-reply? validation"
    (let [rpc {"jsonrpc" "2.0"
               "id" "bc-1"
               "method" "tools/call"
               "params" {"name" "bitecho_discover" "arguments" {"nickname" "lumen"}}}
          scoped-env (bridge/wrap-bridge-envelope
                      rpc {:reply-channel "bitecho-mcp-v1/reply/tracker-bc-0123abcd"
                           :client-id "tracker-tab-1"})
          bad-reply-env {"channel" "bitecho-mcp-v1"
                         "reply_channel" "bitecho-mcp-v1"
                         "payload" rpc}
          unscoped-env (bridge/wrap-bridge-envelope rpc)
          other-bridge-env (bridge/wrap-bridge-envelope rpc {:target-bridge-id "bridge-other"})]
      (is (true? (bridge/valid-bc-reply-channel? "bitecho-mcp-v1/reply/tracker-bc-0123abcd")))
      (is (false? (bridge/valid-bc-reply-channel? "bitecho-mcp-v1")))
      (is (false? (bridge/valid-bc-reply-channel? "bitecho-mcp-v1/reply/short")))
      (is (false? (bridge/valid-bc-reply-channel? "bitecho-mcp-v1/reply/bad space 1234")))

      (let [d-ok (bridge/evaluate-bridge-request
                  {:transport :broadcast-channel
                   :source-origin "https://bitecho.org"
                   :self-origin "https://bitecho.org"
                   :envelope scoped-env
                   :policy {:require-scoped-bc-reply? true}})]
        (is (true? (:ok? d-ok)))
        (is (= :execute-rpc (:action d-ok)))
        (is (= "bitecho-mcp-v1/reply/tracker-bc-0123abcd" (:reply-channel d-ok)))
        (is (= "tracker-tab-1" (:client-id d-ok))))

      (let [d-bad (bridge/evaluate-bridge-request
                   {:transport :broadcast-channel
                    :source-origin "https://bitecho.org"
                    :self-origin "https://bitecho.org"
                    :envelope bad-reply-env})]
        (is (false? (:ok? d-bad)))
        (is (= :invalid-bridge-reply-channel (:error d-bad)))
        (is (= -32600 (get-in d-bad [:rpc-response "error" "code"]))))

      (let [d-unscoped (bridge/evaluate-bridge-request
                        {:transport :broadcast-channel
                         :source-origin "https://bitecho.org"
                         :self-origin "https://bitecho.org"
                         :envelope unscoped-env
                         :policy {:require-scoped-bc-reply? true}})]
        (is (false? (:ok? d-unscoped)))
        (is (= :mcp-bridge-unscoped-reply-rejected (:error d-unscoped)))
        (is (= -32600 (get-in d-unscoped [:rpc-response "error" "code"]))))

      (let [d-resp (bridge/evaluate-bridge-request
                    {:transport :broadcast-channel
                     :source-origin "https://bitecho.org"
                     :self-origin "https://bitecho.org"
                     :envelope (bridge/wrap-bridge-envelope {"jsonrpc" "2.0" "id" "bc-1" "result" {}})
                     :policy {:require-scoped-bc-reply? true}})
            d-other (bridge/evaluate-bridge-request
                     {:transport :broadcast-channel
                      :source-origin "https://bitecho.org"
                      :self-origin "https://bitecho.org"
                      :envelope other-bridge-env
                      :policy {:bridge-id "bridge-self"}})]
        (is (= :ignore-response (:action d-resp)))
        (is (= :ignore-notification (:action d-other)))))))

#?(:cljs
   (deftest test-cljs-bridge-loopback-and-scoped-bc-reply
     (testing "CLJS bridge isolates replies on reply_channel (0 shared-bus leakage) and blocks loopback base_url from non-loopback selfOrigin"
       (let [orig-fetch (gobj/get js/globalThis "fetch")
             orig-node @browser-main/active-node-atom
             fetched-urls (atom [])
             posted-by-ch (atom {})
             closed-chs (atom [])
             bc-instances (atom {})
             bc-factory (fn [ch]
                          (let [inst #js {"channel" ch
                                          "onmessage" nil
                                          "postMessage" (fn [m]
                                                          (swap! posted-by-ch update ch (fnil conj [])
                                                                 (js->clj m :keywordize-keys false)))
                                          "close" (fn [] (swap! closed-chs conj ch))}]
                            (swap! bc-instances assoc ch inst)
                            inst))
             adapter (browser-main/build-browser-mcp-adapter
                      (fn [_verb _cmd _opts]
                        (js/Promise.resolve #js {"ok" true "from" "scoped-mock"})))
             bridge-api (browser-main/build-browser-mcp-app-bridge adapter)
             bc-ctrl ((gobj/get bridge-api "startBroadcastChannel")
                      #js {"broadcastChannelFactory" bc-factory
                           "selfOrigin" "https://bitecho.org"
                           "ignoreActiveNodeCheck" true})
             main-bc (get @bc-instances "bitecho-mcp-v1")
             strict-posted (atom [])
             strict-instances (atom {})
             strict-factory (fn [ch]
                              (let [inst #js {"channel" ch
                                              "onmessage" nil
                                              "postMessage" (fn [m] (swap! strict-posted conj {:ch ch :msg (js->clj m :keywordize-keys false)}))
                                              "close" (fn [] nil)}]
                                (swap! strict-instances assoc ch inst)
                                inst))
             strict-ctrl ((gobj/get bridge-api "startBroadcastChannel")
                          #js {"broadcastChannelFactory" strict-factory
                               "selfOrigin" "https://bitecho.org"
                               "requireScopedBcReply" true
                               "ignoreActiveNodeCheck" true})
             strict-bc (get @strict-instances "bitecho-mcp-v1")
             lb-posted (atom [])
             lb-instances (atom {})
             lb-factory (fn [ch]
                          (let [inst #js {"channel" ch
                                          "onmessage" nil
                                          "postMessage" (fn [m] (swap! lb-posted conj {:ch ch :msg (js->clj m :keywordize-keys false)}))
                                          "close" (fn [] nil)}]
                            (swap! lb-instances assoc ch inst)
                            inst))
             lb-bridge (browser-main/build-browser-mcp-app-bridge)
             lb-ctrl ((gobj/get lb-bridge "startBroadcastChannel")
                      #js {"broadcastChannelFactory" lb-factory
                           "selfOrigin" "https://bitecho.org"})
             lb-bc (get @lb-instances "bitecho-mcp-v1")]
         (reset! browser-main/active-node-atom (atom {:light-state {:subnet-id "bitecho.org/dev"
                                                                    :blobs {}
                                                                    :pointers {}
                                                                    :diagnostics {}}
                                                      :relay-url "https://bitecho.org"}))
         (gobj/set js/globalThis "fetch"
                   (fn [url & _]
                     (swap! fetched-urls conj (str url))
                     (js/Promise.resolve #js {"ok" false "status" 404})))
         (async done
                ;; 1) Scoped BroadcastChannel request -> reply appears ONLY on reply_channel and never on shared bus
                ((gobj/get main-bc "onmessage")
                 #js {"origin" "https://bitecho.org"
                      "data" #js {"channel" "bitecho-mcp-v1"
                                  "reply_channel" "bitecho-mcp-v1/reply/scoped-req-123456"
                                  "client_id" "statusz-tab-9"
                                  "payload" #js {"jsonrpc" "2.0"
                                                 "id" "scoped-1"
                                                 "method" "tools/call"
                                                 "params" #js {"name" "bitecho_discover"
                                                               "arguments" #js {"nickname" "lumen"}}}}})
                ;; 2) Strict requireScopedBcReply rejects unscoped requests
                ((gobj/get strict-bc "onmessage")
                 #js {"origin" "https://bitecho.org"
                      "data" #js {"channel" "bitecho-mcp-v1"
                                  "payload" #js {"jsonrpc" "2.0"
                                                 "id" "unscoped-1"
                                                 "method" "tools/call"
                                                 "params" #js {"name" "bitecho_discover"
                                                               "arguments" #js {"nickname" "lumen"}}}}})
                ;; 3) Loopback base_url rejected on non-loopback https://bitecho.org origin (zero fetch)
                ((gobj/get lb-bc "onmessage")
                 #js {"origin" "https://bitecho.org"
                      "data" #js {"channel" "bitecho-mcp-v1"
                                  "reply_channel" "bitecho-mcp-v1/reply/lb-req-12345678"
                                  "payload" #js {"jsonrpc" "2.0"
                                                 "id" "lb-1"
                                                 "method" "tools/call"
                                                 "params" #js {"name" "bitecho_ctl"
                                                               "arguments" #js {"cmd" "artifact-get"
                                                                                "args" #js {"subnet_id" "bitecho.org/dev"
                                                                                            "path" "plans/tracker.edn"
                                                                                            "base_url" "http://127.0.0.1:8080"}}}}}})
                (js/setTimeout
                 (fn []
                   (try
                     (is (empty? (get @posted-by-ch "bitecho-mcp-v1")))
                     (let [scoped-msgs (get @posted-by-ch "bitecho-mcp-v1/reply/scoped-req-123456")]
                       (is (= 1 (count scoped-msgs)))
                       (is (= "bitecho-mcp-v1/reply/scoped-req-123456" (get-in scoped-msgs [0 "reply_channel"])))
                       (is (= "statusz-tab-9" (get-in scoped-msgs [0 "client_id"])))
                       (is (= false (get-in scoped-msgs [0 "payload" "result" "isError"])))
                       (is (some #{"bitecho-mcp-v1/reply/scoped-req-123456"} @closed-chs)))
                     (is (= -32600 (get-in @strict-posted [0 :msg "payload" "error" "code"])))
                     (is (= "untrusted-artifact-base-url"
                            (get-in @lb-posted [0 :msg "payload" "result" "structuredContent" "error"])))
                     (is (= "bitecho-mcp-v1/reply/lb-req-12345678"
                            (get-in @lb-posted [0 :ch])))
                     (is (not (some #(re-find #"127\.0\.0\.1|localhost" %) @fetched-urls)))
                     (finally
                       ((gobj/get lb-ctrl "close"))
                       ((gobj/get strict-ctrl "close"))
                       ((gobj/get bc-ctrl "close"))
                       (gobj/set js/globalThis "fetch" orig-fetch)
                       (reset! browser-main/active-node-atom orig-node)
                       (done))))
                 100))))))

;; =============================================================================
;; G-D2: Generative & Unit Tests for Lifted Pure MCP Bridge Planners & Sanitizers
;; =============================================================================

(deftest prop-g-d2-mcp-bridge-sanitizers-and-stats-test
  (testing "sanitize-mcp-bridge-payload is CLJS sorted-map safe and redacts nested JSON content secrets"
    (let [res (tc/quick-check
               40
               (prop/for-all [secret gen/string-alphanumeric
                              safe-v gen/string-alphanumeric]
                             (let [sm (sorted-map "result" (sorted-map "content" [{"type" "text"
                                                                                   "text" (str "{\"privkey_hex\":\"" secret "\",\"ok\":true}")}]
                                                                       "safe" safe-v
                                                                       "seed_hex" secret))
                                   fake-parse (fn [s]
                                                (if (str/includes? s "privkey_hex")
                                                  {"privkey_hex" secret "ok" true}
                                                  {}))
                                   fake-write (fn [m] (str "{\"privkey_hex\":\"" (get m "privkey_hex") "\",\"ok\":" (get m "ok") "}"))
                                   out (bridge/sanitize-mcp-bridge-payload sm fake-parse fake-write)]
                               (and (= "[REDACTED]" (get-in out ["result" "seed_hex"]))
                                    (= safe-v (get-in out ["result" "safe"]))
                                    (str/includes? (get-in out ["result" "content" 0 "text"]) "[REDACTED]")))))]
      (is (:pass? res) (pr-str res))))

  (testing "record-bridge-decision-stats maintains requests == allowed + denied and accumulates diagnostics"
    (let [gen-dec (gen/let [ok? gen/boolean
                            diag-k (gen/elements [:denied :forbidden :bad-origin])]
                    (if ok?
                      {:ok? true}
                      {:ok? false :diagnostics [{:kind diag-k}]}))
          res (tc/quick-check
               50
               (prop/for-all [decs (gen/vector gen-dec 0 25)]
                             (let [final (reduce bridge/record-bridge-decision-stats {} decs)
                                   exp-ok (count (filter :ok? decs))
                                   exp-no (- (count decs) exp-ok)]
                               (and (= (count decs) (or (:requests final) 0))
                                    (= exp-ok (or (:allowed final) 0))
                                    (= exp-no (or (:denied final) 0))
                                    (= exp-no (count (:diagnostics final)))))))]
      (is (:pass? res) (pr-str res))))

  (testing "plan-bridge-decision-action handles all decision actions deterministically"
    (let [res (tc/quick-check
               40
               (prop/for-all [action (gen/elements [:ignore-notification :ignore-response :reject
                                                    :direct-response :execute-rpc :confirm-and-execute :unknown])
                              has-confirm? gen/boolean
                              req-id gen/string-alphanumeric]
                             (let [dec (case action
                                         (:reject :direct-response) {:action action :rpc-response {"jsonrpc" "2.0" "id" req-id "result" {"ok" true}}}
                                         :execute-rpc {:action :execute-rpc :rpc-req {"id" req-id "method" "ping"}}
                                         :confirm-and-execute {:action :confirm-and-execute :tool "bitecho_send" :cmd "send"
                                                               :cmd-map {"cmd" "send"} :rpc-req {"id" req-id}}
                                         {:action action})
                                   plan (bridge/plan-bridge-decision-action dec has-confirm? identity str)]
                               (case action
                                 (:ignore-notification :ignore-response :unknown) (= :ignore (:plan plan))
                                 (:reject :direct-response) (and (= :reply (:plan plan)) (map? (:envelope plan)))
                                 :execute-rpc (and (= :execute-rpc (:plan plan)) (= req-id (:req-id plan)))
                                 :confirm-and-execute (if has-confirm?
                                                        (and (= :confirm-and-execute (:plan plan)) (= req-id (:req-id plan)))
                                                        (and (= :deny (:plan plan)) (= -32002 (:code plan))))))))]
      (is (:pass? res) (pr-str res)))))

(deftest test-g-d2-lifted-mcp-bridge-planners
  (testing "attributed-bc-envelope? and build-bc-scoped-reply"
    (let [valid-env {"channel" bridge/mcp-bridge-channel
                     "app_origin" "app://demo"
                     "reply_channel" "bitecho-mcp-v1/reply/abc12345"}]
      (is (true? (bridge/attributed-bc-envelope? valid-env "https://bitecho.org" "https://bitecho.org")))
      (is (false? (bridge/attributed-bc-envelope? valid-env "https://evil.test" "https://bitecho.org")))
      (is (false? (bridge/attributed-bc-envelope? (dissoc valid-env "reply_channel") "https://bitecho.org" "https://bitecho.org")))
      (is (= {"ok" true "reply_channel" "r1" "client_id" "c1"}
             (bridge/build-bc-scoped-reply {"ok" true} "r1" "c1")))))

  (testing "plan-attributed-bc-request fail-closed and scope routing"
    (let [ok-verify (fn [o c] {:ok? true :app-origin o :cid c :authority "auth1"})
          bad-verify (fn [_ _] {:ok? false :error :origin-mismatch})
          prep (fn [req params _t _c _id] (assoc req "params" params))
          base-env (fn [payload] {"channel" bridge/mcp-bridge-channel
                                  "app_origin" "app://auth1/demo"
                                  "app_cid" "aabbcc"
                                  "payload" payload})]
      (is (= :deny (:plan (bridge/plan-attributed-bc-request
                           {:env-clj (base-env {"jsonrpc" "2.0" "id" "1" "method" "tools/call"
                                                "params" {"name" "bitecho_discover" "arguments" {}}})
                            :verify-app-fn bad-verify :prepare-rpc-fn prep}))))
      (is (= :execute (:plan (bridge/plan-attributed-bc-request
                              {:env-clj (base-env {"jsonrpc" "2.0" "id" "2" "method" "ping"})
                               :verify-app-fn ok-verify :prepare-rpc-fn prep}))))
      (is (= :deny (:plan (bridge/plan-attributed-bc-request
                           {:env-clj (base-env {"jsonrpc" "2.0" "id" "3" "method" "tools/call"
                                                "params" {"name" "bitecho_ctl"
                                                          "arguments" {"cmd" "rpc" "args" {"session_id" "smuggled"}}}})
                            :verify-app-fn ok-verify :prepare-rpc-fn prep}))))
      (let [prompt-res (bridge/plan-attributed-bc-request
                        {:env-clj (base-env {"jsonrpc" "2.0" "id" "4" "method" "tools/call"
                                             "params" {"name" "bitecho_send"
                                                       "arguments" {"subnet_id" "s1" "text" "hi"}}})
                         :verify-app-fn ok-verify :prepare-rpc-fn prep})]
        (is (= :prompt-and-execute (:plan prompt-res)))
        (is (= :mutation (:scope prompt-res))))))

  (testing "validate-artifact-app-launch, build-artifact-app-mount-spec, grant-modal-spec, verify-attributed-app-pointer"
    (let [cid (apply str (repeat 64 "a"))
          bad-launch (bridge/validate-artifact-app-launch {:opts {:cid cid :html "<h1>hi</h1>"} :computed-cid (apply str (repeat 64 "b"))})
          ok-launch (bridge/validate-artifact-app-launch {:opts {:cid cid :authority (apply str (repeat 64 "c"))
                                                                 :path "apps/hello.html" :signatureVerified true
                                                                 :html "<html><body>hi</body></html>"}
                                                          :computed-cid cid})]
      (is (false? (:ok? bad-launch)))
      (is (= :artifact-cid-mismatch (:error bad-launch)))
      (is (true? (:ok? ok-launch)))
      (let [ms (bridge/build-artifact-app-mount-spec {:allowed-peers ["p1"]} (:art-chk ok-launch) "nonce-1")]
        (is (= "nonce-1" (get-in ms [:mount-opts :mountNonce])))
        (is (= "allow-scripts" (get-in ms [:result-extras "sandbox"]))))
      (is (str/includes? (:title-text (bridge/grant-modal-spec :paid-mutation "details")) "ONE-SHOT"))
      (is (str/includes? (:title-text (bridge/grant-modal-spec :mutation "details")) "MUTATION"))
      (let [v-fail (bridge/verify-attributed-app-pointer "invalid-origin" cid nil nil (fn [& _] nil) (fn [_] false))]
        (is (false? (:ok? v-fail)))))))
