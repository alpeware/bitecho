(ns bitecho.bip054-pr2-shells-and-studio-app-test
  "Strict TDD & Adversarial RED tests for BIP-054 PR 2:
   - Lumen M1 (`SID-SMUGGLE` + top-level override strip + lowercase hex normalization +
     leading-colon op strip + default-empty hosted-app `allowed-peers`/`allowed-ops`).
   - Lumen M2 (`SINCE-SEQ-CRASH` non-integer `:since-seq`, non-map payload coercion,
     clamped `init-state` quotas, bounded turn `:reply`).
   - Lumen Stage-1 M1 (`--media-type` CLI parsing, `.html` media-type inference,
     `exec-artifact-put` blob media-type propagation).
   - Nexus #2 + Lumen M2 + Axiom M1 (`args/parse-light-node-args` for `--enable-mealy-rpc`,
     `--mealy-workspace-roots`, `--mealy-allow-unsandboxed`; verified `:member-subnets` from
     local `:subnet-policies` never peer-asserted; `seed-mealy-rpc-policy` boot seeding;
     live E2EE `:peer-rpc-req` `:mealy/launch` admission vs non-member denial).
   - Prototype `resources/apps/mealy-studio.html` validation & strict CSP wrapping (JVM)."
  (:require [bitecho.browser-cli :as browser-cli]
            #?(:clj [bitecho.crypto :as crypto])
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.transport.mealy-rpc :as mealy-rpc]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def ^:private alice-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private bob-pk   "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private sample-cid "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
(def ^:private valid-sid "f0e1d2c3b4a5968778695a4b3c2d1e0f")

(deftest test-lumen-m1-sid-smuggle-and-top-level-override-strip
  (let [app-origin (str "bitecho-app://" alice-pk "/apps/mealy-studio/index.html")
        nonce "nonce-1122334455667788"
        base-policy {:mutation-policy :allow-with-confirm
                     :allowed-tools #{"bitecho_ctl"}
                     :allowed-peers #{bob-pk}
                     :allowed-ops #{"mealy/launch" "mealy/chat"}
                     :app-origin app-origin
                     :app-cid sample-cid
                     :capability-scope "bitecho.org/dev:mealy"
                     :mount-nonce nonce}]
    (testing "Lumen M1: explicit session_id/session-id/to in args or top-level is rejected fail-closed"
      (doseq [smuggle-args [{"peer" bob-pk "session_id" "alice-secret-sid" "op" "mealy/launch"}
                            {"peer" bob-pk "session-id" "alice-secret-sid" "op" "mealy/launch"}
                            {"peer" bob-pk "to" alice-pk "op" "mealy/launch"}]]
        (let [dec (mcp-bridge/evaluate-bridge-request
                   {:transport :post-message
                    :source-origin "null"
                    :self-origin "https://bitecho.org"
                    :source-matched? true
                    :sandboxed-null-origin? true
                    :policy base-policy
                    :envelope {"channel" "bitecho-mcp-v1"
                               "mount_nonce" nonce
                               "payload" {"jsonrpc" "2.0"
                                          "id" 10
                                          "method" "tools/call"
                                          "params" {"name" "bitecho_ctl"
                                                    "arguments" {"cmd" "rpc" "args" smuggle-args}}}}})]
          (is (false? (:ok? dec)))
          (is (= :mcp-bridge-session-smuggle-rejected (:error dec))))))

    (testing "Axiom L1: conflicting top-level peer vs nested args peer fails closed"
      (let [dec (mcp-bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "null"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :sandboxed-null-origin? true
                  :policy base-policy
                  :envelope {"channel" "bitecho-mcp-v1"
                             "mount_nonce" nonce
                             "payload" {"jsonrpc" "2.0"
                                        "id" 11
                                        "method" "tools/call"
                                        "params" {"name" "bitecho_ctl"
                                                  "arguments" {"cmd" "rpc"
                                                               "peer" alice-pk
                                                               "args" {"peer" bob-pk "op" "mealy/launch"}}}}}})]
        (is (false? (:ok? dec)))
        (is (= :mcp-bridge-peer-not-permitted (:error dec)))))

    (testing "Axiom L1: conflicting top-level op vs nested args op fails closed"
      (let [dec (mcp-bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "null"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :sandboxed-null-origin? true
                  :policy base-policy
                  :envelope {"channel" "bitecho-mcp-v1"
                             "mount_nonce" nonce
                             "payload" {"jsonrpc" "2.0"
                                        "id" 110
                                        "method" "tools/call"
                                        "params" {"name" "bitecho_ctl"
                                                  "arguments" {"cmd" "rpc"
                                                               "op" "sci-eval"
                                                               "args" {"peer" bob-pk "op" "mealy/launch"}}}}}})]
        (is (false? (:ok? dec)))
        (is (= :mcp-bridge-op-not-permitted (:error dec)))))

    (testing "Lumen M1 + L1: uppercase hex peer + leading-colon op normalize cleanly and top-level spoofed fields are stripped"
      (let [dec (mcp-bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "null"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :sandboxed-null-origin? true
                  :policy base-policy
                  :envelope {"channel" "bitecho-mcp-v1"
                             "mount_nonce" nonce
                             "payload" {"jsonrpc" "2.0"
                                        "id" 12
                                        "method" "tools/call"
                                        "params" {"name" "bitecho_ctl"
                                                  "arguments" {"cmd" "rpc"
                                                               "app_origin" "bitecho-app://evil/x"
                                                               "app_cid" "0000"
                                                               "capability_scope" "admin"
                                                               "args" {"peer" (str/upper-case bob-pk)
                                                                       "op" ":mealy/launch"}}}}}})]
        (is (true? (:ok? dec)))
        (is (= :confirm-and-execute (:action dec)))
        (let [top-args (get-in dec [:rpc-req "params" "arguments"])
              nested (get top-args "args")]
          (is (nil? (get top-args "app_origin")))
          (is (nil? (get top-args "app_cid")))
          (is (nil? (get top-args "capability_scope")))
          (is (= bob-pk (get nested "peer")))
          (is (= app-origin (get nested "app_origin")))
          (is (= sample-cid (get nested "app_cid"))))))

    (testing "Axiom L1: hosted-app policy with :app-origin but omitted :allowed-peers defaults to deny-all"
      (let [dec (mcp-bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "null"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :sandboxed-null-origin? true
                  :policy {:mutation-policy :allow-with-confirm
                           :allowed-tools #{"bitecho_ctl"}
                           :app-origin app-origin
                           :app-cid sample-cid
                           :mount-nonce nonce}
                  :envelope {"channel" "bitecho-mcp-v1"
                             "mount_nonce" nonce
                             "payload" {"jsonrpc" "2.0"
                                        "id" 13
                                        "method" "tools/call"
                                        "params" {"name" "bitecho_ctl"
                                                  "arguments" {"cmd" "rpc"
                                                               "args" {"peer" bob-pk "op" "mealy/launch"}}}}}})]
        (is (false? (:ok? dec)))
        (is (= :mcp-bridge-peer-not-permitted (:error dec)))))

    (testing "Axiom L1: conflicting top-level op vs nested args op fails closed"
      (let [dec (mcp-bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "null"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :sandboxed-null-origin? true
                  :policy base-policy
                  :envelope {"channel" "bitecho-mcp-v1"
                             "mount_nonce" nonce
                             "payload" {"jsonrpc" "2.0"
                                        "id" 110
                                        "method" "tools/call"
                                        "params" {"name" "bitecho_ctl"
                                                  "arguments" {"cmd" "rpc"
                                                               "op" "sci-eval"
                                                               "args" {"peer" bob-pk "op" "mealy/launch"}}}}}})]
        (is (false? (:ok? dec)))
        (is (= :mcp-bridge-op-not-permitted (:error dec)))))))

(deftest test-lumen-m2-since-seq-non-integer-quota-clamps-and-reply-cap
  (testing "Axiom L2: init-state clamps extreme quota options"
    (let [st (mealy-rpc/init-state {:enabled? true
                                    :max-sessions 999999
                                    :max-sessions-per-owner 0
                                    :max-message-bytes 1
                                    :max-reply-bytes 50})]
      (is (= 32 (:max-sessions st)))
      (is (= 1 (:max-sessions-per-owner st)))
      (is (= 32 (:max-message-bytes st)))
      (is (= 256 (:max-reply-bytes st)))))

  (testing "Lumen M2: :since-seq \"evil\" and non-map payload never throw; oversized reply is capped"
    (let [st0 (mealy-rpc/init-state {:enabled? true
                                     :workspace-roots ["/home/simonpure/src/alpeware"]
                                     :max-reply-bytes 256})
          [st1 _] (mealy-rpc/transition
                   st0
                   {:type :mealy-rpc-request
                    :req-id "l1"
                    :authenticated-sender alice-pk
                    :member-subnets ["bitecho.org/dev"]
                    :op :mealy/launch
                    :now-ms 1000
                    :payload {:session-id valid-sid
                              :model "gemini-2.5-pro"
                              :harness :mock
                              :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          ;; Non-integer :since-seq "evil" must NOT throw ClassCastException
          [_ fxs-tr] (mealy-rpc/transition
                      st1
                      {:type :mealy-rpc-request
                       :req-id "t1"
                       :authenticated-sender alice-pk
                       :member-subnets ["bitecho.org/dev"]
                       :op :mealy/traces
                       :now-ms 2000
                       :payload {:session-id valid-sid :since-seq "evil" :limit "bad"}})
          r-tr (first (filter #(= :mealy-rpc-reply (:effect %)) fxs-tr))
          ;; Non-map payload fails closed without throwing
          [_ fxs-bad] (mealy-rpc/transition
                       st1
                       {:type :mealy-rpc-request
                        :req-id "b1"
                        :authenticated-sender alice-pk
                        :member-subnets ["bitecho.org/dev"]
                        :op :mealy/chat
                        :now-ms 2500
                        :payload "not-a-map"})
          r-bad (first (filter #(= :mealy-rpc-reply (:effect %)) fxs-bad))
          ;; Oversized reply capped
          [st2 fxs-c] (mealy-rpc/transition
                       st1
                       {:type :mealy-rpc-request
                        :req-id "c1"
                        :authenticated-sender alice-pk
                        :member-subnets ["bitecho.org/dev"]
                        :op :mealy/chat
                        :now-ms 3000
                        :payload {:session-id valid-sid :message "big"}})
          spawn-fx (first (filter #(= :execute-mealy-turn (:effect %)) fxs-c))
          [_ fxs-done] (mealy-rpc/transition
                        st2
                        {:type :mealy-turn-completed
                         :session-id valid-sid
                         :generation (:generation spawn-fx)
                         :turn-id (:turn-id spawn-fx)
                         :now-ms 3500
                         :ok? true
                         :reply (apply str (repeat 2000 "z"))
                         :trace {:ok true}})
          r-done (first (filter #(= :mealy-rpc-reply (:effect %)) fxs-done))]
      (is (true? (:ok? r-tr)))
      (is (false? (:ok? r-bad)))
      (is (true? (:ok? r-done)))
      (is (str/ends-with? (str (get-in r-done [:result :reply])) "...[TRUNCATED]")))))

(deftest test-media-type-cli-and-storage-propagation
  (testing "Lumen Stage-1 M1: CLI put parses --media-type and core infers .html -> text/html"
    (let [cmd (cli/parse-cli-command ["put" "--subnet-id" "bitecho.org/dev"
                                      "--path" "apps/mealy-studio/index.html"
                                      "--media-type" "text/html"
                                      "--text" "<!doctype html><b>hi</b>"])]
      (is (true? (:ok? cmd)))
      (is (= "text/html" (get-in cmd [:cmd-map "media_type"])))
      (is (= "text/html; charset=utf-8" (hub-storage/infer-artifact-media-type "apps/studio/index.html" nil)))
      (is (= "text/html" (hub-storage/infer-artifact-media-type "apps/studio/index.html" "text/html"))))))

(deftest test-args-verified-member-subnets-and-mealy-boot-seeding
  (testing "args/parse-light-node-args parses --enable-mealy-rpc, --mealy-workspace-roots, --mealy-dev-members, --mealy-allow-unsandboxed"
    (let [parsed (light-args/parse-light-node-args
                  ["serve" "--enable-mealy-rpc" "--mealy-allow-unsandboxed"
                   "--mealy-workspace-roots" "/home/simonpure/src/alpeware,/tmp/ws"
                   "--mealy-dev-members" (str alice-pk "," bob-pk)]
                  {})]
      (is (true? (:enable-mealy-rpc? parsed)))
      (is (true? (:mealy-allow-unsandboxed? parsed)))
      (is (= ["/home/simonpure/src/alpeware" "/tmp/ws"] (:mealy-workspace-roots parsed)))
      (is (= [alice-pk bob-pk] (:mealy-dev-members parsed)))))

  (testing "init-node-runtime preserves :mealy-rpc state when --enable-mealy-rpc is passed"
    (let [rt (light-rt/init-node-runtime
              {:mealy-rpc {:state (mealy-rpc/init-state {:enabled? true
                                                         :workspace-roots ["/tmp/ws"]
                                                         :allow-unsandboxed? true})
                           :procs {}}})]
      (is (true? (get-in rt [:mealy-rpc :state :enabled?])))
      (is (= ["/tmp/ws"] (get-in rt [:mealy-rpc :state :workspace-roots])))
      (is (true? (get-in rt [:mealy-rpc :state :allow-unsandboxed?])))))

  (testing "Nexus #2 + Lumen M2/H3: verified-member-subnets-for-peer & seed-mealy-rpc-policy with --mealy-dev-members"
    (let [st0 {:pubkey bob-pk}
          st1 (hub-ops/seed-mealy-rpc-policy st0 [alice-pk])]
      (is (= ["bitecho.org/dev"] (hub-ops/verified-member-subnets-for-peer st1 alice-pk)))
      (is (= [] (hub-ops/verified-member-subnets-for-peer st1 bob-pk)))
      (is (true? (get-in st1 [:peer-rpc-state :policy :subnets "bitecho.org/dev" :require-verified-member?])))
      (is (contains? (get-in st1 [:peer-rpc-state :policy :subnets "bitecho.org/dev" :allow]) :mealy/launch))
      ;; Verify peer-rpc admits Alice (verified member) and denies Bob (not a member)
      (let [[_ fx-ok] (peer-rpc/reduce-peer-rpc-server
                       (:peer-rpc-state st1)
                       {:type :admit-req
                        :req-id "m-ok"
                        :authenticated-sender alice-pk
                        :op :mealy/launch
                        :member-subnets (hub-ops/verified-member-subnets-for-peer st1 alice-pk)
                        :now-ms 5000
                        :req-ts-ms 5000})
            [_ fx-no] (peer-rpc/reduce-peer-rpc-server
                       (:peer-rpc-state st1)
                       {:type :admit-req
                        :req-id "m-no"
                        :authenticated-sender bob-pk
                        :op :mealy/launch
                        :member-subnets (hub-ops/verified-member-subnets-for-peer st1 bob-pk)
                        :now-ms 5000
                        :req-ts-ms 5000})]
        (is (some #(= :execute-peer-rpc (:effect %)) fx-ok))
        (is (not (some #(= :execute-peer-rpc (:effect %)) fx-no))))))

  (testing "Lumen H2: read-only rpc-responses lookup works end-to-end via cli/parse-cli-command, browser-cli/dispatch-browser-cli, and mcp_bridge"
    (is (contains? mcp-bridge/read-only-ctl-cmds "rpc-responses"))
    (let [parsed (cli/parse-cli-command ["rpc-responses" "--req-id" "rpc-1"])
          st {:pubkey bob-pk
              :peer-rpc-responses {"rpc-1" {:ok? true :result {:session-id valid-sid :privkey_hex "secret"}}}}
          disp (browser-cli/dispatch-browser-cli st "rpc-responses" {:req_id "rpc-1"} nil)]
      (is (true? (:ok? parsed)))
      (is (= "rpc-responses" (get-in parsed [:cmd-map "cmd"])))
      (is (= "rpc-1" (get-in parsed [:cmd-map "req_id"])))
      (is (true? (get-in disp [:response "ok"])))
      (is (true? (get-in disp [:response "found"])))
      (is (= valid-sid (get-in disp [:response "response" :result :session-id])))
      (is (not (contains? (get-in disp [:response "response" :result]) :privkey_hex))))))

#?(:clj
   (deftest test-prototype-mealy-studio-html-passes-hosted-app-security-gates
     (let [html (slurp "resources/apps/mealy-studio.html")
           cid (crypto/sha256-hex (.getBytes ^String html "UTF-8"))
           chk (mcp-bridge/validate-hosted-html-artifact
                {:authority alice-pk
                 :path "apps/mealy-studio/index.html"
                 :cid cid
                 :media-type "text/html; charset=utf-8"
                 :signature-verified? true
                 :html html})
           wrapped (mcp-bridge/wrap-sandboxed-html-srcdoc html)]
       (is (true? (:ok? chk)))
       (is (str/includes? html "bitecho-mcp-v1"))
       (is (str/includes? html "mount_nonce"))
       (is (str/includes? html "rpc-responses"))
       (is (str/includes? html "ev.source !== window.parent"))
       (is (not (re-find #"(?i)https?://" html)))
       (is (< (str/index-of (str/lower-case wrapped) "content-security-policy")
              (str/index-of (str/lower-case wrapped) "<script"))))))
