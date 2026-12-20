(ns bitecho.bip054-pr1-mealy-rpc-and-hosted-html-test
  "Strict TDD generative, model-based, and adversarial RED tests for BIP-054 PR 1:
   - Pure Sans-IO dev-subnet-gated Mealy Agent RPC (`bitecho.transport.mealy-rpc`):
     host opt-in, verified `bitecho.org/dev` membership, per-session owner binding,
     workspace-root containment + sensitive path & `.git/hooks` blocklist,
     model argv-injection guard (`Axiom M3`), unsandboxed opt-in gate (`Axiom M1`),
     allowlist-only child env scrubbing, single in-flight turn, per-owner rate &
     session quotas, CSPRNG session-id validation, bounded secret-redacted traces,
     generation-tagged lifecycle + stale-generation callback rejection (`Rule 4/5`).
   - Pure Browser MCP Bridge hosted `text/html` web-app & RPC policy (`bitecho.light-node.mcp-bridge`):
     `rpc-policy`/`rpc-respond` forbidden (`Lumen M3`), signed artifact validation +
     `(app-origin, cid)` grant pinning (`Axiom M2`), strict CSP injection before any
     `<script>`/`<link>` + `<meta http-equiv=refresh>` / `<base>` stripping (`Nexus #1`, `Lumen L1`),
     per-mount nonce verification (`Axiom M2`), bridged `rpc`/`repl` `:mutating` gate +
     `:allowed-peers`/`:allowed-ops` enforcement + host-injected `app_origin`/`app_cid`/`capability_scope`."
  (:require [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.transport.mealy-rpc :as mealy-rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private alice-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private bob-pk   "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private sample-cid "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
(def ^:private sample-cid-2 "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
(def ^:private valid-sid-1 "f0e1d2c3b4a5968778695a4b3c2d1e0f")
(def ^:private valid-sid-2 "11223344556677889900aabbccddeeff")

(defn- enabled-state
  [& [overrides]]
  (mealy-rpc/init-state
   (merge {:enabled? true
           :workspace-roots ["/home/simonpure/src/alpeware"]
           :sandbox-mode :bwrap
           :allow-unsandboxed? false}
          overrides)))

;; ============================================================================
;; 1. Generative Invariants (Rule 1: clojure.test.check)
;; ============================================================================

(deftest prop-model-id-rejects-argv-injection-and-control-chars
  (let [bad-prefix-gen (gen/fmap (fn [[p s]] (str p s))
                                 (gen/tuple (gen/elements ["-" "--" "." " " "\t" "\n"])
                                            (gen/not-empty gen/string-alphanumeric)))
        good-model-gen (gen/fmap (fn [[a b]] (str a "-" b))
                                 (gen/tuple (gen/elements ["gemini" "claude" "llama" "agy"])
                                            (gen/elements ["2.5-pro" "3.0" "local/v1" "flash:latest"])))
        p1 (prop/for-all [m bad-prefix-gen]
                         (not (:ok? (mealy-rpc/validate-model m nil))))
        p2 (prop/for-all [m good-model-gen]
                         (:ok? (mealy-rpc/validate-model m nil)))]
    (is (:pass? (tc/quick-check 50 p1)))
    (is (:pass? (tc/quick-check 50 p2)))))

(deftest prop-workspace-dir-never-escapes-roots-or-hits-sensitive-paths
  (let [bad-paths-gen (gen/elements
                       ["/home/simonpure/src/alpeware/../.ssh"
                        "/home/simonpure/src/alpeware/hive/../../.bitecho"
                        "/home/simonpure/.ssh"
                        "/home/simonpure/.bitecho/light-node"
                        "/home/simonpure/.gemini/antigravity-cli"
                        "/home/simonpure/src/alpeware/hive/.git/hooks"
                        "/etc/passwd"
                        "/proc/self"
                        "/var/log"
                        "/root/.ssh"
                        "/tmp/outside"
                        "relative/../escape"
                        "/home/simonpure/src/alpeware/hive\u0000evil"])
        roots ["/home/simonpure/src/alpeware"]
        p (prop/for-all [p-str bad-paths-gen]
                        (not (:ok? (mealy-rpc/validate-workspace-dir p-str roots))))]
    (is (:pass? (tc/quick-check 40 p)))))

(deftest prop-wrap-sandboxed-html-srcdoc-always-places-csp-first-and-strips-refresh-base
  (let [body-gen (gen/elements
                  ["<script>alert(1)</script>"
                   "<html><head><base href=\"https://evil.test/\"><meta http-equiv=\"refresh\" content=\"0;url=https://evil.test\"><script>x()</script></head><body>hi</body></html>"
                   "<!DOCTYPE html><META HTTP-EQUIV='REFRESH' CONTENT='1;URL=http://x'><BASE HREF='https://x'><link rel='stylesheet' href='https://x'><div>ok</div>"
                   "<meta http-equiv=refresh content=0><script>1</script>"
                   "plain text no tags"])
        p (prop/for-all [html body-gen]
                        (let [wrapped (mcp-bridge/wrap-sandboxed-html-srcdoc html)
                              lc (str/lower-case wrapped)
                              csp-idx (str/index-of lc "http-equiv=\"content-security-policy\"")
                              script-idx (str/index-of lc "<script")
                              link-idx (str/index-of lc "<link")]
                          (and (some? csp-idx)
                               (or (nil? script-idx) (< csp-idx script-idx))
                               (or (nil? link-idx) (< csp-idx link-idx))
                               (not (re-find #"(?i)http-equiv\s*=\s*['\"]?refresh" wrapped))
                               (not (re-find #"(?i)<base[\s/>]" wrapped)))))]
    (is (:pass? (tc/quick-check 30 p)))))

(deftest prop-model-based-mealy-rpc-lifecycle-invariants
  (let [cmd-gen (gen/vector
                 (gen/one-of
                  [(gen/return {:kind :launch :sender alice-pk :sid valid-sid-1})
                   (gen/return {:kind :chat :sender alice-pk :sid valid-sid-1 :msg "hello"})
                   (gen/return {:kind :chat-cross-owner :sender bob-pk :sid valid-sid-1 :msg "hijack"})
                   (gen/return {:kind :complete-ok :sid valid-sid-1})
                   (gen/return {:kind :complete-stale :sid valid-sid-1})
                   (gen/return {:kind :traces :sender alice-pk :sid valid-sid-1})
                   (gen/return {:kind :reap :dt 2000000})
                   (gen/return {:kind :stop :sender alice-pk :sid valid-sid-1})])
                 1 15)
        p (prop/for-all [cmds cmd-gen]
                        (loop [st (enabled-state)
                               now-ms 1000000
                               idx 0
                               remaining cmds]
                          (if (empty? remaining)
                            (and (<= (count (:sessions st)) (:max-sessions st))
                                 (>= (get-in st [:diagnostics :ignored-stale] 0) 0))
                            (let [c (first remaining)
                                  t (+ now-ms (* 1000 (inc idx)))
                                  [st2 _fxs]
                                  (case (:kind c)
                                    :launch
                                    (mealy-rpc/transition
                                     st
                                     {:type :mealy-rpc-request
                                      :req-id (str "r-" idx)
                                      :authenticated-sender (:sender c)
                                      :member-subnets ["bitecho.org/dev"]
                                      :op :mealy/launch
                                      :now-ms t
                                      :payload {:session-id (:sid c)
                                                :model "gemini-2.5-pro"
                                                :harness :mock
                                                :workspace-dir "/home/simonpure/src/alpeware/hive"}})

                                    :chat
                                    (mealy-rpc/transition
                                     st
                                     {:type :mealy-rpc-request
                                      :req-id (str "r-" idx)
                                      :authenticated-sender (:sender c)
                                      :member-subnets ["bitecho.org/dev"]
                                      :op :mealy/chat
                                      :now-ms t
                                      :payload {:session-id (:sid c) :message (:msg c)}})

                                    :chat-cross-owner
                                    (mealy-rpc/transition
                                     st
                                     {:type :mealy-rpc-request
                                      :req-id (str "r-" idx)
                                      :authenticated-sender (:sender c)
                                      :member-subnets ["bitecho.org/dev"]
                                      :op :mealy/chat
                                      :now-ms t
                                      :payload {:session-id (:sid c) :message (:msg c)}})

                                    :complete-ok
                                    (let [sess (get-in st [:sessions (:sid c)])]
                                      (mealy-rpc/transition
                                       st
                                       {:type :mealy-turn-completed
                                        :session-id (:sid c)
                                        :generation (or (:generation sess) 1)
                                        :turn-id (or (:in-flight-turn-id sess) "none")
                                        :now-ms t
                                        :ok? true
                                        :reply "ok"
                                        :trace {:kind :turn :summary "done"}}))

                                    :complete-stale
                                    (mealy-rpc/transition
                                     st
                                     {:type :mealy-turn-completed
                                      :session-id (:sid c)
                                      :generation 0
                                      :turn-id "stale-turn"
                                      :now-ms t
                                      :ok? true
                                      :reply "stale"})

                                    :traces
                                    (mealy-rpc/transition
                                     st
                                     {:type :mealy-rpc-request
                                      :req-id (str "r-" idx)
                                      :authenticated-sender (:sender c)
                                      :member-subnets ["bitecho.org/dev"]
                                      :op :mealy/traces
                                      :now-ms t
                                      :payload {:session-id (:sid c)}})

                                    :reap
                                    (mealy-rpc/transition st {:type :mealy-reap-expired :now-ms (+ t (:dt c))})

                                    :stop
                                    (mealy-rpc/transition
                                     st
                                     {:type :mealy-rpc-request
                                      :req-id (str "r-" idx)
                                      :authenticated-sender (:sender c)
                                      :member-subnets ["bitecho.org/dev"]
                                      :op :mealy/stop
                                      :now-ms t
                                      :payload {:session-id (:sid c)}}))]
                              (recur st2 t (inc idx) (rest remaining))))))]
    (is (:pass? (tc/quick-check 35 p)))))

;; ============================================================================
;; 2. Adversarial RED Tests — Mealy Agent RPC (`mealy_rpc.cljc`)
;; ============================================================================

(deftest test-mealy-rpc-default-deny-and-dev-subnet-gate
  (testing "Disabled by default fails closed with counted :diagnose"
    (let [[st fxs] (mealy-rpc/transition
                    (mealy-rpc/init-state {})
                    {:type :mealy-rpc-request
                     :req-id "r1"
                     :authenticated-sender alice-pk
                     :member-subnets ["bitecho.org/dev"]
                     :op :mealy/launch
                     :now-ms 1000
                     :payload {:session-id valid-sid-1
                               :model "gemini-2.5-pro"
                               :harness :mock
                               :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          reply (first (filter #(= :mealy-rpc-reply (:effect %)) fxs))]
      (is (false? (:ok? reply)))
      (is (= :mealy-rpc-disabled (:error reply)))
      (is (= 1 (get-in st [:diagnostics :denied])))))

  (testing "Non-dev-subnet caller fails closed with :mealy-rpc-subnet-denied"
    (let [[st fxs] (mealy-rpc/transition
                    (enabled-state)
                    {:type :mealy-rpc-request
                     :req-id "r2"
                     :authenticated-sender alice-pk
                     :member-subnets ["bitecho.org/welcome-01"]
                     :op :mealy/launch
                     :now-ms 1000
                     :payload {:session-id valid-sid-1
                               :model "gemini-2.5-pro"
                               :harness :mock
                               :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          reply (first (filter #(= :mealy-rpc-reply (:effect %)) fxs))]
      (is (false? (:ok? reply)))
      (is (= :mealy-rpc-subnet-denied (:error reply)))
      (is (= 1 (get-in st [:diagnostics :subnet-denied]))))))

(deftest test-mealy-rpc-unsandboxed-gate-and-env-scrubbing
  (testing "Axiom M1: non-mock harness without sandbox or --mealy-allow-unsandboxed fails closed"
    (let [[_ fxs] (mealy-rpc/transition
                   (enabled-state {:sandbox-mode :none :allow-unsandboxed? false})
                   {:type :mealy-rpc-request
                    :req-id "r-unsb"
                    :authenticated-sender alice-pk
                    :member-subnets ["bitecho.org/dev"]
                    :op :mealy/launch
                    :now-ms 1000
                    :payload {:session-id valid-sid-1
                              :model "gemini-2.5-pro"
                              :harness :agy
                              :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          reply (first (filter #(= :mealy-rpc-reply (:effect %)) fxs))]
      (is (false? (:ok? reply)))
      (is (= :mealy-unsandboxed-opt-in-required (:error reply)))))

  (testing "Axiom M1: scrub-child-env keeps only strict allowlist and drops secrets"
    (let [clean (mealy-rpc/scrub-child-env
                 {"PATH" "/usr/bin:/bin"
                  "HOME" "/home/simonpure"
                  "LANG" "C.UTF-8"
                  "BITECHO_KEYSTORE_PASS" "super-secret"
                  "GEMINI_API_KEY" "AIzaSecret"
                  "AWS_SECRET_ACCESS_KEY" "aws-secret"})]
      (is (= "/usr/bin:/bin" (get clean "PATH")))
      (is (= "/home/simonpure" (get clean "HOME")))
      (is (nil? (get clean "BITECHO_KEYSTORE_PASS")))
      (is (nil? (get clean "GEMINI_API_KEY")))
      (is (nil? (get clean "AWS_SECRET_ACCESS_KEY")))))

  (testing "Axiom M3: build-harness-argv rejects option injection in model and safely binds leading-dash prompts"
    (let [bad (mealy-rpc/build-harness-argv {:harness :agy :model "--malicious" :prompt "hi"})
          ok  (mealy-rpc/build-harness-argv {:harness :agy :model "gemini-2.5-pro" :prompt "hi"})
          dash (mealy-rpc/build-harness-argv {:harness :agy :model "gemini-2.5-pro" :prompt "--version -rf"})]
      (is (false? (:ok? bad)))
      (is (= :mealy-invalid-model (:error bad)))
      (is (true? (:ok? ok)))
      (is (= "agy" (:bin ok)))
      (is (false? (:shell? ok)))
      (is (= ["--model" "gemini-2.5-pro" "--output-format" "json" "--print=hi"] (:args ok)))
      (is (= ["--model" "gemini-2.5-pro" "--output-format" "json" "--print=--version -rf"] (:args dash)))
      (let [env (mealy-rpc/scrub-child-env {"PATH" "/usr/bin"
                                            "XDG_RUNTIME_DIR" "/run/user/1000"
                                            "DBUS_SESSION_BUS_ADDRESS" "unix:path=/run/user/1000/bus"
                                            "BITECHO_KEYSTORE_PASSPHRASE" "secret"
                                            "GEMINI_API_KEY" "AIza-secret"})]
        (is (= "/run/user/1000" (get env "XDG_RUNTIME_DIR")))
        (is (= "unix:path=/run/user/1000/bus" (get env "DBUS_SESSION_BUS_ADDRESS")))
        (is (nil? (get env "BITECHO_KEYSTORE_PASSPHRASE")))
        (is (nil? (get env "GEMINI_API_KEY")))))))

(deftest test-mealy-rpc-owner-isolation-in-flight-turn-and-secret-redaction
  (let [[st1 fxs1] (mealy-rpc/transition
                    (enabled-state)
                    {:type :mealy-rpc-request
                     :req-id "r-launch"
                     :authenticated-sender alice-pk
                     :member-subnets ["bitecho.org/dev"]
                     :op :mealy/launch
                     :now-ms 10000
                     :payload {:session-id valid-sid-1
                               :model "gemini-2.5-pro"
                               :harness :mock
                               :workspace-dir "/home/simonpure/src/alpeware/hive"}})
        launch-reply (first (filter #(= :mealy-rpc-reply (:effect %)) fxs1))]
    (is (true? (:ok? launch-reply)))
    (is (= valid-sid-1 (get-in launch-reply [:result :session-id])))

    (testing "Cross-owner :mealy/chat, :mealy/traces, :mealy/stop fail closed; :mealy/list hides Alice's session"
      (doseq [op [:mealy/chat :mealy/traces :mealy/stop]]
        (let [[_ fxs] (mealy-rpc/transition
                       st1
                       {:type :mealy-rpc-request
                        :req-id (str "bob-" (name op))
                        :authenticated-sender bob-pk
                        :member-subnets ["bitecho.org/dev"]
                        :op op
                        :now-ms 11000
                        :payload {:session-id valid-sid-1 :message "steal"}})
              r (first (filter #(= :mealy-rpc-reply (:effect %)) fxs))]
          (is (false? (:ok? r)))
          (is (= :mealy-session-owner-mismatch (:error r)))))
      (let [[_ fxs-list] (mealy-rpc/transition
                          st1
                          {:type :mealy-rpc-request
                           :req-id "bob-list"
                           :authenticated-sender bob-pk
                           :member-subnets ["bitecho.org/dev"]
                           :op :mealy/list
                           :now-ms 11500
                           :payload {}})
            r-list (first (filter #(= :mealy-rpc-reply (:effect %)) fxs-list))]
        (is (true? (:ok? r-list)))
        (is (empty? (get-in r-list [:result :sessions])))))

    (testing "Single in-flight turn per session + secret redaction on turn completion & traces"
      (let [[st2 fxs2] (mealy-rpc/transition
                        st1
                        {:type :mealy-rpc-request
                         :req-id "alice-chat-1"
                         :authenticated-sender alice-pk
                         :member-subnets ["bitecho.org/dev"]
                         :op :mealy/chat
                         :now-ms 12000
                         :payload {:session-id valid-sid-1 :message "run check"}})
            spawn-fx (first (filter #(= :execute-mealy-turn (:effect %)) fxs2))]
        (is (some? spawn-fx))
        ;; Second concurrent chat must fail closed with :mealy-turn-already-in-flight
        (let [[_ fxs-dup] (mealy-rpc/transition
                           st2
                           {:type :mealy-rpc-request
                            :req-id "alice-chat-2"
                            :authenticated-sender alice-pk
                            :member-subnets ["bitecho.org/dev"]
                            :op :mealy/chat
                            :now-ms 12500
                            :payload {:session-id valid-sid-1 :message "parallel"}})
              r-dup (first (filter #(= :mealy-rpc-reply (:effect %)) fxs-dup))]
          (is (false? (:ok? r-dup)))
          (is (= :mealy-turn-already-in-flight (:error r-dup))))
        ;; Complete turn with embedded secret -> redacted in reply and traces
        (let [[st3 fxs3] (mealy-rpc/transition
                          st2
                          {:type :mealy-turn-completed
                           :session-id valid-sid-1
                           :generation (:generation spawn-fx)
                           :turn-id (:turn-id spawn-fx)
                           :now-ms 13000
                           :ok? true
                           :reply "done passphrase=hunter2"
                           :trace {:privkey_hex "deadbeef" :note "token=secret123"}})
              reply3 (first (filter #(= :mealy-rpc-reply (:effect %)) fxs3))
              [_ fxs-tr] (mealy-rpc/transition
                          st3
                          {:type :mealy-rpc-request
                           :req-id "alice-tr"
                           :authenticated-sender alice-pk
                           :member-subnets ["bitecho.org/dev"]
                           :op :mealy/traces
                           :now-ms 13500
                           :payload {:session-id valid-sid-1}})
              r-tr (first (filter #(= :mealy-rpc-reply (:effect %)) fxs-tr))
              traces (get-in r-tr [:result :traces])]
          (is (true? (:ok? reply3)))
          (is (not (str/includes? (str (get-in reply3 [:result :reply])) "hunter2")))
          (is (= 1 (count traces)))
          (is (not (contains? (:data (first traces)) :privkey_hex)))
          (is (not (str/includes? (str (get-in (first traces) [:data :note])) "secret123"))))))))

(deftest test-mealy-rpc-quotas-and-message-size-cap
  (testing "Oversized message rejected"
    (let [[st1 _] (mealy-rpc/transition
                   (enabled-state {:max-message-bytes 32})
                   {:type :mealy-rpc-request
                    :req-id "l1"
                    :authenticated-sender alice-pk
                    :member-subnets ["bitecho.org/dev"]
                    :op :mealy/launch
                    :now-ms 1000
                    :payload {:session-id valid-sid-1
                              :model "gemini-2.5-pro"
                              :harness :mock
                              :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          [_ fxs] (mealy-rpc/transition
                   st1
                   {:type :mealy-rpc-request
                    :req-id "c1"
                    :authenticated-sender alice-pk
                    :member-subnets ["bitecho.org/dev"]
                    :op :mealy/chat
                    :now-ms 2000
                    :payload {:session-id valid-sid-1 :message (apply str (repeat 100 "x"))}})
          r (first (filter #(= :mealy-rpc-reply (:effect %)) fxs))]
      (is (false? (:ok? r)))
      (is (= :mealy-message-too-large (:error r)))))

  (testing "Predictable short session-id rejected (CSPRNG requirement)"
    (let [[_ fxs] (mealy-rpc/transition
                   (enabled-state)
                   {:type :mealy-rpc-request
                    :req-id "l-short"
                    :authenticated-sender alice-pk
                    :member-subnets ["bitecho.org/dev"]
                    :op :mealy/launch
                    :now-ms 1000
                    :payload {:session-id "1"
                              :model "gemini-2.5-pro"
                              :harness :mock
                              :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          r (first (filter #(= :mealy-rpc-reply (:effect %)) fxs))]
      (is (false? (:ok? r)))
      (is (= :mealy-invalid-session-id (:error r)))))

  (testing "Per-owner session quota enforced"
    (let [[st1 _] (mealy-rpc/transition
                   (enabled-state {:max-sessions-per-owner 1})
                   {:type :mealy-rpc-request
                    :req-id "l1"
                    :authenticated-sender alice-pk
                    :member-subnets ["bitecho.org/dev"]
                    :op :mealy/launch
                    :now-ms 1000
                    :payload {:session-id valid-sid-1
                              :model "gemini-2.5-pro"
                              :harness :mock
                              :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          [_ fxs2] (mealy-rpc/transition
                    st1
                    {:type :mealy-rpc-request
                     :req-id "l2"
                     :authenticated-sender alice-pk
                     :member-subnets ["bitecho.org/dev"]
                     :op :mealy/launch
                     :now-ms 2000
                     :payload {:session-id valid-sid-2
                               :model "gemini-2.5-pro"
                               :harness :mock
                               :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          r2 (first (filter #(= :mealy-rpc-reply (:effect %)) fxs2))]
      (is (false? (:ok? r2)))
      (is (= :mealy-session-quota-exceeded (:error r2))))))

;; ============================================================================
;; 3. Adversarial RED Tests — Browser MCP Bridge Hosted HTML & RPC Policy
;; ============================================================================

(deftest test-mcp-bridge-hosted-html-artifact-validation-and-cid-pinning
  (testing "Valid signed text/html artifact derives deterministic app-origin and (app-origin, cid) grant key"
    (let [res (mcp-bridge/validate-hosted-html-artifact
               {:authority alice-pk
                :path "apps/mealy-studio/index.html"
                :cid sample-cid
                :media-type "text/html; charset=utf-8"
                :signature-verified? true
                :html "<!doctype html><html><body>hello</body></html>"})]
      (is (true? (:ok? res)))
      (is (= (str "bitecho-app://" alice-pk "/apps/mealy-studio/index.html") (:app-origin res)))
      (is (= [(:app-origin res) sample-cid] (:grant-key res)))
      (is (not= (:grant-key res) [(:app-origin res) sample-cid-2]))))

  (testing "Unsigned, non-HTML, path-traversal, or oversized artifacts fail closed"
    (is (= :artifact-signature-unverified
           (:error (mcp-bridge/validate-hosted-html-artifact
                    {:authority alice-pk :path "apps/x.html" :cid sample-cid
                     :media-type "text/html" :signature-verified? false :html "<b>x</b>"}))))
    (is (= :invalid-hosted-html-media-type
           (:error (mcp-bridge/validate-hosted-html-artifact
                    {:authority alice-pk :path "apps/x.html" :cid sample-cid
                     :media-type "application/javascript" :signature-verified? true :html "alert(1)"}))))
    (is (= :invalid-hosted-html-path
           (:error (mcp-bridge/validate-hosted-html-artifact
                    {:authority alice-pk :path "apps/../secret.html" :cid sample-cid
                     :media-type "text/html" :signature-verified? true :html "<b>x</b>"}))))
    (is (= :hosted-html-too-large
           (:error (mcp-bridge/validate-hosted-html-artifact
                    {:authority alice-pk :path "apps/big.html" :cid sample-cid
                     :media-type "text/html" :signature-verified? true
                     :html (apply str (repeat 600000 "a"))}))))))

(deftest test-mcp-bridge-rpc-policy-forbidden-and-bridged-rpc-gating
  (let [app-origin (str "bitecho-app://" alice-pk "/apps/mealy-studio/index.html")
        nonce "nonce-9f8e7d6c5b4a3210"
        base-policy {:mutation-policy :allow-with-confirm
                     :allowed-tools #{"bitecho_ctl"}
                     :allowed-peers #{bob-pk}
                     :allowed-ops #{"mealy/launch" "mealy/chat" "mealy/traces" "mealy/stop" "mealy/list"}
                     :app-origin app-origin
                     :app-cid sample-cid
                     :capability-scope "bitecho.org/dev:mealy"
                     :mount-nonce nonce}]
    (testing "Lumen M3: rpc-policy and rpc-respond are permanently forbidden across app bridge"
      (doseq [cmd ["rpc-policy" "rpc-respond"]]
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
                                          "id" 1
                                          "method" "tools/call"
                                          "params" {"name" "bitecho_ctl"
                                                    "arguments" {"cmd" cmd "args" {"peer" bob-pk}}}}}})]
          (is (false? (:ok? dec)))
          (is (= :mcp-bridge-forbidden-command (:error dec))))))

    (testing "Axiom M2: wrong or missing mount_nonce fails closed"
      (let [dec (mcp-bridge/evaluate-bridge-request
                 {:transport :post-message
                  :source-origin "null"
                  :self-origin "https://bitecho.org"
                  :source-matched? true
                  :sandboxed-null-origin? true
                  :policy base-policy
                  :envelope {"channel" "bitecho-mcp-v1"
                             "mount_nonce" "wrong-nonce"
                             "payload" {"jsonrpc" "2.0"
                                        "id" 2
                                        "method" "tools/call"
                                        "params" {"name" "bitecho_ctl"
                                                  "arguments" {"cmd" "rpc"
                                                               "args" {"peer" bob-pk "op" "mealy/launch"}}}}}})]
        (is (false? (:ok? dec)))
        (is (= :mcp-bridge-nonce-mismatch (:error dec)))))

    (testing "Lumen M3 + Axiom M2/L2: bridged rpc enforces allowed-peers/allowed-ops, requires confirm, and host-overwrites spoofed app_origin/app_cid"
      ;; Disallowed peer
      (let [dec-peer (mcp-bridge/evaluate-bridge-request
                      {:transport :post-message
                       :source-origin "null"
                       :self-origin "https://bitecho.org"
                       :source-matched? true
                       :sandboxed-null-origin? true
                       :policy base-policy
                       :envelope {"channel" "bitecho-mcp-v1"
                                  "mount_nonce" nonce
                                  "payload" {"jsonrpc" "2.0"
                                             "id" 3
                                             "method" "tools/call"
                                             "params" {"name" "bitecho_ctl"
                                                       "arguments" {"cmd" "rpc"
                                                                    "args" {"peer" alice-pk "op" "mealy/launch"}}}}}})]
        (is (false? (:ok? dec-peer)))
        (is (= :mcp-bridge-peer-not-permitted (:error dec-peer))))

      ;; Disallowed op
      (let [dec-op (mcp-bridge/evaluate-bridge-request
                    {:transport :post-message
                     :source-origin "null"
                     :self-origin "https://bitecho.org"
                     :source-matched? true
                     :sandboxed-null-origin? true
                     :policy base-policy
                     :envelope {"channel" "bitecho-mcp-v1"
                                "mount_nonce" nonce
                                "payload" {"jsonrpc" "2.0"
                                           "id" 4
                                           "method" "tools/call"
                                           "params" {"name" "bitecho_ctl"
                                                     "arguments" {"cmd" "rpc"
                                                                  "args" {"peer" bob-pk "op" "sci-eval"}}}}}})]
        (is (false? (:ok? dec-op)))
        (is (= :mcp-bridge-op-not-permitted (:error dec-op))))

      ;; Allowed peer + op -> :confirm-and-execute with spoofed app_origin/app_cid overwritten by host!
      (let [dec-ok (mcp-bridge/evaluate-bridge-request
                    {:transport :post-message
                     :source-origin "null"
                     :self-origin "https://bitecho.org"
                     :source-matched? true
                     :sandboxed-null-origin? true
                     :policy base-policy
                     :envelope {"channel" "bitecho-mcp-v1"
                                "mount_nonce" nonce
                                "payload" {"jsonrpc" "2.0"
                                           "id" 5
                                           "method" "tools/call"
                                           "params" {"name" "bitecho_ctl"
                                                     "arguments" {"cmd" "rpc"
                                                                  "args" {"peer" bob-pk
                                                                          "op" "mealy/launch"
                                                                          "app_origin" "bitecho-app://spoofed/evil"
                                                                          "app_cid" sample-cid-2
                                                                          "capability_scope" "root:all"}}}}}})]
        (is (true? (:ok? dec-ok)))
        (is (= :confirm-and-execute (:action dec-ok)))
        (is (= [app-origin sample-cid] (:grant-key dec-ok)))
        (let [patched-args (get-in dec-ok [:rpc-req "params" "arguments" "args"])]
          (is (= app-origin (get patched-args "app_origin")))
          (is (= sample-cid (get patched-args "app_cid")))
          (is (= "bitecho.org/dev:mealy" (get patched-args "capability_scope"))))))))
