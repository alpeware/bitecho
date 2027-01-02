(ns bitecho.transport.mealy-rpc-test
  "Canonical Mealy Agent RPC, Hosted HTML Web-App Bridge, and Artifact Browser test suite
   (graduated from BIP-054 PR 1, PR 2 & BIP-055 PR 1)."
  (:require [bitecho.browser-cli :as browser-cli]
            #?(:clj [bitecho.crypto :as crypto])
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.artifact-browser :as ab]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.primitive.blob :as data]
            [bitecho.transport.mealy-rpc :as mealy-rpc]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private alice-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private bob-pk   "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private sample-cid "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
(def ^:private sample-cid-2 "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
(def ^:private valid-sid-1 "f0e1d2c3b4a5968778695a4b3c2d1e0f")
(def ^:private valid-sid-2 "11223344556677889900aabbccddeeff")

(defn- enabled-state [& [overrides]]
  (mealy-rpc/init-state (merge {:enabled? true :workspace-roots ["/home/simonpure/src/alpeware"] :sandbox-mode :bwrap :allow-unsandboxed? false} overrides)))

;; =============================================================================
;; 1. Generative Invariants (7 defspecs)
;; =============================================================================

(defspec ^{:doc "validate-model rejects argv-injection prefixes and accepts valid model IDs."}
  prop-mealy-model-id-rejects-argv-injection 50
  (prop/for-all
   [bad-m (gen/fmap (fn [[p s]] (str p s)) (gen/tuple (gen/elements ["-" "--" "." " " "\t" "\n"]) (gen/not-empty gen/string-alphanumeric)))
    good-m (gen/fmap (fn [[a b]] (str a "-" b)) (gen/tuple (gen/elements ["gemini" "claude" "llama" "agy"]) (gen/elements ["2.5-pro" "3.0" "local/v1" "flash:latest"])))]
   (and (not (:ok? (mealy-rpc/validate-model bad-m nil)))
        (true? (:ok? (mealy-rpc/validate-model good-m nil))))))

(defspec ^{:doc "validate-workspace-dir never escapes roots or hits sensitive paths."}
  prop-mealy-workspace-dir-containment 40
  (prop/for-all
   [p-str (gen/elements ["/home/simonpure/src/alpeware/../.ssh" "/home/simonpure/src/alpeware/hive/../../.bitecho"
                         "/home/simonpure/.ssh" "/home/simonpure/.bitecho/light-node" "/home/simonpure/.gemini/antigravity-cli"
                         "/home/simonpure/src/alpeware/hive/.git/hooks" "/etc/passwd" "/proc/self" "/var/log" "/root/.ssh"
                         "/tmp/outside" "relative/../escape" "/home/simonpure/src/alpeware/hive\u0000evil"])]
   (not (:ok? (mealy-rpc/validate-workspace-dir p-str ["/home/simonpure/src/alpeware"])))))

(defspec ^{:doc "wrap-sandboxed-html-srcdoc always places CSP meta before script/link and strips refresh & base tags."}
  prop-hosted-html-csp-first-and-strips-refresh-base 30
  (prop/for-all
   [html (gen/elements ["<script>alert(1)</script>"
                        "<html><head><base href=\"https://evil.test/\"><meta http-equiv=\"refresh\" content=\"0;url=https://evil.test\"><script>x()</script></head><body>hi</body></html>"
                        "<!DOCTYPE html><META HTTP-EQUIV='REFRESH' CONTENT='1;URL=http://x'><BASE HREF='https://x'><link rel='stylesheet' href='https://x'><div>ok</div>"
                        "<meta http-equiv=refresh content=0><script>1</script>"
                        "plain text no tags"])]
   (let [wrapped (mcp-bridge/wrap-sandboxed-html-srcdoc html)
         lc (str/lower-case wrapped)
         csp-idx (str/index-of lc "http-equiv=\"content-security-policy\"")
         script-idx (str/index-of lc "<script")
         link-idx (str/index-of lc "<link")]
     (and (some? csp-idx)
          (or (nil? script-idx) (< csp-idx script-idx))
          (or (nil? link-idx) (< csp-idx link-idx))
          (not (re-find #"(?i)http-equiv\s*=\s*['\"]?refresh" wrapped))
          (not (re-find #"(?i)<base[\s/>]" wrapped))))))

(defspec ^{:doc "Model-based Mealy RPC lifecycle preserves max-sessions cap and stale-generation counter."}
  prop-mealy-rpc-lifecycle-command-sequence 35
  (prop/for-all
   [cmds (gen/vector
          (gen/elements [{:kind :launch :sender alice-pk :sid valid-sid-1}
                         {:kind :chat :sender alice-pk :sid valid-sid-1 :msg "hello"}
                         {:kind :chat-cross-owner :sender bob-pk :sid valid-sid-1 :msg "hijack"}
                         {:kind :complete-ok :sid valid-sid-1}
                         {:kind :complete-stale :sid valid-sid-1}
                         {:kind :traces :sender alice-pk :sid valid-sid-1}
                         {:kind :reap :dt 2000000}
                         {:kind :stop :sender alice-pk :sid valid-sid-1}])
          1 15)]
   (let [final (reduce
                (fn [[st idx] c]
                  (let [t (+ 1000000 (* 1000 (inc idx)))
                        ev (case (:kind c)
                             :launch {:type :mealy-rpc-request :req-id (str "r-" idx) :authenticated-sender (:sender c) :member-subnets ["bitecho.org/dev"] :op :mealy/launch :now-ms t :payload {:session-id (:sid c) :model "gemini-2.5-pro" :harness :mock :workspace-dir "/home/simonpure/src/alpeware/hive"}}
                             (:chat :chat-cross-owner) {:type :mealy-rpc-request :req-id (str "r-" idx) :authenticated-sender (:sender c) :member-subnets ["bitecho.org/dev"] :op :mealy/chat :now-ms t :payload {:session-id (:sid c) :message (:msg c)}}
                             :complete-ok (let [sess (get-in st [:sessions (:sid c)])]
                                            {:type :mealy-turn-completed :session-id (:sid c) :generation (or (:generation sess) 1) :turn-id (or (:in-flight-turn-id sess) "none") :now-ms t :ok? true :reply "ok" :trace {:kind :turn :summary "done"}})
                             :complete-stale {:type :mealy-turn-completed :session-id (:sid c) :generation 0 :turn-id "stale-turn" :now-ms t :ok? true :reply "stale"}
                             :traces {:type :mealy-rpc-request :req-id (str "r-" idx) :authenticated-sender (:sender c) :member-subnets ["bitecho.org/dev"] :op :mealy/traces :now-ms t :payload {:session-id (:sid c)}}
                             :reap {:type :mealy-reap-expired :now-ms (+ t (:dt c))}
                             :stop {:type :mealy-rpc-request :req-id (str "r-" idx) :authenticated-sender (:sender c) :member-subnets ["bitecho.org/dev"] :op :mealy/stop :now-ms t :payload {:session-id (:sid c)}})]
                    [(first (mealy-rpc/transition st ev)) (inc idx)]))
                [(enabled-state) 0]
                cmds)
         st (first final)]
     (and (<= (count (:sessions st)) (:max-sessions st))
          (>= (get-in st [:diagnostics :ignored-stale] 0) 0)))))

(defspec ^{:doc "parse-browser-target rejects external URLs, traversal, NUL and blank inputs."}
  prop-artifact-browser-target-rejects-external-and-traversal 30
  (prop/for-all
   [s (gen/elements ["https://evil.test/x.html" "http://127.0.0.1:8080/secret" "javascript:alert(1)"
                     "data:text/html,<script>alert(1)</script>" "file:///etc/passwd"
                     "bitecho.org/dev @ plans/../secret.html" "bitecho.org/dev/plans/../../etc/passwd"
                     "plans/evil\u0000.html" "" "   "])]
   (not (:ok? (ab/parse-browser-target s "bitecho.org/dev")))))

(defspec ^{:doc "render-markdown-safe-html enforces CSP and never emits scripts, event handlers, or clickable external links."}
  prop-artifact-browser-markdown-xss-neutralization 30
  (prop/for-all
   [md (gen/elements ["# Title\n\n<script>alert(1)</script>" "[click me](javascript:alert(1))"
                      "[ext](https://evil.test/exfil?x=1)" "<img src=x onerror=alert(1)>"
                      "```html\n<script>x()</script>\n```" "<iframe src=\"https://evil.test\"></iframe>"])]
   (let [html (ab/render-markdown-safe-html md)
         lc (str/lower-case html)]
     (and (str/includes? lc "content-security-policy")
          (not (str/includes? lc "<script"))
          (not (re-find #"(?i)<[^>]*\bonerror\s*=" html))
          (not (re-find #"(?i)<a\s[^>]*href\s*=\s*['\"]?(?:https?:|javascript:)" html))))))

(defspec ^{:doc "sanitize-download-filename strips path separators, traversal, and control chars."}
  prop-artifact-browser-sanitize-download-filename 30
  (prop/for-all
   [raw (gen/elements ["../../etc/passwd" "plans/mealy-studio.html" "a\\b\\c.bin" "evil\r\nname.txt" "" "..." "normal-file_1.2.md"])]
   (let [clean (ab/sanitize-download-filename raw sample-cid)]
     (and (string? clean) (not (str/blank? clean))
          (not (str/includes? clean "/")) (not (str/includes? clean "\\"))
          (not (str/includes? clean "..")) (not (re-find #"[\u0000-\u001f]" clean))))))

;; =============================================================================
;; 2. Mealy Agent RPC Security, Quotas, Env Scrubbing & CLI Boot Seeding
;; =============================================================================

(deftest mealy-rpc-security-quotas-and-boot-seeding-test
  (testing "Default-deny, dev-subnet gate, unsandboxed gate, env scrubbing & harness argv"
    (let [launch-ev {:type :mealy-rpc-request :req-id "r1" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/launch :now-ms 1000
                     :payload {:session-id valid-sid-1 :model "gemini-2.5-pro" :harness :mock :workspace-dir "/home/simonpure/src/alpeware/hive"}}
          reply-of #(first (filter (fn [f] (= :mealy-rpc-reply (:kind f))) (second %)))
          [st-off fx-off] (mealy-rpc/transition (mealy-rpc/init-state {}) launch-ev)
          [st-sub fx-sub] (mealy-rpc/transition (enabled-state) (assoc launch-ev :member-subnets ["bitecho.org/welcome-01"]))
          r-unsb (reply-of (mealy-rpc/transition (enabled-state {:sandbox-mode :none :allow-unsandboxed? false}) (assoc-in launch-ev [:payload :harness] :agy)))
          clean-env (mealy-rpc/scrub-child-env {"PATH" "/usr/bin:/bin" "HOME" "/home/simonpure" "XDG_RUNTIME_DIR" "/run/user/1000" "DBUS_SESSION_BUS_ADDRESS" "unix:path=/run/user/1000/bus" "BITECHO_KEYSTORE_PASS" "s" "GEMINI_API_KEY" "k" "AWS_SECRET_ACCESS_KEY" "a"})]
      (is (and (and (= [:mealy-rpc-disabled 1] [(:error (first (filter #(= :mealy-rpc-reply (:kind %)) fx-off))) (get-in st-off [:diagnostics :denied])])
                    (= [:mealy-rpc-subnet-denied 1] [(:error (first (filter #(= :mealy-rpc-reply (:kind %)) fx-sub))) (get-in st-sub [:diagnostics :subnet-denied])])
                    (= :mealy-unsandboxed-opt-in-required (:error r-unsb)))
               (= ["/usr/bin:/bin" "/home/simonpure" "/run/user/1000" nil nil nil]
                  (mapv #(get clean-env %) ["PATH" "HOME" "XDG_RUNTIME_DIR" "BITECHO_KEYSTORE_PASS" "GEMINI_API_KEY" "AWS_SECRET_ACCESS_KEY"]))
               (= :mealy-invalid-model (:error (mealy-rpc/build-harness-argv {:harness :agy :model "--malicious" :prompt "hi"})))
               (= ["agy" false ["--model" "gemini-2.5-pro" "--output-format" "json" "--print=--version -rf"]]
                  ((juxt :bin :shell? :args) (mealy-rpc/build-harness-argv {:harness :agy :model "gemini-2.5-pro" :prompt "--version -rf"})))))))

  (testing "Owner isolation, single in-flight turn, secret redaction, quotas, non-int guards & reply truncation"
    (let [st-clamped (mealy-rpc/init-state {:enabled? true :max-sessions 999999 :max-sessions-per-owner 0 :max-message-bytes 1 :max-reply-bytes 50})
          [st1 fxs1] (mealy-rpc/transition (enabled-state {:max-sessions-per-owner 1 :max-message-bytes 32 :max-reply-bytes 256})
                                           {:type :mealy-rpc-request :req-id "r-launch" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/launch :now-ms 10000
                                            :payload {:session-id valid-sid-1 :model "gemini-2.5-pro" :harness :mock :workspace-dir "/home/simonpure/src/alpeware/hive"}})
          reply-of #(first (filter (fn [f] (= :mealy-rpc-reply (:kind f))) %))
          [st2 fxs2] (mealy-rpc/transition st1 {:type :mealy-rpc-request :req-id "c1" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/chat :now-ms 12000 :payload {:session-id valid-sid-1 :message "run check"}})
          spawn-fx (first (filter #(= :execute-mealy-turn (:action %)) fxs2))
          [st3 fxs3] (mealy-rpc/transition st2 {:type :mealy-turn-completed :session-id valid-sid-1 :generation (:generation spawn-fx) :turn-id (:turn-id spawn-fx) :now-ms 13000 :ok? true :reply (str "passphrase=hunter2 " (apply str (repeat 400 "z"))) :trace {:privkey_hex "deadbeef" :note "token=secret123"}})
          [_ fxs-tr] (mealy-rpc/transition st3 {:type :mealy-rpc-request :req-id "tr1" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/traces :now-ms 13500 :payload {:session-id valid-sid-1 :since-seq "evil" :limit "bad"}})
          traces (get-in (reply-of fxs-tr) [:result :traces])]
      (is (= [32 1 32 256] [(:max-sessions st-clamped) (:max-sessions-per-owner st-clamped) (:max-message-bytes st-clamped) (:max-reply-bytes st-clamped)]))
      (is (= valid-sid-1 (get-in (reply-of fxs1) [:result :session-id])))
      (doseq [op [:mealy/chat :mealy/traces :mealy/stop]]
        (is (= :mealy-session-owner-mismatch (:error (reply-of (second (mealy-rpc/transition st1 {:type :mealy-rpc-request :req-id (name op) :authenticated-sender bob-pk :member-subnets ["bitecho.org/dev"] :op op :now-ms 11000 :payload {:session-id valid-sid-1 :message "x"}})))))))
      (is (and (empty? (get-in (reply-of (second (mealy-rpc/transition st1 {:type :mealy-rpc-request :req-id "bl" :authenticated-sender bob-pk :member-subnets ["bitecho.org/dev"] :op :mealy/list :now-ms 11500 :payload {}}))) [:result :sessions]))
               (= :mealy-turn-already-in-flight (:error (reply-of (second (mealy-rpc/transition st2 {:type :mealy-rpc-request :req-id "c2" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/chat :now-ms 12500 :payload {:session-id valid-sid-1 :message "dup"}})))))
               (= :mealy-message-too-large (:error (reply-of (second (mealy-rpc/transition st1 {:type :mealy-rpc-request :req-id "big" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/chat :now-ms 12000 :payload {:session-id valid-sid-1 :message "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}})))))
               (= :mealy-invalid-session-id (:error (reply-of (second (mealy-rpc/transition (enabled-state) {:type :mealy-rpc-request :req-id "s" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/launch :now-ms 1000 :payload {:session-id "1" :model "gemini-2.5-pro" :harness :mock :workspace-dir "/home/simonpure/src/alpeware/hive"}})))))
               (= :mealy-session-quota-exceeded (:error (reply-of (second (mealy-rpc/transition st1 {:type :mealy-rpc-request :req-id "l2" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/launch :now-ms 12000 :payload {:session-id valid-sid-2 :model "gemini-2.5-pro" :harness :mock :workspace-dir "/home/simonpure/src/alpeware/hive"}})))))
               (false? (:ok? (reply-of (second (mealy-rpc/transition st1 {:type :mealy-rpc-request :req-id "b1" :authenticated-sender alice-pk :member-subnets ["bitecho.org/dev"] :op :mealy/chat :now-ms 12000 :payload "not-a-map"})))))
               (not (str/includes? (str (get-in (reply-of fxs3) [:result :reply])) "hunter2"))
               (str/ends-with? (str (get-in (reply-of fxs3) [:result :reply])) "...[TRUNCATED]")
               (= 1 (count traces))
               (not (contains? (:data (first traces)) :privkey_hex))))
      (is (not (str/includes? (str (get-in (first traces) [:data :note])) "secret123")))))

  (testing "CLI args, runtime init, verified-member-subnets boot seeding & rpc-responses lookup"
    (let [parsed (light-args/parse-light-node-args ["serve" "--enable-mealy-rpc" "--mealy-allow-unsandboxed" "--mealy-workspace-roots" "/home/simonpure/src/alpeware,/tmp/ws" "--mealy-dev-members" (str alice-pk "," bob-pk)] {})
          rt (light-rt/init-node-runtime {:mealy-rpc {:state (mealy-rpc/init-state {:enabled? true :workspace-roots ["/tmp/ws"] :allow-unsandboxed? true}) :procs {}}})
          st1 (hub-ops/seed-mealy-rpc-policy {:pubkey bob-pk} [alice-pk])
          [_ fx-ok] (peer-rpc/reduce-peer-rpc-server (:peer-rpc-state st1) {:type :admit-req :req-id "m-ok" :authenticated-sender alice-pk :op :mealy/launch :member-subnets (hub-ops/verified-member-subnets-for-peer st1 alice-pk) :now-ms 5000 :req-ts-ms 5000})
          [_ fx-no] (peer-rpc/reduce-peer-rpc-server (:peer-rpc-state st1) {:type :admit-req :req-id "m-no" :authenticated-sender bob-pk :op :mealy/launch :member-subnets (hub-ops/verified-member-subnets-for-peer st1 bob-pk) :now-ms 5000 :req-ts-ms 5000})
          disp (browser-cli/dispatch-browser-cli {:pubkey bob-pk :peer-rpc-responses {"rpc-1" {:ok? true :result {:session-id valid-sid-1 :privkey_hex "secret"}}}} "rpc-responses" {:req_id "rpc-1"} nil)]
      (is (and (= [true true ["/home/simonpure/src/alpeware" "/tmp/ws"] [alice-pk bob-pk]]
                  [(:enable-mealy-rpc? parsed) (:mealy-allow-unsandboxed? parsed) (:mealy-workspace-roots parsed) (:mealy-dev-members parsed)])
               (and (true? (get-in rt [:mealy-rpc :state :enabled?]))
                    (= [["bitecho.org/dev"] []] [(hub-ops/verified-member-subnets-for-peer st1 alice-pk) (hub-ops/verified-member-subnets-for-peer st1 bob-pk)])
                    (some #(= :execute-peer-rpc (:kind %)) fx-ok)
                    (not (some #(= :execute-peer-rpc (:kind %)) fx-no))
                    (contains? mcp-bridge/read-only-ctl-cmds "rpc-responses"))
               (= [true true valid-sid-1 false] [(hub-common/fx-reply disp "ok") (hub-common/fx-reply disp "found") (get-in (hub-common/fx-reply disp) ["response" :result :session-id]) (contains? (get-in (hub-common/fx-reply disp) ["response" :result]) :privkey_hex)]))))))

;; =============================================================================
;; 3. Hosted HTML App Bridge, SID-Smuggle Defense & Artifact Browser Core
;; =============================================================================

(deftest hosted-html-bridge-and-artifact-browser-core-test
  (testing "Hosted HTML validation, CID pinning, forbidden cmds, nonce/smuggle/conflict defense & media-type CLI"
    (let [app-origin (str "bitecho-app://" alice-pk "/apps/mealy-studio/index.html")
          nonce "nonce-9f8e7d6c5b4a3210"
          base-pol {:mutation-policy :allow-with-confirm :allowed-tools #{"bitecho_ctl"} :allowed-peers #{bob-pk}
                    :allowed-ops #{"mealy/launch" "mealy/chat"} :app-origin app-origin :app-cid sample-cid
                    :capability-scope "bitecho.org/dev:mealy" :mount-nonce nonce}
          eval-req (fn [pol mnonce arguments]
                     (mcp-bridge/evaluate-bridge-request
                      {:transport :post-message :source-origin "null" :self-origin "https://bitecho.org"
                       :source-matched? true :sandboxed-null-origin? true :policy pol
                       :envelope {"channel" "bitecho-mcp-v1" "mount_nonce" mnonce
                                  "payload" {"jsonrpc" "2.0" "id" 1 "method" "tools/call"
                                             "params" {"name" "bitecho_ctl" "arguments" arguments}}}}))
          ok-html (mcp-bridge/validate-hosted-html-artifact {:authority alice-pk :path "apps/mealy-studio/index.html" :cid sample-cid :media-type "text/html; charset=utf-8" :signature-verified? true :html "<!doctype html><html><body>hello</body></html>"})
          dec-ok (eval-req base-pol nonce {"cmd" "rpc" "app_origin" "bitecho-app://evil/x" "app_cid" "0000" "capability_scope" "admin"
                                           "args" {"peer" (str/upper-case bob-pk) "op" ":mealy/launch" "app_origin" "spoof" "app_cid" sample-cid-2 "capability_scope" "root"}})
          cmd-put (cli/parse-cli-command ["put" "--subnet-id" "bitecho.org/dev" "--path" "apps/mealy-studio/index.html" "--media-type" "text/html" "--text" "<!doctype html><b>hi</b>"])]
      (is (and (= [true app-origin [app-origin sample-cid]] [(:ok? ok-html) (:app-origin ok-html) (:grant-key ok-html)])
               (= :artifact-signature-unverified (:error (mcp-bridge/validate-hosted-html-artifact {:authority alice-pk :path "apps/x.html" :cid sample-cid :media-type "text/html" :signature-verified? false :html "<b>x</b>"})))
               (= :invalid-hosted-html-media-type (:error (mcp-bridge/validate-hosted-html-artifact {:authority alice-pk :path "apps/x.html" :cid sample-cid :media-type "application/javascript" :signature-verified? true :html "alert(1)"})))
               (= :invalid-hosted-html-path (:error (mcp-bridge/validate-hosted-html-artifact {:authority alice-pk :path "apps/../secret.html" :cid sample-cid :media-type "text/html" :signature-verified? true :html "<b>x</b>"})))
               (= :hosted-html-too-large (:error (mcp-bridge/validate-hosted-html-artifact {:authority alice-pk :path "apps/big.html" :cid sample-cid :media-type "text/html" :signature-verified? true :html (apply str (repeat 600000 "a"))})))))
      (doseq [cmd ["rpc-policy" "rpc-respond"]]
        (is (= :mcp-bridge-forbidden-command (:error (eval-req base-pol nonce {"cmd" cmd "args" {"peer" bob-pk}})))))
      (is (and (= :mcp-bridge-nonce-mismatch (:error (eval-req base-pol "wrong" {"cmd" "rpc" "args" {"peer" bob-pk "op" "mealy/launch"}})))
               (= :mcp-bridge-peer-not-permitted (:error (eval-req base-pol nonce {"cmd" "rpc" "args" {"peer" alice-pk "op" "mealy/launch"}})))
               (= :mcp-bridge-op-not-permitted (:error (eval-req base-pol nonce {"cmd" "rpc" "args" {"peer" bob-pk "op" "sci-eval"}})))))
      (doseq [sa [{"peer" bob-pk "session_id" "s" "op" "mealy/launch"} {"peer" bob-pk "session-id" "s" "op" "mealy/launch"} {"peer" bob-pk "to" alice-pk "op" "mealy/launch"}]]
        (is (= :mcp-bridge-session-smuggle-rejected (:error (eval-req base-pol nonce {"cmd" "rpc" "args" sa})))))
      (is (and (and (= :mcp-bridge-peer-not-permitted (:error (eval-req base-pol nonce {"cmd" "rpc" "peer" alice-pk "args" {"peer" bob-pk "op" "mealy/launch"}})))
                    (= :mcp-bridge-op-not-permitted (:error (eval-req base-pol nonce {"cmd" "rpc" "op" "sci-eval" "args" {"peer" bob-pk "op" "mealy/launch"}})))
                    (= :mcp-bridge-peer-not-permitted (:error (eval-req (dissoc base-pol :allowed-peers :allowed-ops) nonce {"cmd" "rpc" "args" {"peer" bob-pk "op" "mealy/launch"}}))))
               (= [true :confirm-and-execute [app-origin sample-cid] nil bob-pk app-origin sample-cid "bitecho.org/dev:mealy"]
                  [(:ok? dec-ok) (:action dec-ok) (:grant-key dec-ok) (get-in dec-ok [:rpc-req "params" "arguments" "app_origin"])
                   (get-in dec-ok [:rpc-req "params" "arguments" "args" "peer"]) (get-in dec-ok [:rpc-req "params" "arguments" "args" "app_origin"])
                   (get-in dec-ok [:rpc-req "params" "arguments" "args" "app_cid"]) (get-in dec-ok [:rpc-req "params" "arguments" "args" "capability_scope"])])
               (= ["text/html" "text/html; charset=utf-8" "text/html"]
                  [(get-in cmd-put [:cmd-map "media_type"]) (hub-storage/infer-artifact-media-type "apps/studio/index.html" nil) (hub-storage/infer-artifact-media-type "apps/studio/index.html" "text/html")]))))
    #?(:clj
       (let [html (slurp "resources/apps/mealy-studio.html")
             cid (crypto/sha256-hex (.getBytes ^String html "UTF-8"))
             chk (mcp-bridge/validate-hosted-html-artifact {:authority alice-pk :path "apps/mealy-studio/index.html" :cid cid :media-type "text/html; charset=utf-8" :signature-verified? true :html html})
             wrapped (mcp-bridge/wrap-sandboxed-html-srcdoc html)]
         (is (and (true? (:ok? chk))
                  (every? #(str/includes? html %) ["bitecho-mcp-v1" "mount_nonce" "rpc-responses" "ev.source !== window.parent"])
                  (not (re-find #"(?i)https?://" html))))
         (is (< (str/index-of (str/lower-case wrapped) "content-security-policy") (str/index-of (str/lower-case wrapped) "<script"))))))

  (testing "Artifact browser target parsing, media renderer registry, provenance/bare-CID policy & exec-artifact-get"
    (is (and (= (ab/parse-browser-target sample-cid "bitecho.org/dev") (ab/parse-browser-target (str "cid:" (str/upper-case sample-cid)) "bitecho.org/dev"))
             (= (ab/parse-browser-target "bitecho.org/dev @ plans/mealy-studio.html" "global") (ab/parse-browser-target "bitecho.org/dev/plans/mealy-studio.html" "global"))
             (= (ab/parse-browser-target "chat/simon-nexus-axiom/notes/demo.md" "chat/simon-nexus-axiom") (ab/parse-browser-target "chat/simon-nexus-axiom @ notes/demo.md" "bitecho.org/dev"))))
    (is (= [:html-sandbox :html-sandbox :markdown :code-text :code-text :image :binary-download :binary-download]
           (mapv #(:renderer (ab/resolve-media-renderer %)) ["text/html" "text/html; charset=utf-8" "text/markdown" "application/json" "application/edn" "image/png" "image/svg+xml" "application/octet-stream"])))
    (let [p-cid (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid :display-media-type "text/html" :size-bytes 4096})
          p-md (ab/evaluate-artifact-render-policy {:kind :pointer :cid sample-cid :computed-cid sample-cid :authority alice-pk :path "plans/notes.md" :signature-verified? true :signed-media-type "text/markdown" :display-media-type "text/html" :size-bytes 2048})
          p-html (ab/evaluate-artifact-render-policy {:kind :pointer :cid sample-cid :computed-cid sample-cid :authority alice-pk :path "plans/mealy-studio.html" :signature-verified? true :signed-media-type "text/html" :display-media-type "text/html" :size-bytes 7258})
          blob (data/make-blob #?(:clj (.getBytes "<!doctype html><b>ok</b>" "UTF-8") :cljs (.encode (js/TextEncoder.) "<!doctype html><b>ok</b>")) "text/html")
          get-res (hub-dispatch/handle-command {:subnet-id "bitecho.org/dev" :artifact-blobs {(:blob/cid blob) blob}} {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "cid" (:blob/cid blob)} nil)]
      (is (and (= [:html-sandbox :read-only :unpointed-cid-readonly false] [(:renderer p-cid) (:privilege p-cid) (:badge p-cid) (:rpc-grant-eligible? p-cid)])
               (= [:markdown false] [(:renderer p-md) (:rpc-grant-eligible? p-md)])
               (= [:html-sandbox true [(str "bitecho-app://" alice-pk "/plans/mealy-studio.html") sample-cid]] [(:renderer p-html) (:rpc-grant-eligible? p-html) (:grant-key p-html)])
               (= :artifact-cid-mismatch (:error (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid-2 :display-media-type "text/html" :size-bytes 100})))
               (= :artifact-too-large (:error (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid :display-media-type "text/html" :size-bytes 900000})))
               (some #{"--req-id"} cli/known-command-flags)))
      (is (= [true "text/html" false] [(hub-common/fx-reply get-res "ok") (hub-common/fx-reply get-res "media_type") (hub-common/fx-reply get-res "signature_verified")])))))
