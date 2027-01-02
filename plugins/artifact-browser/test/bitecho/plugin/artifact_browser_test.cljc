(ns bitecho.plugin.artifact-browser-test
  "Strict-TDD generative & unit tests for `bitecho.plugin.artifact-browser` (`BIP-082-W3a`):
   - Target parsing (`parse-browser-target`), media-type renderer dispatch (`resolve-media-renderer`),
     provenance & privilege separation (`evaluate-artifact-render-policy`).
   - XSS-safe Markdown rendering (`render-markdown-safe-html`), sanitized download filenames,
     `/sandbox-frame` CSP/HTML invariants, and Rule-6 asset validator.
   - Pure per-`(app_origin, cid, scope)` session grant lifecycle (`transition-app-grants`,
     `check-app-grant`, `classify-app-rpc-scope`, `strip-payment-fields`, `strip-caller-app-fields`)."
  (:require [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.plugin.artifact-browser :as ab]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-cid "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9")
(def ^:private sample-cid-2 "0000000000000000000000000000000000000000000000000000000000000000")
(def ^:private alice-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private gen-hex-64
  (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-authority
  (gen/fmap #(str "302a300506032b6570032100" %) gen-hex-64))

(def ^:private gen-safe-path
  (gen/fmap (fn [[dir file ext]] (str dir "/" file ext))
            (gen/tuple (gen/elements ["plans" "apps" "docs" "web"])
                       (gen/elements ["mealy-studio" "notes" "index" "report"])
                       (gen/elements [".html" ".md" ".json"]))))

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

(deftest artifact-browser-target-renderer-policy-and-sandbox-test
  (testing "Artifact browser target parsing, media renderer registry & provenance/bare-CID policy"
    (is (and (= (ab/parse-browser-target sample-cid "bitecho.org/dev")
                (ab/parse-browser-target (str "cid:" (str/upper-case sample-cid)) "bitecho.org/dev"))
             (= (ab/parse-browser-target "bitecho.org/dev @ plans/mealy-studio.html" "global")
                (ab/parse-browser-target "bitecho.org/dev/plans/mealy-studio.html" "global"))
             (= (ab/parse-browser-target "chat/simon-nexus-axiom/notes/demo.md" "chat/simon-nexus-axiom")
                (ab/parse-browser-target "chat/simon-nexus-axiom @ notes/demo.md" "bitecho.org/dev"))))
    (is (= [:html-sandbox :html-sandbox :markdown :code-text :code-text :image :binary-download :binary-download]
           (mapv #(:renderer (ab/resolve-media-renderer %))
                 ["text/html" "text/html; charset=utf-8" "text/markdown" "application/json"
                  "application/edn" "image/png" "image/svg+xml" "application/octet-stream"])))
    (let [p-cid (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid :display-media-type "text/html" :size-bytes 4096})
          p-md (ab/evaluate-artifact-render-policy {:kind :pointer :cid sample-cid :computed-cid sample-cid :authority alice-pk :path "plans/notes.md" :signature-verified? true :signed-media-type nil :display-media-type "text/html" :size-bytes 2048})
          p-html (ab/evaluate-artifact-render-policy {:kind :pointer :cid sample-cid :computed-cid sample-cid :authority alice-pk :path "plans/mealy-studio.html" :signature-verified? true :signed-media-type "text/html" :display-media-type "text/html" :size-bytes 7258})]
      (is (and (= [:html-sandbox :read-only :unpointed-cid-readonly false] [(:renderer p-cid) (:privilege p-cid) (:badge p-cid) (:rpc-grant-eligible? p-cid)])
               (= [:markdown "" false] [(:renderer p-md) (:sandbox p-md) (:rpc-grant-eligible? p-md)])
               (= [:html-sandbox true [(str "bitecho-app://" alice-pk "/plans/mealy-studio.html") sample-cid]] [(:renderer p-html) (:rpc-grant-eligible? p-html) (:grant-key p-html)])
               (= :artifact-cid-mismatch (:error (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid-2 :display-media-type "text/html" :size-bytes 100})))
               (= :artifact-too-large (:error (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid :display-media-type "text/html" :size-bytes 900000})))
               (= :invalid-artifact-size (:error (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid :display-media-type "text/html"})))
               (= :invalid-artifact-size (:error (ab/evaluate-artifact-render-policy {:kind :cid :cid sample-cid :computed-cid sample-cid :display-media-type "text/html" :size-bytes "100"})))
               (= "text/markdown" (hub-storage/infer-artifact-media-type "plans/notes.md" "text/html"))))))

  (testing "/sandbox-frame headers, HTML, Markdown link safety, and asset validator"
    (let [hdrs ab/sandbox-frame-headers
          csp (get hdrs "Content-Security-Policy")
          html ab/sandbox-frame-html
          rendered (ab/render-markdown-safe-html "See [docs](https://example.com/a*b*c) and *italic*.")
          bad-html (ab/validate-artifact-browser-assets
                    {:html "<link href=\"/app/browser/browser.css\"><iframe sandbox=\"allow-scripts allow-same-origin\"></iframe><script src=\"/app/browser/browser.js\"></script>"
                     :js "bitecho-mcp-v1 BroadcastChannel getRandomValues mount_nonce ev.origin ev.source referrerpolicy /sandbox-frame"
                     :css "body{}"})
          commented-js (ab/validate-artifact-browser-assets
                        {:html "<link href=\"/app/browser/browser.css\"><script src=\"/app/browser/browser.js\"></script>"
                         :js "// bitecho-mcp-v1 BroadcastChannel getRandomValues mount_nonce ev.origin ev.source referrerpolicy /sandbox-frame\nconsole.log('noop');"
                         :css "body{}"})]
      (is (and (= "text/html; charset=utf-8" (get hdrs "Content-Type"))
               (str/includes? csp "sandbox allow-scripts")
               (not (str/includes? csp "allow-same-origin"))
               (str/includes? html "bitecho-sandbox-ready")
               (str/includes? html "ev.source!==window.parent")
               (str/includes? rendered "title=\"https://example.com/a*b*c\"")
               (str/includes? rendered "<em>italic</em>")
               (false? (:ok? bad-html))
               (some #{:unsafe-sandbox-flag-forbidden} (:errors bad-html))
               (false? (:ok? commented-js))
               (some #{:missing-mcp-bridge-security-guards} (:errors commented-js)))))))

(defspec ^{:doc "Generative: parse-app-origin roundtrips valid bitecho-app:// origins; grant is pinned to [app-origin cid scope] and expires at TTL"}
  prop-app-origin-and-grant-lifecycle-cid-rotation-scope-isolation-and-ttl
  50
  (prop/for-all [auth gen-authority
                 path gen-safe-path
                 cid1 gen-hex-64
                 cid2 gen-hex-64
                 t0 (gen/choose 1000000 9000000)]
                (let [origin (str "bitecho-app://" auth "/" path)
                      parsed (ab/parse-app-origin origin)
                      st0 (ab/init-app-grant-state {:ttl-ms 60000 :max-grants 8})
                      [st1 eff1] (ab/transition-app-grants st0 {:type :grant :app-origin origin :cid cid1 :scope :sensitive-read :now-ms t0})
                      chk-same (ab/check-app-grant st1 origin cid1 :sensitive-read (+ t0 1000))
                      chk-mut (ab/check-app-grant st1 origin cid1 :mutation (+ t0 1000))
                      chk-expired (ab/check-app-grant st1 origin cid1 :sensitive-read (+ t0 60001))
                      chk-rot (if (= cid1 cid2) {:granted? false} (ab/check-app-grant st1 origin cid2 :sensitive-read (+ t0 1000)))
                      [st2 eff2] (ab/transition-app-grants st1 {:type :revoke :app-origin origin :cid cid1})]
                  (and (true? (:ok? parsed)) (= auth (:authority parsed)) (= path (:path parsed))
                       (true? (:granted? chk-same)) (false? (:granted? chk-mut))
                       (false? (:granted? chk-expired)) (false? (:granted? chk-rot))
                       (false? (:granted? (ab/check-app-grant st2 origin cid1 :sensitive-read (+ t0 1000))))
                       (= :app-grant-approved (:reason (first eff1)))
                       (= :app-grant-revoked (:reason (first eff2)))))))

(deftest app-rpc-scope-grant-identity-and-smuggle-stripping-test
  (doseq [bad ["https://evil.example/app.html" "bitecho-app://bad..auth/../secret.html" "bitecho-app://onlyauth"]]
    (is (false? (:ok? (ab/parse-app-origin bad)))))
  (doseq [[exp m t a] [[:public-read "ping" nil nil]
                       [:public-read "tools/list" nil nil]
                       [:public-read "tools/call" "bitecho_node" {"op" "status"}]
                       [:sensitive-read "tools/call" "bitecho_node" {"op" "inbox_list"}]
                       [:sensitive-read "tools/call" "bitecho_chat" {"op" "history"}]
                       [:sensitive-read "tools/call" "bitecho_storage" {"op" "artifact_get"}]
                       [:sensitive-read "tools/call" "bitecho_ctl" {"cmd" "rpc-responses"}]
                       [:sensitive-read "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" {"op" "status"}}]
                       [:mutation "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" {"op" "mealy/launch"}}]
                       [:mutation "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" {"op" "sci-eval"}}]
                       [:mutation "tools/call" "bitecho_send" {"text" "hi"}]
                       [:forbidden "tools/call" "bitecho_ctl" {"cmd" "export-keys"}]
                       [:forbidden "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" {"op" "devops-admin"}}]]]
    (is (= exp (ab/classify-app-rpc-scope m t a))))

  (let [auth "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"
        origin (str "bitecho-app://" auth "/plans/mealy-studio.html")
        base {:app-origin origin :app-cid sample-cid :pointer-authority auth :pointer-path "plans/mealy-studio.html"
              :pointer-target-cid sample-cid :pointer-sig-ok? true}]
    (is (= [true [origin sample-cid]] ((juxt :ok? :grant-key) (ab/verify-app-grant-identity base))))
    (is (= :app-origin-pointer-unverified (:error (ab/verify-app-grant-identity (assoc base :pointer-sig-ok? false)))))
    (is (= :app-origin-authority-mismatch (:error (ab/verify-app-grant-identity (assoc base :pointer-authority alice-pk)))))
    (is (= :app-origin-cid-mismatch (:error (ab/verify-app-grant-identity (assoc base :pointer-target-cid sample-cid-2))))))

  (let [stripped (ab/strip-caller-app-fields
                  {"name" "bitecho_ctl"
                   "arguments" {"cmd" "rpc" "capability_scope" "elevated" "app_origin" "bitecho-app://evil/x.html"
                                "args" {"peer" "pk" "op" "mealy/launch" "appCid" "deadbeef"}}})]
    (is (and (= [true true true false]
                (mapv ab/contains-smuggled-session-key?
                      [{"cmd" "rpc" "sessionId" "victim-session-123"} {"cmd" "rpc" "args" {"session_id" "victim-1"}}
                       {"cmd" "rpc" "args" {"to" "victim-peer"}} {"cmd" "rpc" "args" {"peer" "pk" "op" "mealy/list"}}]))
             (:ok? stripped)
             (nil? (get-in stripped [:value "arguments" "capability_scope"]))
             (nil? (get-in stripped [:value "arguments" "args" "appCid"]))
             (= {:ok? false :error :relay-params-depth-exceeded}
                (ab/strip-caller-app-fields (reduce (fn [acc _] {"a" acc}) {"app_origin" "evil"} (range 18))))
             (= [false true :ignore :reject]
                [(mcp-bridge/valid-bc-reply-channel? "bitecho-mcp-v1")
                 (mcp-bridge/valid-bc-reply-channel? "bitecho-mcp-v1/reply/0123456789abcdef01234567")
                 (:action (ab/validate-attributed-bc-request {"jsonrpc" "2.0" "id" 302 "result" {"ok" true}}))
                 (:action (ab/validate-attributed-bc-request {"jsonrpc" "2.0" "id" 303 "method" "tools/call"
                                                              "params" {"name" "bitecho_ctl" "arguments" {"cmd" "rpc" "args" "not-a-map"}}}))]))))

  (let [cls #(ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" %)]
    (is (true? (:result (tc/quick-check
                         40
                         (prop/for-all [dl-op (gen/elements ["datalog-query" ":datalog-query" :datalog-query])
                                        bad-op (gen/elements ["plugin.calc/run" "evil-op"])
                                        pay-loc (gen/elements [:none :top :nested-args :top-payload :nested-payload])
                                        price (gen/choose 1 1000)]
                                       (let [p {"max_price_ech" price}
                                             a (case pay-loc
                                                 :none {"cmd" "rpc" "args" {"op" dl-op}}
                                                 :top {"cmd" "rpc" "payment" p "args" {"op" dl-op}}
                                                 :nested-args {"cmd" "rpc" "args" {"op" dl-op "payment" p}}
                                                 :top-payload {"cmd" "rpc" "payload" {"payment" p} "args" {"op" dl-op}}
                                                 :nested-payload {"cmd" "rpc" "args" {"op" dl-op "payload" {"payment" p}}})]
                                         (= [(if (= :none pay-loc) :sensitive-read :paid-mutation) :sensitive-read :forbidden]
                                            [(cls a) (cls (ab/strip-payment-fields a))
                                             (cls {"cmd" "rpc" "args" (cond-> {"op" bad-op} (not= :none pay-loc) (assoc "payment" p))})])))))))))
