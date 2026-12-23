(ns bitecho.bip055-pr1-artifact-browser-core-test
  "Strict TDD generative & adversarial RED tests for BIP-055 PR 1:
   - `bitecho.index.artifact-browser`:
     * `parse-browser-target` (64-hex CID, `cid:<hex>`, `<subnet> @ <path>`, dotted-host
       `subnet/path`, active non-dotted subnet prefix `chat/simon-nexus-axiom/...` per
       Lumen seq 276 #2, fail-closed rejection of `..`/control/external URLs).
     * `resolve-media-renderer` (extensible registry: `:html-sandbox`, `:markdown`,
       `:code-text`, `:image`, `:binary-download`; `image/svg+xml` NEVER executed as HTML).
     * `evaluate-artifact-render-policy` (CID match, byte caps per Axiom M3, bare-CID
       strictly read-only per Lumen seq 275 #2, signed-pointer vs unsigned media-type
       privilege gate per Axiom M1 RED test).
     * `render-markdown-safe-html` (XSS escaping, `<script>`/event-handler neutralization,
       external link navigation neutralization per Axiom L1, strict CSP meta).
     * `sanitize-download-filename` (strips separators/traversal/control chars per Axiom L2).
     * `validate-artifact-browser-assets` (Rule 6 security validator).
   - `cli/known-command-flags` includes `--req-id` (flat CLI `ctl rpc-responses --req-id`).
   - `exec-artifact-get` propagates `media_type` and `signature_verified`."
  (:require [bitecho.core.data :as data]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.index.artifact-browser :as ab]
            [bitecho.light-node.cli :as cli]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private alice-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private sample-cid "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9")
(def ^:private other-cid  "283e6825b425996d929aace72b1959cd182027e3909e428ded3fc7810ea174a6")

;; ============================================================================
;; 1. Generative Invariants (Rule 1: clojure.test.check)
;; ============================================================================

(deftest prop-parse-browser-target-rejects-external-urls-and-traversal
  (let [bad-gen (gen/elements
                 ["https://evil.test/x.html"
                  "http://127.0.0.1:8080/secret"
                  "javascript:alert(1)"
                  "data:text/html,<script>alert(1)</script>"
                  "file:///etc/passwd"
                  "bitecho.org/dev @ plans/../secret.html"
                  "bitecho.org/dev/plans/../../etc/passwd"
                  "plans/evil\u0000.html"
                  ""
                  "   "])
        p (prop/for-all [s bad-gen]
                        (not (:ok? (ab/parse-browser-target s "bitecho.org/dev"))))]
    (is (:pass? (tc/quick-check 30 p)))))

(deftest prop-render-markdown-safe-html-never-emits-script-or-clickable-external-links
  (let [xss-gen (gen/elements
                 ["# Title\n\n<script>alert(1)</script>"
                  "[click me](javascript:alert(1))"
                  "[ext](https://evil.test/exfil?x=1)"
                  "<img src=x onerror=alert(1)>"
                  "```html\n<script>x()</script>\n```"
                  "<iframe src=\"https://evil.test\"></iframe>"])
        p (prop/for-all [md xss-gen]
                        (let [html (ab/render-markdown-safe-html md)
                              lc (str/lower-case html)]
                          (and (str/includes? lc "content-security-policy")
                               (not (str/includes? lc "<script"))
                               (not (re-find #"(?i)<[^>]*\bonerror\s*=" html))
                               (not (re-find #"(?i)<a\s[^>]*href\s*=\s*['\"]?(?:https?:|javascript:)" html)))))]
    (is (:pass? (tc/quick-check 30 p)))))

(deftest prop-sanitize-download-filename-never-contains-separators-or-traversal
  (let [name-gen (gen/elements
                  ["../../etc/passwd"
                   "plans/mealy-studio.html"
                   "a\\b\\c.bin"
                   "evil\r\nname.txt"
                   ""
                   "..."
                   "normal-file_1.2.md"])
        p (prop/for-all [raw name-gen]
                        (let [clean (ab/sanitize-download-filename raw sample-cid)]
                          (and (string? clean)
                               (not (str/blank? clean))
                               (not (str/includes? clean "/"))
                               (not (str/includes? clean "\\"))
                               (not (str/includes? clean ".."))
                               (not (re-find #"[\u0000-\u001f]" clean)))))]
    (is (:pass? (tc/quick-check 30 p)))))

;; ============================================================================
;; 2. Unit & Adversarial RED Tests
;; ============================================================================

(deftest test-parse-browser-target-cid-pointer-and-non-dotted-subnet
  (testing "Bare 64-hex CID and cid:<hex> parse cleanly"
    (let [r1 (ab/parse-browser-target sample-cid "bitecho.org/dev")
          r2 (ab/parse-browser-target (str "cid:" (str/upper-case sample-cid)) "bitecho.org/dev")]
      (is (true? (:ok? r1)))
      (is (= :cid (:kind r1)))
      (is (= sample-cid (:cid r1)))
      (is (= "bitecho.org/dev" (:subnet r1)))
      (is (= r1 r2))))

  (testing "Explicit <subnet> @ <path> and dotted subnet/path parse cleanly"
    (let [r1 (ab/parse-browser-target "bitecho.org/dev @ plans/mealy-studio.html" "global")
          r2 (ab/parse-browser-target "bitecho.org/dev/plans/mealy-studio.html" "global")]
      (is (true? (:ok? r1)))
      (is (= :pointer (:kind r1)))
      (is (= "bitecho.org/dev" (:subnet r1)))
      (is (= "plans/mealy-studio.html" (:path r1)))
      (is (= r1 r2))))

  (testing "Lumen seq 276 #2: non-dotted active subnet prefix (chat/simon-nexus-axiom/foo.md) does not mis-split"
    (let [r1 (ab/parse-browser-target "chat/simon-nexus-axiom/notes/demo.md" "chat/simon-nexus-axiom")
          r2 (ab/parse-browser-target "chat/simon-nexus-axiom @ notes/demo.md" "bitecho.org/dev")]
      (is (true? (:ok? r1)))
      (is (= "chat/simon-nexus-axiom" (:subnet r1)))
      (is (= "notes/demo.md" (:path r1)))
      (is (= r1 r2)))))

(deftest test-media-renderer-registry-and-svg-non-execution
  (is (= :html-sandbox (:renderer (ab/resolve-media-renderer "text/html"))))
  (is (= :html-sandbox (:renderer (ab/resolve-media-renderer "text/html; charset=utf-8"))))
  (is (= :markdown (:renderer (ab/resolve-media-renderer "text/markdown"))))
  (is (= :code-text (:renderer (ab/resolve-media-renderer "application/json"))))
  (is (= :code-text (:renderer (ab/resolve-media-renderer "application/edn"))))
  (is (= :image (:renderer (ab/resolve-media-renderer "image/png"))))
  ;; SVG MUST NOT be rendered as inline HTML or active image script
  (is (= :binary-download (:renderer (ab/resolve-media-renderer "image/svg+xml"))))
  (is (= :binary-download (:renderer (ab/resolve-media-renderer "application/octet-stream")))))

(deftest test-axiom-m1-media-type-provenance-and-bare-cid-readonly
  (testing "Lumen seq 275 #2: bare 64-hex CID HTML is ALWAYS read-only with unpointed badge"
    (let [pol (ab/evaluate-artifact-render-policy
               {:kind :cid
                :cid sample-cid
                :computed-cid sample-cid
                :display-media-type "text/html"
                :size-bytes 4096})]
      (is (true? (:ok? pol)))
      (is (= :html-sandbox (:renderer pol)))
      (is (= :read-only (:privilege pol)))
      (is (= :unpointed-cid-readonly (:badge pol)))
      (is (false? (:rpc-grant-eligible? pol)))))

  (testing "Axiom M1 RED: signed pointer to .md labelled text/html via unsigned hint MUST NOT grant RPC eligibility"
    (let [pol (ab/evaluate-artifact-render-policy
               {:kind :pointer
                :cid sample-cid
                :computed-cid sample-cid
                :authority alice-pk
                :path "plans/notes.md"
                :signature-verified? true
                :signed-media-type "text/markdown"
                :display-media-type "text/html"
                :size-bytes 2048})]
      (is (true? (:ok? pol)))
      (is (= :markdown (:renderer pol)))
      (is (false? (:rpc-grant-eligible? pol)))))

  (testing "Verified signed pointer to .html with matching CID IS eligible for user-confirmed RPC grants"
    (let [pol (ab/evaluate-artifact-render-policy
               {:kind :pointer
                :cid sample-cid
                :computed-cid sample-cid
                :authority alice-pk
                :path "plans/mealy-studio.html"
                :signature-verified? true
                :signed-media-type "text/html"
                :display-media-type "text/html"
                :size-bytes 7258})]
      (is (true? (:ok? pol)))
      (is (= :html-sandbox (:renderer pol)))
      (is (true? (:rpc-grant-eligible? pol)))
      (is (= [(str "bitecho-app://" alice-pk "/plans/mealy-studio.html") sample-cid]
             (:grant-key pol)))))

  (testing "CID mismatch or oversized artifact fails closed (Axiom M3)"
    (is (= :artifact-cid-mismatch
           (:error (ab/evaluate-artifact-render-policy
                    {:kind :cid :cid sample-cid :computed-cid other-cid
                     :display-media-type "text/html" :size-bytes 100}))))
    (is (= :artifact-too-large
           (:error (ab/evaluate-artifact-render-policy
                    {:kind :cid :cid sample-cid :computed-cid sample-cid
                     :display-media-type "text/html" :size-bytes 900000}))))))

(deftest test-cli-req-id-flag-and-exec-artifact-get-media-type
  (testing "Flat CLI --req-id is in known-command-flags so ctl rpc-responses --req-id validates"
    (is (some #{"--req-id"} cli/known-command-flags)))

  (testing "exec-artifact-get propagates media_type and signature_verified"
    (let [html-bytes #?(:clj (.getBytes "<!doctype html><b>ok</b>" "UTF-8")
                        :cljs (.encode (js/TextEncoder.) "<!doctype html><b>ok</b>"))
          blob (data/make-blob html-bytes "text/html")
          cid (:blob/cid blob)
          st {:subnet-id "bitecho.org/dev"
              :artifact-blobs {cid blob}}
          res (hub-dispatch/handle-command st {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "cid" cid} nil)]
      (is (true? (get-in res [:response "ok"])))
      (is (= "text/html" (get-in res [:response "media_type"])))
      (is (false? (get-in res [:response "signature_verified"]))))))
