(ns bitecho.bip055-pr2-artifact-browser-assets-test
  "Strict TDD & Rule 6 Security Validation tests for BIP-055 PR 2:
   - Validates actual `web/app/browser/{index.html,browser.js,browser.css}` assets on disk
     via `artifact-browser/validate-artifact-browser-assets` (zero inline scripts, external
     `/app/browser/browser.js` + `/app/browser/browser.css` for full SHA-384 SRI, static
     `/sandbox-frame` opaque-origin HTML host, comment-stripped guard checks, and zero
     unsafe sandbox flags across HTML and JS).
   - Verifies pure `sandbox-frame-headers` and `sandbox-frame-html` invariants (Lumen seq 279).
   - Verifies Axiom H1 / Lumen seq 277 #1/#2 (`infer-artifact-media-type` signed-path precedence
     prevents `.md` + unsigned `text/html` blob hint escalation).
   - Verifies Lumen L1 (Markdown `*` inside URLs does not inject `<em>` into `title` attr).
   - Verifies Axiom M1 (`scripts/cluster.sh` publishes `web/app/browser` alias + assets)."
  (:require [bitecho.index.artifact-browser :as ab]
            [bitecho.light-node.core :as light-core]
            [bitecho.storage.app-release :as app-release]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def ^:private sample-cid "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9")

(deftest test-sandbox-frame-pure-headers-and-html-invariants
  (testing "Lumen seq 279: /sandbox-frame HTTP headers enforce opaque sandbox + strict CSP + COEP"
    (let [hdrs ab/sandbox-frame-headers
          csp  (get hdrs "Content-Security-Policy")]
      (is (= "text/html; charset=utf-8" (get hdrs "Content-Type")))
      (is (= "no-store" (get hdrs "Cache-Control")))
      (is (= "credentialless" (get hdrs "Cross-Origin-Embedder-Policy")))
      (is (= "no-referrer" (get hdrs "Referrer-Policy")))
      (is (= "nosniff" (get hdrs "X-Content-Type-Options")))
      (is (str/includes? csp "sandbox allow-scripts"))
      (is (str/includes? csp "connect-src 'none'"))
      (is (str/includes? csp "frame-ancestors 'self'"))
      (is (not (str/includes? csp "allow-same-origin")))))

  (testing "Lumen seq 279: /sandbox-frame HTML performs one-shot parent-verified mount"
    (let [html ab/sandbox-frame-html]
      (is (str/includes? html "bitecho-sandbox-ready"))
      (is (str/includes? html "bitecho-sandbox-mount"))
      (is (str/includes? html "bitecho-sandbox-mounted"))
      (is (str/includes? html "ev.source!==window.parent"))
      (is (str/includes? html "removeEventListener")))))

(deftest test-axiom-prism-l1-size-bytes-and-l2-html-sandbox-scan
  (testing "Axiom/Prism L1: omitted or non-integer size-bytes fails closed"
    (is (= :invalid-artifact-size
           (:error (ab/evaluate-artifact-render-policy
                    {:kind :cid :cid sample-cid :computed-cid sample-cid
                     :display-media-type "text/html"}))))
    (is (= :invalid-artifact-size
           (:error (ab/evaluate-artifact-render-policy
                    {:kind :cid :cid sample-cid :computed-cid sample-cid
                     :display-media-type "text/html" :size-bytes "100"})))))

  (testing "Axiom H1 / Lumen seq 277 #1/#2: signed path extension wins over unsigned blob media_type"
    (is (= "text/markdown"
           (light-core/infer-artifact-media-type "plans/notes.md" "text/html")))
    (is (= "text/markdown"
           (light-core/infer-artifact-media-type "plans/notes.md" "application/octet-stream")))
    (is (= "text/html"
           (light-core/infer-artifact-media-type "plans/mealy-studio.html" "text/html")))
    (let [pol (ab/evaluate-artifact-render-policy
               {:kind :pointer
                :cid sample-cid
                :computed-cid sample-cid
                :authority "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                :path "plans/notes.md"
                :signature-verified? true
                :signed-media-type nil
                :display-media-type "text/html"
                :size-bytes 512})]
      (is (true? (:ok? pol)))
      (is (= :markdown (:renderer pol)))
      (is (= "" (:sandbox pol)))
      (is (false? (:rpc-grant-eligible? pol)))))

  (testing "Lumen L1: Markdown inline formatting runs before link substitution (* in URL stays intact)"
    (let [rendered (ab/render-markdown-safe-html "See [docs](https://example.com/a*b*c) and *italic*.")]
      (is (str/includes? rendered "title=\"https://example.com/a*b*c\""))
      (is (str/includes? rendered "<em>italic</em>"))
      (is (not (str/includes? rendered "title=\"https://example.com/a<em>b</em>c\"")))))

  (testing "Axiom/Prism L2: validate-artifact-browser-assets rejects unsafe sandbox flags and commented-out guards"
    (let [bad-html (ab/validate-artifact-browser-assets
                    {:html "<link href=\"/app/browser/browser.css\"><iframe sandbox=\"allow-scripts allow-same-origin\"></iframe><script src=\"/app/browser/browser.js\"></script>"
                     :js "bitecho-mcp-v1 BroadcastChannel getRandomValues mount_nonce ev.origin ev.source referrerpolicy /sandbox-frame"
                     :css "body{}"})]
      (is (false? (:ok? bad-html)))
      (is (some #{:unsafe-sandbox-flag-forbidden} (:errors bad-html))))
    (let [commented-js (ab/validate-artifact-browser-assets
                        {:html "<link href=\"/app/browser/browser.css\"><script src=\"/app/browser/browser.js\"></script>"
                         :js "// bitecho-mcp-v1 BroadcastChannel getRandomValues mount_nonce ev.origin ev.source referrerpolicy /sandbox-frame\nconsole.log('noop');"
                         :css "body{}"})]
      (is (false? (:ok? commented-js)))
      (is (some #{:missing-mcp-bridge-security-guards} (:errors commented-js))))))

(deftest test-app-release-normalizes-browser-asset-key
  (is (= "browser" (app-release/sanitize-app-asset-key "/app/browser/")))
  (is (= "browser/browser.js" (app-release/sanitize-app-asset-key "/app/browser/browser.js"))))

#?(:clj
   (deftest test-web-app-browser-disk-assets-pass-rule6-security-gate
     (let [html (slurp "web/app/browser/index.html")
           js   (slurp "web/app/browser/browser.js")
           css  (slurp "web/app/browser/browser.css")
           sh   (slurp "scripts/cluster.sh")
           res  (ab/validate-artifact-browser-assets {:html html :js js :css css})]
       (is (true? (:ok? res)) (str "Asset validation errors: " (:errors res)))
       (is (= "web/app/browser" (:app res)))
       (testing "Lumen seq 279 + Axiom H1/M2/L1/L2 shell invariants present in browser.js & index.html"
         (is (str/includes? html "style-src 'self' 'unsafe-inline'"))
         (is (str/includes? js "/sandbox-frame"))
         (is (str/includes? js "bitecho-sandbox-ready"))
         (is (str/includes? js "bitecho-sandbox-mount"))
         (is (str/includes? js "bitecho-sandbox-mounted"))
         (is (str/includes? js "inferMimeFromPath"))
         (is (str/includes? js "ALLOWED_READONLY_TOOL_OPS"))
         (is (str/includes? js "stripCallerAppFields"))
         (is (str/includes? js "validatePreDecodeBounds"))
         (is (str/includes? js "safeDecodeHash"))
         (is (str/includes? js "myGen !== navGen"))
         (is (str/includes? js "reqGen === navGen"))
         (is (str/includes? js "signatureVerified !== true")))
       (testing "Axiom M1 / Lumen M2: cluster.sh publishes browser alias"
         (is (str/includes? sh "\"web/app/browser:${ROOT_DIR}/web/app/browser/index.html\""))))))
