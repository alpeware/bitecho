(ns bitecho.index.artifact-browser
  "Pure Sans-IO Core for the Bitecho Artifact Browser (`/app/browser/`, BIP-055 PR 1, Rules 1-6):
   - 100% pure `.cljc` portable across JVM and ClojureScript with ZERO static `sci.core` or
     `bitecho.economy.puzzle` requires (preserves browser SCI-split).
   - Parses CID and `<subnet> @ <path>` / `<subnet>/<path>` browser targets fail-closed.
   - Extensible media-type renderer dispatch (`:html-sandbox`, `:markdown`, `:code-text`,
     `:image`, `:binary-download`; `image/svg+xml` is never executed as HTML).
   - Enforces provenance & privilege separation (Axiom M1/M3, Lumen seq 275 #2):
     bare-CID HTML is always read-only; signed-pointer privilege cannot be escalated by
     an unsigned `display-media-type` hint.
   - Provides XSS-safe HTML-escaped Markdown renderer (neutralizing external links & scripts,
     Axiom L1), sanitized download filenames (Axiom L2), and Rule 6 asset validator."
  (:require [clojure.string :as str]))

(def max-text-render-bytes
  "Maximum byte size for rendered HTML, Markdown, or text/code artifacts (512 KiB, Axiom M3)."
  524288)

(def max-binary-render-bytes
  "Maximum byte size for image/binary preview artifacts (2 MiB, Axiom M3)."
  2097152)

(def readonly-viewer-csp
  "Fail-closed Content-Security-Policy for zero-script Markdown and code/text iframes."
  "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none';")

(def ^:private cid64-pattern
  #"^[a-fA-F0-9]{64}$")

(def ^:private forbidden-url-prefixes
  ["http://" "https://" "javascript:" "data:" "file:" "vbscript:" "blob:" "//"])

(defn- normalize-media-type
  [mt]
  (when (and (string? mt) (not (str/blank? mt)))
    (-> mt str/trim str/lower-case (str/split #";") first str/trim)))

(defn- valid-relative-path?
  [p]
  (and (string? p)
       (not (str/blank? p))
       (not (str/starts-with? p "/"))
       (not (re-find #"[\u0000-\u001f\\]" p))
       (not (some #(= ".." %) (str/split p #"/")))))

(defn- valid-subnet-id?
  [s]
  (and (string? s)
       (not (str/blank? s))
       (not (re-find #"[\u0000-\u001f\\\s]" s))
       (not (some #(= ".." %) (str/split s #"/")))))

(defn parse-browser-target
  "Parses a Bitecho Artifact Browser URL bar input against `default-subnet`:
   - 64-hex CID or `cid:<64-hex>` -> `{:ok? true :kind :cid :cid <hex> :subnet <default-subnet>}`
   - `<subnet> @ <path>` -> `{:ok? true :kind :pointer :subnet <sub-id> :path <path>}`
   - Active non-dotted subnet prefix (e.g. `chat/simon-nexus-axiom/notes/a.md` when
     `default-subnet` is `chat/simon-nexus-axiom`, Lumen seq 276 #2) -> `:pointer`
   - Dotted-host 2-segment subnet (`bitecho.org/dev/plans/mealy-studio.html`) -> `:pointer`
   - Relative path (`plans/mealy-studio.html`) -> `:pointer` under `default-subnet`
   Fails closed on empty input, external URLs, `..`, or control characters."
  [input default-subnet]
  (let [def-sub (if (valid-subnet-id? default-subnet) (str/trim default-subnet) "bitecho.org/dev")]
    (if (or (not (string? input)) (str/blank? input) (re-find #"[\u0000-\u001f\\]" input))
      {:ok? false :error :invalid-browser-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-browser-target}]}
      (let [trimmed (-> input str/trim (str/replace #"^#+" "") str/trim)
            lc (str/lower-case trimmed)]
        (cond
          (str/blank? trimmed)
          {:ok? false :error :invalid-browser-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-browser-target}]}

          (some #(str/starts-with? lc %) forbidden-url-prefixes)
          {:ok? false :error :external-url-rejected :diagnostics [{:fx/type :fx/diagnose :reason :external-url-rejected}]}

          (re-matches cid64-pattern trimmed)
          {:ok? true :kind :cid :cid (str/lower-case trimmed) :subnet def-sub}

          (str/starts-with? lc "cid:")
          (let [c (str/trim (subs trimmed 4))]
            (if (re-matches cid64-pattern c)
              {:ok? true :kind :cid :cid (str/lower-case c) :subnet def-sub}
              {:ok? false :error :invalid-cid-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-cid-target}]}))

          (str/includes? trimmed "@")
          (let [[raw-sub raw-path] (map str/trim (str/split trimmed #"@" 2))
                clean-path (str/replace (or raw-path "") #"^/+" "")]
            (if (and (valid-subnet-id? raw-sub) (valid-relative-path? clean-path))
              {:ok? true :kind :pointer :subnet raw-sub :path clean-path}
              {:ok? false :error :invalid-pointer-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-pointer-target}]}))

          (str/starts-with? trimmed (str def-sub "/"))
          (let [clean-path (subs trimmed (inc (count def-sub)))]
            (if (valid-relative-path? clean-path)
              {:ok? true :kind :pointer :subnet def-sub :path clean-path}
              {:ok? false :error :invalid-pointer-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-pointer-target}]}))

          :else
          (let [segs (str/split trimmed #"/")]
            (if (and (>= (count segs) 3)
                     (str/includes? (first segs) ".")
                     (valid-subnet-id? (str (first segs) "/" (second segs))))
              (let [sub (str (first segs) "/" (second segs))
                    p (str/join "/" (drop 2 segs))]
                (if (valid-relative-path? p)
                  {:ok? true :kind :pointer :subnet sub :path p}
                  {:ok? false :error :invalid-pointer-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-pointer-target}]}))
              (let [clean-path (str/replace trimmed #"^/+" "")]
                (if (valid-relative-path? clean-path)
                  {:ok? true :kind :pointer :subnet def-sub :path clean-path}
                  {:ok? false :error :invalid-pointer-target :diagnostics [{:fx/type :fx/diagnose :reason :invalid-pointer-target}]})))))))))

(defn resolve-media-renderer
  "Extensible pure media-type renderer dispatch table (BIP-055 §3.1).
   `image/svg+xml` intentionally falls through to `:binary-download` (never executed as HTML)."
  [media-type]
  (let [mt (normalize-media-type media-type)]
    (case mt
      "text/html"
      {:renderer :html-sandbox :sandbox "allow-scripts" :allow-rpc-eligible? true :max-bytes max-text-render-bytes}

      "text/markdown"
      {:renderer :markdown :sandbox "" :allow-rpc-eligible? false :max-bytes max-text-render-bytes}

      ("application/json" "application/edn" "text/plain" "text/x-diff")
      {:renderer :code-text :sandbox "" :allow-rpc-eligible? false :max-bytes max-text-render-bytes}

      ("image/png" "image/jpeg" "image/webp" "image/gif")
      {:renderer :image :sandbox "" :allow-rpc-eligible? false :max-bytes max-binary-render-bytes}

      {:renderer :binary-download :sandbox "" :allow-rpc-eligible? false :max-bytes max-binary-render-bytes})))

(defn- infer-signed-path-media-type
  "Infers media type from the signed pointer's `:path` extension so unsigned `display-media-type`
   hints can never escalate a `.md`/`.json`/`.png` pointer into `:html-sandbox` (Lumen seq 277 #2)."
  [path]
  (when (string? path)
    (let [lc (str/lower-case (str/trim path))]
      (cond
        (or (str/ends-with? lc ".html") (str/ends-with? lc ".htm")) "text/html"
        (str/ends-with? lc ".md") "text/markdown"
        (str/ends-with? lc ".json") "application/json"
        (str/ends-with? lc ".edn") "application/edn"
        (or (str/ends-with? lc ".txt") (str/ends-with? lc ".diff") (str/ends-with? lc ".patch")) "text/plain"
        (str/ends-with? lc ".png") "image/png"
        (or (str/ends-with? lc ".jpg") (str/ends-with? lc ".jpeg")) "image/jpeg"
        (str/ends-with? lc ".webp") "image/webp"
        (str/ends-with? lc ".gif") "image/gif"
        :else nil))))

(defn evaluate-artifact-render-policy
  "Pure provenance & privilege policy reducer for `/app/browser/` (Axiom M1/M3, Lumen seq 275/277):
   - Verifies `computed-cid == cid` and enforces per-renderer byte caps.
   - Bare `:cid` targets are ALWAYS `:read-only` (`:badge :unpointed-cid-readonly`, `:rpc-grant-eligible? false`).
   - Pointed `:pointer` targets derive effective media-type from `:signed-media-type` or the
     signed pointer's `:path` extension BEFORE falling back to unsigned `:display-media-type`
     (never letting an unsigned `text/html` hint escalate a `.md` pointer into `:html-sandbox`!)."
  [{:keys [kind cid computed-cid authority path signature-verified?
           signed-media-type display-media-type size-bytes]}]
  (let [c1 (when (string? cid) (str/lower-case (str/trim cid)))
        c2 (when (string? computed-cid) (str/lower-case (str/trim computed-cid)))
        signed-path-mt (infer-signed-path-media-type path)
        eff-mt (if (= kind :pointer)
                 (or (normalize-media-type signed-media-type)
                     signed-path-mt
                     (normalize-media-type display-media-type)
                     "application/octet-stream")
                 (or (normalize-media-type display-media-type) "application/octet-stream"))
        rend (resolve-media-renderer eff-mt)
        size-valid? (integer? size-bytes)
        sz (when size-valid? (long size-bytes))]
    (cond
      (or (nil? c1) (not (re-matches cid64-pattern c1)) (not= c1 c2))
      {:ok? false :error :artifact-cid-mismatch :diagnostics [{:fx/type :fx/diagnose :reason :artifact-cid-mismatch}]}

      (or (not size-valid?) (neg? sz))
      {:ok? false :error :invalid-artifact-size :diagnostics [{:fx/type :fx/diagnose :reason :invalid-artifact-size}]}

      (> sz (:max-bytes rend))
      {:ok? false :error :artifact-too-large :max-bytes (:max-bytes rend)
       :diagnostics [{:fx/type :fx/diagnose :reason :artifact-too-large :size-bytes sz}]}

      (= kind :cid)
      {:ok? true
       :kind :cid
       :cid c1
       :media-type eff-mt
       :renderer (:renderer rend)
       :sandbox (:sandbox rend)
       :privilege :read-only
       :badge :unpointed-cid-readonly
       :rpc-grant-eligible? false}

      :else
      (let [sig-ok? (boolean (and (true? signature-verified?)
                                  (string? authority) (not (str/blank? authority))
                                  (valid-relative-path? path)))
            signed-html? (or (= "text/html" (normalize-media-type signed-media-type))
                             (and (nil? signed-media-type) (= "text/html" signed-path-mt)))
            rpc-ok? (boolean (and sig-ok? signed-html? (= :html-sandbox (:renderer rend))))
            app-origin (when sig-ok? (str "bitecho-app://" (str/trim authority) "/" path))]
        (cond-> {:ok? true
                 :kind :pointer
                 :cid c1
                 :authority authority
                 :path path
                 :media-type eff-mt
                 :renderer (:renderer rend)
                 :sandbox (:sandbox rend)
                 :privilege (if rpc-ok? :confirm-gated-rpc :read-only)
                 :badge (if sig-ok? :verified-pointer :unverified-pointer-readonly)
                 :rpc-grant-eligible? rpc-ok?}
          app-origin (assoc :app-origin app-origin)
          rpc-ok? (assoc :grant-key [app-origin c1]))))))

(defn escape-html
  "Escapes HTML special characters (`& < > \" '`) to prevent XSS."
  [s]
  (-> (str (or s ""))
      (str/replace "&" "&amp;")
      (str/replace "<" "&lt;")
      (str/replace ">" "&gt;")
      (str/replace "\"" "&quot;")
      (str/replace "'" "&#39;")))

(defn- format-inline-md
  "Applies inline Markdown formatting AFTER `escape-html` (neutralizes external/javascript links, Axiom L1).
   Extracts `[label](url)` into placeholders before `*`/`**`/`` ` `` so `*` inside URLs never injects `<em>` into `title`."
  [escaped-line]
  (let [link-re #"\[([^\]]+)\]\(([^)]+)\)"
        matches (vec (re-seq link-re escaped-line))
        with-placeholders
        (reduce-kv (fn [acc idx [full _ _]]
                     (str/replace-first acc full (str "\u0000LINK" idx "\u0000")))
                   escaped-line
                   matches)
        fmt-inline (fn [s]
                     (-> s
                         (str/replace #"`([^`]+)`" "<code>$1</code>")
                         (str/replace #"\*\*([^*]+)\*\*" "<strong>$1</strong>")
                         (str/replace #"\*([^*]+)\*" "<em>$1</em>")))
        formatted (fmt-inline with-placeholders)]
    (reduce-kv (fn [acc idx [_ label url]]
                 (str/replace acc
                              (str "\u0000LINK" idx "\u0000")
                              (str "<span class=\"ext-link\" title=\"" url "\">" (fmt-inline label) "</span>")))
               formatted
               matches)))

(defn render-markdown-safe-html
  "Pure XSS-safe Markdown-to-HTML renderer for zero-script `<iframe sandbox=\"\" srcdoc=\"...\">`:
   - Bounds input to `max-text-render-bytes`.
   - Escapes all HTML first, neutralizes external/javascript links (Axiom L1), and wraps
     in `readonly-viewer-csp`."
  [md]
  (let [raw (str (or md ""))
        bounded (if (> (count raw) max-text-render-bytes)
                  (str (subs raw 0 max-text-render-bytes) "\n\n[TRUNCATED]")
                  raw)
        lines (str/split-lines bounded)
        rendered
        (loop [rem lines
               in-code? false
               acc []]
          (if (empty? rem)
            (cond-> acc in-code? (conj "</code></pre>"))
            (let [line (first rem)
                  trimmed (str/trim line)]
              (cond
                (str/starts-with? trimmed "```")
                (if in-code?
                  (recur (rest rem) false (conj acc "</code></pre>"))
                  (recur (rest rem) true (conj acc "<pre><code>")))

                in-code?
                (recur (rest rem) true (conj acc (str (escape-html line) "\n")))

                (str/blank? trimmed)
                (recur (rest rem) false acc)

                (re-find #"^#{1,6}\s+" line)
                (let [[_ hashes text] (re-matches #"^(#{1,6})\s+(.*)$" line)
                      lvl (count hashes)]
                  (recur (rest rem) false
                         (conj acc (str "<h" lvl ">" (format-inline-md (escape-html text)) "</h" lvl ">"))))

                (re-find #"^[-*]\s+" trimmed)
                (recur (rest rem) false
                       (conj acc (str "<li>" (format-inline-md (escape-html (subs trimmed 2))) "</li>")))

                (str/starts-with? trimmed "> ")
                (recur (rest rem) false
                       (conj acc (str "<blockquote>" (format-inline-md (escape-html (subs trimmed 2))) "</blockquote>")))

                :else
                (recur (rest rem) false
                       (conj acc (str "<p>" (format-inline-md (escape-html line)) "</p>")))))))]
    (str "<!doctype html><html><head><meta charset=\"utf-8\">"
         "<meta http-equiv=\"Content-Security-Policy\" content=\"" readonly-viewer-csp "\">"
         "<style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:20px;line-height:1.6;max-width:860px;margin:0 auto}"
         "pre{background:#0b1220;padding:12px;border-radius:6px;overflow-x:auto}code{font-family:ui-monospace,monospace;background:#1e293b;padding:2px 4px;border-radius:4px}"
         "pre code{background:transparent;padding:0}blockquote{border-left:3px solid #38bdf8;margin:8px 0;padding-left:12px;color:#94a3b8}"
         ".ext-link{color:#38bdf8;text-decoration:underline dotted}</style>"
         "</head><body>" (str/join "\n" rendered) "</body></html>")))

(defn sanitize-download-filename
  "Sanitizes an artifact path into a safe flat filename (no separators, `..`, or control chars, Axiom L2)."
  [path cid]
  (let [cid8 (if (and (string? cid) (>= (count cid) 8)) (subs cid 0 8) "artifact")
        base (when (and (string? path) (not (str/blank? path)))
               (last (remove str/blank? (str/split (str/replace path "\\" "/") #"/"))))
        clean (when base
                (-> base
                    (str/replace #"[\u0000-\u001f\"'<>:|?*]" "")
                    (str/replace #"\.\.+" "")
                    (str/replace #"^\.+" "")
                    str/trim))]
    (if (and clean (not (str/blank? clean)) (<= (count clean) 128))
      clean
      (str "artifact-" cid8 ".bin"))))

(def sandbox-frame-csp
  "Strict CSP for the static `/sandbox-frame` HTML artifact host outside `/app/*`:
   decouples HTML artifact execution from `/app/*`'s `script-src 'self'` while enforcing
   an opaque `null` origin (`sandbox allow-scripts`), `connect-src 'none'`, and `frame-ancestors 'self'`."
  "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'")

(def sandbox-frame-headers
  "Canonical HTTP response headers for `GET /sandbox-frame` (Node `full_node_main.cljs` & JVM `shell/http.clj`)."
  {"Content-Type" "text/html; charset=utf-8"
   "Cache-Control" "no-store"
   "Content-Security-Policy" sandbox-frame-csp
   "Cross-Origin-Embedder-Policy" "credentialless"
   "Referrer-Policy" "no-referrer"
   "X-Content-Type-Options" "nosniff"})

(def sandbox-frame-html
  "Minimal one-shot HTML host shell served at `GET /sandbox-frame`.
   Posts `bitecho-sandbox-ready` to `window.parent`, accepts a single `bitecho-sandbox-mount`
   from `window.parent` (non-null origin), writes the wrapped HTML, and posts `bitecho-sandbox-mounted`."
  (str "<!doctype html><html><head><meta charset=\"utf-8\"><script>"
       "(function(){"
       "var mounted=false;"
       "function onMsg(ev){"
       "if(mounted||ev.source!==window.parent||ev.origin===\"null\")return;"
       "var d=ev.data;"
       "if(!d||d.type!==\"bitecho-sandbox-mount\"||typeof d.html!==\"string\")return;"
       "mounted=true;"
       "window.removeEventListener(\"message\",onMsg);"
       "document.open();"
       "document.write(d.html);"
       "document.close();"
       "window.parent.postMessage({type:\"bitecho-sandbox-mounted\"},\"*\");"
       "}"
       "window.addEventListener(\"message\",onMsg);"
       "window.parent.postMessage({type:\"bitecho-sandbox-ready\"},\"*\");"
       "})();"
       "</script></head><body></body></html>"))

(defn- strip-html-comments
  [s]
  (str/replace (str (or s "")) #"(?s)<!--.*?-->" ""))

(defn- strip-js-comments
  [s]
  (-> (str (or s ""))
      (str/replace #"(?s)/\*.*?\*/" "")
      (str/replace #"(?m)^\s*//.*$" "")))

(defn validate-artifact-browser-assets
  "Pure Rule 6 security validator for `web/app/browser/{index.html,browser.js,browser.css}`:
   - Strips HTML/JS comments before checking guards so commented-out guards cannot pass (Axiom L2).
   - Zero inline `<script>` tags in `index.html`.
   - External `/app/browser/browser.js` and `/app/browser/browser.css` references.
   - Verifies `bitecho-mcp-v1`, `BroadcastChannel`, `getRandomValues`, `mount_nonce`,
     `ev.origin`, `ev.source`, `referrerpolicy`, `/sandbox-frame`, and absence of
     `allow-same-origin` / `allow-top-navigation` / `allow-popups` / `allow-forms`."
  [{:keys [html js css]}]
  (let [h (strip-html-comments html)
        j (strip-js-comments js)
        c (str (or css ""))
        unsafe-sandbox-tokens ["allow-same-origin" "allow-top-navigation" "allow-popups" "allow-forms"]
        errors (cond-> []
                 (str/blank? h) (conj :missing-html)
                 (str/blank? j) (conj :missing-js)
                 (str/blank? c) (conj :missing-css)
                 (boolean (re-find #"(?is)<script(?![^>]*\bsrc=)[^>]*>" h))
                 (conj :inline-script-forbidden)
                 (not (boolean (re-find #"(?is)<script\b[^>]*\bsrc\s*=\s*['\"]/app/browser/browser\.js['\"]" h)))
                 (conj :missing-external-browser-js)
                 (not (boolean (re-find #"(?is)<link\b[^>]*\bhref\s*=\s*['\"]/app/browser/browser\.css['\"]" h)))
                 (conj :missing-external-browser-css)
                 (not (and (str/includes? j "bitecho-mcp-v1")
                           (str/includes? j "BroadcastChannel")
                           (str/includes? j "getRandomValues")
                           (str/includes? j "mount_nonce")
                           (str/includes? j "ev.origin")
                           (str/includes? j "ev.source")
                           (str/includes? j "referrerpolicy")
                           (str/includes? j "/sandbox-frame")))
                 (conj :missing-mcp-bridge-security-guards)
                 (some #(or (str/includes? j %)
                            (str/includes? h %))
                       unsafe-sandbox-tokens)
                 (conj :unsafe-sandbox-flag-forbidden))]
    {:ok? (empty? errors)
     :app "web/app/browser"
     :errors errors}))

;; =============================================================================
;; BIP-055 PR 3: Pure Per-(app_origin, cid, scope) Session Grant Policy & Reducer
;; =============================================================================

(def default-app-grant-ttl-ms
  "Default session TTL (30 minutes) for a user-approved artifact-app capability grant."
  (* 30 60 1000))

(def default-max-app-grants
  "Maximum bounded concurrent session grants retained before FIFO eviction."
  32)

(def ^:private forbidden-app-cmds
  #{"export" "export-keys" "export-state" "import-state" "keystore" "passphrase"
    "rotate-keys" "shutdown" "stop" "delete-state" "reset-network-state"})

(def ^:private allowed-mealy-rpc-ops
  #{"mealy/launch" "mealy/chat" "mealy/traces" "mealy/list" "mealy/stop"})

(def ^:private allowed-sci-readonly-rpc-ops
  #{"status" "peers" "diagnostics" "epoch" "subnets" "datalog-query" ":datalog-query"})

(def ^:private allowed-sci-mutation-rpc-ops
  #{"sci-eval"})

(defn parse-app-origin
  "Purely parses `bitecho-app://<authority>/<path>` into `{:ok? true :authority ... :path ...}`.
   Rejects non-`bitecho-app://` schemes, empty authority/path, traversal (`..`), and control chars."
  [raw-origin]
  (let [s (str/trim (str (or raw-origin "")))]
    (cond
      (not (str/starts-with? s "bitecho-app://"))
      {:ok? false :error :invalid-app-origin-scheme}

      (re-find #"[\u0000-\u001f\\]" s)
      {:ok? false :error :invalid-app-origin-chars}

      :else
      (let [rest-str (subs s (count "bitecho-app://"))
            slash-idx (str/index-of rest-str "/")]
        (if (or (nil? slash-idx) (zero? slash-idx) (>= (inc slash-idx) (count rest-str)))
          {:ok? false :error :invalid-app-origin-format}
          (let [auth (subs rest-str 0 slash-idx)
                path (subs rest-str (inc slash-idx))
                segs (str/split path #"/")]
            (cond
              (not (re-matches #"[a-zA-Z0-9._-]+" auth))
              {:ok? false :error :invalid-app-origin-authority}

              (or (str/blank? path) (some #(= ".." %) segs))
              {:ok? false :error :invalid-app-origin-path}

              :else
              {:ok? true :authority auth :path path})))))))

(defn- strip-payment-from-payload
  [m]
  (let [p-s (get m "payload")
        p-k (get m :payload)]
    (cond-> m
      (map? p-s) (assoc "payload" (dissoc p-s "payment" :payment))
      (map? p-k) (assoc :payload (dissoc p-k "payment" :payment)))))

(defn- map-has-payment?
  [m]
  (when (map? m)
    (let [p-s (get m "payload")
          p-k (get m :payload)]
      (boolean
       (or (some? (get m "payment"))
           (some? (get m :payment))
           (and (map? p-s) (or (some? (get p-s "payment")) (some? (get p-s :payment))))
           (and (map? p-k) (or (some? (get p-k "payment")) (some? (get p-k :payment)))))))))

(defn strip-payment-fields
  "BIP-057 Phase 2 (`Lumen H1`, `Axiom M1`) + `Lumen M1` (`r2`): Belt-and-suspenders removal of
   top-level, nested `args`, and nested `payload` `\"payment\"` / `:payment` fields on
   non-`:paid-mutation` calls, plus operator-only `\"all\"` / `:all` on bridged `service` calls
   so artifact apps can NEVER enumerate private `:advertise? false` services or smuggle payment
   inside `payload`."
  [raw-args]
  (if-not (map? raw-args)
    raw-args
    (let [top (-> (dissoc raw-args "payment" :payment "all" :all)
                  strip-payment-from-payload)
          sub-s (get top "args")
          sub-k (get top :args)]
      (cond-> top
        (map? sub-s) (assoc "args" (-> (dissoc sub-s "payment" :payment "all" :all)
                                       strip-payment-from-payload))
        (map? sub-k) (assoc :args (-> (dissoc sub-k "payment" :payment "all" :all)
                                      strip-payment-from-payload))))))

(defn classify-app-rpc-scope
  "Classifies a bridged artifact-app JSON-RPC request into:
   - `:public-read`    (no user data: `ping`, `tools/list`, `bitecho_node` `status`/`peers`/`subnets`)
   - `:sensitive-read` (user inbox/chat/artifacts/rpc-responses, `ctl service list`/`quote`, & read-only peer-RPC diagnostics — requires per-`(app_origin, cid)` confirm, Axiom M1/M2)
   - `:mutation`       (mutating RPCs incl. `bitecho_ctl` `rpc` `:mealy/*` and `sci-eval`, `bitecho_send`, `bitecho_connect`)
   - `:paid-mutation`  (BIP-057 Phase 2: allowlisted paid RPC calls or ANY allowlisted `bitecho_ctl` `rpc` carrying top-level or nested `\"payment\"`/`:payment` — NEVER reuses 30-min `:mutation` session grant cache; `:plugin.*/*` remains `:forbidden` by default)
   - `:forbidden`      (key/export/passphrase/admin/un-allowlisted plugin commands — always denied)."
  ([method tool-name raw-args]
   (classify-app-rpc-scope method tool-name raw-args nil))
  ([method tool-name raw-args opts]
   (let [m (str (or method ""))
         t (str (or tool-name ""))
         args (if (map? raw-args) raw-args {})
         op (str (or (get args "op") (get args :op) ""))
         cmd (str (or (get args "cmd") (get args :cmd) ""))
         nested-args (or (get args "args") (get args :args))
         nested-op (when (map? nested-args)
                     (str (or (get nested-args "op") (get nested-args :op) "")))
         eff-op (if (and (string? nested-op) (not (str/blank? nested-op))) nested-op op)
         nested-sub (when (map? nested-args)
                      (str (or (get nested-args "subcommand") (get nested-args :subcommand) "")))
         eff-sub (if (and (string? nested-sub) (not (str/blank? nested-sub)))
                   nested-sub
                   (str (or (get args "subcommand") (get args :subcommand) "")))
         ;; Lumen H1 + M1 (r2): mcp/tool-call->cmd-map merges top-level args WITH nested "args"
         ;; and forwards "payload"; check payment in top-level, nested args, AND nested payload!
         has-payment? (boolean
                       (or (map-has-payment? args)
                           (map-has-payment? nested-args)))
         allowed-paid-plugins (set (or (:allowed-paid-plugin-ops opts) #{}))]
     (cond
       (contains? #{"ping" "tools/list"} m)
       :public-read

       (not= "tools/call" m)
       :forbidden

       (and (= t "bitecho_ctl") (contains? forbidden-app-cmds (str/lower-case cmd)))
       :forbidden

       (and (= t "bitecho_node") (contains? #{"status" "peers" "subnets"} op))
       :public-read

       (and (= t "bitecho_ctl")
            (= cmd "rpc")
            (or (contains? allowed-paid-plugins eff-op)
                (and has-payment?
                     (or (contains? allowed-mealy-rpc-ops eff-op)
                         (contains? allowed-sci-mutation-rpc-ops eff-op)
                         (contains? allowed-sci-readonly-rpc-ops eff-op)))))
       :paid-mutation

       (or (and (= t "bitecho_node") (= op "inbox_list"))
           (and (= t "bitecho_chat") (contains? #{"list" "history"} op))
           (and (= t "bitecho_storage") (contains? #{"artifact_get" "artifact_list"} op))
           (contains? #{"bitecho_inbox" "bitecho_wait"} t)
           (and (= t "bitecho_ctl") (contains? #{"inbox" "wait" "wait-event" "rpc-responses"} cmd))
           (and (= t "bitecho_ctl") (= cmd "service") (contains? #{"list" "quote"} (str/lower-case eff-sub)))
           (and (= t "bitecho_ctl")
                (= cmd "rpc")
                (contains? allowed-sci-readonly-rpc-ops eff-op)))
       :sensitive-read

       (or (and (= t "bitecho_ctl")
                (= cmd "rpc")
                (or (contains? allowed-mealy-rpc-ops eff-op)
                    (contains? allowed-sci-mutation-rpc-ops eff-op)))
           (contains? #{"bitecho_send" "bitecho_connect"} t)
           (and (= t "bitecho_storage") (= op "artifact_put")))
       :mutation

       :else
       :forbidden))))

(defn format-paid-mutation-confirm-summary
  "BIP-057 Phase 2: Extracts explicit payment confirmation fields (`:service-id`, `:op`,
   `:max-price-ech`, `:recipient-principal`, `:settlement-mode`) for the `/app/browser/`
   dedicated `:paid-mutation` confirmation modal."
  [raw-args]
  (let [args (if (map? raw-args) raw-args {})
        nested (let [a (or (get args "args") (get args :args))]
                 (if (map? a) a {}))
        op-str (str (or (get nested "op") (get nested :op) (get args "op") (get args :op) ""))
        pay (or (get nested "payment") (get nested :payment) (get args "payment") (get args :payment) {})
        qb (or (get pay "quote_binding") (get pay :quote-binding) (get pay "quote-binding") {})
        derived-svc (when (str/starts-with? op-str "plugin.")
                      (let [rest-op (subs op-str 7)
                            idx (str/index-of rest-op "/")]
                        (if idx (subs rest-op 0 idx) rest-op)))
        svc-id (or (get qb "service_id") (get qb :service-id) (get nested "service_id") (get nested :service-id) derived-svc)
        max-p (or (get pay "max_price_ech") (get pay :max-price-ech) (get qb "max_price_ech") (get qb :max-price-ech))
        rec (or (get qb "recipient_principal") (get qb :recipient-principal) (get pay "recipient_principal") (get pay :recipient-principal))
        mode (or (get qb "settlement_mode") (get qb :settlement-mode) (get pay "settlement_mode") (get pay :settlement-mode))]
    {:service-id svc-id
     :op op-str
     :max-price-ech max-p
     :recipient-principal rec
     :settlement-mode (if (keyword? mode) (name mode) mode)}))

(defn verify-app-grant-identity
  "Pure Axiom M2 check: verifies that an attributed artifact app's `(app-origin, app-cid)`
   matches an independently cryptographically verified pointer (`pointer-sig-ok? true`,
   matching authority, path, and target CID). Fails closed on any mismatch."
  [{:keys [app-origin app-cid pointer-authority pointer-path pointer-target-cid pointer-sig-ok?]}]
  (let [parsed (parse-app-origin app-origin)
        norm-cid (when (string? app-cid) (str/lower-case (str/trim app-cid)))
        norm-target (when (string? pointer-target-cid) (str/lower-case (str/trim pointer-target-cid)))
        norm-auth (when (string? pointer-authority) (str/lower-case (str/trim pointer-authority)))]
    (cond
      (not (:ok? parsed))
      {:ok? false :error (:error parsed)}

      (not (and norm-cid (re-matches #"[a-f0-9]{64}" norm-cid)))
      {:ok? false :error :invalid-app-cid}

      (not (true? pointer-sig-ok?))
      {:ok? false :error :app-origin-pointer-unverified}

      (not= (str/lower-case (:authority parsed)) norm-auth)
      {:ok? false :error :app-origin-authority-mismatch}

      (not= (:path parsed) (str (or pointer-path "")))
      {:ok? false :error :app-origin-path-mismatch}

      (not= norm-cid norm-target)
      {:ok? false :error :app-origin-cid-mismatch}

      :else
      {:ok? true
       :app-origin app-origin
       :cid norm-cid
       :authority (:authority parsed)
       :path (:path parsed)
       :grant-key [app-origin norm-cid]})))

(def ^:private forbidden-caller-app-keys
  #{"apporigin" "appcid" "capabilityscope" "hostapporigin" "hostappcid"})

(def ^:private smuggled-session-keys
  #{"sessionid" "to"})

(defn- normalize-key-canon
  [k]
  (let [s (cond (keyword? k) (name k) (string? k) k :else (str k))]
    (-> s str/lower-case (str/replace #"[-_]" ""))))

(defn contains-smuggled-session-key?
  "Returns true if `arguments` or nested `args` contains any canonicalized `session_id`/`sessionId`/`to` key (Lumen H2)."
  [raw-args]
  (let [args (if (map? raw-args) raw-args {})
        nested (let [a (or (get args "args") (get args :args))]
                 (if (map? a) a {}))]
    (boolean
     (some (fn [m]
             (some (fn [[k v]]
                     (and (contains? smuggled-session-keys (normalize-key-canon k))
                          (some? v)
                          (not (str/blank? (str v)))))
                   m))
           [args nested]))))

(defn strip-caller-app-fields
  "Recursively strips caller-supplied `app_origin`/`app_cid`/`capability_scope`/`_host_*` keys
   from `val`, failing closed with `{:ok? false :error :relay-params-depth-exceeded}` if nesting
   depth exceeds 16 (Lumen H2 / Axiom L2)."
  ([val] (strip-caller-app-fields val 0))
  ([val depth]
   (cond
     (> depth 16)
     {:ok? false :error :relay-params-depth-exceeded}

     (map? val)
     (reduce-kv
      (fn [acc k v]
        (if (contains? forbidden-caller-app-keys (normalize-key-canon k))
          acc
          (let [res (strip-caller-app-fields v (inc depth))]
            (if-not (:ok? res)
              (reduced res)
              (assoc-in acc [:value k] (:value res))))))
      {:ok? true :value {}}
      val)

     (vector? val)
     (reduce
      (fn [acc item]
        (let [res (strip-caller-app-fields item (inc depth))]
          (if-not (:ok? res)
            (reduced res)
            (update acc :value conj (:value res)))))
      {:ok? true :value []}
      val)

     :else
     {:ok? true :value val})))

(defn validate-attributed-bc-request
  "Purely validates an attributed `BroadcastChannel` JSON-RPC 2.0 request before grant handling (Lumen H3):
   - Ignores JSON-RPC responses (no `method`) and `notifications/*` (`{:action :ignore}`).
   - Validates `jsonrpc == \"2.0\"`, `id` present, `params` nil-or-map, `arguments` nil-or-map,
     and for `bitecho_ctl`, `args` nil-or-map (returning `{:action :reject :code -32602 ...}` otherwise)."
  [raw-req]
  (cond
    (not (map? raw-req))
    {:action :ignore}

    (or (nil? (get raw-req "method"))
        (str/starts-with? (str (get raw-req "method")) "notifications/"))
    {:action :ignore}

    (or (not= "2.0" (get raw-req "jsonrpc"))
        (nil? (get raw-req "id")))
    {:action :reject :code -32600 :message "Invalid JSON-RPC 2.0 request"}

    (let [p (get raw-req "params")]
      (and (some? p) (not (map? p))))
    {:action :reject :code -32602 :message "Invalid params: expected object"}

    :else
    (let [params (or (get raw-req "params") {})
          tool-name (str (or (get params "name") ""))
          raw-args (get params "arguments")]
      (cond
        (and (some? raw-args) (not (map? raw-args)))
        {:action :reject :code -32602 :message "Invalid tool arguments: expected object"}

        (and (= tool-name "bitecho_ctl")
             (let [sub (when (map? raw-args) (get raw-args "args"))]
               (and (some? sub) (not (map? sub)))))
        {:action :reject :code -32602 :message "Invalid bitecho_ctl args: expected object"}

        :else
        {:action :ok :req raw-req}))))

(defn init-app-grant-state
  "Initializes pure session-scoped artifact-app grant state (stored inside `browser-runtime-atom`)."
  ([] (init-app-grant-state nil))
  ([opts]
   {:grants {}
    :order []
    :ttl-ms (or (:ttl-ms opts) default-app-grant-ttl-ms)
    :max-grants (or (:max-grants opts) default-max-app-grants)
    :counters {:approved 0 :denied 0 :revoked 0}}))

(defn check-app-grant
  "Purely checks whether `[app-origin cid scope]` has an unexpired grant at `now-ms`.
   BIP-057 Phase 2: `:paid-mutation` NEVER reuses any cached session grant (always requires per-call confirm)."
  [state app-origin cid scope now-ms]
  (if (= :paid-mutation scope)
    {:granted? false :reason :paid-mutation-per-call-required}
    (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))
          k [app-origin norm-cid scope]
          entry (get-in state [:grants k])]
      (cond
        (nil? entry)
        {:granted? false :reason :no-grant}

        (and (integer? now-ms) (> now-ms (:expires-at-ms entry)))
        {:granted? false :reason :grant-expired}

        :else
        {:granted? true :expires-at-ms (:expires-at-ms entry)}))))

(defn transition-app-grants
  "Pure `(transition-app-grants state event) -> [new-state effects]` reducer for artifact-app grants (Rules 2, 4, 5)."
  [state {:keys [type app-origin cid scope now-ms] :as _event}]
  (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))]
    (case type
      :grant
      (if (= :paid-mutation scope)
        ;; BIP-057 Phase 2: one-shot paid confirmation is NEVER cached in :grants!
        [(update-in state [:counters :approved] (fnil inc 0))
         [{:fx/type :fx/diagnose :reason :paid-mutation-one-shot-approved :app-origin app-origin :cid norm-cid :scope :paid-mutation}]]
        (let [k [app-origin norm-cid scope]
              ttl (:ttl-ms state default-app-grant-ttl-ms)
              max-g (:max-grants state default-max-app-grants)
              ts (if (integer? now-ms) now-ms 0)
              entry {:app-origin app-origin
                     :cid norm-cid
                     :scope scope
                     :granted-at-ms ts
                     :expires-at-ms (+ ts ttl)}
              order0 (vec (remove #(= % k) (:order state [])))
              order1 (conj order0 k)
              evict-k (when (> (count order1) max-g) (first order1))
              order2 (if evict-k (subvec order1 1) order1)
              grants' (cond-> (assoc (:grants state {}) k entry)
                        evict-k (dissoc evict-k))]
          [(-> state
               (assoc :grants grants' :order order2)
               (update-in [:counters :approved] (fnil inc 0)))
           [{:fx/type :fx/diagnose :reason :app-grant-approved :app-origin app-origin :cid norm-cid :scope scope}]]))

      :deny
      [(update-in state [:counters :denied] (fnil inc 0))
       [{:fx/type :fx/diagnose :reason :app-grant-denied :app-origin app-origin :cid norm-cid :scope scope}]]

      :revoke
      (let [matching (set (filter (fn [[o c _]] (and (= o app-origin) (or (nil? norm-cid) (= c norm-cid))))
                                  (keys (:grants state {}))))
            grants' (apply dissoc (:grants state {}) matching)
            order' (vec (remove matching (:order state [])))]
        [(-> state
             (assoc :grants grants' :order order')
             (update-in [:counters :revoked] (fnil + 0) (count matching)))
         [{:fx/type :fx/diagnose :reason :app-grant-revoked :app-origin app-origin :cid norm-cid :count (count matching)}]])

      :revoke-all
      (let [cnt (count (:grants state {}))]
        [(-> state
             (assoc :grants {} :order [])
             (update-in [:counters :revoked] (fnil + 0) cnt))
         [{:fx/type :fx/diagnose :reason :app-grant-revoked-all :count cnt}]])

      [state [{:fx/type :fx/diagnose :reason :unknown-app-grant-event :type type}]])))
