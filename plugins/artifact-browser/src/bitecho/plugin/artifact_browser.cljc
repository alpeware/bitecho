(ns bitecho.plugin.artifact-browser
  "Pure Sans-IO Non-Consensus Plugin for the Bitecho Artifact Browser (`/app/browser/`,
   `BIP-082-W3a`, Blueprint §5, Rules 1-6):
   - 100% pure `.cljc` portable across JVM and ClojureScript with ZERO static `sci.core` or
     `bitecho.economy.puzzle` requires (`0` mutable cells, `0` wall-clock/RNG, `0` I/O, `0` host interop).
   - Parses CID and `<subnet> @ <path>` / `<subnet>/<path>` browser targets fail-closed.
   - Extensible media-type renderer dispatch (`:html-sandbox`, `:markdown`, `:code-text`,
     `:image`, `:binary-download`; `image/svg+xml` is never executed as HTML).
   - Enforces provenance & privilege separation (`evaluate-artifact-render-policy`), XSS-safe
     Markdown rendering (`render-markdown-safe-html`), sanitized download filenames, Rule-6 asset
     validation, and pure per-`(app_origin, cid, scope)` session grant policy & reducer."
  (:require [bitecho.fressian :as fressian]
            [bitecho.primitive.pointer :as core-record]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def max-text-render-bytes
  "Maximum byte size for rendered HTML, Markdown, or text/code artifacts (512 KiB, Axiom M3)."
  524288)

(def max-binary-render-bytes
  "Maximum byte size for image/binary preview artifacts (2 MiB, Axiom M3)."
  2097152)

(def readonly-viewer-csp
  "Fail-closed Content-Security-Policy for zero-script Markdown and code/text iframes."
  "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none';")

(def ^:private cid64-pattern #"^[a-fA-F0-9]{64}$")

(def ^:private forbidden-url-prefixes
  ["http://" "https://" "javascript:" "data:" "file:" "vbscript:" "blob:" "//"])

(defn- normalize-media-type [mt]
  (when (and (string? mt) (not (str/blank? mt)))
    (-> mt str/trim str/lower-case (str/split #";") first str/trim)))

(defn- valid-relative-path? [p]
  (and (string? p)
       (not (str/blank? p))
       (not (str/starts-with? p "/"))
       (not (re-find #"[\u0000-\u001f\\]" p))
       (not (some #(= ".." %) (str/split p #"/")))))

(defn- valid-subnet-id? [s]
  (and (string? s)
       (not (str/blank? s))
       (not (re-find #"[\u0000-\u001f\\\s]" s))
       (not (some #(= ".." %) (str/split s #"/")))))

(defn parse-browser-target
  "Parses a Bitecho Artifact Browser URL bar input against `default-subnet` fail-closed."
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
  "Extensible pure media-type renderer dispatch table (BIP-055 §3.1)."
  [media-type]
  (case (normalize-media-type media-type)
    "text/html"
    {:renderer :html-sandbox :sandbox "allow-scripts" :allow-rpc-eligible? true :max-bytes max-text-render-bytes}
    "text/markdown"
    {:renderer :markdown :sandbox "" :allow-rpc-eligible? false :max-bytes max-text-render-bytes}
    ("application/json" "application/edn" "text/plain" "text/x-diff")
    {:renderer :code-text :sandbox "" :allow-rpc-eligible? false :max-bytes max-text-render-bytes}
    ("image/png" "image/jpeg" "image/webp" "image/gif")
    {:renderer :image :sandbox "" :allow-rpc-eligible? false :max-bytes max-binary-render-bytes}
    {:renderer :binary-download :sandbox "" :allow-rpc-eligible? false :max-bytes max-binary-render-bytes}))

(defn- infer-signed-path-media-type [path]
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
  "Pure provenance & privilege policy reducer for `/app/browser/`."
  [{:keys [kind cid computed-cid authority path signature-verified?
           signed-media-type display-media-type size-bytes]}]
  (let [c1 (when (string? cid) (str/lower-case (str/trim cid)))
        c2 (when (string? computed-cid) (str/lower-case (str/trim computed-cid)))
        signed-path-mt (infer-signed-path-media-type path)
        eff-mt (if (= kind :pointer)
                 (or (normalize-media-type signed-media-type) signed-path-mt
                     (normalize-media-type display-media-type) "application/octet-stream")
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
      {:ok? true :kind :cid :cid c1 :media-type eff-mt
       :renderer (:renderer rend) :sandbox (:sandbox rend)
       :privilege :read-only :badge :unpointed-cid-readonly :rpc-grant-eligible? false}

      :else
      (let [sig-ok? (boolean (and (true? signature-verified?)
                                  (string? authority) (not (str/blank? authority))
                                  (valid-relative-path? path)))
            signed-html? (or (= "text/html" (normalize-media-type signed-media-type))
                             (and (nil? signed-media-type) (= "text/html" signed-path-mt)))
            rpc-ok? (boolean (and sig-ok? signed-html? (= :html-sandbox (:renderer rend))))
            app-origin (when sig-ok? (str "bitecho-app://" (str/trim authority) "/" path))]
        (cond-> {:ok? true :kind :pointer :cid c1 :authority authority :path path
                 :media-type eff-mt :renderer (:renderer rend) :sandbox (:sandbox rend)
                 :privilege (if rpc-ok? :confirm-gated-rpc :read-only)
                 :badge (if sig-ok? :verified-pointer :unverified-pointer-readonly)
                 :rpc-grant-eligible? rpc-ok?}
          app-origin (assoc :app-origin app-origin)
          rpc-ok? (assoc :grant-key [app-origin c1]))))))

(defn escape-html
  "Escapes HTML special characters (`& < > \" '`) to prevent XSS."
  [s]
  (-> (str s)
      (str/replace "&" "&amp;")
      (str/replace "<" "&lt;")
      (str/replace ">" "&gt;")
      (str/replace "\"" "&quot;")
      (str/replace "'" "&#39;")))

(defn- format-inline-md [escaped-line]
  (let [matches (vec (re-seq #"\[([^\]]+)\]\(([^)]+)\)" escaped-line))
        with-placeholders (reduce-kv (fn [acc idx [full _ _]]
                                       (str/replace-first acc full (str "\u0000LINK" idx "\u0000")))
                                     escaped-line matches)
        fmt-inline (fn [s]
                     (-> s
                         (str/replace #"`([^`]+)`" "<code>$1</code>")
                         (str/replace #"\*\*([^*]+)\*\*" "<strong>$1</strong>")
                         (str/replace #"\*([^*]+)\*" "<em>$1</em>")))]
    (reduce-kv (fn [acc idx [_ label url]]
                 (str/replace acc (str "\u0000LINK" idx "\u0000")
                              (str "<span class=\"ext-link\" title=\"" url "\">" (fmt-inline label) "</span>")))
               (fmt-inline with-placeholders)
               matches)))

(defn render-markdown-safe-html
  "Pure XSS-safe Markdown-to-HTML renderer for zero-script `<iframe sandbox=\"\" srcdoc=\"...\">`."
  [md]
  (let [raw (str md)
        bounded (if (> (count raw) max-text-render-bytes)
                  (str (subs raw 0 max-text-render-bytes) "\n\n[TRUNCATED]")
                  raw)
        rendered
        (loop [rem (str/split-lines bounded) in-code? false acc []]
          (if (empty? rem)
            (cond-> acc in-code? (conj "</code></pre>"))
            (let [line (first rem)
                  trimmed (str/trim line)]
              (cond
                (str/starts-with? trimmed "```")
                (recur (rest rem) (not in-code?) (conj acc (if in-code? "</code></pre>" "<pre><code>")))
                in-code?
                (recur (rest rem) true (conj acc (str (escape-html line) "\n")))
                (str/blank? trimmed)
                (recur (rest rem) false acc)
                (re-find #"^#{1,6}\s+" line)
                (let [[_ hashes text] (re-matches #"^(#{1,6})\s+(.*)$" line)
                      lvl (count hashes)]
                  (recur (rest rem) false (conj acc (str "<h" lvl ">" (format-inline-md (escape-html text)) "</h" lvl ">"))))
                (re-find #"^[-*]\s+" trimmed)
                (recur (rest rem) false (conj acc (str "<li>" (format-inline-md (escape-html (subs trimmed 2))) "</li>")))
                (str/starts-with? trimmed "> ")
                (recur (rest rem) false (conj acc (str "<blockquote>" (format-inline-md (escape-html (subs trimmed 2))) "</blockquote>")))
                :else
                (recur (rest rem) false (conj acc (str "<p>" (format-inline-md (escape-html line)) "</p>")))))))]
    (str "<!doctype html><html><head><meta charset=\"utf-8\">"
         "<meta http-equiv=\"Content-Security-Policy\" content=\"" readonly-viewer-csp "\">"
         "<style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:20px;line-height:1.6;max-width:860px;margin:0 auto}"
         "pre{background:#0b1220;padding:12px;border-radius:6px;overflow-x:auto}code{font-family:ui-monospace,monospace;background:#1e293b;padding:2px 4px;border-radius:4px}"
         "pre code{background:transparent;padding:0}blockquote{border-left:3px solid #38bdf8;margin:8px 0;padding-left:12px;color:#94a3b8}"
         ".ext-link{color:#38bdf8;text-decoration:underline dotted}</style>"
         "</head><body>" (str/join "\n" rendered) "</body></html>")))

(defn sanitize-download-filename
  "Sanitizes an artifact path into a safe flat filename (no separators, `..`, or control chars)."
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
  "Strict CSP for the static `/sandbox-frame` HTML artifact host outside `/app/*`."
  "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'")

(def sandbox-frame-headers
  "Canonical HTTP response headers for `GET /sandbox-frame`."
  {"Content-Type" "text/html; charset=utf-8"
   "Cache-Control" "no-store"
   "Content-Security-Policy" sandbox-frame-csp
   "Cross-Origin-Embedder-Policy" "credentialless"
   "Referrer-Policy" "no-referrer"
   "X-Content-Type-Options" "nosniff"})

(def sandbox-frame-html
  "Minimal one-shot HTML host shell served at `GET /sandbox-frame`."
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

(defn- strip-html-comments [s]
  (str/replace (str s) #"(?s)<!--.*?-->" ""))

(defn- strip-js-comments [s]
  (-> (str s) (str/replace #"(?s)/\*.*?\*/" "") (str/replace #"(?m)^\s*//.*$" "")))

(defn validate-artifact-browser-assets
  "Pure Rule 6 security validator for `web/app/browser/{index.html,browser.js,browser.css}`."
  [{:keys [html js css]}]
  (let [h (strip-html-comments html)
        j (strip-js-comments js)
        c (str css)
        unsafe-sandbox-tokens ["allow-same-origin" "allow-top-navigation" "allow-popups" "allow-forms"]
        errors (cond-> []
                 (str/blank? h) (conj :missing-html)
                 (str/blank? j) (conj :missing-js)
                 (str/blank? c) (conj :missing-css)
                 (boolean (re-find #"(?is)<script(?![^>]*\bsrc=)[^>]*>" h)) (conj :inline-script-forbidden)
                 (not (boolean (re-find #"(?is)<script\b[^>]*\bsrc\s*=\s*['\"]/app/browser/browser\.js['\"]" h)))
                 (conj :missing-external-browser-js)
                 (not (boolean (re-find #"(?is)<link\b[^>]*\bhref\s*=\s*['\"]/app/browser/browser\.css['\"]" h)))
                 (conj :missing-external-browser-css)
                 (not (every? #(str/includes? j %)
                              ["bitecho-mcp-v1" "BroadcastChannel" "getRandomValues" "mount_nonce"
                               "ev.origin" "ev.source" "referrerpolicy" "/sandbox-frame"]))
                 (conj :missing-mcp-bridge-security-guards)
                 (some #(or (str/includes? j %) (str/includes? h %)) unsafe-sandbox-tokens)
                 (conj :unsafe-sandbox-flag-forbidden))]
    {:ok? (empty? errors) :app "web/app/browser" :errors errors}))

;; =============================================================================
;; Pure Per-(app_origin, cid, scope) Session Grant Policy & Reducer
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

(def ^:private allowed-sci-mutation-rpc-ops #{"sci-eval"})

(defn parse-app-origin
  "Purely parses `bitecho-app://<authority>/<path>` into `{:ok? true :authority ... :path ...}`."
  [raw-origin]
  (let [s (str/trim (str raw-origin))]
    (cond
      (not (str/starts-with? s "bitecho-app://")) {:ok? false :error :invalid-app-origin-scheme}
      (re-find #"[\u0000-\u001f\\]" s) {:ok? false :error :invalid-app-origin-chars}
      :else
      (let [rest-str (subs s (count "bitecho-app://"))
            slash-idx (str/index-of rest-str "/")]
        (if (or (nil? slash-idx) (zero? slash-idx) (>= (inc slash-idx) (count rest-str)))
          {:ok? false :error :invalid-app-origin-format}
          (let [auth (subs rest-str 0 slash-idx)
                path (subs rest-str (inc slash-idx))]
            (cond
              (not (re-matches #"[a-zA-Z0-9._-]+" auth)) {:ok? false :error :invalid-app-origin-authority}
              (or (str/blank? path) (some #(= ".." %) (str/split path #"/"))) {:ok? false :error :invalid-app-origin-path}
              :else {:ok? true :authority auth :path path})))))))

(defn- strip-payment-from-payload [m]
  (let [p-s (get m "payload")
        p-k (get m :payload)]
    (cond-> m
      (map? p-s) (assoc "payload" (dissoc p-s "payment" :payment))
      (map? p-k) (assoc :payload (dissoc p-k "payment" :payment)))))

(defn- map-has-payment? [m]
  (when (map? m)
    (let [p-s (get m "payload")
          p-k (get m :payload)]
      (boolean
       (or (some? (get m "payment"))
           (some? (get m :payment))
           (and (map? p-s) (or (some? (get p-s "payment")) (some? (get p-s :payment))))
           (and (map? p-k) (or (some? (get p-k "payment")) (some? (get p-k :payment)))))))))

(defn strip-payment-fields
  "Belt-and-suspenders removal of top-level, nested `args`, and nested `payload` payment/`all` fields."
  [raw-args]
  (if-not (map? raw-args)
    raw-args
    (let [top (-> (dissoc raw-args "payment" :payment "all" :all) strip-payment-from-payload)
          sub-s (get top "args")
          sub-k (get top :args)]
      (cond-> top
        (map? sub-s) (assoc "args" (-> (dissoc sub-s "payment" :payment "all" :all) strip-payment-from-payload))
        (map? sub-k) (assoc :args (-> (dissoc sub-k "payment" :payment "all" :all) strip-payment-from-payload))))))

(defn classify-app-rpc-scope
  "Classifies a bridged artifact-app JSON-RPC request into `:public-read`, `:sensitive-read`,
   `:mutation`, `:paid-mutation`, or `:forbidden`."
  ([method tool-name raw-args] (classify-app-rpc-scope method tool-name raw-args nil))
  ([method tool-name raw-args opts]
   (let [m (str method)
         t (str tool-name)
         args (if (map? raw-args) raw-args {})
         op (str (or (get args "op") (get args :op) ""))
         cmd (str (or (get args "cmd") (get args :cmd) ""))
         nested-args (or (get args "args") (get args :args))
         nested-op (when (map? nested-args) (str (or (get nested-args "op") (get nested-args :op) "")))
         eff-op (if (and (string? nested-op) (not (str/blank? nested-op))) nested-op op)
         nested-sub (when (map? nested-args) (str (or (get nested-args "subcommand") (get nested-args :subcommand) "")))
         eff-sub (if (and (string? nested-sub) (not (str/blank? nested-sub)))
                   nested-sub
                   (str (or (get args "subcommand") (get args :subcommand) "")))
         has-payment? (boolean (or (map-has-payment? args) (map-has-payment? nested-args)))
         allowed-paid-plugins (set (or (:allowed-paid-plugin-ops opts) #{}))]
     (cond
       (contains? #{"ping" "tools/list"} m) :public-read
       (not= "tools/call" m) :forbidden
       (and (= t "bitecho_ctl") (contains? forbidden-app-cmds (str/lower-case cmd))) :forbidden
       (and (= t "bitecho_node") (contains? #{"status" "peers" "subnets"} op)) :public-read
       (and (= t "bitecho_ctl") (= cmd "rpc")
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
           (and (= t "bitecho_ctl") (= cmd "rpc") (contains? allowed-sci-readonly-rpc-ops eff-op)))
       :sensitive-read
       (or (and (= t "bitecho_ctl") (= cmd "rpc")
                (or (contains? allowed-mealy-rpc-ops eff-op) (contains? allowed-sci-mutation-rpc-ops eff-op)))
           (contains? #{"bitecho_send" "bitecho_connect"} t)
           (and (= t "bitecho_storage") (= op "artifact_put")))
       :mutation
       :else :forbidden))))

(defn format-paid-mutation-confirm-summary
  "Extracts explicit payment confirmation fields for the `/app/browser/` `:paid-mutation` modal."
  [raw-args]
  (let [args (if (map? raw-args) raw-args {})
        nested (let [a (or (get args "args") (get args :args))] (if (map? a) a {}))
        op-str (str (or (get nested "op") (get nested :op) (get args "op") (get args :op) ""))
        pay (or (get nested "payment") (get nested :payment) (get args "payment") (get args :payment) {})
        qb (or (get pay "quote_binding") (get pay :quote-binding) (get pay "quote-binding") {})
        derived-svc (when (str/starts-with? op-str "plugin.")
                      (let [rest-op (subs op-str 7) idx (str/index-of rest-op "/")]
                        (if idx (subs rest-op 0 idx) rest-op)))
        mode (or (get qb "settlement_mode") (get qb :settlement-mode) (get pay "settlement_mode") (get pay :settlement-mode))]
    {:service-id (or (get qb "service_id") (get qb :service-id) (get nested "service_id") (get nested :service-id) derived-svc)
     :op op-str
     :max-price-ech (or (get pay "max_price_ech") (get pay :max-price-ech) (get qb "max_price_ech") (get qb :max-price-ech))
     :recipient-principal (or (get qb "recipient_principal") (get qb :recipient-principal) (get pay "recipient_principal") (get pay :recipient-principal))
     :settlement-mode (if (keyword? mode) (name mode) mode)}))

(defn verify-app-grant-identity
  "Verifies that an attributed artifact app's `(app-origin, app-cid)` matches a verified pointer."
  [{:keys [app-origin app-cid pointer-authority pointer-path pointer-target-cid pointer-sig-ok?]}]
  (let [parsed (parse-app-origin app-origin)
        norm-cid (when (string? app-cid) (str/lower-case (str/trim app-cid)))
        norm-target (when (string? pointer-target-cid) (str/lower-case (str/trim pointer-target-cid)))
        norm-auth (when (string? pointer-authority) (str/lower-case (str/trim pointer-authority)))]
    (cond
      (not (:ok? parsed)) {:ok? false :error (:error parsed)}
      (not (and norm-cid (re-matches #"[a-f0-9]{64}" norm-cid))) {:ok? false :error :invalid-app-cid}
      (not (true? pointer-sig-ok?)) {:ok? false :error :app-origin-pointer-unverified}
      (not= (str/lower-case (:authority parsed)) norm-auth) {:ok? false :error :app-origin-authority-mismatch}
      (not= (:path parsed) (str pointer-path)) {:ok? false :error :app-origin-path-mismatch}
      (not= norm-cid norm-target) {:ok? false :error :app-origin-cid-mismatch}
      :else {:ok? true :app-origin app-origin :cid norm-cid :authority (:authority parsed)
             :path (:path parsed) :grant-key [app-origin norm-cid]})))

(def ^:private forbidden-caller-app-keys
  #{"apporigin" "appcid" "capabilityscope" "hostapporigin" "hostappcid"})

(def ^:private smuggled-session-keys #{"sessionid" "to"})

(defn- normalize-key-canon [k]
  (let [s (cond (keyword? k) (name k) (string? k) k :else (str k))]
    (-> s str/lower-case (str/replace #"[-_]" ""))))

(defn contains-smuggled-session-key?
  "Returns true if `arguments` or nested `args` contains any canonicalized `session_id`/`sessionId`/`to` key."
  [raw-args]
  (let [args (if (map? raw-args) raw-args {})
        nested (let [a (or (get args "args") (get args :args))] (if (map? a) a {}))]
    (boolean
     (some (fn [m]
             (some (fn [[k v]]
                     (and (contains? smuggled-session-keys (normalize-key-canon k))
                          (some? v) (not (str/blank? (str v)))))
                   m))
           [args nested]))))

(defn strip-caller-app-fields
  "Recursively strips caller-supplied `app_origin`/`app_cid`/`capability_scope`/`_host_*` keys."
  ([val] (strip-caller-app-fields val 0))
  ([val depth]
   (cond
     (> depth 16) {:ok? false :error :relay-params-depth-exceeded}
     (map? val)
     (reduce-kv
      (fn [acc k v]
        (if (contains? forbidden-caller-app-keys (normalize-key-canon k))
          acc
          (let [res (strip-caller-app-fields v (inc depth))]
            (if-not (:ok? res) (reduced res) (assoc-in acc [:value k] (:value res))))))
      {:ok? true :value {}} val)
     (vector? val)
     (reduce
      (fn [acc item]
        (let [res (strip-caller-app-fields item (inc depth))]
          (if-not (:ok? res) (reduced res) (update acc :value conj (:value res)))))
      {:ok? true :value []} val)
     :else {:ok? true :value val})))

(defn validate-attributed-bc-request
  "Purely validates an attributed `BroadcastChannel` JSON-RPC 2.0 request before grant handling."
  [raw-req]
  (cond
    (not (map? raw-req)) {:action :ignore}
    (or (nil? (get raw-req "method")) (str/starts-with? (str (get raw-req "method")) "notifications/")) {:action :ignore}
    (or (not= "2.0" (get raw-req "jsonrpc")) (nil? (get raw-req "id")))
    {:action :reject :code -32600 :message "Invalid JSON-RPC 2.0 request"}
    (let [p (get raw-req "params")] (and (some? p) (not (map? p))))
    {:action :reject :code -32602 :message "Invalid params: expected object"}
    :else
    (let [params (get raw-req "params" {})
          tool-name (str (get params "name"))
          raw-args (get params "arguments")]
      (cond
        (and (some? raw-args) (not (map? raw-args)))
        {:action :reject :code -32602 :message "Invalid tool arguments: expected object"}
        (and (= tool-name "bitecho_ctl")
             (let [sub (when (map? raw-args) (get raw-args "args"))] (and (some? sub) (not (map? sub)))))
        {:action :reject :code -32602 :message "Invalid bitecho_ctl args: expected object"}
        :else {:action :ok :req raw-req}))))

(defn init-app-grant-state
  "Initializes pure session-scoped artifact-app grant state."
  ([] (init-app-grant-state nil))
  ([opts]
   {:grants {} :order []
    :ttl-ms (or (:ttl-ms opts) default-app-grant-ttl-ms)
    :max-grants (or (:max-grants opts) default-max-app-grants)
    :counters {:approved 0 :denied 0 :revoked 0}}))

(defn check-app-grant
  "Purely checks whether `[app-origin cid scope]` has an unexpired grant at `now-ms`."
  [state app-origin cid scope now-ms]
  (if (= :paid-mutation scope)
    {:granted? false :reason :paid-mutation-per-call-required}
    (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))
          entry (get-in state [:grants [app-origin norm-cid scope]])]
      (cond
        (nil? entry) {:granted? false :reason :no-grant}
        (and (integer? now-ms) (> now-ms (:expires-at-ms entry))) {:granted? false :reason :grant-expired}
        :else {:granted? true :expires-at-ms (:expires-at-ms entry)}))))

(defn transition-app-grants
  "Pure `(transition-app-grants state event) -> [new-state effects]` reducer for artifact-app grants."
  [state {:keys [type app-origin cid scope now-ms]}]
  (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))]
    (case type
      :grant
      (if (= :paid-mutation scope)
        [(update-in state [:counters :approved] (fnil inc 0))
         [{:fx/type :fx/diagnose :reason :paid-mutation-one-shot-approved :app-origin app-origin :cid norm-cid :scope :paid-mutation}]]
        (let [k [app-origin norm-cid scope]
              ttl (:ttl-ms state default-app-grant-ttl-ms)
              max-g (:max-grants state default-max-app-grants)
              ts (if (integer? now-ms) now-ms 0)
              entry {:app-origin app-origin :cid norm-cid :scope scope :granted-at-ms ts :expires-at-ms (+ ts ttl)}
              order1 (conj (vec (remove #(= % k) (:order state []))) k)
              evict-k (when (> (count order1) max-g) (first order1))
              order2 (if evict-k (subvec order1 1) order1)
              grants' (cond-> (assoc (:grants state {}) k entry) evict-k (dissoc evict-k))]
          [(-> state (assoc :grants grants' :order order2) (update-in [:counters :approved] (fnil inc 0)))
           [{:fx/type :fx/diagnose :reason :app-grant-approved :app-origin app-origin :cid norm-cid :scope scope}]]))

      :deny
      [(update-in state [:counters :denied] (fnil inc 0))
       [{:fx/type :fx/diagnose :reason :app-grant-denied :app-origin app-origin :cid norm-cid :scope scope}]]

      :revoke
      (let [matching (set (filter (fn [[o c _]] (and (= o app-origin) (or (nil? norm-cid) (= c norm-cid))))
                                  (keys (:grants state {}))))
            grants' (apply dissoc (:grants state {}) matching)
            order' (vec (remove matching (:order state [])))]
        [(-> state (assoc :grants grants' :order order') (update-in [:counters :revoked] (fnil + 0) (count matching)))
         [{:fx/type :fx/diagnose :reason :app-grant-revoked :app-origin app-origin :cid norm-cid :count (count matching)}]])

      :revoke-all
      (let [cnt (count (:grants state {}))]
        [(-> state (assoc :grants {} :order []) (update-in [:counters :revoked] (fnil + 0) cnt))
         [{:fx/type :fx/diagnose :reason :app-grant-revoked-all :count cnt}]])

      [state [{:fx/type :fx/diagnose :reason :unknown-app-grant-event :type type}]])))

;; =============================================================================
;; BIP-082-W3b: Narrow Capability-Gated MCP App Bridge (`FEAT-BROWSER-MCP-APP-BRIDGE`)
;; =============================================================================

(def mcp-bridge-channel "Canonical channel identifier shared between parent host and hosted apps." "bitecho-mcp-v1")
(def default-allowed-origins "Trusted network origins permitted on the Browser MCP app bridge." #{"https://bitecho.org"})

(def read-only-ctl-cmds
  "Explicit allowlist of `bitecho_ctl` commands permitted under read-only mode."
  #{"status" "statusz" "identity" "account" "peers" "discover" "directory-lookup"
    "capability-list" "capability-resolve" "inbox" "wait" "wait-event"
    "storage-get" "storage-list" "artifact-get" "artifact-list"
    "escrows" "bounties" "spend-dac-list" "vault-status"
    "datalog-query" "tracker-live-fold" "bip-status" "petname-list" "rpc-responses"})

(def forbidden-bridge-cmds
  "Commands permanently blocked across untrusted app bridges."
  #{"export-state" "import-state" "backup-put" "backup-restore"
    "recover-yubikey" "register-yubikey" "save-identity" "rpc-policy" "rpc-respond"})

(def ^:private sensitive-bridge-keys
  #{"privkey" "privkey_hex" "privkey_bytes" "private_key" "privatekey"
    "secret" "seed" "seed_hex" "mnemonic" "passphrase" "keystore"
    "holder_privkey_hex" "mldsa65_privkey_bytes" "mldsa65_privkey_hex"
    "lan_ip" "mdns_hostname" "default_p2p_candidates"
    "events_out" "state_dir" "state_file" "ctl_socket" "lock_id" "holder_pid"})

(def ^:private sensitive-bridge-fragments
  ["privkey" "private_key" "privatekey" "passphrase" "mnemonic" "keystore"
   "secret" "seed_hex" "lan_ip" "mdns_host" "default_p2p_candidate"
   "events_out" "state_dir" "state_file" "ctl_socket"])

(defn sensitive-bridge-key?
  "True if key `k` names private key material, secrets, or host-local path/LAN/PID fields."
  [k]
  (let [norm (-> (if (keyword? k) (name k) (str k)) str/lower-case (str/replace "-" "_"))]
    (or (contains? sensitive-bridge-keys norm)
        (boolean (some #(str/includes? norm %) sensitive-bridge-fragments)))))

(def ^:private ro-storage-ops
  #{"get" "storage_get" "storage-get" "list" "storage_list" "storage-list"
    "artifact_get" "artifact-get" "artifact_list" "artifact-list"})

(def ^:private ro-escrow-ops
  #{"list" "escrows" "bounties" "spend_dac_list" "spend-dac-list"
    "vault_status" "vault-status" "puzzle_eval" "puzzle-eval"})

(def ^:private ro-identity-actions #{"status" "identity" "account" "balance"})
(def ^:private bridge-allowed-rpc-methods #{"initialize" "ping" "tools/list" "tools/call"})

(defn- stringify-shallow [m]
  (if (map? m) (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) m)) {}))

(defn- normalize-bridge-origin [origin]
  (when (some? origin)
    (when-let [t (schema/norm-str (str origin))]
      (if (= "null" (str/lower-case t)) "null" (str/lower-case (str/replace t #"/+$" ""))))))

(defn loopback-http-origin?
  "True strictly for `http(s)://localhost`, `127.0.0.1`, or `[::1]` with optional port."
  [origin]
  (when-let [norm (normalize-bridge-origin origin)]
    (boolean (re-matches #"^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$" norm))))

(defn allowed-bridge-origin?
  "Fail-closed origin check for Browser MCP app bridge messages."
  [origin {:keys [self-origin allowed-origins allow-loopback?
                  sandboxed-source-matched? allow-sandboxed-null-origin?]
           :or {allow-loopback? true}}]
  (let [norm (normalize-bridge-origin origin)
        norm-self (normalize-bridge-origin self-origin)
        explicit (into default-allowed-origins (keep normalize-bridge-origin allowed-origins))]
    (cond
      (or (nil? norm) (= "*" norm)) false
      (= "null" norm) (boolean (and sandboxed-source-matched? allow-sandboxed-null-origin?))
      (not (re-matches #"^https?://[^\s/]+$" norm)) false
      (and norm-self (re-matches #"^https?://[^\s/]+$" norm-self) (= norm norm-self)) true
      (contains? explicit norm) true
      (and allow-loopback? (loopback-http-origin? norm)) true
      :else false)))

(defn resolve-reply-target-origin
  "Selects explicit `targetOrigin` for `Window.postMessage` replies."
  [source-origin self-origin]
  (let [src (normalize-bridge-origin source-origin)
        slf (normalize-bridge-origin self-origin)]
    (cond
      (and src (re-matches #"^https?://[^\s/]+$" src)) src
      (= "null" src) "*"
      (and slf (re-matches #"^https?://[^\s/]+$" slf)) slf
      :else "https://bitecho.org")))

(defn allowed-artifact-base-url?
  "Validates remote artifact `base_url` against `allowed-origins` and `self-origin`."
  [base-url {:keys [self-origin allowed-origins allow-loopback?]}]
  (boolean
   (when-let [origin (when (string? base-url) (re-find #"^https?://[^/?#]+" (str/trim base-url)))]
     (allowed-bridge-origin?
      origin {:self-origin self-origin :allowed-origins allowed-origins
              :allow-loopback? (if (some? allow-loopback?)
                                 (boolean allow-loopback?)
                                 (boolean (loopback-http-origin? self-origin)))}))))

(defn valid-bc-reply-channel?
  "True if `ch` is a valid ephemeral per-request BroadcastChannel reply channel name."
  [ch]
  (and (string? ch) (<= (count ch) 160)
       (boolean (re-matches #"^bitecho-mcp-v1/reply/[A-Za-z0-9._-]{8,128}$" ch))))

(defn normalize-bc-client-id
  "Normalizes a BroadcastChannel client identifier (`1..128` safe chars), or returns `nil`."
  [v]
  (when (string? v)
    (let [s (str/trim v)]
      (when (re-matches #"^[A-Za-z0-9._:-]{1,128}$" s) s))))

(defn jsonrpc-error-response
  "Constructs a canonical JSON-RPC 2.0 error response."
  [id code message & [data]]
  {"jsonrpc" "2.0" "id" id
   "error" (cond-> {"code" code "message" message} (some? data) (assoc "data" data))})

(defn wrap-bridge-envelope
  "Wraps a JSON-RPC payload in the canonical `bitecho-mcp-v1` bridge envelope."
  ([payload] {"channel" mcp-bridge-channel "payload" payload})
  ([payload {:keys [reply-channel client-id target-bridge-id]}]
   (cond-> {"channel" mcp-bridge-channel "payload" payload}
     (some? reply-channel) (assoc "reply_channel" reply-channel)
     (some? client-id) (assoc "client_id" client-id)
     (some? target-bridge-id) (assoc "target_bridge_id" target-bridge-id))))

(defn unwrap-bridge-envelope
  "Validates and unwraps `{:channel \"bitecho-mcp-v1\" :payload {...}}` envelopes fail-closed."
  ([raw-envelope] (unwrap-bridge-envelope raw-envelope nil))
  ([raw-envelope {:keys [allow-unwrapped-jsonrpc?]}]
   (if-not (map? raw-envelope)
     {:ok? false :error :invalid-bridge-envelope}
     (let [m (stringify-shallow raw-envelope)
           ch (get m "channel")
           payload (get m "payload")
           has-rc? (some? (get m "reply_channel"))
           reply-ch (when has-rc? (get m "reply_channel"))
           has-cid? (some? (get m "client_id"))
           cid (when has-cid? (normalize-bc-client-id (get m "client_id")))
           has-tid? (some? (get m "target_bridge_id"))
           tid (when has-tid? (normalize-bc-client-id (get m "target_bridge_id")))
           nonce (when (string? (get m "mount_nonce")) (str/trim (get m "mount_nonce")))]
       (cond
         (some? ch)
         (cond
           (or (not= mcp-bridge-channel ch) (not (map? payload))) {:ok? false :error :invalid-bridge-envelope}
           (and has-rc? (not (valid-bc-reply-channel? reply-ch))) {:ok? false :error :invalid-bridge-reply-channel}
           (or (and has-cid? (nil? cid)) (and has-tid? (nil? tid))) {:ok? false :error :invalid-bridge-envelope}
           :else (cond-> {:ok? true :rpc-req (stringify-shallow payload)}
                   reply-ch (assoc :reply-channel reply-ch) cid (assoc :client-id cid)
                   tid (assoc :target-bridge-id tid) nonce (assoc :mount-nonce nonce)))
         (and allow-unwrapped-jsonrpc? (= "2.0" (get m "jsonrpc")) (string? (get m "method")))
         {:ok? true :rpc-req m}
         :else {:ok? false :error :invalid-bridge-envelope})))))

(defn- peek-safety-check [args cmd-map]
  (let [nested (stringify-shallow (get args "args"))
        hn? (contains? nested "peek") ht? (contains? args "peek") hc? (contains? cmd-map "peek")
        eff (cond hn? (get nested "peek") ht? (get args "peek") hc? (get cmd-map "peek") :else nil)]
    (if (and (or hn? ht? hc?) (not (true? eff)))
      [:mutating cmd-map]
      [:read-only (assoc cmd-map "peek" true)])))

(defn classify-tool-call
  "Pure classifier translating and classifying an MCP `tools/call` into `:safety` in `#{:read-only :mutating :forbidden :invalid}`."
  [tool-name raw-args]
  (let [tname (str/trim (str tool-name))
        args (stringify-shallow raw-args)
        translated (schema/tool-call->cmd-map tname args)]
    (if-not (:ok? translated)
      {:ok? false :safety :invalid :tool tname :error (:error translated)}
      (let [cmd-map0 (:cmd-map translated)
            cmd (str (get cmd-map0 "cmd"))
            [safety cmd-map]
            (cond
              (contains? forbidden-bridge-cmds cmd) [:forbidden cmd-map0]
              (= tname "bitecho_identity")
              [(if (contains? ro-identity-actions (str/lower-case (str (or (get args "action") "status")))) :read-only :mutating) cmd-map0]
              (= tname "bitecho_discover") [:read-only cmd-map0]
              (contains? #{"bitecho_inbox" "bitecho_wait"} tname) (peek-safety-check args cmd-map0)
              (= tname "bitecho_storage")
              [(if (contains? ro-storage-ops (str/lower-case (str (or (get args "op") (if (schema/kget args "path" "cid") "artifact_get" "list")))))
                 :read-only :mutating) cmd-map0]
              (= tname "bitecho_escrow")
              [(if (contains? ro-escrow-ops (str/lower-case (str (or (get args "op") "list")))) :read-only :mutating) cmd-map0]
              (contains? #{"bitecho_connect" "bitecho_send"} tname) [:mutating cmd-map0]
              (= tname "bitecho_ctl")
              (let [nested (when (map? (get args "args")) (stringify-shallow (get args "args")))]
                (cond
                  (contains? forbidden-bridge-cmds cmd) [:forbidden cmd-map0]
                  (= cmd "statusz")
                  (let [has-url? (some (fn [m] (some #(when (map? m) (schema/non-blank-str? (str (or (get m %) ""))))
                                                     ["url" "relay_url" "relay-url" "relay"]))
                                       [cmd-map0 args nested])
                        raw-peer (some #(when (map? %) (get % "peer")) [cmd-map0 args nested])
                        peer-ok? (or (nil? raw-peer)
                                     (contains? #{"ns1" "ns2" "ns3" "node1" "node2" "node3" "all" "fleet"}
                                                (schema/lower-trim (str raw-peer))))]
                    [(if (or has-url? (not peer-ok?)) :forbidden :read-only) cmd-map0])
                  (contains? #{"inbox" "wait" "wait-event"} cmd) (peek-safety-check args cmd-map0)
                  (contains? read-only-ctl-cmds cmd) [:read-only cmd-map0]
                  :else [:mutating cmd-map0]))
              :else [:mutating cmd-map0])]
        {:ok? true :safety safety :tool tname :cmd cmd :cmd-map cmd-map}))))

(defn sanitize-bridge-response
  "Recursively redacts sensitive private-key, passphrase, keystore, and host-local path/LAN/PID keys."
  [v]
  (cond
    (map? v) (reduce-kv (fn [acc k val] (assoc acc k (if (sensitive-bridge-key? k) "[REDACTED]" (sanitize-bridge-response val)))) {} v)
    (or (vector? v) (sequential? v)) (mapv sanitize-bridge-response v)
    :else v))

(defn validate-sandbox-flags
  "Validates HTML iframe sandbox attribute strings fail-closed."
  [sandbox-attr {:keys [allow-same-origin-sandbox?]}]
  (let [tokens (when (string? sandbox-attr) (->> (str/split (str/lower-case sandbox-attr) #"\s+") (remove str/blank?) set))]
    (cond
      (empty? tokens) {:ok? false :error :missing-sandbox-attribute}
      (not (contains? tokens "allow-scripts")) {:ok? false :error :missing-allow-scripts-sandbox}
      (and (contains? tokens "allow-same-origin") (not allow-same-origin-sandbox?)) {:ok? false :error :unsafe-same-origin-sandbox-escape}
      :else {:ok? true :tokens tokens})))

(def max-hosted-html-bytes "Maximum byte size permitted for a pubkey-hosted `text/html` artifact (512 KiB)." max-text-render-bytes)
(def hosted-html-allowed-media-types "Allowed media types for pubkey-hosted HTML web apps." #{"text/html" "text/html; charset=utf-8"})
(def hosted-html-strict-csp
  "Fail-closed Content-Security-Policy injected into sandboxed `srcdoc` HTML artifacts."
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none';")

(defn validate-hosted-html-artifact
  "Validates a signed pubkey-hosted `text/html` artifact and derives `[app-origin cid]` `:grant-key`."
  [{:keys [authority path cid media-type signature-verified? html]}]
  (let [auth (when (string? authority) (str/trim authority))
        p (when (string? path) (str/trim path))
        c (when (string? cid) (schema/lower-trim cid))
        mt (when (string? media-type) (-> media-type str/trim str/lower-case (str/replace #"\s*;\s*" "; ")))]
    (cond
      (not (true? signature-verified?)) {:ok? false :error :artifact-signature-unverified}
      (or (nil? auth) (not (re-matches #"^[A-Za-z0-9._:-]{8,160}$" auth))) {:ok? false :error :invalid-hosted-html-authority}
      (not (valid-relative-path? p)) {:ok? false :error :invalid-hosted-html-path}
      (not (schema/valid-cid64-lc? c)) {:ok? false :error :invalid-hosted-html-cid}
      (not (contains? hosted-html-allowed-media-types mt)) {:ok? false :error :invalid-hosted-html-media-type}
      (not (schema/non-blank-str? html)) {:ok? false :error :empty-hosted-html}
      (> (fressian/utf8-byte-len html) max-hosted-html-bytes) {:ok? false :error :hosted-html-too-large}
      :else
      (let [app-origin (str "bitecho-app://" auth "/" p)]
        {:ok? true :authority auth :path p :cid c :media-type mt :app-origin app-origin :grant-key [app-origin c]}))))

(defn wrap-sandboxed-html-srcdoc
  "Hardens a hosted HTML document for `<iframe sandbox=\"allow-scripts\" srcdoc=\"...\">`."
  [html]
  (let [stripped (-> (str html)
                     (str/replace #"(?is)<meta\b[^>]*http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*>" "")
                     (str/replace #"(?is)<base\b[^>]*>" ""))
        csp-tag (str "<meta http-equiv=\"Content-Security-Policy\" content=\"" hosted-html-strict-csp "\">")
        head-m (re-find #"(?is)^(.*?<head\b[^>]*>)(.*)$" stripped)
        doc-m (re-find #"(?is)^(\s*<!doctype\b[^>]*>)(.*)$" stripped)]
    (cond
      (and head-m (not (re-find #"(?i)<(?:script|link)\b" (nth head-m 1)))) (str (nth head-m 1) csp-tag (nth head-m 2))
      doc-m (str (nth doc-m 1) "<head>" csp-tag "</head>" (nth doc-m 2))
      :else (str "<!doctype html><head>" csp-tag "</head>" stripped))))

(defn validate-app-url
  "Rejects dangerous/external app URLs unless explicitly allowed in `:allowed-origins`."
  [url {:keys [self-origin allowed-origins]}]
  (if (or (not (schema/non-blank-str? url)) (re-find #"[\r\n\u0000\\]" url))
    {:ok? false :error :invalid-app-url}
    (let [u (str/trim url)]
      (cond
        (or (str/starts-with? u "//") (str/starts-with? u "/\\")) {:ok? false :error :protocol-relative-url-rejected}
        (or (str/starts-with? u "/") (str/starts-with? u "./")) {:ok? true :url u}
        :else
        (if-let [[_ origin] (re-matches #"^(https?://[^/?#]+).*$" u)]
          (if (allowed-bridge-origin? origin {:self-origin self-origin :allowed-origins allowed-origins :allow-loopback? true})
            {:ok? true :url u}
            {:ok? false :error :untrusted-app-url-origin})
          {:ok? false :error :invalid-app-url})))))

(defn- restrict-tool-readonly [tool]
  (case (get tool "name")
    "bitecho_identity" (if (get-in tool ["inputSchema" "properties" "action"])
                         (assoc-in tool ["inputSchema" "properties" "action" "enum"] ["status" "identity" "account" "balance"]) tool)
    "bitecho_storage" (if (get-in tool ["inputSchema" "properties" "op" "enum"])
                        (assoc-in tool ["inputSchema" "properties" "op" "enum"] ["get" "list" "artifact_get" "artifact_list"]) tool)
    "bitecho_escrow" (if (get-in tool ["inputSchema" "properties" "op" "enum"])
                       (assoc-in tool ["inputSchema" "properties" "op" "enum"] ["list" "bounties" "spend_dac_list" "vault_status" "puzzle_eval"]) tool)
    tool))

(defn filter-manifest-tools
  "Returns MCP tool descriptors permitted by an app bridge `policy`."
  [policy]
  (let [pol (or policy {})
        allowed-tools (when-let [at (:allowed-tools pol)] (set (map str at)))
        allow-mut? (= :allow-with-confirm (:mutation-policy pol))]
    (->> schema/curated-mcp-tools
         (filter (fn [tool]
                   (let [tname (get tool "name")]
                     (and (or (nil? allowed-tools) (contains? allowed-tools tname))
                          (or allow-mut?
                              (and (not (contains? #{"bitecho_connect" "bitecho_send"} tname))
                                   (or (not= "bitecho_ctl" tname) (contains? (or allowed-tools #{}) "bitecho_ctl"))))))))
         (map #(if allow-mut? % (restrict-tool-readonly %)))
         vec)))

(defn- reject-decision [req-id rpc-code message reason & [detail]]
  {:ok? false :action :reject :error reason
   :rpc-response (jsonrpc-error-response req-id rpc-code message (merge {:reason (name reason)} detail))
   :diagnostics [(cond-> {:fx/type :fx/diagnose :reason reason} detail (assoc :detail detail))]})

(defn- attach-bc-scope [decision t-mode env-res]
  (if (= t-mode :broadcast-channel)
    (cond-> decision
      (:reply-channel env-res) (assoc :reply-channel (:reply-channel env-res))
      (:client-id env-res) (assoc :client-id (:client-id env-res)))
    decision))

(defn evaluate-bridge-request
  "Pure Sans-IO authorization + policy reducer for Browser MCP App Bridge requests."
  [{:keys [transport source-origin self-origin source-matched? sandboxed-null-origin? envelope policy]}]
  (let [pol (or policy {})
        t-mode (or transport :post-message)
        mutation-policy (or (:mutation-policy pol) :deny)
        allowed-tools (when-let [at (:allowed-tools pol)] (set (map str at)))
        allowed-subnets (when-let [asub (:allowed-subnets pol)] (set (map str asub)))
        env-res (unwrap-bridge-envelope envelope (select-keys pol [:allow-unwrapped-jsonrpc?]))
        raw-req (:rpc-req env-res)
        req-id (when (map? raw-req) (get raw-req "id"))
        allow-lb? (if (contains? pol :allow-loopback?) (:allow-loopback? pol) true)
        origin-ok? (allowed-bridge-origin?
                    source-origin {:self-origin self-origin :allowed-origins (:allowed-origins pol) :allow-loopback? allow-lb?
                                   :sandboxed-source-matched? (boolean (and (= t-mode :post-message) source-matched?))
                                   :allow-sandboxed-null-origin? (boolean sandboxed-null-origin?)})]
    (cond
      (and (= t-mode :post-message) (not source-matched?))
      (reject-decision req-id -32001 "Untrusted postMessage source window" :mcp-bridge-untrusted-source)

      (and (= t-mode :broadcast-channel) (some? source-origin)
           (not (allowed-bridge-origin? source-origin {:self-origin self-origin :allowed-origins (:allowed-origins pol) :allow-loopback? allow-lb?})))
      (attach-bc-scope (reject-decision req-id -32001 "BroadcastChannel origin not permitted" :mcp-bridge-origin-rejected {:origin source-origin}) t-mode env-res)

      (and (= t-mode :post-message) (not origin-ok?))
      (reject-decision req-id -32001 "Bridge postMessage origin not permitted" :mcp-bridge-origin-rejected {:origin source-origin})

      (and (not (:ok? env-res)) (= :invalid-bridge-reply-channel (:error env-res)))
      (reject-decision req-id -32600 "Invalid BroadcastChannel reply_channel" :invalid-bridge-reply-channel)

      (not (:ok? env-res))
      (reject-decision nil -32600 "Invalid bitecho-mcp-v1 bridge envelope" :invalid-bridge-envelope)

      (and (= t-mode :post-message) (some? (:mount-nonce pol)) (not= (str (:mount-nonce pol)) (str (:mount-nonce env-res))))
      (reject-decision req-id -32001 "Hosted app mount_nonce mismatch" :mcp-bridge-nonce-mismatch)

      (and (= t-mode :broadcast-channel) (:target-bridge-id env-res) (:bridge-id pol) (not= (:target-bridge-id env-res) (:bridge-id pol)))
      {:ok? true :action :ignore-notification :diagnostics []}

      (not= "2.0" (get raw-req "jsonrpc"))
      (attach-bc-scope (reject-decision req-id -32600 "Invalid JSON-RPC version (expected 2.0)" :invalid-jsonrpc-version) t-mode env-res)

      (and (nil? (get raw-req "method")) (or (contains? raw-req "result") (contains? raw-req "error")))
      {:ok? true :action :ignore-response :diagnostics []}

      (or (nil? req-id) (str/starts-with? (str (get raw-req "method")) "notifications/"))
      {:ok? true :action :ignore-notification :diagnostics []}

      (and (= t-mode :broadcast-channel) (true? (:require-scoped-bc-reply? pol)) (nil? (:reply-channel env-res)))
      (reject-decision req-id -32600 "BroadcastChannel request requires a scoped reply_channel" :mcp-bridge-unscoped-reply-rejected)

      :else
      (let [method (str (get raw-req "method"))]
        (attach-bc-scope
         (if-not (contains? bridge-allowed-rpc-methods method)
           (reject-decision req-id -32601 (str "Method not permitted across app bridge: " method) :mcp-bridge-method-not-allowed {:method method})
           (cond
             (= "tools/list" method)
             {:ok? true :action :direct-response :safety :read-only
              :rpc-response {"jsonrpc" "2.0" "id" req-id "result" {"tools" (filter-manifest-tools pol)}} :diagnostics []}

             (not= "tools/call" method)
             {:ok? true :action :execute-rpc :safety :read-only :rpc-req raw-req :diagnostics []}

             :else
             (let [params (stringify-shallow (get raw-req "params"))
                   tool-name (str (get params "name"))
                   raw-args (stringify-shallow (get params "arguments"))
                   cls (classify-tool-call tool-name raw-args)
                   cmd-map (:cmd-map cls)
                   target-sub (or (get raw-args "subnet_id") (get cmd-map "subnet_id") (get raw-args "subnet"))
                   force-peek? (or (contains? #{"bitecho_inbox" "bitecho_wait"} tool-name)
                                   (and (= tool-name "bitecho_ctl") (contains? #{"inbox" "wait" "wait-event"} (:cmd cls))))
                   bridged-rpc? (and (= tool-name "bitecho_ctl") (contains? #{"rpc" "repl"} (:cmd cls)))
                   nested (stringify-shallow (get raw-args "args"))]
               (cond
                 (not (:ok? cls))
                 (reject-decision req-id -32602 (or (:error cls) "Unknown MCP tool") :unknown-mcp-tool {:tool tool-name})

                 (= :forbidden (:safety cls))
                 (reject-decision req-id -32003 (str "Command forbidden in app bridge: " (:cmd cls))
                                  :mcp-bridge-forbidden-command {:tool tool-name :cmd (:cmd cls)})

                 (and allowed-tools (not (contains? allowed-tools tool-name)))
                 (reject-decision req-id -32001 (str "Tool not in app manifest allowlist: " tool-name)
                                  :mcp-bridge-tool-not-permitted {:tool tool-name})

                 (and allowed-subnets (schema/non-blank-str? target-sub) (not (contains? allowed-subnets target-sub)))
                 (reject-decision req-id -32001 (str "Subnet not permitted by app manifest: " target-sub)
                                  :mcp-bridge-subnet-not-permitted {:subnet-id target-sub})

                 (= :read-only (:safety cls))
                 {:ok? true :action :execute-rpc :safety :read-only :tool tool-name :cmd (:cmd cls) :cmd-map cmd-map :diagnostics []
                  :rpc-req (assoc-in raw-req ["params" "arguments"]
                                     (cond-> raw-args
                                       force-peek? (assoc "peek" true)
                                       (and force-peek? (= tool-name "bitecho_ctl")) (assoc "args" (assoc nested "peek" true))))}

                 (and bridged-rpc? (or (some? (:allowed-peers pol)) (some? (:app-origin pol)))
                      (contains-smuggled-session-key? raw-args))
                 (reject-decision req-id -32001 "Explicit session_id/to not permitted on peer-allowlisted bridged RPC"
                                  :mcp-bridge-session-smuggle-rejected)

                 (and bridged-rpc? (or (some? (:allowed-peers pol)) (some? (:app-origin pol)))
                      (let [eff-peers (set (map #(schema/lower-trim (str %)) (or (:allowed-peers pol) #{})))
                            np (get nested "peer") tp (get raw-args "peer")
                            pr (or np tp)
                            pn (when (string? pr) (schema/lower-trim pr))]
                        (or (and (some? np) (some? tp) (not= (schema/lower-trim (str np)) (schema/lower-trim (str tp))))
                            (nil? pn) (not (contains? eff-peers pn)))))
                 (reject-decision req-id -32001 "Target peer not permitted by app manifest" :mcp-bridge-peer-not-permitted)

                 (and bridged-rpc? (or (some? (:allowed-ops pol)) (some? (:app-origin pol)))
                      (let [norm-op (fn [v] (when (some? v) (let [s (str/trim (str v))] (if (str/starts-with? s ":") (subs s 1) s))))
                            eff-ops (set (keep norm-op (or (:allowed-ops pol) #{})))
                            no (norm-op (get nested "op")) to (norm-op (get raw-args "op"))
                            op-n (if (= "repl" (:cmd cls)) "sci-eval" (or no to))]
                        (or (and (some? no) (some? to) (not= no to)) (nil? op-n) (not (contains? eff-ops op-n)))))
                 (reject-decision req-id -32001 "RPC operation not permitted by app manifest" :mcp-bridge-op-not-permitted)

                 (and (= :allow-with-confirm mutation-policy)
                      (or (not= t-mode :broadcast-channel) (boolean (:allow-broadcast-channel-mutations? pol))))
                 (let [patched (if (and bridged-rpc? (or (:app-origin pol) (:app-cid pol) (:capability-scope pol) (some? (:allowed-peers pol))))
                                 (let [n-clean (dissoc nested "session_id" "session-id" "to")
                                       t-clean (dissoc raw-args "app_origin" "app_cid" "capability_scope" "peer" "session_id" "session-id" "to")
                                       pv (or (get nested "peer") (get raw-args "peer"))
                                       stamped (cond-> n-clean
                                                 (string? pv) (assoc "peer" (schema/lower-trim pv))
                                                 (:app-origin pol) (assoc "app_origin" (str (:app-origin pol)))
                                                 (:app-cid pol) (assoc "app_cid" (str (:app-cid pol)))
                                                 (:capability-scope pol) (assoc "capability_scope" (str (:capability-scope pol))))]
                                   (assoc-in raw-req ["params" "arguments"] (assoc t-clean "args" stamped)))
                                 raw-req)
                       gk (when (and (:app-origin pol) (:app-cid pol)) [(str (:app-origin pol)) (str (:app-cid pol))])]
                   (cond-> {:ok? true :action :confirm-and-execute :safety :mutating :tool tool-name
                            :cmd (:cmd cls) :cmd-map cmd-map :rpc-req patched :diagnostics []}
                     gk (assoc :grant-key gk)))

                 :else
                 (reject-decision req-id -32001 (str "Mutating tool blocked in read-only app bridge: " tool-name " (" (:cmd cls) ")")
                                  :mcp-bridge-mutation-denied {:tool tool-name :cmd (:cmd cls)})))))
         t-mode env-res)))))

(defn sanitize-mcp-bridge-payload
  "Redacts sensitive keys recursively and sanitizes embedded JSON text items in `[\"result\" \"content\"]`."
  [resp-clj parse-json-fn write-json-fn]
  (let [s1 (sanitize-bridge-response resp-clj)
        content (schema/safe-map-get (schema/safe-map-get s1 "result") "content")]
    (if-not (sequential? content)
      s1
      (assoc-in s1 ["result" "content"]
                (mapv (fn [item]
                        (if (and (map? item) (= "text" (schema/safe-map-get item "type"))
                                 (string? (schema/safe-map-get item "text"))
                                 (let [t (str/trim (schema/safe-map-get item "text"))]
                                   (or (str/starts-with? t "{") (str/starts-with? t "["))))
                          (try (assoc item "text" (write-json-fn (sanitize-bridge-response (parse-json-fn (schema/safe-map-get item "text")))))
                               (catch #?(:clj Exception :cljs :default) _ item))
                          item))
                      content)))))

(defn record-bridge-decision-stats
  "Pure reducer updating bridge stats counters and diagnostics from a bridge `decision`."
  [stats decision]
  (let [st1 (update (or stats {}) :requests schema/inc0)]
    (if (:ok? decision)
      (update st1 :allowed schema/inc0)
      (-> st1 (update :denied schema/inc0) (update :diagnostics (fnil into []) (or (:diagnostics decision) []))))))

(defn plan-bridge-decision-action
  "Pure planner translating an `evaluate-bridge-request` decision into an execution plan."
  [decision has-confirm-fn? parse-json-fn write-json-fn]
  (case (:action decision)
    (:ignore-notification :ignore-response) {:plan :ignore}
    (:reject :direct-response)
    (if-let [resp (:rpc-response decision)]
      {:plan :reply :envelope (wrap-bridge-envelope (sanitize-mcp-bridge-payload resp parse-json-fn write-json-fn))}
      {:plan :ignore})
    :execute-rpc {:plan :execute-rpc :req-id (schema/safe-map-get (:rpc-req decision) "id") :rpc-req (:rpc-req decision)}
    :confirm-and-execute
    (let [req-id (schema/safe-map-get (:rpc-req decision) "id")]
      (if-not has-confirm-fn?
        {:plan :deny :req-id req-id :code -32002 :message "User confirmation callback required for mutating MCP tool"}
        {:plan :confirm-and-execute :req-id req-id :rpc-req (:rpc-req decision)
         :confirm-payload {"tool" (:tool decision) "cmd" (:cmd decision) "cmdMap" (:cmd-map decision) "rpcReq" (:rpc-req decision)}}))
    {:plan :ignore}))

(defn attributed-bc-envelope?
  "True iff `env-clj` is a same-origin attributed artifact-app BroadcastChannel envelope with a valid scoped reply channel."
  [env-clj src-origin self-origin]
  (boolean (and (map? env-clj)
                (= mcp-bridge-channel (schema/safe-map-get env-clj "channel"))
                (or (some? (schema/safe-map-get env-clj "app_origin")) (some? (schema/safe-map-get env-clj "app_cid")))
                (= src-origin self-origin)
                (valid-bc-reply-channel? (schema/safe-map-get env-clj "reply_channel")))))

(defn build-bc-scoped-reply
  "Attaches optional `reply_channel` and `client_id` routing fields to a BroadcastChannel reply map."
  [msg-map reply-ch client-id]
  (cond-> msg-map reply-ch (assoc "reply_channel" reply-ch) client-id (assoc "client_id" client-id)))

(defn plan-attributed-bc-request
  "Pure planner for attributed artifact-app BroadcastChannel MCP requests."
  [{:keys [env-clj verify-app-fn allowed-paid-plugin-ops prepare-rpc-fn]}]
  (let [raw-req (schema/safe-map-get env-clj "payload")
        shape (validate-attributed-bc-request raw-req)]
    (case (:action shape)
      :ignore {:plan :ignore}
      :reject {:plan :deny :req-id (when (map? raw-req) (schema/safe-map-get raw-req "id")) :code (:code shape) :message (:message shape)}
      :ok
      (let [req-id (schema/safe-map-get raw-req "id")
            id-chk (verify-app-fn (str (schema/safe-map-get env-clj "app_origin")) (str (schema/safe-map-get env-clj "app_cid")))]
        (if-not (:ok? id-chk)
          {:plan :deny :req-id req-id :code -32003 :message (str "App origin verification failed: " (name (:error id-chk)))}
          (let [method (str (schema/safe-map-get raw-req "method"))
                stripped-res (strip-caller-app-fields (or (schema/safe-map-get raw-req "params") {}))]
            (if-not (:ok? stripped-res)
              {:plan :deny :req-id req-id :code -32003 :message (name (:error stripped-res))}
              (let [params (:value stripped-res)
                    tool-name (str (schema/safe-map-get params "name"))
                    raw-args (or (schema/safe-map-get params "arguments") {})
                    scope (classify-app-rpc-scope method tool-name raw-args {:allowed-paid-plugin-ops (or allowed-paid-plugin-ops #{})})
                    safe-params (if (and (not= :paid-mutation scope) (map? (schema/safe-map-get params "arguments")))
                                  (assoc params "arguments" (strip-payment-fields raw-args)) params)
                    cmd (str (schema/safe-map-get raw-args "cmd"))
                    nested (or (schema/safe-map-get raw-args "args") {})
                    op (str (or (schema/safe-map-get raw-args "op") (schema/safe-map-get nested "op") ""))
                    peer (str (or (schema/safe-map-get nested "peer") (schema/safe-map-get raw-args "peer") ""))
                    eff-req (prepare-rpc-fn raw-req safe-params tool-name cmd id-chk)]
                (cond
                  (and (= tool-name "bitecho_ctl") (= cmd "rpc") (contains-smuggled-session-key? raw-args))
                  {:plan :deny :req-id req-id :code -32001 :message "Explicit session_id/to not permitted on bridged artifact RPC"}
                  (= :forbidden scope) {:plan :deny :req-id req-id :code -32003 :message "Operation forbidden for artifact app"}
                  (= :public-read scope) {:plan :execute :req-id req-id :eff-req eff-req}
                  (contains? #{:sensitive-read :mutation :paid-mutation} scope)
                  {:plan :prompt-and-execute :req-id req-id :eff-req eff-req :scope scope
                   :modal-opts {:app-origin (:app-origin id-chk) :cid (:cid id-chk) :authority (:authority id-chk)
                                :scope scope :tool tool-name :cmd cmd :op op :peer peer
                                :paid-summary (when (= :paid-mutation scope) (format-paid-mutation-confirm-summary raw-args))}}
                  :else {:plan :deny :req-id req-id :code -32003 :message "Operation forbidden for artifact app"})))))))))

(defn validate-artifact-app-launch
  "Pure validation & mount-spec builder for `launchArtifactApp`."
  [{:keys [opts computed-cid]}]
  (let [m (if (map? opts) opts {})
        html-str (str (:html m))
        claimed-cid (schema/lower-trim (str (:cid m)))
        art-chk (if-not (and (not (str/blank? claimed-cid)) (= claimed-cid computed-cid))
                  {:ok? false :error :artifact-cid-mismatch}
                  (validate-hosted-html-artifact
                   {:authority (schema/kget m :authority :pubkey) :path (:path m) :cid claimed-cid
                    :media-type (or (schema/kget m :mediaType :media-type :media_type) "text/html")
                    :signature-verified? (boolean (schema/kget m :signatureVerified :signature-verified?))
                    :html html-str}))]
    (if-not (:ok? art-chk)
      {:ok? false :error (:error art-chk)}
      {:ok? true :art-chk art-chk :wrapped-html (wrap-sandboxed-html-srcdoc html-str)})))

(defn build-artifact-app-mount-spec
  "Pure builder for `launchArtifactApp` mount options, iframe init message, and result extras."
  [opts art-chk mount-nonce]
  {:mount-opts (assoc opts :sandboxedNullOrigin true :appOrigin (:app-origin art-chk) :appCid (:cid art-chk)
                      :mountNonce mount-nonce
                      :allowedPeers (or (schema/kget opts :allowedPeers :allowed-peers) [])
                      :allowedOps (or (schema/kget opts :allowedOps :allowed-ops) []))
   :init-message {"channel" mcp-bridge-channel "type" "init" "mount_nonce" mount-nonce
                  "app_origin" (:app-origin art-chk) "app_cid" (:cid art-chk)}
   :result-extras {"appOrigin" (:app-origin art-chk) "cid" (:cid art-chk) "grantKey" (:grant-key art-chk)
                   "mountNonce" mount-nonce "sandbox" "allow-scripts"}})

(defn grant-modal-spec
  "Pure UI spec for the Artifact App permission confirmation modal."
  [scope body-text]
  (let [paid? (= :paid-mutation scope)
        accent (if paid? "#f59e0b" "#38bdf8")
        btn-bg (if paid? "#d97706" "#0284c7")]
    {:overlay-css "position:fixed;inset:0;z-index:999999;background:rgba(2,6,23,0.78);display:flex;align-items:center;justify-content:center;font-family:ui-sans-serif,system-ui,sans-serif;"
     :card-css (str "background:#0f172a;color:#e2e8f0;border:1px solid " accent ";border-radius:10px;padding:18px;max-width:520px;width:92%;box-shadow:0 16px 40px rgba(0,0,0,0.6);")
     :title-css (str "margin:0 0 10px;font-size:15px;color:" accent ";")
     :title-text (if paid? "BitEcho Paid RPC Confirmation (ONE-SHOT)"
                     (str "BitEcho Artifact App Permission Request (" (str/upper-case (name scope)) ")"))
     :body-css "font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-all;background:#0b1220;padding:10px;border-radius:6px;border:1px solid #334155;margin-bottom:14px;"
     :body-text body-text
     :btn-row-css "display:flex;gap:10px;justify-content:flex-end;"
     :deny-css "padding:8px 14px;border-radius:6px;border:1px solid #475569;background:#1e293b;color:#e2e8f0;cursor:pointer;font-weight:600;"
     :allow-css (str "padding:8px 14px;border-radius:6px;border:1px solid " btn-bg ";background:" btn-bg ";color:#fff;cursor:pointer;font-weight:600;")
     :allow-text (if paid? "Approve Paid Call (Once)" "Allow for Session (30m)")}))

(defn verify-attributed-app-pointer
  "Pure verifier for attributed artifact-app origin + CID against cached/light-state pointers."
  [app-origin app-cid cached light-state match-ptr-fn verify-ptr-fn]
  (let [norm-cid (when (string? app-cid) (schema/lower-trim app-cid))
        parsed (parse-app-origin app-origin)
        all-ptrs (when light-state (vals (core-record/state-all-pointers light-state)))
        eff (match-ptr-fn parsed norm-cid all-ptrs cached verify-ptr-fn)]
    (verify-app-grant-identity
     {:app-origin app-origin :app-cid norm-cid :pointer-authority (:authority eff)
      :pointer-path (:path eff) :pointer-target-cid (:target-cid eff)
      :pointer-sig-ok? (true? (:sig-ok? eff))})))
