(ns bitecho.light-node.mcp-bridge
  "Pure Sans-IO Narrow Capability-Gated MCP Bridge for Network-Hosted Browser Apps
   (FEAT-BROWSER-MCP-APP-BRIDGE, Rules 1-6):
   - Mediates JSON-RPC 2.0 `bitecho-mcp-v1` messages over `<iframe sandbox>` `postMessage`
     and same-origin `BroadcastChannel`.
   - Default-deny / read-only policy: read-only MCP calls run seamlessly; mutating or
     spending operations fail closed unless explicitly authorized via a user-confirm gate;
     private keys, passphrases, and state-export verbs are never exposed.
   - Fail-closed origin, source-identity, envelope, and subnet validation with counted
     `:diagnose` effects (Rule 5).
   100% pure `.cljc` portable across JVM and ClojureScript."
  (:require [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.light-node.mcp :as mcp]
            [clojure.string :as str]))

(def mcp-bridge-channel
  "Canonical channel identifier shared between parent host and hosted apps."
  "bitecho-mcp-v1")

(def default-allowed-origins
  "Trusted network origins permitted to talk to the Browser MCP app bridge."
  #{"https://bitecho.org"})

(def read-only-ctl-cmds
  "Explicit allowlist of `bitecho_ctl` commands permitted under read-only mode."
  #{"status" "statusz" "identity" "account" "peers" "discover" "directory-lookup"
    "capability-list" "capability-resolve" "inbox" "wait" "wait-event"
    "storage-get" "storage-list" "artifact-get" "artifact-list"
    "escrows" "bounties" "spend-dac-list" "vault-status"
    "datalog-query" "tracker-live-fold" "bip-status" "petname-list"
    "rpc-responses"})

(def forbidden-bridge-cmds
  "Commands permanently blocked across untrusted app bridges (never expose raw keys/state dumps
   or allow sandboxed apps to rewrite peer-RPC grants or forge RPC replies)."
  #{"export-state" "import-state" "backup-put" "backup-restore"
    "recover-yubikey" "register-yubikey" "save-identity"
    "rpc-policy" "rpc-respond"})

(def ^:private sensitive-response-keys
  #{"privkey" "privkey_hex" "privkey_bytes" "private_key" "privatekey"
    "secret" "seed" "seed_hex" "mnemonic" "passphrase" "keystore"
    "holder_privkey_hex" "mldsa65_privkey_bytes" "mldsa65_privkey_hex"
    "lan_ip" "mdns_hostname" "default_p2p_candidates"
    "events_out" "state_dir" "state_file" "ctl_socket"
    "lock_id" "holder_pid"})

(def ^:private sensitive-key-fragments
  ["privkey" "private_key" "privatekey" "passphrase" "mnemonic" "keystore"
   "secret" "seed_hex" "lan_ip" "mdns_host" "default_p2p_candidate"
   "events_out" "state_dir" "state_file" "ctl_socket"])

(defn sensitive-bridge-key?
  "True if key `k` names private key material, secrets, or host-local path/LAN/PID fields."
  [k]
  (let [norm (-> (if (keyword? k) (name k) (str k))
                 str/lower-case
                 (str/replace "-" "_"))]
    (or (contains? sensitive-response-keys norm)
        (boolean (some #(str/includes? norm %) sensitive-key-fragments)))))

(def ^:private read-only-storage-ops
  #{"get" "storage_get" "storage-get" "list" "storage_list" "storage-list"
    "artifact_get" "artifact-get" "artifact_list" "artifact-list"})

(def ^:private read-only-escrow-ops
  #{"list" "escrows" "bounties" "spend_dac_list" "spend-dac-list"
    "vault_status" "vault-status" "puzzle_eval" "puzzle-eval"})

(def ^:private read-only-identity-actions
  #{"status" "identity" "account" "balance"})

(def ^:private bridge-allowed-rpc-methods
  #{"initialize" "ping" "tools/list" "tools/call"})

(defn- stringify-keys-shallow
  [m]
  (if (map? m)
    (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) m))
    {}))

(defn- normalize-origin
  [origin]
  (when (some? origin)
    (let [trimmed (str/trim (str origin))]
      (when-not (str/blank? trimmed)
        (if (= "null" (str/lower-case trimmed))
          "null"
          (str/lower-case (str/replace trimmed #"/+$" "")))))))

(defn loopback-http-origin?
  "True strictly for `http(s)://localhost`, `127.0.0.1`, or `[::1]` with optional port."
  [origin]
  (when-let [norm (normalize-origin origin)]
    (boolean (re-matches #"^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$" norm))))

(defn allowed-bridge-origin?
  "Fail-closed origin check for Browser MCP app bridge messages:
   - Never allows wildcard `\"*\"`, blank, `javascript:`, `file:`, or `data:` origins.
   - Allows exact `:self-origin` (http/https), `default-allowed-origins`, explicit
     `:allowed-origins`, and loopback HTTP(S) (unless `:allow-loopback? false`).
   - Opaque `\"null\"` origin (sandboxed `<iframe sandbox=\"allow-scripts\">`) is rejected
     unless BOTH `:sandboxed-source-matched? true` AND `:allow-sandboxed-null-origin? true`."
  [origin {:keys [self-origin allowed-origins allow-loopback?
                  sandboxed-source-matched? allow-sandboxed-null-origin?]
           :or {allow-loopback? true}}]
  (let [norm (normalize-origin origin)
        norm-self (normalize-origin self-origin)
        explicit (into default-allowed-origins (keep normalize-origin allowed-origins))]
    (cond
      (nil? norm) false
      (= "*" norm) false
      (= "null" norm) (boolean (and sandboxed-source-matched? allow-sandboxed-null-origin?))
      (not (re-matches #"^https?://[^\s/]+$" norm)) false
      (and norm-self (re-matches #"^https?://[^\s/]+$" norm-self) (= norm norm-self)) true
      (contains? explicit norm) true
      (and allow-loopback? (loopback-http-origin? norm)) true
      :else false)))

(defn resolve-reply-target-origin
  "Selects explicit `targetOrigin` for `Window.postMessage` replies.
   Never falls back to `\"*\"` when a concrete HTTP(S) source origin or self-origin exists;
   uses `\"*\"` only for already source-matched opaque `\"null\"` sandboxed iframes."
  [source-origin self-origin]
  (let [src (normalize-origin source-origin)
        slf (normalize-origin self-origin)]
    (cond
      (and src (re-matches #"^https?://[^\s/]+$" src)) src
      (= "null" src) "*"
      (and slf (re-matches #"^https?://[^\s/]+$" slf)) slf
      :else "https://bitecho.org")))

(defn allowed-artifact-base-url?
  "Validates remote artifact `base_url` against `allowed-origins` and `self-origin`.
   Restricts loopback HTTP(S) `base_url` egress unless `self-origin` itself is loopback
   (prevents non-loopback hosted pages/apps from probing host loopback ports) or
   `:allow-loopback?` is explicitly specified."
  [base-url {:keys [self-origin allowed-origins allow-loopback?]}]
  (boolean
   (when-let [origin (when (string? base-url)
                       (re-find #"^https?://[^/?#]+" (str/trim base-url)))]
     (let [self-loopback? (boolean (loopback-http-origin? (normalize-origin self-origin)))
           eff-loopback? (if (some? allow-loopback?)
                           (boolean allow-loopback?)
                           self-loopback?)]
       (allowed-bridge-origin?
        origin
        {:self-origin self-origin
         :allowed-origins allowed-origins
         :allow-loopback? eff-loopback?})))))

(def ^:private scoped-bc-reply-channel-pattern
  #"^bitecho-mcp-v1/reply/[A-Za-z0-9._-]{8,128}$")

(defn valid-bc-reply-channel?
  "True if `ch` is a valid ephemeral per-request BroadcastChannel reply channel name
   (`bitecho-mcp-v1/reply/<token>`)."
  [ch]
  (and (string? ch)
       (<= (count ch) 160)
       (boolean (re-matches scoped-bc-reply-channel-pattern ch))))

(defn normalize-bc-client-id
  "Validates an optional opaque `client_id` / `target_bridge_id` tag."
  [v]
  (when (string? v)
    (let [s (str/trim v)]
      (when (re-matches #"^[A-Za-z0-9._:-]{1,128}$" s)
        s))))

(defn jsonrpc-error-response
  "Constructs a canonical JSON-RPC 2.0 error response."
  [id code message & [data]]
  {"jsonrpc" "2.0"
   "id" id
   "error" (cond-> {"code" code "message" message}
             (some? data) (assoc "data" data))})

(defn wrap-bridge-envelope
  "Wraps a JSON-RPC payload in the canonical `bitecho-mcp-v1` bridge envelope."
  ([payload]
   {"channel" mcp-bridge-channel
    "payload" payload})
  ([payload {:keys [reply-channel client-id target-bridge-id]}]
   (cond-> {"channel" mcp-bridge-channel
            "payload" payload}
     (some? reply-channel) (assoc "reply_channel" reply-channel)
     (some? client-id) (assoc "client_id" client-id)
     (some? target-bridge-id) (assoc "target_bridge_id" target-bridge-id))))

(defn unwrap-bridge-envelope
  "Validates and unwraps `{:channel \"bitecho-mcp-v1\" :payload {...}}` envelopes.
   Fails closed unless `:channel` matches `mcp-bridge-channel`, `:payload` is a map,
   and optional `:reply_channel` / `:client_id` / `:target_bridge_id` fields are valid."
  ([raw-envelope]
   (unwrap-bridge-envelope raw-envelope nil))
  ([raw-envelope {:keys [allow-unwrapped-jsonrpc?]}]
   (if-not (map? raw-envelope)
     {:ok? false :error :invalid-bridge-envelope}
     (let [m (stringify-keys-shallow raw-envelope)
           ch (get m "channel")
           payload (get m "payload")
           has-reply-ch? (some? (get m "reply_channel"))
           reply-ch (when has-reply-ch? (get m "reply_channel"))
           has-client-id? (some? (get m "client_id"))
           client-id (when has-client-id? (normalize-bc-client-id (get m "client_id")))
           has-target-id? (some? (get m "target_bridge_id"))
           target-id (when has-target-id? (normalize-bc-client-id (get m "target_bridge_id")))
           mount-nonce (when (string? (get m "mount_nonce")) (str/trim (get m "mount_nonce")))]
       (cond
         (some? ch)
         (cond
           (or (not= mcp-bridge-channel ch) (not (map? payload)))
           {:ok? false :error :invalid-bridge-envelope}

           (and has-reply-ch? (not (valid-bc-reply-channel? reply-ch)))
           {:ok? false :error :invalid-bridge-reply-channel}

           (or (and has-client-id? (nil? client-id))
               (and has-target-id? (nil? target-id)))
           {:ok? false :error :invalid-bridge-envelope}

           :else
           (cond-> {:ok? true :rpc-req (stringify-keys-shallow payload)}
             reply-ch (assoc :reply-channel reply-ch)
             client-id (assoc :client-id client-id)
             target-id (assoc :target-bridge-id target-id)
             mount-nonce (assoc :mount-nonce mount-nonce)))

         (and allow-unwrapped-jsonrpc? (= "2.0" (get m "jsonrpc")) (string? (get m "method")))
         {:ok? true :rpc-req m}

         :else
         {:ok? false :error :invalid-bridge-envelope})))))

(defn- peek-safety-check
  "Inspects top-level `args`, nested `args.args` (`bitecho_ctl`), and normalized `cmd-map`
   for `peek`. Returns `:read-only` (forcing `peek = true`) ONLY when `peek` is omitted/nil
   or explicitly `true`; any explicit non-true value (e.g. `false`) is classified `:mutating`."
  [args cmd-map]
  (let [nested (stringify-keys-shallow (get args "args"))
        has-nested? (contains? nested "peek")
        has-top? (contains? args "peek")
        has-cmd? (contains? cmd-map "peek")
        eff-peek (cond
                   has-nested? (get nested "peek")
                   has-top? (get args "peek")
                   has-cmd? (get cmd-map "peek")
                   :else nil)]
    (if (and (or has-nested? has-top? has-cmd?)
             (not (true? eff-peek)))
      [:mutating cmd-map]
      [:read-only (assoc cmd-map "peek" true)])))

(defn classify-tool-call
  "Pure classifier translating and classifying an MCP `tools/call` into:
   - `:safety` in `#{:read-only :mutating :forbidden :invalid}`
   - `:cmd-map` normalized `handle-command` map
   - `:cmd` normalized command verb string
   - `:tool` curated tool name
   Forces `:peek true` on read-only `inbox`/`wait`/`wait-event` calls and rejects explicit non-true `peek`."
  [tool-name raw-args]
  (let [tname (str/trim (str (or tool-name "")))
        args (stringify-keys-shallow raw-args)
        translated (mcp/tool-call->cmd-map tname args)]
    (if-not (:ok? translated)
      {:ok? false
       :safety :invalid
       :tool tname
       :error (:error translated)}
      (let [cmd-map0 (:cmd-map translated)
            cmd (str (or (get cmd-map0 "cmd") ""))
            [safety cmd-map]
            (cond
              (contains? forbidden-bridge-cmds cmd)
              [:forbidden cmd-map0]

              (= tname "bitecho_identity")
              (let [action (str/lower-case (str (or (get args "action") "status")))]
                (if (contains? read-only-identity-actions action)
                  [:read-only cmd-map0]
                  [:mutating cmd-map0]))

              (= tname "bitecho_discover")
              [:read-only cmd-map0]

              (contains? #{"bitecho_inbox" "bitecho_wait"} tname)
              (peek-safety-check args cmd-map0)

              (= tname "bitecho_storage")
              (let [op (str/lower-case (str (or (get args "op")
                                                (if (or (get args "path") (get args "cid"))
                                                  "artifact_get"
                                                  "list"))))]
                (if (contains? read-only-storage-ops op)
                  [:read-only cmd-map0]
                  [:mutating cmd-map0]))

              (= tname "bitecho_escrow")
              (let [op (str/lower-case (str (or (get args "op") "list")))]
                (if (contains? read-only-escrow-ops op)
                  [:read-only cmd-map0]
                  [:mutating cmd-map0]))

              (contains? #{"bitecho_connect" "bitecho_send"} tname)
              [:mutating cmd-map0]

              (= tname "bitecho_ctl")
              (let [nested (when (map? (get args "args")) (stringify-keys-shallow (get args "args")))]
                (cond
                  (contains? forbidden-bridge-cmds cmd)
                  [:forbidden cmd-map0]

                  (= cmd "statusz")
                  (let [url-keys ["url" "relay_url" "relay-url" "relay"]
                        has-url? (some (fn [m]
                                         (some #(when (map? m)
                                                  (let [v (get m %)]
                                                    (and (some? v) (not (str/blank? (str v))))))
                                               url-keys))
                                       [cmd-map0 args nested])
                        raw-peer (some (fn [m]
                                         (when (map? m)
                                           (get m "peer")))
                                       [cmd-map0 args nested])
                        peer-ok? (or (nil? raw-peer)
                                     (contains? #{"ns1" "ns2" "ns3" "node1" "node2" "node3" "all" "fleet"}
                                                (str/lower-case (str/trim (str raw-peer)))))]
                    (if (or has-url? (not peer-ok?))
                      [:forbidden cmd-map0]
                      [:read-only cmd-map0]))

                  (contains? #{"inbox" "wait" "wait-event"} cmd)
                  (peek-safety-check args cmd-map0)

                  (contains? read-only-ctl-cmds cmd)
                  [:read-only cmd-map0]

                  :else
                  [:mutating cmd-map0]))

              :else
              [:mutating cmd-map0])]
        {:ok? true
         :safety safety
         :tool tname
         :cmd cmd
         :cmd-map cmd-map}))))

(defn sanitize-bridge-response
  "Recursively redacts sensitive private-key, passphrase, keystore, and host-local
   path/LAN/PID keys from bridge JSON-RPC responses."
  [v]
  (cond
    (map? v)
    (reduce-kv
     (fn [acc k val]
       (if (sensitive-bridge-key? k)
         (assoc acc k "[REDACTED]")
         (assoc acc k (sanitize-bridge-response val))))
     {}
     v)

    (vector? v) (mapv sanitize-bridge-response v)
    (sequential? v) (mapv sanitize-bridge-response v)
    :else v))

(defn validate-sandbox-flags
  "Validates HTML iframe sandbox attribute strings:
   - Requires non-blank sandbox attribute containing `allow-scripts`.
   - Flags dangerous `allow-scripts` + `allow-same-origin` combination unless
     `:allow-same-origin-sandbox? true` is explicitly configured."
  [sandbox-attr {:keys [allow-same-origin-sandbox?]}]
  (let [tokens (when (string? sandbox-attr)
                 (->> (str/split (str/lower-case sandbox-attr) #"\s+")
                      (remove str/blank?)
                      set))]
    (cond
      (empty? tokens)
      {:ok? false :error :missing-sandbox-attribute}

      (not (contains? tokens "allow-scripts"))
      {:ok? false :error :missing-allow-scripts-sandbox}

      (and (contains? tokens "allow-same-origin") (not allow-same-origin-sandbox?))
      {:ok? false :error :unsafe-same-origin-sandbox-escape}

      :else
      {:ok? true :tokens tokens})))

(def max-hosted-html-bytes
  "Maximum byte size permitted for a pubkey-hosted `text/html` web app artifact (512 KiB)."
  524288)

(def hosted-html-allowed-media-types
  "Allowed media types for pubkey-hosted HTML web apps."
  #{"text/html" "text/html; charset=utf-8"})

(def hosted-html-strict-csp
  "Fail-closed Content-Security-Policy injected into sandboxed `srcdoc` HTML artifacts."
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none';")

(defn- utf8-byte-len
  [s]
  (if (string? s)
    #?(:clj (alength (.getBytes ^String s "UTF-8"))
       :cljs (if (exists? js/TextEncoder)
               (.-length (.encode (js/TextEncoder.) s))
               (.-length s)))
    0))

(defn validate-hosted-html-artifact
  "Validates a signed pubkey-hosted `text/html` artifact (BIP-054 §4.2, Axiom M2):
   - Requires verified signature binding authority + path + cid + media-type.
   - Enforces `text/html` media type, 64-hex CID, safe relative path (no `..`/control chars),
     and byte size `<= max-hosted-html-bytes` (512 KiB).
   - Derives canonical `:app-origin` (`bitecho-app://<authority>/<path>`) and CID-pinned
     `:grant-key` (`[app-origin cid]`) so app updates cannot silently inherit mutating grants."
  [{:keys [authority path cid media-type signature-verified? html]}]
  (let [auth (when (string? authority) (str/trim authority))
        p (when (string? path) (str/trim path))
        c (when (string? cid) (str/lower-case (str/trim cid)))
        mt (when (string? media-type)
             (-> media-type str/trim str/lower-case (str/replace #"\s*;\s*" "; ")))]
    (cond
      (not (true? signature-verified?))
      {:ok? false :error :artifact-signature-unverified}

      (or (nil? auth) (str/blank? auth) (not (re-matches #"^[A-Za-z0-9._:-]{8,160}$" auth)))
      {:ok? false :error :invalid-hosted-html-authority}

      (or (nil? p) (str/blank? p)
          (re-find #"[\u0000-\u001f\\]" p)
          (str/starts-with? p "/")
          (some #(= ".." %) (str/split p #"/")))
      {:ok? false :error :invalid-hosted-html-path}

      (or (nil? c) (not (re-matches #"^[a-f0-9]{64}$" c)))
      {:ok? false :error :invalid-hosted-html-cid}

      (not (contains? hosted-html-allowed-media-types mt))
      {:ok? false :error :invalid-hosted-html-media-type}

      (or (not (string? html)) (str/blank? html))
      {:ok? false :error :empty-hosted-html}

      (> (utf8-byte-len html) max-hosted-html-bytes)
      {:ok? false :error :hosted-html-too-large}

      :else
      (let [app-origin (str "bitecho-app://" auth "/" p)]
        {:ok? true
         :authority auth
         :path p
         :cid c
         :media-type mt
         :app-origin app-origin
         :grant-key [app-origin c]}))))

(defn wrap-sandboxed-html-srcdoc
  "Hardens a hosted HTML document for `<iframe sandbox=\"allow-scripts\" srcdoc=\"...\">`
   (Nexus #1, Lumen L1):
   - Strips `<meta http-equiv=\"refresh\" ...>` and `<base ...>` tags.
   - Injects `hosted-html-strict-csp` `<meta>` before any `<script>` or `<link>` tag
     (even on malformed HTML lacking `<head>`)."
  [html]
  (let [raw (str (or html ""))
        stripped (-> raw
                     (str/replace #"(?is)<meta\b[^>]*http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*>" "")
                     (str/replace #"(?is)<base\b[^>]*>" ""))
        csp-tag (str "<meta http-equiv=\"Content-Security-Policy\" content=\"" hosted-html-strict-csp "\">")
        head-match (re-find #"(?is)^(.*?<head\b[^>]*>)(.*)$" stripped)
        doctype-match (re-find #"(?is)^(\s*<!doctype\b[^>]*>)(.*)$" stripped)]
    (cond
      (and head-match
           (not (re-find #"(?i)<(?:script|link)\b" (nth head-match 1))))
      (str (nth head-match 1) csp-tag (nth head-match 2))

      doctype-match
      (str (nth doctype-match 1) "<head>" csp-tag "</head>" (nth doctype-match 2))

      :else
      (str "<!doctype html><head>" csp-tag "</head>" stripped))))

(defn validate-app-url
  "Rejects dangerous/external app URLs (`javascript:`, `data:`, `file:`, `//host`, `/\\host`, external hosts)
   unless explicitly allowed in `:allowed-origins`."
  [url {:keys [self-origin allowed-origins]}]
  (if (or (not (string? url)) (str/blank? url) (re-find #"[\r\n\u0000\\]" url))
    {:ok? false :error :invalid-app-url}
    (let [u (str/trim url)]
      (cond
        (or (str/starts-with? u "//") (str/starts-with? u "/\\"))
        {:ok? false :error :protocol-relative-url-rejected}

        (or (str/starts-with? u "/") (str/starts-with? u "./"))
        {:ok? true :url u}

        :else
        (if-let [[_ origin] (re-matches #"^(https?://[^/?#]+).*$" u)]
          (if (allowed-bridge-origin? origin {:self-origin self-origin
                                              :allowed-origins allowed-origins
                                              :allow-loopback? true})
            {:ok? true :url u}
            {:ok? false :error :untrusted-app-url-origin})
          {:ok? false :error :invalid-app-url})))))

(defn- restrict-tool-schema-readonly
  [tool]
  (let [tname (get tool "name")]
    (case tname
      "bitecho_identity"
      (if (get-in tool ["inputSchema" "properties" "action"])
        (assoc-in tool ["inputSchema" "properties" "action" "enum"]
                  ["status" "identity" "account" "balance"])
        tool)

      "bitecho_storage"
      (if (get-in tool ["inputSchema" "properties" "op" "enum"])
        (assoc-in tool ["inputSchema" "properties" "op" "enum"]
                  ["get" "list" "artifact_get" "artifact_list"])
        tool)

      "bitecho_escrow"
      (if (get-in tool ["inputSchema" "properties" "op" "enum"])
        (assoc-in tool ["inputSchema" "properties" "op" "enum"]
                  ["list" "bounties" "spend_dac_list" "vault_status" "puzzle_eval"])
        tool)

      tool)))

(defn filter-manifest-tools
  "Returns MCP tool descriptors permitted by an app bridge `policy`.
   Under read-only (`:deny`), omits mutating tools (`bitecho_connect`, `bitecho_send`,
   and un-allowlisted `bitecho_ctl`) and narrows `action`/`op` enums to read-only values."
  [policy]
  (let [pol (or policy {})
        allowed-tools (when-let [at (:allowed-tools pol)]
                        (set (map str at)))
        allow-mut? (= :allow-with-confirm (:mutation-policy pol))]
    (->> mcp/curated-mcp-tools
         (filter (fn [tool]
                   (let [tname (get tool "name")]
                     (and (or (nil? allowed-tools) (contains? allowed-tools tname))
                          (or allow-mut?
                              (and (not (contains? #{"bitecho_connect" "bitecho_send"} tname))
                                   (or (not= "bitecho_ctl" tname)
                                       (contains? (or allowed-tools #{}) "bitecho_ctl"))))))))
         (map (fn [tool]
                (if allow-mut?
                  tool
                  (restrict-tool-schema-readonly tool))))
         vec)))

(defn- reject-decision
  [req-id _code rpc-code message reason & [detail]]
  {:ok? false
   :action :reject
   :error reason
   :rpc-response (jsonrpc-error-response req-id rpc-code message (merge {:reason (name reason)} detail))
   :diagnostics [(cond-> {:fx/type :fx/diagnose :reason reason}
                   detail (assoc :detail detail))]})

(defn- attach-bc-scope
  [decision t-mode env-res]
  (if (= t-mode :broadcast-channel)
    (cond-> decision
      (:reply-channel env-res) (assoc :reply-channel (:reply-channel env-res))
      (:client-id env-res) (assoc :client-id (:client-id env-res)))
    decision))

(defn evaluate-bridge-request
  "Pure Sans-IO authorization + policy reducer for Browser MCP App Bridge requests.
   Takes `{:transport (:post-message | :broadcast-channel),
           :source-origin str, :self-origin str,
           :source-matched? bool, :sandboxed-null-origin? bool,
           :envelope map, :policy {...}}`.
   Returns one of:
   - `{:ok? true :action :execute-rpc :rpc-req ... :safety ... :diagnostics []}`
   - `{:ok? true :action :confirm-and-execute :rpc-req ... :safety :mutating :cmd ... :tool ... :diagnostics []}`
   - `{:ok? false :action :reject :error <kw> :rpc-response {...} :diagnostics [{:effect :diagnose ...}]}`"
  [{:keys [transport source-origin self-origin source-matched? sandboxed-null-origin?
           envelope policy]}]
  (let [pol (or policy {})
        t-mode (or transport :post-message)
        mutation-policy (or (:mutation-policy pol) :deny)
        allowed-tools (when-let [at (:allowed-tools pol)] (set (map str at)))
        allowed-subnets (when-let [asub (:allowed-subnets pol)] (set (map str asub)))
        env-res (unwrap-bridge-envelope envelope (select-keys pol [:allow-unwrapped-jsonrpc?]))
        raw-req (:rpc-req env-res)
        req-id (when (map? raw-req) (get raw-req "id"))
        origin-ok? (allowed-bridge-origin?
                    source-origin
                    {:self-origin self-origin
                     :allowed-origins (:allowed-origins pol)
                     :allow-loopback? (if (contains? pol :allow-loopback?) (:allow-loopback? pol) true)
                     :sandboxed-source-matched? (boolean (and (= t-mode :post-message) source-matched?))
                     :allow-sandboxed-null-origin? (boolean sandboxed-null-origin?)})]
    (cond
      (and (= t-mode :post-message) (not source-matched?))
      (reject-decision req-id :mcp-bridge-untrusted-source -32001
                       "Untrusted postMessage source window" :mcp-bridge-untrusted-source)

      (and (= t-mode :broadcast-channel)
           (some? source-origin)
           (not (allowed-bridge-origin? source-origin
                                        {:self-origin self-origin
                                         :allowed-origins (:allowed-origins pol)
                                         :allow-loopback? (if (contains? pol :allow-loopback?) (:allow-loopback? pol) true)})))
      (attach-bc-scope
       (reject-decision req-id :mcp-bridge-origin-rejected -32001
                        "BroadcastChannel origin not permitted" :mcp-bridge-origin-rejected
                        {:origin source-origin})
       t-mode env-res)

      (and (= t-mode :post-message) (not origin-ok?))
      (reject-decision req-id :mcp-bridge-origin-rejected -32001
                       "Bridge postMessage origin not permitted" :mcp-bridge-origin-rejected
                       {:origin source-origin})

      (and (not (:ok? env-res))
           (= :invalid-bridge-reply-channel (:error env-res)))
      (reject-decision req-id :invalid-bridge-reply-channel -32600
                       "Invalid BroadcastChannel reply_channel" :invalid-bridge-reply-channel)

      (not (:ok? env-res))
      (reject-decision nil :invalid-bridge-envelope -32600
                       "Invalid bitecho-mcp-v1 bridge envelope" :invalid-bridge-envelope)

      (and (= t-mode :post-message)
           (some? (:mount-nonce pol))
           (not= (str (:mount-nonce pol)) (str (or (:mount-nonce env-res) ""))))
      (reject-decision req-id :mcp-bridge-nonce-mismatch -32001
                       "Hosted app mount_nonce mismatch" :mcp-bridge-nonce-mismatch)

      (and (= t-mode :broadcast-channel)
           (:target-bridge-id env-res)
           (:bridge-id pol)
           (not= (:target-bridge-id env-res) (:bridge-id pol)))
      {:ok? true :action :ignore-notification :diagnostics []}

      (not= "2.0" (get raw-req "jsonrpc"))
      (attach-bc-scope
       (reject-decision req-id :invalid-jsonrpc-version -32600
                        "Invalid JSON-RPC version (expected 2.0)" :invalid-jsonrpc-version)
       t-mode env-res)

      (and (nil? (get raw-req "method"))
           (or (contains? raw-req "result") (contains? raw-req "error")))
      {:ok? true :action :ignore-response :diagnostics []}

      (or (nil? req-id) (str/starts-with? (str (get raw-req "method")) "notifications/"))
      {:ok? true :action :ignore-notification :diagnostics []}

      (and (= t-mode :broadcast-channel)
           (true? (:require-scoped-bc-reply? pol))
           (nil? (:reply-channel env-res)))
      (reject-decision req-id :mcp-bridge-unscoped-reply-rejected -32600
                       "BroadcastChannel request requires a scoped reply_channel"
                       :mcp-bridge-unscoped-reply-rejected)

      :else
      (let [method (str (or (get raw-req "method") ""))]
        (attach-bc-scope
         (if-not (contains? bridge-allowed-rpc-methods method)
           (reject-decision req-id :mcp-bridge-method-not-allowed -32601
                            (str "Method not permitted across app bridge: " method)
                            :mcp-bridge-method-not-allowed
                            {:method method})
           (cond
             (= "tools/list" method)
             {:ok? true
              :action :direct-response
              :safety :read-only
              :rpc-response {"jsonrpc" "2.0"
                             "id" req-id
                             "result" {"tools" (filter-manifest-tools pol)}}
              :diagnostics []}

             (not= "tools/call" method)
             {:ok? true
              :action :execute-rpc
              :safety :read-only
              :rpc-req raw-req
              :diagnostics []}

             :else
             (let [params (stringify-keys-shallow (get raw-req "params"))
                   tool-name (str (or (get params "name") ""))
                   raw-args (stringify-keys-shallow (get params "arguments"))
                   cls (classify-tool-call tool-name raw-args)
                   cmd-map (:cmd-map cls)
                   target-subnet (or (get raw-args "subnet_id")
                                     (get cmd-map "subnet_id")
                                     (get raw-args "subnet"))
                   force-peek? (or (contains? #{"bitecho_inbox" "bitecho_wait"} tool-name)
                                   (and (= tool-name "bitecho_ctl")
                                        (contains? #{"inbox" "wait" "wait-event"} (:cmd cls))))]
               (cond
                 (not (:ok? cls))
                 (reject-decision req-id :unknown-mcp-tool -32602
                                  (or (:error cls) "Unknown MCP tool")
                                  :unknown-mcp-tool
                                  {:tool tool-name})

                 (= :forbidden (:safety cls))
                 (reject-decision req-id :mcp-bridge-forbidden-command -32003
                                  (str "Command forbidden in app bridge: " (:cmd cls))
                                  :mcp-bridge-forbidden-command
                                  {:tool tool-name :cmd (:cmd cls)})

                 (and allowed-tools (not (contains? allowed-tools tool-name)))
                 (reject-decision req-id :mcp-bridge-tool-not-permitted -32001
                                  (str "Tool not in app manifest allowlist: " tool-name)
                                  :mcp-bridge-tool-not-permitted
                                  {:tool tool-name})

                 (and allowed-subnets
                      (string? target-subnet)
                      (not (str/blank? target-subnet))
                      (not (contains? allowed-subnets target-subnet)))
                 (reject-decision req-id :mcp-bridge-subnet-not-permitted -32001
                                  (str "Subnet not permitted by app manifest: " target-subnet)
                                  :mcp-bridge-subnet-not-permitted
                                  {:subnet-id target-subnet})

                 (= :read-only (:safety cls))
                 (let [patched-req (assoc-in raw-req ["params" "arguments"]
                                             (cond-> raw-args
                                               force-peek?
                                               (assoc "peek" true)

                                               (and force-peek? (= tool-name "bitecho_ctl"))
                                               (assoc "args" (assoc (stringify-keys-shallow (get raw-args "args"))
                                                                    "peek" true))))]
                   {:ok? true
                    :action :execute-rpc
                    :safety :read-only
                    :tool tool-name
                    :cmd (:cmd cls)
                    :cmd-map cmd-map
                    :rpc-req patched-req
                    :diagnostics []})

                   ;; Lumen M1 (SID-SMUGGLE) + Axiom L1: reject explicit session_id/to on peer-allowlisted bridged rpc/repl
                 (and (= tool-name "bitecho_ctl")
                      (contains? #{"rpc" "repl"} (:cmd cls))
                      (or (some? (:allowed-peers pol)) (some? (:app-origin pol)))
                      (let [nested (stringify-keys-shallow (get raw-args "args"))]
                        (boolean (some (fn [m]
                                         (some #(let [v (get m %)]
                                                  (and (some? v) (not (str/blank? (str v)))))
                                               ["session_id" "session-id" "to"]))
                                       [raw-args nested]))))
                 (reject-decision req-id :mcp-bridge-session-smuggle-rejected -32001
                                  "Explicit session_id/to not permitted on peer-allowlisted bridged RPC"
                                  :mcp-bridge-session-smuggle-rejected)

                 (and (= tool-name "bitecho_ctl")
                      (contains? #{"rpc" "repl"} (:cmd cls))
                      (or (some? (:allowed-peers pol)) (some? (:app-origin pol)))
                      (let [eff-peers (set (map #(str/lower-case (str/trim (str %))) (or (:allowed-peers pol) #{})))
                            nested (stringify-keys-shallow (get raw-args "args"))
                            nested-peer (get nested "peer")
                            top-peer (get raw-args "peer")
                            peer-raw (or nested-peer top-peer)
                            peer-norm (when (string? peer-raw) (str/lower-case (str/trim peer-raw)))
                            conflict? (and (some? nested-peer) (some? top-peer)
                                           (not= (str/lower-case (str/trim (str nested-peer)))
                                                 (str/lower-case (str/trim (str top-peer)))))]
                        (or conflict?
                            (nil? peer-norm)
                            (not (contains? eff-peers peer-norm)))))
                 (reject-decision req-id :mcp-bridge-peer-not-permitted -32001
                                  "Target peer not permitted by app manifest"
                                  :mcp-bridge-peer-not-permitted)

                 (and (= tool-name "bitecho_ctl")
                      (contains? #{"rpc" "repl"} (:cmd cls))
                      (or (some? (:allowed-ops pol)) (some? (:app-origin pol)))
                      (let [norm-op (fn [v]
                                      (when (some? v)
                                        (let [s (str/trim (str v))]
                                          (if (str/starts-with? s ":") (subs s 1) s))))
                            eff-ops (set (keep norm-op (or (:allowed-ops pol) #{})))
                            nested (stringify-keys-shallow (get raw-args "args"))
                            nested-op (norm-op (get nested "op"))
                            top-op (norm-op (get raw-args "op"))
                            op-conflict? (and (some? nested-op) (some? top-op) (not= nested-op top-op))
                            op-norm (if (= "repl" (:cmd cls))
                                      "sci-eval"
                                      (or nested-op top-op))]
                        (or op-conflict?
                            (nil? op-norm)
                            (not (contains? eff-ops op-norm)))))
                 (reject-decision req-id :mcp-bridge-op-not-permitted -32001
                                  "RPC operation not permitted by app manifest"
                                  :mcp-bridge-op-not-permitted)

                 (and (= :allow-with-confirm mutation-policy)
                      (or (not= t-mode :broadcast-channel)
                          (boolean (:allow-broadcast-channel-mutations? pol))))
                 (let [is-bridged-rpc? (and (= tool-name "bitecho_ctl")
                                            (contains? #{"rpc" "repl"} (:cmd cls)))
                       patched-req (if (and is-bridged-rpc?
                                            (or (:app-origin pol) (:app-cid pol) (:capability-scope pol)
                                                (some? (:allowed-peers pol))))
                                     (let [nested (-> (stringify-keys-shallow (get raw-args "args"))
                                                      (dissoc "session_id" "session-id" "to"))
                                           clean-top (dissoc raw-args "app_origin" "app_cid" "capability_scope"
                                                             "peer" "session_id" "session-id" "to")
                                           peer-val (or (get nested "peer") (get raw-args "peer"))
                                           stamped (cond-> nested
                                                     (string? peer-val) (assoc "peer" (str/lower-case (str/trim peer-val)))
                                                     (:app-origin pol) (assoc "app_origin" (str (:app-origin pol)))
                                                     (:app-cid pol) (assoc "app_cid" (str (:app-cid pol)))
                                                     (:capability-scope pol) (assoc "capability_scope" (str (:capability-scope pol))))]
                                       (assoc-in raw-req ["params" "arguments"]
                                                 (assoc clean-top "args" stamped)))
                                     raw-req)
                       grant-key (when (and (:app-origin pol) (:app-cid pol))
                                   [(str (:app-origin pol)) (str (:app-cid pol))])]
                   (cond-> {:ok? true
                            :action :confirm-and-execute
                            :safety :mutating
                            :tool tool-name
                            :cmd (:cmd cls)
                            :cmd-map cmd-map
                            :rpc-req patched-req
                            :diagnostics []}
                     grant-key (assoc :grant-key grant-key)))

                 :else
                 (reject-decision req-id :mcp-bridge-mutation-denied -32001
                                  (str "Mutating tool blocked in read-only app bridge: " tool-name " (" (:cmd cls) ")")
                                  :mcp-bridge-mutation-denied
                                  {:tool tool-name :cmd (:cmd cls)})))))
         t-mode env-res)))))

;; =============================================================================
;; G-D2: Pure Browser MCP App Bridge Sanitizer, Planners & Attributed-App Policy
;; =============================================================================

(defn- safe-map-get
  "CLJS-safe map lookup that never throws `CompareError` on string-keyed `sorted-map`s."
  ([m k] (safe-map-get m k nil))
  ([m k not-found]
   (if-not (map? m)
     not-found
     (try (get m k not-found)
          (catch #?(:clj ClassCastException :cljs :default) _ not-found)))))

(defn sanitize-mcp-bridge-payload
  "Pure sanitizer for MCP JSON-RPC responses: redacts sensitive keys recursively via
   `sanitize-bridge-response` and also parses/sanitizes embedded JSON text items in
   `[\"result\" \"content\"]` via injected `parse-json-fn` and `write-json-fn`."
  [resp-clj parse-json-fn write-json-fn]
  (let [s1 (sanitize-bridge-response resp-clj)
        res-map (safe-map-get s1 "result")
        content (safe-map-get res-map "content")]
    (if-not (sequential? content)
      s1
      (assoc-in s1 ["result" "content"]
                (mapv (fn [item]
                        (if (and (map? item)
                                 (= "text" (safe-map-get item "type"))
                                 (string? (safe-map-get item "text"))
                                 (let [t (str/trim (safe-map-get item "text"))]
                                   (or (str/starts-with? t "{")
                                       (str/starts-with? t "["))))
                          (try
                            (let [parsed (parse-json-fn (safe-map-get item "text"))
                                  cleaned (sanitize-bridge-response parsed)]
                              (assoc item "text" (write-json-fn cleaned)))
                            (catch #?(:clj Exception :cljs :default) _ item))
                          item))
                      content)))))

(defn record-bridge-decision-stats
  "Pure reducer updating bridge stats counters and diagnostics from a bridge `decision`."
  [stats decision]
  (let [st1 (update (or stats {}) :requests (fnil inc 0))]
    (if (:ok? decision)
      (update st1 :allowed (fnil inc 0))
      (-> st1
          (update :denied (fnil inc 0))
          (update :diagnostics (fnil into []) (or (:diagnostics decision) []))))))

(defn plan-bridge-decision-action
  "Pure planner translating an `evaluate-bridge-request` decision into an execution plan:
   - `:ignore`
   - `:reply` (`:envelope` already wrapped and sanitized)
   - `:execute-rpc` (`:rpc-req`, `:req-id`)
   - `:deny` (`:req-id`, `:code`, `:message`)
   - `:confirm-and-execute` (`:req-id`, `:rpc-req`, `:confirm-payload`)"
  [decision has-confirm-fn? parse-json-fn write-json-fn]
  (case (:action decision)
    (:ignore-notification :ignore-response)
    {:plan :ignore}

    (:reject :direct-response)
    (if-let [resp (:rpc-response decision)]
      {:plan :reply
       :envelope (wrap-bridge-envelope (sanitize-mcp-bridge-payload resp parse-json-fn write-json-fn))}
      {:plan :ignore})

    :execute-rpc
    {:plan :execute-rpc
     :req-id (safe-map-get (:rpc-req decision) "id")
     :rpc-req (:rpc-req decision)}

    :confirm-and-execute
    (let [req-id (safe-map-get (:rpc-req decision) "id")]
      (if-not has-confirm-fn?
        {:plan :deny
         :req-id req-id
         :code -32002
         :message "User confirmation callback required for mutating MCP tool"}
        {:plan :confirm-and-execute
         :req-id req-id
         :rpc-req (:rpc-req decision)
         :confirm-payload {"tool" (:tool decision)
                           "cmd" (:cmd decision)
                           "cmdMap" (:cmd-map decision)
                           "rpcReq" (:rpc-req decision)}}))

    {:plan :ignore}))

(defn attributed-bc-envelope?
  "True iff `env-clj` is a same-origin attributed artifact-app BroadcastChannel envelope
   with a valid scoped reply channel."
  [env-clj src-origin self-origin]
  (let [reply-ch (safe-map-get env-clj "reply_channel")]
    (boolean
     (and (map? env-clj)
          (= mcp-bridge-channel (safe-map-get env-clj "channel"))
          (or (some? (safe-map-get env-clj "app_origin"))
              (some? (safe-map-get env-clj "app_cid")))
          (= src-origin self-origin)
          (valid-bc-reply-channel? reply-ch)))))

(defn build-bc-scoped-reply
  "Attaches optional `reply_channel` and `client_id` metadata onto a BroadcastChannel reply map."
  [msg-map reply-ch client-id]
  (cond-> msg-map
    reply-ch (assoc "reply_channel" reply-ch)
    client-id (assoc "client_id" client-id)))

(defn plan-attributed-bc-request
  "Pure planner for attributed artifact-app BroadcastChannel MCP requests.
   Performs shape validation, host identity check verification, caller-field stripping,
   scope classification, payment-field stripping, session-smuggling rejection, and
   effective RPC preparation.
   Returns one of:
   - `{:plan :ignore}`
   - `{:plan :deny :req-id ... :code ... :message ...}`
   - `{:plan :execute :req-id ... :eff-req ...}`
   - `{:plan :prompt-and-execute :req-id ... :eff-req ... :scope ... :modal-opts ...}`"
  [{:keys [env-clj verify-app-fn allowed-paid-plugin-ops prepare-rpc-fn]}]
  (let [raw-req (safe-map-get env-clj "payload")
        shape (artifact-browser/validate-attributed-bc-request raw-req)]
    (case (:action shape)
      :ignore {:plan :ignore}

      :reject
      {:plan :deny
       :req-id (when (map? raw-req) (safe-map-get raw-req "id"))
       :code (:code shape)
       :message (:message shape)}

      :ok
      (let [req-id (safe-map-get raw-req "id")
            app-origin (str (or (safe-map-get env-clj "app_origin") ""))
            app-cid (str (or (safe-map-get env-clj "app_cid") ""))
            id-chk (verify-app-fn app-origin app-cid)]
        (if-not (:ok? id-chk)
          {:plan :deny
           :req-id req-id
           :code -32003
           :message (str "App origin verification failed: " (name (:error id-chk)))}
          (let [method (str (or (safe-map-get raw-req "method") ""))
                raw-params (or (safe-map-get raw-req "params") {})
                stripped-res (artifact-browser/strip-caller-app-fields raw-params)]
            (if-not (:ok? stripped-res)
              {:plan :deny
               :req-id req-id
               :code -32003
               :message (name (:error stripped-res))}
              (let [params (:value stripped-res)
                    tool-name (str (or (safe-map-get params "name") ""))
                    raw-args (or (safe-map-get params "arguments") {})
                    scope (artifact-browser/classify-app-rpc-scope
                           method tool-name raw-args
                           {:allowed-paid-plugin-ops (or allowed-paid-plugin-ops #{})})
                    safe-params (if (and (not= :paid-mutation scope) (map? (safe-map-get params "arguments")))
                                  (assoc params "arguments" (artifact-browser/strip-payment-fields raw-args))
                                  params)
                    cmd (str (or (safe-map-get raw-args "cmd") ""))
                    nested-args (or (safe-map-get raw-args "args") {})
                    op (str (or (safe-map-get raw-args "op") (safe-map-get nested-args "op") ""))
                    peer (str (or (safe-map-get nested-args "peer") (safe-map-get raw-args "peer") ""))
                    sid-smuggle? (and (= tool-name "bitecho_ctl")
                                      (= cmd "rpc")
                                      (artifact-browser/contains-smuggled-session-key? raw-args))
                    eff-req (prepare-rpc-fn raw-req safe-params tool-name cmd id-chk)]
                (cond
                  sid-smuggle?
                  {:plan :deny
                   :req-id req-id
                   :code -32001
                   :message "Explicit session_id/to not permitted on bridged artifact RPC"}

                  (= :forbidden scope)
                  {:plan :deny
                   :req-id req-id
                   :code -32003
                   :message "Operation forbidden for artifact app"}

                  (= :public-read scope)
                  {:plan :execute
                   :req-id req-id
                   :eff-req eff-req}

                  (contains? #{:sensitive-read :mutation :paid-mutation} scope)
                  {:plan :prompt-and-execute
                   :req-id req-id
                   :eff-req eff-req
                   :scope scope
                   :modal-opts {:app-origin (:app-origin id-chk)
                                :cid (:cid id-chk)
                                :authority (:authority id-chk)
                                :scope scope
                                :tool tool-name
                                :paid-summary (when (= :paid-mutation scope)
                                                (artifact-browser/format-paid-mutation-confirm-summary raw-args))
                                :cmd cmd
                                :op op
                                :peer peer}}

                  :else
                  {:plan :deny
                   :req-id req-id
                   :code -32003
                   :message "Operation forbidden for artifact app"})))))))))

(defn validate-artifact-app-launch
  "Pure validation & mount-spec builder for `launchArtifactApp`."
  [{:keys [opts computed-cid]}]
  (let [m (if (map? opts) opts {})
        html-str (str (or (:html m) ""))
        claimed-cid (str/lower-case (str/trim (str (or (:cid m) ""))))
        cid-match? (and (not (str/blank? claimed-cid))
                        (= claimed-cid computed-cid))
        art-chk (if-not cid-match?
                  {:ok? false :error :artifact-cid-mismatch}
                  (validate-hosted-html-artifact
                   {:authority (or (:authority m) (:pubkey m))
                    :path (:path m)
                    :cid claimed-cid
                    :media-type (or (:mediaType m) (:media-type m) (:media_type m) "text/html")
                    :signature-verified? (boolean (or (:signatureVerified m) (:signature-verified? m)))
                    :html html-str}))]
    (if-not (:ok? art-chk)
      {:ok? false :error (:error art-chk)}
      {:ok? true
       :art-chk art-chk
       :wrapped-html (wrap-sandboxed-html-srcdoc html-str)})))

(defn build-artifact-app-mount-spec
  "Pure builder for `launchArtifactApp` mount options, iframe init message, and result extras."
  [opts art-chk mount-nonce]
  {:mount-opts (assoc opts
                      :sandboxedNullOrigin true
                      :appOrigin (:app-origin art-chk)
                      :appCid (:cid art-chk)
                      :mountNonce mount-nonce
                      :allowedPeers (or (:allowedPeers opts) (:allowed-peers opts) [])
                      :allowedOps (or (:allowedOps opts) (:allowed-ops opts) []))
   :init-message {"channel" mcp-bridge-channel
                  "type" "init"
                  "mount_nonce" mount-nonce
                  "app_origin" (:app-origin art-chk)
                  "app_cid" (:cid art-chk)}
   :result-extras {"appOrigin" (:app-origin art-chk)
                   "cid" (:cid art-chk)
                   "grantKey" (:grant-key art-chk)
                   "mountNonce" mount-nonce
                   "sandbox" "allow-scripts"}})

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
  (let [norm-cid (when (string? app-cid) (str/lower-case (str/trim app-cid)))
        parsed (artifact-browser/parse-app-origin app-origin)
        all-ptrs (when light-state (concat (vals (:artifact-pointers light-state)) (vals (:pointers light-state))))
        eff (match-ptr-fn parsed norm-cid all-ptrs cached verify-ptr-fn)]
    (artifact-browser/verify-app-grant-identity
     {:app-origin app-origin :app-cid norm-cid
      :pointer-authority (:authority eff) :pointer-path (:path eff)
      :pointer-target-cid (:target-cid eff) :pointer-sig-ok? (true? (:sig-ok? eff))})))
