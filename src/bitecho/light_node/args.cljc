(ns bitecho.light-node.args
  "Shared pure Sans-IO `.cljc` CLI argument parser for Bitecho light nodes
   (`BIP-037` Wave 6 §B / §A4 Shell Diet; Rules 2 & 6).
   Shared across Node.js (`bitecho.node-main`) and JVM (`bitecho.shell.light-node`)
   so both shells maintain 100% identical flag semantics with zero duplicated code."
  (:require [bitecho.config.flags :as flags]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.hub.common :as hub-common]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            #?@(:cljs [[bitecho.backup.core :as backup]
                       [bitecho.config :as config]
                       [bitecho.core.infra :as core-infra]
                       [bitecho.core.protocol.stun :as stun-proto]
                       [bitecho.crypto :as crypto]
                       [bitecho.crypto.key-provider :as kp]
                       [bitecho.fressian :as fressian]
                       [bitecho.fx :as fx]
                       [bitecho.hub.dispatch :as hub-dispatch]
                       [bitecho.hub.federation :as hub-fed]
                       [bitecho.light-node.conn :as conn-core]
                       [bitecho.light-node.runtime :as light-rt]
                       [bitecho.rpc.envelope-v2 :as env2]
                       [bitecho.shell.bootstrap-codec :as boot-codec]
                       [bitecho.shell.kernel-exec :as kernel-exec]
                       [bitecho.shell.light-node-shared :as ln-shared]
                       [bitecho.shell.runtime-adapter :as rt-adapter]
                       [bitecho.state.root :as state-root]
                       [bitecho.status.core :as status-core]
                       [bitecho.transport.rpc :as transport-rpc]
                       [datachannel.api :as api]
                       [datachannel.dtls :as dtls]
                       [goog.object :as gobj]])))

(defn extract-flag-value
  "Returns the token immediately following `flag` in `args` (or value after `flag=`),
   stopping at the `--` end-of-options sentinel, or `default-val`."
  [args flag default-val]
  (let [v (vec args)
        n (count v)
        eq-prefix (str flag "=")]
    (loop [i 0]
      (if (>= i n)
        default-val
        (let [t (nth v i)]
          (cond
            (= t "--") default-val
            (= t flag) (if (and (< (inc i) n) (not= (nth v (inc i)) "--")) (nth v (inc i)) default-val)
            (and (string? t) (str/starts-with? t eq-prefix)) (subs t (count eq-prefix))
            :else (recur (inc i))))))))

(def bool-cli-flags
  "Canonical set of boolean flags recognized by `parse-light-node-args` (`BIP-048` Wave 2 Patch 10)."
  #{"--help" "-h" "--mcp" "--no-poll" "--keep-alive-eof" "--foreground" "--no-stdio"
    "--daemon" "--autonomous" "--no-auto-sync" "--auto-sync" "--relay-only" "--sync" "--local-only"
    "--no-connect" "--connect" "--no-auto-register-home-set" "--auto-register-home-set"
    "--auto-update-force-http" "--enforce-deploy-quorum" "--reset-network-state"
    "--require-pqc-identity" "--require-pqc" "--turn-force-relay"
    "--ephemeral-keystore"
    "--envelope-v2-read"
    "--envelope-v2-pin-enforce" "--envelope-v2-pin-persist"
    "--revoke" "--enable-peer-devops-admin"
    "--enable-mealy-rpc" "--mealy-allow-unsandboxed"})

(defn parse-bool-flag-value
  "Pure strict parser for `--bool-flag=<val>` (`BIP-048` Wave 2 Patch 10 / Axiom+Prism M1).
   Accepts ONLY case/whitespace-insensitive `true` or `false`; returns `:invalid` for any
   other value (including empty string, `0`, `1`, `no`, `off`, or typos)."
  [raw-val]
  (let [s (str/lower-case (str/trim (str (or raw-val ""))))]
    (cond
      (= s "true") true
      (= s "false") false
      :else :invalid)))

(defn validate-bool-flag-values
  "Pure strict validator for `--bool=<val>` tokens before the `--` sentinel (`BIP-048` Wave 2 Patch 10).
   Skips value arguments of `schema/value-taking-cli-flags` (e.g. `--message \"--autonomous=foo\"`).
   Returns `{:ok? true :verb norm-verb}` or fail-closed `{:ok? false :error :invalid-bool-flag-value ...}`."
  [verb tokens]
  (let [norm-verb (if (schema/non-blank-str? verb)
                    (str/lower-case (str/trim verb))
                    "")
        toks (vec (map str (or tokens [])))
        n (count toks)
        invalid (loop [i 0
                       acc []]
                  (if (>= i n)
                    acc
                    (let [t (nth toks i)]
                      (cond
                        (= t "--")
                        acc

                        (and (str/includes? t "=")
                             (or (str/starts-with? t "--")
                                 (schema/single-dash-flag-token? t)))
                        (let [idx (str/index-of t "=")
                              flag-name (str/lower-case (subs t 0 idx))
                              raw-val (subs t (inc idx))]
                          (if (and (contains? bool-cli-flags flag-name)
                                   (= :invalid (parse-bool-flag-value raw-val)))
                            (recur (inc i) (conj acc t))
                            (recur (inc i) acc)))

                        (contains? schema/value-taking-cli-flags t)
                        (recur (+ i 2) acc)

                        :else
                        (recur (inc i) acc)))))
        invalid-distinct (vec (distinct invalid))]
    (if (empty? invalid-distinct)
      {:ok? true :verb norm-verb}
      {:ok? false
       :error :invalid-bool-flag-value
       :verb norm-verb
       :invalid-flags invalid-distinct
       :hint (str "Invalid boolean flag value(s) for '" norm-verb "': "
                  (str/join ", " invalid-distinct)
                  ". Boolean flags accept only '=true' or '=false'.")
       :diagnose {:fx/type :fx/diagnose
                  :reason :invalid-bool-flag-value
                  :verb norm-verb
                  :invalid-flags invalid-distinct}})))

(defn has-bool-flag?
  "Returns true iff boolean `flag` resolves to true in `args` before the `--` end-of-options
   sentinel (`BIP-048` Wave 2 Patch 10 + Wave 2.5 Patch 4 L2). Matches `flag` case-insensitively,
   uses last-wins precedence on duplicates, skips value arguments of `schema/value-taking-cli-flags`,
   and treats only literal `flag` or `flag=true` as true (invalid `flag=<val>` never parses true)."
  [args flag]
  (let [v (vec args)
        n (count v)
        norm-flag (str/lower-case (str flag))
        eq-prefix (str norm-flag "=")]
    (loop [i 0
           acc false]
      (if (>= i n)
        acc
        (let [t (nth v i)
              lt (when (string? t) (str/lower-case t))]
          (cond
            (= t "--") acc
            (= lt norm-flag) (recur (inc i) true)
            (and lt (str/starts-with? lt eq-prefix))
            (let [parsed (parse-bool-flag-value (subs t (count eq-prefix)))]
              (recur (inc i) (if (boolean? parsed) parsed false)))
            (and (string? t) (contains? schema/value-taking-cli-flags t))
            (recur (+ i 2) acc)
            :else (recur (inc i) acc)))))))

(defn- extract-non-empty-flag
  "Like `extract-flag-value`, but treats empty `--flag=` as absent and falls back to `default-val`."
  [args flag default-val]
  (or (not-empty (extract-flag-value args flag nil)) default-val))

(defn extract-long-flag
  "Extracts a long integer flag value from `args`, returning `default-val` if absent/invalid."
  [args flag default-val]
  (if-let [v (extract-flag-value args flag nil)]
    (schema/parse-long-safe v default-val)
    default-val))

(defn- default-process-env
  [k]
  #?(:clj (System/getenv (str k))
     :cljs (when (and (exists? js/process) (.-env js/process)) (aget (.-env js/process) k))))

(defn resolve-proxy-url
  "Pure helper resolving proxy URL from explicit flag or environment variables."
  ([explicit-proxy] (resolve-proxy-url explicit-proxy default-process-env))
  ([explicit-proxy getenv-fn]
   (or (when (and (string? explicit-proxy) (seq (str/trim explicit-proxy)))
         (str/trim explicit-proxy))
       (some (fn [env-var]
               (when-let [val (when getenv-fn (getenv-fn env-var))]
                 (when (seq (str/trim (str val)))
                   (str/trim (str val)))))
             ["HTTPS_PROXY" "https_proxy" "HTTP_PROXY" "http_proxy"]))))

(defn resolve-relay-url
  "Pure helper resolving relay URL from explicit flag or `BITECHO_RELAY_URL`
   environment variable, normalized via `relay/normalize-relay-base-url`."
  ([explicit-relay] (resolve-relay-url explicit-relay default-process-env))
  ([explicit-relay getenv-fn]
   (let [candidate (or (when (and (string? explicit-relay) (seq (str/trim explicit-relay)))
                         (str/trim explicit-relay))
                       (when-let [val (when getenv-fn (getenv-fn "BITECHO_RELAY_URL"))]
                         (when (seq (str/trim (str val)))
                           (str/trim (str val)))))]
     (when candidate
       (relay/normalize-relay-base-url candidate)))))

(defn- parse-csv-pubkey-set-flag
  [clean-args flag-name]
  (let [prefix (str flag-name "=")
        present? (boolean (some #(or (= % flag-name)
                                     (str/starts-with? (str %) prefix))
                                clean-args))
        raw (extract-flag-value clean-args flag-name nil)
        val (when present?
              (let [trimmed (str/trim (str (or raw "")))]
                (if (or (str/blank? trimmed) (= "none" (str/lower-case trimmed)))
                  #{}
                  (set (keep #(let [s (str/trim (str %))]
                                (when-not (str/blank? s)
                                  (str/lower-case s)))
                             (str/split trimmed #","))))))]
    {:present? present? :value val}))

(defn build-one-shot-cmd-map
  "Constructs a JSON command map from parsed CLI arguments by delegating to
   `bitecho.light-node.cli/build-cmd-map`, enriching platform file arguments
   (`--file`, `--spec-file`, `--claim-file`) via injected IO callbacks
   `{:parse-json fn :file-exists? fn :read-utf8! fn :read-hex! fn}`."
  [verb args {:keys [parse-json file-exists? read-utf8! read-hex!]}]
  (let [first-arg (first args)
        json-args (when (and parse-json (string? first-arg) (str/starts-with? (str/trim first-arg) "{"))
                    (parse-json first-arg))
        raw-map (cli/build-cmd-map verb args)
        cmd (get raw-map "cmd")
        file-arg (extract-flag-value args "--file" nil)
        spec-file (extract-flag-value args "--spec-file" nil)
        claim-file (extract-flag-value args "--claim-file" nil)
        exists? (fn [p] (and p file-exists? (file-exists? p)))
        read-str (fn [p] (when (and p read-utf8!) (read-utf8! p)))
        base-map
        (cond-> raw-map
          (and (= cmd "bip-submit") (nil? (get raw-map "spec_edn")) spec-file)
          (assoc "spec_edn" (read-str spec-file))

          (and (= cmd "bounty-settle") (nil? (get raw-map "claim_edn")) claim-file)
          (assoc "claim_edn" (read-str claim-file))

          (and (= cmd "bounty-settle")
               (nil? (get raw-map "deliverable"))
               (exists? (extract-flag-value args "--deliverable-file" nil)))
          (assoc "deliverable" (read-str (extract-flag-value args "--deliverable-file" nil)))

          (and (= cmd "bounty-settle")
               (nil? (get raw-map "traces"))
               (exists? (extract-flag-value args "--traces-file" nil)))
          (assoc "traces" (read-str (extract-flag-value args "--traces-file" nil)))

          (and (= cmd "artifact-put")
               (nil? (get raw-map "hex"))
               (nil? (get raw-map "text"))
               (exists? file-arg))
          (into (let [h (when read-hex! (read-hex! file-arg))]
                  (if h {"hex" h "data_hex" h} {})))

          (and (= cmd "storage-put")
               (nil? (get raw-map "data"))
               (nil? (get raw-map "text"))
               (nil? (get raw-map "data_hex"))
               (exists? file-arg))
          (assoc "data" (read-str file-arg))

          (and (= cmd "artifact-manifest-verify")
               (exists? file-arg))
          (assoc "manifest_json" (read-str file-arg))

          (and (contains? #{"web-release-publish" "web-release-rollback" "web-release-verify"} cmd)
               (exists? file-arg))
          (assoc "release_json" (read-str file-arg))

          (and (= cmd "import-poll") file-arg)
          (assoc "file_content" (or (read-str file-arg) ""))

          (and (contains? #{"import" "import-envelope"} cmd)
               (nil? (extract-flag-value args "--hex" nil))
               file-arg)
          (assoc "hex" (or (read-str file-arg) ""))

          (and (= cmd "import-state")
               (nil? (get raw-map "state_hex"))
               (exists? (or (get raw-map "in") file-arg)))
          (into (let [in-path (or (get raw-map "in") file-arg)
                      raw-content (str/trim (str (or (read-str in-path) "")))
                      parsed-in (when (and parse-json (str/starts-with? raw-content "{"))
                                  (parse-json raw-content))
                      extracted-hex (if (map? parsed-in)
                                      (or (get parsed-in "state_hex") (get parsed-in :state_hex))
                                      (when-not (str/blank? raw-content) raw-content))
                      extracted-sha (when (and (map? parsed-in) (nil? (get raw-map "sha256")))
                                      (or (get parsed-in "sha256") (get parsed-in :sha256)))]
                  (cond-> {}
                    (string? extracted-hex) (assoc "state_hex" extracted-hex)
                    (string? extracted-sha) (assoc "sha256" extracted-sha)))))]
    (if (map? json-args)
      (merge base-map json-args {"cmd" (get base-map "cmd")})
      base-map)))

(defn keep-alive-on-stdin-eof?
  "Pure predicate: returns true when `serve` should remain alive after STDIN EOF
   (`--keep-alive-eof`, `--foreground`, `--no-stdio`, or non-blank `--cmd-file`)."
  [opts]
  (boolean
   (or (:keep-alive-eof? opts)
       (:foreground? opts)
       (:no-stdio? opts)
       (and (string? (:cmd-file opts))
            (not (str/blank? (:cmd-file opts)))))))

(defn parse-light-node-args
  "Shared pure light-node CLI argument parser (`BIP-037` Wave 6 §B).
   Runtime shells supply `{:getenv fn :default-state-dir str :build-cmd-map-fn fn :default-verb str}`."
  [args {:keys [getenv default-state-dir build-cmd-map-fn default-verb]}]
  (let [clean-args (if (= (first args) "light-node") (vec (rest args)) (vec args))
        first-tok (first clean-args)
        top-sub (when (and (string? first-tok)
                           (or (str/starts-with? first-tok "--")
                               (schema/single-dash-flag-token? first-tok)))
                  (cli/extract-subverb-and-args clean-args))
        first-non-flag (if top-sub
                         (:subverb top-sub)
                         first-tok)
        help? (boolean (or (has-bool-flag? clean-args "--help")
                           (has-bool-flag? clean-args "-h")
                           (= first-non-flag "help")))
        help-verb (when help?
                    (if (= first-non-flag "help")
                      (let [after-help (rest (drop-while #(not= % "help") clean-args))
                            sub (:subverb (cli/extract-subverb-and-args after-help))]
                        (when (and (string? sub)
                                   (not (str/blank? sub))
                                   (not (str/starts-with? sub "-")))
                          sub))
                      (when (and (string? first-non-flag)
                                 (not (str/blank? first-non-flag))
                                 (not (str/starts-with? first-non-flag "-"))
                                 (not= first-non-flag "help"))
                        first-non-flag)))
        mcp? (boolean (or (has-bool-flag? clean-args "--mcp") (= first-non-flag "mcp")))
        verb (cond help? "help" mcp? "mcp" :else (or first-non-flag default-verb "get"))
        no-poll? (has-bool-flag? clean-args "--no-poll")
        ctl? (= verb "ctl")
        serve? (= verb "serve")
        events-out (extract-non-empty-flag clean-args "--events-out" nil)
        wait-file-tail? (and (= verb "wait") (some? events-out))
        keep-alive-eof? (has-bool-flag? clean-args "--keep-alive-eof")
        foreground? (has-bool-flag? clean-args "--foreground")
        no-stdio? (has-bool-flag? clean-args "--no-stdio")
        serve-daemon? (and serve? (has-bool-flag? clean-args "--daemon"))
        ctl-sub (when ctl?
                  (cli/extract-subverb-and-args (if top-sub
                                                  (:subargs top-sub)
                                                  (rest clean-args))))
        ctl-pre-args (when ctl?
                       (vec (concat (or (:pre-args top-sub) [])
                                    (or (:pre-args ctl-sub) []))))
        one-shot? (not (or help? mcp? ctl? serve? wait-file-tail? (and ctl? (= (:subverb ctl-sub) "ensure")) serve-daemon?))
        one-shot-cli-args (when one-shot?
                            (if top-sub
                              (vec (concat (or (:pre-args top-sub) []) (or (:subargs top-sub) [])))
                              (vec (rest clean-args))))
        ctl-ensure? (and ctl? (= (:subverb ctl-sub) "ensure"))
        default-bootstrap "https://bitecho.org/devnet/bootstrap.txt"
        state-dir (extract-non-empty-flag clean-args "--state-dir" default-state-dir)
        bootstrap-path (extract-non-empty-flag clean-args "--bootstrap" default-bootstrap)
        autonomous? (has-bool-flag? clean-args "--autonomous")
        no-auto-sync? (has-bool-flag? clean-args "--no-auto-sync")
        explicit-auto-sync? (has-bool-flag? clean-args "--auto-sync")
        auto-sync? (and (not no-auto-sync?) (or explicit-auto-sync? serve?))
        relay-only? (has-bool-flag? clean-args "--relay-only")
        sync? (has-bool-flag? clean-args "--sync")
        connect? (cond
                   (has-bool-flag? clean-args "--no-connect") false
                   (has-bool-flag? clean-args "--connect") true
                   :else nil)
        sync-interval-ms (extract-long-flag clean-args "--sync-interval-ms" (when auto-sync? 15000))
        no-auto-reg? (has-bool-flag? clean-args "--no-auto-register-home-set")
        explicit-auto-reg? (has-bool-flag? clean-args "--auto-register-home-set")
        auto-register-home-set? (and (not no-auto-reg?) (or explicit-auto-reg? (and serve? autonomous?)))
        home-set-price (extract-long-flag clean-args "--price" (when auto-register-home-set? 10))
        control-port (extract-long-flag clean-args "--control-port" (if serve? 5020 nil))
        mcp-port (extract-long-flag clean-args "--mcp-port" nil)
        mcp-host (extract-non-empty-flag clean-args "--mcp-host" nil)
        raw-skew (extract-long-flag clean-args "--max-epoch-skew" nil)
        max-epoch-skew (when raw-skew (max 1 (long raw-skew)))
        cmd-file (extract-non-empty-flag clean-args "--cmd-file" nil)
        wait-types-raw (extract-non-empty-flag clean-args "--types" nil)
        wait-types (when wait-types-raw
                     (let [s (into #{} (comp (map str/trim) (remove str/blank?))
                                   (str/split wait-types-raw #","))]
                       (when (seq s) s)))
        wait-until-event (extract-non-empty-flag clean-args "--until-event" nil)
        wait-cursor (extract-long-flag clean-args "--cursor" nil)
        wait-session-id (or (extract-non-empty-flag clean-args "--session-id" nil)
                            (extract-non-empty-flag clean-args "--session" nil))
        min-seq (extract-long-flag clean-args "--min-seq" nil)
        min-broadcast-seq (extract-long-flag clean-args "--min-broadcast-seq" nil)
        min-balance (extract-long-flag clean-args "--min-balance" nil)
        after-ts (extract-long-flag clean-args "--after-ts" nil)
        transport-str (extract-non-empty-flag clean-args "--transport" "udp")
        transport (case (str/lower-case transport-str)
                    "tcp" :tcp
                    "connect" :connect
                    :udp)
        timeout-ms (extract-long-flag clean-args "--timeout-ms" nil)
        ingress-tcp-port (extract-long-flag clean-args "--ingress-tcp-port" nil)
        p2p-udp-port (extract-long-flag clean-args "--p2p-udp-port" nil)
        p2p-ring-peers (extract-non-empty-flag clean-args "--p2p-ring-peers" nil)
        stun-servers (extract-non-empty-flag clean-args "--stun-servers" nil)
        proxy-cli (extract-non-empty-flag clean-args "--proxy" nil)
        proxy-url (resolve-proxy-url proxy-cli getenv)
        pin-version (extract-non-empty-flag clean-args "--pin-version" nil)
        auto-update-pointer (extract-non-empty-flag clean-args "--auto-update-pointer" nil)
        auto-update-interval-ms (extract-long-flag clean-args "--auto-update-interval-ms" nil)
        auto-update-force-http? (has-bool-flag? clean-args "--auto-update-force-http")
        deploy-crl-url (extract-non-empty-flag clean-args "--deploy-crl-url" nil)
        revoked-deploy-auths (parse-csv-pubkey-set-flag clean-args "--revoked-deploy-authorities")
        min-config-seq-floor (extract-long-flag clean-args "--min-config-seq-floor" nil)
        enforce-deploy-quorum? (has-bool-flag? clean-args "--enforce-deploy-quorum")
        raw-deploy-channel (extract-flag-value clean-args "--deploy-channel" nil)
        deploy-channel (when (schema/non-blank-str? raw-deploy-channel)
                         (let [k (keyword (str/lower-case (str/trim raw-deploy-channel)))]
                           (when (contains? #{:canary :active :root} k) k)))
        deploy-grace-until-epoch (extract-long-flag clean-args "--deploy-grace-until-epoch" nil)
        max-config-seq-floor-jump (extract-long-flag clean-args "--max-config-seq-floor-jump" nil)
        cold-root-recovery-cid (extract-non-empty-flag clean-args "--cold-root-recovery-cid" nil)
        network-genesis-cid (extract-non-empty-flag clean-args "--network-genesis-cid" nil)
        lkg-recovery? (has-bool-flag? clean-args "--lkg-recovery")
        max-cache-bytes (extract-long-flag clean-args "--max-cache-bytes" nil)
        min-free-disk-bytes (extract-long-flag clean-args "--min-free-disk-bytes" nil)
        min-free-disk-pct (extract-long-flag clean-args "--min-free-disk-pct" nil)
        max-events-log-bytes (extract-long-flag clean-args "--max-events-log-bytes" nil)
        state-save-warn-ms (extract-long-flag clean-args "--state-save-warn-ms" nil)
        ctl-warn-ms (extract-long-flag clean-args "--ctl-warn-ms" nil)
        event-loop-lag-warn-ms (extract-long-flag clean-args "--event-loop-lag-warn-ms" nil)
        snapshot-encode-warn-ms (extract-long-flag clean-args "--snapshot-encode-warn-ms" nil)
        deploy-auths (parse-csv-pubkey-set-flag clean-args "--trusted-deploy-authorities")
        dir-pubkeys (parse-csv-pubkey-set-flag clean-args "--trusted-directory-pubkeys")
        relay-urls-raw (cli/extract-relay-urls clean-args)
        relay-urls (when (seq relay-urls-raw)
                     (vec (keep relay/normalize-valid-relay-url relay-urls-raw)))
        relay-cli (or (extract-non-empty-flag clean-args "--relay-url" nil)
                      (first relay-urls))
        relay-url (resolve-relay-url relay-cli getenv)
        subnet-id (extract-non-empty-flag clean-args "--subnet-id" nil)
        subscribe-subnets (or (extract-flag-value clean-args "--subscribe-subnets" nil)
                              (extract-flag-value clean-args "--subnets" nil))
        keystore-passphrase-file (or (extract-non-empty-flag clean-args "--keystore-passphrase-file" nil)
                                     (extract-non-empty-flag clean-args "--passphrase-file" nil))
        ephemeral-keystore? (has-bool-flag? clean-args "--ephemeral-keystore")
        backup-slot (extract-non-empty-flag clean-args "--slot" nil)
        reset-network-state? (has-bool-flag? clean-args "--reset-network-state")
        principal-id (extract-non-empty-flag clean-args "--principal-id" nil)
        sig-alg (extract-non-empty-flag clean-args "--sig-alg" nil)
        require-pqc-identity? (has-bool-flag? clean-args "--require-pqc-identity")
        require-pqc? (has-bool-flag? clean-args "--require-pqc")
        env2-flags (flags/parse-envelope-v2-flags clean-args)
        trusted-dac-anchors-spec (flags/parse-trusted-dac-anchors-arg clean-args)
        trusted-dac-anchors (when (= :set (:action trusted-dac-anchors-spec))
                              (set (map #(or (hub-common/normalize-pubkey-hex %) %)
                                        (:anchors trusted-dac-anchors-spec))))
        turn-server (extract-non-empty-flag clean-args "--turn-server" nil)
        turn-username (extract-non-empty-flag clean-args "--turn-username" nil)
        turn-password (extract-non-empty-flag clean-args "--turn-password" nil)
        turn-realm (extract-non-empty-flag clean-args "--turn-realm" nil)
        turn-force-relay? (has-bool-flag? clean-args "--turn-force-relay")
        enable-peer-devops-admin? (has-bool-flag? clean-args "--enable-peer-devops-admin")
        enable-plugin-rpc? (has-bool-flag? clean-args "--enable-plugin-rpc")
        plugin-allow-describe? (has-bool-flag? clean-args "--plugin-allow-describe")
        enable-mealy-rpc? (has-bool-flag? clean-args "--enable-mealy-rpc")
        mealy-allow-unsandboxed? (has-bool-flag? clean-args "--mealy-allow-unsandboxed")
        mealy-workspace-roots-raw (extract-non-empty-flag clean-args "--mealy-workspace-roots" nil)
        mealy-workspace-roots (when mealy-workspace-roots-raw
                                (->> (str/split mealy-workspace-roots-raw #",")
                                     (map str/trim)
                                     (remove str/blank?)
                                     vec))
        mealy-dev-members-raw (extract-non-empty-flag clean-args "--mealy-dev-members" nil)
        mealy-dev-members (when mealy-dev-members-raw
                            (->> (str/split mealy-dev-members-raw #",")
                                 (map str/trim)
                                 (remove str/blank?)
                                 vec))
        turn-config (when (or turn-server turn-username turn-password turn-realm turn-force-relay?)
                      (let [[h p] (when turn-server (str/split turn-server #":" 2))]
                        {:server-host (or h "127.0.0.1")
                         :server-port (if (and p (seq p)) (schema/parse-long-safe p 3478) 3478)
                         :username turn-username
                         :password turn-password
                         :realm turn-realm
                         :force-relay? turn-force-relay?}))
        top-verb-check (when-not (or help? mcp?)
                         (cli/validate-top-level-cli-verb verb))
        invalid-top-verb? (and (map? top-verb-check) (false? (:ok? top-verb-check)))
        base-mode (cond
                    help? :help
                    mcp? :mcp
                    (or ctl-ensure? serve-daemon?) :daemon
                    ctl? :ctl
                    serve? :serve
                    wait-file-tail? :wait-event
                    :else :one-shot)
        mode-flag-check (when (and (not invalid-top-verb?)
                                   (contains? #{:serve :mcp :wait-event :daemon} base-mode))
                          (schema/validate-ctl-flags (or verb (name base-mode)) clean-args))
        unknown-flags? (and (map? mode-flag-check) (false? (:ok? mode-flag-check)))
        bool-flag-check (when (and (not help?) (not invalid-top-verb?) (not unknown-flags?))
                          (validate-bool-flag-values (or verb (name base-mode)) clean-args))
        invalid-bools? (and (map? bool-flag-check) (false? (:ok? bool-flag-check)))
        invalid-env2? (and (not help?) (not invalid-top-verb?) (not unknown-flags?) (not invalid-bools?)
                           (false? (:ok? env2-flags)))
        invalid-flags? (or invalid-top-verb? unknown-flags? invalid-bools? invalid-env2?)
        eff-mode (if invalid-flags? :invalid-cli-flags base-mode)]
    (cond-> {:mode eff-mode
             :verb verb
             :state-dir state-dir
             :bootstrap bootstrap-path
             :autonomous? autonomous?
             :auto-sync? (boolean auto-sync?)
             :auto-register-home-set? (boolean auto-register-home-set?)
             :keep-alive-eof? keep-alive-eof?
             :foreground? foreground?
             :no-stdio? no-stdio?
             :transport transport
             :cmd-map (let [m (when-not (or invalid-top-verb? help? mcp? ctl? serve? wait-file-tail? ctl-ensure? serve-daemon?)
                                ((or build-cmd-map-fn cli/build-cmd-map)
                                 verb
                                 (if (and (string? first-tok) (str/starts-with? first-tok "--"))
                                   (:subargs (cli/extract-subverb-and-args clean-args))
                                   (rest clean-args))))]
                        (cond-> m
                          (and subnet-id (nil? (get m "subnet_id"))) (assoc "subnet_id" subnet-id)))}
      help-verb (assoc :help-verb help-verb)
      invalid-top-verb? (assoc :cli-flag-error
                               (cond-> {"ok" false
                                        "error" (name (:error top-verb-check))
                                        "verb" (:verb top-verb-check)
                                        "canonical_verbs" (:canonical-verbs top-verb-check)
                                        "hint" (:hint top-verb-check)
                                        "diagnose" (name (:error top-verb-check))}
                                 (:canonical-replacement top-verb-check)
                                 (assoc "canonical_replacement" (:canonical-replacement top-verb-check)
                                        "replacement" (:canonical-replacement top-verb-check)
                                        "ctl_alternative" (:ctl-alternative top-verb-check))))
      unknown-flags? (assoc :cli-flag-error {"ok" false
                                             "error" "unknown-cli-flag"
                                             "verb" (:verb mode-flag-check)
                                             "unknown_flags" (:unknown-flags mode-flag-check)
                                             "valid_flags" (:valid-flags mode-flag-check)
                                             "hint" (:hint mode-flag-check)})
      invalid-bools? (assoc :cli-flag-error {"ok" false
                                             "error" "invalid-bool-flag-value"
                                             "verb" (:verb bool-flag-check)
                                             "invalid_flags" (:invalid-flags bool-flag-check)
                                             "hint" (:hint bool-flag-check)})
      invalid-env2? (assoc :cli-flag-error {"ok" false
                                            "error" "invalid-envelope-v2-flag"
                                            "verb" (or verb (name base-mode))
                                            "flag" (:flag env2-flags)
                                            "value" (:value env2-flags)
                                            "hint" (str "Invalid Envelope v2 flag value for "
                                                        (:flag env2-flags) ": " (pr-str (:value env2-flags)))})
      no-poll? (assoc :no-poll? true)
      relay-only? (assoc :relay-only? true)
      control-port (assoc :control-port control-port)
      (some? mcp-port) (assoc :mcp-port mcp-port)
      mcp-host (assoc :mcp-host mcp-host)
      max-epoch-skew (assoc :max-epoch-skew max-epoch-skew)
      max-cache-bytes (assoc :max-cache-bytes max-cache-bytes)
      min-free-disk-bytes (assoc :min-free-disk-bytes min-free-disk-bytes)
      min-free-disk-pct (assoc :min-free-disk-pct min-free-disk-pct)
      max-events-log-bytes (assoc :max-events-log-bytes max-events-log-bytes)
      state-save-warn-ms (assoc :state-save-warn-ms state-save-warn-ms)
      ctl-warn-ms (assoc :ctl-warn-ms ctl-warn-ms)
      event-loop-lag-warn-ms (assoc :event-loop-lag-warn-ms event-loop-lag-warn-ms)
      snapshot-encode-warn-ms (assoc :snapshot-encode-warn-ms snapshot-encode-warn-ms)
      (or ctl-ensure? serve-daemon?)
      (assoc :daemon-action (cond
                              serve-daemon? "start"
                              ctl-ensure? "ensure"
                              :else "start")
             :daemon-args (cond
                            ctl-ensure? (or (:subargs ctl-sub) [])
                            :else [])
             :raw-args clean-args)
      ctl? (assoc :ctl-subverb (:subverb ctl-sub)
                  :ctl-pre-args (or ctl-pre-args [])
                  :ctl-args (or (:subargs ctl-sub) [])
                  :ctl-from-cmd-file? (boolean (and (nil? (:subverb ctl-sub))
                                                    (string? cmd-file)
                                                    (not (str/blank? cmd-file)))))
      one-shot? (assoc :cli-args (or one-shot-cli-args []))
      sync-interval-ms (assoc :sync-interval-ms sync-interval-ms)
      home-set-price (assoc :home-set-price home-set-price)
      cmd-file (assoc :cmd-file cmd-file)
      events-out (assoc :events-out events-out)
      wait-types (assoc :types wait-types)
      wait-until-event (assoc :until-event wait-until-event)
      (some? wait-cursor) (assoc :cursor wait-cursor)
      wait-session-id (assoc :session-id wait-session-id)
      min-seq (assoc :min-seq min-seq)
      min-broadcast-seq (assoc :min-broadcast-seq min-broadcast-seq)
      min-balance (assoc :min-balance min-balance)
      after-ts (assoc :after-ts after-ts)
      cold-root-recovery-cid (assoc :cold-root-recovery-cid cold-root-recovery-cid)
      network-genesis-cid (assoc :network-genesis-cid network-genesis-cid)
      lkg-recovery? (assoc :lkg-recovery? true)
      subnet-id (assoc :subnet-id subnet-id)
      (some? subscribe-subnets) (assoc :subscribe-subnets subscribe-subnets)
      keystore-passphrase-file (assoc :keystore-passphrase-file keystore-passphrase-file)
      ephemeral-keystore? (assoc :ephemeral-keystore? true)
      backup-slot (assoc :slot backup-slot)
      reset-network-state? (assoc :reset-network-state? true)
      principal-id (assoc :principal-id principal-id)
      sig-alg (assoc :sig-alg sig-alg)
      require-pqc-identity? (assoc :require-pqc-identity? true)
      require-pqc? (assoc :require-pqc? true)
      true (assoc :envelope-v2-read? (boolean (:envelope-v2-read? env2-flags))
                  :envelope-v2-emit? (boolean (:envelope-v2-emit? env2-flags))
                  :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? env2-flags))
                  :envelope-v2-explicit-cli-keys
                  (into #{}
                        (keep (fn [[flag k]]
                                (when (some #(or (= % flag) (str/starts-with? (str %) (str flag "="))) clean-args)
                                  k)))
                        [["--envelope-v2-read" :envelope-v2-read?]
                         ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?]]))
      (false? (:ok? env2-flags)) (assoc :envelope-v2-flag-error env2-flags)
      timeout-ms (assoc :timeout-ms timeout-ms)
      ingress-tcp-port (assoc :ingress-tcp-port (int ingress-tcp-port))
      p2p-udp-port (assoc :p2p-udp-port (int p2p-udp-port))
      p2p-ring-peers (assoc :p2p-ring-peers p2p-ring-peers)
      stun-servers (assoc :stun-servers stun-servers)
      (seq trusted-dac-anchors) (assoc :trusted-dac-anchors trusted-dac-anchors)
      trusted-dac-anchors-spec (assoc :trusted-dac-anchors-spec trusted-dac-anchors-spec)
      (:present? deploy-auths) (assoc :trusted-deploy-authorities (:value deploy-auths))
      (:present? dir-pubkeys) (assoc :trusted-directory-pubkeys (:value dir-pubkeys))
      (some? sync?) (assoc :sync? sync?)
      (some? connect?) (assoc :connect? connect?)
      proxy-url (assoc :proxy proxy-url)
      pin-version (assoc :pin-version pin-version)
      auto-update-pointer (assoc :auto-update-pointer auto-update-pointer)
      auto-update-interval-ms (assoc :auto-update-interval-ms auto-update-interval-ms)
      auto-update-force-http? (assoc :auto-update-force-http? true)
      deploy-crl-url (assoc :deploy-crl-url deploy-crl-url)
      (:present? revoked-deploy-auths) (assoc :revoked-deploy-authorities (:value revoked-deploy-auths))
      (some? min-config-seq-floor) (assoc :min-config-seq-floor min-config-seq-floor)
      enforce-deploy-quorum? (assoc :enforce-deploy-quorum? true)
      deploy-channel (assoc :deploy-channel deploy-channel)
      (some? deploy-grace-until-epoch) (assoc :deploy-grace-until-epoch deploy-grace-until-epoch)
      (some? max-config-seq-floor-jump) (assoc :max-config-seq-floor-jump max-config-seq-floor-jump)
      relay-url (assoc :relay-url relay-url)
      (seq relay-urls) (assoc :relay-urls relay-urls)
      turn-config (assoc :turn-config turn-config)
      enable-peer-devops-admin? (assoc :enable-peer-devops-admin? true)
      enable-plugin-rpc? (assoc :enable-plugin-rpc? true)
      plugin-allow-describe? (assoc :plugin-allow-describe? true)
      enable-mealy-rpc? (assoc :enable-mealy-rpc? true)
      mealy-allow-unsandboxed? (assoc :mealy-allow-unsandboxed? true)
      (seq mealy-workspace-roots) (assoc :mealy-workspace-roots mealy-workspace-roots)
      (seq mealy-dev-members) (assoc :mealy-dev-members mealy-dev-members))))

#?(:cljs
   (do
     (declare http-post-bytes-detailed!)
     (def node-fs "Internal helper." (js/require "node:fs"))

     (def node-fsp "Internal helper." (.-promises node-fs))

     (def node-path "Internal helper." (js/require "node:path"))

     (def node-os "Internal helper." (js/require "node:os"))

     (def node-http "Internal helper." (js/require "node:http"))

     (def node-https "Internal helper." (js/require "node:https"))

     (def ^:private node-tls (js/require "node:tls"))

     (def node-readline "Internal helper." (js/require "node:readline"))

     (def node-crypto "Internal helper." (js/require "node:crypto"))

     (def ^:private node-dgram (js/require "node:dgram"))

     (def node-child-process "Internal helper." (js/require "node:child_process"))

     (def ^:private node-v8 (try (js/require "node:v8") (catch :default _ nil)))

     (def inc0 "Internal helper." (fnil inc 0))

     (defn node-err-json!
       "Internal helper."
       [m]
       (.write (.-stderr js/process) (str (.stringify js/JSON (clj->js m)) "\n")))

     (defn env-pos-int
       "Internal helper."
       [k default-v]
       (let [p (js/parseInt (or (aget (.-env js/process) k) "0") 10)]
         (if (and (not (js/isNaN p)) (> (long p) 0)) (long p) default-v)))

     (defn- node-buf->u8
       [^js b]
       (js/Uint8Array. (.-buffer b) (.-byteOffset b) (.-byteLength b)))

     (defn cas!
       "Single-threaded JS compare-and-set! that works uniformly on atoms, cursors, and IO cells."
       [ref old-val new-val]
       (if (= @ref old-val)
         (do (reset! ref new-val) true)
         false))

     (defn sample-light-heap-spaces "Internal helper." [] (rt-adapter/sample-v8-heap-spaces node-v8 true))

     (defn measure-light-ab-bytes-dedup "Internal helper." [seen-bufs roots] (rt-adapter/measure-ab-bytes-dedup seen-bufs roots 15000))

     (defn parse-bootstrap-edn
       "Parses a `bootstrap.edn` string or map into a validated descriptor map."
       [edn-or-map]
       (boot-codec/parse-bootstrap-edn edn-or-map {:default-bitecho-relay? true}))

     (defn parse-bootstrap-txt
       "Parses a `bootstrap.txt` descriptor string into a validated descriptor map."
       [txt-str]
       (boot-codec/parse-bootstrap-txt txt-str {:default-bitecho-relay? true}))

     (defn http-get-string!
       "Fetches `url-str` over HTTP/HTTPS with a timeout and optional headers map, invoking `(cb body-or-nil)`."
       ([url-str timeout-ms cb]
        (http-get-string! url-str timeout-ms nil cb))
       ([url-str timeout-ms headers cb]
        (let [settled? (rt-adapter/make-io-cell false)
              done! (fn [res]
                      (when (cas! settled? false true)
                        (cb res)))]
          (try
            (let [client (if (str/starts-with? (str/lower-case url-str) "https://")
                           node-https
                           node-http)
                  req-opts (if (seq headers)
                             #js {:timeout (or timeout-ms 4000) :headers (clj->js headers)}
                             #js {:timeout (or timeout-ms 4000)})
                  req (.get client url-str req-opts
                            (fn [res]
                              (if (not= 200 (.-statusCode res))
                                (do (.resume res) (done! nil))
                                (let [chunks #js []]
                                  (.on res "data" (fn [c] (.push chunks c)))
                                  (.on res "end" (fn []
                                                   (let [buf (js/Buffer.concat chunks)]
                                                     (done! (.toString buf "utf8")))))
                                  (.on res "error" (fn [_] (done! nil)))))))]
              (.on req "timeout" (fn [] (.destroy req) (done! nil)))
              (.on req "error" (fn [_] (done! nil)))
             ;; BIP-026 S6.3 (B11): Defensive .once socket ECONNRESET guard (no keep-alive listener leak)
              (.once req "socket"
                     (fn [sock]
                       (when sock
                         (.once sock "error" (fn [_] (done! nil)))))))
            (catch :default _
              (done! nil))))))

     (defn- destroy-quiet!
       [s]
       (when s (try (.destroy ^js s) (catch :default _ nil))))

     (defn- open-https-proxy-tls-socket!
       "Opens an HTTP CONNECT tunnel through `proxy-url-str` to `target-host`:`target-port`
        and upgrades the socket via `node:tls`, invoking `(cb tls-socket-or-nil err-or-nil)`."
       [proxy-url-str target-host target-port timeout-ms cb]
       (try
         (let [proxy-u (js/URL. (if (re-find #"^https?://" proxy-url-str)
                                  proxy-url-str
                                  (str "http://" proxy-url-str)))
               p-host (.-hostname proxy-u)
               p-port (int (or (not-empty (str (.-port proxy-u))) 3128))
               p-user (not-empty (str (.-username proxy-u)))
               p-pass (not-empty (str (.-password proxy-u)))
               auth-hdr (when (or p-user p-pass)
                          (let [u (js/decodeURIComponent (or p-user ""))
                                p (js/decodeURIComponent (or p-pass ""))
                                b64 (.toString (.from (.-Buffer js/globalThis) (str u ":" p) "utf8") "base64")]
                            (str "Basic " b64)))
               req-headers (if auth-hdr
                             #js {"Host" (str target-host ":" target-port)
                                  "Proxy-Authorization" auth-hdr}
                             #js {"Host" (str target-host ":" target-port)})
               settled? (rt-adapter/make-io-cell false)
               eff-timeout (or timeout-ms 5000)
               done! (fn [tls-sock err]
                       (if (cas! settled? false true)
                         (cb tls-sock err)
                         ;; Late settlement race after timeout/error: destroy leaked socket immediately
                         (destroy-quiet! tls-sock)))
               connect-req (.request node-http
                                     #js {:hostname p-host
                                          :port p-port
                                          :method "CONNECT"
                                          :path (str target-host ":" target-port)
                                          :headers req-headers
                                          :timeout eff-timeout})]
           (.on connect-req "connect"
                (fn [res sock _head]
                  (cond
                    @settled?
                    (destroy-quiet! sock)

                    (not= 200 (.-statusCode res))
                    (do (destroy-quiet! sock)
                        (done! nil (str "proxy-connect-status-" (.-statusCode res))))

                    :else
                    (try
                      (let [tls-sock (.connect node-tls #js {:socket sock :servername target-host})]
                        ;; Bound TLS handshake duration so stalled proxy tunnels cannot leak FDs
                        (.setTimeout tls-sock eff-timeout
                                     (fn []
                                       (destroy-quiet! tls-sock)
                                       (destroy-quiet! sock)
                                       (done! nil "proxy-tls-timeout")))
                        ;; BIP-026 S6.3 (B11): .once error guard on proxy TLS socket
                        (.once tls-sock "error"
                               (fn [e]
                                 (destroy-quiet! tls-sock)
                                 (destroy-quiet! sock)
                                 (done! nil (str e))))
                        (.once tls-sock "secureConnect"
                               (fn []
                                 (try (.setTimeout tls-sock 0) (catch :default _ nil))
                                 (try (.setTimeout sock 0) (catch :default _ nil))
                                 (done! tls-sock nil))))
                      (catch :default e
                        (destroy-quiet! sock)
                        (done! nil (str e)))))))
           (.on connect-req "timeout" (fn [] (destroy-quiet! connect-req) (done! nil "proxy-connect-timeout")))
           (.on connect-req "error" (fn [e] (destroy-quiet! connect-req) (done! nil (str e))))
           (.end connect-req))
         (catch :default e
           (cb nil (str e)))))

     (defn- make-proxy-tls-agent
       "Returns a single-use `https.Agent` whose `createConnection` returns the
        pre-opened CONNECT `tls-sock` directly (Node 22 ignores `opts.createConnection`
        when `agent` is set/false) with `keepAlive: true` so CONNECT proxies do not
        half-close truncate mid-drain on >16 KiB responses; callers destroy `tls-sock` in `done!`."
       [tls-sock]
       (let [AgentCtor (.-Agent node-https)
             ag (new AgentCtor #js {:keepAlive true :maxSockets 1})]
         (gobj/set ag "createConnection" (fn [_ _] tls-sock))
         ag))

     (defn- parse-node-http-target
       [url-str proxy-override]
       (let [https? (str/starts-with? (str/lower-case url-str) "https://")
             ^js url-obj (js/URL. url-str)
             target-host (.-hostname url-obj)
             target-port (int (or (not-empty (str (.-port url-obj))) (if https? 443 80)))
             proxy-str (when (and https? (not= target-host "127.0.0.1") (not= target-host "localhost"))
                         (or proxy-override (resolve-proxy-url nil)))]
         {:https? https? :url-obj url-obj :target-host target-host :target-port target-port :proxy-str proxy-str}))

     (defn- run-with-proxy-tls!
       [proxy-str target-host target-port timeout-ms cell run! on-proxy-err!]
       (if proxy-str
         (open-https-proxy-tls-socket!
          proxy-str target-host target-port timeout-ms
          (fn [tls-sock err]
            (if tls-sock
              (if (:settled? @cell)
                (destroy-quiet! tls-sock)
                (do (swap! cell assoc :active-tls-sock tls-sock) (run! tls-sock)))
              (on-proxy-err! err))))
         (run! nil)))

     (defn- make-http-settler
       [cb on-settle!]
       (let [cell (rt-adapter/make-io-cell {:settled? false :active-tls-sock nil :total-timer nil :active-req nil})]
         {:cell cell
          :done! (fn [res]
                   (when (kernel-exec/swap-transition!
                          cell #(if (:settled? %) [% false] [(assoc % :settled? true) true]))
                     (when on-settle! (on-settle! cell))
                     (when-let [ts (:active-tls-sock @cell)]
                       (swap! cell assoc :active-tls-sock nil)
                       (destroy-quiet! ts))
                     (cb res)))}))

     (defn- coerce-node-buf
       [x]
       (let [Buf (.-Buffer js/globalThis)]
         (cond
           (.isBuffer Buf x) x
           (instance? js/Uint8Array x) (.from Buf (.-buffer x) (.-byteOffset x) (.-byteLength x))
           :else (.from Buf (str x) "utf8"))))

     (defn- build-node-http-opts
       [^js url-obj host port method timeout-ms]
       #js {:protocol (.-protocol url-obj)
            :hostname host
            :port port
            :path (str (.-pathname url-obj) (.-search url-obj))
            :method method
            :timeout timeout-ms})

     (defn- attach-proxy-tls-agent!
       [opts-obj tls-sock]
       (when tls-sock
         (set! (.-agent opts-obj) (make-proxy-tls-agent tls-sock))
         (let [h (or (.-headers opts-obj) #js {})]
           (aset h "Connection" "keep-alive")
           (set! (.-headers opts-obj) h))))

     (defn http-get-json!
       "Fetches `url-str` over HTTP/HTTPS with a timeout (tunneling via HTTPS_PROXY when present),
        reading body on any status code, parsing JSON, attaching `:status (.-statusCode res)`,
        and invoking `(cb parsed-map)`."
       ([url-str timeout-ms cb]
        (http-get-json! url-str nil timeout-ms cb))
       ([url-str headers timeout-ms cb]
        (let [{:keys [cell done!]} (make-http-settler cb nil)]
          (try
            (let [{:keys [https? url-obj target-host target-port proxy-str]} (parse-node-http-target url-str nil)
                  run-get! (fn [tls-sock]
                             (try
                               (let [client (if https? node-https node-http)
                                     opts-obj (build-node-http-opts url-obj target-host target-port "GET" (or timeout-ms 4000))
                                     _ (when (map? headers)
                                         (set! (.-headers opts-obj) (clj->js headers)))
                                     _ (attach-proxy-tls-agent! opts-obj tls-sock)
                                     req (.request client opts-obj
                                                   (fn [res]
                                                     (let [status-code (.-statusCode res)
                                                           ra-hdr (some-> (.-headers res) (gobj/get "retry-after"))
                                                           chunks #js []]
                                                       (.on res "data" (fn [c] (.push chunks c)))
                                                       (.on res "end" (fn []
                                                                        (try
                                                                          (let [buf (js/Buffer.concat chunks)
                                                                                txt (.toString buf "utf8")
                                                                                parsed (try (js->clj (js/JSON.parse txt)) (catch :default _ nil))]
                                                                            (done! (cond-> (if (map? parsed)
                                                                                             (assoc parsed :status status-code)
                                                                                             {:status status-code :raw-body txt})
                                                                                     ra-hdr (assoc :retry_after ra-hdr))))
                                                                          (catch :default _
                                                                            (done! (cond-> {:status status-code :error "json-parse-failed"}
                                                                                     ra-hdr (assoc :retry_after ra-hdr)))))))
                                                       (.on res "error" (fn [err] (done! {:error (str err) :status status-code}))))))]
                                 (.on req "timeout" (fn [] (.destroy req) (done! {:error "timeout" :status 408})))
                                 (.on req "error" (fn [err] (done! {:error (str err) :status 500})))
                                 (.end req))
                               (catch :default e
                                 (done! {:error (str e) :status 500}))))]
              (run-with-proxy-tls! proxy-str target-host target-port (or timeout-ms 4000) cell run-get!
                                   #(done! {:error (or % "proxy-connect-failed") :status 502})))
            (catch :default e
              (done! {:error (str e) :status 500}))))))

     (defn http-get-bytes!
       "Fetches raw bytes from `url-str` over HTTP/HTTPS (honoring `proxy-url` / `HTTPS_PROXY`),
        using a dedicated non-pooled connection (`agent: false`, `Connection: close`,
        `Accept-Encoding: identity`), explicit `aborted`/`close`/truncation detection, optional
        HTTP `Range: bytes=S-E`, and a hard total transfer deadline (BIP-022 Stage D.1)."
       ([url-str proxy-url timeout-ms cb]
        (http-get-bytes! url-str proxy-url timeout-ms nil cb))
       ([url-str proxy-url timeout-ms extra-opts cb]
        (let [{:keys [cell done!]}
              (make-http-settler cb (fn [c] (when-let [t (:total-timer @c)] (js/clearTimeout t) (swap! c assoc :total-timer nil))))
              total-deadline-ms (long (or (:total-timeout-ms extra-opts) timeout-ms 30000))
              inactivity-ms (long (min 15000 (or timeout-ms 15000)))
              range-vec (:range extra-opts)
              max-b (when-let [mb (:max-bytes extra-opts)] (long mb))]
          (try
            (let [{:keys [https? ^js url-obj target-host target-port proxy-str]} (parse-node-http-target (str url-str) proxy-url)
                  eff-proxy proxy-str
                  run-get! (fn [tls-sock]
                             (try
                               (let [^js client (if https? node-https node-http)
                                     hdrs #js {"Accept-Encoding" "identity"}
                                     _ (when (map? (:headers extra-opts))
                                         (doseq [[k v] (:headers extra-opts)]
                                           (when (and (some? k) (some? v))
                                             (gobj/set hdrs (name k) (str v)))))
                                     _ (when (and (vector? range-vec) (= 2 (count range-vec)))
                                         (gobj/set hdrs "Range" (str "bytes=" (first range-vec) "-" (second range-vec))))
                                     opts-obj (doto (build-node-http-opts url-obj target-host target-port "GET" inactivity-ms)
                                                (gobj/set "headers" hdrs))
                                     ;; Route via single-use Agent({keepAlive: true}) with instance-level
                                     ;; createConnection so Node 22 actually uses `tls-sock` and CONNECT
                                     ;; proxies do not half-close truncate mid-drain on >16 KiB responses;
                                     ;; `done!` destroys `active-tls-sock` immediately on settlement.
                                     _ (if tls-sock
                                         (do
                                           (gobj/set hdrs "Connection" "keep-alive")
                                           (gobj/set opts-obj "agent" (make-proxy-tls-agent tls-sock)))
                                         (gobj/set opts-obj "agent" false))
                                     ^js req (.request
                                              client opts-obj
                                              (fn [^js res]
                                                (rt-adapter/attach-node-http-byte-response-handlers!
                                                 res {:settled?-fn #(:settled? @cell)
                                                      :done! done!
                                                      :compact-chunks-fn #(crypto/compact-u8 (js/Buffer.concat %))
                                                      :max-bytes max-b
                                                      :include-headers? true
                                                      :on-too-large! (fn [] (destroy-quiet! (:active-req @cell)) (destroy-quiet! res))})))]
                                 (swap! cell assoc :active-req req)
                                 (.on req "timeout" (fn [] (done! {:ok? false :status 408 :error "timeout"}) (destroy-quiet! req)))
                                 (.on req "error" (fn [err] (done! {:ok? false :status 500 :error (str err)})))
                                 ;; BIP-026 S6.3 (B11): Defensive .once socket ECONNRESET guard
                                 (.once req "socket"
                                        (fn [sock]
                                          (when sock
                                            (.once sock "error"
                                                   (fn [err]
                                                     (done! {:ok? false :status 500 :error (str err)}))))))
                                 (.end req))
                               (catch :default e
                                 (done! {:ok? false :status 500 :error (str e)}))))]
              (if (and max-b (neg? max-b))
                (done! {:ok? false
                        :status 400
                        :aborted-mid-body? false
                        :received-bytes 0
                        :total-bytes nil
                        :bytes-limit max-b
                        :etag nil
                        :error "invalid-max-bytes"})
                (do
                  (swap! cell assoc :total-timer
                         (js/setTimeout (fn []
                                          (done! {:ok? false :status 408 :error "total-transfer-timeout"})
                                          (destroy-quiet! (:active-req @cell)))
                                        total-deadline-ms))
                  (if eff-proxy
                    (run-with-proxy-tls! eff-proxy target-host target-port inactivity-ms cell run-get!
                                         #(done! {:ok? false :status 502 :error (or % "proxy-connect-failed")}))
                    (run-get! nil)))))
            (catch :default e
              (done! {:ok? false :status 500 :error (str e)}))))))

     (defn http-post-json!
       "Posts `json-body-str` to `url-str` over HTTP/HTTPS with a timeout (tunneling via HTTPS_PROXY when present),
        invoking `(cb body-or-nil)`."
       ([url-str json-body-str timeout-ms cb]
        (http-post-json! url-str json-body-str nil timeout-ms cb))
       ([url-str json-body-str headers timeout-ms cb]
        (http-post-bytes-detailed!
         url-str json-body-str
         (merge {"Content-Type" "application/json"} (when (map? headers) headers))
         (or timeout-ms 5000)
         #(cb (:body %)))))

     (defn ^:no-doc http-post-bytes-detailed!
       "Posts raw `Buffer`/`Uint8Array` or UTF-8 string `body` to `url-str` over HTTP/HTTPS,
        invoking `(cb {:status int-or-nil :body str-or-nil :error str-or-nil})`."
       [url-str body headers timeout-ms cb]
       (let [{:keys [cell done!]} (make-http-settler cb nil)
             err-done! (fn [st e] (done! {:status st :body nil :error (if (string? e) e (schema/err-msg e))}))]
         (try
           (let [{:keys [https? url-obj target-host target-port proxy-str]} (parse-node-http-target url-str nil)
                 body-buf (coerce-node-buf body)
                 hdrs (cond-> {"Content-Type" "application/octet-stream"
                               "Content-Length" (.-length body-buf)}
                        (map? headers) (merge headers))
                 run-post! (fn [tls-sock]
                             (try
                               (let [client (if https? node-https node-http)
                                     options (doto (build-node-http-opts url-obj target-host target-port "POST" (or timeout-ms 30000))
                                               (gobj/set "headers" (clj->js hdrs)))
                                     _ (attach-proxy-tls-agent! options tls-sock)
                                     req (.request client options
                                                   (fn [res]
                                                     (let [status (.-statusCode res)
                                                           chunks #js []]
                                                       (.on res "data" (fn [c] (.push chunks c)))
                                                       (.on res "end" (fn []
                                                                        (swap! cell assoc :ended? true)
                                                                        (let [buf (.concat (.-Buffer js/globalThis) chunks)]
                                                                          (done! {:status status :body (.toString buf "utf8") :error nil}))))
                                                       (.on res "aborted" #(when-not (:ended? @cell) (err-done! status "response-aborted")))
                                                       (.on res "close" #(when-not (:ended? @cell) (err-done! status "response-closed-early")))
                                                       (.on res "error" #(err-done! status %)))))]
                                 (.on req "timeout" #(do (.destroy req) (err-done! nil "timeout")))
                                 (.on req "error" #(err-done! nil %))
                                 ;; BIP-026 S6.3 (B11): Defensive .once socket ECONNRESET guard (no keep-alive listener leak)
                                 (.once req "socket" #(when % (.once % "error" (fn [e] (err-done! nil e)))))
                                 (.write req body-buf)
                                 (.end req))
                               (catch :default e (err-done! nil e))))]
             (run-with-proxy-tls! proxy-str target-host target-port (or timeout-ms 30000) cell run-post!
                                  #(err-done! nil (or % "proxy-connect-failed"))))
           (catch :default e (err-done! nil e)))))

     (defn read-json-str
       "Internal helper."
       [s]
       (try
         (js->clj (js/JSON.parse s) :keywordize-keys true)
         (catch :default _ nil)))

     (defn synced-poll-epoch-from-opts
       "Internal helper."
       [opts]
       (or (:poll-epoch opts) (:poll_epoch opts)
           (when-let [sa (:state-atom opts)]
             (let [st @sa
                   ep (long (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0))]
               (when (pos? ep) ep)))))

     (defn fetch-cold-node-epoch!
       "Cold-boot safety: fetches synced consensus epoch from `<relay-base>/statusz?format=json`
        when local state has `synced-epoch == 0`."
       [relay-url state-atom on-ep]
       (let [base (relay/normalize-relay-base-url relay-url)]
         (if-not base
           (on-ep nil)
           (http-get-json!
            (str base "/statusz?format=json") {"Accept" "application/json"} 4000
            (fn [res]
              (let [ep (schema/long0 (when (map? res)
                                       (or (:finalized_epoch res) (:finalized-epoch res) (:epoch res)
                                           (get res "finalized_epoch") (get res "finalized-epoch") (get res "epoch"))))]
                (when (and (pos? ep) state-atom)
                  (swap! state-atom assoc :epoch ep))
                (on-ep (when (pos? ep) ep))))))))

     (defn with-promise-or-cb
       "Internal helper."
       [cb start!]
       (if (fn? cb)
         (do (start! cb) nil)
         (js/Promise. (fn [resolve _] (start! resolve)))))

     (defn node-relay-opts-and-cbs
       "Internal helper."
       [opts ep extra-cbs]
       [(cond-> (or opts {}) ep (assoc :poll-epoch ep))
        (merge {:bytes-pred fressian/bytes?
                :bytes->hex fressian/bytes->hex
                :now-ms #(.now js/Date)
                :gen-nonce #(fressian/bytes->hex (crypto/random-bytes 16))}
               extra-cbs)])

     (def fetch-relay-chain-state!
       "Fetches chain-state and bootstrap info from `relay-url` via `light-rt/fetch-relay-chain-state!`."
       (fn
         ([relay-url] (fetch-relay-chain-state! relay-url nil nil))
         ([relay-url arg]
          (if (fn? arg)
            (fetch-relay-chain-state! relay-url nil arg)
            (fetch-relay-chain-state! relay-url arg nil)))
         ([relay-url opts cb]
          (with-promise-or-cb cb
            (fn [done]
              (light-rt/fetch-relay-chain-state!
               relay-url opts
               {:get-json! (fn [spec timeout-ms on-res] (http-get-json! (:url spec) timeout-ms on-res))}
               done))))))

     (defn load-bootstrap-descriptor!
       "Loads and verifies a bootstrap descriptor from a local file or HTTP/HTTPS URL,
        invoking `(cb {:ok? true :descriptor desc})` or `(cb {:ok? false :error ...})`."
       [source-or-url opts cb]
       (let [finish-parse (fn [content remote-url?]
                            (try
                              (let [desc (boot-codec/parse-bootstrap-descriptor content {:default-bitecho-relay? true})
                                    expected-pk (:expected-authority-pubkey opts)
                                    verify-sig? (:verify-signature? opts)
                                    current-epoch (:current-epoch opts)
                                    req-pqc-id? (boolean (:require-pqc-identity? opts))
                                    must-verify? (or (true? verify-sig?)
                                                     (true? req-pqc-id?)
                                                     (some? expected-pk)
                                                     (and (not (false? verify-sig?))
                                                          (or remote-url? (some? (:signature desc)) (map? (:principal-proof desc)))))]
                                (when must-verify?
                                  (let [auth-pk (or expected-pk
                                                    config/default-devnet-bootstrap-authorities)
                                        v-res (hub-fed/verify-bootstrap-descriptor
                                               auth-pk desc current-epoch
                                               (cond-> {}
                                                 (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? req-pqc-id?)))]
                                    (when-not (:ok? v-res)
                                      (throw (ex-info (str "Bootstrap descriptor verification failed: " (:error v-res))
                                                      {:type :UntrustedBootstrapDescriptor :error (:error v-res)})))))
                                (cb {:ok? true :descriptor desc}))
                              (catch :default e
                                (cb {:ok? false :error (or (ex-message e) "invalid-bootstrap-descriptor")}))))]
         (cond
           (map? source-or-url)
           (finish-parse source-or-url false)

           (and (string? source-or-url) (re-matches #"^https?://.*" source-or-url))
           (http-get-string! source-or-url 4000
                             (fn [body]
                               (if (and body (not (str/blank? body)))
                                 (finish-parse body true)
                                 (if (.existsSync node-fs "devnet/bootstrap.txt")
                                   (finish-parse (.readFileSync node-fs "devnet/bootstrap.txt" "utf8") true)
                                   (cb {:ok? false :error "descriptor-load-failed"})))))

           :else
           (if (.existsSync node-fs (str source-or-url))
             (finish-parse (.readFileSync node-fs (str source-or-url) "utf8") false)
             (cb {:ok? false :error "descriptor-file-not-found"})))))

     (defn parse-json-safe
       "Internal helper."
       [s]
       (cond
         (map? s) s
         (nil? s) nil
         :else
         (try
           (js->clj (js/JSON.parse s))
           (catch :default _ nil))))

     (def node-build-one-shot-cmd-map
       "Constructs a JSON command map from parsed CLI arguments via shared `bitecho.light-node.args`."
       (fn [verb args]
         (build-one-shot-cmd-map
          verb args
          {:parse-json parse-json-safe
           :file-exists? #(.existsSync node-fs %)
           :read-utf8! #(try (.readFileSync node-fs % "utf8") (catch :default _ nil))
           :read-hex! #(try (.toString (.readFileSync node-fs %) "hex") (catch :default _ nil))})))

     (def node-parse-light-node-args
       "Parses light-node command line arguments via shared `bitecho.light-node.args`."
       (fn
         ([args]
          (parse-light-node-args args #(aget (.-env js/process) %)))
         ([args getenv-fn]
          (parse-light-node-args
           args
           {:getenv getenv-fn
            :default-state-dir (.join node-path (.homedir node-os) ".bitecho" "light-node")
            :build-cmd-map-fn node-build-one-shot-cmd-map
            :default-verb "get"}))))

     (defn monotonic-now-ns
       "Returns a monotonic high-resolution timestamp in nanoseconds via `process.hrtime.bigint()`,
        or `nil` if unavailable."
       []
       (try
         (.bigint (.-hrtime js/process))
         (catch :default _ nil)))

     (defn monotonic-elapsed-ms
       "Computes elapsed whole milliseconds since `t0-ns` using monotonic `process.hrtime.bigint()`,
        clamping negative deltas to `0` (BIP-033 Item 9 / Gate 4)."
       [t0-ns]
       (if (some? t0-ns)
         (try
           (let [t1-ns (.bigint (.-hrtime js/process))
                 delta-ms (js/Number (js* "(~{} - ~{}) / 1000000n" t1-ns t0-ns))]
             (max 0 (long delta-ms)))
           (catch :default _ 0))
         0))

     (defn sample-light-os-fd-telemetry
       "Samples current process open FD count (`/proc/self/fd`) and soft NOFILE limit
        (`/proc/self/limits`) on Linux, returning `{:open_fds n :fd_limit_soft m :fd_utilization_pct pct}`
        or `nil` when unavailable (e.g. non-Linux hosts)."
       []
       (let [open-fds (try
                        (alength (.readdirSync node-fs "/proc/self/fd"))
                        (catch :default _ nil))
             limits-txt (try
                          (.readFileSync node-fs "/proc/self/limits" "utf8")
                          (catch :default _ nil))
             fd-limit-soft (:soft (status-core/parse-proc-self-limits-nofile limits-txt))
             fd-util (status-core/compute-fd-utilization-pct open-fds fd-limit-soft)]
         (when (or (number? open-fds) (number? fd-limit-soft))
           {:open_fds open-fds
            :fd_limit_soft fd-limit-soft
            :fd_utilization_pct fd-util})))

     (def process-binary-sha256
       "BIP-059 Phase A Hygiene (Prism 145): Cached SHA-256 of the running Node.js bundle (`process.argv[1]`)
        computed once at first `ctl status` call (0 atoms, 0 per-request disk I/O)."
       (delay
         (try
           (let [entry (aget (.-argv js/process) 1)]
             (when (and (schema/non-blank-str? entry) (.existsSync node-fs entry))
               (.digest (.update (.createHash node-crypto "sha256") (.readFileSync node-fs entry)) "hex")))
           (catch :default _ nil))))

     (defn emit-stderr-diagnose!
       "Internal helper."
       [d]
       (let [reason-str (if (keyword? (:reason d)) (name (:reason d)) (str (or (:reason d) "unknown")))
             payload (merge {"event" "diagnose" "reason" reason-str}
                            (when (:path d) {"path" (str (:path d))})
                            (when (:state-file d) {"state_file" (str (:state-file d))})
                            (when (:detail d) {"detail" (if (keyword? (:detail d)) (name (:detail d)) (str (:detail d)))})
                            (when (:hint d) {"hint" (str (:hint d))})
                            (when (some? (:migrated-count d)) {"migrated_count" (:migrated-count d)})
                            (when (some? (:deduplicated-count d)) {"deduplicated_count" (:deduplicated-count d)})
                            (when (some? (:reclaimed-bytes d)) {"reclaimed_bytes" (:reclaimed-bytes d)})
                            (when (some? (:spilled-tier2-count d)) {"spilled_tier2_count" (:spilled-tier2-count d)})
                            (when (some? (:corrupt-skipped-count d)) {"corrupt_skipped_count" (:corrupt-skipped-count d)}))]
         (node-err-json! payload)))

     (defn query-host-free-disk-bytes
       "Internal helper."
       [dir-path]
       (try
         (when (fn? (.-statfsSync node-fs))
           (let [st (.statfsSync node-fs (str dir-path))]
             (when st
               (* (long (or (gobj/get st "bavail") (gobj/get st "bfree") 0))
                  (schema/long0 (gobj/get st "bsize"))))))
         (catch :default _ nil)))

     (defn node-http-rpc-sender!
       "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Node.js HTTP sender for signed binary Fressian
        storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
        `conn-core/decode-http-rpc-response`."
       [relay-endpoint wire-bytes _rpc-req on-done]
       (let [body-buf (.from (.-Buffer js/globalThis) wire-bytes)]
         (http-post-bytes-detailed!
          relay-endpoint
          body-buf
          {"Content-Type" "application/octet-stream"}
          30000
          (fn [{:keys [status body error]}]
            (let [body-map (when (schema/non-blank-str? body) (parse-json-safe body))]
              (on-done (conn-core/decode-http-rpc-response {:status status
                                                            :body-map body-map
                                                            :error error})))))))

     (defn node-synced-epoch
       "Returns positive synced consensus epoch from a light-node state map or atom, else nil."
       [state-or-atom]
       (when state-or-atom
         (let [st (if (satisfies? IDeref state-or-atom) @state-or-atom state-or-atom)
               ep (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0)]
           (when (and (integer? ep) (pos? ep))
             (long ep)))))

     (defn node-read-auth-headers
       "Signs strict v2 `X-Bitecho-Read-Epoch` + `X-Bitecho-Read-Sig` headers when signing credentials
        and a positive synced `epoch` are available."
       ([pubkey-hex privkey-or-provider method path subnet]
        (node-read-auth-headers pubkey-hex privkey-or-provider method path subnet nil))
       ([pubkey-hex privkey-or-provider method path subnet epoch]
        (when (and epoch (schema/non-blank-str? pubkey-hex) (some? privkey-or-provider))
          (let [signer (cond
                         (fn? privkey-or-provider) privkey-or-provider
                         (instance? js/Uint8Array privkey-or-provider) privkey-or-provider
                         :else #(kp/sign privkey-or-provider %))
                ts (.now js/Date)
                nonce (str ts "-" (.toString (.randomBytes node-crypto 8) "hex"))]
            (try
              (core-infra/sign-http-read-auth
               signer pubkey-hex
               {:method method
                :path path
                :subnet subnet
                :epoch epoch
                :nonce nonce})
              (catch :default _ nil))))))

     (defn bytes->utf8-safe
       "Internal helper."
       [bs]
       (when bs
         (try
           (.toString (.from (.-Buffer js/globalThis) bs) "utf8")
           (catch :default _ nil))))

     (defn handle-node-faucet-claim!
       "BIP-038 onboarding DX (Node.js): Delegates to `conn-core/handle-faucet-claim!`."
       [cmd-map state-atom identity on-done]
       (conn-core/handle-faucet-claim!
        cmd-map state-atom identity
        {:post-json! (fn [url body-map done]
                       (http-post-bytes-detailed! url (.stringify js/JSON (clj->js body-map))
                                                  {"Content-Type" "application/json"} 15000 done))
         :parse-json parse-json-safe}
        on-done))

     (defn post-directory-register-async!
       "BIP-037 Wave 3 F4 (Node.js): Delegates to `conn-core/post-directory-register!`."
       [eff relay-url cb]
       (conn-core/post-directory-register!
        eff relay-url
        {:post-json! (fn [url body-map done]
                       (http-post-bytes-detailed! url (.stringify js/JSON (clj->js body-map))
                                                  {"Content-Type" "application/json"} 15000 done))
         :parse-json parse-json-safe}
        cb))

     (defn resolve-node-keystore-passphrase!
       "Internal helper."
       [{:keys [passphrase passphrase-file keystore-passphrase-file]}]
       (let [pw-file (or passphrase-file keystore-passphrase-file)]
         (cond
           (schema/non-blank-str? passphrase)
           {:passphrase passphrase :diagnostics []}

           (schema/non-blank-str? pw-file)
           (if-not (.existsSync node-fs pw-file)
             {:passphrase nil
              :diagnostics [{:fx/type :fx/diagnose
                             :reason :keystore-passphrase-file-not-found
                             :path pw-file}]}
             (let [st (.statSync node-fs pw-file)
                   mode (bit-and (.-mode st) 0777)
                   insecure? (pos? (bit-and mode 0077))
                   pw (str/trim (.readFileSync node-fs pw-file "utf8"))]
               {:passphrase (when-not (str/blank? pw) pw)
                :diagnostics (if insecure?
                               [{:fx/type :fx/diagnose
                                 :reason :keystore-passphrase-file-insecure-perms
                                 :path pw-file}]
                               [])}))

           :else
           (let [env-pw (aget (.-env js/process) "BITECHO_KEYSTORE_PASSPHRASE")]
             {:passphrase (when (schema/non-blank-str? env-pw) env-pw)
              :diagnostics []}))))

     (defn build-node-light-identity-map
       "Internal helper."
       [provider tier raw-pub pub-hex priv-hex priv-bytes kp-map fp ice-creds cert-data pqc-live kem-live diagnostics extra]
       (merge {:node-id :light-node
               :key-provider provider
               :keystore-security-tier tier
               :raw-pubkey-hex raw-pub
               :pubkey-hex pub-hex
               :privkey-hex priv-hex
               :privkey-bytes priv-bytes
               :keypair kp-map
               :fingerprint fp
               :ice-creds ice-creds
               :cert-data cert-data
               :live-mldsa65-atom (rt-adapter/make-io-cell pqc-live)
               :live-kem-keys-atom (rt-adapter/make-io-cell kem-live)
               :diagnostics (vec diagnostics)}
              pqc-live
              kem-live
              extra))

     (defn node-artifact-base-url
       "Internal helper."
       [relay-url]
       (-> (str (or relay-url "https://ns1.bitecho.org"))
           (str/replace #"/relay/v1/?$" "")
           (str/replace #"/+$" "")))

     (defn node-http-request!
       "Low-level Node.js HTTP/HTTPS request helper returning `{:ok? :status :body-buf :error}` via `cb`."
       [url-str method headers body-buf timeout-ms cb]
       (try
         (let [u (js/URL. url-str)
               is-https? (= (.-protocol u) "https:")
               mod (if is-https? node-https node-http)
               done (rt-adapter/make-io-cell false)
               finish! (fn [res]
                         (when (cas! done false true)
                           (cb res)))
               req-opts #js {:hostname (.-hostname u)
                             :port (when (not (str/blank? (.-port u))) (js/parseInt (.-port u) 10))
                             :path (str (.-pathname u) (.-search u))
                             :method method
                             :headers (clj->js headers)
                             :timeout (or timeout-ms 10000)}
               req (.request mod req-opts
                             (fn [res]
                               (let [chunks #js []
                                     code (.-statusCode res)]
                                 (.on res "data" (fn [c] (.push chunks c)))
                                 (.on res "end" (fn []
                                                  (let [buf (.concat js/Buffer chunks)]
                                                    (finish! {:ok? (and (>= code 200) (<= code 299))
                                                              :status code
                                                              :body-buf buf}))))
                                 (.on res "error" (fn [e]
                                                    (finish! {:ok? false :status 0 :error (schema/err-msg e)}))))))]
           (.on req "timeout" (fn []
                                (.destroy req)
                                (finish! {:ok? false :status 0 :error "timeout"})))
           (.on req "error" (fn [e]
                              (finish! {:ok? false :status 0 :error (schema/err-msg e)})))
           (.once req "socket"
                  (fn [sock]
                    (when sock
                      (.once sock "error"
                             (fn [e]
                               (finish! {:ok? false :status 0 :error (schema/err-msg e)}))))))
           (when body-buf
             (.write req body-buf))
           (.end req))
         (catch :default e
           (cb {:ok? false :status 0 :error (schema/err-msg e)}))))

     (defn pack-node-encrypted-backup
       "Node.js Light encrypted backup packer backed by `bitecho.backup.core` (Row 6)."
       [{:keys [key-provider state subnet-id slot seq now-ms]}]
       (backup/pack-encrypted-backup {:key-provider key-provider
                                      :state state
                                      :subnet-id (or subnet-id "bitecho.org/infra")
                                      :slot slot
                                      :seq (or seq (inc (schema/long0 (:backup-seq state))))
                                      :node-role :nodejs
                                      :now-ms (or now-ms (.now js/Date))}))

     (defn restore-node-encrypted-backup
       "Node.js Light encrypted backup restore via `conn-core/restore-encrypted-backup` (Row 6)."
       [opts]
       (conn-core/restore-encrypted-backup opts))

     (def init-conn-state
       "Canonical alias for `ln-shared/init-conn-state` bound to `:node-light-node`."
       (partial ln-shared/init-conn-state :node-light-node))

     (def apply-conn-event!
       "Canonical Node.js light-node `apply-conn-event!` with lifecycle handlers wired (`Vector 2356`)."
       (ln-shared/make-light-node-apply-conn-event! :node-light-node #(api/close! %)))

     (def discover-peer-transports!
       "Canonical alias for `bitecho.shell.light-node-shared/discover-peer-transports!` (`BIP-042` Stage 1)."
       (partial ln-shared/discover-peer-transports! apply-conn-event!))

     (def conn-diagnostics-summary
       "Constructs diagnostic summary map from a connection state map via `light-rt/conn-diagnostics-summary`."
       (fn [conn]
         (light-rt/conn-diagnostics-summary
          conn
          (fn [eng]
            {:dtls-version (dtls/negotiated-version eng)
             :dtls-group (dtls/negotiated-group eng)}))))

     (def sync-conn-diagnostics!
       "Internal helper."
       (fn [state-atom conn-atom]
         (light-rt/sync-conn-diagnostics!
          state-atom conn-atom
          {:runtime :nodejs
           :mesh-summary-fn (fn [c] (status-core/derive-node-mesh-summary {:conn c}))})))

     (defn- node-oneshot-dc-io
       [make-callbacks-fn]
       {:build-node-config (fn [id n o] (light-rt/build-validator-node-config id n o (crypto/generate-random-ice-creds)))
        :create-node api/create-node
        :build-remote-sdp (fn [n o] (light-rt/build-validator-remote-sdp n o boot-codec/normalize-fingerprint #(resolve-proxy-url nil)))
        :make-callbacks make-callbacks-fn
        :start-tcp! api/start-tcp!
        :start-udp! api/start!
        :set-max-message-size! api/set-max-message-size!
        :close! api/close!
        :schedule-timeout! (fn [ms f] (js/setTimeout f ms))
        :clear-timeout! #(js/clearTimeout %)})

     (def query-validator-chain-state!
       "Dials a single validator node over Port 5010/DTLS on Node.js via `light-rt/dial-validator-oneshot-dc!`."
       (fn [identity node pubkey privkey-bytes opts cb]
         (let [nonce (or (:nonce opts) (str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex")))]
           (light-rt/dial-validator-oneshot-dc!
            identity node opts
            (node-oneshot-dc-io
             (fn [client-node settle!]
               (ln-shared/make-chain-state-query-callbacks
                client-node identity pubkey privkey-bytes nonce settle!
                {:api-send! api/send! :bytes-pred #(instance? js/Uint8Array %)
                 :env2-wrap-opts (conn-core/build-outbound-env2-opts
                                  (:state-atom opts) identity opts
                                  {:peer-id (or (:id node) (:peer-id opts) (:relay-url opts) (:http-url opts))})})))
            cb))))

     (def fetch-inband-chain-state-quorum!
       "Queries all validator nodes in `bootstrap` in parallel via `light-rt/fetch-inband-chain-state-quorum!`."
       (fn [identity bootstrap pubkey privkey-bytes opts cb]
         (light-rt/fetch-inband-chain-state-quorum!
          identity bootstrap pubkey privkey-bytes opts
          {:resolve-from-fetcher light-rt/resolve-inband-quorum-from-fetcher
           :gen-nonce! #(str (js/Date.now) "-" (.toString (.randomBytes node-crypto 8) "hex"))
           :default-timeout-ms 4000
           :query-all-nodes! (fn [nodes id pk sk q-opts on-snaps]
                               (let [acc (rt-adapter/make-io-cell {:remaining (count nodes) :results []})]
                                 (doseq [node nodes]
                                   (query-validator-chain-state!
                                    id node pk sk q-opts
                                    (fn [snap]
                                      (let [{:keys [remaining results]}
                                            (swap! acc #(-> %
                                                            (update :remaining dec)
                                                            (cond-> snap (update :results conj snap))))]
                                        (when (zero? remaining)
                                          (on-snaps results))))))))}
          cb)))

     (def query-validator-statusz!
       "Dials a single validator/relay node over Port 5010/DTLS on Node.js via `light-rt/dial-validator-oneshot-dc!`."
       (fn [identity node req opts cb]
         (light-rt/dial-validator-oneshot-dc!
          identity node opts
          (node-oneshot-dc-io
           (fn [client-node settle!]
             (ln-shared/make-statusz-query-callbacks
              client-node identity req settle!
              {:api-send! api/send! :bytes-pred #(instance? js/Uint8Array %)
               :env2-wrap-opts (conn-core/build-outbound-env2-opts
                                (:state-atom opts) identity opts
                                {:peer-id (or (:id node) (:peer-id opts) (:relay-url opts) (:http-url opts))})})))
          cb)))

     (defn settle-rpc-on-runtime!
       "Settles an in-flight RPC response on `runtime-atom` via `transport-rpc/reduce-rpc-client`
        so `[:rpc :pending]` never leaks (BIP-039 Wave C M1 / Rules 4 & 5)."
       [runtime-atom sent-gen rpc-res]
       (when runtime-atom
         (swap! runtime-atom
                (fn [rt]
                  (let [[rpc' _effs] (transport-rpc/reduce-rpc-client
                                      (:rpc rt)
                                      {:type :recv-res
                                       :gen sent-gen
                                       :res rpc-res})]
                    (assoc rt :rpc rpc'))))))

     (defn tick-rpc-timeouts!
       "Periodic maintenance hook evicting timed-out in-flight RPCs from `runtime-atom`."
       [runtime-atom now-ms]
       (when runtime-atom
         (swap! runtime-atom
                (fn [rt]
                  (let [[rpc' _effs] (transport-rpc/reduce-rpc-client
                                      (:rpc rt)
                                      {:type :tick-timeout :now-ms now-ms})]
                    (assoc rt :rpc rpc'))))))

     (defn reset-rpc-transport!
       "Fails all prior-generation in-flight RPCs loudly on link reset (Rules 4 & 5)."
       [runtime-atom reason]
       (when runtime-atom
         (swap! runtime-atom
                (fn [rt]
                  (let [[rpc' _effs] (transport-rpc/reduce-rpc-client
                                      (:rpc rt)
                                      {:type :transport-reset :reason (or reason :link-closed)})]
                    (assoc rt :rpc rpc'))))))

     (defn wrap-v2-detailed-or-diag!
       "Internal helper."
       [req pk priv sa ident opts]
       (let [r (hub-dispatch/wrap-agent-event-with-opts
                env2/wrap-agent-event-detailed req pk priv nil
                (conn-core/build-outbound-env2-opts sa ident opts opts))]
         (when-not (:ok? r)
           (let [d (or (:diagnose r) {:fx/type :fx/diagnose :reason (or (:error r) :env2-sign-failed)})]
             (when sa (swap! sa fx/record-diag :env2-sign-failed))
             (if-let [od! (:on-diagnose! opts)]
               (od! d)
               (node-err-json! d))))
         r))

     (defn write-json-str
       "Internal helper."
       [data]
       (js/JSON.stringify (clj->js data)))

     (def log-sanitize-opts
       "Internal helper."
       {:size-key "size_bytes" :cid-key "cid" :media-type-key "media_type"})

     (def read-new-cmd-file-lines!
       "Reads newly appended complete UTF-8 lines or balanced JSON objects from `cmd-file-path` starting at byte `offset`."
       (fn [cmd-file-path offset]
         (conn-core/read-new-cmd-file-lines!
          cmd-file-path offset
          {:exists? #(.existsSync node-fs %)
           :file-size #(.-size (.statSync node-fs %))
           :parse-chunk conn-core/parse-cmd-file-chunk
           :read-chunk! (fn [p safe-off rem]
                          (let [buf (js/Buffer.alloc rem)
                                fd (.openSync node-fs p "r")]
                            (try
                              {:read-n (.readSync node-fs fd buf 0 rem safe-off)
                               :byte-at #(.readUInt8 buf %)
                               :slice-utf8 #(.toString buf "utf8" %1 %2)
                               :utf8-len #(.-length (js/Buffer.from % "utf8"))}
                              (finally
                                (try (.closeSync node-fs fd) (catch :default _ nil))))))})))

     (defn node-send-routed-envelopes-async!
       "Internal helper."
       [envs conn p2p-peers-atom ingress-peers-atom state-atom privkey-bytes cb]
       (if (and (= :http-relay (:transport conn))
                (:send-fn conn)
                (empty? (when p2p-peers-atom @p2p-peers-atom))
                (empty? (when ingress-peers-atom @ingress-peers-atom)))
         (let [sfn (:send-fn conn)]
           (letfn [(step [rem ok-count first-err]
                     (if (empty? rem)
                       (let [mesh-ok? (or (pos? ok-count) (empty? envs))]
                         (cb {:ok? mesh-ok?
                              :mesh-submitted? (pos? ok-count)
                              :p2p-direct? false
                              :mesh-peers-targeted ok-count
                              :p2p-peers-targeted 0
                              :error (when-not mesh-ok? (or first-err "relay-send-failed"))}))
                       (sfn (first rem)
                            (fn [res]
                              (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                    err (when-not ok? (if (map? res) (:error res) "relay-send-failed"))]
                                (step (rest rem)
                                      (if ok? (inc ok-count) ok-count)
                                      (or first-err err)))))))]
             (step (vec envs) 0 nil)))
         (cb (ln-shared/send-routed-envelopes! envs (:send-fn conn) p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))))

     (def probe-stun-srflx!
       "Asynchronously probes Bitecho bootstrap STUN servers (`[{:host :port}]`) with an RFC 5389
        Binding Request via `light-rt/probe-stun-srflx!`."
       (fn [stun-servers opts cb]
         (let [state-atom (:state-atom opts)]
           (light-rt/probe-stun-srflx!
            stun-servers opts
            {:probe-one!
             (fn [{:keys [host port]} timeout-ms on-one]
               (let [tx-buf (.randomBytes node-crypto 12)
                     tx-u8 (node-buf->u8 tx-buf)
                     req-u8 (stun-proto/encode-binding-request tx-u8)
                     req-buf (.from js/Buffer (.-buffer req-u8) (.-byteOffset req-u8) (.-byteLength req-u8))
                     sock (.createSocket node-dgram #js {:type "udp4"})
                     stun-st (rt-adapter/make-io-cell {:done? false :timer-id nil})
                     finish! (fn [res]
                               (when (kernel-exec/swap-transition!
                                      stun-st #(if (:done? %) [% false] [(assoc % :done? true) true]))
                                 (when-let [t (:timer-id @stun-st)] (js/clearTimeout t))
                                 (try (.close sock) (catch :default _ nil))
                                 (on-one (if (:ok? res)
                                           (assoc res :server {:host host :port port})
                                           res))))]
                 (.on sock "message"
                      (fn [msg _rinfo]
                        (let [dec-res (stun-proto/decode-binding-response (node-buf->u8 msg) tx-u8)]
                          (when (:ok? dec-res) (finish! dec-res)))))
                 (.on sock "error" (fn [_] (finish! {:ok? false :error :stun-socket-error})))
                 (swap! stun-st assoc :timer-id (js/setTimeout #(finish! {:ok? false :error :stun-timeout}) timeout-ms))
                 (try (.send sock req-buf (int port) (str host))
                      (catch :default _ (finish! {:ok? false :error :stun-send-error})))))
             :on-all-failed!
             (fn [n]
               (when state-atom
                 (light-rt/record-conn-diagnostic! state-atom :stun-gather-failed {:servers n})))}
            cb))))

     (defn upload-blob-with-retry!
       "Internal helper."
       ([base-url raw-buf content-type expected-cid max-retries on-done]
        (upload-blob-with-retry! base-url raw-buf content-type expected-cid max-retries nil nil on-done))
       ([base-url raw-buf content-type expected-cid max-retries signer owner-pk on-done]
        (conn-core/upload-blob-with-retry!
         {:base-url base-url :raw-bytes raw-buf :content-type content-type
          :expected-cid expected-cid :max-retries max-retries :signer signer :owner-pk owner-pk
          :post-blob! (fn [url raw hdrs cb] (http-post-bytes-detailed! url raw hdrs 30000 cb))
          :parse-json #(js->clj (js/JSON.parse %))
          :schedule! (fn [ms f] (js/setTimeout f ms))}
         on-done)))

     (defn run-bounded-workers!
       "BIP-048 §5.2: Runs `total-count` indexed async tasks with bounded concurrency `max-conc`.
        `start-item!` receives `(idx on-ok! on-fail! cancelled?)`; invokes `on-all-done!` once all complete.
        Guarantees once-only settlement per item, `max-conc >= 1` clamping, and clean cancellation if `start-item!` throws synchronously."
       [total-count max-conc start-item! on-all-done!]
       (if (<= total-count 0)
         (on-all-done!)
         (let [eff-conc (max 1 (schema/long0 max-conc 1))
               state #js {:next 0 :inflight 0 :done 0 :failed false}
               cancelled? (fn [] (.-failed state))]
           (letfn [(on-ok! []
                     (set! (.-inflight state) (dec (.-inflight state)))
                     (when-not (.-failed state)
                       (let [dc (inc (.-done state))]
                         (set! (.-done state) dc)
                         (if (= dc total-count)
                           (on-all-done!)
                           (pump!)))))
                   (on-fail! [report!]
                     (set! (.-inflight state) (dec (.-inflight state)))
                     (when-not (.-failed state)
                       (set! (.-failed state) true)
                       (report!)))
                   (pump! []
                     (while (and (not (.-failed state))
                                 (< (.-inflight state) eff-conc)
                                 (< (.-next state) total-count))
                       (let [idx (.-next state)
                             settled? #js [false]
                             try-settle! (fn []
                                           (if (aget settled? 0)
                                             false
                                             (do
                                               (aset settled? 0 true)
                                               true)))
                             item-on-ok! (fn []
                                           (when (try-settle!)
                                             (on-ok!)))
                             item-on-fail! (fn [report!]
                                             (when (try-settle!)
                                               (on-fail! report!)))]
                         (set! (.-next state) (inc idx))
                         (set! (.-inflight state) (inc (.-inflight state)))
                         (try
                           (start-item! idx item-on-ok! item-on-fail! cancelled?)
                           (catch :default e
                             (when (try-settle!)
                               (set! (.-inflight state) (dec (.-inflight state)))
                               (set! (.-failed state) true))
                             (throw e))))))]
             (pump!)))))

     (defn read-node-regular-nofollow-bounded
       "TOCTOU-hardened O_NOFOLLOW + fstatSync + bounded-read regular file reader for Node VCS IO (Axiom M2 + Carried L1).
        When O_NOFOLLOW is unavailable (0, e.g. Windows) or `:force-zero-nofollow?` is set, verifies via `lstatSync`
        before open and validates `(dev, ino)` continuity on `fstatSync` fail-closed."
       ([file-path rel-or-label max-bytes too-large-err not-reg-err]
        (read-node-regular-nofollow-bounded file-path rel-or-label max-bytes too-large-err not-reg-err nil))
       ([file-path rel-or-label max-bytes too-large-err not-reg-err opts]
        (let [p (str file-path)
              max-b (long max-bytes)
              cap (inc max-b)
              const-obj (.-constants node-fs)
              o-rdonly (if const-obj (or (.-O_RDONLY const-obj) 0) 0)
              raw-nofollow (if const-obj (or (.-O_NOFOLLOW const-obj) 0) 0)
              o-nofollow (if (:force-zero-nofollow? opts) 0 raw-nofollow)
              flags (bit-or o-rdonly o-nofollow)
              pre-check (if (pos? o-nofollow)
                          {:ok? true :pre-lst nil}
                          (try
                            (let [lst (.lstatSync ^js node-fs p)]
                              (cond
                                (.isSymbolicLink lst)
                                {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}}

                                (not (.isFile lst))
                                {:ok? false :error not-reg-err :detail {:path (str rel-or-label)}}

                                :else
                                {:ok? true :pre-lst lst}))
                            (catch :default e
                              {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (schema/err-msg e)}})))
              open-res (if-not (:ok? pre-check)
                         pre-check
                         (try
                           {:ok? true :fd (.openSync ^js node-fs p flags) :pre-lst (:pre-lst pre-check)}
                           (catch :default e
                             (if (= "ELOOP" (.-code e))
                               {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label)}}
                               {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (schema/err-msg e)}}))))]
          (if-not (:ok? open-res)
            open-res
            (let [fd (:fd open-res)
                  pre-lst (:pre-lst open-res)]
              (try
                (let [fst (.fstatSync ^js node-fs fd)]
                  (cond
                    (not (.isFile fst))
                    {:ok? false :error not-reg-err :detail {:path (str rel-or-label)}}

                    (and pre-lst
                         (or (not= (.-dev fst) (.-dev pre-lst))
                             (not= (.-ino fst) (.-ino pre-lst))))
                    {:ok? false :error :vcs-symlink-not-supported :detail {:path (str rel-or-label) :reason "inode-changed"}}

                    (> (long (.-size fst)) max-b)
                    {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes (long (.-size fst)) :max-bytes max-b}}

                    :else
                    (let [chunk (.alloc (.-Buffer js/globalThis) (int (min 65536 cap)))]
                      (loop [acc []
                             total 0]
                        (let [rem (- cap total)]
                          (if (<= rem 0)
                            {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes total :max-bytes max-b}}
                            (let [n (.readSync ^js node-fs fd chunk 0 (int (min 65536 rem)) nil)]
                              (if (<= n 0)
                                (let [buf (.concat (.-Buffer js/globalThis) (into-array acc) total)]
                                  {:ok? true
                                   :buf buf
                                   :bytes (crypto/compact-u8 buf)
                                   :size total
                                   :mode (if (pos? (bit-and (.-mode fst) 0111)) "100755" "100644")})
                                (let [nt (+ total n)]
                                  (if (> nt max-b)
                                    {:ok? false :error too-large-err :detail {:path (str rel-or-label) :bytes nt :max-bytes max-b}}
                                    (recur (conj acc (.from (.-Buffer js/globalThis) (.subarray chunk 0 n))) nt)))))))))))
                (catch :default e
                  {:ok? false :error not-reg-err :detail {:path (str rel-or-label) :message (schema/err-msg e)}})
                (finally
                  (try (.closeSync ^js node-fs fd) (catch :default _ nil)))))))))

     (defn exit-after-stdout-drain!
       "MATRIX-V3-21: Drains buffered non-blocking `process.stdout` pipe output (> 64 KiB)
        before terminating the Node.js CLI process."
       [code]
       (let [stdout (.-stdout js/process)]
         (set! (.-exitCode js/process) code)
         (if (and stdout (fn? (.-write stdout)))
           (.write stdout "" (fn [] (.exit js/process code)))
           (.exit js/process code))))

     (defn node-post-ctl-http!
       "Internal helper."
       [port token cmd-map timeout-ms on-res]
       (let [body-buf (.from js/Buffer (write-json-str cmd-map) "utf8")
             called? (rt-adapter/make-io-cell false)
             finish! (fn [v] (when (cas! called? false true) (on-res v)))
             req (.request node-http
                           #js {:hostname "127.0.0.1" :port (int port) :path "/ctl" :method "POST"
                                :timeout (int (min (long timeout-ms) 2147483647))
                                :headers #js {"Authorization" (str "Bearer " token)
                                              "Content-Type" "application/json"
                                              "Content-Length" (.-length body-buf)}}
                           (fn [res]
                             (let [chunks #js []]
                               (.on res "data" #(.push chunks %))
                               (.on res "end" (fn []
                                                (finish! {:ok? true
                                                          :status (.-statusCode res)
                                                          :body (.toString (.concat js/Buffer chunks) "utf8")}))))))]
         (.on req "error" (fn [e] (finish! {:ok? false :error (.-message e)})))
         (.on req "timeout" (fn [] (.destroy req) (finish! {:ok? false :error "timeout"})))
         (.write req body-buf)
         (.end req)))

     (defn node-read-control-json
       "Internal helper."
       [sd]
       (let [cf (.join node-path sd "control.json")]
         (when (.existsSync node-fs cf)
           (try (parse-json-safe (.readFileSync node-fs cf "utf8"))
                (catch :default _ nil)))))

     (def detect-lan-ipv4
       "Finds the first non-internal IPv4 address using node:os networkInterfaces, falling back to 127.0.0.1."
       (fn []
         (try
           (let [ifaces (.networkInterfaces node-os)
                 addrs (for [k (js/Object.keys ifaces)
                             entry (aget ifaces k)
                             :when (and (not (.-internal entry))
                                        (= (.-family entry) "IPv4"))]
                         (.-address entry))]
             (or (first addrs) "127.0.0.1"))
           (catch :default _ "127.0.0.1"))))

     (defn inspect-lkg-recovery-marker-node
       "Verifies `<state-dir>/lkg-recovery.marker` hygiene (`Prism seq 51 L2`): non-symlink regular file,
        strict POSIX `0600` (`rw-------`), and `fsyncSync` before floor reset."
       [state-dir]
       (let [marker-path (.join ^js node-path state-dir (:marker-filename state-root/lkg-recovery-marker-spec))]
         (if-not (.existsSync ^js node-fs marker-path)
           {:present? false :marker-mode nil :marker-fsynced? false :marker-path marker-path}
           (let [st (try (.lstatSync ^js node-fs marker-path) (catch :default _ nil))
                 regular? (boolean (and st (.isFile st) (not (.isSymbolicLink st))))
                 mode-bits (when st (bit-and (.-mode st) 0777))
                 mode-ok? (and regular? (= mode-bits 0600))
                 fsync-ok? (if-not mode-ok?
                             false
                             (try
                               (let [fd (.openSync ^js node-fs marker-path "r+")]
                                 (try
                                   (.fsyncSync ^js node-fs fd)
                                   true
                                   (finally (.closeSync ^js node-fs fd))))
                               (catch :default _ false)))]
             {:present? true
              :marker-mode (if mode-ok? "0600" (str (or mode-bits "non-regular")))
              :marker-fsynced? (boolean fsync-ok?)
              :marker-path marker-path}))))

     (defn resolve-mealy-workspace-roots!
       "Resolves configured `--mealy-workspace-roots` via `fs.realpathSync` at startup (Lumen L3)."
       [roots]
       (->> (or roots [])
            (keep (fn [r]
                    (try
                      (let [rp (.realpathSync node-fs (str r))]
                        (when (.isDirectory (.statSync node-fs rp))
                          rp))
                      (catch :default _ nil))))
            distinct
            vec))

     (defn kill-mealy-proc-group!
       "Kills a detached Mealy worker process group cleanly (`process.kill(-pid, SIGKILL)`, Axiom M1)."
       [pid]
       (when (and (integer? pid) (pos? pid))
         (try
           (.kill js/process (- pid) "SIGKILL")
           (catch :default _
             (try (.kill js/process pid "SIGKILL") (catch :default _ nil))))))

     (defn parse-caps-csv
       "Internal helper."
       [raw]
       (if (schema/non-blank-str? raw)
         (into #{}
               (keep (fn [tok]
                       (let [t (str/trim tok)
                             t (if (str/starts-with? t ":") (subs t 1) t)]
                         (when-not (str/blank? t)
                           (if (str/includes? t "/")
                             (let [i (str/index-of t "/")]
                               (keyword (subs t 0 i) (subs t (inc i))))
                             (keyword "cap" t))))))
               (str/split raw #","))
         #{:cap/none}))

     (defn prune-unreferenced-plugin-sources
       "Drops source strings in `sources` whose CID is no longer referenced by any active or `.lkg` plugin (`Lumen L3`)."
       [registry sources]
       (let [live-cids (into #{}
                             (mapcat (fn [[_ p]]
                                       (keep identity [(get-in p [:active :source-cid])
                                                       (get-in p [:lkg :source-cid])])))
                             (or (:plugins registry) {}))]
         (select-keys (or sources {}) live-cids)))

     (defn err-fx?
       "Internal helper."
       [e]
       (and (fx/diagnose? e) (not= :info (:severity e))))))


