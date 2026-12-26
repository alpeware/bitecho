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
            [clojure.string :as str]))

(defn parse-long-safe
  "Parses `s` into a long, returning `default-val` on nil/blank/invalid input."
  [s default-val]
  (cond
    (integer? s) (long s)
    (number? s) (long s)
    (and (string? s) (not (str/blank? s)))
    (try
      #?(:clj (Long/parseLong (str/trim s))
         :cljs (let [n (js/parseInt (str/trim s) 10)]
                 (if (js/isNaN n) default-val (long n))))
      (catch #?(:clj Exception :cljs :default) _ default-val))
    :else default-val))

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
    "--envelope-v2-read" "--envelope-v2-emit"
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
  (let [norm-verb (if (and (string? verb) (not (str/blank? verb)))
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
       :diagnose {:effect :diagnose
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
    (parse-long-safe v default-val)
    default-val))

(defn resolve-proxy-url
  "Pure helper resolving proxy URL from explicit flag or environment variables."
  [explicit-proxy getenv-fn]
  (or (when (and (string? explicit-proxy) (seq (str/trim explicit-proxy)))
        (str/trim explicit-proxy))
      (some (fn [env-var]
              (when-let [val (when getenv-fn (getenv-fn env-var))]
                (when (seq (str/trim (str val)))
                  (str/trim (str val)))))
            ["HTTPS_PROXY" "https_proxy" "HTTP_PROXY" "http_proxy"])))

(defn resolve-relay-url
  "Pure helper resolving relay URL from explicit flag or `BITECHO_RELAY_URL`
   environment variable, normalized via `relay/normalize-relay-base-url`."
  [explicit-relay getenv-fn]
  (let [candidate (or (when (and (string? explicit-relay) (seq (str/trim explicit-relay)))
                        (str/trim explicit-relay))
                      (when-let [val (when getenv-fn (getenv-fn "BITECHO_RELAY_URL"))]
                        (when (seq (str/trim (str val)))
                          (str/trim (str val)))))]
    (when candidate
      (relay/normalize-relay-base-url candidate))))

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
        deploy-channel (when (and (string? raw-deploy-channel) (not (str/blank? raw-deploy-channel)))
                         (let [k (keyword (str/lower-case (str/trim raw-deploy-channel)))]
                           (when (contains? #{:canary :active :root} k) k)))
        deploy-grace-until-epoch (extract-long-flag clean-args "--deploy-grace-until-epoch" nil)
        max-config-seq-floor-jump (extract-long-flag clean-args "--max-config-seq-floor-jump" nil)
        cold-root-recovery-cid (extract-non-empty-flag clean-args "--cold-root-recovery-cid" nil)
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
                         :server-port (if (and p (seq p)) (parse-long-safe p 3478) 3478)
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
                          (cli/validate-ctl-flags (or verb (name base-mode)) clean-args))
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
                  :envelope-v2-pin-persist? (boolean (:envelope-v2-pin-persist? env2-flags))
                  :envelope-v2-explicit-cli-keys
                  (into #{}
                        (keep (fn [[flag k]]
                                (when (some #(or (= % flag) (str/starts-with? (str %) (str flag "="))) clean-args)
                                  k)))
                        [["--envelope-v2-read" :envelope-v2-read?]
                         ["--envelope-v2-emit" :envelope-v2-emit?]
                         ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?]
                         ["--envelope-v2-pin-persist" :envelope-v2-pin-persist?]]))
      (some? (:envelope-v2-unpin-epoch env2-flags)) (assoc :envelope-v2-unpin-epoch (:envelope-v2-unpin-epoch env2-flags))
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
