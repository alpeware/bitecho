(ns bitecho.light-node.cli
  "Shared pure Sans-IO CLI parser and verb inventory for Bitecho light-node and browser shells.
   Provides canonical verb list, pure string tokenizer, and structured command parser conforming
   to Rules 1, 2, 5, and 6."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.crypto :as crypto]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Canonical Supported CLI Verbs Inventory (Rule 6)
;; =============================================================================

(def supported-cli-verbs "Re-exported from `bitecho.schema`." schema/supported-cli-verbs)

(def supported-cli-verbs-set
  "Set of all 73 legacy/domain CLI verbs for O(1) membership check."
  (set supported-cli-verbs))

(def canonical-cli-verbs
  "Canonical sorted vector of the 13 unified CLI verbs (BIP-005 + BIP-039 Wave B `query`)."
  ["connect"
   "ctl"
   "get"
   "inbox"
   "list"
   "lock"
   "put"
   "query"
   "send"
   "serve"
   "spend"
   "transfer"
   "wait"])

(def canonical-cli-verbs-set
  "Set of the 13 canonical CLI verbs (BIP-005 + BIP-039 Wave B)."
  (set canonical-cli-verbs))

(def canonical-top-level-cli-verbs-set
  "Exact set of canonical top-level CLI `argv[0]` verbs accepted by light-node shells
   (the 13 canonical verbs plus `mcp`, `help`, and `faucet-claim`)."
  (into canonical-cli-verbs-set #{"mcp" "help" "faucet-claim"}))

(defn- desugar-group
  [grp]
  (into {} (keep (fn [[v e]]
                   (when (= grp (:group e))
                     [v (select-keys e [:canonical :domain-cmd])]))
                 schema/cli-verb-catalog)))

(def legacy-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:legacy`)." (desugar-group :legacy))
(def runner-alias-desugar-table "Projected from `schema/cli-verb-catalog` (`:runner`)." (desugar-group :runner))
(def memento-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:memento`)." (desugar-group :memento))
(def chunked-artifact-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:chunked`)." (desugar-group :chunked))
(def web-release-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:web-release`)." (desugar-group :web-release))
(def backup-identity-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:backup`)." (desugar-group :backup))
(def faucet-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:faucet`)." (desugar-group :faucet))
(def statusz-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:statusz`)." (desugar-group :statusz))
(def telemetry-archive-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:telemetry`)." (desugar-group :telemetry))
(def vcs-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:vcs`)." (desugar-group :vcs))
(def peer-rpc-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:peer-rpc`)." (desugar-group :peer-rpc))
(def htlc-verb-desugar-table "Projected from `schema/cli-verb-catalog` (`:htlc`)." (desugar-group :htlc))

(def ^:private domain-subverb-desugar-table
  "Merged lookup map of all non-legacy domain/Stage-C/runner verb desugaring entries."
  (into {} (keep (fn [[v e]]
                   (when-not (contains? #{:canonical :legacy :schema-alias} (:group e))
                     [v (select-keys e [:canonical :domain-cmd])]))
                 schema/cli-verb-catalog)))

(def ^:private all-desugar-tables
  "Complete merged lookup table across legacy and domain/runner verb desugaring maps."
  (into {} (keep (fn [[v e]]
                   (when-not (contains? #{:canonical :schema-alias} (:group e))
                     [v (select-keys e [:canonical :domain-cmd])]))
                 schema/cli-verb-catalog)))

(def all-recognized-cli-verbs-set
  "Union of all legacy verbs, 13 canonical verbs, shell/runner aliases, and domain verbs."
  (into #{} (keep (fn [[v e]] (when (not= :schema-alias (:group e)) v)) schema/cli-verb-catalog)))

(def known-command-flags "Re-exported from `bitecho.schema`." schema/known-command-flags)
(def ctl-allowed-flags-set "Re-exported from `bitecho.schema`." schema/ctl-allowed-flags-set)
(def validate-ctl-flags "Re-exported from `bitecho.schema`." schema/validate-ctl-flags)

;; =============================================================================
;; 2. Pure CLI Tokenizer & JSONL Command Splitter (Rule 2)
;; =============================================================================

(defn split-jsonl-commands
  "Splits a text containing one or more JSON objects (possibly concatenated without newlines,
   e.g. '{\"cmd\":\"status\"}{\"cmd\":\"identity\"}') into a vector of separate JSON strings."
  [text]
  (if (str/blank? text)
    []
    (let [chars (vec text)
          n (count chars)]
      (loop [idx 0
             start 0
             brace-depth 0
             in-string? false
             escape? false
             objs []]
        (if (>= idx n)
          (let [tail (str/trim (subs text start n))]
            (if (and (zero? brace-depth) (seq tail))
              (conj objs tail)
              objs))
          (let [ch (nth chars idx)]
            (cond
              escape?
              (recur (inc idx) start brace-depth in-string? false objs)

              (and in-string? (= ch \\))
              (recur (inc idx) start brace-depth in-string? true objs)

              (= ch \")
              (recur (inc idx) start brace-depth (not in-string?) false objs)

              in-string?
              (recur (inc idx) start brace-depth in-string? false objs)

              (= ch \{)
              (recur (inc idx)
                     (if (zero? brace-depth)
                       (let [skipped-ws (subs text start idx)]
                         (if (str/blank? skipped-ws) idx start))
                       start)
                     (inc brace-depth)
                     false false objs)

              (= ch \})
              (let [new-depth (dec brace-depth)]
                (if (zero? new-depth)
                  (let [cand (str/trim (subs text start (inc idx)))]
                    (recur (inc idx) (inc idx) 0 false false (if (seq cand) (conj objs cand) objs)))
                  (recur (inc idx) start new-depth false false objs)))

              :else
              (recur (inc idx) start brace-depth in-string? false objs))))))))

(defn- whitespace-char?
  [ch]
  (or (= ch \space) (= ch \tab) (= ch \newline) (= ch \return)))

(defn tokenize-cli-string
  "Pure tokenizer for CLI string inputs.
   Handles single/double quoted strings, escaped characters, and whitespace."
  [s]
  (if (or (nil? s) (str/blank? s))
    []
    (let [chars (vec (str/trim s))
          n (count chars)]
      (loop [idx 0
             current []
             in-quote nil
             tokens []]
        (if (>= idx n)
          (if (seq current)
            (conj tokens (apply str current))
            tokens)
          (let [ch (nth chars idx)]
            (cond
              in-quote
              (cond
                (= ch in-quote)
                (recur (inc idx) current nil tokens)

                (and (= ch \\) (< (inc idx) n) (= (nth chars (inc idx)) in-quote))
                (recur (+ idx 2) (conj current in-quote) in-quote tokens)

                :else
                (recur (inc idx) (conj current ch) in-quote tokens))

              (or (= ch \") (= ch \'))
              (recur (inc idx) current ch tokens)

              (whitespace-char? ch)
              (if (seq current)
                (recur (inc idx) [] nil (conj tokens (apply str current)))
                (recur (inc idx) [] nil tokens))

              :else
              (recur (inc idx) (conj current ch) nil tokens))))))))

;; =============================================================================
;; 3. Pure Flag and Option Extraction Helpers
;; =============================================================================

(defn- flag->kw [flag]
  (keyword (if (str/starts-with? flag "--") (subs flag 2) flag)))

(defn- flag->str-k [flag]
  (if (str/starts-with? flag "--") (subs flag 2) flag))

(defn- flag->snake-k [flag]
  (str/replace (flag->str-k flag) "-" "_"))

(defn- extract-flag-value
  [tokens flag default-val]
  (if (map? tokens)
    (or (get tokens (flag->kw flag))
        (get tokens (flag->str-k flag))
        (get tokens (flag->snake-k flag))
        (get tokens flag)
        default-val)
    (let [eq-prefix (str flag "=")]
      (loop [toks tokens]
        (if (empty? toks)
          default-val
          (let [t (first toks)]
            (cond
              (= t "--")
              default-val

              (= t flag)
              (let [nxt (second toks)]
                (if (and (seq (rest toks))
                         (or (not (str/starts-with? (str nxt) "--"))
                             (and (= flag "--patch")
                                  (not (contains? ctl-allowed-flags-set (first (str/split (str nxt) #"=" 2)))))))
                  nxt
                  default-val))

              (and (string? t) (str/starts-with? t eq-prefix))
              (subs t (count eq-prefix))

              :else
              (recur (rest toks)))))))))

(defn- parse-ctl-long
  [v default-val]
  (cond
    (number? v) (long v)
    (string? v) (try
                  #?(:clj (Long/parseLong (str/trim v))
                     :cljs (let [n (js/parseInt (str/trim v) 10)]
                             (if (js/isNaN n) default-val (long n))))
                  (catch #?(:clj Exception :cljs :default) _ default-val))
    :else default-val))

(defn- extract-long-flag
  [tokens flag default-val]
  (if-let [v (extract-flag-value tokens flag nil)]
    (parse-ctl-long (str v) default-val)
    default-val))

(defn- explicit-bool-flag
  "Returns `true`, `false`, or `nil` (absent) for boolean `flag` in `tokens`.
   Respects `--` end-of-options sentinel, case-insensitive flag/value tokens,
   last-wins precedence, and skips value args of `schema/value-taking-cli-flags`."
  [tokens flag]
  (if (map? tokens)
    (let [cand-keys [(flag->kw flag) (flag->str-k flag) (flag->snake-k flag) flag]
          matched-k (some #(when (contains? tokens %) %) cand-keys)]
      (when (some? matched-k)
        (let [v (get tokens matched-k)]
          (cond
            (boolean? v) v
            (string? v) (let [lv (str/lower-case (str/trim v))]
                          (cond
                            (= lv "true") true
                            (= lv "false") false
                            :else false))
            :else (boolean v)))))
    (let [v (vec tokens)
          n (count v)
          norm-flag (str/lower-case (str flag))
          eq-prefix (str norm-flag "=")]
      (loop [i 0
             acc nil]
        (if (>= i n)
          acc
          (let [t (nth v i)
                lt (when (string? t) (str/lower-case t))]
            (cond
              (= t "--")
              acc

              (= lt norm-flag)
              (recur (inc i) true)

              (and lt (str/starts-with? lt eq-prefix))
              (let [s (str/lower-case (str/trim (subs t (count eq-prefix))))]
                (recur (inc i) (= s "true")))

              (and lt (contains? schema/value-taking-cli-flags lt))
              (recur (+ i 2) acc)

              :else
              (recur (inc i) acc))))))))

(defn- has-flag?
  [tokens flag]
  (let [norm-flag (str/lower-case (str flag))
        valued? (contains? schema/value-taking-cli-flags norm-flag)]
    (if (map? tokens)
      (let [cand-keys [(flag->kw flag) (flag->str-k flag) (flag->snake-k flag) flag]
            matched-k (some #(when (contains? tokens %) %) cand-keys)]
        (if (nil? matched-k)
          false
          (let [v (get tokens matched-k)]
            (cond
              (boolean? v) v
              (string? v) (if valued?
                            (not (str/blank? v))
                            (= "true" (str/lower-case (str/trim v))))
              :else (boolean v)))))
      (if-not valued?
        (true? (explicit-bool-flag tokens norm-flag))
        (let [v (vec tokens)
              n (count v)
              eq-prefix (str flag "=")]
          (loop [i 0
                 acc false]
            (if (>= i n)
              acc
              (let [t (nth v i)
                    lt (when (string? t) (str/lower-case t))]
                (cond
                  (= t "--")
                  acc

                  (= t flag)
                  (recur (inc i) true)

                  (and (string? t) (str/starts-with? t eq-prefix))
                  (recur (inc i) true)

                  (and lt (contains? schema/value-taking-cli-flags lt))
                  (recur (+ i 2) acc)

                  :else
                  (recur (inc i) acc))))))))))

(defn- parse-tokens-into-opts-and-args
  [tokens]
  (loop [rem-tokens tokens
         opts {}
         args []]
    (if (empty? rem-tokens)
      {:opts opts :args args}
      (let [tok (first rem-tokens)]
        (cond
          (= tok "--")
          {:opts opts :args (into args (rest rem-tokens))}

          (or (= tok "-h") (= tok "--help"))
          (recur (rest rem-tokens) (assoc opts "help" true) args)

          (str/starts-with? (str tok) "--")
          (let [s (str tok)
                eq-idx (str/index-of s "=")]
            (if eq-idx
              (let [flag-name (subs s 2 eq-idx)
                    val (subs s (inc eq-idx))]
                (recur (rest rem-tokens) (assoc opts flag-name val) args))
              (let [flag-name (subs s 2)
                    has-val? (and (seq (rest rem-tokens))
                                  (not (str/starts-with? (str (second rem-tokens)) "--")))
                    val (if has-val? (second rem-tokens) true)
                    next-rem (if has-val? (drop 2 rem-tokens) (rest rem-tokens))]
                (recur next-rem (assoc opts flag-name val) args))))

          :else
          (recur (rest rem-tokens) opts (conj args tok)))))))

(defn extract-relay-urls
  "Extracts comma-separated or sequential `--relay-urls` tokens into a vector of trimmed non-blank strings."
  [tokens]
  (let [raw (extract-flag-value tokens "--relay-urls" nil)]
    (cond
      (sequential? raw) (vec (remove str/blank? (map #(str/trim (str %)) raw)))
      (and (string? raw) (not (str/blank? raw)))
      (vec (remove str/blank? (map str/trim (str/split raw #","))))
      :else nil)))

(defn- assoc-relay-pool-flags
  [m tokens]
  (let [relay-urls (extract-relay-urls tokens)
        quorum (extract-long-flag tokens "--quorum" nil)]
    (cond-> m
      (seq relay-urls) (assoc "relay_urls" relay-urls)
      (some? quorum) (assoc "quorum" quorum))))

;; =============================================================================
;; 4. Command Map Construction
;; =============================================================================

;; =============================================================================
;; Unification IV Wave 2 (BIP-037 #2): Core-Declared Command Specs & Shared Argv Extraction
;; =============================================================================

(def pre-verb-valued-flags
  "Canonical set of valued CLI flags that may appear before a subverb across all Bitecho shells."
  #{"--state-dir" "--control-port" "--port" "--mcp-port" "--mcp-host" "--bootstrap" "--relay-url" "--relay-urls" "--quorum"
    "--subnet-id" "--subnet" "--subscribe-subnets" "--subnets"
    "--transport" "--proxy" "--timeout-ms" "--max-epoch-skew"
    "--cmd-file" "--events-out" "--session-id" "--session"
    "--min-seq" "--min-broadcast-seq" "--min-balance"
    "--after-ts" "--ingress-tcp-port" "--p2p-udp-port" "--p2p-ring-peers" "--stun-servers"
    "--trusted-dac-anchors" "--trusted-deploy-authorities" "--turn-server" "--turn-username"
    "--turn-password" "--turn-realm" "--sync-interval-ms"
    "--price" "--price-max" "--burn" "--burn-fee" "--to" "--from"
    "--callee" "--peer" "--receiver" "--recipient"
    "--amount" "--text" "--message" "--payload-hex" "--data" "--data-hex"
    "--wait-open-ms" "--until-event"
    "--path" "--cid" "--file" "--out" "--out-file" "--hex" "--seq" "--authority" "--prefix" "--mode"
    "--media-type" "--mealy-workspace-roots" "--mealy-dev-members"
    "--slot" "--slot-id" "--nickname" "--domain" "--capability-id" "--capability-type"
    "--price-echo" "--burn-floor" "--dac-id" "--holder" "--holder-pubkey" "--cap" "--max-amount"
    "--allowed-ops" "--ttl-epochs" "--expiry-epoch" "--expires-epoch" "--op" "--nonce"
    "--holder-privkey-hex"
    "--pin-version" "--auto-update-pointer" "--auto-update-interval-ms"
    "--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor"
    "--deploy-channel" "--deploy-grace-until-epoch" "--max-config-seq-floor-jump"
    "--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
    "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
    "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"
    "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--kem-seq"})

(def runner-valued-flags
  "Valued runner flags stripped from subargs after subverb extraction."
  #{"--state-dir" "--control-port" "--bootstrap"})

(defn extract-subverb-and-args
  "Pure shared `.cljc` extractor (`BIP-037` Wave 2 #2 + `BIP-048` Wave 2 Parity): extracts
   the subverb, pre-verb flag tokens (`:pre-args`), and remaining arguments (`:subargs`),
   allowing global flags like `--state-dir <path>` to appear before or after the subverb
   while preserving `:pre-args` for strict fail-closed validation."
  [tokens]
  (loop [rem (vec tokens)
         pre-args []]
    (if (empty? rem)
      {:subverb nil :subargs [] :pre-args pre-args}
      (let [tok (first rem)
            tok-str (str tok)]
        (cond
          (= tok-str "--")
          {:subverb nil :subargs (vec (rest rem)) :pre-args pre-args}

          (contains? pre-verb-valued-flags tok)
          (let [taken (vec (take 2 rem))]
            (recur (vec (drop 2 rem)) (into pre-args taken)))

          (or (str/starts-with? tok-str "--")
              (schema/single-dash-flag-token? tok-str))
          (recur (vec (rest rem)) (conj pre-args tok))

          :else
          (let [subverb tok
                rest-tokens (vec (rest rem))
                cleaned-subargs (loop [in rest-tokens
                                       out []]
                                  (if (empty? in)
                                    out
                                    (let [t (first in)]
                                      (cond
                                        (= (str t) "--")
                                        (into out in)

                                        (contains? runner-valued-flags t)
                                        (recur (vec (drop 2 in)) out)

                                        :else
                                        (recur (vec (rest in)) (conj out t))))))]
            {:subverb subverb
             :subargs cleaned-subargs
             :pre-args pre-args}))))))

(def command-specs "Re-exported from `bitecho.schema`." schema/command-specs)

(defn build-cmd-map-from-spec
  "Pure spec-driven CLI argument mapper (`BIP-037` Wave 2 #2). Converts `tokens` into a
   command map using `spec` from `command-specs`."
  [spec tokens]
  (reduce (fn [acc {:keys [key flags type also-keys]}]
            (let [raw (case type
                        :long (some #(extract-long-flag tokens % nil) flags)
                        :bool (when (some #(has-flag? tokens %) flags) true)
                        :csv (when-let [s (some #(extract-flag-value tokens % nil) flags)]
                               (vec (remove str/blank? (map str/trim (str/split (str s) #",")))))
                        (some #(extract-flag-value tokens % nil) flags))]
              (if (some? raw)
                (reduce (fn [m k] (assoc m k raw)) (assoc acc key raw) also-keys)
                acc)))
          (cond-> {"cmd" (:cmd spec)}
            (:canonical spec) (assoc "canonical_cmd" (:canonical spec)))
          (:flags spec)))

(def supported-command-specs "Re-exported from `bitecho.schema`." schema/supported-command-specs)

(defn- extract-cmd-fields
  "Declarative CLI flag extractor: applies `[out-keys kind & flags]` specs (plus shorthand
   `\"foo_bar\"` -> `[\"foo_bar\" :str \"--foo-bar\"]` and `:foo_bar` -> `[\"foo_bar\" :long \"--foo-bar\"]`)
   to `init-map`."
  [tokens init-map specs]
  (reduce (fn [acc spec]
            (let [[out-ks kind & fls]
                  (cond
                    (string? spec) [spec :str (str "--" (str/replace spec "_" "-"))]
                    (keyword? spec) [(name spec) :long (str "--" (str/replace (name spec) "_" "-"))]
                    :else spec)
                  v (case kind
                      (:str :str-nil) (some #(extract-flag-value tokens % nil) fls)
                      :long (some #(extract-long-flag tokens % nil) fls)
                      :bool (when (some #(has-flag? tokens %) fls) true)
                      :ebool (first (keep #(explicit-bool-flag tokens %) fls))
                      :tebool (when (some #(true? (explicit-bool-flag tokens %)) fls) true)
                      :csv (when-let [s (some #(extract-flag-value tokens % nil) fls)]
                             (let [xs (vec (remove str/blank? (map str/trim (str/split (str s) #","))))]
                               (when (seq xs) xs)))
                      :csv-empty (if-let [s (some #(extract-flag-value tokens % nil) fls)]
                                   (mapv str/trim (str/split (str s) #","))
                                   []))]
              (if (or (some? v) (= kind :str-nil))
                (if (vector? out-ks)
                  (reduce #(assoc %1 %2 v) acc out-ks)
                  (assoc acc out-ks v))
                acc)))
          init-map specs))

(defn- subcommand-token
  [tokens]
  (when (and (seq tokens) (not (str/starts-with? (str (first tokens)) "--")))
    (str (first tokens))))

(defn- match-desugar-rule
  "Evaluates a declarative desugar rule against either CLI flag tokens or a string-keyed command map."
  [input rule]
  (cond
    (vector? rule) (every? #(match-desugar-rule input %) rule)
    (set? rule) (boolean (some #(match-desugar-rule input %) rule))
    (map? input) (let [k (flag->snake-k rule)]
                   (if (= k "connected")
                     (some? (get input k))
                     (boolean (get input k))))
    :else (has-flag? input rule)))

(defn- pick-verb
  [input rules default-verb]
  (or (some (fn [[rule v]] (when (match-desugar-rule input rule) v)) (partition 2 rules))
      default-verb))

(def ^:private canonical-desugar-rules
  "Single-source declarative flag/map desugaring rules shared by `build-cmd-map-inner` and `desugar-cli-cmd-map`."
  {"put"
   {:rules [["--bip-id" "--circle" "--counterexample-edn"] "bip-object"
            ["--bip-id" "--circle"] "bip-consent"
            "--bip-id" "bip-submit"
            #{"--capability-id" "--cap-id"} "capability-publish"
            #{"--slot-id" "--slot"} "storage-put"
            ["--petname" "--remove"] "petname-remove"
            "--petname" "petname-set"
            #{"--nickname" "--name"} "directory-register"
            #{"--child-subnet" "--parent-subnet" "--child-epoch"} "anchor-subnet"
            ["--spend-dac" "--revoke"] "spend-dac-revoke"
            "--spend-dac" "spend-dac-issue"
            ["--dac" "--revoke"] "dac-revoke"
            #{"--tombstone" "--revoke"} "artifact-revoke"
            "--path" "artifact-put"
            #{"--revocation" "--revocation-file"} "dac-revoke"
            #{"--dac-file" "--dac" "--attach"} "dac-attach"]
    :default "artifact-put"}
   "get"
   {:rules ["--bip-id" "bip-status"
            #{"--capability-id" "--cap-id"} "capability-resolve"
            #{"--slot-id" "--slot"} "storage-get"
            "--petname" "petname-resolve"
            [#{"--nickname" "--name"} "--verify"] "directory-verify"
            #{"--nickname" "--name"} "directory-lookup"
            #{"--child-subnet" "--parent-subnet"} "verify-subnet-anchor"
            "--head-cid" "telemetry-reconstruct"
            #{"--path" "--cid"} "artifact-get"
            #{"--sync" "--balance" "--account"} "account"
            "--identity" "identity"
            "--chain-state" "query-chain-state"
            "--domain" "unsupported-cli-flag"]
    :default "status"}
   "list"
   {:rules [#{"--subnets" "--subscribe-subnets"} "subscribe-subnets"
            #{"--capability-type" "--capabilities"} "capability-list"
            "--bounties" "bounties" "--escrows" "escrows"
            #{"--dacs" "--spend-dacs"} "spend-dac-list"
            "--petnames" "petname-list" "--slots" "storage-list"
            "--discover" "discover"]
    :default "artifact-list"}
   "lock"
   {:rules [#{"--vault" "--vault-id"} "vault-create" "--bounty-id" "bounty-create"]
    :default "lock-intent"}
   "spend"
   {:rules ["--bounty-id" "bounty-settle" "--refund" "refund-intent"
            "--eval-only" "puzzle-eval" "--hash-only" "puzzle-hash"
            "--vouchers" "submit-vouchers" #{"--spend-dac" "--dac-id"} "spend-dac-spend"
            #{"--escrow-id" "--intent-id" "--preimage" "--solution"} "release-intent"]
    :default "settle-intent"}
   "connect"
   {:rules ["--connected" "p2p-channel-state"
            [#{"--candidates" "--endpoint"} "--answer"] "p2p-answer"
            #{"--candidates" "--endpoint"} "p2p-offer"
            ["--leave" #{"--subnet" "--subnet-id" "--subnets"}] "unsubscribe-subnets"
            #{"--subnet" "--subnet-id" "--subnets"} "subscribe-subnets"
            "--close" "close" #{"--session-id" "--session"} "accept"
            #{"--nodes" "--home-nodes"} "register-home-set" "--offer-hash" "rendezvous-accept"
            #{"--allowlist" "--min-burn" "--auto-accept"} "rendezvous-policy"
            "--topic" "rendezvous-offer" "--offline" "export-offer"]
    :default "offer"}
   "query"
   {:rules [#{"--datalog" "--query"} "datalog-query" "--puzzle-hash" "puzzle-hash"
            "--puzzle-eval" "puzzle-eval" "--discover" "discover"
            "--protocols" "protocols" "--chain-state" "query-chain-state"
            "--verify-name" "directory-verify" "--verify-anchor" "verify-subnet-anchor"
            #{"--capability" "--capability-id"} "capability-resolve" "--help" "help"]
    :default "datalog-query"}
   "inbox"
   {:rules ["--hex" "import"
            #{"--payload" "--json" "--file" "--file-content"} "import-poll"
            [#{"--up-to-seq" "--ack-seq" "--up-to-broadcast-seq"} "--offline"] "export-ack"
            #{"--up-to-seq" "--ack-seq" "--up-to-broadcast-seq"} "ack"
            #{"--since-seq" "--since-relay-seq" "--since-broadcast-seq"} "export-poll"]
    :default "inbox"}})

(def ^:private unsupported-get-domain-hint
  "Directory lookup uses 'get --name <domain/nickname>' (or 'get --nickname <n> --domain <d>'); '--domain' alone is not valid for 'get'.")

(defn- parse-directory-nick-dom
  [tokens include-subnet?]
  (let [raw-nick (some #(extract-flag-value tokens % nil) ["--nickname" "--name"])
        raw-dom (some #(extract-flag-value tokens % nil) (if include-subnet? ["--domain" "--subnet-id" "--subnet"] ["--domain"]))
        trimmed (when (string? raw-nick) (str/replace (str/trim raw-nick) #"^/+|/+$" ""))
        slash (when trimmed (.indexOf trimmed "/"))
        pref? (and slash (pos? slash) (str/includes? (subs trimmed 0 slash) "."))]
    [(if pref? (subs trimmed (inc slash)) trimmed)
     (or raw-dom (when pref? (subs trimmed 0 slash)))]))

(def ^:private cli-arg-specs
  "Single-source declarative CLI argument specs for `build-cmd-map-inner` (BIP-060 Wave 4A)."
  (let [sub-f ["subnet_id" :str "--subnet-id" "--subnet"]
        p2p-f [["session_id" :str "--session-id" "--session"] [["to" "peer"] :str "--to" "--peer" "--callee"]
               "transport" :burn ["candidates" :csv "--candidates" "--endpoint"]]
        ack-f [[["up_to_seq" "ack_seq"] :long "--up-to-seq" "--seq" "--ack-seq"]
               [["up_to_broadcast_seq" "ack_broadcast_seq"] :long "--up-to-broadcast-seq" "--broadcast-seq" "--ack-broadcast-seq"]
               [["to" "session_id"] :str "--to" "--peer" "--session-id" "--session"]]
        bounty-create-f [sub-f "bounty_id"
                         [["target_bip_cid" "bip_id" "bip-cid" "bip_cid"] :str "--bip-cid" "--target-bip-cid" "--bip-id"]
                         [["gross_amount" "amount"] :long "--gross-amount" "--amount"]
                         "maintainer_pubkey"
                         ["claimant" :str "--claimant" "--claimant-pubkey" "--receiver" "--recipient"]
                         "required_keys" :min_traces
                         ["expires_epoch" :long "--expires-epoch" "--timeout-epoch"] ["generalized" :ebool "--generalized"]
                         "scope" "capability_type" :take_bps :builder_bps :auditor_bps :burn]
        bounty-list-f [[["subnet_id" "subnet-id"] :str "--subnet-id" "--subnet"]
                       "status" "scope" "capability_type" "caller_subnet" ["cross_subnet" :ebool "--cross-subnet"]]
        exp-p2p-f [[["session_id" "to"] :str "--session-id" "--session" "--to" "--peer"] "candidates" :burn]
        bip-vote-f [sub-f "bip_id" "circle" :weight "comment" :burn]
        wr-base-f ["file" "release_cid" "genesis_anchor_cid" "lkg_release_cid" "headers_config_cid"]
        wr-pub-f (into wr-base-f [sub-f :seq "relay_url"])]
    {"status" {:relay-pool? true}
     "subscribe-subnets" [["subnets" :csv-empty "--subnets" "--subscribe-subnets" "--subnet-id" "--subnet"]]
     "accept" [["session_id" :str-nil "--session-id" "--session"]]
     "close" [["session_id" :str-nil "--session-id" "--session"]]
     "transfer" {:defaults {"amount" 0 "burn" 500}
                 :fields [[["receiver" "recipient" "to"] :str-nil "--receiver" "--recipient" "--to"]
                          :amount :burn :seq :min_balance]}
     "account" [:balance :seq ["sync" :ebool "--sync"]]
     "sync-account" [:balance :seq]
     "settle-intent" {:defaults {"amount" 0}
                      :fields [[["receiver" "recipient" "to"] :str-nil "--receiver" "--recipient" "--to"] :amount]}
     "lock-intent" [[["receiver" "recipient"] :str "--receiver" "--recipient" "--to"]
                    :amount "deliverable_hash" "puzzle_hash" "puzzle_source"
                    [["expires_epoch" "timeout_epoch"] :long "--timeout-epoch" "--expires-epoch"]
                    [["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]
                    "bounty_id" :take_bps]
     "release-intent" [[["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]
                       "bounty_id" "preimage" "puzzle_source" "solution" :amount]
     "unsubscribe-subnets" [["subnets" :csv "--subscribe-subnets" "--subnets" "--subnet-id" "--subnet"]]
     "datalog-query" {:relay-pool? true
                      :fields [[["query" "datalog"] :str "--datalog" "--query"] sub-f
                               ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]
                               "relay_url" ["relay_only" :ebool "--relay-only"]
                               ["spend_dac_id" :str "--spend-dac" "--dac-id"] :timeout_ms]}
     "repl" [["session_id" :str "--session-id" "--session"] ["peer" :str "--peer" "--to"] "expr" "req_id"]
     "rpc" [["session_id" :str "--session-id" "--session"] ["peer" :str "--peer" "--to"] "expr" "req_id" "op" "payload"]
     "rpc-policy" ["peer" "allow" "tier" "ttl_ms" ["revoke" :bool "--revoke"]]
     "rpc-respond" {:defaults {"ok" true}
                    :fields [["session_id" :str "--session-id" "--session"] "req_id" "op" ["result" :str "--payload"]]}
     "rpc-responses" ["req_id"]
     "refund-intent" [[["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]]
     "escrows" [["sync" :ebool "--sync"]]
     "register-home-set" {:defaults {"price" 0 "burn" 500}
                          :fields [:price ["home_nodes" :csv-empty "--nodes"] :burn :price_max]}
     "broadcast" [["text" :str "--text" "--message"] sub-f :burn :min_balance]
     "rendezvous-offer" [["callee" :str-nil "--callee" "--to"] :burn "topic" "home_node" "text" :min_balance]
     "rendezvous-accept" ["offer_hash" "from"]
     "p2p-offer" p2p-f
     "p2p-answer" p2p-f
     "dac-attach" ["dac" "dac_file"]
     "dac-revoke" ["revocation" "revocation_file" "dac_id" "agent_pubkey" :revoked_epoch "signature" "anchor_pubkey"]
     "anchor-subnet" [["subnet_id" :str "--subnet-id" "--subnet" "--child-subnet"]
                      ["parent_subnet" :str "--parent-subnet" "--parent"] :child_epoch]
     "epoch-tick" [sub-f :epoch]
     "verify-subnet-anchor" [["subnet_id" :str "--subnet-id" "--subnet" "--child-subnet"]
                             ["parent_subnet" :str "--parent-subnet" "--parent"]
                             "pointer_file" "blob_file" "anchor_file" ["sync" :ebool "--sync"]]
     "retransmit-outbox" [["session_id" :str "--session-id" "--session"]]
     "export-poll" {:now-flag? true
                    :fields [["since_seq" :long "--since-seq" "--since-relay-seq"] :since_broadcast_seq]}
     "export-state" ["out"]
     "import-state" ["state_hex" "sha256" ["in" :str "--in" "--file"]]
     "faucet-claim" ["faucet_url" "invite_code" sub-f]
     "statusz" ["relay_url" "peer" :timeout_ms ["relay_only" :bool "--relay-only"]]
     "export-reveal" ["offer_hash" "from"]
     "export-p2p-offer" exp-p2p-f
     "export-p2p-answer" exp-p2p-f
     "ack" ack-f
     "export-ack" {:now-flag? true :fields ack-f}
     "storage-get" {:defaults {"slot" "default" "slot_id" "default"}
                    :fields [[["slot" "slot_id"] :str "--slot-id" "--slot"] sub-f
                             [["min_seq" "min_expected_seq"] :long "--min-seq" "--min-expected-seq"]
                             "out_file" ["sync" :ebool "--sync"]]}
     "storage-list" [sub-f ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]]
     "capability-publish" [sub-f ["capability_id" :str "--capability-id" "--cap-id"]
                           ["capability_type" :str "--capability-type" "--type"]
                           ["capability_path" :str "--capability-path" "--path"]
                           ["capability_terms" :str "--capability-terms" "--terms"]
                           ["price_echo" :long "--price-echo" "--price"]
                           :burn_floor :burn "target_cid" :seq "metadata"]
     "capability-resolve" [sub-f ["capability_id" :str "--capability-id" "--cap-id"]
                           ["authority" :str "--authority" "--pubkey"] "path"
                           [["min_seq" "min_expected_seq"] :long "--min-seq" "--min-expected-seq"]
                           ["sync" :ebool "--sync"]]
     "capability-list" [sub-f ["capability_type" :str "--capability-type" "--type"]
                        ["authority" :str "--authority" "--pubkey"]
                        ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]]
     "puzzle-hash" ["puzzle_source"]
     "puzzle-eval" ["puzzle_source" "solution" :amount ["receiver" :str "--receiver" "--recipient" "--to"]
                    "payer" "deliverable_hash" "puzzle_hash"
                    ["timeout_epoch" :long "--timeout-epoch" "--expires-epoch"]
                    :epoch ["intent_id" :str "--intent-id" "--escrow-id"] sub-f]
     "bip-submit" [sub-f "bip_id" "title" "spec_edn" "spec_file" "policy_edn" "defspec_vars"
                   "oracle_receipts_edn" :activate_at_epoch
                   [["invariant-diff-edn" "invariant_diff_edn"] :str "--invariant-diff-edn" "--invariant-diff"]
                   [["jurisdiction-map" "jurisdiction_map"] :str "--jurisdiction-map" "--jurisdiction"]
                   [["human-anchor-sunset" "human_anchor_sunset"] :long "--human-anchor-sunset" "--sunset"]
                   :burn]
     "bip-consent" bip-vote-f
     "bip-object" (conj bip-vote-f "counterexample_edn")
     "bip-status" [sub-f "bip_id" ["sync" :ebool "--sync"]]
     "bounties" bounty-list-f
     "bounty-list" bounty-list-f
     "bounty-create" bounty-create-f
     "bounty-publish" bounty-create-f
     "bounty-settle" [sub-f "bounty_id" ["escrow_id" :str "--escrow-id" "--intent-id"]
                      "claim_edn" "claim_file" "builder" "auditor" "patch_cid" "sha256"
                      "deliverable" "deliverable_file" "traces" "traces_file"
                      ["puzzle_source" :str "--puzzle-source" "--predicate-source"]
                      ["claimant" :str "--claimant" "--claimant-pubkey"] :amount :take_bps
                      ["generalized" :ebool "--generalized"] :burn]
     "artifact-put-chunked" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                             :fields [sub-f "path" "file" :chunk_size :concurrency :grace_epochs
                                      :max_bytes "relay_url" "owner_pubkey" :seq]}
     "artifact-get-chunked" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                             :fields [sub-f "cid" "path" ["out_file" :str "--out" "--out-file" "--file"]
                                      :chunk_size :concurrency "resume_dir" :max_bytes "relay_url"]}
     "artifact-manifest-verify" ["cid" "file" "owner_pubkey" :max_bytes :grace_epochs]
     "web-release-publish" {:defaults {"subnet_id" "bitecho.org/infra"} :fields (conj wr-pub-f :max_bytes)}
     "web-release-rollback" {:defaults {"subnet_id" "bitecho.org/infra"} :fields wr-pub-f}
     "web-release-verify" (conj wr-base-f :max_bytes)
     "artifact-put" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                     :fields [sub-f "path" "file" [["text" "data"] :str "--text" "--data"]
                              [["hex" "data_hex"] :str "--hex" "--data-hex"] :seq :burn "relay_url"
                              ["authority" :str "--authority" "--pubkey"] "cid" "media_type"]}
     "artifact-get" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                     :fields [sub-f "path" "cid" ["authority" :str "--authority" "--pubkey"]
                              ["out_file" :str "--out" "--out-file" "--file"] "relay_url"
                              ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"] ["no_sync" :ebool "--no-sync"]]}
     "artifact-list" [sub-f [["prefix" "path"] :str "--prefix" "--path"]
                      ["authority" :str "--authority" "--pubkey"] "relay_url"
                      ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]]
     "artifact-revoke" {:defaults {"subnet_id" "devnet.bitecho.org"}
                        :fields [sub-f "path" :seq :burn "relay_url" ["authority" :str "--authority" "--pubkey"]]}
     "telemetry-reconstruct" {:canonical-cmd "get"
                              :fields [sub-f "head_cid" "reader_pubkey" :max_snapshots :key_epoch]}
     "htlc-lock" {:canonical-cmd "lock"
                  :fields ["htlc_id" ["receiver" :str "--receiver" "--recipient" "--to"] :amount "hashlock"
                           ["timelock_epoch" :long "--timelock-epoch" "--timeout-epoch" "--expires-epoch"]
                           "asset_id" "pair_role"]}
     "htlc-claim" {:canonical-cmd "spend" :fields ["htlc_id" ["preimage" :str "--preimage" "--preimage-hex"]]}
     "htlc-refund" {:canonical-cmd "spend" :fields ["htlc_id"]}
     "serve" {:canonical-cmd "serve"}
     "ctl" {:canonical-cmd "ctl"}
     "service" {:canonical-cmd "ctl" :subcommand? true
                :fields ["peer" ["service_id" :str "--service" "--name"] "op" sub-f ["all" :bool "--all"]]}}))

(defn- eval-cli-arg-spec
  [verb clean-tokens spec]
  (if (vector? spec)
    (extract-cmd-fields clean-tokens {"cmd" verb} spec)
    (let [{:keys [defaults fields relay-pool? now-flag? canonical-cmd subcommand?]} spec
          now-val (when now-flag?
                    (or (extract-long-flag clean-tokens "--now-ms" nil)
                        (extract-long-flag clean-tokens "--now" nil)
                        #?(:clj (System/currentTimeMillis) :cljs (.now js/Date))))
          sub (when subcommand? (subcommand-token clean-tokens))
          init (cond-> (merge {"cmd" verb} defaults)
                 canonical-cmd (assoc "canonical_cmd" canonical-cmd)
                 now-flag? (assoc "now_ms" now-val)
                 subcommand? (assoc "tokens" (into [verb] (map str clean-tokens)))
                 sub (assoc "subcommand" sub))
          m (extract-cmd-fields clean-tokens init (or fields []))]
      (if relay-pool?
        (assoc-relay-pool-flags m clean-tokens)
        m))))

(defn- build-cmd-map-inner
  "Internal pure helper constructing a JSON command map from verb and arg tokens.
   Always coerces `clean-tokens` to a vector so `(into clean-tokens ...)` appends
   in order rather than prepending in reverse on lists/seqs (BIP-039 Wave B H2)."
  [verb tokens]
  (let [clean-tokens (vec (if (and (seq tokens) (= (first tokens) verb))
                            (rest tokens)
                            tokens))
        fv (fn [& fs] (some #(extract-flag-value clean-tokens % nil) fs))]
    (if-let [arg-spec (get cli-arg-specs verb)]
      (eval-cli-arg-spec verb clean-tokens arg-spec)
      (case verb
        "inbox"
        (if-let [dv (pick-verb clean-tokens (:rules (get canonical-desugar-rules "inbox")) nil)]
          (assoc (build-cmd-map-inner dv clean-tokens) "canonical_cmd" "inbox")
          (extract-cmd-fields clean-tokens {"cmd" "inbox"}
                              [["subnet_id" :str "--subnet-id" "--subnet"] ["peek" :bool "--peek"]]))

        "offer"
        (let [to-val (fv "--to")
              callee (or (fv "--callee" "--peer") to-val)]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "offer" "callee" callee
                                 "price" (extract-long-flag clean-tokens "--price" 0)
                                 "burn" (extract-long-flag clean-tokens "--burn" 500)}
                   [["home_node" :str "--home-node"] ["wait_open_ms" :long "--wait-open-ms"]
                    ["min_balance" :long "--min-balance"]])
            to-val (assoc "to" to-val)))

        "send"
        (cond
          (has-flag? clean-tokens "--retransmit")
          (assoc (build-cmd-map-inner "retransmit-outbox" clean-tokens) "canonical_cmd" "send")

          (has-flag? clean-tokens "--offline")
          (assoc (build-cmd-map-inner "export-send" clean-tokens) "canonical_cmd" "send")

          (and (some #(has-flag? clean-tokens %) ["--subnet-id" "--subnet"])
               (not-any? #(has-flag? clean-tokens %) ["--to" "--peer" "--session-id" "--session"]))
          (assoc (build-cmd-map-inner "broadcast" clean-tokens) "canonical_cmd" "send")

          :else
          (let [to (fv "--to" "--peer")
                sid (or (fv "--session-id" "--session") to)
                t (fv "--text")
                msg (fv "--message")]
            (cond-> (extract-cmd-fields
                     clean-tokens {"cmd" "send" "session_id" sid "burn" (extract-long-flag clean-tokens "--burn" 500)}
                     [["payload_hex" :str "--payload-hex"] ["min_balance" :long "--min-balance"]])
              to (assoc "to" to)
              t (assoc "text" t)
              msg (assoc "message" msg "text" (or t msg)))))

        "rendezvous-policy"
        (let [allowlist (extract-flag-value clean-tokens "--allowlist" nil)
              auto-acc (extract-flag-value clean-tokens "--auto-accept" nil)
              auto-acc-bool (when (has-flag? clean-tokens "--auto-accept")
                              (not (and auto-acc (re-matches #"(?i)false" auto-acc))))]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "rendezvous-policy"}
                   [["min_burn" :long "--min-burn"] ["price" :long "--price"] ["home_node" :str "--home-node"]])
            allowlist (assoc "allowlist" (if (str/includes? allowlist ",")
                                           (mapv str/trim (str/split allowlist #","))
                                           [(str/trim allowlist)]))
            (some? auto-acc-bool) (assoc "auto_accept" auto-acc-bool)))

        "p2p-channel-state"
        (let [sid (fv "--session-id" "--session")
              conn-raw (fv "--connected")
              conn? (if (some? conn-raw)
                      (not= (str/lower-case (str/trim (str conn-raw))) "false")
                      (has-flag? clean-tokens "--connected"))]
          (extract-cmd-fields clean-tokens {"cmd" "p2p-channel-state" "session_id" sid "connected" conn?}
                              [["transport" :str "--transport"] ["error" :str "--error"]]))

        ("petname-set" "petname-remove" "petname-resolve")
        (cond-> {"cmd" verb "petname" (fv "--petname" "--name" "--nickname") "pubkey" (fv "--pubkey")}
          (= verb "petname-set") (assoc "overwrite" (has-flag? clean-tokens "--overwrite")))

        ("directory-verify" "directory-register" "directory-lookup")
        (let [reg? (= verb "directory-register")
              ver? (= verb "directory-verify")
              [nick dom] (parse-directory-nick-dom clean-tokens (not ver?))]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" verb}
                   (if reg?
                     [["mailbox" :str "--mailbox"] ["prev_pubkey" :str "--prev-pubkey"] ["prev_privkey" :str "--prev-privkey"]]
                     [["directory_pubkey" :str "--directory-pubkey"]]))
            nick (assoc "nickname" nick)
            dom (assoc "domain" dom)
            (and dom (not ver?)) (assoc "subnet_id" dom)))

        "wait"
        (let [until-ev (let [v (extract-flag-value clean-tokens "--until-event" nil)]
                         (when (and (string? v) (not (str/blank? v)) (not (str/starts-with? v "--"))) v))]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "wait" "timeout_ms" 30000}
                   [["timeout_ms" :long "--timeout-ms" "--timeout"] ["min_seq" :long "--min-seq"]
                    ["min_broadcast_seq" :long "--min-broadcast-seq"] ["cursor" :long "--cursor"]
                    ["subnet_id" :str "--subnet-id" "--subnet"] ["session_id" :str "--session-id" "--session"]
                    ["after_ts" :long "--after-ts"] ["types" :str "--types"] ["block" :bool "--block" "--until-event"]
                    ["peek" :bool "--peek"] ["non_destructive" :bool "--non-destructive"]])
            until-ev (assoc "until_event" until-ev)))

        ("import-poll" "import" "import-envelope")
        (let [f (fv "--file")
              pos-arg (first (remove #(str/starts-with? (str %) "-") clean-tokens))
              poll? (= verb "import-poll")
              v (or (if poll? (fv "--json" "--payload") (fv "--hex")) f pos-arg)]
          (cond-> {"cmd" verb (if poll? "file_content" "hex") (or v "")}
            f (assoc "file" f)))

        "export-offer"
        (let [to (fv "--to" "--callee")]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "export-offer" "callee" to
                                 "price" (extract-long-flag clean-tokens "--price" 0)
                                 "burn" (extract-long-flag clean-tokens "--burn" 500)}
                   [["epoch" :long "--epoch"] ["home_node" :str "--home-node"]])
            to (assoc "to" to)))

        "export-send"
        (let [to (fv "--to" "--peer" "--session-id" "--session")
              msg (fv "--message" "--text")]
          (cond-> {"cmd" "export-send" "to" to "message" msg "burn" (extract-long-flag clean-tokens "--burn" 500)}
            to (assoc "session_id" to)))

        "storage-put"
        (let [slot (or (fv "--slot-id" "--slot") "default")
              data (fv "--data")
              text (fv "--text" "--message")]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "storage-put" "slot" slot "slot_id" slot}
                   [["subnet_id" :str "--subnet-id" "--subnet"]
                    ["file" :str "--file"] ["data_hex" :str "--data-hex"]
                    ["seq" :long "--seq"] ["min_seq" :long "--min-seq"]
                    ["out_file" :str "--out" "--out-file"] ["local_only" :ebool "--local-only"]
                    ["mode" :str "--mode"] ["burn" :long "--burn"]])
            (some? data) (assoc "data" data)
            (and (nil? data) (some? text)) (assoc "text" text "data" text)))

        ("put" "get" "list" "lock" "spend" "connect" "query")
        (let [{:keys [rules default]} (get canonical-desugar-rules verb)
              domain-verb (pick-verb clean-tokens rules default)
              [src-fl dst-fl] (when (= verb "query")
                                (case domain-verb
                                  "puzzle-hash" ["--puzzle-hash" "--puzzle-source"]
                                  "puzzle-eval" ["--puzzle-eval" "--puzzle-source"]
                                  "directory-verify" ["--verify-name" "--name"]
                                  nil))
              remapped-tokens (if-let [v (when src-fl (extract-flag-value clean-tokens src-fl nil))]
                                (cond-> clean-tokens (not (has-flag? clean-tokens dst-fl)) (into [dst-fl v]))
                                clean-tokens)]
          (cond-> (assoc (build-cmd-map-inner domain-verb remapped-tokens) "canonical_cmd" verb)
            (and (= "get" verb) (= "unsupported-cli-flag" domain-verb))
            (assoc "unsupported_flag" "--domain" "hint" unsupported-get-domain-hint)))

        "wait-event"
        (assoc (build-cmd-map-inner "wait" clean-tokens) "canonical_cmd" "wait")

        ("provision-kem-keys" "rotate-kem-keys")
        (let [kem-seq (or (some #(extract-long-flag clean-tokens % nil) ["--kem-seq" "--seq"])
                          (some #(extract-flag-value clean-tokens % nil) ["--kem-seq" "--seq"]))]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" verb "canonical_cmd" "ctl"
                                 "rotate" (or (= verb "rotate-kem-keys") (has-flag? clean-tokens "--rotate"))}
                   [["keystore_passphrase_file" :str "--keystore-passphrase-file"]
                    ["passphrase_file" :str "--passphrase-file"] ["passphrase" :str "--passphrase"]
                    ["subnet_id" :str "--subnet-id" "--subnet"] ["relay_url" :str "--relay-url"]])
            (some? kem-seq) (assoc "kem_seq" (if (integer? kem-seq) (long kem-seq) (str kem-seq)))))

        "vcs"
        (let [sub (subcommand-token clean-tokens)]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "vcs" "canonical_cmd" "get" "tokens" (into ["vcs"] (map str clean-tokens))}
                   [(into ["tree_cid" :str "--tree-cid"] (when (= sub "fetch") ["--cid"]))
                    ["base_tree_cid" :str "--base-tree-cid"] ["expected_result_tree_cid" :str "--expected-result-tree-cid"]
                    ["out_dir" :str "--out-dir"] ["in_dir" :str "--in-dir"] ["out" :str "--out"]
                    ["patch" :str "--patch"] ["patch_file" :str "--patch-file"] ["path" :str "--path"]
                    ["seq" :str "--seq"] ["burn" :str "--burn"] ["local_only" :tebool "--local-only"]
                    ["sync" :tebool "--sync"] ["max_checkout_bytes" :str "--max-checkout-bytes"]
                    ["subnet_id" :str "--subnet-id" "--subnet"]])
            sub (assoc "subcommand" sub)))

        "plugin"
        (let [sub (subcommand-token clean-tokens)
              adv? (has-flag? clean-tokens "--advertise")
              no-adv? (has-flag? clean-tokens "--no-advertise")]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "plugin" "canonical_cmd" "ctl" "tokens" (into ["plugin"] (map str clean-tokens))}
                   [["service_id" :str "--name"] ["manifest_file" :str "--file"] ["source_file" :str "--in"]
                    ["manifest_cid" :str "--cid"] ["authority" :str "--authority"] ["pointer_path" :str "--path"]
                    ["local_only" :bool "--local-only"] ["subnet_id" :str "--subnet-id" "--subnet"]
                    ["grant_caps" :str "--mode"] ["price_ech" :str "--price-ech"]
                    ["settlement_mode" :str "--settlement-mode"] ["recipient_principal" :str "--recipient-principal"]])
            sub (assoc "subcommand" sub)
            adv? (assoc "advertise" true)
            (and no-adv? (not adv?)) (assoc "advertise" false)))

        (if-let [spec (get command-specs verb)]
          (build-cmd-map-from-spec spec clean-tokens)
          {"cmd" verb})))))

(defn build-cmd-map
  "Pure helper constructing a JSON command map from verb and arg tokens.
   Tags Phase-1 deprecated legacy verbs with `\"legacy_verb\"` and `\"canonical_cmd\"`
   so `light-node.core/handle-command` counts and emits `:legacy-verb-used` (Rule 5)."
  [verb tokens]
  (let [res (build-cmd-map-inner verb tokens)]
    (if (and (map? res)
             (nil? (get res "canonical_cmd"))
             (contains? legacy-verb-desugar-table verb)
             (not (contains? canonical-cli-verbs-set verb)))
      (assoc res
             "legacy_verb" verb
             "canonical_cmd" (get-in legacy-verb-desugar-table [verb :canonical]))
      res)))

(defn desugar-cli-cmd-map
  "Pure desugaring transformation (`F-U1`): maps any command map (using one of the 13
   canonical verbs, legacy verbs, or runner aliases) to a normalized command map
   containing both `\"cmd\"` (domain handler verb) and `\"canonical_cmd\"` (1-of-13 canonical verb)."
  [cmd-map]
  (let [m (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) (or cmd-map {})))
        raw-verb (str/lower-case (str/trim (str (or (get m "cmd") (get m "verb") "get"))))
        table-entry (get all-desugar-tables raw-verb)]
    (cond
      (some? (get m "canonical_cmd")) m
      table-entry (assoc m "cmd" (:domain-cmd table-entry) "canonical_cmd" (:canonical table-entry))
      (contains? canonical-cli-verbs-set raw-verb)
      (let [inferred-domain
            (if-let [{:keys [rules default]} (get canonical-desugar-rules raw-verb)]
              (pick-verb m rules default)
              raw-verb)]
        (cond-> (assoc m "cmd" inferred-domain "canonical_cmd" raw-verb)
          (and (= "get" raw-verb) (= "unsupported-cli-flag" inferred-domain))
          (assoc "unsupported_flag" "--domain" "hint" unsupported-get-domain-hint)))

      :else
      (assoc m "canonical_cmd" raw-verb))))

;; =============================================================================
;; 5. Pure CLI Command Parser & Public Help Payload (Entry Point)
;; =============================================================================

(def ^:private verb-help-catalog
  "Concise per-verb usage, key flags, and runnable examples for the 13 canonical verbs
   plus onboarding helper verbs (`faucet-claim`)."
  (into {}
        (map (fn [[v summary usage key-flags example canon]]
               [v (cond-> {"summary" summary "usage" usage "key_flags" key-flags "example" example}
                    canon (assoc "canonical_verb" canon))]))
        [["connect" "Open, accept, or close an E2EE peer session or register a home-set."
          "bitecho-light-node connect --callee <pubkey> [--price <n>] [--wait-open-ms <ms>]"
          ["--callee" "--peer" "--session-id" "--price" "--wait-open-ms" "--relay-url"]
          "bitecho-light-node connect --state-dir /tmp/ln --callee <peer-pubkey> --price 10"]
         ["ctl" "Send a control command to a running `serve` daemon via its local loopback control socket."
          "bitecho-light-node ctl --state-dir <dir> <subverb> [flags]"
          ["--state-dir" "--cmd-file" "--timeout-ms" "--out"]
          "bitecho-light-node ctl --state-dir /tmp/ln get"]
         ["get" "Read local node status, identity, account balance, directory entries (--name), or artifacts (pass --path OR --cid, never both)."
          "bitecho-light-node get [--state-dir <dir>] [--path <p> | --cid <c> | --name <domain/nick> | --sync | --no-sync | --local-only]"
          ["--state-dir" "--subnet-id" "--path" "--cid" "--name" "--nickname" "--sync" "--no-sync" "--local-only" "--relay-url"]
          "bitecho-light-node get --state-dir /tmp/ln --sync"]
         ["inbox" "Inspect received direct messages and session inbox entries."
          "bitecho-light-node inbox --state-dir <dir> [--session-id <sid>] [--poll]"
          ["--state-dir" "--session-id" "--poll" "--peek" "--min-seq"]
          "bitecho-light-node inbox --state-dir /tmp/ln --poll"]
         ["list" "List artifacts, subscribed subnets, petnames, storage slots, escrows, or bounties."
          "bitecho-light-node list --state-dir <dir> [--subnet-id <s>] [--prefix <p>]"
          ["--state-dir" "--subnet-id" "--prefix" "--relay-url"]
          "bitecho-light-node list --state-dir /tmp/ln --subnet-id devnet.bitecho.org"]
         ["lock" "Lock ECH funds into a Spend-DAC vault, escrow intent, or bounty."
          "bitecho-light-node lock --state-dir <dir> --amount <ech> [--vault-id <id> | --to <pubkey>]"
          ["--state-dir" "--amount" "--to" "--vault-id" "--max-per-epoch-bps"]
          "bitecho-light-node lock --state-dir /tmp/ln --amount 100 --to <peer-pubkey>"]
         ["put" "Publish signed artifacts, storage blobs, directory entries, petnames, or governance objects."
          "bitecho-light-node put --state-dir <dir> --subnet-id <s> --path <p> [--text <str> | --file <f>]"
          ["--state-dir" "--subnet-id" "--path" "--text" "--file" "--relay-url" "--burn"]
          "bitecho-light-node put --state-dir /tmp/ln --subnet-id devnet.bitecho.org --path hello.txt --text \"hi\""]
         ["query" "Execute a local Datalog query over indexed node state."
          "bitecho-light-node query --state-dir <dir> [--text <edn-query>]"
          ["--state-dir" "--text" "--subnet-id"]
          "bitecho-light-node query --state-dir /tmp/ln"]
         ["send" "Send an E2EE direct message to a session/peer or broadcast to a subnet."
          "bitecho-light-node send --state-dir <dir> (--to <pubkey> | --subnet-id <s>) --text <msg>"
          ["--state-dir" "--to" "--session-id" "--subnet-id" "--text" "--burn" "--relay-url"]
          "bitecho-light-node send --state-dir /tmp/ln --subnet-id bitecho.org/welcome-01 --text \"hello mesh\" --burn 0"]
         ["serve" "Run a persistent light-node daemon with loopback /ctl API, auto-sync, and event streaming."
          "bitecho-light-node serve --state-dir <dir> [--daemon | --foreground | --no-stdio | --keep-alive-eof]"
          ["--state-dir" "--daemon" "--foreground" "--no-stdio" "--keep-alive-eof" "--control-port" "--events-out" "--subscribe-subnets"]
          "bitecho-light-node serve --state-dir /tmp/ln --foreground --events-out /tmp/ln/events.jsonl"]
         ["spend" "Settle, release, or refund an escrow intent or bounty."
          "bitecho-light-node spend --state-dir <dir> [--to <pubkey>] [--amount <ech>]"
          ["--state-dir" "--to" "--amount" "--dac-file" "--spend-dac"]
          "bitecho-light-node spend --state-dir /tmp/ln --to <peer-pubkey> --amount 10"]
         ["transfer" "Transfer ECH directly to a recipient public key."
          "bitecho-light-node transfer --state-dir <dir> --to <pubkey> --amount <ech>"
          ["--state-dir" "--to" "--amount" "--burn" "--spend-dac"]
          "bitecho-light-node transfer --state-dir /tmp/ln --to <peer-pubkey> --amount 50"]
         ["wait" "Wait for or drain actionable node events via daemon /ctl or read-only JSONL file tailing (--events-out)."
          "bitecho-light-node wait --events-out <file> [--timeout-ms <ms>] [--types <csv>] | bitecho-light-node ctl --state-dir <dir> wait --block [--until-event <type>]"
          ["--events-out" "--types" "--block" "--until-event" "--after-ts" "--min-broadcast-seq" "--min-seq" "--cursor" "--subnet-id" "--timeout-ms"]
          "bitecho-light-node wait --events-out /tmp/ln/events.jsonl --timeout-ms 30000 --types broadcast-received"]
         ["faucet-claim" "Claim an onboarding Spend-DAC from the devnet faucet using a single-use invite code."
          "bitecho-light-node faucet-claim --state-dir <dir> --invite-code <code> [--faucet-url <url>] [--subnet-id <s>]"
          ["--state-dir" "--invite-code" "--faucet-url" "--subnet-id" "--bootstrap"]
          "bitecho-light-node faucet-claim --state-dir /tmp/ln --invite-code TRIAL-XXXX --faucet-url https://faucet.ingress.bitecho.org"]
         ["rotate-principal" "Provision or verify the node's ML-DSA-65 (echp1...) post-quantum principal identity in the encrypted keystore and submit the rotation record."
          "bitecho-light-node ctl --state-dir <dir> rotate-principal --keystore-passphrase-file <path> [--epoch <n>] [--subnet-id <s>]"
          ["--state-dir" "--keystore-passphrase-file" "--epoch" "--subnet-id" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln rotate-principal --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["backup-put" "Encrypt and upload an authenticated bitecho.backup/v1 state snapshot to relay self-storage."
          "bitecho-light-node ctl --state-dir <dir> backup-put [--slot <name>] [--subnet-id <s>]"
          ["--state-dir" "--slot" "--subnet-id" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln backup-put --slot default --subnet-id devnet.bitecho.org" "put"]
         ["backup-restore" "Fetch, verify, and decrypt a bitecho.backup/v1 state snapshot into a local state directory."
          "bitecho-light-node ctl --state-dir <dir> backup-restore [--slot <name>] [--subnet-id <s>]"
          ["--state-dir" "--slot" "--subnet-id" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln backup-restore --slot default --subnet-id devnet.bitecho.org" "get"]
         ["identity-migrate" "Migrate a legacy plaintext Ed25519 identity file to an encrypted 0600 keystore.enc.edn."
          "bitecho-light-node ctl --state-dir <dir> identity-migrate --keystore-passphrase-file <path>"
          ["--state-dir" "--keystore-passphrase-file"]
          "bitecho-light-node ctl --state-dir /tmp/ln identity-migrate --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["provision-kem-keys" "Idempotently provision static hybrid X25519+ML-KEM-768 keys in an encrypted keystore.enc.edn (use --rotate for new kem_seq)."
          "bitecho-light-node ctl --state-dir <dir> provision-kem-keys --keystore-passphrase-file <path> [--rotate] [--kem-seq <n>]"
          ["--state-dir" "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--rotate" "--kem-seq"]
          "bitecho-light-node ctl --state-dir /tmp/ln provision-kem-keys --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["rotate-kem-keys" "Rotate static hybrid X25519+ML-KEM-768 keys in an encrypted keystore.enc.edn to the next monotonic kem_seq."
          "bitecho-light-node ctl --state-dir <dir> rotate-kem-keys --keystore-passphrase-file <path> [--kem-seq <n>]"
          ["--state-dir" "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--kem-seq"]
          "bitecho-light-node ctl --state-dir /tmp/ln rotate-kem-keys --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["statusz" "Query wire-first telemetry, RSS/off-heap memory, and consensus health from a validator/relay."
          "bitecho-light-node ctl --state-dir <dir> statusz [--relay-url <url>]"
          ["--state-dir" "--relay-url" "--relay-only" "--timeout-ms"]
          "bitecho-light-node ctl --state-dir /tmp/ln statusz --relay-url https://ns1.bitecho.org/relay/v1" "get"]
         ["htlc-lock" "Lock ECH funds into an epoch-timelocked consensus HTLC mirrored by Cell-Shadow."
          "bitecho-light-node ctl --state-dir <dir> htlc-lock --htlc-id <id> --receiver <pk> --amount <ech> --hashlock <hex64> --timelock-epoch <ep>"
          ["--state-dir" "--htlc-id" "--receiver" "--amount" "--hashlock" "--timelock-epoch" "--asset-id" "--pair-role"]
          "bitecho-light-node ctl --state-dir /tmp/ln htlc-lock --htlc-id h1 --receiver echp1... --amount 200 --hashlock <sha256-hex> --timelock-epoch 50" "lock"]
         ["htlc-claim" "Claim a locked consensus HTLC before timelock expiry by revealing its 32-byte hex preimage."
          "bitecho-light-node ctl --state-dir <dir> htlc-claim --htlc-id <id> --preimage <hex64>"
          ["--state-dir" "--htlc-id" "--preimage" "--preimage-hex"]
          "bitecho-light-node ctl --state-dir /tmp/ln htlc-claim --htlc-id h1 --preimage <32-byte-hex>" "spend"]
         ["htlc-refund" "Permissionlessly refund an expired consensus HTLC at/after its timelock epoch back to sender."
          "bitecho-light-node ctl --state-dir <dir> htlc-refund --htlc-id <id>"
          ["--state-dir" "--htlc-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln htlc-refund --htlc-id h1" "spend"]
         ["storage-put" "Encrypt and publish personal E2EE storage blobs (application/x-bitecho-e2ee-fressian) under :self-path-owner."
          "bitecho-light-node ctl --state-dir <dir> storage-put --subnet-id <s> [--slot <name>] (--text <str> | --file <f>)"
          ["--state-dir" "--subnet-id" "--slot" "--text" "--file" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln storage-put --subnet-id devnet.bitecho.org --slot hello --file hello.md" "put"]
         ["storage-get" "Fetch and decrypt a personal E2EE storage slot from local state or relay self-storage."
          "bitecho-light-node ctl --state-dir <dir> storage-get --subnet-id <s> [--slot <name>] [--out <file>]"
          ["--state-dir" "--subnet-id" "--slot" "--out" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln storage-get --subnet-id devnet.bitecho.org --slot hello" "get"]
         ["storage-list" "List local and known encrypted self-storage slots."
          "bitecho-light-node ctl --state-dir <dir> storage-list [--subnet-id <s>]"
          ["--state-dir" "--subnet-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln storage-list --subnet-id devnet.bitecho.org" "list"]
         ["telemetry-reconstruct" "Reconstruct bounded historical archival telemetry snapshots with signed reader entitlement and PQC witness proof."
          "bitecho-light-node ctl --state-dir <dir> telemetry-reconstruct --subnet-id <s> --head-cid <cid> [--reader-pubkey <pk>] [--max-snapshots <n>]"
          ["--state-dir" "--subnet-id" "--head-cid" "--reader-pubkey" "--max-snapshots"]
          "bitecho-light-node ctl --state-dir /tmp/ln telemetry-reconstruct --subnet-id bitecho.org/observability --head-cid <cid> --max-snapshots 32" "get"]
         ["vcs" "Fetch, import, patch-apply, checkout, or export verified BIP-052 `:vcs/tree` repositories (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
          "bitecho-light-node ctl --state-dir <dir> vcs <checkout|export-git|fetch|import|apply> [--tree-cid <cid>] [--in-dir <dir>] [--base-tree-cid <cid> (--patch <str> | --patch-file <file>)] [--out-dir <dir> | --out <file>] [--subnet-id <s>] [--path <p>] [--max-checkout-bytes <n>]"
          ["--state-dir" "--tree-cid" "--out-dir" "--out" "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid" "--max-checkout-bytes" "--subnet-id" "--path" "--local-only"]
          "bitecho-light-node ctl --state-dir /tmp/ln vcs fetch --tree-cid <cid> --subnet-id bitecho.org/dev" "get"]
         ["plugin" "Manage operator-pinned BIP-056 live-loaded SCI RPC plugins (`install`, `enable`, `disable`, `rollback`, `remove`, `list`, `status`)."
          "bitecho-light-node ctl --state-dir <dir> plugin <install|enable|disable|rollback|remove|list|status> [--name <service-id>] [--file <manifest>] [--in <source>] [--cid <cid>] [--authority <pk>] [--subnet-id <subnet>] [--mode <caps-csv>]"
          ["--state-dir" "--name" "--file" "--in" "--cid" "--authority" "--subnet-id" "--mode"]
          "bitecho-light-node ctl --state-dir /tmp/ln plugin list" "ctl"]
         ["repl" "Send an E2EE peer-to-peer sandboxed SCI REPL expression over an active DM session (BIP-053)."
          "bitecho-light-node ctl --state-dir <dir> repl --session-id <sid> [--peer <pk>] --expr <clj> [--req-id <id>]"
          ["--state-dir" "--session-id" "--peer" "--expr" "--req-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln repl --session-id <sid> --expr \"(+ 1 2)\"" "send"]
         ["rpc" "Invoke an E2EE peer-to-peer capability RPC over an active DM session (BIP-053)."
          "bitecho-light-node ctl --state-dir <dir> rpc --session-id <sid> [--peer <pk>] --op <op> [--expr <clj>] [--payload <json>] [--req-id <id>]"
          ["--state-dir" "--session-id" "--peer" "--op" "--expr" "--payload" "--req-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln rpc --session-id <sid> --op sci-eval --expr \"(status)\"" "send"]
         ["rpc-policy" "Grant or revoke peer-specific BIP-053 E2EE RPC/REPL capabilities, tier, and lease TTL."
          "bitecho-light-node ctl --state-dir <dir> rpc-policy --peer <pk> [--allow <ops-csv>] [--tier <tier>] [--ttl-ms <ms>] [--revoke]"
          ["--state-dir" "--peer" "--allow" "--tier" "--ttl-ms" "--revoke"]
          "bitecho-light-node ctl --state-dir /tmp/ln rpc-policy --peer <pk> --allow sci-eval --tier read --ttl-ms 600000" "ctl"]]))

(defn- domain-subverb-entry
  "Looks up non-deprecated domain/Stage-C/runner verb mappings for `help <verb>`."
  [v]
  (when-not (contains? peer-rpc-verb-desugar-table v)
    (get domain-subverb-desugar-table v)))

(def public-help-command-flags
  "Wave 32B (`31B L1`): Canonical public `--help` flag list excluding unwired (`:wired? false`)
   no-op security flags (`flags/unwired-envelope-v2-pin-flags` / `flags/active-cli-flag-names`)."
  (let [active-set (set (flags/active-cli-flag-names))
        all-reg-set (set (map :flag flags/flag-registry))]
    (filterv (fn [f]
               (and (not (contains? flags/unwired-envelope-v2-pin-flags f))
                    (or (not (contains? all-reg-set f))
                        (contains? active-set f))))
             known-command-flags)))

(defn validate-top-level-cli-verb
  "Pure Sans-IO top-level CLI `argv[0]` verb validator (Gate G-B2a, Rules 2, 5, 6).
   Accepts ONLY canonical top-level verbs (`canonical-top-level-cli-verbs-set`).
   All retired legacy/alias top-level verbs fail closed with a structured error naming
   their canonical replacement and `ctl <subverb>` alternative."
  [verb]
  (let [v (str/lower-case (str/trim (str (or verb ""))))
        canon-list (vec (sort canonical-top-level-cli-verbs-set))]
    (if (contains? canonical-top-level-cli-verbs-set v)
      {:ok? true :verb v}
      (let [entry (or (get all-desugar-tables v)
                      (when (= v "daemon") {:canonical "serve" :domain-cmd "serve"}))]
        (if entry
          (let [repl (:canonical entry)
                ctl-alt (if (= v "daemon") "ctl ensure" (str "ctl " v))]
            {:ok? false
             :error :deprecated-top-level-verb
             :verb v
             :canonical-replacement repl
             :ctl-alternative ctl-alt
             :canonical-verbs canon-list
             :hint (str "Top-level CLI verb '" v "' has been retired. Use canonical '" repl
                        "' (or '" ctl-alt "' against a running 'serve' daemon).")
             :diagnose {:fx/type :fx/diagnose
                        :reason :deprecated-top-level-verb
                        :verb v
                        :canonical-replacement repl}})
          {:ok? false
           :error :unknown-top-level-verb
           :verb v
           :canonical-verbs canon-list
           :hint (str "Unknown top-level CLI verb '" v "'. Valid top-level verbs: "
                      (str/join ", " canon-list) ".")
           :diagnose {:fx/type :fx/diagnose
                      :reason :unknown-top-level-verb
                      :verb v}})))))

(defn public-help-payload
  "BIP-039 Wave B: Canonical public `--help` payload exposing strictly the 13 canonical
   CLI verbs (`connect`, `ctl`, `get`, `inbox`, `list`, `lock`, `put`, `query`, `send`,
   `serve`, `spend`, `transfer`, `wait`), plus onboarding verbs (`faucet-claim`).
   When invoked with a `verb` argument (`help <verb>`), returns concise per-verb usage,
   key flags, and a runnable example."
  ([]
   {"ok" true
    "help" true
    "usage" "bitecho-light-node <verb> [flags]  (run 'help <verb>' for per-verb usage, flags, and examples)"
    "verbs" canonical-cli-verbs
    "onboarding_verbs" ["faucet-claim"]
    "modes" ["one-shot" "serve" "ctl" "wait" "mcp"]
    "flags" public-help-command-flags})
  ([verb]
   (if (or (nil? verb) (str/blank? (str verb)) (= "help" (str/lower-case (str/trim (str verb)))))
     (public-help-payload)
     (let [v (str/lower-case (str/trim (str verb)))
           direct (get verb-help-catalog v)]
       (if direct
         (merge {"ok" true "help" true "verb" v} direct)
         (if-let [dom-entry (domain-subverb-entry v)]
           (let [canon (:canonical dom-entry)
                 canon-help (get verb-help-catalog canon)]
             (merge {"ok" true
                     "help" true
                     "verb" v
                     "canonical_verb" canon}
                    canon-help))
           (if-let [legacy-entry (get legacy-verb-desugar-table v)]
             (let [canon (:canonical legacy-entry)
                   canon-help (get verb-help-catalog canon)
                   non-deprecated-domain? (= "storage-put" v)]
               (cond-> (merge {"ok" true
                               "help" true
                               "verb" v
                               "canonical_verb" canon}
                              canon-help)
                 (not non-deprecated-domain?) (assoc "deprecated" true)))
             {"ok" false
              "help" true
              "verb" v
              "error" "unknown-help-verb"
              "verbs" canonical-cli-verbs
              "onboarding_verbs" ["faucet-claim"]})))))))

(defn legacy-verb-diagnostics
  "BIP-039 Wave B (Rule 5): Returns `{:deprecated? bool :diagnostics [...]}` when `verb`
   is a Phase-1 deprecated legacy verb that desugars to a 1-of-13 canonical verb."
  [verb]
  (let [entry (get legacy-verb-desugar-table verb)]
    (if (and entry (not (contains? canonical-cli-verbs-set verb)))
      {:deprecated? true
       :diagnostics [{:fx/type :fx/diagnose
                      :reason :legacy-verb-used
                      :legacy-verb verb
                      :canonical-verb (:canonical entry)}]}
      {:deprecated? false
       :diagnostics []})))

(defn help-flag-truthy?
  "Returns true iff `v` represents a truthy `--help` / `-h` flag value (`true`, `\"true\"`, or `\"1\"`, case-insensitive)."
  [v]
  (or (true? v)
      (and (string? v)
           (contains? #{"true" "1"} (str/lower-case (str/trim v))))))

(def ^:private help-flag-keys
  ["help" :help "--help" :--help "-h" :-h "h" :h])

(defn help-requested?
  "Returns true iff map `m` (or its nested `\"args\"` / `:args` map) contains a truthy help flag
   under any of `\"help\"`, `:help`, `\"--help\"`, `:--help`, `\"-h\"`, `:-h`, `\"h\"`, `:h`."
  [m]
  (when (map? m)
    (let [nested-args (or (get m "args") (:args m))]
      (boolean
       (or (some #(help-flag-truthy? (get m %)) help-flag-keys)
           (and (map? nested-args)
                (some #(help-flag-truthy? (get nested-args %)) help-flag-keys)))))))

(defn parse-cli-command
  "Parses a CLI command from string, vector of token strings, or map.
   Returns {:ok? true :verb ... :cmd ... :args [...] :opts {...} :cmd-map {...} :deprecated? ... :diagnostics [...]}
   or {:ok? false :error :invalid-verb :verb ... :supported-verbs supported-cli-verbs} (Rule 5 & 6)."
  [input]
  (cond
    (map? input)
    (let [verb (str (or (get input "cmd") (:cmd input) (get input "verb") (:verb input)))
          verb (if (str/blank? verb) "get" (str/lower-case (str/trim verb)))]
      (if (all-recognized-cli-verbs-set verb)
        (let [str-map (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) input))
              help? (or (help-requested? input) (help-requested? str-map))
              norm-map (cond-> (assoc str-map "cmd" verb)
                         help? (assoc "help" true))
              cmd-map (desugar-cli-cmd-map norm-map)
              {:keys [deprecated? diagnostics]} (legacy-verb-diagnostics verb)]
          {:ok? true
           :verb verb
           :cmd verb
           :args []
           :opts (cond-> (dissoc str-map "cmd")
                   help? (assoc "help" true))
           :cmd-map cmd-map
           :deprecated? deprecated?
           :diagnostics diagnostics})
        {:ok? false
         :error :invalid-verb
         :verb verb
         :supported-verbs supported-cli-verbs}))

    (or (string? input) (vector? input) (sequential? input))
    (let [tokens (if (string? input)
                   (tokenize-cli-string input)
                   (vec (map str input)))]
      (if (empty? tokens)
        {:ok? true
         :verb "get"
         :cmd "get"
         :args []
         :opts {}
         :cmd-map {"cmd" "status" "canonical_cmd" "get"}
         :deprecated? false
         :diagnostics []}
        (let [first-tok (str/lower-case (first tokens))
              verb (if (str/starts-with? first-tok "--")
                     ;; Check if verb follows flags, or default to canonical "get"
                     (let [non-flag (first (remove #(str/starts-with? % "--") tokens))]
                       (if non-flag (str/lower-case non-flag) "get"))
                     first-tok)]
          (if (all-recognized-cli-verbs-set verb)
            (let [subargs (if (= first-tok verb) (vec (rest tokens)) tokens)
                  {:keys [opts args]} (parse-tokens-into-opts-and-args subargs)
                  help? (or (some #{"-h" "--help"} tokens) (help-requested? opts))
                  opts' (cond-> opts help? (assoc "help" true))
                  raw-cmd-map (cond-> (build-cmd-map verb tokens)
                                help? (assoc "help" true))
                  cmd-map (desugar-cli-cmd-map raw-cmd-map)
                  {:keys [deprecated? diagnostics]} (legacy-verb-diagnostics verb)]
              {:ok? true
               :verb verb
               :cmd verb
               :args args
               :opts opts'
               :cmd-map cmd-map
               :deprecated? deprecated?
               :diagnostics diagnostics})
            {:ok? false
             :error :invalid-verb
             :verb verb
             :supported-verbs supported-cli-verbs}))))

    :else
    {:ok? false
     :error :invalid-input
     :supported-verbs supported-cli-verbs}))

;; =============================================================================
;; 7. BIP-025 Pure Bounded Rotate-1 Events Log & Inode-Aware Tail Model (V1)
;; =============================================================================

(def default-max-events-log-bytes
  "BIP-025 §5.2 (V1): Default rotate-1 cap for `--events-out` (`events.jsonl` / `stdout.jsonl`): 32 MiB."
  (* 32 1024 1024))

(defn step-events-log-append-model
  "Pure Sans-IO model of atomic rotate-1 append to `--events-out` (BIP-025 §5.2 / V1).
   When `(count active-bytes) + (count line) > max-bytes` and `active-bytes` is non-empty,
   atomically rotates active -> `.1` (new inode for active) and emits counted `:events-log-rotated`.
   Returns `{:fs' updated-fs :effects [...]}`."
  [fs line max-bytes]
  (let [cap (max 1 (long (or max-bytes default-max-events-log-bytes)))
        cur (str (or (:active-bytes fs) ""))
        line-str (str line)
        need-rotate? (and (pos? (count cur))
                          (> (+ (count cur) (count line-str)) cap))]
    (if need-rotate?
      (let [next-ino (inc (long (or (:next-ino fs) 2)))
            new-ino (long (or (:next-ino fs) 2))
            diag {:fx/type :fx/diagnose
                  :reason :events-log-rotated
                  :rotated-bytes (count cur)
                  :max-bytes cap}]
        {:fs' {:active-ino new-ino
               :active-bytes line-str
               :rotated-ino (:active-ino fs)
               :rotated-bytes cur
               :next-ino next-ino}
         :effects [diag]})
      {:fs' (assoc fs :active-bytes (str cur line-str))
       :effects []})))

(defn step-events-tail-model
  "Pure Sans-IO model of `wait-event` inode-aware tailing across rotate-1 boundaries (BIP-025 §5.2 / V1).
   When `active-ino != (:ino cursor)`, drains any unread tail from `.1` if `rotated-ino == (:ino cursor)`
   and `(count rotated-bytes) > (:offset cursor)`, then resets to `{:offset 0 :ino active-ino}` and reads
   complete lines from active. Returns `{:cursor' {:offset n :ino i} :lines [...]}`."
  [fs cursor]
  (let [last-off (max 0 (long (or (:offset cursor) 0)))
        last-ino (:ino cursor)
        active-ino (:active-ino fs)
        active-str (str (or (:active-bytes fs) ""))
        extract-lines (fn [s off]
                        (if (<= (count s) off)
                          [[] off]
                          (let [slice (subs s off)
                                last-nl (str/last-index-of slice "\n")]
                            (if (nil? last-nl)
                              [[] off]
                              (let [chunk (subs slice 0 (inc last-nl))
                                    lines (->> (str/split-lines chunk)
                                               (map str/trim)
                                               (remove str/blank?)
                                               vec)]
                                [lines (+ off (inc last-nl))])))))]
    (if (and (some? last-ino) (not= last-ino active-ino))
      (let [rot-str (str (or (:rotated-bytes fs) ""))
            [tail-lines _] (if (and (= last-ino (:rotated-ino fs))
                                    (> (count rot-str) last-off))
                             (extract-lines rot-str last-off)
                             [[] 0])
            [new-lines new-off] (extract-lines active-str 0)]
        {:cursor' {:offset new-off :ino active-ino}
         :lines (into tail-lines new-lines)})
      (let [safe-off (if (< (count active-str) last-off) 0 last-off)
            [lines new-off] (extract-lines active-str safe-off)]
        {:cursor' {:offset new-off :ino active-ino}
         :lines lines}))))

(defn read-lines-with-ino-adapter!
  "Shared cross-platform inode-aware JSONL tail reader across atomic `<path> -> <path>.1` rotations.
   Shells inject `{:stat-meta fn :read-lines! fn}` where `:stat-meta` returns `{:ino id :size n}` or nil."
  [path cursor {:keys [stat-meta read-lines!]}]
  (let [p (str path)
        last-off (max 0 (long (or (:offset cursor) 0)))
        last-ino (:ino cursor)]
    (if-let [cur (stat-meta p)]
      (let [cur-ino (:ino cur)
            rot-path (str p ".1")]
        (if (and (some? last-ino) (some? cur-ino) (not= last-ino cur-ino))
          (let [rot (stat-meta rot-path)
                tail (if (and rot (= (:ino rot) last-ino) (> (long (:size rot)) last-off))
                       (:lines (read-lines! rot-path last-off))
                       [])
                {:keys [lines next-offset]} (read-lines! p 0)]
            {:lines (into (vec tail) lines) :cursor {:offset next-offset :ino cur-ino}})
          (let [{:keys [lines next-offset]} (read-lines! p last-off)]
            {:lines lines :cursor {:offset next-offset :ino cur-ino}})))
      {:lines [] :cursor cursor})))

;; =============================================================================
;; BIP-027 Wave B (S6.2): Pure ctl timeout & wait-open ground-truth helpers
;; =============================================================================

(defn- estimate-artifact-ctl-timeout-ms
  "Pure bounded timeout estimator (ms) for artifact / chunked-artifact ctl verbs."
  [chunked? cmd-map]
  (let [g (fn [& ks] (some #(get cmd-map %) ks))
        raw-chunks (parse-ctl-long (g "chunks_count" "chunk_count" :chunks-count :chunk-count) nil)
        raw-bytes (or (parse-ctl-long (g "total_bytes" "payload_bytes" "file_bytes" "size_bytes"
                                         :total-bytes :payload-bytes :file-bytes :size-bytes) nil)
                      (when-let [h (g "data_hex" "hex")] (when (string? h) (quot (count h) 2)))
                      (when-let [s (g "data" "text")] (when (string? s) (count s))))
        chunk-sz (max 1 (long (or (parse-ctl-long (g "chunk_size" :chunk-size) nil) 196608)))
        est-chunks (cond
                     (and raw-chunks (pos? raw-chunks)) raw-chunks
                     (and raw-bytes (pos? raw-bytes)) (quot (+ raw-bytes (dec chunk-sz)) chunk-sz))]
    (cond
      est-chunks (if (and (not chunked?) (<= est-chunks 1))
                   60000
                   (long (min 1800000 (max 60000 (+ 60000 (* est-chunks 5000))))))
      chunked? 300000
      :else 60000)))

(defn compute-ctl-request-timeout-ms
  "Pure helper computing the HTTP control-client timeout (ms) for a `ctl` subverb
   and command map (BIP-027 S6.2). Ensures `--wait-open-ms` on `offer`/`connect`/
   `rendezvous-offer` never triggers a premature 10s `control-request-timeout`."
  [subverb cmd-map]
  (let [g (fn [& ks] (some #(get cmd-map %) ks))
        v (str (or subverb (g "cmd" :cmd) ""))
        wait-open-ms (long (or (parse-ctl-long (g "wait_open_ms" "wait-open-ms" :wait-open-ms :wait_open_ms) nil) 0))]
    (cond
      (contains? #{"wait" "wait-event"} v)
      (if (g "block" :block "until_event" "until-event")
        0
        (+ 5000 (max 0 (long (or (parse-ctl-long (g "timeout_ms" "timeout-ms" :timeout_ms :timeout-ms) nil) 30000)))))

      (and (contains? #{"offer" "connect" "rendezvous-offer"} v) (pos? wait-open-ms))
      (+ 5000 (max 10000 wait-open-ms))

      (contains? #{"artifact-put-chunked" "artifact-get-chunked"} v)
      (estimate-artifact-ctl-timeout-ms true cmd-map)

      (contains? #{"put" "artifact-put" "get" "artifact-get"} v)
      (estimate-artifact-ctl-timeout-ms false cmd-map)

      :else 10000)))

(defn evaluate-wait-open-outcome
  "Pure helper mapping the ground-truth session state at wait-open completion to
   a wire response map (BIP-027 S6.2). Reports `state: \"open\"` and `wait_timed_out: false`
   iff the session is actually open; reports `wait_timed_out: true` iff not open."
  [base-resp actual-state timed-out?]
  (if (= "open" (str actual-state))
    (assoc (or base-resp {})
           "state" "open"
           "wait_timed_out" false)
    (assoc (or base-resp {})
           "state" (or (when (some? actual-state) (str actual-state)) "offered")
           "wait_timed_out" (boolean timed-out?))))

(defn control-channel-unobserved-response
  "Pure helper building a distinct error payload when the HTTP control channel times out
   before observing a session outcome (BIP-027 S6.2), distinct from a protocol wait timeout."
  [timeout-ms]
  {"ok" false
   "error" "control-channel-unobserved"
   "outcome_unobserved" true
   "timeout_ms" (long (or timeout-ms 0))
   "message" "Control channel timed out before observing session outcome; inspect `ctl status` for actual session state."})

;; =============================================================================
;; G-D2: Artifact CLI Enrichment & Verified `--out` Materialization Helpers
;; =============================================================================

(defn- cli-non-blank-str? [x]
  (and (string? x) (not (str/blank? x))))

(defn- cli-resp-ok? [resp]
  (if (map? resp)
    (true? (cond
             (contains? resp :ok?) (:ok? resp)
             (contains? resp :ok) (:ok resp)
             :else (get resp "ok")))
    (true? resp)))

(defn effective-artifact-domain-verb
  "Resolves CLI alias verbs (`put`/`get`/`list`/`lock`/`spend`/`connect`/`wait-event`)
   to their effective domain verb via `desugar-cli-cmd-map`."
  [verb cmd-map]
  (let [v (str (or verb (get cmd-map "cmd") (:cmd cmd-map) ""))]
    (if (contains? #{"put" "get" "list" "lock" "spend" "connect" "wait-event"} v)
      (str (get (desugar-cli-cmd-map (assoc (or cmd-map {}) "cmd" v)) "cmd" v))
      v)))

(defn enrich-artifact-cmd-map
  "Enriches artifact / DAC CLI command maps by hydrating `--file` (`hex`/`data_hex`),
   `--dac-file` (`dac`), `--revocation-file` (`revocation`), and optional relay pointer seq
   lookups via platform `io` callbacks."
  ([verb cmd-map io]
   (enrich-artifact-cmd-map verb cmd-map nil io))
  ([verb cmd-map default-relay-url {:keys [file-exists? read-hex! read-utf8! fetch-relay-pointer-seq]}]
   (let [eff-verb (effective-artifact-domain-verb verb cmd-map)
         read-opt-file (fn [m k fk]
                         (let [f (get m fk)]
                           (if (and (nil? (get m k)) (cli-non-blank-str? f))
                             (assoc m k (if (and file-exists? read-utf8! (file-exists? f)) (read-utf8! f) ""))
                             m)))
         m1 (if (and (= eff-verb "artifact-put")
                     (not-any? #(some? (get cmd-map %)) ["hex" "data_hex" "text" "data"])
                     (cli-non-blank-str? (get cmd-map "file")))
              (let [f (get cmd-map "file")]
                (if (and file-exists? read-hex! (file-exists? f))
                  (let [h (read-hex! f)] (assoc cmd-map "hex" h "data_hex" h))
                  cmd-map))
              cmd-map)
         m3 (-> m1 (read-opt-file "dac" "dac_file") (read-opt-file "revocation" "revocation_file"))
         art-relay (or (get m3 "relay_url") (get m3 "relay-url") (:relay-url m3) default-relay-url)
         sub-id (or (get m3 "subnet_id") (get m3 "subnet-id") (:subnet-id m3))
         local-only? (some #(true? (get m3 %)) ["local_only" "local-only" :local-only :local-only?])]
     (if (and fetch-relay-pointer-seq
              (not local-only?)
              (contains? #{"artifact-put" "artifact-revoke"} eff-verb)
              (nil? (get m3 "seq"))
              (nil? (:seq m3))
              (cli-non-blank-str? art-relay))
       (let [ptr-path (or (get m3 "path") (:path m3))
             r-seq (if (cli-non-blank-str? sub-id)
                     (try (fetch-relay-pointer-seq art-relay ptr-path sub-id)
                          (catch #?(:clj clojure.lang.ArityException :cljs :default) _
                            (fetch-relay-pointer-seq art-relay ptr-path)))
                     (fetch-relay-pointer-seq art-relay ptr-path))]
         (if (and (integer? r-seq) (>= (long r-seq) 0))
           (let [prev-rem (let [v (or (get m3 "min_remote_seq") (:min-remote-seq m3))]
                            (if (integer? v) (long v) 0))]
             (assoc m3 "min_remote_seq" (max prev-rem (long r-seq))))
           m3))
       m3))))

(defn maybe-write-artifact-out-file!
  "When `artifact-get` has `out_file` (`--out <file>`), writes verified raw bytes atomically
   via `(:write-bytes-atomic! io)` (`0600` + `fsync` + `.tmp` rename on POSIX shells) and
   returns `{:applied? true :ok? true :response <compact-receipt>}`.
   On any write or verification error, fails closed with canonical `:artifact-out-write-failed`
   and counted Rule 5 `:diagnose` (zero silent catch)."
  [verb cmd-map resp state-atom io]
  (let [eff-verb (effective-artifact-domain-verb verb cmd-map)
        out-file (or (get cmd-map "out_file") (get cmd-map "out"))
        fail-out! (fn [detail]
                    (let [err (errors/canonical-error :artifact-out-write-failed detail)]
                      (when state-atom (swap! state-atom errors/record-error-diagnostic err))
                      {:applied? true :ok? false :response (errors/canonical-error->wire err)}))
        ex-msg (fn [e] #?(:clj (.getMessage ^Throwable e)
                          :cljs (or (.-message e) (str e))))]
    (cond
      (and (= eff-verb "vcs")
           (map? resp)
           (cli-resp-ok? resp)
           (= "export-git" (get resp "op"))
           (cli-non-blank-str? (get resp "out"))
           (string? (get resp "stream")))
      (let [dest (get resp "out")]
        (try
          ((:write-bytes-atomic! io) dest (fressian/utf8->bytes (get resp "stream")))
          {:applied? true
           :ok? true
           :response (-> resp (dissoc "stream") (assoc "written" true))}
          (catch #?(:clj Throwable :cljs :default) e
            (fail-out! {:out-file dest :message (ex-msg e)}))))

      (and (= eff-verb "vcs")
           (map? resp)
           (cli-resp-ok? resp)
           (= "checkout" (get resp "op"))
           (map? (get resp "_vcs_plan"))
           (string? (get resp "out_dir")))
      (let [plan (get resp "_vcs_plan")
            dest (get resp "out_dir")
            mat-fn (:materialize-vcs-checkout! io)]
        (if-not (fn? mat-fn)
          {:applied? false :ok? true :response (dissoc resp "_vcs_plan")}
          (try
            (let [mres (mat-fn plan dest)]
              (if (:ok? mres)
                {:applied? true
                 :ok? true
                 :response (-> resp (dissoc "_vcs_plan") (assoc "materialized" true))}
                (fail-out! {:out-dir dest :reason (name (or (:error mres) :vcs-checkout-failed))})))
            (catch #?(:clj Throwable :cljs :default) e
              (fail-out! {:out-dir dest :message (ex-msg e)})))))

      (and (= eff-verb "artifact-get")
           (map? resp)
           (cli-resp-ok? resp)
           (cli-non-blank-str? out-file)
           (string? (get resp "hex")))
      (try
        (let [hex->bytes-fn (or (:hex->bytes io) basalt/hex->bytes)
              raw-bytes (hex->bytes-fn (get resp "hex"))
              expected-cid (or (get resp "total_sha256") (get resp "cid") (:cid resp))
              actual-cid (when (cli-non-blank-str? expected-cid)
                           (str/lower-case (or (when-let [sha-fn (:sha256-hex io)]
                                                 (sha-fn raw-bytes))
                                               (basalt/bytes->hex (crypto/sha256 raw-bytes)))))]
          (if (and actual-cid (not= (str/lower-case expected-cid) actual-cid))
            (fail-out! {:out-file out-file :reason "cid-mismatch"})
            (do
              ((:write-bytes-atomic! io) out-file raw-bytes)
              {:applied? true
               :ok? true
               :response (flags/format-artifact-get-out-receipt
                          resp out-file (basalt/count-bytes raw-bytes))})))
        (catch #?(:clj Throwable :cljs :default) e
          (fail-out! {:out-file out-file :message (ex-msg e)})))

      :else
      {:applied? false :ok? true :response (if (map? resp) (dissoc resp "_vcs_plan") resp)})))
