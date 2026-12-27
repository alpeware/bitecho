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

(def supported-cli-verbs
  "Canonical sorted vector of all 73 supported CLI verbs across Bitecho shells."
  ["accept"
   "account"
   "ack"
   "anchor-subnet"
   "artifact-get"
   "artifact-list"
   "artifact-put"
   "artifact-revoke"
   "bip-consent"
   "bip-object"
   "bip-status"
   "bip-submit"
   "bounties"
   "bounty-create"
   "bounty-list"
   "bounty-publish"
   "bounty-settle"
   "broadcast"
   "capability-list"
   "capability-publish"
   "capability-resolve"
   "close"
   "dac-attach"
   "dac-revoke"
   "directory-lookup"
   "directory-register"
   "directory-verify"
   "discover"
   "epoch-tick"
   "escrows"
   "export-ack"
   "export-offer"
   "export-poll"
   "export-send"
   "help"
   "identity"
   "import"
   "import-poll"
   "inbox"
   "lock-intent"
   "offer"
   "p2p-answer"
   "p2p-channel-state"
   "p2p-offer"
   "petname-list"
   "petname-remove"
   "petname-resolve"
   "petname-set"
   "protocols"
   "puzzle-eval"
   "puzzle-hash"
   "query-chain-state"
   "refund-intent"
   "register-home-set"
   "release-intent"
   "rendezvous-accept"
   "rendezvous-offer"
   "rendezvous-policy"
   "retransmit-outbox"
   "send"
   "settle-intent"
   "spend-dac-issue"
   "spend-dac-list"
   "spend-dac-revoke"
   "spend-dac-spend"
   "status"
   "storage-get"
   "storage-list"
   "storage-put"
   "submit-vouchers"
   "subscribe-subnets"
   "sync-account"
   "transfer"
   "vault-create"
   "vault-status"
   "verify-subnet-anchor"
   "wait"])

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

(defn- expand-desugar-table
  [m]
  (into {} (map (fn [[k v]]
                  [k (if (vector? v)
                       {:canonical (first v) :domain-cmd (second v)}
                       {:canonical v :domain-cmd k})]))
        m))

(def legacy-verb-desugar-table
  "Complete 73/73 desugaring table mapping every legacy verb in `supported-cli-verbs`
   to its canonical 1-of-13 verb (`F-U1`)."
  (expand-desugar-table
   {"accept" "connect" "account" "get" "ack" "inbox" "anchor-subnet" "put"
    "artifact-get" "get" "artifact-list" "list" "artifact-put" "put" "artifact-revoke" "put"
    "bip-consent" "put" "bip-object" "put" "bip-status" "get" "bip-submit" "put"
    "bounties" "list" "bounty-create" "lock" "bounty-list" "list" "bounty-publish" "lock"
    "bounty-settle" "spend" "broadcast" "send" "capability-list" "list" "capability-publish" "put"
    "capability-resolve" "get" "close" "connect" "dac-attach" "ctl" "dac-revoke" "ctl"
    "datalog-query" "query" "directory-lookup" "get" "directory-register" "put" "directory-verify" "query"
    "discover" "query" "epoch-tick" "ctl" "escrows" "list" "export-ack" "inbox"
    "export-offer" "connect" "export-poll" "inbox" "export-send" "send" "help" "ctl"
    "identity" "get" "import" "inbox" "import-poll" "inbox" "inbox" "inbox"
    "lock-intent" "lock" "offer" "connect" "p2p-answer" "connect" "p2p-channel-state" "connect"
    "p2p-offer" "connect" "petname-list" "list" "petname-remove" "put" "petname-resolve" "get"
    "petname-set" "put" "protocols" "query" "puzzle-eval" "query" "puzzle-hash" "query"
    "query-chain-state" "query" "refund-intent" "spend" "register-home-set" "connect" "release-intent" "spend"
    "rendezvous-accept" "connect" "rendezvous-offer" "connect" "rendezvous-policy" "connect" "repl" "send"
    "retransmit-outbox" "send" "rpc" "send" "rpc-policy" "ctl" "rpc-respond" "send"
    "send" "send" "settle-intent" "spend" "spend-dac-issue" "put" "spend-dac-list" "list"
    "spend-dac-revoke" "ctl" "spend-dac-spend" "spend" "status" "get" "storage-get" "get"
    "storage-list" "list" "storage-put" "put" "submit-vouchers" "spend" "subscribe-subnets" "connect"
    "sync-account" "get" "vault-create" "lock" "transfer" "transfer" "unsubscribe-subnets" "connect"
    "vault-status" "get" "verify-subnet-anchor" "query" "wait" "wait"}))

(def runner-alias-desugar-table
  "Complete runner & shell alias desugaring table (`F-U1` & `BIP-006`)."
  (expand-desugar-table
   {"serve" "serve" "mcp" "serve" "ctl" "ctl" "wait-event" ["wait" "wait"]
    "export-p2p-offer" "connect" "export-p2p-answer" "connect"
    "export-reveal" "connect" "import-envelope" "inbox"}))

(def memento-verb-desugar-table
  "BIP-016 Rolodex & Memento domain verbs mapped to canonical 1-of-13 CLI verbs (Rule 6)."
  (expand-desugar-table
   {"rolodex-status" "get" "rolodex-put" "put" "rolodex-rotate" "ctl"
    "rolodex-restore" "put" "memento-head" "get" "memento-put" "put" "memento-walk" "get"}))

(def chunked-artifact-verb-desugar-table
  "BIP-017a chunked large-artifact domain verbs mapped to canonical 1-of-13 CLI verbs (Rule 6)."
  (expand-desugar-table
   {"artifact-put-chunked" "put" "artifact-get-chunked" "get" "artifact-manifest-verify" "get"}))

(def web-release-verb-desugar-table
  "BIP-017b atomic `web/app/release` domain verbs mapped to canonical 1-of-13 CLI verbs (Rule 6)."
  (expand-desugar-table
   {"web-release-publish" "put" "web-release-rollback" "put" "web-release-verify" "get"}))

(def backup-identity-verb-desugar-table
  "BIP-022 Stage C encrypted state backup/restore and keystore migration verbs (Rule 6)."
  (expand-desugar-table
   {"backup-put" "put" "backup-restore" "get" "backup-status" "get"
    "export-state" "get" "import-state" "put" "identity-migrate" "ctl"
    "rotate-principal" "ctl" "provision-kem-keys" "ctl" "rotate-kem-keys" "ctl"}))

(def faucet-verb-desugar-table
  "BIP-038 onboarding DX faucet-claim verb desugaring table."
  (expand-desugar-table {"faucet-claim" "ctl"}))

(def statusz-verb-desugar-table
  "Wire-first `ctl statusz` diagnostic RPC verb desugaring table."
  (expand-desugar-table {"statusz" "get"}))

(def telemetry-archive-verb-desugar-table
  "BIP-050 Wave 2 archival telemetry reconstruction verb desugaring table."
  (expand-desugar-table {"telemetry-reconstruct" "get"}))

(def vcs-verb-desugar-table
  "BIP-052 VCS (`vcs checkout`, `vcs export-git`) verb desugaring table."
  (expand-desugar-table {"vcs" "get"}))

(def peer-rpc-verb-desugar-table
  "BIP-054 async peer-RPC response polling (`rpc-responses`) & BIP-056 (`plugin`) verb desugaring table."
  (expand-desugar-table {"rpc-responses" "get" "plugin" "ctl"}))

(def htlc-verb-desugar-table
  "L-C1B-2 consensus HTLC (`htlc-lock`, `htlc-claim`, `htlc-refund`) verb desugaring table."
  (expand-desugar-table {"htlc-lock" "lock" "htlc-claim" "spend" "htlc-refund" "spend"}))

(def ^:private domain-subverb-desugar-table
  "Merged lookup map of all non-legacy domain/Stage-C/runner verb desugaring entries."
  (merge runner-alias-desugar-table
         memento-verb-desugar-table
         chunked-artifact-verb-desugar-table
         web-release-verb-desugar-table
         backup-identity-verb-desugar-table
         faucet-verb-desugar-table
         statusz-verb-desugar-table
         telemetry-archive-verb-desugar-table
         vcs-verb-desugar-table
         peer-rpc-verb-desugar-table
         htlc-verb-desugar-table))

(def ^:private all-desugar-tables
  "Complete merged lookup table across legacy and domain/runner verb desugaring maps."
  (merge domain-subverb-desugar-table legacy-verb-desugar-table peer-rpc-verb-desugar-table))

(def all-recognized-cli-verbs-set
  "Union of all legacy verbs, 13 canonical verbs, shell/runner aliases, and domain verbs."
  (-> supported-cli-verbs-set
      (into canonical-cli-verbs-set)
      (into (keys all-desugar-tables))))

(def known-command-flags
  "Inventory of all supported CLI flags across Bitecho shells (Rule 6)."
  ["--state-dir" "--seed-genesis-policy" "--control-port" "--bootstrap" "--relay-url" "--relay-urls" "--quorum" "--subnet-id" "--subnet"
   "--reset-network-state" "--keystore-passphrase-file" "--ephemeral-keystore" "--slot"
   "--subscribe-subnets" "--subnets" "--transport" "--proxy" "--timeout-ms" "--max-epoch-skew"
   "--cmd-file" "--events-out" "--types" "--session-id" "--session" "--min-seq" "--min-broadcast-seq"
   "--cursor" "--after-ts" "--min-balance" "--non-destructive"
   "--ingress-tcp-port" "--p2p-udp-port" "--p2p-ring-peers" "--stun-servers" "--trusted-dac-anchors" "--clear-trusted-dac-anchors" "--trusted-deploy-authorities" "--trusted-directory-pubkeys"
   "--turn-server" "--turn-username"
   "--turn-password" "--turn-realm" "--turn-force-relay" "--sync-interval-ms" "--price"
   "--price-max" "--burn" "--to" "--from" "--callee" "--peer" "--receiver" "--recipient"
   "--amount" "--text" "--message" "--payload-hex" "--peek" "--poll" "--sync" "--no-sync" "--no-poll"
   "--autonomous" "--auto-sync" "--auto-register-home-set" "--no-auto-register-home-set" "--relay-only"
   "--wait-open-ms" "--block" "--until-event" "--help" "--mcp" "--mcp-port" "--mcp-host"
   "--invariant-diff-edn" "--jurisdiction-map" "--human-anchor-sunset" "--bip-cid"
   "--path" "--cid" "--file" "--out" "--local-only" "--hex" "--seq" "--authority" "--prefix" "--endpoint" "--candidates"
   "--media-type" "--enable-peer-devops-admin" "--enable-plugin-rpc" "--plugin-allow-describe" "--advertise" "--no-advertise" "--service" "--price-ech" "--settlement-mode" "--recipient-principal" "--enable-datalog-service-gateway" "--datalog-service-price-ech" "--datalog-service-settlement-mode" "--datalog-service-advertise" "--enable-vault-dac-issuance" "--enable-mealy-rpc" "--mealy-workspace-roots" "--mealy-allow-unsandboxed" "--mealy-dev-members" "--req-id"
   "--allow" "--expr" "--tier" "--ttl-ms"
   "--nickname" "--name" "--domain"
   "--pin-version" "--auto-update-pointer" "--auto-update-interval-ms" "--auto-update-force-http" "--trusted-deploy-authorities"
   "--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor" "--enforce-deploy-quorum"
   "--deploy-channel" "--deploy-grace-until-epoch" "--max-config-seq-floor-jump"
   "--cold-root-recovery-cid" "--network-genesis-cid" "--lkg-recovery"
   "--tree-cid" "--out-dir" "--max-checkout-bytes"
   "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid"
   "--head-cid" "--reader-pubkey" "--max-snapshots"
   "--node-role" "--retention-max-entries" "--retention-max-bytes" "--rotate-every"
   "--grace-epochs" "--lkg-cid" "--walk-depth-cap" "--owner-pubkey" "--cache-incentive"
   "--chunk-size" "--concurrency" "--resume-dir" "--max-bytes"
   "--release-cid" "--genesis-anchor-cid" "--lkg-release-cid" "--headers-config-cid"
   "--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
   "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
   "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"
   "--principal-id" "--sig-alg" "--require-pqc-identity" "--require-pqc" "--require-pqc-validator-qc"
   "--envelope-v2-read" "--envelope-v2-emit" "--envelope-v2-pin-enforce"
   "--envelope-v2-pin-persist"
   "--pre-auth-cookie-enforce" "--pre-auth-cookie-force" "--cell-shadow-mode"
   "--dac" "--dac-file" "--attach" "--revocation" "--revocation-file" "--dac-id"
   "--spend-dac" "--dacs" "--spend-dacs" "--vault" "--vault-id" "--max-per-epoch-bps"
   "--agent-pubkey" "--revoked-epoch" "--anchor-pubkey"
   "--pointer-file" "--blob-file" "--anchor-file" "--mode"
   "--state-hex" "--sha256" "--in"
   "--faucet-url" "--invite-code"
   "--passphrase-file" "--passphrase" "--kem-seq" "--rotate"
   "--claimant" "--claimant-pubkey" "--required-keys" "--min-traces" "--generalized"
   "--deliverable" "--deliverable-file" "--traces" "--traces-file" "--predicate-source"
   "--scope" "--cross-subnet" "--caller-subnet"
   "--htlc-id" "--hashlock" "--timelock-epoch" "--preimage" "--preimage-hex" "--asset-id" "--pair-role"
   "--keep-alive-eof" "--foreground" "--no-stdio"])

(def ctl-allowed-flags-set
  "Canonical set of all supported CLI flags for strict `ctl` flag validation (`BIP-048` Wave 1 Patch 2)."
  (into (set known-command-flags)
        ["--force" "--after" "--timeout" "--json" "--raw" "--quiet" "--verbose"
         "--cleartext" "--key-epoch" "--stewards" "--threshold" "--members" "--bundle"
         "--epoch" "--cap" "--max-amount" "--scopes" "--holder" "--holder-pubkey"
         "--holder-privkey-hex" "--expiry-epoch" "--expires-epoch" "--ttl-epochs"
         "--allowed-ops" "--nonce" "--burn-fee" "--data" "--data-hex" "--slot-id"
         "--capability-id" "--capability-type" "--price-echo" "--burn-floor"
         "--entity-uri" "--custody-bucket" "--puzzle-hash" "--deliverable-hash"
         "--escrow-id" "--bounty-id" "--proposal-id" "--vote" "--reason" "--query"
         "--target" "--home-node" "--auto-accept" "--allowlist" "--min-burn"
         "--out-file" "--in-file" "--balance" "--op" "--local" "--all" "--limit"
         "--since" "--after-seq" "--after-event-id" "--include-self" "--no-self"
         "--wait" "--no-wait" "--format" "--pretty" "--strict" "--dry-run" "--port" "-h"
         ;; Complete parity with all real domain CLI flags in cli.cljc (BIP-048 Wave 2)
         "--account" "--ack-broadcast-seq" "--ack-seq" "--activate-at-epoch" "--answer"
         "--auditor" "--auditor-bps" "--bip-id" "--bounties" "--broadcast-seq"
         "--builder" "--builder-bps" "--cap-id" "--capabilities" "--capability"
         "--capability-path" "--capability-terms" "--chain-state" "--child-epoch"
         "--child-subnet" "--circle" "--claim-edn" "--claim-file" "--close" "--comment"
         "--connected" "--counterexample-edn" "--daemon" "--datalog" "--defspec-vars"
         "--directory-pubkey" "--discover" "--error" "--escrows" "--eval-only"
         "--gross-amount" "--hash-only" "--identity" "--intent-id" "--invariant-diff"
         "--jurisdiction" "--leave" "--mailbox" "--maintainer-pubkey" "--metadata"
         "--min-expected-seq" "--nodes" "--now" "--now-ms" "--offer-hash" "--offline"
         "--oracle-receipts-edn" "--overwrite" "--parent" "--parent-subnet" "--patch-cid"
         "--payer" "--payload" "--petname" "--petnames" "--policy-edn" "--preimage"
         "--prev-privkey" "--prev-pubkey" "--protocols" "--pubkey" "--puzzle-eval"
         "--puzzle-source" "--refund" "--remove" "--retransmit" "--revoke" "--signature"
         "--since-broadcast-seq" "--since-relay-seq" "--since-seq" "--slots" "--solution"
         "--spec-edn" "--spec-file" "--status" "--sunset" "--take-bps" "--target-bip-cid"
         "--target-cid" "--terms" "--timeout-epoch" "--title" "--tombstone" "--topic"
         "--type" "--up-to-broadcast-seq" "--up-to-seq" "--verify" "--verify-anchor"
         "--verify-name" "--vouchers" "--weight"]))

(defn validate-ctl-flags
  "Pure Sans-IO strict CLI flag validator for `ctl` & `one-shot` commands (`BIP-048` Wave 1 Patch 2 + Wave 2 Parity).
   Delegates to `bitecho.schema/validate-cli-flags` with `ctl-allowed-flags-set`.
   3-arity validates `pre-tokens` (flags appearing before the subverb) alongside `post-tokens`."
  ([verb tokens]
   (schema/validate-cli-flags verb tokens ctl-allowed-flags-set))
  ([verb pre-tokens post-tokens]
   (let [pre-check (when (seq pre-tokens)
                     (schema/validate-cli-flags verb pre-tokens ctl-allowed-flags-set))]
     (if (and (map? pre-check) (false? (:ok? pre-check)))
       pre-check
       (schema/validate-cli-flags verb post-tokens ctl-allowed-flags-set)))))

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

(defn- extract-long-flag
  [tokens flag default-val]
  (let [v (extract-flag-value tokens flag nil)]
    (if (nil? v)
      default-val
      (try
        #?(:clj (Long/parseLong (str v))
           :cljs (let [n (js/parseInt (str v) 10)]
                   (if (js/isNaN n) default-val n)))
        (catch #?(:clj Exception :cljs :default) _ default-val)))))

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

(def command-specs
  "Declarative core command-spec table (`BIP-037` Wave 2 #2 & Wave 4 §C7/§C10) mapping
   every supported domain verb to typed CLI flag definitions and parser metadata.
   `spend-dac-issue` maps `--cap`/`--max-amount` strictly to canonical `\"cap\"` and
   `--expiry-epoch`/`--expires-epoch` strictly to canonical `\"expiry_epoch\"` (no parallel keys)."
  (merge
   (into {}
         (map (fn [v]
                [v {:cmd v :parser :build-cmd-map}])
              ["accept" "account" "ack" "anchor-subnet" "artifact-get" "artifact-list"
               "artifact-put" "artifact-revoke" "bip-consent" "bip-object" "bip-status"
               "bip-submit" "bounties" "bounty-create" "bounty-list" "bounty-publish" "bounty-settle" "broadcast"
               "capability-list" "capability-resolve" "close" "dac-attach" "dac-revoke"
               "directory-lookup" "directory-verify" "discover" "epoch-tick" "escrows"
               "export-ack" "export-offer" "export-poll" "export-send" "help" "identity"
               "import" "import-poll" "inbox" "lock-intent" "offer" "p2p-answer"
               "p2p-channel-state" "p2p-offer" "petname-list" "petname-remove"
               "petname-resolve" "petname-set" "puzzle-eval" "puzzle-hash"
               "query-chain-state" "refund-intent" "register-home-set" "release-intent"
               "rendezvous-accept" "rendezvous-offer" "rendezvous-policy"
               "retransmit-outbox" "send" "settle-intent" "status" "storage-get"
               "storage-list" "submit-vouchers" "subscribe-subnets" "sync-account"
               "transfer" "vault-status" "verify-subnet-anchor" "wait"]))
   {"vault-create"
    {:cmd "vault-create"
     :flags [{:key "vault"          :flags ["--vault"] :type :bool}
             {:key "vault_id"       :flags ["--vault-id"] :type :string}
             {:key "amount"         :flags ["--amount" "--balance"] :type :long}
             {:key "entity_uri"     :flags ["--entity-uri"] :type :string}
             {:key "custody_bucket" :flags ["--custody-bucket"] :type :string}
             {:key "puzzle_hash"    :flags ["--puzzle-hash"] :type :string}]}
    "spend-dac-issue"
    {:cmd "spend-dac-issue"
     :flags [{:key "dac_id"            :flags ["--dac-id"] :type :string}
             {:key "vault_id"          :flags ["--vault-id"] :type :string}
             {:key "holder"            :flags ["--holder" "--holder-pubkey"] :type :string}
             {:key "cap"               :flags ["--cap" "--max-amount"] :type :long}
             {:key "max_per_epoch_bps" :flags ["--max-per-epoch-bps"] :type :long}
             {:key "ttl_epochs"        :flags ["--ttl-epochs"] :type :long}
             {:key "expiry_epoch"      :flags ["--expiry-epoch" "--expires-epoch"] :type :long}
             {:key "allowed_ops"       :flags ["--allowed-ops"] :type :csv}]}
    "spend-dac-spend"
    {:cmd "spend-dac-spend"
     :flags [{:key "dac_id"             :flags ["--dac-id"] :type :string}
             {:key "vault_id"           :flags ["--vault-id"] :type :string}
             {:key "op"                 :flags ["--op"] :type :string}
             {:key "recipient"          :flags ["--recipient" "--receiver" "--to"] :type :string}
             {:key "amount"             :flags ["--amount"] :type :long}
             {:key "burn_fee"           :flags ["--burn-fee" "--burn"] :type :long}
             {:key "nonce"              :flags ["--nonce"] :type :string}
             {:key "holder_privkey_hex" :flags ["--holder-privkey-hex"] :type :string}]}
    "spend-dac-revoke"
    {:cmd "spend-dac-revoke"
     :flags [{:key "dac_id"   :flags ["--dac-id"] :type :string}
             {:key "vault_id" :flags ["--vault-id"] :type :string}]}
    "spend-dac-list"
    {:cmd "spend-dac-list"
     :flags []}
    "storage-put"
    {:cmd "storage-put"
     :flags [{:key "subnet_id"  :flags ["--subnet-id" "--subnet"] :type :string}
             {:key "slot"       :flags ["--slot-id" "--slot"] :type :string :also-keys ["slot_id"]}
             {:key "data"       :flags ["--data"] :type :string}
             {:key "text"       :flags ["--text" "--message"] :type :string}
             {:key "file"       :flags ["--file"] :type :string}
             {:key "data_hex"   :flags ["--data-hex"] :type :string}
             {:key "seq"        :flags ["--seq"] :type :long}
             {:key "min_seq"    :flags ["--min-seq"] :type :long}
             {:key "mode"       :flags ["--mode"] :type :string}
             {:key "burn"       :flags ["--burn"] :type :long}
             {:key "local_only" :flags ["--local-only"] :type :bool}]}
    "directory-register"
    {:cmd "directory-register"
     :flags [{:key "nickname" :flags ["--nickname" "--name"] :type :string}
             {:key "domain"   :flags ["--domain"] :type :string}]}
    "capability-publish"
    {:cmd "capability-publish"
     :flags [{:key "subnet_id"       :flags ["--subnet-id" "--subnet"] :type :string}
             {:key "capability_id"   :flags ["--capability-id"] :type :string}
             {:key "capability_type" :flags ["--capability-type"] :type :string}
             {:key "price_echo"      :flags ["--price-echo"] :type :long}
             {:key "burn_floor"      :flags ["--burn-floor"] :type :long}
             {:key "burn"            :flags ["--burn"] :type :long}
             {:key "seq"             :flags ["--seq"] :type :long}]}
    "protocols"
    {:cmd "protocols"
     :flags [{:key "subnet_id" :flags ["--subnet-id" "--subnet"] :type :string}]}}))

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

(defn supported-command-specs
  "Returns the core-declared command-spec map for shell/Hive introspection (`BIP-037`)."
  []
  command-specs)

(defn- extract-cmd-fields
  "Declarative CLI flag extractor: applies `[out-keys kind & flags]` specs to `init-map`."
  [tokens init-map specs]
  (reduce (fn [acc [out-ks kind & fls]]
            (let [v (case kind
                      :str (some #(extract-flag-value tokens % nil) fls)
                      :long (some #(extract-long-flag tokens % nil) fls)
                      :bool (when (some #(has-flag? tokens %) fls) true)
                      :ebool (first (keep #(explicit-bool-flag tokens %) fls))
                      :tebool (when (some #(true? (explicit-bool-flag tokens %)) fls) true))]
              (if (some? v)
                (if (vector? out-ks)
                  (reduce #(assoc %1 %2 v) acc out-ks)
                  (assoc acc out-ks v))
                acc)))
          init-map specs))

(defn- build-statusz-cmd-map
  [clean-tokens]
  (extract-cmd-fields
   clean-tokens {"cmd" "statusz"}
   [["relay_url" :str "--relay-url"] ["peer" :str "--peer"]
    ["timeout_ms" :long "--timeout-ms"] ["relay_only" :bool "--relay-only"]]))

(defn- build-datalog-query-cmd-map
  [clean-tokens]
  (-> (extract-cmd-fields
       clean-tokens {"cmd" "datalog-query"}
       [[["query" "datalog"] :str "--datalog" "--query"] ["subnet_id" :str "--subnet-id" "--subnet"]
        ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"] ["relay_url" :str "--relay-url"]
        ["relay_only" :ebool "--relay-only"] ["spend_dac_id" :str "--spend-dac" "--dac-id"]
        ["timeout_ms" :long "--timeout-ms"]])
      (assoc-relay-pool-flags clean-tokens)))

(defn- subcommand-token
  [tokens]
  (when (and (seq tokens) (not (str/starts-with? (str (first tokens)) "--")))
    (str (first tokens))))

(defn- match-flag-rule
  [tokens rule]
  (if (vector? rule)
    (every? #(match-flag-rule tokens %) rule)
    (if (set? rule)
      (boolean (some #(has-flag? tokens %) rule))
      (has-flag? tokens rule))))

(defn- pick-verb
  [tokens rules default-verb]
  (or (some (fn [[rule v]] (when (match-flag-rule tokens rule) v)) rules)
      default-verb))

(defn- parse-directory-nick-dom
  [tokens include-subnet?]
  (let [raw-nick (some #(extract-flag-value tokens % nil) ["--nickname" "--name"])
        raw-dom (some #(extract-flag-value tokens % nil) (if include-subnet? ["--domain" "--subnet-id" "--subnet"] ["--domain"]))
        trimmed (when (string? raw-nick) (str/replace (str/trim raw-nick) #"^/+|/+$" ""))
        slash (when trimmed (.indexOf trimmed "/"))
        pref? (and slash (pos? slash) (str/includes? (subs trimmed 0 slash) "."))]
    [(if pref? (subs trimmed (inc slash)) trimmed)
     (or raw-dom (when pref? (subs trimmed 0 slash)))]))

(defn- build-lock-intent-cmd-map
  [clean-tokens]
  (extract-cmd-fields
   clean-tokens {"cmd" "lock-intent"}
   [[["receiver" "recipient"] :str "--receiver" "--recipient" "--to"]
    ["amount" :long "--amount"]
    ["deliverable_hash" :str "--deliverable-hash"]
    ["puzzle_hash" :str "--puzzle-hash"]
    ["puzzle_source" :str "--puzzle-source"]
    [["expires_epoch" "timeout_epoch"] :long "--timeout-epoch" "--expires-epoch"]
    [["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]
    ["bounty_id" :str "--bounty-id"]
    ["take_bps" :long "--take-bps"]]))

(defn- build-release-intent-cmd-map
  [clean-tokens]
  (extract-cmd-fields
   clean-tokens {"cmd" "release-intent"}
   [[["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]
    ["bounty_id" :str "--bounty-id"]
    ["preimage" :str "--preimage"]
    ["puzzle_source" :str "--puzzle-source"]
    ["solution" :str "--solution"]
    ["amount" :long "--amount"]]))

(defn- build-bounty-create-cmd-map
  ([clean-tokens] (build-bounty-create-cmd-map clean-tokens "bounty-create"))
  ([clean-tokens cmd-name]
   (extract-cmd-fields
    clean-tokens {"cmd" cmd-name}
    [["subnet_id" :str "--subnet-id" "--subnet"]
     ["bounty_id" :str "--bounty-id"]
     [["target_bip_cid" "bip_id" "bip-cid" "bip_cid"] :str "--bip-cid" "--target-bip-cid" "--bip-id"]
     [["gross_amount" "amount"] :long "--gross-amount" "--amount"]
     ["maintainer_pubkey" :str "--maintainer-pubkey"]
     ["claimant" :str "--claimant" "--claimant-pubkey" "--receiver" "--recipient"]
     ["required_keys" :str "--required-keys"]
     ["min_traces" :long "--min-traces"]
     ["expires_epoch" :long "--expires-epoch" "--timeout-epoch"]
     ["generalized" :ebool "--generalized"]
     ["scope" :str "--scope"]
     ["capability_type" :str "--capability-type"]
     ["take_bps" :long "--take-bps"]
     ["builder_bps" :long "--builder-bps"]
     ["auditor_bps" :long "--auditor-bps"]
     ["burn" :long "--burn"]])))

(defn- build-bounty-list-cmd-map
  [clean-tokens cmd-name]
  (extract-cmd-fields
   clean-tokens {"cmd" cmd-name}
   [[["subnet_id" "subnet-id"] :str "--subnet-id" "--subnet"]
    ["status" :str "--status"]
    ["scope" :str "--scope"]
    ["capability_type" :str "--capability-type"]
    ["caller_subnet" :str "--caller-subnet"]
    ["cross_subnet" :ebool "--cross-subnet"]]))

(defn- build-bounty-settle-cmd-map
  [clean-tokens]
  (extract-cmd-fields
   clean-tokens {"cmd" "bounty-settle"}
   [["subnet_id" :str "--subnet-id" "--subnet"]
    ["bounty_id" :str "--bounty-id"]
    ["escrow_id" :str "--escrow-id" "--intent-id"]
    ["claim_edn" :str "--claim-edn"]
    ["claim_file" :str "--claim-file"]
    ["builder" :str "--builder"]
    ["auditor" :str "--auditor"]
    ["patch_cid" :str "--patch-cid"]
    ["sha256" :str "--sha256"]
    ["deliverable" :str "--deliverable"]
    ["deliverable_file" :str "--deliverable-file"]
    ["traces" :str "--traces"]
    ["traces_file" :str "--traces-file"]
    ["puzzle_source" :str "--puzzle-source" "--predicate-source"]
    ["claimant" :str "--claimant" "--claimant-pubkey"]
    ["amount" :long "--amount"]
    ["take_bps" :long "--take-bps"]
    ["generalized" :ebool "--generalized"]
    ["burn" :long "--burn"]]))

(def ^:private domain-command-specs
  "Spec-driven CLI argument map for domain subverbs not in legacy `supported-cli-verbs`."
  {"telemetry-reconstruct"
   {:cmd "telemetry-reconstruct"
    :canonical "get"
    :flags [{:key "subnet_id"     :flags ["--subnet-id" "--subnet"] :type :string}
            {:key "head_cid"      :flags ["--head-cid"] :type :string}
            {:key "reader_pubkey" :flags ["--reader-pubkey"] :type :string}
            {:key "max_snapshots" :flags ["--max-snapshots"] :type :long}
            {:key "key_epoch"     :flags ["--key-epoch"] :type :long}]}
   "htlc-lock"
   {:cmd "htlc-lock"
    :canonical "lock"
    :flags [{:key "htlc_id"        :flags ["--htlc-id"] :type :string}
            {:key "receiver"       :flags ["--receiver" "--recipient" "--to"] :type :string}
            {:key "amount"         :flags ["--amount"] :type :long}
            {:key "hashlock"       :flags ["--hashlock"] :type :string}
            {:key "timelock_epoch" :flags ["--timelock-epoch" "--timeout-epoch" "--expires-epoch"] :type :long}
            {:key "asset_id"       :flags ["--asset-id"] :type :string}
            {:key "pair_role"      :flags ["--pair-role"] :type :string}]}
   "htlc-claim"
   {:cmd "htlc-claim"
    :canonical "spend"
    :flags [{:key "htlc_id"  :flags ["--htlc-id"] :type :string}
            {:key "preimage" :flags ["--preimage" "--preimage-hex"] :type :string}]}
   "htlc-refund"
   {:cmd "htlc-refund"
    :canonical "spend"
    :flags [{:key "htlc_id" :flags ["--htlc-id"] :type :string}]}})

(defn- build-cmd-map-inner
  "Internal pure helper constructing a JSON command map from verb and arg tokens.
   Always coerces `clean-tokens` to a vector so `(into clean-tokens ...)` appends
   in order rather than prepending in reverse on lists/seqs (BIP-039 Wave B H2)."
  [verb tokens]
  (let [clean-tokens (vec (if (and (seq tokens) (= (first tokens) verb))
                            (rest tokens)
                            tokens))]
    (case verb
      "status"   (assoc-relay-pool-flags {"cmd" "status"} clean-tokens)
      "identity" {"cmd" "identity"}
      "discover" {"cmd" "discover"}
      "help"     {"cmd" "help"}
      "inbox"
      (if-let [dv (pick-verb clean-tokens
                             [["--hex" "import"]
                              [#{"--payload" "--json" "--file"} "import-poll"]
                              [[#{"--up-to-seq" "--ack-seq" "--up-to-broadcast-seq"} "--offline"] "export-ack"]
                              [#{"--up-to-seq" "--ack-seq" "--up-to-broadcast-seq"} "ack"]
                              [#{"--since-seq" "--since-relay-seq" "--since-broadcast-seq"} "export-poll"]]
                             nil)]
        (assoc (build-cmd-map-inner dv clean-tokens) "canonical_cmd" "inbox")
        (extract-cmd-fields clean-tokens {"cmd" "inbox"}
                            [["subnet_id" :str "--subnet-id" "--subnet"] ["peek" :bool "--peek"]]))

      "subscribe-subnets"
      (let [subnets-raw (or (extract-flag-value clean-tokens "--subnets" nil)
                            (extract-flag-value clean-tokens "--subscribe-subnets" nil)
                            (extract-flag-value clean-tokens "--subnet-id" nil)
                            (extract-flag-value clean-tokens "--subnet" nil))
            subnets (if subnets-raw
                      (mapv str/trim (str/split subnets-raw #","))
                      [])]
        {"cmd" "subscribe-subnets"
         "subnets" subnets})

      "offer"
      (let [to-val (extract-flag-value clean-tokens "--to" nil)
            callee (or (some #(extract-flag-value clean-tokens % nil) ["--callee" "--peer"]) to-val)]
        (cond-> (extract-cmd-fields
                 clean-tokens {"cmd" "offer" "callee" callee
                               "price" (extract-long-flag clean-tokens "--price" 0)
                               "burn" (extract-long-flag clean-tokens "--burn" 500)}
                 [["home_node" :str "--home-node"] ["wait_open_ms" :long "--wait-open-ms"]
                  ["min_balance" :long "--min-balance"]])
          to-val (assoc "to" to-val)))

      ("accept" "close")
      {"cmd" verb "session_id" (some #(extract-flag-value clean-tokens % nil) ["--session-id" "--session"])}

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
        (let [to (some #(extract-flag-value clean-tokens % nil) ["--to" "--peer"])
              sid (or (some #(extract-flag-value clean-tokens % nil) ["--session-id" "--session"]) to)
              t (extract-flag-value clean-tokens "--text" nil)
              msg (extract-flag-value clean-tokens "--message" nil)]
          (cond-> (extract-cmd-fields
                   clean-tokens {"cmd" "send" "session_id" sid "burn" (extract-long-flag clean-tokens "--burn" 500)}
                   [["payload_hex" :str "--payload-hex"] ["min_balance" :long "--min-balance"]])
            to (assoc "to" to)
            t (assoc "text" t)
            msg (assoc "message" msg "text" (or t msg)))))

      "transfer"
      (let [recv (some #(extract-flag-value clean-tokens % nil) ["--receiver" "--recipient" "--to"])]
        (extract-cmd-fields
         clean-tokens {"cmd" "transfer" "receiver" recv "recipient" recv "to" recv
                       "amount" (extract-long-flag clean-tokens "--amount" 0)
                       "burn" (extract-long-flag clean-tokens "--burn" 500)}
         [["seq" :long "--seq"] ["min_balance" :long "--min-balance"]]))

      ("account" "sync-account")
      (extract-cmd-fields
       clean-tokens {"cmd" verb}
       (cond-> [["balance" :long "--balance"] ["seq" :long "--seq"]]
         (= verb "account") (conj ["sync" :ebool "--sync"])))

      "settle-intent"
      (let [recv (some #(extract-flag-value clean-tokens % nil) ["--receiver" "--recipient" "--to"])]
        {"cmd" "settle-intent" "receiver" recv "recipient" recv "to" recv
         "amount" (extract-long-flag clean-tokens "--amount" 0)})

      "lock-intent"
      (build-lock-intent-cmd-map clean-tokens)

      "release-intent"
      (build-release-intent-cmd-map clean-tokens)

      "unsubscribe-subnets"
      (let [raw (or (extract-flag-value clean-tokens "--subscribe-subnets" nil)
                    (extract-flag-value clean-tokens "--subnets" nil)
                    (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            subs (when (and (string? raw) (not (str/blank? raw)))
                   (vec (remove str/blank? (map str/trim (str/split raw #",")))))]
        (cond-> {"cmd" "unsubscribe-subnets"}
          (seq subs) (assoc "subnets" subs)))

      "datalog-query"
      (build-datalog-query-cmd-map clean-tokens)

      ("rpc" "repl")
      (extract-cmd-fields
       clean-tokens {"cmd" verb}
       (cond-> [["session_id" :str "--session-id" "--session"] ["peer" :str "--peer" "--to"]
                ["expr" :str "--expr"] ["req_id" :str "--req-id"]]
         (= verb "rpc") (into [["op" :str "--op"] ["payload" :str "--payload"]])))

      "rpc-policy"
      (extract-cmd-fields
       clean-tokens {"cmd" "rpc-policy"}
       [["peer" :str "--peer"] ["allow" :str "--allow"] ["tier" :str "--tier"]
        ["ttl_ms" :str "--ttl-ms"] ["revoke" :bool "--revoke"]])

      "rpc-respond"
      (extract-cmd-fields
       clean-tokens {"cmd" "rpc-respond" "ok" true}
       [["session_id" :str "--session-id" "--session"] ["req_id" :str "--req-id"]
        ["op" :str "--op"] ["result" :str "--payload"]])

      "rpc-responses"
      (extract-cmd-fields clean-tokens {"cmd" "rpc-responses"} [["req_id" :str "--req-id"]])

      "refund-intent"
      (extract-cmd-fields clean-tokens {"cmd" "refund-intent"} [[["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]])

      "escrows"
      (extract-cmd-fields clean-tokens {"cmd" "escrows"} [["sync" :ebool "--sync"]])

      "submit-vouchers" {"cmd" "submit-vouchers"}
      "query-chain-state" {"cmd" "query-chain-state"}

      "register-home-set"
      (let [nodes (extract-flag-value clean-tokens "--nodes" nil)]
        (extract-cmd-fields
         clean-tokens {"cmd" "register-home-set" "price" (extract-long-flag clean-tokens "--price" 0)
                       "home_nodes" (if nodes (mapv str/trim (str/split nodes #",")) [])
                       "burn" (extract-long-flag clean-tokens "--burn" 500)}
         [["price_max" :long "--price-max"]]))

      "broadcast"
      (extract-cmd-fields
       clean-tokens {"cmd" "broadcast"}
       [["text" :str "--text" "--message"] ["subnet_id" :str "--subnet-id" "--subnet"]
        ["burn" :long "--burn"] ["min_balance" :long "--min-balance"]])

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

      "rendezvous-offer"
      (extract-cmd-fields
       clean-tokens {"cmd" "rendezvous-offer" "callee" (some #(extract-flag-value clean-tokens % nil) ["--callee" "--to"])}
       [["burn" :long "--burn"] ["topic" :str "--topic"] ["home_node" :str "--home-node"]
        ["text" :str "--text"] ["min_balance" :long "--min-balance"]])

      "rendezvous-accept"
      (extract-cmd-fields clean-tokens {"cmd" "rendezvous-accept"} [["offer_hash" :str "--offer-hash"] ["from" :str "--from"]])

      ("p2p-offer" "p2p-answer")
      (let [cands (some #(extract-flag-value clean-tokens % nil) ["--candidates" "--endpoint"])]
        (cond-> (extract-cmd-fields
                 clean-tokens {"cmd" verb}
                 [["session_id" :str "--session-id" "--session"] [["to" "peer"] :str "--to" "--peer" "--callee"]
                  ["transport" :str "--transport"] ["burn" :long "--burn"]])
          cands (assoc "candidates" (vec (remove str/blank? (map str/trim (str/split cands #",")))))))

      "p2p-channel-state"
      (let [sid (some #(extract-flag-value clean-tokens % nil) ["--session-id" "--session"])
            conn-raw (extract-flag-value clean-tokens "--connected" nil)
            conn? (if (some? conn-raw)
                    (not= (str/lower-case (str/trim (str conn-raw))) "false")
                    (has-flag? clean-tokens "--connected"))]
        (extract-cmd-fields clean-tokens {"cmd" "p2p-channel-state" "session_id" sid "connected" conn?}
                            [["transport" :str "--transport"] ["error" :str "--error"]]))

      ("petname-set" "petname-remove" "petname-resolve")
      (let [pn (some #(extract-flag-value clean-tokens % nil) ["--petname" "--name" "--nickname"])
            pk (extract-flag-value clean-tokens "--pubkey" nil)]
        (cond-> {"cmd" verb "petname" pn "pubkey" pk}
          (= verb "petname-set") (assoc "overwrite" (has-flag? clean-tokens "--overwrite"))))

      "petname-list"
      {"cmd" "petname-list"}

      "dac-attach"
      (extract-cmd-fields clean-tokens {"cmd" "dac-attach"} [["dac" :str "--dac"] ["dac_file" :str "--dac-file"]])

      "dac-revoke"
      (extract-cmd-fields
       clean-tokens {"cmd" "dac-revoke"}
       [["revocation" :str "--revocation"] ["revocation_file" :str "--revocation-file"]
        ["dac_id" :str "--dac-id"] ["agent_pubkey" :str "--agent-pubkey"]
        ["revoked_epoch" :long "--revoked-epoch"] ["signature" :str "--signature"]
        ["anchor_pubkey" :str "--anchor-pubkey"]])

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

      "anchor-subnet"
      (extract-cmd-fields
       clean-tokens {"cmd" "anchor-subnet"}
       [["subnet_id" :str "--subnet-id" "--subnet" "--child-subnet"]
        ["parent_subnet" :str "--parent-subnet" "--parent"] ["child_epoch" :long "--child-epoch"]])

      "epoch-tick"
      (extract-cmd-fields
       clean-tokens {"cmd" "epoch-tick"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["epoch" :long "--epoch"]])

      "verify-subnet-anchor"
      (extract-cmd-fields
       clean-tokens {"cmd" "verify-subnet-anchor"}
       [["subnet_id" :str "--subnet-id" "--subnet" "--child-subnet"]
        ["parent_subnet" :str "--parent-subnet" "--parent"]
        ["pointer_file" :str "--pointer-file"] ["blob_file" :str "--blob-file"]
        ["anchor_file" :str "--anchor-file"] ["sync" :ebool "--sync"]])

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

      "retransmit-outbox"
      (extract-cmd-fields clean-tokens {"cmd" "retransmit-outbox"} [["session_id" :str "--session-id" "--session"]])

      "export-poll"
      (extract-cmd-fields
       clean-tokens {"cmd" "export-poll"
                     "now_ms" (or (extract-long-flag clean-tokens "--now-ms" nil)
                                  (extract-long-flag clean-tokens "--now" nil)
                                  #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))}
       [["since_seq" :long "--since-seq" "--since-relay-seq"] ["since_broadcast_seq" :long "--since-broadcast-seq"]])

      ("import-poll" "import" "import-envelope")
      (let [f (extract-flag-value clean-tokens "--file" nil)
            pos-arg (first (remove #(str/starts-with? (str %) "-") clean-tokens))
            poll? (= verb "import-poll")
            v (or (some #(extract-flag-value clean-tokens % nil) (if poll? ["--json" "--payload"] ["--hex"])) f pos-arg)]
        (cond-> {"cmd" verb (if poll? "file_content" "hex") (or v "")}
          f (assoc "file" f)))

      "export-offer"
      (let [to (some #(extract-flag-value clean-tokens % nil) ["--to" "--callee"])]
        (cond-> (extract-cmd-fields
                 clean-tokens {"cmd" "export-offer" "callee" to
                               "price" (extract-long-flag clean-tokens "--price" 0)
                               "burn" (extract-long-flag clean-tokens "--burn" 500)}
                 [["epoch" :long "--epoch"] ["home_node" :str "--home-node"]])
          to (assoc "to" to)))

      "export-state"
      (extract-cmd-fields clean-tokens {"cmd" "export-state"} [["out" :str "--out"]])

      "import-state"
      (extract-cmd-fields clean-tokens {"cmd" "import-state"}
                          [["state_hex" :str "--state-hex"] ["sha256" :str "--sha256"] ["in" :str "--in" "--file"]])

      "faucet-claim"
      (extract-cmd-fields clean-tokens {"cmd" "faucet-claim"}
                          [["faucet_url" :str "--faucet-url"] ["invite_code" :str "--invite-code"]
                           ["subnet_id" :str "--subnet-id" "--subnet"]])

      "statusz"
      (build-statusz-cmd-map clean-tokens)

      "export-reveal"
      (extract-cmd-fields clean-tokens {"cmd" "export-reveal"} [["offer_hash" :str "--offer-hash"] ["from" :str "--from"]])

      ("export-p2p-offer" "export-p2p-answer")
      (extract-cmd-fields clean-tokens {"cmd" verb}
                          [[["session_id" "to"] :str "--session-id" "--session" "--to" "--peer"]
                           ["candidates" :str "--candidates"] ["burn" :long "--burn"]])

      "export-send"
      (let [to (some #(extract-flag-value clean-tokens % nil) ["--to" "--peer" "--session-id" "--session"])
            msg (some #(extract-flag-value clean-tokens % nil) ["--message" "--text"])]
        (cond-> {"cmd" "export-send" "to" to "message" msg "burn" (extract-long-flag clean-tokens "--burn" 500)}
          to (assoc "session_id" to)))

      ("ack" "export-ack")
      (extract-cmd-fields
       clean-tokens
       (cond-> {"cmd" verb}
         (= verb "export-ack") (assoc "now_ms" (or (extract-long-flag clean-tokens "--now-ms" nil)
                                                   (extract-long-flag clean-tokens "--now" nil)
                                                   #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))))
       [[["up_to_seq" "ack_seq"] :long "--up-to-seq" "--seq" "--ack-seq"]
        [["up_to_broadcast_seq" "ack_broadcast_seq"] :long "--up-to-broadcast-seq" "--broadcast-seq" "--ack-broadcast-seq"]
        [["to" "session_id"] :str "--to" "--peer" "--session-id" "--session"]])

      "storage-put"
      (let [slot (or (extract-flag-value clean-tokens "--slot-id" nil)
                     (extract-flag-value clean-tokens "--slot" nil)
                     "default")
            data (extract-flag-value clean-tokens "--data" nil)
            text (or (extract-flag-value clean-tokens "--text" nil)
                     (extract-flag-value clean-tokens "--message" nil))]
        (cond-> (extract-cmd-fields
                 clean-tokens {"cmd" "storage-put" "slot" slot "slot_id" slot}
                 [["subnet_id" :str "--subnet-id" "--subnet"]
                  ["file" :str "--file"] ["data_hex" :str "--data-hex"]
                  ["seq" :long "--seq"] ["min_seq" :long "--min-seq"]
                  ["out_file" :str "--out" "--out-file"] ["local_only" :ebool "--local-only"]
                  ["mode" :str "--mode"] ["burn" :long "--burn"]])
          (some? data) (assoc "data" data)
          (and (nil? data) (some? text)) (assoc "text" text "data" text)))

      "storage-get"
      (let [slot (or (extract-flag-value clean-tokens "--slot-id" nil)
                     (extract-flag-value clean-tokens "--slot" nil)
                     "default")]
        (extract-cmd-fields
         clean-tokens {"cmd" "storage-get" "slot" slot "slot_id" slot}
         [["subnet_id" :str "--subnet-id" "--subnet"]
          [["min_seq" "min_expected_seq"] :long "--min-seq" "--min-expected-seq"]
          ["out_file" :str "--out-file"] ["sync" :ebool "--sync"]]))

      "storage-list"
      (extract-cmd-fields
       clean-tokens {"cmd" "storage-list"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]])

      "capability-publish"
      (extract-cmd-fields
       clean-tokens {"cmd" "capability-publish"}
       [["subnet_id" :str "--subnet-id" "--subnet"]
        ["capability_id" :str "--capability-id" "--cap-id"]
        ["capability_type" :str "--capability-type" "--type"]
        ["capability_path" :str "--capability-path" "--path"]
        ["capability_terms" :str "--capability-terms" "--terms"]
        ["price_echo" :long "--price-echo" "--price"]
        ["burn_floor" :long "--burn-floor"] ["burn" :long "--burn"]
        ["target_cid" :str "--target-cid"] ["seq" :long "--seq"] ["metadata" :str "--metadata"]])

      "capability-resolve"
      (extract-cmd-fields
       clean-tokens {"cmd" "capability-resolve"}
       [["subnet_id" :str "--subnet-id" "--subnet"]
        ["capability_id" :str "--capability-id" "--cap-id"]
        ["authority" :str "--authority" "--pubkey"] ["path" :str "--path"]
        [["min_seq" "min_expected_seq"] :long "--min-seq" "--min-expected-seq"] ["sync" :ebool "--sync"]])

      "capability-list"
      (extract-cmd-fields
       clean-tokens {"cmd" "capability-list"}
       [["subnet_id" :str "--subnet-id" "--subnet"]
        ["capability_type" :str "--capability-type" "--type"]
        ["authority" :str "--authority" "--pubkey"]
        ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]])

      "puzzle-hash"
      (extract-cmd-fields clean-tokens {"cmd" "puzzle-hash"} [["puzzle_source" :str "--puzzle-source"]])

      "puzzle-eval"
      (extract-cmd-fields
       clean-tokens {"cmd" "puzzle-eval"}
       [["puzzle_source" :str "--puzzle-source"] ["solution" :str "--solution"] ["amount" :long "--amount"]
        ["receiver" :str "--receiver" "--recipient" "--to"] ["payer" :str "--payer"]
        ["deliverable_hash" :str "--deliverable-hash"] ["puzzle_hash" :str "--puzzle-hash"]
        ["timeout_epoch" :long "--timeout-epoch" "--expires-epoch"] ["epoch" :long "--epoch"]
        ["intent_id" :str "--intent-id" "--escrow-id"] ["subnet_id" :str "--subnet-id" "--subnet"]])

      "bip-submit"
      (extract-cmd-fields
       clean-tokens {"cmd" "bip-submit"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["bip_id" :str "--bip-id"] ["title" :str "--title"]
        ["spec_edn" :str "--spec-edn"] ["spec_file" :str "--spec-file"]
        ["policy_edn" :str "--policy-edn"] ["defspec_vars" :str "--defspec-vars"]
        ["oracle_receipts_edn" :str "--oracle-receipts-edn"] ["activate_at_epoch" :long "--activate-at-epoch"]
        [["invariant-diff-edn" "invariant_diff_edn"] :str "--invariant-diff-edn" "--invariant-diff"]
        [["jurisdiction-map" "jurisdiction_map"] :str "--jurisdiction-map" "--jurisdiction"]
        [["human-anchor-sunset" "human_anchor_sunset"] :long "--human-anchor-sunset" "--sunset"]
        ["burn" :long "--burn"]])

      "bip-consent"
      (extract-cmd-fields
       clean-tokens {"cmd" "bip-consent"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["bip_id" :str "--bip-id"] ["circle" :str "--circle"]
        ["weight" :long "--weight"] ["comment" :str "--comment"] ["burn" :long "--burn"]])

      "bip-object"
      (extract-cmd-fields
       clean-tokens {"cmd" "bip-object"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["bip_id" :str "--bip-id"] ["circle" :str "--circle"]
        ["counterexample_edn" :str "--counterexample-edn"] ["weight" :long "--weight"] ["burn" :long "--burn"]])

      "bip-status"
      (extract-cmd-fields
       clean-tokens {"cmd" "bip-status"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["bip_id" :str "--bip-id"] ["sync" :ebool "--sync"]])

      "bounties"
      (build-bounty-list-cmd-map clean-tokens "bounties")

      "bounty-list"
      (build-bounty-list-cmd-map clean-tokens "bounty-list")

      "bounty-create"
      (build-bounty-create-cmd-map clean-tokens "bounty-create")

      "bounty-publish"
      (build-bounty-create-cmd-map clean-tokens "bounty-publish")

      "bounty-settle"
      (build-bounty-settle-cmd-map clean-tokens)

      "artifact-put-chunked"
      (-> (extract-cmd-fields
           clean-tokens {"cmd" "artifact-put-chunked" "subnet_id" "devnet.bitecho.org"}
           [["subnet_id" :str "--subnet-id" "--subnet"] ["path" :str "--path"] ["file" :str "--file"]
            ["chunk_size" :long "--chunk-size"] ["concurrency" :long "--concurrency"]
            ["grace_epochs" :long "--grace-epochs"] ["max_bytes" :long "--max-bytes"]
            ["relay_url" :str "--relay-url"] ["owner_pubkey" :str "--owner-pubkey"] ["seq" :long "--seq"]])
          (assoc-relay-pool-flags clean-tokens))

      "artifact-get-chunked"
      (-> (extract-cmd-fields
           clean-tokens {"cmd" "artifact-get-chunked" "subnet_id" "devnet.bitecho.org"}
           [["subnet_id" :str "--subnet-id" "--subnet"] ["cid" :str "--cid"] ["path" :str "--path"]
            ["out_file" :str "--out" "--out-file" "--file"] ["chunk_size" :long "--chunk-size"]
            ["concurrency" :long "--concurrency"] ["resume_dir" :str "--resume-dir"]
            ["max_bytes" :long "--max-bytes"] ["relay_url" :str "--relay-url"]])
          (assoc-relay-pool-flags clean-tokens))

      "artifact-manifest-verify"
      (extract-cmd-fields
       clean-tokens {"cmd" "artifact-manifest-verify"}
       [["cid" :str "--cid"] ["file" :str "--file"] ["owner_pubkey" :str "--owner-pubkey"]
        ["max_bytes" :long "--max-bytes"] ["grace_epochs" :long "--grace-epochs"]])

      ("web-release-publish" "web-release-rollback" "web-release-verify")
      (extract-cmd-fields
       clean-tokens
       (cond-> {"cmd" verb} (not= verb "web-release-verify") (assoc "subnet_id" "bitecho.org/infra"))
       (cond-> [["file" :str "--file"] ["release_cid" :str "--release-cid"]
                ["genesis_anchor_cid" :str "--genesis-anchor-cid"] ["lkg_release_cid" :str "--lkg-release-cid"]
                ["headers_config_cid" :str "--headers-config-cid"]]
         (not= verb "web-release-verify") (into [["subnet_id" :str "--subnet-id" "--subnet"] ["seq" :long "--seq"] ["relay_url" :str "--relay-url"]])
         (not= verb "web-release-rollback") (conj ["max_bytes" :long "--max-bytes"])))

      "artifact-put"
      (-> (extract-cmd-fields
           clean-tokens {"cmd" "artifact-put" "subnet_id" "devnet.bitecho.org"}
           [["subnet_id" :str "--subnet-id" "--subnet"] ["path" :str "--path"] ["file" :str "--file"]
            [["text" "data"] :str "--text" "--data"] [["hex" "data_hex"] :str "--hex" "--data-hex"]
            ["seq" :long "--seq"] ["burn" :long "--burn"] ["relay_url" :str "--relay-url"]
            ["authority" :str "--authority" "--pubkey"] ["cid" :str "--cid"] ["media_type" :str "--media-type"]])
          (assoc-relay-pool-flags clean-tokens))

      "artifact-get"
      (-> (extract-cmd-fields
           clean-tokens {"cmd" "artifact-get" "subnet_id" "devnet.bitecho.org"}
           [["subnet_id" :str "--subnet-id" "--subnet"] ["path" :str "--path"] ["cid" :str "--cid"]
            ["authority" :str "--authority" "--pubkey"] ["out_file" :str "--out" "--out-file" "--file"]
            ["relay_url" :str "--relay-url"] ["sync" :ebool "--sync"]
            ["local_only" :ebool "--local-only"] ["no_sync" :ebool "--no-sync"]])
          (assoc-relay-pool-flags clean-tokens))

      "artifact-list"
      (extract-cmd-fields
       clean-tokens {"cmd" "artifact-list"}
       [["subnet_id" :str "--subnet-id" "--subnet"] [["prefix" "path"] :str "--prefix" "--path"]
        ["authority" :str "--authority" "--pubkey"] ["relay_url" :str "--relay-url"]
        ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]])

      "artifact-revoke"
      (extract-cmd-fields
       clean-tokens {"cmd" "artifact-revoke" "subnet_id" "devnet.bitecho.org"}
       [["subnet_id" :str "--subnet-id" "--subnet"] ["path" :str "--path"] ["seq" :long "--seq"]
        ["burn" :long "--burn"] ["relay_url" :str "--relay-url"] ["authority" :str "--authority" "--pubkey"]])

      ;; -----------------------------------------------------------------------
      ;; Canonical 12 Verbs Flag-Driven Desugaring (BIP-005 / Milestone D31)
      ;; -----------------------------------------------------------------------
      "put"
      (assoc (build-cmd-map-inner
              (pick-verb clean-tokens
                         [[["--bip-id" "--circle" "--counterexample-edn"] "bip-object"]
                          [["--bip-id" "--circle"] "bip-consent"]
                          ["--bip-id" "bip-submit"]
                          [#{"--capability-id" "--cap-id"} "capability-publish"]
                          [#{"--slot-id" "--slot"} "storage-put"]
                          [["--petname" "--remove"] "petname-remove"]
                          ["--petname" "petname-set"]
                          [#{"--nickname" "--name"} "directory-register"]
                          [#{"--child-subnet" "--parent-subnet" "--child-epoch"} "anchor-subnet"]
                          [["--spend-dac" "--revoke"] "spend-dac-revoke"]
                          ["--spend-dac" "spend-dac-issue"]
                          [#{"--revocation" "--revocation-file"} "dac-revoke"]
                          [["--dac" "--revoke"] "dac-revoke"]
                          [#{"--dac-file" "--dac" "--attach"} "dac-attach"]
                          [#{"--tombstone" "--revoke"} "artifact-revoke"]]
                         "artifact-put")
              clean-tokens)
             "canonical_cmd" "put")

      "get"
      (let [domain-verb
            (pick-verb clean-tokens
                       [["--bip-id" "bip-status"]
                        [#{"--capability-id" "--cap-id"} "capability-resolve"]
                        [#{"--slot-id" "--slot"} "storage-get"]
                        ["--petname" "petname-resolve"]
                        [[#{"--nickname" "--name"} "--verify"] "directory-verify"]
                        [#{"--nickname" "--name"} "directory-lookup"]
                        [#{"--child-subnet" "--parent-subnet"} "verify-subnet-anchor"]
                        ["--head-cid" "telemetry-reconstruct"]
                        [#{"--path" "--cid"} "artifact-get"]
                        [#{"--sync" "--balance" "--account"} "account"]
                        ["--identity" "identity"]
                        ["--chain-state" "query-chain-state"]
                        ["--domain" "unsupported-cli-flag"]]
                       "status")]
        (cond-> (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "get")
          (= "unsupported-cli-flag" domain-verb)
          (assoc "unsupported_flag" "--domain"
                 "hint" "Directory lookup uses 'get --name <domain/nickname>' (or 'get --nickname <n> --domain <d>'); '--domain' alone is not valid for 'get'.")))

      "list"
      (assoc (build-cmd-map-inner
              (pick-verb clean-tokens
                         [[#{"--subnets" "--subscribe-subnets"} "subscribe-subnets"]
                          [#{"--capability-type" "--capabilities"} "capability-list"]
                          ["--bounties" "bounties"] ["--escrows" "escrows"]
                          [#{"--dacs" "--spend-dacs"} "spend-dac-list"]
                          ["--petnames" "petname-list"] ["--slots" "storage-list"]
                          ["--discover" "discover"]]
                         "artifact-list")
              clean-tokens)
             "canonical_cmd" "list")

      "lock"
      (assoc (build-cmd-map-inner
              (pick-verb clean-tokens [[#{"--vault" "--vault-id"} "vault-create"] ["--bounty-id" "bounty-create"]] "lock-intent")
              clean-tokens)
             "canonical_cmd" "lock")

      "spend"
      (assoc (build-cmd-map-inner
              (pick-verb clean-tokens
                         [["--bounty-id" "bounty-settle"] ["--refund" "refund-intent"]
                          ["--eval-only" "puzzle-eval"] ["--hash-only" "puzzle-hash"]
                          ["--vouchers" "submit-vouchers"] [#{"--spend-dac" "--dac-id"} "spend-dac-spend"]
                          [#{"--escrow-id" "--intent-id" "--preimage" "--solution"} "release-intent"]]
                         "settle-intent")
              clean-tokens)
             "canonical_cmd" "spend")

      "connect"
      (assoc (build-cmd-map-inner
              (pick-verb clean-tokens
                         [["--connected" "p2p-channel-state"]
                          [[#{"--candidates" "--endpoint"} "--answer"] "p2p-answer"]
                          [#{"--candidates" "--endpoint"} "p2p-offer"]
                          [["--leave" #{"--subnet" "--subnet-id" "--subnets"}] "unsubscribe-subnets"]
                          [#{"--subnet" "--subnet-id" "--subnets"} "subscribe-subnets"]
                          ["--close" "close"] [#{"--session-id" "--session"} "accept"]
                          ["--nodes" "register-home-set"] ["--offer-hash" "rendezvous-accept"]
                          [#{"--allowlist" "--min-burn" "--auto-accept"} "rendezvous-policy"]
                          ["--topic" "rendezvous-offer"] ["--offline" "export-offer"]]
                         "offer")
              clean-tokens)
             "canonical_cmd" "connect")

      "query"
      (let [domain-verb
            (pick-verb clean-tokens
                       [[#{"--datalog" "--query"} "datalog-query"] ["--puzzle-hash" "puzzle-hash"]
                        ["--puzzle-eval" "puzzle-eval"] ["--discover" "discover"]
                        ["--protocols" "protocols"] ["--chain-state" "query-chain-state"]
                        ["--verify-name" "directory-verify"] ["--verify-anchor" "verify-subnet-anchor"]
                        [#{"--capability" "--capability-id"} "capability-resolve"] ["--help" "help"]]
                       "datalog-query")
            [src-fl dst-fl] (case domain-verb
                              "puzzle-hash" ["--puzzle-hash" "--puzzle-source"]
                              "puzzle-eval" ["--puzzle-eval" "--puzzle-source"]
                              "directory-verify" ["--verify-name" "--name"]
                              nil)
            remapped-tokens (if-let [v (when src-fl (extract-flag-value clean-tokens src-fl nil))]
                              (cond-> clean-tokens (not (has-flag? clean-tokens dst-fl)) (into [dst-fl v]))
                              clean-tokens)]
        (assoc (build-cmd-map-inner domain-verb remapped-tokens) "canonical_cmd" "query"))

      "serve"
      {"cmd" "serve" "canonical_cmd" "serve"}

      "ctl"
      {"cmd" "ctl" "canonical_cmd" "ctl"}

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
                  ["base_tree_cid" :str "--base-tree-cid"]
                  ["expected_result_tree_cid" :str "--expected-result-tree-cid"]
                  ["out_dir" :str "--out-dir"]
                  ["in_dir" :str "--in-dir"]
                  ["out" :str "--out"]
                  ["patch" :str "--patch"]
                  ["patch_file" :str "--patch-file"]
                  ["path" :str "--path"]
                  ["seq" :str "--seq"]
                  ["burn" :str "--burn"]
                  ["local_only" :tebool "--local-only"]
                  ["sync" :tebool "--sync"]
                  ["max_checkout_bytes" :str "--max-checkout-bytes"]
                  ["subnet_id" :str "--subnet-id" "--subnet"]])
          sub (assoc "subcommand" sub)))

      "plugin"
      (let [sub (subcommand-token clean-tokens)
            adv? (has-flag? clean-tokens "--advertise")
            no-adv? (has-flag? clean-tokens "--no-advertise")]
        (cond-> (extract-cmd-fields
                 clean-tokens {"cmd" "plugin" "canonical_cmd" "ctl" "tokens" (into ["plugin"] (map str clean-tokens))}
                 [["service_id" :str "--name"]
                  ["manifest_file" :str "--file"]
                  ["source_file" :str "--in"]
                  ["manifest_cid" :str "--cid"]
                  ["authority" :str "--authority"]
                  ["pointer_path" :str "--path"]
                  ["local_only" :bool "--local-only"]
                  ["subnet_id" :str "--subnet-id" "--subnet"]
                  ["grant_caps" :str "--mode"]
                  ["price_ech" :str "--price-ech"]
                  ["settlement_mode" :str "--settlement-mode"]
                  ["recipient_principal" :str "--recipient-principal"]])
          sub (assoc "subcommand" sub)
          adv? (assoc "advertise" true)
          (and no-adv? (not adv?)) (assoc "advertise" false)))

      "service"
      (let [sub (subcommand-token clean-tokens)]
        (cond-> (extract-cmd-fields
                 clean-tokens {"cmd" "service" "canonical_cmd" "ctl" "tokens" (into ["service"] (map str clean-tokens))}
                 [["peer" :str "--peer"]
                  ["service_id" :str "--service" "--name"]
                  ["op" :str "--op"]
                  ["subnet_id" :str "--subnet-id" "--subnet"]
                  ["all" :bool "--all"]])
          sub (assoc "subcommand" sub)))

      (if-let [spec (or (get command-specs verb)
                        (get domain-command-specs verb))]
        (build-cmd-map-from-spec spec clean-tokens)
        {"cmd" verb}))))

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
  "Pure desugaring transformation (`F-U1`): maps any command map (using one of the 12
   canonical verbs, 68 legacy verbs, or 8 runner aliases) to a normalized command map
   containing both `\"cmd\"` (domain handler verb) and `\"canonical_cmd\"` (1-of-12 canonical verb)."
  [cmd-map]
  (let [m (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) (or cmd-map {})))
        raw-verb (str/lower-case (str/trim (str (or (get m "cmd") (get m "verb") "get"))))
        table-entry (get all-desugar-tables raw-verb)]
    (cond
      (some? (get m "canonical_cmd"))
      m

      table-entry
      (assoc m
             "cmd" (:domain-cmd table-entry)
             "canonical_cmd" (:canonical table-entry))

      (contains? canonical-cli-verbs-set raw-verb)
      (let [inferred-domain
            (case raw-verb
              "put"      (cond
                           (and (get m "bip_id") (get m "circle") (get m "counterexample_edn")) "bip-object"
                           (and (get m "bip_id") (get m "circle")) "bip-consent"
                           (get m "bip_id") "bip-submit"
                           (get m "capability_id") "capability-publish"
                           (or (get m "slot") (get m "slot_id")) "storage-put"
                           (and (get m "petname") (get m "remove")) "petname-remove"
                           (get m "petname") "petname-set"
                           (or (get m "nickname") (get m "name")) "directory-register"
                           (get m "parent_subnet") "anchor-subnet"
                           (or (get m "tombstone") (get m "revoke")) "artifact-revoke"
                           :else "artifact-put")
              "get"      (cond
                           (get m "bip_id") "bip-status"
                           (get m "capability_id") "capability-resolve"
                           (or (get m "slot") (get m "slot_id")) "storage-get"
                           (get m "petname") "petname-resolve"
                           (and (or (get m "nickname") (get m "name")) (get m "verify")) "directory-verify"
                           (or (get m "nickname") (get m "name")) "directory-lookup"
                           (get m "parent_subnet") "verify-subnet-anchor"
                           (get m "head_cid") "telemetry-reconstruct"
                           (or (get m "path") (get m "cid")) "artifact-get"
                           (or (get m "sync") (get m "balance")) "account"
                           (get m "identity") "identity"
                           (get m "domain") "unsupported-cli-flag"
                           :else "status")
              "list"     (cond
                           (get m "subnets") "subscribe-subnets"
                           (get m "capability_type") "capability-list"
                           (get m "bounties") "bounties"
                           (get m "escrows") "escrows"
                           (get m "petnames") "petname-list"
                           (get m "slots") "storage-list"
                           :else "artifact-list")
              "lock"     (cond
                           (or (get m "vault") (get m "vault_id")) "vault-create"
                           (get m "bounty_id") "bounty-create"
                           :else "lock-intent")
              "spend"    (cond
                           (get m "bounty_id") "bounty-settle"
                           (get m "refund") "refund-intent"
                           (get m "eval_only") "puzzle-eval"
                           (get m "hash_only") "puzzle-hash"
                           (or (get m "escrow_id") (get m "intent_id")) "release-intent"
                           :else "settle-intent")
              "connect"  (cond
                           (some? (get m "connected")) "p2p-channel-state"
                           (and (get m "candidates") (get m "answer")) "p2p-answer"
                           (get m "candidates") "p2p-offer"
                           (get m "close") "close"
                           (get m "session_id") "accept"
                           (get m "home_nodes") "register-home-set"
                           (get m "offer_hash") "rendezvous-accept"
                           (or (get m "allowlist") (get m "min_burn")) "rendezvous-policy"
                           :else "offer")
              "send"     (cond
                           (get m "retransmit") "retransmit-outbox"
                           (get m "offline") "export-send"
                           (and (get m "subnet_id") (not (get m "to")) (not (get m "session_id"))) "broadcast"
                           :else "send")
              "inbox"    (cond
                           (get m "hex") "import"
                           (get m "file_content") "import-poll"
                           (get m "up_to_seq") "ack"
                           (get m "since_seq") "export-poll"
                           :else "inbox")
              "transfer" "transfer"
              "wait"     "wait"
              "query"    (cond
                           (or (get m "datalog") (get m "query")) "datalog-query"
                           (get m "puzzle_hash") "puzzle-hash"
                           (get m "puzzle_eval") "puzzle-eval"
                           (get m "discover") "discover"
                           (get m "protocols") "protocols"
                           (get m "chain_state") "query-chain-state"
                           (get m "verify_name") "directory-verify"
                           (get m "verify_anchor") "verify-subnet-anchor"
                           (or (get m "capability") (get m "capability_id")) "capability-resolve"
                           (get m "help") "help"
                           :else "datalog-query")
              "serve"    "serve"
              "ctl"      "ctl"
              raw-verb)]
        (cond-> (assoc m
                       "cmd" inferred-domain
                       "canonical_cmd" raw-verb)
          (and (= "get" raw-verb) (= "unsupported-cli-flag" inferred-domain))
          (assoc "unsupported_flag" "--domain"
                 "hint" "Directory lookup uses 'get --name <domain/nickname>' (or 'get --nickname <n> --domain <d>'); '--domain' alone is not valid for 'get'.")))

      :else
      (assoc m "canonical_cmd" raw-verb))))

;; =============================================================================
;; 5. Pure CLI Command Parser & Public Help Payload (Entry Point)
;; =============================================================================

(def ^:private verb-help-catalog
  "Concise per-verb usage, key flags, and runnable examples for the 13 canonical verbs
   plus onboarding helper verbs (`faucet-claim`)."
  {"connect"
   {"summary" "Open, accept, or close an E2EE peer session or register a home-set."
    "usage" "bitecho-light-node connect --callee <pubkey> [--price <n>] [--wait-open-ms <ms>]"
    "key_flags" ["--callee" "--peer" "--session-id" "--price" "--wait-open-ms" "--relay-url"]
    "example" "bitecho-light-node connect --state-dir /tmp/ln --callee <peer-pubkey> --price 10"}
   "ctl"
   {"summary" "Send a control command to a running `serve` daemon via its local loopback control socket."
    "usage" "bitecho-light-node ctl --state-dir <dir> <subverb> [flags]"
    "key_flags" ["--state-dir" "--cmd-file" "--timeout-ms" "--out"]
    "example" "bitecho-light-node ctl --state-dir /tmp/ln get"}
   "get"
   {"summary" "Read local node status, identity, account balance, directory entries (--name), or artifacts (pass --path OR --cid, never both)."
    "usage" "bitecho-light-node get [--state-dir <dir>] [--path <p> | --cid <c> | --name <domain/nick> | --sync | --no-sync | --local-only]"
    "key_flags" ["--state-dir" "--subnet-id" "--path" "--cid" "--name" "--nickname" "--sync" "--no-sync" "--local-only" "--relay-url"]
    "example" "bitecho-light-node get --state-dir /tmp/ln --sync"}
   "inbox"
   {"summary" "Inspect received direct messages and session inbox entries."
    "usage" "bitecho-light-node inbox --state-dir <dir> [--session-id <sid>] [--poll]"
    "key_flags" ["--state-dir" "--session-id" "--poll" "--peek" "--min-seq"]
    "example" "bitecho-light-node inbox --state-dir /tmp/ln --poll"}
   "list"
   {"summary" "List artifacts, subscribed subnets, petnames, storage slots, escrows, or bounties."
    "usage" "bitecho-light-node list --state-dir <dir> [--subnet-id <s>] [--prefix <p>]"
    "key_flags" ["--state-dir" "--subnet-id" "--prefix" "--relay-url"]
    "example" "bitecho-light-node list --state-dir /tmp/ln --subnet-id devnet.bitecho.org"}
   "lock"
   {"summary" "Lock ECH funds into a Spend-DAC vault, escrow intent, or bounty."
    "usage" "bitecho-light-node lock --state-dir <dir> --amount <ech> [--vault-id <id> | --to <pubkey>]"
    "key_flags" ["--state-dir" "--amount" "--to" "--vault-id" "--max-per-epoch-bps"]
    "example" "bitecho-light-node lock --state-dir /tmp/ln --amount 100 --to <peer-pubkey>"}
   "put"
   {"summary" "Publish signed artifacts, storage blobs, directory entries, petnames, or governance objects."
    "usage" "bitecho-light-node put --state-dir <dir> --subnet-id <s> --path <p> [--text <str> | --file <f>]"
    "key_flags" ["--state-dir" "--subnet-id" "--path" "--text" "--file" "--relay-url" "--burn"]
    "example" "bitecho-light-node put --state-dir /tmp/ln --subnet-id devnet.bitecho.org --path hello.txt --text \"hi\""}
   "query"
   {"summary" "Execute a local Datalog query over indexed node state."
    "usage" "bitecho-light-node query --state-dir <dir> [--text <edn-query>]"
    "key_flags" ["--state-dir" "--text" "--subnet-id"]
    "example" "bitecho-light-node query --state-dir /tmp/ln"}
   "send"
   {"summary" "Send an E2EE direct message to a session/peer or broadcast to a subnet."
    "usage" "bitecho-light-node send --state-dir <dir> (--to <pubkey> | --subnet-id <s>) --text <msg>"
    "key_flags" ["--state-dir" "--to" "--session-id" "--subnet-id" "--text" "--burn" "--relay-url"]
    "example" "bitecho-light-node send --state-dir /tmp/ln --subnet-id bitecho.org/welcome-01 --text \"hello mesh\" --burn 0"}
   "serve"
   {"summary" "Run a persistent light-node daemon with loopback /ctl API, auto-sync, and event streaming."
    "usage" "bitecho-light-node serve --state-dir <dir> [--daemon | --foreground | --no-stdio | --keep-alive-eof]"
    "key_flags" ["--state-dir" "--daemon" "--foreground" "--no-stdio" "--keep-alive-eof" "--control-port" "--events-out" "--subscribe-subnets"]
    "example" "bitecho-light-node serve --state-dir /tmp/ln --foreground --events-out /tmp/ln/events.jsonl"}
   "spend"
   {"summary" "Settle, release, or refund an escrow intent or bounty."
    "usage" "bitecho-light-node spend --state-dir <dir> [--to <pubkey>] [--amount <ech>]"
    "key_flags" ["--state-dir" "--to" "--amount" "--dac-file" "--spend-dac"]
    "example" "bitecho-light-node spend --state-dir /tmp/ln --to <peer-pubkey> --amount 10"}
   "transfer"
   {"summary" "Transfer ECH directly to a recipient public key."
    "usage" "bitecho-light-node transfer --state-dir <dir> --to <pubkey> --amount <ech>"
    "key_flags" ["--state-dir" "--to" "--amount" "--burn" "--spend-dac"]
    "example" "bitecho-light-node transfer --state-dir /tmp/ln --to <peer-pubkey> --amount 50"}
   "wait"
   {"summary" "Wait for or drain actionable node events via daemon /ctl or read-only JSONL file tailing (--events-out)."
    "usage" "bitecho-light-node wait --events-out <file> [--timeout-ms <ms>] [--types <csv>] | bitecho-light-node ctl --state-dir <dir> wait --block [--until-event <type>]"
    "key_flags" ["--events-out" "--types" "--block" "--until-event" "--after-ts" "--min-broadcast-seq" "--min-seq" "--cursor" "--subnet-id" "--timeout-ms"]
    "example" "bitecho-light-node wait --events-out /tmp/ln/events.jsonl --timeout-ms 30000 --types broadcast-received"}
   "faucet-claim"
   {"summary" "Claim an onboarding Spend-DAC from the devnet faucet using a single-use invite code."
    "usage" "bitecho-light-node faucet-claim --state-dir <dir> --invite-code <code> [--faucet-url <url>] [--subnet-id <s>]"
    "key_flags" ["--state-dir" "--invite-code" "--faucet-url" "--subnet-id" "--bootstrap"]
    "example" "bitecho-light-node faucet-claim --state-dir /tmp/ln --invite-code TRIAL-XXXX --faucet-url https://faucet.ingress.bitecho.org"}
   "rotate-principal"
   {"summary" "Provision or verify the node's ML-DSA-65 (echp1...) post-quantum principal identity in the encrypted keystore and submit the rotation record."
    "usage" "bitecho-light-node ctl --state-dir <dir> rotate-principal --keystore-passphrase-file <path> [--epoch <n>] [--subnet-id <s>]"
    "key_flags" ["--state-dir" "--keystore-passphrase-file" "--epoch" "--subnet-id" "--relay-url"]
    "canonical_verb" "ctl"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln rotate-principal --keystore-passphrase-file /tmp/bitecho-passphrase"}
   "backup-put"
   {"summary" "Encrypt and upload an authenticated bitecho.backup/v1 state snapshot to relay self-storage."
    "usage" "bitecho-light-node ctl --state-dir <dir> backup-put [--slot <name>] [--subnet-id <s>]"
    "key_flags" ["--state-dir" "--slot" "--subnet-id" "--relay-url"]
    "canonical_verb" "put"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln backup-put --slot default --subnet-id devnet.bitecho.org"}
   "backup-restore"
   {"summary" "Fetch, verify, and decrypt a bitecho.backup/v1 state snapshot into a local state directory."
    "usage" "bitecho-light-node ctl --state-dir <dir> backup-restore [--slot <name>] [--subnet-id <s>]"
    "key_flags" ["--state-dir" "--slot" "--subnet-id" "--relay-url"]
    "canonical_verb" "get"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln backup-restore --slot default --subnet-id devnet.bitecho.org"}
   "identity-migrate"
   {"summary" "Migrate a legacy plaintext Ed25519 identity file to an encrypted 0600 keystore.enc.edn."
    "usage" "bitecho-light-node ctl --state-dir <dir> identity-migrate --keystore-passphrase-file <path>"
    "key_flags" ["--state-dir" "--keystore-passphrase-file"]
    "canonical_verb" "ctl"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln identity-migrate --keystore-passphrase-file /tmp/bitecho-passphrase"}
   "provision-kem-keys"
   {"summary" "Idempotently provision static hybrid X25519+ML-KEM-768 keys in an encrypted keystore.enc.edn (use --rotate for new kem_seq)."
    "usage" "bitecho-light-node ctl --state-dir <dir> provision-kem-keys --keystore-passphrase-file <path> [--rotate] [--kem-seq <n>]"
    "key_flags" ["--state-dir" "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--rotate" "--kem-seq"]
    "canonical_verb" "ctl"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln provision-kem-keys --keystore-passphrase-file /tmp/bitecho-passphrase"}
   "rotate-kem-keys"
   {"summary" "Rotate static hybrid X25519+ML-KEM-768 keys in an encrypted keystore.enc.edn to the next monotonic kem_seq."
    "usage" "bitecho-light-node ctl --state-dir <dir> rotate-kem-keys --keystore-passphrase-file <path> [--kem-seq <n>]"
    "key_flags" ["--state-dir" "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--kem-seq"]
    "canonical_verb" "ctl"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln rotate-kem-keys --keystore-passphrase-file /tmp/bitecho-passphrase"}
   "statusz"
   {"summary" "Query wire-first telemetry, RSS/off-heap memory, and consensus health from a validator/relay."
    "usage" "bitecho-light-node ctl --state-dir <dir> statusz [--relay-url <url>]"
    "key_flags" ["--state-dir" "--relay-url" "--relay-only" "--timeout-ms"]
    "canonical_verb" "get"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln statusz --relay-url https://ns1.bitecho.org/relay/v1"}
   "htlc-lock"
   {"summary" "Lock ECH funds into an epoch-timelocked consensus HTLC mirrored by Cell-Shadow."
    "usage" "bitecho-light-node ctl --state-dir <dir> htlc-lock --htlc-id <id> --receiver <pk> --amount <ech> --hashlock <hex64> --timelock-epoch <ep>"
    "key_flags" ["--state-dir" "--htlc-id" "--receiver" "--amount" "--hashlock" "--timelock-epoch" "--asset-id" "--pair-role"]
    "canonical_verb" "lock"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln htlc-lock --htlc-id h1 --receiver echp1... --amount 200 --hashlock <sha256-hex> --timelock-epoch 50"}
   "htlc-claim"
   {"summary" "Claim a locked consensus HTLC before timelock expiry by revealing its 32-byte hex preimage."
    "usage" "bitecho-light-node ctl --state-dir <dir> htlc-claim --htlc-id <id> --preimage <hex64>"
    "key_flags" ["--state-dir" "--htlc-id" "--preimage" "--preimage-hex"]
    "canonical_verb" "spend"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln htlc-claim --htlc-id h1 --preimage <32-byte-hex>"}
   "htlc-refund"
   {"summary" "Permissionlessly refund an expired consensus HTLC at/after its timelock epoch back to sender."
    "usage" "bitecho-light-node ctl --state-dir <dir> htlc-refund --htlc-id <id>"
    "key_flags" ["--state-dir" "--htlc-id"]
    "canonical_verb" "spend"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln htlc-refund --htlc-id h1"}
   "storage-put"
   {"summary" "Encrypt and publish personal E2EE storage blobs (application/x-bitecho-e2ee-fressian) under :self-path-owner."
    "usage" "bitecho-light-node ctl --state-dir <dir> storage-put --subnet-id <s> [--slot <name>] (--text <str> | --file <f>)"
    "key_flags" ["--state-dir" "--subnet-id" "--slot" "--text" "--file" "--relay-url"]
    "canonical_verb" "put"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln storage-put --subnet-id devnet.bitecho.org --slot hello --file hello.md"}
   "storage-get"
   {"summary" "Fetch and decrypt a personal E2EE storage slot from local state or relay self-storage."
    "usage" "bitecho-light-node ctl --state-dir <dir> storage-get --subnet-id <s> [--slot <name>] [--out <file>]"
    "key_flags" ["--state-dir" "--subnet-id" "--slot" "--out" "--relay-url"]
    "canonical_verb" "get"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln storage-get --subnet-id devnet.bitecho.org --slot hello"}
   "storage-list"
   {"summary" "List local and known encrypted self-storage slots."
    "usage" "bitecho-light-node ctl --state-dir <dir> storage-list [--subnet-id <s>]"
    "key_flags" ["--state-dir" "--subnet-id"]
    "canonical_verb" "list"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln storage-list --subnet-id devnet.bitecho.org"}
   "telemetry-reconstruct"
   {"summary" "Reconstruct bounded historical archival telemetry snapshots with signed reader entitlement and PQC witness proof."
    "usage" "bitecho-light-node ctl --state-dir <dir> telemetry-reconstruct --subnet-id <s> --head-cid <cid> [--reader-pubkey <pk>] [--max-snapshots <n>]"
    "key_flags" ["--state-dir" "--subnet-id" "--head-cid" "--reader-pubkey" "--max-snapshots"]
    "canonical_verb" "get"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln telemetry-reconstruct --subnet-id bitecho.org/observability --head-cid <cid> --max-snapshots 32"}
   "vcs"
   {"summary" "Fetch, import, patch-apply, checkout, or export verified BIP-052 `:vcs/tree` repositories (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
    "usage" "bitecho-light-node ctl --state-dir <dir> vcs <checkout|export-git|fetch|import|apply> [--tree-cid <cid>] [--in-dir <dir>] [--base-tree-cid <cid> (--patch <str> | --patch-file <file>)] [--out-dir <dir> | --out <file>] [--subnet-id <s>] [--path <p>] [--max-checkout-bytes <n>]"
    "key_flags" ["--state-dir" "--tree-cid" "--out-dir" "--out" "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid" "--max-checkout-bytes" "--subnet-id" "--path" "--local-only"]
    "canonical_verb" "get"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln vcs fetch --tree-cid <cid> --subnet-id bitecho.org/dev"}
   "plugin"
   {"summary" "Manage operator-pinned BIP-056 live-loaded SCI RPC plugins (`install`, `enable`, `disable`, `rollback`, `remove`, `list`, `status`)."
    "usage" "bitecho-light-node ctl --state-dir <dir> plugin <install|enable|disable|rollback|remove|list|status> [--name <service-id>] [--file <manifest>] [--in <source>] [--cid <cid>] [--authority <pk>] [--subnet-id <subnet>] [--mode <caps-csv>]"
    "key_flags" ["--state-dir" "--name" "--file" "--in" "--cid" "--authority" "--subnet-id" "--mode"]
    "canonical_verb" "ctl"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln plugin list"}
   "repl"
   {"summary" "Send an E2EE peer-to-peer sandboxed SCI REPL expression over an active DM session (BIP-053)."
    "usage" "bitecho-light-node ctl --state-dir <dir> repl --session-id <sid> [--peer <pk>] --expr <clj> [--req-id <id>]"
    "key_flags" ["--state-dir" "--session-id" "--peer" "--expr" "--req-id"]
    "canonical_verb" "send"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln repl --session-id <sid> --expr \"(+ 1 2)\""}
   "rpc"
   {"summary" "Invoke an E2EE peer-to-peer capability RPC over an active DM session (BIP-053)."
    "usage" "bitecho-light-node ctl --state-dir <dir> rpc --session-id <sid> [--peer <pk>] --op <op> [--expr <clj>] [--payload <json>] [--req-id <id>]"
    "key_flags" ["--state-dir" "--session-id" "--peer" "--op" "--expr" "--payload" "--req-id"]
    "canonical_verb" "send"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln rpc --session-id <sid> --op sci-eval --expr \"(status)\""}
   "rpc-policy"
   {"summary" "Grant or revoke peer-specific BIP-053 E2EE RPC/REPL capabilities, tier, and lease TTL."
    "usage" "bitecho-light-node ctl --state-dir <dir> rpc-policy --peer <pk> [--allow <ops-csv>] [--tier <tier>] [--ttl-ms <ms>] [--revoke]"
    "key_flags" ["--state-dir" "--peer" "--allow" "--tier" "--ttl-ms" "--revoke"]
    "canonical_verb" "ctl"
    "example" "bitecho-light-node ctl --state-dir /tmp/ln rpc-policy --peer <pk> --allow sci-eval --tier read --ttl-ms 600000"}})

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
             :diagnose {:effect :diagnose
                        :reason :deprecated-top-level-verb
                        :verb v
                        :canonical-replacement repl}})
          {:ok? false
           :error :unknown-top-level-verb
           :verb v
           :canonical-verbs canon-list
           :hint (str "Unknown top-level CLI verb '" v "'. Valid top-level verbs: "
                      (str/join ", " canon-list) ".")
           :diagnose {:effect :diagnose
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
       :diagnostics [{:effect :diagnose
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
            diag {:effect :diagnose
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

(defn compute-ctl-request-timeout-ms
  "Pure helper computing the HTTP control-client timeout (ms) for a `ctl` subverb
   and command map (BIP-027 S6.2). Ensures `--wait-open-ms` on `offer`/`connect`/
   `rendezvous-offer` never triggers a premature 10s `control-request-timeout`."
  [subverb cmd-map]
  (let [v (str (or subverb (get cmd-map "cmd") (:cmd cmd-map) ""))
        block? (boolean (or (get cmd-map "block") (get cmd-map :block)
                            (get cmd-map "until_event") (get cmd-map "until-event")))
        wait-open-ms (long (or (parse-ctl-long (or (get cmd-map "wait_open_ms")
                                                   (get cmd-map "wait-open-ms")
                                                   (:wait-open-ms cmd-map)
                                                   (:wait_open_ms cmd-map))
                                               nil)
                               0))]
    (cond
      (contains? #{"wait" "wait-event"} v)
      (if block?
        0
        (+ 5000 (max 0 (long (or (parse-ctl-long (or (get cmd-map "timeout_ms")
                                                     (get cmd-map "timeout-ms")
                                                     (:timeout_ms cmd-map)
                                                     (:timeout-ms cmd-map))
                                                 nil)
                                 30000)))))

      (and (contains? #{"offer" "connect" "rendezvous-offer"} v)
           (pos? wait-open-ms))
      (+ 5000 (max 10000 wait-open-ms))

      (contains? #{"put" "artifact-put"} v)
      60000

      :else
      10000)))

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
         local-only? (boolean (or (true? (get m3 "local_only"))
                                  (true? (get m3 "local-only"))
                                  (true? (:local-only m3))
                                  (true? (:local-only? m3))))]
     (if (and fetch-relay-pointer-seq
              (not local-only?)
              (contains? #{"artifact-put" "artifact-revoke"} eff-verb)
              (nil? (get m3 "seq"))
              (nil? (:seq m3))
              (string? art-relay)
              (not (str/blank? art-relay)))
       (let [ptr-path (or (get m3 "path") (:path m3))
             r-seq (if (cli-non-blank-str? sub-id)
                     #?(:clj (try
                               (fetch-relay-pointer-seq art-relay ptr-path sub-id)
                               (catch clojure.lang.ArityException _
                                 (fetch-relay-pointer-seq art-relay ptr-path)))
                        :cljs (try
                                (fetch-relay-pointer-seq art-relay ptr-path sub-id)
                                (catch :default _
                                  (fetch-relay-pointer-seq art-relay ptr-path))))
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
