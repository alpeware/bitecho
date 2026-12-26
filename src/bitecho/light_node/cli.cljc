(ns bitecho.light-node.cli
  "Shared pure Sans-IO CLI parser and verb inventory for Bitecho light-node and browser shells.
   Provides canonical verb list, pure string tokenizer, and structured command parser conforming
   to Rules 1, 2, 5, and 6."
  (:require [bitecho.config.flags :as flags]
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

(def legacy-verb-desugar-table
  "Complete 73/73 desugaring table mapping every legacy verb in `supported-cli-verbs`
   to its canonical 1-of-12 verb (`F-U1`)."
  {"accept"               {:canonical "connect"  :domain-cmd "accept"}
   "account"              {:canonical "get"      :domain-cmd "account"}
   "ack"                  {:canonical "inbox"    :domain-cmd "ack"}
   "anchor-subnet"        {:canonical "put"      :domain-cmd "anchor-subnet"}
   "artifact-get"         {:canonical "get"      :domain-cmd "artifact-get"}
   "artifact-list"        {:canonical "list"     :domain-cmd "artifact-list"}
   "artifact-put"         {:canonical "put"      :domain-cmd "artifact-put"}
   "artifact-revoke"      {:canonical "put"      :domain-cmd "artifact-revoke"}
   "bip-consent"          {:canonical "put"      :domain-cmd "bip-consent"}
   "bip-object"           {:canonical "put"      :domain-cmd "bip-object"}
   "bip-status"           {:canonical "get"      :domain-cmd "bip-status"}
   "bip-submit"           {:canonical "put"      :domain-cmd "bip-submit"}
   "bounties"             {:canonical "list"     :domain-cmd "bounties"}
   "bounty-create"        {:canonical "lock"     :domain-cmd "bounty-create"}
   "bounty-list"          {:canonical "list"     :domain-cmd "bounty-list"}
   "bounty-publish"       {:canonical "lock"     :domain-cmd "bounty-publish"}
   "bounty-settle"        {:canonical "spend"    :domain-cmd "bounty-settle"}
   "broadcast"            {:canonical "send"     :domain-cmd "broadcast"}
   "capability-list"      {:canonical "list"     :domain-cmd "capability-list"}
   "capability-publish"   {:canonical "put"      :domain-cmd "capability-publish"}
   "capability-resolve"   {:canonical "get"      :domain-cmd "capability-resolve"}
   "close"                {:canonical "connect"  :domain-cmd "close"}
   "dac-attach"           {:canonical "ctl"      :domain-cmd "dac-attach"}
   "dac-revoke"           {:canonical "ctl"      :domain-cmd "dac-revoke"}
   "datalog-query"        {:canonical "query"    :domain-cmd "datalog-query"}
   "directory-lookup"     {:canonical "get"      :domain-cmd "directory-lookup"}
   "directory-register"   {:canonical "put"      :domain-cmd "directory-register"}
   "directory-verify"     {:canonical "query"    :domain-cmd "directory-verify"}
   "discover"             {:canonical "query"    :domain-cmd "discover"}
   "epoch-tick"           {:canonical "ctl"      :domain-cmd "epoch-tick"}
   "escrows"              {:canonical "list"     :domain-cmd "escrows"}
   "export-ack"           {:canonical "inbox"    :domain-cmd "export-ack"}
   "export-offer"         {:canonical "connect"  :domain-cmd "export-offer"}
   "export-poll"          {:canonical "inbox"    :domain-cmd "export-poll"}
   "export-send"          {:canonical "send"     :domain-cmd "export-send"}
   "help"                 {:canonical "ctl"      :domain-cmd "help"}
   "identity"             {:canonical "get"      :domain-cmd "identity"}
   "import"               {:canonical "inbox"    :domain-cmd "import"}
   "import-poll"          {:canonical "inbox"    :domain-cmd "import-poll"}
   "inbox"                {:canonical "inbox"    :domain-cmd "inbox"}
   "lock-intent"          {:canonical "lock"     :domain-cmd "lock-intent"}
   "offer"                {:canonical "connect"  :domain-cmd "offer"}
   "p2p-answer"           {:canonical "connect"  :domain-cmd "p2p-answer"}
   "p2p-channel-state"    {:canonical "connect"  :domain-cmd "p2p-channel-state"}
   "p2p-offer"            {:canonical "connect"  :domain-cmd "p2p-offer"}
   "petname-list"         {:canonical "list"     :domain-cmd "petname-list"}
   "petname-remove"       {:canonical "put"      :domain-cmd "petname-remove"}
   "petname-resolve"      {:canonical "get"      :domain-cmd "petname-resolve"}
   "petname-set"          {:canonical "put"      :domain-cmd "petname-set"}
   "protocols"            {:canonical "query"    :domain-cmd "protocols"}
   "puzzle-eval"          {:canonical "query"    :domain-cmd "puzzle-eval"}
   "puzzle-hash"          {:canonical "query"    :domain-cmd "puzzle-hash"}
   "query-chain-state"    {:canonical "query"    :domain-cmd "query-chain-state"}
   "refund-intent"        {:canonical "spend"    :domain-cmd "refund-intent"}
   "register-home-set"    {:canonical "connect"  :domain-cmd "register-home-set"}
   "release-intent"       {:canonical "spend"    :domain-cmd "release-intent"}
   "rendezvous-accept"    {:canonical "connect"  :domain-cmd "rendezvous-accept"}
   "rendezvous-offer"     {:canonical "connect"  :domain-cmd "rendezvous-offer"}
   "rendezvous-policy"    {:canonical "connect"  :domain-cmd "rendezvous-policy"}
   "repl"                 {:canonical "send"     :domain-cmd "repl"}
   "retransmit-outbox"    {:canonical "send"     :domain-cmd "retransmit-outbox"}
   "rpc"                  {:canonical "send"     :domain-cmd "rpc"}
   "rpc-policy"           {:canonical "ctl"      :domain-cmd "rpc-policy"}
   "rpc-respond"          {:canonical "send"     :domain-cmd "rpc-respond"}
   "send"                 {:canonical "send"     :domain-cmd "send"}
   "settle-intent"        {:canonical "spend"    :domain-cmd "settle-intent"}
   "spend-dac-issue"      {:canonical "put"      :domain-cmd "spend-dac-issue"}
   "spend-dac-list"       {:canonical "list"     :domain-cmd "spend-dac-list"}
   "spend-dac-revoke"     {:canonical "ctl"      :domain-cmd "spend-dac-revoke"}
   "spend-dac-spend"      {:canonical "spend"    :domain-cmd "spend-dac-spend"}
   "status"               {:canonical "get"      :domain-cmd "status"}
   "storage-get"          {:canonical "get"      :domain-cmd "storage-get"}
   "storage-list"         {:canonical "list"     :domain-cmd "storage-list"}
   "storage-put"          {:canonical "put"      :domain-cmd "storage-put"}
   "submit-vouchers"      {:canonical "spend"    :domain-cmd "submit-vouchers"}
   "subscribe-subnets"    {:canonical "connect"  :domain-cmd "subscribe-subnets"}
   "sync-account"         {:canonical "get"      :domain-cmd "sync-account"}
   "vault-create"         {:canonical "lock"     :domain-cmd "vault-create"}
   "transfer"             {:canonical "transfer" :domain-cmd "transfer"}
   "unsubscribe-subnets"  {:canonical "connect"  :domain-cmd "unsubscribe-subnets"}
   "vault-status"         {:canonical "get"      :domain-cmd "vault-status"}
   "verify-subnet-anchor" {:canonical "query"    :domain-cmd "verify-subnet-anchor"}
   "wait"                 {:canonical "wait"     :domain-cmd "wait"}})

(def runner-alias-desugar-table
  "Complete runner & shell alias desugaring table (`F-U1` & `BIP-006`)."
  {"serve"             {:canonical "serve"   :domain-cmd "serve"}
   "mcp"               {:canonical "serve"   :domain-cmd "mcp"}
   "ctl"               {:canonical "ctl"     :domain-cmd "ctl"}
   "wait-event"        {:canonical "wait"    :domain-cmd "wait"}
   "export-p2p-offer"  {:canonical "connect" :domain-cmd "export-p2p-offer"}
   "export-p2p-answer" {:canonical "connect" :domain-cmd "export-p2p-answer"}
   "export-reveal"     {:canonical "connect" :domain-cmd "export-reveal"}
   "import-envelope"   {:canonical "inbox"   :domain-cmd "import-envelope"}})

(def memento-verb-desugar-table
  "BIP-016 Rolodex & Memento domain verbs mapped to canonical 1-of-12 CLI verbs (Rule 6)."
  {"rolodex-status"  {:canonical "get" :domain-cmd "rolodex-status"}
   "rolodex-put"     {:canonical "put" :domain-cmd "rolodex-put"}
   "rolodex-rotate"  {:canonical "ctl" :domain-cmd "rolodex-rotate"}
   "rolodex-restore" {:canonical "put" :domain-cmd "rolodex-restore"}
   "memento-head"    {:canonical "get" :domain-cmd "memento-head"}
   "memento-put"     {:canonical "put" :domain-cmd "memento-put"}
   "memento-walk"    {:canonical "get" :domain-cmd "memento-walk"}})

(def chunked-artifact-verb-desugar-table
  "BIP-017a chunked large-artifact domain verbs mapped to canonical 1-of-12 CLI verbs (Rule 6)."
  {"artifact-put-chunked"     {:canonical "put" :domain-cmd "artifact-put-chunked"}
   "artifact-get-chunked"     {:canonical "get" :domain-cmd "artifact-get-chunked"}
   "artifact-manifest-verify" {:canonical "get" :domain-cmd "artifact-manifest-verify"}})

(def web-release-verb-desugar-table
  "BIP-017b atomic `web/app/release` domain verbs mapped to canonical 1-of-12 CLI verbs (Rule 6)."
  {"web-release-publish"  {:canonical "put" :domain-cmd "web-release-publish"}
   "web-release-rollback" {:canonical "put" :domain-cmd "web-release-rollback"}
   "web-release-verify"   {:canonical "get" :domain-cmd "web-release-verify"}})

(def backup-identity-verb-desugar-table
  "BIP-022 Stage C encrypted state backup/restore and keystore migration verbs (Rule 6)."
  {"backup-put"         {:canonical "put" :domain-cmd "backup-put"}
   "backup-restore"     {:canonical "get" :domain-cmd "backup-restore"}
   "backup-status"      {:canonical "get" :domain-cmd "backup-status"}
   "export-state"       {:canonical "get" :domain-cmd "export-state"}
   "import-state"       {:canonical "put" :domain-cmd "import-state"}
   "identity-migrate"   {:canonical "ctl" :domain-cmd "identity-migrate"}
   "rotate-principal"   {:canonical "ctl" :domain-cmd "rotate-principal"}
   "provision-kem-keys" {:canonical "ctl" :domain-cmd "provision-kem-keys"}
   "rotate-kem-keys"    {:canonical "ctl" :domain-cmd "rotate-kem-keys"}})

(def faucet-verb-desugar-table
  "BIP-038 onboarding DX faucet-claim verb desugaring table."
  {"faucet-claim" {:canonical "ctl" :domain-cmd "faucet-claim"}})

(def statusz-verb-desugar-table
  "Wire-first `ctl statusz` diagnostic RPC verb desugaring table."
  {"statusz" {:canonical "get" :domain-cmd "statusz"}})

(def telemetry-archive-verb-desugar-table
  "BIP-050 Wave 2 archival telemetry reconstruction verb desugaring table."
  {"telemetry-reconstruct" {:canonical "get" :domain-cmd "telemetry-reconstruct"}})

(def vcs-verb-desugar-table
  "BIP-052 VCS (`vcs checkout`, `vcs export-git`) verb desugaring table."
  {"vcs" {:canonical "get" :domain-cmd "vcs"}})

(def peer-rpc-verb-desugar-table
  "BIP-054 async peer-RPC response polling (`rpc-responses`) & BIP-056 (`plugin`) verb desugaring table."
  {"rpc-responses" {:canonical "get" :domain-cmd "rpc-responses"}
   "plugin" {:canonical "ctl" :domain-cmd "plugin"}})

(def all-recognized-cli-verbs-set
  "Union of all 68 legacy verbs, 12 canonical verbs, shell/runner aliases, BIP-016 Rolodex/Memento verbs,
   BIP-017a chunked-artifact verbs, BIP-017b web-release verbs, BIP-022 Stage C backup/identity verbs,
   BIP-038 onboarding faucet-claim verbs, wire-first statusz diagnostic verbs, BIP-050 archival verbs,
   BIP-052 VCS verbs, and BIP-054 peer-RPC response verbs."
  (-> supported-cli-verbs-set
      (into canonical-cli-verbs-set)
      (into (keys legacy-verb-desugar-table))
      (into (keys runner-alias-desugar-table))
      (into (keys memento-verb-desugar-table))
      (into (keys chunked-artifact-verb-desugar-table))
      (into (keys web-release-verb-desugar-table))
      (into (keys backup-identity-verb-desugar-table))
      (into (keys faucet-verb-desugar-table))
      (into (keys statusz-verb-desugar-table))
      (into (keys telemetry-archive-verb-desugar-table))
      (into (keys vcs-verb-desugar-table))
      (into (keys peer-rpc-verb-desugar-table))))

(def known-command-flags
  "Inventory of all supported CLI flags across Bitecho shells (Rule 6)."
  ["--state-dir" "--seed-genesis-policy" "--control-port" "--bootstrap" "--relay-url" "--relay-urls" "--quorum" "--subnet-id" "--subnet"
   "--reset-network-state" "--keystore-passphrase-file" "--slot"
   "--subscribe-subnets" "--subnets" "--transport" "--proxy" "--timeout-ms" "--max-epoch-skew"
   "--cmd-file" "--events-out" "--session-id" "--session" "--min-seq" "--min-broadcast-seq"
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
   "--media-type" "--enable-peer-devops-admin" "--enable-plugin-rpc" "--plugin-allow-describe" "--advertise" "--no-advertise" "--service" "--price-ech" "--settlement-mode" "--recipient-principal" "--enable-mealy-rpc" "--mealy-workspace-roots" "--mealy-allow-unsandboxed" "--mealy-dev-members" "--req-id"
   "--allow" "--expr" "--tier" "--ttl-ms"
   "--nickname" "--name" "--domain"
   "--pin-version" "--auto-update-pointer" "--auto-update-interval-ms" "--auto-update-force-http" "--trusted-deploy-authorities"
   "--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor" "--enforce-deploy-quorum"
   "--deploy-channel" "--deploy-grace-until-epoch" "--max-config-seq-floor-jump"
   "--cold-root-recovery-cid" "--lkg-recovery"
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
   "--envelope-v2-pin-persist" "--envelope-v2-unpin-epoch"
   "--pre-auth-cookie-enforce" "--pre-auth-cookie-force"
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

(defn- build-statusz-cmd-map
  [clean-tokens]
  (let [rurl (extract-flag-value clean-tokens "--relay-url" nil)
        peer (extract-flag-value clean-tokens "--peer" nil)
        tms (extract-long-flag clean-tokens "--timeout-ms" nil)
        ro? (boolean (some #{"--relay-only"} clean-tokens))
        m {"cmd" "statusz"}]
    (cond-> m
      rurl (assoc "relay_url" rurl)
      peer (assoc "peer" peer)
      tms (assoc "timeout_ms" tms)
      ro? (assoc "relay_only" true))))

(defn- build-datalog-query-cmd-map
  [clean-tokens]
  (let [q (or (extract-flag-value clean-tokens "--datalog" nil)
              (extract-flag-value clean-tokens "--query" nil))
        sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                (extract-flag-value clean-tokens "--subnet" nil))
        sync-v (explicit-bool-flag clean-tokens "--sync")
        local-only-v (explicit-bool-flag clean-tokens "--local-only")
        rurl (extract-flag-value clean-tokens "--relay-url" nil)
        relay-only-v (explicit-bool-flag clean-tokens "--relay-only")
        spend-dac (or (extract-flag-value clean-tokens "--spend-dac" nil)
                      (extract-flag-value clean-tokens "--dac-id" nil))
        tms (extract-long-flag clean-tokens "--timeout-ms" nil)
        m {"cmd" "datalog-query"}]
    (-> (cond-> m
          q (assoc "query" q "datalog" q)
          sub (assoc "subnet_id" sub)
          (some? sync-v) (assoc "sync" sync-v)
          (some? local-only-v) (assoc "local_only" local-only-v)
          rurl (assoc "relay_url" rurl)
          (some? relay-only-v) (assoc "relay_only" relay-only-v)
          spend-dac (assoc "spend_dac_id" spend-dac)
          tms (assoc "timeout_ms" tms))
        (assoc-relay-pool-flags clean-tokens))))

(defn- build-lock-intent-cmd-map
  [clean-tokens]
  (let [recv (or (extract-flag-value clean-tokens "--receiver" nil)
                 (extract-flag-value clean-tokens "--recipient" nil)
                 (extract-flag-value clean-tokens "--to" nil))
        amt (extract-long-flag clean-tokens "--amount" nil)
        dh (extract-flag-value clean-tokens "--deliverable-hash" nil)
        ph (extract-flag-value clean-tokens "--puzzle-hash" nil)
        psrc (extract-flag-value clean-tokens "--puzzle-source" nil)
        ep (or (extract-long-flag clean-tokens "--timeout-epoch" nil)
               (extract-long-flag clean-tokens "--expires-epoch" nil))
        eid (or (extract-flag-value clean-tokens "--intent-id" nil)
                (extract-flag-value clean-tokens "--escrow-id" nil))
        bid (extract-flag-value clean-tokens "--bounty-id" nil)
        take-bps (extract-long-flag clean-tokens "--take-bps" nil)
        m {"cmd" "lock-intent"}]
    (cond-> m
      recv (assoc "receiver" recv "recipient" recv)
      amt (assoc "amount" amt)
      dh (assoc "deliverable_hash" dh)
      ph (assoc "puzzle_hash" ph)
      psrc (assoc "puzzle_source" psrc)
      ep (assoc "expires_epoch" ep "timeout_epoch" ep)
      eid (assoc "escrow_id" eid "intent_id" eid)
      bid (assoc "bounty_id" bid)
      (some? take-bps) (assoc "take_bps" take-bps))))

(defn- build-release-intent-cmd-map
  [clean-tokens]
  (let [eid (or (extract-flag-value clean-tokens "--intent-id" nil)
                (extract-flag-value clean-tokens "--escrow-id" nil))
        bid (extract-flag-value clean-tokens "--bounty-id" nil)
        pre (extract-flag-value clean-tokens "--preimage" nil)
        psrc (extract-flag-value clean-tokens "--puzzle-source" nil)
        sol (extract-flag-value clean-tokens "--solution" nil)
        amt (extract-long-flag clean-tokens "--amount" nil)
        m {"cmd" "release-intent"}]
    (cond-> m
      eid (assoc "escrow_id" eid "intent_id" eid)
      bid (assoc "bounty_id" bid)
      pre (assoc "preimage" pre)
      psrc (assoc "puzzle_source" psrc)
      sol (assoc "solution" sol)
      (some? amt) (assoc "amount" amt))))

(defn- build-bounty-create-cmd-map
  ([clean-tokens]
   (build-bounty-create-cmd-map clean-tokens "bounty-create"))
  ([clean-tokens cmd-name]
   (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                 (extract-flag-value clean-tokens "--subnet" nil))
         bounty-id (extract-flag-value clean-tokens "--bounty-id" nil)
         target-cid (or (extract-flag-value clean-tokens "--bip-cid" nil)
                        (extract-flag-value clean-tokens "--target-bip-cid" nil)
                        (extract-flag-value clean-tokens "--bip-id" nil))
         gross (or (extract-long-flag clean-tokens "--gross-amount" nil)
                   (extract-long-flag clean-tokens "--amount" nil))
         m-pub (extract-flag-value clean-tokens "--maintainer-pubkey" nil)
         claimant (or (extract-flag-value clean-tokens "--claimant" nil)
                      (extract-flag-value clean-tokens "--claimant-pubkey" nil)
                      (extract-flag-value clean-tokens "--receiver" nil)
                      (extract-flag-value clean-tokens "--recipient" nil))
         req-keys (extract-flag-value clean-tokens "--required-keys" nil)
         min-traces (extract-long-flag clean-tokens "--min-traces" nil)
         expires-ep (or (extract-long-flag clean-tokens "--expires-epoch" nil)
                        (extract-long-flag clean-tokens "--timeout-epoch" nil))
         gen-flag (explicit-bool-flag clean-tokens "--generalized")
         scope (extract-flag-value clean-tokens "--scope" nil)
         cap-type (extract-flag-value clean-tokens "--capability-type" nil)
         take-bps (extract-long-flag clean-tokens "--take-bps" nil)
         builder-bps (extract-long-flag clean-tokens "--builder-bps" nil)
         auditor-bps (extract-long-flag clean-tokens "--auditor-bps" nil)
         b (extract-long-flag clean-tokens "--burn" nil)
         m {"cmd" cmd-name}]
     (cond-> m
       sub (assoc "subnet_id" sub)
       bounty-id (assoc "bounty_id" bounty-id)
       target-cid (assoc "target_bip_cid" target-cid "bip_id" target-cid "bip-cid" target-cid "bip_cid" target-cid)
       (some? gross) (assoc "gross_amount" gross "amount" gross)
       m-pub (assoc "maintainer_pubkey" m-pub)
       claimant (assoc "claimant" claimant)
       req-keys (assoc "required_keys" req-keys)
       (some? min-traces) (assoc "min_traces" min-traces)
       (some? expires-ep) (assoc "expires_epoch" expires-ep)
       (some? gen-flag) (assoc "generalized" gen-flag)
       scope (assoc "scope" scope)
       cap-type (assoc "capability_type" cap-type)
       (some? take-bps) (assoc "take_bps" take-bps)
       (some? builder-bps) (assoc "builder_bps" builder-bps)
       (some? auditor-bps) (assoc "auditor_bps" auditor-bps)
       (some? b) (assoc "burn" b)))))

(defn- build-bounty-list-cmd-map
  [clean-tokens cmd-name]
  (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                (extract-flag-value clean-tokens "--subnet" nil))
        st (extract-flag-value clean-tokens "--status" nil)
        scope (extract-flag-value clean-tokens "--scope" nil)
        cap-type (extract-flag-value clean-tokens "--capability-type" nil)
        caller-sub (extract-flag-value clean-tokens "--caller-subnet" nil)
        cross-sub (explicit-bool-flag clean-tokens "--cross-subnet")
        m {"cmd" cmd-name}]
    (cond-> m
      sub (assoc "subnet_id" sub "subnet-id" sub)
      st (assoc "status" st)
      scope (assoc "scope" scope)
      cap-type (assoc "capability_type" cap-type)
      caller-sub (assoc "caller_subnet" caller-sub)
      (some? cross-sub) (assoc "cross_subnet" cross-sub))))

(defn- build-bounty-settle-cmd-map
  [clean-tokens]
  (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                (extract-flag-value clean-tokens "--subnet" nil))
        bounty-id (extract-flag-value clean-tokens "--bounty-id" nil)
        escrow-id (or (extract-flag-value clean-tokens "--escrow-id" nil)
                      (extract-flag-value clean-tokens "--intent-id" nil))
        claim-edn (extract-flag-value clean-tokens "--claim-edn" nil)
        claim-file (extract-flag-value clean-tokens "--claim-file" nil)
        builder (extract-flag-value clean-tokens "--builder" nil)
        auditor (extract-flag-value clean-tokens "--auditor" nil)
        patch-cid (extract-flag-value clean-tokens "--patch-cid" nil)
        sha256 (extract-flag-value clean-tokens "--sha256" nil)
        deliverable (extract-flag-value clean-tokens "--deliverable" nil)
        deliverable-file (extract-flag-value clean-tokens "--deliverable-file" nil)
        traces (extract-flag-value clean-tokens "--traces" nil)
        traces-file (extract-flag-value clean-tokens "--traces-file" nil)
        psrc (or (extract-flag-value clean-tokens "--puzzle-source" nil)
                 (extract-flag-value clean-tokens "--predicate-source" nil))
        gen-flag (explicit-bool-flag clean-tokens "--generalized")
        claimant (or (extract-flag-value clean-tokens "--claimant" nil)
                     (extract-flag-value clean-tokens "--claimant-pubkey" nil))
        amount (extract-long-flag clean-tokens "--amount" nil)
        take-bps (extract-long-flag clean-tokens "--take-bps" nil)
        b (extract-long-flag clean-tokens "--burn" nil)
        m {"cmd" "bounty-settle"}]
    (cond-> m
      sub (assoc "subnet_id" sub)
      bounty-id (assoc "bounty_id" bounty-id)
      escrow-id (assoc "escrow_id" escrow-id)
      claim-edn (assoc "claim_edn" claim-edn)
      claim-file (assoc "claim_file" claim-file)
      builder (assoc "builder" builder)
      auditor (assoc "auditor" auditor)
      patch-cid (assoc "patch_cid" patch-cid)
      sha256 (assoc "sha256" sha256)
      deliverable (assoc "deliverable" deliverable)
      deliverable-file (assoc "deliverable_file" deliverable-file)
      traces (assoc "traces" traces)
      traces-file (assoc "traces_file" traces-file)
      psrc (assoc "puzzle_source" psrc)
      claimant (assoc "claimant" claimant)
      (some? amount) (assoc "amount" amount)
      (some? take-bps) (assoc "take_bps" take-bps)
      (some? gen-flag) (assoc "generalized" gen-flag)
      (some? b) (assoc "burn" b))))

(def ^:private domain-command-specs
  "Spec-driven CLI argument map for domain subverbs not in legacy `supported-cli-verbs`."
  {"telemetry-reconstruct"
   {:cmd "telemetry-reconstruct"
    :canonical "get"
    :flags [{:key "subnet_id"     :flags ["--subnet-id" "--subnet"] :type :string}
            {:key "head_cid"      :flags ["--head-cid"] :type :string}
            {:key "reader_pubkey" :flags ["--reader-pubkey"] :type :string}
            {:key "max_snapshots" :flags ["--max-snapshots"] :type :long}
            {:key "key_epoch"     :flags ["--key-epoch"] :type :long}]}})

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
      (cond
        (has-flag? clean-tokens "--hex")
        (assoc (build-cmd-map-inner "import" clean-tokens) "canonical_cmd" "inbox")

        (or (has-flag? clean-tokens "--payload")
            (has-flag? clean-tokens "--json")
            (has-flag? clean-tokens "--file"))
        (assoc (build-cmd-map-inner "import-poll" clean-tokens) "canonical_cmd" "inbox")

        (and (or (has-flag? clean-tokens "--up-to-seq")
                 (has-flag? clean-tokens "--ack-seq")
                 (has-flag? clean-tokens "--up-to-broadcast-seq"))
             (has-flag? clean-tokens "--offline"))
        (assoc (build-cmd-map-inner "export-ack" clean-tokens) "canonical_cmd" "inbox")

        (or (has-flag? clean-tokens "--up-to-seq")
            (has-flag? clean-tokens "--ack-seq")
            (has-flag? clean-tokens "--up-to-broadcast-seq"))
        (assoc (build-cmd-map-inner "ack" clean-tokens) "canonical_cmd" "inbox")

        (or (has-flag? clean-tokens "--since-seq")
            (has-flag? clean-tokens "--since-relay-seq")
            (has-flag? clean-tokens "--since-broadcast-seq"))
        (assoc (build-cmd-map-inner "export-poll" clean-tokens) "canonical_cmd" "inbox")

        :else
        (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                      (extract-flag-value clean-tokens "--subnet" nil))
              peek? (has-flag? clean-tokens "--peek")]
          (cond-> {"cmd" "inbox"}
            sub (assoc "subnet_id" sub)
            peek? (assoc "peek" true))))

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
            callee (or (extract-flag-value clean-tokens "--callee" nil)
                       (extract-flag-value clean-tokens "--peer" nil)
                       to-val)
            price (extract-long-flag clean-tokens "--price" 0)
            burn (extract-long-flag clean-tokens "--burn" 500)
            min-bal (extract-long-flag clean-tokens "--min-balance" nil)
            hn (extract-flag-value clean-tokens "--home-node" nil)
            wait-open-ms (extract-long-flag clean-tokens "--wait-open-ms" nil)
            m {"cmd" "offer" "callee" callee "price" price "burn" burn}]
        (cond-> m
          to-val (assoc "to" to-val)
          hn (assoc "home_node" hn)
          (some? wait-open-ms) (assoc "wait_open_ms" wait-open-ms)
          min-bal (assoc "min_balance" min-bal)))

      "accept"
      {"cmd" "accept"
       "session_id" (or (extract-flag-value clean-tokens "--session-id" nil)
                        (extract-flag-value clean-tokens "--session" nil))}

      "close"
      {"cmd" "close"
       "session_id" (or (extract-flag-value clean-tokens "--session-id" nil)
                        (extract-flag-value clean-tokens "--session" nil))}

      "send"
      (cond
        (has-flag? clean-tokens "--retransmit")
        (assoc (build-cmd-map-inner "retransmit-outbox" clean-tokens) "canonical_cmd" "send")

        (has-flag? clean-tokens "--offline")
        (assoc (build-cmd-map-inner "export-send" clean-tokens) "canonical_cmd" "send")

        (and (or (has-flag? clean-tokens "--subnet-id")
                 (has-flag? clean-tokens "--subnet"))
             (not (has-flag? clean-tokens "--to"))
             (not (has-flag? clean-tokens "--peer"))
             (not (has-flag? clean-tokens "--session-id"))
             (not (has-flag? clean-tokens "--session")))
        (assoc (build-cmd-map-inner "broadcast" clean-tokens) "canonical_cmd" "send")

        :else
        (let [to (or (extract-flag-value clean-tokens "--to" nil)
                     (extract-flag-value clean-tokens "--peer" nil))
              sid (or (extract-flag-value clean-tokens "--session-id" nil)
                      (extract-flag-value clean-tokens "--session" nil)
                      to)
              t (extract-flag-value clean-tokens "--text" nil)
              msg (extract-flag-value clean-tokens "--message" nil)
              hex (extract-flag-value clean-tokens "--payload-hex" nil)
              burn (extract-long-flag clean-tokens "--burn" 500)
              min-bal (extract-long-flag clean-tokens "--min-balance" nil)
              m {"cmd" "send" "session_id" sid "burn" burn}]
          (cond-> m
            to (assoc "to" to)
            t (assoc "text" t)
            msg (assoc "message" msg "text" (or t msg))
            hex (assoc "payload_hex" hex)
            min-bal (assoc "min_balance" min-bal))))

      "transfer"
      (let [recv (or (extract-flag-value clean-tokens "--receiver" nil)
                     (extract-flag-value clean-tokens "--recipient" nil)
                     (extract-flag-value clean-tokens "--to" nil))
            amt (extract-long-flag clean-tokens "--amount" 0)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            burn (extract-long-flag clean-tokens "--burn" 500)
            min-bal (extract-long-flag clean-tokens "--min-balance" nil)
            m {"cmd" "transfer" "receiver" recv "recipient" recv "to" recv "amount" amt "burn" burn}]
        (cond-> m
          seq-num (assoc "seq" seq-num)
          min-bal (assoc "min_balance" min-bal)))

      "account"
      (let [sync-v (explicit-bool-flag clean-tokens "--sync")
            b (extract-long-flag clean-tokens "--balance" nil)
            s (extract-long-flag clean-tokens "--seq" nil)
            m {"cmd" "account"}]
        (cond-> m
          (some? sync-v) (assoc "sync" sync-v)
          b (assoc "balance" b)
          s (assoc "seq" s)))

      "sync-account"
      (let [b (extract-long-flag clean-tokens "--balance" nil)
            s (extract-long-flag clean-tokens "--seq" nil)
            m {"cmd" "sync-account"}]
        (cond-> m
          b (assoc "balance" b)
          s (assoc "seq" s)))

      "settle-intent"
      (let [recv (or (extract-flag-value clean-tokens "--receiver" nil)
                     (extract-flag-value clean-tokens "--recipient" nil)
                     (extract-flag-value clean-tokens "--to" nil))
            amt (extract-long-flag clean-tokens "--amount" 0)]
        {"cmd" "settle-intent" "receiver" recv "recipient" recv "to" recv "amount" amt})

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

      "rpc"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            peer (or (extract-flag-value clean-tokens "--peer" nil)
                     (extract-flag-value clean-tokens "--to" nil))
            op (extract-flag-value clean-tokens "--op" nil)
            expr (extract-flag-value clean-tokens "--expr" nil)
            payload (extract-flag-value clean-tokens "--payload" nil)
            req-id (extract-flag-value clean-tokens "--req-id" nil)]
        (cond-> {"cmd" "rpc"}
          sid (assoc "session_id" sid)
          peer (assoc "peer" peer)
          op (assoc "op" op)
          expr (assoc "expr" expr)
          payload (assoc "payload" payload)
          req-id (assoc "req_id" req-id)))

      "repl"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            peer (or (extract-flag-value clean-tokens "--peer" nil)
                     (extract-flag-value clean-tokens "--to" nil))
            expr (extract-flag-value clean-tokens "--expr" nil)
            req-id (extract-flag-value clean-tokens "--req-id" nil)]
        (cond-> {"cmd" "repl"}
          sid (assoc "session_id" sid)
          peer (assoc "peer" peer)
          expr (assoc "expr" expr)
          req-id (assoc "req_id" req-id)))

      "rpc-policy"
      (let [peer (extract-flag-value clean-tokens "--peer" nil)
            allow (extract-flag-value clean-tokens "--allow" nil)
            tier (extract-flag-value clean-tokens "--tier" nil)
            ttl-ms (extract-flag-value clean-tokens "--ttl-ms" nil)
            revoke? (some #(= "--revoke" %) clean-tokens)]
        (cond-> {"cmd" "rpc-policy"}
          peer (assoc "peer" peer)
          allow (assoc "allow" allow)
          tier (assoc "tier" tier)
          ttl-ms (assoc "ttl_ms" ttl-ms)
          revoke? (assoc "revoke" true)))

      "rpc-respond"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            req-id (extract-flag-value clean-tokens "--req-id" nil)
            op (extract-flag-value clean-tokens "--op" nil)
            payload (extract-flag-value clean-tokens "--payload" nil)]
        (cond-> {"cmd" "rpc-respond" "ok" true}
          sid (assoc "session_id" sid)
          req-id (assoc "req_id" req-id)
          op (assoc "op" op)
          payload (assoc "result" payload)))

      "rpc-responses"
      (let [req-id (extract-flag-value clean-tokens "--req-id" nil)]
        (cond-> {"cmd" "rpc-responses"}
          req-id (assoc "req_id" req-id)))

      "refund-intent"
      (let [eid (or (extract-flag-value clean-tokens "--intent-id" nil)
                    (extract-flag-value clean-tokens "--escrow-id" nil))
            m {"cmd" "refund-intent"}]
        (cond-> m
          eid (assoc "escrow_id" eid "intent_id" eid)))

      "escrows"
      (let [sync-v (explicit-bool-flag clean-tokens "--sync")]
        (cond-> {"cmd" "escrows"}
          (some? sync-v) (assoc "sync" sync-v)))

      "submit-vouchers" {"cmd" "submit-vouchers"}
      "query-chain-state" {"cmd" "query-chain-state"}

      "register-home-set"
      (let [nodes (extract-flag-value clean-tokens "--nodes" nil)
            p (extract-long-flag clean-tokens "--price" 0)
            p-max (extract-long-flag clean-tokens "--price-max" nil)
            b (extract-long-flag clean-tokens "--burn" 500)
            m {"cmd" "register-home-set"
               "price" p
               "home_nodes" (if nodes (mapv str/trim (str/split nodes #",")) [])
               "burn" b}]
        (cond-> m
          p-max (assoc "price_max" p-max)))

      "broadcast"
      (let [t (or (extract-flag-value clean-tokens "--text" nil)
                  (extract-flag-value clean-tokens "--message" nil))
            sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            b (extract-long-flag clean-tokens "--burn" nil)
            min-bal (extract-long-flag clean-tokens "--min-balance" nil)
            m {"cmd" "broadcast"}]
        (cond-> m
          t (assoc "text" t)
          sub (assoc "subnet_id" sub)
          (some? b) (assoc "burn" b)
          min-bal (assoc "min_balance" min-bal)))

      "rendezvous-policy"
      (let [min-burn (extract-long-flag clean-tokens "--min-burn" nil)
            price (extract-long-flag clean-tokens "--price" nil)
            allowlist (extract-flag-value clean-tokens "--allowlist" nil)
            hn (extract-flag-value clean-tokens "--home-node" nil)
            auto-acc (extract-flag-value clean-tokens "--auto-accept" nil)
            auto-acc-bool (if (has-flag? clean-tokens "--auto-accept")
                            (if (and auto-acc (re-matches #"(?i)false" auto-acc)) false true)
                            nil)
            m {"cmd" "rendezvous-policy"}]
        (cond-> m
          min-burn (assoc "min_burn" min-burn)
          price (assoc "price" price)
          allowlist (assoc "allowlist" (if (str/includes? allowlist ",")
                                         (mapv str/trim (str/split allowlist #","))
                                         [(str/trim allowlist)]))
          hn (assoc "home_node" hn)
          (some? auto-acc-bool) (assoc "auto_accept" auto-acc-bool)))

      "rendezvous-offer"
      (let [callee (or (extract-flag-value clean-tokens "--callee" nil)
                       (extract-flag-value clean-tokens "--to" nil))
            burn (extract-long-flag clean-tokens "--burn" nil)
            min-bal (extract-long-flag clean-tokens "--min-balance" nil)
            topic (extract-flag-value clean-tokens "--topic" nil)
            hn (extract-flag-value clean-tokens "--home-node" nil)
            text (extract-flag-value clean-tokens "--text" nil)
            m {"cmd" "rendezvous-offer" "callee" callee}]
        (cond-> m
          burn (assoc "burn" burn)
          topic (assoc "topic" topic)
          hn (assoc "home_node" hn)
          text (assoc "text" text)
          min-bal (assoc "min_balance" min-bal)))

      "rendezvous-accept"
      (let [oh (extract-flag-value clean-tokens "--offer-hash" nil)
            from (extract-flag-value clean-tokens "--from" nil)
            m {"cmd" "rendezvous-accept"}]
        (cond-> m
          oh (assoc "offer_hash" oh)
          from (assoc "from" from)))

      "p2p-offer"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            to (or (extract-flag-value clean-tokens "--to" nil)
                   (extract-flag-value clean-tokens "--peer" nil)
                   (extract-flag-value clean-tokens "--callee" nil))
            cands (or (extract-flag-value clean-tokens "--candidates" nil)
                      (extract-flag-value clean-tokens "--endpoint" nil))
            tr (extract-flag-value clean-tokens "--transport" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "p2p-offer"}]
        (cond-> m
          sid (assoc "session_id" sid)
          to (assoc "to" to "peer" to)
          cands (assoc "candidates" (vec (remove str/blank? (map str/trim (str/split cands #",")))))
          tr (assoc "transport" tr)
          (some? b) (assoc "burn" b)))

      "p2p-answer"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            to (or (extract-flag-value clean-tokens "--to" nil)
                   (extract-flag-value clean-tokens "--peer" nil)
                   (extract-flag-value clean-tokens "--callee" nil))
            cands (or (extract-flag-value clean-tokens "--candidates" nil)
                      (extract-flag-value clean-tokens "--endpoint" nil))
            tr (extract-flag-value clean-tokens "--transport" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "p2p-answer"}]
        (cond-> m
          sid (assoc "session_id" sid)
          to (assoc "to" to "peer" to)
          cands (assoc "candidates" (vec (remove str/blank? (map str/trim (str/split cands #",")))))
          tr (assoc "transport" tr)
          (some? b) (assoc "burn" b)))

      "p2p-channel-state"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            conn-raw (extract-flag-value clean-tokens "--connected" nil)
            conn? (if (some? conn-raw)
                    (not= (str/lower-case (str/trim (str conn-raw))) "false")
                    (has-flag? clean-tokens "--connected"))
            tr (extract-flag-value clean-tokens "--transport" nil)
            err (extract-flag-value clean-tokens "--error" nil)
            m {"cmd" "p2p-channel-state" "session_id" sid "connected" conn?}]
        (cond-> m
          tr (assoc "transport" tr)
          err (assoc "error" err)))

      "petname-set"
      (let [pn (or (extract-flag-value clean-tokens "--petname" nil)
                   (extract-flag-value clean-tokens "--name" nil)
                   (extract-flag-value clean-tokens "--nickname" nil))
            pk (extract-flag-value clean-tokens "--pubkey" nil)
            ow? (has-flag? clean-tokens "--overwrite")]
        {"cmd" "petname-set" "petname" pn "pubkey" pk "overwrite" ow?})

      "petname-list"
      {"cmd" "petname-list"}

      "petname-remove"
      (let [pn (or (extract-flag-value clean-tokens "--petname" nil)
                   (extract-flag-value clean-tokens "--name" nil)
                   (extract-flag-value clean-tokens "--nickname" nil))
            pk (extract-flag-value clean-tokens "--pubkey" nil)]
        {"cmd" "petname-remove" "petname" pn "pubkey" pk})

      "petname-resolve"
      (let [pn (or (extract-flag-value clean-tokens "--petname" nil)
                   (extract-flag-value clean-tokens "--name" nil)
                   (extract-flag-value clean-tokens "--nickname" nil))
            pk (extract-flag-value clean-tokens "--pubkey" nil)]
        {"cmd" "petname-resolve" "petname" pn "pubkey" pk})

      "dac-attach"
      (let [dac (extract-flag-value clean-tokens "--dac" nil)
            dac-file (extract-flag-value clean-tokens "--dac-file" nil)
            m {"cmd" "dac-attach"}]
        (cond-> m
          dac (assoc "dac" dac)
          dac-file (assoc "dac_file" dac-file)))

      "dac-revoke"
      (let [rev (extract-flag-value clean-tokens "--revocation" nil)
            rev-file (extract-flag-value clean-tokens "--revocation-file" nil)
            dac-id (extract-flag-value clean-tokens "--dac-id" nil)
            agent-pk (extract-flag-value clean-tokens "--agent-pubkey" nil)
            rev-ep (extract-long-flag clean-tokens "--revoked-epoch" nil)
            sig (extract-flag-value clean-tokens "--signature" nil)
            anchor-pk (extract-flag-value clean-tokens "--anchor-pubkey" nil)
            m {"cmd" "dac-revoke"}]
        (cond-> m
          rev (assoc "revocation" rev)
          rev-file (assoc "revocation_file" rev-file)
          dac-id (assoc "dac_id" dac-id)
          agent-pk (assoc "agent_pubkey" agent-pk)
          (some? rev-ep) (assoc "revoked_epoch" rev-ep)
          sig (assoc "signature" sig)
          anchor-pk (assoc "anchor_pubkey" anchor-pk)))

      "directory-verify"
      (let [raw-nick (or (extract-flag-value clean-tokens "--nickname" nil)
                         (extract-flag-value clean-tokens "--name" nil))
            raw-dom (extract-flag-value clean-tokens "--domain" nil)
            trimmed (when (string? raw-nick) (str/replace (str/trim raw-nick) #"^/+|/+$" ""))
            first-slash (when trimmed (.indexOf trimmed "/"))
            has-domain-prefix? (and first-slash (pos? first-slash) (str/includes? (subs trimmed 0 first-slash) "."))
            nick (if has-domain-prefix? (subs trimmed (inc first-slash)) trimmed)
            dom (or raw-dom (when has-domain-prefix? (subs trimmed 0 first-slash)))
            pk (extract-flag-value clean-tokens "--directory-pubkey" nil)
            m {"cmd" "directory-verify"}]
        (cond-> m
          nick (assoc "nickname" nick)
          dom (assoc "domain" dom)
          pk (assoc "directory_pubkey" pk)))

      "directory-register"
      (let [raw-nick (or (extract-flag-value clean-tokens "--nickname" nil)
                         (extract-flag-value clean-tokens "--name" nil))
            raw-dom (or (extract-flag-value clean-tokens "--domain" nil)
                        (extract-flag-value clean-tokens "--subnet-id" nil)
                        (extract-flag-value clean-tokens "--subnet" nil))
            trimmed (when (string? raw-nick) (str/replace (str/trim raw-nick) #"^/+|/+$" ""))
            first-slash (when trimmed (.indexOf trimmed "/"))
            has-domain-prefix? (and first-slash (pos? first-slash) (str/includes? (subs trimmed 0 first-slash) "."))
            nick (if has-domain-prefix? (subs trimmed (inc first-slash)) trimmed)
            dom (or raw-dom (when has-domain-prefix? (subs trimmed 0 first-slash)))
            mb (extract-flag-value clean-tokens "--mailbox" nil)
            prev-pk (extract-flag-value clean-tokens "--prev-pubkey" nil)
            prev-sk (extract-flag-value clean-tokens "--prev-privkey" nil)
            m {"cmd" "directory-register"}]
        (cond-> m
          nick (assoc "nickname" nick)
          dom (assoc "domain" dom "subnet_id" dom)
          mb (assoc "mailbox" mb)
          prev-pk (assoc "prev_pubkey" prev-pk)
          prev-sk (assoc "prev_privkey" prev-sk)))

      "directory-lookup"
      (let [raw-nick (or (extract-flag-value clean-tokens "--nickname" nil)
                         (extract-flag-value clean-tokens "--name" nil))
            raw-dom (or (extract-flag-value clean-tokens "--domain" nil)
                        (extract-flag-value clean-tokens "--subnet-id" nil)
                        (extract-flag-value clean-tokens "--subnet" nil))
            trimmed (when (string? raw-nick) (str/replace (str/trim raw-nick) #"^/+|/+$" ""))
            first-slash (when trimmed (.indexOf trimmed "/"))
            has-domain-prefix? (and first-slash (pos? first-slash) (str/includes? (subs trimmed 0 first-slash) "."))
            nick (if has-domain-prefix? (subs trimmed (inc first-slash)) trimmed)
            dom (or raw-dom (when has-domain-prefix? (subs trimmed 0 first-slash)))
            dir-pk (extract-flag-value clean-tokens "--directory-pubkey" nil)
            m {"cmd" "directory-lookup"}]
        (cond-> m
          nick (assoc "nickname" nick)
          dom (assoc "domain" dom "subnet_id" dom)
          dir-pk (assoc "directory_pubkey" dir-pk)))

      "anchor-subnet"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    (extract-flag-value clean-tokens "--child-subnet" nil))
            psub (or (extract-flag-value clean-tokens "--parent-subnet" nil)
                     (extract-flag-value clean-tokens "--parent" nil))
            ce (extract-long-flag clean-tokens "--child-epoch" nil)
            m {"cmd" "anchor-subnet"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          psub (assoc "parent_subnet" psub)
          ce (assoc "child_epoch" ce)))

      "epoch-tick"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            ep (extract-long-flag clean-tokens "--epoch" nil)
            m {"cmd" "epoch-tick"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          ep (assoc "epoch" ep)))

      "verify-subnet-anchor"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    (extract-flag-value clean-tokens "--child-subnet" nil))
            psub (or (extract-flag-value clean-tokens "--parent-subnet" nil)
                     (extract-flag-value clean-tokens "--parent" nil))
            ptr-file (extract-flag-value clean-tokens "--pointer-file" nil)
            blob-file (extract-flag-value clean-tokens "--blob-file" nil)
            anch-file (extract-flag-value clean-tokens "--anchor-file" nil)
            sync-v (explicit-bool-flag clean-tokens "--sync")
            m {"cmd" "verify-subnet-anchor"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          psub (assoc "parent_subnet" psub)
          ptr-file (assoc "pointer_file" ptr-file)
          blob-file (assoc "blob_file" blob-file)
          anch-file (assoc "anchor_file" anch-file)
          (some? sync-v) (assoc "sync" sync-v)))

      "wait"
      (let [t (or (extract-long-flag clean-tokens "--timeout-ms" nil)
                  (extract-long-flag clean-tokens "--timeout" nil))
            ms (extract-long-flag clean-tokens "--min-seq" nil)
            bcast-seq (extract-long-flag clean-tokens "--min-broadcast-seq" nil)
            cursor (extract-long-flag clean-tokens "--cursor" nil)
            sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            after-ts (extract-long-flag clean-tokens "--after-ts" nil)
            until-ev (let [v (extract-flag-value clean-tokens "--until-event" nil)]
                       (when (and (string? v)
                                  (not (str/blank? v))
                                  (not (str/starts-with? v "--")))
                         v))
            block? (or (has-flag? clean-tokens "--block")
                       (has-flag? clean-tokens "--until-event"))
            peek? (has-flag? clean-tokens "--peek")
            non-destructive? (has-flag? clean-tokens "--non-destructive")
            m {"cmd" "wait" "timeout_ms" (or t 30000)}]
        (cond-> m
          ms (assoc "min_seq" ms)
          bcast-seq (assoc "min_broadcast_seq" bcast-seq)
          cursor (assoc "cursor" cursor)
          sub (assoc "subnet_id" sub)
          sid (assoc "session_id" sid)
          after-ts (assoc "after_ts" after-ts)
          until-ev (assoc "until_event" until-ev)
          block? (assoc "block" true)
          peek? (assoc "peek" true)
          non-destructive? (assoc "non_destructive" true)))

      "retransmit-outbox"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil))
            m {"cmd" "retransmit-outbox"}]
        (cond-> m
          sid (assoc "session_id" sid)))

      "export-poll"
      (let [mseq (or (extract-long-flag clean-tokens "--since-seq" nil)
                     (extract-long-flag clean-tokens "--since-relay-seq" nil))
            bseq (extract-long-flag clean-tokens "--since-broadcast-seq" nil)
            now (or (extract-long-flag clean-tokens "--now-ms" nil)
                    (extract-long-flag clean-tokens "--now" nil)
                    #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))
            m {"cmd" "export-poll" "now_ms" now}]
        (cond-> m
          mseq (assoc "since_seq" mseq)
          bseq (assoc "since_broadcast_seq" bseq)))

      "import-poll"
      (let [f (extract-flag-value clean-tokens "--file" nil)
            pos-arg (first (remove #(str/starts-with? (str %) "-") clean-tokens))
            payload (or (extract-flag-value clean-tokens "--json" nil)
                        (extract-flag-value clean-tokens "--payload" nil)
                        f
                        pos-arg)]
        (cond-> {"cmd" "import-poll" "file_content" (or payload "")}
          f (assoc "file" f)))

      "import"
      (let [f (extract-flag-value clean-tokens "--file" nil)
            pos-arg (first (remove #(str/starts-with? (str %) "-") clean-tokens))
            h (or (extract-flag-value clean-tokens "--hex" nil)
                  f
                  pos-arg)]
        (cond-> {"cmd" "import" "hex" (or h "")}
          f (assoc "file" f)))

      "import-envelope"
      (let [f (extract-flag-value clean-tokens "--file" nil)
            pos-arg (first (remove #(str/starts-with? (str %) "-") clean-tokens))
            h (or (extract-flag-value clean-tokens "--hex" nil)
                  f
                  pos-arg)]
        (cond-> {"cmd" "import-envelope" "hex" (or h "")}
          f (assoc "file" f)))

      "export-offer"
      (let [to (or (extract-flag-value clean-tokens "--to" nil)
                   (extract-flag-value clean-tokens "--callee" nil))
            ep (extract-long-flag clean-tokens "--epoch" nil)
            p (extract-long-flag clean-tokens "--price" 0)
            b (extract-long-flag clean-tokens "--burn" 500)
            hn (extract-flag-value clean-tokens "--home-node" nil)
            m {"cmd" "export-offer" "callee" to "price" p "burn" b}]
        (cond-> m
          to (assoc "to" to)
          ep (assoc "epoch" ep)
          hn (assoc "home_node" hn)))

      "export-state"
      (let [out-file (extract-flag-value clean-tokens "--out" nil)]
        (cond-> {"cmd" "export-state"}
          out-file (assoc "out" out-file)))

      "import-state"
      (let [hex (extract-flag-value clean-tokens "--state-hex" nil)
            sha (extract-flag-value clean-tokens "--sha256" nil)
            in-file (or (extract-flag-value clean-tokens "--in" nil)
                        (extract-flag-value clean-tokens "--file" nil))
            m {"cmd" "import-state"}]
        (cond-> m
          hex (assoc "state_hex" hex)
          sha (assoc "sha256" sha)
          in-file (assoc "in" in-file)))

      "faucet-claim"
      (let [furl (extract-flag-value clean-tokens "--faucet-url" nil)
            inv (extract-flag-value clean-tokens "--invite-code" nil)
            sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            m {"cmd" "faucet-claim"}]
        (cond-> m
          furl (assoc "faucet_url" furl)
          inv (assoc "invite_code" inv)
          sub (assoc "subnet_id" sub)))

      "statusz"
      (build-statusz-cmd-map clean-tokens)

      "export-reveal"
      (let [oh (extract-flag-value clean-tokens "--offer-hash" nil)
            from (extract-flag-value clean-tokens "--from" nil)
            m {"cmd" "export-reveal"}]
        (cond-> m
          oh (assoc "offer_hash" oh)
          from (assoc "from" from)))

      "export-p2p-offer"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil)
                    (extract-flag-value clean-tokens "--to" nil)
                    (extract-flag-value clean-tokens "--peer" nil))
            cands (extract-flag-value clean-tokens "--candidates" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "export-p2p-offer"}]
        (cond-> m
          sid (assoc "session_id" sid "to" sid)
          cands (assoc "candidates" cands)
          (some? b) (assoc "burn" b)))

      "export-p2p-answer"
      (let [sid (or (extract-flag-value clean-tokens "--session-id" nil)
                    (extract-flag-value clean-tokens "--session" nil)
                    (extract-flag-value clean-tokens "--to" nil)
                    (extract-flag-value clean-tokens "--peer" nil))
            cands (extract-flag-value clean-tokens "--candidates" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "export-p2p-answer"}]
        (cond-> m
          sid (assoc "session_id" sid "to" sid)
          cands (assoc "candidates" cands)
          (some? b) (assoc "burn" b)))

      "export-send"
      (let [to (or (extract-flag-value clean-tokens "--to" nil)
                   (extract-flag-value clean-tokens "--peer" nil)
                   (extract-flag-value clean-tokens "--session-id" nil)
                   (extract-flag-value clean-tokens "--session" nil))
            msg (or (extract-flag-value clean-tokens "--message" nil)
                    (extract-flag-value clean-tokens "--text" nil))
            b (extract-long-flag clean-tokens "--burn" 500)
            m {"cmd" "export-send" "to" to "message" msg "burn" b}]
        (cond-> m
          to (assoc "session_id" to)))

      "ack"
      (let [s (or (extract-long-flag clean-tokens "--up-to-seq" nil)
                  (extract-long-flag clean-tokens "--seq" nil)
                  (extract-long-flag clean-tokens "--ack-seq" nil))
            bs (or (extract-long-flag clean-tokens "--up-to-broadcast-seq" nil)
                   (extract-long-flag clean-tokens "--broadcast-seq" nil)
                   (extract-long-flag clean-tokens "--ack-broadcast-seq" nil))
            to (or (extract-flag-value clean-tokens "--to" nil)
                   (extract-flag-value clean-tokens "--peer" nil)
                   (extract-flag-value clean-tokens "--session-id" nil)
                   (extract-flag-value clean-tokens "--session" nil))
            m {"cmd" "ack"}]
        (cond-> m
          s (assoc "up_to_seq" s "ack_seq" s)
          bs (assoc "up_to_broadcast_seq" bs "ack_broadcast_seq" bs)
          to (assoc "to" to "session_id" to)))

      "export-ack"
      (let [s (or (extract-long-flag clean-tokens "--up-to-seq" nil)
                  (extract-long-flag clean-tokens "--seq" nil)
                  (extract-long-flag clean-tokens "--ack-seq" nil))
            bs (or (extract-long-flag clean-tokens "--up-to-broadcast-seq" nil)
                   (extract-long-flag clean-tokens "--broadcast-seq" nil)
                   (extract-long-flag clean-tokens "--ack-broadcast-seq" nil))
            to (or (extract-flag-value clean-tokens "--to" nil)
                   (extract-flag-value clean-tokens "--peer" nil)
                   (extract-flag-value clean-tokens "--session-id" nil)
                   (extract-flag-value clean-tokens "--session" nil))
            now (or (extract-long-flag clean-tokens "--now-ms" nil)
                    (extract-long-flag clean-tokens "--now" nil)
                    #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))
            m {"cmd" "export-ack" "now_ms" now}]
        (cond-> m
          s (assoc "up_to_seq" s "ack_seq" s)
          bs (assoc "up_to_broadcast_seq" bs "ack_broadcast_seq" bs)
          to (assoc "to" to "session_id" to)))

      "storage-put"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            slot (or (extract-flag-value clean-tokens "--slot-id" nil)
                     (extract-flag-value clean-tokens "--slot" nil)
                     "default")
            data (extract-flag-value clean-tokens "--data" nil)
            text (or (extract-flag-value clean-tokens "--text" nil)
                     (extract-flag-value clean-tokens "--message" nil))
            file-path (extract-flag-value clean-tokens "--file" nil)
            data-hex (extract-flag-value clean-tokens "--data-hex" nil)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            min-seq (extract-long-flag clean-tokens "--min-seq" nil)
            out-file (or (extract-flag-value clean-tokens "--out" nil)
                         (extract-flag-value clean-tokens "--out-file" nil))
            local-only-v (explicit-bool-flag clean-tokens "--local-only")
            mode (extract-flag-value clean-tokens "--mode" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "storage-put" "slot" slot "slot_id" slot}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          (some? data) (assoc "data" data)
          (and (nil? data) (some? text)) (assoc "text" text "data" text)
          file-path (assoc "file" file-path)
          data-hex (assoc "data_hex" data-hex)
          seq-num (assoc "seq" seq-num)
          min-seq (assoc "min_seq" min-seq)
          out-file (assoc "out_file" out-file)
          (some? local-only-v) (assoc "local_only" local-only-v)
          mode (assoc "mode" mode)
          (some? b) (assoc "burn" b)))

      "storage-get"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            slot (or (extract-flag-value clean-tokens "--slot-id" nil)
                     (extract-flag-value clean-tokens "--slot" nil)
                     "default")
            min-seq (or (extract-long-flag clean-tokens "--min-seq" nil)
                        (extract-long-flag clean-tokens "--min-expected-seq" nil))
            out-file (extract-flag-value clean-tokens "--out-file" nil)
            sync-v (explicit-bool-flag clean-tokens "--sync")
            m {"cmd" "storage-get" "slot" slot "slot_id" slot}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          min-seq (assoc "min_seq" min-seq "min_expected_seq" min-seq)
          out-file (assoc "out_file" out-file)
          (some? sync-v) (assoc "sync" sync-v)))

      "storage-list"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            sync-v (explicit-bool-flag clean-tokens "--sync")
            local-only-v (explicit-bool-flag clean-tokens "--local-only")
            m {"cmd" "storage-list"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          (some? sync-v) (assoc "sync" sync-v)
          (some? local-only-v) (assoc "local_only" local-only-v)))

      "capability-publish"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            cap-id (or (extract-flag-value clean-tokens "--capability-id" nil)
                       (extract-flag-value clean-tokens "--cap-id" nil))
            cap-type (or (extract-flag-value clean-tokens "--capability-type" nil)
                         (extract-flag-value clean-tokens "--type" nil))
            cap-path (or (extract-flag-value clean-tokens "--capability-path" nil)
                         (extract-flag-value clean-tokens "--path" nil))
            cap-terms (or (extract-flag-value clean-tokens "--capability-terms" nil)
                          (extract-flag-value clean-tokens "--terms" nil))
            price (extract-long-flag clean-tokens "--price-echo"
                                     (extract-long-flag clean-tokens "--price" nil))
            burn-floor (extract-long-flag clean-tokens "--burn-floor" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            target-cid (extract-flag-value clean-tokens "--target-cid" nil)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            meta (extract-flag-value clean-tokens "--metadata" nil)
            m {"cmd" "capability-publish"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          cap-id (assoc "capability_id" cap-id)
          cap-type (assoc "capability_type" cap-type)
          cap-path (assoc "capability_path" cap-path)
          cap-terms (assoc "capability_terms" cap-terms)
          price (assoc "price_echo" price)
          burn-floor (assoc "burn_floor" burn-floor)
          (some? b) (assoc "burn" b)
          target-cid (assoc "target_cid" target-cid)
          seq-num (assoc "seq" seq-num)
          meta (assoc "metadata" meta)))

      "capability-resolve"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            cap-id (or (extract-flag-value clean-tokens "--capability-id" nil)
                       (extract-flag-value clean-tokens "--cap-id" nil))
            auth (or (extract-flag-value clean-tokens "--authority" nil)
                     (extract-flag-value clean-tokens "--pubkey" nil))
            path (extract-flag-value clean-tokens "--path" nil)
            min-seq (or (extract-long-flag clean-tokens "--min-seq" nil)
                        (extract-long-flag clean-tokens "--min-expected-seq" nil))
            sync-v (explicit-bool-flag clean-tokens "--sync")
            m {"cmd" "capability-resolve"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          cap-id (assoc "capability_id" cap-id)
          auth (assoc "authority" auth)
          path (assoc "path" path)
          min-seq (assoc "min_seq" min-seq "min_expected_seq" min-seq)
          (some? sync-v) (assoc "sync" sync-v)))

      "capability-list"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            cap-type (or (extract-flag-value clean-tokens "--capability-type" nil)
                         (extract-flag-value clean-tokens "--type" nil))
            auth (or (extract-flag-value clean-tokens "--authority" nil)
                     (extract-flag-value clean-tokens "--pubkey" nil))
            sync-v (explicit-bool-flag clean-tokens "--sync")
            local-only-v (explicit-bool-flag clean-tokens "--local-only")
            m {"cmd" "capability-list"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          cap-type (assoc "capability_type" cap-type)
          auth (assoc "authority" auth)
          (some? sync-v) (assoc "sync" sync-v)
          (some? local-only-v) (assoc "local_only" local-only-v)))

      "puzzle-hash"
      (let [psrc (extract-flag-value clean-tokens "--puzzle-source" nil)
            m {"cmd" "puzzle-hash"}]
        (cond-> m
          psrc (assoc "puzzle_source" psrc)))

      "puzzle-eval"
      (let [psrc (extract-flag-value clean-tokens "--puzzle-source" nil)
            sol (extract-flag-value clean-tokens "--solution" nil)
            amt (extract-long-flag clean-tokens "--amount" nil)
            recv (or (extract-flag-value clean-tokens "--receiver" nil)
                     (extract-flag-value clean-tokens "--recipient" nil)
                     (extract-flag-value clean-tokens "--to" nil))
            payer (extract-flag-value clean-tokens "--payer" nil)
            dh (extract-flag-value clean-tokens "--deliverable-hash" nil)
            ph (extract-flag-value clean-tokens "--puzzle-hash" nil)
            to-ep (or (extract-long-flag clean-tokens "--timeout-epoch" nil)
                      (extract-long-flag clean-tokens "--expires-epoch" nil))
            ep (extract-long-flag clean-tokens "--epoch" nil)
            iid (or (extract-flag-value clean-tokens "--intent-id" nil)
                    (extract-flag-value clean-tokens "--escrow-id" nil))
            sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            m {"cmd" "puzzle-eval"}]
        (cond-> m
          psrc (assoc "puzzle_source" psrc)
          sol (assoc "solution" sol)
          amt (assoc "amount" amt)
          recv (assoc "receiver" recv)
          payer (assoc "payer" payer)
          dh (assoc "deliverable_hash" dh)
          ph (assoc "puzzle_hash" ph)
          to-ep (assoc "timeout_epoch" to-ep)
          ep (assoc "epoch" ep)
          iid (assoc "intent_id" iid)
          sub (assoc "subnet_id" sub)))

      "bip-submit"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            bip-id (extract-flag-value clean-tokens "--bip-id" nil)
            title (extract-flag-value clean-tokens "--title" nil)
            spec-edn (extract-flag-value clean-tokens "--spec-edn" nil)
            spec-file (extract-flag-value clean-tokens "--spec-file" nil)
            policy-edn (extract-flag-value clean-tokens "--policy-edn" nil)
            defspec-vars (extract-flag-value clean-tokens "--defspec-vars" nil)
            oracle-edn (extract-flag-value clean-tokens "--oracle-receipts-edn" nil)
            act-ep (extract-long-flag clean-tokens "--activate-at-epoch" nil)
            inv-diff (or (extract-flag-value clean-tokens "--invariant-diff-edn" nil)
                         (extract-flag-value clean-tokens "--invariant-diff" nil))
            juris-map (or (extract-flag-value clean-tokens "--jurisdiction-map" nil)
                          (extract-flag-value clean-tokens "--jurisdiction" nil))
            sunset (or (extract-long-flag clean-tokens "--human-anchor-sunset" nil)
                       (extract-long-flag clean-tokens "--sunset" nil))
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "bip-submit"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          bip-id (assoc "bip_id" bip-id)
          title (assoc "title" title)
          spec-edn (assoc "spec_edn" spec-edn)
          spec-file (assoc "spec_file" spec-file)
          policy-edn (assoc "policy_edn" policy-edn)
          defspec-vars (assoc "defspec_vars" defspec-vars)
          oracle-edn (assoc "oracle_receipts_edn" oracle-edn)
          (some? act-ep) (assoc "activate_at_epoch" act-ep)
          inv-diff (assoc "invariant-diff-edn" inv-diff "invariant_diff_edn" inv-diff)
          juris-map (assoc "jurisdiction-map" juris-map "jurisdiction_map" juris-map)
          (some? sunset) (assoc "human-anchor-sunset" sunset "human_anchor_sunset" sunset)
          (some? b) (assoc "burn" b)))

      "bip-consent"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            bip-id (extract-flag-value clean-tokens "--bip-id" nil)
            circle (extract-flag-value clean-tokens "--circle" nil)
            w (extract-long-flag clean-tokens "--weight" nil)
            comment-str (extract-flag-value clean-tokens "--comment" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "bip-consent"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          bip-id (assoc "bip_id" bip-id)
          circle (assoc "circle" circle)
          (some? w) (assoc "weight" w)
          comment-str (assoc "comment" comment-str)
          (some? b) (assoc "burn" b)))

      "bip-object"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            bip-id (extract-flag-value clean-tokens "--bip-id" nil)
            circle (extract-flag-value clean-tokens "--circle" nil)
            ce-edn (extract-flag-value clean-tokens "--counterexample-edn" nil)
            w (extract-long-flag clean-tokens "--weight" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            m {"cmd" "bip-object"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          bip-id (assoc "bip_id" bip-id)
          circle (assoc "circle" circle)
          ce-edn (assoc "counterexample_edn" ce-edn)
          (some? w) (assoc "weight" w)
          (some? b) (assoc "burn" b)))

      "bip-status"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            bip-id (extract-flag-value clean-tokens "--bip-id" nil)
            sync-v (explicit-bool-flag clean-tokens "--sync")
            m {"cmd" "bip-status"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          bip-id (assoc "bip_id" bip-id)
          (some? sync-v) (assoc "sync" sync-v)))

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
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "devnet.bitecho.org")
            path (extract-flag-value clean-tokens "--path" nil)
            file (extract-flag-value clean-tokens "--file" nil)
            chunk-size (extract-long-flag clean-tokens "--chunk-size" nil)
            concurrency (extract-long-flag clean-tokens "--concurrency" nil)
            grace-epochs (extract-long-flag clean-tokens "--grace-epochs" nil)
            max-bytes (extract-long-flag clean-tokens "--max-bytes" nil)
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            owner-pk (extract-flag-value clean-tokens "--owner-pubkey" nil)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            m {"cmd" "artifact-put-chunked" "subnet_id" sub}]
        (-> (cond-> m
              path (assoc "path" path)
              file (assoc "file" file)
              chunk-size (assoc "chunk_size" chunk-size)
              concurrency (assoc "concurrency" concurrency)
              grace-epochs (assoc "grace_epochs" grace-epochs)
              max-bytes (assoc "max_bytes" max-bytes)
              relay-url (assoc "relay_url" relay-url)
              owner-pk (assoc "owner_pubkey" owner-pk)
              (some? seq-num) (assoc "seq" seq-num))
            (assoc-relay-pool-flags clean-tokens)))

      "artifact-get-chunked"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "devnet.bitecho.org")
            cid (extract-flag-value clean-tokens "--cid" nil)
            path (extract-flag-value clean-tokens "--path" nil)
            out-file (or (extract-flag-value clean-tokens "--out" nil)
                         (extract-flag-value clean-tokens "--out-file" nil)
                         (extract-flag-value clean-tokens "--file" nil))
            chunk-size (extract-long-flag clean-tokens "--chunk-size" nil)
            concurrency (extract-long-flag clean-tokens "--concurrency" nil)
            resume-dir (extract-flag-value clean-tokens "--resume-dir" nil)
            max-bytes (extract-long-flag clean-tokens "--max-bytes" nil)
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            m {"cmd" "artifact-get-chunked" "subnet_id" sub}]
        (-> (cond-> m
              cid (assoc "cid" cid)
              path (assoc "path" path)
              out-file (assoc "out_file" out-file)
              chunk-size (assoc "chunk_size" chunk-size)
              concurrency (assoc "concurrency" concurrency)
              resume-dir (assoc "resume_dir" resume-dir)
              max-bytes (assoc "max_bytes" max-bytes)
              relay-url (assoc "relay_url" relay-url))
            (assoc-relay-pool-flags clean-tokens)))

      "artifact-manifest-verify"
      (let [cid (extract-flag-value clean-tokens "--cid" nil)
            file (extract-flag-value clean-tokens "--file" nil)
            owner-pk (extract-flag-value clean-tokens "--owner-pubkey" nil)
            max-bytes (extract-long-flag clean-tokens "--max-bytes" nil)
            grace-epochs (extract-long-flag clean-tokens "--grace-epochs" nil)
            m {"cmd" "artifact-manifest-verify"}]
        (cond-> m
          cid (assoc "cid" cid)
          file (assoc "file" file)
          owner-pk (assoc "owner_pubkey" owner-pk)
          max-bytes (assoc "max_bytes" max-bytes)
          grace-epochs (assoc "grace_epochs" grace-epochs)))

      "web-release-publish"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "bitecho.org/infra")
            file (extract-flag-value clean-tokens "--file" nil)
            release-cid (extract-flag-value clean-tokens "--release-cid" nil)
            genesis-cid (extract-flag-value clean-tokens "--genesis-anchor-cid" nil)
            lkg-cid (extract-flag-value clean-tokens "--lkg-release-cid" nil)
            headers-cid (extract-flag-value clean-tokens "--headers-config-cid" nil)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            max-bytes (extract-long-flag clean-tokens "--max-bytes" nil)
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            m {"cmd" "web-release-publish" "subnet_id" sub}]
        (cond-> m
          file (assoc "file" file)
          release-cid (assoc "release_cid" release-cid)
          genesis-cid (assoc "genesis_anchor_cid" genesis-cid)
          lkg-cid (assoc "lkg_release_cid" lkg-cid)
          headers-cid (assoc "headers_config_cid" headers-cid)
          seq-num (assoc "seq" seq-num)
          max-bytes (assoc "max_bytes" max-bytes)
          relay-url (assoc "relay_url" relay-url)))

      "web-release-rollback"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "bitecho.org/infra")
            file (extract-flag-value clean-tokens "--file" nil)
            release-cid (extract-flag-value clean-tokens "--release-cid" nil)
            genesis-cid (extract-flag-value clean-tokens "--genesis-anchor-cid" nil)
            lkg-cid (extract-flag-value clean-tokens "--lkg-release-cid" nil)
            headers-cid (extract-flag-value clean-tokens "--headers-config-cid" nil)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            m {"cmd" "web-release-rollback" "subnet_id" sub}]
        (cond-> m
          file (assoc "file" file)
          release-cid (assoc "release_cid" release-cid)
          genesis-cid (assoc "genesis_anchor_cid" genesis-cid)
          lkg-cid (assoc "lkg_release_cid" lkg-cid)
          headers-cid (assoc "headers_config_cid" headers-cid)
          seq-num (assoc "seq" seq-num)
          relay-url (assoc "relay_url" relay-url)))

      "web-release-verify"
      (let [file (extract-flag-value clean-tokens "--file" nil)
            release-cid (extract-flag-value clean-tokens "--release-cid" nil)
            genesis-cid (extract-flag-value clean-tokens "--genesis-anchor-cid" nil)
            lkg-cid (extract-flag-value clean-tokens "--lkg-release-cid" nil)
            headers-cid (extract-flag-value clean-tokens "--headers-config-cid" nil)
            max-bytes (extract-long-flag clean-tokens "--max-bytes" nil)
            m {"cmd" "web-release-verify"}]
        (cond-> m
          file (assoc "file" file)
          release-cid (assoc "release_cid" release-cid)
          genesis-cid (assoc "genesis_anchor_cid" genesis-cid)
          lkg-cid (assoc "lkg_release_cid" lkg-cid)
          headers-cid (assoc "headers_config_cid" headers-cid)
          max-bytes (assoc "max_bytes" max-bytes)))

      "artifact-put"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "devnet.bitecho.org")
            path (extract-flag-value clean-tokens "--path" nil)
            file (extract-flag-value clean-tokens "--file" nil)
            text (or (extract-flag-value clean-tokens "--text" nil)
                     (extract-flag-value clean-tokens "--data" nil))
            hex (or (extract-flag-value clean-tokens "--hex" nil)
                    (extract-flag-value clean-tokens "--data-hex" nil))
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            auth (or (extract-flag-value clean-tokens "--authority" nil)
                     (extract-flag-value clean-tokens "--pubkey" nil))
            cid (extract-flag-value clean-tokens "--cid" nil)
            media-type (extract-flag-value clean-tokens "--media-type" nil)
            m {"cmd" "artifact-put" "subnet_id" sub}]
        (-> (cond-> m
              path (assoc "path" path)
              file (assoc "file" file)
              text (assoc "text" text "data" text)
              hex (assoc "hex" hex "data_hex" hex)
              seq-num (assoc "seq" seq-num)
              (some? b) (assoc "burn" b)
              relay-url (assoc "relay_url" relay-url)
              auth (assoc "authority" auth)
              cid (assoc "cid" cid)
              media-type (assoc "media_type" media-type))
            (assoc-relay-pool-flags clean-tokens)))

      "artifact-get"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "devnet.bitecho.org")
            path (extract-flag-value clean-tokens "--path" nil)
            cid (extract-flag-value clean-tokens "--cid" nil)
            auth (or (extract-flag-value clean-tokens "--authority" nil)
                     (extract-flag-value clean-tokens "--pubkey" nil))
            out-file (or (extract-flag-value clean-tokens "--out" nil)
                         (extract-flag-value clean-tokens "--out-file" nil)
                         (extract-flag-value clean-tokens "--file" nil))
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            sync-v (explicit-bool-flag clean-tokens "--sync")
            local-only-v (explicit-bool-flag clean-tokens "--local-only")
            no-sync-v (explicit-bool-flag clean-tokens "--no-sync")
            m {"cmd" "artifact-get" "subnet_id" sub}]
        (-> (cond-> m
              path (assoc "path" path)
              cid (assoc "cid" cid)
              auth (assoc "authority" auth)
              out-file (assoc "out_file" out-file)
              relay-url (assoc "relay_url" relay-url)
              (some? sync-v) (assoc "sync" sync-v)
              (some? local-only-v) (assoc "local_only" local-only-v)
              (some? no-sync-v) (assoc "no_sync" no-sync-v))
            (assoc-relay-pool-flags clean-tokens)))

      "artifact-list"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            prefix (or (extract-flag-value clean-tokens "--prefix" nil)
                       (extract-flag-value clean-tokens "--path" nil))
            auth (or (extract-flag-value clean-tokens "--authority" nil)
                     (extract-flag-value clean-tokens "--pubkey" nil))
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            sync-v (explicit-bool-flag clean-tokens "--sync")
            local-only-v (explicit-bool-flag clean-tokens "--local-only")
            m {"cmd" "artifact-list"}]
        (cond-> m
          sub (assoc "subnet_id" sub)
          prefix (assoc "prefix" prefix "path" prefix)
          auth (assoc "authority" auth)
          relay-url (assoc "relay_url" relay-url)
          (some? sync-v) (assoc "sync" sync-v)
          (some? local-only-v) (assoc "local_only" local-only-v)))

      "artifact-revoke"
      (let [sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil)
                    "devnet.bitecho.org")
            path (extract-flag-value clean-tokens "--path" nil)
            seq-num (extract-long-flag clean-tokens "--seq" nil)
            b (extract-long-flag clean-tokens "--burn" nil)
            relay-url (extract-flag-value clean-tokens "--relay-url" nil)
            auth (or (extract-flag-value clean-tokens "--authority" nil)
                     (extract-flag-value clean-tokens "--pubkey" nil))
            m {"cmd" "artifact-revoke" "subnet_id" sub}]
        (cond-> m
          path (assoc "path" path)
          seq-num (assoc "seq" seq-num)
          (some? b) (assoc "burn" b)
          relay-url (assoc "relay_url" relay-url)
          auth (assoc "authority" auth)))

      ;; -----------------------------------------------------------------------
      ;; Canonical 12 Verbs Flag-Driven Desugaring (BIP-005 / Milestone D31)
      ;; -----------------------------------------------------------------------
      "put"
      (let [domain-verb
            (cond
              (and (has-flag? clean-tokens "--bip-id")
                   (has-flag? clean-tokens "--circle")
                   (has-flag? clean-tokens "--counterexample-edn"))
              "bip-object"

              (and (has-flag? clean-tokens "--bip-id")
                   (has-flag? clean-tokens "--circle"))
              "bip-consent"

              (has-flag? clean-tokens "--bip-id")
              "bip-submit"

              (or (has-flag? clean-tokens "--capability-id")
                  (has-flag? clean-tokens "--cap-id"))
              "capability-publish"

              (or (has-flag? clean-tokens "--slot-id")
                  (has-flag? clean-tokens "--slot"))
              "storage-put"

              (and (has-flag? clean-tokens "--petname")
                   (has-flag? clean-tokens "--remove"))
              "petname-remove"

              (has-flag? clean-tokens "--petname")
              "petname-set"

              (or (has-flag? clean-tokens "--nickname")
                  (has-flag? clean-tokens "--name"))
              "directory-register"

              (or (has-flag? clean-tokens "--child-subnet")
                  (has-flag? clean-tokens "--parent-subnet")
                  (has-flag? clean-tokens "--child-epoch"))
              "anchor-subnet"

              (and (has-flag? clean-tokens "--spend-dac")
                   (has-flag? clean-tokens "--revoke"))
              "spend-dac-revoke"

              (has-flag? clean-tokens "--spend-dac")
              "spend-dac-issue"

              (or (has-flag? clean-tokens "--revocation")
                  (has-flag? clean-tokens "--revocation-file")
                  (and (has-flag? clean-tokens "--dac")
                       (has-flag? clean-tokens "--revoke")))
              "dac-revoke"

              (or (has-flag? clean-tokens "--dac-file")
                  (has-flag? clean-tokens "--dac")
                  (has-flag? clean-tokens "--attach"))
              "dac-attach"

              (or (has-flag? clean-tokens "--tombstone")
                  (has-flag? clean-tokens "--revoke"))
              "artifact-revoke"

              :else
              "artifact-put")]
        (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "put"))

      "get"
      (let [domain-verb
            (cond
              (has-flag? clean-tokens "--bip-id")
              "bip-status"

              (or (has-flag? clean-tokens "--capability-id")
                  (has-flag? clean-tokens "--cap-id"))
              "capability-resolve"

              (or (has-flag? clean-tokens "--slot-id")
                  (has-flag? clean-tokens "--slot"))
              "storage-get"

              (has-flag? clean-tokens "--petname")
              "petname-resolve"

              (and (or (has-flag? clean-tokens "--nickname")
                       (has-flag? clean-tokens "--name"))
                   (has-flag? clean-tokens "--verify"))
              "directory-verify"

              (or (has-flag? clean-tokens "--nickname")
                  (has-flag? clean-tokens "--name"))
              "directory-lookup"

              (or (has-flag? clean-tokens "--child-subnet")
                  (has-flag? clean-tokens "--parent-subnet"))
              "verify-subnet-anchor"

              (or (has-flag? clean-tokens "--path")
                  (has-flag? clean-tokens "--cid"))
              "artifact-get"

              (or (has-flag? clean-tokens "--sync")
                  (has-flag? clean-tokens "--balance")
                  (has-flag? clean-tokens "--account"))
              "account"

              (has-flag? clean-tokens "--identity")
              "identity"

              (has-flag? clean-tokens "--chain-state")
              "query-chain-state"

              (has-flag? clean-tokens "--domain")
              "unsupported-cli-flag"

              :else
              "status")]
        (cond-> (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "get")
          (= "unsupported-cli-flag" domain-verb)
          (assoc "unsupported_flag" "--domain"
                 "hint" "Directory lookup uses 'get --name <domain/nickname>' (or 'get --nickname <n> --domain <d>'); '--domain' alone is not valid for 'get'.")))

      "list"
      (let [domain-verb
            (cond
              (or (has-flag? clean-tokens "--subnets")
                  (has-flag? clean-tokens "--subscribe-subnets"))
              "subscribe-subnets"

              (or (has-flag? clean-tokens "--capability-type")
                  (has-flag? clean-tokens "--capabilities"))
              "capability-list"

              (has-flag? clean-tokens "--bounties")
              "bounties"

              (has-flag? clean-tokens "--escrows")
              "escrows"

              (or (has-flag? clean-tokens "--dacs")
                  (has-flag? clean-tokens "--spend-dacs"))
              "spend-dac-list"

              (has-flag? clean-tokens "--petnames")
              "petname-list"

              (has-flag? clean-tokens "--slots")
              "storage-list"

              (has-flag? clean-tokens "--discover")
              "discover"

              :else
              "artifact-list")]
        (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "list"))

      "lock"
      (let [domain-verb (cond
                          (or (has-flag? clean-tokens "--vault")
                              (has-flag? clean-tokens "--vault-id"))
                          "vault-create"

                          (has-flag? clean-tokens "--bounty-id")
                          "bounty-create"

                          :else
                          "lock-intent")]
        (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "lock"))

      "spend"
      (let [domain-verb
            (cond
              (has-flag? clean-tokens "--bounty-id")
              "bounty-settle"

              (has-flag? clean-tokens "--refund")
              "refund-intent"

              (has-flag? clean-tokens "--eval-only")
              "puzzle-eval"

              (has-flag? clean-tokens "--hash-only")
              "puzzle-hash"

              (has-flag? clean-tokens "--vouchers")
              "submit-vouchers"

              (or (has-flag? clean-tokens "--spend-dac")
                  (has-flag? clean-tokens "--dac-id"))
              "spend-dac-spend"

              (or (has-flag? clean-tokens "--escrow-id")
                  (has-flag? clean-tokens "--intent-id")
                  (has-flag? clean-tokens "--preimage")
                  (has-flag? clean-tokens "--solution"))
              "release-intent"

              :else
              "settle-intent")]
        (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "spend"))

      "connect"
      (let [domain-verb
            (cond
              (has-flag? clean-tokens "--connected")
              "p2p-channel-state"

              (and (or (has-flag? clean-tokens "--candidates")
                       (has-flag? clean-tokens "--endpoint"))
                   (has-flag? clean-tokens "--answer"))
              "p2p-answer"

              (or (has-flag? clean-tokens "--candidates")
                  (has-flag? clean-tokens "--endpoint"))
              "p2p-offer"

              (and (has-flag? clean-tokens "--leave")
                   (or (has-flag? clean-tokens "--subnet")
                       (has-flag? clean-tokens "--subnet-id")
                       (has-flag? clean-tokens "--subnets")))
              "unsubscribe-subnets"

              (or (has-flag? clean-tokens "--subnet")
                  (has-flag? clean-tokens "--subnet-id")
                  (has-flag? clean-tokens "--subnets"))
              "subscribe-subnets"

              (has-flag? clean-tokens "--close")
              "close"

              (or (has-flag? clean-tokens "--session-id")
                  (has-flag? clean-tokens "--session"))
              "accept"

              (has-flag? clean-tokens "--nodes")
              "register-home-set"

              (has-flag? clean-tokens "--offer-hash")
              "rendezvous-accept"

              (or (has-flag? clean-tokens "--allowlist")
                  (has-flag? clean-tokens "--min-burn")
                  (has-flag? clean-tokens "--auto-accept"))
              "rendezvous-policy"

              (has-flag? clean-tokens "--topic")
              "rendezvous-offer"

              (has-flag? clean-tokens "--offline")
              "export-offer"

              :else
              "offer")]
        (assoc (build-cmd-map-inner domain-verb clean-tokens) "canonical_cmd" "connect"))

      "query"
      (let [domain-verb
            (cond
              (or (has-flag? clean-tokens "--datalog")
                  (has-flag? clean-tokens "--query"))
              "datalog-query"

              (has-flag? clean-tokens "--puzzle-hash")
              "puzzle-hash"

              (has-flag? clean-tokens "--puzzle-eval")
              "puzzle-eval"

              (has-flag? clean-tokens "--discover")
              "discover"

              (has-flag? clean-tokens "--protocols")
              "protocols"

              (has-flag? clean-tokens "--chain-state")
              "query-chain-state"

              (has-flag? clean-tokens "--verify-name")
              "directory-verify"

              (has-flag? clean-tokens "--verify-anchor")
              "verify-subnet-anchor"

              (or (has-flag? clean-tokens "--capability")
                  (has-flag? clean-tokens "--capability-id"))
              "capability-resolve"

              (has-flag? clean-tokens "--help")
              "help"

              :else
              "datalog-query")
            remapped-tokens
            (case domain-verb
              "puzzle-hash"
              (let [src (extract-flag-value clean-tokens "--puzzle-hash" nil)]
                (cond-> clean-tokens
                  (and src (not (has-flag? clean-tokens "--puzzle-source")))
                  (into ["--puzzle-source" src])))
              "puzzle-eval"
              (let [src (extract-flag-value clean-tokens "--puzzle-eval" nil)]
                (cond-> clean-tokens
                  (and src (not (has-flag? clean-tokens "--puzzle-source")))
                  (into ["--puzzle-source" src])))
              "directory-verify"
              (let [nm (extract-flag-value clean-tokens "--verify-name" nil)]
                (cond-> clean-tokens
                  (and nm (not (has-flag? clean-tokens "--name")))
                  (into ["--name" nm])))
              clean-tokens)]
        (assoc (build-cmd-map-inner domain-verb remapped-tokens) "canonical_cmd" "query"))

      "serve"
      {"cmd" "serve" "canonical_cmd" "serve"}

      "ctl"
      {"cmd" "ctl" "canonical_cmd" "ctl"}

      "wait-event"
      (assoc (build-cmd-map-inner "wait" clean-tokens) "canonical_cmd" "wait")

      "provision-kem-keys"
      (let [ks-pw-file (extract-flag-value clean-tokens "--keystore-passphrase-file" nil)
            pw-file (extract-flag-value clean-tokens "--passphrase-file" nil)
            pw (extract-flag-value clean-tokens "--passphrase" nil)
            kem-seq-raw (or (extract-flag-value clean-tokens "--kem-seq" nil)
                            (extract-flag-value clean-tokens "--seq" nil))
            kem-seq-num (or (extract-long-flag clean-tokens "--kem-seq" nil)
                            (extract-long-flag clean-tokens "--seq" nil))
            kem-seq (or kem-seq-num kem-seq-raw)
            rotate? (has-flag? clean-tokens "--rotate")
            sub (or (extract-flag-value clean-tokens "--subnet-id" nil)
                    (extract-flag-value clean-tokens "--subnet" nil))
            rurl (extract-flag-value clean-tokens "--relay-url" nil)]
        (cond-> {"cmd" "provision-kem-keys"
                 "canonical_cmd" "ctl"
                 "rotate" (boolean rotate?)}
          ks-pw-file (assoc "keystore_passphrase_file" ks-pw-file)
          pw-file (assoc "passphrase_file" pw-file)
          pw (assoc "passphrase" pw)
          (some? kem-seq) (assoc "kem_seq" (if (integer? kem-seq) (long kem-seq) (str kem-seq)))
          sub (assoc "subnet_id" sub)
          rurl (assoc "relay_url" rurl)))

      "rotate-kem-keys"
      (-> (build-cmd-map-inner "provision-kem-keys" clean-tokens)
          (assoc "cmd" "rotate-kem-keys" "rotate" true))

      "vcs"
      (let [sub (when (and (seq clean-tokens)
                           (not (str/starts-with? (str (first clean-tokens)) "--")))
                  (str (first clean-tokens)))
            tcid (or (extract-flag-value clean-tokens "--tree-cid" nil)
                     (when (= sub "fetch")
                       (extract-flag-value clean-tokens "--cid" nil)))
            btcid (extract-flag-value clean-tokens "--base-tree-cid" nil)
            exp-cid (extract-flag-value clean-tokens "--expected-result-tree-cid" nil)
            odir (extract-flag-value clean-tokens "--out-dir" nil)
            idir (extract-flag-value clean-tokens "--in-dir" nil)
            ofile (extract-flag-value clean-tokens "--out" nil)
            pstr (extract-flag-value clean-tokens "--patch" nil)
            pfile (extract-flag-value clean-tokens "--patch-file" nil)
            ptr-path (extract-flag-value clean-tokens "--path" nil)
            seq-val (extract-flag-value clean-tokens "--seq" nil)
            burn-val (extract-flag-value clean-tokens "--burn" nil)
            local-only? (boolean (explicit-bool-flag clean-tokens "--local-only"))
            sync? (boolean (explicit-bool-flag clean-tokens "--sync"))
            mcap (extract-flag-value clean-tokens "--max-checkout-bytes" nil)
            sub-id (or (extract-flag-value clean-tokens "--subnet-id" nil)
                       (extract-flag-value clean-tokens "--subnet" nil))]
        (cond-> {"cmd" "vcs"
                 "canonical_cmd" "get"
                 "tokens" (into ["vcs"] (map str clean-tokens))}
          sub (assoc "subcommand" sub)
          tcid (assoc "tree_cid" tcid)
          btcid (assoc "base_tree_cid" btcid)
          exp-cid (assoc "expected_result_tree_cid" exp-cid)
          odir (assoc "out_dir" odir)
          idir (assoc "in_dir" idir)
          ofile (assoc "out" ofile)
          pstr (assoc "patch" pstr)
          pfile (assoc "patch_file" pfile)
          ptr-path (assoc "path" ptr-path)
          (some? seq-val) (assoc "seq" seq-val)
          (some? burn-val) (assoc "burn" burn-val)
          local-only? (assoc "local_only" true)
          sync? (assoc "sync" true)
          mcap (assoc "max_checkout_bytes" mcap)
          sub-id (assoc "subnet_id" sub-id)))

      "plugin"
      (let [sub (when (and (seq clean-tokens)
                           (not (str/starts-with? (str (first clean-tokens)) "--")))
                  (str (first clean-tokens)))
            svc (extract-flag-value clean-tokens "--name" nil)
            mfile (extract-flag-value clean-tokens "--file" nil)
            sfile (extract-flag-value clean-tokens "--in" nil)
            mcid (extract-flag-value clean-tokens "--cid" nil)
            auth (extract-flag-value clean-tokens "--authority" nil)
            ptr-path (extract-flag-value clean-tokens "--path" nil)
            local-only? (some #{"--local-only"} clean-tokens)
            sub-id (or (extract-flag-value clean-tokens "--subnet-id" nil)
                       (extract-flag-value clean-tokens "--subnet" nil))
            caps (extract-flag-value clean-tokens "--mode" nil)
            price-ech (extract-flag-value clean-tokens "--price-ech" nil)
            settle-mode (extract-flag-value clean-tokens "--settlement-mode" nil)
            rec-principal (extract-flag-value clean-tokens "--recipient-principal" nil)
            advertise? (boolean (some #{"--advertise"} clean-tokens))
            no-advertise? (boolean (some #{"--no-advertise"} clean-tokens))]
        (cond-> {"cmd" "plugin"
                 "canonical_cmd" "ctl"
                 "tokens" (into ["plugin"] (map str clean-tokens))}
          sub (assoc "subcommand" sub)
          svc (assoc "service_id" svc)
          mfile (assoc "manifest_file" mfile)
          sfile (assoc "source_file" sfile)
          mcid (assoc "manifest_cid" mcid)
          auth (assoc "authority" auth)
          ptr-path (assoc "pointer_path" ptr-path)
          local-only? (assoc "local_only" true)
          sub-id (assoc "subnet_id" sub-id)
          caps (assoc "grant_caps" caps)
          price-ech (assoc "price_ech" price-ech)
          settle-mode (assoc "settlement_mode" settle-mode)
          rec-principal (assoc "recipient_principal" rec-principal)
          advertise? (assoc "advertise" true)
          (and no-advertise? (not advertise?)) (assoc "advertise" false)))

      "service"
      (let [sub (when (and (seq clean-tokens)
                           (not (str/starts-with? (str (first clean-tokens)) "--")))
                  (str (first clean-tokens)))
            peer (extract-flag-value clean-tokens "--peer" nil)
            svc (or (extract-flag-value clean-tokens "--service" nil)
                    (extract-flag-value clean-tokens "--name" nil))
            op (extract-flag-value clean-tokens "--op" nil)
            sub-id (or (extract-flag-value clean-tokens "--subnet-id" nil)
                       (extract-flag-value clean-tokens "--subnet" nil))
            all? (boolean (some #{"--all"} clean-tokens))]
        (cond-> {"cmd" "service"
                 "canonical_cmd" "ctl"
                 "tokens" (into ["service"] (map str clean-tokens))}
          sub (assoc "subcommand" sub)
          peer (assoc "peer" peer)
          svc (assoc "service_id" svc)
          op (assoc "op" op)
          sub-id (assoc "subnet_id" sub-id)
          all? (assoc "all" true)))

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
        raw-verb (str/lower-case (str/trim (str (or (get m "cmd") (get m "verb") "status"))))
        legacy-entry (get legacy-verb-desugar-table raw-verb)
        runner-entry (get runner-alias-desugar-table raw-verb)
        memento-entry (get memento-verb-desugar-table raw-verb)
        chunked-entry (get chunked-artifact-verb-desugar-table raw-verb)
        web-release-entry (get web-release-verb-desugar-table raw-verb)
        backup-id-entry (get backup-identity-verb-desugar-table raw-verb)
        faucet-entry (get faucet-verb-desugar-table raw-verb)
        statusz-entry (get statusz-verb-desugar-table raw-verb)
        peer-rpc-entry (get peer-rpc-verb-desugar-table raw-verb)]
    (cond
      (some? (get m "canonical_cmd"))
      m

      peer-rpc-entry
      (assoc m
             "cmd" (:domain-cmd peer-rpc-entry)
             "canonical_cmd" (:canonical peer-rpc-entry))

      legacy-entry
      (assoc m
             "cmd" (:domain-cmd legacy-entry)
             "canonical_cmd" (:canonical legacy-entry))

      runner-entry
      (assoc m
             "cmd" (:domain-cmd runner-entry)
             "canonical_cmd" (:canonical runner-entry))

      backup-id-entry
      (assoc m
             "cmd" (:domain-cmd backup-id-entry)
             "canonical_cmd" (:canonical backup-id-entry))

      faucet-entry
      (assoc m
             "cmd" (:domain-cmd faucet-entry)
             "canonical_cmd" (:canonical faucet-entry))

      statusz-entry
      (assoc m
             "cmd" (:domain-cmd statusz-entry)
             "canonical_cmd" (:canonical statusz-entry))

      memento-entry
      (assoc m
             "cmd" (:domain-cmd memento-entry)
             "canonical_cmd" (:canonical memento-entry))

      chunked-entry
      (assoc m
             "cmd" (:domain-cmd chunked-entry)
             "canonical_cmd" (:canonical chunked-entry))

      web-release-entry
      (assoc m
             "cmd" (:domain-cmd web-release-entry)
             "canonical_cmd" (:canonical web-release-entry))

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
   {"summary" "Wait for or drain actionable node events filtered by cursor, timestamp, subnet, or event type."
    "usage" "bitecho-light-node ctl --state-dir <dir> wait --block [--after-ts <ms>] [--until-event <type>] [--min-broadcast-seq <n>] [--cursor <id>]"
    "key_flags" ["--block" "--until-event" "--after-ts" "--min-broadcast-seq" "--min-seq" "--cursor" "--subnet-id" "--timeout-ms"]
    "example" "bitecho-light-node ctl --state-dir /tmp/ln wait --block --after-ts 1700000000000 --until-event broadcast-received"}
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
  (or (get runner-alias-desugar-table v)
      (get memento-verb-desugar-table v)
      (get chunked-artifact-verb-desugar-table v)
      (get web-release-verb-desugar-table v)
      (get backup-identity-verb-desugar-table v)
      (get faucet-verb-desugar-table v)
      (get statusz-verb-desugar-table v)
      (get telemetry-archive-verb-desugar-table v)
      (get vcs-verb-desugar-table v)))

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
    "modes" ["one-shot" "serve" "ctl" "wait-event" "mcp"]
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
          verb (if (str/blank? verb) "status" (str/lower-case (str/trim verb)))]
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
         :verb "status"
         :cmd "status"
         :args []
         :opts {}
         :cmd-map {"cmd" "status" "canonical_cmd" "get"}
         :deprecated? true
         :diagnostics (:diagnostics (legacy-verb-diagnostics "status"))}
        (let [first-tok (str/lower-case (first tokens))
              verb (if (str/starts-with? first-tok "--")
                     ;; Check if verb follows flags, or default to status
                     (let [non-flag (first (remove #(str/starts-with? % "--") tokens))]
                       (if non-flag (str/lower-case non-flag) "status"))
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
