(ns bitecho.light-node.mcp
  "Pure Sans-IO Model Context Protocol (MCP) JSON-RPC 2.0 Server Reducer (BIP-006 Part 1 / v0.23.10).
   Exposes 8 curated Bitecho tools + 1 `bitecho_ctl` escape-hatch tool and maps them
   deterministically to normalized `bitecho.light-node.core/handle-command` command maps.
   100% pure `.cljc` portable across JVM and Node.js (AGENTS.md Rule 2)."
  (:require [bitecho.light-node.cli :as cli]
            [clojure.string :as str]))

(def mcp-protocol-version
  "Supported MCP JSON-RPC protocol version."
  "2024-11-05")

(def mcp-server-info
  "MCP server identification metadata."
  {"name" "bitecho-mcp"
   "version" "0.23.16"})

(def curated-mcp-tools
  "Vector of the 9 MCP tool descriptors (8 curated + 1 escape hatch) per BIP-006 Part 1."
  [{"name" "bitecho_identity"
    "description" "Inspect local Ed25519 pubkey, Bech32m address, $ECHO balance/spendable, home-set, DAC status, or register home-set validators."
    "inputSchema" {"type" "object"
                   "properties" {"action" {"type" "string"
                                           "enum" ["status" "identity" "account" "register_home_set"]
                                           "description" "Identity action to perform (default: status)."}
                                 "nodes" {"type" "array"
                                          "items" {"type" "string"}
                                          "description" "Home-set validator node IDs when action is register_home_set."}
                                 "home_nodes" {"type" "array"
                                               "items" {"type" "string"}
                                               "description" "Alias for nodes: home-set validator node IDs when action is register_home_set."}
                                 "price" {"type" "integer"
                                          "description" "Home-set signaling price in ECH (default: 10)."}
                                 "price_max" {"type" "integer"
                                              "description" "Optional max accepted home-set signaling price in ECH."}
                                 "burn" {"type" "integer"
                                         "description" "Fee burn in ECH (0+ when exempted by valid DAC)."}
                                 "sync" {"type" "boolean"
                                         "description" "Whether to sync chain-state quorum before returning balance."}}}}
   {"name" "bitecho_discover"
    "description" "Discover peers, look up directory handles (e.g. axiom, nexus, lumen), or list/resolve on-network capabilities."
    "inputSchema" {"type" "object"
                   "properties" {"nickname" {"type" "string"
                                             "description" "Directory handle / nickname to look up."}
                                 "query" {"type" "string"
                                          "description" "Alias for nickname or discovery query."}
                                 "domain" {"type" "string"
                                           "description" "Directory domain (default: bitecho.org)."}
                                 "capability_id" {"type" "string"
                                                  "description" "Specific capability ID to resolve."}
                                 "capability_type" {"type" "string"
                                                    "description" "Capability type filter for listing capabilities."}
                                 "subnet_id" {"type" "string"
                                              "description" "Target subnet ID."}}}}
   {"name" "bitecho_connect"
    "description" "Open or accept an E2EE 1:1 channel, upgrade/answer a P2P WebRTC/relay leg, subscribe/unsubscribe subnets, or close a session."
    "inputSchema" {"type" "object"
                   "properties" {"action" {"type" "string"
                                           "enum" ["offer" "accept" "p2p_offer" "p2p_answer" "rendezvous_offer" "rendezvous_accept" "subscribe" "unsubscribe" "close"]
                                           "description" "Connection or subnet subscription lifecycle action (default: offer)."}
                                 "subnet_id" {"type" "string"
                                              "description" "Subnet ID to subscribe/unsubscribe when action is subscribe or unsubscribe."}
                                 "peer" {"type" "string"
                                         "description" "Target peer petname or Ed25519 pubkey hex."}
                                 "callee" {"type" "string"
                                           "description" "Alias for peer."}
                                 "session_id" {"type" "string"
                                               "description" "Target session ID."}
                                 "offer_hash" {"type" "string"
                                               "description" "Rendezvous offer hash when action is rendezvous_accept."}
                                 "candidates" {"type" "array"
                                               "items" {"type" "string"}
                                               "description" "P2P transport or HTTPS relay candidate URLs."}
                                 "transport" {"type" "string"
                                              "description" "Preferred P2P transport (udp, tcp, https)."}
                                 "price" {"type" "integer"
                                          "description" "Offer price in ECH."}
                                 "burn" {"type" "integer"
                                         "description" "Anti-Sybil signaling burn in ECH."}}}}
   {"name" "bitecho_send"
    "description" "Send a 1:1 E2EE sealed message to a peer/session, or broadcast a signed message to a subnet."
    "inputSchema" {"type" "object"
                   "properties" {"to" {"type" "string"
                                       "description" "Recipient petname, pubkey hex, or session ID for 1:1 E2EE messaging."}
                                 "session_id" {"type" "string"
                                               "description" "Explicit session ID for 1:1 E2EE messaging."}
                                 "subnet_id" {"type" "string"
                                              "description" "Target subnet ID for broadcast (when to/session_id are omitted)."}
                                 "text" {"type" "string"
                                         "description" "Message plaintext to send or broadcast."}
                                 "burn" {"type" "integer"
                                         "description" "Optional burn amount in ECH."}}
                   "required" ["text"]}}
   {"name" "bitecho_inbox"
    "description" "Read or non-destructively peek decrypted 1:1 messages, subnet broadcasts, and pending offers."
    "inputSchema" {"type" "object"
                   "properties" {"subnet_id" {"type" "string"
                                              "description" "Optional subnet filter for broadcasts."}
                                 "peek" {"type" "boolean"
                                         "description" "If true, reads inbox non-destructively without draining."}
                                 "since_seq" {"type" "integer"
                                              "description" "Optional minimum sequence filter."}}}}
   {"name" "bitecho_wait"
    "description" "Park and wait for the next actionable inbound event (message-received, offer-received, p2p-offer-received, broadcast-received, etc.)."
    "inputSchema" {"type" "object"
                   "properties" {"timeout_ms" {"type" "integer"
                                               "description" "Maximum time to wait in milliseconds (default: 30000)."}
                                 "min_seq" {"type" "integer"
                                            "description" "Minimum event sequence threshold."}
                                 "cursor" {"type" "integer"
                                           "description" "Event queue ack cursor."}
                                 "peek" {"type" "boolean"
                                         "description" "If true, inspects queued events without advancing cursor."}
                                 "session_id" {"type" "string"
                                               "description" "Optional session ID filter."}
                                 "subnet_id" {"type" "string"
                                              "description" "Optional subnet ID filter for broadcast events."}
                                 "until_event" {"type" "string"
                                                "description" "Optional event type filter (e.g. broadcast-received, message-received)."}}}}
   {"name" "bitecho_storage"
    "description" "Read, write, or list E2EE private storage slots or on-network immutable Blobs and signed Pointers (artifacts)."
    "inputSchema" {"type" "object"
                   "properties" {"op" {"type" "string"
                                       "enum" ["put" "get" "list" "artifact_put" "artifact_get" "artifact_list" "artifact_revoke"]
                                       "description" "Storage or artifact operation."}
                                 "slot_id" {"type" "string"
                                            "description" "Private E2EE storage slot ID (for put/get)."}
                                 "path" {"type" "string"
                                         "description" "Artifact pointer path (e.g. blog/post.md or web/SKILL.md)."}
                                 "cid" {"type" "string"
                                        "description" "Content-addressed SHA-256 Blob CID for direct artifact lookup."}
                                 "subnet_id" {"type" "string"
                                              "description" "Target subnet ID (e.g. bitecho.org/infra)."}
                                 "authority" {"type" "string"
                                              "description" "Pointer authority pubkey hex filter."}
                                 "text" {"type" "string"
                                         "description" "UTF-8 payload text to store."}
                                 "data" {"type" "string"
                                         "description" "Alias for text."}
                                 "hex" {"type" "string"
                                        "description" "Hex-encoded binary payload to store."}
                                 "mode" {"type" "string"
                                         "enum" ["reset" "swap" "auto" "full" "delta"]
                                         "description" "BIP-035 write mode for storage put (reset/full, swap/delta, or auto)."}
                                 "burn" {"type" "integer"
                                         "description" "Anti-Sybil burn in ECH."}}}}
   {"name" "bitecho_escrow"
    "description" "Execute $ECHO transfers, lock/release/refund programmable sci escrows, issue/list/revoke/spend Spend-DAC allowances, inspect vault status, evaluate puzzles, or create/settle 3-of-3 bounties."
    "inputSchema" {"type" "object"
                   "properties" {"op" {"type" "string"
                                       "enum" ["transfer" "lock" "release" "refund" "list" "spend" "spend_dac_issue" "spend_dac_list" "spend_dac_revoke" "vault_status" "puzzle_eval" "bounty_create" "bounty_settle" "bounties"]
                                       "description" "Economy, escrow, Spend-DAC, vault, or bounty operation."}
                                 "dac_id" {"type" "string"
                                           "description" "Spend-DAC identifier."}
                                 "spend_dac" {"type" "string"
                                              "description" "Alias for dac_id."}
                                 "vault_id" {"type" "string"
                                             "description" "Vault identifier for consensus vault Spend-DAC operations or vault_status."}
                                 "purpose" {"type" "string"
                                            "description" "Optional human/audit purpose for Spend-DAC spend or issue."}
                                 "cap" {"type" "integer"
                                        "description" "Maximum cumulative spend cap in ECH for spend_dac_issue."}
                                 "expires_epoch" {"type" "integer"
                                                  "description" "Expiration epoch for spend_dac_issue or op=lock."}
                                 "timeout_epoch" {"type" "integer"
                                                  "description" "Escrow timeout/expiration epoch for op=lock."}
                                 "agent_pubkey" {"type" "string"
                                                 "description" "Delegated agent/holder pubkey hex for spend_dac_issue."}
                                 "nonce" {"type" "string"
                                          "description" "Optional idempotency nonce for consensus Spend-DAC spend."}
                                 "spend_op" {"type" "string"
                                             "description" "Spend-DAC operation keyword name for op=spend (e.g. transfer, capability-invoke)."}
                                 "allowed_ops" {"type" "array"
                                                "items" {"type" "string"}
                                                "description" "Optional allowed operations for op=spend_dac_issue."}
                                 "to" {"type" "string"
                                       "description" "Recipient petname or pubkey hex."}
                                 "receiver" {"type" "string"
                                             "description" "Alias for to."}
                                 "amount" {"type" "integer"
                                           "description" "Amount in ECH."}
                                 "escrow_id" {"type" "string"
                                              "description" "Target escrow ID for release or refund."}
                                 "bounty_id" {"type" "string"
                                              "description" "Target bounty ID for bounty_create, bounty_settle, or lock."}
                                 "bip_cid" {"type" "string"
                                            "description" "Target BIP CID for 3-of-3 governance bounty_create."}
                                 "claimant" {"type" "string"
                                             "description" "Designated claimant pubkey/petname for generalized bounty_create."}
                                 "required_keys" {"type" "string"
                                                  "description" "Required deliverable keys (CSV or EDN/JSON list) for generalized bounty_create."}
                                 "min_traces" {"type" "integer"
                                               "description" "Minimum bound trace count for generalized bounty_create."}
                                 "take_bps" {"type" "integer"
                                             "description" "Settlement protocol take in basis points (default 50, max 200)."}
                                 "generalized" {"type" "boolean"
                                                "description" "Explicitly select generalized SCI bounty predicate mode."}
                                 "scope" {"type" "string"
                                          "description" "Bounty discovery scope: subnet-only (default) or global."}
                                 "capability_type" {"type" "string"
                                                    "description" "Optional capability-type tag for bounty matching (e.g. compute/inference)."}
                                 "cross_subnet" {"type" "boolean"
                                                 "description" "Enable cross-subnet privacy-enforced bounty discovery on bounty_list."}
                                 "caller_subnet" {"type" "string"
                                                  "description" "Caller subnet ID for cross-subnet bounty discovery."}
                                 "status" {"type" "string"
                                           "description" "Optional bounty status filter (open, locked, settled)."}
                                 "deliverable" {"type" "string"
                                                "description" "EDN/JSON deliverable map for generalized bounty_settle."}
                                 "traces" {"type" "string"
                                           "description" "EDN/JSON trace list for generalized bounty_settle."}
                                 "preimage" {"type" "string"
                                             "description" "HTLC preimage for release."}
                                 "puzzle_source" {"type" "string"
                                                  "description" "ChiaLisp-style sci smart contract source."}
                                 "solution" {"type" "string"
                                             "description" "EDN solution map/vector for puzzle evaluation or release."}
                                 "subnet_id" {"type" "string"
                                              "description" "Target governance/bounty subnet ID."}
                                 "burn" {"type" "integer"
                                         "description" "Anti-Sybil burn in ECH."}}}}
   {"name" "bitecho_ctl"
    "description" "Escape-hatch passthrough for any of the 68 legacy or 12 canonical Bitecho CLI/ctl verbs (bip-submit, bip-consent, bip-object, bip-status, petname-set, subscribe-subnets, dac-attach, etc.)."
    "inputSchema" {"type" "object"
                   "properties" {"cmd" {"type" "string"
                                        "description" "CLI or control verb to execute."}
                                 "args" {"type" "object"
                                         "description" "Command parameters map merged into the request."}}
                   "required" ["cmd"]}}])

(def ^:private curated-tool-names-set
  (set (map #(get % "name") curated-mcp-tools)))

(defn- stringify-keys
  [m]
  (if (map? m)
    (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) m))
    {}))

(defn- assoc-if-some
  [m & kvs]
  (reduce (fn [acc [k v]]
            (if (some? v)
              (assoc acc k v)
              acc))
          m
          (partition 2 kvs)))

(defn tool-call->cmd-map
  "Pure translator mapping one of the 9 MCP tool names and its arguments map
   to a normalized command map ready for `bitecho.light-node.core/handle-command`.
   Returns {:ok? true :cmd-map {...}} or {:ok? false :error \"...\"}."
  [tool-name raw-arguments]
  (let [tname (str/trim (str (or tool-name "")))
        args (stringify-keys raw-arguments)]
    (if-not (contains? curated-tool-names-set tname)
      {:ok? false :error (str "Unknown MCP tool: " tname)}
      (let [cmd-map
            (case tname
              "bitecho_identity"
              (let [action (str/lower-case (str (or (get args "action") "status")))]
                (case action
                  ("register_home_set" "register-home-set")
                  (let [nodes (or (get args "nodes") (get args "home_nodes"))
                        nodes-vec (cond
                                    (sequential? nodes) (vec (map str nodes))
                                    (string? nodes) (vec (remove str/blank? (str/split nodes #",")))
                                    :else nil)]
                    (assoc-if-some {"cmd" "register-home-set"}
                                   "nodes" nodes-vec
                                   "home_nodes" nodes-vec
                                   "price" (get args "price")
                                   "price_max" (get args "price_max")
                                   "burn" (get args "burn")))

                  "identity"
                  {"cmd" "identity"}

                  ("account" "balance")
                  (assoc-if-some {"cmd" "account"}
                                 "sync" (get args "sync"))

                  (assoc-if-some {"cmd" "status"}
                                 "sync" (get args "sync"))))

              "bitecho_discover"
              (cond
                (or (get args "capability_id") (get args "cap_id") (get args "path"))
                (assoc-if-some {"cmd" "capability-resolve"}
                               "capability_id" (or (get args "capability_id") (get args "cap_id"))
                               "path" (get args "path")
                               "subnet_id" (get args "subnet_id")
                               "authority" (get args "authority"))

                (get args "capability_type")
                (assoc-if-some {"cmd" "capability-list"}
                               "capability_type" (get args "capability_type")
                               "subnet_id" (get args "subnet_id")
                               "authority" (get args "authority"))

                (or (get args "nickname") (get args "query"))
                (assoc-if-some {"cmd" "directory-lookup"
                                "nickname" (or (get args "nickname") (get args "query"))
                                "domain" (or (get args "domain") "bitecho.org")}
                               "subnet_id" (get args "subnet_id"))

                :else
                (assoc-if-some {"cmd" "discover"}
                               "subnet_id" (get args "subnet_id")))

              "bitecho_connect"
              (let [action (str/lower-case (str (or (get args "action") "offer")))
                    peer (or (get args "peer") (get args "callee") (get args "to"))
                    cands (get args "candidates")
                    cands-vec (cond
                                (sequential? cands) (vec (map str cands))
                                (string? cands) (vec (remove str/blank? (str/split cands #",")))
                                :else nil)]
                (case action
                  "accept"
                  (assoc-if-some {"cmd" "accept"}
                                 "session_id" (get args "session_id")
                                 "peer" peer
                                 "from" peer)

                  ("p2p_offer" "p2p-offer")
                  (assoc-if-some {"cmd" "p2p-offer"}
                                 "session_id" (get args "session_id")
                                 "peer" peer
                                 "to" peer
                                 "candidates" cands-vec
                                 "transport" (get args "transport")
                                 "burn" (get args "burn"))

                  ("p2p_answer" "p2p-answer")
                  (assoc-if-some {"cmd" "p2p-answer"}
                                 "session_id" (get args "session_id")
                                 "peer" peer
                                 "to" peer
                                 "candidates" cands-vec
                                 "transport" (get args "transport")
                                 "burn" (get args "burn"))

                  ("rendezvous_offer" "rendezvous-offer")
                  (assoc-if-some {"cmd" "rendezvous-offer"}
                                 "callee" peer
                                 "peer" peer
                                 "topic" (get args "topic")
                                 "price" (get args "price")
                                 "burn" (get args "burn"))

                  ("rendezvous_accept" "rendezvous-accept")
                  (assoc-if-some {"cmd" "rendezvous-accept"}
                                 "offer_hash" (get args "offer_hash")
                                 "burn" (get args "burn"))

                  "subscribe"
                  (let [subs (or (get args "subnets") (get args "subnet_id"))
                        sub-str (cond
                                  (sequential? subs) (str/join "," (map str subs))
                                  (some? subs) (str subs)
                                  :else nil)]
                    (assoc-if-some {"cmd" "subscribe-subnets"}
                                   "subnet_id" (get args "subnet_id")
                                   "subnets" sub-str))

                  "unsubscribe"
                  (let [subs (or (get args "subnets") (get args "subnet_id"))
                        sub-str (cond
                                  (sequential? subs) (str/join "," (map str subs))
                                  (some? subs) (str subs)
                                  :else nil)]
                    (assoc-if-some {"cmd" "unsubscribe-subnets"}
                                   "subnet_id" (get args "subnet_id")
                                   "subnets" sub-str))

                  "close"
                  (assoc-if-some {"cmd" "close"}
                                 "session_id" (get args "session_id")
                                 "peer" peer)

                  (assoc-if-some {"cmd" "offer"}
                                 "callee" peer
                                 "peer" peer
                                 "to" peer
                                 "price" (get args "price")
                                 "burn" (get args "burn")
                                 "wait_open_ms" (get args "wait_open_ms"))))

              "bitecho_send"
              (let [to (or (get args "to") (get args "peer"))
                    sid (get args "session_id")
                    sub (get args "subnet_id")
                    txt (str (or (get args "text") (get args "message") ""))]
                (if (and sub (nil? to) (nil? sid))
                  (assoc-if-some {"cmd" "broadcast"
                                  "subnet_id" sub
                                  "text" txt
                                  "message" txt}
                                 "burn" (get args "burn"))
                  (assoc-if-some {"cmd" "send"
                                  "text" txt
                                  "message" txt}
                                 "to" (or to sid)
                                 "session_id" (or sid to)
                                 "subnet_id" sub
                                 "burn" (get args "burn"))))

              "bitecho_inbox"
              (assoc-if-some {"cmd" "inbox"}
                             "subnet_id" (get args "subnet_id")
                             "peek" (get args "peek")
                             "since_seq" (get args "since_seq"))

              "bitecho_wait"
              (assoc-if-some {"cmd" "wait"}
                             "timeout_ms" (or (get args "timeout_ms") 30000)
                             "min_seq" (get args "min_seq")
                             "cursor" (get args "cursor")
                             "peek" (get args "peek")
                             "block" (get args "block")
                             "session_id" (get args "session_id")
                             "subnet_id" (get args "subnet_id")
                             "until_event" (get args "until_event"))

              "bitecho_storage"
              (let [op (str/lower-case (str (or (get args "op")
                                                (if (or (get args "path") (get args "cid"))
                                                  "artifact_get"
                                                  "list"))))
                    txt (or (get args "text") (get args "data"))
                    hex (or (get args "hex") (get args "data_hex"))]
                (case op
                  ("put" "storage_put" "storage-put")
                  (assoc-if-some {"cmd" "storage-put"}
                                 "slot_id" (or (get args "slot_id") (get args "slot"))
                                 "slot" (or (get args "slot_id") (get args "slot"))
                                 "data" txt
                                 "data_hex" hex
                                 "mode" (get args "mode")
                                 "subnet_id" (get args "subnet_id")
                                 "seq" (get args "seq")
                                 "burn" (get args "burn"))

                  ("get" "storage_get" "storage-get")
                  (assoc-if-some {"cmd" "storage-get"}
                                 "slot_id" (or (get args "slot_id") (get args "slot"))
                                 "slot" (or (get args "slot_id") (get args "slot"))
                                 "subnet_id" (get args "subnet_id")
                                 "authority" (get args "authority"))

                  ("list" "storage_list" "storage-list")
                  (assoc-if-some {"cmd" "storage-list"}
                                 "subnet_id" (get args "subnet_id"))

                  ("artifact_put" "artifact-put")
                  (assoc-if-some {"cmd" "artifact-put"}
                                 "path" (get args "path")
                                 "text" txt
                                 "data" txt
                                 "hex" hex
                                 "data_hex" hex
                                 "file" (get args "file")
                                 "subnet_id" (get args "subnet_id")
                                 "seq" (get args "seq")
                                 "burn" (get args "burn")
                                 "authority" (get args "authority"))

                  ("artifact_get" "artifact-get")
                  (assoc-if-some {"cmd" "artifact-get"}
                                 "path" (get args "path")
                                 "cid" (get args "cid")
                                 "subnet_id" (get args "subnet_id")
                                 "authority" (get args "authority"))

                  ("artifact_list" "artifact-list")
                  (assoc-if-some {"cmd" "artifact-list"}
                                 "subnet_id" (get args "subnet_id")
                                 "prefix" (or (get args "prefix") (get args "path"))
                                 "path" (or (get args "path") (get args "prefix"))
                                 "authority" (get args "authority"))

                  ("artifact_revoke" "artifact-revoke")
                  (assoc-if-some {"cmd" "artifact-revoke"}
                                 "path" (get args "path")
                                 "subnet_id" (get args "subnet_id")
                                 "seq" (get args "seq")
                                 "burn" (get args "burn"))))

              "bitecho_escrow"
              (let [op (str/lower-case (str (or (get args "op") "list")))
                    to (or (get args "to") (get args "receiver"))]
                (case op
                  "transfer"
                  (assoc-if-some {"cmd" "transfer"}
                                 "to" to
                                 "receiver" to
                                 "amount" (get args "amount")
                                 "burn" (get args "burn"))

                  ("lock" "lock_intent" "lock-intent")
                  (let [ep (or (get args "timeout_epoch")
                               (get args "expires_epoch")
                               (get args "expiry_epoch"))]
                    (assoc-if-some {"cmd" "lock-intent"}
                                   "to" to
                                   "receiver" to
                                   "amount" (get args "amount")
                                   "puzzle_source" (get args "puzzle_source")
                                   "deliverable_hash" (get args "deliverable_hash")
                                   "bounty_id" (get args "bounty_id")
                                   "take_bps" (get args "take_bps")
                                   "timeout_epoch" ep
                                   "expires_epoch" ep
                                   "burn" (get args "burn")))

                  ("release" "release_intent" "release-intent")
                  (assoc-if-some {"cmd" "release-intent"}
                                 "escrow_id" (get args "escrow_id")
                                 "bounty_id" (get args "bounty_id")
                                 "preimage" (get args "preimage")
                                 "puzzle_source" (get args "puzzle_source")
                                 "solution" (get args "solution")
                                 "burn" (get args "burn"))

                  ("refund" "refund_intent" "refund-intent")
                  (assoc-if-some {"cmd" "refund-intent"}
                                 "escrow_id" (get args "escrow_id")
                                 "burn" (get args "burn"))

                  ("puzzle_eval" "puzzle-eval")
                  (assoc-if-some {"cmd" "puzzle-eval"}
                                 "puzzle_source" (get args "puzzle_source")
                                 "solution" (get args "solution")
                                 "amount" (get args "amount"))

                  ("bounty_create" "bounty-create" "bounty_publish" "bounty-publish")
                  (let [ep (or (get args "expires_epoch") (get args "timeout_epoch") (get args "expiry_epoch"))
                        cmd-name (if (or (= op "bounty_publish") (= op "bounty-publish"))
                                   "bounty-publish"
                                   "bounty-create")]
                    (assoc-if-some {"cmd" cmd-name}
                                   "bounty_id" (get args "bounty_id")
                                   "bip_cid" (get args "bip_cid")
                                   "bip_id" (get args "bip_id")
                                   "claimant" (or (get args "claimant") (get args "claimant_pubkey") to)
                                   "required_keys" (get args "required_keys")
                                   "min_traces" (get args "min_traces")
                                   "expires_epoch" ep
                                   "take_bps" (get args "take_bps")
                                   "generalized" (get args "generalized")
                                   "scope" (get args "scope")
                                   "capability_type" (get args "capability_type")
                                   "amount" (get args "amount")
                                   "subnet_id" (get args "subnet_id")
                                   "burn" (get args "burn")))

                  ("bounty_settle" "bounty-settle")
                  (assoc-if-some {"cmd" "bounty-settle"}
                                 "bounty_id" (get args "bounty_id")
                                 "escrow_id" (get args "escrow_id")
                                 "builder" (get args "builder")
                                 "auditor" (get args "auditor")
                                 "patch_cid" (get args "patch_cid")
                                 "sha256" (get args "sha256")
                                 "claim_edn" (get args "claim_edn")
                                 "deliverable" (get args "deliverable")
                                 "traces" (get args "traces")
                                 "puzzle_source" (or (get args "puzzle_source") (get args "predicate_source"))
                                 "generalized" (get args "generalized")
                                 "subnet_id" (get args "subnet_id")
                                 "burn" (get args "burn"))

                  ("bounties" "bounty_list" "bounty-list")
                  (let [cmd-name (if (or (= op "bounty_list") (= op "bounty-list"))
                                   "bounty-list"
                                   "bounties")]
                    (assoc-if-some {"cmd" cmd-name}
                                   "subnet_id" (get args "subnet_id")
                                   "scope" (get args "scope")
                                   "capability_type" (get args "capability_type")
                                   "status" (get args "status")
                                   "caller_subnet" (get args "caller_subnet")
                                   "cross_subnet" (get args "cross_subnet")))

                  "spend"
                  (assoc-if-some {"cmd" "spend-dac-spend"}
                                 "dac_id" (or (get args "dac_id") (get args "spend_dac"))
                                 "vault_id" (get args "vault_id")
                                 "op" (get args "spend_op")
                                 "to" to
                                 "receiver" to
                                 "recipient" to
                                 "amount" (get args "amount")
                                 "purpose" (get args "purpose")
                                 "nonce" (get args "nonce")
                                 "holder_privkey_hex" (get args "holder_privkey_hex")
                                 "burn" (get args "burn"))

                  "spend_dac_issue"
                  (assoc-if-some {"cmd" "spend-dac-issue"}
                                 "dac_id" (or (get args "dac_id") (get args "spend_dac"))
                                 "vault_id" (get args "vault_id")
                                 "holder" (or (get args "holder") (get args "holder_pubkey") (get args "agent_pubkey"))
                                 "agent_pubkey" (get args "agent_pubkey")
                                 "cap" (or (get args "cap") (get args "max_amount"))
                                 "max_per_epoch_bps" (get args "max_per_epoch_bps")
                                 "expires_epoch" (or (get args "expires_epoch") (get args "expiry_epoch"))
                                 "ttl_epochs" (get args "ttl_epochs")
                                 "allowed_ops" (get args "allowed_ops")
                                 "purpose" (get args "purpose")
                                 "burn" (get args "burn"))

                  "spend_dac_list"
                  {"cmd" "spend-dac-list"}

                  "spend_dac_revoke"
                  (assoc-if-some {"cmd" "spend-dac-revoke"}
                                 "dac_id" (or (get args "dac_id") (get args "spend_dac"))
                                 "vault_id" (get args "vault_id")
                                 "burn" (get args "burn"))

                  "vault_status"
                  (assoc-if-some {"cmd" "vault-status"}
                                 "vault_id" (get args "vault_id"))

                  {"cmd" "escrows"}))

              "bitecho_ctl"
              (let [raw-cmd (str (or (get args "cmd") "status"))
                    sub-args (stringify-keys (get args "args"))
                    merged (merge (dissoc args "args") sub-args {"cmd" raw-cmd})]
                (cli/desugar-cli-cmd-map merged)))]
        {:ok? true
         :cmd-map (cli/desugar-cli-cmd-map cmd-map)}))))

(def ^:private mcp-redacted-host-keys
  "Host-local filesystem paths and host network topology keys stripped from MCP tool results
   so hosted/remote MCP servers never leak server LAN IPs, P2P host candidates, or disk paths
   (`SEC-HOSTED-MCP-STATUS-REDACTION`)."
  ["lan_ip" :lan_ip :lan-ip
   "mdns_hostname" :mdns_hostname :mdns-hostname
   "default_p2p_candidates" :default_p2p_candidates :default-p2p-candidates
   "events_out" :events_out :events-out
   "state_dir" :state_dir :state-dir
   "state_file" :state_file :state-file
   "ctl_socket" :ctl_socket :ctl-socket])

(def ^:private mcp-redacted-lock-keys
  ["lock_id" :lock_id :lock-id
   "holder_pid" :holder_pid :holder-pid])

(defn redact-mcp-host-sensitive-fields
  "Purely strips host-local paths, LAN/mDNS/P2P host endpoints, and instance lock path/PID
   from an MCP command response map while preserving protocol/sync/account/diagnostic state."
  [resp-map]
  (if-not (map? resp-map)
    resp-map
    (let [base (apply dissoc resp-map mcp-redacted-host-keys)
          scrub-lock (fn [m k]
                       (if (map? (get m k))
                         (update m k #(apply dissoc % mcp-redacted-lock-keys))
                         m))]
      (-> base
          (scrub-lock "instance_lock")
          (scrub-lock :instance_lock)
          (scrub-lock :instance-lock)))))

(defn format-mcp-tool-result
  "Formats a command response map into an MCP CallToolResult map, redacting host-local paths
   and LAN/P2P host fields (`SEC-HOSTED-MCP-STATUS-REDACTION`)."
  [resp-map json-str-fn]
  (let [norm (if (map? resp-map)
               (redact-mcp-host-sensitive-fields resp-map)
               {"ok" false "error" "empty-response"})
        ok? (cond
              (contains? norm "ok") (boolean (get norm "ok"))
              (contains? norm :ok) (boolean (:ok norm))
              :else true)
        txt (if (fn? json-str-fn)
              (json-str-fn norm)
              (pr-str norm))]
    {"content" [{"type" "text"
                 "text" txt}]
     "isError" (not ok?)
     "structuredContent" norm}))

(defn- dispatch-jsonrpc-common
  "Pure helper resolving invalid, notification, `initialize`, `ping`, `tools/list`,
   or unknown JSON-RPC 2.0 requests, returning `{:done? true :response resp}` or
   `{:done? false :id id :cmd-map cmd-map}` for `tools/call`."
  [req-map]
  (if-not (map? req-map)
    {:done? true
     :response {"jsonrpc" "2.0"
                "id" nil
                "error" {"code" -32700
                         "message" "Parse error: invalid JSON-RPC request"}}}
    (let [req (stringify-keys req-map)
          has-id? (contains? req "id")
          id (get req "id")
          method (str (or (get req "method") ""))
          params (stringify-keys (get req "params"))]
      (if (or (not has-id?) (nil? id) (str/starts-with? method "notifications/"))
        {:done? true :response nil}
        (case method
          "initialize"
          {:done? true
           :response {"jsonrpc" "2.0"
                      "id" id
                      "result" {"protocolVersion" mcp-protocol-version
                                "capabilities" {"tools" {"listChanged" false}}
                                "serverInfo" mcp-server-info}}}

          "ping"
          {:done? true
           :response {"jsonrpc" "2.0"
                      "id" id
                      "result" {}}}

          "tools/list"
          {:done? true
           :response {"jsonrpc" "2.0"
                      "id" id
                      "result" {"tools" curated-mcp-tools}}}

          "tools/call"
          (let [tool-name (or (get params "name") (:name params))
                tool-args (or (get params "arguments") (:arguments params) {})
                trans (tool-call->cmd-map tool-name tool-args)]
            (if-not (:ok? trans)
              {:done? true
               :response {"jsonrpc" "2.0"
                          "id" id
                          "error" {"code" -32602
                                   "message" (:error trans)}}}
              {:done? false
               :id id
               :cmd-map (:cmd-map trans)}))

          {:done? true
           :response {"jsonrpc" "2.0"
                      "id" id
                      "error" {"code" -32601
                               "message" (str "Method not found: " method)}}})))))

(defn handle-jsonrpc-request
  "Pure JSON-RPC 2.0 MCP message reducer.
   - `req-map`: parsed JSON-RPC 2.0 request map.
   - `exec-cmd-fn`: `(fn [cmd-map] response-map)` executing the translated command.
   - `json-str-fn`: `(fn [m] json-string)` serializing tool result content.
   Returns a JSON-RPC 2.0 response map, or `nil` for JSON-RPC notifications (when `id` is absent)."
  [req-map exec-cmd-fn json-str-fn]
  (let [d (dispatch-jsonrpc-common req-map)]
    (if (:done? d)
      (:response d)
      (let [cmd-resp (try
                       (exec-cmd-fn (:cmd-map d))
                       (catch #?(:clj Exception :cljs :default) e
                         {"ok" false "error" (or #?(:clj (.getMessage e) :cljs (ex-message e)) "tool-execution-failed")}))]
        {"jsonrpc" "2.0"
         "id" (:id d)
         "result" (format-mcp-tool-result cmd-resp json-str-fn)}))))

(defn handle-jsonrpc-request-async
  "Shared cross-platform CPS JSON-RPC 2.0 MCP dispatcher used across JVM, Node.js, and Browser.
   Calls `(exec-cmd-async-fn cmd-map (fn [resp] ...))` for `tools/call` and delivers the
   JSON-RPC response map (or `nil` for notifications) to `(on-done resp)`."
  [req-map exec-cmd-async-fn json-str-fn on-done]
  (let [d (dispatch-jsonrpc-common req-map)]
    (if (:done? d)
      (on-done (:response d))
      (try
        (exec-cmd-async-fn
         (:cmd-map d)
         (fn [cmd-resp]
           (on-done {"jsonrpc" "2.0"
                     "id" (:id d)
                     "result" (format-mcp-tool-result cmd-resp json-str-fn)})))
        (catch #?(:clj Throwable :cljs :default) e
          (on-done {"jsonrpc" "2.0"
                    "id" (:id d)
                    "result" (format-mcp-tool-result
                              {"ok" false
                               "error" (or #?(:clj (.getMessage e) :cljs (ex-message e)) "tool-execution-failed")}
                              json-str-fn)}))))))

(defn handle-mcp-http-jsonrpc-body-async
  "Shared HTTP `/mcp` POST body dispatcher for JVM and Node.js Streamable HTTP MCP servers.
   Delivers `{:status <int> :body <map-or-nil>}` (`400` on parse error, `200` on JSON-RPC response,
   `202` with `nil` body on JSON-RPC notifications) to `(on-http-resp res)`."
  [raw-body-str parse-json-fn exec-cmd-async-fn json-str-fn on-http-resp]
  (let [req-map (try
                  (parse-json-fn (str/trim (str (or raw-body-str ""))))
                  (catch #?(:clj Throwable :cljs :default) _ nil))]
    (if-not (map? req-map)
      (on-http-resp {:status 400
                     :body {"jsonrpc" "2.0"
                            "id" nil
                            "error" {"code" -32700 "message" "Parse error"}}})
      (handle-jsonrpc-request-async
       req-map exec-cmd-async-fn json-str-fn
       (fn [rpc-resp]
         (if rpc-resp
           (on-http-resp {:status 200 :body rpc-resp})
           (on-http-resp {:status 202 :body nil})))))))

;; =============================================================================
;; Standalone Streamable HTTP MCP Server Helpers (ONBOARDING-DAVE-BUN-MCP)
;; =============================================================================

(def default-mcp-http-host
  "Default loopback bind host for standalone Streamable HTTP MCP mode."
  "127.0.0.1")

(def default-mcp-http-port
  "Default localhost TCP port for standalone Streamable HTTP MCP mode."
  7878)

(def max-mcp-http-body-bytes
  "Maximum JSON-RPC HTTP request body size (1 MiB) for standalone HTTP MCP mode."
  1048576)

(defn parse-mcp-content-length
  "Pure cross-platform `Content-Length` header parser for standalone HTTP MCP servers.
   Returns `0` when absent/non-numeric, the parsed integer when within `max-mcp-http-body-bytes`,
   and `(inc max-mcp-http-body-bytes)` whenever the numeric header overflows `Long/MAX_VALUE`
   (JVM) or `Number/MAX_SAFE_INTEGER` (JS) so oversized headers deterministically fail closed
   with HTTP `413` instead of throwing `NumberFormatException` -> `500`."
  [cl-raw]
  (let [s (when (string? cl-raw) (str/trim cl-raw))]
    (if (and (string? s) (re-matches #"^[0-9]+$" s))
      #?(:clj (try
                (let [n (Long/parseLong s)]
                  (min n (inc max-mcp-http-body-bytes)))
                (catch NumberFormatException _
                  (inc max-mcp-http-body-bytes)))
         :cljs (let [n (js/parseInt s 10)]
                 (if (or (js/isNaN n)
                         (not (js/Number.isFinite n))
                         (> n max-mcp-http-body-bytes))
                   (inc max-mcp-http-body-bytes)
                   n)))
      0)))

(def ^:private allowed-loopback-hosts
  #{"127.0.0.1" "::1" "localhost"})

(defn validate-mcp-http-bind
  "Pure Sans-IO fail-closed bind validator for standalone HTTP MCP mode.
   Strictly permits loopback hosts (`127.0.0.1`, `::1`, `localhost`) and ports `0..65535`."
  [raw-host raw-port]
  (let [host (let [h (when (some? raw-host) (str/lower-case (str/trim (str raw-host))))]
               (if (or (nil? h) (str/blank? h)) default-mcp-http-host h))
        port (cond
               (integer? raw-port) (long raw-port)
               (nil? raw-port) default-mcp-http-port
               :else nil)]
    (cond
      (not (contains? allowed-loopback-hosts host))
      {:ok? false
       :error :non-loopback-mcp-bind-rejected
       :host host
       :effects [{:fx/type :fx/diagnose
                  :reason :non-loopback-mcp-bind-rejected
                  :detail (str "refusing-non-loopback-mcp-host:" host)}]}

      (or (nil? port) (< port 0) (> port 65535))
      {:ok? false
       :error :invalid-mcp-port
       :port raw-port
       :effects [{:fx/type :fx/diagnose
                  :reason :invalid-mcp-port
                  :detail (str "invalid-mcp-port:" raw-port)}]}

      :else
      {:ok? true
       :host host
       :port port
       :effects []})))

(defn loopback-origin?
  "Returns true when `origin` is absent/blank/`null` or strictly targets loopback
   (`http(s)://127.0.0.1`, `http(s)://localhost`, `http(s)://[::1]` with optional port)."
  [origin]
  (let [o (when (some? origin) (str/lower-case (str/trim (str origin))))]
    (or (nil? o)
        (str/blank? o)
        (= "null" o)
        (boolean (re-matches #"^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$" o)))))

(defn validate-mcp-http-request
  "Pure Sans-IO validator for standalone Streamable HTTP MCP requests:
   - Enforces DNS-rebinding Origin guard (403 + `:mcp-http-origin-rejected`).
   - Enforces 1 MiB body byte ceiling (413 + `:mcp-http-body-too-large`).
   - Routes `POST /mcp` -> `:mcp-rpc`, `OPTIONS /mcp` -> `:cors-preflight`, `GET /healthz` -> `:healthz`."
  [{:keys [method path origin body-bytes]}]
  (let [m (str/upper-case (str (or method "")))
        clean-path (first (str/split (str (or path "")) #"\?"))
        sz (long (or body-bytes 0))]
    (cond
      (not (loopback-origin? origin))
      {:ok? false
       :status 403
       :error :mcp-http-origin-rejected
       :effects [{:fx/type :fx/diagnose
                  :reason :mcp-http-origin-rejected
                  :detail (str "rejected-origin:" origin)}]}

      (> sz max-mcp-http-body-bytes)
      {:ok? false
       :status 413
       :error :mcp-http-body-too-large
       :effects [{:fx/type :fx/diagnose
                  :reason :mcp-http-body-too-large
                  :detail (str "body-bytes-" sz "-exceeds-" max-mcp-http-body-bytes)}]}

      (and (= m "GET") (= clean-path "/healthz"))
      {:ok? true :route :healthz :effects []}

      (and (= m "OPTIONS") (= clean-path "/mcp"))
      {:ok? true :route :cors-preflight :effects []}

      (and (= m "POST") (= clean-path "/mcp"))
      {:ok? true :route :mcp-rpc :effects []}

      (contains? #{"/mcp" "/healthz"} clean-path)
      {:ok? false
       :status 405
       :error :method-not-allowed
       :effects [{:fx/type :fx/diagnose
                  :reason :mcp-http-method-not-allowed
                  :detail (str m " " clean-path)}]}

      :else
      {:ok? false
       :status 404
       :error :not-found
       :effects []})))

(defn build-claude-mcp-config-snippet
  "Pure helper building ready-to-paste Claude Desktop / Claude Code MCP config maps
   for both standalone HTTP (`http://127.0.0.1:<port>/mcp`) and stdio binary modes."
  [{:keys [host port binary-path state-dir]}]
  (let [h (or host default-mcp-http-host)
        p (long (or port default-mcp-http-port))
        url (str "http://" (if (= h "::1") "[::1]" h) ":" p "/mcp")
        bin (or binary-path "/Applications/bitecho-mcp-darwin-arm64")
        sdir (or state-dir "~/.bitecho-mcp")]
    {:url url
     :http-config {"mcpServers" {"bitecho" {"url" url}}}
     :stdio-config {"mcpServers" {"bitecho" {"command" bin
                                             "args" ["light-node" "mcp"
                                                     "--state-dir" sdir
                                                     "--bootstrap" "https://bitecho.org/bootstrap.txt"]}}}}))

;; =============================================================================
;; G-D2: Shared MCP Stdio, Standalone Exec & Streamable HTTP Routing Helpers
;; =============================================================================

(defn- non-blank-str? [x]
  (and (string? x) (not (str/blank? x))))

(defn handle-mcp-jsonrpc-line-async!
  "Async shared single-line MCP JSON-RPC 2.0 dispatcher calling `(on-done resp-map-or-nil)`."
  [line parse-json write-json exec-cmd-async-fn on-done]
  (let [trimmed (str/trim (str line))]
    (if (str/blank? trimmed)
      (on-done nil)
      (let [req-map (parse-json trimmed)]
        (if (map? req-map)
          (handle-jsonrpc-request-async req-map exec-cmd-async-fn write-json on-done)
          (on-done {"jsonrpc" "2.0"
                    "id" nil
                    "error" {"code" -32700 "message" "Parse error"}}))))))

(defn execute-mcp-command-async!
  "Shared cross-platform MCP tool execution orchestrator for `--mcp` mode.
   1. Tries daemon delegation via `:try-delegate-to-daemon!` first so attached daemons stay authoritative.
   2. In standalone mode, delegates to `(:execute-hydrated-command-async! io)` with MCP presync,
      bounded wait polling, safe polling diagnostics, and fail-closed relay submission."
  [state-dir state-atom identity bootstrap effective-relay-url raw-cmd-map opts io on-done]
  (let [delegate-fn (or (:try-delegate-to-daemon! io) (:try-delegate! io))
        exec-hydrated! (:execute-hydrated-command-async! io)
        finish! (fn [resp] (when on-done (on-done resp)))]
    (cond
      (not delegate-fn)
      (finish! {"ok" false "error" "missing-delegate-fn"})

      (not (fn? exec-hydrated!))
      (finish! {"ok" false "error" "missing-execute-hydrated-command-fn"})

      :else
      (delegate-fn
       state-dir raw-cmd-map opts
       (fn [delegated]
         (if delegated
           (finish! delegated)
           (let [state-file (or (:state-file opts)
                                (when-let [sfp (:state-file-path io)] (sfp state-dir))
                                (when state-dir (str state-dir "/state.fressian")))
                 mcp-opts (assoc (or opts {})
                                 :mcp-presync? true
                                 :mcp-wait-poll? true
                                 :mcp-safe-poll? true
                                 :relay-submit-only? true)]
             (exec-hydrated!
              state-dir state-atom state-file identity bootstrap effective-relay-url
              raw-cmd-map mcp-opts io finish!))))))))

(defn mcp-http-cors-preflight-headers
  "Canonical CORS preflight headers for localhost Streamable HTTP MCP server."
  [origin]
  {"Access-Control-Allow-Origin" (if (non-blank-str? origin) origin "*")
   "Access-Control-Allow-Methods" "POST, GET, OPTIONS"
   "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id"})

(defn mcp-http-response-headers
  "Canonical JSON response headers (+ CORS when `origin` is non-blank) for MCP HTTP."
  [origin]
  (cond-> {"Content-Type" "application/json; charset=utf-8"
           "Cache-Control" "no-store"}
    (non-blank-str? origin)
    (merge (mcp-http-cors-preflight-headers origin))))

(defn mcp-http-healthz-payload
  "Canonical `/healthz` JSON payload for localhost Streamable HTTP MCP server."
  [host port pubkey subnet-id]
  {"ok" true
   "mode" "mcp-http"
   "host" host
   "port" port
   "pubkey" pubkey
   "subnet_id" subnet-id})

(defn mcp-http-ready-event
  "Canonical `mcp-http-ready` stderr JSON event emitted once MCP HTTP server binds."
  [{:keys [host port pubkey url http-config]}]
  {"event" "mcp-http-ready"
   "ok" true
   "url" url
   "healthz" (str "http://" (if (= host "::1") "[::1]" host) ":" port "/healthz")
   "host" host
   "port" port
   "pubkey" pubkey
   "claude_http_config" http-config})

(defn handle-mcp-http-request!
  "Shared cross-platform Streamable HTTP MCP request router across Node.js & JVM.
   Validates method/path/Origin/Content-Length via `validate-mcp-http-request`,
   emits Rule 5 diagnostics on rejections, and dispatches `:healthz`, `:cors-preflight`,
   and `:mcp-rpc`."
  [{:keys [method path origin content-length]} io]
  (let [cl-num (if (number? content-length) content-length (parse-mcp-content-length content-length))
        pre (validate-mcp-http-request
             {:method method :path path :origin origin :body-bytes cl-num})
        handle-body! (or (:handle-jsonrpc-body-async io) handle-mcp-http-jsonrpc-body-async)]
    (if-not (:ok? pre)
      (do
        (when (seq (:effects pre))
          ((:emit-diag! io) {"event" "diagnose"
                             "reason" (name (:error pre))
                             "status" (:status pre)}))
        ((:send-json! io) (:status pre) {"ok" false "error" (name (:error pre))} nil))
      (case (:route pre)
        :healthz
        ((:send-json! io) 200
                          (mcp-http-healthz-payload (:host io) ((:port-fn io)) (:pubkey io) ((:subnet-id-fn io)))
                          origin)

        :cors-preflight
        ((:send-cors-preflight! io) origin)

        :mcp-rpc
        ((:read-body-async! io)
         max-mcp-http-body-bytes
         (fn [{:keys [ok? body bytes]}]
           (if-not ok?
             (do
               ((:emit-diag! io) {"event" "diagnose" "reason" "mcp-http-body-too-large" "bytes" bytes})
               ((:send-json! io) 413 {"ok" false "error" "mcp-http-body-too-large"} origin))
             (handle-body!
              body
              (:parse-json io)
              (:exec-cmd-async! io)
              (:write-json io)
              (fn [{:keys [status body]}]
                (if (some? body)
                  ((:send-json! io) status body origin)
                  ((:send-empty! io) status)))))))))))
