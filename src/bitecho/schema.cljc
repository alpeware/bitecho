(ns bitecho.schema
  "BIP-048 Wave 1: Zero-dependency pure `.cljc` declarative verb/entity schema registry
   (`SC-1`, `SC-2`, `SC-4a`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand.
   - Strict fail-closed conformance on `:cli` / `:rpc` / `:mcp` / missing `:ingress`
     (returning `:missing`, `:invalid`, `:excess`, and self-correcting `:valid-flags` hints).
   - Open-world `:excess` preservation on versioned `:wire` envelopes (`N / N-1`).
   - Closed secret-key rejection on `:fx/persist` payloads (`:secret-persist-rejected`)."
  (:require [bitecho.bech32m :as bech32m]
            [bitecho.crypto.pqc :as pqc]
            [clojure.string :as str]))

(defn valid-cid64?
  "Returns true iff `x` is a 64-char lowercase/uppercase hex SHA-256 CID string."
  [x]
  (boolean (and (string? x) (re-matches #"^[0-9a-fA-F]{64}$" x))))

(defn valid-principal?
  "Returns true iff `x` is a checksum-verified `echp1...`/`ech1...` principal or valid 64/88-hex Ed25519 key."
  [x]
  (boolean
   (when (and (string? x) (not (str/blank? x)))
     (let [sl (str/lower-case (str/trim x))]
       (cond
         (str/starts-with? sl "echp1") (:ok? (bech32m/bech32m->principal sl))
         (str/starts-with? sl "ech1") (:ok? (bech32m/bech32m->pubkey-strict sl))
         (= 88 (count sl)) (and (str/starts-with? sl pqc/ed25519-spki-prefix-hex)
                                (re-matches #"[0-9a-f]{88}" sl))
         (= 64 (count sl)) (re-matches #"[0-9a-f]{64}" sl)
         :else false)))))

(defn non-blank-string?
  "Returns true iff `x` is a non-blank string."
  [x]
  (boolean (and (string? x) (not (str/blank? x)))))

(defn safe-long-int?
  "Returns true iff `x` is an integer within signed 64-bit `long` range (guards against BigInt overflow
   and non-numeric casts across JVM and CLJS)."
  [x]
  (boolean (and (integer? x)
                (>= x -9223372036854775808)
                (<= x 9223372036854775807))))

(defn nat-int-val?
  "Returns true iff `x` is a non-negative integer."
  [x]
  (boolean (and (safe-long-int? x) (not (neg? (long x))))))

(defn pos-int-val?
  "Returns true iff `x` is a positive integer."
  [x]
  (boolean (and (safe-long-int? x) (pos? (long x)))))

(defn byte-buffer-like?
  "Returns true iff `x` is a byte array (JVM) or Uint8Array (CLJS)."
  [x]
  #?(:clj (bytes? x)
     :cljs (instance? js/Uint8Array x)))

(defn valid-asset-id?
  "Returns true iff `x` is `:none`, `:ECHO`, or `[cid64 keyword]`."
  [x]
  (boolean
   (or (= :none x)
       (= :ECHO x)
       (and (vector? x)
            (= 2 (count x))
            (valid-cid64? (first x))
            (keyword? (second x))))))

(def scalar-types
  "Canonical scalar predicate registry for `bitecho.schema`."
  {:principal   {:pred valid-principal?   :gen :gen/principal}
   :cid64       {:pred valid-cid64?       :gen :gen/cid64}
   :genesis-cid {:pred valid-cid64?       :gen :gen/cid64}
   :subnet-uri  {:pred non-blank-string?  :gen :gen/subnet-uri}
   :nat-int     {:pred nat-int-val?       :gen :gen/nat-int}
   :pos-int     {:pred pos-int-val?       :gen :gen/pos-int}
   :asset-id    {:pred valid-asset-id?    :gen :gen/asset-id}
   :bytes       {:pred byte-buffer-like?  :gen :gen/bytes}
   :string      {:pred string?            :gen :gen/string}
   :keyword     {:pred keyword?           :gen :gen/keyword}
   :boolean     {:pred boolean?           :gen :gen/boolean}
   :map         {:pred map?               :gen :gen/map}
   :vector      {:pred vector?            :gen :gen/vector}
   :any         {:pred (constantly true)  :gen :gen/any}})

(def envelope-meta-keys
  "Standard transport/lifecycle envelope keys permitted alongside verb fields."
  #{:ingress :scope :generation :schema-version :legacy-alias?})

(def forbidden-persist-secret-keys
  "Closed set of secret/ephemeral key names forbidden anywhere inside `:fx/persist` payloads (`SC-4a`)."
  #{"privkey" "privkey-bytes" "private-key" "private" "priv"
    "seed" "seed-bytes" "backup-seed" "cold-privkey" "passphrase"
    "keypair" "x25519-priv" "x25519-seed-hex" "mlkem768-dk" "mlkem768-seed-hex"
    "mldsa65-sk" "mldsa65-priv" "mldsa65-privkey-bytes" "mldsa65-seed-hex"
    "kem-member-keys" "keybox-keyring" "epoch-master-key"
    "session-keys" "tx-key" "rx-key" "shared-secret" "ephemeral-priv"
    "ephemeral-kem-dk" "pq-secret-key" "ratchet" "handshake-state" "bridge-preimages"})

(defn- canonical-key-str
  [k]
  (when (or (keyword? k) (string? k) (symbol? k))
    (-> (name k)
        (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
        (str/replace #"[_./\s]+" "-")
        str/lower-case)))

(defn find-forbidden-persist-keys
  "Recursively scans `x` for any key matching `forbidden-persist-secret-keys`.
   Returns a vector of offending canonical key strings (empty when clean)."
  [x]
  (letfn [(walk [v acc]
            (cond
              (map? v)
              (reduce-kv
               (fn [a k val]
                 (let [ck (canonical-key-str k)
                       a' (if (and ck (contains? forbidden-persist-secret-keys ck))
                            (conj a ck)
                            a)]
                   (walk val a')))
               acc
               v)

              (or (vector? v) (set? v) (seq? v))
              (reduce (fn [a item] (walk item a)) acc v)

              :else acc))]
    (vec (distinct (walk x [])))))

(def verb-registry
  "Single-source declarative verb schema registry deriving CLI, Browser, MCP, and test.check contracts."
  {:storage/put
   {:doc "Write <=192 KiB CAS chunk(s) and optionally advance a signed Pointer."
    :strict-cli? true
    :req {:op [:= :storage/put]
          :genesis-cid :genesis-cid}
    :opt {:cid :cid64
          :bytes :bytes
          :subnet-uri :subnet-uri
          :path :string
          :media-type :string
          :mode :keyword
          :leader-term :nat-int
          :seq :nat-int
          :prev-cid :cid64
          :retention-policy :keyword
          :manifest :map
          :pointer :map
          :voucher :map}
    :cli {:verb "put"
          :flags {"--subnet" :subnet-uri
                  "--path" :path
                  "--cid" :cid
                  "--file" :string}}}

   :storage/get
   {:doc "Fetch a verified CAS Blob or Pointer by CID or subnet/path."
    :strict-cli? true
    :req {:op [:= :storage/get]
          :genesis-cid :genesis-cid}
    :opt {:cid :cid64
          :subnet-uri :subnet-uri
          :path :string
          :voucher :map}
    :cli {:verb "get"
          :flags {"--subnet" :subnet-uri
                  "--path" :path
                  "--cid" :cid
                  "--out" :string
                  "--out-file" :string}}}

   :storage/list
   {:doc "List verified Pointers and archival chains in a subnet."
    :strict-cli? true
    :req {:op [:= :storage/list]
          :genesis-cid :genesis-cid}
    :opt {:subnet-uri :subnet-uri
          :prefix :string
          :voucher :map}
    :cli {:verb "list"
          :flags {"--subnet" :subnet-uri}}}

   :stream/open
   {:doc "Open or re-open a generation-fenced duplex stream (:wire or :relay)."
    :strict-cli? true
    :req {:op [:= :stream/open]
          :genesis-cid :genesis-cid
          :stream-id :string
          :transport :keyword}
    :opt {:subnet-uri :subnet-uri
          :voucher :map}
    :cli {:verb "connect"
          :flags {"--session" :stream-id
                  "--transport" :transport}}}

   :stream/send
   {:doc "Send framed bytes over an open 1:1 stream or subnet gossip channel."
    :strict-cli? true
    :req {:op [:= :stream/send]
          :genesis-cid :genesis-cid
          :payload :any}
    :opt {:stream-id :string
          :topic :string
          :subnet-uri :subnet-uri
          :voucher :map}
    :cli {:verb "send"
          :flags {"--session" :stream-id
                  "--subnet" :subnet-uri}}}

   :stream/close
   {:doc "Close a generation-fenced duplex stream."
    :strict-cli? true
    :req {:op [:= :stream/close]
          :genesis-cid :genesis-cid
          :stream-id :string}
    :opt {:subnet-uri :subnet-uri}
    :cli {:verb "close"
          :flags {"--session" :stream-id}}}

   :cap/invoke
   {:doc "Invoke a local or remote capability service with optional voucher payment."
    :strict-cli? true
    :req {:op [:= :cap/invoke]
          :genesis-cid :genesis-cid
          :cap-id :keyword
          :args :map}
    :opt {:target :principal
          :stream-id :string
          :voucher :map}
    :cli {:verb "query"
          :flags {"--cap-id" :cap-id
                  "--target" :target}}}

   :node/status
   {:doc "Read-only diagnostic and liveness snapshot."
    :strict-cli? true
    :req {:op [:= :node/status]
          :genesis-cid :genesis-cid}
    :opt {:verbose :boolean}
    :cli {:verb "status"
          :flags {"--verbose" :verbose}}}

   :persist/save
   {:doc "Persist closed-schema `:durable` state root (rejects any secret/ephemeral keys fail-closed)."
    :strict-cli? true
    :req {:op [:= :persist/save]
          :genesis-cid :genesis-cid
          :payload :map}
    :opt {:seq :nat-int}}

   :crypto/done
   {:doc "Typed async completion event from `IKeyProvider` / PQC shell boundary."
    :strict-cli? true
    :req {:op [:= :crypto/done]
          :genesis-cid :genesis-cid
          :req-id :string
          :result :map}
    :opt {}}

   :crypto/failed
   {:doc "Typed async failure event from `IKeyProvider` / PQC shell boundary."
    :strict-cli? true
    :req {:op [:= :crypto/failed]
          :genesis-cid :genesis-cid
          :req-id :string
          :error :keyword}
    :opt {:detail :any}}

   :bridge/escrow-lock
   {:doc "Lock maker bridge escrow backing permissionless `:bridge/quote` offers (BIP-051 Wave 2)."
    :strict-cli? true
    :req {:op [:= :bridge/escrow-lock]
          :genesis-cid :genesis-cid
          :maker :principal
          :asset-id :asset-id
          :amount :pos-int}
    :opt {:authenticated-principal :principal}}

   :bridge/escrow-unlock
   {:doc "Unlock unused maker bridge escrow back to maker balance (BIP-051 Wave 2)."
    :strict-cli? true
    :req {:op [:= :bridge/escrow-unlock]
          :genesis-cid :genesis-cid
          :maker :principal
          :asset-id :asset-id
          :amount :pos-int}
    :opt {:authenticated-principal :principal}}

   :bridge/swap
   {:doc "Execute atomic same-ledger cross-asset swap consuming a signed `:bridge/quote` (BIP-051 Wave 2)."
    :strict-cli? true
    :req {:op [:= :bridge/swap]
          :genesis-cid :genesis-cid
          :quote :map
          :taker :principal
          :in-amt :pos-int
          :network-uri :subnet-uri
          :subnet-id :subnet-uri
          :current-epoch :nat-int}
    :opt {:min-out-amt :pos-int
          :operator :principal
          :subnet-treasury :principal
          :split-policy :map
          :max-quote-ttl-epochs :pos-int
          :authenticated-principal :principal}}

   :bridge/htlc-lock
   {:doc "Lock an epoch-timelocked cross-domain HTLC leg (BIP-051 Wave 2, gated on S-BIP051-R2x)."
    :strict-cli? true
    :req {:op [:= :bridge/htlc-lock]
          :genesis-cid :genesis-cid
          :htlc-id :string
          :sender :principal
          :receiver :principal
          :asset-id :asset-id
          :amount :pos-int
          :hashlock :cid64
          :timelock-epoch :pos-int
          :current-epoch :nat-int}
    :opt {:pair-role :keyword
          :max-active-per-principal :pos-int
          :authenticated-principal :principal}}

   :bridge/htlc-claim
   {:doc "Claim a locked cross-domain HTLC strictly before `:timelock-epoch` with 32-byte preimage."
    :strict-cli? true
    :req {:op [:= :bridge/htlc-claim]
          :genesis-cid :genesis-cid
          :htlc-id :string
          :caller :principal
          :preimage :bytes
          :current-epoch :nat-int}
    :opt {:authenticated-principal :principal}}

   :bridge/htlc-refund
   {:doc "Refund a locked cross-domain HTLC strictly at/after `:timelock-epoch`."
    :strict-cli? true
    :req {:op [:= :bridge/htlc-refund]
          :genesis-cid :genesis-cid
          :htlc-id :string
          :current-epoch :nat-int}
    :opt {:authenticated-principal :principal}}

   :hub.storage/exec
   {:doc "BIP-059-S6-1 mounted pure Storage/Artifact/Capability/Readthrough Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.storage/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :prep :map
          :outcome :map
          :fetched :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.storage/seed-policies
   {:doc "BIP-059-S6-1 / Axiom 2885 L2: seed verified durable subnet policies into `[:durable :subnet-policies]`."
    :strict-cli? true
    :req {:op [:= :hub.storage/seed-policies]
          :genesis-cid :genesis-cid}
    :opt {:policies :map
          :source-state :map}}

   :hub.economy/exec
   {:doc "BIP-059-S6-5b mounted pure Economy, Transfer, Escrow, Vault, Spend-DAC, DAC & Voucher Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.economy/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :msg :map
          :opts :map
          :privkey-bytes :bytes}}

   :hub.msg/exec
   {:doc "BIP-059-S6-2 mounted pure Messaging, E2EE Broadcast & P2P Signaling Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.msg/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :msg :map
          :opts :map
          :effect :map
          :outcome :map
          :privkey-bytes :bytes
          :session-id :string
          :subnet-id :subnet-uri
          :relay-info :map
          :error :string}}

   :hub.sync/exec
   {:doc "BIP-059-S6-3 mounted pure Sync/Chain-State/Faucet/Governance/Bounty Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.sync/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :prep :map
          :outcome :map
          :snapshot :map
          :opts :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.identity/exec
   {:doc "BIP-059-S6-5c mounted pure Identity/Petnames/Directory/Rolodex/Backup/Export/Import Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.identity/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :res :map
          :outcome :map
          :opts :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.ops/exec
   {:doc "BIP-059-S6-5d mounted pure Ops/Status/Wait/Protocols/Puzzle/Datalog/Telemetry/VCS/Peer-RPC Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.ops/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :opts :map
          :frame :map
          :outcome :map
          :write-intent :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.airgap/exec
   {:doc "BIP-059-S6-5f mounted pure Air-Gap Transport & Subnet-Anchor Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.airgap/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :opts :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.session/exec
   {:doc "BIP-059-S6-5e mounted pure Sealed Sessions, Rendezvous, P2P Offer/Answer, Outbox & Wire Session Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.session/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :msg :map
          :intent :map
          :outcome :map
          :opts :map
          :privkey-bytes :bytes
          :session-id :string
          :now-ms :nat-int
          :rto-ms :nat-int}}

   :chain/event
   {:doc "Slice P1-A: Dispatch a chain state-machine event into `[:durable :chain]` via `sm/handle-event` (rejects untrusted `:cli`/`:mcp` ingress fail-closed)."
    :strict-cli? true
    :req {:op [:= :chain/event]
          :genesis-cid :genesis-cid
          :event :map}
    :opt {}}

   :chain/tick
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching `:tick` into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/tick]
          :genesis-cid :genesis-cid}
    :opt {:event :map
          :rng :any}}

   :chain/propose
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching `:receive-propose` into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/propose]
          :genesis-cid :genesis-cid}
    :opt {:event :map
          :block :map
          :sender :string}}

   :chain/vote
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching `:receive-vote` into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/vote]
          :genesis-cid :genesis-cid}
    :opt {:event :map
          :vote :map
          :sender :string}}

   :chain/tx
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching a chain transaction/receipt event into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/tx]
          :genesis-cid :genesis-cid
          :event :map}
    :opt {}}

   :light/command
   {:doc "BIP-059-S6-5a unified light-node command dispatch through kernel/step (strictly acyclic; rejects untrusted :wire/:rpc/:mcp ingress)."
    :strict-cli? true
    :req {:op [:= :light/command]
          :genesis-cid :genesis-cid
          :light-state :map
          :cmd-map :map}
    :opt {:privkey-bytes :any
          :subnet-id :any
          :opts :any
          :dispatch-fn :any
          :now-ms :nat-int}}})

(def legacy-cli-aliases
  "Pure data alias table mapping legacy BIP-005 CLI verbs onto canonical `verb-registry` ops."
  {"artifact-put" :storage/put
   "artifact-get" :storage/get
   "broadcast"    :stream/send
   "send-message" :stream/send
   "status"       :node/status
   "put"          :storage/put
   "get"          :storage/get
   "send"         :stream/send
   "query"        :cap/invoke})

(defn resolve-cli-verb
  "Resolves a CLI verb string via `verb-registry` or `legacy-cli-aliases`.
   Returns `{:op <kw> :legacy-alias? <bool>}` or `nil` if unknown."
  [verb-str]
  (when (non-blank-string? verb-str)
    (let [norm (str/lower-case (str/trim verb-str))
          canonical-by-cli (into {}
                                 (keep (fn [[op spec]]
                                         (when-let [cv (get-in spec [:cli :verb])]
                                           [cv op]))
                                       verb-registry))]
      (if-let [op (get canonical-by-cli norm)]
        {:op op :legacy-alias? false}
        (when-let [op (get legacy-cli-aliases norm)]
          {:op op :legacy-alias? true})))))

(defn derive-cli-flag-inventory
  "Derives `{cli-verb-str -> #{flag-str ...}}` mechanically from `verb-registry`."
  []
  (into {}
        (keep (fn [[_op spec]]
                (when-let [cli (:cli spec)]
                  [(:verb cli) (set (keys (:flags cli)))]))
              verb-registry)))

(defn- matches-spec?
  [spec-def val]
  (cond
    (and (vector? spec-def) (= := (first spec-def)))
    (= (second spec-def) val)

    (keyword? spec-def)
    (if-let [pred (get-in scalar-types [spec-def :pred])]
      (boolean (pred val))
      false)

    :else false))

(defn conform
  "Validates `raw-event` against `verb-registry`.
   Returns `{:ok? bool :value map :missing [...] :invalid [...] :excess {...} :valid-flags [...]}`."
  [raw-event]
  (if-not (map? raw-event)
    {:ok? false :value nil :missing [:op] :invalid [] :excess {} :valid-flags []}
    (let [op (:op raw-event)
          spec (get verb-registry op)]
      (if-not spec
        {:ok? false :value raw-event :unknown-op? true :missing [] :invalid [] :excess {} :valid-flags []}
        (let [req (:req spec)
              opt (or (:opt spec) {})
              allowed-keys (into (set (concat (keys req) (keys opt))) envelope-meta-keys)
              valid-flags (vec (sort (keys (get-in spec [:cli :flags]))))
              missing (vec (sort (remove #(contains? raw-event %) (keys req))))
              invalid (vec
                       (for [[k sdef] (merge opt req)
                             :when (contains? raw-event k)
                             :let [v (get raw-event k)]
                             :when (not (matches-spec? sdef v))]
                         {:key k :expected sdef}))
              excess (into {} (remove (fn [[k _]] (contains? allowed-keys k)) raw-event))
              ok? (and (empty? missing) (empty? invalid))]
          {:ok? ok?
           :value (if ok? (select-keys raw-event allowed-keys) raw-event)
           :missing missing
           :invalid invalid
           :excess excess
           :valid-flags valid-flags})))))

(def value-taking-cli-flags
  "Flags whose immediately following token is a string/numeric/payload value rather than another CLI flag."
  #{"--message" "--text" "--data" "--data-hex" "--payload-hex" "--reason" "--query"
    "--path" "--file" "--out" "--out-file" "--in" "--in-file" "--cid" "--state-dir"
    "--subnet" "--subnet-id" "--subscribe-subnets" "--subnets"
    "--to" "--from" "--peer" "--callee" "--receiver" "--recipient"
    "--session" "--session-id" "--cmd-file" "--events-out" "--bootstrap" "--relay-url"
    "--relay-urls" "--proxy" "--nickname" "--name" "--domain" "--prefix" "--endpoint"
    "--passphrase" "--passphrase-file" "--keystore-passphrase-file" "--invite-code"
    "--faucet-url" "--slot" "--slot-id" "--authority" "--owner-pubkey" "--agent-pubkey"
    "--anchor-pubkey" "--principal-id" "--sig-alg" "--dac-id" "--vault-id" "--holder"
    "--holder-pubkey" "--holder-privkey-hex" "--bip-cid" "--entity-uri" "--custody-bucket"
    "--puzzle-hash" "--capability-id" "--capability-type" "--until-event" "--types" "--mode"
    "--transport" "--turn-server" "--turn-username" "--turn-password" "--turn-realm"
    ;; Numeric, port, seq, cap, timeout, burn, and ops valued flags (BIP-048 Wave 2 L2)
    "--port" "--control-port" "--mcp-port" "--mcp-host" "--ingress-tcp-port" "--p2p-udp-port"
    "--timeout-ms" "--timeout" "--wait-open-ms" "--sync-interval-ms" "--max-epoch-skew"
    "--cap" "--cap-id" "--max-amount" "--max-per-epoch-bps" "--limit" "--quorum"
    "--seq" "--min-seq" "--min-broadcast-seq" "--min-balance" "--after-ts" "--after-seq"
    "--after-event-id" "--after" "--since" "--epoch" "--key-epoch" "--kem-seq"
    "--ttl-epochs" "--expiry-epoch" "--expires-epoch"
    "--burn" "--burn-fee" "--burn-floor" "--min-burn" "--amount" "--balance"
    "--price" "--price-max" "--price-echo" "--price-ech" "--settlement-mode" "--recipient-principal" "--service" "--threshold" "--op" "--nonce" "--hex"
    "--allowed-ops" "--scopes" "--stewards" "--members" "--bundle"
    "--escrow-id" "--bounty-id" "--proposal-id" "--vote" "--target" "--home-node"
    "--htlc-id" "--hashlock" "--timelock-epoch" "--preimage" "--preimage-hex" "--asset-id" "--pair-role"
    "--allowlist" "--deliverable-hash" "--format"
    "--stun-servers" "--trusted-dac-anchors" "--trusted-deploy-authorities"
    "--trusted-directory-pubkeys" "--pin-version" "--auto-update-pointer"
    "--auto-update-interval-ms" "--deploy-crl-url" "--revoked-deploy-authorities"
    "--min-config-seq-floor" "--deploy-channel" "--deploy-grace-until-epoch"
    "--max-config-seq-floor-jump" "--cold-root-recovery-cid" "--network-genesis-cid"
    "--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
    "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
    "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"
    "--head-cid" "--reader-pubkey" "--max-snapshots"
    "--tree-cid" "--out-dir" "--max-checkout-bytes"
    "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid"
    "--expr" "--allow" "--tier" "--payload" "--req-id" "--ttl-ms"
    "--media-type" "--mealy-workspace-roots" "--mealy-dev-members"})

(def cli-verb->schema-op
  "Canonical mapping from CLI verbs to `verb-registry` ops (all values must exist in `verb-registry`)."
  {"get"          :storage/get
   "storage-get"  :storage/get
   "artifact-get" :storage/get
   "put"          :storage/put
   "storage-put"  :storage/put
   "artifact-put" :storage/put
   "send"         :stream/send
   "broadcast"    :stream/send
   "send-message" :stream/send
   "query"        :cap/invoke
   "status"       :node/status})

(defn single-dash-flag-token?
  "Returns true iff `t` is a single-dash flag token (e.g. `-x`, `-h`, `-x=1`),
   excluding bare `-`, `--`, and negative numbers like `-1`, `-3.14`, or `-1e5`."
  [t]
  (boolean
   (and (string? t)
        (str/starts-with? t "-")
        (not (str/starts-with? t "--"))
        (not= t "-")
        (nil? (re-matches #"^-\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$" t)))))

(defn validate-cli-flags
  "Pure Sans-IO strict CLI flag validator (`BIP-048` §3.1 / Wave 1 Patch 2 + Wave 2 Parity).
   Validates every `--<flag>` and single-dash `-<flag>` token in `tokens` against the union
   of `known-flags-set` and `verb-registry`'s `:cli :flags` for `verb`. Respects `--`
   end-of-options sentinel, allows bare `-` and negative numbers, and skips value arguments
   of value-taking flags (e.g. `--message \"--not-a-flag\"`, `--seq -5`).
   Returns `{:ok? true :verb norm-verb}` or fail-closed `{:ok? false :error :unknown-cli-flag ...}`
   with self-correcting sorted `:valid-flags` hints."
  [verb tokens known-flags-set]
  (let [norm-verb (if (and (string? verb) (not (str/blank? verb)))
                    (str/lower-case (str/trim verb))
                    "")
        op (get cli-verb->schema-op norm-verb)
        spec-flags (when op (set (keys (get-in verb-registry [op :cli :flags]))))
        allowed (into (set (or known-flags-set #{})) (or spec-flags #{}))
        toks (vec (map str (or tokens [])))
        n (count toks)
        unknown (loop [i 0
                       acc []]
                  (if (>= i n)
                    acc
                    (let [t (nth toks i)]
                      (cond
                        (= t "--")
                        acc

                        (or (str/starts-with? t "--")
                            (single-dash-flag-token? t))
                        (let [flag-name (first (str/split t #"=" 2))
                              has-eq? (str/includes? t "=")
                              acc' (if (contains? allowed flag-name)
                                     acc
                                     (conj acc flag-name))
                              next-i (if (and (not has-eq?)
                                              (contains? value-taking-cli-flags flag-name))
                                       (+ i 2)
                                       (inc i))]
                          (recur next-i acc'))

                        :else
                        (recur (inc i) acc)))))
        unknown-distinct (vec (distinct unknown))]
    (if (empty? unknown-distinct)
      {:ok? true :verb norm-verb}
      (let [valid-hints (if (seq spec-flags)
                          (vec (sort (into spec-flags ["--state-dir" "--control-port" "--port" "--subnet" "--subnet-id" "--help"])))
                          (vec (sort allowed)))]
        {:ok? false
         :error :unknown-cli-flag
         :verb norm-verb
         :unknown-flags unknown-distinct
         :valid-flags valid-hints
         :hint (str "Unknown CLI flag(s) for '" norm-verb "': "
                    (str/join ", " unknown-distinct)
                    ". Valid flags: "
                    (str/join ", " valid-hints))
         :diagnose {:effect :diagnose
                    :reason :unknown-cli-flag
                    :verb norm-verb
                    :unknown-flags unknown-distinct}}))))
