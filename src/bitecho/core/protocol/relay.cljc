(ns bitecho.core.protocol.relay
  "Pure Sans-IO HTTP Gateway Relay Protocol (UNIFICATION.md §§4-6, DESIGN.md):
   - Canonical Proof-of-Possession (PoP) poll signing and verification.
   - Pure relay state machine reducer (`reduce-relay`):
     - `:relay-submit`: Enforces payload size, verifies outer Ed25519 signature fail-closed,
       SHA-256 deduplication, and routes to recipient inboxes or broadcast ring.
     - `:relay-poll`: Verifies poll PoP, bounds nonces, and returns unexpired messages & broadcasts.
     - `:relay-ack`: Verifies PoP and prunes recipient inbox up to ack-seq.
   - Rule 1 (Strict TDD & Generative Invariants), Rule 2 (Pure Sans-IO), Rule 5 (Zero Silent Failures)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cap.witness :as witness]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.sieve.core :as sieve]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)
(def ^:private inc0 (fnil inc 0))
(defn- non-blank-str? [x] (and (string? x) (not (str/blank? x))))

(def ^:private v0-pubkey-hex-pattern
  (re-pattern (str "^(?:" principal/ed25519-spki-prefix-hex ")?[0-9a-f]{64}$")))

(defn normalize-pubkey-hex
  "Returns lowercase trimmed pubkey hex string (64 or 88 hex chars), else nil."
  [s]
  (when (non-blank-str? s)
    (let [t (str/lower-case (str/trim s))]
      (when (or (re-matches #"[0-9a-f]{64}" t)
                (and (= 88 (count t))
                     (str/starts-with? t principal/ed25519-spki-prefix-hex)
                     (re-matches #"[0-9a-f]{88}" t)))
        t))))

(defn canonical-raw32-pubkey-hex
  "Canonicalizes a valid Ed25519 pubkey hex string (64-char raw or 88-char SPKI)
   to its lowercase 64-char raw key hex for format-agnostic allowlist comparison."
  [s]
  (principal/canonical-raw32-hex s))

(defn normalize-chain-state-pubkey
  "Returns canonical lowercase trimmed pubkey string (64/88 hex chars or checksum-verified `echp1...` principal), else nil."
  [s]
  (when (non-blank-str? s)
    (let [t (str/lower-case (str/trim s))]
      (or (normalize-pubkey-hex t)
          (when (true? (:ok? (bech32m/bech32m->principal t)))
            t)))))

(defn valid-chain-state-pubkey?
  "Returns true iff `s` is nil (omitted query parameter) or a valid 64/88-hex pubkey or checksum-verified `echp1...` principal."
  [s]
  (or (nil? s)
      (some? (normalize-chain-state-pubkey s))))

(defn normalize-relay-base-url
  "Normalizes a relay URL by trimming whitespace, stripping trailing slashes,
   and stripping any trailing `/relay/v1` or `/relay/v1/*` suffix so callers can safely append `/relay/v1/<endpoint>`."
  [relay-url]
  (when (non-blank-str? relay-url)
    (-> relay-url
        str/trim
        (str/replace #"/+$" "")
        (str/replace #"/relay/v1(/+.*)?$" "")
        (str/replace #"/+$" ""))))

(defn normalize-valid-relay-url
  "Validates that `relay-url` is a non-blank `http://` or `https://` URL with a non-empty host/authority
   (no whitespace) and returns `(normalize-relay-base-url relay-url)`, or nil when invalid."
  [relay-url]
  (when-let [norm (normalize-relay-base-url relay-url)]
    (when (re-matches #"(?i)^https?://[^\s/]+(?:/[^\s]*)?$" norm)
      norm)))

;; =============================================================================
;; 1. Relay State Initialization & Partitioned Capacity (BIP-A Wave 1b)
;; =============================================================================

(def default-circle-tier-subnets
  "Compiled-in Circle/internal subnets routed to `:tier/circle` (isolated from lobby floods)."
  #{"chat/simon-nexus-axiom"
    "bitecho.org/team"
    "bitecho.org/dev"
    "bitecho.org/ops"
    "bitecho.org/infra"
    "bitecho.org/observability"})

(def validator-only-relay-event-types
  "Consensus, ledger, escrow, vault, bounty, home-set, chain-state, and storage-RPC
   envelope types that forward strictly to validators (`forwarded-validator-only`) so they
   never pollute user inboxes, broadcast rings, or peer/agent broadcast replication."
  #{:on-deliver :transfer :settle-escrow :burn :mint :burn-for-credit :principal-rotate
    :signaling-burn :submit-vouchers
    :register-home-set
    :query-chain-state :rpc-req :rpc-res
    :lock-intent :release-intent :refund-intent :settle-intent
    :htlc-lock :htlc-claim :htlc-refund
    :bounty-create :bounty-settle
    :vault-create :vault-spend :vault-spend-dac-issue :vault-spend-dac-spend :vault-spend-dac-revoke
    :reconfigure-membership :anchor-to-parent :anchor-subnet
    :register-entity-descriptor :register-advisory-twin
    :artifact-publish :publish-pointer :put-blob :faucet-claim
    :voucher :submit-transcript})

(def direct-unicast-relay-event-types
  "Directed P2P/channel/rendezvous event types permitted as outer or inner envelopes
   when routed to a recipient (never broadcast)."
  #{:p2p-offer :p2p-answer :p2p-link-bind :p2p-hub-relay :p2p-ping :p2p-pong
    :sealed-message :session-ack :rendezvous-offer-header :rendezvous-ack-voucher
    :rendezvous-reveal :receive-offer-header :receive-ack-voucher :receive-reveal
    :channel-offer :channel-accept :channel-close})

(def allowed-relay-event-types
  "Allowlisted outer event types permitted through `:relay-submit` (BIP-A U7-2).
   Excludes un-gossiped broadcast types (`:broadcast`, `:p2p-broadcast`, `:p2p-encrypted-broadcast`)
   so broadcasts MUST traverse `:receive-gossip` (enforcing `speak-admission` + burn/balance checks),
   and excludes validator-mesh-only consensus internals."
  (into #{:receive-gossip :chain-state-snapshot}
        (concat validator-only-relay-event-types
                direct-unicast-relay-event-types)))

(defn classify-broadcast-tier
  "Classifies a broadcast into `:tier/circle`, `:tier/paid`, or `:tier/lobby`."
  [state subnet-id burn-amt]
  (let [norm-sub (str/lower-case (str/trim (str (or subnet-id ""))))
        circle-set (or (:circle-subnets state) default-circle-tier-subnets)]
    (cond
      (or (contains? circle-set norm-sub)
          (str/starts-with? norm-sub "chat/"))
      :tier/circle

      (or (= norm-sub "bitecho.org/welcome-01")
          (<= (long (or burn-amt 0)) 0))
      :tier/lobby

      :else
      :tier/paid)))

(defn- entry-byte-size
  [entry]
  (long (or (:byte-size entry)
            (quot (count (or (:envelope-hex entry) "")) 2)
            0)))

(defn- inbox-queued-bytes
  [state]
  (reduce (fn [acc [_ inbox]]
            (reduce (fn [i-acc entry] (+ i-acc (entry-byte-size entry)))
                    acc
                    inbox))
          0
          (get state :inboxes {})))

(defn- tier-queued-bytes
  [entries]
  (reduce (fn [acc entry] (+ acc (entry-byte-size entry))) 0 entries))

(defn total-queued-bytes
  "Computes total queued byte size across all inboxes and broadcasts in relay state."
  [state]
  (+ (inbox-queued-bytes state)
     (tier-queued-bytes (get state :broadcasts []))))

(defn- evict-oldest-inbox-entry
  "Removes the oldest queued message strictly from `:inboxes` (never touching `:broadcast-tiers`).
   Returns [updated-state evicted-entry-or-nil]."
  [state]
  (let [inbox-candidates (keep (fn [[recip inbox]]
                                 (when (seq inbox)
                                   {:recip recip :entry (first inbox)}))
                               (get state :inboxes {}))]
    (if (empty? inbox-candidates)
      [state nil]
      (let [oldest (apply min-key (fn [c] (long (or (:received-at (:entry c)) 0))) inbox-candidates)
            evicted-entry (:entry oldest)
            recip (:recip oldest)
            remaining (subvec (get-in state [:inboxes recip]) 1)
            new-st (-> (if (empty? remaining)
                         (update state :inboxes dissoc recip)
                         (assoc-in state [:inboxes recip] remaining))
                       (update-in [:diagnostics :evicted] inc0))]
        [new-st evicted-entry]))))

(defn- enforce-inbox-byte-cap
  "Purely evicts oldest entries strictly from `:inboxes` until inbox bytes + incoming-bytes <= max-inbox-queued-bytes.
   Never evicts `:broadcast-tiers`."
  [state incoming-bytes now-ms]
  (let [max-inbox-bytes (long (get state :max-inbox-queued-bytes
                                   (min 8388608 (long (get state :max-total-queued-bytes 16777216)))))]
    (loop [st state
           evicted-effects []]
      (if (and (seq (get st :inboxes {}))
               (> (+ (inbox-queued-bytes st) incoming-bytes) max-inbox-bytes))
        (let [[next-st evicted] (evict-oldest-inbox-entry st)]
          (if evicted
            (let [diag {:effect :diagnose
                        :reason :queued-bytes-evicted
                        :evicted-scope :inbox
                        :evicted-message-id (:envelope-id evicted)
                        :evicted-bytes (entry-byte-size evicted)
                        :now-ms now-ms}]
              (recur next-st (conj evicted-effects diag)))
            [st evicted-effects]))
        [st evicted-effects]))))

(defn- enforce-tier-byte-cap
  "Purely evicts oldest entries strictly within a single broadcast tier vector until
   tier bytes + incoming-bytes <= max-tier-bytes. Returns [trimmed-entries evicted-count diag-effects]."
  [entries incoming-bytes max-tier-bytes tier now-ms]
  (loop [xs (vec entries)
         evicted-cnt 0
         effs []]
    (if (and (seq xs) (> (+ (tier-queued-bytes xs) incoming-bytes) max-tier-bytes))
      (let [evicted (first xs)
            diag {:effect :diagnose
                  :reason :queued-bytes-evicted
                  :evicted-scope tier
                  :evicted-message-id (:envelope-id evicted)
                  :evicted-bytes (entry-byte-size evicted)
                  :now-ms now-ms}]
        (recur (subvec xs 1) (inc evicted-cnt) (conj effs diag)))
      [xs evicted-cnt effs])))

(defn- project-all-broadcasts
  "Merges `:broadcast-tiers` into a single `:broadcast-seq`-ordered vector for backwards-compatible reads."
  [tiers]
  (vec (sort-by :broadcast-seq
                (concat (get tiers :tier/circle [])
                        (get tiers :tier/paid [])
                        (get tiers :tier/lobby [])))))

(defn init-relay-state
  "Initializes pure relay state with configurable limits and tier-partitioned broadcast rings."
  ([] (init-relay-state {}))
  ([opts]
   (let [max-b (long (or (:max-broadcast-size opts) 256))
         max-total (long (or (:max-total-queued-bytes opts) (:max-queued-bytes opts) 16777216))
         max-inbox-bytes (long (or (:max-inbox-queued-bytes opts) (min 8388608 max-total)))]
     {:relay-id (str (or (:relay-id opts) "relay-default"))
      :max-inbox-size (long (or (:max-inbox-size opts) 256))
      :max-broadcast-size max-b
      :max-circle-broadcast-size (long (or (:max-circle-broadcast-size opts) (min 256 max-b)))
      :max-paid-broadcast-size (long (or (:max-paid-broadcast-size opts) (min 256 max-b)))
      :max-lobby-broadcast-size (long (or (:max-lobby-broadcast-size opts) (min 128 max-b)))
      :max-circle-broadcast-bytes (long (or (:max-circle-broadcast-bytes opts) (min 8388608 max-total)))
      :max-paid-broadcast-bytes (long (or (:max-paid-broadcast-bytes opts) (min 6291456 max-total)))
      :max-lobby-broadcast-bytes (long (or (:max-lobby-broadcast-bytes opts) (min 2097152 max-total)))
      :max-lobby-payload-bytes (long (or (:max-lobby-payload-bytes opts) 16384))
      :max-payload-bytes (long (or (:max-payload-bytes opts) 262144))
      :max-total-queued-bytes max-total
      :max-inbox-queued-bytes max-inbox-bytes
      :max-recipients (long (or (:max-recipients opts) 1024))
      :ttl-ms (long (or (:ttl-ms opts) 86400000))
      :min-signaling-burn (long (or (:min-signaling-burn opts) 100))
      :zero-burn-subnets (:zero-burn-subnets opts)
      :subnet-policies (or (:subnet-policies opts) {})
      :current-epoch (long (or (:current-epoch opts) 0))
      :revoked-dac-ids (into #{} (or (:revoked-dac-ids opts) []))
      :circle-subnets (:circle-subnets opts)
      :rotation-registry (:rotation-registry opts)
      :cached-chain-state (:cached-chain-state opts)
      :pending-burn-epoch (long (or (get-in opts [:cached-chain-state :epoch]) 0))
      :pending-burn-by-sender {}
      :max-unsolicited-p2p-per-sender (long (or (:max-unsolicited-p2p-per-sender opts) 32))
      :unsolicited-p2p-window-ms (long (or (:unsolicited-p2p-window-ms opts) 60000))
      :max-tracked-p2p-senders (long (or (:max-tracked-p2p-senders opts) 2048))
      :known-p2p-senders (set (or (:known-p2p-senders opts) #{}))
      :unsolicited-p2p-counts {}
      :unsolicited-p2p-order []
      :max-skew-ms (long (or (:max-skew-ms opts) 300000))
      :max-skew-epochs (long (or (:max-skew-epochs opts) 120))
      :max-nonces (long (or (:max-nonces opts) 2048))
      :inboxes {}
      :inbox-seqs {}
      :broadcast-tiers {:tier/circle [] :tier/paid [] :tier/lobby []}
      :broadcasts []
      :broadcasts-sorted? true
      :broadcasts-ts-monotonic? true
      :last-broadcast-received-at 0
      :next-broadcast-seq 0
      :seen-ids {}
      :seen-id-order []
      :max-seen-ids (long (or (:max-seen-ids opts) 4096))
      :used-poll-nonces {}
      :used-poll-nonces-v2 {}
      :diagnostics {:submitted 0
                    :duplicates 0
                    :delivered 0
                    :broadcast 0
                    :polled 0
                    :acked 0
                    :rejected 0
                    :too-large 0
                    :lobby-too-large 0
                    :malformed 0
                    :invalid-sig 0
                    :insufficient-burn 0
                    :insufficient-balance 0
                    :subnet-speak-denied 0
                    :subnet-read-denied 0
                    :cleartext-rejected-on-encrypted-subnet 0
                    :encrypted-broadcast-epoch-revoked 0
                    :unsupported-event-type 0
                    :unsolicited-p2p-limited 0
                    :unsolicited-p2p-senders-evicted 0
                    :seen-ids-evicted 0
                    :auth-failed 0
                    :skew-exceeded 0
                    :replay-rejected 0
                    :rate-limited 0
                    :evicted 0}})))

(defn check-subnet-speak-admission
  "Pure Sans-IO BIP A Wave 1a (U4) server-side `:speak-policy` admission check for `:p2p-broadcast`.
   - Looks up `:subnet-policies` in `state` by exact or lowercased trimmed `subnet-id`.
   - On cold boot (no explicit policy entry), `config/private-by-default-subnet?` subnets
     (`chat/*` and `bitecho.org/{team,dev,ops,infra,observability}`) fail closed to `:allowlist`
     pre-admitting all 6 `config/default-circle-member-pubkeys` (and valid `\"broadcast\"` DACs
     signed by those anchors).
   - Public subnets (e.g. `bitecho.org/welcome-01`) default to `:public`.
   - Unknown policy modes fail closed."
  [state subnet-id sender-pubkey dac current-epoch]
  (let [norm-sub (when (non-blank-str? subnet-id)
                   (str/lower-case (str/trim subnet-id)))
        norm-sender (or (principal/canonical-principal-id sender-pubkey {:allow-v0? true})
                        (normalize-pubkey-hex sender-pubkey))
        policies (get state :subnet-policies {})
        explicit-policy (when norm-sub
                          (or (get policies subnet-id)
                              (get policies norm-sub)))
        eff-policy (cond
                     (map? explicit-policy) explicit-policy
                     (config/private-by-default-subnet? norm-sub)
                     (let [circle-keys (set (vals config/default-circle-member-pubkeys))]
                       {:speak-policy :allowlist
                        :allowlist circle-keys
                        :trust-anchors circle-keys})
                     :else {:speak-policy :public})
        mode (or (:speak-policy eff-policy) :public)]
    (case mode
      :public
      {:admitted? true :policy :public}

      (:allowlist :dac)
      (let [allowlist (into #{} (keep #(principal/canonical-principal-id % {:allow-v0? true})) (or (:allowlist eff-policy) #{}))
            trust-anchors (into #{} (keep #(principal/canonical-principal-id % {:allow-v0? true})) (or (:trust-anchors eff-policy) #{}))
            eff-epoch (long (or current-epoch (:current-epoch state) 0))
            revoked (or (:revoked-dac-ids state) #{})
            rot-reg (:rotation-registry state)
            allowlisted? (boolean (and norm-sender (some #(principal/principal-equal? norm-sender % rot-reg) allowlist)))
            dac-ok? (boolean
                     (and (not allowlisted?)
                          norm-sender
                          (pos? eff-epoch)
                          (map? dac)
                          (seq trust-anchors)
                          (:ok? (data/verify-dac dac {:expected-agent-pubkey norm-sender
                                                      :trust-anchors trust-anchors
                                                      :current-epoch eff-epoch
                                                      :revoked-dac-ids revoked
                                                      :required-scope "broadcast"
                                                      :rotation-registry rot-reg}))))]
        (if (or allowlisted? dac-ok?)
          {:admitted? true :policy mode}
          {:admitted? false :policy mode :reason :subnet-speak-denied}))

      ;; Fail closed on any unrecognized speak-policy
      {:admitted? false :policy mode :reason :subnet-speak-denied})))

(defn resolve-effective-broadcast-subnet-id
  "Resolves the effective non-wildcard (`not= \"*\"`) subnet-id across inner broadcast
   payload and outer gossip envelope so an inner `:subnet-id \"*\"` can never bypass
   `speak-admission` or `check-subnet-confidentiality-admission` (`Lumen H2b`)."
  [inner-msg decoded]
  (let [valid-sub (fn [s]
                    (when (and (some? s)
                               (let [trimmed (str/trim (str s))]
                                 (and (not (str/blank? trimmed))
                                      (not= "*" trimmed))))
                      (str/trim (str s))))]
    (or (when (map? inner-msg)
          (or (valid-sub (:subnet-id inner-msg))
              (valid-sub (get inner-msg "subnet_id"))
              (valid-sub (get inner-msg "subnet-id"))))
        (when (map? decoded)
          (or (valid-sub (get-in decoded [:event :message :subnet-id]))
              (valid-sub (get-in decoded [:event :message "subnet_id"]))
              (valid-sub (get-in decoded [:message :subnet-id]))
              (valid-sub (get-in decoded [:message "subnet_id"]))
              (valid-sub (get-in decoded [:event :subnet-id]))
              (when (= 2 (:v decoded))
                (or (valid-sub (get-in decoded [:body :subnet]))
                    (valid-sub (:subnet decoded))))
              (valid-sub (:subnet-id decoded))
              (valid-sub (get decoded "subnet_id")))))))

(def ^:private cold-boot-private-confidentiality-policy
  {:confidentiality/mode :encrypted-members
   :confidentiality/reject-cleartext? true})

(def default-welcome-rate-limit
  "Default per-pubkey sliding-window rate-limit for public zero-burn onboarding lobby
   (`bitecho.org/welcome-01`): 5 broadcasts per 60s, max 2048 tracked senders."
  {:max-per-window 5
   :window-ms 60000
   :max-tracked-senders 2048})

(defn- normalize-lobby-sender-key
  [pk]
  (or (canonical-raw32-pubkey-hex pk)
      (normalize-pubkey-hex pk)
      (principal/canonical-principal-id pk {:allow-v0? false})
      "__anonymous__"))

(defn check-and-record-welcome-lobby-admission
  "Pure Sans-IO `DEV-SUBNET-LOCKDOWN-WELCOME01` admission guard for public zero-burn lobby
   (`bitecho.org/welcome-01`, or any subnet explicitly configured with `:muted-pubkeys` /
   `:welcome-rate-limit`):
   - Normalizes sender and `:muted-pubkeys` via `canonical-raw32-pubkey-hex` (88-hex SPKI == 64-hex raw).
   - Rejects muted senders with `:error :welcome-sender-muted` + counted `:diagnose`.
   - Enforces a per-pubkey sliding-window burst cap (`default-welcome-rate-limit`), handling
     missing/non-positive/backward-skewed `now-ms` monotonically without crashing or wedging.
   - Bounds `:welcome-rate-windows` to `:max-tracked-senders` by pruning expired buckets first
     and evicting oldest-seen senders FIFO/LRU (`[:diagnostics :welcome-rate-windows-evicted]`)."
  [state subnet-id sender-pubkey now-ms]
  (let [norm-sub (when (non-blank-str? subnet-id)
                   (str/lower-case (str/trim subnet-id)))
        policies (get state :subnet-policies {})
        explicit-policy (when norm-sub
                          (or (get policies subnet-id)
                              (get policies norm-sub)))
        welcome-lobby? (boolean (or (= norm-sub "bitecho.org/welcome-01")
                                    (and (map? explicit-policy)
                                         (or (seq (:muted-pubkeys explicit-policy))
                                             (map? (:welcome-rate-limit explicit-policy))))))]
    (if-not welcome-lobby?
      {:admitted? true :state state}
      (let [sender-key (normalize-lobby-sender-key sender-pubkey)
            raw-muted (concat (when (coll? (:muted-pubkeys explicit-policy))
                                (:muted-pubkeys explicit-policy))
                              (when (coll? (:welcome-muted-pubkeys state))
                                (:welcome-muted-pubkeys state)))
            muted-set (into #{} (keep (fn [pk]
                                        (or (canonical-raw32-pubkey-hex pk)
                                            (normalize-pubkey-hex pk))))
                            raw-muted)]
        (if (contains? muted-set sender-key)
          (let [diag {:effect :diagnose
                      :reason :welcome-sender-muted
                      :subnet-id norm-sub
                      :sender sender-key
                      :now-ms now-ms}
                new-st (-> state
                           (update-in [:diagnostics :rejected] inc0)
                           (update-in [:diagnostics :welcome-sender-muted] inc0))]
            {:admitted? false
             :error :welcome-sender-muted
             :state new-st
             :effects [diag]})
          (let [rl-cfg (merge default-welcome-rate-limit
                              (when (map? (:welcome-rate-limit state)) (:welcome-rate-limit state))
                              (when (map? (:welcome-rate-limit explicit-policy)) (:welcome-rate-limit explicit-policy)))
                max-per-win (max 1 (long (or (:max-per-window rl-cfg) 5)))
                win-ms (max 1 (long (or (:window-ms rl-cfg) 60000)))
                max-senders (max 1 (long (or (:max-tracked-senders rl-cfg) 2048)))
                prev-now (long (or (:welcome-last-now-ms state) 0))
                cand-now (if (and (number? now-ms) (pos? (long now-ms)))
                           (long now-ms)
                           (max 1 prev-now))
                eff-now (max cand-now prev-now)
                cutoff (- eff-now win-ms)
                windows0 (or (:welcome-rate-windows state) {})
                cur-ts (vec (filter #(>= (long %) cutoff) (get windows0 sender-key [])))
                ;; Keep monotonic clock even when rejecting
                st-clock (assoc state :welcome-last-now-ms eff-now)]
            (if (>= (count cur-ts) max-per-win)
              (let [oldest (long (first cur-ts))
                    retry-after (max 1 (- (+ oldest win-ms) eff-now))
                    diag {:effect :diagnose
                          :reason :welcome-rate-limited
                          :subnet-id norm-sub
                          :sender sender-key
                          :limit max-per-win
                          :window-ms win-ms
                          :retry-after-ms retry-after
                          :now-ms eff-now}
                    new-st (-> st-clock
                               (assoc-in [:welcome-rate-windows sender-key] cur-ts)
                               (update-in [:diagnostics :rejected] inc0)
                               (update-in [:diagnostics :welcome-rate-limited] inc0))]
                {:admitted? false
                 :error :welcome-rate-limited
                 :retry-after-ms retry-after
                 :state new-st
                 :effects [diag]})
              (let [updated-win (assoc windows0 sender-key (conj cur-ts eff-now))
                    ;; Prune expired entries & cap to max-tracked-senders (evict oldest-seen first)
                    [bounded-win evicted-cnt]
                    (if (<= (count updated-win) max-senders)
                      [updated-win 0]
                      (let [pruned (reduce-kv
                                    (fn [acc k ts]
                                      (let [live (vec (filter #(>= (long %) cutoff) ts))]
                                        (if (seq live) (assoc acc k live) acc)))
                                    {}
                                    updated-win)
                            pruned-evicted (- (count updated-win) (count pruned))]
                        (if (<= (count pruned) max-senders)
                          [pruned pruned-evicted]
                          (let [excess (- (count pruned) max-senders)
                                ordered-old (->> pruned
                                                 (remove (fn [[k _]] (= k sender-key)))
                                                 (sort-by (fn [[_ ts]] (long (peek ts))))
                                                 (take excess)
                                                 (map first))
                                trimmed (apply dissoc pruned ordered-old)]
                            [trimmed (+ pruned-evicted (count ordered-old))]))))
                    next-st (cond-> (assoc st-clock :welcome-rate-windows bounded-win)
                              (pos? evicted-cnt)
                              (update-in [:diagnostics :welcome-rate-windows-evicted]
                                         (fnil + 0)
                                         evicted-cnt))]
                {:admitted? true
                 :state next-st}))))))))

(defn check-subnet-confidentiality-admission
  "Pure Sans-IO BIP B Flip #3 + DEV-SUBNET-LOCKDOWN-WELCOME01 server-side broadcast
   confidentiality gate (`T-ENC-3`, `T-ENC-4`):
   - Looks up `:subnet-policies` in `state` by exact or lowercased trimmed `subnet-id`.
   - When an explicit policy map is present, delegates to `sb/check-broadcast-confidentiality`.
   - On cold boot (no explicit policy entry), `config/private-by-default-subnet?` subnets
     (`chat/*` and `bitecho.org/{team,dev,ops,infra,observability}`) fail closed to encrypted-only
     (`:cleartext-rejected-on-encrypted-subnet`), while public subnets (`bitecho.org/welcome-01`,
     `devnet.bitecho.org`) allow cleartext."
  [state subnet-id inner-type inner-msg]
  (let [norm-sub (when (non-blank-str? subnet-id)
                   (str/lower-case (str/trim subnet-id)))
        policies (get state :subnet-policies {})
        policy (when norm-sub
                 (or (get policies subnet-id)
                     (get policies norm-sub)))
        eff-policy (cond
                     (map? policy) policy
                     (and norm-sub (config/private-by-default-subnet? norm-sub))
                     cold-boot-private-confidentiality-policy
                     :else nil)
        norm-type (when inner-type
                    (if (= inner-type :broadcast) :p2p-broadcast inner-type))
        env (cond-> (if (map? inner-msg) inner-msg {})
              norm-type (assoc :type norm-type :bitecho/type norm-type))]
    (if (map? eff-policy)
      (sb/check-broadcast-confidentiality eff-policy env)
      {:ok? true})))

(defn check-gossip-wire-confidentiality
  "Pure Sans-IO BIP B Flip #3 + DEV-SUBNET-LOCKDOWN-WELCOME01 gate for direct WebRTC
   DataChannel gossip wire bytes or cached gossip message maps (`Lumen H1`). Always decodes
   broadcast frames (even on cold boot with empty `subnet-policies`) so private-by-default
   subnets fail closed on cleartext gossip."
  [subnet-policies wire-bytes-or-msg]
  (let [decoded (cond
                  (map? wire-bytes-or-msg) wire-bytes-or-msg
                  (bytes? wire-bytes-or-msg)
                  (try (fressian/decode-wire wire-bytes-or-msg)
                       (catch #?(:clj Exception :cljs :default) _ nil))
                  :else nil)
        raw-inner (when (map? decoded)
                    (or (get-in decoded [:event :message :payload])
                        (get-in decoded [:message :payload])
                        (when (= 2 (:v decoded)) (get-in decoded [:body :body :payload]))
                        (:payload decoded)))
        inner-msg (cond
                    (bytes? raw-inner)
                    (let [m (try (fressian/decode-wire raw-inner)
                                 (catch #?(:clj Exception :cljs :default) _ nil))]
                      (when (map? m) m))
                    (map? raw-inner) raw-inner
                    :else nil)
        raw-type (or (:bitecho/type inner-msg)
                     (:type inner-msg)
                     (:bitecho/type decoded)
                     (get-in decoded [:event :type])
                     (:type decoded))
        inner-type (when raw-type (keyword raw-type))
        broadcast-frame? (contains? #{:p2p-broadcast :p2p-encrypted-broadcast :broadcast} inner-type)]
    (if-not broadcast-frame?
      {:ok? true}
      (let [eff-sub (resolve-effective-broadcast-subnet-id inner-msg decoded)]
        (check-subnet-confidentiality-admission {:subnet-policies (if (map? subnet-policies) subnet-policies {})}
                                                eff-sub
                                                inner-type
                                                inner-msg)))))

(defn check-subnet-read-admission
  "Pure Sans-IO BIP A Wave 2 (U2/U3/U5) server-side `:read-policy` admission check for
   broadcast polling, DataChannel fanout, and private artifact reads.
   - Looks up `:subnet-policies` in `state` by exact or lowercased trimmed `subnet-id`.
   - On cold boot (no explicit policy entry), `config/private-by-default-subnet?` subnets
     (`chat/*` and `bitecho.org/{team,dev,ops,infra,observability}`) fail closed to `:allowlist`
     pre-admitting all 6 `config/default-circle-member-pubkeys` (and valid `\"read\"`/`\"broadcast\"`
     DACs signed by those anchors).
   - If an explicit policy omits `:read-policy` / `:subnet/read-policy`, private-by-default subnets
     still fail closed to `:allowlist` (inheriting `:allowlist`/`:trust-anchors`), while public
     subnets default to `:public`.
   - Unknown policy modes fail closed."
  [state subnet-id reader-pubkey dac current-epoch]
  (let [norm-sub (when (non-blank-str? subnet-id)
                   (str/lower-case (str/trim subnet-id)))
        norm-reader (or (principal/canonical-principal-id reader-pubkey {:allow-v0? true})
                        (normalize-pubkey-hex reader-pubkey))
        policies (get state :subnet-policies {})
        explicit-policy (when norm-sub
                          (or (get policies subnet-id)
                              (get policies norm-sub)))
        private-default? (boolean (and norm-sub (config/private-by-default-subnet? norm-sub)))
        eff-policy (cond
                     (map? explicit-policy) explicit-policy
                     private-default?
                     (let [circle-keys (set (vals config/default-circle-member-pubkeys))]
                       {:read-policy :allowlist
                        :allowlist circle-keys
                        :trust-anchors circle-keys})
                     :else {:read-policy :public})
        mode (or (:read-policy eff-policy)
                 (:subnet/read-policy eff-policy)
                 (if private-default? :allowlist :public))]
    (case mode
      :public
      {:admitted? true :policy :public}

      (:allowlist :dac)
      (let [allowlist (into #{}
                            (keep #(principal/canonical-principal-id % {:allow-v0? true}))
                            (concat (or (:read-allowlist eff-policy) #{})
                                    (or (:allowlist eff-policy) #{})))
            trust-anchors (into #{} (keep #(principal/canonical-principal-id % {:allow-v0? true})) (or (:trust-anchors eff-policy) #{}))
            eff-epoch (long (or current-epoch (:current-epoch state) 0))
            revoked (or (:revoked-dac-ids state) #{})
            rot-reg (:rotation-registry state)
            allowlisted? (boolean (and norm-reader (some #(principal/principal-equal? norm-reader % rot-reg) allowlist)))
            dac-ok? (boolean
                     (and (not allowlisted?)
                          norm-reader
                          (pos? eff-epoch)
                          (map? dac)
                          (seq trust-anchors)
                          (or (:ok? (data/verify-dac dac {:expected-agent-pubkey norm-reader
                                                          :trust-anchors trust-anchors
                                                          :current-epoch eff-epoch
                                                          :revoked-dac-ids revoked
                                                          :required-scope "read"
                                                          :rotation-registry rot-reg}))
                              (:ok? (data/verify-dac dac {:expected-agent-pubkey norm-reader
                                                          :trust-anchors trust-anchors
                                                          :current-epoch eff-epoch
                                                          :revoked-dac-ids revoked
                                                          :required-scope "broadcast"
                                                          :rotation-registry rot-reg})))))]
        (if (or allowlisted? dac-ok?)
          {:admitted? true :policy mode}
          {:admitted? false :policy mode :reason :subnet-read-denied}))

      ;; Fail closed on any unrecognized read-policy
      {:admitted? false :policy mode :reason :subnet-read-denied})))

;; =============================================================================
;; 2. Canonical Poll Proof-of-Possession (PoP)
;; =============================================================================

(def default-max-poll-skew-epochs
  "Default accepted epoch skew window (+/- 120 epochs) for `bitecho-relay-poll-v2` auth."
  120)

(def ^:private max-safe-poll-epoch
  "JS/JVM safe integer upper bound (2^53 - 1) checked before any `long` coercion."
  9007199254740991)

(defn- parse-safe-poll-epoch
  "Parses a positive poll epoch integer or canonical decimal string within `[1, 2^53 - 1]`.
   Returns nil on invalid, zero, negative, or out-of-range inputs (never throws)."
  [v]
  (cond
    (integer? v)
    (when (and (pos? v) (<= v max-safe-poll-epoch))
      (long v))

    (string? v)
    (let [s (str/trim v)]
      (when (re-matches #"[0-9]+" s)
        (try
          (let [parsed #?(:clj (BigInteger. s)
                          :cljs (js/Number s))]
            (when #?(:clj (and (pos? (.signum parsed))
                               (<= (.compareTo parsed (BigInteger/valueOf max-safe-poll-epoch)) 0))
                     :cljs (and (js/Number.isSafeInteger parsed) (pos? parsed)))
              (long parsed)))
          (catch #?(:clj Exception :cljs :default) _ nil))))

    :else nil))

(defn poll-signing-str
  "Canonical signing string for legacy HTTP relay poll PoP (v1, wall-clock timestamp)."
  [pubkey since-seq timestamp-ms nonce]
  (let [pk (str/lower-case (str/trim (str (or pubkey ""))))
        seq-num (long (or since-seq 0))
        ts (long (or timestamp-ms 0))
        n (str (or nonce ""))]
    (str "bitecho-relay-poll-v1|" pk "|" seq-num "|" ts "|" n)))

(defn poll-signing-str-v2
  "Canonical domain-separated signing string for epoch-native HTTP relay poll PoP (v2, Wave 10A).
   Zero wall-clock dependency; binds `poll-epoch` directly."
  [pubkey since-seq poll-epoch nonce]
  (let [pk (str/lower-case (str/trim (str (or pubkey ""))))
        seq-num (long (or since-seq 0))
        ep (long (or poll-epoch 0))
        n (str (or nonce ""))]
    (str "bitecho-relay-poll-v2|" pk "|" seq-num "|" ep "|" n)))

(defn sign-poll-request-v2
  "Signs an epoch-native v2 poll request using caller's Ed25519 private key.
   Returns 128-hex lowercase signature."
  [privkey-bytes {:keys [pubkey since-seq nonce] :as req}]
  (let [ep (or (:poll-epoch req) (:poll_epoch req))
        s (poll-signing-str-v2 pubkey since-seq ep nonce)
        sig (crypto/sign privkey-bytes (fressian/utf8->bytes s))]
    (if (string? sig) sig (basalt/bytes->hex sig))))

(defn build-poll-auth-fields
  "Wave 11A pure client helper for `/relay/v1/poll` and `/relay/v1/ack` authentication.
   - When `:poll-epoch`/`:poll_epoch` is a positive bounded integer AND `:force-v1?` is not true,
     signs domain-separated `bitecho-relay-poll-v2` and returns `{:auth-version :v2 :sig ... :poll-epoch ep}`.
   - Otherwise signs legacy v1 wall-clock PoP and strictly OMITS `:poll-epoch` (never emitting 0 or nil)."
  [privkey-bytes {:keys [pubkey since-seq timestamp-ms nonce force-v1?] :as req}]
  (let [raw-ep (when-not (true? force-v1?)
                 (or (:poll-epoch req) (:poll_epoch req)))
        ep (parse-safe-poll-epoch raw-ep)]
    (if ep
      {:auth-version :v2
       :poll-epoch ep
       :sig (sign-poll-request-v2 privkey-bytes (assoc req :poll-epoch ep))}
      {:auth-version :v1
       :sig (let [s (poll-signing-str pubkey since-seq timestamp-ms nonce)
                  sig (crypto/sign privkey-bytes (fressian/utf8->bytes s))]
              (if (string? sig) sig (basalt/bytes->hex sig)))})))

(defn should-fallback-poll-auth-v1?
  "Wave 11A pure fail-closed N-1 rolling-upgrade fallback predicate for `/relay/v1/poll` & `/relay/v1/ack`.
   Returns `true` ONLY when an N-1 relay (without `auth_v2: true` and without a v2 `reason`)
   rejects with HTTP 403 (or statusless parsed JSON `{:ok false}`) `poll-auth-failed` / `poll-skew-exceeded`.
   Strictly `false` (ZERO downgrade) on HTTP 503 / `poll-epoch-unsynced`, `auth_v2: true`,
   any `reason`, `poll-replay-rejected`, `poll-rate-limited`, or `invalid-poll-epoch`."
  [{:keys [status error reason auth-v2? body-str]}]
  (let [st (when (number? status) (long status))
        status-ok? (or (nil? st) (= 403 st))
        err-s (some-> (or (when (keyword? error) (name error))
                          (when (string? error) error))
                      str/trim str/lower-case)
        reason-s (some-> (or (when (keyword? reason) (name reason))
                             (when (string? reason) reason))
                         str/trim str/lower-case)
        body-v2? (boolean (and (string? body-str)
                               (re-find #"\"auth_v2\"\s*:\s*true" body-str)))
        v2-server? (boolean (or (true? auth-v2?)
                                body-v2?
                                (non-blank-str? reason-s)))]
    (boolean
     (and status-ok?
          (not v2-server?)
          (contains? #{"poll-auth-failed" "poll-skew-exceeded"} err-s)))))

(defn sign-poll-request
  "Signs a poll request using caller's Ed25519 private key. Returns 128-hex lowercase signature.
   When a positive integer `:poll-epoch`/`:poll_epoch` is supplied, automatically signs using
   domain-separated `bitecho-relay-poll-v2` (Wave 10A); otherwise signs legacy `v1`."
  [privkey-bytes {:keys [pubkey since-seq timestamp-ms nonce] :as req}]
  (if-let [ep (parse-safe-poll-epoch (or (:poll-epoch req) (:poll_epoch req)))]
    (sign-poll-request-v2 privkey-bytes (assoc req :poll-epoch ep))
    (let [s (poll-signing-str pubkey since-seq timestamp-ms nonce)
          sig (crypto/sign privkey-bytes (fressian/utf8->bytes s))]
      (if (string? sig) sig (basalt/bytes->hex sig)))))

(defn- lower-bound-idx
  "Pure O(log N) binary search over vector `v` in `[lo, hi)` returning the smallest
   index `i` where `(pred (nth v i))` is truthy, or `hi` if none match."
  [v lo hi pred]
  (loop [l (long lo)
         h (long hi)]
    (if (>= l h)
      l
      (let [mid (+ l (quot (- h l) 2))]
        (if (pred (nth v mid))
          (recur l mid)
          (recur (inc mid) h))))))

(defn- filter-broadcasts-by-subnet
  [entries sub-filter-set]
  (if (seq sub-filter-set)
    (if (contains? sub-filter-set "*")
      (vec entries)
      (filterv (fn [e]
                 (let [esub (str (or (:subnet-id e) (:subnet_id e) (get e "subnet_id") "global"))]
                   (contains? sub-filter-set esub)))
               entries))
    (vec entries)))

(defn select-poll-broadcasts
  "Wave 9C (Track 1C): Pure Sans-IO indexed broadcast delta selector shared by
   `reduce-relay :relay-poll` and `full_node_main.cljs` long-poll `finish!`.
   Uses O(1) caught-up fast-path + O(log N) binary search on `:broadcast-seq`-sorted
   monotonic `:broadcasts` (never O(N) per poll on live relay states), with an exact
   linear fallback for synthetic/unsorted states (`Axiom 2920 M1` + `L1`)."
  [state raw-since-bseq now-ms sub-filter-set]
  (let [max-bcast-seq (long (get state :next-broadcast-seq 0))
        raw-sb (long (or raw-since-bseq 0))
        since-bseq (if (> raw-sb max-bcast-seq) 0 raw-sb)
        now (long (or now-ms 0))
        ttl-ms (long (get state :ttl-ms 86400000))
        cutoff-ms (- now ttl-ms)
        bcasts (get state :broadcasts [])
        fast-eligible? (and (true? (:broadcasts-sorted? state))
                            (true? (:broadcasts-ts-monotonic? state))
                            (vector? bcasts))]
    (if fast-eligible?
      (let [n (count bcasts)]
        (if (zero? n)
          {:eff-since-bseq since-bseq
           :min-available-broadcast-seq (if (pos? max-bcast-seq) (inc max-bcast-seq) 0)
           :last-broadcast-seq since-bseq
           :all-bcasts []
           :filtered-bcasts []}
          (let [lo-ttl (cond
                         (<= now 0) 0
                         (>= (long (:received-at (nth bcasts 0) 0)) cutoff-ms) 0
                         (< (long (:received-at (nth bcasts (dec n)) 0)) cutoff-ms) n
                         :else (lower-bound-idx
                                bcasts 1 n
                                #(>= (long (:received-at % 0)) cutoff-ms)))]
            (if (>= lo-ttl n)
              {:eff-since-bseq since-bseq
               :min-available-broadcast-seq (if (pos? max-bcast-seq) (inc max-bcast-seq) 0)
               :last-broadcast-seq since-bseq
               :all-bcasts []
               :filtered-bcasts []}
              (let [min-avail-bseq (long (:broadcast-seq (nth bcasts lo-ttl)))
                    last-seq (long (:broadcast-seq (nth bcasts (dec n))))]
                (if (<= last-seq since-bseq)
                  {:eff-since-bseq since-bseq
                   :min-available-broadcast-seq min-avail-bseq
                   :last-broadcast-seq since-bseq
                   :all-bcasts []
                   :filtered-bcasts []}
                  (let [lo-seq (if (> (long (:broadcast-seq (nth bcasts lo-ttl))) since-bseq)
                                 lo-ttl
                                 (lower-bound-idx
                                  bcasts (inc lo-ttl) n
                                  #(> (long (:broadcast-seq %)) since-bseq)))
                        all-bcasts (subvec bcasts lo-seq n)
                        filtered-bcasts (filter-broadcasts-by-subnet all-bcasts sub-filter-set)]
                    {:eff-since-bseq since-bseq
                     :min-available-broadcast-seq min-avail-bseq
                     :last-broadcast-seq last-seq
                     :all-bcasts all-bcasts
                     :filtered-bcasts filtered-bcasts})))))))
      ;; Synthetic / unsorted / backward-clock fallback: exact verbatim linear scan
      (let [retained-bcasts (filterv (fn [e]
                                       (or (<= now 0)
                                           (>= (long (:received-at e 0)) cutoff-ms)))
                                     bcasts)
            min-avail-bseq (if (seq retained-bcasts)
                             (long (apply min (map :broadcast-seq retained-bcasts)))
                             (if (pos? max-bcast-seq) (inc max-bcast-seq) 0))
            all-bcasts (filterv (fn [e] (> (long (:broadcast-seq e)) since-bseq))
                                retained-bcasts)
            max-bseq (if (seq all-bcasts)
                       (long (apply max (map :broadcast-seq all-bcasts)))
                       since-bseq)
            filtered-bcasts (filter-broadcasts-by-subnet all-bcasts sub-filter-set)]
        {:eff-since-bseq since-bseq
         :min-available-broadcast-seq min-avail-bseq
         :last-broadcast-seq max-bseq
         :all-bcasts all-bcasts
         :filtered-bcasts filtered-bcasts}))))

(defn- prune-expired-poll-nonces
  [used-nonces now cutoff]
  (if (pos? now)
    (persistent!
     (reduce-kv
      (fn [acc k t]
        (if (>= (long t) cutoff)
          (assoc! acc k t)
          acc))
      (transient {})
      used-nonces))
    used-nonces))

(defn- prune-expired-poll-nonces-v2
  [used-nonces cutoff-ep]
  (persistent!
   (reduce-kv
    (fn [acc k ep]
      (if (>= (long ep) cutoff-ep)
        (assoc! acc k ep)
        acc))
    (transient {})
    used-nonces)))

(defn- raw-poll-epoch-from-req
  [req]
  (cond
    (contains? req :poll-epoch) (:poll-epoch req)
    (contains? req :poll_epoch) (:poll_epoch req)
    (contains? req "poll-epoch") (get req "poll-epoch")
    (contains? req "poll_epoch") (get req "poll_epoch")
    :else nil))

(defn verify-poll-request
  "Verifies a canonical poll Proof-of-Possession (PoP) request map against relay state.
   Wave 9C: O(1) nonce replay check and amortized cap-bounded pruning (never evicts
   fresh nonces inside the replay window and fails closed at `max-nonces`).
   Wave 10A: N-1 dual-accept with strict anti-downgrade (`Axiom 2922 M1`):
   - When `poll-epoch` is present, validates strictly as domain-separated `bitecho-relay-poll-v2`
     against relay finalized epoch (zero wall-clock check, never falls back to `v1`, including
     cold-boot `server-epoch == 0` which fails closed `:poll-epoch-unsynced`).
   - Nonce uniqueness for `v2` is scoped per `[pubkey :poll-v2 relay-id nonce]` and retained for
     the full accepted `max-skew-epochs` window in both directions.
   - When `poll-epoch` is absent, accepts legacy `v1` wall-clock PoP tagged `:auth-version :v1`."
  ([req]
   (verify-poll-request {} req nil))
  ([state-or-req req-or-now]
   (if (number? req-or-now)
     (verify-poll-request {} state-or-req req-or-now)
     (verify-poll-request state-or-req req-or-now nil)))
  ([state req now-override]
   (let [pubkey (or (:pubkey req) (get req "pubkey"))
         since-seq (or (:since-seq req) (:since_seq req) (get req "since-seq") (get req "since_seq"))
         timestamp-ms (or (:timestamp-ms req) (:timestamp_ms req) (get req "timestamp-ms") (get req "timestamp_ms"))
         nonce (or (:nonce req) (get req "nonce"))
         signature (or (:signature req) (get req "signature"))
         now-ms (or now-override (:now-ms req) (:now_ms req) (get req "now-ms") (get req "now_ms"))
         now (long (or now-ms 0))
         max-n (long (get state :max-nonces 2048))
         norm-pk (when pubkey (normalize-pubkey-hex pubkey))
         nonce-str (str (or nonce ""))
         raw-poll-ep (raw-poll-epoch-from-req req)]
     (cond
       (or (nil? norm-pk) (not (re-matches v0-pubkey-hex-pattern norm-pk)))
       {:ok? false :error :poll-auth-failed :reason :invalid-pubkey}

       (or (str/blank? nonce-str) (str/blank? (str signature)))
       {:ok? false :error :poll-auth-failed :reason :missing-auth-fields}

       ;; Wave 10A: Explicit v2 path — NEVER falls back to v1 on any failure or cold boot
       (some? raw-poll-ep)
       (let [poll-ep (parse-safe-poll-epoch raw-poll-ep)
             raw-srv-ep (or (:current-epoch req) (:current_epoch req)
                            (:finalized-epoch req) (get req "current-epoch")
                            (:current-epoch state))
             srv-ep (parse-safe-poll-epoch raw-srv-ep)
             max-skew-ep (max 0 (let [s (:max-skew-epochs state)]
                                  (if (integer? s) (long s) default-max-poll-skew-epochs)))]
         (cond
           (nil? poll-ep)
           {:ok? false :error :poll-auth-failed :auth-version :v2 :reason :invalid-poll-epoch}

           (nil? srv-ep)
           {:ok? false :error :poll-epoch-unsynced :auth-version :v2}

           (> (Math/abs (- srv-ep poll-ep)) max-skew-ep)
           {:ok? false
            :error :poll-skew-exceeded
            :auth-version :v2
            :skew-epochs (Math/abs (- srv-ep poll-ep))
            :max-skew-epochs max-skew-ep}

           :else
           (let [relay-scope (str (or (:relay-id state) "relay-default"))
                 pair-v2 [norm-pk :poll-v2 relay-scope nonce-str]
                 used-v2 (let [un (get state :used-poll-nonces-v2 {})]
                           (if (map? un) un {}))
                 cutoff-ep (- srv-ep max-skew-ep)
                 existing-ep (get used-v2 pair-v2)
                 replay? (and (some? existing-ep) (>= (long existing-ep) cutoff-ep))
                 pruned-v2 (when (and (not replay?) (>= (count used-v2) max-n))
                             (prune-expired-poll-nonces-v2 used-v2 cutoff-ep))
                 at-cap? (and (some? pruned-v2) (>= (count pruned-v2) max-n))]
             (cond
               replay?
               {:ok? false :error :poll-replay-rejected :auth-version :v2 :pubkey norm-pk :nonce nonce-str}

               at-cap?
               {:ok? false :error :poll-rate-limited :auth-version :v2 :pubkey norm-pk}

               :else
               (let [signing-str (poll-signing-str-v2 norm-pk (or since-seq 0) poll-ep nonce-str)
                     sig-bytes (try (basalt/hex->bytes signature) (catch #?(:clj Exception :cljs :default) _ nil))
                     valid? (and (some? sig-bytes)
                                 (try (crypto/verify norm-pk (fressian/utf8->bytes signing-str) sig-bytes)
                                      (catch #?(:clj Exception :cljs :default) _ false)))]
                 (if valid?
                   (cond-> {:ok? true
                            :auth-version :v2
                            :pubkey norm-pk
                            :nonce nonce-str
                            :nonce-key pair-v2
                            :poll-epoch poll-ep
                            :nonce-epoch (max poll-ep srv-ep)
                            :now-ms (if (pos? now) now 0)}
                     (some? pruned-v2) (assoc :pruned-nonces-v2 pruned-v2))
                   {:ok? false :error :poll-auth-failed :auth-version :v2 :reason :invalid-signature}))))))

       ;; Legacy N-1 dual-accept v1 wall-clock path (only when poll-epoch is absent)
       :else
       (let [ts (long (or timestamp-ms 0))
             max-skew (long (get state :max-skew-ms 300000))
             cutoff (- now max-skew)
             used-nonces (let [un (get state :used-poll-nonces {})]
                           (if (map? un) un (into {} (map (fn [p] [p now])) un)))
             pair [norm-pk nonce-str]
             existing-ts (get used-nonces pair)
             replay? (and (some? existing-ts)
                          (or (<= now 0) (>= (long existing-ts) cutoff)))
             pruned-nonces (when (and (not replay?) (>= (count used-nonces) max-n))
                             (prune-expired-poll-nonces used-nonces now cutoff))
             at-cap? (and (some? pruned-nonces) (>= (count pruned-nonces) max-n))]
         (cond
           (or (<= ts 0)
               (and (pos? now) (> (Math/abs (- now ts)) max-skew)))
           {:ok? false :error :poll-skew-exceeded :auth-version :v1 :skew-ms (if (pos? ts) (Math/abs (- now ts)) now) :max-skew-ms max-skew}

           replay?
           {:ok? false :error :poll-replay-rejected :auth-version :v1 :pubkey norm-pk :nonce nonce-str}

           at-cap?
           {:ok? false :error :poll-rate-limited :auth-version :v1 :pubkey norm-pk}

           :else
           (let [signing-str (poll-signing-str norm-pk (or since-seq 0) ts nonce-str)
                 sig-bytes (try (basalt/hex->bytes signature) (catch #?(:clj Exception :cljs :default) _ nil))
                 valid? (and (some? sig-bytes)
                             (try (crypto/verify norm-pk (fressian/utf8->bytes signing-str) sig-bytes)
                                  (catch #?(:clj Exception :cljs :default) _ false)))]
             (if valid?
               (cond-> {:ok? true :auth-version :v1 :pubkey norm-pk :nonce nonce-str :now-ms (if (pos? now) now ts)}
                 (some? pruned-nonces) (assoc :pruned-nonces pruned-nonces))
               {:ok? false :error :poll-auth-failed :auth-version :v1 :reason :invalid-signature}))))))))

;; =============================================================================
;; 3. State Machine Helpers (Pure & Bounded)
;; =============================================================================

(defn- record-poll-nonce
  ([state pubkey nonce]
   (record-poll-nonce state pubkey nonce 0 nil))
  ([state pubkey nonce now-ms]
   (record-poll-nonce state pubkey nonce now-ms nil))
  ([state pubkey nonce now-ms pre-pruned-nonces]
   (let [now (long (or now-ms 0))
         max-skew (long (get state :max-skew-ms 300000))
         max-n (long (get state :max-nonces 2048))
         cutoff (- now max-skew)
         pair [pubkey (str nonce)]
         base (cond
                (map? pre-pruned-nonces)
                pre-pruned-nonces

                :else
                (let [un (get state :used-poll-nonces {})
                      m (if (map? un) un (into {} (map (fn [p] [p now])) un))]
                  (if (>= (count m) max-n)
                    (prune-expired-poll-nonces m now cutoff)
                    m)))]
     ;; Axiom 2926 L2: enforce cap even for direct non-verify callers
     (if (and (not (contains? base pair)) (>= (count base) max-n))
       (assoc state :used-poll-nonces base)
       (assoc state :used-poll-nonces (assoc base pair now))))))

(defn- record-poll-nonce-v2
  [state nonce-key nonce-epoch server-epoch pre-pruned-nonces-v2]
  (let [max-n (long (get state :max-nonces 2048))
        max-skew-ep (max 0 (let [s (:max-skew-epochs state)]
                             (if (integer? s) (long s) default-max-poll-skew-epochs)))
        cutoff-ep (- (long server-epoch) max-skew-ep)
        base (cond
               (map? pre-pruned-nonces-v2)
               pre-pruned-nonces-v2

               :else
               (let [un (get state :used-poll-nonces-v2 {})
                     m (if (map? un) un {})]
                 (if (>= (count m) max-n)
                   (prune-expired-poll-nonces-v2 m cutoff-ep)
                   m)))]
    (if (and (not (contains? base nonce-key)) (>= (count base) max-n))
      (assoc state :used-poll-nonces-v2 base)
      (assoc state :used-poll-nonces-v2 (assoc base nonce-key (long nonce-epoch))))))

(defn- record-seen-id
  [state envelope-id now-ms]
  (let [seen (get state :seen-ids {})
        order (get state :seen-id-order [])
        max-ids (long (max 1 (long (get state :max-seen-ids 4096))))]
    (if (contains? seen envelope-id)
      (assoc-in state [:seen-ids envelope-id] now-ms)
      (let [new-order (conj order envelope-id)
            drop-count (max 0 (- (count new-order) max-ids))
            evicted-ids (when (pos? drop-count) (subvec new-order 0 drop-count))
            trimmed-order (if (pos? drop-count) (subvec new-order drop-count) new-order)
            trimmed-seen (if (pos? drop-count)
                           (assoc (reduce dissoc seen evicted-ids) envelope-id now-ms)
                           (assoc seen envelope-id now-ms))]
        (cond-> (assoc state
                       :seen-ids trimmed-seen
                       :seen-id-order trimmed-order)
          (pos? drop-count)
          (update-in [:diagnostics :seen-ids-evicted] (fnil + 0) drop-count))))))

(defn- lookup-cached-spendable
  [cached-chain-state norm-sender]
  (when (and (map? cached-chain-state) (some? norm-sender))
    (let [balances (or (:balances cached-chain-state) (get cached-chain-state "balances") {})
          entry (or (get balances norm-sender)
                    (get balances (str/lower-case norm-sender)))]
      (cond
        (number? entry) (long entry)
        (map? entry) (long (or (:spendable entry) (:balance entry) (get entry "spendable") (get entry "balance") 0))
        :else 0))))

(defn- check-relay-balance-and-pending-burn
  "Pure BIP-A U7-1 pre-check: when `:cached-chain-state` is configured on relay state,
   verifies `(- spendable pending-reserved) >= burn-amt` (reconciling pending-burn when epoch advances)
   unless `:balance-proof-verified?` or a verified `:spend-dac` fallback is present."
  [state norm-sender burn-amt event]
  (let [ccs (:cached-chain-state state)]
    (if (or (nil? ccs)
            (<= (long (or burn-amt 0)) 0)
            (:from-validator? event)
            (:balance-proof-verified? event))
      {:ok? true :state state}
      (let [cached-ep (long (or (:epoch ccs) (get ccs "epoch") 0))
            pending-ep (long (or (:pending-burn-epoch state) 0))
            pending-map (if (= cached-ep pending-ep)
                          (get state :pending-burn-by-sender {})
                          {})
            spendable (long (or (lookup-cached-spendable ccs norm-sender) 0))
            reserved (long (get pending-map norm-sender 0))
            available (- spendable reserved)]
        (if (< available burn-amt)
          {:ok? false
           :spendable spendable
           :reserved reserved
           :available available
           :required burn-amt}
          {:ok? true
           :state (-> state
                      (assoc :pending-burn-epoch cached-ep
                             :pending-burn-by-sender (assoc pending-map norm-sender (+ reserved burn-amt))))})))))

(defn- check-unsolicited-p2p-cap
  "Pure BIP-A U7-3 pre-check: caps unsolicited `p2p-relay-eligible?` messages per unknown sender
   within `:unsolicited-p2p-window-ms`, AND strictly bounds the `:unsolicited-p2p-counts` table
   to `<= :max-tracked-p2p-senders` (Axiom 1b M1 / Prism M1 / Nexus #2) with TTL pruning + FIFO
   eviction so Sybil keypair rotation cannot cause unbounded memory growth."
  [state norm-sender now-ms]
  (let [known (get state :known-p2p-senders #{})]
    (if (or (nil? norm-sender) (contains? known norm-sender))
      {:ok? true :state state}
      (let [max-cnt (long (get state :max-unsolicited-p2p-per-sender 32))
            win-ms (long (get state :unsolicited-p2p-window-ms 60000))
            max-senders (long (max 1 (long (get state :max-tracked-p2p-senders 2048))))
            cutoff (- now-ms win-ms)
            counts0 (get state :unsolicited-p2p-counts {})
            order0 (get state :unsolicited-p2p-order [])
            prev-ts (get counts0 norm-sender [])
            active-ts (if (pos? now-ms)
                        (filterv (fn [t] (>= (long t) cutoff)) prev-ts)
                        prev-ts)]
        (if (>= (count active-ts) max-cnt)
          {:ok? false :count (count active-ts) :limit max-cnt}
          (let [existing? (contains? counts0 norm-sender)
                ;; If at capacity on a brand-new sender, prune expired senders first, then FIFO-evict
                [counts1 order1 evicted-cnt]
                (if (and (not existing?) (>= (count counts0) max-senders))
                  (let [live-order (if (pos? now-ms)
                                     (filterv (fn [pk]
                                                (let [ts (get counts0 pk [])]
                                                  (some #(>= (long %) cutoff) ts)))
                                              order0)
                                     order0)
                        live-set (set live-order)
                        pruned-counts (select-keys counts0 live-set)
                        expired-cnt (- (count counts0) (count pruned-counts))
                        need-drop (max 0 (inc (- (count live-order) max-senders)))
                        fifo-evicted (when (pos? need-drop) (subvec live-order 0 need-drop))
                        final-order (if (pos? need-drop) (subvec live-order need-drop) live-order)
                        final-counts (if (pos? need-drop)
                                       (reduce dissoc pruned-counts fifo-evicted)
                                       pruned-counts)]
                    [final-counts final-order (+ expired-cnt need-drop)])
                  [counts0 order0 0])
                next-counts (assoc counts1 norm-sender (conj active-ts now-ms))
                next-order (if existing? order1 (conj order1 norm-sender))]
            {:ok? true
             :state (cond-> (assoc state
                                   :unsolicited-p2p-counts next-counts
                                   :unsolicited-p2p-order next-order)
                      (pos? evicted-cnt)
                      (update-in [:diagnostics :unsolicited-p2p-senders-evicted] (fnil + 0) evicted-cnt))}))))))

(defn- record-envelope-and-gossip-ids
  [state envelope-id gossip-id now-ms]
  (cond-> (record-seen-id state envelope-id now-ms)
    (and gossip-id (not= gossip-id envelope-id)) (record-seen-id gossip-id now-ms)))

(defn- snap-get
  ([m k] (or (get m k) (get m (name k))))
  ([m k s2] (or (get m k) (get m (name k)) (get m s2)))
  ([m k k2 s2] (or (get m k) (get m (name k)) (get m k2) (get m s2))))

(defn canonical-escrow-entry-str
  "Formats a single escrow map into canonical colon-separated representation:
   <escrow-id>:<payer>:<receiver>:<amount>:<deliverable-hash>:<created-epoch>:<expires-epoch>:<status-name>:<settled-epoch-or-empty>:<net-amount-or-empty>:<refund-reason-or-empty>"
  [esc]
  (let [eid (or (snap-get esc :escrow-id :escrow_id "escrow_id") "")
        payer (or (snap-get esc :payer) "")
        receiver (or (snap-get esc :receiver) (snap-get esc :recipient) "")
        amt (long (or (snap-get esc :amount) 0))
        dh (or (snap-get esc :deliverable-hash :deliverable_hash "deliverable_hash") "")
        cr-ep (long (or (snap-get esc :created-epoch :created_epoch "created_epoch") 0))
        exp-ep (long (or (snap-get esc :expires-epoch :expires_epoch "expires_epoch") 0))
        st-name (name (or (snap-get esc :status) :locked))
        settled-ep (str (or (snap-get esc :settled-epoch :settled_epoch "settled_epoch") ""))
        net-amt (str (or (snap-get esc :net-amount :net_amount "net_amount") ""))
        raw-ref (snap-get esc :refund-reason :refund_reason "refund_reason")
        refund-re (cond
                    (nil? raw-ref) ""
                    (keyword? raw-ref) (name raw-ref)
                    :else (str raw-ref))]
    (str eid ":" payer ":" receiver ":" amt ":" dh ":" cr-ep ":" exp-ep ":" st-name ":" settled-ep ":" net-amt ":" refund-re)))

(defn canonical-vault-spend-dac-entry-str
  "Canonical deterministic string representation of a single `:vault-spend-dac` entry for snapshot signing."
  [d]
  (let [dac-id (str (or (snap-get d :dac-id :dac_id "dac_id") ""))
        vault-id (str (or (snap-get d :vault-id :vault_id "vault_id") ""))
        holder (str (or (snap-get d :holder-pubkey :holder_pubkey "holder_pubkey") (snap-get d :holder) ""))
        bps (long (or (snap-get d :max-per-epoch-bps :max_per_epoch_bps "max_per_epoch_bps") 0))
        issued-ep (long (or (snap-get d :issued-epoch :issued_epoch "issued_epoch") 0))
        exp-ep (long (or (snap-get d :expires-epoch :expires_epoch "expires_epoch") 0))
        revoked? (boolean (or (snap-get d :revoked?) (snap-get d :revoked)
                              (= :revoked (:status d)) (= "revoked" (get d "status"))))]
    (str dac-id "," vault-id "," holder "," bps "," issued-ep "," exp-ep "," (if revoked? "revoked" "active"))))

(defn canonical-chain-state-snapshot-str
  "Computes deterministic canonical representation of a chain state snapshot:
   bitecho-chain-state-snapshot-v1|<validator-pubkey>|<pubkey>|<finalized-epoch>|<balance>|<spendable>|<seq>|<comma-joined-deps>|<canonical-escrows-str>|<nonce>[|vdacs:<canonical-vdacs-str>][|gen:<gen>][|gcid:<gcid>]"
  [snapshot]
  (let [val-pub (or (snap-get snapshot :validator-pubkey "validator_pubkey") (snap-get snapshot :validator) "")
        pk (or (snap-get snapshot :pubkey) "")
        fin-ep (long (or (snap-get snapshot :finalized-epoch "finalized_epoch") 0))
        bal (long (or (snap-get snapshot :balance) 0))
        spd (long (or (snap-get snapshot :spendable) 0))
        seq-num (long (or (snap-get snapshot :seq) 0))
        deps (vec (or (snap-get snapshot :deps) []))
        deps-str (str/join "," deps)
        raw-escrows (or (snap-get snapshot :escrows) [])
        escrows-vec (if (map? raw-escrows) (vals raw-escrows) (vec raw-escrows))
        sorted-escrows (sort-by #(str (or (snap-get % :escrow-id :escrow_id "escrow_id") "")) escrows-vec)
        escrows-str (str/join ";" (map canonical-escrow-entry-str sorted-escrows))
        raw-vdacs (or (snap-get snapshot :vault-spend-dacs :vault_spend_dacs "vault_spend_dacs") [])
        vdacs-vec (if (map? raw-vdacs) (vals raw-vdacs) (vec raw-vdacs))
        sorted-vdacs (sort-by #(str (or (snap-get % :dac-id :dac_id "dac_id") "")) vdacs-vec)
        vdacs-str (when (seq sorted-vdacs)
                    (str/join ";" (map canonical-vault-spend-dac-entry-str sorted-vdacs)))
        nonce (or (snap-get snapshot :nonce) "")
        raw-gen (snap-get snapshot :network-generation :network_generation "network_generation")
        snap-gen (cond
                   (integer? raw-gen) (long raw-gen)
                   (and (string? raw-gen) (re-matches #"-?\d+" (str/trim raw-gen)))
                   #?(:clj (Long/parseLong (str/trim raw-gen))
                      :cljs (js/parseInt (str/trim raw-gen) 10))
                   :else 1)
        raw-gcid (snap-get snapshot :network-genesis-cid :network_genesis_cid "network_genesis_cid")
        snap-gcid (when (and (some? raw-gcid) (not (str/blank? (str raw-gcid))))
                    (str/lower-case (str/trim (str raw-gcid))))]
    (str "bitecho-chain-state-snapshot-v1|"
         val-pub "|"
         pk "|"
         fin-ep "|"
         bal "|"
         spd "|"
         seq-num "|"
         deps-str "|"
         escrows-str "|"
         nonce
         (when (seq vdacs-str) (str "|vdacs:" vdacs-str))
         (when (> snap-gen 1) (str "|gen:" snap-gen))
         (when (seq snap-gcid) (str "|gcid:" snap-gcid)))))

(defn verify-chain-state-snapshot-signature
  "Verifies that a chain state snapshot map has a valid Ed25519 signature from its validator-pubkey."
  [snapshot]
  (when (map? snapshot)
    (let [val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey")
                      (:validator snapshot)
                      (get snapshot "validator"))
          sig (or (:signature snapshot) (get snapshot "signature"))]
      (when (and (string? val-pub) (not (str/blank? val-pub))
                 (string? sig) (not (str/blank? sig)))
        (try
          (let [val-pub-bytes (basalt/hex->bytes val-pub)
                sig-bytes (basalt/hex->bytes sig)
                canonical-str (canonical-chain-state-snapshot-str snapshot)]
            (boolean
             (and val-pub-bytes sig-bytes
                  (crypto/verify val-pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes))))
          (catch #?(:clj Exception :cljs :default) _ false))))))

(defn- normalize-vault-spend-dac-entry
  "Normalizes a single `:vault-spend-dac` entry (EDN keyword-keyed or JSON string-keyed)
   into a canonical keyword-keyed map while preserving `:epoch-spent` when present."
  [d]
  (when (map? d)
    (let [dac-id (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))
          vault-id (str (or (:vault-id d) (get d "vault-id") (:vault_id d) (get d "vault_id") ""))
          holder (str (or (:holder-pubkey d) (get d "holder-pubkey") (:holder_pubkey d) (get d "holder_pubkey")
                          (:holder d) (get d "holder") ""))
          bps (long (or (:max-per-epoch-bps d) (get d "max-per-epoch-bps")
                        (:max_per_epoch_bps d) (get d "max_per_epoch_bps") 0))
          issued-ep (long (or (:issued-epoch d) (get d "issued-epoch")
                              (:issued_epoch d) (get d "issued_epoch") 0))
          exp-ep (long (or (:expires-epoch d) (get d "expires-epoch")
                           (:expires_epoch d) (get d "expires_epoch") 0))
          revoked? (boolean (or (:revoked? d) (get d "revoked?") (:revoked d) (get d "revoked")
                                (= :revoked (:status d)) (= "revoked" (get d "status"))))
          raw-epoch-spent (or (:epoch-spent d) (get d "epoch-spent")
                              (:epoch_spent d) (get d "epoch_spent"))
          epoch-spent (when (map? raw-epoch-spent)
                        (reduce-kv (fn [acc k v]
                                     (let [ek (cond
                                                (integer? k) (long k)
                                                (and (string? k) (re-matches #"-?\d+" k))
                                                #?(:clj (Long/parseLong k)
                                                   :cljs (js/parseInt k 10))
                                                :else k)]
                                       (assoc acc ek (long (or v 0)))))
                                   {}
                                   raw-epoch-spent))]
      (cond-> {:dac-id dac-id
               :vault-id vault-id
               :holder-pubkey holder
               :max-per-epoch-bps bps
               :issued-epoch issued-ep
               :expires-epoch exp-ep
               :revoked? revoked?}
        (some? epoch-spent)
        (assoc :epoch-spent epoch-spent)))))

(defn normalize-verified-chain-state-snapshot
  "Pure canonical normalizer and Ed25519 signature verifier for a `:chain-state-snapshot`
   received over mesh (Fressian/EDN) or peer HTTP fallback (JSON string-keyed maps).
   Preserves `:vault-spend-dacs` (handling keyword/string kebab-case and snake_case keys)
   and returns the normalized snapshot map iff `verify-chain-state-snapshot-signature` passes,
   else `nil`."
  [s]
  (when (map? s)
    (let [val-pub (or (:validator-pubkey s) (get s "validator_pubkey") (get s "validator-pubkey")
                      (:validator_pubkey s) (:validator s) (get s "validator"))
          pk (or (:pubkey s) (get s "pubkey"))
          fin-ep (long (or (:finalized-epoch s) (get s "finalized_epoch") (get s "finalized-epoch")
                           (:finalized_epoch s) 0))
          bal (long (or (:balance s) (get s "balance") 0))
          spd (long (or (:spendable s) (get s "spendable") bal 0))
          sq (long (or (:seq s) (get s "seq") 0))
          deps (vec (or (:deps s) (get s "deps") []))
          raw-escrows (or (:escrows s) (get s "escrows") [])
          escrows (vec (if (map? raw-escrows) (vals raw-escrows) raw-escrows))
          raw-vdacs (or (:vault-spend-dacs s) (get s "vault-spend-dacs")
                        (:vault_spend_dacs s) (get s "vault_spend_dacs"))
          vdacs-vec (cond
                      (map? raw-vdacs) (vals raw-vdacs)
                      (sequential? raw-vdacs) raw-vdacs
                      :else nil)
          normalized-vdacs (when (seq vdacs-vec)
                             (vec (keep normalize-vault-spend-dac-entry vdacs-vec)))
          nonce (str (or (:nonce s) (get s "nonce") ""))
          sig (or (:signature s) (get s "signature"))
          raw-gen (or (:network-generation s) (get s "network-generation")
                      (:network_generation s) (get s "network_generation"))
          raw-gcid (or (:network-genesis-cid s) (get s "network-genesis-cid")
                       (:network_genesis_cid s) (get s "network_genesis_cid"))
          snap (cond-> {:bitecho/type :chain-state-snapshot
                        :type :chain-state-snapshot
                        :validator-pubkey val-pub
                        :validator_pubkey val-pub
                        :pubkey pk
                        :finalized-epoch fin-ep
                        :finalized_epoch fin-ep
                        :balance bal
                        :spendable spd
                        :seq sq
                        :deps deps
                        :escrows escrows
                        :nonce nonce
                        :signature sig}
                 (seq normalized-vdacs)
                 (assoc :vault-spend-dacs normalized-vdacs)
                 (some? raw-gen)
                 (assoc :network-generation (if (integer? raw-gen) (long raw-gen) raw-gen))
                 (and (some? raw-gcid) (not (str/blank? (str raw-gcid))))
                 (assoc :network-genesis-cid (str/lower-case (str/trim (str raw-gcid)))))]
      (when (verify-chain-state-snapshot-signature snap)
        snap))))

(defn- verify-envelope-signature
  [env]
  (let [cb (crypto/make-crypto-boundary)
        verified (crypto/pre-verify-envelope cb env)]
    (if (true? (:crypto/verified? verified))
      true
      (let [snap-type (or (:bitecho/type env) (:type env) (get env "bitecho/type") (get env "type"))]
        (cond
          (or (= :chain-state-snapshot snap-type) (= "chain-state-snapshot" snap-type))
          (boolean (verify-chain-state-snapshot-signature env))

          (or (= :p2p-link-bind snap-type) (= "p2p-link-bind" snap-type))
          (let [sender (normalize-pubkey-hex (or (:sender env) (get env "sender")))
                sid (or (:session-id env) (get env "session-id") (get env "session_id"))
                sig (or (:signature env) (get env "signature"))]
            (boolean
             (and sender sid sig
                  (try
                    (let [sig-bytes (if (string? sig) (basalt/hex->bytes sig) sig)
                          sig-str (str "bitecho-p2p-link-bind-v1|" sender "|" sid)]
                      (crypto/verify (basalt/hex->bytes sender) (fressian/utf8->bytes sig-str) sig-bytes))
                    (catch #?(:clj Exception :cljs :default) _ false)))))

          (map? (:message env))
          (some? (sieve/validate-message (:message env)))

          :else
          (let [sender (or (:sender env) (:agent-pubkey env) (:from env)
                           (get env "sender") (get env "agent-pubkey") (get env "from"))
                sig (or (:signature env) (:sig env)
                        (get env "signature") (get env "sig"))]
            (and (some? sender) (some? sig)
                 (try
                   (let [sig-bytes (if (string? sig) (basalt/hex->bytes sig) sig)]
                     (cond
                       (or (and (:agent-pubkey env) (:event env))
                           (and (get env "agent-pubkey") (get env "event")))
                       (let [ev (or (:event env) (get env "event"))
                             apk (or (:agent-pubkey env) (get env "agent-pubkey"))
                             clean (dissoc ev :sender :sender-pubkey-bytes :rng "sender" "sender-pubkey-bytes" "rng")]
                         (crypto/verify sender
                                        (crypto/canonical-signing-bytes [(or apk "") (crypto/canonicalize-agent-event clean)])
                                        sig-bytes))

                       (or (contains? env :payload) (contains? env "payload"))
                       (let [p (or (:payload env) (get env "payload"))
                             p-bytes (if (bytes? p) p (fressian/utf8->bytes (str p)))
                             burn (or (:burn-amount env) (get env "burn-amount"))
                             payload (if burn
                                       (fressian/concat-bytes p-bytes (fressian/utf8->bytes (str ":burn:" burn)))
                                       p-bytes)]
                         (crypto/verify sender payload sig-bytes))

                       :else
                       (crypto/verify sender (crypto/canonical-signing-bytes env) sig-bytes)))
                   (catch #?(:clj Exception :cljs :default) _ false)))))))))

;; =============================================================================
;; 4. Pure Sans-IO Relay Reducer (`reduce-relay`)
;; =============================================================================

(defn should-replicate-to-peers?
  "Pure predicate (BIP-020-STAGE4-F1) deciding whether a `:relay-submit` result should be
   replicated to peer HTTP relays.
   - Replicates BOTH direct messages (with `:recipient`/`pubkey`) AND subnet broadcasts (`broadcast: true`).
   - NEVER replicates if the request already arrived via peer replication (`:replicated? true`)
     or was already seen (`:duplicate? true`), preventing broadcast storms and infinite loops."
  [submit-res {:keys [replicated?]}]
  (let [resp (:response submit-res)
        recip (or (get resp "recipient") (get resp "pubkey"))
        broadcast? (boolean (get resp "broadcast"))]
    (boolean (and (:ok? submit-res)
                  (not (:duplicate? submit-res))
                  (not replicated?)
                  (or (some? recip) broadcast?)))))

(defn reduce-relay
  "Pure Sans-IO HTTP Gateway Relay Reducer (`state + event -> {:state :ok? :response :effects}`)."
  [state event]
  (let [now-ms (long (or (:now-ms event) 0))]
    (case (:type event)
      (:relay-submit :submit)
      (let [raw-env (or (:envelope event) (:wire-bytes event))
            max-payload (long (get state :max-payload-bytes 65536))
            max-total (long (get state :max-total-queued-bytes 16777216))
            wire-bytes (cond
                         (bytes? raw-env) raw-env
                         (string? raw-env) (try (basalt/hex->bytes raw-env) (catch #?(:clj Exception :cljs :default) _ nil))
                         (map? raw-env) (try (fressian/encode-canonical raw-env) (catch #?(:clj Exception :cljs :default) _ nil))
                         :else nil)
            payload-size (if wire-bytes (fressian/count-bytes wire-bytes) 0)]
        (cond
          (nil? wire-bytes)
          (let [diag {:effect :diagnose :reason :malformed-envelope :now-ms now-ms}
                new-st (-> state
                           (update-in [:diagnostics :rejected] inc0)
                           (update-in [:diagnostics :malformed] inc0))]
            {:state new-st :ok? false :error :malformed-envelope :response {"ok" false "error" "malformed-envelope"} :effects [diag]})

          (or (> payload-size max-payload) (> payload-size max-total))
          (let [diag {:effect :diagnose :reason :payload-too-large :size payload-size :max (min max-payload max-total) :now-ms now-ms}
                new-st (-> state
                           (update-in [:diagnostics :rejected] inc0)
                           (update-in [:diagnostics :too-large] inc0))]
            {:state new-st :ok? false :error :payload-too-large :response {"ok" false "error" "payload-too-large"} :effects [diag]})

          :else
          (let [inbound (env2/decode-inbound-wire-v1-or-v2
                         wire-bytes
                         {:envelope-v2-read? (if (contains? state :envelope-v2-read?)
                                               (boolean (:envelope-v2-read? state))
                                               true)
                          :net-uri (or (:network-uri state) (:net-uri state) env2/default-net-uri)
                          :channel :http
                          :allow-v0? false})
                v2-ok? (and (:ok? inbound) (= 2 (:wire-version inbound)) (map? (:v1-message inbound)))
                v1-retired? (and (not (:ok? inbound)) (= :env2-v1-wire-retired (:error inbound)))
                v2-failed? (and (not (:ok? inbound)) (not v1-retired?) (= 2 (:wire-version inbound)))
                decoded (cond
                          v2-ok? (assoc (:v1-message inbound)
                                        :sender (:verified-sender inbound)
                                        :envelope-version 2)
                          (or v1-retired? v2-failed?) {:v 2}
                          :else (or (when (:ok? inbound) (:v1-message inbound))
                                    (try (fressian/decode-wire wire-bytes) (catch #?(:clj Exception :cljs :default) _ nil))
                                    (when (map? raw-env) raw-env)))
                sig-ok? (if v2-ok?
                          true
                          (and (not v1-retired?)
                               (not v2-failed?)
                               (map? decoded)
                               (verify-envelope-signature decoded)))]
            (cond
              v1-retired?
              (let [diag {:effect :diagnose :reason :env2-v1-wire-retired :now-ms now-ms}
                    new-st (-> state
                               (update-in [:diagnostics :rejected] inc0)
                               (update-in [:diagnostics :env2-v1-wire-retired] inc0))]
                {:state new-st :ok? false :error :env2-v1-wire-retired
                 :response {"ok" false "error" "env2-v1-wire-retired"} :effects [diag]})

              (not (map? decoded))
              (let [diag {:effect :diagnose :reason :malformed-envelope :now-ms now-ms}
                    new-st (-> state
                               (update-in [:diagnostics :rejected] inc0)
                               (update-in [:diagnostics :malformed] inc0))]
                {:state new-st :ok? false :error :malformed-envelope :response {"ok" false "error" "malformed-envelope"} :effects [diag]})

              (not sig-ok?)
              (let [sender (or (:sender decoded) (:agent-pubkey decoded))
                    diag {:effect :diagnose :reason :invalid-signature :sender sender :now-ms now-ms}
                    new-st (-> state
                               (update-in [:diagnostics :rejected] inc0)
                               (update-in [:diagnostics :invalid-sig] inc0))]
                {:state new-st :ok? false :error :invalid-signature :response {"ok" false "error" "invalid-signature"} :effects [diag]})

              :else
              (let [rot-reg (or (:rotation-registry event) (:rotation-registry state))
                    state-with-rot (if (map? rot-reg) (assoc state :rotation-registry rot-reg) state)
                    v2-ev (when (and (map? decoded) (= 2 (:v decoded)))
                            (env2/envelope-v2->v1-event decoded))
                    ev-type (or (:type v2-ev) (get-in decoded [:event :type]) (:type decoded))
                    gossip-msg (when (= :receive-gossip ev-type)
                                 (or (:message v2-ev) (get-in decoded [:event :message]) (:message decoded)))
                    burn-amt (when gossip-msg
                               (long (or (:burn-amount gossip-msg) (get gossip-msg "burn-amount") 0)))
                    min-burn (long (get state :min-signaling-burn 100))
                    raw-inner-payload (or (get-in v2-ev [:message :payload])
                                          (get-in decoded [:event :message :payload])
                                          (get-in decoded [:message :payload]))
                    inner-msg (when (bytes? raw-inner-payload)
                                (let [m (try (fressian/decode-wire raw-inner-payload)
                                             (catch #?(:clj Exception :cljs :default) _ nil))]
                                  (when (map? m) m)))
                    inner-type (keyword (or (:bitecho/type inner-msg)
                                            (:type inner-msg)
                                            (:bitecho/type decoded)
                                            (:type v2-ev)
                                            (get-in decoded [:event :type])
                                            (:type decoded)))
                    inner-subnet (resolve-effective-broadcast-subnet-id inner-msg decoded)
                    p2p-relay-eligible? (contains? #{:sealed-message :session-ack :p2p-hub-relay
                                                     :p2p-offer :p2p-answer :p2p-link-bind :p2p-ping :p2p-pong}
                                                   inner-type)
                    broadcast-types #{:p2p-broadcast :p2p-encrypted-broadcast :broadcast}
                    ev-type-kw (when ev-type (keyword ev-type))
                    broadcast-frame? (or (contains? broadcast-types inner-type)
                                         (contains? broadcast-types ev-type-kw))
                    zero-burn-broadcast-exempt? (and broadcast-frame?
                                                     (or (<= min-burn 0)
                                                         (:from-validator? event)
                                                         (config/zero-burn-subnet? inner-subnet (get state :zero-burn-subnets))))
                    norm-id (fn [s] (or (normalize-pubkey-hex s)
                                        (principal/canonical-principal-id s {:allow-v0? true})))
                    outer-verified-sender (when broadcast-frame?
                                            (or (when-let [s (:from decoded)] (norm-id s))
                                                (when-let [s (:sender decoded)] (norm-id s))
                                                (when-let [s (get-in decoded [:message :sender])] (norm-id s))
                                                (when-let [s (:agent-pubkey decoded)] (norm-id s))))
                    inner-claimed-sender (when (and broadcast-frame? (map? inner-msg))
                                           (or (when-let [s (:sender inner-msg)] (norm-id s))
                                               (when-let [s (:from inner-msg)] (norm-id s))))
                    sender-matches? (fn [a b]
                                      (boolean
                                       (and a b
                                            (or (and (normalize-pubkey-hex a)
                                                     (normalize-pubkey-hex b)
                                                     (= (canonical-raw32-pubkey-hex a)
                                                        (canonical-raw32-pubkey-hex b)))
                                                (principal/principal-equal? a b rot-reg)))))
                    ;; Axiom 1a M1: Strictly bind broadcast-sender to verified outer envelope signer;
                    ;; reject outer/inner sender mismatch fail-closed (never fall back to unverified inner-msg).
                    broadcast-sender (when broadcast-frame?
                                       (when (and outer-verified-sender
                                                  (or (nil? inner-claimed-sender)
                                                      (sender-matches? outer-verified-sender inner-claimed-sender)))
                                         outer-verified-sender))
                    broadcast-dac (when (and broadcast-frame? (map? inner-msg))
                                    (or (:dac inner-msg) (get inner-msg "dac")))
                    ;; Axiom 1a M2: Never fall back to attacker-controlled (:epoch inner-msg) for DAC verification.
                    broadcast-epoch (when broadcast-frame?
                                      (or (:current-epoch event)
                                          (when (pos? (long (get state :current-epoch 0)))
                                            (get state :current-epoch))
                                          0))
                    ;; Enforce speak-admission on ALL broadcast frames (including DC->colocated-bridge
                    ;; :from-validator? true forwards) so non-Circle DC peers cannot bypass :speak-policy.
                    speak-admission (when broadcast-frame?
                                      (if (and inner-claimed-sender
                                               outer-verified-sender
                                               (not (sender-matches? outer-verified-sender inner-claimed-sender)))
                                        {:admitted? false :policy :sender-mismatch :reason :subnet-speak-denied}
                                        (check-subnet-speak-admission
                                         state-with-rot inner-subnet broadcast-sender broadcast-dac broadcast-epoch)))
                    conf-admission (when broadcast-frame?
                                     (check-subnet-confidentiality-admission
                                      state inner-subnet inner-type inner-msg))
                    gossip-id (when gossip-msg
                                (or (:message-id gossip-msg)
                                    (get gossip-msg "message-id")
                                    (when-let [p (or (:payload gossip-msg) (get gossip-msg "payload"))]
                                      (when (bytes? p)
                                        (basalt/bytes->hex (crypto/sha256 p))))))
                    envelope-id (basalt/bytes->hex (crypto/sha256 wire-bytes))
                    wire-hex (basalt/bytes->hex wire-bytes)
                    seen-set (get state :seen-ids {})
                    dup-id (or (when (contains? seen-set envelope-id) envelope-id)
                               (when (and gossip-id (contains? seen-set gossip-id)) gossip-id))]
                (cond
                  (and (some? ev-type)
                       (not (:from-validator? event))
                       (not (contains? allowed-relay-event-types (keyword ev-type))))
                  (let [diag {:effect :diagnose
                              :reason :unsupported-relay-event-type
                              :event-type (keyword ev-type)
                              :now-ms now-ms}
                        new-st (-> state
                                   (update-in [:diagnostics :rejected] inc0)
                                   (update-in [:diagnostics :unsupported-event-type] inc0))]
                    {:state new-st
                     :ok? false
                     :error :unsupported-relay-event-type
                     :response {"ok" false "error" "unsupported-relay-event-type" "event_type" (name (keyword ev-type))}
                     :effects [diag]})

                  (and (some? speak-admission)
                       (not (:admitted? speak-admission)))
                  (let [diag {:effect :diagnose
                              :reason :subnet-speak-denied
                              :subnet-id inner-subnet
                              :sender (or broadcast-sender outer-verified-sender)
                              :policy (:policy speak-admission)
                              :now-ms now-ms}
                        new-st (-> state
                                   (update-in [:diagnostics :rejected] inc0)
                                   (update-in [:diagnostics :subnet-speak-denied] inc0))]
                    {:state new-st
                     :ok? false
                     :error :subnet-speak-denied
                     :response {"ok" false "error" "subnet-speak-denied" "subnet_id" inner-subnet}
                     :effects [diag]})

                  (and (some? conf-admission)
                       (not (:ok? conf-admission)))
                  (let [err-kw (or (:error conf-admission) :cleartext-rejected-on-encrypted-subnet)
                        diag (merge {:effect :diagnose
                                     :reason err-kw
                                     :subnet-id inner-subnet
                                     :sender (or broadcast-sender outer-verified-sender)
                                     :now-ms now-ms}
                                    (when (map? (:diagnose conf-admission))
                                      (:diagnose conf-admission)))
                        new-st (-> state
                                   (update-in [:diagnostics :rejected] inc0)
                                   (update-in [:diagnostics err-kw] inc0))]
                    {:state new-st
                     :ok? false
                     :error err-kw
                     :response {"ok" false "error" (name err-kw) "subnet_id" inner-subnet}
                     :effects [diag]})

                  (and (= :receive-gossip ev-type)
                       (not p2p-relay-eligible?)
                       (not zero-burn-broadcast-exempt?)
                       (< burn-amt min-burn))
                  (let [diag {:effect :diagnose
                              :reason :insufficient-burn
                              :required min-burn
                              :provided burn-amt
                              :now-ms now-ms}
                        new-st (-> state
                                   (update-in [:diagnostics :rejected] inc0)
                                   (update-in [:diagnostics :insufficient-burn] inc0))]
                    {:state new-st
                     :ok? false
                     :error :insufficient-burn
                     :response {"ok" false "error" "insufficient-burn" "required" min-burn "provided" burn-amt}
                     :effects [diag]})

                  dup-id
                  (let [diag {:effect :diagnose :reason :duplicate-envelope :envelope-id dup-id :now-ms now-ms}]
                    {:state (update-in state [:diagnostics :duplicates] inc0)
                     :ok? true
                     :duplicate? true
                     :envelope-id dup-id
                     :response {"ok" true "duplicate" true "envelope_id" dup-id "status" "duplicate"}
                     :effects [diag]})

                  :else
                  (let [welcome-adm (when broadcast-frame?
                                      (check-and-record-welcome-lobby-admission
                                       state inner-subnet (or broadcast-sender outer-verified-sender) now-ms))]
                    (if (and (some? welcome-adm) (not (:admitted? welcome-adm)))
                      (let [err-kw (:error welcome-adm)]
                        {:state (:state welcome-adm)
                         :ok? false
                         :error err-kw
                         :response (cond-> {"ok" false "error" (name err-kw) "subnet_id" inner-subnet}
                                     (:retry-after-ms welcome-adm) (assoc "retry_after_ms" (:retry-after-ms welcome-adm)))
                         :effects (:effects welcome-adm)})
                      (let [state (if (some? welcome-adm) (:state welcome-adm) state)
                            snap? (or (= :chain-state-snapshot ev-type)
                                      (= :chain-state-snapshot (:bitecho/type decoded))
                                      (= "chain-state-snapshot" (:bitecho/type decoded))
                                      (= "chain-state-snapshot" (:type decoded)))
                            callee-response? (or (contains? #{:rendezvous-ack-voucher :channel-accept} inner-type)
                                                 (contains? #{"rendezvous-ack-voucher" "channel-accept"} (str inner-type)))
                            sender (cond
                                     callee-response?
                                     (or (when-let [s (:callee inner-msg)] (norm-id s))
                                         (when-let [s (:sender inner-msg)] (norm-id s))
                                         (when-let [s (:sender decoded)] (norm-id s)))
                                     :else
                                     (or (when-let [s (:sender decoded)] (norm-id s))
                                         (when-let [s (get-in decoded [:message :sender])] (norm-id s))
                                         (when-let [s (:agent-pubkey decoded)] (norm-id s))
                                         (when-let [s (:from decoded)] (norm-id s))
                                         (when-let [s (:caller inner-msg)] (norm-id s))
                                         (when-let [s (:sender inner-msg)] (norm-id s))
                                         (when snap?
                                           (when-let [s (or (:validator-pubkey decoded)
                                                            (get decoded "validator-pubkey")
                                                            (get decoded "validator_pubkey")
                                                            (:validator decoded)
                                                            (get decoded "validator"))]
                                             (norm-id s)))))
                            recipient (cond
                                        callee-response?
                                        (or (when-let [r (:caller inner-msg)] (norm-id r))
                                            (when-let [r (:caller v2-ev)] (norm-id r))
                                            (when-let [r (get-in decoded [:event :caller])] (norm-id r))
                                            (when-let [r (:recipient inner-msg)] (norm-id r))
                                            (when-let [r (:recipient v2-ev)] (norm-id r))
                                            (when-let [r (get-in decoded [:event :recipient])] (norm-id r))
                                            (when-let [r (:recipient decoded)] (norm-id r)))
                                        :else
                                        (or (when-let [r (:recipient decoded)] (norm-id r))
                                            (when-let [r (:recipient v2-ev)] (norm-id r))
                                            (when-let [r (:to v2-ev)] (norm-id r))
                                            (when-let [r (:callee v2-ev)] (norm-id r))
                                            (when-let [r (get-in decoded [:event :recipient])] (norm-id r))
                                            (when-let [r (get-in decoded [:event :to])] (norm-id r))
                                            (when-let [r (get-in decoded [:event :callee])] (norm-id r))
                                            (when-let [r (get-in decoded [:payload :recipient])] (norm-id r))
                                            (when-let [r (get-in decoded [:payload :to])] (norm-id r))
                                            (when-let [r (:recipient inner-msg)] (norm-id r))
                                            (when-let [r (:target-pubkey inner-msg)] (norm-id r))
                                            (when-let [r (:to inner-msg)] (norm-id r))
                                            (when-let [r (:callee inner-msg)] (norm-id r))
                                            (when snap?
                                              (when-let [r (or (:pubkey decoded) (get decoded "pubkey"))]
                                                (norm-id r)))))
                            raw-recip (or (:recipient decoded)
                                          (:recipient v2-ev)
                                          (when callee-response? (:caller v2-ev))
                                          (get-in decoded [:event :recipient])
                                          (when callee-response? (get-in decoded [:event :caller]))
                                          (get-in decoded [:payload :recipient])
                                          (when callee-response? (:caller inner-msg))
                                          (:recipient inner-msg)
                                          (:target-pubkey inner-msg)
                                          (:callee inner-msg)
                                          (:callee v2-ev)
                                          (when snap? (or (:pubkey decoded) (get decoded "pubkey"))))
                            validator-only? (and (not snap?)
                                                 (or (and (some? ev-type)
                                                          (contains? validator-only-relay-event-types (keyword ev-type)))
                                                     (and (map? (:event decoded))
                                                          (some? (:type (:event decoded)))
                                                          (contains? validator-only-relay-event-types (keyword (:type (:event decoded)))))))
                            unicast-inner? (contains? direct-unicast-relay-event-types inner-type)
                            broadcast? (or (= raw-recip "*")
                                           (and (not unicast-inner?) (nil? recipient))
                                           (and (nil? recipient)
                                                (or (= :broadcast (:type decoded))
                                                    (= :p2p-broadcast (:type decoded))
                                                    (= :broadcast (:type v2-ev))
                                                    (= :receive-gossip (:type v2-ev))
                                                    (= :broadcast (get-in decoded [:event :type]))
                                                    (= :receive-gossip (get-in decoded [:event :type]))))
                                           (and (= :receive-gossip ev-type)
                                                (not unicast-inner?)
                                                (nil? recipient)))
                            from-val? (or (boolean (:from-validator? event)) snap?)
                            forward-to-validators? (and (not from-val?)
                                                        (not= :p2p-link-bind inner-type)
                                                        (or (nil? gossip-msg)
                                                            (>= (long (or burn-amt 0)) min-burn)))
                            forward-to-agents? (not from-val?)
                            bal-chk (if (and (= :receive-gossip ev-type)
                                             (not p2p-relay-eligible?)
                                             (not zero-burn-broadcast-exempt?)
                                             (pos? (long (or burn-amt 0))))
                                      (check-relay-balance-and-pending-burn state sender burn-amt event)
                                      {:ok? true :state state})
                            st-after-bal (if (:ok? bal-chk) (:state bal-chk) state)
                            p2p-chk (if (and (:ok? bal-chk) p2p-relay-eligible? (not from-val?))
                                      (check-unsolicited-p2p-cap st-after-bal sender now-ms)
                                      {:ok? true :state st-after-bal})
                            state' (if (:ok? p2p-chk) (:state p2p-chk) st-after-bal)]
                        (cond
                          (not (:ok? bal-chk))
                          (let [diag {:effect :diagnose
                                      :reason :insufficient-balance-at-relay
                                      :sender sender
                                      :required (:required bal-chk)
                                      :available (:available bal-chk)
                                      :spendable (:spendable bal-chk)
                                      :reserved (:reserved bal-chk)
                                      :now-ms now-ms}
                                new-st (-> state
                                           (update-in [:diagnostics :rejected] inc0)
                                           (update-in [:diagnostics :insufficient-balance] inc0))]
                            {:state new-st
                             :ok? false
                             :error :insufficient-balance-at-relay
                             :response {"ok" false
                                        "error" "insufficient-balance-at-relay"
                                        "required" (:required bal-chk)
                                        "available" (:available bal-chk)}
                             :effects [diag]})

                          (not (:ok? p2p-chk))
                          (let [diag {:effect :diagnose
                                      :reason :unsolicited-p2p-rate-limited
                                      :sender sender
                                      :count (:count p2p-chk)
                                      :limit (:limit p2p-chk)
                                      :now-ms now-ms}
                                new-st (-> state
                                           (update-in [:diagnostics :rejected] inc0)
                                           (update-in [:diagnostics :unsolicited-p2p-limited] inc0))]
                            {:state new-st
                             :ok? false
                             :error :unsolicited-p2p-rate-limited
                             :response {"ok" false
                                        "error" "unsolicited-p2p-rate-limited"
                                        "limit" (:limit p2p-chk)}
                             :effects [diag]})

                          (and snap? (seq (:known-validators state'))
                               (let [kv (:known-validators state')
                                     allowed (if (map? kv)
                                               (set (concat (map normalize-pubkey-hex (vals kv))
                                                            (map normalize-pubkey-hex (keys kv))))
                                               (set (map normalize-pubkey-hex kv)))]
                                 (not (contains? allowed sender))))
                          (let [diag {:effect :diagnose
                                      :reason :unknown-validator
                                      :validator-pubkey sender
                                      :now-ms now-ms}
                                new-st (-> state'
                                           (update-in [:diagnostics :rejected] inc0)
                                           (update-in [:diagnostics :unknown-validator] inc0))]
                            {:state new-st
                             :ok? false
                             :error :unknown-validator
                             :response {"ok" false "error" "unknown-validator" "validator_pubkey" sender}
                             :effects [diag]})

                          validator-only?
                          (let [eff {:effect :forward-to-validators
                                     :envelope decoded
                                     :wire-bytes wire-bytes
                                     :envelope-id envelope-id
                                     :broadcast? false}]
                            {:state (-> (record-envelope-and-gossip-ids state' envelope-id gossip-id now-ms)
                                        (update-in [:diagnostics :submitted] inc0))
                             :ok? true
                             :duplicate? false
                             :envelope-id envelope-id
                             :response {"ok" true "envelope_id" envelope-id "status" "forwarded-validator-only"}
                             :effects (if from-val? [] [eff])})

                          broadcast?
                          (let [inner-sub (when (map? inner-msg)
                                            (or (:subnet-id inner-msg)
                                                (get inner-msg "subnet_id")
                                                (get inner-msg "subnet-id")))
                                outer-sub (or (:subnet-id decoded)
                                              (get decoded "subnet_id")
                                              (get decoded "subnet-id")
                                              (get-in decoded [:event :subnet-id])
                                              (get-in decoded [:event "subnet_id"])
                                              (get-in decoded [:event :message :subnet-id])
                                              (get-in decoded [:event "message" "subnet_id"]))
                                sub-id (str (or (when (and inner-sub (not= (str inner-sub) "*")) inner-sub)
                                                outer-sub
                                                "global"))
                                tier (classify-broadcast-tier state' sub-id burn-amt)
                                max-lobby-bytes (long (get state' :max-lobby-payload-bytes 16384))]
                            (if (and (= :tier/lobby tier)
                                     (not from-val?)
                                     (> payload-size max-lobby-bytes))
                              (let [diag {:effect :diagnose
                                          :reason :lobby-payload-too-large
                                          :subnet-id sub-id
                                          :size payload-size
                                          :max max-lobby-bytes
                                          :now-ms now-ms}
                                    new-st (-> state'
                                               (update-in [:diagnostics :rejected] inc0)
                                               (update-in [:diagnostics :lobby-too-large] inc0))]
                                {:state new-st
                                 :ok? false
                                 :error :lobby-payload-too-large
                                 :response {"ok" false
                                            "error" "lobby-payload-too-large"
                                            "size" payload-size
                                            "max" max-lobby-bytes}
                                 :effects [diag]})
                              (let [next-bseq (inc (long (get state' :next-broadcast-seq 0)))
                                    ttl-ms (long (get state' :ttl-ms 86400000))
                                    cutoff-ms (- now-ms ttl-ms)
                                    tiers0 (or (:broadcast-tiers state')
                                               {:tier/circle [] :tier/paid [] :tier/lobby []})
                                    existing-tier (if (pos? now-ms)
                                                    (filterv (fn [e] (>= (long (:received-at e 0)) cutoff-ms))
                                                             (get tiers0 tier []))
                                                    (get tiers0 tier []))
                                    max-tier-bytes (case tier
                                                     :tier/circle (long (get state' :max-circle-broadcast-bytes 8388608))
                                                     :tier/paid (long (get state' :max-paid-broadcast-bytes 6291456))
                                                     (long (get state' :max-lobby-broadcast-bytes 2097152)))
                                    [byte-capped-tier byte-evicted cap-effects]
                                    (enforce-tier-byte-cap existing-tier payload-size max-tier-bytes tier now-ms)
                                    b-entry {:broadcast-seq next-bseq
                                             :broadcast_seq next-bseq
                                             :envelope-id envelope-id
                                             :envelope_id envelope-id
                                             :envelope wire-hex
                                             :envelope-hex wire-hex
                                             :envelope_hex wire-hex
                                             :sender sender
                                             :subnet-id sub-id
                                             :subnet_id sub-id
                                             "subnet_id" sub-id
                                             :tier tier
                                             :received-at now-ms
                                             :received_at now-ms
                                             :byte-size payload-size}
                                    b-ring (conj byte-capped-tier b-entry)
                                    max-b (case tier
                                            :tier/circle (long (get state' :max-circle-broadcast-size 256))
                                            :tier/paid (long (get state' :max-paid-broadcast-size 256))
                                            (long (get state' :max-lobby-broadcast-size 128)))
                                    count-evicted (max 0 (- (count b-ring) max-b))
                                    trimmed-tier (if (pos? count-evicted)
                                                   (subvec b-ring count-evicted)
                                                   b-ring)
                                    total-evicted (+ byte-evicted count-evicted)
                                    new-tiers (assoc tiers0 tier trimmed-tier)
                                    new-bcasts (project-all-broadcasts new-tiers)
                                    prev-ts (long (or (:last-broadcast-received-at state') 0))
                                    ts-mono? (if (empty? new-bcasts)
                                               true
                                               (and (not= false (:broadcasts-ts-monotonic? state'))
                                                    (>= now-ms prev-ts)))
                                    new-st (-> (record-envelope-and-gossip-ids state' envelope-id gossip-id now-ms)
                                               (assoc :broadcast-tiers new-tiers
                                                      :broadcasts new-bcasts
                                                      :broadcasts-sorted? true
                                                      :broadcasts-ts-monotonic? ts-mono?
                                                      :last-broadcast-received-at (max now-ms prev-ts)
                                                      :next-broadcast-seq next-bseq)
                                               (update-in [:diagnostics :submitted] inc0)
                                               (update-in [:diagnostics :broadcast] inc0)
                                               (cond-> (pos? total-evicted) (update-in [:diagnostics :evicted] (fnil + 0) total-evicted)))
                                    eff {:effect :forward-to-validators
                                         :envelope decoded
                                         :wire-bytes wire-bytes
                                         :envelope-id envelope-id
                                         :broadcast? true}
                                    agent-eff {:effect :forward-to-agents
                                               :envelope decoded
                                               :wire-bytes wire-bytes
                                               :envelope-id envelope-id
                                               :sender sender
                                               :subnet-id sub-id
                                               :broadcast? true}]
                                {:state new-st
                                 :ok? true
                                 :duplicate? false
                                 :envelope-id envelope-id
                                 :response {"ok" true "envelope_id" envelope-id "seq" next-bseq "broadcast" true "tier" (name tier) "status" "forwarded"}
                                 :effects (cond-> (vec cap-effects)
                                            forward-to-validators? (conj eff)
                                            forward-to-agents? (conj agent-eff))})))

                          :else
                          (let [[capped-st cap-effects] (enforce-inbox-byte-cap state' payload-size now-ms)
                                next-seq (inc (long (get-in capped-st [:inbox-seqs recipient] 0)))
                                ttl-ms (long (get capped-st :ttl-ms 86400000))
                                cutoff-ms (- now-ms ttl-ms)
                                max-recipients (long (get capped-st :max-recipients 1024))
                                cur-inboxes (get capped-st :inboxes {})
                                inboxes-full? (and (not (contains? cur-inboxes recipient))
                                                   (>= (count cur-inboxes) max-recipients))
                                victim-recipient (when inboxes-full?
                                                   (first (first (sort-by (fn [[k v]]
                                                                            [(or (:relay-seq (if (map? v) (first (:queue v)) (first v)))
                                                                                 (:relay_seq (if (map? v) (first (:queue v)) (first v)))
                                                                                 #?(:clj Long/MAX_VALUE :cljs 9007199254740991))
                                                                             (str k)])
                                                                          cur-inboxes))))
                                pruned-inboxes (if (and inboxes-full? victim-recipient)
                                                 (dissoc cur-inboxes victim-recipient)
                                                 cur-inboxes)
                                inbox-evict-effects (if (and inboxes-full? victim-recipient)
                                                      [{:effect :diagnose :reason :inbox-evicted :recipient victim-recipient}]
                                                      [])
                                existing-inbox (filterv (fn [e] (>= (long (:received-at e 0)) cutoff-ms))
                                                        (get pruned-inboxes recipient []))
                                new-entry {:relay-seq next-seq
                                           :relay_seq next-seq
                                           :envelope-id envelope-id
                                           :envelope_id envelope-id
                                           :envelope wire-hex
                                           :envelope-hex wire-hex
                                           :envelope_hex wire-hex
                                           :sender sender
                                           :recipient recipient
                                           :received-at now-ms
                                           :received_at now-ms
                                           :byte-size payload-size}
                                new-inbox (conj existing-inbox new-entry)
                                max-inbox (long (get capped-st :max-inbox-size 256))
                                evicted-count (+ (if inboxes-full? 1 0)
                                                 (max 0 (- (count new-inbox) max-inbox)))
                                trimmed-inbox (if (> (count new-inbox) max-inbox)
                                                (subvec new-inbox (- (count new-inbox) max-inbox))
                                                new-inbox)
                                new-st (-> (record-envelope-and-gossip-ids capped-st envelope-id gossip-id now-ms)
                                           (assoc-in [:inboxes] (assoc pruned-inboxes recipient trimmed-inbox))
                                           (assoc-in [:mailboxes] (assoc pruned-inboxes recipient trimmed-inbox))
                                           (assoc-in [:inbox-seqs recipient] next-seq)
                                           (update-in [:diagnostics :submitted] inc0)
                                           (update-in [:diagnostics :delivered] inc0)
                                           (cond-> inboxes-full? (update-in [:diagnostics :evicted-recipient-inboxes] inc0))
                                           (cond-> (pos? evicted-count) (update-in [:diagnostics :evicted] (fnil + 0) evicted-count)))
                                eff {:effect :forward-to-validators
                                     :envelope decoded
                                     :wire-bytes wire-bytes
                                     :envelope-id envelope-id
                                     :recipient recipient
                                     :sender sender
                                     :broadcast? false}
                                agent-eff {:effect :forward-to-agents
                                           :envelope decoded
                                           :wire-bytes wire-bytes
                                           :envelope-id envelope-id
                                           :recipient recipient
                                           :sender sender
                                           :broadcast? false}]
                            {:state new-st
                             :ok? true
                             :duplicate? false
                             :envelope-id envelope-id
                             :response {"ok" true "envelope_id" envelope-id "seq" next-seq "recipient" recipient "broadcast" false "status" "accepted"}
                             :effects (cond-> (into (vec cap-effects) inbox-evict-effects)
                                        forward-to-validators? (conj eff)
                                        (and forward-to-agents? (some? recipient)) (conj agent-eff))})))))))))))

      :relay-poll
      (let [v (verify-poll-request state event)]
        (if-not (:ok? v)
          (let [diag {:effect :diagnose :reason (:error v) :pubkey (:pubkey event) :now-ms now-ms}
                new-st (-> state
                           (update-in [:diagnostics :rejected] inc0)
                           (cond->
                            (= :poll-auth-failed (:error v)) (update-in [:diagnostics :auth-failed] inc0)
                            (= :poll-skew-exceeded (:error v)) (update-in [:diagnostics :skew-exceeded] inc0)
                            (= :poll-replay-rejected (:error v)) (update-in [:diagnostics :replay-rejected] inc0)
                            (= :poll-rate-limited (:error v)) (update-in [:diagnostics :rate-limited] inc0)
                            (= :poll-epoch-unsynced (:error v)) (update :diagnostics update :epoch-unsynced inc0)))]
            {:state new-st
             :ok? false
             :error (:error v)
             :response (cond-> {"ok" false
                                "error" (name (:error v))
                                "auth_v2" true}
                         (:reason v) (assoc "reason" (name (:reason v))))
             :effects [diag]})

          (let [norm-pk (:pubkey v)
                nonce (:nonce v)
                v2? (= :v2 (:auth-version v))
                srv-ep (when v2?
                         (or (parse-safe-poll-epoch
                              (or (:current-epoch event) (:current_epoch event)
                                  (:finalized-epoch event) (get event "current-epoch")
                                  (:current-epoch state)))
                             (:nonce-epoch v)))
                state-with-nonce (if v2?
                                   (record-poll-nonce-v2 state (:nonce-key v) (:nonce-epoch v) srv-ep (:pruned-nonces-v2 v))
                                   (-> (record-poll-nonce state norm-pk nonce (or (:now-ms v) now-ms) (:pruned-nonces v))
                                       (update :diagnostics update :legacy-wallclock-poll-auth inc0)))
                raw-since-seq (long (or (:since-seq event) 0))
                raw-since-bseq (long (or (:since-broadcast-seq event) 0))
                max-inbox-seq (long (get-in state [:inbox-seqs norm-pk] 0))
                max-bcast-seq (long (get state :next-broadcast-seq 0))
                reset-seq? (> raw-since-seq max-inbox-seq)
                reset-bseq? (> raw-since-bseq max-bcast-seq)
                since-seq (if reset-seq? 0 raw-since-seq)
                ttl-ms (long (get state :ttl-ms 86400000))
                cutoff-ms (- now-ms ttl-ms)
                rot-reg (or (:rotation-registry event) (:rotation-registry state))
                state-with-rot (if (map? rot-reg) (assoc state :rotation-registry rot-reg) state)
                raw-inbox (let [direct (get-in state [:inboxes norm-pk] [])]
                            (if (or (seq direct) (not (map? rot-reg)))
                              direct
                              (or (some (fn [alias-id]
                                          (let [q (get-in state [:inboxes alias-id])]
                                            (when (seq q) q)))
                                        (principal/identity-alias-set norm-pk rot-reg))
                                  [])))
                inbox (if (empty? raw-inbox)
                        []
                        (filterv (fn [e] (and (> (long (:relay-seq e)) since-seq)
                                              (or (<= now-ms 0) (>= (long (:received-at e 0)) cutoff-ms))))
                                 raw-inbox))
                raw-subs (or (:subnets event) (:subnet-ids event) (get event "subnets"))
                sub-filter-set (when (and raw-subs (seq (cond (coll? raw-subs) raw-subs
                                                              (string? raw-subs) (str/split raw-subs #",")
                                                              :else [])))
                                 (set (map (comp str/trim str)
                                           (if (coll? raw-subs) raw-subs (str/split raw-subs #",")))))
                bcast-sel (select-poll-broadcasts state raw-since-bseq now-ms sub-filter-set)
                min-avail-bseq (:min-available-broadcast-seq bcast-sel)
                max-bseq (:last-broadcast-seq bcast-sel)
                filtered-bcasts (:filtered-bcasts bcast-sel)
                poll-dac (or (:dac event) (get event "dac"))
                poll-epoch (:current-epoch event)
                {:keys [admitted-bcasts denied-bcast-count denied-subnets]}
                (reduce (fn [acc e]
                          (let [esub (str (or (:subnet-id e) (:subnet_id e) (get e "subnet_id") "global"))
                                adm (check-subnet-read-admission state-with-rot esub norm-pk poll-dac poll-epoch)]
                            (if (:admitted? adm)
                              (update acc :admitted-bcasts conj e)
                              (-> acc
                                  (update :denied-bcast-count inc)
                                  (update :denied-subnets conj esub)))))
                        {:admitted-bcasts [] :denied-bcast-count 0 :denied-subnets #{}}
                        filtered-bcasts)
                explicit-denied-subs
                (if sub-filter-set
                  (into #{}
                        (filter (fn [s]
                                  (and (not= s "*")
                                       (not (:admitted? (check-subnet-read-admission state-with-rot s norm-pk poll-dac poll-epoch))))))
                        sub-filter-set)
                  #{})
                all-denied-subs (into denied-subnets explicit-denied-subs)
                denied-count (if (pos? denied-bcast-count)
                               denied-bcast-count
                               (count explicit-denied-subs))
                watermark-reset? (or reset-seq? reset-bseq?)
                new-st (cond-> (update-in state-with-nonce [:diagnostics :polled] inc0)
                         watermark-reset?
                         (update-in [:diagnostics :watermark-reset] inc0)
                         (pos? denied-count)
                         (update-in [:diagnostics :subnet-read-denied] (fnil + 0) denied-count))
                effs (cond-> []
                       watermark-reset?
                       (conj {:effect :diagnose
                              :reason :relay-watermark-reset
                              :pubkey norm-pk
                              :since-seq raw-since-seq
                              :max-inbox-seq max-inbox-seq
                              :since-broadcast-seq raw-since-bseq
                              :max-broadcast-seq max-bcast-seq})
                       (pos? denied-count)
                       (conj {:effect :diagnose
                              :reason :subnet-read-denied
                              :pubkey norm-pk
                              :denied-count denied-count
                              :subnets (vec (sort all-denied-subs))
                              :now-ms now-ms}))]
            {:state new-st
             :ok? true
             :response {"ok" true
                        "pubkey" norm-pk
                        "relay_id" (str (or (:relay-id state) "relay-default"))
                        "messages" inbox
                        "broadcasts" admitted-bcasts
                        "last_broadcast_seq" max-bseq
                        "min_available_broadcast_seq" min-avail-bseq}
             :effects effs})))

      :relay-ack
      (let [ack-seq (long (or (:ack-seq event) 0))
            ack-bseq (when-let [b (or (:ack-broadcast-seq event) (:ack_broadcast_seq event))] (long b))
            pop-event (assoc event :since-seq ack-seq)
            v (verify-poll-request state pop-event)]
        (if-not (:ok? v)
          (let [diag {:effect :diagnose :reason (:error v) :pubkey (:pubkey event) :now-ms now-ms}
                new-st (-> state
                           (update :diagnostics update :rejected inc0)
                           (cond->
                            (= :poll-auth-failed (:error v)) (update :diagnostics update :auth-failed inc0)
                            (= :poll-skew-exceeded (:error v)) (update :diagnostics update :skew-exceeded inc0)
                            (= :poll-replay-rejected (:error v)) (update :diagnostics update :replay-rejected inc0)
                            (= :poll-rate-limited (:error v)) (update :diagnostics update :rate-limited inc0)
                            (= :poll-epoch-unsynced (:error v)) (update :diagnostics update :epoch-unsynced inc0)))]
            {:state new-st
             :ok? false
             :error (:error v)
             :response (cond-> {"ok" false
                                "error" (name (:error v))
                                "auth_v2" true}
                         (:reason v) (assoc "reason" (name (:reason v))))
             :effects [diag]})

          (let [norm-pk (:pubkey v)
                nonce (:nonce v)
                v2? (= :v2 (:auth-version v))
                srv-ep (when v2?
                         (or (parse-safe-poll-epoch
                              (or (:current-epoch event) (:current_epoch event)
                                  (:finalized-epoch event) (get event "current-epoch")
                                  (:current-epoch state)))
                             (:nonce-epoch v)))
                state-with-nonce (if v2?
                                   (record-poll-nonce-v2 state (:nonce-key v) (:nonce-epoch v) srv-ep (:pruned-nonces-v2 v))
                                   (-> (record-poll-nonce state norm-pk nonce (or (:now-ms v) now-ms) (:pruned-nonces v))
                                       (update :diagnostics update :legacy-wallclock-poll-auth inc0)))
                existing-inbox (get-in state [:inboxes norm-pk] [])
                new-inbox (filterv (fn [e] (> (long (:relay-seq e)) ack-seq)) existing-inbox)
                pruned-count (- (count existing-inbox) (count new-inbox))
                new-st (-> state-with-nonce
                           (assoc-in [:inboxes norm-pk] new-inbox)
                           (update :diagnostics update :acked inc0))]
            {:state new-st
             :ok? true
             :response (cond-> {"ok" true
                                "pubkey" norm-pk
                                "acked_seq" ack-seq
                                "pruned" pruned-count}
                         ack-bseq (assoc "acked_broadcast_seq" ack-bseq))
             :effects []})))

      (let [diag {:effect :diagnose :reason :unknown-relay-event :event-type (:type event) :now-ms now-ms}
            new-st (update-in state [:diagnostics :rejected] inc0)]
        {:state new-st
         :ok? false
         :error :unknown-relay-event
         :response {"ok" false "error" "unknown-relay-event"}
         :effects [diag]}))))

(defn submit-envelope
  "Submits an envelope into relay state using `reduce-relay` `:relay-submit`."
  ([state event]
   (reduce-relay state (assoc event :type :relay-submit)))
  ([state envelope now-ms]
   (reduce-relay state {:type :relay-submit :envelope envelope :now-ms now-ms})))

(defn enqueue-rpc-res-item
  "BIP-039 Wave E (M2): Pure helper enqueueing an async `:rpc-res` Fressian byte payload
   into `recipient-pubkey`'s relay inbox using the exact canonical inbox entry schema
   expected by `reduce-relay` `:relay-poll` (`:relay-seq`, `:envelope` hex, `:byte-size`,
   `:received-at`, normalized recipient pubkey)."
  [state recipient-pubkey rpc-res-bytes req-id now-ms]
  (let [recipient (or (normalize-pubkey-hex recipient-pubkey)
                      (principal/canonical-principal-id recipient-pubkey {:allow-v0? true}))
        now-l (long (or now-ms 0))
        next-seq (inc (long (get-in state [:inbox-seqs recipient] 0)))
        wire-hex (basalt/bytes->hex rpc-res-bytes)
        payload-size #?(:clj (alength ^bytes rpc-res-bytes)
                        :cljs (.-length rpc-res-bytes))
        envelope-id (str "rpc-res:" (or req-id "") ":" next-seq)
        entry {:relay-seq next-seq
               :relay_seq next-seq
               :envelope-id envelope-id
               :envelope_id envelope-id
               :envelope wire-hex
               :envelope-hex wire-hex
               :envelope_hex wire-hex
               :sender recipient
               :recipient recipient
               :received-at now-l
               :received_at now-l
               :byte-size (long payload-size)}
        max-inbox (long (get state :max-inbox-size 256))
        existing (get-in state [:inboxes recipient] [])
        new-inbox (conj existing entry)
        trimmed (if (> (count new-inbox) max-inbox)
                  (subvec new-inbox (- (count new-inbox) max-inbox))
                  new-inbox)
        new-st (-> state
                   (assoc-in [:inboxes recipient] trimmed)
                   (assoc-in [:mailboxes recipient] trimmed)
                   (assoc-in [:inbox-seqs recipient] next-seq)
                   (update-in [:diagnostics :delivered] inc0))]
    {:state new-st
     :recipient recipient
     :relay-seq next-seq}))

(defn plan-upstream-validator-forwards
  "BUG-OFFER-CONSENSUS-BURN (Rules 2, 5): Pure planner for `:forward-to-validators`
   effects emitted by `reduce-relay`.
   - When `:local-validator?` is true, routes locally (`{:mode :local-validator}`).
   - When `:local-validator?` is false (infra-node without a local validator) and
     `:upstream-forwarded?` is true, prevents infra-to-infra forwarding loops loudly
     (`{:mode :skip-loop :diagnose ...}`).
   - Otherwise resolves normalized, deduplicated `<base>/relay/v1/send` URLs from
     `[:relay :validator-urls]`, `[:cluster :validator-urls]`, `[:faucet :validator-urls]`,
     or `[:validator-urls]`, failing loudly with `:relay-validator-forward-unconfigured`
     diagnostic when no upstream validator URLs are configured."
  [config eff {:keys [local-validator? upstream-forwarded?]}]
  (cond
    (true? local-validator?)
    {:mode :local-validator}

    (true? upstream-forwarded?)
    {:mode :skip-loop
     :diagnose {:effect :diagnose
                :type :diagnose
                :reason :relay-validator-forward-loop-skipped
                :envelope-id (:envelope-id eff)}}

    :else
    (let [extract-url (fn [entry]
                        (cond
                          (string? entry) entry
                          (map? entry) (or (:relay-url entry) (:http-url entry) (:url entry)
                                           (get entry "relay_url") (get entry "http_url") (get entry "url"))
                          :else nil))
          raw-candidates (or (seq (get-in config [:relay :validator-urls]))
                             (seq (get-in config [:cluster :validator-urls]))
                             (seq (get-in config [:faucet :validator-urls]))
                             (seq (:validator-urls config))
                             (seq (:validator-bootstrap-urls config))
                             (let [cv (get-in config [:validator :cluster :validators])]
                               (cond
                                 (map? cv) (seq (vals cv))
                                 (sequential? cv) (seq cv)
                                 :else nil))
                             (let [vn (get-in config [:validator :nodes])]
                               (cond
                                 (map? vn) (seq (vals vn))
                                 (sequential? vn) (seq vn)
                                 :else nil)))
          urls (->> (or raw-candidates [])
                    (keep (fn [entry]
                            (let [u (extract-url entry)]
                              (when (and (string? u)
                                         (not (str/blank? u))
                                         (or (str/starts-with? (str/lower-case (str/trim u)) "http://")
                                             (str/starts-with? (str/lower-case (str/trim u)) "https://")))
                                (when-let [base (normalize-relay-base-url u)]
                                  (str base "/relay/v1/send"))))))
                    distinct
                    vec)]
      (if (seq urls)
        {:mode :upstream-http
         :urls urls
         :wire-bytes (:wire-bytes eff)
         :envelope-id (:envelope-id eff)}
        {:mode :unconfigured
         :diagnose {:effect :diagnose
                    :type :diagnose
                    :reason :relay-validator-forward-unconfigured
                    :envelope-id (:envelope-id eff)}}))))

(defn evaluate-chain-state-request
  "W2.4 pure Sans-IO guard for `/relay/v1/chain-state` reads and privileged handover/co-sign requests:
   - Enforces `defense/evaluate-request` keyed by verified co-sign identity or trusted socket IP (`429`).
   - Fails closed `:missing-trusted-socket-addr` (`400`) when unauthenticated caller lacks trusted socket IP.
   - For privileged handover / witness co-sign requests (or `:require-chain-state-auth? true`),
     requires signed `[\"bitecho-chain-state-cosign-v1\" target-pk nonce epoch]` from an authorized
     trusted peer/validator/committee pubkey (`403 :unauthorized-chain-state-cosign`, never an oracle)."
  [{:keys [op pubkey nonce epoch signer sig]} defense-state
   {:keys [trusted-socket-addr trusted-cosign-pubkeys validator-committee allowed-peer-pubkeys
           require-chain-state-auth? now-ms dsa-provider require-pqc-identity?]}]
  (let [def0 (or defense-state (defense/init-defense-state))
        eff-now (long (or now-ms 0))
        norm-op (when (some? op)
                  (str/lower-case (str/trim (if (keyword? op) (name op) (str op)))))
        cosign-op? (or (true? require-chain-state-auth?)
                       (contains? #{"witness_cosign" "witness-cosign"
                                    "witness_handover" "witness-handover"
                                    "handover" "handover_cosign" "handover-cosign"}
                                  norm-op))
        allowed-signers (into (set (keep witness/normalize-witness-pubkey trusted-cosign-pubkeys))
                              (concat (keep witness/normalize-witness-pubkey validator-committee)
                                      (keep witness/normalize-witness-pubkey allowed-peer-pubkeys)))
        norm-signer (witness/normalize-witness-pubkey signer)
        norm-target (or (normalize-chain-state-pubkey pubkey) "")
        eff-epoch (long (or epoch 0))
        sig-valid? (boolean
                    (and cosign-op?
                         norm-signer
                         (contains? allowed-signers norm-signer)
                         (some? sig)
                         (witness/verify-canonical-witness
                          norm-signer
                          ["bitecho-chain-state-cosign-v1" norm-target (str (or nonce "")) eff-epoch]
                          sig
                          {:dsa-provider dsa-provider
                           :require-pqc-identity? require-pqc-identity?})))
        has-socket-ip? (non-blank-str? trusted-socket-addr)]
    (cond
      (and (not sig-valid?) (not has-socket-ip?))
      {:ok? false
       :status 400
       :error :missing-trusted-socket-addr
       :defense-state (update-in def0 [:diagnostics :missing-trusted-socket-addr] inc0)
       :effects [{:fx/type :fx/diagnose
                  :code :missing-trusted-socket-addr
                  :phase :chain-state-http}]}

      :else
      (let [[def1 dec1 effs1]
            (defense/evaluate-request
             def0
             {:source-id (if sig-valid?
                           norm-signer
                           (str/trim (str trusted-socket-addr)))
              :traffic-class (if sig-valid?
                               :authenticated-peer
                               :unauthenticated-ingress)
              :authenticated? sig-valid?
              :route "/relay/v1/chain-state"
              :now-ms eff-now})]
        (cond
          (contains? #{:ban :drop :throttle} (:action dec1))
          {:ok? false
           :status 429
           :error :rate-limited
           :defense-state def1
           :effects effs1}

          (and cosign-op? (not sig-valid?))
          {:ok? false
           :status 403
           :error :unauthorized-chain-state-cosign
           :defense-state (update-in def1 [:diagnostics :unauthorized-chain-state-cosign] inc0)
           :effects (conj (vec effs1)
                          {:fx/type :fx/diagnose
                           :code :unauthorized-chain-state-cosign
                           :phase :chain-state-http})}

          :else
          {:ok? true
           :status 200
           :authorized? true
           :authenticated? sig-valid?
           :signer (when sig-valid? norm-signer)
           :defense-state def1
           :effects effs1})))))

(defn- verify-skewed-v2-poll-principal
  "Wave 46b pure helper: when `verify-poll-request` rejects a v2 poll strictly for transient
   `:poll-epoch-unsynced` or bounded `:poll-skew-exceeded`, verifies Ed25519 signature, non-replayed
   nonce, fresh wall-clock timestamp (when present), and bounded epoch skew (`<= 1000`) so valid
   principals stay in per-principal `:zero-burn-relay-authenticated` buckets instead of raw-IP bans."
  [relay-state poll-req v]
  (when (and (= :v2 (:auth-version v))
             (contains? #{:poll-epoch-unsynced :poll-skew-exceeded} (:error v)))
    (let [norm-pk (some-> (or (:pubkey poll-req) (get poll-req "pubkey")) normalize-pubkey-hex)
          poll-ep (parse-safe-poll-epoch (raw-poll-epoch-from-req poll-req))
          nonce-str (str (or (:nonce poll-req) (get poll-req "nonce") ""))
          sig (or (:signature poll-req) (get poll-req "signature"))
          since-seq (or (:since-seq poll-req) (:since_seq poll-req) (get poll-req "since-seq") (get poll-req "since_seq") 0)
          now (long (or (:now-ms poll-req) (:now_ms poll-req) 0))
          ts (long (or (:timestamp-ms poll-req) (:timestamp_ms poll-req) 0))
          max-skew-ms (long (get relay-state :max-skew-ms 300000))
          ts-ok? (or (<= now 0) (and (pos? ts) (<= (Math/abs (- now ts)) max-skew-ms)))
          skew-ok? (or (= :poll-epoch-unsynced (:error v))
                       (<= (long (or (:skew-epochs v) 999999)) 1000))
          used-v2 (let [un (get relay-state :used-poll-nonces-v2 {})] (if (map? un) un {}))
          pair-v2 [norm-pk :poll-v2 (str (or (:relay-id relay-state) "relay-default")) nonce-str]]
      (when (and norm-pk poll-ep ts-ok? skew-ok?
                 (not (str/blank? nonce-str)) (not (str/blank? (str sig)))
                 (not (contains? used-v2 pair-v2)))
        (let [sig-bytes (try (basalt/hex->bytes sig) (catch #?(:clj Exception :cljs :default) _ nil))
              signing-str (poll-signing-str-v2 norm-pk since-seq poll-ep nonce-str)]
          (when (and sig-bytes
                     (try (crypto/verify norm-pk (fressian/utf8->bytes signing-str) sig-bytes)
                          (catch #?(:clj Exception :cljs :default) _ false)))
            norm-pk))))))

(defn extract-authenticated-relay-poll-source
  "Pure Wave 17A + Wave 46b helper: cryptographically verifies a `/relay/v1/poll` request BEFORE
   ingress defense bucketing so authenticated principals get isolated per-principal
   `:zero-burn-relay-authenticated` buckets (including during transient `:poll-epoch-unsynced` /
   bounded `:poll-skew-exceeded` with valid Ed25519 PoP signature & fresh non-replayed nonce).
   - Fails closed: any missing, malformed, replayed, stale-ts, ancient-skew, or forged signature
     classifies strictly as `{:authenticated? false :traffic-class :unauthenticated-ingress :source-id remote-ip :source-pubkey nil}`."
  [relay-state poll-req remote-ip]
  (let [fallback-ip (let [s (str/trim (str (or remote-ip "unknown")))]
                      (if (str/blank? s) "unknown" s))
        st (or relay-state {})
        v (when (map? poll-req)
            (verify-poll-request st poll-req (:now-ms poll-req)))
        norm-pk (or (when (and (map? v) (true? (:ok? v)))
                      (normalize-pubkey-hex (or (:pubkey v) (:pubkey poll-req) (get poll-req "pubkey"))))
                    (when (map? poll-req)
                      (verify-skewed-v2-poll-principal st poll-req v)))]
    (if norm-pk
      {:authenticated? true
       :traffic-class :zero-burn-relay-authenticated
       :source-id (str "principal:" norm-pk)
       :source-pubkey norm-pk}
      {:authenticated? false
       :traffic-class :unauthenticated-ingress
       :source-id fallback-ip
       :source-pubkey nil
       :reason (or (:error v) (:reason v) :poll-auth-failed)})))

(defn extract-authenticated-relay-send-source
  "Pure Wave 17A helper (`BUG-RELAY-RATE-LIMIT-PRISM-STALL`): cryptographically verifies the outer
   signature of a `/relay/v1/send` envelope (bytes, hex string, or map) BEFORE ingress defense
   bucketing so authenticated principals behind a shared NAT IP get isolated per-principal
   `:zero-burn-relay-authenticated` rate buckets.
   - Wave 17A `r2` (`Vector 1676 M1`) + Wave 41 D1 (`BUG-RELAY-SEND-AUTH-64K-CAP`): uses strictly
     bounded `fressian/decode-wire-bounded` with `fressian/default-v1-compat-decode-opts` bumped
     to `:class :cas-chunk` (`262,144 B`) so authenticated `<= 192 KiB` Storage RPC `:blob-put-chunk`
     envelopes classify into `:zero-burn-relay-authenticated` while keeping all depth/node/collection/tag
     safety bounds intact and failing closed above `262,144 B`.
   - Wave 17A `r2` (`Vector 1676 L1`): optional 3rd arg `opts` supports `:verify-v2-fn` (keeping
     `relay.cljc` free of transitive `bitecho.rpc.envelope-v2` requires per BIP-059-S5 §5.7) so
     verified `:v 2` frames also classify into `:zero-burn-relay-authenticated` by verified sender.
   - Fails closed: malformed payloads or invalid signatures classify strictly as
     `{:authenticated? false :traffic-class :unauthenticated-ingress :source-id remote-ip :source-pubkey nil}`."
  ([raw-env remote-ip]
   (extract-authenticated-relay-send-source raw-env remote-ip nil))
  ([raw-env remote-ip opts]
   (let [fallback-ip (let [s (str/trim (str (or remote-ip "unknown")))]
                       (if (str/blank? s) "unknown" s))
         decode-opts (or (:decode-opts opts)
                         (assoc fressian/default-v1-compat-decode-opts :class :cas-chunk))
         max-bytes (long (or (:max-bytes decode-opts)
                             (:max-raw-bytes decode-opts)
                             (get fressian/wire-class-max-bytes (:class decode-opts))
                             (:cas-chunk fressian/wire-class-max-bytes)))
         wire-bytes (cond
                      (bytes? raw-env) raw-env
                      (and (string? raw-env) (<= (count raw-env) (* 2 max-bytes)))
                      (try (basalt/hex->bytes raw-env)
                           (catch #?(:clj Exception :cljs :default) _ nil))
                      (map? raw-env) (try (fressian/encode-canonical raw-env)
                                          (catch #?(:clj Exception :cljs :default) _ nil))
                      :else nil)
         size-ok? (boolean (and wire-bytes (<= (fressian/count-bytes wire-bytes) max-bytes)))
         bounded-res (when size-ok?
                       (try (fressian/decode-wire-bounded wire-bytes decode-opts)
                            (catch #?(:clj Exception :cljs :default) _ nil)))
         decoded (when (and (map? bounded-res) (true? (:ok? bounded-res)) (map? (:value bounded-res)))
                   (:value bounded-res))
         v2-candidate? (and (map? decoded) (= 2 (:v decoded)))
         v2-fn (:verify-v2-fn opts)
         v2-verified-sender (when (and v2-candidate? (fn? v2-fn))
                              (let [v2-res (try (v2-fn (or wire-bytes raw-env))
                                                (catch #?(:clj Exception :cljs :default) _ nil))]
                                (when (and (map? v2-res)
                                           (true? (:ok? v2-res))
                                           (= 2 (:wire-version v2-res)))
                                  (let [s (or (:verified-sender v2-res)
                                              (get-in v2-res [:envelope :from])
                                              (:from v2-res))]
                                    (when (non-blank-str? s)
                                      (str/lower-case (str/trim s)))))))
         valid-v1-sig? (boolean (and (map? decoded)
                                     (not v2-candidate?)
                                     (verify-envelope-signature decoded)))
         v1-ev-type (when valid-v1-sig?
                      (let [et (or (get-in decoded [:event :type]) (:type decoded) (:bitecho/type decoded))]
                        (when (keyword? et) et)))
         norm-v1-sender (when valid-v1-sig?
                          (normalize-pubkey-hex (or (:sender decoded)
                                                    (:agent-pubkey decoded)
                                                    (get-in decoded [:event :sender])
                                                    (get-in decoded [:event :pubkey]))))
         verified-principal (or v2-verified-sender norm-v1-sender)]
     (if verified-principal
       (cond-> {:authenticated? true
                :wire-version (if v2-verified-sender 2 1)
                :traffic-class :zero-burn-relay-authenticated
                :source-id (str "principal:" verified-principal)
                :source-pubkey verified-principal}
         (and (not v2-verified-sender) (keyword? v1-ev-type)) (assoc :event-type v1-ev-type))
       {:authenticated? false
        :traffic-class :unauthenticated-ingress
        :source-id fallback-ip
        :source-pubkey nil
        :reason (cond
                  (and wire-bytes (not size-ok?)) :payload-too-large
                  (and (map? bounded-res) (false? (:ok? bounded-res))) (or (:error bounded-res) :malformed-envelope)
                  (map? decoded) :invalid-signature
                  :else :malformed-envelope)}))))

;; =============================================================================
;; Wave 20C: Shared Pure Relay HTTP Client Request Builders (JVM/Node/Browser)
;; =============================================================================

(defn- unreserved-uri-byte?
  [b]
  (let [n (bit-and (int b) 0xff)]
    (or (<= 0x41 n 0x5a) ;; A-Z
        (<= 0x61 n 0x7a) ;; a-z
        (<= 0x30 n 0x39) ;; 0-9
        (= n 0x2d)       ;; -
        (= n 0x5f)       ;; _
        (= n 0x2e)       ;; .
        (= n 0x7e))))    ;; ~

(defn percent-encode-query-val
  "Pure RFC-3986 percent-encoder for URL query parameter keys/values (identical on JVM/Node/Browser)."
  [v]
  (let [bs (fressian/utf8->bytes (str v))
        hex-chars "0123456789ABCDEF"]
    (apply str
           (map (fn [b]
                  (let [n (bit-and (int b) 0xff)]
                    (if (unreserved-uri-byte? n)
                      (char n)
                      (str "%"
                           (.charAt hex-chars (bit-shift-right n 4))
                           (.charAt hex-chars (bit-and n 0x0f))))))
                bs))))

(defn build-relay-query-string
  "Pure deterministic query-string encoder from a sequence or map of `[k v]` entries."
  [params]
  (str/join "&"
            (map (fn [[k v]]
                   (str (percent-encode-query-val (name k))
                        "="
                        (percent-encode-query-val v)))
                 params)))

(defn build-relay-submit-request
  "Pure HTTP request spec for `POST <relay>/relay/v1/send`."
  [relay-url envelope-hex]
  {:method "POST"
   :url (str (normalize-relay-base-url relay-url) "/relay/v1/send")
   :headers {"Content-Type" "application/json"}
   :body-map {"envelope_hex" envelope-hex}})

(defn compute-defense-retry-after
  "Pure Wave 46b helper: computes bounded `{:retry-after-ms :retry-after-sec}` for HTTP 429
   from a defense decision map (or keyword action)."
  [def-dec now-ms]
  (let [act (if (map? def-dec) (:action def-dec) def-dec)
        until-ms (long (or (when (map? def-dec) (:ban-until-ms def-dec)) 0))
        rem-ms (if (and (= :ban act) (> until-ms (long (or now-ms 0))))
                 (- until-ms (long (or now-ms 0)))
                 1000)
        ms (min 300000 (max 1000 rem-ms))]
    {:retry-after-ms ms
     :retry-after-sec (max 1 (long (Math/ceil (/ (double ms) 1000.0))))}))

(defn compute-relay-poll-delay-ms
  "Pure exponential backoff calculator for HTTP relay poll loops (Wave 46b)."
  [{:keys [poll-res consecutive-errors base-delay-ms max-delay-ms]
    :or {consecutive-errors 0 base-delay-ms 1000 max-delay-ms 30000}}]
  (let [base (max 50 (long base-delay-ms))
        cap (max 1000 (long max-delay-ms))
        ok-val (when (map? poll-res) (if (contains? poll-res :ok) (:ok poll-res) (get poll-res "ok")))
        status (when (map? poll-res) (or (:status poll-res) (get poll-res "status")))
        err-val (when (map? poll-res) (or (:error poll-res) (get poll-res "error")))
        ok? (and (map? poll-res)
                 (not (false? ok-val))
                 (nil? err-val)
                 (not (and (number? status) (>= (long status) 400))))]
    (if ok?
      {:delay-ms base :consecutive-errors 0 :rate-limited? false}
      (let [next-err (inc (max 0 (long consecutive-errors)))
            err-str (str/lower-case (str (or err-val "")))
            rl? (or (= 429 status) (str/includes? err-str "rate-limit") (str/includes? err-str "ban"))
            raw-ms (or (:retry-after-ms poll-res) (:retry_after_ms poll-res) (get poll-res "retry_after_ms"))
            raw-s (or (:retry-after-sec poll-res) (:retry_after_sec poll-res) (get poll-res "retry_after_sec")
                      (:retry-after poll-res) (:retry_after poll-res) (get poll-res "retry_after"))
            parse-num (fn [x]
                        (cond
                          (number? x) (long x)
                          (string? x) (try (let [n (#?(:clj Long/parseLong :cljs js/parseInt) (str/trim x) 10)]
                                             (when (and (number? n) (not (NaN? n))) (long n)))
                                           (catch #?(:clj Exception :cljs :default) _ nil))
                          :else nil))
            ra-ms (or (parse-num raw-ms) (when-let [s (parse-num raw-s)] (* 1000 s)) 0)
            exp-ms (min cap (* 1000 (long (bit-shift-left 1 (min 5 (dec next-err))))))]
        {:delay-ms (min cap (max 1000 exp-ms ra-ms)) :consecutive-errors next-err :rate-limited? rl?}))))

(defn build-relay-poll-request
  "Pure HTTP request spec for `GET <relay>/relay/v1/poll` with Wave 11A v1/v2 PoP auth headers.
   Caller supplies deterministic `:timestamp-ms` and `:nonce` (zero clock/RNG I/O inside core)."
  [relay-url pubkey-hex privkey-bytes opts]
  (let [{:keys [since-seq seq-gte since-broadcast-seq subnets limit timeout-ms wait-ms
                nonce timestamp-ms force-v1?]} opts
        eff-since (long (or since-seq seq-gte 0))
        bseq (long (or since-broadcast-seq 0))
        eff-timeout (if (some? timeout-ms) timeout-ms wait-ms)
        ep (if (some? (:poll-epoch opts)) (:poll-epoch opts) (:poll_epoch opts))
        now-ms (long (or timestamp-ms 0))
        eff-nonce (str (or nonce ""))
        params (cond-> [["pubkey" (str pubkey-hex)]
                        ["since_seq" (str eff-since)]]
                 (some? since-broadcast-seq) (conj ["since_broadcast_seq" (str bseq)])
                 (seq subnets) (conj ["subnets" (str/join "," (map str subnets))])
                 (some? limit) (conj ["limit" (str limit)])
                 (some? eff-timeout) (conj ["timeout_ms" (str eff-timeout)]))
        base-url (str (normalize-relay-base-url relay-url) "/relay/v1/poll")
        auth (build-poll-auth-fields
              privkey-bytes
              (cond-> {:pubkey (str pubkey-hex)
                       :since-seq eff-since
                       :timestamp-ms now-ms
                       :nonce eff-nonce
                       :force-v1? (boolean force-v1?)}
                (some? ep) (assoc :poll-epoch ep)))
        ep-used (:poll-epoch auth)
        headers (cond-> {"X-Bitecho-Pubkey" (str pubkey-hex)
                         "X-Bitecho-Since-Seq" (str eff-since)
                         "X-Bitecho-Since-Broadcast-Seq" (str bseq)
                         "X-Bitecho-Timestamp-Ms" (str now-ms)
                         "X-Bitecho-Nonce" eff-nonce
                         "X-Bitecho-Signature" (:sig auth)}
                  ep-used (assoc "X-Bitecho-Poll-Epoch" (str ep-used))
                  (some? eff-timeout) (assoc "X-Bitecho-Wait-Ms" (str eff-timeout)))]
    {:method "GET"
     :base-url base-url
     :url (str base-url "?" (build-relay-query-string params))
     :query-params params
     :headers headers
     :auth auth
     :auth-version (:auth-version auth)
     :ep-used ep-used
     :nonce eff-nonce
     :timestamp-ms now-ms}))

(defn build-relay-ack-request
  "Pure HTTP request spec for `POST <relay>/relay/v1/ack` with Wave 11A v1/v2 PoP auth headers and JSON body.
   Caller supplies deterministic `:timestamp-ms` and `:nonce` (zero clock/RNG I/O inside core)."
  [relay-url pubkey-hex privkey-bytes up-to-seq opts]
  (let [{:keys [nonce timestamp-ms force-v1?]} opts
        ack-seq (long (or up-to-seq 0))
        ack-bseq (if (some? (:ack-broadcast-seq opts))
                   (:ack-broadcast-seq opts)
                   (:ack_broadcast_seq opts))
        ep (if (some? (:poll-epoch opts)) (:poll-epoch opts) (:poll_epoch opts))
        now-ms (long (or timestamp-ms 0))
        eff-nonce (str (or nonce ""))
        url (str (normalize-relay-base-url relay-url) "/relay/v1/ack")
        auth (build-poll-auth-fields
              privkey-bytes
              (cond-> {:pubkey (str pubkey-hex)
                       :since-seq ack-seq
                       :timestamp-ms now-ms
                       :nonce eff-nonce
                       :force-v1? (boolean force-v1?)}
                (some? ep) (assoc :poll-epoch ep)))
        ep-used (:poll-epoch auth)
        sig (:sig auth)
        body-map (cond-> {"pubkey" (str pubkey-hex)
                          "sig" sig
                          "signature" sig
                          "ts" now-ms
                          "timestamp_ms" now-ms
                          "nonce" eff-nonce
                          "ack_seq" ack-seq
                          "up_to_seq" ack-seq}
                   ep-used (assoc "poll_epoch" ep-used)
                   (some? ack-bseq) (assoc "ack_broadcast_seq" (long ack-bseq)
                                           "ack-broadcast-seq" (long ack-bseq)))
        headers (cond-> {"Content-Type" "application/json"
                         "X-Bitecho-Pubkey" (str pubkey-hex)
                         "X-Bitecho-Ack-Seq" (str ack-seq)
                         "X-Bitecho-Timestamp-Ms" (str now-ms)
                         "X-Bitecho-Nonce" eff-nonce
                         "X-Bitecho-Signature" sig}
                  ep-used (assoc "X-Bitecho-Poll-Epoch" (str ep-used))
                  (some? ack-bseq) (assoc "X-Bitecho-Ack-Broadcast-Seq" (str (long ack-bseq))))]
    {:method "POST"
     :url url
     :headers headers
     :body-map body-map
     :auth auth
     :auth-version (:auth-version auth)
     :ep-used ep-used
     :nonce eff-nonce
     :timestamp-ms now-ms}))

(defn build-relay-chain-state-request
  "Pure HTTP request spec for `GET <relay>/relay/v1/chain-state`."
  [relay-url {:keys [pubkey nonce]}]
  (let [clean (normalize-relay-base-url (or relay-url "https://ns1.bitecho.org"))
        base-url (str clean "/relay/v1/chain-state")
        params (cond-> []
                 pubkey (conj ["pubkey" (str pubkey)])
                 nonce (conj ["nonce" (str nonce)]))
        url (if (seq params) (str base-url "?" (build-relay-query-string params)) base-url)]
    {:method "GET"
     :clean-base-url clean
     :base-url base-url
     :url url
     :query-params params}))
