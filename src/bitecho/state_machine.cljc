(ns bitecho.state-machine
  "The pure root reducer that integrates Basalt, Murmur, Sieve, and Contagion.
   Accepts `state` and `event` inputs and emits a map of `{:state new-state :commands [...]}`.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.contagion.core :as contagion]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.attestation :as attestation]
            [bitecho.economy.bundle :as bundle]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.economy.rollup :as rollup]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.murmur.core :as murmur]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.sieve.core :as sieve]
            [bitecho.streamlet.core :as streamlet]
            [clojure.edn :as edn]
            [clojure.set :as set]
            [clojure.string :as string]))

(def ^:private bytes? fressian/bytes?)

(def ^:private empty-queue
  #?(:clj clojure.lang.PersistentQueue/EMPTY
     :cljs (.-EMPTY cljs.core/PersistentQueue)))

(def ^:private empty-bytes
  #?(:clj (byte-array 0)
     :cljs (js/Uint8Array. 0)))

(defn- to-byte-array
  "Converts a coll of numbers, byte array, or nil into a byte-array / Uint8Array."
  [x]
  (cond
    (nil? x) empty-bytes
    (fressian/bytes? x) x
    (sequential? x) #?(:clj (byte-array (map unchecked-byte x))
                       :cljs (js/Uint8Array. (clj->js x)))
    :else empty-bytes))

(declare apply-payload-to-ledger execute-finalized-blocks derive-authoritative-roles htlc-apply-tx)

(def max-receipt-age-epochs
  "Maximum epoch age for executable/gossiped receipts before rejection as stale (F-D29-10, A-CARB-D29-1)."
  64)

(def default-receipt-replay-safety-epochs
  "Default number of finalized epochs to retain receipt dedup entries beyond finalization (BIP-027 S1.1).
   Strictly exceeds `max-receipt-age-epochs` (64) and `gossip-ttl-epochs` (10/20) so no admissible
   gossip or block replay can bypass deduplication."
  72)

(defn effective-finalized-epoch
  "Returns the highest known finalized epoch for `state` from `:last-executed-finalized-epoch`,
   `:finalized-epoch`, and the epoch of `:latest-finalized-block-hash` in `:blocks` (or 0)."
  [state]
  (streamlet/finalized-epoch state))

(defn receipt-signing-bytes
  "Returns the canonical Fressian bytes of a receipt for signing/verification
   with :signature / \"signature\" / :principal-proof / :envelope-version omitted."
  [receipt]
  (fressian/encode-canonical (dissoc receipt :sender :sender-pubkey-bytes :rng :protocol-version :dac
                                     :signature "signature" :principal-proof "principal_proof"
                                     :envelope-version "envelope-version" "envelope_version")))

(defn verify-receipt-sig?
  "Verifies that :signature on receipt is a valid Ed25519 signature over
   the canonical bytes using expected-pubkey."
  [receipt expected-pubkey]
  (try
    (let [sig (or (:signature receipt) (get receipt "signature"))
          sig-bytes (cond
                      (fressian/bytes? sig) sig
                      (string? sig) (fressian/hex->bytes sig)
                      :else nil)
          pk-bytes (cond
                     (fressian/bytes? expected-pubkey) expected-pubkey
                     (string? expected-pubkey) (fressian/hex->bytes expected-pubkey)
                     :else nil)]
      (if (and sig-bytes pk-bytes)
        (crypto/verify pk-bytes (receipt-signing-bytes receipt) sig-bytes)
        false))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn- pqc-receipt-signing-bytes
  "Canonical Fressian bytes for ML-DSA-65 `:principal-proof` verification on receipts/events,
   matching `light-node.core/attach-event-principal-proof` byte-for-byte."
  [receipt]
  (fressian/encode-canonical
   (reduce-kv assoc (sorted-map)
              (fressian/strip-untrusted-crypto-tags
               (dissoc receipt :sender :sender-pubkey-bytes :rng :signature "signature"
                       :principal-proof "principal_proof" :protocol-version :dac
                       :envelope-version "envelope-version" "envelope_version")))))

(defn- receipt-sig-valid-or-exempt?
  "Returns true if the receipt signature (or ML-DSA-65 `:principal-proof`) is valid for
   `expected-pubkey`, or if unsigned receipts are permitted by state config / gossip-burn exemption.
   Enforces `principal/check-dual-identity-write` for value-moving receipts so retired Ed25519 keys
   cannot drain migrated `echp1...` balances via `:settle-intent`, `:lock-intent`, `:bounty-create`,
   `:bounty-settle`, or non-gossip `:burn`.
   For rotated `echp1...` principals, unsigned non-`gossip-burn` receipts are NEVER exempt.
   Documented Window 1 -> Window 2 transition residuals:
   - `gossip-burn:` (`:type :burn` with `gossip-burn:` prefix): transport-layer signaling burn.
   - `:register-home-set`: zero-value rendezvous candidate advertisement keyed by Ed25519 peer ID."
  [state receipt expected-pubkey]
  (let [sig (or (:signature receipt) (get receipt "signature"))
        pproof (or (:principal-proof receipt) (get receipt "principal_proof"))
        gossip-burn? (and (= (:type receipt) :burn)
                          (string/starts-with? (str (:receipt-id receipt)) "gossip-burn:"))
        non-debiting-rendezvous? (= (:type receipt) :register-home-set)
        rot-reg (:rotation-registry state)
        pk-str (when expected-pubkey
                 (if (string? expected-pubkey) expected-pubkey (basalt/bytes->hex expected-pubkey)))
        norm-pk (when (string? pk-str) (principal/normalize-id pk-str {:allow-v0? true}))
        canon-pk (if (:ok? norm-pk)
                   (:principal-id norm-pk)
                   (when (string? pk-str) (string/lower-case (string/trim pk-str))))
        v1-principal? (and (string? canon-pk) (string/starts-with? canon-pk "echp1"))
        retired? (boolean (and (not gossip-burn?)
                               (not non-debiting-rendezvous?)
                               rot-reg
                               (string? canon-pk)
                               (not (:ok? (principal/check-dual-identity-write rot-reg canon-pk)))))
        exempt? (or (true? (:allow-unsigned-legacy-receipts? state))
                    gossip-burn?
                    (and (not v1-principal?)
                         (not (true? (:require-signed-receipts? state)))
                         (nil? sig)
                         (nil? pproof)))]
    (cond
      retired? false
      (and v1-principal? (not gossip-burn?))
      (if (map? pproof)
        (let [dsa-prov (or (:dsa-provider state) (pqc/default-mldsa65-provider))
              ver (principal/verify-principal-proof canon-pk (pqc-receipt-signing-bytes receipt) pproof dsa-prov
                                                    {:context :tx :allow-v0? false})]
          (true? (:ok? ver)))
        false)
      (map? pproof) (let [dsa-prov (or (:dsa-provider state) (pqc/default-mldsa65-provider))
                          ver (principal/verify-principal-proof canon-pk (pqc-receipt-signing-bytes receipt) pproof dsa-prov
                                                                {:context :tx :allow-v0? false})]
                      (true? (:ok? ver)))
      (and (nil? sig) exempt?) true
      (nil? sig) false
      :else (verify-receipt-sig? receipt expected-pubkey))))

(defn- peer-hex
  "Normalizes a peer's pubkey to a hex string."
  [peer]
  (let [pk (:pubkey peer)]
    (if (string? pk) pk (basalt/bytes->hex pk))))

(defn- attach-control-frame-signature
  "If node private key is present in state, signs the control frame and attaches :sender and :signature.
   When :defer-crypto? is true (Decision A(i)), attaches a :sign-and-emit :crypto-effect descriptor."
  [state cmd frame-type message-id]
  (let [pub (:node-pubkey state)
        priv (or (:node-private-key state)
                 (get-in state [:config :node-private-key])
                 (get-in state [:keypair :private])
                 (get-in state [:keys :private]))
        defer? (or (:defer-crypto? state)
                   (get-in state [:config :defer-crypto?]))]
    (cond
      priv
      (let [signed (sieve/sign-control-frame frame-type message-id priv pub)]
        (assoc cmd :sender pub :signature (:signature signed)))

      defer?
      (assoc cmd
             :sender pub
             :crypto-effect {:effect :sign-and-emit
                             :sender pub
                             :signing-payload {:type frame-type :message-id message-id}
                             :signature-field :signature})

      :else
      cmd)))

(declare normalize-validator-keys)

(defn init-state
  "Initializes the pure Bitecho state map.
   node-pubkey should be the hex-encoded public key of this node.
   config is an optional protocol-parameter map (defaults to `config/default-config`)."
  ([initial-peers node-pubkey]
   (init-state initial-peers node-pubkey config/default-config))
  ([initial-peers node-pubkey cfg]
   (let [genesis-ledger (when-let [gl (:genesis-ledger cfg)]
                          (into {} (map (fn [[k v]] [k (if (record? v)
                                                         v
                                                         (account/map->AccountState v))]))
                                gl))
         epoch-entropy (or (:epoch-entropy cfg) "genesis")
         view-size (:basalt-max-view-size cfg)]
     {:node-pubkey node-pubkey
      :config cfg
      :validator-keys (normalize-validator-keys (:validator-keys cfg))
      :require-pqc-validator-qc? (boolean (:require-pqc-validator-qc? cfg))
      :epoch 0
      :epoch-entropy epoch-entropy
      :epoch-burns {}
      :epoch-settlement-takes {}
      :basalt-index 0
      :basalt-view (basalt/init-view initial-peers view-size epoch-entropy node-pubkey)
      :murmur-cache {:set #{} :queue empty-queue}
      :contagion-known-ids #{}
      :expired-gossip-ids #{}
      :expired-gossip-order []
      :messages {} :message-epochs {}
      :epoch-to-messages {} :epoch-to-message-roles {}
      :global-echo-sample #{} :global-ready-sample #{} :global-delivery-sample #{}
      :echo-subscribers #{} :ready-subscribers #{} :delivery-subscribers #{}
      :received-echoes {} :received-readies {}
      :echo-vote-counts {} :ready-vote-counts {} :delivery-vote-counts {}
      :sieve-delivered-set #{} :local-ready-set #{} :delivered-set #{}
      :total-minted 0 :minted-epochs #{} :mint-dust 0 :epoch-mint-dust {}
      :total-burned 0 :sunset-custody-burned 0
      :unclaimed-mint 0 :epoch-unclaimed-mint {}
      :frozen-epoch-messages {} :frozen-epoch-message-roles {}
      :settled-transcript-pairs #{} :epoch-participation {}
      :attested-participation {} :peer-frozen-logs {}
      :fault-strikes {} :home-sets {} :voucher-seqs {}
      :pending-vouchers [] :settled-voucher-tuples #{} :failed-vouchers []
      :skipped-custody-allocations []
      :ledger (or genesis-ledger {})
      ;; Streamlet BFT state
      :blocks {} :notarized-blocks #{} :finalized-blocks #{}
      :block-votes {} :voted-epochs #{} :head-hash "genesis" :mempool []
      :peers-map (or (:peers-map cfg) {})
      :keypair (or (:keypair cfg) nil)
      :pending-receipts []
      :known-receipt-ids #{}
      :known-receipt-order []
      :executed-receipt-ids #{}
      :executed-receipt-order []
      :receipt-epochs {}
      :executed-receipts-by-epoch {}
      :executed-finalized-blocks #{}
      :executed-finalized-blocks-order []
      :executed-root-depths {}
      :last-executed-finalized-epoch 0
      :receipt-seq 0
      :failed-receipts-count 0
      :escrows {}
      :bounty-escrows {}
      :settled-escrow-ids #{}
      :settled-escrow-order []
      ;; BIP-049 Wave 2A: Physics receipt policy & O(1) HWM rollup ledger
      :physics-receipt-policy (receipt/init-physics-receipt-policy (or (:physics-receipt-policy cfg) {}))
      :rollup-ledger (rollup/init-rollup-ledger)
      ;; Subnet & Economy configuration (Milestone 12 / D23)
      :subnet-id (str (or (:subnet-id cfg) "global"))
      :network-uri (or (config/resolve-network-uri cfg)
                       (when (contains? (set (vals config/network-uris)) (str (:subnet-id cfg)))
                         (str (:subnet-id cfg)))
                       "devnet.bitecho.org")
      :economy-enabled? (boolean (get cfg :economy-enabled? true))
      :burn-floor (long (or (:burn-floor cfg) (if (get cfg :economy-enabled? true) 100 0)))
      :diagnostics (merge {:subnet-mismatch-dropped 0
                           :network-replay-rejected 0}
                          (:diagnostics cfg))})))

(defn- state-network-uri
  [state]
  (or (:network-uri state)
      (config/resolve-network-uri (:config state))
      (when (contains? (set (vals config/network-uris)) (str (:subnet-id state)))
        (str (:subnet-id state)))
      "devnet.bitecho.org"))

(defn- with-state-network-uri
  "Ensures `:network-uri` and `:require-pqc-identity?` are populated from `state` / `:config`
   before delegating to `vault/*` and `faucet/*`, aligning persisted legacy snapshots with
   light-node signing tuples (Axiom L4 / Window 2 Prep H3)."
  [state]
  (let [with-uri (if (and (string? (:network-uri state))
                          (not (string/blank? (:network-uri state))))
                   state
                   (assoc state :network-uri (state-network-uri state)))
        req-pqc-id? (boolean (or (:require-pqc-identity? with-uri)
                                 (get-in with-uri [:config :require-pqc-identity?])))]
    (if (and req-pqc-id? (not (true? (:require-pqc-identity? with-uri))))
      (assoc with-uri :require-pqc-identity? true)
      with-uri)))

(defn transfer-validation-opts
  "Builds transfer validation options from `state`, plumbing `:network-uri`, `:strict-network-uri?`,
   `:rotation-registry` (single-authoritative-account guard), and `:allow-v0?` (governed by `:require-pqc-identity?`)."
  [state]
  (let [net-uri (state-network-uri state)
        require-pqc? (boolean (or (:require-pqc-identity? state)
                                  (get-in state [:config :require-pqc-identity?])))]
    (cond-> {:network-uri net-uri
             :strict-network-uri? (boolean (or (:strict-network-uri? state)
                                               (get-in state [:config :strict-network-uri?])
                                               (= net-uri "mainnet.bitecho.org")
                                               (= (:network state) :mainnet)
                                               (= (get-in state [:config :network]) :mainnet)))
             :allow-v0? (not require-pqc?)}
      (:rotation-registry state)
      (assoc :rotation-registry (:rotation-registry state)))))

(defn normalize-validator-keys
  "Pure helper normalizing epoch `:validator-keys` maps (`{id -> {:alg :mldsa65 :pk-bytes ... :pk-hex ...}}`)
   so config-file hex strings (`:pk-hex` or hex-encoded `:pk-bytes`) become raw byte arrays in `:pk-bytes`."
  [validator-keys]
  (if (and (map? validator-keys) (seq validator-keys))
    (into {}
          (keep (fn [[k desc]]
                  (when (and (some? k) (map? desc))
                    (let [raw-pk (or (:pk-bytes desc) (:pk-hex desc) (:mldsa65-pubkey-hex desc))
                          pk-b (cond
                                 (fressian/bytes? raw-pk) raw-pk
                                 (string? raw-pk)
                                 (try (fressian/hex->bytes (string/trim raw-pk))
                                      (catch #?(:clj Exception :cljs :default) _ nil))
                                 :else nil)
                          norm-desc (cond-> desc
                                      pk-b (assoc :pk-bytes pk-b)
                                      (string? (:alg desc)) (assoc :alg (keyword (:alg desc))))]
                      [(str k) norm-desc]))))
          validator-keys)
    {}))

(defn merge-validator-keys
  "Pure helper merging epoch `:validator-keys` descriptors (`{principal-id -> kdesc}`)
   into both `[:validator-keys]` and `[:config :validator-keys]` for Streamlet ML-DSA-65
   vote & checkpoint QC verification (Phase 1 / Wave 1D follow-up)."
  [state validator-keys]
  (let [norm-new (normalize-validator-keys validator-keys)]
    (if (seq norm-new)
      (let [merged (merge (normalize-validator-keys (:validator-keys state))
                          (normalize-validator-keys (get-in state [:config :validator-keys]))
                          norm-new)]
        (-> state
            (assoc :validator-keys merged)
            (assoc-in [:config :validator-keys] merged)))
      state)))

(defn resolve-ledger-id
  "Resolves `id` through `(:rotation-registry state)` to its sole authoritative
   principal ID ONLY when `id` has an active rotation binding; otherwise returns
   `id` unchanged (preserving 88-char DER vs 64-char hex ledger key format)."
  [state id]
  (let [reg (:rotation-registry state)
        prev->new (:prev->new reg)]
    (if (and (string? id) (seq prev->new))
      (let [norm (principal/normalize-id id {:allow-v0? true})
            start-id (if (:ok? norm) (:principal-id norm) id)]
        (if (contains? prev->new start-id)
          (principal/resolve-authoritative-id reg start-id)
          id))
      id)))

(defn- canonical-bounty-party-id
  "Canonicalizes an identity across `ech1`/`ECH1`, 88-hex Ed25519 SPKI, 64-hex raw key,
   and `echp1`/`ECHP1` via `principal/normalize-id`, then resolves any rotation binding
   via `resolve-ledger-id`. Returns nil on blank or malformed/bad-checksum inputs."
  [state id]
  (let [raw (cond
              (string? id) (string/trim id)
              (some? id) (basalt/bytes->hex id)
              :else nil)]
    (when (and (string? raw) (not (string/blank? raw)))
      (let [norm-in (if (re-matches #"[0-9a-fA-F]{64}" raw)
                      (str principal/ed25519-spki-prefix-hex (string/lower-case raw))
                      raw)
            norm (principal/normalize-id norm-in {:allow-v0? true})
            canon (when (:ok? norm) (:principal-id norm))]
        (when canon
          (let [resolved (resolve-ledger-id state canon)]
            (if (string? resolved)
              (let [rn (principal/normalize-id resolved {:allow-v0? true})]
                (if (:ok? rn) (:principal-id rn) resolved))
              resolved)))))))

(defn- bounty-role-aliases
  "Computes the union of `principal/identity-alias-set` across one or more role identifiers
   using `(:rotation-registry state)`."
  [state & ids]
  (let [reg (:rotation-registry state)]
    (reduce (fn [acc id]
              (let [s (cond
                        (string? id) id
                        (some? id) (basalt/bytes->hex id)
                        :else nil)]
                (if-let [als (when s (principal/identity-alias-set s reg))]
                  (into acc als)
                  acc)))
            #{}
            ids)))

(defn migrate-rotated-ledger-accounts
  "Pure, idempotent ledger migration folding every rotated `prev-id` entry in
   `(:ledger state)` into its sole authoritative `v1-id` from `(:rotation-registry state)`.
   Preserves 7-bucket INV-C1 supply conservation (Δ = 0):
     balance = sum, seq = max, deps = winning seq's deps, dissoc prev-id."
  [state]
  (let [reg (:rotation-registry state)
        prev->new (:prev->new reg)
        ledger (:ledger state)]
    (if (and (map? ledger) (seq prev->new))
      (let [migrated
            (reduce-kv
             (fn [acc id acct-raw]
               (let [auth-id (resolve-ledger-id state id)]
                 (if (= auth-id id)
                   acc
                   (let [prev-acct (if (record? acct-raw) acct-raw (account/map->AccountState acct-raw))
                         cur-raw (get acc auth-id)
                         cur-acct (when cur-raw
                                    (if (record? cur-raw) cur-raw (account/map->AccountState cur-raw)))
                         merged (if cur-acct
                                  (let [prev-seq (long (or (:seq prev-acct) 0))
                                        cur-seq (long (or (:seq cur-acct) 0))
                                        prev-deps (vec (or (:deps prev-acct) []))
                                        cur-deps (vec (or (:deps cur-acct) []))
                                        win-deps (cond
                                                   (> prev-seq cur-seq) prev-deps
                                                   (> cur-seq prev-seq) cur-deps
                                                   (seq cur-deps) cur-deps
                                                   :else prev-deps)]
                                    (account/map->AccountState
                                     {:balance (+ (long (or (:balance cur-acct) 0))
                                                  (long (or (:balance prev-acct) 0)))
                                      :seq (max cur-seq prev-seq)
                                      :deps win-deps}))
                                  prev-acct)]
                     (-> acc
                         (dissoc id)
                         (assoc auth-id merged))))))
             ledger
             ledger)]
        (if (= migrated ledger)
          state
          (assoc state :ledger migrated)))
      state)))

(defn apply-principal-rotation
  "Pure transition applying a §2.4 rotation-continuity record into `(:rotation-registry state)`
   and atomically migrating any ledger balance from `prev-id` into `new-id` (INV-C1 Δ=0).
   Once bound, the retired v0/prior ID is rejected on writes by `account/validate-transfer`.
   On failure, increments `[:diagnostics :principal-rotation-rejected]` and guarantees a
   non-nil counted `:diagnose` command map (Axiom Wave 1D L3)."
  ([state record]
   (apply-principal-rotation state record (pqc/default-mldsa65-provider)))
  ([state record dsa-provider]
   (let [reg (or (:rotation-registry state) (principal/init-rotation-registry))
         res (principal/apply-rotation-binding reg record dsa-provider)]
     (if-not (:ok? res)
       (let [reason (or (:error res) :principal-rotation-rejected)
             diag (merge {:type :diagnose :effect :diagnose :reason reason}
                         (when (map? (:diagnose res)) (:diagnose res)))]
         (assoc res
                :diagnose diag
                :state (update-in state [:diagnostics :principal-rotation-rejected] (fnil inc 0))))
       (let [next-state (-> state
                            (assoc :rotation-registry (:registry res))
                            (migrate-rotated-ledger-accounts))]
         {:ok? true
          :prev-principal-id (:prev-principal-id res)
          :new-principal-id (:new-principal-id res)
          :epoch (:epoch res)
          :state next-state})))))

(defn foreign-network-replay?
  "Returns true if `item` (an event, message, payload map, or Transfer) carries an explicit
   non-blank `:network-uri` that disagrees with `(state-network-uri state)`, OR if `state` enforces
   `:strict-network-uri?` (Mainnet) and `item` is a transfer missing `:network-uri`."
  [state item]
  (when (or (map? item) (record? item))
    (let [expected-uri (state-network-uri state)
          item-uri (or (:network-uri item) (get item "network-uri") (get item "network_uri"))
          strict? (:strict-network-uri? (transfer-validation-opts state))
          is-transfer? (and (contains? item :sender)
                            (contains? item :receiver)
                            (contains? item :amount)
                            (contains? item :seq))]
      (boolean
       (or (and (string? expected-uri)
                (not (string/blank? expected-uri))
                (string? item-uri)
                (not (string/blank? item-uri))
                (if strict?
                  (not= expected-uri item-uri)
                  (not (config/equivalent-subnet-id? item-uri expected-uri expected-uri))))
           (and strict?
                is-transfer?
                (or (not (string? item-uri))
                    (string/blank? item-uri))))))))

(defn fifo-track
  "Maintains a bounded set and order vector with deterministic FIFO eviction.
   Returns [new-set new-order]."
  [set-val order-vec item max-tracked]
  (let [s (or set-val #{})
        ord (or order-vec [])
        max-cap (long (max 1 (or max-tracked 10000)))]
    (if (contains? s item)
      [s ord]
      (let [next-set (conj s item)
            next-order (conj ord item)]
        (if (> (count next-order) max-cap)
          (let [overflow (- (count next-order) max-cap)
                evicted (subvec next-order 0 overflow)
                kept (subvec next-order overflow)]
            [(reduce disj next-set evicted) kept])
          [next-set next-order])))))

(defn consensus-mode?
  "Returns true if the node is operating in Streamlet BFT consensus mode with configured peers."
  [state]
  (boolean (seq (:peers-map state))))

(defn spendable-balance
  "Computes spendable balance for pubkey in consensus mode by subtracting unfinalized pending debits."
  [state pubkey]
  (let [raw-pk (if (string? pubkey) pubkey (when pubkey (basalt/bytes->hex pubkey)))
        pk (resolve-ledger-id state raw-pk)
        auth-bal (long (or (get-in state [:ledger pk :balance])
                           (when (not= pk raw-pk) (get-in state [:ledger raw-pk :balance]))
                           0))
        pending (or (:pending-receipts state) [])
        burn-debit (reduce (fn [acc r]
                             (if (and (= (:type r) :burn) (= (resolve-ledger-id state (:sender r)) pk))
                               (+ acc (long (or (:amount r) 0)))
                               acc))
                           0 pending)
        transfer-debit (reduce (fn [acc r]
                                 (if (and (= (:type r) :transfer) (= (resolve-ledger-id state (:sender r)) pk))
                                   (+ acc (long (or (:amount r) 0)))
                                   acc))
                               0 pending)
        intent-debit (reduce (fn [acc r]
                               (if (and (= (:type r) :settle-intent) (= (resolve-ledger-id state (:payer r)) pk))
                                 (+ acc (long (or (:amount r) 0)))
                                 acc))
                             0 pending)
        lock-debit (reduce (fn [acc r]
                             (if (and (contains? #{:lock-intent :htlc-lock} (:type r))
                                      (= (resolve-ledger-id state (or (:payer r) (:sender r))) pk))
                               (+ acc (long (or (:amount r) 0)) (long (or (:burn-amount r) 0)))
                               acc))
                           0 pending)
        voucher-tuples (reduce (fn [acc v]
                                 (let [c (resolve-ledger-id state (let [c' (:callee v)] (if (string? c') c' (when c' (basalt/bytes->hex c')))))]
                                   (if (= c pk)
                                     (let [caller (or (:caller v) (when-let [hn (:home-node v)] (rendezvous/normalize-home-node hn)) (:sender v))
                                           s-id (or (:session-id v) (:session_id v) (:offer-hash v) (:epoch v))
                                           k [caller s-id]
                                           prev (get acc k 0)
                                           curr (long (or (:cumulative-debit v) (:amount v) (:debit v) 0))]
                                       (assoc acc k (max prev curr)))
                                     acc)))
                               {}
                               (concat (or (:pending-vouchers state) [])
                                       pending))
        voucher-debit (reduce + 0 (vals voucher-tuples))
        total-debit (+ burn-debit transfer-debit intent-debit lock-debit voucher-debit)]
    (- auth-bal total-debit)))

(defn stage-receipt
  "Stages a receipt into :pending-receipts bounded by :max-pending-receipts.
   Returns {:ok? true/false :newly-staged? true/false :receipt receipt :state state}."
  [state receipt]
  (let [max-cap (long (or (get-in state [:config :max-pending-receipts]) 4096))
        max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))
        rid (:receipt-id receipt)]
    (cond
      (or (contains? (or (:known-receipt-ids state) #{}) rid)
          (contains? (or (:executed-receipt-ids state) #{}) rid))
      {:ok? true :newly-staged? false :receipt receipt :state state}

      (>= (count (or (:pending-receipts state) [])) max-cap)
      {:ok? false :newly-staged? false :receipt receipt :state state}

      :else
      (let [[next-known next-known-ord] (fifo-track (:known-receipt-ids state)
                                                    (:known-receipt-order state)
                                                    rid
                                                    max-tracked)
            rec-ep (long (or (when (integer? (:epoch receipt)) (:epoch receipt))
                             (:epoch state)
                             (effective-finalized-epoch state)
                             0))]
        {:ok? true
         :newly-staged? true
         :receipt receipt
         :state (-> state
                    (update :pending-receipts (fnil conj []) receipt)
                    (assoc :known-receipt-ids next-known
                           :known-receipt-order next-known-ord)
                    (assoc-in [:receipt-epochs rid] rec-ep)
                    (update :receipt-seq (fnil inc 0)))}))))

(defn- receipt-gossip-commands
  "Emits a single-hop :send-receipt command to all peers in :peers-map (excluding self)
   when a receipt was newly staged in consensus mode (B-CARB-1, A-D15-4)."
  [state staged]
  (let [targets (vec (sort (disj (set (keys (:peers-map state))) (:node-pubkey state))))]
    (if (and (:ok? staged)
             (:newly-staged? staged)
             (seq targets)
             (:receipt staged))
      [{:type :send-receipt
        :targets targets
        :receipt (:receipt staged)}]
      [])))

(defn extract-burn-window
  "Extracts the trailing burn and settlement take window up to the authoritative anchor epoch,
   bounded by at most n entries."
  [state]
  (let [anchor-epoch (long (if (consensus-mode? state)
                             (or (:last-executed-finalized-epoch state) 0)
                             (or (:epoch state) 0)))
        n (long (or (get-in state [:config :treasury-trailing-epochs]) 168))
        start-ep (max 0 (inc (- anchor-epoch (max 1 n))))
        window (mapv (fn [ep]
                       [ep
                        (long (or (get-in state [:epoch-burns ep]) 0))
                        (long (or (get-in state [:epoch-settlement-takes ep]) 0))])
                     (range start-ep (inc anchor-epoch)))]
    {:anchor-epoch anchor-epoch
     :window window}))

(defn compute-burn-map-digest
  "Computes a 16-hex-character digest of the trailing burn and settlement take window."
  [state]
  (let [w (extract-burn-window state)
        s (pr-str w)
        b (fressian/utf8->bytes s)
        h (basalt/bytes->hex (crypto/sha256 b))]
    (subs h 0 16)))

(def ^:private treasury-cfg-keys
  [:emission-mode :fee-controller-enabled? :active-duty-only? :active-duty-weight-fn
   :validator-stake-saturation-bps :fee-controller-target-annual-bps :fee-controller-max-step-bps
   :fee-controller-deadband-bps :min-fee-scale-bps :max-fee-scale-bps :epochs-per-year
   :k-bps :k-base-bps :k-max-bps :supply-floor-ech :supply-ramp-upper-ech
   :base-k-bps :recycle-max-k-bps :recycle-floor-ech :recycle-glide-band-ech :custody-pubkeys
   :sub-units-per-ech :hard-cap-atomic :cell-shadow-mode
   :validators :mesh-nodes :custody-pubkey :custody-privkey :custody-allocations
   :treasury-pubkey :treasury-privkey])

(def ^:private treasury-state-override-keys
  [:validators :mesh-nodes :custody-pubkey :custody-privkey :custody-allocations
   :treasury-pubkey :treasury-privkey :validator-attested-work :mesh-attested-work
   :bounty-escrows :vaults :chartered-vaults :rollup-ledger :root-unallocated :durable :cells])

(defn- build-tick-treasury-ctx
  "Extracts trailing revenues and builds the treasury context for an epoch tick boundary."
  [state new-epoch cfg]
  (let [n (or (:treasury-trailing-epochs cfg) 168)
        tr (:treasury state)
        fc (:fee-controller tr)
        fscale (or (:fee-scale-bps tr) (:fee-scale-bps state) (:fee-scale-bps cfg))
        state-ov (into {} (filter (comp some? val)) (select-keys state treasury-state-override-keys))]
    (cond-> (merge (select-keys cfg treasury-cfg-keys)
                   state-ov
                   {:epoch new-epoch
                    :n-epochs n
                    :trailing-burns (treasury/extract-trailing-revenues state new-epoch n)
                    :total-minted (or (:total-minted state) 0)
                    :ledger (or (:ledger state) {})
                    :escrows (or (:escrows state) {})
                    :carry-dust (or (:mint-dust state) 0)
                    :bootstrap-sunset-epoch (treasury/effective-bootstrap-sunset-epoch
                                             (or (:bootstrap-sunset-epoch state)
                                                 (:bootstrap-sunset-epoch cfg))
                                             (or (:epoch-length-ms cfg)
                                                 (:tick-interval-ms cfg)))
                    :sunset-custody-burned (or (:sunset-custody-burned state) 0)})
      (and (not (contains? cfg :fee-controller-enabled?)) (some? (:fee-controller-enabled? state)))
      (assoc :fee-controller-enabled? (:fee-controller-enabled? state))
      (and (not (contains? cfg :emission-mode)) (some? (:emission-mode state)))
      (assoc :emission-mode (:emission-mode state))
      (some? fscale) (assoc :fee-scale-bps fscale)
      (:direction fc) (assoc :direction (:direction fc))
      (:direction-flips fc) (assoc :direction-flips (:direction-flips fc)))))

(defn- node-in-home-set?
  "Checks if a home-node is present in the registered home set."
  [home-node home-set]
  (let [nodes (or (:home-nodes home-set) (:nodes home-set) (:candidates home-set))
        norm rendezvous/normalize-home-node]
    (boolean
     (some (fn [n]
             (let [id (cond
                        (map? n) (or (:node-id n) (:pubkey n) (:id n) (:address n))
                        :else n)]
               (= (norm id) (norm home-node))))
           nodes))))

(defn- settle-single-voucher
  "Settles a single compacted DeliveryAck voucher against state, updating ledger and settled tuples.
   Fails closed: requires callee balance >= debit; records failure in :failed-vouchers and queues valid
   underfunded vouchers in :retry-vouchers for retry in subsequent epochs."
  [acc ack closing-epoch min-epoch]
  (let [callee (:callee ack)
        home-node (rendezvous/normalize-home-node (:home-node ack))
        ack (if (contains? ack :home-node) (assoc ack :home-node home-node) ack)
        ack-epoch (:epoch ack)
        tuple [callee home-node ack-epoch]
        reg-set (get-in acc [:home-sets [callee ack-epoch]])
        reg-price (:price reg-set)]
    (cond
      (if (some? min-epoch)
        (or (nil? ack-epoch)
            (< ack-epoch min-epoch)
            (and (some? closing-epoch) (> ack-epoch closing-epoch)))
        (and (some? closing-epoch) (not= ack-epoch closing-epoch)))
      (update acc :failed-vouchers (fnil conj [])
              {:voucher ack
               :epoch ack-epoch
               :reason :expired-epoch})

      (or (nil? reg-set)
          (= :rejected (:status reg-set))
          (not (node-in-home-set? home-node reg-set))
          (nil? reg-price)
          (not (integer? reg-price))
          (neg? (long reg-price)))
      (update acc :failed-vouchers (fnil conj [])
              {:voucher ack
               :epoch ack-epoch
               :reason :unregistered-home-set})

      :else
      (let [v-res (rendezvous/verify-ack-for-settlement
                   ack
                   {:settlement-epoch closing-epoch
                    :min-settlement-epoch min-epoch
                    :registered-price reg-price
                    :settled-tuples (:settled-voucher-tuples acc)})]
        (if (:valid? v-res)
          (let [debit (:debit v-res)
                ledger (:ledger acc)
                callee-st (get ledger callee (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                callee-bal (or (:balance callee-st) 0)]
            (if (>= callee-bal debit)
              (let [home-st (get ledger home-node (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                    new-callee (assoc callee-st :balance (- callee-bal debit))
                    new-home (assoc home-st :balance (+ (or (:balance home-st) 0) debit))
                    new-ledger (assoc ledger callee new-callee home-node new-home)]
                (-> acc
                    (assoc :ledger new-ledger)
                    (update :settled-voucher-tuples conj tuple)))
              (-> acc
                  (update :failed-vouchers (fnil conj [])
                          {:voucher ack
                           :epoch ack-epoch
                           :debit debit
                           :callee-balance callee-bal
                           :reason :insufficient-callee-balance})
                  (update :retry-vouchers (fnil conj []) ack))))
          (update acc :failed-vouchers (fnil conj [])
                  {:voucher ack
                   :epoch ack-epoch
                   :reason (or (:reason v-res) (:error v-res) :invalid-voucher)}))))))

(defn- apply-epoch-voucher-settlement
  "Compacts pending vouchers from epoch 0 through closing-epoch and settles valid vouchers within [min-epoch, closing-epoch], recording and evicting expired vouchers."
  [state closing-epoch]
  (let [pending (or (:pending-vouchers state) [])
        retention (or (get-in state [:config :frozen-log-retention-epochs]) 168)
        min-epoch (max 0 (- closing-epoch retention))
        compacted (bundle/compact-vouchers pending closing-epoch 0)
        settled-tuples (or (:settled-voucher-tuples state) #{})
        ledger (or (:ledger state) {})
        init-acc (assoc state
                        :settled-voucher-tuples settled-tuples
                        :ledger ledger
                        :failed-vouchers []
                        :retry-vouchers [])
        final-acc (reduce (fn [acc ack] (settle-single-voucher acc ack closing-epoch min-epoch))
                          init-acc
                          compacted)
        future-pending (filterv #(and (integer? (:epoch %)) (> (:epoch %) closing-epoch)) pending)
        retained-pending (into (or (:retry-vouchers final-acc) []) future-pending)]
    (-> final-acc
        (assoc :pending-vouchers retained-pending)
        (dissoc :retry-vouchers))))

(defn apply-epoch-treasury-boundary
  "Executes treasury epoch boundary calculations, applying demand-gated mint
   and custody drawdowns or sunset burns to the state.
   Executes `vault/apply-bootstrap-sunset` deterministically BEFORE the `:minted-epochs`
   early-return (BIP-026 §1.1 P1.2, B3).
   Rejects minting for epochs already in :minted-epochs or <= :last-pruned-mint-epoch (B-CARB-5)."
  [state new-epoch]
  (let [sunset-res (vault/apply-bootstrap-sunset state new-epoch)
        state (if (:ok? sunset-res) (:state sunset-res) state)
        minted-epochs (or (:minted-epochs state) #{})
        last-pruned (long (or (:last-pruned-mint-epoch state) -1))]
    (if (or (contains? minted-epochs new-epoch)
            (<= (long new-epoch) last-pruned))
      state
      (let [cfg (:config state)
            treasury-ctx (build-tick-treasury-ctx state new-epoch cfg)
            res (treasury/process-treasury-epoch treasury-ctx)
            actual-minted (or (:actual-minted res) 0)
            epoch-mint (or (:epoch-mint res) 0)
            mint-dust (or (:mint-dust res) 0)
            unclaimed-mint (or (:unclaimed-mint res) 0)
            all-mint-shares (or (:all-mint-shares res) {})
            last-fc-ep (long (or (get-in state [:treasury :last-fee-controller-epoch]) -1))
            step-fc? (and (:fee-controller res) (> (long new-epoch) last-fc-ep))
            state-with-custody (cond-> (-> (if-let [l (:ledger res)]
                                             (assoc state :ledger l)
                                             state)
                                           (assoc :skipped-custody-allocations
                                                  (or (:skipped-allocations res) []))
                                           (assoc :sunset-custody-burned
                                                  (max (long (or (:sunset-custody-burned res) 0))
                                                       (long (or (:sunset-custody-burned state) 0)))))
                                 step-fc?
                                 (-> (assoc :fee-scale-bps (:fee-scale-bps res))
                                     (update :treasury merge {:fee-scale-bps (:fee-scale-bps res)
                                                              :fee-controller (:fee-controller res)
                                                              :last-fee-controller-epoch (long new-epoch)}))
                                 (and (:effective-k-bps res) (> (long new-epoch) last-fc-ep))
                                 (assoc-in [:treasury :last-k-bps] (:effective-k-bps res)))
            t-priv (or (:treasury-privkey state) (get-in state [:config :treasury-privkey]))
            t-pub (or (:treasury-pubkey state) (get-in state [:config :treasury-pubkey]))]
        (cond
          (and (seq all-mint-shares) (pos? actual-minted) t-priv t-pub)
          (let [sig (treasury/sign-epoch-mint t-priv new-epoch all-mint-shares mint-dust)]
            (treasury/apply-epoch-mint state-with-custody
                                       {:epoch new-epoch
                                        :epoch-gate epoch-mint
                                        :mint-dust mint-dust
                                        :unclaimed-mint unclaimed-mint
                                        :allocations all-mint-shares
                                        :treasury-pubkey t-pub
                                        :signature sig}))

          (and (seq all-mint-shares) (pos? actual-minted) t-pub)
          ;; JEP-04: Deterministic SMR follower or consensus epoch boundary without local treasury private key
          (let [total-minted (or (:total-minted state-with-custody) 0)
                cap-ok? (if (= :burn-and-recycle (or (:emission-mode cfg) (:emission-mode state-with-custody)))
                          (<= (+ (treasury/total-supply-ech state-with-custody) actual-minted)
                              (treasury/effective-hard-cap state-with-custody))
                          (<= (+ total-minted actual-minted) treasury/max-conditional-mint-supply))]
            (if cap-ok?
              (let [new-ledger (account/apply-mint (or (:ledger state-with-custody) {}) all-mint-shares)]
                (-> state-with-custody
                    (assoc :ledger new-ledger)
                    (assoc :total-minted (+ total-minted actual-minted))
                    (update :minted-epochs (fnil conj #{}) new-epoch)
                    (assoc :mint-dust mint-dust)
                    (assoc-in [:epoch-mint-dust new-epoch] mint-dust)
                    (update :unclaimed-mint (fnil + 0) unclaimed-mint)
                    (assoc-in [:epoch-unclaimed-mint new-epoch] unclaimed-mint)))
              state-with-custody))

          (and (pos? epoch-mint) t-pub)
          (-> state-with-custody
              (assoc :mint-dust mint-dust)
              (assoc-in [:epoch-mint-dust new-epoch] mint-dust)
              (update :unclaimed-mint (fnil + 0) unclaimed-mint)
              (assoc-in [:epoch-unclaimed-mint new-epoch] unclaimed-mint))

          :else
          state-with-custody)))))

(defn- block->hash-str
  "Extracts or computes the SHA-256 hash string of a block, hash string, or map."
  [b]
  (cond
    (and (string? b) (not (string/blank? b))) b
    (bytes? b) (basalt/bytes->hex b)
    (map? b) (or (when (and (string? (:hash b)) (not (string/blank? (:hash b)))) (:hash b))
                 (streamlet/hash-block b))
    :else nil))

(defn derive-epoch-entropy
  "Derives the epoch entropy string strictly from finalized block hashes, state, or config.
   Prioritizes :latest-finalized-block-hash, then :latest-finalized-block,
   then latest from :finalized-blocks (hashing block maps if needed),
   falling back to :epoch-entropy in state or cfg, or 'genesis'.
   Guarantees a valid non-empty string is returned without ever stringifying a map."
  [state cfg]
  (let [cand (or (when-let [h (:latest-finalized-block-hash state)]
                   (block->hash-str h))
                 (when-let [b (:latest-finalized-block state)]
                   (block->hash-str b))
                 (when-let [fb (seq (:finalized-blocks state))]
                   (let [sorted-blocks (sort-by (fn [x]
                                                  (if (map? x)
                                                    (or (:epoch x) 0)
                                                    x))
                                                fb)]
                     (block->hash-str (last sorted-blocks))))
                 (when-let [e (:epoch-entropy state)]
                   (when-not (and (string? e) (string/blank? e)) (str e)))
                 (when-let [e (:epoch-entropy cfg)]
                   (when-not (and (string? e) (string/blank? e)) (str e)))
                 "genesis")]
    (if (and (string? cand) (not (string/blank? cand)))
      cand
      "genesis")))

(defn effective-sample-threshold
  "Clamps a configured sample threshold `configured-threshold` (for `configured-sample-size`)
   to the active sample/view size `active-sample-count` (`|active-sample|`):
   - When `active-sample-count >= configured-sample-size` (or `configured-sample-size <= 0`),
     returns `(max 1 (long configured-threshold))`.
   - When `1 <= active-sample-count < configured-sample-size`, returns
     `(max 1 (min (long active-sample-count)
                  (long (Math/ceil (* (/ (double configured-threshold) (double configured-sample-size))
                                      (double active-sample-count))))))`.
   - When `active-sample-count <= 0`, returns `(max 1 (long configured-threshold))`."
  [configured-sample-size configured-threshold active-sample-count]
  (let [s (long (or configured-sample-size 1))
        t (max 1 (long (or configured-threshold 1)))
        v (long (or active-sample-count 0))]
    (cond
      (or (<= s 0) (>= v s))
      t

      (<= v 0)
      t

      :else
      (let [scaled #?(:clj (long (Math/ceil (* (/ (double t) (double s)) (double v))))
                      :cljs (long (js/Math.ceil (* (/ (double t) (double s)) (double v)))))]
        (max 1 (min v scaled))))))

(defn- sample-peer-roles
  "Selects background peer samples for echo, ready, and delivery roles deterministically,
   returning updated sets and subscribe commands."
  [state cfg epoch-entropy new-epoch extracted-peers]
  (let [E-size (:echo-sample-size cfg)
        R-size (:ready-sample-size cfg)
        D-size (:delivery-sample-size cfg)
        my-pubkey (:node-pubkey state)
        peer-hexes (mapv peer-hex extracted-peers)
        needed-echo (max 0 (- E-size (count (:global-echo-sample state))))
        needed-ready (max 0 (- R-size (count (:global-ready-sample state))))
        needed-delivery (max 0 (- D-size (count (:global-delivery-sample state))))
        exclude-fn (fn [sample-set p-hex]
                     (or (= p-hex my-pubkey) (contains? sample-set p-hex)))
        avail-idx-for (fn [sample-set]
                        (filterv #(not (exclude-fn sample-set (nth peer-hexes %)))
                                 (range (count extracted-peers))))
        echo-avail-idxs (avail-idx-for (:global-echo-sample state))
        echo-avail-peers (mapv #(nth extracted-peers %) echo-avail-idxs)
        new-echo-peers (basalt/select-peers-deterministic (str epoch-entropy ":echo:" new-epoch) my-pubkey echo-avail-peers needed-echo)
        new-echo-hexes (set (mapv peer-hex new-echo-peers))
        ready-avail-idxs (avail-idx-for (:global-ready-sample state))
        ready-avail-peers (mapv #(nth extracted-peers %) ready-avail-idxs)
        new-ready-peers (basalt/select-peers-deterministic (str epoch-entropy ":ready:" new-epoch) my-pubkey ready-avail-peers needed-ready)
        new-ready-hexes (set (mapv peer-hex new-ready-peers))
        delivery-avail-idxs (avail-idx-for (:global-delivery-sample state))
        delivery-avail-peers (mapv #(nth extracted-peers %) delivery-avail-idxs)
        new-delivery-peers (basalt/select-peers-deterministic (str epoch-entropy ":delivery:" new-epoch) my-pubkey delivery-avail-peers needed-delivery)
        new-delivery-hexes (set (mapv peer-hex new-delivery-peers))
        updated-echo-sample (set/union (:global-echo-sample state) new-echo-hexes)
        updated-ready-sample (set/union (:global-ready-sample state) new-ready-hexes)
        updated-delivery-sample (set/union (:global-delivery-sample state) new-delivery-hexes)
        new-roles-by-peer (reduce (fn [acc peer] (update acc peer (fnil conj (sorted-set)) :echo)) (sorted-map) updated-echo-sample)
        new-roles-by-peer (reduce (fn [acc peer] (update acc peer (fnil conj (sorted-set)) :ready)) new-roles-by-peer updated-ready-sample)
        new-roles-by-peer (reduce (fn [acc peer] (update acc peer (fnil conj (sorted-set)) :delivery)) new-roles-by-peer updated-delivery-sample)
        subscribe-commands (mapv (fn [[peer roles]]
                                   {:type :send-subscribe
                                    :target peer
                                    :roles (into (sorted-set) roles)})
                                 new-roles-by-peer)]
    {:echo-sample updated-echo-sample
     :ready-sample updated-ready-sample
     :delivery-sample updated-delivery-sample
     :subscribe-commands subscribe-commands}))

(defn update-attested-mesh-weights
  "Updates epoch and windowed attested participation for credited-peers,
   recomputing mesh-nodes weights using continuous linear stake scaling
   when any attested participation exists."
  [state epoch credited-peers role-count]
  (let [weight-delta (max 1 (long (or role-count 1)))
        new-epoch-part (reduce (fn [ep-map p]
                                 (update-in ep-map [epoch p] (fnil + 0) weight-delta))
                               (or (:epoch-participation state) {})
                               credited-peers)
        new-attested (reduce (fn [acc [_ peer-counts]]
                               (reduce-kv (fn [a p cnt]
                                            (update a p (fnil + 0) cnt))
                                          acc
                                          peer-counts))
                             {}
                             new-epoch-part)
        state' (assoc state
                      :epoch-participation new-epoch-part
                      :attested-participation new-attested)
        base-peers (set/union (set (keys new-attested))
                              (let [mn (or (:mesh-nodes state') (get-in state' [:config :mesh-nodes]))]
                                (cond
                                  (map? mn) (set (keys mn))
                                  (coll? mn) (set mn)
                                  :else #{}))
                              (set (keys (:peers-map state'))))
        s-min (double (or (get-in state' [:config :min-stake]) attestation/default-min-stake))
        weights (reduce (fn [acc p]
                          (let [part (double (get new-attested p 0))
                                bal (get-in state' [:ledger p :balance])
                                stake (double (max 1 (long (or bal attestation/default-min-stake))))
                                w (attestation/calculate-node-weight part stake s-min)]
                            (assoc acc p w)))
                        {}
                        base-peers)]
    (if (some (fn [[_ w]] (pos? (double w))) weights)
      (assoc state' :mesh-nodes weights)
      state')))

(defn- prune-rendezvous-retention-state
  "Prunes :home-sets, :voucher-seqs, and :settled-voucher-tuples entries strictly older than rdv-cutoff,
   preserving entries within the active voucher retry window."
  [state rdv-cutoff]
  (let [hs (or (:home-sets state) {})
        vs (or (:voucher-seqs state) {})
        svt (or (:settled-voucher-tuples state) #{})
        pruned-hs (reduce-kv (fn [m k v]
                               (let [ep (second k)]
                                 (if (and (integer? ep) (< ep rdv-cutoff))
                                   m
                                   (assoc m k v))))
                             {}
                             hs)
        pruned-vs (reduce-kv (fn [m k v]
                               (let [ep (nth k 2 nil)]
                                 (if (and (integer? ep) (< ep rdv-cutoff))
                                   m
                                   (assoc m k v))))
                             {}
                             vs)
        pruned-svt (into #{}
                         (filter (fn [tuple]
                                   (let [ep (nth tuple 2 nil)]
                                     (not (and (integer? ep) (< ep rdv-cutoff)))))
                                 svt))]
    (assoc state
           :home-sets pruned-hs
           :voucher-seqs pruned-vs
           :settled-voucher-tuples pruned-svt)))

(defn prune-treasury-epoch-state
  "Prunes rolling treasury epoch maps (:epoch-mint-dust, :epoch-unclaimed-mint, :epoch-burns,
   :epoch-settlement-takes, and :minted-epochs) older than treasury-cutoff, and advances
   monotonic :last-pruned-mint-epoch (INV-D15-2, B-CARB-5)."
  [state new-epoch cfg]
  (let [frozen-retention (long (or (:frozen-log-retention-epochs cfg)
                                   (:frozen-epoch-retention-window cfg)
                                   168))
        treasury-retention (long (max frozen-retention
                                      (or (:treasury-trailing-epochs cfg) 168)
                                      (or (:streamlet-retention-epochs cfg)
                                          streamlet/default-streamlet-retention-epochs)))
        treasury-cutoff (- (long new-epoch) treasury-retention)
        keep-epoch-kv (fn [m]
                        (reduce-kv (fn [acc ep v]
                                     (if (and (integer? ep) (< (long ep) treasury-cutoff))
                                       acc
                                       (assoc acc ep v)))
                                   {}
                                   (or m {})))
        pruned-mint-dust (keep-epoch-kv (:epoch-mint-dust state))
        pruned-unclaimed (keep-epoch-kv (:epoch-unclaimed-mint state))
        pruned-burns (keep-epoch-kv (:epoch-burns state))
        pruned-takes (keep-epoch-kv (:epoch-settlement-takes state))
        pruned-minted (into #{}
                            (filter #(or (not (integer? %)) (>= (long %) treasury-cutoff))
                                    (or (:minted-epochs state) #{})))
        next-last-pruned (if (pos? treasury-cutoff)
                           (max (long (or (:last-pruned-mint-epoch state) -1))
                                (dec treasury-cutoff))
                           (long (or (:last-pruned-mint-epoch state) -1)))]
    (cond-> (assoc state
                   :epoch-mint-dust pruned-mint-dust
                   :epoch-unclaimed-mint pruned-unclaimed
                   :epoch-burns pruned-burns
                   :epoch-settlement-takes pruned-takes
                   :minted-epochs pruned-minted)
      (or (pos? treasury-cutoff) (contains? state :last-pruned-mint-epoch))
      (assoc :last-pruned-mint-epoch next-last-pruned))))

(defn- ensure-set
  "Coerces nil/sequential values to a Clojure set so `clojure.set/difference` and `disj`
   never throw `ISet.-disjoin` on nil or list-corrupted collections."
  [x]
  (cond
    (set? x) x
    (nil? x) #{}
    :else (set x)))

(defn- prune-receipt-vector-by-horizon
  "Prunes a bare-string receipt-order vector by epoch horizon (`ep <= cutoff`) and
   secondary count cap `max-tracked`, returning `[next-ids next-ord evicted-set]`.
   Entries lacking an integer epoch in `ep-map` are never treated as epoch 0 and are
   preserved (to be stamped with `finalized-epoch` on load/prune)."
  [ids-set ord ep-map cutoff max-tracked]
  (let [base-ids (ensure-set ids-set)
        base-ord (vec (or ord []))
        [kept-ord evicted-horizon]
        (reduce (fn [[acc-ord ev] rid]
                  (let [ep (get ep-map rid)]
                    (if (and (integer? ep) (<= (long ep) cutoff))
                      [acc-ord (conj ev rid)]
                      [(conj acc-ord rid) ev])))
                [[] #{}]
                base-ord)
        [final-ord evicted-cap]
        (if (> (count kept-ord) max-tracked)
          (let [overflow (- (count kept-ord) max-tracked)]
            [(subvec kept-ord overflow) (set (subvec kept-ord 0 overflow))])
          [kept-ord #{}])
        evicted-all (set/union evicted-horizon evicted-cap)
        ;; Also evict any IDs in ids-set whose epoch in ep-map is <= cutoff
        evicted-extra (reduce (fn [ev rid]
                                (let [ep (get ep-map rid)]
                                  (if (and (integer? ep) (<= (long ep) cutoff))
                                    (conj ev rid)
                                    ev)))
                              evicted-all
                              base-ids)
        next-ids (reduce disj base-ids evicted-extra)]
    [next-ids final-ord]))

(defn stamp-legacy-receipt-epochs
  "Stamps any epoch-less receipt IDs in :known-receipt-order / :executed-receipt-order
   with `finalized-epoch` (never epoch 0 when finalized-epoch > 0) so legacy v0.23.24
   snapshots survive the full replay safety window before aging out (BIP-027 S1.1 Preflight-6)."
  [state]
  (let [known-ord (:known-receipt-order state)
        exec-ord (:executed-receipt-order state)]
    (if (and (empty? known-ord) (empty? exec-ord))
      state
      (let [fin-ep (effective-finalized-epoch state)
            ep-map (if (map? (:receipt-epochs state)) (:receipt-epochs state) {})
            stamped (reduce (fn [m rid]
                              (if (and (string? rid) (not (integer? (get m rid))))
                                (assoc m rid fin-ep)
                                m))
                            ep-map
                            (concat known-ord exec-ord))]
        (assoc state :receipt-epochs stamped)))))

(defn prune-receipt-tracking
  "Prunes :known-receipt-order, :executed-receipt-order, :known-receipt-ids,
   :executed-receipt-ids, and :receipt-epochs against `finalized_epoch - SAFETY`
   with `max-tracked-receipts` as secondary cap (BIP-027 S1.1).
   Preserves bare-string vector element shape for rollback compatibility."
  ([state]
   (prune-receipt-tracking state (:config state)))
  ([state cfg]
   (let [has-tracking? (or (seq (:known-receipt-order state))
                           (seq (:executed-receipt-order state))
                           (seq (:known-receipt-ids state))
                           (seq (:executed-receipt-ids state))
                           (seq (:receipt-epochs state)))]
     (if-not has-tracking?
       state
       (let [cfg (or cfg (:config state) {})
             safety (long (or (:receipt-replay-safety-epochs cfg)
                              (get-in state [:config :receipt-replay-safety-epochs])
                              default-receipt-replay-safety-epochs))
             max-tracked (long (or (:max-tracked-receipts cfg)
                                   (get-in state [:config :max-tracked-receipts])
                                   10000))
             fin-ep (effective-finalized-epoch state)
             cutoff (- fin-ep safety)
             ;; Stamp any un-stamped entries with fin-ep when fin-ep > 0 (never epoch 0)
             st-stamped (if (pos? fin-ep)
                          (stamp-legacy-receipt-epochs state)
                          state)
             ep-map (or (:receipt-epochs st-stamped) {})
             [next-known next-known-ord]
             (prune-receipt-vector-by-horizon (:known-receipt-ids st-stamped)
                                              (:known-receipt-order st-stamped)
                                              ep-map
                                              cutoff
                                              max-tracked)
             [next-exec next-exec-ord]
             (prune-receipt-vector-by-horizon (:executed-receipt-ids st-stamped)
                                              (:executed-receipt-order st-stamped)
                                              ep-map
                                              cutoff
                                              max-tracked)
             live-ids (set/union next-known next-exec (set next-known-ord) (set next-exec-ord))
             pruned-ep-map (select-keys ep-map live-ids)]
         (assoc st-stamped
                :known-receipt-ids next-known
                :known-receipt-order next-known-ord
                :executed-receipt-ids next-exec
                :executed-receipt-order next-exec-ord
                :receipt-epochs pruned-ep-map))))))

(defn- prune-expired-tick-state
  "Prunes state message and role entries for epochs older than the TTL cutoff,
   and bounds frozen epoch message and role snapshots to frozen-log-retention-epochs."
  [state new-epoch cfg]
  (let [gossip-ttl-epochs (or (:gossip-ttl-epochs cfg) 10)
        cutoff-epoch (- new-epoch gossip-ttl-epochs)
        frozen-retention (or (:frozen-log-retention-epochs cfg) 168)
        frozen-cutoff (- new-epoch frozen-retention)
        epoch-to-messages (or (:epoch-to-messages state) {})
        expired-epochs (filterv #(< % cutoff-epoch) (keys epoch-to-messages))
        expired-from-epoch-map (reduce (fn [acc ep] (set/union acc (ensure-set (get epoch-to-messages ep))))
                                       #{} expired-epochs)
        expired-from-msg-epochs (reduce-kv (fn [acc mid ep]
                                             (if (and (integer? ep) (< (long ep) cutoff-epoch))
                                               (conj acc mid)
                                               acc))
                                           #{}
                                           (or (:message-epochs state) {}))
        expired-ids (set/union expired-from-epoch-map expired-from-msg-epochs)
        pruned-epoch-to-messages (reduce dissoc epoch-to-messages expired-epochs)
        raw-epoch-to-roles (or (:epoch-to-message-roles state) {})
        expired-role-epochs (filterv #(< (long %) cutoff-epoch) (keys raw-epoch-to-roles))
        role-cap (+ (long gossip-ttl-epochs) 4)
        pruned-epoch-to-roles-ttl (reduce dissoc raw-epoch-to-roles expired-role-epochs)
        pruned-epoch-to-roles (if (> (count pruned-epoch-to-roles-ttl) role-cap)
                                (let [keep-eps (set (take role-cap (sort > (keys pruned-epoch-to-roles-ttl))))]
                                  (select-keys pruned-epoch-to-roles-ttl keep-eps))
                                pruned-epoch-to-roles-ttl)
        pruned-epochs (reduce dissoc (or (:message-epochs state) {}) expired-ids)
        pruned-messages (reduce dissoc (:messages state) expired-ids)
        pruned-known-ids (set/difference (ensure-set (:contagion-known-ids state)) expired-ids)
        pruned-received-echoes (reduce dissoc (or (:received-echoes state) {}) expired-ids)
        pruned-received-readies (reduce dissoc (or (:received-readies state) {}) expired-ids)
        pruned-echo-vote-counts (reduce dissoc (or (:echo-vote-counts state) {}) expired-ids)
        pruned-ready-vote-counts (reduce dissoc (or (:ready-vote-counts state) {}) expired-ids)
        pruned-delivery-vote-counts (reduce dissoc (or (:delivery-vote-counts state) {}) expired-ids)
        pruned-sieve-delivered-set (set/difference (ensure-set (:sieve-delivered-set state)) expired-ids)
        pruned-local-ready-set (set/difference (ensure-set (:local-ready-set state)) expired-ids)
        pruned-delivered-set (set/difference (ensure-set (:delivered-set state)) expired-ids)
        expired-frozen-epochs (filterv #(< % frozen-cutoff) (keys (or (:frozen-epoch-messages state) {})))
        pruned-frozen-messages (reduce dissoc (or (:frozen-epoch-messages state) {}) expired-frozen-epochs)
        pruned-frozen-roles (reduce dissoc (or (:frozen-epoch-message-roles state) {}) expired-frozen-epochs)
        rdv-cutoff (- (dec new-epoch) frozen-retention)
        pruned-settled-transcripts (into #{}
                                         (filter (fn [t]
                                                   (let [ep (first t)]
                                                     (and (integer? ep) (>= ep frozen-cutoff))))
                                                 (or (:settled-transcript-pairs state) #{})))
        pruned-epoch-part (reduce-kv (fn [m ep v]
                                       (if (and (integer? ep) (< ep frozen-cutoff))
                                         m
                                         (assoc m ep v)))
                                     {}
                                     (or (:epoch-participation state) {}))
        recomputed-attested-part (reduce (fn [acc [_ peer-counts]]
                                           (reduce-kv (fn [a p cnt]
                                                        (update a p (fnil + 0) cnt))
                                                      acc
                                                      peer-counts))
                                         {}
                                         pruned-epoch-part)
        pruned-peer-frozen-logs (reduce-kv (fn [m k v]
                                             (let [ep (first k)]
                                               (if (and (integer? ep) (< ep frozen-cutoff))
                                                 m
                                                 (assoc m k v))))
                                           {}
                                           (or (:peer-frozen-logs state) {}))
        max-tracked (long (or (:max-tracked-receipts cfg) 10000))
        st-receipts-pruned (prune-receipt-tracking state cfg)
        pruned-tracked-known (:known-receipt-ids st-receipts-pruned)
        pruned-known-ord (:known-receipt-order st-receipts-pruned)
        pruned-tracked-exec (:executed-receipt-ids st-receipts-pruned)
        pruned-exec-ord (:executed-receipt-order st-receipts-pruned)
        pruned-receipt-epochs (:receipt-epochs st-receipts-pruned)
        [pruned-exec-blocks pruned-exec-blocks-ord]
        (let [cutoff (- new-epoch frozen-retention)
              blocks (or (:blocks state) {})
              eb (or (:executed-finalized-blocks state) #{})
              ord (or (:executed-finalized-blocks-order state) [])
              referenced-parents (into #{} (keep :parent-hash) (vals blocks))
              latest-exec-anchor (or (last ord)
                                     (when (contains? eb (:latest-finalized-block-hash state))
                                       (:latest-finalized-block-hash state))
                                     (first eb))
              protected-anchors (cond-> (into #{} (filter referenced-parents) eb)
                                  (and latest-exec-anchor (contains? eb latest-exec-anchor))
                                  (conj latest-exec-anchor)
                                  (and (:latest-finalized-block-hash state)
                                       (contains? eb (:latest-finalized-block-hash state)))
                                  (conj (:latest-finalized-block-hash state)))
              filtered-set (into protected-anchors
                                 (filter (fn [h]
                                           (or (contains? protected-anchors h)
                                               (if-let [b (get blocks h)]
                                                 (>= (long (or (:epoch b) 0)) cutoff)
                                                 false)))
                                         eb))
              filtered-ord (filterv #(contains? filtered-set %) ord)]
          (if (> (count filtered-ord) max-tracked)
            (let [overflow (- (count filtered-ord) max-tracked)
                  evicted (into #{} (remove protected-anchors) (subvec filtered-ord 0 overflow))
                  kept-set (reduce disj filtered-set evicted)
                  kept-ord (filterv #(contains? kept-set %) filtered-ord)]
              [kept-set kept-ord])
            [filtered-set filtered-ord]))
        escrow-horizon (long (or (:max-escrow-horizon cfg) 168))
        escrow-cutoff (- new-epoch escrow-horizon)
        pruned-escrows (reduce-kv (fn [m eid v]
                                    (if (and (contains? #{:released :refunded} (:status v))
                                             (<= (long (or (:settled-epoch v) (:expires-epoch v) 0)) escrow-cutoff))
                                      m
                                      (assoc m eid v)))
                                  {}
                                  (or (:escrows state) {}))
        [pruned-tracked-settled-escrows pruned-settled-escrows-ord]
        (let [s (or (:settled-escrow-ids state) #{})
              ord (or (:settled-escrow-order state) [])]
          (if (> (count ord) max-tracked)
            (let [overflow (- (count ord) max-tracked)
                  evicted (subvec ord 0 overflow)
                  kept (subvec ord overflow)]
              [(reduce disj s evicted) kept])
            [s ord]))
        max-expired-gossip (long (or (:max-expired-gossip-ids cfg) 1024))
        [pruned-expired-gossip pruned-expired-gossip-ord]
        (let [[s0 ord0] (reduce (fn [[s ord] mid]
                                  (fifo-track s ord mid max-expired-gossip))
                                [(ensure-set (:expired-gossip-ids state))
                                 (vec (or (:expired-gossip-order state) []))]
                                (sort expired-ids))]
          (if (> (count ord0) max-expired-gossip)
            (let [overflow (- (count ord0) max-expired-gossip)
                  evicted (subvec ord0 0 overflow)
                  kept (subvec ord0 overflow)]
              [(reduce disj s0 evicted) kept])
            [s0 ord0]))
        max-exec-root-depths (long (or (:max-executed-root-depths cfg)
                                       streamlet/default-max-executed-root-depths))
        protected-depth-hashes (let [blks (or (:blocks state) {})]
                                 (cond-> (into #{} (concat (keys blks)
                                                           (keep :parent-hash (vals blks))
                                                           pruned-exec-blocks))
                                   (:latest-finalized-block-hash state)
                                   (conj (:latest-finalized-block-hash state))))
        pruned-pending-receipts (if (seq (:pending-receipts state))
                                  (filterv #(not (contains? pruned-tracked-exec (:receipt-id %)))
                                           (:pending-receipts state))
                                  (or (:pending-receipts state) []))
        pruned-murmur-cache (if (and (:murmur-cache state) (seq expired-ids))
                              {:set (set/difference (ensure-set (get-in state [:murmur-cache :set])) expired-ids)
                               :queue (into empty-queue
                                            (remove #(contains? expired-ids %)
                                                    (or (get-in state [:murmur-cache :queue]) [])))}
                              (:murmur-cache state))]
    (-> (assoc state
               :epoch-to-messages pruned-epoch-to-messages
               :epoch-to-message-roles pruned-epoch-to-roles
               :message-epochs pruned-epochs
               :messages pruned-messages
               :contagion-known-ids pruned-known-ids
               :expired-gossip-ids pruned-expired-gossip
               :expired-gossip-order pruned-expired-gossip-ord
               :pending-receipts pruned-pending-receipts
               :received-echoes pruned-received-echoes
               :received-readies pruned-received-readies
               :echo-vote-counts pruned-echo-vote-counts
               :ready-vote-counts pruned-ready-vote-counts
               :delivery-vote-counts pruned-delivery-vote-counts
               :sieve-delivered-set pruned-sieve-delivered-set
               :local-ready-set pruned-local-ready-set
               :delivered-set pruned-delivered-set
               :frozen-epoch-messages pruned-frozen-messages
               :frozen-epoch-message-roles pruned-frozen-roles
               :settled-transcript-pairs pruned-settled-transcripts
               :epoch-participation pruned-epoch-part
               :attested-participation recomputed-attested-part
               :peer-frozen-logs pruned-peer-frozen-logs
               :known-receipt-ids pruned-tracked-known
               :known-receipt-order pruned-known-ord
               :executed-receipt-ids pruned-tracked-exec
               :executed-receipt-order pruned-exec-ord
               :receipt-epochs (or pruned-receipt-epochs {})
               :executed-finalized-blocks pruned-exec-blocks
               :executed-finalized-blocks-order pruned-exec-blocks-ord
               :escrows pruned-escrows
               :settled-escrow-ids pruned-tracked-settled-escrows
               :settled-escrow-order pruned-settled-escrows-ord
               :murmur-cache pruned-murmur-cache)
        (streamlet/prune-executed-root-depths protected-depth-hashes max-exec-root-depths)
        (prune-rendezvous-retention-state rdv-cutoff)
        (prune-treasury-epoch-state new-epoch cfg))))

(defn prune-epoch-state
  "Public entry point for pruning expired tick, rendezvous, and treasury epoch state."
  ([state new-epoch]
   (prune-expired-tick-state state new-epoch (:config state)))
  ([state new-epoch cfg]
   (prune-expired-tick-state state new-epoch cfg)))

(defn- collect-ancestor-receipt-ids
  "Collects receipt IDs present in notarized ancestor blocks along the chain back to genesis,
   stopping at genesis, missing blocks, or executed finalized blocks."
  [state]
  (let [blocks (:blocks state)
        executed-blocks (or (:executed-finalized-blocks state) #{})]
    (loop [curr (get state :head-hash "genesis")
           visited #{}
           acc #{}]
      (cond
        (= curr "genesis") acc
        (contains? visited curr) acc
        (contains? executed-blocks curr) acc
        :else
        (if-let [block (get blocks curr)]
          (let [payload (:payload block)
                rids (set (keep (fn [x] (when (and (map? x) (:receipt-id x)) (:receipt-id x)))
                                (when (sequential? payload) payload)))]
            (recur (:parent-hash block) (conj visited curr) (into acc rids)))
          acc)))))

(defn promote-active-validators
  "Pure BIP-026 §1.2 P2.1 (B4) validator-set promotion helper.
   Consults `streamlet/committee-at-epoch` on `(:validator-set-history state)` for `epoch`
   with canonical 64/88-hex normalization. Whenever an entry with `ep-eff <= epoch` yields
   a committee distinct from `(:validators state)`, atomically updates `:validators`,
   `[:config :validators]`, `:peers-map`, `:mesh-nodes`, and `:quorum-threshold`, increments
   `[:diagnostics :validator-set-promoted]`, and emits a `:validator-set-promoted` `:diagnose`
   effect. Returns `{:state st' :promoted? bool :effects [...]}`."
  [state epoch]
  (let [ep (long (or epoch (:epoch state) 0))
        entry (streamlet/committee-at-epoch (:validator-set-history state) ep)]
    (if-not (and (map? entry) (seq (:committee entry)))
      {:state state :promoted? false :effects []}
      (let [new-vals (vec (sort (distinct (keep streamlet/normalize-validator-hex (:committee entry)))))
            cur-vals (vec (sort (distinct (keep streamlet/normalize-validator-hex
                                                (or (:validators state)
                                                    (get-in state [:config :validators])
                                                    [])))))
            new-q (long (or (:quorum-threshold entry)
                            (streamlet/quorum-threshold (count new-vals))))
            cur-q (when (some? (:quorum-threshold state)) (long (:quorum-threshold state)))
            changed? (or (not= cur-vals new-vals)
                         (and (some? cur-q) (not= cur-q new-q)))]
        (if-not changed?
          {:state state :promoted? false :effects []}
          (let [existing-peers (or (:peers-map state) {})
                merged-peers (reduce (fn [m pk]
                                       (if (or (contains? m pk)
                                               (and (= 88 (count pk))
                                                    (string/starts-with? pk streamlet/spki-ed25519-prefix)
                                                    (contains? m (subs pk 24))))
                                         (if (contains? m pk)
                                           m
                                           (assoc m pk (get m (subs pk 24))))
                                         (if (and (string? pk)
                                                  (or (= 64 (count pk)) (= 88 (count pk)))
                                                  (re-matches #"^[0-9a-fA-F]+$" pk))
                                           (assoc m pk (fressian/hex->bytes pk))
                                           m)))
                                     existing-peers
                                     new-vals)
                new-mesh (into {} (map (fn [pk] [pk 1]) new-vals))
                st' (-> state
                        (assoc :validators new-vals
                               :peers-map merged-peers
                               :mesh-nodes new-mesh
                               :quorum-threshold new-q)
                        (assoc-in [:config :validators] new-vals)
                        (assoc-in [:config :peers-map] merged-peers)
                        (assoc-in [:config :mesh-nodes] new-mesh)
                        (update-in [:diagnostics :validator-set-promoted] (fnil inc 0)))
                diag {:type :diagnose
                      :effect :diagnose
                      :reason :validator-set-promoted
                      :epoch ep
                      :committee new-vals
                      :quorum-threshold new-q}]
            {:state st'
             :promoted? true
             :effects [diag]}))))))

(defn receipt-block-priority
  "Returns deterministic intra-block execution priority for receipt `r` under `cfg`.
   - Schema v1 (`< 2`, default): preserves exact pre-genesis legacy priority order (N/N-1 safe).
   - Schema v2 (`>= 2` or `:vault-dac-revoke-priority-v2? true`): orders `:vault-spend-dac-revoke`
     (`2`) strictly before `:vault-spend-dac-spend` (`5`) to eliminate same-block revocation races
     (`BIP-059-CELL-SHADOW FM-6 / M1`)."
  ([r]
   (receipt-block-priority r nil))
  ([r cfg]
   (let [v2-prio? (or (>= (long (or (:snapshot-schema-version cfg) 1)) 2)
                      (true? (:vault-dac-revoke-priority-v2? cfg)))]
     (case (:type r)
       :cold-root-recovery -2
       :rotate-validator-set -1
       :reconfigure-membership -1
       :principal-rotate -1
       :config-pointer-stage -1
       :register-home-set 0
       :burn 1
       :transfer 2
       :vault-spend-dac-revoke (if v2-prio? 2 9)
       :settle-intent 3
       :lock-intent 4
       :htlc-lock 4
       :bounty-create 4
       :release-intent 5
       :htlc-claim 5
       :bounty-settle 5
       :vault-spend-dac-spend (if v2-prio? 5 9)
       :refund-intent 6
       :htlc-refund 6
       :voucher 7
       :transcript 8
       9))))

(defn- apply-streamlet-tick
  "Steps Streamlet BFT tick if peers-map is configured, advancing consensus state and commands."
  ([state commands closing-epoch]
   (apply-streamlet-tick state commands closing-epoch nil))
  ([state commands closing-epoch now-ms]
   (if (consensus-mode? state)
     (let [next-ep (inc (long (or closing-epoch 0)))
           pre-prom (promote-active-validators state next-ep)
           state (:state pre-prom)
           commands (into (or commands []) (:effects pre-prom))
           ancestor-rids (collect-ancestor-receipt-ids state)
           exec-rids (or (:executed-receipt-ids state) #{})
           max-rcpts (long (or (get-in state [:config :max-receipts-per-block])
                               (:max-receipts-per-block state)
                               32))
           filtered-receipts (->> (or (:pending-receipts state) [])
                                  (remove (fn [r]
                                            (let [rid (:receipt-id r)]
                                              (or (contains? exec-rids rid)
                                                  (contains? ancestor-rids rid)))))
                                  (sort-by (fn [r]
                                             [(receipt-block-priority r (:config state))
                                              (long (or (:seq r) 0))
                                              (str (:receipt-id r))]))
                                  (take max-rcpts)
                                  vec)
           should-set-mempool? (or (seq filtered-receipts)
                                   (empty? (:mempool state))
                                   (boolean (seq (filter #(and (map? %) (:receipt-id %)) (:mempool state)))))
           tick-state (cond-> (assoc state :epoch closing-epoch)
                        should-set-mempool? (assoc :mempool filtered-receipts))
           tick-ev (cond-> {:type :tick}
                     (integer? now-ms) (assoc :now-ms (long now-ms)))
           streamlet-res (streamlet/handle-streamlet-event tick-state tick-ev)
           post-exec-state (execute-finalized-blocks (:state streamlet-res))
           post-prom (promote-active-validators post-exec-state (long (or (:epoch post-exec-state) next-ep)))]
       {:state (:state post-prom)
        :commands (into (into (or commands []) (:commands streamlet-res)) (:effects post-prom))})
     {:state state
      :commands commands})))

(defn- peer-pubkey-hex
  "Normalizes a Peer record, map, hex string, or byte array into a hex pubkey string."
  [peer]
  (let [pk (if (map? peer) (:pubkey peer) peer)]
    (cond
      (string? pk) pk
      (bytes? pk) (basalt/bytes->hex pk)
      :else nil)))

(defn- exclude-self-peers
  "Filters out any peer entry matching the state's :node-pubkey."
  [state peers]
  (if-let [self-hex (peer-pubkey-hex (:node-pubkey state))]
    (filterv #(not= (peer-pubkey-hex %) self-hex) peers)
    (vec peers)))

(defn- sanitize-basalt-view
  "Strips any slot whose :peer matches (:node-pubkey state) by setting :peer to nil."
  [state view]
  (if-let [self-hex (peer-pubkey-hex (:node-pubkey state))]
    (mapv (fn [slot]
            (if (= (peer-pubkey-hex (:peer slot)) self-hex)
              (assoc slot :peer nil)
              slot))
          view)
    view))

(declare maybe-emit-ledger-sync-request)

(defn- handle-tick
  "Handles a periodic tick event to drive Basalt reseeding and Contagion anti-entropy."
  [state event]
  (if (and (consensus-mode? state) (streamlet/tick-suppressed? state event))
    (let [streamlet-res (streamlet/handle-streamlet-event state event)
          post-exec-state (execute-finalized-blocks (:state streamlet-res))]
      {:state post-exec-state
       :commands (:commands streamlet-res)})
    (let [cfg (:config state)
          new-epoch (inc (or (:epoch state) 0))
          epoch-entropy (derive-epoch-entropy state cfg)
          view (sanitize-basalt-view state (:basalt-view state))
          rng (:rng event)
          reset-result (basalt/reset-slots-deterministic view epoch-entropy (:node-pubkey state) (:basalt-index state) 1)
          new-view (sanitize-basalt-view state (:view reset-result))
          new-index (:next-r reset-result)
          extracted-peers (exclude-self-peers state (basalt/extract-peers new-view))
          push-targets (basalt/select-peers-deterministic (str epoch-entropy ":push:" new-epoch) (:node-pubkey state) new-view 1)
          push-command (when (seq push-targets)
                         {:type :send-push-view
                          :targets push-targets
                          :view extracted-peers})
          summary-window (long (or (:contagion-summary-window-epochs cfg)
                                   (:gossip-ttl-epochs cfg)
                                   16))
          summary-cutoff (- new-epoch summary-window)
          msg-epochs (:message-epochs state)
          trailing-known-ids (if (seq msg-epochs)
                               (into #{}
                                     (filter (fn [mid]
                                               (let [ep (get msg-epochs mid)]
                                                 (or (nil? ep)
                                                     (>= (long ep) summary-cutoff))))
                                             (:contagion-known-ids state)))
                               (:contagion-known-ids state))
          summary (contagion/generate-summary rng extracted-peers trailing-known-ids)
          summary-command (when summary
                            {:type :send-summary
                             :target (:target summary)
                             :summary (:summary summary)})
          sampling-res (sample-peer-roles state cfg epoch-entropy new-epoch extracted-peers)
          echo-subs (:echo-subscribers state)
          pending-echo-ids (set/difference (ensure-set (:contagion-known-ids state))
                                           (ensure-set (:sieve-delivered-set state)))
          echo-ae-commands (when (seq echo-subs)
                             (mapv (fn [mid]
                                     (attach-control-frame-signature
                                      state
                                      {:type :send-sieve-echo
                                       :targets echo-subs
                                       :message-id mid}
                                      :sieve-echo
                                      mid))
                                   (sort pending-echo-ids)))
          commands (into (filterv some? (concat [push-command summary-command] (:subscribe-commands sampling-res)))
                         echo-ae-commands)
          closing-epoch (or (:epoch state) 0)
          closing-messages (get (:epoch-to-messages state) closing-epoch #{})
          closing-roles (get (:epoch-to-message-roles state) closing-epoch {})
          frozen-epoch-messages (assoc (or (:frozen-epoch-messages state) {}) closing-epoch closing-messages)
          frozen-epoch-roles (assoc (or (:frozen-epoch-message-roles state) {}) closing-epoch closing-roles)
          base-state (assoc state
                            :epoch new-epoch
                            :epoch-entropy epoch-entropy
                            :basalt-view new-view
                            :basalt-index new-index
                            :frozen-epoch-messages frozen-epoch-messages
                            :frozen-epoch-message-roles frozen-epoch-roles
                            :fault-strikes (or (:fault-strikes state) {})
                            :global-echo-sample (:echo-sample sampling-res)
                            :global-ready-sample (:ready-sample sampling-res)
                            :global-delivery-sample (:delivery-sample sampling-res))
          cfg-act-res (deploy/apply-epoch-boundary-configs base-state new-epoch)
          base-state' (:state cfg-act-res)
          pruned-state (prune-expired-tick-state base-state' new-epoch (:config base-state'))
          transcript-commands (when (and (consensus-mode? pruned-state)
                                         (seq closing-messages)
                                         (or (:node-private-key pruned-state)
                                             (get-in pruned-state [:keypair :private])))
                                (let [my-pub (:node-pubkey pruned-state)
                                      my-priv (or (:node-private-key pruned-state)
                                                  (get-in pruned-state [:keypair :private]))
                                      auth-roles (attestation/canonicalize-message-roles
                                                  (derive-authoritative-roles closing-messages closing-roles))
                                      my-frozen-log (attestation/sign-frozen-log closing-epoch my-pub closing-messages my-priv)
                                      peer-pubs (sort (disj (set (keys (:peers-map pruned-state))) my-pub))]
                                  (mapv (fn [peer-pub]
                                          (let [half-tx (attestation/create-transcript closing-epoch my-pub peer-pub auth-roles my-priv)]
                                            {:type :send-transcript-sig
                                             :target peer-pub
                                             :epoch closing-epoch
                                             :transcript (into {} half-tx)
                                             :frozen-log my-frozen-log}))
                                        peer-pubs)))
          all-commands (into (into commands transcript-commands) (:effects cfg-act-res))
          tick-res (if (consensus-mode? pruned-state)
                     (apply-streamlet-tick pruned-state all-commands closing-epoch (:now-ms event))
                     (let [tick-state-settled (apply-epoch-voucher-settlement pruned-state closing-epoch)
                           treasury-state (apply-epoch-treasury-boundary tick-state-settled new-epoch)]
                       (apply-streamlet-tick treasury-state all-commands closing-epoch (:now-ms event))))]
      (maybe-emit-ledger-sync-request (:state tick-res) (:commands tick-res) true))))

(defn- apply-broadcast-burn
  "Enforces a signaling burn on broadcast. If :economy-enabled? is false or burn-floor is 0,
   allows 0 burn. Otherwise deducts burn (>= burn-floor) from sender's ledger account.
   Returns {:state updated-state :burn-amount burn-amt} or nil if deduction failed or burn invalid."
  [state event current-epoch]
  (let [econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        burn-spec (if (contains? event :burn)
                    (:burn event)
                    (:signaling-burn event))
        burn-amt (cond
                   (number? burn-spec) (when (>= burn-spec floor) burn-spec)
                   (false? burn-spec) nil
                   :else floor)]
    (if (and (not econ-enabled?) (zero? (or burn-amt 0)))
      {:state state :burn-amount 0}
      (when burn-amt
        (let [sender (or (:sender event)
                         (when-let [pk (:public-key event)]
                           (if (string? pk) pk (basalt/bytes->hex pk)))
                         (:node-pubkey state))]
          (when-let [res (burn/deduct-signaling-burn (:ledger state) sender burn-amt)]
            {:state (-> state
                        (assoc :ledger (:ledger res))
                        (update-in [:epoch-burns current-epoch] (fnil + 0) (:burn-amount res)))
             :burn-amount (:burn-amount res)}))))))

(defn- handle-broadcast
  "Handles an internal request to broadcast a payload.
   Deducts mandatory signaling burn; drops broadcast if burn deduction fails."
  [state event]
  (let [current-epoch (or (:epoch state) 0)
        econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        burn-spec (if (contains? event :burn) (:burn event) (:signaling-burn event))
        burn-amt (cond
                   (number? burn-spec) (when (>= burn-spec floor) burn-spec)
                   (false? burn-spec) nil
                   :else floor)
        sender (or (:sender event)
                   (when-let [pk (:public-key event)]
                     (if (string? pk) pk (basalt/bytes->hex pk)))
                   (:node-pubkey state))
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))]
    (if (consensus-mode? state)
      (if (or (and (not econ-enabled?) (zero? (or burn-amt 0)))
              (and burn-amt
                   sender-hex
                   (get-in state [:ledger sender-hex])
                   (>= (spendable-balance state sender-hex) burn-amt)))
        (let [cfg (:config state)
              murmur-k (:murmur-k cfg)
              murmur-max-cache-size (:murmur-max-cache-size cfg)
              payload (:payload event)
              rng (:rng event)
              extracted-peers (exclude-self-peers state (basalt/extract-peers (:basalt-view state)))
              sieve-message (if (and (:private-key event) (:public-key event))
                              (sieve/wrap-message payload (:private-key event) (:public-key event) burn-amt)
                              {:payload payload :sender "local" :signature empty-bytes :burn-amount burn-amt})
              broadcast-result (murmur/initiate-broadcast payload rng extracted-peers murmur-k)
              message-id (:message-id broadcast-result)
              message (assoc sieve-message :message-id message-id :burn-amount burn-amt)
              staged (if (and econ-enabled? (pos? (or burn-amt 0)))
                       (stage-receipt state {:receipt-id (str "gossip-burn:" message-id)
                                             :type :burn
                                             :sender sender-hex
                                             :amount burn-amt})
                       {:ok? true :state state})]
          (if (:ok? staged)
            (let [staged-state (:state staged)
                  commands (if (seq (:targets broadcast-result))
                             [{:type :send-gossip
                               :targets (:targets broadcast-result)
                               :message message}]
                             [])
                  new-cache-set (conj (:set (:murmur-cache staged-state)) message-id)
                  new-cache-queue (conj (:queue (:murmur-cache staged-state)) message-id)
                  new-cache-queue-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                            (pop new-cache-queue)
                                            new-cache-queue)
                  new-cache-set-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                          (disj new-cache-set (peek new-cache-queue))
                                          new-cache-set)
                  new-cache {:set new-cache-set-evicted :queue new-cache-queue-evicted}
                  new-known-ids (conj (:contagion-known-ids staged-state) message-id)
                  new-messages (assoc (:messages staged-state) message-id message)
                  new-epochs (assoc (or (:message-epochs staged-state) {}) message-id current-epoch)
                  new-epoch-to-messages (update (or (:epoch-to-messages staged-state) {})
                                                current-epoch (fnil conj #{}) message-id)
                  new-epoch-to-roles (assoc-in (or (:epoch-to-message-roles staged-state) {})
                                               [current-epoch message-id] :gossip)]
              {:state (assoc staged-state
                             :murmur-cache new-cache
                             :contagion-known-ids new-known-ids
                             :messages new-messages
                             :message-epochs new-epochs
                             :epoch-to-messages new-epoch-to-messages
                             :epoch-to-message-roles new-epoch-to-roles)
               :commands commands})
            {:state state :commands []}))
        {:state state :commands []})
      ;; Non-consensus standalone mode
      (if-let [burn-res (apply-broadcast-burn state event current-epoch)]
        (let [state (:state burn-res)
              burn-amt (:burn-amount burn-res)
              cfg (:config state)
              murmur-k (:murmur-k cfg)
              murmur-max-cache-size (:murmur-max-cache-size cfg)
              payload (:payload event)
              rng (:rng event)
              extracted-peers (exclude-self-peers state (basalt/extract-peers (:basalt-view state)))
              sieve-message (if (and (:private-key event) (:public-key event))
                              (sieve/wrap-message payload (:private-key event) (:public-key event) burn-amt)
                              {:payload payload :sender "local" :signature empty-bytes :burn-amount burn-amt})
              broadcast-result (murmur/initiate-broadcast payload rng extracted-peers murmur-k)
              message-id (:message-id broadcast-result)
              message (assoc sieve-message :message-id message-id :burn-amount burn-amt)
              commands (if (seq (:targets broadcast-result))
                         [{:type :send-gossip
                           :targets (:targets broadcast-result)
                           :message message}]
                         [])
              new-cache-set (conj (:set (:murmur-cache state)) message-id)
              new-cache-queue (conj (:queue (:murmur-cache state)) message-id)
              new-cache-queue-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                        (pop new-cache-queue)
                                        new-cache-queue)
              new-cache-set-evicted (if (> (count new-cache-queue) murmur-max-cache-size)
                                      (disj new-cache-set (peek new-cache-queue))
                                      new-cache-set)
              new-cache {:set new-cache-set-evicted :queue new-cache-queue-evicted}
              new-known-ids (conj (:contagion-known-ids state) message-id)
              new-messages (assoc (:messages state) message-id message)
              new-epochs (assoc (or (:message-epochs state) {}) message-id current-epoch)
              new-epoch-to-messages (update (or (:epoch-to-messages state) {})
                                            current-epoch (fnil conj #{}) message-id)
              new-epoch-to-roles (assoc-in (or (:epoch-to-message-roles state) {})
                                           [current-epoch message-id] :gossip)]
          {:state (assoc state
                         :murmur-cache new-cache
                         :contagion-known-ids new-known-ids
                         :messages new-messages
                         :message-epochs new-epochs
                         :epoch-to-messages new-epoch-to-messages
                         :epoch-to-message-roles new-epoch-to-roles)
           :commands commands})
        {:state state :commands []}))))

(declare handle-event)

(defn- handle-contagion-broadcast
  "Handles an internal request to broadcast a payload, specifically emitting :on-deliver for simulator E2E."
  [state event]
  (let [{new-state :state commands :commands} (handle-broadcast state (assoc event :type :broadcast))
        ;; Find the message-id just created (last added to known-ids)
        message-id (first (set/difference (:contagion-known-ids new-state)
                                          (:contagion-known-ids state)))]
    (if message-id
      (let [delivery-result (handle-event new-state {:type :on-deliver
                                                     :payload (:payload event)
                                                     :message-id message-id})]
        {:state (:state delivery-result)
         :commands (into commands (:commands delivery-result))})
      {:state state :commands []})))

(defn- handle-receive-push-view
  "Handles an incoming Basalt view exchange."
  [state event]
  (let [clean-view (sanitize-basalt-view state (:basalt-view state))
        received-peers (exclude-self-peers state (:view event))
        new-view (sanitize-basalt-view state (basalt/update-view clean-view received-peers))]
    {:state (assoc state :basalt-view new-view)
     :commands []}))

(defn- handle-receive-summary
  "Handles an incoming Contagion anti-entropy summary."
  [state event]
  (let [remote-summary (:summary event)
        known-ids (set/union (:contagion-known-ids state)
                             (get-in state [:murmur-cache :set] #{})
                             (or (:expired-gossip-ids state) #{}))
        missing-ids (contagion/lazy-pull known-ids remote-summary)
        commands (if (seq missing-ids)
                   [{:type :send-pull-request
                     :target (:sender event)
                     :missing-ids missing-ids}]
                   [])]
    {:state state
     :commands commands}))

(defn- handle-receive-subscribe
  "Handles an incoming subscription request from a peer.
   Adds the peer to the corresponding subscriber sets."
  [state event]
  (let [sender (:sender event)
        roles (:roles event)
        new-echo-subscribers (if (contains? roles :echo)
                               (conj (:echo-subscribers state) sender)
                               (:echo-subscribers state))
        new-ready-subscribers (if (contains? roles :ready)
                                (conj (:ready-subscribers state) sender)
                                (:ready-subscribers state))
        new-delivery-subscribers (if (contains? roles :delivery)
                                   (conj (:delivery-subscribers state) sender)
                                   (:delivery-subscribers state))]
    {:state (assoc state
                   :echo-subscribers new-echo-subscribers
                   :ready-subscribers new-ready-subscribers
                   :delivery-subscribers new-delivery-subscribers)
     :commands []}))

(defn- handle-receive-pull-request
  "Handles an incoming Contagion lazy pull request.
   Looks up requested IDs in the local message store and returns
   individual :send-gossip commands targeting the requester for each found message."
  [state event]
  (let [missing-ids (:missing-ids event)
        requester (:sender event)
        messages-map (:messages state)
        found-messages (keep #(get messages-map %) missing-ids)
        commands (map (fn [msg]
                        {:type :send-gossip
                         :target requester
                         :message msg})
                      found-messages)]
    {:state state
     :commands (vec commands)}))

(defn- record-accepted-gossip
  "Constructs updated state and outgoing commands for an accepted gossip message."
  [state message gossip-result new-message? current-epoch]
  (let [gossip-commands (if (seq (:forward-targets gossip-result))
                          [{:type :send-gossip
                            :targets (:forward-targets gossip-result)
                            :message (:message gossip-result)}]
                          [])
        message-id (:message-id message)
        sieve-targets (:echo-subscribers state)
        sieve-echo-command (when (and new-message? (seq sieve-targets))
                             (attach-control-frame-signature
                              state
                              {:type :send-sieve-echo
                               :targets sieve-targets
                               :message-id message-id}
                              :sieve-echo
                              message-id))
        commands (if new-message?
                   (filterv some? (into gossip-commands [sieve-echo-command]))
                   gossip-commands)
        new-known-ids (if new-message?
                        (conj (:contagion-known-ids state) message-id)
                        (:contagion-known-ids state))
        new-messages (if new-message?
                       (assoc (:messages state) message-id message)
                       (:messages state))
        new-epochs (if new-message?
                     (assoc (or (:message-epochs state) {}) message-id current-epoch)
                     (:message-epochs state))
        new-epoch-to-messages (if new-message?
                                (update (or (:epoch-to-messages state) {})
                                        current-epoch (fnil conj #{}) message-id)
                                (or (:epoch-to-messages state) {}))
        new-epoch-to-roles (if new-message?
                             (assoc-in (or (:epoch-to-message-roles state) {})
                                       [current-epoch message-id] :gossip)
                             (or (:epoch-to-message-roles state) {}))]
    {:state (assoc state
                   :murmur-cache (:cache gossip-result)
                   :contagion-known-ids new-known-ids
                   :messages new-messages
                   :message-epochs new-epochs
                   :epoch-to-messages new-epoch-to-messages
                   :epoch-to-message-roles new-epoch-to-roles)
     :commands commands}))

(defn- thaw-payload-data
  "Deserializes a payload map, trying canonical Fressian first.
   If decoding fails or does not yield a map/record, falls back to legacy EDN string parsing.
   Always recursively strips untrusted shell-boundary crypto tags."
  [payload-bytes]
  (let [pb (to-byte-array payload-bytes)]
    (or (try
          (let [v (fressian/decode pb)]
            (when (or (map? v) (record? v))
              (fressian/strip-untrusted-crypto-tags v)))
          (catch #?(:clj Exception :cljs :default) _ nil))
        (try
          (let [payload-str (fressian/bytes->utf8 pb)
                edn-val (edn/read-string {:default tagged-literal
                                          :readers {'bitecho.economy.account.Transfer account/map->Transfer
                                                    'bitecho.economy.account.AccountState account/map->AccountState}}
                                         payload-str)]
            (when (or (map? edn-val) (record? edn-val))
              (fressian/strip-untrusted-crypto-tags edn-val)))
          (catch #?(:clj Exception :cljs :default) _ nil)))))

(declare apply-transfer-payload-to-ledger projected-ledger)

(defn- handle-receive-gossip
  "Handles an incoming Murmur gossip message.
   Validates Sieve signature and burn-amount before accepting into the cache.
   If new, initializes Sieve and Contagion sampling and deducts burn from funded sender."
  [state event]
  (let [cfg (:config state)
        murmur-k (:murmur-k cfg)
        murmur-max-cache-size (:murmur-max-cache-size cfg)
        raw-message (:message event)
        payload (when (map? raw-message) (:payload raw-message))
        payload-data (when (bytes? payload) (thaw-payload-data payload))
        inner-transfer (when (map? payload-data) (:transfer payload-data))
        replay? (or (foreign-network-replay? state raw-message)
                    (foreign-network-replay? state payload-data)
                    (foreign-network-replay? state inner-transfer))
        msg-id (when (bytes? payload)
                 (basalt/bytes->hex (crypto/sha256 payload)))
        message (when msg-id (assoc raw-message :message-id msg-id))
        rng (:rng event)
        burn-amt (:burn-amount message)
        econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        valid-burn? (and (number? burn-amt) (>= burn-amt floor))
        expired-gossip? (and (some? msg-id)
                             (contains? (or (:expired-gossip-ids state) #{}) msg-id))
        valid-signature? (when (and (not replay?) (not expired-gossip?) valid-burn? message)
                           (sieve/validate-message message))
        invalid-transfer-gossip? (boolean
                                  (and (some? inner-transfer)
                                       valid-signature?
                                       (nil? (apply-transfer-payload-to-ledger
                                              (projected-ledger state)
                                              payload
                                              (transfer-validation-opts state)))))]
    (if replay?
      {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
       :commands [{:type :diagnose
                   :effect :diagnose
                   :reason :network-replay-rejected
                   :expected-network-uri (state-network-uri state)}]}
      (if expired-gossip?
        {:state (update-in state [:diagnostics :expired-gossip-dropped] (fnil inc 0))
         :commands []}
        (if invalid-transfer-gossip?
          {:state (update-in state [:diagnostics :invalid-transfer-gossip-rejected] (fnil inc 0))
           :commands [{:type :diagnose
                       :effect :diagnose
                       :reason :invalid-transfer-gossip-rejected
                       :message-id msg-id}]}
          (if (and (some? msg-id) valid-burn? valid-signature?)
            (let [non-self-peers (exclude-self-peers state (basalt/extract-peers (:basalt-view state)))
                  hop-sender-hex (peer-pubkey-hex (:sender event))
                  non-sender-peers (if hop-sender-hex
                                     (filterv #(not= (peer-pubkey-hex %) hop-sender-hex) non-self-peers)
                                     non-self-peers)
                  extracted-peers non-sender-peers
                  gossip-result (murmur/receive-gossip (:murmur-cache state) message rng extracted-peers murmur-k murmur-max-cache-size)
                  new-message? (some? (:message gossip-result))
                  raw-sender (when-let [s (:sender message)] (if (string? s) s (basalt/bytes->hex s)))
                  sender (resolve-ledger-id state raw-sender)
                  node-pk (when-let [np (:node-pubkey state)] (if (string? np) np (basalt/bytes->hex np)))
                  node-auth-pk (resolve-ledger-id state node-pk)
                  current-epoch (or (:epoch state) 0)]
              (if (or (not econ-enabled?) (zero? (long (or burn-amt 0))))
                (record-accepted-gossip state message gossip-result new-message? current-epoch)
                (if (consensus-mode? state)
                  (if new-message?
                    (let [burn-rid (str "gossip-burn:" msg-id)
                          already-burned? (or (contains? (or (:known-receipt-ids state) #{}) burn-rid)
                                              (contains? (or (:executed-receipt-ids state) #{}) burn-rid))]
                      (if already-burned?
                        (record-accepted-gossip state message gossip-result new-message? current-epoch)
                        (if (and (not= sender node-auth-pk) sender)
                          (if (and (get-in state [:ledger sender])
                                   (>= (spendable-balance state sender) burn-amt))
                            (let [staged (stage-receipt state {:receipt-id burn-rid
                                                               :type :burn
                                                               :sender sender
                                                               :amount burn-amt})]
                              (if (:ok? staged)
                                (record-accepted-gossip (:state staged) message gossip-result new-message? current-epoch)
                                {:state state :commands []}))
                            {:state state :commands []})
                          (let [staged (stage-receipt state {:receipt-id burn-rid
                                                             :type :burn
                                                             :sender sender
                                                             :amount burn-amt})]
                            (if (:ok? staged)
                              (record-accepted-gossip (:state staged) message gossip-result new-message? current-epoch)
                              {:state state :commands []})))))
                    (record-accepted-gossip state message gossip-result new-message? current-epoch))
                ;; Standalone non-consensus mode
                  (let [burn-rid (str "gossip-burn:" msg-id)
                        already-burned? (or (contains? (or (:known-receipt-ids state) #{}) burn-rid)
                                            (contains? (or (:executed-receipt-ids state) #{}) burn-rid))
                        burn-deduction (when (and new-message? (not already-burned?) (not= sender node-auth-pk) sender)
                                         (burn/deduct-signaling-burn (:ledger state) sender burn-amt))]
                    (if (and new-message? (not already-burned?) (not= sender node-auth-pk) (nil? burn-deduction))
                      {:state state :commands []}
                      (let [state-with-burn (if (and burn-deduction (not already-burned?))
                                              (let [[next-known next-known-ord] (fifo-track (:known-receipt-ids state)
                                                                                            (:known-receipt-order state)
                                                                                            burn-rid
                                                                                            (long (or (get-in state [:config :max-tracked-receipts]) 10000)))]
                                                (-> state
                                                    (assoc :ledger (:ledger burn-deduction))
                                                    (assoc :known-receipt-ids next-known
                                                           :known-receipt-order next-known-ord)
                                                    (assoc-in [:receipt-epochs burn-rid] (long (or current-epoch 0)))
                                                    (update-in [:epoch-burns current-epoch] (fnil + 0) burn-amt)))
                                              state)]
                        (record-accepted-gossip state-with-burn message gossip-result new-message? current-epoch)))))))
            {:state state :commands []}))))))

(defn- transition-to-ready
  "Transitions node to Ready for message-id and emits signed :send-contagion-ready."
  [state message-id]
  (if-not (contains? (:local-ready-set state) message-id)
    (let [ready-targets (set/union (:ready-subscribers state) (:delivery-subscribers state))
          cmd (when (seq ready-targets)
                (attach-control-frame-signature
                 state
                 {:type :send-contagion-ready
                  :targets ready-targets
                  :message-id message-id}
                 :contagion-ready
                 message-id))]
      {:state (update state :local-ready-set (fnil conj #{}) message-id)
       :commands (filterv some? [cmd])})
    {:state state :commands []}))

(defn- handle-receive-sieve-echo
  "Handles an incoming Sieve Echo message.
   Validates control frame signature before recording vote.
   Uses integer vote counters instead of set intersection for threshold checks.
   If E-hat is reached, transitions to Sieve-Delivered and broadcasts Contagion Ready."
  [state event]
  (let [cfg (:config state)
        require-signed? (get cfg :require-signed-control-frames true)
        valid-frame? (sieve/validate-control-frame event :sieve-echo require-signed?)]
    (if-not valid-frame?
      {:state state :commands []}
      (let [echo-sample (:global-echo-sample state)
            E-hat (effective-sample-threshold (:echo-sample-size cfg 10)
                                              (:echo-threshold cfg 7)
                                              (count echo-sample))
            sender (:sender event)
            message-id (:message-id event)
            received-echoes (get (:received-echoes state) message-id #{})
            sieve-delivered-set (:sieve-delivered-set state)]
        (if (and (contains? echo-sample sender)
                 (not (contains? received-echoes sender)))
          (let [current-epoch (or (:epoch state) 0)
                new-received-echoes (conj received-echoes sender)
                old-count (get-in state [:echo-vote-counts message-id] 0)
                new-count (inc old-count)
                state-with-echo (-> state
                                    (assoc-in [:received-echoes message-id] new-received-echoes)
                                    (assoc-in [:echo-vote-counts message-id] new-count)
                                    (assoc-in [:epoch-to-message-roles current-epoch message-id] :echo))]
            (if (and (>= new-count E-hat)
                     (not (contains? sieve-delivered-set message-id)))
              (let [state-sieve-delivered (update state-with-echo :sieve-delivered-set (fnil conj #{}) message-id)]
                (transition-to-ready state-sieve-delivered message-id))
              {:state state-with-echo :commands []}))
          {:state state :commands []})))))

(defn- apply-transfer-payload-to-ledger
  "Deserializes a transfer from payload-bytes and applies it to ledger if valid.
   Supports canonical Fressian payload bytes as well as legacy EDN UTF-8 strings.
   Optional `opts` map (`:network-uri`, `:strict-network-uri?`) enforces cross-network replay protection.
   Returns the updated ledger map, or nil if invalid/failed."
  ([ledger payload-bytes]
   (apply-transfer-payload-to-ledger ledger payload-bytes nil))
  ([ledger payload-bytes opts]
   (try
     (let [pb (to-byte-array payload-bytes)
           payload-data (thaw-payload-data pb)
           transfer-map (cond
                          (and (map? payload-data) (:transfer payload-data)) (:transfer payload-data)
                          (record? payload-data) payload-data
                          :else nil)]
       (if transfer-map
         (let [transfer-map (if (tagged-literal? transfer-map)
                              (:form transfer-map)
                              (into {} transfer-map))
               sig (cond
                     (fressian/bytes? (:signature transfer-map)) (:signature transfer-map)
                     (vector? (:signature transfer-map)) (to-byte-array (:signature transfer-map))
                     (string? (:signature transfer-map)) (if (re-matches #"^[0-9a-fA-F]+$" (:signature transfer-map))
                                                           (fressian/hex->bytes (:signature transfer-map))
                                                           (fressian/utf8->bytes (:signature transfer-map)))
                     (and (seqable? (:signature transfer-map)) (every? number? (:signature transfer-map))) (to-byte-array (:signature transfer-map))
                     :else empty-bytes)
               transfer-map (assoc transfer-map :signature sig)
               transfer (account/map->Transfer transfer-map)
               sender (:sender transfer)
               sender-state (get ledger sender)
               rot-reg (when (map? opts) (:rotation-registry opts))
               prev->new (:prev->new rot-reg)
               raw-receiver (:receiver transfer)
               receiver (if (and (seq prev->new) (string? raw-receiver))
                          (let [norm (principal/normalize-id raw-receiver {:allow-v0? true})
                                start-id (if (:ok? norm) (:principal-id norm) raw-receiver)]
                            (if (contains? prev->new start-id)
                              (principal/resolve-authoritative-id rot-reg start-id)
                              raw-receiver))
                          raw-receiver)]
           (if (and sender-state (account/validate-transfer sender-state transfer opts))
             (let [ledger-with-receiver (if (and receiver (not (contains? ledger receiver)))
                                          (assoc ledger receiver (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                          ledger)]
               (account/apply-transfer ledger-with-receiver transfer opts))
             nil))
         nil))
     (catch #?(:clj Exception :cljs :default) _
       nil))))

(defn- apply-payload-to-ledger
  "Attempts to parse a payload and apply any transfer to the ledger.
   Returns the updated state if successful, or the original state on failure."
  [state payload-bytes]
  (if-let [new-ledger (apply-transfer-payload-to-ledger (:ledger state) payload-bytes (transfer-validation-opts state))]
    (assoc state :ledger new-ledger)
    state))

(defn- projected-ledger
  "Projects pending receipts (:burn, :settle-intent, :transfer) onto (:ledger state)
   so sequential pipelined transactions validate against uncommitted sender state."
  [state]
  (let [base-ledger (or (:ledger state) {})
        pending (or (:pending-receipts state) [])]
    (reduce
     (fn [ledger r]
       (case (:type r)
         :burn
         (let [sender (:sender r)
               amt (:amount r)
               sender-hex (resolve-ledger-id state (when sender (if (string? sender) sender (basalt/bytes->hex sender))))]
           (if-let [res (when (and sender-hex amt) (burn/deduct-signaling-burn ledger sender-hex amt))]
             (:ledger res)
             ledger))

         :settle-intent
         (let [payer (:payer r)
               receiver (:receiver r)
               amount (:amount r)
               payer-hex (resolve-ledger-id state (when payer (if (string? payer) payer (basalt/bytes->hex payer))))
               receiver-hex (resolve-ledger-id state (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver))))
               payer-acct (when payer-hex (get ledger payer-hex))
               payer-bal (or (:balance payer-acct) 0)]
           (if (and payer-hex receiver-hex (not= payer-hex receiver-hex) (integer? amount) (pos? amount) payer-acct (>= payer-bal amount))
             (let [configured-bps (or (:settlement-take-bps state)
                                      (get-in state [:config :settlement-take-bps])
                                      burn/default-settlement-take-bps)
                   take-bps (max 1 configured-bps)
                   take-amt (burn/calculate-settlement-take amount take-bps)
                   net-amt (- amount take-amt)
                   ledger-after-debit (assoc ledger payer-hex (assoc payer-acct :balance (- payer-bal amount)))
                   receiver-acct (get ledger-after-debit receiver-hex (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                   new-receiver (assoc receiver-acct :balance (+ (or (:balance receiver-acct) 0) net-amt))]
               (assoc ledger-after-debit receiver-hex new-receiver))
             ledger))

         :transfer
         (if-let [pb (:payload-bytes r)]
           (if-let [new-ledger (apply-transfer-payload-to-ledger ledger (to-byte-array pb) (transfer-validation-opts state))]
             new-ledger
             ledger)
           ledger)

         :lock-intent
         (let [payer (:payer r)
               amount (long (or (:amount r) 0))
               burn-amt (long (or (:burn-amount r) 0))
               total-deduct (+ amount burn-amt)
               payer-hex (resolve-ledger-id state (when payer (if (string? payer) payer (basalt/bytes->hex payer))))
               payer-acct (when payer-hex (get ledger payer-hex))
               payer-bal (or (:balance payer-acct) 0)]
           (if (and payer-hex (pos? total-deduct) payer-acct (>= payer-bal total-deduct))
             (assoc ledger payer-hex (assoc payer-acct :balance (- payer-bal total-deduct)))
             ledger))

         ledger))
     base-ledger
     pending)))

(defn canonical-unexecuted-finalized-chain
  "Walks the canonical ancestor chain from :latest-finalized-block-hash backwards via :parent-hash,
   stopping at genesis or an executed finalized block.
   Returns unexecuted canonical blocks in oldest-first order."
  ([state]
   (let [latest-hash (:latest-finalized-block-hash state)
         finalized-set (or (:finalized-blocks state) #{})
         executed-hashes (or (:executed-finalized-blocks state) #{})
         blocks (or (:blocks state) {})
         genesis-equiv? (fn [h]
                          (or (nil? h)
                              (= h "genesis")
                              (= h "0000000000000000000000000000000000000000000000000000000000000000")))
         valid-root? (fn [h]
                       (or (genesis-equiv? h)
                           (contains? executed-hashes h)))
         max-sync-depth (long (or (get-in state [:config :max-ancestor-sync-depth]) 16))
         last-exec (long (or (:last-executed-finalized-epoch state) 0))
         walk-rooted-chain (fn [start-hash]
                             (loop [curr start-hash
                                    visited #{}
                                    acc ()]
                               (cond
                                 (valid-root? curr)
                                 (vec acc)

                                 (contains? visited curr)
                                 []

                                 :else
                                 (if-let [b (get blocks curr)]
                                   (recur (:parent-hash b)
                                          (conj visited curr)
                                          (cons (assoc b :hash curr) acc))
                                   (let [oldest-epoch (long (or (:epoch (first acc)) 0))
                                         newest-epoch (long (or (:epoch (last acc)) oldest-epoch))
                                         gap-depth (- newest-epoch last-exec)]
                                     (if (and (seq acc)
                                              (contains? finalized-set latest-hash)
                                              (> gap-depth max-sync-depth))
                                      ;; JEP-03: Healed after partition exceeding max-ancestor-sync-depth
                                       (assoc-in (vec acc) [0 :gap-jumped?] true)
                                       []))))))
         walk-res (when (and latest-hash (get blocks latest-hash))
                    (walk-rooted-chain latest-hash))
         rooted-fallback (fn []
                           (let [pending-hashes (set/difference finalized-set executed-hashes)]
                             (->> pending-hashes
                                  (keep (fn [h]
                                          (let [chain (walk-rooted-chain h)]
                                            (when (and (seq chain) (not (:gap-jumped? (first chain))))
                                              (when-let [b (get blocks h)]
                                                (assoc b :hash h))))))
                                  (sort-by (juxt (comp long :epoch) :hash))
                                  vec)))]
     (cond
       (and (seq walk-res) (not (:gap-jumped? (first walk-res))))
       walk-res

       (seq (rooted-fallback))
       (rooted-fallback)

       (seq walk-res)
       walk-res

        ;; Fallback if :latest-finalized-block-hash not set or not in :blocks
       :else
       (let [pending-hashes (set/difference finalized-set executed-hashes)]
         (->> pending-hashes
              (keep (fn [h]
                      (when (seq (walk-rooted-chain h))
                        (when-let [b (get blocks h)]
                          (assoc b :hash h)))))
              (sort-by (juxt (comp long :epoch) :hash))
              vec)))))
  ([blocks finalized-set executed latest-hash]
   (canonical-unexecuted-finalized-chain {:blocks blocks
                                          :finalized-blocks finalized-set
                                          :executed-finalized-blocks executed
                                          :latest-finalized-block-hash latest-hash})))

(defn canonical-membership-mesh
  "Normalizes a mesh-nodes map or collection into a sorted map of {pubkey-str weight-double}."
  [mesh-nodes]
  (cond
    (map? mesh-nodes)
    (into (sorted-map)
          (map (fn [[k v]]
                 [(if (keyword? k) (name k) (str k))
                  (double (if (number? v) v 1.0))])
               mesh-nodes))

    (coll? mesh-nodes)
    (into (sorted-map)
          (map (fn [k]
                 [(if (keyword? k) (name k) (str k)) 1.0])
               mesh-nodes))

    :else
    (sorted-map)))

(defn reconfigure-membership-signing-bytes
  "Returns canonical Fressian bytes for signing/verifying a :reconfigure-membership receipt."
  [receipt-id effective-epoch validators mesh-nodes]
  (let [canonical-vals (vec (sort (map #(if (keyword? %) (name %) (str %)) validators)))
        canonical-mesh (canonical-membership-mesh mesh-nodes)]
    (fressian/encode-canonical
     [:reconfigure-membership
      (str receipt-id)
      (long effective-epoch)
      canonical-vals
      canonical-mesh])))

(defn sign-reconfigure-membership
  "Signs a :reconfigure-membership receipt payload with treasury-privkey."
  [treasury-privkey receipt-id effective-epoch validators mesh-nodes]
  (let [priv-bytes (cond
                     (fressian/bytes? treasury-privkey) treasury-privkey
                     (string? treasury-privkey) (fressian/hex->bytes treasury-privkey)
                     :else (to-byte-array treasury-privkey))
        msg-bytes (reconfigure-membership-signing-bytes receipt-id effective-epoch validators mesh-nodes)]
    (basalt/bytes->hex (crypto/sign priv-bytes msg-bytes))))

(defn verify-reconfigure-membership?
  "Verifies a :reconfigure-membership receipt.
   BIP-024 §2.5 (F5): When `:root-owner-multisig` is configured in state/config (or
   `:require-root-quorum-reconfigure? true`), single-key `:treasury-pubkey` authorization
   is rejected and `>= threshold` distinct Root Association signatures (`:root-signatures`
   or `0x04` `:multisig-mldsa65` `:principal-proof` with `:context :tx`) are required
   (excluding `:advisory-twin-pubkeys`). When `:require-pqc-identity?` is true, classical
   Ed25519 signatures are rejected fail-closed."
  [state receipt]
  (let [root-ms (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))
        root-pid-raw (or (:root-principal-id state) (get-in state [:config :root-principal-id]))
        root-pid (when (and (string? root-pid-raw)
                            (string/starts-with? (string/lower-case (string/trim root-pid-raw)) "echp1"))
                   (let [r (principal/normalize-id root-pid-raw {:allow-v0? false})]
                     (when (:ok? r) (:principal-id r))))
        require-pqc? (boolean (or (:require-pqc-identity? state)
                                  (get-in state [:config :require-pqc-identity?])))
        allow-v0? (not require-pqc?)
        require-root? (or (map? root-ms)
                          (boolean root-pid)
                          (boolean (:require-root-quorum-reconfigure? state))
                          (boolean (get-in state [:config :require-root-quorum-reconfigure?])))
        t-pub (or (:treasury-pubkey state) (get-in state [:config :treasury-pubkey]))
        rid (:receipt-id receipt)
        eff-ep (:effective-epoch receipt)
        vals-coll (:validators receipt)
        mesh-coll (:mesh-nodes receipt)
        sig (:signature receipt)
        pproof (or (:principal-proof receipt) (get receipt "principal_proof"))
        base-ok? (and (string? rid)
                      (not (string/blank? rid))
                      (integer? eff-ep)
                      (>= (long eff-ep) 0)
                      (coll? vals-coll)
                      (seq vals-coll)
                      (some? mesh-coll)
                      (seq (canonical-membership-mesh mesh-coll)))]
    (boolean
     (when base-ok?
       (let [msg-bytes (reconfigure-membership-signing-bytes rid eff-ep vals-coll mesh-coll)
             twins (or (:advisory-twin-pubkeys state) #{})]
         (if require-root?
           (let [root-sigs (:root-signatures receipt)
                 min-root-th (max 2 (long (or (:threshold root-ms) 2)))
                 pproof-ok? (and (map? pproof)
                                 (string? root-pid)
                                 (not (circle/advisory-twin? twins root-pid))
                                 (let [ver (principal/verify-principal-proof
                                            root-pid msg-bytes pproof
                                            (pqc/default-mldsa65-provider)
                                            {:context :tx :allow-v0? allow-v0?})
                                       ms-thresh (long (or (get-in pproof [:multisig-descriptor :threshold]) 0))]
                                   (and (true? (:ok? ver))
                                        (= :multisig-mldsa65 (:signer-alg ver))
                                        (>= ms-thresh min-root-th))))
                 sigs-ok? (when (map? root-sigs)
                            (let [th (long (or (:threshold root-ms) 2))]
                              (:ok? (principal/verify-threshold
                                     (:pubkeys root-ms)
                                     msg-bytes
                                     root-sigs
                                     th
                                     {:context :tx
                                      :allow-v0? allow-v0?
                                      :pqc-only? (not allow-v0?)
                                      :advisory-twins twins
                                      :dsa-provider (pqc/default-mldsa65-provider)
                                      :skip-context-wrap? true}))))]
             (or pproof-ok? (boolean sigs-ok?)))
           (let [t-pid (when (and (string? t-pub)
                                  (string/starts-with? (string/lower-case (string/trim t-pub)) "echp1"))
                         (let [r (principal/normalize-id t-pub {:allow-v0? false})]
                           (when (:ok? r) (:principal-id r))))]
             (cond
               (and (map? pproof) (string? t-pub) (not (string/blank? t-pub)))
               (let [signer-id (or t-pid (circle/normalize-spki-pubkey t-pub))
                     ver (when signer-id
                           (principal/verify-principal-proof
                            signer-id msg-bytes pproof
                            (pqc/default-mldsa65-provider)
                            {:context :tx :allow-v0? allow-v0?}))]
                 (and (true? (:ok? ver))
                      (or allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))

               (and allow-v0?
                    (nil? t-pid)
                    (string? t-pub)
                    (not (string/blank? t-pub))
                    (some? sig))
               (try
                 (let [pub-bytes (if (string? t-pub) (fressian/hex->bytes t-pub) (to-byte-array t-pub))
                       sig-bytes (cond
                                   (fressian/bytes? sig) sig
                                   (string? sig) (fressian/hex->bytes sig)
                                   :else (to-byte-array sig))]
                   (crypto/verify pub-bytes msg-bytes sig-bytes))
                 (catch #?(:clj Exception :cljs :default) _
                   false))

               :else false))))))))

(defn- escrow-conditions-valid?
  "Returns true iff every condition for a one-shot escrow is permitted:
   forbids `:allocate` / `:relock` and blank/nil `:receiver` (BIP-026 §1.3 P3.2, B5)."
  [conditions]
  (every? (fn [c]
            (and (not (#{:allocate :relock} (:type c)))
                 (string? (:receiver c))
                 (not (string/blank? (:receiver c)))))
          conditions))

(defn- configured-settlement-floor-bps
  [state]
  (max 1 (long (or (:settlement-take-bps state)
                   (get-in state [:config :settlement-take-bps])
                   burn/default-settlement-take-bps))))

(defn- valid-bounty-escrow-id-str?
  [v]
  (boolean (and (string? v)
                (not (string/blank? v))
                (not (re-find #"[\|\r\n]" v)))))

(defn- lock-intent-bounty-opts
  [state lock-map]
  (let [has-bid? (contains? lock-map :bounty-id)
        bid (:bounty-id lock-map)
        has-tb? (contains? lock-map :take-bps)
        tb (:take-bps lock-map)
        floor-bps (configured-settlement-floor-bps state)]
    (cond
      (and has-bid? (not (valid-bounty-escrow-id-str? bid)))
      {:ok? false :error :invalid-bounty-id}

      (and has-tb? (or (not (integer? tb))
                       (< (long tb) floor-bps)
                       (> (long tb) burn/max-settlement-take-bps)))
      {:ok? false :error :invalid-take-bps}

      :else
      (cond-> {:ok? true}
        has-bid? (assoc :bounty-id bid)
        has-tb? (assoc :take-bps (long tb))))))

(defn- resolve-escrow-release-take-bps
  [state escrow configured-bps]
  (let [floor-bps (long (max 1 (long (or configured-bps (configured-settlement-floor-bps state)))))]
    (if-not (contains? escrow :take-bps)
      {:ok? true :take-bps floor-bps}
      (let [tb (:take-bps escrow)]
        (if (and (integer? tb)
                 (<= floor-bps (long tb) burn/max-settlement-take-bps))
          {:ok? true :take-bps (long tb)}
          {:ok? false :error :invalid-take-bps})))))

(defn- release-bounty-replay-safe?
  [escrow receipt raw-solution]
  (let [esc-bid (:bounty-id escrow)
        esc-id (:escrow-id escrow)
        has-rcpt-bid? (contains? receipt :bounty-id)
        rcpt-bid (:bounty-id receipt)
        sol-bid-ok? (if (and (map? raw-solution) (contains? raw-solution :bounty-id))
                      (and (some? esc-bid) (= (:bounty-id raw-solution) esc-bid))
                      true)
        sol-eid-ok? (if (and (map? raw-solution) (contains? raw-solution :escrow-id))
                      (and (some? esc-id)
                           (= (escrow/normalize-hex (str (:escrow-id raw-solution)))
                              (escrow/normalize-hex (str esc-id))))
                      true)
        rcpt-bid-ok? (if has-rcpt-bid?
                       (and (valid-bounty-escrow-id-str? rcpt-bid)
                            (= rcpt-bid esc-bid))
                       true)]
    (boolean (and rcpt-bid-ok? sol-bid-ok? sol-eid-ok?))))

(defn- build-release-puzzle-env
  [escrow escrow-id amount payer receiver d-hash p-hash current-epoch eff-take-bps]
  (cond-> {:amount amount
           :receiver receiver
           :claimant-pubkey (escrow/normalize-party receiver)
           :payer payer
           :deliverable-hash d-hash
           :puzzle-hash p-hash
           :epoch current-epoch
           :escrow-id escrow-id
           :take-bps (long eff-take-bps)}
    (:bounty-id escrow) (assoc :bounty-id (:bounty-id escrow))))

(defn- normalize-release-solution
  [raw-solution]
  (let [sol1 (if (and (map? raw-solution) (string? (:mode raw-solution)))
               (assoc raw-solution :mode (keyword (:mode raw-solution)))
               raw-solution)]
    (if (and (map? sol1) (contains? sol1 :traces))
      (update sol1 :traces escrow/normalize-traces-for-eval)
      sol1)))

(defn- apply-escrow-puzzle-conditions
  "Applies verified puzzle conditions on a one-shot escrow using Hamilton largest-remainder
   apportionment for `:release` outputs and 0-take for `:refund`/`:refund-remainder` (BIP-026 P3.1, P3.2)."
  [ledger conditions configured-bps]
  (if-not (escrow-conditions-valid? conditions)
    {:ok? false :error :escrow-vault-condition-forbidden}
    (let [releases (filter #(= :release (:type %)) conditions)
          non-releases (remove #(= :release (:type %)) conditions)
          apportioned (escrow/apportion-settlement-take releases configured-bps)
          after-releases (reduce (fn [acc c]
                                   (let [rec (escrow/normalize-party (:receiver c))
                                         net-amt (long (:net c))
                                         take-amt (long (:take c))
                                         rec-acct (get-in (:ledger acc) [rec]
                                                          (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                         new-rec (assoc rec-acct :balance (+ (or (:balance rec-acct) 0) net-amt))]
                                     (-> acc
                                         (assoc-in [:ledger rec] new-rec)
                                         (update :total-take + take-amt)
                                         (update :total-net + net-amt))))
                                 {:ledger ledger :total-take 0 :total-net 0}
                                 apportioned)
          after-all (reduce (fn [acc c]
                              (let [rec (escrow/normalize-party (:receiver c))
                                    amt (long (:amount c))
                                    rec-acct (get-in (:ledger acc) [rec]
                                                     (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                    new-rec (assoc rec-acct :balance (+ (or (:balance rec-acct) 0) amt))]
                                (-> acc
                                    (assoc-in [:ledger rec] new-rec)
                                    (update :total-net + amt))))
                            after-releases
                            non-releases)]
      (assoc after-all :ok? true))))

(defn execute-finalized-blocks
  "Executes finalized Streamlet blocks along the canonical chain in ascending order.
   Applies receipts, advances epoch vouchers, activates finalized-boundary config pointers
   (Wave 16A), and executes treasury boundaries."
  [state & [explicit-blocks]]
  (let [unexecuted-blocks (or explicit-blocks (canonical-unexecuted-finalized-chain state))
        max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))]
    (reduce
     (fn [st b]
       (let [st (if (:gap-jumped? b)
                  (-> st
                      (update-in [:diagnostics :finalized-ancestor-gap-recovered] (fnil inc 0))
                      (assoc :needs-ledger-reconcile? true))
                  st)
             b-hash (:hash b)
             b-epoch (long (:epoch b))
             last-exec (long (or (:last-executed-finalized-epoch st) 0))
             closing-ep (max 0 (dec b-epoch))
             st-skipped (if (> b-epoch last-exec)
                          (reduce (fn [s ep]
                                    (let [s-v (apply-epoch-voucher-settlement s (dec ep))
                                          s-cfg (:state (deploy/apply-finalized-epoch-configs s-v ep))]
                                      (apply-epoch-treasury-boundary s-cfg ep)))
                                  st
                                  (range (inc last-exec) b-epoch))
                          st)
             payload (or (:payload b) (:receipts b))
             receipts (filter #(and (map? %) (:receipt-id %)) (when (sequential? payload) payload))
             st-applied (reduce
                         (fn [s r]
                           (let [rid (:receipt-id r)
                                 r-ep (:epoch r)
                                 stale? (and (integer? r-ep)
                                             (> (- (long closing-ep) (long r-ep)) max-receipt-age-epochs))]
                             (cond
                               stale?
                               (-> s
                                   (update :failed-receipts-count (fnil inc 0))
                                   (update-in [:diagnostics :stale-receipt-epoch-rejected] (fnil inc 0)))

                               (or (contains? (or (:executed-receipt-ids s) #{}) rid)
                                   (some (fn [[_ rids]] (contains? rids rid)) (:executed-receipts-by-epoch s)))
                               s

                               :else
                               (let [s-effect
                                     (case (:type r)
                                       :burn
                                       (let [sender (:sender r)
                                             amt (:amount r)
                                             sender-hex (resolve-ledger-id s (when sender (if (string? sender) sender (basalt/bytes->hex sender))))]
                                         (if-let [res (when (and sender-hex amt) (burn/deduct-signaling-burn (:ledger s) sender-hex amt))]
                                           (-> s
                                               (assoc :ledger (:ledger res))
                                               (update :total-burned (fnil + 0) (:burn-amount res))
                                               (update-in [:epoch-burns closing-ep] (fnil + 0) (:burn-amount res)))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :transfer
                                       (if-let [pb (:payload-bytes r)]
                                         (if-let [new-ledger (apply-transfer-payload-to-ledger (:ledger s) (to-byte-array pb) (transfer-validation-opts s))]
                                           (assoc s :ledger new-ledger)
                                           (update s :failed-receipts-count (fnil inc 0)))
                                         (update s :failed-receipts-count (fnil inc 0)))

                                       :bounty-create
                                       (let [bounty-id (:bounty-id r)
                                             m-pub (or (:maintainer-pubkey r) (:payer r))
                                             m-pub-hex (canonical-bounty-party-id s m-pub)
                                             gross (long (or (:gross-amount r) (:amount r) 0))
                                             m-acct (when m-pub-hex (get-in s [:ledger m-pub-hex]))
                                             m-bal (long (or (:balance m-acct) 0))
                                             take-bps (long (or (:take-bps r) 50))
                                             builder-bps (long (or (:builder-bps r) 8450))
                                             bps-valid? (and (>= take-bps 0) (>= builder-bps 0) (<= (+ take-bps builder-bps) 10000))
                                             proto-take (quot (* gross take-bps) 10000)
                                             b-net (quot (* gross builder-bps) 10000)
                                             a-net (- gross (+ proto-take b-net))
                                             existing (get-in s [:bounty-escrows bounty-id])]
                                         (if (and (string? bounty-id) (not (string/blank? bounty-id))
                                                  m-pub-hex (pos? gross) bps-valid? m-acct (>= m-bal gross)
                                                  (nil? existing))
                                           (let [new-m (assoc m-acct :balance (- m-bal gross))
                                                 escrow-entry {:bounty-id bounty-id
                                                               :maintainer-pubkey m-pub-hex
                                                               :subnet-id (or (:subnet-id r) "global")
                                                               :target-bip-cid (or (:target-bip-cid r) (:bip-cid r))
                                                               :gross-amount gross
                                                               :take-bps take-bps
                                                               :builder-bps builder-bps
                                                               :protocol-take proto-take
                                                               :builder-net b-net
                                                               :auditor-net a-net
                                                               :created-epoch (or (:epoch r) closing-ep)
                                                               :status :locked}]
                                             (-> s
                                                 (assoc-in [:ledger m-pub-hex] new-m)
                                                 (assoc-in [:bounty-escrows bounty-id] escrow-entry)))
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics :invalid-bounty-create] (fnil inc 0)))))

                                       :bounty-settle
                                       (let [bounty-id (:bounty-id r)
                                             b-escrow (get-in s [:bounty-escrows bounty-id])
                                             m-id (canonical-bounty-party-id s (:maintainer-pubkey r))
                                             builder-hex (canonical-bounty-party-id s (:builder-pubkey r))
                                             auditor-hex (canonical-bounty-party-id s (:auditor-pubkey r))
                                             escrow-m-id (when b-escrow (canonical-bounty-party-id s (:maintainer-pubkey b-escrow)))
                                             claim (:claim r)
                                             m-als (bounty-role-aliases s (:maintainer-pubkey r) (:maintainer-pubkey b-escrow) (get-in claim [:maintainer :pubkey]))
                                             b-als (bounty-role-aliases s (:builder-pubkey r) (get-in claim [:builder :pubkey]))
                                             a-als (bounty-role-aliases s (:auditor-pubkey r) (get-in claim [:auditor :pubkey]))]
                                         (if (and b-escrow (= :locked (:status b-escrow))
                                                  m-id builder-hex auditor-hex escrow-m-id
                                                  (= m-id escrow-m-id)
                                                  (principal/identity-aliases-disjoint? m-als b-als)
                                                  (principal/identity-aliases-disjoint? m-als a-als)
                                                  (or (= builder-hex auditor-hex)
                                                      (principal/identity-aliases-disjoint? b-als a-als)))
                                           (let [b-net (long (or (:builder-net b-escrow) 0))
                                                 a-net (long (or (:auditor-net b-escrow) 0))
                                                 proto-take (long (or (:protocol-take b-escrow) 0))
                                                 created-ep (or (:created-epoch b-escrow) closing-ep)
                                                 ledger-0 (:ledger s)
                                                 b-acct (get ledger-0 builder-hex
                                                             (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                                 new-b (assoc b-acct :balance (+ (or (:balance b-acct) 0) b-net))
                                                 ledger-1 (assoc ledger-0 builder-hex new-b)
                                                 a-acct (get ledger-1 auditor-hex
                                                             (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                                 new-a (assoc a-acct :balance (+ (or (:balance a-acct) 0) a-net))
                                                 ledger-2 (assoc ledger-1 auditor-hex new-a)
                                                 updated-escrow (assoc b-escrow
                                                                       :status :settled
                                                                       :builder-pubkey builder-hex
                                                                       :auditor-pubkey auditor-hex
                                                                       :settled-epoch closing-ep
                                                                       :claim (:claim r))]
                                             (-> s
                                                 (assoc :ledger ledger-2)
                                                 (assoc-in [:bounty-escrows bounty-id] updated-escrow)
                                                 (update :total-burned (fnil + 0) proto-take)
                                                 (update-in [:epoch-settlement-takes created-ep] (fnil + 0) proto-take)))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :settle-intent
                                       (let [payer (:payer r)
                                             receiver (:receiver r)
                                             amount (:amount r)
                                             payer-hex (resolve-ledger-id s (when payer (if (string? payer) payer (basalt/bytes->hex payer))))
                                             receiver-hex (resolve-ledger-id s (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver))))
                                             payer-acct (when payer-hex (get-in s [:ledger payer-hex]))
                                             payer-bal (or (:balance payer-acct) 0)]
                                         (if (and payer-hex receiver-hex (not= payer-hex receiver-hex) (integer? amount) (pos? amount) payer-acct (>= payer-bal amount))
                                           (let [configured-bps (or (:settlement-take-bps s)
                                                                    (get-in s [:config :settlement-take-bps])
                                                                    burn/default-settlement-take-bps)
                                                 take-bps (max 1 configured-bps)
                                                 take-amt (burn/calculate-settlement-take amount take-bps)
                                                 net-amt (- amount take-amt)
                                                 ledger-after-debit (assoc (:ledger s) payer-hex (assoc payer-acct :balance (- payer-bal amount)))
                                                 receiver-acct (get ledger-after-debit receiver-hex
                                                                    (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                                 new-receiver (assoc receiver-acct :balance (+ (or (:balance receiver-acct) 0) net-amt))
                                                 new-ledger (assoc ledger-after-debit receiver-hex new-receiver)]
                                             (-> s
                                                 (assoc :ledger new-ledger)
                                                 (update :total-burned (fnil + 0) take-amt)
                                                 (update-in [:epoch-settlement-takes closing-ep] (fnil + 0) take-amt)))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :lock-intent
                                       (let [escrow-id (:escrow-id r)
                                             payer (:payer r)
                                             receiver (:receiver r)
                                             amount (if (integer? (:amount r)) (long (:amount r)) 0)
                                             deliverable-hash (:deliverable-hash r)
                                             puzzle-hash (:puzzle-hash r)
                                             effective-d-hash (or deliverable-hash puzzle-hash)
                                             created-epoch (if (integer? (:created-epoch r)) (long (:created-epoch r)) closing-ep)
                                             expires-epoch (if (integer? (:expires-epoch r)) (long (:expires-epoch r)) 0)
                                             payer-hex (when payer (if (string? payer) payer (basalt/bytes->hex payer)))
                                             receiver-hex (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver)))
                                             payer-acct (when payer-hex (get-in s [:ledger payer-hex]))
                                             payer-bal (or (:balance payer-acct) 0)
                                             already-exists? (or (contains? (or (:escrows s) #{}) escrow-id)
                                                                 (contains? (or (:settled-escrow-ids s) #{}) escrow-id))
                                             bounty-opts (lock-intent-bounty-opts s r)]
                                         (if (and (string? escrow-id)
                                                  (not (string/blank? escrow-id))
                                                  (not already-exists?)
                                                  (:ok? bounty-opts)
                                                  payer-hex receiver-hex (not= payer-hex receiver-hex)
                                                  (pos? amount)
                                                  effective-d-hash
                                                  (escrow/valid-deliverable-hash? effective-d-hash)
                                                  (integer? (:expires-epoch r))
                                                  (> expires-epoch created-epoch)
                                                  (>= created-epoch (- closing-ep 168))
                                                  (<= (- expires-epoch created-epoch) 168)
                                                  payer-acct (>= payer-bal amount))
                                           (let [new-payer (assoc payer-acct :balance (- payer-bal amount))
                                                 escrow-entry (cond-> {:escrow-id escrow-id
                                                                       :payer payer-hex
                                                                       :receiver receiver-hex
                                                                       :amount amount
                                                                       :deliverable-hash (escrow/normalize-hex effective-d-hash)
                                                                       :puzzle-hash (when puzzle-hash (escrow/normalize-hex puzzle-hash))
                                                                       :created-epoch created-epoch
                                                                       :expires-epoch expires-epoch
                                                                       :status :locked}
                                                                (contains? bounty-opts :bounty-id)
                                                                (assoc :bounty-id (:bounty-id bounty-opts))
                                                                (contains? bounty-opts :take-bps)
                                                                (assoc :take-bps (:take-bps bounty-opts)))]
                                             (-> s
                                                 (assoc-in [:ledger payer-hex] new-payer)
                                                 (assoc-in [:escrows escrow-id] escrow-entry)))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :release-intent
                                       (let [escrow-id (:escrow-id r)
                                             escrow (get-in s [:escrows escrow-id])
                                             preimage (:preimage r)
                                             payer-sig (:payer-signature r)
                                             puzzle-src (:puzzle-source r)
                                             solution (:solution r)
                                             sender (:sender r)
                                             sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
                                             configured-bps (or (:settlement-take-bps s)
                                                                (get-in s [:config :settlement-take-bps])
                                                                burn/default-settlement-take-bps)]
                                         (if (and escrow (= :locked (:status escrow)))
                                           (let [payer (:payer escrow)
                                                 receiver (:receiver escrow)
                                                 d-hash (:deliverable-hash escrow)
                                                 p-hash (:puzzle-hash escrow)
                                                 expires-epoch (long (or (:expires-epoch escrow) 0))
                                                 raw-amount (:amount escrow)
                                                 amount (if (integer? raw-amount) (long raw-amount) 0)
                                                 tb-res (resolve-escrow-release-take-bps s escrow configured-bps)
                                                 replay-ok? (release-bounty-replay-safe? escrow r solution)
                                                 htlc-cid (puzzle/standard-htlc-cid)
                                                 custom-puzzle? (and (some? p-hash) (not= p-hash htlc-cid))
                                                 eff-puzzle-src (or puzzle-src
                                                                    (when (= p-hash htlc-cid)
                                                                      puzzle/standard-htlc-puzzle-source))
                                                 norm-solution (normalize-release-solution solution)
                                                 eff-take-bps (if (:ok? tb-res) (:take-bps tb-res) configured-bps)
                                                 env-ctx (build-release-puzzle-env
                                                          escrow escrow-id amount payer receiver d-hash p-hash closing-ep eff-take-bps)
                                                 puzzle-res (when (and (:ok? tb-res)
                                                                       replay-ok?
                                                                       (pos? amount)
                                                                       p-hash eff-puzzle-src (some? norm-solution) (<= closing-ep expires-epoch))
                                                              (puzzle/eval-puzzle eff-puzzle-src norm-solution env-ctx))
                                                 puzzle-auth? (boolean (and puzzle-res (:valid? puzzle-res)))
                                                 payer-id (resolve-ledger-id s payer)
                                                 receiver-id (resolve-ledger-id s receiver)
                                                 sender-id (resolve-ledger-id s sender-hex)
                                                 payer-sig-valid? (and (not custom-puzzle?)
                                                                       (or (= sender-id payer-id)
                                                                           (and (string? payer-sig)
                                                                                (escrow/verify-escrow-release-sig payer escrow-id d-hash payer-sig))))
                                                 preimage-sig-valid? (and (not custom-puzzle?)
                                                                          (string? preimage)
                                                                          (<= closing-ep expires-epoch)
                                                                          (or (nil? sender-hex) (= sender-id receiver-id) (= sender-id payer-id)))
                                                 payer-auth? (and (:ok? tb-res)
                                                                  replay-ok?
                                                                  (pos? amount)
                                                                  payer-sig-valid?
                                                                  (not puzzle-auth?)
                                                                  (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :payer-authorized} env-ctx)))
                                                 preimage-auth? (and (:ok? tb-res)
                                                                     replay-ok?
                                                                     (pos? amount)
                                                                     preimage-sig-valid?
                                                                     (not puzzle-auth?)
                                                                     (not payer-auth?)
                                                                     (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :preimage :preimage preimage} env-ctx)))]
                                             (if (or payer-auth? preimage-auth? puzzle-auth?)
                                               (if puzzle-auth?
                                                 (let [conditions (:conditions puzzle-res)
                                                       settled-res (apply-escrow-puzzle-conditions (:ledger s) conditions eff-take-bps)]
                                                   (if-not (:ok? settled-res)
                                                     (-> s
                                                         (update :failed-receipts-count (fnil inc 0))
                                                         (update-in [:diagnostics (or (:error settled-res) :escrow-vault-condition-forbidden)] (fnil inc 0)))
                                                     (let [total-take (:total-take settled-res)
                                                           total-net (:total-net settled-res)
                                                           updated-escrow (assoc escrow
                                                                                 :status :released
                                                                                 :settled-epoch closing-ep
                                                                                 :take-amount total-take
                                                                                 :net-amount total-net
                                                                                 :conditions conditions
                                                                                 :settlement-mode :puzzle-verified)
                                                           max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))
                                                           [next-settled-ids next-settled-ord] (fifo-track (:settled-escrow-ids s)
                                                                                                           (:settled-escrow-order s)
                                                                                                           escrow-id
                                                                                                           max-tracked)]
                                                       (-> s
                                                           (assoc :ledger (:ledger settled-res))
                                                           (assoc-in [:escrows escrow-id] updated-escrow)
                                                           (assoc :settled-escrow-ids next-settled-ids
                                                                  :settled-escrow-order next-settled-ord)
                                                           (update :total-burned (fnil + 0) total-take)
                                                           (update-in [:epoch-settlement-takes closing-ep] (fnil + 0) total-take)))))
                                                 (let [take-amt (escrow/calculate-escrow-settlement-take amount eff-take-bps)
                                                       net-amt (- amount take-amt)
                                                       receiver-id (resolve-ledger-id s receiver)
                                                       receiver-acct (get-in s [:ledger receiver-id]
                                                                             (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                                       new-receiver (assoc receiver-acct :balance (+ (or (:balance receiver-acct) 0) net-amt))
                                                       updated-escrow (assoc escrow
                                                                             :status :released
                                                                             :settled-epoch closing-ep
                                                                             :take-amount take-amt
                                                                             :net-amount net-amt
                                                                             :settlement-mode (if payer-auth? :payer-authorized :preimage-verified))
                                                       [next-settled-ids next-settled-ord] (fifo-track (:settled-escrow-ids s)
                                                                                                       (:settled-escrow-order s)
                                                                                                       escrow-id
                                                                                                       max-tracked)]
                                                   (-> s
                                                       (assoc-in [:ledger receiver-id] new-receiver)
                                                       (assoc-in [:escrows escrow-id] updated-escrow)
                                                       (assoc :settled-escrow-ids next-settled-ids
                                                              :settled-escrow-order next-settled-ord)
                                                       (update :total-burned (fnil + 0) take-amt)
                                                       (update-in [:epoch-settlement-takes closing-ep] (fnil + 0) take-amt))))
                                               (cond-> (update s :failed-receipts-count (fnil inc 0))
                                                 (and puzzle-res (not (:valid? puzzle-res)))
                                                 (update-in [:diagnostics (or (:error puzzle-res) :invalid-puzzle-conditions)] (fnil inc 0)))))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :refund-intent
                                       (let [escrow-id (:escrow-id r)
                                             vault-id (or (:vault-id r) escrow-id)
                                             escrow (get-in s [:escrows escrow-id])
                                             sender (:sender r)
                                             sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))]
                                         (if (contains? (:vaults s) vault-id)
                                           ;; BIP-024 §2.8.2 (MUT-10): :refund-intent is unconditionally forbidden on persistent vaults
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics :vault-refund-forbidden] (fnil inc 0)))
                                           (if (and escrow (= :locked (:status escrow)))
                                             (let [payer (:payer escrow)
                                                   receiver (:receiver escrow)
                                                   payer-id (resolve-ledger-id s payer)
                                                   receiver-id (resolve-ledger-id s receiver)
                                                   sender-id (resolve-ledger-id s sender-hex)
                                                   expires-epoch (long (or (:expires-epoch escrow) 0))
                                                   amount (long (:amount escrow))
                                                   timeout? (and (> closing-ep expires-epoch)
                                                                 (or (nil? sender-hex) (contains? #{payer-id receiver-id} sender-id)))
                                                   receiver-voluntary? (and (some? sender-hex) (= sender-id receiver-id))]
                                               (if (or timeout? receiver-voluntary?)
                                                 (let [payer-id (resolve-ledger-id s payer)
                                                       payer-acct (get-in s [:ledger payer-id]
                                                                          (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                                                       new-payer (assoc payer-acct :balance (+ (or (:balance payer-acct) 0) amount))
                                                       updated-escrow (assoc escrow
                                                                             :status :refunded
                                                                             :settled-epoch closing-ep
                                                                             :refund-amount amount
                                                                             :refund-reason (if receiver-voluntary? :receiver-voluntary :timeout))
                                                       [next-settled-ids next-settled-ord] (fifo-track (:settled-escrow-ids s)
                                                                                                       (:settled-escrow-order s)
                                                                                                       escrow-id
                                                                                                       max-tracked)]
                                                   (-> s
                                                       (assoc-in [:ledger payer-id] new-payer)
                                                       (assoc-in [:escrows escrow-id] updated-escrow)
                                                       (assoc :settled-escrow-ids next-settled-ids
                                                              :settled-escrow-order next-settled-ord)))
                                                 (update s :failed-receipts-count (fnil inc 0))))
                                             (update s :failed-receipts-count (fnil inc 0)))))

                                       :register-home-set
                                       (let [tuple [(:callee r) (or (:epoch r) closing-ep)]
                                             cands (mapv (fn [c] (if (contains? c :node-id) (assoc c :node-id (rendezvous/normalize-home-node (:node-id c))) c)) (:candidates r))
                                             reg-res (rendezvous/register-home-set cands (:price r) (or (:price-max r) (:price r)))]
                                         (assoc-in s [:home-sets tuple] reg-res))

                                       :voucher
                                       (let [home-node (rendezvous/normalize-home-node (:home-node r))
                                             tuple [(:callee r) home-node (:epoch r)]
                                             raw (:ack r)
                                             raw-ack (when raw
                                                       (if (record? raw)
                                                         raw
                                                         (try (rendezvous/map->DeliveryAck raw)
                                                              (catch #?(:clj Exception :cljs :default) _ nil))))
                                             ack (when raw-ack
                                                   (if (contains? raw-ack :home-node)
                                                     (assoc raw-ack :home-node (rendezvous/normalize-home-node (:home-node raw-ack)))
                                                     raw-ack))
                                             home-set (get-in s [:home-sets [(:callee r) (:epoch r)]])
                                             price (:price home-set)
                                             seq-val (long (or (:seq ack) (:seq r) 0))
                                             debit (long (or (:cumulative-debit ack) (:cumulative-debit r) 0))
                                             prev-seq (long (get-in s [:voucher-seqs tuple] 0))]
                                         (if (and ack
                                                  (rendezvous/verify-delivery-ack ack)
                                                  (some? home-set)
                                                  (not= :rejected (:status home-set))
                                                  (node-in-home-set? home-node home-set)
                                                  (integer? price)
                                                  (not (neg? (long price)))
                                                  (= debit (* seq-val (long price)))
                                                  (> seq-val prev-seq))
                                           (-> s
                                               (assoc-in [:voucher-seqs tuple] seq-val)
                                               (update :pending-vouchers (fnil conj []) ack))
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       :transcript
                                       (let [raw-tx (:transcript r)
                                             tx (if (record? raw-tx)
                                                  raw-tx
                                                  (try (attestation/map->EpochTranscript raw-tx) (catch #?(:clj Exception :cljs :default) _ nil)))
                                             ep (long (or (when tx (:epoch tx)) (:epoch r) 0))
                                             pa (when tx (:peer-a tx))
                                             pb (when tx (:peer-b tx))
                                             valid-shape? (and (string? pa)
                                                               (string? pb)
                                                               (not= pa pb)
                                                               (seq (:message-roles tx)))
                                             p1 (when (and pa pb) (first (sort [pa pb])))
                                             p2 (when (and pa pb) (second (sort [pa pb])))
                                             pair-tuple (when (and p1 p2) [ep p1 p2])]
                                         (cond
                                           (or (nil? tx) (not valid-shape?))
                                           (update s :failed-receipts-count (fnil inc 0))

                                           (contains? (or (:settled-transcript-pairs s) #{}) pair-tuple)
                                           s

                                           (attestation/mutually-signed? tx)
                                           (let [credited #{pa pb}
                                                 role-cnt (count (:message-roles tx))]
                                             (-> s
                                                 (update :settled-transcript-pairs (fnil conj #{}) pair-tuple)
                                                 (update-attested-mesh-weights ep credited role-cnt)))

                                           (attestation/half-signed? tx)
                                           (let [prover-log (:prover-frozen-log r)
                                                 cp-log (:counterparty-frozen-log r)
                                                 prover-ok? (boolean
                                                             (and prover-log
                                                                  (attestation/verify-frozen-log prover-log)
                                                                  (= ep (:epoch prover-log))
                                                                  (= pa (:peer prover-log))))
                                                 cp-ok? (if cp-log
                                                          (boolean
                                                           (and (attestation/verify-frozen-log cp-log)
                                                                (= ep (:epoch cp-log))
                                                                (= pb (:peer cp-log))))
                                                          true)
                                                 valid-proofs? (and prover-ok? cp-ok?)]
                                             (if-not valid-proofs?
                                               (update s :failed-receipts-count (fnil inc 0))
                                               (let [ids-a (set (:frozen-ids prover-log))
                                                     ids-b (if cp-log (set (:frozen-ids cp-log)) ids-a)
                                                     reconciled (attestation/reconcile-message-roles ids-a ids-b (:message-roles tx))
                                                     tx-valid? (attestation/verify-transcript-against-log tx reconciled)]
                                                 (if tx-valid?
                                                   (let [credited #{pa}
                                                         strike-peer pb
                                                         role-cnt (count (:message-roles tx))]
                                                     (-> s
                                                         (update :settled-transcript-pairs (fnil conj #{}) pair-tuple)
                                                         (update-in [:fault-strikes strike-peer] (fnil inc 0))
                                                         (update-attested-mesh-weights ep credited role-cnt)))
                                                   (update s :failed-receipts-count (fnil inc 0))))))

                                           :else
                                           (update s :failed-receipts-count (fnil inc 0))))

                                       (:htlc-lock :htlc-claim :htlc-refund)
                                       (let [res (htlc-apply-tx s r closing-ep)]
                                         (if (:ok? res) (:state res) (update s :failed-receipts-count (fnil inc 0))))

                                       :vault-create
                                       (let [signed-ep (long (or (:created-epoch r) closing-ep))
                                             skew-ok? (<= (abs (- closing-ep signed-ep)) 5)]
                                         (if-not skew-ok?
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics :vault-create-epoch-skew-rejected] (fnil inc 0)))
                                           (let [res (vault/create-vault (with-state-network-uri s) (assoc r :created-epoch signed-ep))]
                                             (if (:ok? res)
                                               (:state res)
                                               (-> (:state res)
                                                   (update :failed-receipts-count (fnil inc 0)))))))

                                       :vault-spend
                                       (let [res (vault/spend-vault (with-state-network-uri s) (assoc r :epoch closing-ep))]
                                         (if (:ok? res)
                                           (:state res)
                                           (-> (:state res)
                                               (update :failed-receipts-count (fnil inc 0)))))

                                       :vault-spend-dac-issue
                                       (let [signed-ep (long (or (:issued-epoch r) closing-ep))
                                             skew-ok? (<= (abs (- closing-ep signed-ep)) 5)]
                                         (if-not skew-ok?
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics :vault-dac-epoch-skew-rejected] (fnil inc 0)))
                                           (let [res (vault/issue-vault-spend-dac (with-state-network-uri s) (assoc r :issued-epoch signed-ep))]
                                             (if (:ok? res)
                                               (:state res)
                                               (-> (:state res)
                                                   (update :failed-receipts-count (fnil inc 0)))))))

                                       :vault-spend-dac-spend
                                       (let [signed-ep (long (or (:epoch r) closing-ep))
                                             dac (get-in s [:vault-spend-dacs (:dac-id r)])
                                             expired-at-closing? (and dac
                                                                      (>= closing-ep (long (or (:expires-epoch dac) 0))))
                                             skew-ok? (<= (abs (- closing-ep signed-ep)) 5)]
                                         (if (or (not skew-ok?) expired-at-closing?)
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics (if expired-at-closing?
                                                                          :vault-dac-expired-at-closing
                                                                          :vault-dac-epoch-skew-rejected)]
                                                          (fnil inc 0)))
                                           (let [res (vault/spend-via-vault-dac (with-state-network-uri s) (assoc r :epoch signed-ep))]
                                             (if (:ok? res)
                                               (:state res)
                                               (-> (:state res)
                                                   (update :failed-receipts-count (fnil inc 0)))))))

                                       :vault-spend-dac-revoke
                                       (let [res (vault/revoke-vault-spend-dac (with-state-network-uri s) r)]
                                         (if (:ok? res)
                                           (:state res)
                                           (-> (:state res)
                                               (update :failed-receipts-count (fnil inc 0)))))

                                       :register-entity-descriptor
                                       (let [desc (:descriptor r)
                                             net-u (or (:network-uri s) (get-in s [:config :network-uri]) (get-in state [:config :network-uri]))
                                             gen-c (or (:network-genesis-cid s) (get-in s [:config :network-genesis-cid]) (get-in state [:config :network-genesis-cid]))
                                             twins (or (:advisory-twin-pubkeys s) (:advisory-twin-pubkeys state))]
                                         (if (= :directory/encrypted-entity-envelope (:bitecho/type desc))
                                           (let [b-path (:blinded-path desc)
                                                 prev-desc (when b-path (get-in s [:entity-descriptors b-path]))
                                                 req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                       (get-in s [:config :require-pqc-identity?])
                                                                       (:require-pqc-identity? state)
                                                                       (get-in state [:config :require-pqc-identity?])))
                                                 v-res (circle/verify-encrypted-entity-envelope
                                                        desc
                                                        {:network-uri net-u
                                                         :network-genesis-cid gen-c
                                                         :prev-descriptor prev-desc
                                                         :advisory-twin-pubkeys twins
                                                         :require-pqc-identity? req-pqc?})]
                                             (if (:ok? v-res)
                                               (assoc-in s [:entity-descriptors b-path] (assoc desc :cid (:cid v-res)))
                                               (-> s
                                                   (update :failed-receipts-count (fnil inc 0))
                                                   (update-in [:diagnostics (or (:error v-res) :invalid-encrypted-entity-envelope)] (fnil inc 0)))))
                                           (let [path (:path desc)
                                                 prev-desc (when path (get-in s [:entity-descriptors path]))
                                                 req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                       (get-in s [:config :require-pqc-identity?])
                                                                       (:require-pqc-identity? state)
                                                                       (get-in state [:config :require-pqc-identity?])))
                                                 v-res (circle/verify-entity-descriptor
                                                        desc
                                                        {:network-uri net-u
                                                         :network-genesis-cid gen-c
                                                         :prev-descriptor prev-desc
                                                         :advisory-twin-pubkeys twins
                                                         :require-pqc-identity? req-pqc?})]
                                             (if (:ok? v-res)
                                               (assoc-in s [:entity-descriptors path] (assoc desc :cid (:cid v-res)))
                                               (-> s
                                                   (update :failed-receipts-count (fnil inc 0))
                                                   (update-in [:diagnostics (or (:error v-res) :invalid-entity-descriptor)] (fnil inc 0)))))))

                                       :dissolve-circle
                                       (let [req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                   (get-in s [:config :require-pqc-identity?])
                                                                   (:require-pqc-identity? state)
                                                                   (get-in state [:config :require-pqc-identity?])))
                                             d-res (circle/dissolve-circle
                                                    s
                                                    r
                                                    {:advisory-twin-pubkeys (or (:advisory-twin-pubkeys s) (:advisory-twin-pubkeys state))
                                                     :require-pqc-identity? req-pqc?})]
                                         (if (:ok? d-res)
                                           (:state d-res)
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics (or (:error d-res) :dissolve-circle-rejected)] (fnil inc 0)))))

                                       :initiate-recovery
                                       (let [path (:path r)
                                             desc (get-in s [:entity-descriptors path])
                                             req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                   (get-in s [:config :require-pqc-identity?])
                                                                   (:require-pqc-identity? state)
                                                                   (get-in state [:config :require-pqc-identity?])))
                                             i-res (when desc
                                                     (circle/initiate-recovery desc (assoc r :current-epoch b-epoch
                                                                                           :require-pqc-identity? req-pqc?)))]
                                         (if (and i-res (:ok? i-res))
                                           (assoc-in s [:pending-recoveries path] (:pending-recovery i-res))
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics (or (:error i-res) :initiate-recovery-rejected)] (fnil inc 0)))))

                                       :cancel-recovery
                                       (let [path (:path r)
                                             desc (get-in s [:entity-descriptors path])
                                             pending (get-in s [:pending-recoveries path])
                                             req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                   (get-in s [:config :require-pqc-identity?])
                                                                   (:require-pqc-identity? state)
                                                                   (get-in state [:config :require-pqc-identity?])))
                                             c-res (when (and desc pending)
                                                     (circle/cancel-recovery
                                                      desc
                                                      pending
                                                      {:owner-signatures (:owner-signatures r)
                                                       :advisory-twin-pubkeys (or (:advisory-twin-pubkeys s) (:advisory-twin-pubkeys state))
                                                       :require-pqc-identity? req-pqc?}))]
                                         (if (and c-res (:ok? c-res))
                                           (assoc-in s [:pending-recoveries path] (:pending-recovery c-res))
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics (or (:error c-res) :unauthorized-recovery-cancel)] (fnil inc 0)))))

                                       :register-advisory-twin
                                       (let [pk (circle/normalize-spki-pubkey (:pubkey r))]
                                         (if pk
                                           (update s :advisory-twin-pubkeys #(circle/register-advisory-twin % pk))
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics :invalid-advisory-twin-pubkey] (fnil inc 0)))))

                                       :rotate-validator-set
                                       (let [desc (:descriptor r)
                                             root-ms (or (:root-owner-multisig s)
                                                         (get-in s [:config :root-owner-multisig])
                                                         (get-in state [:config :root-owner-multisig]))
                                             lead (long (or (get-in s [:config :validator-activation-lead-epochs])
                                                            (get-in state [:config :validator-activation-lead-epochs])
                                                            6))
                                             net-u (or (:network-uri s) (get-in s [:config :network-uri]) (get-in state [:config :network-uri]) "devnet.bitecho.org")
                                             req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                   (get-in s [:config :require-pqc-identity?])
                                                                   (:require-pqc-identity? state)
                                                                   (get-in state [:config :require-pqc-identity?])))
                                             v-res (circle/verify-validator-set-descriptor
                                                    desc
                                                    {:root-owner-multisig root-ms
                                                     :network-uri net-u
                                                     :network-genesis-cid (or (:network-genesis-cid s) (get-in s [:config :network-genesis-cid]) (get-in state [:config :network-genesis-cid]))
                                                     :advisory-twin-pubkeys (or (:advisory-twin-pubkeys s) (:advisory-twin-pubkeys state))
                                                     :lead-epochs lead
                                                     :require-pqc-identity? req-pqc?})]
                                         (if (:ok? v-res)
                                           (let [ep-eff (:epoch-effective v-res)
                                                 comm (:committee v-res)
                                                 entry {:committee comm
                                                        :quorum-threshold (:quorum-threshold v-res)
                                                        :descriptor-cid (:cid v-res)}
                                                 ;; F11: Mirror finalized rotation to "root/validators" pointer record + epoch-anchored Merkle root
                                                 mirror {:pointer/subnet net-u
                                                         :pointer/path "root/validators"
                                                         :pointer/target (:cid v-res)
                                                         :epoch-effective ep-eff
                                                         :committee comm
                                                         :supply-merkle-root (data/compute-merkle-root s net-u {:anchor-epoch b-epoch})}
                                                 s1 (-> s
                                                        (assoc-in [:validator-set-history ep-eff] entry)
                                                        (assoc :validator-set-mirror mirror))]
                                             (if (<= ep-eff b-epoch)
                                               (:state (promote-active-validators s1 b-epoch))
                                               s1))
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics (or (:error v-res) :invalid-validator-rotation)] (fnil inc 0)))))

                                       :cold-root-recovery
                                       (let [bundle (:bundle r)
                                             root-ms (or (:root-owner-multisig s)
                                                         (get-in s [:config :root-owner-multisig])
                                                         (get-in state [:config :root-owner-multisig]))
                                             req-pqc? (boolean (or (:require-pqc-identity? s)
                                                                   (get-in s [:config :require-pqc-identity?])
                                                                   (:require-pqc-identity? state)
                                                                   (get-in state [:config :require-pqc-identity?])))
                                             rec-res (circle/apply-cold-root-recovery
                                                      s
                                                      bundle
                                                      {:root-owner-multisig root-ms
                                                       :network-uri (or (:network-uri s) (get-in s [:config :network-uri]) (get-in state [:config :network-uri]))
                                                       :network-genesis-cid (or (:network-genesis-cid s) (get-in s [:config :network-genesis-cid]) (get-in state [:config :network-genesis-cid]))
                                                       :advisory-twin-pubkeys (or (:advisory-twin-pubkeys s) (:advisory-twin-pubkeys state))
                                                       :require-pqc-identity? req-pqc?})]
                                         (if (:ok? rec-res)
                                           (:state rec-res)
                                           (-> s
                                               (update :failed-receipts-count (fnil inc 0))
                                               (update-in [:diagnostics (or (:error rec-res) :invalid-cold-root-recovery)] (fnil inc 0)))))

                                       :reconfigure-membership
                                       (if (and (verify-reconfigure-membership? s r)
                                                (<= (long (:effective-epoch r)) b-epoch))
                                         (let [new-vals (vec (sort (map #(if (keyword? %) (name %) (str %)) (:validators r))))
                                               new-mesh (canonical-membership-mesh (:mesh-nodes r))
                                               active-peer-set (set/union (set new-vals) (set (keys new-mesh)))
                                               merged-peers (merge (or (:peers-map s) {})
                                                                   (into {}
                                                                         (map (fn [[k v]]
                                                                                [(if (keyword? k) (name k) (str k))
                                                                                 (cond
                                                                                   (fressian/bytes? v) v
                                                                                   (string? v) (fressian/hex->bytes v)
                                                                                   :else (to-byte-array v))])
                                                                              (or (:new-peers-map r) {}))))
                                               auto-peers (reduce (fn [m pk]
                                                                    (if (contains? m pk)
                                                                      m
                                                                      (if (and (string? pk)
                                                                               (or (= 64 (count pk)) (= 88 (count pk)))
                                                                               (re-matches #"^[0-9a-fA-F]+$" pk))
                                                                        (assoc m pk (fressian/hex->bytes pk))
                                                                        m)))
                                                                  merged-peers
                                                                  active-peer-set)
                                               next-peers-map (select-keys auto-peers active-peer-set)]
                                           (-> s
                                               (assoc :validators new-vals
                                                      :mesh-nodes new-mesh
                                                      :peers-map next-peers-map)
                                               (assoc-in [:config :validators] new-vals)
                                               (assoc-in [:config :mesh-nodes] new-mesh)
                                               (assoc-in [:config :peers-map] next-peers-map)
                                               (merge-validator-keys (:validator-keys r))
                                               (update-in [:diagnostics :membership-reconfigured] (fnil inc 0))))
                                         (update s :failed-receipts-count (fnil inc 0)))

                                       :principal-rotate
                                       (let [rot-res (apply-principal-rotation s (:record r))]
                                         (if (:ok? rot-res)
                                           (:state rot-res)
                                           (update (:state rot-res) :failed-receipts-count (fnil inc 0))))

                                       :config-pointer-stage
                                       (let [stg-res (deploy/stage-config-pointer s (:pointer r) {:bft? true :block-epoch b-epoch})]
                                         (if (:ok? stg-res)
                                           (:state stg-res)
                                           (update (:state stg-res) :failed-receipts-count (fnil inc 0))))

                                       (-> s
                                           (update :failed-receipts-count (fnil inc 0))
                                           (update-in [:diagnostics :unknown-receipt-type] (fnil inc 0))))
                                     [next-exec next-exec-ord] (fifo-track (:executed-receipt-ids s-effect)
                                                                           (:executed-receipt-order s-effect)
                                                                           rid
                                                                           max-tracked)
                                     [next-known next-known-ord] (fifo-track (:known-receipt-ids s-effect)
                                                                             (:known-receipt-order s-effect)
                                                                             rid
                                                                             max-tracked)
                                     rec-ep (long (or (when (integer? (:epoch r)) (:epoch r))
                                                      closing-ep))]
                                 (-> s-effect
                                     (assoc :executed-receipt-ids next-exec
                                            :executed-receipt-order next-exec-ord
                                            :known-receipt-ids next-known
                                            :known-receipt-order next-known-ord)
                                     (assoc-in [:receipt-epochs rid] rec-ep)
                                     (update-in [:executed-receipts-by-epoch closing-ep] (fnil conj #{}) rid))))))
                         st-skipped
                         (let [reconfig-rcpts (filter #(= :reconfigure-membership (:type %)) receipts)
                               lock-rcpts (filter #(= :lock-intent (:type %)) receipts)
                               other-rcpts (remove #(contains? #{:reconfigure-membership :lock-intent} (:type %)) receipts)]
                           (concat reconfig-rcpts lock-rcpts other-rcpts)))
             st-pruned-epochs (update st-applied :executed-receipts-by-epoch
                                      (fn [m]
                                        (into {} (filter (fn [[ep _]] (>= (long ep) (- closing-ep 65))) m))))
             exec-rids (or (:executed-receipt-ids st-pruned-epochs) #{})
             keep-pending-receipt? (fn [r]
                                     (let [rid (:receipt-id r)
                                           r-ep (:epoch r)
                                           stale? (and (integer? r-ep)
                                                       (> (- (long closing-ep) (long r-ep)) max-receipt-age-epochs))]
                                       (and (not (contains? exec-rids rid))
                                            (not stale?))))
             st-clean (assoc st-pruned-epochs
                             :pending-receipts (filterv keep-pending-receipt?
                                                        (or (:pending-receipts st-pruned-epochs) []))
                             :mempool (filterv #(if (and (map? %) (:receipt-id %))
                                                  (keep-pending-receipt? %)
                                                  true)
                                               (or (:mempool st-pruned-epochs) [])))
             st-advanced (if (> b-epoch last-exec)
                           (let [st-settled (apply-epoch-voucher-settlement st-clean closing-ep)
                                 st-cfg (:state (deploy/apply-finalized-epoch-configs st-settled b-epoch))
                                 st-treasury (apply-epoch-treasury-boundary st-cfg b-epoch)
                                 st-pruned (prune-treasury-epoch-state st-treasury b-epoch (:config st-treasury))
                                 st-promoted (:state (promote-active-validators st-pruned b-epoch))]
                             (assoc st-promoted :last-executed-finalized-epoch b-epoch))
                           st-clean)
             [next-blocks next-blocks-ord] (fifo-track (:executed-finalized-blocks st-advanced)
                                                       (:executed-finalized-blocks-order st-advanced)
                                                       b-hash
                                                       max-tracked)]
         (-> st-advanced
             (streamlet/record-block-depth b-hash)
             (streamlet/record-executed-root-depths [b-hash])
             (assoc :executed-finalized-blocks next-blocks
                    :executed-finalized-blocks-order next-blocks-ord))))
     state
     unexecuted-blocks)))

(defn- check-contagion-delivery
  "Checks if D-hat is reached, transitioning to delivered and calling on-deliver."
  [state message-id delivery-votes D-hat]
  (if (and (>= delivery-votes D-hat)
           (not (contains? (:delivered-set state) message-id)))
    (let [state-delivered (update state :delivered-set (fnil conj #{}) message-id)
          message (get (:messages state) message-id)]
      (if message
        (handle-event state-delivered
                      {:type :on-deliver
                       :payload (:payload message)
                       :message-id message-id})
        {:state state-delivered :commands []}))
    {:state state :commands []}))

(defn- handle-receive-contagion-ready
  "Handles an incoming Contagion Ready message.
   Validates control frame signature before recording vote.
   Uses integer vote counters instead of set intersection for threshold checks.
   If R-hat is reached, transitions to Ready and broadcasts Contagion Ready.
   If D-hat is reached, transitions to Delivered and emits :on-deliver."
  [state event]
  (let [cfg (:config state)
        require-signed? (get cfg :require-signed-control-frames true)
        valid-frame? (sieve/validate-control-frame event :contagion-ready require-signed?)]
    (if-not valid-frame?
      {:state state :commands []}
      (let [ready-sample (:global-ready-sample state)
            delivery-sample (:global-delivery-sample state)
            R-hat (effective-sample-threshold (:ready-sample-size cfg 10)
                                              (:ready-threshold cfg 3)
                                              (count ready-sample))
            D-hat (effective-sample-threshold (:delivery-sample-size cfg 10)
                                              (:delivery-threshold cfg 8)
                                              (count delivery-sample))
            sender (:sender event)
            message-id (:message-id event)
            received-readies (get (:received-readies state) message-id #{})
            in-ready? (contains? ready-sample sender)
            in-delivery? (contains? delivery-sample sender)]
        (if (and (not (contains? received-readies sender))
                 (or in-ready? in-delivery?))
          (let [current-epoch (or (:epoch state) 0)
                new-readies (conj received-readies sender)
                new-r-votes (cond-> (get-in state [:ready-vote-counts message-id] 0)
                              in-ready? inc)
                new-d-votes (cond-> (get-in state [:delivery-vote-counts message-id] 0)
                              in-delivery? inc)
                state-with-ready (-> state
                                     (assoc-in [:received-readies message-id] new-readies)
                                     (assoc-in [:ready-vote-counts message-id] new-r-votes)
                                     (assoc-in [:delivery-vote-counts message-id] new-d-votes)
                                     (assoc-in [:epoch-to-message-roles current-epoch message-id] :ready))
                ready-res (if (>= new-r-votes R-hat)
                            (transition-to-ready state-with-ready message-id)
                            {:state state-with-ready :commands []})
                delivery-res (check-contagion-delivery (:state ready-res) message-id new-d-votes D-hat)]
            {:state (:state delivery-res)
             :commands (into (:commands ready-res) (:commands delivery-res))})
          {:state state :commands []})))))

(defn- handle-on-deliver
  "Handles the internal delivery event, updating the ledger with the payload and emitting an app-event."
  [state event]
  (let [p (or (:payload event) (when (:transfer event) (fressian/encode-canonical {:transfer (into {} (:transfer event))})))
        payload-bytes (to-byte-array p)
        message-id (:message-id event)
        event-sender (:sender event)
        payload-data (thaw-payload-data payload-bytes)
        raw-transfer (or (:transfer event)
                         (when (and (map? payload-data) (:transfer payload-data))
                           (:transfer payload-data)))
        transfer-map (when raw-transfer
                       (let [m (if (tagged-literal? raw-transfer)
                                 (:form raw-transfer)
                                 (into {} raw-transfer))
                             sig (cond
                                   (fressian/bytes? (:signature m)) (:signature m)
                                   (vector? (:signature m)) (to-byte-array (:signature m))
                                   (string? (:signature m)) (if (re-matches #"^[0-9a-fA-F]+$" (:signature m))
                                                              (fressian/hex->bytes (:signature m))
                                                              (fressian/utf8->bytes (:signature m)))
                                   (and (seqable? (:signature m)) (every? number? (:signature m))) (to-byte-array (:signature m))
                                   :else empty-bytes)]
                         (assoc m :signature sig)))
        replay? (or (foreign-network-replay? state payload-data)
                    (foreign-network-replay? state transfer-map))
        replay-cmd {:type :diagnose
                    :effect :diagnose
                    :reason :network-replay-rejected
                    :expected-network-uri (state-network-uri state)
                    :actual-network-uri (or (:network-uri transfer-map) (:network-uri payload-data))}]
    (if (consensus-mode? state)
      (let [transfer (when (and (not replay?) transfer-map) (account/map->Transfer transfer-map))
            sender (when transfer (:sender transfer))
            sender-authorized? (or (nil? event-sender)
                                   (= sender event-sender)
                                   (= sender (resolve-ledger-id state event-sender)))
            proj-ledger (projected-ledger state)
            sender-state (when (and sender proj-ledger) (get proj-ledger sender))
            valid-transfer? (and transfer
                                 sender-authorized?
                                 sender-state
                                 (account/validate-transfer sender-state transfer (transfer-validation-opts state))
                                 (>= (spendable-balance state sender) (long (or (:amount transfer) 0))))
            staged-transfer (when valid-transfer?
                              (let [rid (str "transfer:" (or (account/transfer-hash transfer)
                                                             message-id
                                                             (basalt/bytes->hex (crypto/sha256 payload-bytes))))]
                                (stage-receipt state {:receipt-id rid
                                                      :type :transfer
                                                      :sender sender
                                                      :seq (:seq transfer)
                                                      :amount (:amount transfer)
                                                      :payload-bytes (mapv long payload-bytes)})))
            state-staged (cond
                           replay? (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
                           (and staged-transfer (:ok? staged-transfer)) (:state staged-transfer)
                           :else state)
            gossip-cmds (if staged-transfer
                          (receipt-gossip-commands state staged-transfer)
                          [])]
        {:state state-staged
         :commands (cond-> [{:type :app-event :event-name :on-deliver
                             :payload (:payload event) :message-id message-id}]
                     replay? (conj replay-cmd)
                     (seq gossip-cmds) (into gossip-cmds))})
      (let [sender-authorized? (or (nil? event-sender)
                                   (= (:sender transfer-map) event-sender))
            state-with-applied-ledger (cond
                                        replay? (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
                                        sender-authorized? (apply-payload-to-ledger state payload-bytes)
                                        :else state)]
        {:state state-with-applied-ledger
         :commands (cond-> [{:type :app-event :event-name :on-deliver
                             :payload (:payload event) :message-id message-id}]
                     replay? (conj replay-cmd))}))))

(defn- handle-signaling-burn
  "Handles a direct signaling burn event, deducting burn from the sender's account
   and incrementing the epoch's burn accumulator."
  [state event]
  (let [econ-enabled? (get-in state [:config :economy-enabled?] (get state :economy-enabled? true))
        floor (burn/effective-signaling-burn-floor state)
        sender (:sender event)
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
        burn-amt (or (:burn event) (:burn-amount event) floor)]
    (if (and (not econ-enabled?) (zero? (or burn-amt 0)))
      {:state state :commands []}
      (if (consensus-mode? state)
        (let [sender-acct (when sender-hex (get-in state [:ledger sender-hex]))]
          (if (and sender-hex
                   sender-acct
                   (number? burn-amt)
                   (>= burn-amt floor)
                   (>= (spendable-balance state sender-hex) burn-amt))
            (let [rid (or (:receipt-id event)
                          (str "burn:" sender-hex ":" (or (:epoch state) 0) ":" (:receipt-seq state 0)))
                  staged (stage-receipt state {:receipt-id rid :type :burn :sender sender-hex :amount burn-amt})]
              (if (:ok? staged)
                {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                {:state state :commands []}))
            {:state state :commands []}))
        (let [ledger (or (:ledger state) {})
              res (when (and sender-hex
                             (number? burn-amt)
                             (>= burn-amt floor))
                    (burn/deduct-signaling-burn ledger sender-hex burn-amt))]
          (if res
            (let [current-epoch (or (:epoch state) 0)]
              {:state (-> state
                          (assoc :ledger (:ledger res))
                          (update-in [:epoch-burns current-epoch] (fnil + 0) (:burn-amount res)))
               :commands []})
            {:state state :commands []}))))))

(defn- handle-epoch-mint
  "Handles an authorized epoch mint event, applying demand-gated mint allocations."
  [state event]
  (let [new-state (treasury/apply-epoch-mint state event)]
    {:state new-state :commands []}))

(defn- derive-authoritative-roles
  "Derives authoritative message-role entries for dispute reconciliation.
   For each message ID in local-frozen-ids or local-frozen-roles-map, looks up
   the role in local-frozen-roles-map, defaulting to :gossip if unmapped."
  [local-frozen-ids local-frozen-roles-map]
  (let [candidate-ids (set/union (set local-frozen-ids) (set (keys local-frozen-roles-map)))]
    (attestation/canonicalize-message-roles
     (reduce (fn [acc mid]
               (conj acc [mid (get local-frozen-roles-map mid :gossip)]))
             []
             candidate-ids))))

(defn- resolve-counterparty-frozen-ids
  "Resolves counterparty frozen message IDs for transcript submission.
   Enforces cryptographic verification of :counterparty-frozen-log.
   Rejects submission if unauthenticated counterparty IDs are provided,
   or if the signed log is invalid / mismatched.
   Returns {:ok? true :ids ids} or {:ok? false}."
  [event transcript state]
  (let [has-raw? (or (contains? event :counterparty-frozen-ids)
                     (contains? event :peer-frozen-ids))
        epoch (:epoch transcript)
        node-pub (:node-pubkey state)
        pa (:peer-a transcript)
        pb (:peer-b transcript)
        expected-cp (if (= node-pub pb) pa pb)
        cp-log (or (:counterparty-frozen-log event)
                   (:peer-frozen-log event)
                   (get-in state [:peer-frozen-logs [epoch expected-cp]]))]
    (cond
      (and has-raw? (nil? cp-log))
      {:ok? false}

      (some? cp-log)
      (if (and (attestation/verify-frozen-log cp-log)
               (= epoch (:epoch cp-log))
               (if (contains? #{pa pb} node-pub)
                 (= expected-cp (:peer cp-log))
                 (contains? #{pa pb} (:peer cp-log))))
        {:ok? true :ids (set (:frozen-ids cp-log))}
        {:ok? false})

      :else
      {:ok? true :ids (or (get-in state [:frozen-epoch-messages epoch])
                          (get-in state [:epoch-to-messages epoch])
                          #{})})))

(defn- handle-submit-transcript
  "Handles bilateral transcript submission and dispute resolution.
   Evaluates the transcript against the frozen epoch message set,
   stages consensus receipt or updates standalone state and mesh weights."
  [state event]
  (let [raw (or (:transcript event) (:payload event) event)
        transcript (if (record? raw)
                     raw
                     (try (attestation/map->EpochTranscript raw) (catch #?(:clj Exception :cljs :default) _ nil)))
        event-sender (:sender event)
        sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
        pa (when transcript (:peer-a transcript))
        pb (when transcript (:peer-b transcript))]
    (if-not (and transcript
                 (string? pa)
                 (string? pb)
                 (not= pa pb)
                 (seq (:message-roles transcript))
                 (or (nil? sender-hex) (contains? #{pa pb} sender-hex)))
      {:state state :commands []}
      (let [resolved-cp (resolve-counterparty-frozen-ids event transcript state)]
        (if-not (:ok? resolved-cp)
          {:state state :commands []}
          (let [epoch (:epoch transcript)
                local-frozen-ids (or (get-in state [:frozen-epoch-messages epoch])
                                     (get-in state [:epoch-to-messages epoch])
                                     #{})
                node-pub (:node-pubkey state)
                local-is-party? (contains? #{pa pb} node-pub)
                dispute-res (if (and (attestation/mutually-signed? transcript)
                                     (or (empty? local-frozen-ids) (not local-is-party?)))
                              {:status :settled :credit #{pa pb} :strike nil}
                              (let [counterparty-frozen-ids (:ids resolved-cp)
                                    local-frozen-roles-map (or (get-in state [:frozen-epoch-message-roles epoch])
                                                               (get-in state [:epoch-to-message-roles epoch])
                                                               {})
                                    auth-roles (derive-authoritative-roles local-frozen-ids local-frozen-roles-map)
                                    frozen-log-roles (attestation/reconcile-message-roles
                                                      local-frozen-ids
                                                      counterparty-frozen-ids
                                                      auth-roles)]
                                (attestation/evaluate-transcript-dispute transcript frozen-log-roles)))
                p1 (first (sort [pa pb]))
                p2 (second (sort [pa pb]))
                pair-tuple [epoch p1 p2]]
            (if (contains? (or (:settled-transcript-pairs state) #{}) pair-tuple)
              {:state state :commands []}
              (case (:status dispute-res)
                (:settled :half-signed-fault)
                (if (consensus-mode? state)
                  (let [rid (str "transcript:" epoch ":" p1 ":" p2 ":" (:digest transcript))
                        expected-cp (if (= node-pub pb) pa pb)
                        cp-log (or (:counterparty-frozen-log event)
                                   (:peer-frozen-log event)
                                   (get-in state [:peer-frozen-logs [epoch expected-cp]]))
                        prover-log (or (:prover-frozen-log event)
                                       (when-let [priv (or (:node-private-key state) (get-in state [:keypair :private]))]
                                         (when (and (= node-pub pa) (seq local-frozen-ids))
                                           (attestation/sign-frozen-log epoch node-pub local-frozen-ids priv))))
                        rcpt {:receipt-id rid
                              :type :transcript
                              :epoch epoch
                              :peer-a pa
                              :peer-b pb
                              :transcript (into {} transcript)
                              :counterparty-frozen-log cp-log
                              :prover-frozen-log prover-log}
                        staged (stage-receipt state rcpt)]
                    (if (:ok? staged)
                      {:state (:state staged) :commands []}
                      {:state state :commands []}))
                  (let [strike-peer (:strike dispute-res)
                        s1 (if strike-peer
                             (update-in state [:fault-strikes strike-peer] (fnil inc 0))
                             state)
                        s2 (update s1 :settled-transcript-pairs (fnil conj #{}) pair-tuple)
                        credited (:credit dispute-res)
                        role-cnt (count (:message-roles transcript))
                        s3 (update-attested-mesh-weights s2 epoch credited role-cnt)]
                    {:state s3 :commands []}))
                {:state state :commands []}))))))))

(defn- handle-receive-transcript-sig
  "Handles incoming peer transcript signature or cosignature requests."
  [state event]
  (let [sender (:sender event)
        raw-tx (:transcript event)
        ep (long (or (:epoch event)
                     (when (map? raw-tx) (:epoch raw-tx))
                     0))
        cp-log (or (:frozen-log event) (:peer-frozen-log event))
        my-pub (:node-pubkey state)
        my-priv (or (:node-private-key state) (get-in state [:keypair :private]))
        known-peers (let [pm (:peers-map state)
                          mn (or (:mesh-nodes state) (get-in state [:config :mesh-nodes]))]
                      (set/union (when (seq pm) (set (keys pm)))
                                 (cond
                                   (map? mn) (set (keys mn))
                                   (coll? mn) (set mn)
                                   :else #{})))
        sender-valid? (or (empty? known-peers)
                          (contains? known-peers sender))
        tx-valid-map? (map? raw-tx)
        cp-log-valid? (if cp-log
                        (boolean
                         (and (attestation/verify-frozen-log cp-log)
                              (= ep (:epoch cp-log))
                              (= sender (:peer cp-log))))
                        true)]
    (if-not (and sender-valid? tx-valid-map? cp-log-valid?)
      {:state state :commands []}
      (let [state-with-log (if cp-log
                             (assoc-in state [:peer-frozen-logs [ep sender]] cp-log)
                             state)
            tx (if (record? raw-tx)
                 raw-tx
                 (try (attestation/map->EpochTranscript raw-tx) (catch #?(:clj Exception :cljs :default) _ nil)))
            pa (when tx (:peer-a tx))
            pb (when tx (:peer-b tx))]
        (if-not (and tx
                     (string? pa)
                     (string? pb)
                     (not= pa pb)
                     (seq (:message-roles tx)))
          {:state state-with-log :commands []}
          (cond
            ;; Case 1: Mutually-signed transcript involving my-pub and sender
            (and (attestation/mutually-signed? tx)
                 (contains? #{(:peer-a tx) (:peer-b tx)} my-pub)
                 (contains? #{(:peer-a tx) (:peer-b tx)} sender))
            (handle-submit-transcript state-with-log
                                      {:type :submit-transcript
                                       :transcript tx
                                       :counterparty-frozen-log (get-in state-with-log [:peer-frozen-logs [ep sender]])})

            ;; Case 2: Half-signed transcript from sender to my-pub
            (and (attestation/half-signed? tx)
                 (= (:peer-a tx) sender)
                 (= (:peer-b tx) my-pub)
                 (some? my-priv))
            (let [local-frozen-ids (or (get-in state-with-log [:frozen-epoch-messages ep])
                                       (get-in state-with-log [:epoch-to-messages ep])
                                       #{})
                  local-roles-map (or (get-in state-with-log [:frozen-epoch-message-roles ep])
                                      (get-in state-with-log [:epoch-to-message-roles ep])
                                      {})
                  auth-roles (derive-authoritative-roles local-frozen-ids local-roles-map)
                  cp-ids (if-let [l (get-in state-with-log [:peer-frozen-logs [ep sender]])]
                           (set (:frozen-ids l))
                           local-frozen-ids)
                  reconciled-roles (attestation/reconcile-message-roles local-frozen-ids cp-ids auth-roles)]
              (cond
                (and (seq reconciled-roles)
                     (attestation/verify-transcript-against-log tx reconciled-roles))
                (let [cosigned (attestation/cosign-transcript tx my-priv)
                      sub-res (handle-submit-transcript state-with-log
                                                        {:type :submit-transcript
                                                         :transcript cosigned
                                                         :counterparty-frozen-log (get-in state-with-log [:peer-frozen-logs [ep sender]])})
                      reply-cmd {:type :send-transcript-sig
                                 :target sender
                                 :epoch ep
                                 :transcript (into {} cosigned)}]
                  {:state (:state sub-res)
                   :commands (conj (vec (:commands sub-res)) reply-cmd)})

                (and (seq reconciled-roles)
                     (not (:reconciled? event))
                     (some? (get-in state-with-log [:peer-frozen-logs [ep sender]])))
                (let [reconciled-half (attestation/create-transcript ep my-pub sender reconciled-roles my-priv)
                      my-log (attestation/sign-frozen-log ep my-pub local-frozen-ids my-priv)
                      reply-cmd {:type :send-transcript-sig
                                 :target sender
                                 :epoch ep
                                 :transcript (into {} reconciled-half)
                                 :frozen-log my-log
                                 :reconciled? true}]
                  {:state state-with-log
                   :commands [reply-cmd]})

                :else
                {:state state-with-log :commands []}))

            :else
            {:state state-with-log :commands []}))))))

(defn- handle-register-home-set
  "Registers a home set of nodes for Callee B for an epoch.
   Enforces fixed price p_B per (callee, epoch): mid-epoch re-registration
   at a different price is rejected unless targeting a new epoch."
  [state event]
  (let [callee (:callee event)
        event-sender (:sender event)
        sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
        callee-hex (when callee (if (string? callee) callee (basalt/bytes->hex callee)))]
    (if-not (or (nil? sender-hex)
                (= callee-hex sender-hex)
                (principal/principal-equal? callee-hex sender-hex (:rotation-registry state)))
      {:state state :commands []}
      (let [current-epoch (or (:epoch event) (:epoch state) 0)
            raw-candidates (or (:candidates event) [])
            candidates (mapv (fn [c] (if (contains? c :node-id) (assoc c :node-id (rendezvous/normalize-home-node (:node-id c))) c)) raw-candidates)
            p-b (or (:price event) (:p-b event) 0)
            p-b-max (or (:price-max event) (:p-b-max event) p-b)
            tuple [callee current-epoch]
            existing (get-in state [:home-sets tuple])]
        (if (and existing (some? (:price existing)) (not= (:price existing) p-b))
          {:state state :commands []}
          (let [reg-result (rendezvous/register-home-set candidates p-b p-b-max)]
            (if (consensus-mode? state)
              (let [rid (str "home-set:" callee ":" current-epoch)
                    staged (stage-receipt state
                                          {:receipt-id rid
                                           :type :register-home-set
                                           :callee callee
                                           :epoch current-epoch
                                           :candidates candidates
                                           :price p-b
                                           :price-max p-b-max})]
                (if (:ok? staged)
                  {:state (assoc-in (:state staged) [:home-sets tuple] reg-result)
                   :commands (receipt-gossip-commands state staged)}
                  {:state state
                   :commands []}))
              {:state (assoc-in state [:home-sets tuple] reg-result)
               :commands []})))))))

(defn- pending-tuple-voucher-debit
  "Returns the maximum cumulative debit already staged in :pending-receipts for a given [callee home-node epoch] tuple."
  [state tuple]
  (let [[callee home-node epoch] tuple
        norm-tuple [callee (rendezvous/normalize-home-node home-node) epoch]]
    (reduce (fn [mx r]
              (if (and (= (:type r) :voucher)
                       (= [(:callee r) (rendezvous/normalize-home-node (:home-node r)) (:epoch r)] norm-tuple))
                (max mx (long (or (:cumulative-debit r) 0)))
                mx))
            0
            (or (:pending-receipts state) []))))

(defn- pending-tuple-voucher-seq
  "Returns the maximum sequence number already staged in :pending-receipts for a given [callee home-node epoch] tuple."
  [state tuple]
  (let [[callee home-node epoch] tuple
        norm-tuple [callee (rendezvous/normalize-home-node home-node) epoch]]
    (reduce (fn [mx r]
              (if (and (= (:type r) :voucher)
                       (= [(:callee r) (rendezvous/normalize-home-node (:home-node r)) (:epoch r)] norm-tuple))
                (max mx (long (or (:seq r) 0)))
                mx))
            0
            (or (:pending-receipts state) []))))

(defn- handle-receive-offer-header
  "Processes an incoming offer header, validating home set membership and
   sequence monotonicity, and appending the generated DeliveryAck to pending vouchers.
   Rejects offer header if callee is absent from ledger or underfunded for cumulative debit."
  [state event]
  (let [callee (:callee event)
        home-node (rendezvous/normalize-home-node (:home-node event))
        current-epoch (or (:epoch event) (:epoch state) 0)
        home-set (get-in state [:home-sets [callee current-epoch]])
        tuple [callee home-node current-epoch]
        last-seq (get-in state [:voucher-seqs tuple] 0)
        seq-num (:seq event)
        expected-seq (inc last-seq)]
    (if (or (nil? home-set)
            (= :rejected (:status home-set))
            (not (node-in-home-set? home-node home-set))
            (not= seq-num expected-seq))
      {:state state :commands []}
      (let [price (:price home-set)
            cum-debit (* seq-num price)
            callee-bal (if (consensus-mode? state)
                         (+ (spendable-balance state callee)
                            (pending-tuple-voucher-debit state tuple))
                         (or (get-in state [:ledger callee :balance]) 0))]
        (if (< callee-bal cum-debit)
          {:state state :commands []}
          (let [offer-ctx (assoc event
                                 :home-node home-node
                                 :last-seq last-seq
                                 :p-b price
                                 :cumulative-debit cum-debit
                                 :epoch current-epoch)
                res (rendezvous/process-offer-header offer-ctx)]
            (if (= :ok (:status res))
              (let [ack (:delivery-ack res)]
                (if (consensus-mode? state)
                  (let [rid (str "voucher:" callee ":" home-node ":" current-epoch ":" seq-num)
                        staged (stage-receipt state
                                              {:receipt-id rid
                                               :type :voucher
                                               :callee callee
                                               :home-node home-node
                                               :epoch current-epoch
                                               :seq seq-num
                                               :cumulative-debit cum-debit
                                               :ack ack})]
                    (if (:ok? staged)
                      {:state (assoc-in (:state staged) [:voucher-seqs tuple] seq-num)
                       :commands (receipt-gossip-commands state staged)}
                      {:state state
                       :commands []}))
                  {:state (-> state
                              (assoc-in [:voucher-seqs tuple] seq-num)
                              (update :pending-vouchers (fnil conj []) ack))
                   :commands []}))
              {:state state :commands []})))))))

(defn- handle-submit-vouchers
  "Processes an incoming :submit-vouchers event from an agent or node.
   Validates signatures, sequence monotonicity, home-set membership, and balances,
   staging valid vouchers into :pending-receipts (consensus mode) or :pending-vouchers (standalone mode)."
  [state event]
  (let [raw-vouchers (or (:vouchers event) [])
        compacted (->> raw-vouchers
                       (keep (fn [raw]
                               (let [ack (if (record? raw)
                                           raw
                                           (try (rendezvous/map->DeliveryAck raw)
                                                (catch #?(:clj Exception :cljs :default) _ nil)))]
                                 (when (and ack (rendezvous/verify-delivery-ack ack))
                                   (assoc ack :home-node (rendezvous/normalize-home-node (:home-node ack)))))))
                       (group-by (fn [ack] [(:callee ack) (rendezvous/normalize-home-node (:home-node ack)) (long (or (:epoch ack) 0))]))
                       vals
                       (mapv (fn [group] (apply max-key (comp long :seq) group)))
                       (sort-by (juxt (comp long :epoch) (comp str :callee) (comp str rendezvous/normalize-home-node :home-node) (comp long :seq))))
        [final-state gossip-cmds]
        (reduce
         (fn [[curr-st cmds] ack]
           (let [callee (:callee ack)
                 home-node (rendezvous/normalize-home-node (:home-node ack))
                 ack-epoch (long (or (:epoch ack) 0))
                 seq-num (long (or (:seq ack) 0))
                 debit (long (or (:cumulative-debit ack) 0))
                 tuple [callee home-node ack-epoch]
                 last-seq (if (consensus-mode? curr-st)
                            (max (long (get-in curr-st [:voucher-seqs tuple] 0))
                                 (pending-tuple-voucher-seq curr-st tuple))
                            (long (get-in curr-st [:voucher-seqs tuple] 0)))
                 settled? (contains? (or (:settled-voucher-tuples curr-st) #{}) tuple)
                 home-set (get-in curr-st [:home-sets [callee ack-epoch]])
                 home-set-ok? (and (some? home-set)
                                   (not= :rejected (:status home-set))
                                   (node-in-home-set? home-node home-set)
                                   (integer? (:price home-set))
                                   (not (neg? (long (:price home-set))))
                                   (= debit (* seq-num (long (:price home-set)))))
                 balance-ok? (if (consensus-mode? curr-st)
                               (>= (+ (spendable-balance curr-st callee)
                                      (pending-tuple-voucher-debit curr-st tuple))
                                   debit)
                               (>= (or (get-in curr-st [:ledger callee :balance]) 0) debit))
                 valid? (and (string? callee)
                             (some? home-node)
                             (>= ack-epoch 0)
                             (pos? seq-num)
                             (> seq-num last-seq)
                             (pos? debit)
                             (not settled?)
                             home-set-ok?
                             balance-ok?)]
             (if valid?
               (if (consensus-mode? curr-st)
                 (let [rid (str "voucher:" callee ":" home-node ":" ack-epoch ":" seq-num)
                       staged (stage-receipt curr-st
                                             {:receipt-id rid
                                              :type :voucher
                                              :callee callee
                                              :home-node home-node
                                              :epoch ack-epoch
                                              :seq seq-num
                                              :cumulative-debit debit
                                              :ack (into {} ack)})]
                   (if (:ok? staged)
                     [(:state staged) (into cmds (receipt-gossip-commands curr-st staged))]
                     [curr-st cmds]))
                 [(-> curr-st
                      (assoc-in [:voucher-seqs tuple] seq-num)
                      (update :pending-vouchers (fnil conj []) ack))
                  cmds])
               [curr-st cmds])))
         [state []]
         compacted)]
    {:state final-state :commands gossip-cmds}))

(defn- payer-write-authorized?
  "Enforces BIP-032 §2.4 single-authoritative-account write semantics on non-transfer
   ledger-debiting events (`:settle-intent`, `:lock-intent`).
   - Rejects any retired `prev-id` in `(:rotation-registry state)`.
   - When `payer-hex` is a rotated v1 Principal ID (`echp1...`), requires a valid
     ML-DSA-65 `:principal-proof` over the canonical unsigned event bytes (`:context :tx`)
     and verifies `sender-hex` (if present) resolves to `payer-hex`.
   - For unrotated Ed25519 accounts, preserves `(or (nil? sender-hex) (= payer-hex sender-hex))`."
  [state event payer-hex sender-hex]
  (let [rot-reg (:rotation-registry state)
        retired? (boolean (and rot-reg
                               (string? payer-hex)
                               (not (:ok? (principal/check-dual-identity-write rot-reg payer-hex)))))
        v1-payer? (and (string? payer-hex) (string/starts-with? payer-hex "echp1"))]
    (cond
      retired? false
      v1-payer? (let [pproof (or (:principal-proof event) (get event "principal_proof"))
                      sender-matches? (or (nil? sender-hex)
                                          (= payer-hex sender-hex)
                                          (= payer-hex (resolve-ledger-id state sender-hex)))]
                  (if (and sender-matches? (map? pproof))
                    (let [ev-bytes (pqc-receipt-signing-bytes event)
                          dsa-prov (or (:dsa-provider state) (pqc/default-mldsa65-provider))
                          ver (principal/verify-principal-proof payer-hex ev-bytes pproof dsa-prov
                                                                {:context :tx :allow-v0? false})]
                      (true? (:ok? ver)))
                    false))
      :else (or (nil? sender-hex)
                (= payer-hex sender-hex)
                (and (some? (or (:signature event) (get event "signature")))
                     (verify-receipt-sig?
                      (dissoc event :sender :sender-pubkey-bytes :rng :protocol-version :dac)
                      payer-hex))))))

(defn- handle-settle-intent
  "Handles an internal or external request to settle a payment intent with protocol take.
   Accepts {:type :settle-intent :payer payer :receiver receiver :amount amount}.
   Validates payer, receiver, amount (positive integer), and payer balance >= amount.
   Deducts amount from payer, credits (- amount take-amt) to receiver,
   and records take-amt in [:epoch-settlement-takes current-epoch]."
  [state event]
  (let [payer (:payer event)
        receiver (:receiver event)
        amount (:amount event)
        event-sender (:sender event)
        sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
        payer-hex (when payer (if (string? payer) payer (basalt/bytes->hex payer)))
        raw-receiver-hex (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver)))
        receiver-hex (resolve-ledger-id state raw-receiver-hex)]
    (if-not (payer-write-authorized? state event payer-hex sender-hex)
      (let [rot-reg (:rotation-registry state)
            pqc-or-retired? (or (and (string? payer-hex) (string/starts-with? payer-hex "echp1"))
                                (boolean (and rot-reg (string? payer-hex)
                                              (not (:ok? (principal/check-dual-identity-write rot-reg payer-hex))))))]
        (if pqc-or-retired?
          {:state (update-in state [:diagnostics :retired-principal-write-rejected] (fnil inc 0))
           :commands [{:type :diagnose :effect :diagnose :reason :retired-principal-write-rejected :verb :settle-intent :payer payer-hex}]}
          {:state state :commands []}))
      (if (consensus-mode? state)
        (let [payer-id (resolve-ledger-id state payer-hex)
              payer-acct (when payer-hex (get-in state [:ledger payer-hex]))]
          (if (and payer-hex
                   receiver-hex
                   (not= payer-hex receiver-hex)
                   (not= payer-id receiver-hex)
                   (integer? amount)
                   (pos? amount)
                   payer-acct
                   (>= (spendable-balance state payer-hex) amount))
            (let [rid (or (:receipt-id event)
                          (str "intent:" payer-hex ":" receiver-hex ":" amount ":" (or (:epoch state) 0) ":" (:receipt-seq state 0)))
                  pproof (or (:principal-proof event) (get event "principal_proof"))
                  rcpt (cond-> {:receipt-id rid
                                :type :settle-intent
                                :payer payer-hex
                                :receiver (if pproof raw-receiver-hex receiver-hex)
                                :amount amount}
                         (some? (:epoch event)) (assoc :epoch (:epoch event))
                         (map? pproof) (assoc :principal-proof pproof))]
              (if (and (map? pproof) (not (receipt-sig-valid-or-exempt? state rcpt payer-hex)))
                {:state (update-in state [:diagnostics :non-proof-preserving-pqc-receipt] (fnil inc 0))
                 :commands [{:type :diagnose :effect :diagnose :reason :non-proof-preserving-pqc-receipt :verb :settle-intent :payer payer-hex}]}
                (let [staged (stage-receipt state rcpt)]
                  (if (:ok? staged)
                    {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                    {:state state :commands []}))))
            {:state state :commands []}))
        (let [payer-id (resolve-ledger-id state payer-hex)
              payer-acct (when payer-hex (get-in state [:ledger payer-hex]))
              payer-bal (or (:balance payer-acct) 0)]
          (if (and payer-hex
                   receiver-hex
                   (not= payer-hex receiver-hex)
                   (not= payer-id receiver-hex)
                   (integer? amount)
                   (pos? amount)
                   payer-acct
                   (>= payer-bal amount))
            (let [configured-bps (or (:settlement-take-bps state)
                                     (get-in state [:config :settlement-take-bps])
                                     burn/default-settlement-take-bps)
                  take-bps (max 1 configured-bps)
                  take-amt (burn/calculate-settlement-take amount take-bps)
                  net-amt (- amount take-amt)
                  current-epoch (or (:epoch event) (:epoch state) 0)
                  ledger-after-debit (assoc (:ledger state) payer-hex (assoc payer-acct :balance (- payer-bal amount)))
                  receiver-acct (get ledger-after-debit receiver-hex
                                     (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                  new-receiver (assoc receiver-acct :balance (+ (or (:balance receiver-acct) 0) net-amt))
                  new-ledger (assoc ledger-after-debit receiver-hex new-receiver)]
              {:state (-> state
                          (assoc :ledger new-ledger)
                          (update-in [:epoch-settlement-takes current-epoch] (fnil + 0) take-amt))
               :commands []})
            {:state state :commands []}))))))

(defn- handle-lock-intent
  "Handles request to lock funds into deterministic verified-outcome escrow.
   Enforces sender authentication, positive integer amount, valid deliverable-hash or puzzle-hash,
   expires-epoch > created-epoch, optional generalized bounty-id / take-bps bounds, and sufficient payer balance."
  [state event]
  (if-not (and (or (nil? (:epoch event)) (integer? (:epoch event)))
               (or (nil? (:created-epoch event)) (integer? (:created-epoch event)))
               (integer? (:expires-epoch event)))
    {:state state :commands []}
    (let [payer (:payer event)
          receiver (:receiver event)
          amount (:amount event)
          deliverable-hash (:deliverable-hash event)
          puzzle-hash (:puzzle-hash event)
          effective-d-hash (or deliverable-hash puzzle-hash)
          current-epoch (long (if (and (consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                                (:epoch state)
                                (or (:epoch event) (:epoch state) 0)))
          created-epoch (long (or (:created-epoch event) current-epoch))
          expires-epoch (long (:expires-epoch event))
          nonce (str (or (:nonce event) "0"))
          event-sender (:sender event)
          sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
          payer-hex (when payer (if (string? payer) payer (basalt/bytes->hex payer)))
          raw-receiver-hex (when receiver (if (string? receiver) receiver (basalt/bytes->hex receiver)))
          receiver-hex (resolve-ledger-id state raw-receiver-hex)
          bounty-opts (lock-intent-bounty-opts state event)
          escrow-id (or (:escrow-id event)
                        (when (and payer-hex receiver-hex (integer? amount) (pos? amount)
                                   effective-d-hash (escrow/valid-deliverable-hash? effective-d-hash)
                                   (> expires-epoch created-epoch))
                          (escrow/compute-escrow-id payer-hex receiver-hex amount effective-d-hash created-epoch expires-epoch nonce)))
          already-exists? (or (contains? (or (:escrows state) #{}) escrow-id)
                              (contains? (or (:settled-escrow-ids state) #{}) escrow-id))]
      (if-not (payer-write-authorized? state event payer-hex sender-hex)
        (let [rot-reg (:rotation-registry state)
              pqc-or-retired? (or (and (string? payer-hex) (string/starts-with? payer-hex "echp1"))
                                  (boolean (and rot-reg (string? payer-hex)
                                                (not (:ok? (principal/check-dual-identity-write rot-reg payer-hex))))))]
          (if pqc-or-retired?
            {:state (update-in state [:diagnostics :retired-principal-write-rejected] (fnil inc 0))
             :commands [{:type :diagnose :effect :diagnose :reason :retired-principal-write-rejected :verb :lock-intent :payer payer-hex}]}
            {:state state :commands []}))
        (cond
          (not (:ok? bounty-opts))
          {:state (update-in state [:diagnostics :invalid-bounty-escrow-lock] (fnil inc 0))
           :commands [{:type :diagnose
                       :effect :diagnose
                       :reason :invalid-bounty-escrow-lock
                       :error (:error bounty-opts)}]}

          (or (nil? payer-hex) (nil? receiver-hex) (= payer-hex receiver-hex)
              (not (integer? amount)) (not (pos? amount))
              (not (escrow/valid-deliverable-hash? effective-d-hash))
              (<= expires-epoch created-epoch)
              (< created-epoch (- current-epoch 168))
              (> (- expires-epoch created-epoch) 168)
              (nil? escrow-id)
              already-exists?)
          {:state state :commands []}

          (consensus-mode? state)
          (let [payer-acct (get-in state [:ledger payer-hex])]
            (if (and payer-acct (>= (spendable-balance state payer-hex) amount))
              (let [rid (or (:receipt-id event) (str "lock:" escrow-id))
                    pproof (or (:principal-proof event) (get event "principal_proof"))
                    sig (or (:signature event) (get event "signature"))
                    rcpt (cond-> {:receipt-id rid
                                  :type :lock-intent
                                  :escrow-id escrow-id
                                  :payer payer-hex
                                  :receiver (if pproof raw-receiver-hex receiver-hex)
                                  :amount amount
                                  :created-epoch created-epoch
                                  :expires-epoch expires-epoch}
                           deliverable-hash (assoc :deliverable-hash (escrow/normalize-hex deliverable-hash))
                           puzzle-hash (assoc :puzzle-hash (escrow/normalize-hex puzzle-hash))
                           (contains? bounty-opts :bounty-id) (assoc :bounty-id (:bounty-id bounty-opts))
                           (contains? bounty-opts :take-bps) (assoc :take-bps (:take-bps bounty-opts))
                           (some? (:epoch event)) (assoc :epoch (:epoch event))
                           (some? sig) (assoc :signature sig)
                           (map? pproof) (assoc :principal-proof pproof))]
                (if (and (or (map? pproof) (some? sig))
                         (not (receipt-sig-valid-or-exempt? state rcpt payer-hex)))
                  {:state (update-in state [:diagnostics :non-proof-preserving-pqc-receipt] (fnil inc 0))
                   :commands [{:type :diagnose :effect :diagnose :reason :non-proof-preserving-pqc-receipt :verb :lock-intent :payer payer-hex}]}
                  (let [staged (stage-receipt state rcpt)]
                    (if (:ok? staged)
                      {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                      {:state state :commands []}))))
              {:state state :commands []}))

          :else
          (let [payer-acct (get-in state [:ledger payer-hex])
                payer-bal (or (:balance payer-acct) 0)]
            (if (and payer-acct (>= payer-bal amount))
              (let [new-payer (assoc payer-acct :balance (- payer-bal amount))
                    escrow-entry (cond-> {:escrow-id escrow-id
                                          :payer payer-hex
                                          :receiver receiver-hex
                                          :amount amount
                                          :deliverable-hash (escrow/normalize-hex effective-d-hash)
                                          :puzzle-hash (when puzzle-hash (escrow/normalize-hex puzzle-hash))
                                          :created-epoch created-epoch
                                          :expires-epoch expires-epoch
                                          :status :locked}
                                   (contains? bounty-opts :bounty-id)
                                   (assoc :bounty-id (:bounty-id bounty-opts))
                                   (contains? bounty-opts :take-bps)
                                   (assoc :take-bps (:take-bps bounty-opts)))]
                {:state (-> state
                            (assoc-in [:ledger payer-hex] new-payer)
                            (assoc-in [:escrows escrow-id] escrow-entry))
                 :commands []})
              {:state state :commands []})))))))

(defn handle-release-intent
  "Handles request to release escrowed funds upon verified outcome or payer authorization."
  [state event]
  (if-not (or (nil? (:epoch event)) (integer? (:epoch event)))
    {:state state :commands []}
    (let [escrow-id (:escrow-id event)
          pending-lock (some (fn [r]
                               (when (and (= (:type r) :lock-intent)
                                          (= (:escrow-id r) escrow-id))
                                 (cond-> {:escrow-id escrow-id
                                          :payer (:payer r)
                                          :receiver (:receiver r)
                                          :amount (:amount r)
                                          :deliverable-hash (or (:deliverable-hash r) (:puzzle-hash r))
                                          :puzzle-hash (:puzzle-hash r)
                                          :created-epoch (:created-epoch r)
                                          :expires-epoch (:expires-epoch r)
                                          :status :locked}
                                   (contains? r :bounty-id) (assoc :bounty-id (:bounty-id r))
                                   (contains? r :take-bps) (assoc :take-bps (:take-bps r)))))
                             (or (:pending-receipts state) []))
          escrow (or (get-in state [:escrows escrow-id]) pending-lock)
          preimage (:preimage event)
          payer-sig (:payer-signature event)
          puzzle-src (:puzzle-source event)
          raw-solution (:solution event)
          solution (normalize-release-solution raw-solution)
          event-sender (:sender event)
          sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
          current-epoch (long (if (and (consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                                (:epoch state)
                                (or (:epoch event) (:epoch state) 0)))]
      (if-not (and escrow (= :locked (:status escrow)))
        {:state (update-in state [:diagnostics :release-intent-escrow-not-found] (fnil inc 0))
         :commands [{:effect :diagnose :reason :release-intent-escrow-not-found :escrow-id escrow-id}]}
        (let [payer (:payer escrow)
              receiver (:receiver escrow)
              d-hash (:deliverable-hash escrow)
              p-hash (:puzzle-hash escrow)
              expires-epoch (long (or (:expires-epoch escrow) 0))
              raw-amount (:amount escrow)
              amount (if (integer? raw-amount) (long raw-amount) 0)
              configured-bps (or (:settlement-take-bps state)
                                 (get-in state [:config :settlement-take-bps])
                                 burn/default-settlement-take-bps)
              tb-res (resolve-escrow-release-take-bps state escrow configured-bps)
              replay-ok? (release-bounty-replay-safe? escrow event raw-solution)
              htlc-cid (puzzle/standard-htlc-cid)
              custom-puzzle? (and (some? p-hash) (not= p-hash htlc-cid))
              eff-puzzle-src (or puzzle-src
                                 (when (= p-hash htlc-cid)
                                   puzzle/standard-htlc-puzzle-source))
              eff-take-bps (if (:ok? tb-res) (:take-bps tb-res) configured-bps)
              env-ctx (build-release-puzzle-env
                       escrow escrow-id amount payer receiver d-hash p-hash current-epoch eff-take-bps)
              puzzle-res (when (and (:ok? tb-res)
                                    replay-ok?
                                    (pos? amount)
                                    p-hash eff-puzzle-src (some? solution) (<= current-epoch expires-epoch))
                           (puzzle/eval-puzzle eff-puzzle-src solution env-ctx))
              puzzle-auth? (boolean (and puzzle-res (:valid? puzzle-res)))
              payer-id (resolve-ledger-id state payer)
              receiver-id (resolve-ledger-id state receiver)
              sender-id (resolve-ledger-id state sender-hex)
              payer-v1? (and (string? payer-id) (string/starts-with? payer-id "echp1"))
              payer-sig-valid? (and (not custom-puzzle?)
                                    (if payer-v1?
                                      (and (= sender-id payer-id)
                                           (payer-write-authorized? state event payer-id sender-hex))
                                      (or (= sender-hex payer)
                                          (and (string? payer-sig)
                                               (escrow/verify-escrow-release-sig payer escrow-id d-hash payer-sig)))))
              preimage-sig-valid? (and (not custom-puzzle?)
                                       (string? preimage)
                                       (<= current-epoch expires-epoch)
                                       (or (nil? sender-hex) (= sender-id receiver-id) (= sender-id payer-id)))
              payer-auth? (and (:ok? tb-res)
                               replay-ok?
                               (pos? amount)
                               payer-sig-valid?
                               (not puzzle-auth?)
                               (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :payer-authorized} env-ctx)))
              preimage-auth? (and (:ok? tb-res)
                                  replay-ok?
                                  (pos? amount)
                                  preimage-sig-valid?
                                  (not puzzle-auth?)
                                  (not payer-auth?)
                                  (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :preimage :preimage preimage} env-ctx)))]
          (cond
            (not replay-ok?)
            {:state (update-in state [:diagnostics :bounty-escrow-replay-rejected] (fnil inc 0))
             :commands [{:type :diagnose :effect :diagnose :reason :bounty-escrow-replay-rejected :escrow-id escrow-id}]}

            (or (not (:ok? tb-res)) (not (pos? amount)))
            {:state (update-in state [:diagnostics :rejected-release-intents] (fnil inc 0))
             :commands [{:type :diagnose :effect :diagnose :reason (or (:error tb-res) :invalid-escrow-amount) :escrow-id escrow-id}]}

            (not (or payer-auth? preimage-auth? puzzle-auth?))
            {:state (-> state
                        (update-in [:diagnostics :rejected-release-intents] (fnil inc 0))
                        (cond-> (and puzzle-res (not (:valid? puzzle-res)))
                          (assoc-in [:diagnostics :last-puzzle-error] (:error puzzle-res))))
             :commands []}

            (consensus-mode? state)
            (let [pending-receipts (or (:pending-receipts state) [])
                  conflicting? (or (contains? (or (:known-receipt-ids state) #{}) (str "refund:" escrow-id))
                                   (some (fn [r] (and (= (:type r) :refund-intent) (= (:escrow-id r) escrow-id))) pending-receipts))]
              (if conflicting?
                {:state (update-in state [:diagnostics :conflicting-escrow-intent] (fnil inc 0))
                 :commands []}
                (let [rid (or (:receipt-id event) (str "release:" escrow-id))
                      pproof (or (:principal-proof event) (get event "principal_proof"))
                      rcpt (cond-> {:receipt-id rid
                                    :type :release-intent
                                    :escrow-id escrow-id
                                    :sender (if (map? pproof) (resolve-ledger-id state sender-hex) sender-hex)}
                             (contains? event :bounty-id) (assoc :bounty-id (:bounty-id event))
                             (some? preimage) (assoc :preimage preimage)
                             (some? payer-sig) (assoc :payer-signature payer-sig)
                             (some? puzzle-src) (assoc :puzzle-source puzzle-src)
                             (some? solution) (assoc :solution solution)
                             (some? (:epoch event)) (assoc :epoch (:epoch event))
                             (map? pproof) (assoc :principal-proof pproof))]
                  (if (and (map? pproof)
                           (not (receipt-sig-valid-or-exempt? state rcpt (:sender rcpt))))
                    {:state (update-in state [:diagnostics :non-proof-preserving-pqc-receipt] (fnil inc 0))
                     :commands [{:type :diagnose
                                 :effect :diagnose
                                 :reason :non-proof-preserving-pqc-receipt
                                 :verb :release-intent
                                 :sender (:sender rcpt)}]}
                    (let [staged (stage-receipt state rcpt)]
                      (if (:ok? staged)
                        {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                        {:state state :commands []}))))))

            :else
            (if puzzle-auth?
              (let [conditions (:conditions puzzle-res)
                    settled-res (apply-escrow-puzzle-conditions (:ledger state) conditions eff-take-bps)]
                (if-not (:ok? settled-res)
                  (let [err-reason (or (:error settled-res) :escrow-vault-condition-forbidden)]
                    {:state (-> state
                                (update :failed-receipts-count (fnil inc 0))
                                (update-in [:diagnostics err-reason] (fnil inc 0)))
                     :commands [{:type :diagnose
                                 :effect :diagnose
                                 :reason err-reason
                                 :escrow-id escrow-id}]})
                  (let [total-take (:total-take settled-res)
                        total-net (:total-net settled-res)
                        updated-escrow (assoc escrow
                                              :status :released
                                              :settled-epoch current-epoch
                                              :take-amount total-take
                                              :net-amount total-net
                                              :conditions conditions
                                              :settlement-mode :puzzle-verified)
                        max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))
                        [next-settled-ids next-settled-ord] (fifo-track (:settled-escrow-ids state)
                                                                        (:settled-escrow-order state)
                                                                        escrow-id
                                                                        max-tracked)]
                    {:state (-> state
                                (assoc :ledger (:ledger settled-res))
                                (assoc-in [:escrows escrow-id] updated-escrow)
                                (assoc :settled-escrow-ids next-settled-ids
                                       :settled-escrow-order next-settled-ord)
                                (update :total-burned (fnil + 0) total-take)
                                (update-in [:epoch-settlement-takes current-epoch] (fnil + 0) total-take))
                     :commands []})))
              (let [take-amt (escrow/calculate-escrow-settlement-take amount eff-take-bps)
                    net-amt (- amount take-amt)
                    receiver-id (resolve-ledger-id state receiver)
                    receiver-acct (get-in state [:ledger receiver-id]
                                          (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                    new-receiver (assoc receiver-acct :balance (+ (or (:balance receiver-acct) 0) net-amt))
                    updated-escrow (assoc escrow
                                          :status :released
                                          :settled-epoch current-epoch
                                          :take-amount take-amt
                                          :net-amount net-amt
                                          :settlement-mode (if payer-auth? :payer-authorized :preimage-verified))
                    max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))
                    [next-settled-ids next-settled-ord] (fifo-track (:settled-escrow-ids state)
                                                                    (:settled-escrow-order state)
                                                                    escrow-id
                                                                    max-tracked)]
                {:state (-> state
                            (assoc-in [:ledger receiver-id] new-receiver)
                            (assoc-in [:escrows escrow-id] updated-escrow)
                            (assoc :settled-escrow-ids next-settled-ids
                                   :settled-escrow-order next-settled-ord)
                            (update :total-burned (fnil + 0) take-amt)
                            (update-in [:epoch-settlement-takes current-epoch] (fnil + 0) take-amt))
                 :commands []}))))))))

(defn- handle-refund-intent
  "Handles request to refund escrowed funds on timeout or receiver voluntary refund."
  [state event]
  (if-not (or (nil? (:epoch event)) (integer? (:epoch event)))
    {:state state :commands []}
    (let [escrow-id (:escrow-id event)
          escrow (get-in state [:escrows escrow-id])
          event-sender (:sender event)
          sender-hex (when event-sender (if (string? event-sender) event-sender (basalt/bytes->hex event-sender)))
          current-epoch (long (if (and (consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                                (:epoch state)
                                (or (:epoch event) (:epoch state) 0)))]
      (if-not (and escrow (= :locked (:status escrow)))
        {:state state :commands []}
        (let [payer (:payer escrow)
              receiver (:receiver escrow)
              payer-id (resolve-ledger-id state payer)
              receiver-id (resolve-ledger-id state receiver)
              sender-id (resolve-ledger-id state sender-hex)
              expires-epoch (long (or (:expires-epoch escrow) 0))
              amount (long (:amount escrow))
              sender-v1? (and (string? sender-id) (string/starts-with? sender-id "echp1"))
              sender-auth-ok? (if (and sender-v1? (some? sender-hex))
                                (payer-write-authorized? state event sender-id sender-hex)
                                true)
              timeout? (and (> current-epoch expires-epoch)
                            (or (nil? sender-hex)
                                (and (contains? #{payer-id receiver-id} sender-id) sender-auth-ok?)))
              receiver-voluntary? (and (some? sender-hex) (= sender-id receiver-id) sender-auth-ok?)]
          (if-not (or timeout? receiver-voluntary?)
            {:state state :commands []}
            (if (consensus-mode? state)
              (let [pending-receipts (or (:pending-receipts state) [])
                    conflicting? (or (contains? (or (:known-receipt-ids state) #{}) (str "release:" escrow-id))
                                     (some (fn [r] (and (= (:type r) :release-intent) (= (:escrow-id r) escrow-id))) pending-receipts))]
                (if conflicting?
                  {:state (update-in state [:diagnostics :conflicting-escrow-intent] (fnil inc 0))
                   :commands []}
                  (let [rid (or (:receipt-id event) (str "refund:" escrow-id))
                        pproof (or (:principal-proof event) (get event "principal_proof"))
                        rcpt (cond-> {:receipt-id rid
                                      :type :refund-intent
                                      :escrow-id escrow-id
                                      :sender (if (map? pproof) sender-id sender-hex)}
                               (some? (:epoch event)) (assoc :epoch (:epoch event))
                               (map? pproof) (assoc :principal-proof pproof))]
                    (if (and (map? pproof)
                             (not (receipt-sig-valid-or-exempt? state rcpt (:sender rcpt))))
                      {:state (update-in state [:diagnostics :non-proof-preserving-pqc-receipt] (fnil inc 0))
                       :commands [{:type :diagnose
                                   :effect :diagnose
                                   :reason :non-proof-preserving-pqc-receipt
                                   :verb :refund-intent
                                   :sender (:sender rcpt)}]}
                      (let [staged (stage-receipt state rcpt)]
                        (if (:ok? staged)
                          {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                          {:state state :commands []}))))))
              (let [payer-id (resolve-ledger-id state payer)
                    payer-acct (get-in state [:ledger payer-id]
                                       (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                    new-payer (assoc payer-acct :balance (+ (or (:balance payer-acct) 0) amount))
                    updated-escrow (assoc escrow
                                          :status :refunded
                                          :settled-epoch current-epoch
                                          :refund-amount amount
                                          :refund-reason (if receiver-voluntary? :receiver-voluntary :timeout))
                    max-tracked (long (or (get-in state [:config :max-tracked-receipts]) 10000))
                    [next-settled-ids next-settled-ord] (fifo-track (:settled-escrow-ids state)
                                                                    (:settled-escrow-order state)
                                                                    escrow-id
                                                                    max-tracked)]
                {:state (-> state
                            (assoc-in [:ledger payer-id] new-payer)
                            (assoc-in [:escrows escrow-id] updated-escrow)
                            (assoc :settled-escrow-ids next-settled-ids
                                   :settled-escrow-order next-settled-ord))
                 :commands []}))))))))

(defn handle-reconfigure-membership
  "Handles a treasury-authorized :reconfigure-membership intent.
   Verifies the Ed25519 signature over [:reconfigure-membership receipt-id effective-epoch (vec (sort validators)) (into (sorted-map) mesh-nodes)]
   and stages the receipt (priority -1) in consensus mode or applies immediately in standalone mode."
  [state event]
  (let [raw-rcpt (or (:receipt event) event)
        eff-ep (long (or (:effective-epoch raw-rcpt) (inc (long (or (:epoch state) 0)))))
        vals-coll (vec (sort (map #(if (keyword? %) (name %) (str %)) (or (:validators raw-rcpt) []))))
        mesh-map (canonical-membership-mesh (or (:mesh-nodes raw-rcpt) vals-coll))
        rid (or (:receipt-id raw-rcpt)
                (str "reconfig:" eff-ep ":" (string/join "," vals-coll)))
        t-priv (or (:treasury-privkey event)
                   (:treasury-privkey state)
                   (get-in state [:config :treasury-privkey]))
        sig (or (:signature raw-rcpt)
                (when (and t-priv (seq vals-coll) (seq mesh-map))
                  (sign-reconfigure-membership t-priv rid eff-ep vals-coll mesh-map)))
        rcpt (cond-> {:receipt-id rid
                      :type :reconfigure-membership
                      :effective-epoch eff-ep
                      :validators vals-coll
                      :mesh-nodes mesh-map
                      :signature sig}
               (seq (:new-peers-map raw-rcpt))
               (assoc :new-peers-map (:new-peers-map raw-rcpt)))]
    (if-not (verify-reconfigure-membership? state rcpt)
      {:state (update-in state [:diagnostics :invalid-reconfigure-membership-rejected] (fnil inc 0))
       :commands [{:type :diagnose
                   :effect :diagnose
                   :reason :invalid-reconfigure-membership-rejected
                   :receipt-id rid}]}
      (if (consensus-mode? state)
        (let [staged (stage-receipt state rcpt)]
          (if (:ok? staged)
            {:state (:state staged)
             :commands (receipt-gossip-commands state staged)}
            {:state state :commands []}))
        (let [active-peer-set (set/union (set vals-coll) (set (keys mesh-map)))
              merged-peers (merge (or (:peers-map state) {}) (or (:new-peers-map rcpt) {}))
              next-peers-map (select-keys merged-peers active-peer-set)]
          {:state (-> state
                      (assoc :validators vals-coll
                             :mesh-nodes mesh-map
                             :peers-map next-peers-map)
                      (assoc-in [:config :validators] vals-coll)
                      (assoc-in [:config :mesh-nodes] mesh-map)
                      (assoc-in [:config :peers-map] next-peers-map)
                      (update-in [:diagnostics :membership-reconfigured] (fnil inc 0)))
           :commands []})))))

(defn validate-gossiped-receipt?
  "Validates cryptographic signatures and state preconditions for a gossiped receipt
   before staging into :pending-receipts (B-CARB-1, A-D15-4, F-D29-10, F-D29-13)."
  [state receipt]
  (let [cur-ep (long (or (:epoch state) 0))
        r-ep (when-let [e (:epoch receipt)] (long e))
        stale? (and r-ep (> (- cur-ep r-ep) max-receipt-age-epochs))]
    (and (not stale?)
         (map? receipt)
         (string? (:receipt-id receipt))
         (not (string/blank? (:receipt-id receipt)))
         (case (:type receipt)
           :register-home-set
           (let [callee (:callee receipt)
                 ep (:epoch receipt)
                 p-b (:price receipt)
                 p-b-max (or (:price-max receipt) p-b)
                 cands (:candidates receipt)
                 existing (get-in state [:home-sets [callee ep]])]
             (and (string? callee)
                  (not (string/blank? callee))
                  (receipt-sig-valid-or-exempt? state receipt callee)
                  (integer? ep)
                  (>= (long ep) 0)
                  (integer? p-b)
                  (not (neg? (long p-b)))
                  (integer? p-b-max)
                  (>= (long p-b-max) (long p-b))
                  (coll? cands)
                  (seq cands)
                  (or (nil? existing) (nil? (:price existing)) (= (:price existing) p-b))))

           :burn
           (let [sender (:sender receipt)
                 amt (:amount receipt)
                 floor (burn/effective-signaling-burn-floor state)
                 gossip-burn? (string/starts-with? (str (:receipt-id receipt)) "gossip-burn:")
                 max-gossip-burn (long (or (get-in state [:config :max-gossip-signaling-burn])
                                           (max (* 10 floor) 1000)))
                 ledger-id (resolve-ledger-id state sender)]
             (and (string? sender)
                  (receipt-sig-valid-or-exempt? state receipt sender)
                  (integer? amt)
                  (>= (long amt) floor)
                  (or (not gossip-burn?) (<= (long amt) max-gossip-burn))
                  (some? (get-in state [:ledger ledger-id]))
                  (>= (spendable-balance state ledger-id) (long amt))))

           :transfer
           (if-let [pb (:payload-bytes receipt)]
             (some? (apply-transfer-payload-to-ledger (projected-ledger state) (to-byte-array pb) (transfer-validation-opts state)))
             false)

           :settle-intent
           (let [payer (:payer receipt)
                 receiver (:receiver receipt)
                 payer-id (resolve-ledger-id state payer)
                 receiver-id (resolve-ledger-id state receiver)
                 amt (:amount receipt)]
             (and (string? payer)
                  (receipt-sig-valid-or-exempt? state receipt payer)
                  (string? receiver)
                  (not= payer receiver)
                  (not= payer-id receiver-id)
                  (integer? amt)
                  (pos? (long amt))
                  (some? (get-in state [:ledger payer]))
                  (>= (spendable-balance state payer) (long amt))))

           :lock-intent
           (let [escrow-id (:escrow-id receipt)
                 payer (:payer receipt)
                 receiver (:receiver receipt)
                 payer-id (resolve-ledger-id state payer)
                 receiver-id (resolve-ledger-id state receiver)
                 amt (:amount receipt)
                 d-hash (or (:deliverable-hash receipt) (:puzzle-hash receipt))
                 created-ep (:created-epoch receipt)
                 expires-ep (:expires-epoch receipt)
                 already? (or (contains? (or (:escrows state) #{}) escrow-id)
                              (contains? (or (:settled-escrow-ids state) #{}) escrow-id))
                 bounty-opts (lock-intent-bounty-opts state receipt)]
             (and (string? escrow-id)
                  (not (string/blank? escrow-id))
                  (not already?)
                  (:ok? bounty-opts)
                  (string? payer)
                  (receipt-sig-valid-or-exempt? state receipt payer)
                  (string? receiver)
                  (not= payer receiver)
                  (not= payer-id receiver-id)
                  (integer? amt)
                  (pos? (long amt))
                  (escrow/valid-deliverable-hash? d-hash)
                  (integer? created-ep)
                  (integer? expires-ep)
                  (> (long expires-ep) (long created-ep))
                  (<= (- (long expires-ep) (long created-ep)) 168)
                  (some? (get-in state [:ledger payer]))
                  (>= (spendable-balance state payer) (long amt))))

           :release-intent
           (let [escrow-id (:escrow-id receipt)
                 pending-lock (some (fn [r]
                                      (when (and (= (:type r) :lock-intent)
                                                 (= (:escrow-id r) escrow-id))
                                        (cond-> {:escrow-id escrow-id
                                                 :payer (:payer r)
                                                 :receiver (:receiver r)
                                                 :amount (:amount r)
                                                 :deliverable-hash (or (:deliverable-hash r) (:puzzle-hash r))
                                                 :puzzle-hash (:puzzle-hash r)
                                                 :created-epoch (:created-epoch r)
                                                 :expires-epoch (:expires-epoch r)
                                                 :status :locked}
                                          (contains? r :bounty-id) (assoc :bounty-id (:bounty-id r))
                                          (contains? r :take-bps) (assoc :take-bps (:take-bps r)))))
                                    (or (:pending-receipts state) []))
                 escrow (or (get-in state [:escrows escrow-id]) pending-lock)
                 current-ep (long (or (:epoch state) 0))]
             (if-not (and escrow (= :locked (:status escrow)))
               false
               (let [payer (:payer escrow)
                     receiver (:receiver escrow)
                     d-hash (:deliverable-hash escrow)
                     p-hash (:puzzle-hash escrow)
                     expires-ep (long (or (:expires-epoch escrow) 0))
                     raw-amount (:amount escrow)
                     amount (if (integer? raw-amount) (long raw-amount) 0)
                     configured-bps (or (:settlement-take-bps state)
                                        (get-in state [:config :settlement-take-bps])
                                        burn/default-settlement-take-bps)
                     tb-res (resolve-escrow-release-take-bps state escrow configured-bps)
                     preimage (:preimage receipt)
                     payer-sig (:payer-signature receipt)
                     puzzle-src (:puzzle-source receipt)
                     raw-solution (:solution receipt)
                     solution (normalize-release-solution raw-solution)
                     replay-ok? (release-bounty-replay-safe? escrow receipt raw-solution)
                     sender (:sender receipt)
                     htlc-cid (puzzle/standard-htlc-cid)
                     custom-puzzle? (and (some? p-hash) (not= p-hash htlc-cid))
                     eff-puzzle-src (or puzzle-src
                                        (when (= p-hash htlc-cid)
                                          puzzle/standard-htlc-puzzle-source))
                     eff-take-bps (if (:ok? tb-res) (:take-bps tb-res) configured-bps)
                     env-ctx (build-release-puzzle-env
                              escrow escrow-id amount payer receiver d-hash p-hash current-ep eff-take-bps)
                     puzzle-res (when (and (:ok? tb-res)
                                           replay-ok?
                                           (pos? amount)
                                           p-hash eff-puzzle-src (some? solution) (<= current-ep expires-ep))
                                  (puzzle/eval-puzzle eff-puzzle-src solution env-ctx))
                     puzzle-auth? (boolean (and puzzle-res
                                                (:valid? puzzle-res)
                                                (escrow-conditions-valid? (:conditions puzzle-res))))
                     payer-id (resolve-ledger-id state payer)
                     sender-id (resolve-ledger-id state sender)
                     payer-v1? (and (string? payer-id) (string/starts-with? payer-id "echp1"))
                     payer-sig-valid? (and (not custom-puzzle?)
                                           (if payer-v1?
                                             (and (= sender-id payer-id)
                                                  (receipt-sig-valid-or-exempt? state receipt payer-id))
                                             (or (= sender payer)
                                                 (and (string? payer-sig)
                                                      (escrow/verify-escrow-release-sig payer escrow-id d-hash payer-sig)))))
                     preimage-sig-valid? (and (not custom-puzzle?)
                                              (string? preimage)
                                              (<= current-ep expires-ep))
                     payer-auth? (and (:ok? tb-res)
                                      replay-ok?
                                      (pos? amount)
                                      payer-sig-valid?
                                      (not puzzle-auth?)
                                      (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :payer-authorized} env-ctx)))
                     preimage-auth? (and (:ok? tb-res)
                                         replay-ok?
                                         (pos? amount)
                                         preimage-sig-valid?
                                         (not puzzle-auth?)
                                         (not payer-auth?)
                                         (:valid? (puzzle/eval-puzzle puzzle/standard-htlc-puzzle-source {:mode :preimage :preimage preimage} env-ctx)))]
                 (boolean (or payer-auth? preimage-auth? puzzle-auth?)))))

           :refund-intent
           (let [escrow-id (:escrow-id receipt)
                 pending-lock (some (fn [r]
                                      (when (and (= (:type r) :lock-intent)
                                                 (= (:escrow-id r) escrow-id))
                                        {:escrow-id escrow-id
                                         :payer (:payer r)
                                         :receiver (:receiver r)
                                         :amount (:amount r)
                                         :expires-epoch (:expires-epoch r)
                                         :status :locked}))
                                    (or (:pending-receipts state) []))
                 escrow (or (get-in state [:escrows escrow-id]) pending-lock)
                 current-ep (long (or (:epoch state) 0))
                 sender (:sender receipt)]
             (if-not (and escrow (= :locked (:status escrow)))
               false
               (let [payer (:payer escrow)
                     receiver (:receiver escrow)
                     payer-id (resolve-ledger-id state payer)
                     receiver-id (resolve-ledger-id state receiver)
                     sender-id (resolve-ledger-id state sender)
                     sender-v1? (and (string? sender-id) (string/starts-with? sender-id "echp1"))
                     sender-auth-ok? (if (and sender-v1? (some? sender))
                                       (receipt-sig-valid-or-exempt? state receipt sender-id)
                                       true)
                     expires-ep (long (or (:expires-epoch escrow) 0))]
                 (boolean (or (and (> current-ep expires-ep)
                                   (or (nil? sender)
                                       (and (contains? #{payer-id receiver-id} sender-id) sender-auth-ok?)))
                              (and (some? sender) (= sender-id receiver-id) sender-auth-ok?))))))

           :voucher
           (let [raw (:ack receipt)
                 ack (when raw
                       (if (record? raw)
                         raw
                         (try (rendezvous/map->DeliveryAck raw)
                              (catch #?(:clj Exception :cljs :default) _ nil))))]
             (boolean (and ack (rendezvous/verify-delivery-ack ack))))

           :bounty-create
           (let [bounty-id (:bounty-id receipt)
                 m-pub (or (:maintainer-pubkey receipt) (:payer receipt))
                 m-id (canonical-bounty-party-id state m-pub)
                 gross (long (or (:gross-amount receipt) (:amount receipt) 0))
                 take-bps (long (or (:take-bps receipt) 50))
                 builder-bps (long (or (:builder-bps receipt) 8450))]
             (and (string? bounty-id)
                  (not (string/blank? bounty-id))
                  (string? m-pub)
                  (some? m-id)
                  (pos? gross)
                  (>= take-bps 0)
                  (>= builder-bps 0)
                  (<= (+ take-bps builder-bps) 10000)
                  (receipt-sig-valid-or-exempt? state receipt m-id)
                  (some? (get-in state [:ledger m-id]))
                  (>= (spendable-balance state m-id) gross)))

           :bounty-settle
           (let [bounty-id (:bounty-id receipt)
                 m-pub (:maintainer-pubkey receipt)
                 builder (:builder-pubkey receipt)
                 auditor (:auditor-pubkey receipt)
                 claim (:claim receipt)
                 m-id (canonical-bounty-party-id state m-pub)
                 b-id (canonical-bounty-party-id state builder)
                 a-id (canonical-bounty-party-id state auditor)
                 b-escrow (when (string? bounty-id) (get-in state [:bounty-escrows bounty-id]))
                 escrow-m-id (when b-escrow (canonical-bounty-party-id state (:maintainer-pubkey b-escrow)))
                 m-als (when m-id (bounty-role-aliases state m-pub (:maintainer-pubkey b-escrow) (get-in claim [:maintainer :pubkey])))
                 b-als (when b-id (bounty-role-aliases state builder (get-in claim [:builder :pubkey])))
                 a-als (when a-id (bounty-role-aliases state auditor (get-in claim [:auditor :pubkey])))]
             (and (string? bounty-id)
                  (not (string/blank? bounty-id))
                  (string? m-pub)
                  (string? builder)
                  (string? auditor)
                  (not (string/blank? builder))
                  (not (string/blank? auditor))
                  (some? m-id)
                  (some? b-id)
                  (some? a-id)
                  (principal/identity-aliases-disjoint? b-als a-als)
                  (principal/identity-aliases-disjoint? m-als b-als)
                  (principal/identity-aliases-disjoint? m-als a-als)
                  (or (nil? b-escrow)
                      (and (= :locked (:status b-escrow))
                           (some? escrow-m-id)
                           (= m-id escrow-m-id)))
                  (map? claim)
                  (receipt-sig-valid-or-exempt? state receipt m-id)))

           (:htlc-lock :htlc-claim :htlc-refund)
           (let [t (:type receipt)
                 actor (case t :htlc-lock (or (:payer receipt) (:sender receipt))
                             :htlc-claim (or (:caller receipt) (:sender receipt)) nil)]
             (boolean
              (and (or (= :htlc-refund t)
                       (and (string? actor) (receipt-sig-valid-or-exempt? state receipt actor)))
                   (or (not= :htlc-lock t) (not= :ECHO (or (:asset-id receipt) :ECHO))
                       (>= (spendable-balance state (resolve-ledger-id state actor))
                           (long (or (:amount receipt) 0))))
                   (:ok? (htlc-apply-tx state receipt cur-ep)))))

           :vault-create
           (boolean (:ok? (vault/create-vault (with-state-network-uri state) receipt)))

           :vault-spend
           (boolean (:ok? (vault/spend-vault (with-state-network-uri state) (assoc receipt :epoch (or (:epoch receipt) cur-ep)))))

           :vault-spend-dac-issue
           (boolean (:ok? (vault/issue-vault-spend-dac (with-state-network-uri state) (assoc receipt :issued-epoch (or (:issued-epoch receipt) cur-ep)))))

           :vault-spend-dac-spend
           (boolean (:ok? (vault/spend-via-vault-dac (with-state-network-uri state) (assoc receipt :epoch (or (:epoch receipt) cur-ep)))))

           :vault-spend-dac-revoke
           (boolean (:ok? (vault/revoke-vault-spend-dac (with-state-network-uri state) receipt)))

           :register-entity-descriptor
           (let [desc (:descriptor receipt)
                 net-u (or (:network-uri state) (get-in state [:config :network-uri]))
                 gen-c (or (:network-genesis-cid state) (get-in state [:config :network-genesis-cid]))
                 twins (:advisory-twin-pubkeys state)
                 req-pqc? (boolean (or (:require-pqc-identity? state)
                                       (get-in state [:config :require-pqc-identity?])))]
             (if (= :directory/encrypted-entity-envelope (:bitecho/type desc))
               (boolean (:ok? (circle/verify-encrypted-entity-envelope
                               desc
                               {:network-uri net-u
                                :network-genesis-cid gen-c
                                :prev-descriptor (when-let [bp (:blinded-path desc)]
                                                   (get-in state [:entity-descriptors bp]))
                                :advisory-twin-pubkeys twins
                                :require-pqc-identity? req-pqc?})))
               (boolean (:ok? (circle/verify-entity-descriptor
                               desc
                               {:network-uri net-u
                                :network-genesis-cid gen-c
                                :prev-descriptor (when-let [p (:path desc)]
                                                   (get-in state [:entity-descriptors p]))
                                :advisory-twin-pubkeys twins
                                :require-pqc-identity? req-pqc?})))))

           :dissolve-circle
           (let [req-pqc? (boolean (or (:require-pqc-identity? state)
                                       (get-in state [:config :require-pqc-identity?])))]
             (boolean (:ok? (circle/dissolve-circle state receipt {:advisory-twin-pubkeys (:advisory-twin-pubkeys state)
                                                                   :require-pqc-identity? req-pqc?}))))

           :initiate-recovery
           (let [desc (get-in state [:entity-descriptors (:path receipt)])
                 req-pqc? (boolean (or (:require-pqc-identity? state)
                                       (get-in state [:config :require-pqc-identity?])))]
             (boolean (and desc (:ok? (circle/initiate-recovery desc (assoc receipt :current-epoch cur-ep
                                                                            :require-pqc-identity? req-pqc?))))))

           :cancel-recovery
           (let [desc (get-in state [:entity-descriptors (:path receipt)])
                 pending (get-in state [:pending-recoveries (:path receipt)])
                 req-pqc? (boolean (or (:require-pqc-identity? state)
                                       (get-in state [:config :require-pqc-identity?])))]
             (boolean (and desc pending
                           (:ok? (circle/cancel-recovery desc pending {:owner-signatures (:owner-signatures receipt)
                                                                       :advisory-twin-pubkeys (:advisory-twin-pubkeys state)
                                                                       :require-pqc-identity? req-pqc?})))))

           :register-advisory-twin
           (let [pk (circle/normalize-spki-pubkey (:pubkey receipt))]
             (boolean (and pk (receipt-sig-valid-or-exempt? state receipt pk))))

           :rotate-validator-set
           (let [desc (:descriptor receipt)
                 root-ms (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))
                 lead (long (or (get-in state [:config :validator-activation-lead-epochs]) 6))
                 net-u (or (:network-uri state) (get-in state [:config :network-uri]) "devnet.bitecho.org")
                 req-pqc? (boolean (or (:require-pqc-identity? state)
                                       (get-in state [:config :require-pqc-identity?])))]
             (boolean (:ok? (circle/verify-validator-set-descriptor
                             desc
                             {:root-owner-multisig root-ms
                              :network-uri net-u
                              :network-genesis-cid (or (:network-genesis-cid state) (get-in state [:config :network-genesis-cid]))
                              :advisory-twin-pubkeys (:advisory-twin-pubkeys state)
                              :lead-epochs lead
                              :require-pqc-identity? req-pqc?}))))

           :cold-root-recovery
           (let [bundle (:bundle receipt)
                 root-ms (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))
                 req-pqc? (boolean (or (:require-pqc-identity? state)
                                       (get-in state [:config :require-pqc-identity?])))]
             (boolean (:ok? (circle/apply-cold-root-recovery
                             state
                             bundle
                             {:root-owner-multisig root-ms
                              :network-uri (or (:network-uri state) (get-in state [:config :network-uri]))
                              :network-genesis-cid (or (:network-genesis-cid state) (get-in state [:config :network-genesis-cid]))
                              :advisory-twin-pubkeys (:advisory-twin-pubkeys state)
                              :require-pqc-identity? req-pqc?}))))

           :reconfigure-membership
           (verify-reconfigure-membership? state receipt)

           :principal-rotate
           (boolean (:ok? (apply-principal-rotation state (:record receipt))))

           :config-pointer-stage
           (boolean (:ok? (deploy/stage-config-pointer state (:pointer receipt) {:bft? true})))

           false))))

(defn handle-receive-receipt
  "Handles an inbound single-hop :receive-receipt gossip event from a peer validator.
   Verifies sender membership in :peers-map, deduplicates against :known-receipt-ids and :executed-receipt-ids,
   and validates cryptographic signatures and state preconditions before staging.
   Never re-emits :send-receipt (B-CARB-1, A-D15-4)."
  [state event]
  (let [sender (:sender event)
        sender-hex (when sender (if (string? sender) sender (basalt/bytes->hex sender)))
        receipt (:receipt event)
        rid (when (map? receipt) (:receipt-id receipt))
        active-res (streamlet/resolve-active-validators state (or (:epoch state) 0))
        active-vals (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state))
        known-peers (set/union (set (keep streamlet/normalize-validator-hex (keys (:peers-map state))))
                               (set (keep streamlet/normalize-validator-hex active-vals)))
        norm-sender (streamlet/normalize-validator-hex sender-hex)
        gossip-burn? (and (map? receipt)
                          (= (:type receipt) :burn)
                          (string/starts-with? (str rid) "gossip-burn:"))
        sender-ok? (if gossip-burn?
                     (and (some? norm-sender)
                          (seq known-peers)
                          (contains? known-peers norm-sender))
                     (if (some? sender-hex)
                       (and (some? norm-sender)
                            (or (empty? known-peers)
                                (contains? known-peers norm-sender)))
                       true))
        already-known? (and (string? rid)
                            (or (contains? (or (:known-receipt-ids state) #{}) rid)
                                (contains? (or (:executed-receipt-ids state) #{}) rid)))
        max-cap (long (or (get-in state [:config :max-pending-receipts]) 4096))]
    (cond
      already-known?
      {:state state :commands []}

      (or (not sender-ok?)
          (not (map? receipt))
          (not (string? rid))
          (string/blank? rid)
          (>= (count (or (:pending-receipts state) [])) max-cap)
          (not (validate-gossiped-receipt? state receipt)))
      {:state (update-in state [:diagnostics :unverified-gossip-receipt-rejected] (fnil inc 0))
       :commands [{:type :diagnose
                   :effect :diagnose
                   :reason :unverified-gossip-receipt-rejected
                   :sender sender-hex
                   :receipt-id rid}]}

      :else
      (let [staged (stage-receipt state receipt)
            next-state (if (and (:ok? staged) (= :register-home-set (:type receipt)))
                         (let [cands (mapv (fn [c]
                                             (if (contains? c :node-id)
                                               (assoc c :node-id (rendezvous/normalize-home-node (:node-id c)))
                                               c))
                                           (:candidates receipt))
                               reg-res (rendezvous/register-home-set cands
                                                                     (:price receipt)
                                                                     (or (:price-max receipt) (:price receipt)))]
                           (assoc-in (:state staged) [:home-sets [(:callee receipt) (:epoch receipt)]] reg-res))
                         (:state staged))]
        {:state next-state :commands []}))))

(defn- canonicalize-v2-val
  [v]
  (cond
    (map? v)
    (into (sorted-map-by fressian/canonical-compare)
          (map (fn [[k iv]] [k (canonicalize-v2-val iv)]))
          v)
    (set? v)
    (vec (sort fressian/canonical-compare (map canonicalize-v2-val v)))
    (or (vector? v) (seq? v))
    (mapv canonicalize-v2-val v)
    :else v))

(defn- canonicalize-sorted-map-values
  [m]
  (into (sorted-map)
        (map (fn [[k v]] [(str k) (canonicalize-v2-val v)]))
        (or m {})))

(defn- extract-defaulted-fields
  [m map-ks long-ks set-ks]
  (merge (into {} (map (fn [k] [k (or (get m k) {})])) map-ks)
         (into {} (map (fn [k] [k (long (or (get m k) 0))])) long-ks)
         (into {} (map (fn [k] [k (set (or (get m k) #{}))])) set-ks)))

(defn- extract-v1-checkpoint-fields
  [m]
  (extract-defaulted-fields
   m
   [:escrows :bounty-escrows :vaults :validator-set-history :home-sets :voucher-seqs
    :epoch-burns :epoch-settlement-takes :epoch-mint-dust :epoch-unclaimed-mint]
   [:total-minted :mint-dust :unclaimed-mint :total-burned :sunset-custody-burned]
   [:settled-voucher-tuples :minted-epochs]))

(defn- extract-v2-checkpoint-fields
  [m]
  (cond-> (assoc (extract-defaulted-fields
                  m
                  [:vault-spend-dacs :cells :cell-nullifiers :rev-by-origin]
                  [:root-unallocated]
                  [:chartered-vaults :settled-escrow-ids])
                 :rollup-ledger (or (:rollup-ledger m) {:escrows {} :channels {}}))
    (some? (:fee-scale-bps m)) (assoc :fee-scale-bps (long (:fee-scale-bps m)))
    (map? (:treasury m)) (assoc :treasury (:treasury m))))

(defn compute-checkpoint-state-digest
  "Computes the canonical SHA-256 hex digest over the authoritative checkpoint state fields.
   - Schema v1 (`nil` or `1`, pre-genesis default): bit-for-bit identical to `924152e` (`N`/`N-1` safe);
     ephemeral `[:cell-shadow]` is NEVER included.
   - Schema v2 (`:snapshot-schema-version 2`, genesis+): domain-separated `\"bitecho-state-checkpoint-v2\"`
     covering `:bounty-escrows`, `:vault-spend-dacs`, `:chartered-vaults`, `:root-unallocated`,
     `:rollup-ledger`, `:settled-escrow-ids`, `[:durable :bridge/htlc]`, active Cells (`:cells`,
     `:cell-nullifiers`, `:rev-by-origin`), and BIP-058 fee-controller state."
  [snapshot]
  (let [schema-ver (long (or (:snapshot-schema-version snapshot)
                             (get-in snapshot [:config :snapshot-schema-version])
                             1))
        canon-ledger (into (sorted-map)
                           (map (fn [[k v]]
                                  [(str k)
                                   {:balance (long (or (:balance v) 0))
                                    :seq (long (or (:seq v) 0))
                                    :deps (vec (or (:deps v) []))}])
                                (or (:ledger snapshot) {})))
        canon-escrows (into (sorted-map)
                            (map (fn [[k v]]
                                   [(str k) (into (sorted-map) v)])
                                 (or (:escrows snapshot) {})))
        canon-vals (vec (sort (map #(if (keyword? %) (name %) (str %))
                                   (or (:validators snapshot)
                                       (get-in snapshot [:config :validators])
                                       []))))
        canon-mesh (canonical-membership-mesh
                    (or (:mesh-nodes snapshot)
                        (get-in snapshot [:config :mesh-nodes])
                        canon-vals))
        payload-v1 (cond-> {:ledger canon-ledger
                            :escrows canon-escrows
                            :total-minted (long (or (:total-minted snapshot) 0))
                            :mint-dust (long (or (:mint-dust snapshot) 0))
                            :unclaimed-mint (long (or (:unclaimed-mint snapshot) 0))
                            :sunset-custody-burned (long (or (:sunset-custody-burned snapshot) 0))
                            :validators canon-vals
                            :mesh-nodes canon-mesh}
                     (pos? (long (or (:total-burned snapshot) 0)))
                     (assoc :total-burned (long (:total-burned snapshot)))
                     (seq (:vaults snapshot))
                     (assoc :vaults (into (sorted-map)
                                          (map (fn [[k v]] [(str k) (into (sorted-map) v)]))
                                          (:vaults snapshot)))
                     (seq (:validator-set-history snapshot))
                     (assoc :validator-set-history
                            (into (sorted-map)
                                  (map (fn [[ep entry]]
                                         [(long ep)
                                          {:committee (vec (sort (map str (:committee entry))))
                                           :quorum-threshold (long (or (:quorum-threshold entry) 0))
                                           :descriptor-cid (str (or (:descriptor-cid entry) ""))}]))
                                  (:validator-set-history snapshot))))]
    (if (= 2 schema-ver)
      (let [htlc-dur (or (get-in snapshot [:durable :bridge/htlc]) {})
            canon-htlc {:htlcs (canonicalize-sorted-map-values (:htlcs htlc-dur))
                        :balances (into (sorted-map-by fressian/canonical-compare)
                                        (map (fn [[[p a] amt]] [[(str p) a] (long (or amt 0))]))
                                        (or (:balances htlc-dur) {}))
                        :used-hashlocks (vec (sort (map str (or (:used-hashlocks htlc-dur) #{}))))
                        :used-hashlock-expiries (into (sorted-map)
                                                      (map (fn [[k v]] [(str k) (long v)]))
                                                      (or (:used-hashlock-expiries htlc-dur) {}))}
            canon-rollup {:escrows (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :escrows]))
                          :channels (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :channels]))}
            canon-rev (into (sorted-map)
                            (map (fn [[[k id] r]] [[(name k) (str id)] (long r)]))
                            (or (:rev-by-origin snapshot) {}))
            payload-v2 (assoc payload-v1
                              :snapshot-schema-version 2
                              :bounty-escrows (canonicalize-sorted-map-values (:bounty-escrows snapshot))
                              :vault-spend-dacs (canonicalize-sorted-map-values (:vault-spend-dacs snapshot))
                              :chartered-vaults (vec (sort (map str (or (:chartered-vaults snapshot) #{}))))
                              :root-unallocated (long (or (:root-unallocated snapshot) 0))
                              :rollup-ledger canon-rollup
                              :settled-escrow-ids (vec (sort (map str (or (:settled-escrow-ids snapshot) #{}))))
                              :bridge/htlc canon-htlc
                              :cells (canonicalize-sorted-map-values (:cells snapshot))
                              :cell-nullifiers (into (sorted-map)
                                                     (map (fn [[k v]] [(str k) (long v)]))
                                                     (or (:cell-nullifiers snapshot) {}))
                              :rev-by-origin canon-rev
                              :fee-scale-bps (long (or (get-in snapshot [:treasury :fee-scale-bps])
                                                       (:fee-scale-bps snapshot)
                                                       burn/default-fee-scale-bps))
                              :top-fee-scale-bps (when (some? (:fee-scale-bps snapshot))
                                                   (long (:fee-scale-bps snapshot)))
                              :treasury (canonicalize-v2-val (or (:treasury snapshot) {})))]
        (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical ["bitecho-state-checkpoint-v2" payload-v2]))))
      (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical payload-v1))))))

(defn checkpoint-signing-bytes
  "Returns canonical Fressian bytes for a validator checkpoint attestation."
  [finalized-epoch latest-finalized-block-hash state-digest]
  (fressian/encode-canonical
   ["bitecho-state-checkpoint-v1"
    (long finalized-epoch)
    (str latest-finalized-block-hash)
    (str state-digest)]))

(defn sign-checkpoint-attestation
  "Signs a checkpoint attestation over [\"bitecho-state-checkpoint-v1\" finalized-epoch latest-finalized-block-hash state-digest].
   4-arity returns the hex signature string; 5-arity returns the attestation map."
  ([privkey finalized-epoch latest-finalized-block-hash state-digest]
   (let [priv-bytes (cond
                      (fressian/bytes? privkey) privkey
                      (string? privkey) (fressian/hex->bytes privkey)
                      :else (to-byte-array privkey))
         msg-bytes (checkpoint-signing-bytes finalized-epoch latest-finalized-block-hash state-digest)]
     (basalt/bytes->hex (crypto/sign priv-bytes msg-bytes))))
  ([privkey validator-pubkey finalized-epoch latest-finalized-block-hash state-digest]
   {:validator (str validator-pubkey)
    :finalized-epoch (long finalized-epoch)
    :block-hash (str latest-finalized-block-hash)
    :state-digest (str state-digest)
    :signature (sign-checkpoint-attestation privkey finalized-epoch latest-finalized-block-hash state-digest)}))

(defn sign-checkpoint-attestation-principal
  "Step 2b: Signs a checkpoint attestation with BOTH classical Ed25519 (`:signature`, rolling-upgrade
   compatible) AND ML-DSA-65 `:principal-proof` (under `:context :vote`, bound to `:validator-keys`)."
  [privkey validator-pubkey mldsa65-keypair finalized-epoch latest-finalized-block-hash state-digest]
  (let [base (sign-checkpoint-attestation privkey validator-pubkey finalized-epoch latest-finalized-block-hash state-digest)
        msg-bytes (checkpoint-signing-bytes finalized-epoch latest-finalized-block-hash state-digest)]
    (if (and (map? mldsa65-keypair)
             (fressian/bytes? (:public-key mldsa65-keypair))
             (fressian/bytes? (:private-key mldsa65-keypair)))
      (let [pres (principal/sign-principal-proof
                  {:signer-alg :mldsa65
                   :signer-pk (:public-key mldsa65-keypair)
                   :signer-sk (:private-key mldsa65-keypair)
                   :context :vote}
                  msg-bytes)]
        (if (:ok? pres)
          (cond-> (assoc base :principal-proof (:proof pres))
            (:principal-id mldsa65-keypair) (assoc :principal-id (:principal-id mldsa65-keypair)))
          base))
      base)))

(defn sign-checkpoint-attestation-hybrid
  "BIP-047 Phase 2C: Signs a checkpoint attestation with BOTH Ed25519 (`:signature`, N+1 compatible)
   and ML-DSA-65 (`:sig-alg :hybrid-ed25519-mldsa65`, `:mldsa65-sig`, `:mldsa65-pk`, `:mldsa65-pk-sig`)
   using an `IHybridKeyProvider`."
  [hybrid-provider validator-pubkey finalized-epoch latest-finalized-block-hash state-digest]
  (let [msg-bytes (checkpoint-signing-bytes finalized-epoch latest-finalized-block-hash state-digest)
        hyb-sig (kp/sign-hybrid hybrid-provider msg-bytes)
        hyb-pk (kp/hybrid-public-key hybrid-provider)
        _ (when-not (:ok? hyb-sig)
            (throw (ex-info "Hybrid checkpoint attestation signing failed" hyb-sig)))
        ed-raw64 (kp/normalize-pubkey-hex (kp/public-key hybrid-provider))
        dsa-pk-hex (string/lower-case (basalt/bytes->hex (:mldsa65-pk hyb-pk)))
        bind-sig-hex (string/lower-case (basalt/bytes->hex (kp/sign hybrid-provider
                                                                    (pqc/mldsa65-pk-binding-bytes ed-raw64 dsa-pk-hex))))]
    {:validator (str validator-pubkey)
     :finalized-epoch (long finalized-epoch)
     :block-hash (str latest-finalized-block-hash)
     :state-digest (str state-digest)
     :signature (string/lower-case (basalt/bytes->hex (:ed25519-sig hyb-sig)))
     :sig-alg :hybrid-ed25519-mldsa65
     :mldsa65-sig (string/lower-case (basalt/bytes->hex (:mldsa65-sig hyb-sig)))
     :mldsa65-pk dsa-pk-hex
     :mldsa65-pk-sig bind-sig-hex}))

(defn build-checkpoint-snapshot
  "Constructs a checkpoint payload from the current node state, attaching a local validator attestation if keypair is present."
  [state]
  (let [fin-epoch (long (or (:last-executed-finalized-epoch state) 0))
        b-hash (:latest-finalized-block-hash state)
        raw-block (when b-hash (get-in state [:blocks b-hash]))
        block (when raw-block (if (record? raw-block) raw-block (streamlet/map->Block raw-block)))
        active-res (streamlet/resolve-active-validators state fin-epoch)
        vals-vec (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state))
        mesh-map (canonical-membership-mesh (or (:mesh-nodes state) (get-in state [:config :mesh-nodes]) vals-vec))
        schema-ver (long (or (get-in state [:config :snapshot-schema-version])
                             (:snapshot-schema-version state)
                             1))
        snap (cond-> (merge (extract-v1-checkpoint-fields state)
                            {:finalized-epoch fin-epoch
                             :latest-finalized-block-hash b-hash
                             :latest-finalized-block (when block (into {} block))
                             :depth (long (or (get-in state [:block-depths b-hash]) fin-epoch 1))
                             :ledger (into {} (map (fn [[k v]] [k (into {} v)]) (or (:ledger state) {})))
                             :last-pruned-mint-epoch (long (or (:last-pruned-mint-epoch state) -1))
                             :validators vals-vec
                             :mesh-nodes mesh-map})
               (= 2 schema-ver)
               (merge (extract-v2-checkpoint-fields state)
                      {:snapshot-schema-version 2
                       :durable {:bridge/htlc (or (get-in state [:durable :bridge/htlc]) {})}}))
        digest (compute-checkpoint-state-digest snap)
        my-pub (:node-pubkey state)
        my-priv (or (:node-private-key state) (get-in state [:keypair :private]))
        notarization-proofs (when b-hash
                              (vec (for [[voter vote] (get-in state [:block-vote-proofs b-hash] {})]
                                     (into {:voter voter} vote))))
        my-att (when (and my-priv my-pub b-hash (contains? (set vals-vec) my-pub))
                 (if (:mldsa65-keypair state)
                   (sign-checkpoint-attestation-principal
                    my-priv my-pub (:mldsa65-keypair state) fin-epoch b-hash digest)
                   (sign-checkpoint-attestation my-priv my-pub fin-epoch b-hash digest)))
        existing-qc (or (get-in state [:checkpoint-qcs [fin-epoch b-hash]]) [])
        qc (vec (vals (into {}
                            (map (fn [a] [(:validator a) a])
                                 (cond-> existing-qc my-att (conj my-att))))))]
    (assoc snap
           :state-digest digest
           :notarization-proofs (or notarization-proofs [])
           :checkpoint-qc qc)))

(defn verify-checkpoint-qc?
  "Verifies a checkpoint payload fail-closed (INV-D15-4, B-CARB-2, BIP-047 Phase 2C):
   1. :latest-finalized-block hashes to :latest-finalized-block-hash and matches :finalized-epoch.
   2. :state-digest matches (compute-checkpoint-state-digest snapshot).
   3. If any QC attestation or notarization proof is hybrid (`:hybrid-ed25519-mldsa65`), enforces
      `defense/check-hybrid-bft-frame-budget` against SCTP max-message-size (`262,144 B` default).
   4. :checkpoint-qc contains >= quorum-threshold(|:validators|) valid Ed25519 (and optional ML-DSA-65
      hybrid + pinned anti-downgrade) signatures from distinct authoritative :validators over
      [\"bitecho-state-checkpoint-v1\" finalized-epoch latest-finalized-block-hash state-digest].
   5. If :notarization-proofs is non-empty, verifies >= quorum-threshold valid Streamlet vote
      signatures (Ed25519 + optional ML-DSA-65 hybrid + pinned anti-downgrade) over :latest-finalized-block-hash."
  ([state checkpoint]
   (verify-checkpoint-qc? state checkpoint nil))
  ([state checkpoint opts]
   (let [snapshot (or (:snapshot checkpoint) checkpoint)
         fin-epoch (long (or (:finalized-epoch checkpoint) (:finalized-epoch snapshot) -1))
         raw-block (or (:latest-finalized-block checkpoint) (:latest-finalized-block snapshot))
         block (when (map? raw-block) (streamlet/map->Block raw-block))
         b-hash (or (:latest-finalized-block-hash checkpoint) (:latest-finalized-block-hash snapshot))
         digest (or (:state-digest checkpoint) (:state-digest snapshot))
         active-res (streamlet/resolve-active-validators state (max 0 fin-epoch))
         auth-vals (set (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state)))
         q-thresh (streamlet/quorum-threshold (count auth-vals))
         raw-qc (or (when (seq (:qc-signatures checkpoint)) (:qc-signatures checkpoint))
                    (when (seq (:checkpoint-qc checkpoint)) (:checkpoint-qc checkpoint))
                    (when (seq (:qc-signatures snapshot)) (:qc-signatures snapshot))
                    (when (seq (:checkpoint-qc snapshot)) (:checkpoint-qc snapshot))
                    [])
         qc (if (map? raw-qc)
              (mapv (fn [[k v]] {:validator (if (keyword? k) (name k) (str k)) :signature v}) raw-qc)
              raw-qc)
         proofs (or (:notarization-proofs checkpoint) (:notarization-proofs snapshot) [])
         pin-opts (or opts
                      (when-let [tp (:trusted-mldsa65-pubkeys state)]
                        {:trusted-mldsa65-pubkeys tp}))
         hybrid-qc-count (count (filter #(= :hybrid-ed25519-mldsa65 (:sig-alg %)) qc))
         hybrid-proof-count (count (filter #(= :hybrid-ed25519-mldsa65 (:sig-alg %)) proofs))
         total-hybrid-count (+ hybrid-qc-count hybrid-proof-count)
         snap-ver (long (or (:snapshot-schema-version snapshot)
                            (:snapshot-schema-version checkpoint)
                            1))
         min-ver (long (or (get-in state [:config :min-snapshot-schema-version])
                           (:min-snapshot-schema-version state)
                           1))
         schema-ver-ok? (and (>= snap-ver min-ver)
                             (contains? #{1 2} snap-ver))
         budget-ok? (if (pos? total-hybrid-count)
                      (boolean
                       (:ok? (defense/check-hybrid-bft-frame-budget
                              (:defense-policy state)
                              {:quorum-sigs total-hybrid-count
                               :include-pubkeys? true
                               :transport-class :authenticated
                               :max-message-size (or (:hybrid-bft-max-message-size state)
                                                     pqc/default-sctp-max-message-size)})))
                      true)]
     (boolean
      (and schema-ver-ok?
           budget-ok?
           (pos? fin-epoch)
           (some? block)
           (string? b-hash)
           (not (string/blank? b-hash))
           (= fin-epoch (long (or (:epoch block) -2)))
           (= b-hash (streamlet/hash-block block))
           (string? digest)
           (= digest (compute-checkpoint-state-digest snapshot))
           (pos? (count auth-vals))
           (let [msg-bytes (checkpoint-signing-bytes fin-epoch b-hash digest)
                 strict-pqc-qc? (boolean (or (:require-pqc-validator-qc? state)
                                             (get-in state [:config :require-pqc-validator-qc?])
                                             (:require-pqc-validator-qc? pin-opts)))
                 norm-vks (normalize-validator-keys
                           (merge (or (get-in state [:config :validator-keys]) {})
                                  (or (:validator-keys state) {})))
                 valid-signers
                 (reduce
                  (fn [acc att]
                    (let [v-hex (:validator att)
                          sig (:signature att)
                          kdesc (let [low (when (string? v-hex) (string/lower-case (string/trim v-hex)))
                                      spki-prefix principal/ed25519-spki-prefix-hex
                                      alt (cond
                                            (and (string? low) (= 88 (count low)) (string/starts-with? low spki-prefix)) (subs low 24)
                                            (and (string? low) (= 64 (count low))) (str spki-prefix low)
                                            :else nil)]
                                  (or (get norm-vks v-hex)
                                      (when low (get norm-vks low))
                                      (when alt (get norm-vks alt))))
                          pub-raw (or (get-in state [:peers-map v-hex])
                                      (when (and (string? v-hex)
                                                 (or (= 64 (count v-hex)) (= 88 (count v-hex)))
                                                 (re-matches #"^[0-9a-fA-F]+$" v-hex))
                                        (fressian/hex->bytes v-hex)))]
                      (if (and (string? v-hex)
                               (contains? auth-vals v-hex)
                               (not (contains? acc v-hex))
                               (if strict-pqc-qc?
                                 (and kdesc (:principal-proof att))
                                 (or (and kdesc (:principal-proof att))
                                     (and pub-raw sig)))
                               (try
                                 (if (and kdesc (:principal-proof att))
                                   (streamlet/verify-validator-principal-proof
                                    v-hex kdesc msg-bytes (:principal-proof att) pin-opts)
                                   (and (not strict-pqc-qc?)
                                        (let [pub-bytes (if (fressian/bytes? pub-raw) pub-raw (fressian/hex->bytes (str pub-raw)))
                                              sig-bytes (cond
                                                          (fressian/bytes? sig) sig
                                                          (string? sig) (fressian/hex->bytes sig)
                                                          :else (to-byte-array sig))]
                                          (and (crypto/verify pub-bytes msg-bytes sig-bytes)
                                               (streamlet/verify-hybrid-signature-fields att pub-bytes msg-bytes pin-opts)))))
                                 (catch #?(:clj Exception :cljs :default) _
                                   false)))
                        (conj acc v-hex)
                        acc)))
                  #{}
                  qc)]
             (and (>= (count valid-signers) q-thresh)
                  (or (empty? proofs)
                      (let [valid-voters
                            (reduce
                             (fn [acc p]
                               (let [v-hex (or (:voter p) (when (string? (:voter p)) (:voter p)))
                                     sig (or (:voter-signature p) (:signature p))
                                     is-v1-pid? (and (string? v-hex)
                                                     (string/starts-with? (string/lower-case (string/trim v-hex)) "echp1"))
                                     val-kdesc (when is-v1-pid?
                                                 (streamlet/resolve-validator-key (assoc state :validator-keys norm-vks) v-hex))
                                     pub-raw (or val-kdesc
                                                 (get-in state [:peers-map v-hex])
                                                 (when (and (string? v-hex)
                                                            (or (= 64 (count v-hex)) (= 88 (count v-hex)))
                                                            (re-matches #"^[0-9a-fA-F]+$" v-hex))
                                                   (fressian/hex->bytes v-hex)))]
                                 (if (and (string? v-hex)
                                          (contains? auth-vals v-hex)
                                          (not (contains? acc v-hex))
                                          pub-raw
                                          sig
                                          (try
                                            (let [pub-or-desc (if (map? pub-raw)
                                                                pub-raw
                                                                (if (fressian/bytes? pub-raw) pub-raw (fressian/hex->bytes (str pub-raw))))
                                                  vote-map (cond-> (assoc p :block-hash (or (:block-hash p) b-hash))
                                                             (nil? (:voter-signature p))
                                                             (assoc :voter-signature (if (fressian/bytes? sig)
                                                                                       (basalt/bytes->hex sig)
                                                                                       (str sig))))
                                                  eff-opts (cond-> (or pin-opts {})
                                                             (seq norm-vks) (assoc :validator-keys norm-vks)
                                                             strict-pqc-qc? (assoc :require-pqc-validator-qc? true))]
                                              (streamlet/verify-vote-signature vote-map pub-or-desc eff-opts))
                                            (catch #?(:clj Exception :cljs :default) _
                                              false)))
                                   (conj acc v-hex)
                                   acc)))
                             #{}
                             proofs)]
                        (>= (count valid-voters) q-thresh))))))))))

(defn handle-request-checkpoint
  "Handles a :request-checkpoint or :receive-request-checkpoint event.
   If :sender is present (incoming request from a peer), builds a checkpoint snapshot and emits :send-checkpoint to :sender.
   If local command (no :sender), emits :send-request-checkpoint to :target or all validators."
  [state event]
  (if-let [requester (:sender event)]
    (let [snap (build-checkpoint-snapshot state)]
      (if (and (pos? (long (:finalized-epoch snap 0)))
               (some? (:latest-finalized-block-hash snap)))
        {:state state
         :commands [{:type :send-checkpoint
                     :target requester
                     :checkpoint snap}]}
        {:state state :commands []}))
    (let [targets (if-let [t (:target event)]
                    [t]
                    (let [active-res (streamlet/resolve-active-validators state (or (:epoch state) 0))
                          vals-vec (if (:ok? active-res) (:validators active-res) (streamlet/extract-validator-hexes state))]
                      (vec (sort (remove #(streamlet/same-validator-key? % (:node-pubkey state)) vals-vec)))))]
      {:state state
       :commands (if (seq targets)
                   [{:type :send-request-checkpoint
                     :targets targets}]
                   [])})))

(defn handle-receive-checkpoint
  "Handles an incoming :receive-checkpoint event (INV-D15-4, B-CARB-2).
   Verifies the checkpoint quorum certificate and state digest fail-closed,
   and when finalized-epoch > :last-executed-finalized-epoch, installs the snapshot
   and roots the Streamlet block tree at :latest-finalized-block-hash."
  [state event]
  (let [checkpoint (or (:checkpoint event) event)
        snapshot (or (:snapshot checkpoint) checkpoint)
        fin-epoch (long (or (:finalized-epoch checkpoint) (:finalized-epoch snapshot) -1))
        last-exec (long (or (:last-executed-finalized-epoch state) 0))]
    (if-not (and (> fin-epoch last-exec)
                 (verify-checkpoint-qc? state checkpoint))
      {:state (update-in state [:diagnostics :invalid-checkpoint-rejected] (fnil inc 0))
       :commands [{:type :diagnose
                   :effect :diagnose
                   :reason :invalid-checkpoint-rejected
                   :finalized-epoch fin-epoch
                   :last-executed-finalized-epoch last-exec}]}
      (let [b-hash (or (:latest-finalized-block-hash checkpoint) (:latest-finalized-block-hash snapshot))
            raw-block (or (:latest-finalized-block checkpoint) (:latest-finalized-block snapshot))
            block-rec (streamlet/map->Block raw-block)
            depth (long (or (:depth checkpoint) (:depth snapshot) fin-epoch 1))
            restored-ledger (into {}
                                  (map (fn [[k v]]
                                         [(str k) (if (record? v) v (account/map->AccountState v))])
                                       (or (:ledger snapshot) {})))
            new-vals (vec (sort (distinct (keep streamlet/normalize-validator-hex
                                                (or (:validators snapshot)
                                                    (let [ar (streamlet/resolve-active-validators state (max 0 fin-epoch))]
                                                      (if (:ok? ar) (:validators ar) (streamlet/extract-validator-hexes state))))))))
            new-mesh (canonical-membership-mesh (or (:mesh-nodes snapshot) new-vals))
            active-peer-set (set/union (set new-vals) (set (keys new-mesh)))
            auto-peers (reduce (fn [m pk]
                                 (if (contains? m pk)
                                   m
                                   (if (and (string? pk)
                                            (or (= 64 (count pk)) (= 88 (count pk)))
                                            (re-matches #"^[0-9a-fA-F]+$" pk))
                                     (assoc m pk (fressian/hex->bytes pk))
                                     m)))
                               (or (:peers-map state) {})
                               active-peer-set)
            next-peers-map (select-keys auto-peers active-peer-set)
            next-last-pruned (max (long (or (:last-pruned-mint-epoch state) -1))
                                  (long (or (:last-pruned-mint-epoch snapshot) -1)))
            snap-ver (long (or (:snapshot-schema-version snapshot) 1))]
        {:state (cond-> (-> state
                            (merge (extract-v1-checkpoint-fields snapshot))
                            (assoc :ledger restored-ledger
                                   :last-pruned-mint-epoch next-last-pruned
                                   :validators new-vals
                                   :mesh-nodes new-mesh
                                   :peers-map next-peers-map
                                   :blocks {b-hash block-rec}
                                   :block-depths {b-hash depth}
                                   :notarized-blocks #{b-hash}
                                   :finalized-blocks #{b-hash}
                                   :executed-finalized-blocks #{b-hash}
                                   :executed-finalized-blocks-order [b-hash]
                                   :head-hash b-hash
                                   :latest-finalized-block-hash b-hash
                                   :last-executed-finalized-epoch fin-epoch
                                   :epoch (max (long (or (:epoch state) 0)) fin-epoch)
                                   :pending-receipts []
                                   :mempool [])
                            (assoc-in [:config :validators] new-vals)
                            (assoc-in [:config :mesh-nodes] new-mesh)
                            (assoc-in [:config :peers-map] next-peers-map)
                            (update-in [:diagnostics :checkpoints-applied] (fnil inc 0)))
                  (= 2 snap-ver)
                  (-> (dissoc :fee-scale-bps :treasury)
                      (merge (extract-v2-checkpoint-fields snapshot))
                      (assoc-in [:durable :bridge/htlc] (or (get-in snapshot [:durable :bridge/htlc]) {}))))
         :commands []}))))

(defn canonical-ledger-map
  "Normalizes a validator `:ledger` map (whether `AccountState` records or plain maps)
   into a deterministic sorted map of `{pubkey-str {:balance long :seq long :deps vec}}`.
   When `excluded-pubkeys` is provided (e.g. active committee validator reward accounts
   whose local transcript/minting timing may differ across nodes), those keys are omitted."
  ([ledger]
   (canonical-ledger-map ledger nil))
  ([ledger excluded-pubkeys]
   (let [excl (when (seq excluded-pubkeys)
                (into #{} (map #(string/lower-case (string/trim (str %)))) excluded-pubkeys))]
     (into (sorted-map)
           (keep (fn [[k v]]
                   (when (and k (map? v)
                              (not (and excl (contains? excl (string/lower-case (string/trim (str k)))))))
                     [(str k)
                      {:balance (long (or (:balance v) 0))
                       :seq (long (or (:seq v) 0))
                       :deps (vec (map str (or (:deps v) [])))}])))
           (or ledger {})))))

(defn canonical-ledger-hash
  "Computes the deterministic lowercase 64-char SHA-256 hex digest of a normalized ledger."
  ([ledger]
   (canonical-ledger-hash ledger nil))
  ([ledger excluded-pubkeys]
   (let [entries (mapv (fn [[k {:keys [balance seq deps]}]]
                         [k balance seq deps])
                       (canonical-ledger-map ledger excluded-pubkeys))]
     (string/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical entries)))))))

(defn- ledger-sync-signing-payload
  [nonce validator-pubkey finalized-epoch latest-block-hash ledger-hash]
  ["bitecho-ledger-sync-v1"
   (str (or nonce ""))
   (string/lower-case (string/trim (str (or validator-pubkey ""))))
   (long (or finalized-epoch 0))
   (str (or latest-block-hash ""))
   (string/lower-case (string/trim (str (or ledger-hash ""))))])

(defn build-signed-ledger-sync-response
  "Pure helper. Builds and signs a `:peer-ledger-sync-response` carrying this validator's
   authoritative finalized ledger snapshot for peer catch-up reconciliation."
  ([st nonce]
   (build-signed-ledger-sync-response st nil nonce))
  ([st validator-identity nonce]
   (let [val-pub (or (:node-pubkey st)
                     (:pubkey-hex validator-identity)
                     (when-let [pk (get-in st [:keypair :public])]
                       (if (string? pk) pk (basalt/bytes->hex pk))))
         val-priv (or (:node-private-key st)
                      (get-in st [:keypair :private])
                      (get-in validator-identity [:keypair :private])
                      (:privkey-bytes validator-identity)
                      (when-let [pk-hex (:privkey-hex validator-identity)]
                        (basalt/hex->bytes pk-hex)))
         fin-epoch (long (or (:last-executed-finalized-epoch st) 0))
         latest-hash (str (or (:latest-finalized-block-hash st) ""))
         active-vals (:validators st)
         norm-ledger (canonical-ledger-map (:ledger st) active-vals)
         l-hash (canonical-ledger-hash norm-ledger)
         epoch-burns (into (sorted-map)
                           (keep (fn [[ep amt]]
                                   (when (and (integer? ep) (number? amt))
                                     [(long ep) (long amt)])))
                           (or (:epoch-burns st) {}))]
     (when (and (string? val-pub) (not (string/blank? val-pub)) val-priv)
       (let [norm-pub (string/lower-case (string/trim val-pub))
             payload (ledger-sync-signing-payload nonce norm-pub fin-epoch latest-hash l-hash)
             sig (crypto/sign-canonical val-priv payload)
             sig-hex (string/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))]
         {:type :peer-ledger-sync-response
          :nonce (str (or nonce ""))
          :validator-pubkey norm-pub
          :finalized-epoch fin-epoch
          :latest-finalized-block-hash latest-hash
          :ledger-hash l-hash
          :ledger norm-ledger
          :epoch-burns epoch-burns
          :signature sig-hex})))))

(defn verify-ledger-sync-response
  "Fail-closed verification of a `:peer-ledger-sync-response` against the active committee
   and expected single-use `nonce`."
  [resp active-validators expected-nonce]
  (let [val-set (into #{} (map #(string/lower-case (string/trim (str %)))) (or active-validators []))
        vpk (when (and (map? resp) (string? (:validator-pubkey resp)))
              (string/lower-case (string/trim (:validator-pubkey resp))))
        sig (:signature resp)
        r-nonce (str (or (:nonce resp) ""))
        exp-nonce (str (or expected-nonce ""))]
    (cond
      (not (map? resp))
      {:ok? false :error :malformed-ledger-sync-response}

      (or (nil? vpk) (not (contains? val-set vpk)))
      {:ok? false :error :untrusted-validator}

      (not= r-nonce exp-nonce)
      {:ok? false :error :nonce-mismatch}

      (not (map? (:ledger resp)))
      {:ok? false :error :missing-ledger}

      (not= (string/lower-case (str (or (:ledger-hash resp) "")))
            (canonical-ledger-hash (:ledger resp)))
      {:ok? false :error :ledger-hash-mismatch}

      (not (and (string? sig) (not (string/blank? sig))))
      {:ok? false :error :missing-signature}

      :else
      (let [payload (ledger-sync-signing-payload
                     r-nonce vpk (:finalized-epoch resp)
                     (:latest-finalized-block-hash resp) (:ledger-hash resp))
            sig-ok? (try
                      (boolean (crypto/verify-canonical vpk payload sig))
                      (catch #?(:clj Exception :cljs :default) _ false))]
        (if sig-ok?
          {:ok? true :response (assoc resp :validator-pubkey vpk)}
          {:ok? false :error :invalid-signature})))))

(defn- ledger-quorum-threshold
  [n]
  (let [n-long (long (max 0 (or n 0)))]
    (if (zero? n-long)
      1
      (long #?(:clj (Math/ceil (/ (* 2.0 n-long) 3.0))
               :cljs (js/Math.ceil (/ (* 2.0 n-long) 3.0)))))))

(def ^:const max-ledger-sync-lag-epochs
  "Maximum allowed lag (`local-fin - median-peer-fin`) when adopting a quorum ledger
   reconciliation response across an in-flight epoch tick (Axiom v3 M1)."
  2)

(defn reconcile-quorum-ledger-sync
  "Pure fail-closed quorum ledger reconciler.
   Verifies peer `:peer-ledger-sync-response` maps against `(:validators state)` and `expected-nonce`,
   rejects stale-epoch rollbacks (`peer-fin-epoch < min-accepted-fin`, bounded by
   `max-ledger-sync-lag-epochs`), and requires `>= ceil(2N/3)` distinct committee validators
   agreeing on the exact same `canonical-ledger-hash` (within `max-epoch-skew = 15`).
   Returns `[new-state effects]` with counted `:diagnose` effects."
  [state responses expected-nonce]
  (let [active-vals (vec (or (:validators state) []))
        q-size (ledger-quorum-threshold (count active-vals))
        local-fin (long (or (:last-executed-finalized-epoch state) 0))
        req-fin (get-in state [:ledger-sync :request-finalized-epoch])
        min-accepted-fin (if (integer? req-fin)
                           (min local-fin (long req-fin))
                           local-fin)
        deduped (vals (into {}
                            (keep (fn [r]
                                    (when (and (map? r) (string? (:validator-pubkey r)))
                                      [(string/lower-case (string/trim (:validator-pubkey r))) r])))
                            (or responses [])))
        verifications (mapv #(verify-ledger-sync-response % active-vals expected-nonce) deduped)
        error-counts (frequencies (keep :error (remove :ok? verifications)))
        valid-resps (->> verifications
                         (filter :ok?)
                         (map :response)
                         (filter #(>= (long (or (:finalized-epoch %) 0)) min-accepted-fin))
                         vec)
        rejected-cnt (- (count deduped) (count valid-resps))]
    (if (< (count valid-resps) q-size)
      [state [{:type :diagnose
               :effect :diagnose
               :reason :ledger-quorum-sync-unmet
               :valid-count (count valid-resps)
               :rejected-count rejected-cnt
               :error-counts error-counts
               :quorum-size q-size}]]
      (let [by-hash (group-by :ledger-hash valid-resps)
            [top-hash agreeing] (apply max-key (fn [[_ rs]] (count rs)) by-hash)
            local-hash (canonical-ledger-hash (:ledger state) active-vals)
            epochs (vec (sort (map #(long (or (:finalized-epoch %) 0)) agreeing)))
            skew (- (peek epochs) (first epochs))]
        (cond
          (< (count agreeing) q-size)
          [state [{:type :diagnose
                   :effect :diagnose
                   :reason :ledger-quorum-sync-disagreement
                   :agreeing-count (count agreeing)
                   :quorum-size q-size}]]

          (= local-hash top-hash)
          [(-> state
               (assoc :needs-ledger-reconcile? false)
               (assoc-in [:ledger-sync :phase] :idle))
           [{:type :diagnose
             :effect :diagnose
             :reason :ledger-quorum-already-synced
             :ledger-hash local-hash
             :quorum-count (count agreeing)}]]

          (> skew 15)
          [state [{:type :diagnose
                   :effect :diagnose
                   :reason :ledger-quorum-sync-epoch-skew
                   :skew skew
                   :quorum-size q-size}]]

          :else
          (let [median-epoch (nth epochs (quot (dec (count epochs)) 2))
                lag (- local-fin median-epoch)
                local-ahead-burns? (boolean
                                    (some (fn [[ep amt]]
                                            (and (integer? ep)
                                                 (> (long ep) median-epoch)
                                                 (pos? (long (or amt 0)))))
                                          (or (:epoch-burns state) {})))]
            (cond
              (> lag max-ledger-sync-lag-epochs)
              [(assoc-in state [:ledger-sync :phase] :idle)
               [{:type :diagnose
                 :effect :diagnose
                 :reason :ledger-quorum-sync-stale-lag
                 :local-fin local-fin
                 :median-epoch median-epoch
                 :lag lag
                 :max-lag max-ledger-sync-lag-epochs}]]

              local-ahead-burns?
              [(assoc-in state [:ledger-sync :phase] :idle)
               [{:type :diagnose
                 :effect :diagnose
                 :reason :ledger-quorum-sync-ahead-burns
                 :local-fin local-fin
                 :median-epoch median-epoch
                 :lag lag}]]

              :else
              (let [best (first (filter #(= (long (or (:finalized-epoch %) 0)) median-epoch) agreeing))
                    val-set (into #{} (map #(string/lower-case (string/trim (str %)))) active-vals)
                    preserved-val-accts (into {}
                                              (filter (fn [[pk _]]
                                                        (contains? val-set (string/lower-case (string/trim (str pk))))))
                                              (or (:ledger state) {}))
                    rebuilt-user-ledger (into {}
                                              (keep (fn [[pk entry]]
                                                      (when-not (contains? val-set (string/lower-case (string/trim (str pk))))
                                                        [pk (account/map->AccountState
                                                             {:balance (long (or (:balance entry) 0))
                                                              :seq (long (or (:seq entry) 0))
                                                              :deps (vec (or (:deps entry) []))})])))
                                              (:ledger best))
                    rebuilt-ledger (merge preserved-val-accts rebuilt-user-ledger)
                    dropped-local-cnt (count (remove #(contains? rebuilt-ledger %)
                                                     (keys (or (:ledger state) {}))))
                    merged-burns (merge (or (:epoch-burns state) {})
                                        (or (:epoch-burns best) {}))
                    new-fin (max local-fin median-epoch)
                    new-state (-> state
                                  (assoc :ledger rebuilt-ledger
                                         :epoch-burns merged-burns
                                         :last-executed-finalized-epoch new-fin
                                         :needs-ledger-reconcile? false)
                                  (assoc-in [:ledger-sync :phase] :idle)
                                  (update-in [:diagnostics :ledger-quorum-reconciled] (fnil inc 0)))]
                [new-state [{:type :diagnose
                             :effect :diagnose
                             :reason :ledger-quorum-reconciled
                             :before-hash local-hash
                             :after-hash top-hash
                             :quorum-count (count agreeing)
                             :dropped-local-accounts dropped-local-cnt
                             :finalized-epoch new-fin}]]))))))))

(defn- maybe-emit-ledger-sync-request
  "When `:needs-ledger-reconcile?` is set on `state` and no sync is already in flight
   (or `force-retry?` is true on a new tick), transitions `:ledger-sync` to `:syncing`
   and appends a `:send-ledger-sync-request` command to all other committee validators."
  ([state commands]
   (maybe-emit-ledger-sync-request state commands false))
  ([state commands force-retry?]
   (let [my-pk (:node-pubkey state)
         vals-list (vec (or (:validators state) []))
         targets (vec (remove #{my-pk} vals-list))
         ls (:ledger-sync state)
         syncing? (= :syncing (:phase ls))
         cur-ep (long (or (:epoch state) 0))
         req-ep (long (or (:request-epoch ls) -100))
         in-flight-accumulating? (and syncing?
                                      (<= (- cur-ep req-ep) 2))]
     (if (and (:needs-ledger-reconcile? state)
              (seq targets)
              (not in-flight-accumulating?)
              (or force-retry? (not syncing?)))
       (let [next-gen (inc (long (or (:generation ls) 0)))
             nonce (str "ls-" (or my-pk "node") "-" cur-ep "-" next-gen)
             req-fin (long (or (:last-executed-finalized-epoch state) 0))
             st' (assoc state :ledger-sync {:phase :syncing
                                            :generation next-gen
                                            :nonce nonce
                                            :request-epoch cur-ep
                                            :request-finalized-epoch req-fin
                                            :responses {}})
             req-cmd {:type :send-ledger-sync-request
                      :targets targets
                      :nonce nonce}]
         {:state st' :commands (conj (vec commands) req-cmd)})
       {:state state :commands (vec commands)}))))

(defn- handle-receive-ledger-sync-request
  [state event]
  (let [sender (:sender event)
        norm-sender (when (string? sender) (string/lower-case (string/trim sender)))
        val-set (into #{} (map #(string/lower-case (string/trim (str %)))) (or (:validators state) []))
        authorized? (and norm-sender (contains? val-set norm-sender))
        nonce (str (or (:nonce event) ""))
        resp (when authorized?
               (build-signed-ledger-sync-response state nonce))]
    (if (and resp sender)
      {:state state
       :commands [{:type :send-ledger-sync-response
                   :target sender
                   :response resp}]}
      {:state (update-in state [:diagnostics :unauthorized-ledger-sync-request] (fnil inc 0))
       :commands [{:type :diagnose :effect :diagnose :reason :unauthorized-ledger-sync-request}]})))

(defn- handle-receive-ledger-sync-response
  [state event]
  (let [ls (:ledger-sync state)
        resp (:response event)
        vpk (when (map? resp) (:validator-pubkey resp))]
    (if (and (= :syncing (:phase ls))
             (string? vpk)
             (= (str (:nonce resp)) (str (:nonce ls))))
      (let [next-resps (assoc (or (:responses ls) {}) vpk resp)
            st1 (assoc-in state [:ledger-sync :responses] next-resps)
            [st2 effs] (reconcile-quorum-ledger-sync st1 (vals next-resps) (:nonce ls))]
        {:state st2 :commands effs})
      {:state (update-in state [:diagnostics :stale-ledger-sync-response] (fnil inc 0))
       :commands [{:type :diagnose :effect :diagnose :reason :stale-ledger-sync-response}]})))

(defn- credit-echo-ledger
  [state principal amt]
  (if (and (some? principal) (integer? amt) (pos? amt))
    (let [pid (resolve-ledger-id state principal)
          acct (get-in state [:ledger pid] (account/map->AccountState {:balance 0 :seq 0 :deps []}))]
      (assoc-in state [:ledger pid] (assoc acct :balance (+ (long (or (:balance acct) 0)) amt))))
    state))

(defn- apply-lock-rollup-escrow
  [state event]
  (let [r-ledger (or (:rollup-ledger state) (rollup/init-rollup-ledger))
        res (rollup/lock-dac-escrow r-ledger event)]
    (if-not (:ok? res)
      (let [err (:error res)]
        {:state (update-in state [:diagnostics err] (fnil inc 0))
         :commands [{:type :diagnose :effect :diagnose :reason err :dac-id (:dac-id event)}]})
      (let [asset-id (:asset-id event)
            cap (long (:cap event))
            payer (:payer event)]
        (if (= :ECHO asset-id)
          (let [pid (resolve-ledger-id state payer)
                acct (get-in state [:ledger pid])
                bal (long (or (:balance acct) 0))]
            (if (< bal cap)
              {:state (update-in state [:diagnostics :insufficient-balance-for-rollup-escrow] (fnil inc 0))
               :commands [{:type :diagnose :effect :diagnose :reason :insufficient-balance-for-rollup-escrow
                           :dac-id (:dac-id event) :balance bal :required cap}]}
              {:state (-> state
                          (assoc-in [:ledger pid] (assoc acct :balance (- bal cap)))
                          (assoc :rollup-ledger (:ledger res)))
               :commands []}))
          {:state (assoc state :rollup-ledger (:ledger res))
           :commands []})))))

(defn- apply-rollup-subnet-charges
  [state event]
  (let [vouchers (vec (or (:vouchers event) (when-let [v (:voucher event)] [v]) []))
        split-policy (or (get-in state [:config :default-split-policy])
                         receipt/default-split-policy)
        min-amt (or (get-in state [:config :min-rollup-amt]) 1)
        closeout? (boolean (:closeout? event))
        cur-ep (long (or (:epoch state) 0))]
    (reduce
     (fn [{:keys [state commands]} v]
       (let [r-ledger (or (:rollup-ledger state) (rollup/init-rollup-ledger))
             res (rollup/settle-rollup-voucher
                  r-ledger v
                  {:split-policy split-policy
                   :min-rollup-amt min-amt
                   :closeout? closeout?
                   :current-epoch cur-ep})]
         (if-not (:ok? res)
           (let [err (:error res)]
             {:state (update-in state [:diagnostics err] (fnil inc 0))
              :commands (conj commands {:type :diagnose :effect :diagnose :reason err :dac-id (:dac-id v)})})
           (let [{:keys [ledger asset-id operator-credit subnet-credit echo-burn-for-mint]} res
                 treasury (:treasury-principal split-policy)
                 st1 (assoc state :rollup-ledger ledger)
                 st2 (if (= :ECHO asset-id)
                       (-> st1
                           (credit-echo-ledger (:operator v) operator-credit)
                           (credit-echo-ledger treasury subnet-credit)
                           (update :total-burned (fnil + 0) echo-burn-for-mint)
                           (update-in [:epoch-burns cur-ep] (fnil + 0) echo-burn-for-mint))
                       st1)]
             {:state st2 :commands commands}))))
     {:state state :commands []}
     vouchers)))

(defn- apply-refund-rollup-escrow
  [state event]
  (let [r-ledger (or (:rollup-ledger state) (rollup/init-rollup-ledger))
        cur-ep (long (or (:epoch state) 0))
        res (rollup/refund-expired-escrow r-ledger (:dac-id event) cur-ep)]
    (if-not (:ok? res)
      (let [err (:error res)]
        {:state (update-in state [:diagnostics err] (fnil inc 0))
         :commands [{:type :diagnose :effect :diagnose :reason err :dac-id (:dac-id event)}]})
      (let [st1 (assoc state :rollup-ledger (:ledger res))
            st2 (if (= :ECHO (:asset-id res))
                  (credit-echo-ledger st1 (:payer res) (:refunded-amt res))
                  st1)]
        {:state st2 :commands []}))))

(defn- apply-transition-physics-receipt-policy
  [state event]
  (let [pol (or (:physics-receipt-policy state) (receipt/init-physics-receipt-policy))
        p-ev (assoc (or (:policy-event event) event)
                    :current-epoch (long (or (:epoch state) 0)))
        ctx {:w4-ms-members (or (get-in state [:config :w4-ms-members]) [])
             :threshold (or (get-in state [:config :w4-ms-threshold]) 2)}
        [pol' fx] (receipt/transition-physics-receipt-policy pol p-ev ctx)
        st' (reduce (fn [s f]
                      (if (= :diagnose (:effect f))
                        (update-in s [:diagnostics (or (:reason f) :physics-policy-diagnose)] (fnil inc 0))
                        s))
                    (assoc state :physics-receipt-policy pol')
                    fx)]
    {:state st'
     :commands (mapv #(assoc % :type :diagnose) fx)}))

(defn- htlc-hex [x] (when x (if (string? x) x (basalt/bytes->hex x))))

(defn- htlc-claim-state
  [state hid cur-ep]
  (if (contains? (get-in state [:durable :bridge/htlc :htlcs]) hid)
    state
    (if-let [pl (some #(when (and (= :htlc-lock (:type %)) (= hid (:htlc-id %))) %) (:pending-receipts state))]
      (or (:state (htlc/apply-consensus-htlc-lock
                   state (assoc pl
                                :sender (resolve-ledger-id state (or (:payer pl) (:sender pl)))
                                :receiver (resolve-ledger-id state (:receiver pl))
                                :current-epoch cur-ep)))
          state)
      state)))

(defn- htlc-apply-tx
  [state r cur-ep]
  (case (:type r)
    :htlc-lock (htlc/apply-consensus-htlc-lock
                state (assoc r
                             :sender (resolve-ledger-id state (or (:payer r) (:sender r)))
                             :receiver (resolve-ledger-id state (:receiver r))
                             :current-epoch cur-ep))
    :htlc-claim (htlc/apply-consensus-htlc-claim
                 (htlc-claim-state state (:htlc-id r) cur-ep)
                 (assoc r :caller (resolve-ledger-id state (or (:caller r) (:sender r))) :current-epoch cur-ep))
    :htlc-refund (htlc/apply-consensus-htlc-refund state (assoc r :current-epoch cur-ep))))

(defn- htlc-actor-authorized?
  [state event actor-id sender-hex]
  (let [rot-reg (:rotation-registry state)]
    (cond
      (and rot-reg (string? actor-id) (not (:ok? (principal/check-dual-identity-write rot-reg actor-id)))) false
      (and (string? actor-id) (string/starts-with? (string/lower-case actor-id) "echp1"))
      (payer-write-authorized? state event actor-id sender-hex)
      :else (or (nil? sender-hex) (= actor-id sender-hex) (verify-receipt-sig? event actor-id)))))

(defn- handle-htlc-event
  "L-C1B-2: Thin pure consensus admission & execution reducer for `:htlc-lock`, `:htlc-claim`, `:htlc-refund`."
  [state event]
  (let [ev-type (:type event)
        cur-ep (long (if (and (consensus-mode? state) (pos? (long (or (:epoch state) 0))))
                       (:epoch state) (or (:epoch event) (:epoch state) 0)))
        sender-hex (htlc-hex (:sender event))
        actor-hex (case ev-type
                    :htlc-lock (htlc-hex (or (:payer event) (:sender event)))
                    :htlc-claim (htlc-hex (or (:caller event) (:sender event)))
                    nil)
        rcpt (cond-> (select-keys event [:type :receipt-id :htlc-id :payer :receiver :asset-id :amount
                                         :hashlock :timelock-epoch :pair-role :caller :preimage :epoch
                                         :signature :principal-proof])
               (= :htlc-lock ev-type) (assoc :payer actor-hex)
               (= :htlc-claim ev-type) (assoc :caller actor-hex))
        reject #(do {:state state
                     :commands [{:type :diagnose :effect :diagnose :reason :htlc-tx-rejected :verb ev-type :error %}]})]
    (cond
      (and (not= :htlc-refund ev-type) (not (htlc-actor-authorized? state event actor-hex sender-hex)))
      (reject :htlc-unauthorized)

      (and (= :htlc-lock ev-type) (consensus-mode? state) (= :ECHO (or (:asset-id rcpt) :ECHO))
           (< (spendable-balance state (resolve-ledger-id state actor-hex)) (long (or (:amount rcpt) 0))))
      (reject :htlc-insufficient-balance)

      :else
      (let [res (htlc-apply-tx state rcpt cur-ep)]
        (if-not (:ok? res)
          (reject (:error res))
          (if (consensus-mode? state)
            (let [rid (or (:receipt-id rcpt) (str (name ev-type) ":" (:htlc-id rcpt)))
                  staged (stage-receipt state (assoc rcpt :receipt-id rid :type ev-type))]
              (if (:ok? staged)
                {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                (reject :htlc-stage-failed)))
            {:state (:state res) :commands []}))))))

(defn- attach-cell-shadow-mirror
  "Wave 50: Mirrors legacy locked-value transitions into ephemeral `:cell-shadow` when
   `:shadow-read-only` is active. Zero-overhead no-op when disabled; never mutates consensus fields."
  [prev-state res]
  (if (and (map? res) (map? (:state res)) (= :shadow-read-only (get-in prev-state [:cell-shadow :mode])))
    (let [next-st (:state res)
          [sh' fx] (cell-shadow/mirror-state-transition prev-state next-st)]
      (cond-> (assoc res :state (assoc next-st :cell-shadow sh'))
        (seq fx) (update :commands into (mapv #(assoc % :type :diagnose) fx))))
    res))

(defn handle-event
  "Pure root reducer. Takes the current state and an event,
   returns a map with :state (new state) and :commands (side-effects to perform)."
  [state event]
  (attach-cell-shadow-mirror
   state
   (let [event-subnet (or (:subnet-id event) (get event "subnet-id"))
         state-subnet (or (:subnet-id state) "global")
         net-uri (state-network-uri state)]
     (cond
       (and (some? event-subnet)
            (not (contains? #{:bounty-create :bounty-settle :lock-rollup-escrow :rollup-subnet-charges :refund-rollup-escrow} (:type event)))
            (not= (str event-subnet) "*")
            (not= (str state-subnet) "*")
            (not (config/equivalent-subnet-id? event-subnet state-subnet net-uri)))
       {:state (update-in state [:diagnostics :subnet-mismatch-dropped] (fnil inc 0))
        :commands [{:type :diagnose
                    :effect :diagnose
                    :reason :subnet-mismatch-dropped
                    :event-subnet event-subnet
                    :state-subnet state-subnet}]}

       (foreign-network-replay? state event)
       {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
        :commands [{:type :diagnose
                    :effect :diagnose
                    :reason :network-replay-rejected
                    :expected-network-uri net-uri
                    :actual-network-uri (or (:network-uri event) (get event "network-uri"))}]}

       (and (integer? (:network-generation event))
            (< (long (:network-generation event)) (long (or (:network-generation state) 1))))
       (let [g-res (deploy/validate-envelope-network-generation state event)]
         {:state (:state g-res)
          :commands (:effects g-res)})

       :else
       (case (:type event)
         :principal-rotate (let [rec (:record event)
                                 dsa-prov (or (:dsa-provider event) (pqc/default-mldsa65-provider))
                                 r (apply-principal-rotation state rec dsa-prov)]
                             (if-not (:ok? r)
                               {:state (:state r) :commands [(:diagnose r)]}
                               (if (consensus-mode? state)
                                 (let [rid (or (:receipt-id event)
                                               (str "principal-rotate:" (:prev-principal-id rec) ":" (:new-principal-id rec)))
                                       rcpt {:type :principal-rotate
                                             :receipt-id rid
                                             :record rec}
                                       staged (stage-receipt state rcpt)]
                                   (if (:ok? staged)
                                     {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                                     {:state state :commands []}))
                                 {:state (:state r) :commands []})))
         :stage-config-pointer (let [ptr (:pointer event)
                                     r (deploy/stage-config-pointer state ptr {:bft? (consensus-mode? state)})]
                                 (if-not (:ok? r)
                                   {:state (:state r) :commands (:effects r)}
                                   (if (consensus-mode? state)
                                     (if (:idempotent? r)
                                       {:state state :commands []}
                                       (let [p (:pointer r)
                                             rid (or (:receipt-id event)
                                                     (str "config-pointer-stage:" (:config-hash p) ":" (:seq p)))
                                             rcpt {:type :config-pointer-stage
                                                   :receipt-id rid
                                                   :pointer (dissoc p :staged-by-bft?)}
                                             staged (stage-receipt state rcpt)]
                                         (if (:ok? staged)
                                           {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                                           {:state state :commands []})))
                                     {:state (:state r) :commands (:effects r)})))
         :genesis-reset (let [r (deploy/execute-balance-preserving-genesis-reset
                                 state
                                 (:reset-pointer event)
                                 (:preserved-accounts-blob event))]
                          {:state (:state r) :commands (:effects r)})
         :contagion-broadcast (handle-contagion-broadcast state event)
         :tick (handle-tick state event)
         :broadcast (handle-broadcast state event)
         :signaling-burn (handle-signaling-burn state event)
         :settle-intent (handle-settle-intent state event)
         :lock-intent (handle-lock-intent state event)
         :release-intent (handle-release-intent state event)
         :refund-intent (handle-refund-intent state event)
         (:htlc-lock :htlc-claim :htlc-refund) (handle-htlc-event state event)
         :bounty-create
         (let [rcpt (cond-> (dissoc event :sender :sender-pubkey-bytes :rng :protocol-version :dac
                                    :envelope-version "envelope-version" "envelope_version")
                      (nil? (:receipt-id event)) (assoc :receipt-id (str "bounty-rcpt-" (:bounty-id event))))
               m-pub (or (:maintainer-pubkey rcpt) (:payer rcpt))
               m-id (canonical-bounty-party-id state m-pub)
               pproof (or (:principal-proof rcpt) (get rcpt "principal_proof"))]
           (cond
             (and (map? pproof) (not (receipt-sig-valid-or-exempt? state rcpt (or m-id m-pub))))
             {:state (update-in state [:diagnostics :non-proof-preserving-pqc-receipt] (fnil inc 0))
              :commands [{:type :diagnose
                          :effect :diagnose
                          :reason :non-proof-preserving-pqc-receipt
                          :verb :bounty-create
                          :sender m-pub}]}

             (not (validate-gossiped-receipt? state rcpt))
             {:state (update-in state [:diagnostics :invalid-bounty-create] (fnil inc 0))
              :commands [{:type :diagnose
                          :effect :diagnose
                          :reason :invalid-bounty-create
                          :bounty-id (:bounty-id rcpt)}]}

             (consensus-mode? state)
             (let [staged (stage-receipt state rcpt)]
               (if (:ok? staged)
                 {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                 {:state state :commands []}))

             :else
             (let [bounty-id (:bounty-id rcpt)
                   gross (long (or (:gross-amount rcpt) (:amount rcpt) 0))
                   take-bps (long (or (:take-bps rcpt) 50))
                   builder-bps (long (or (:builder-bps rcpt) 8450))
                   proto-take (quot (* gross take-bps) 10000)
                   b-net (quot (* gross builder-bps) 10000)
                   a-net (- gross (+ proto-take b-net))
                   existing (get-in state [:bounty-escrows bounty-id])]
               (if (or (nil? m-id) (some? existing))
                 {:state (update-in state [:diagnostics :invalid-bounty-create] (fnil inc 0))
                  :commands []}
                 (let [m-acct (get-in state [:ledger m-id])
                       new-m (assoc m-acct :balance (- (long (or (:balance m-acct) 0)) gross))
                       escrow-entry {:bounty-id bounty-id
                                     :maintainer-pubkey m-id
                                     :subnet-id (or (:subnet-id rcpt) "global")
                                     :target-bip-cid (or (:target-bip-cid rcpt) (:bip-cid rcpt))
                                     :gross-amount gross
                                     :take-bps take-bps
                                     :builder-bps builder-bps
                                     :protocol-take proto-take
                                     :builder-net b-net
                                     :auditor-net a-net
                                     :created-epoch (or (:epoch rcpt) (:epoch state 0))
                                     :status :locked}]
                   {:state (-> state
                               (assoc-in [:ledger m-id] new-m)
                               (assoc-in [:bounty-escrows bounty-id] escrow-entry))
                    :commands []})))))
         :bounty-settle
         (let [rcpt (cond-> (dissoc event :sender :sender-pubkey-bytes :rng :protocol-version :dac
                                    :envelope-version "envelope-version" "envelope_version")
                      (nil? (:receipt-id event)) (assoc :receipt-id (str "bounty-settle-rcpt-" (:bounty-id event))))
               m-pub (:maintainer-pubkey rcpt)
               m-id (canonical-bounty-party-id state m-pub)
               pproof (or (:principal-proof rcpt) (get rcpt "principal_proof"))]
           (cond
             (and (map? pproof) (not (receipt-sig-valid-or-exempt? state rcpt (or m-id m-pub))))
             {:state (update-in state [:diagnostics :non-proof-preserving-pqc-receipt] (fnil inc 0))
              :commands [{:type :diagnose
                          :effect :diagnose
                          :reason :non-proof-preserving-pqc-receipt
                          :verb :bounty-settle
                          :sender m-pub}]}

             (not (validate-gossiped-receipt? state rcpt))
             {:state (update-in state [:diagnostics :invalid-bounty-settle] (fnil inc 0))
              :commands [{:type :diagnose
                          :effect :diagnose
                          :reason :invalid-bounty-settle
                          :bounty-id (:bounty-id rcpt)}]}

             (consensus-mode? state)
             (let [staged (stage-receipt state rcpt)]
               (if (:ok? staged)
                 {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                 {:state state :commands []}))

             :else
             (let [bounty-id (:bounty-id rcpt)
                   b-escrow (get-in state [:bounty-escrows bounty-id])
                   builder-hex (canonical-bounty-party-id state (:builder-pubkey rcpt))
                   auditor-hex (canonical-bounty-party-id state (:auditor-pubkey rcpt))
                   escrow-m-id (when b-escrow (canonical-bounty-party-id state (:maintainer-pubkey b-escrow)))
                   claim (:claim rcpt)
                   m-als (when m-id (bounty-role-aliases state m-pub (:maintainer-pubkey b-escrow) (get-in claim [:maintainer :pubkey])))
                   b-als (when builder-hex (bounty-role-aliases state (:builder-pubkey rcpt) (get-in claim [:builder :pubkey])))
                   a-als (when auditor-hex (bounty-role-aliases state (:auditor-pubkey rcpt) (get-in claim [:auditor :pubkey])))]
               (if-not (and b-escrow (= :locked (:status b-escrow))
                            m-id builder-hex auditor-hex escrow-m-id
                            (= m-id escrow-m-id)
                            (principal/identity-aliases-disjoint? b-als a-als)
                            (principal/identity-aliases-disjoint? m-als b-als)
                            (principal/identity-aliases-disjoint? m-als a-als))
                 {:state (update-in state [:diagnostics :invalid-bounty-settle] (fnil inc 0))
                  :commands []}
                 (let [b-net (long (or (:builder-net b-escrow) 0))
                       a-net (long (or (:auditor-net b-escrow) 0))
                       proto-take (long (or (:protocol-take b-escrow) 0))
                       created-ep (or (:created-epoch b-escrow) (:epoch state 0))
                       ledger-0 (:ledger state)
                       b-acct (get ledger-0 builder-hex
                                   (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                       new-b (assoc b-acct :balance (+ (or (:balance b-acct) 0) b-net))
                       ledger-1 (assoc ledger-0 builder-hex new-b)
                       a-acct (get ledger-1 auditor-hex
                                   (account/map->AccountState {:balance 0 :seq 0 :deps []}))
                       new-a (assoc a-acct :balance (+ (or (:balance a-acct) 0) a-net))
                       ledger-2 (assoc ledger-1 auditor-hex new-a)
                       updated-escrow (assoc b-escrow
                                             :status :settled
                                             :builder-pubkey builder-hex
                                             :auditor-pubkey auditor-hex
                                             :settled-epoch (:epoch state 0)
                                             :claim (:claim rcpt))]
                   {:state (-> state
                               (assoc :ledger ledger-2)
                               (assoc-in [:bounty-escrows bounty-id] updated-escrow)
                               (update :total-burned (fnil + 0) proto-take)
                               (update-in [:epoch-settlement-takes created-ep] (fnil + 0) proto-take))
                    :commands []})))))
         :vault-create (let [cur-ep (long (or (:epoch state) 0))
                             signed-ep (long (or (:created-epoch event) cur-ep))]
                         (if (> (abs (- cur-ep signed-ep)) 5)
                           {:state (update-in state [:diagnostics :vault-create-epoch-skew-rejected] (fnil inc 0))
                            :commands [{:type :diagnose :effect :diagnose :reason :vault-create-epoch-skew-rejected :cur-ep cur-ep :signed-ep signed-ep}]}
                           (let [rcpt (-> (select-keys event [:type :receipt-id :vault-id :entity-uri :custody-bucket
                                                              :puzzle-hash :balance :created-epoch :payer :signature
                                                              :funding-source :root-signatures :signatures :owner-signatures
                                                              :principal-proof :nonce])
                                          (assoc :created-epoch signed-ep))
                                 chk (vault/create-vault (with-state-network-uri state) rcpt)]
                             (if-not (:ok? chk)
                               {:state (:state chk) :commands (vec (or (:effects chk) []))}
                               (if (consensus-mode? state)
                                 (let [rid (or (:receipt-id rcpt) (str "vault-create:" (:vault-id rcpt) ":" signed-ep))
                                       staged (stage-receipt state (assoc rcpt :receipt-id rid :type :vault-create))]
                                   (if (:ok? staged)
                                     {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                                     {:state state :commands []}))
                                 {:state (:state chk) :commands []})))))
         :vault-spend-dac-issue (let [cur-ep (long (or (:epoch state) 0))
                                      signed-ep (long (or (:issued-epoch event) cur-ep))]
                                  (if (> (abs (- cur-ep signed-ep)) 5)
                                    {:state (update-in state [:diagnostics :vault-dac-epoch-skew-rejected] (fnil inc 0))
                                     :commands [{:type :diagnose :effect :diagnose :reason :vault-dac-epoch-skew-rejected :cur-ep cur-ep :signed-ep signed-ep}]}
                                    (let [rcpt (-> (select-keys event [:type :receipt-id :dac-id :vault-id :holder-pubkey
                                                                       :max-per-epoch-bps :issued-epoch :expires-epoch
                                                                       :signer-pubkey :issuer-pubkey :revoker-pubkey
                                                                       :signature :signatures :owner-signatures :root-signatures
                                                                       :principal-proof :nonce])
                                                   (assoc :issued-epoch signed-ep))
                                          chk (vault/issue-vault-spend-dac (with-state-network-uri state) rcpt)]
                                      (if-not (:ok? chk)
                                        {:state (:state chk) :commands (vec (or (:effects chk) []))}
                                        (if (consensus-mode? state)
                                          (let [rid (or (:receipt-id rcpt) (str "vdac-issue:" (:vault-id rcpt) ":" (:dac-id rcpt)))
                                                staged (stage-receipt state (assoc rcpt :receipt-id rid :type :vault-spend-dac-issue))]
                                            (if (:ok? staged)
                                              {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                                              {:state state :commands []}))
                                          {:state (:state chk) :commands []})))))
         :vault-spend-dac-spend (let [cur-ep (long (or (:epoch state) 0))
                                      signed-ep (long (or (:epoch event) cur-ep))
                                      dac (get-in state [:vault-spend-dacs (:dac-id event)])
                                      expired-now? (and dac (>= cur-ep (long (or (:expires-epoch dac) 0))))]
                                  (if (or (> (abs (- cur-ep signed-ep)) 5) expired-now?)
                                    (let [reason (if expired-now?
                                                   :vault-dac-expired-at-admission
                                                   :vault-dac-epoch-skew-rejected)]
                                      {:state (update-in state [:diagnostics reason] (fnil inc 0))
                                       :commands [{:type :diagnose :effect :diagnose :reason reason :cur-ep cur-ep :signed-ep signed-ep}]})
                                    (let [rcpt (-> (select-keys event [:type :receipt-id :dac-id :vault-id :receiver
                                                                       :amount :epoch :signature :holder-signature
                                                                       :principal-proof :nonce])
                                                   (assoc :epoch signed-ep))
                                          chk (vault/spend-via-vault-dac (with-state-network-uri state) rcpt)]
                                      (if-not (:ok? chk)
                                        {:state (:state chk) :commands (vec (or (:effects chk) []))}
                                        (if (consensus-mode? state)
                                          (let [rid (or (:receipt-id rcpt) (str "vdac-spend:" (:vault-id rcpt) ":" (:dac-id rcpt) ":" (:epoch rcpt) ":" (:amount rcpt)))
                                                staged (stage-receipt state (assoc rcpt :receipt-id rid :type :vault-spend-dac-spend))]
                                            (if (:ok? staged)
                                              {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                                              {:state state :commands []}))
                                          {:state (:state chk) :commands []})))))
         :vault-spend-dac-revoke (let [rcpt (select-keys event [:type :receipt-id :dac-id :vault-id
                                                                :signer-pubkey :issuer-pubkey :revoker-pubkey
                                                                :signature :signatures :owner-signatures :root-signatures
                                                                :principal-proof :nonce])
                                       chk (vault/revoke-vault-spend-dac (with-state-network-uri state) rcpt)]
                                   (if-not (:ok? chk)
                                     {:state (:state chk) :commands (vec (or (:effects chk) []))}
                                     (if (consensus-mode? state)
                                       (let [rid (or (:receipt-id rcpt) (str "vdac-revoke:" (:vault-id rcpt) ":" (:dac-id rcpt)))
                                             staged (stage-receipt state (assoc rcpt :receipt-id rid :type :vault-spend-dac-revoke))]
                                         (if (:ok? staged)
                                           {:state (:state staged) :commands (receipt-gossip-commands state staged)}
                                           {:state state :commands []}))
                                       {:state (:state chk) :commands []})))
         :reconfigure-membership (handle-reconfigure-membership state event)
         :receive-receipt (handle-receive-receipt state event)
         :request-checkpoint (handle-request-checkpoint state event)
         :receive-request-checkpoint (handle-request-checkpoint state event)
         :receive-checkpoint (handle-receive-checkpoint state event)
         :epoch-mint (handle-epoch-mint state event)
         :apply-epoch-mint (handle-epoch-mint state event)
         :submit-transcript (handle-submit-transcript state event)
         :register-home-set (handle-register-home-set state event)
         :receive-offer-header (handle-receive-offer-header state event)
         :receive-push-view (handle-receive-push-view state event)
         :receive-summary (handle-receive-summary state event)
         :receive-subscribe (handle-receive-subscribe state event)
         :receive-pull-request (handle-receive-pull-request state event)
         :receive-gossip (handle-receive-gossip state event)
         :receive-sieve-echo (handle-receive-sieve-echo state event)
         :receive-contagion-ready (handle-receive-contagion-ready state event)
         :receive-propose (let [res (streamlet/handle-streamlet-event state event)
                                st' (execute-finalized-blocks (:state res))]
                            (maybe-emit-ledger-sync-request st' (:commands res)))
         :receive-vote (let [res (streamlet/handle-streamlet-event state event)
                             st' (execute-finalized-blocks (:state res))]
                         (maybe-emit-ledger-sync-request st' (:commands res)))
         :receive-ledger-sync-request (handle-receive-ledger-sync-request state event)
         :receive-ledger-sync-response (handle-receive-ledger-sync-response state event)
         :on-deliver (handle-on-deliver state event)
         :submit-vouchers (handle-submit-vouchers state event)
         :receive-transcript-sig (handle-receive-transcript-sig state event)
         :lock-rollup-escrow (apply-lock-rollup-escrow state event)
         :rollup-subnet-charges (apply-rollup-subnet-charges state event)
         :refund-rollup-escrow (apply-refund-rollup-escrow state event)
         :transition-physics-receipt-policy (apply-transition-physics-receipt-policy state event)
         {:state state :commands []})))))