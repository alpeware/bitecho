(ns bitecho.contagion.core
  "Core logic for Contagion reliable broadcast protocol."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.attestation :as attestation]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.rollup :as rollup]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.sieve.core :as sieve]
            [bitecho.streamlet.core :as streamlet]
            [clojure.edn :as edn]
            [clojure.set :as set]
            [clojure.string :as string]))

(defn generate-summary
  "Generates an anti-entropy summary by targeting a random peer from the Basalt view.
   Takes an RNG instance, the local Basalt view, a set of known message IDs,
   and an optional 4th argument `max-ids-or-filter` (either an integer max ID count
   or a set/predicate filtering eligible trailing-epoch message IDs).
   Returns a map with :target and :summary, or nil if the view is empty."
  ([rng view known-ids]
   (generate-summary rng view known-ids nil))
  ([rng view known-ids max-ids-or-filter]
   (let [targets (basalt/select-peers rng view 1)
         target (first targets)]
     (if target
       (let [bounded-ids (cond
                           (nil? max-ids-or-filter)
                           known-ids

                           (set? max-ids-or-filter)
                           (set/intersection (set known-ids) max-ids-or-filter)

                           (and (integer? max-ids-or-filter)
                                (pos? (long max-ids-or-filter))
                                (> (count known-ids) (long max-ids-or-filter)))
                           (into #{} (take (long max-ids-or-filter) (sort known-ids)))

                           (fn? max-ids-or-filter)
                           (into #{} (filter max-ids-or-filter known-ids))

                           :else
                           known-ids)]
         {:target target
          :summary bounded-ids})
       nil))))

(defn lazy-pull
  "Processes an incoming anti-entropy summary.
   Takes the set of locally known message IDs and the remote summary (set of message IDs).
   Returns the set of message IDs that are present in the remote summary but missing locally.
   These are the IDs that should be requested via lazy pull."
  [local-known-ids remote-summary]
  (set/difference remote-summary local-known-ids))

;; =============================================================================
;; Extracted from `bitecho.state-machine` (BIP-069 Wave 2)
;; =============================================================================

(def empty-queue
  "Internal helper."
  #?(:clj clojure.lang.PersistentQueue/EMPTY
     :cljs (.-EMPTY cljs.core/PersistentQueue)))

(def empty-bytes
  "Internal helper."
  #?(:clj (byte-array 0)
     :cljs (js/Uint8Array. 0)))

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

(defn receipt-sig-valid-or-exempt?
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

(defn attach-control-frame-signature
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
             :crypto-effect {:fx/type :fx/crypto :op :sign-and-emit
                             :sender pub
                             :signing-payload {:type frame-type :message-id message-id}
                             :signature-field :signature})

      :else
      cmd)))

(defn state-network-uri
  "Internal helper."
  [state]
  (or (:network-uri state)
      (config/resolve-network-uri (:config state))
      (when (contains? (set (vals config/network-uris)) (str (:subnet-id state)))
        (str (:subnet-id state)))
      "devnet.bitecho.org"))

(defn with-state-network-uri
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

(defn canonical-bounty-party-id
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

(defn bounty-role-aliases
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

(defn receipt-gossip-commands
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
   :bounty-escrows :vaults :chartered-vaults :rollup-ledger :root-unallocated :durable :cells
   :cell-shadow-mode])

(defn build-tick-treasury-ctx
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

(defn node-in-home-set?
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

(defn- block->hash-str
  "Extracts or computes the SHA-256 hash string of a block, hash string, or map."
  [b]
  (cond
    (and (string? b) (not (string/blank? b))) b
    (fressian/bytes? b) (basalt/bytes->hex b)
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

(defn sample-peer-roles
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

(defn prune-rendezvous-retention-state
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

(defn ensure-set
  "Coerces nil/sequential values to a Clojure set so `clojure.set/difference` and `disj`
   never throw `ISet.-disjoin` on nil or list-corrupted collections."
  [x]
  (cond
    (set? x) x
    (nil? x) #{}
    :else (set x)))

(defn prune-receipt-vector-by-horizon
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

(defn collect-ancestor-receipt-ids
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
                                                    (string/starts-with? pk principal/ed25519-spki-prefix-hex)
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
                        (fx/record-diag :validator-set-promoted))
                diag {:fx/type :fx/diagnose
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

(defn peer-pubkey-hex
  "Normalizes a Peer record, map, hex string, or byte array into a hex pubkey string."
  [peer]
  (let [pk (if (map? peer) (:pubkey peer) peer)]
    (cond
      (string? pk) pk
      (fressian/bytes? pk) (basalt/bytes->hex pk)
      :else nil)))

(defn exclude-self-peers
  "Filters out any peer entry matching the state's :node-pubkey."
  [state peers]
  (if-let [self-hex (peer-pubkey-hex (:node-pubkey state))]
    (filterv #(not= (peer-pubkey-hex %) self-hex) peers)
    (vec peers)))

(defn sanitize-basalt-view
  "Strips any slot whose :peer matches (:node-pubkey state) by setting :peer to nil."
  [state view]
  (if-let [self-hex (peer-pubkey-hex (:node-pubkey state))]
    (mapv (fn [slot]
            (if (= (peer-pubkey-hex (:peer slot)) self-hex)
              (assoc slot :peer nil)
              slot))
          view)
    view))

(defn apply-broadcast-burn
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

(defn handle-receive-push-view
  "Handles an incoming Basalt view exchange."
  [state event]
  (let [clean-view (sanitize-basalt-view state (:basalt-view state))
        received-peers (exclude-self-peers state (:view event))
        new-view (sanitize-basalt-view state (basalt/update-view clean-view received-peers))]
    {:state (assoc state :basalt-view new-view)
     :commands []}))

(defn handle-receive-summary
  "Handles an incoming Contagion anti-entropy summary."
  [state event]
  (let [remote-summary (:summary event)
        known-ids (set/union (:contagion-known-ids state)
                             (get-in state [:murmur-cache :set] #{})
                             (or (:expired-gossip-ids state) #{}))
        missing-ids (lazy-pull known-ids remote-summary)
        commands (if (seq missing-ids)
                   [{:type :send-pull-request
                     :target (:sender event)
                     :missing-ids missing-ids}]
                   [])]
    {:state state
     :commands commands}))

(defn handle-receive-subscribe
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

(defn handle-receive-pull-request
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

(defn record-accepted-gossip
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

(defn thaw-payload-data
  "Deserializes a payload map, trying canonical Fressian first.
   If decoding fails or does not yield a map/record, falls back to legacy EDN string parsing.
   Always recursively strips untrusted shell-boundary crypto tags."
  [payload-bytes]
  (let [pb (fressian/to-byte-array payload-bytes)]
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

(defn transition-to-ready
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

(defn reconfigure-membership-signing-bytes
  "Returns canonical Fressian bytes for signing/verifying a :reconfigure-membership receipt."
  [receipt-id effective-epoch validators mesh-nodes]
  (let [canonical-vals (vec (sort (map #(if (keyword? %) (name %) (str %)) validators)))
        canonical-mesh (deploy/canonical-membership-mesh mesh-nodes)]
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
                     :else (fressian/to-byte-array treasury-privkey))
        msg-bytes (reconfigure-membership-signing-bytes receipt-id effective-epoch validators mesh-nodes)]
    (basalt/bytes->hex (crypto/sign priv-bytes msg-bytes))))

(defn escrow-conditions-valid?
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

(defn lock-intent-bounty-opts
  "Internal helper."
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

(defn resolve-escrow-release-take-bps
  "Internal helper."
  [state escrow configured-bps]
  (let [floor-bps (long (max 1 (long (or configured-bps (configured-settlement-floor-bps state)))))]
    (if-not (contains? escrow :take-bps)
      {:ok? true :take-bps floor-bps}
      (let [tb (:take-bps escrow)]
        (if (and (integer? tb)
                 (<= floor-bps (long tb) burn/max-settlement-take-bps))
          {:ok? true :take-bps (long tb)}
          {:ok? false :error :invalid-take-bps})))))

(defn release-bounty-replay-safe?
  "Internal helper."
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

(defn build-release-puzzle-env
  "Internal helper."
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

(defn normalize-release-solution
  "Internal helper."
  [raw-solution]
  (let [sol1 (if (and (map? raw-solution) (string? (:mode raw-solution)))
               (assoc raw-solution :mode (keyword (:mode raw-solution)))
               raw-solution)]
    (if (and (map? sol1) (contains? sol1 :traces))
      (update sol1 :traces escrow/normalize-traces-for-eval)
      sol1)))

(defn apply-escrow-puzzle-conditions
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

(defn diag-cmd
  "Internal helper."
  ([reason] (diag-cmd reason nil))
  ([reason extra] (merge {:fx/type :fx/diagnose :reason reason} extra)))

(defn diag-reject
  "Internal helper."
  ([state reason] (diag-reject state reason nil))
  ([state reason extra]
   {:state (fx/record-diag state reason)
    :commands [(diag-cmd reason extra)]}))

(defn check-cell-conservation
  "Safety Gate 0A (N3): Lightweight 9-bucket conservation check in `:active-cutover`.
   Emits counted `:cell-conservation-mismatch` if ever violated."
  [st]
  (if (or (integer? (:genesis-custody-supply st))
          (pos? (long (or (:total-minted st) 0))))
    (let [chk (vault/verify-8-bucket-conservation st)]
      (if (:ok? chk)
        {:ok? true :state st :commands []}
        (assoc (diag-reject st :cell-conservation-mismatch
                            (select-keys chk [:error :lhs :rhs :live-supply]))
               :ok? false)))
    {:ok? true :state st :commands []}))

(defn fail-rcpt
  "Internal helper."
  ([s] (update s :failed-receipts-count (fnil inc 0)))
  ([s dk] (-> s (update :failed-receipts-count (fnil inc 0)) (fx/record-diag dk))))

(defn stage-and-gossip
  "Internal helper."
  [state rcpt]
  (let [staged (stage-receipt state rcpt)]
    (if (:ok? staged)
      {:state (:state staged) :commands (receipt-gossip-commands state staged)}
      {:state state :commands []})))

(defn reject-non-proof-pqc
  "Internal helper."
  [state verb dk dv]
  (diag-reject state :non-proof-preserving-pqc-receipt {:verb verb dk dv}))

(defn reject-retired-or-noop
  "Internal helper."
  [state payer-hex verb]
  (let [rot-reg (:rotation-registry state)]
    (if (or (and (string? payer-hex) (string/starts-with? payer-hex "echp1"))
            (boolean (and rot-reg (string? payer-hex)
                          (not (:ok? (principal/check-dual-identity-write rot-reg payer-hex))))))
      (diag-reject state :retired-principal-write-rejected {:verb verb :payer payer-hex})
      {:state state :commands []})))

(defn apply-settle-intent-state
  "Internal helper."
  [s payer-hex receiver-hex amount cur-ep track-burn?]
  (let [payer-acct (get-in s [:ledger payer-hex])
        payer-bal (or (:balance payer-acct) 0)
        cfg-bps (or (:settlement-take-bps s) (get-in s [:config :settlement-take-bps]) burn/default-settlement-take-bps)
        take-amt (burn/calculate-settlement-take amount (max 1 cfg-bps))
        net-amt (- amount take-amt)
        l1 (assoc (:ledger s) payer-hex (assoc payer-acct :balance (- payer-bal amount)))
        r-acct (get l1 receiver-hex (account/map->AccountState {:balance 0 :seq 0 :deps []}))
        l2 (assoc l1 receiver-hex (assoc r-acct :balance (+ (or (:balance r-acct) 0) net-amt)))]
    (cond-> (-> s (assoc :ledger l2) (update-in [:epoch-settlement-takes cur-ep] (fnil + 0) take-amt))
      track-burn? (update :total-burned (fnil + 0) take-amt))))

(defn apply-escrow-lock-state
  "Internal helper."
  [s escrow-id payer-hex receiver-hex amount eff-d-hash puzzle-hash created-ep expires-ep bounty-opts]
  (let [payer-acct (get-in s [:ledger payer-hex])
        s-deb (assoc-in s [:ledger payer-hex] (assoc payer-acct :balance (- (or (:balance payer-acct) 0) amount)))
        norm-d (escrow/normalize-hex eff-d-hash)
        norm-p (when puzzle-hash (escrow/normalize-hex puzzle-hash))]
    (cell-shadow/direct-lock-cell
     s-deb {:origin-kind :escrow :origin-id escrow-id :owner payer-hex
            :amount (long amount) :asset-id :ECHO :puzzle-cid norm-p
            :epoch (long (or created-ep 0)) :expires-epoch (long (or expires-ep 0))
            :meta (cond-> {:receiver receiver-hex :deliverable-hash norm-d}
                    (contains? bounty-opts :bounty-id) (assoc :bounty-id (:bounty-id bounty-opts))
                    (contains? bounty-opts :take-bps) (assoc :take-bps (:take-bps bounty-opts)))})))

(defn find-live-or-pending-escrow
  "Internal helper."
  [state escrow-id]
  (or (cell-shadow/get-escrow state escrow-id)
      (some (fn [r]
              (when (and (= (:type r) :lock-intent) (= (:escrow-id r) escrow-id))
                (cond-> {:escrow-id escrow-id :payer (:payer r) :receiver (:receiver r) :amount (:amount r)
                         :deliverable-hash (or (:deliverable-hash r) (:puzzle-hash r)) :puzzle-hash (:puzzle-hash r)
                         :created-epoch (:created-epoch r) :expires-epoch (:expires-epoch r) :status :locked}
                  (contains? r :bounty-id) (assoc :bounty-id (:bounty-id r))
                  (contains? r :take-bps) (assoc :take-bps (:take-bps r)))))
            (or (:pending-receipts state) []))))

(defn apply-escrow-refund-state
  "Internal helper."
  [s escrow-id payer amount cur-ep max-tracked]
  (let [payer-id (resolve-ledger-id s payer)
        p-acct (get-in s [:ledger payer-id] (account/map->AccountState {:balance 0 :seq 0 :deps []}))
        [ns-ids ns-ord] (fifo-track (:settled-escrow-ids s) (:settled-escrow-order s) escrow-id max-tracked)
        s-ref (-> s
                  (assoc-in [:ledger payer-id] (assoc p-acct :balance (+ (or (:balance p-acct) 0) amount)))
                  (assoc :settled-escrow-ids ns-ids :settled-escrow-order ns-ord))
        cr (cell-shadow/direct-consume-cell s-ref {:origin-kind :escrow :origin-id escrow-id :spend-kind :refund :epoch cur-ep})]
    (if (:ok? cr)
      {:ok? true :state (:state cr)}
      {:ok? false :error (:error cr) :diag-code :cell-consume-failed :state s})))

(defn derive-active-peers-map
  "Internal helper."
  [base-peers extra-peers active-set]
  (let [merged (if (seq extra-peers)
                 (merge (or base-peers {})
                        (into {} (map (fn [[k v]]
                                        [(if (keyword? k) (name k) (str k))
                                         (cond (fressian/bytes? v) v
                                               (string? v) (fressian/hex->bytes v)
                                               :else (fressian/to-byte-array v))]))
                              extra-peers))
                 (or base-peers {}))]
    (select-keys
     (reduce (fn [m pk]
               (if (or (contains? m pk)
                       (not (and (string? pk) (or (= 64 (count pk)) (= 88 (count pk)))
                                 (re-matches #"^[0-9a-fA-F]+$" pk))))
                 m
                 (assoc m pk (fressian/hex->bytes pk))))
             merged active-set)
     active-set)))

(defn apply-membership-maps
  "Internal helper."
  [s vals-coll mesh-map peers-map]
  (-> s
      (assoc :validators vals-coll :mesh-nodes mesh-map :peers-map peers-map)
      (assoc-in [:config :validators] vals-coll)
      (assoc-in [:config :mesh-nodes] mesh-map)
      (assoc-in [:config :peers-map] peers-map)))

(defn block-circle-ctx
  "Internal helper."
  [s state]
  {:network-uri (or (:network-uri s) (get-in s [:config :network-uri]) (get-in state [:config :network-uri]))
   :network-genesis-cid (or (:network-genesis-cid s) (get-in s [:config :network-genesis-cid]) (get-in state [:config :network-genesis-cid]))
   :advisory-twin-pubkeys (or (:advisory-twin-pubkeys s) (:advisory-twin-pubkeys state))
   :require-pqc-identity? (boolean (or (:require-pqc-identity? s) (get-in s [:config :require-pqc-identity?])
                                       (:require-pqc-identity? state) (get-in state [:config :require-pqc-identity?])))})

(defn handle-epoch-mint
  "Handles an authorized epoch mint event, applying demand-gated mint allocations."
  [state event]
  (let [new-state (treasury/apply-epoch-mint state event)]
    {:state new-state :commands []}))

(defn derive-authoritative-roles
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

(defn resolve-counterparty-frozen-ids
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

(defn pending-tuple-voucher-max
  "Internal helper."
  [state tuple k]
  (let [[callee home-node epoch] tuple
        norm-tuple [callee (rendezvous/normalize-home-node home-node) epoch]]
    (reduce (fn [mx r]
              (if (and (= (:type r) :voucher)
                       (= [(:callee r) (rendezvous/normalize-home-node (:home-node r)) (:epoch r)] norm-tuple))
                (max mx (long (or (get r k) 0)))
                mx))
            0 (or (:pending-receipts state) []))))

(defn try-delivery-ack
  "Internal helper."
  [raw]
  (when raw
    (if (record? raw) raw (try (rendezvous/map->DeliveryAck raw) (catch #?(:clj Exception :cljs :default) _ nil)))))

(defn valid-voucher-home-set?
  "Internal helper."
  [home-set home-node seq-num debit]
  (let [p (:price home-set)]
    (and (some? home-set) (not= :rejected (:status home-set)) (node-in-home-set? home-node home-set)
         (integer? p) (not (neg? (long p))) (= debit (* seq-num (long p))))))

(defn payer-write-authorized?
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

(defn- extract-defaulted-fields
  [m map-ks long-ks set-ks]
  (merge (into {} (map (fn [k] [k (or (get m k) {})])) map-ks)
         (into {} (map (fn [k] [k (long (or (get m k) 0))])) long-ks)
         (into {} (map (fn [k] [k (set (or (get m k) #{}))])) set-ks)))

(defn extract-v1-checkpoint-fields
  "Internal helper."
  [m]
  (extract-defaulted-fields
   m
   [:escrows :bounty-escrows :vaults :validator-set-history :home-sets :voucher-seqs
    :epoch-burns :epoch-settlement-takes :epoch-mint-dust :epoch-unclaimed-mint]
   [:total-minted :mint-dust :unclaimed-mint :total-burned :sunset-custody-burned]
   [:settled-voucher-tuples :minted-epochs]))

(defn extract-v2-checkpoint-fields
  "Internal helper."
  [m]
  (cond-> (assoc (extract-defaulted-fields
                  m
                  [:vault-spend-dacs :cells :cell-nullifiers :rev-by-origin]
                  [:root-unallocated]
                  [:chartered-vaults :settled-escrow-ids])
                 :rollup-ledger (or (:rollup-ledger m) {:escrows {} :channels {}}))
    (some? (:fee-scale-bps m)) (assoc :fee-scale-bps (long (:fee-scale-bps m)))
    (map? (:treasury m)) (assoc :treasury (:treasury m))))

(defn extract-v3-checkpoint-fields
  "Internal helper."
  [m]
  (-> (merge (dissoc (extract-v1-checkpoint-fields m) :escrows :bounty-escrows :vaults)
             (extract-v2-checkpoint-fields m))
      (update :rollup-ledger dissoc :escrows)
      (assoc :durable {:bridge/htlc (dissoc (or (get-in m [:durable :bridge/htlc]) {}) :htlcs)})))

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
                      :else (fressian/to-byte-array privkey))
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

(defn ledger-sync-signing-payload
  "Internal helper."
  [nonce validator-pubkey finalized-epoch latest-block-hash ledger-hash]
  ["bitecho-ledger-sync-v1"
   (str (or nonce ""))
   (string/lower-case (string/trim (str (or validator-pubkey ""))))
   (long (or finalized-epoch 0))
   (str (or latest-block-hash ""))
   (string/lower-case (string/trim (str (or ledger-hash ""))))])

(defn ledger-quorum-threshold
  "Internal helper."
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

(defn maybe-emit-ledger-sync-request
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

(defn credit-echo-ledger
  "Internal helper."
  [state principal amt]
  (if (and (some? principal) (integer? amt) (pos? amt))
    (let [pid (resolve-ledger-id state principal)
          acct (get-in state [:ledger pid] (account/map->AccountState {:balance 0 :seq 0 :deps []}))]
      (assoc-in state [:ledger pid] (assoc acct :balance (+ (long (or (:balance acct) 0)) amt))))
    state))

(defn rollup-ledger-view
  "Internal helper."
  [state dac-id]
  (let [rl (or (:rollup-ledger state) (rollup/init-rollup-ledger))]
    (assoc rl :escrows (if-let [e (account/resolve-voucher-channel state dac-id)] {dac-id e} {}))))

(defn apply-refund-rollup-escrow
  "Internal helper."
  [state event]
  (let [dac-id (:dac-id event)
        cur-ep (long (or (:epoch state) 0))
        res (rollup/refund-expired-escrow (rollup-ledger-view state dac-id) dac-id cur-ep)]
    (if-not (:ok? res)
      (diag-reject state (:error res) {:dac-id dac-id})
      (let [cell-res (cell-shadow/direct-consume-cell
                      (assoc state :rollup-ledger (dissoc (:ledger res) :escrows))
                      {:origin-kind :voucher-channel :origin-id dac-id :spend-kind :refund :epoch cur-ep})]
        (if-not (:ok? cell-res)
          (diag-reject state :cell-consume-failed {:dac-id dac-id :error (:error cell-res)})
          {:state (cond-> (:state cell-res) (= :ECHO (:asset-id res)) (credit-echo-ledger (:payer res) (:refunded-amt res)))
           :commands []})))))

(defn apply-transition-physics-receipt-policy
  "Internal helper."
  [state event]
  (let [pol (or (:physics-receipt-policy state) (receipt/init-physics-receipt-policy))
        p-ev (assoc (or (:policy-event event) event)
                    :current-epoch (long (or (:epoch state) 0)))
        ctx {:w4-ms-members (or (get-in state [:config :w4-ms-members]) [])
             :threshold (or (get-in state [:config :w4-ms-threshold]) 2)}
        [pol' fx] (receipt/transition-physics-receipt-policy pol p-ev ctx)
        st' (reduce (fn [s f]
                      (if (fx/diagnose? f)
                        (update-in s [:diagnostics (or (:reason f) :physics-policy-diagnose)] (fnil inc 0))
                        s))
                    (assoc state :physics-receipt-policy pol')
                    fx)]
    {:state st'
     :commands (mapv #(assoc % :fx/type :fx/diagnose) fx)}))

(defn htlc-hex "Internal helper." [x] (when x (if (string? x) x (basalt/bytes->hex x))))

(defn- htlc-claim-state
  [state hid cur-ep]
  (if (some? (cell-shadow/get-htlc state hid))
    state
    (if-let [pl (some #(when (and (= :htlc-lock (:type %)) (= hid (:htlc-id %))) %) (:pending-receipts state))]
      (let [lock-res (htlc/apply-consensus-htlc-lock
                      state (assoc pl
                                   :sender (resolve-ledger-id state (or (:payer pl) (:sender pl)))
                                   :receiver (resolve-ledger-id state (:receiver pl))
                                   :current-epoch cur-ep))]
        (if-let [st' (:state lock-res)]
          (cond-> st'
            (seq (:effects lock-res))
            (update :_cell-cutover-receipt-fx (fnil into []) (:effects lock-res)))
          state))
      state)))

(defn htlc-apply-tx
  "Internal helper."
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

(defn htlc-actor-authorized?
  "Internal helper."
  [state event actor-id sender-hex]
  (let [rot-reg (:rotation-registry state)]
    (cond
      (and rot-reg (string? actor-id) (not (:ok? (principal/check-dual-identity-write rot-reg actor-id)))) false
      (and (string? actor-id) (string/starts-with? (string/lower-case actor-id) "echp1"))
      (payer-write-authorized? state event actor-id sender-hex)
      :else (or (nil? sender-hex) (= actor-id sender-hex) (verify-receipt-sig? event actor-id)))))

(defn drain-cell-cutover-receipt-fx
  "Gap3 H3: Drains `:_cell-cutover-receipt-fx` out of consensus state into `:commands`
   so diagnostic/conservation effects are emitted and never accumulate unboundedly in state."
  [res]
  (if (and (map? res) (map? (:state res)) (contains? (:state res) :_cell-cutover-receipt-fx))
    (let [st (:state res)
          fx (vec (or (:_cell-cutover-receipt-fx st) []))]
      (cond-> (assoc res :state (dissoc st :_cell-cutover-receipt-fx))
        (seq fx) (update :commands (fn [cs] (into (vec (or cs [])) fx)))))
    res))

(def trusted-chain-ingress
  "Vector 2175 Condition 2: Explicit trusted validator/system ingress channels permitted to invoke `:chain/event` and `:chain/tx`."
  #{:wire :timer :boot :internal :rpc})

(def trusted-consensus-chain-ingress
  "Lumen 926 L1: Narrowed consensus ingress set excluding `:rpc` for `:chain/{tick,propose,vote}`."
  #{:wire :timer :boot :internal})

(defn chain-command->fx
  "Gap3 C2: Maps canonical `state_machine` command maps onto canonical `:fx/*` effects
   so `fx/normalize-effects` never misclassifies consensus commands as `:unknown-effect-kind`."
  [cmd]
  (if-not (map? cmd)
    cmd
    (let [ft (:fx/type cmd)
          t (:type cmd)]
      (cond
        (some? ft) cmd
        (= :diagnose t) (assoc cmd :fx/type :fx/diagnose :code (or (:code cmd) (:reason cmd) :chain-diagnostic))
        (and (keyword? t) (string/starts-with? (name t) "send-")) (assoc (dissoc cmd :type) :fx/type :fx/send :op t)
        (= :app-event t) (assoc (dissoc cmd :type) :fx/type :fx/emit :channel :app :op :app-event)
        (= :submit-transcript t) (assoc (dissoc cmd :type) :fx/type :fx/exec :op :submit-transcript)
        :else cmd))))
