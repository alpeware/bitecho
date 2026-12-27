(ns bitecho.circles.vault
  "Pure Sans-IO Persistent Circle Vaults, Anti-Malleability Spend Digest,
   Dedicated `:vault-spend-dac` With Atomic Revocation & Full 7-Bucket `INV-C1` (BIP-024 §2.8.2).

   Strictly adheres to AGENTS.md Rule 2 (Pure Functions / Sans-IO) and Rule 5 (Zero Silent Failures)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.circle :as circle]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

(def max-supply-cap-ech
  "Absolute 42B ECHO supply conservation cap (`INV-C1`)."
  42000000000)

(def default-max-vaults
  "Default maximum number of concurrent persistent vaults (`BIP-024 §2.8.2`)."
  4096)

(def default-min-vault-balance-ech
  "Default minimum balance dust floor (1,000 ECHO) for TTL-exempt persistent vaults."
  1000)

(def default-max-dac-spend-per-epoch-bps
  "Default per-epoch `:vault-spend-dac` cap (500 bps = 5% of vault balance per epoch)."
  500)

(def default-settlement-take-bps
  "Non-waivable commercial `:release` settlement take (50 bps)."
  50)

(def default-bootstrap-sunset-epoch
  "Epoch 26,280 sunset burning strictly unspent `:custody-bucket :bootstrap` balances."
  26280)

(defn- diag-fail
  ([state reason]
   (diag-fail state reason {}))
  ([state reason detail]
   {:ok? false
    :error reason
    :state (update-in state [:diagnostics reason] (fnil inc 0))
    :effects [(merge {:effect :diagnose :reason reason} detail)]}))

(defn treasury-spend-digest-tuple
  "Returns the domain-separated Canonical Fressian tuple for a persistent vault spend (BIP-024 §2.8.2):
   [\"bitecho-treasury-spend-v1\" network-uri network-genesis-cid vault-id puzzle-hash vault-seq outputs-hash]."
  [{:keys [network-uri network-genesis-cid vault-id puzzle-hash vault-seq outputs next-puzzle-hash]}]
  (let [outputs-hash (str/lower-case
                      (basalt/bytes->hex
                       (crypto/sha256
                        (fressian/encode-canonical {:outputs (vec (or outputs []))
                                                    :next-puzzle-hash (str/lower-case (str next-puzzle-hash))}))))]
    ["bitecho-treasury-spend-v1"
     (str network-uri)
     (str/lower-case (str network-genesis-cid))
     (str vault-id)
     (str/lower-case (str puzzle-hash))
     (long vault-seq)
     outputs-hash]))

(defn treasury-spend-digest
  "Returns the Canonical Fressian bytes of `treasury-spend-digest-tuple` for signing/verification."
  [params]
  (fressian/encode-canonical (treasury-spend-digest-tuple params)))

(defn canonical-multisig-treasury-puzzle-source
  "Returns a canonical SCI multisig treasury puzzle source for `threshold`-of-`pubkeys`
   that verifies `>= threshold` distinct canonical 88-char SPKI signatures over the full
   anti-malleability spend digest bound to `outputs`, `next-puzzle-hash`, `vault-id`,
   `puzzle-hash`, `vault-seq`, `network-uri`, and `network-genesis-cid`."
  [threshold pubkeys]
  (let [canon-pks (circle/dedup-spki-pubkeys pubkeys)
        k (long threshold)]
    (pr-str
     (list 'fn ['env 'solution]
           (list 'let ['allowed (set canon-pks)
                       'sigs (list 'or (list :signatures 'solution) {})
                       'digest (list :spend-digest 'env)
                       'outputs (list :outputs 'solution)
                       'valid-signers (list 'distinct
                                            (list 'filter
                                                  (list 'fn ['pk]
                                                        (list 'and
                                                              (list 'contains? 'allowed 'pk)
                                                              (list 'let ['s (list 'get 'sigs 'pk)]
                                                                    (list 'and
                                                                          (list 'string? 's)
                                                                          (list 'verify-sig 'pk 'digest 's)))))
                                                  (list 'keys 'sigs)))]
                 (list 'if (list '>= (list 'count 'valid-signers) k)
                       'outputs
                       false))))))

(def default-max-attestation-lag-epochs
  "Default maximum epoch lag allowed for fresh SLA oracle attestations (BIP-026 §1.4 P4.1)."
  10)

(defn- long0
  ([x] (long (or x 0)))
  ([m k] (long (or (get m k) 0)))
  ([m k d] (long (or (get m k) d))))

(defn init-vaults-state
  "Initializes pure Sans-IO persistent vaults & 7-bucket conservation state."
  ([] (init-vaults-state {}))
  ([opts]
   {:network-uri            (or (:network-uri opts) "devnet.bitecho.org")
    :network-genesis-cid    (or (:network-genesis-cid opts) "")
    :max-vaults             (long0 opts :max-vaults default-max-vaults)
    :min-vault-balance-ech  (long0 opts :min-vault-balance-ech default-min-vault-balance-ech)
    :settlement-take-bps    (long0 opts :settlement-take-bps default-settlement-take-bps)
    :advisory-twin-pubkeys  (set (or (:advisory-twin-pubkeys opts) #{}))
    :max-attestation-lag    (long0 opts :max-attestation-lag default-max-attestation-lag-epochs)
    :bootstrap-sunset-epoch (treasury/effective-bootstrap-sunset-epoch
                             (:bootstrap-sunset-epoch opts)
                             (or (:epoch-length-ms opts)
                                 (:tick-interval-ms opts)
                                 (get-in opts [:config :epoch-length-ms])
                                 (get-in opts [:config :tick-interval-ms])))
    :genesis-custody-supply (long0 opts :genesis-custody-supply)
    :total-minted           (long0 opts :total-minted)
    :root-unallocated       (long0 opts :root-unallocated)
    :total-burned           (long0 opts :total-burned)
    :sunset-custody-burned  (long0 opts :sunset-custody-burned)
    :ledger                 (or (:ledger opts) {})
    :escrows                (or (:escrows opts) {})
    :bounty-escrows         (or (:bounty-escrows opts) {})
    :vaults                 (or (:vaults opts) {})
    :chartered-vaults       (set (or (:chartered-vaults opts) #{}))
    :vault-spend-dacs       (or (:vault-spend-dacs opts) {})
    :diagnostics            (or (:diagnostics opts) {})}))

(defn- resolve-vault-network-uri
  "Resolves canonical `:network-uri` for vault signing tuples, falling back to
   `config/resolve-network-uri` on `:config` / `state` (e.g., persisted validators
   configured with `:network :devnet` rather than explicit `:network-uri`)."
  [state]
  (or (:network-uri state)
      (get-in state [:config :network-uri])
      (config/resolve-network-uri (:config state))
      (config/resolve-network-uri state)
      (when (contains? (set (vals config/network-uris)) (str (:subnet-id state)))
        (str (:subnet-id state)))
      ""))

(defn- vault-gen-cid
  [state]
  (or (:network-genesis-cid state) (get-in state [:config :network-genesis-cid]) ""))

(defn- vault-allow-v0?
  [state]
  (not (or (:require-pqc-identity? state) (get-in state [:config :require-pqc-identity?]))))

(defn vault-create-signing-tuple
  "Returns the domain-separated Canonical Fressian tuple for `:vault-create` authorization (BIP-026 §1.1 P1.4, B1):
   [\"bitecho-vault-create-v1\" network-uri network-genesis-cid vault-id entity-uri custody-bucket puzzle-hash payer balance created-epoch]."
  [{:keys [network-uri network-genesis-cid vault-id entity-uri custody-bucket puzzle-hash payer balance created-epoch]}]
  ["bitecho-vault-create-v1"
   (str network-uri)
   (str/lower-case (str network-genesis-cid))
   (str vault-id)
   (str entity-uri)
   custody-bucket
   (str/lower-case (str/trim (str puzzle-hash)))
   (when payer (or (circle/normalize-spki-pubkey payer) (str payer)))
   (long0 balance)
   (long0 created-epoch)])

(defn dac-issue-signing-tuple
  "Domain-separated Canonical Fressian tuple for `:vault-spend-dac-issue` authorization (BIP-026 B1)."
  [{:keys [network-uri network-genesis-cid dac-id vault-id holder-pubkey max-per-epoch-bps issued-epoch expires-epoch]}]
  ["bitecho-vault-dac-issue-v1"
   (str network-uri)
   (str/lower-case (str network-genesis-cid))
   (str dac-id)
   (str vault-id)
   (or (circle/normalize-spki-pubkey holder-pubkey) (str holder-pubkey))
   (long (or max-per-epoch-bps default-max-dac-spend-per-epoch-bps))
   (long0 issued-epoch)
   (long0 expires-epoch)])

(defn dac-revoke-signing-tuple
  "Domain-separated Canonical Fressian tuple for `:vault-spend-dac-revoke` authorization (BIP-026 B1)."
  [{:keys [network-uri network-genesis-cid dac-id vault-id]}]
  ["bitecho-vault-dac-revoke-v1"
   (str network-uri)
   (str/lower-case (str network-genesis-cid))
   (str dac-id)
   (str vault-id)])

(defn dac-spend-signing-tuple
  "Domain-separated Canonical Fressian tuple for `:vault-spend-dac-spend` authorization (BIP-026 B1)."
  [{:keys [network-uri network-genesis-cid dac-id vault-id receiver amount epoch nonce]}]
  (cond-> ["bitecho-vault-dac-spend-v1"
           (str network-uri)
           (str/lower-case (str network-genesis-cid))
           (str dac-id)
           (str vault-id)
           (or (circle/normalize-spki-pubkey receiver) (str receiver))
           (long0 amount)
           (long0 epoch)]
    (and (some? nonce) (not (str/blank? (str nonce)))) (conj (str nonce))))

(defn- verify-vault-sig
  "Verifies either a ML-DSA-65 (`0x03`) / `0x04` `:multisig-mldsa65` `:principal-proof` map
   under `:context :tx`, or a classical Ed25519 hex signature when `allow-v0?` is true.
   Resolves rotated `v0 -> v1` principals via `(:rotation-registry opts)` when present.
   When `allow-v0?` is false (`:require-pqc-identity? true`), classical `:ed25519` proofs
   (including v1 `0x01`) are rejected.
   When `(:require-multisig-0x04? opts)` is true, requires a `0x04` `:multisig-mldsa65`
   proof with `:threshold >= 2` (blocking single-key `0x03` root proofs)."
  ([signer-id tuple sig-or-proof allow-v0?]
   (verify-vault-sig signer-id tuple sig-or-proof allow-v0? nil))
  ([signer-id tuple sig-or-proof allow-v0? opts]
   (let [rot (:rotation-registry opts)
         eff-id (or (when (and rot signer-id) (principal/resolve-authoritative-id rot signer-id))
                    signer-id)]
     (cond
       (map? sig-or-proof)
       (let [ver (principal/verify-principal-proof
                  eff-id
                  (crypto/canonical-signing-bytes tuple)
                  sig-or-proof
                  (pqc/default-mldsa65-provider)
                  {:context :tx :allow-v0? (boolean allow-v0?)})
             req-0x04? (boolean (:require-multisig-0x04? opts))
             ms-thresh (long (or (get-in sig-or-proof [:multisig-descriptor :threshold]) 0))]
         (and (true? (:ok? ver))
              (or (boolean allow-v0?)
                  (principal/pqc-signer-alg? (:signer-alg ver)))
              (or (not req-0x04?)
                  (and (= :multisig-mldsa65 (:signer-alg ver))
                       (>= ms-thresh 2)))))

       (and allow-v0?
            (not (:require-multisig-0x04? opts))
            (string? sig-or-proof)
            (not (str/blank? sig-or-proof))
            (string? eff-id)
            (not (str/starts-with? eff-id "echp1")))
       (crypto/verify-canonical eff-id tuple sig-or-proof)

       :else false))))

(defn- count-valid-multisig-sigs
  ([sigs allowed-pubkeys tuple twin-set]
   (count-valid-multisig-sigs sigs allowed-pubkeys tuple twin-set false))
  ([sigs allowed-pubkeys tuple twin-set allow-v0?]
   (let [res (principal/verify-threshold
              allowed-pubkeys
              tuple
              sigs
              1
              {:allow-v0? (boolean allow-v0?)
               :advisory-twins twin-set
               :legacy-verify-fn (fn [sid sig]
                                   (verify-vault-sig sid tuple sig allow-v0?))})]
     (long (or (:verified-count res) 0)))))

(defn- vault-authority-multisig
  "Resolves the authorizing `:owner-multisig` for a vault (vault-level, entity-descriptor, or root-owner-multisig)."
  [state v]
  (or (:owner-multisig v)
      (when-let [euri (:entity-uri v)]
        (or (get-in state [:entity-descriptors euri :owner-multisig])
            (let [net-prefix (str (:network-uri state) "/")]
              (when (str/starts-with? (str euri) net-prefix)
                (get-in state [:entity-descriptors (subs (str euri) (count net-prefix)) :owner-multisig])))))
      (:root-owner-multisig state)
      (get-in state [:config :root-owner-multisig])))

(defn- normalize-principal-id-lower
  [s]
  (when (string? s)
    (let [tl (str/lower-case (str/trim s))]
      (when (str/starts-with? tl "echp1")
        tl))))

(defn- vault-authority-principal-ids
  "Resolves ordered candidate v1 `echp1...` principal IDs (`0x03` or `0x04` `:multisig-mldsa65`)
   authorized for a vault: vault-level `:owner-principal-id`, payer if `echp1...` (or rotated
   via `:rotation-registry`), and `:root-principal-id`."
  [state v]
  (let [rot (:rotation-registry state)]
    (vec (distinct (keep #(normalize-principal-id-lower (or (when (and rot %) (principal/resolve-authoritative-id rot %)) %))
                         [(:owner-principal-id v)
                          (:payer v)
                          (:root-principal-id state)
                          (get-in state [:config :root-principal-id])])))))

(defn- authorized-vault-action?
  "Verifies authority over a vault action via `0x04` `:multisig-mldsa65` / `0x03` `:principal-proof`,
   multisig signature map, or authorized single-signer Ed25519 signature (when `:require-pqc-identity?` is false)."
  [state v tuple {:keys [owner-signatures root-signatures signatures signer-pubkey issuer-pubkey revoker-pubkey signature principal-proof]}]
  (let [twin-set (or (:advisory-twin-pubkeys state) #{})
        rot (:rotation-registry state)
        allow-v0? (vault-allow-v0? state)
        ms (vault-authority-multisig state v)
        owner-pids (vault-authority-principal-ids state v)
        sig-map (or owner-signatures root-signatures signatures)
        single-pk (circle/normalize-spki-pubkey (or signer-pubkey issuer-pubkey revoker-pubkey))
        vault-payer (circle/normalize-spki-pubkey (:payer v))]
    (cond
      (and (map? principal-proof)
           (seq owner-pids)
           (let [root-pid (normalize-principal-id-lower
                           (or (:root-principal-id state) (get-in state [:config :root-principal-id])))
                 payer-pid (normalize-principal-id-lower
                            (or (when (and rot (:payer v)) (principal/resolve-authoritative-id rot (:payer v)))
                                (:payer v)))
                 payer-funded-v1? (some? payer-pid)]
             (some (fn [pid]
                     (let [is-root-slot? (and (some? root-pid)
                                              (= pid root-pid)
                                              (not (and payer-funded-v1? (= pid payer-pid))))]
                       (and (not (circle/advisory-twin? twin-set pid))
                            (verify-vault-sig pid tuple principal-proof allow-v0?
                                              (cond-> {:rotation-registry rot}
                                                (and is-root-slot? (not allow-v0?))
                                                (assoc :require-multisig-0x04? true))))))
                   owner-pids)))
      true

      (and (map? ms) (seq (:pubkeys ms)) (map? sig-map))
      (let [th (long (or (:threshold ms) 1))]
        (and (>= th 1)
             (>= (count-valid-multisig-sigs sig-map (:pubkeys ms) tuple twin-set allow-v0?) th)))

      (and single-pk (or (map? principal-proof) (string? signature)) (not (circle/advisory-twin? twin-set single-pk)))
      (let [allowed? (or (and vault-payer (principal/principal-equal? single-pk vault-payer rot))
                         (and (map? ms)
                              (= 1 (long (or (:threshold ms) 1)))
                              (some #(principal/principal-equal? single-pk % rot) (:pubkeys ms))))]
        (boolean (and allowed? (verify-vault-sig single-pk tuple (or principal-proof signature) allow-v0? {:rotation-registry rot}))))

      :else false)))

(defn- lookup-ledger-key
  [ledger raw-pk norm-pk]
  (cond
    (and norm-pk (contains? ledger norm-pk)) norm-pk
    (and raw-pk (contains? ledger raw-pk)) raw-pk
    :else nil))

(defn- resolve-vault-for-read
  [state vault-id]
  (if (cell-shadow/active-cutover? state)
    (when-let [c (cell-shadow/cell-by-origin state :vault vault-id)]
      (cell-shadow/project-vault-from-cell c))
    (get-in state [:vaults vault-id])))

(defn- store-new-vault
  [state vault-id entry]
  (if (cell-shadow/active-cutover? state)
    (let [lres (cell-shadow/direct-lock-cell
                state {:origin-kind :vault
                       :origin-id vault-id
                       :owner (or (:owner-principal-id entry) (:payer entry) (:entity-uri entry) "")
                       :amount (long (:balance entry))
                       :asset-id :ECHO
                       :custody-bucket (:custody-bucket entry)
                       :seq (long (or (:vault-seq entry) 1))
                       :epoch (long (or (:created-epoch entry) 0))
                       :chartered? (contains? (or (:chartered-vaults state) #{}) vault-id)
                       :puzzle-cid (:puzzle-hash entry)
                       :owner-multisig (:owner-multisig entry)
                       :meta {:entity-uri (:entity-uri entry)
                              :custody-bucket (:custody-bucket entry)
                              :payer (:payer entry)}})]
      (if (:ok? lres) lres {:ok? false :error (or (:error lres) :vault-cell-lock-failed)}))
    {:ok? true :state (assoc-in state [:vaults vault-id] entry)}))

(defn create-vault
  "Creates a new persistent vault (`:cells` in `:active-cutover`, else `[:vaults vault-id]`).
   Enforces `:max-vaults` cap, `:min-vault-balance-ech` dust floor, cryptographic Ed25519 / Root
   multisig authorization, and atomic funding debit from `[:ledger payer]` or `:root-unallocated`
   (BIP-026 §1.1 P1.4, B1)."
  [state {:keys [vault-id entity-uri custody-bucket puzzle-hash balance created-epoch
                 payer signature principal-proof funding-source root-signatures signatures owner-signatures]}]
  (let [cutover? (cell-shadow/active-cutover? state)
        bal (long (or balance 0))
        max-v (long (or (:max-vaults state) default-max-vaults))
        min-bal (long (or (:min-vault-balance-ech state) default-min-vault-balance-ech))
        active-count (if cutover?
                       (cell-shadow/live-origin-count state :vault)
                       (count (filter #(= :active (:status (val %))) (:vaults state))))
        twin-set (or (:advisory-twin-pubkeys state) #{})
        norm-payer (circle/normalize-spki-pubkey payer)
        root-funding? (or (= :root-unallocated funding-source)
                          (and (nil? payer) (or (map? principal-proof) (seq root-signatures) (seq signatures) (seq owner-signatures))))
        tuple (vault-create-signing-tuple
               {:network-uri (resolve-vault-network-uri state)
                :network-genesis-cid (vault-gen-cid state)
                :vault-id vault-id
                :entity-uri entity-uri
                :custody-bucket custody-bucket
                :puzzle-hash puzzle-hash
                :payer (if root-funding? nil (or norm-payer payer))
                :balance bal
                :created-epoch created-epoch})
        base-entry {:vault-id vault-id :entity-uri (str entity-uri) :custody-bucket custody-bucket
                    :puzzle-hash (when (string? puzzle-hash) (str/lower-case (str/trim puzzle-hash)))
                    :balance bal :vault-seq 1 :created-epoch (long (or created-epoch 0)) :status :active}
        allow-v0? (vault-allow-v0? state)
        commit-vault (fn [st-deb entry]
                       (let [sres (store-new-vault st-deb vault-id entry)]
                         (if-not (:ok? sres)
                           (diag-fail state (:error sres) {:vault-id vault-id})
                           {:ok? true :vault entry :state (:state sres) :effects []})))]
    (cond
      (or (not (string? vault-id)) (str/blank? vault-id))
      (diag-fail state :invalid-vault-id)

      (if cutover? (some? (cell-shadow/cell-by-origin state :vault vault-id)) (contains? (:vaults state) vault-id))
      (diag-fail state :vault-already-exists {:vault-id vault-id})

      (>= active-count max-v)
      (diag-fail state :max-vaults-exceeded {:active active-count :max max-v})

      (< bal min-bal)
      (diag-fail state :vault-below-min-balance {:balance bal :min-balance min-bal})

      (not (and (string? puzzle-hash) (re-matches #"[0-9a-f]{64}" (str/lower-case (str/trim puzzle-hash)))))
      (diag-fail state :invalid-vault-puzzle-hash)

      (not (contains? circle/valid-custody-buckets custody-bucket))
      (diag-fail state :invalid-custody-bucket)

      root-funding?
      (let [root-ms (or (:root-owner-multisig state) (get-in state [:config :root-owner-multisig]))
            raw-root-pid (or (:root-principal-id state) (get-in state [:config :root-principal-id]))
            root-pid (or (normalize-principal-id-lower raw-root-pid) raw-root-pid)
            sigs (or root-signatures signatures owner-signatures)
            th (long (or (:threshold root-ms) 1))
            proof-ok? (and (map? principal-proof)
                           (string? root-pid)
                           (not (circle/advisory-twin? twin-set root-pid))
                           (verify-vault-sig root-pid tuple principal-proof allow-v0?
                                             (cond-> {:rotation-registry (:rotation-registry state)}
                                               (not allow-v0?) (assoc :require-multisig-0x04? true))))
            valid-cnt (if (and (map? root-ms) (seq (:pubkeys root-ms)))
                        (count-valid-multisig-sigs sigs (:pubkeys root-ms) tuple twin-set allow-v0?)
                        0)
            ms-ok? (and (map? root-ms) (>= th 1) (>= valid-cnt th))
            unalloc (long (or (:root-unallocated state) 0))]
        (cond
          (not (or proof-ok? ms-ok?)) (diag-fail state :unauthorized-vault-create {:vault-id vault-id})
          (< unalloc bal) (diag-fail state :insufficient-funds {:vault-id vault-id :available unalloc :required bal})
          :else
          (commit-vault (update state :root-unallocated (fnil - 0) bal)
                        (cond-> base-entry
                          (map? root-ms) (assoc :owner-multisig root-ms)
                          (string? root-pid) (assoc :owner-principal-id root-pid)))))

      :else
      (let [sig-ok? (and norm-payer
                         (not (circle/advisory-twin? twin-set norm-payer))
                         (verify-vault-sig norm-payer tuple (or principal-proof signature) allow-v0?
                                           {:rotation-registry (:rotation-registry state)}))
            ledger-k (lookup-ledger-key (:ledger state) payer norm-payer)
            payer-bal (if ledger-k (long (or (get-in state [:ledger ledger-k :balance]) 0)) 0)]
        (cond
          (not sig-ok?) (diag-fail state :unauthorized-vault-create {:vault-id vault-id})
          (or (nil? ledger-k) (< payer-bal bal))
          (diag-fail state :insufficient-funds {:vault-id vault-id :payer norm-payer :available payer-bal :required bal})
          :else
          (commit-vault (update-in state [:ledger ledger-k :balance] - bal)
                        (cond-> (assoc base-entry :payer norm-payer)
                          (and (string? norm-payer) (str/starts-with? (str/lower-case norm-payer) "echp1"))
                          (assoc :owner-principal-id norm-payer))))))))

(defn reject-vault-refund
  "BIP-024 §2.8.2 (MUT-10): `:refund-intent` is unconditionally forbidden on persistent vaults."
  [state vault-id]
  (diag-fail state :vault-refund-forbidden {:vault-id vault-id}))

(defn- revoke-dacs-for-vault
  [dacs vault-id]
  (into {}
        (map (fn [[dac-id dac]]
               [dac-id (if (= vault-id (:vault-id dac))
                         (assoc dac :revoked? true)
                         dac)]))
        (or dacs {})))

(defn sla-attestation-tuple
  "Returns the domain-separated canonical tuple for an SLA oracle attestation (BIP-026 §1.4 P4.1, B6).
   Explicitly binds `:network-uri`, `:network-genesis-cid`, `:vault-id`, `:vault-seq`, `:epoch`,
   optional `:metric-id`, and `:score-bps`."
  [{:keys [network-uri network-genesis-cid vault-id vault-seq epoch metric-id score-bps]}]
  (cond-> ["bitecho-sla-attestation-v1" (str network-uri) (str network-genesis-cid)
           (str vault-id) (long0 vault-seq) (long0 epoch)]
    (some? metric-id) (conj (str metric-id))
    true (conj (long0 score-bps))))

(defn sla-attestation-bytes
  "Returns canonical Fressian bytes for an SLA oracle attestation tuple (BIP-026 §1.4 P4.1, B6)."
  [params]
  (fressian/encode-canonical (sla-attestation-tuple params)))

(defn- verify-and-canonicalize-oracle-attestations
  "Pre-validates and canonicalizes `:oracle-attestations` fail-closed before SCI evaluation (BIP-026 §1.4 P4.1, B6):
   1. Rejects any oracle pubkey in `:advisory-twin-pubkeys` with `:advisory-twin-signing-forbidden`.
   2. Canonicalizes oracle pubkeys via `circle/normalize-spki-pubkey` (collapsing 64-hex & 88-hex aliasing).
   3. Enforces exact `:vault-seq` match, epoch freshness (`cur-ep - max-lag <= att-ep <= cur-ep`),
      `(<= 0 score-bps 10000)`, and valid Ed25519 signature over `sla-attestation-bytes`."
  [state v raw-atts cur-ep]
  (if (empty? raw-atts)
    {:ok? true :attestations {}}
    (let [twin-set (or (:advisory-twin-pubkeys state) #{})
          net-uri (resolve-vault-network-uri state)
          gen-cid (vault-gen-cid state)
          max-lag (long (or (:max-attestation-lag state)
                            (get-in state [:config :max-attestation-lag])
                            default-max-attestation-lag-epochs))
          entries (cond
                    (map? raw-atts) (seq raw-atts)
                    (sequential? raw-atts) (map (fn [a] [(:oracle-pubkey a) a]) raw-atts)
                    :else nil)]
      (if-not entries
        {:ok? false :error :invalid-oracle-attestations}
        (loop [rem-entries entries
               acc {}]
          (if (empty? rem-entries)
            {:ok? true :attestations acc}
            (let [[raw-pk att] (first rem-entries)]
              (if-not (map? att)
                {:ok? false :error :invalid-oracle-pubkey :detail {:oracle-pubkey raw-pk}}
                (let [{att-ep :epoch att-seq :vault-seq score-bps :score-bps sig :signature} att
                      norm-pk (circle/normalize-spki-pubkey (or (:oracle-pubkey att) raw-pk))
                      att-vid (or (:vault-id att) (:vault-id v))]
                  (cond
                    (nil? norm-pk)
                    {:ok? false :error :invalid-oracle-pubkey :detail {:oracle-pubkey raw-pk}}

                    (circle/advisory-twin? twin-set norm-pk)
                    {:ok? false :error :advisory-twin-signing-forbidden :detail {:pubkey norm-pk}}

                    (not= (str att-vid) (str (:vault-id v)))
                    {:ok? false :error :oracle-vault-id-mismatch :detail {:expected (:vault-id v) :actual att-vid}}

                    (or (not (integer? att-seq)) (not= (long att-seq) (long (:vault-seq v))))
                    {:ok? false :error :oracle-vault-seq-mismatch :detail {:expected (:vault-seq v) :actual att-seq}}

                    (or (not (integer? att-ep))
                        (> (long att-ep) cur-ep)
                        (> (- cur-ep (long att-ep)) max-lag))
                    {:ok? false :error :stale-oracle-attestation :detail {:epoch att-ep :current-epoch cur-ep :max-lag max-lag}}

                    (or (not (integer? score-bps))
                        (< (long score-bps) 0)
                        (> (long score-bps) 10000))
                    {:ok? false :error :invalid-oracle-score-bps :detail {:score-bps score-bps}}

                    (or (not (string? sig)) (str/blank? sig))
                    {:ok? false :error :invalid-oracle-signature :detail {:oracle-pubkey norm-pk}}

                    :else
                    (let [bytes-primary (sla-attestation-bytes
                                         {:network-uri net-uri :network-genesis-cid gen-cid
                                          :vault-id (:vault-id v) :vault-seq (long att-seq)
                                          :epoch (long att-ep) :metric-id (:metric-id att)
                                          :score-bps (long score-bps)})]
                      (if-not (crypto/verify-canonical norm-pk bytes-primary sig)
                        {:ok? false :error :invalid-oracle-signature :detail {:oracle-pubkey norm-pk}}
                        (recur (rest rem-entries)
                               (assoc acc norm-pk
                                      (assoc att
                                             :oracle-pubkey norm-pk :vault-id (:vault-id v)
                                             :vault-seq (long att-seq) :epoch (long att-ep)
                                             :score-bps (long score-bps) :verified? true)))))))))))))))

(defn spend-vault
  "Executes an in-place persistent vault spend against `[:vaults vault-id]`:
   - Matches exact `:vault-seq` and atomically increments `:vault-seq` in place.
   - Evaluates SCI puzzle in `:vault-mode? true` (forbids `:refund`/`:refund-remainder`, enforces exact conservation).
   - Restricts `0-take :allocate` strictly to Root-chartered custody-bucket vaults transferring
     into registered chartered circle vaults preserving `:custody-bucket`.
   - Charges non-waivable `:settlement-take-bps` (`50 bps`) on all `:release` outputs.
   - Atomically revokes any `:vault-spend-dac`s on `:puzzle-hash` rotation.
   - Enforces advisory-twin isolation, canonical SLA oracle attestation verification, and relock
     puzzle-hash binding (BIP-026 §1.4 P4.1, B6)."
  [state {:keys [vault-id vault-seq puzzle-source solution epoch oracle-attestations]}]
  (let [cutover? (cell-shadow/active-cutover? state)
        v (resolve-vault-for-read state vault-id)
        take-bps (long (or (:settlement-take-bps state) default-settlement-take-bps))
        min-bal (long (or (:min-vault-balance-ech state) default-min-vault-balance-ech))
        chartered (or (:chartered-vaults state) #{})
        twin-set (or (:advisory-twin-pubkeys state) #{})
        ep (long (or epoch 0))
        sol-sigs (when (map? (:signatures solution)) (:signatures solution))
        twin-signer (when (seq sol-sigs)
                      (some (fn [[raw-pk _]]
                              (let [norm-pk (circle/normalize-spki-pubkey raw-pk)]
                                (when (and norm-pk (circle/advisory-twin? twin-set norm-pk))
                                  norm-pk)))
                            sol-sigs))]
    (cond
      (nil? v)
      (diag-fail state :vault-not-found {:vault-id vault-id})

      (not= :active (:status v))
      (diag-fail state :vault-not-active {:vault-id vault-id :status (:status v)})

      (not= (long (or vault-seq -1)) (long (:vault-seq v)))
      (diag-fail state :vault-seq-mismatch {:vault-id vault-id :expected (:vault-seq v) :actual vault-seq})

      twin-signer
      (diag-fail state :advisory-twin-signing-forbidden {:vault-id vault-id :pubkey twin-signer})

      :else
      (let [raw-atts (or oracle-attestations (:oracle-attestations solution))
            att-res (verify-and-canonicalize-oracle-attestations state v raw-atts ep)]
        (if-not (:ok? att-res)
          (diag-fail state (:error att-res) (assoc (or (:detail att-res) {}) :vault-id vault-id))
          (let [outputs (:outputs solution)
                next-ph (or (:next-puzzle-hash solution) (:puzzle-hash v))
                net-uri (resolve-vault-network-uri state)
                gen-cid (vault-gen-cid state)
                digest (treasury-spend-digest
                        {:network-uri net-uri
                         :network-genesis-cid gen-cid
                         :vault-id vault-id
                         :puzzle-hash (:puzzle-hash v)
                         :vault-seq (:vault-seq v)
                         :outputs outputs
                         :next-puzzle-hash next-ph})
                env-ctx {:vault-mode? true
                         :amount (:balance v)
                         :puzzle-hash (:puzzle-hash v)
                         :vault-id vault-id
                         :vault-seq (:vault-seq v)
                         :epoch ep
                         :network-uri net-uri
                         :network-genesis-cid gen-cid
                         :oracle-attestations (:attestations att-res)
                         :spend-digest digest}
                eval-res (puzzle/eval-puzzle puzzle-source solution env-ctx)]
            (if-not (:valid? eval-res)
              (diag-fail state (or (:error eval-res) :vault-puzzle-rejected) {:vault-id vault-id})
              (let [conds (:conditions eval-res)
                    relocks (filter #(= :relock (:type %)) conds)
                    allocs (filter #(= :allocate (:type %)) conds)
                    releases (filter #(= :release (:type %)) conds)
                    relock-amt (reduce + 0 (map (comp long :amount) relocks))
                    relock-ph (or (:next-puzzle-hash (first relocks)) (:puzzle-hash v))
                    relock-ph-mismatch? (and (seq relocks)
                                             (not= (str/lower-case (str relock-ph))
                                                   (str/lower-case (str next-ph))))
                    next-puzzle-hash relock-ph
                    alloc-custody-mismatch? (some (fn [a]
                                                    (let [tid (:target-vault-id a)
                                                          tv (resolve-vault-for-read state tid)]
                                                      (and (some? tv)
                                                           (some? (:custody-bucket v))
                                                           (not= (:custody-bucket v) (:custody-bucket tv)))))
                                                  allocs)
                    alloc-valid? (every? (fn [a]
                                           (let [tid (:target-vault-id a)
                                                 tv (resolve-vault-for-read state tid)]
                                             (and (contains? chartered vault-id)
                                                  (some? (:custody-bucket v))
                                                  (contains? chartered tid)
                                                  (some? tv)
                                                  (= :active (:status tv))
                                                  (= (:custody-bucket v) (:custody-bucket tv)))))
                                         allocs)]
                (cond
                  (> (count relocks) 1)
                  (diag-fail state :multiple-relock-conditions {:vault-id vault-id})

                  relock-ph-mismatch?
                  (diag-fail state :relock-puzzle-hash-mismatch {:vault-id vault-id :expected next-ph :actual relock-ph})

                  (and (pos? relock-amt) (< relock-amt min-bal))
                  (diag-fail state :vault-relock-below-min-balance {:vault-id vault-id :relock-amount relock-amt :min-balance min-bal})

                  (and (seq allocs) alloc-custody-mismatch?)
                  (diag-fail state :custody-bucket-mismatch {:vault-id vault-id :custody-bucket (:custody-bucket v)})

                  (and (seq allocs) (not alloc-valid?))
                  (diag-fail state :unauthorized-zero-take-allocate {:vault-id vault-id})

                  :else
                  (let [;; Apply commercial :release outputs using Hamilton largest-remainder apportionment (B5)
                        ;; Custody vault burns go to :total-burned ONLY, NEVER :epoch-settlement-takes (B2)
                        apportioned (escrow/apportion-settlement-take releases take-bps)
                        total-take (reduce + 0 (map :take apportioned))
                        custody-vault? (some? (:custody-bucket v))
                        rel-applied (-> (reduce (fn [acc r]
                                                  (let [net-amt (long (:net r))
                                                        rec (or (circle/normalize-spki-pubkey (:receiver r)) (:receiver r))]
                                                    (update-in acc [:ledger rec :balance] (fnil + 0) net-amt)))
                                                state
                                                apportioned)
                                        (update :total-burned (fnil + 0) total-take)
                                        (cond-> (and (not custody-vault?) (pos? total-take))
                                          (update-in [:epoch-settlement-takes ep] (fnil + 0) total-take)))
                        ;; Apply chartered 0-take :allocate outputs preserving exact :custody-bucket
                        alloc-res (reduce (fn [acc a]
                                            (let [tid (:target-vault-id a)
                                                  amt (long (:amount a))]
                                              (if cutover?
                                                (let [cr (cell-shadow/direct-credit-cell acc {:origin-kind :vault :origin-id tid :delta amt :epoch ep})]
                                                  (if (:ok? cr)
                                                    (:state cr)
                                                    (reduced {:alloc-error (or (:error cr) :vault-cell-credit-failed) :target-vault-id tid})))
                                                (update-in acc [:vaults tid :balance] (fnil + 0) amt))))
                                          rel-applied
                                          allocs)]
                    (if (:alloc-error alloc-res)
                      (diag-fail state (:alloc-error alloc-res) {:vault-id vault-id :target-vault-id (:target-vault-id alloc-res)})
                      (let [rotated? (not= next-puzzle-hash (:puzzle-hash v))
                            updated-v (assoc v
                                             :balance relock-amt
                                             :vault-seq (inc (long (:vault-seq v)))
                                             :puzzle-hash next-puzzle-hash
                                             :status (if (zero? relock-amt) :closed :active))
                            rr (if cutover?
                                 (cell-shadow/direct-relock-cell
                                  alloc-res
                                  {:origin-kind :vault :origin-id vault-id :spend-kind :spend
                                   :new-amount relock-amt :seq (:vault-seq updated-v)
                                   :next-puzzle-cid next-puzzle-hash :epoch ep})
                                 {:ok? true :state (assoc-in alloc-res [:vaults vault-id] updated-v)})]
                        (if-not (:ok? rr)
                          (diag-fail state (or (:error rr) :vault-cell-relock-failed) {:vault-id vault-id})
                          {:ok? true
                           :vault updated-v
                           :state (cond-> (:state rr)
                                    rotated?
                                    (update :vault-spend-dacs revoke-dacs-for-vault vault-id))
                           :effects []})))))))))))))

(defn issue-vault-spend-dac
  "Issues a dedicated `:vault-spend-dac` bounded by `:max-per-epoch-bps` (default 500 bps).
   Requires valid cryptographic authorization from the vault's owner/Root authority (BIP-026 B1)."
  [state {:keys [dac-id vault-id holder-pubkey max-per-epoch-bps issued-epoch expires-epoch] :as params}]
  (let [v (resolve-vault-for-read state vault-id)
        bps (long (or max-per-epoch-bps default-max-dac-spend-per-epoch-bps))
        iss-ep (long (or issued-epoch 0))
        exp-ep (long (or expires-epoch 0))
        norm-holder (circle/normalize-spki-pubkey holder-pubkey)
        twin-set (or (:advisory-twin-pubkeys state) #{})
        tuple (dac-issue-signing-tuple
               {:network-uri (resolve-vault-network-uri state)
                :network-genesis-cid (vault-gen-cid state)
                :dac-id dac-id
                :vault-id vault-id
                :holder-pubkey norm-holder
                :max-per-epoch-bps bps
                :issued-epoch iss-ep
                :expires-epoch exp-ep})]
    (cond
      (or (not (string? dac-id)) (str/blank? dac-id)) (diag-fail state :invalid-dac-id)
      (<= exp-ep iss-ep) (diag-fail state :invalid-dac-expiry {:issued-epoch iss-ep :expires-epoch exp-ep})
      (nil? v) (diag-fail state :vault-not-found {:vault-id vault-id})
      (not= :active (:status v)) (diag-fail state :vault-not-active {:vault-id vault-id})
      (some? (get-in state [:vault-spend-dacs dac-id]))
      (diag-fail state :vault-dac-already-exists {:dac-id dac-id :vault-id vault-id})
      (nil? norm-holder) (diag-fail state :invalid-dac-holder-pubkey)
      (circle/advisory-twin? twin-set norm-holder) (diag-fail state :advisory-twin-signing-forbidden {:pubkey norm-holder})
      (or (<= bps 0) (> bps 10000)) (diag-fail state :invalid-dac-bps)
      (not (authorized-vault-action? state v tuple params))
      (diag-fail state :unauthorized-dac-issue {:dac-id dac-id :vault-id vault-id})
      :else
      (let [dac {:dac-id dac-id
                 :vault-id vault-id
                 :holder-pubkey norm-holder
                 :max-per-epoch-bps bps
                 :issued-epoch iss-ep
                 :expires-epoch exp-ep
                 :epoch-spent {}
                 :revoked? false}]
        {:ok? true
         :dac dac
         :state (assoc-in state [:vault-spend-dacs dac-id] dac)
         :effects []}))))

(defn revoke-vault-spend-dac
  "Atomically revokes a `:vault-spend-dac`.
   Requires valid cryptographic authorization from the vault's owner/Root authority (BIP-026 B1)."
  ([state dac-id-or-params]
   (if (map? dac-id-or-params)
     (let [dac-id (:dac-id dac-id-or-params)
           dac (get-in state [:vault-spend-dacs dac-id])
           v (when dac (resolve-vault-for-read state (:vault-id dac)))]
       (cond
         (nil? dac) (diag-fail state :vault-dac-not-found {:dac-id dac-id})
         (nil? v) (diag-fail state :vault-not-found {:vault-id (:vault-id dac)})
         :else
         (let [tuple (dac-revoke-signing-tuple
                      {:network-uri (resolve-vault-network-uri state)
                       :network-genesis-cid (vault-gen-cid state)
                       :dac-id dac-id
                       :vault-id (:vault-id dac)})]
           (if-not (authorized-vault-action? state v tuple dac-id-or-params)
             (diag-fail state :unauthorized-dac-revoke {:dac-id dac-id :vault-id (:vault-id dac)})
             {:ok? true
              :state (assoc-in state [:vault-spend-dacs dac-id :revoked?] true)
              :effects []}))))
     (diag-fail state :unauthorized-dac-revoke {:dac-id dac-id-or-params})))
  ([state dac-id auth-opts]
   (revoke-vault-spend-dac state (assoc (or auth-opts {}) :dac-id dac-id))))

(defn- prune-used-nonces
  "Prunes `:used-nonces` entries strictly older than `cur-ep`, migrating legacy sets
   `#{...}` into `{nonce cur-ep}` maps without dropping active replay protection."
  [used-nonces cur-ep]
  (cond
    (map? used-nonces)
    (reduce-kv (fn [m k v] (if (< (long0 v) cur-ep) m (assoc m k (long0 v)))) {} used-nonces)
    (set? used-nonces)
    (into {} (map (fn [n] [n cur-ep])) used-nonces)
    :else {}))

(defn prune-vault-dac-nonces
  "Prunes map-form `:used-nonces` entries strictly older than `current-epoch` across `:vault-spend-dacs`."
  [state current-epoch]
  (let [ep (long0 current-epoch)
        dacs (:vault-spend-dacs state)]
    (if (empty? dacs)
      state
      (assoc state :vault-spend-dacs
             (reduce-kv (fn [m did dac]
                          (assoc m did (if (map? (:used-nonces dac))
                                         (assoc dac :used-nonces (prune-used-nonces (:used-nonces dac) ep))
                                         dac)))
                        {} dacs)))))

(defn spend-via-vault-dac
  "Debits a vault via a non-revoked, non-expired `:vault-spend-dac` within its per-epoch bps cap.
   Requires valid Ed25519/PQC signature from the delegated `:holder-pubkey` (or its rotated v1
   principal in `:rotation-registry`), requires a non-blank string `:nonce` when PQC identity
   or `:principal-proof` is active, guards & prunes `:used-nonces` across epochs, fails closed on
   `:active-cutover` cell relock errors, and isolates custody burns from `:epoch-settlement-takes`."
  [state {:keys [dac-id receiver amount epoch nonce signature principal-proof]}]
  (let [cutover? (cell-shadow/active-cutover? state)
        dac (get-in state [:vault-spend-dacs dac-id])
        v (when dac (resolve-vault-for-read state (:vault-id dac)))
        ep (long0 epoch)
        amt (long0 amount)
        take-bps (long0 state :settlement-take-bps default-settlement-take-bps)
        twin-set (or (:advisory-twin-pubkeys state) #{})
        rot (:rotation-registry state)
        holder-pk (:holder-pubkey dac)
        eff-holder (or (when (and rot holder-pk) (principal/resolve-authoritative-id rot holder-pk)) holder-pk)
        allow-v0? (vault-allow-v0? state)
        require-nonce? (or (not allow-v0?) (map? principal-proof))
        valid-str-nonce? (and (string? nonce) (not (str/blank? nonce)))
        nonce-str (if require-nonce?
                    (when valid-str-nonce? nonce)
                    (when (and (some? nonce) (not (str/blank? (str nonce)))) (str nonce)))
        tuple (when dac
                (dac-spend-signing-tuple
                 (cond-> {:network-uri (resolve-vault-network-uri state)
                          :network-genesis-cid (vault-gen-cid state)
                          :dac-id dac-id
                          :vault-id (:vault-id dac)
                          :receiver receiver
                          :amount amt
                          :epoch ep}
                   nonce-str (assoc :nonce nonce-str))))]
    (cond
      (nil? dac) (diag-fail state :vault-dac-not-found {:dac-id dac-id})
      (:revoked? dac) (diag-fail state :vault-dac-revoked {:dac-id dac-id})
      (>= ep (long (:expires-epoch dac))) (diag-fail state :vault-dac-expired {:dac-id dac-id})
      (and require-nonce? (not valid-str-nonce?))
      (diag-fail state :vault-spend-dac-missing-nonce {:dac-id dac-id})
      (and nonce-str (contains? (or (:used-nonces dac) {}) nonce-str))
      (diag-fail state :vault-dac-nonce-replay {:dac-id dac-id :nonce nonce-str})
      (or (nil? v) (not= :active (:status v))) (diag-fail state :vault-not-active {:vault-id (:vault-id dac)})
      (<= amt 0) (diag-fail state :invalid-dac-spend-amount)
      (or (nil? holder-pk)
          (circle/advisory-twin? twin-set holder-pk)
          (circle/advisory-twin? twin-set eff-holder)
          (not (verify-vault-sig holder-pk tuple (or principal-proof signature)
                                 allow-v0?
                                 {:rotation-registry rot})))
      (diag-fail state :unauthorized-dac-spend {:dac-id dac-id :vault-id (:vault-id dac)})
      :else
      (let [already-spent (long (get-in dac [:epoch-spent ep] 0))
            epoch-start-bal (+ (long (:balance v)) already-spent)
            epoch-cap (grant/safe-mul-quot-10000 epoch-start-bal (long (:max-per-epoch-bps dac)))]
        (cond
          (> (+ already-spent amt) epoch-cap)
          (diag-fail state :vault-dac-epoch-cap-exceeded {:spent (+ already-spent amt) :cap epoch-cap})

          (> amt (long (:balance v)))
          (diag-fail state :insufficient-vault-balance)

          :else
          (let [rr (if cutover?
                     (cell-shadow/direct-relock-cell
                      state {:origin-kind :vault :origin-id (:vault-id dac) :spend-kind :spend
                             :new-amount (- (long (:balance v)) amt) :epoch ep})
                     {:ok? true :state (update-in state [:vaults (:vault-id dac) :balance] - amt)})]
            (if-not (:ok? rr)
              (diag-fail state (or (:error rr) :vault-cell-relock-failed) {:dac-id dac-id :vault-id (:vault-id dac)})
              (let [take-amt (escrow/calculate-escrow-settlement-take amt take-bps)
                    net-amt (- amt take-amt)
                    rec (or (circle/normalize-spki-pubkey receiver) receiver)
                    custody-vault? (some? (:custody-bucket v))
                    st' (-> (:state rr)
                            (update-in [:vault-spend-dacs dac-id :epoch-spent ep] (fnil + 0) amt)
                            (cond-> nonce-str
                              (update-in [:vault-spend-dacs dac-id :used-nonces]
                                         #(assoc (prune-used-nonces % ep) nonce-str ep)))
                            (update-in [:ledger rec :balance] (fnil + 0) net-amt)
                            (update :total-burned (fnil + 0) take-amt)
                            (cond-> (and (not custody-vault?) (pos? take-amt))
                              (update-in [:epoch-settlement-takes ep] (fnil + 0) take-amt)))]
                {:ok? true :state st' :net-amount net-amt :take-amount take-amt :effects []}))))))))

(defn apply-bootstrap-sunset
  "At `current-epoch >= bootstrap-sunset-epoch` (default 26,280 for 1h epochs, scaled by
   `:epoch-length-ms` when unset), burns strictly unspent `:custody-bucket :bootstrap` vault
   balances into `:sunset-custody-burned` (preserving `INV-C1`), and prunes stale `:used-nonces`."
  [state current-epoch]
  (let [st0 (prune-vault-dac-nonces state current-epoch)
        sunset-ep (treasury/effective-bootstrap-sunset-epoch st0)]
    (if (< (long current-epoch) sunset-ep)
      {:ok? true :burned 0 :state st0 :effects []}
      (if (cell-shadow/active-cutover? st0)
        (let [[st' burned] (cell-shadow/direct-sunset-bootstrap-cells st0 current-epoch)]
          {:ok? true
           :burned burned
           :state (update st' :sunset-custody-burned (fnil + 0) burned)
           :effects []})
        (let [[vaults' burned]
              (reduce (fn [[vm acc-burned] [vid v]]
                        (if (and (= :bootstrap (:custody-bucket v))
                                 (pos? (long (or (:balance v) 0))))
                          (let [b (long (:balance v))]
                            [(assoc vm vid (assoc v :balance 0 :status :sunset-burned))
                             (+ acc-burned b)])
                          [(assoc vm vid v) acc-burned]))
                      [{} 0]
                      (:vaults st0))]
          {:ok? true
           :burned burned
           :state (-> st0
                      (assoc :vaults vaults')
                      (update :sunset-custody-burned (fnil + 0) burned))
           :effects []})))))

(defn- sum-vault-buckets
  [state]
  (let [cutover? (cell-shadow/active-cutover? state)
        sum-bal #(reduce + 0 (map (fn [[_ v]] (long0 (or (:balance v) (:amount v)))) (or % {})))]
    {:liquid (sum-bal (:ledger state))
     :escrows (if cutover?
                (cell-shadow/sum-live-echo-cells state :escrow)
                (reduce + 0 (keep (fn [[_ e]] (when (= :locked (:status e)) (long0 e :amount))) (:escrows state))))
     :bounties (if cutover?
                 (cell-shadow/sum-live-echo-cells state :bounty-escrow)
                 (reduce + 0 (keep (fn [[_ b]] (when (#{:open :locked} (:status b))
                                                 (long0 (or (:gross-amount b) (:reward-amount b) (:amount b)))))
                                   (:bounty-escrows state))))
     :vaults (if cutover? (cell-shadow/sum-live-echo-cells state :vault) (sum-bal (:vaults state)))
     :rollup-escrows (if cutover?
                       (cell-shadow/sum-live-echo-cells state :voucher-channel)
                       (reduce + 0 (keep (fn [[_ r]]
                                           (when (and (map? r) (not (:refunded? r)) (= :ECHO (or (:asset-id r) :ECHO)))
                                             (max 0 (- (long0 r :cap) (long0 r :spent)))))
                                         (get-in state [:rollup-ledger :escrows]))))
     :root-unallocated (long0 state :root-unallocated)
     :total-burned (long0 state :total-burned)
     :sunset-custody-burned (long0 state :sunset-custody-burned)}))

(defn verify-8-bucket-conservation
  "BIP-059-CELL-SHADOW D5: Enforces the unified 8-bucket conservation law adding
   `:voucher-channel` / `[:rollup-ledger :escrows]` alongside the 7 buckets."
  ([state] (verify-8-bucket-conservation state nil))
  ([state opts]
   (let [{:keys [liquid escrows bounties vaults rollup-escrows root-unallocated total-burned sunset-custody-burned] :as buckets}
         (sum-vault-buckets state)
         live-supply (+ liquid escrows bounties vaults rollup-escrows root-unallocated)
         lhs (+ live-supply total-burned sunset-custody-burned)
         rhs (+ (long (or (:genesis-custody-supply state) 0)) (long (or (:total-minted state) 0)))
         emission-mode (or (:emission-mode opts) (get-in state [:config :emission-mode]) :legacy-cap)
         hard-cap (long (or (:hard-cap opts) (get-in state [:config :hard-cap]) max-supply-cap-ech))
         cap-exceeded? (if (= :burn-and-recycle emission-mode) (> live-supply hard-cap) (> rhs hard-cap))]
     (cond
       cap-exceeded? {:ok? false :error :supply-cap-exceeded :lhs lhs :rhs rhs
                      :live-supply live-supply :hard-cap hard-cap :emission-mode emission-mode :buckets buckets}
       (not= lhs rhs) {:ok? false :error :conservation-law-violated :lhs lhs :rhs rhs
                       :live-supply live-supply :buckets buckets}
       :else {:ok? true :total-supply rhs :live-supply live-supply :buckets buckets}))))

(defn verify-7-bucket-conservation
  "Enforces the full 7-bucket 42B `INV-C1` conservation law."
  [state]
  (let [{:keys [liquid escrows bounties vaults root-unallocated total-burned sunset-custody-burned] :as b}
        (dissoc (sum-vault-buckets state) :rollup-escrows)
        lhs (+ liquid escrows bounties vaults root-unallocated total-burned sunset-custody-burned)
        rhs (+ (long (or (:genesis-custody-supply state) 0)) (long (or (:total-minted state) 0)))]
    (cond
      (> rhs max-supply-cap-ech) {:ok? false :error :supply-cap-exceeded :lhs lhs :rhs rhs}
      (not= lhs rhs) {:ok? false :error :conservation-law-violated :lhs lhs :rhs rhs :buckets b}
      :else {:ok? true :total-supply rhs})))
