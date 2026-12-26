(ns bitecho.hub.sync
  "BIP-059-S6-3: Pure Sans-IO Sync, Chain-State Quorum, Faucet, Governance & Bounty Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Collapses all inline diagnostic map mutations into `common/bump-diag` (`DIAG_UPDATE_IN` ratchet).
   - Mounts into `bitecho.kernel` via `bitecho.fx/mount` (`step-sync-hub`, `mount-sync-hub`) matching
     the locked S6-1 r2 template (ingress guard + subtracted `diag-delta-effects` conservation)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as common]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as read-index]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(defn- resolve-now-ms
  "Pure timestamp extraction helper (0 wall-clock calls; callers inject `:now-ms` / `now_ms`)."
  [m]
  (if (map? m)
    (long (or (get m "now_ms") (:now-ms m) (get m "timestamp") (:timestamp m) 0))
    0))

(defn- normalize-wire-map
  "Normalizes map keys to hyphenated keywords. Handles string or keyword keys.
   Returns nil if m is not a map."
  [m]
  (when (map? m)
    (into {}
          (for [[k v] m]
            (let [k-norm (cond
                           (keyword? k)
                           (if-let [ns (namespace k)]
                             (keyword ns (str/replace (name k) #"_" "-"))
                             (keyword (str/replace (name k) #"_" "-")))
                           (string? k)
                           (let [cleaned (str/replace (str/replace k #"^:+" "") #"_" "-")]
                             (if (str/includes? cleaned "/")
                               (let [[ns n] (str/split cleaned #"/" 2)]
                                 (keyword ns n))
                               (keyword cleaned)))
                           :else (keyword (str/replace (str k) #"_" "-")))]
              [k-norm v])))))

(defn- verify-dac-local
  [dac opts]
  (data/verify-dac (if (map? dac) (normalize-wire-map dac) dac) opts))

(defn- math-ceil [n]
  #?(:clj (long (Math/ceil (double n)))
     :cljs (long (js/Math.ceil (double n)))))

(defn- sync-read-index-bounty
  ([state prev-state subnet bounty-id entry]
   (sync-read-index-bounty state prev-state subnet bounty-id entry nil nil nil))
  ([state prev-state subnet bounty-id entry cap-path cap-ptr cap-blob]
   (let [prev-ri (:read-index prev-state)]
     (if (read-index/source-refs-fresh? prev-ri prev-state)
       (let [ri-1 (if (and cap-path cap-ptr cap-blob)
                    (read-index/upsert-capability prev-ri subnet cap-path cap-ptr cap-blob)
                    prev-ri)
             ri-2 (read-index/upsert-bounty ri-1 subnet bounty-id entry)]
         (assoc state :read-index (read-index/with-source-refs ri-2 state)))
       (assoc state :read-index (read-index/hydrate-read-index state))))))

(defn- effective-chain-epoch
  "Returns the best-known on-chain epoch from :epoch and [:account :finalized-epoch]."
  [state]
  (max (long (or (:epoch state) 0))
       (long (or (get-in state [:account :finalized-epoch]) 0))))

(defn- check-dac-spend-authorization
  "Checks whether the current state's DAC permits spending `amount` in `required-scopes`.
   Returns {:ok? true :new-dac-spend ...} on success or when no DAC is attached.
   Returns {:ok? false :error <reason>} if DAC is invalid, expired, revoked, scope not permitted,
   or if (+ current-spent amount) > max-spend-per-epoch.
   Tracks cumulative spend per DAC ID under :dac-spend {dac-id {:epoch current-epoch :spent new-spent}}."
  [state amount required-scopes]
  (if-let [dac (:dac state)]
    (let [curr-epoch (effective-chain-epoch state)
          dac-res (verify-dac-local dac {:expected-agent-pubkey (:pubkey state)
                                         :current-epoch curr-epoch
                                         :revoked-dac-ids (:revoked-dacs state)
                                         :required-scope required-scopes})]
      (if-not (:ok? dac-res)
        (let [err (:error dac-res)]
          {:ok? false :error (if (= err "dac-scope-not-permitted") "dac-scope-denied" err)})
        (let [dac-id (:dac-id (:dac dac-res))
              max-spend (long (or (:max-spend-per-epoch (:dac dac-res))
                                  (:max-spend-per-epoch dac)
                                  0))
              dac-spend-map (if (map? (:dac-spend state)) (:dac-spend state) {})
              current-record (get dac-spend-map dac-id)
              current-spent (if (and (map? current-record)
                                     (= (:epoch current-record) curr-epoch))
                              (long (or (:spent current-record) 0))
                              0)
              new-spent (+ current-spent (long amount))]
          (if (> new-spent max-spend)
            {:ok? false :error "dac-max-spend-exceeded"}
            {:ok? true
             :new-dac-spend (assoc dac-spend-map dac-id {:epoch curr-epoch :spent new-spent})}))))
    {:ok? true :new-dac-spend (:dac-spend state)}))

(defn- keystore-locked-result
  "Fail-closed result with counted `:diagnose` effect when a signing verb is invoked
   with `nil` private key bytes (Rule 5: Zero Silent Failures).
   Surfaces `:keystore-security-tier` and an actionable hint distinguishing
   `:ephemeral-readonly-orphaned`, `:webcrypto-non-extractable`, and `:webauthn-locked`."
  [state verb]
  (let [raw-tier (or (:keystore-security-tier state) :keystore-locked)
        tier (cond
               (keyword? raw-tier) raw-tier
               (and (string? raw-tier) (not (str/blank? raw-tier))) (keyword (str/trim raw-tier))
               :else :keystore-locked)
        tier-str (name tier)
        hint (case tier
               :ephemeral-readonly-orphaned
               "Read-only ephemeral browser identity after refresh: private key is not in memory. Call recoverFromWebCrypto() if a WebCrypto key was persisted, or create/unlock a hardware-backed identity before funding."
               :webcrypto-non-extractable
               "Non-extractable WebCrypto key is active for async auth/reads, but synchronous signing verbs require a wrapped WebCrypto keystore or hardware YubiKey unlock."
               :webauthn-locked
               "Hardware-backed keystore is locked. Tap your YubiKey/WebAuthn authenticator (recoverFromYubiKey) to unlock signing."
               "Private signing key is unavailable or locked. Unlock keystore before invoking signing verbs.")]
    {:state (common/bump-diag state :keystore-locked-write-rejected)
     :response {"ok" false
                "error" "keystore-locked"
                "verb" (str verb)
                "keystore_security_tier" tier-str
                "hint" hint}
     :effects [{:type :diagnose
                :effect :diagnose
                :reason :keystore-locked-write-rejected
                :keystore-security-tier tier
                :verb (str verb)}]
     :net-envelopes []
     :stdout-events []}))

(defn- attach-event-principal-proof
  "Attaches an ML-DSA-65 `:principal-proof` (`:context :tx`) to an unsigned event map
   when signing on behalf of a rotated `echp1...` principal."
  [event-map opts]
  (let [pk-raw (:mldsa65-pk-hex opts)
        pk-bytes (if (string? pk-raw) (basalt/hex->bytes pk-raw) pk-raw)
        sk-bytes (:mldsa65-privkey-bytes opts)
        dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
        unsigned-ev (reduce-kv assoc (sorted-map)
                               (fressian/strip-untrusted-crypto-tags
                                (dissoc event-map :sender :sender-pubkey-bytes :rng
                                        :signature :principal-proof "principal_proof"
                                        :protocol-version :dac
                                        :envelope-version "envelope-version" "envelope_version")))
        ev-bytes (fressian/encode-canonical unsigned-ev)
        proof-res (principal/sign-principal-proof
                   {:signer-alg :mldsa65
                    :signer-pk pk-bytes
                    :signer-sk sk-bytes
                    :context :tx}
                   ev-bytes
                   dsa-prov)]
    (when-not (:ok? proof-res)
      (throw (ex-info (str "Failed to sign event principal-proof: " (or (:error proof-res) :sign-failed))
                      {:error (:error proof-res)})))
    (assoc event-map :principal-proof (:proof proof-res))))

;; =============================================================================
;; 1. Chain-State Snapshot Quorum & Auto-Sync Stall Detection
;; =============================================================================

(defn canonical-escrow-entry-str
  "Formats a single escrow map into canonical colon-separated representation:
   <escrow-id>:<payer>:<receiver>:<amount>:<deliverable-hash>:<created-epoch>:<expires-epoch>:<status-name>:<settled-epoch-or-empty>:<net-amount-or-empty>:<refund-reason-or-empty>"
  [esc]
  (let [eid (or (:escrow-id esc) (get esc "escrow-id") (:escrow_id esc) (get esc "escrow_id") "")
        payer (or (:payer esc) (get esc "payer") "")
        receiver (or (:receiver esc) (get esc "receiver") (:recipient esc) (get esc "recipient") "")
        amt (long (or (:amount esc) (get esc "amount") 0))
        dh (or (:deliverable-hash esc) (get esc "deliverable-hash") (:deliverable_hash esc) (get esc "deliverable_hash") "")
        cr-ep (long (or (:created-epoch esc) (get esc "created-epoch") (:created_epoch esc) (get esc "created_epoch") 0))
        exp-ep (long (or (:expires-epoch esc) (get esc "expires-epoch") (:expires_epoch esc) (get esc "expires_epoch") 0))
        st-name (name (or (:status esc) (get esc "status") :locked))
        settled-ep (if (some? (or (:settled-epoch esc) (get esc "settled-epoch") (:settled_epoch esc) (get esc "settled_epoch")))
                     (str (or (:settled-epoch esc) (get esc "settled-epoch") (:settled_epoch esc) (get esc "settled_epoch")))
                     "")
        net-amt (if (some? (or (:net-amount esc) (get esc "net-amount") (:net_amount esc) (get esc "net_amount")))
                  (str (or (:net-amount esc) (get esc "net-amount") (:net_amount esc) (get esc "net_amount")))
                  "")
        raw-ref (or (:refund-reason esc) (get esc "refund-reason") (:refund_reason esc) (get esc "refund_reason"))
        refund-re (cond
                    (nil? raw-ref) ""
                    (keyword? raw-ref) (name raw-ref)
                    :else (str raw-ref))]
    (str eid ":" payer ":" receiver ":" amt ":" dh ":" cr-ep ":" exp-ep ":" st-name ":" settled-ep ":" net-amt ":" refund-re)))

(defn canonical-vault-spend-dac-entry-str
  "Canonical deterministic string representation of a single `:vault-spend-dac` entry for snapshot signing."
  [d]
  (let [dac-id (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))
        vault-id (str (or (:vault-id d) (get d "vault-id") (:vault_id d) (get d "vault_id") ""))
        holder (str (or (:holder-pubkey d) (get d "holder-pubkey") (:holder_pubkey d) (get d "holder_pubkey")
                        (:holder d) (get d "holder") ""))
        bps (long (or (:max-per-epoch-bps d) (get d "max-per-epoch-bps") (:max_per_epoch_bps d) (get d "max_per_epoch_bps") 0))
        issued-ep (long (or (:issued-epoch d) (get d "issued-epoch") (:issued_epoch d) (get d "issued_epoch") 0))
        exp-ep (long (or (:expires-epoch d) (get d "expires-epoch") (:expires_epoch d) (get d "expires_epoch") 0))
        revoked? (boolean (or (:revoked? d) (get d "revoked?") (:revoked d) (get d "revoked")
                              (= :revoked (:status d)) (= "revoked" (get d "status"))))]
    (str dac-id "," vault-id "," holder "," bps "," issued-ep "," exp-ep "," (if revoked? "revoked" "active"))))

(defn canonical-chain-state-snapshot-str
  "Computes deterministic canonical representation of a chain state snapshot:
   bitecho-chain-state-snapshot-v1|<validator-pubkey>|<pubkey>|<finalized-epoch>|<balance>|<spendable>|<seq>|<comma-joined-deps>|<canonical-escrows-str>|<nonce>[|vdacs:<canonical-vdacs-str>]"
  [snapshot]
  (let [val-pub (or (:validator-pubkey snapshot) (get snapshot "validator-pubkey") (get snapshot "validator_pubkey") "")
        pk (or (:pubkey snapshot) (get snapshot "pubkey") "")
        fin-ep (long (or (:finalized-epoch snapshot) (get snapshot "finalized-epoch") (get snapshot "finalized_epoch") 0))
        bal (long (or (:balance snapshot) (get snapshot "balance") 0))
        spd (long (or (:spendable snapshot) (get snapshot "spendable") 0))
        seq-num (long (or (:seq snapshot) (get snapshot "seq") 0))
        deps (vec (or (:deps snapshot) (get snapshot "deps") []))
        deps-str (str/join "," deps)
        raw-escrows (or (:escrows snapshot) (get snapshot "escrows") [])
        escrows-vec (if (map? raw-escrows) (vals raw-escrows) (vec raw-escrows))
        sorted-escrows (sort-by (fn [e] (str (or (:escrow-id e) (get e "escrow-id") (:escrow_id e) (get e "escrow_id") ""))) escrows-vec)
        escrows-str (str/join ";" (map canonical-escrow-entry-str sorted-escrows))
        raw-vdacs (or (:vault-spend-dacs snapshot) (get snapshot "vault-spend-dacs") (get snapshot "vault_spend_dacs") [])
        vdacs-vec (if (map? raw-vdacs) (vals raw-vdacs) (vec raw-vdacs))
        sorted-vdacs (sort-by (fn [d] (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))) vdacs-vec)
        vdacs-str (when (seq sorted-vdacs)
                    (str/join ";" (map canonical-vault-spend-dac-entry-str sorted-vdacs)))
        nonce (or (:nonce snapshot) (get snapshot "nonce") "")]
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
         (when (seq vdacs-str)
           (str "|vdacs:" vdacs-str)))))

(defn sign-chain-state-snapshot
  "Signs a chain state snapshot map using validator private key bytes.
   Returns snapshot with :bitecho/type :chain-state-snapshot, :type :chain-state-snapshot, and :signature hex."
  [snapshot ^bytes validator-privkey-bytes]
  (let [canonical-str (canonical-chain-state-snapshot-str snapshot)
        sig-bytes (crypto/sign validator-privkey-bytes (fressian/utf8->bytes canonical-str))]
    (assoc snapshot
           :protocol-version common/current-wire-version
           :bitecho/type :chain-state-snapshot
           :type :chain-state-snapshot
           :signature (basalt/bytes->hex sig-bytes))))

(defn trusted-validators-for-epoch
  "Pure BIP-026 §1.2 P2.3 (B4) helper: resolves the set of trusted validator public keys
   (canonically normalized via `common/normalize-pubkey-hex`) for `epoch` from verified
   `:validator-set-history` or `:validator-set-mirror`, falling back to
   `(vals (get-in state [:bootstrap :nodes]))` strictly when no verified rotation history
   exists for `epoch`."
  ([state]
   (trusted-validators-for-epoch state (or (get-in state [:account :finalized-epoch])
                                           (:epoch state)
                                           0)))
  ([state epoch]
   (let [ep (long (or epoch 0))
         hist (:validator-set-history state)
         hist-entry (when (and (map? hist) (seq hist))
                      (let [eligible (filter #(<= (long %) ep) (keys hist))]
                        (when (seq eligible)
                          (get hist (apply max eligible)))))
         mirror (:validator-set-mirror state)
         mirror-comm (when (and (map? mirror)
                                (seq (:committee mirror))
                                (<= (long (or (:epoch-effective mirror) 0)) ep))
                       (:committee mirror))
         raw-vals (cond
                    (seq (:committee hist-entry)) (:committee hist-entry)
                    (seq mirror-comm) mirror-comm
                    :else (keep :pubkey (vals (get-in state [:bootstrap :nodes]))))]
     (set (keep common/normalize-pubkey-hex raw-vals)))))

(defn verify-chain-state-snapshot
  "Verifies structure, validator signature, nonce, and epoch freshness of a chain state snapshot.
   Returns {:ok? true :snapshot normalized} or {:ok? false :error <reason>}."
  [snapshot opts]
  (cond
    (not (map? snapshot))
    {:ok? false :error "malformed-snapshot"}

    (let [exp-pk (:expected-pubkey opts)
          snap-pk (or (:pubkey snapshot) (get snapshot "pubkey"))]
      (and exp-pk (not= exp-pk snap-pk)))
    {:ok? false :error "pubkey-mismatch"}

    (let [trusted (:trusted-validators opts)
          val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey"))]
      (or (empty? trusted)
          (not (contains? (set (map common/normalize-pubkey-hex trusted)) (common/normalize-pubkey-hex val-pub)))))
    {:ok? false :error "untrusted-validator"}

    (let [exp-nonce (:expected-nonce opts)
          snap-nonce (or (:nonce snapshot) (get snapshot "nonce"))]
      (and exp-nonce (not= (str exp-nonce) (str snap-nonce))))
    {:ok? false :error "nonce-mismatch"}

    (< (long (or (:finalized-epoch snapshot)
                 (get snapshot "finalized-epoch")
                 (get snapshot "finalized_epoch")
                 0))
       (let [snap-gen (common/parse-long-safe (or (:network-generation snapshot)
                                                  (get snapshot "network-generation")
                                                  (get snapshot "network_generation"))
                                              nil)
             min-gen (long (or (:min-network-generation opts) 1))]
         (if (and snap-gen (> snap-gen min-gen))
           0
           (long (or (:min-finalized-epoch opts) 0)))))
    {:ok? false :error "stale-finalized-epoch"}

    (let [sig (or (:signature snapshot) (get snapshot "signature"))]
      (or (nil? sig) (str/blank? (str sig))))
    {:ok? false :error "missing-snapshot-signature"}

    (let [val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey"))]
      (or (nil? val-pub) (str/blank? (str val-pub))))
    {:ok? false :error "missing-validator-pubkey"}

    :else
    (let [val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey"))
          sig (or (:signature snapshot) (get snapshot "signature"))
          canonical-str (canonical-chain-state-snapshot-str snapshot)
          val-pub-bytes (try (basalt/hex->bytes val-pub) (catch #?(:clj Exception :cljs :default) _ nil))
          sig-bytes (try (basalt/hex->bytes sig) (catch #?(:clj Exception :cljs :default) _ nil))
          valid? (and val-pub-bytes sig-bytes
                      (try (crypto/verify val-pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes)
                           (catch #?(:clj Exception :cljs :default) _ false)))]
      (if valid?
        (let [raw-escrows (or (:escrows snapshot) (get snapshot "escrows") [])
              escrows-vec (if (map? raw-escrows) (vals raw-escrows) (vec raw-escrows))
              normalized-escrows (mapv (fn [esc]
                                         (let [eid (or (:escrow-id esc) (get esc "escrow-id") (:escrow_id esc) (get esc "escrow_id"))
                                               payer (or (:payer esc) (get esc "payer") "")
                                               receiver (or (:receiver esc) (get esc "receiver") (:recipient esc) (get esc "recipient") "")
                                               amt (long (or (:amount esc) (get esc "amount") 0))
                                               dh (or (:deliverable-hash esc) (get esc "deliverable-hash") (:deliverable_hash esc) (get esc "deliverable_hash") "")
                                               cr-ep (long (or (:created-epoch esc) (get esc "created-epoch") (:created_epoch esc) (get esc "created_epoch") 0))
                                               exp-ep (long (or (:expires-epoch esc) (get esc "expires-epoch") (:expires_epoch esc) (get esc "expires_epoch") 0))
                                               st-val (let [s (or (:status esc) (get esc "status") :locked)]
                                                        (if (keyword? s) s (keyword s)))
                                               set-ep (when-let [se (or (:settled-epoch esc) (get esc "settled-epoch") (:settled_epoch esc) (get esc "settled_epoch"))] (long se))
                                               net-a (when-let [na (or (:net-amount esc) (get esc "net-amount") (:net_amount esc) (get esc "net_amount"))] (long na))
                                               ref-r (or (:refund-reason esc) (get esc "refund-reason") (:refund_reason esc) (get esc "refund_reason"))
                                               p-hash (or (:puzzle-hash esc) (get esc "puzzle-hash") (:puzzle_hash esc) (get esc "puzzle_hash"))
                                               p-src (or (:puzzle-source esc) (get esc "puzzle-source") (:puzzle_source esc) (get esc "puzzle_source"))]
                                           (cond-> {:escrow-id eid
                                                    :payer payer
                                                    :receiver receiver
                                                    :amount amt
                                                    :deliverable-hash dh
                                                    :created-epoch cr-ep
                                                    :expires-epoch exp-ep
                                                    :status st-val}
                                             set-ep (assoc :settled-epoch set-ep)
                                             net-a (assoc :net-amount net-a)
                                             ref-r (assoc :refund-reason ref-r)
                                             p-hash (assoc :puzzle-hash p-hash)
                                             p-src (assoc :puzzle-source p-src))))
                                       escrows-vec)
              raw-vdacs (or (:vault-spend-dacs snapshot) (get snapshot "vault-spend-dacs") (get snapshot "vault_spend_dacs") [])
              vdacs-vec (if (map? raw-vdacs) (vals raw-vdacs) (vec raw-vdacs))
              normalized-vdacs (mapv (fn [d]
                                       (let [revoked? (boolean (or (:revoked? d) (get d "revoked?") (:revoked d) (get d "revoked")
                                                                   (= :revoked (:status d)) (= "revoked" (get d "status"))))]
                                         {:dac-id (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))
                                          :vault-id (str (or (:vault-id d) (get d "vault-id") (:vault_id d) (get d "vault_id") ""))
                                          :holder-pubkey (str (or (:holder-pubkey d) (get d "holder-pubkey") (:holder_pubkey d) (get d "holder_pubkey")
                                                                  (:holder d) (get d "holder") ""))
                                          :max-per-epoch-bps (long (or (:max-per-epoch-bps d) (get d "max-per-epoch-bps") (:max_per_epoch_bps d) (get d "max_per_epoch_bps") 0))
                                          :issued-epoch (long (or (:issued-epoch d) (get d "issued-epoch") (:issued_epoch d) (get d "issued_epoch") 0))
                                          :expires-epoch (long (or (:expires-epoch d) (get d "expires-epoch") (:expires_epoch d) (get d "expires_epoch") 0))
                                          :revoked? revoked?}))
                                     vdacs-vec)]
          {:ok? true
           :snapshot (cond-> {:bitecho/type :chain-state-snapshot
                              :type :chain-state-snapshot
                              :validator-pubkey val-pub
                              :pubkey (or (:pubkey snapshot) (get snapshot "pubkey"))
                              :finalized-epoch (long (or (:finalized-epoch snapshot)
                                                         (get snapshot "finalized-epoch")
                                                         (get snapshot "finalized_epoch")
                                                         0))
                              :balance (long (or (:balance snapshot) (get snapshot "balance") 0))
                              :spendable (long (or (:spendable snapshot) (get snapshot "spendable") 0))
                              :seq (long (or (:seq snapshot) (get snapshot "seq") 0))
                              :deps (vec (or (:deps snapshot) (get snapshot "deps") []))
                              :escrows normalized-escrows
                              :nonce (or (:nonce snapshot) (get snapshot "nonce") "")
                              :signature sig}
                       (seq normalized-vdacs)
                       (assoc :vault-spend-dacs normalized-vdacs)
                       (some? (or (:network-generation snapshot)
                                  (get snapshot "network-generation")
                                  (get snapshot "network_generation")))
                       (assoc :network-generation
                              (common/parse-long-safe (or (:network-generation snapshot)
                                                          (get snapshot "network-generation")
                                                          (get snapshot "network_generation"))
                                                      1))
                       (seq (or (:validator-set-history snapshot)
                                (get snapshot "validator-set-history")
                                (get snapshot "validator_set_history")))
                       (assoc :validator-set-history
                              (or (:validator-set-history snapshot)
                                  (get snapshot "validator-set-history")
                                  (get snapshot "validator_set_history")))
                       (map? (or (:validator-set-mirror snapshot)
                                 (get snapshot "validator-set-mirror")
                                 (get snapshot "validator_set_mirror")))
                       (assoc :validator-set-mirror
                              (or (:validator-set-mirror snapshot)
                                  (get snapshot "validator-set-mirror")
                                  (get snapshot "validator_set_mirror"))))})
        {:ok? false :error "invalid-snapshot-signature"}))))

(defn verify-chain-state-quorum
  "Verifies quorum agreement across validator chain state snapshots.
   Requires:
   - All snapshots pass verify-chain-state-snapshot (fails closed on any invalid snapshot)
   - Unique validators count >= quorum-size (default: 2f+1 where n = (count trusted-validators) or (count snapshots))
   - Max finalized-epoch skew <= max-epoch-skew (default 15)
   - Strict agreement on [:balance :spendable :seq :deps :canonical-escrows] across agreeing quorum
   Returns {:ok? true :snapshot best-agreed :quorum-count n :validators [...]} or {:ok? false :error <reason>}."
  [snapshots opts]
  (let [raw-snaps (cond
                    (nil? snapshots) []
                    (map? snapshots) [snapshots]
                    (sequential? snapshots) (vec snapshots)
                    :else [])
        ;; Deduplicate snapshots by validator-pubkey
        unique-snaps (vals (into {}
                                 (keep (fn [s]
                                         (when (map? s)
                                           [(or (:validator-pubkey s) (get s "validator-pubkey") (get s "validator_pubkey")) s]))
                                       raw-snaps)))
        trusted (when (seq (:trusted-validators opts)) (set (:trusted-validators opts)))
        total-n (if (seq trusted) (count trusted) (count unique-snaps))
        quorum-size (long (or (:quorum-size opts)
                              (if (pos? total-n)
                                (math-ceil (/ (* 2.0 total-n) 3.0))
                                1)))]
    (if (empty? unique-snaps)
      {:ok? false :error "empty-snapshots"}
      (let [verifications (mapv #(verify-chain-state-snapshot % opts) unique-snaps)
            first-err (first (remove :ok? verifications))]
        (if first-err
          {:ok? false :error (:error first-err)}
          (let [valid-snaps (mapv :snapshot verifications)
                n-valid (count valid-snaps)]
            (if (< n-valid quorum-size)
              {:ok? false :error "insufficient-snapshots-returned" :reason "insufficient-validator-quorum"}
              (let [fin-epochs (mapv :finalized-epoch valid-snaps)
                    min-fin (apply min fin-epochs)
                    max-fin (apply max fin-epochs)
                    max-skew (max 1 (long (or (:max-epoch-skew opts) 15)))]
                (if (> (- max-fin min-fin) max-skew)
                  {:ok? false :error "validator-epoch-skew-exceeded"}
                  (let [state-sig (fn [s]
                                    [(:balance s)
                                     (:seq s)
                                     (:deps s)
                                     (str/join ";" (map canonical-escrow-entry-str (sort-by :escrow-id (:escrows s))))
                                     (str/join ";" (map canonical-vault-spend-dac-entry-str (sort-by :dac-id (:vault-spend-dacs s))))])
                        by-state (group-by state-sig valid-snaps)
                        [_ agreeing-snaps] (apply max-key (fn [[_ snaps]] (count snaps)) by-state)]
                    (if (>= (count agreeing-snaps) quorum-size)
                      (let [best-snap (apply max-key :finalized-epoch agreeing-snaps)
                            min-spendable (apply min (map #(or (:spendable %) (:balance %)) agreeing-snaps))
                            capped-spendable (min (long min-spendable) (long (or (:balance best-snap) 0)))
                            final-snap (assoc best-snap :spendable capped-spendable)]
                        {:ok? true
                         :snapshot final-snap
                         :quorum-count (count agreeing-snaps)
                         :validators (vec (sort (map :validator-pubkey agreeing-snaps)))})
                      (let [by-epoch (group-by :finalized-epoch valid-snaps)
                            same-epoch-disagreement? (some (fn [[_ snaps]]
                                                             (> (count (distinct (map state-sig snaps))) 1))
                                                           by-epoch)]
                        (if same-epoch-disagreement?
                          {:ok? false :error "validator-state-disagreement"}
                          {:ok? false :error "insufficient-snapshots-returned" :reason "insufficient-validator-quorum"})))))))))))))

(def default-finalized-epoch-stall-threshold-ms
  "Default wall-clock threshold (ms) before a frozen `finalized-epoch` during light-node
   `auto-sync` is classified as `:finalized-epoch-stalled` (BIP-019 S3: 180s)."
  180000)

(defn evaluate-auto-sync-stall
  "Pure BIP-019 S3 light-node `auto-sync` stall detector (Rules 2 & 5).
   Tracks wall-clock advancement of `finalized-epoch` in `(:auto-sync-stall-tracker state)`.
   If `finalized-epoch` remains frozen for `>= stall-threshold-ms`, returns:
     `{:ok? false :synced? false :stalled? true :stall-duration-ms ms :finalized-epoch fin :state st' :diagnose diag}`
   with a counted Rule 5 `:diagnose {:reason :finalized-epoch-stalled ...}` effect and
   increments `[:diagnostics :finalized-epoch-stalled]`.
   Once `finalized-epoch` advances again, clears `:stalled?` and returns `:ok? true :synced? true`."
  ([state finalized-epoch now-ms]
   (evaluate-auto-sync-stall state finalized-epoch now-ms nil))
  ([state finalized-epoch now-ms opts]
   (let [fin (long (or finalized-epoch 0))
         now (max 0 (long (or now-ms 0)))
         threshold-ms (max 1 (long (or (:stall-threshold-ms opts) default-finalized-epoch-stall-threshold-ms)))
         head-ep (when (some? (:head-epoch opts)) (long (:head-epoch opts)))
         tracker (or (:auto-sync-stall-tracker state) {})
         prev-fin (:last-finalized-epoch tracker)
         prev-adv-ms (:last-advanced-ms tracker)
         advanced? (or (nil? prev-fin)
                       (zero? (long prev-fin))
                       (> fin (long prev-fin)))]
     (if advanced?
       (let [next-tracker {:last-finalized-epoch fin
                           :last-advanced-ms now
                           :stalled? false
                           :stall-started-ms nil
                           :stall-duration-ms 0}
             st' (cond-> (assoc state :auto-sync-stall-tracker next-tracker)
                   (= "finalized-epoch-stalled" (:auto-sync-last-error state))
                   (assoc :auto-sync-last-error nil))]
         {:ok? true
          :synced? true
          :stalled? false
          :stall-duration-ms 0
          :finalized-epoch fin
          :state st'
          :diagnose nil})
       (let [anchor-ms (long (or prev-adv-ms now))
             frozen-ms (max 0 (- now anchor-ms))]
         (if (and (pos? fin) (>= frozen-ms threshold-ms))
           (let [stall-start (long (or (:stall-started-ms tracker) anchor-ms))
                 diag {:effect :diagnose
                       :type :diagnose
                       :reason :finalized-epoch-stalled
                       :finalized-epoch fin
                       :observed-lag (when head-ep (max 0 (- head-ep fin)))
                       :stall-duration-ms frozen-ms
                       :threshold-ms threshold-ms}
                 next-tracker {:last-finalized-epoch (long prev-fin)
                               :last-advanced-ms anchor-ms
                               :stalled? true
                               :stall-started-ms stall-start
                               :stall-duration-ms frozen-ms}
                 st' (-> state
                         (assoc :auto-sync-stall-tracker next-tracker
                                :auto-sync-last-error "finalized-epoch-stalled")
                         (common/bump-diag :finalized-epoch-stalled))]
             {:ok? false
              :synced? false
              :stalled? true
              :stall-duration-ms frozen-ms
              :finalized-epoch fin
              :state st'
              :diagnose diag})
           (let [next-tracker {:last-finalized-epoch (long prev-fin)
                               :last-advanced-ms anchor-ms
                               :stalled? false
                               :stall-started-ms nil
                               :stall-duration-ms frozen-ms}
                 st' (assoc state :auto-sync-stall-tracker next-tracker)]
             {:ok? true
              :synced? true
              :stalled? false
              :stall-duration-ms frozen-ms
              :finalized-epoch fin
              :state st'
              :diagnose nil})))))))

(defn apply-verified-chain-state-snapshot
  "Applies a verified chain state snapshot to local light-node state.
   Guards against stale finalized epochs (monotonicity), unless `:network-generation`
   has incremented (`P-DEPLOY-9` balance-preserving genesis reset), in which case
   local `:epoch`, `:transfer-seq`, and `:account` are re-baselined to the new generation
   while preserving identity, petnames, and open E2EE sessions.
   Prunes expired unconfirmed non-terminal escrows absent from snapshot, and clears stale
   status-dependent escrow fields on merge."
  [state snapshot]
  (let [curr-gen (long (or (:network-generation state) 1))
        snap-gen (common/parse-long-safe (or (:network-generation snapshot)
                                             (get snapshot "network-generation")
                                             (get snapshot "network_generation"))
                                         curr-gen)
        gen-incremented? (> snap-gen curr-gen)
        curr-fin-ep (long (or (get-in state [:account :finalized-epoch]) 0))
        fin-epoch (common/parse-long-safe (or (:finalized-epoch snapshot)
                                              (get snapshot "finalized-epoch")
                                              (get snapshot "finalized_epoch"))
                                          0)]
    (if (and (not gen-incremented?) (< fin-epoch curr-fin-ep))
      state
      (let [snap-seq (long (or (:seq snapshot) (get snapshot "seq") 0))
            local-pending-seq (if gen-incremented?
                                0
                                (long (or (:pending-transfer-seq state) 0)))
            pending-ep (long (or (:pending-transfer-epoch state) 0))
            pending-ttl-epochs 5
            pending-expired? (and (not gen-incremented?)
                                  (pos? local-pending-seq)
                                  (< snap-seq local-pending-seq)
                                  (pos? pending-ep)
                                  (> (- fin-epoch pending-ep) pending-ttl-epochs))
            pending-still-in-flight? (and (not gen-incremented?)
                                          (not pending-expired?)
                                          (pos? local-pending-seq)
                                          (< snap-seq local-pending-seq))
            effective-seq (if pending-still-in-flight?
                            local-pending-seq
                            snap-seq)
            new-account {:balance (long (or (:balance snapshot) (get snapshot "balance") 0))
                         :spendable (long (or (:spendable snapshot) (get snapshot "spendable") 0))
                         :seq effective-seq
                         :deps (vec (or (:deps snapshot) (get snapshot "deps") []))
                         :finalized-epoch fin-epoch}
            has-escrows? (or (contains? snapshot :escrows) (contains? snapshot "escrows"))
            incoming-escrows (or (:escrows snapshot) (get snapshot "escrows") [])
            incoming-ids (set (map #(or (:escrow-id %) (get % "escrow-id") (get % "escrow_id")) incoming-escrows))
            existing-escrows (or (:escrows state) {})
            non-terminal-statuses #{:locked :release-submitted :refund-submitted
                                    "locked" "release-submitted" "refund-submitted"}
            base-escrows (if has-escrows?
                           (into {} (remove (fn [[eid existing]]
                                              (and (not (contains? incoming-ids eid))
                                                   (contains? non-terminal-statuses (:status existing))
                                                   (< (long (or (:created-epoch existing) (get existing "created-epoch") (:created_epoch existing) (get existing "created_epoch") 0))
                                                      (- fin-epoch 5))))
                                            existing-escrows))
                           existing-escrows)
            merged-escrows (reduce (fn [acc esc]
                                     (let [eid (or (:escrow-id esc) (get esc "escrow-id") (get esc "escrow_id"))
                                           existing (dissoc (get acc eid {})
                                                            :settled-epoch :net-amount :take-burned :refund-reason
                                                            "settled-epoch" "net-amount" "take-burned" "refund-reason"
                                                            "settled_epoch" "net_amount" "take_burned" "refund_reason")]
                                       (assoc acc eid (merge existing esc))))
                                   base-escrows
                                   incoming-escrows)
            snap-vsh (or (:validator-set-history snapshot)
                         (get snapshot "validator-set-history")
                         (get snapshot "validator_set_history"))
            snap-vsm (or (:validator-set-mirror snapshot)
                         (get snapshot "validator-set-mirror")
                         (get snapshot "validator_set_mirror"))]
        (cond-> (-> state
                    (assoc :account new-account
                           :network-generation snap-gen
                           :transfer-seq effective-seq
                           :last-transfer-hash (if pending-still-in-flight?
                                                 (or (:last-transfer-hash state) (last (:deps new-account)))
                                                 (last (:deps new-account)))
                           :epoch (if (or gen-incremented?
                                          (> (long (or (:epoch state) 0)) (+ fin-epoch 1000)))
                                    fin-epoch
                                    (max (long (or (:epoch state) 0)) fin-epoch))
                           :epoch-initialized? true
                           :escrows merged-escrows)
                    (cond-> (not pending-still-in-flight?)
                      (dissoc :pending-transfer-seq :pending-transfer-epoch))
                    (cond-> pending-expired?
                      (common/bump-diag :pending-transfer-seq-expired))
                    (update :credited-tx-ids (fn [c] (into (or c #{}) (map str (:deps new-account))))))
          (and (map? snap-vsh) (seq snap-vsh))
          (update :validator-set-history (fnil merge {}) snap-vsh)
          (map? snap-vsm)
          (assoc :validator-set-mirror snap-vsm)
          (or (contains? snapshot :vault-spend-dacs)
              (contains? snapshot "vault-spend-dacs")
              (contains? snapshot "vault_spend_dacs"))
          (assoc-in [:vault-state :vault-spend-dacs]
                    (let [raw-vd (or (:vault-spend-dacs snapshot)
                                     (get snapshot "vault-spend-dacs")
                                     (get snapshot "vault_spend_dacs")
                                     [])
                          vd-vec (if (map? raw-vd) (vals raw-vd) (vec raw-vd))]
                      (into {} (keep (fn [d]
                                       (let [did (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id"))]
                                         (when (and (string? did) (not (str/blank? did)))
                                           [did d])))
                                     vd-vec)))))))))

(defn build-chain-state-query-envelope
  "Builds and wraps an authenticated :query-chain-state agent envelope.
   opts can be a map (e.g. {:nonce ... :epoch ... :target-pubkey ...}) or a string nonce."
  [pubkey-hex ^bytes privkey-bytes opts]
  (let [opts-map (if (map? opts) opts {:nonce (str opts)})
        epoch-val (long (or (:epoch opts-map) 0))
        target-pk (or (:target-pubkey opts-map) pubkey-hex)
        default-nonce (str "qcs-" epoch-val "-" (subs (str target-pk) 0 (min 16 (count (str target-pk)))))
        payload {:type :query-chain-state
                 :pubkey target-pk
                 :epoch epoch-val
                 :nonce (or (:nonce opts-map) default-nonce)}]
    (common/wrap-agent-event payload pubkey-hex privkey-bytes nil opts-map)))

;; =============================================================================
;; 2. Faucet Claim Two-Phase Reducers (BIP-038 Onboarding DX)
;; =============================================================================

(defn prepare-faucet-claim
  "Pure Sans-IO pre-flight validator for `faucet-claim` (BIP-038 onboarding DX).
   Validates `invite_code`, `faucet_url`, and local `pubkey-hex`, failing closed
   with counted `:faucet-claim-invalid-request` diagnostics (Rule 5)."
  [state cmd-map]
  (let [fail! (fn [err detail]
                (let [st' (common/bump-diag state :faucet-claim-invalid-request)]
                  {:ok? false
                   :state st'
                   :response {"ok" false
                              "cmd" "faucet-claim"
                              "claimed" false
                              "error" err
                              "detail" detail}
                   :effects [{:effect :diagnose
                              :type :diagnose
                              :reason :faucet-claim-invalid-request
                              :detail detail}]
                   :net-envelopes []
                   :stdout-events []}))
        raw-url (or (get cmd-map "faucet_url")
                    (get cmd-map "faucet-url")
                    (:faucet-url cmd-map))
        faucet-base (faucet/normalize-faucet-base-url raw-url)
        raw-invite (or (get cmd-map "invite_code")
                       (get cmd-map "invite-code")
                       (:invite-code cmd-map))
        invite-code (when (and (string? raw-invite) (not (str/blank? raw-invite)))
                      (str/trim raw-invite))
        net-uri (let [s (or (get cmd-map "subnet_id")
                            (get cmd-map "subnet-id")
                            (:subnet-id cmd-map)
                            (:subnet-id state)
                            "devnet.bitecho.org")]
                  (if (or (nil? s) (str/blank? (str s)) (= "global" (str s)))
                    "devnet.bitecho.org"
                    (str/trim (str s))))
        holder-pk (or (:pubkey-hex state) (:pubkey state))]
    (cond
      (nil? invite-code)
      (fail! "missing-invite-code" "missing-or-blank-invite-code")

      (nil? faucet-base)
      (fail! "invalid-faucet-url" "faucet-url-must-use-http-or-https")

      (or (not (string? holder-pk)) (str/blank? holder-pk))
      (fail! "missing-holder-pubkey" "local-node-identity-pubkey-missing")

      :else
      {:ok? true
       :state state
       :faucet-url faucet-base
       :challenge-url (str faucet-base "/faucet/v1/challenge")
       :spend-dac-url (str faucet-base "/faucet/v1/spend-dac")
       :network-uri net-uri
       :invite-code invite-code
       :holder-pubkey holder-pk
       :response {"ok" true
                  "cmd" "faucet-claim"
                  "prepared" true
                  "faucet_url" faucet-base
                  "network_uri" net-uri
                  "holder_pubkey" holder-pk}
       :effects []
       :net-envelopes []
       :stdout-events []})))

(defn commit-faucet-claim-outcome
  "Pure Sans-IO post-HTTP outcome reducer for `faucet-claim` (BIP-038 onboarding DX).
   Records claimed Spend-DAC metadata in local state on HTTP 2xx, or increments
   `:faucet-claim-failed` and emits a counted `:diagnose` effect on failure (Rule 5)."
  [state prep outcome]
  (let [ok? (true? (:ok? outcome))
        status (:status outcome)
        stage (:stage outcome)
        parsed (when (map? (:parsed outcome)) (:parsed outcome))]
    (if-not ok?
      (let [err (str (or (:error outcome)
                         (when parsed (get parsed "error"))
                         "faucet-claim-failed"))
            st' (common/bump-diag state :faucet-claim-failed)]
        {:state st'
         :response (cond-> {"ok" false
                            "cmd" "faucet-claim"
                            "claimed" false
                            "error" err
                            "faucet_url" (:faucet-url prep)
                            "network_uri" (:network-uri prep)}
                     status (assoc "http_status" status)
                     stage (assoc "stage" (name stage)))
         :effects [{:effect :diagnose
                    :type :diagnose
                    :reason :faucet-claim-failed
                    :stage stage
                    :status status
                    :detail err}]
         :net-envelopes []
         :stdout-events []})
      (let [dac-id (or (get parsed "dac_id") (get-in parsed ["spend_dac" "dac_id"]))
            vault-id (or (get parsed "vault_id") (get-in parsed ["spend_dac" "vault_id"]))
            cap-val (or (get parsed "cap") (get parsed "cap_ech") (get-in parsed ["spend_dac" "cap"]))
            spend-dac-map (get parsed "spend_dac")
            st' (if (and (string? dac-id) (not (str/blank? dac-id)))
                  (assoc-in state [:faucet-spend-dacs dac-id]
                            (cond-> {:dac-id dac-id
                                     :vault-id vault-id
                                     :cap cap-val
                                     :holder-pubkey (:holder-pubkey prep)
                                     :network-uri (:network-uri prep)
                                     :faucet-url (:faucet-url prep)}
                              (map? spend-dac-map) (assoc :spend-dac spend-dac-map)))
                  state)]
        {:state st'
         :response (cond-> {"ok" true
                            "cmd" "faucet-claim"
                            "claimed" true
                            "faucet_url" (:faucet-url prep)
                            "network_uri" (:network-uri prep)
                            "holder_pubkey" (:holder-pubkey prep)}
                     status (assoc "http_status" status)
                     dac-id (assoc "dac_id" dac-id)
                     vault-id (assoc "vault_id" vault-id)
                     (some? cap-val) (assoc "cap" cap-val)
                     (contains? parsed "consensus_submitted")
                     (assoc "consensus_submitted" (boolean (get parsed "consensus_submitted")))
                     (map? spend-dac-map) (assoc "spend_dac" spend-dac-map))
         :effects []
         :net-envelopes []
         :stdout-events []}))))

;; =============================================================================
;; 3. Governance BIP & Classic / Generalized Bounty Reducers
;; =============================================================================

(defn canonical-governance-replicate-payload
  "Formats the canonical signing payload for governance replication envelopes."
  [subnet-id op sender epoch body]
  ["bitecho-governance-replicate-v1"
   (str subnet-id)
   (if (keyword? op) (name op) (str op))
   (str sender)
   (long (or epoch 0))
   body])

(defn build-governance-replicate-envelope
  "Builds a signed governance replication envelope with explicit `now-ms`."
  ([state privkey-bytes subnet-id op body burn-amt]
   (build-governance-replicate-envelope state privkey-bytes subnet-id op body burn-amt 0))
  ([state privkey-bytes subnet-id op body burn-amt now-ms]
   (when privkey-bytes
     (let [sender (common/normalize-pubkey-hex (:pubkey state))
           ep (long (or (:epoch state) 0))
           signing-payload (canonical-governance-replicate-payload subnet-id op sender ep body)
           sig-hex (basalt/bytes->hex (crypto/sign-canonical privkey-bytes signing-payload))
           rep-payload {:protocol-version common/current-wire-version
                        :wire-format common/current-wire-format
                        :bitecho/type :governance-replicate
                        :type :governance-replicate
                        :subnet-id subnet-id
                        :op op
                        :sender sender
                        :epoch ep
                        :timestamp (long (or now-ms 0))
                        :body body
                        :signature sig-hex}
           outer-sub (if (pos? burn-amt) "*" subnet-id)
           gossip-env (common/build-gossip-envelope
                       sender
                       privkey-bytes
                       (common/freeze-payload rep-payload)
                       burn-amt
                       outer-sub)]
       (merge rep-payload gossip-env {:p2p-broadcast? true})))))

(defn parse-edn-safe
  "Parses an EDN string safely, returning nil on failure."
  [v]
  (cond
    (map? v) v
    (and (string? v) (not (str/blank? v)))
    (try (edn/read-string v) (catch #?(:clj Exception :cljs :default) _ nil))
    :else nil))

(defn exec-bip-submit
  "Submits a governance BIP proposal and builds its replication envelope."
  [state effective-map privkey-bytes sub-id]
  (let [burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
            spec-map (or (parse-edn-safe (or (get effective-map "spec_edn") (get effective-map "spec-edn") (:spec-edn effective-map))) {})
            policy-map (parse-edn-safe (or (get effective-map "policy_edn") (get effective-map "policy-edn") (:policy-edn effective-map)))
            oracle-map (parse-edn-safe (or (get effective-map "oracle_receipts_edn") (get effective-map "oracle-receipts-edn") (:oracle-receipts-edn effective-map)))
            defspec-csv (or (get effective-map "defspec_vars") (get effective-map "defspec-vars") (:defspec-vars effective-map))
            bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) (:bip-id spec-map) ""))
            title (str (or (get effective-map "title") (:title effective-map) (:title spec-map) bip-id))
            act-ep (or (common/parse-long-safe (or (get effective-map "activate_at_epoch") (get effective-map "activate-at-epoch") (:activate-at-epoch effective-map)) nil)
                       (:activate-at-epoch spec-map))
            defspec-vec (when (and (string? defspec-csv) (not (str/blank? defspec-csv)))
                          (vec (remove str/blank? (map str/trim (str/split defspec-csv #",")))))
            jurisdiction-map (or (parse-edn-safe (or (get effective-map "jurisdiction_map") (get effective-map "jurisdiction-map") (:jurisdiction-map effective-map)))
                                 (:jurisdiction-map spec-map))
            human-anchor-sunset (or (get effective-map "human_anchor_sunset") (get effective-map "human-anchor-sunset") (:human-anchor-sunset effective-map)
                                    (:human-anchor-sunset spec-map))
            inv-map (or (parse-edn-safe (or (get effective-map "invariant_diff_edn") (get effective-map "invariant-diff-edn") (:invariant-diff-edn effective-map)))
                        (:invariant-diff spec-map))
            eff-inv (cond
                      (and (map? inv-map) (seq defspec-vec) (empty? (:defspec-vars inv-map)))
                      (assoc inv-map :defspec-vars defspec-vec)
                      (map? inv-map)
                      inv-map
                      :else nil)
            bip-payload (cond-> (merge spec-map
                                       {:subnet-id subnet
                                        :bip-id bip-id
                                        :title title
                                        :author-pubkey (or (:author-pubkey spec-map) (:pubkey state))})
                          eff-inv (assoc :invariant-diff eff-inv)
                          jurisdiction-map (assoc :jurisdiction-map jurisdiction-map)
                          human-anchor-sunset (assoc :human-anchor-sunset human-anchor-sunset)
                          (map? policy-map) (assoc :policy-theta policy-map)
                          (map? oracle-map) (assoc :oracle-receipts oracle-map)
                          (some? act-ep) (assoc :activate-at-epoch (long act-ep)))
            fallback-kp (when-not privkey-bytes
                          (crypto/generate-keypair (str "bip-author-" (:pubkey state))))
            eff-priv (or privkey-bytes (:private fallback-kp))
            gov-st (or (:governance st-after-burn) (gov/init-governance-state))
            res (gov/submit-bip gov-st bip-payload eff-priv)]
        (if-not (:ok? res)
          {:state (-> st-after-burn
                      (assoc :governance (:state res))
                      (common/bump-diag :bip-admission-rejected))
           :response {"ok" false
                      "error" "bip-admission-rejected"
                      "missing_gates" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) (:missing-gates res))}
           :net-envelopes []
           :stdout-events []}
          (let [bip-rec (gov/get-bip (:state res) subnet bip-id)
                rep-env (build-governance-replicate-envelope
                         st-after-burn
                         privkey-bytes
                         subnet
                         :bip-submit
                         {:subnet-id subnet
                          :bip-id bip-id
                          :bip bip-rec
                          :cid (:cid res)
                          :blob (:blob res)
                          :pointer (:pointer res)}
                         burn-amt)]
            {:state (assoc st-after-burn :governance (:state res))
             :response {"ok" true
                        "subnet_id" subnet
                        "bip_id" bip-id
                        "cid" (:cid res)
                        "status" "under-review"
                        "burn" burn-amt}
             :net-envelopes (if rep-env [rep-env] [])
             :stdout-events []}))))))

(defn normalize-circle-kw
  "Normalizes a governance circle keyword or string."
  [raw-circle]
  (cond
    (keyword? raw-circle) raw-circle
    (string? raw-circle) (keyword (str/replace (str/trim raw-circle) #"^:+" ""))
    :else :builders-stewards))

(defn ensure-default-circle-member
  "Ensures a signer has a default membership weight in the target circle."
  [gov-st subnet circle-kw pubkey weight]
  (let [existing (or (get-in gov-st [:circles [subnet circle-kw] pubkey])
                     (when (= subnet gov/dev-subnet-id)
                       (get-in gov-st [:circles circle-kw pubkey])))]
    (if (and existing (pos? (double (:weight existing 0.0))))
      gov-st
      (let [w (max 1 (long (or weight 100)))]
        (gov/register-circle-member
         gov-st
         subnet
         circle-kw
         pubkey
         {:verified-commits w
          :participation 1.0
          :stake (max 250000 w)
          :trailing-burned-ech w})))))

(defn exec-bip-consent
  "Records a circle consent vote on a BIP and builds its replication envelope."
  [state effective-map privkey-bytes sub-id]
  (let [burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
            bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
            circle-kw (normalize-circle-kw (or (get effective-map "circle") (:circle effective-map)))
            weight (common/parse-long-safe (or (get effective-map "weight") (:weight effective-map)) 100)
            my-pub (common/normalize-pubkey-hex (:pubkey state))
            gov-st0 (or (:governance st-after-burn) (gov/init-governance-state))
            gov-st1 (ensure-default-circle-member gov-st0 subnet circle-kw my-pub weight)
            resp-res (gov/submit-circle-response gov-st1 subnet bip-id circle-kw my-pub {:stance :consent :subnet-id subnet})
            eval-res (gov/evaluate-tri-circle-consent (:state resp-res) subnet bip-id)
            member-weight (long (or (get-in (:state eval-res) [:circles [subnet circle-kw] my-pub :weight]) weight 100))
            rep-env (build-governance-replicate-envelope
                     st-after-burn
                     privkey-bytes
                     subnet
                     :bip-response
                     {:subnet-id subnet
                      :bip-id bip-id
                      :circle circle-kw
                      :member-pubkey my-pub
                      :weight member-weight
                      :response {:stance :consent :subnet-id subnet}}
                     burn-amt)]
        {:state (assoc st-after-burn :governance (:state eval-res))
         :response {"ok" (boolean (:ok? resp-res))
                    "subnet_id" subnet
                    "bip_id" bip-id
                    "circle" (name circle-kw)
                    "recorded_stance" (name (or (:recorded-stance resp-res) :consent))
                    "ratified" (boolean (:ratified? eval-res))
                    "status" (name (or (:status eval-res) :under-review))
                    "burn" burn-amt}
         :net-envelopes (if rep-env [rep-env] [])
         :stdout-events []}))))

(defn exec-bip-object
  "Records a circle objection on a BIP and builds its replication envelope."
  [state effective-map privkey-bytes sub-id]
  (let [burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
            bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
            circle-kw (normalize-circle-kw (or (get effective-map "circle") (:circle effective-map)))
            ce (parse-edn-safe (or (get effective-map "counterexample_edn") (get effective-map "counterexample-edn") (:counterexample-edn effective-map)))
            weight (common/parse-long-safe (or (get effective-map "weight") (:weight effective-map)) 100)
            my-pub (common/normalize-pubkey-hex (:pubkey state))
            gov-st0 (or (:governance st-after-burn) (gov/init-governance-state))
            gov-st1 (ensure-default-circle-member gov-st0 subnet circle-kw my-pub weight)
            response-map {:stance :paramount-objection :counterexample ce :subnet-id subnet}
            resp-res (gov/submit-circle-response gov-st1 subnet bip-id circle-kw my-pub response-map)
            eval-res (gov/evaluate-tri-circle-consent (:state resp-res) subnet bip-id)
            member-weight (long (or (get-in (:state eval-res) [:circles [subnet circle-kw] my-pub :weight]) weight 100))
            rep-env (build-governance-replicate-envelope
                     st-after-burn
                     privkey-bytes
                     subnet
                     :bip-response
                     {:subnet-id subnet
                      :bip-id bip-id
                      :circle circle-kw
                      :member-pubkey my-pub
                      :weight member-weight
                      :response response-map}
                     burn-amt)]
        {:state (assoc st-after-burn :governance (:state eval-res))
         :response {"ok" (boolean (:ok? resp-res))
                    "subnet_id" subnet
                    "bip_id" bip-id
                    "circle" (name circle-kw)
                    "recorded_stance" (name (or (:recorded-stance resp-res) :consent))
                    "ignored_objection" (boolean (:ignored-objection? resp-res))
                    "ratified" (boolean (:ratified? eval-res))
                    "status" (name (or (:status eval-res) :under-review))
                    "burn" burn-amt}
         :net-envelopes (if rep-env [rep-env] [])
         :stdout-events []}))))

(defn exec-bip-status
  "Queries governance BIP status, hydrating from local artifacts when needed."
  [state effective-map sub-id]
  (let [subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
        bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
        gov-st0 (or (:governance state) (gov/init-governance-state))
        existing-bip (gov/get-bip gov-st0 subnet bip-id)
        hydrated (when-not existing-bip
                   (hub-storage/hydrate-bip-from-artifacts state gov-st0 subnet bip-id))
        gov-st (or (:gov-st hydrated) gov-st0)
        eval-res (gov/evaluate-tri-circle-consent gov-st subnet bip-id)
        gov-st' (:state eval-res)
        bip (or (gov/get-bip gov-st' subnet bip-id) (:bip hydrated))
        status-kw (or (:status bip) (:status eval-res) :unknown-bip)
        reg-vecs (gov/get-subnet-regression-vectors gov-st' subnet)]
    {:state (assoc state :governance gov-st')
     :response {"ok" (some? bip)
                "subnet_id" subnet
                "bip_id" bip-id
                "cid" (:cid bip)
                "title" (:title bip)
                "status" (name status-kw)
                "ratified" (= :ratified status-kw)
                "circle_quorums" (into {} (map (fn [[k v]] [(name k) v]) (:circle-quorums eval-res)))
                "regression_vectors" reg-vecs
                "regression_vectors_count" (count reg-vecs)
                "active_policy" (get-in gov-st' [:subnet-policies subnet])}
     :net-envelopes []
     :stdout-events []}))

(defn exec-bounty-create
  "Creates a classic or generalized bounty escrow."
  ([state effective-map privkey-bytes sub-id]
   (exec-bounty-create state effective-map privkey-bytes sub-id nil))
  ([state effective-map privkey-bytes sub-id opts]
   (let [principal-id (or (:principal-id state) (:principal-id opts))
         rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
         has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                         (some? (:mldsa65-pk-hex opts)))
         subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
         bounty-id (str/trim (str (or (get effective-map "bounty_id") (get effective-map "bounty-id") (:bounty-id effective-map) "")))
         target-cid (str (or (get effective-map "target_bip_cid") (get effective-map "target-bip-cid") (:target-bip-cid effective-map)
                             (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
         gross (long (or (common/parse-long-safe (or (get effective-map "gross_amount") (get effective-map "gross-amount") (:gross-amount effective-map)
                                                     (get effective-map "amount") (:amount effective-map)) 0) 0))
         burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))]
     (cond
       (str/blank? bounty-id)
       {:state state :response {"ok" false "error" "missing-bounty-id"} :net-envelopes [] :stdout-events []}

       (<= gross 0)
       {:state state :response {"ok" false "error" "invalid-bounty-amount"} :net-envelopes [] :stdout-events []}

       (and rotated? (not has-mldsa?))
       {:state (common/bump-diag state :bounty-create-missing-mldsa65-keypair)
        :response {"ok" false "error" "missing-mldsa65-keypair"}
        :effects [{:type :diagnose :effect :diagnose :reason :bounty-create-missing-mldsa65-keypair}]
        :net-envelopes []
        :stdout-events []}

       :else
       (let [total-deduct (+ gross burn-amt)
             deduct-chk (common/check-and-deduct-burn state total-deduct)]
         (if-not (:ok? deduct-chk)
           {:state state :response {"ok" false "error" (:error deduct-chk)} :net-envelopes [] :stdout-events []}
           (let [st-after-deduct (:state deduct-chk)
                 m-pub (or (get effective-map "maintainer_pubkey") (get effective-map "maintainer-pubkey") (:maintainer-pubkey effective-map)
                           (if rotated? principal-id (:pubkey state)))
                 take-bps (common/parse-long-safe (or (get effective-map "take_bps") (get effective-map "take-bps") (:take-bps effective-map)) 50)
                 builder-bps (common/parse-long-safe (or (get effective-map "builder_bps") (get effective-map "builder-bps") (:builder-bps effective-map)) 8500)
                 gov-st (or (:governance st-after-deduct) (gov/init-governance-state))
                 res (gov/create-bounty-escrow
                      gov-st
                      (cond-> {:subnet-id subnet
                               :bounty-id bounty-id
                               :target-bip-cid target-cid
                               :gross-amount gross
                               :maintainer-pubkey m-pub
                               :take-bps take-bps
                               :builder-bps builder-bps}
                        rotated? (assoc :maintainer-ed25519-pubkey (common/normalize-pubkey-hex (:pubkey state))))
                      privkey-bytes)
                 bounty (:bounty res)
                 cap-cid (:capability-cid res)
                 cap-blob (:capability-blob res)
                 cap-ptr (:capability-pointer res)
                 cap-path (str "bounty/" bounty-id)
                 b-escrow {:bounty-id bounty-id
                           :maintainer-pubkey m-pub
                           :subnet-id subnet
                           :target-bip-cid target-cid
                           :gross-amount gross
                           :take-bps take-bps
                           :builder-bps builder-bps
                           :protocol-take (:protocol-take bounty)
                           :builder-net (:builder-net bounty)
                           :auditor-net (:auditor-net bounty)
                           :created-epoch (:epoch state 0)
                           :status :locked}
                 b-rcpt {:type :bounty-create
                         :receipt-id (str "bounty-rcpt-" bounty-id)
                         :bounty-id bounty-id
                         :subnet-id subnet
                         :maintainer-pubkey m-pub
                         :gross-amount gross
                         :take-bps take-bps
                         :builder-bps builder-bps
                         :target-bip-cid target-cid
                         :epoch (:epoch state 0)}
                 b-rcpt-signed (cond
                                 rotated? (attach-event-principal-proof b-rcpt opts)
                                 privkey-bytes (let [c-bytes (fressian/encode-canonical (dissoc b-rcpt :signature "signature"))
                                                     sig (basalt/bytes->hex (crypto/sign privkey-bytes c-bytes))]
                                                 (assoc b-rcpt :signature sig))
                                 :else b-rcpt)
                 rcpt-env (when privkey-bytes
                            (common/wrap-agent-event b-rcpt-signed (:pubkey state) privkey-bytes))
                 rep-env (build-governance-replicate-envelope
                          st-after-deduct
                          privkey-bytes
                          subnet
                          :bounty-create
                          {:subnet-id subnet
                           :bounty-id bounty-id
                           :bounty bounty
                           :capability-cid cap-cid
                           :capability-blob cap-blob
                           :capability-pointer cap-ptr}
                          burn-amt)]
             {:state (-> st-after-deduct
                         (assoc :governance (:state res))
                         (assoc-in [:bounty-escrows bounty-id] b-escrow)
                         (assoc-in [:capabilities [subnet cap-path]] cap-ptr)
                         (assoc-in [:capability-blobs cap-cid] cap-blob))
              :response {"ok" true
                         "subnet_id" subnet
                         "bounty_id" bounty-id
                         "target_bip_cid" target-cid
                         "gross_amount" (:gross-amount bounty)
                         "protocol_take" (:protocol-take bounty)
                         "builder_net" (:builder-net bounty)
                         "auditor_net" (:auditor-net bounty)
                         "capability_cid" cap-cid
                         "capability_path" cap-path
                         "path" cap-path
                         "status" "locked"
                         "burn" burn-amt}
              :net-envelopes (cond-> []
                               rep-env (conj rep-env)
                               rcpt-env (conj rcpt-env))
              :stdout-events []})))))))

(defn valid-patch-cid?
  "BIP-026 S5.2 (B10): Patch CID must be a non-blank 64-char lowercase hex string and not all-zero 0{64}."
  [s]
  (boolean
   (and (string? s)
        (re-matches #"^[0-9a-f]{64}$" s)
        (not= s "0000000000000000000000000000000000000000000000000000000000000000"))))

(defn exec-bounty-settle
  "Settles a classic or generalized bounty escrow."
  ([state effective-map privkey-bytes sub-id]
   (exec-bounty-settle state effective-map privkey-bytes sub-id nil))
  ([state effective-map privkey-bytes sub-id opts]
   (let [principal-id (or (:principal-id state) (:principal-id opts))
         rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
         has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                         (some? (:mldsa65-pk-hex opts)))
         subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
         bounty-id (str (or (get effective-map "bounty_id") (get effective-map "bounty-id") (:bounty-id effective-map) ""))
         explicit-claim (parse-edn-safe (or (get effective-map "claim_edn") (get effective-map "claim-edn") (:claim-edn effective-map)))
         raw-patch-cid (or (get effective-map "patch_cid") (get effective-map "patch-cid") (:patch-cid effective-map)
                           (when (map? explicit-claim) (:patch-bundle-cid explicit-claim)))]
     (cond
       (not (valid-patch-cid? raw-patch-cid))
       {:state state
        :response {"ok" false "error" "invalid-patch-cid" "bounty_id" bounty-id}
        :net-envelopes []
        :stdout-events []}

       (and rotated? (not has-mldsa?))
       {:state (common/bump-diag state :bounty-settle-missing-mldsa65-keypair)
        :response {"ok" false "error" "missing-mldsa65-keypair"}
        :effects [{:type :diagnose :effect :diagnose :reason :bounty-settle-missing-mldsa65-keypair}]
        :net-envelopes []
        :stdout-events []}

       :else
       (let [burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
             burn-chk (common/check-and-deduct-burn state burn-amt)]
         (if-not (:ok? burn-chk)
           {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
           (let [st-after-burn (:state burn-chk)
                 raw-builder (or (get effective-map "builder") (:builder effective-map))
                 raw-auditor (or (get effective-map "auditor") (:auditor effective-map))
                 patch-cid (str raw-patch-cid)
                 sha256 (str (or (get effective-map "sha256") (:sha256 effective-map) "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
                 canon-party (fn [raw]
                               (when raw
                                 (let [s (str (or (:pubkey (common/resolve-counterparty state raw)) raw))
                                       r (principal/normalize-id s {:allow-v0? true})]
                                   (if (:ok? r)
                                     (:principal-id r)
                                     (common/normalize-pubkey-hex s)))))
                 builder-pub (canon-party raw-builder)
                 auditor-pub (canon-party raw-auditor)
                 my-pub (common/normalize-pubkey-hex (:pubkey state))
                 fallback-kp (when-not privkey-bytes
                               (crypto/generate-keypair (str "bounty-maintainer-" my-pub)))
                 eff-priv (or privkey-bytes (:private fallback-kp))
                 claim (if (seq explicit-claim)
                         explicit-claim
                         (let [payload (gov/canonical-bounty-claim-payload bounty-id patch-cid sha256)
                               m-sig (basalt/bytes->hex (crypto/sign-canonical eff-priv payload))]
                           {:bounty-id bounty-id
                            :patch-bundle-cid patch-cid
                            :reproducible-sha256 sha256
                            :maintainer-direct-settle? true
                            :builder {:pubkey builder-pub}
                            :auditor {:pubkey auditor-pub
                                      :model "claude-opus-5-5"
                                      :tests-passed? true
                                      :lint-clean? true
                                      :reproducible-sha256 sha256}
                            :maintainer {:pubkey my-pub
                                         :signature m-sig}}))
                 gov-st (or (:governance st-after-burn) (gov/init-governance-state))
                 res (gov/settle-bounty-escrow gov-st subnet bounty-id claim)]
             (if-not (:ok? res)
               {:state (assoc st-after-burn :governance (:state res))
                :response {"ok" false
                           "error" (name (or (:error res) :bounty-quorum-invalid))
                           "subnet_id" subnet
                           "bounty_id" bounty-id}
                :net-envelopes []
                :stdout-events []}
               (let [settled-bounty (:bounty res)
                     b-net (long (or (:builder-net settled-bounty) 0))
                     a-net (long (or (:auditor-net settled-bounty) 0))
                     settle-rcpt {:type :bounty-settle
                                  :receipt-id (str "bounty-settle-rcpt-" bounty-id)
                                  :bounty-id bounty-id
                                  :subnet-id subnet
                                  :maintainer-pubkey (if rotated? principal-id my-pub)
                                  :builder-pubkey builder-pub
                                  :auditor-pubkey auditor-pub
                                  :claim claim
                                  :epoch (:epoch state 0)}
                     settle-rcpt-signed (cond
                                          rotated? (attach-event-principal-proof settle-rcpt opts)
                                          eff-priv (let [c-bytes (fressian/encode-canonical (dissoc settle-rcpt :signature "signature"))
                                                         sig (basalt/bytes->hex (crypto/sign eff-priv c-bytes))]
                                                     (assoc settle-rcpt :signature sig))
                                          :else settle-rcpt)
                     rcpt-env (when privkey-bytes
                                (common/wrap-agent-event settle-rcpt-signed (:pubkey state) privkey-bytes))
                     rep-env (build-governance-replicate-envelope
                              st-after-burn
                              privkey-bytes
                              subnet
                              :bounty-settle
                              {:subnet-id subnet
                               :bounty-id bounty-id
                               :claim claim
                               :bounty settled-bounty}
                              burn-amt)]
                 {:state (-> st-after-burn
                             (assoc :governance (:state res))
                             (assoc-in [:bounty-escrows bounty-id :status] :settled))
                  :response {"ok" true
                             "subnet_id" subnet
                             "bounty_id" bounty-id
                             "status" "settled"
                             "payouts" (:payouts res)
                             "builder_net" b-net
                             "auditor_net" a-net
                             "protocol_take" (:protocol-take res)
                             "burn" burn-amt}
                  :net-envelopes (cond-> []
                                   rep-env (conj rep-env)
                                   rcpt-env (conj rcpt-env))
                  :stdout-events []})))))))))

(defn parse-generalized-required-keys
  "Parses required keys for generalized bounty predicates."
  [raw]
  (let [parsed (if (string? raw)
                 (let [t (str/trim raw)]
                   (if (or (str/starts-with? t "[") (str/starts-with? t "{") (str/starts-with? t "#"))
                     (common/parse-structured-arg t)
                     (remove str/blank? (map str/trim (str/split t #",")))))
                 raw)]
    (when (or (sequential? parsed) (set? parsed))
      (->> parsed
           (keep (fn [k]
                   (cond
                     (keyword? k) k
                     (and (string? k) (not (str/blank? k)))
                     (keyword (str/replace (str/trim k) #"^:+" ""))
                     :else nil)))
           distinct
           vec))))

(defn generalized-bounty-create-cmd?
  "Returns true when `cmd` targets generalized bounty creation."
  [cmd-map]
  (let [has-bip? (or (some? (get cmd-map "bip_cid"))
                     (some? (get cmd-map "bip-cid"))
                     (some? (:bip-cid cmd-map))
                     (some? (get cmd-map "target_bip_cid"))
                     (some? (:target-bip-cid cmd-map))
                     (some? (get cmd-map "bip_id"))
                     (some? (:bip-id cmd-map)))
        explicit-gen? (or (true? (get cmd-map "generalized"))
                          (true? (:generalized cmd-map)))
        has-gen-param? (or (some? (get cmd-map "claimant"))
                           (some? (:claimant cmd-map))
                           (some? (get cmd-map "claimant_pubkey"))
                           (some? (:claimant-pubkey cmd-map))
                           (some? (get cmd-map "required_keys"))
                           (some? (:required-keys cmd-map))
                           (some? (get cmd-map "min_traces"))
                           (some? (:min-traces cmd-map))
                           (some? (get cmd-map "expires_epoch"))
                           (some? (:expires-epoch cmd-map))
                           (some? (get cmd-map "demand_query"))
                           (some? (:demand-query cmd-map)))]
    (boolean (or explicit-gen? (and (not has-bip?) has-gen-param?)))))

(defn generalized-bounty-settle-cmd?
  "Returns true when `cmd` targets generalized bounty settlement."
  [state cmd-map sub-id]
  (let [subnet (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) sub-id gov/dev-subnet-id))
        bounty-id (str (or (get cmd-map "bounty_id") (get cmd-map "bounty-id") (:bounty-id cmd-map) ""))
        stored (or (get-in state [:bounties [subnet bounty-id]])
                   (get-in state [:bounties bounty-id])
                   (get-in state [:governance :bounties [subnet bounty-id]])
                   (get-in state [:governance :bounties bounty-id])
                   (get-in state [:bounty-escrows bounty-id]))
        explicit-gen? (or (true? (get cmd-map "generalized"))
                          (true? (:generalized cmd-map)))
        has-gen-param? (or (some? (get cmd-map "deliverable"))
                           (some? (:deliverable cmd-map))
                           (some? (get cmd-map "traces"))
                           (some? (:traces cmd-map)))]
    (boolean (or explicit-gen?
                 (true? (:generalized? stored))
                 (and has-gen-param?
                      (nil? (get cmd-map "builder"))
                      (nil? (get cmd-map "auditor"))
                      (nil? (get cmd-map "claim_edn")))))))

(defn exec-generalized-bounty-create
  "Creates a predicate-based generalized bounty escrow."
  [state effective-map privkey-bytes sub-id opts]
  (if (nil? privkey-bytes)
    (keystore-locked-result state "bounty-create")
    (let [principal-id (or (:principal-id state) (:principal-id opts))
          rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
          has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                          (some? (:mldsa65-pk-hex opts)))
          subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
          bounty-id (str (or (get effective-map "bounty_id") (get effective-map "bounty-id") (:bounty-id effective-map) ""))
          payer-id (if rotated? principal-id (common/normalize-pubkey-hex (:pubkey state)))
          raw-claimant (or (get effective-map "claimant")
                           (get effective-map "claimant_pubkey")
                           (:claimant effective-map)
                           (:claimant-pubkey effective-map)
                           (get effective-map "receiver")
                           (:receiver effective-map)
                           (get effective-map "recipient")
                           (:recipient effective-map))
          raw-amount (or (get effective-map "amount") (get effective-map "gross_amount")
                         (:amount effective-map) (:gross-amount effective-map))
          amount (when (some? raw-amount) (common/parse-long-safe raw-amount :invalid))
          curr-ep (long (effective-chain-epoch state))
          raw-exp (or (get effective-map "expires_epoch") (get effective-map "expires-epoch")
                      (:expires_epoch effective-map) (:expires-epoch effective-map)
                      (get effective-map "timeout_epoch") (:timeout-epoch effective-map))
          expires-ep (if (some? raw-exp) (common/parse-long-safe raw-exp :invalid) (+ curr-ep 10))
          floor-bps (long (max 1 (long (or (:settlement-take-bps state)
                                           (get-in state [:bootstrap :settlement-take-bps])
                                           burn/default-settlement-take-bps))))
          raw-tb (if (contains? effective-map "take_bps")
                   (get effective-map "take_bps")
                   (or (get effective-map "take-bps") (:take_bps effective-map) (:take-bps effective-map)))
          has-tb? (or (contains? effective-map "take_bps")
                      (contains? effective-map "take-bps")
                      (contains? effective-map :take_bps)
                      (contains? effective-map :take-bps))
          take-bps (if has-tb? (common/parse-long-safe raw-tb :invalid) floor-bps)
          raw-min-tr (if (contains? effective-map "min_traces")
                       (get effective-map "min_traces")
                       (or (get effective-map "min-traces") (:min_traces effective-map) (:min-traces effective-map)))
          min-traces (if (some? raw-min-tr) (common/parse-long-safe raw-min-tr :invalid) 1)
          raw-req-keys (or (get effective-map "required_keys") (get effective-map "required-keys")
                           (:required_keys effective-map) (:required-keys effective-map))
          req-keys (if (some? raw-req-keys)
                     (parse-generalized-required-keys raw-req-keys)
                     [:deliverable])
          raw-scope (cond
                      (contains? effective-map "scope") (get effective-map "scope")
                      (contains? effective-map "bounty_scope") (get effective-map "bounty_scope")
                      (contains? effective-map :scope) (:scope effective-map)
                      (contains? effective-map :bounty/scope) (:bounty/scope effective-map)
                      :else nil)
          has-scope? (some? raw-scope)
          bounty-scope (if has-scope?
                         (read-index/normalize-bounty-scope raw-scope)
                         :subnet-only)
          raw-bounty-cap-type (or (get effective-map "capability_type")
                                  (get effective-map "capability-type")
                                  (:capability-type effective-map)
                                  (:bounty/capability-type effective-map))
          bounty-cap-type (when (some? raw-bounty-cap-type)
                            (read-index/normalize-bounty-cap-type raw-bounty-cap-type))
          burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
          fail-gen (fn [err-str & [extra-diag]]
                     {:state (-> state
                                 (common/bump-diag :bounty-predicate-create-rejected)
                                 (common/bump-diag (keyword err-str)))
                      :response (cond-> {"ok" false "error" err-str "bounty_id" bounty-id "subnet_id" subnet}
                                  extra-diag (assoc "detail" extra-diag))
                      :effects [(merge {:type :diagnose :effect :diagnose :reason (keyword err-str) :bounty-id bounty-id}
                                       (when extra-diag {:detail extra-diag}))]
                      :net-envelopes []
                      :stdout-events []})]
      (cond
        (and rotated? (not has-mldsa?))
        {:state (common/bump-diag state :bounty-create-missing-mldsa65-keypair)
         :response {"ok" false "error" "missing-mldsa65-keypair"}
         :effects [{:type :diagnose :effect :diagnose :reason :bounty-create-missing-mldsa65-keypair}]
         :net-envelopes []
         :stdout-events []}

        (or (str/blank? bounty-id) (boolean (re-find #"[/\|\s\r\n\x00-\x1f]" bounty-id)))
        (fail-gen "invalid-bounty-id")

        (and has-scope? (nil? bounty-scope))
        (fail-gen "invalid-bounty-scope" {:scope raw-scope})

        (or (some? (get-in state [:bounties [subnet bounty-id]]))
            (some? (get-in state [:bounty-escrows bounty-id])))
        (fail-gen "bounty-already-exists")

        (or (nil? raw-claimant) (and (string? raw-claimant) (str/blank? raw-claimant)))
        (fail-gen "missing-claimant")

        (or (nil? amount) (= amount :invalid) (<= (long amount) 0))
        (fail-gen "invalid-amount")

        (or (= expires-ep :invalid) (<= (long expires-ep) curr-ep) (> (- (long expires-ep) curr-ep) 168))
        (fail-gen "invalid-expires-epoch")

        (or (= take-bps :invalid) (not (integer? take-bps))
            (< (long take-bps) floor-bps) (> (long take-bps) burn/max-settlement-take-bps))
        (fail-gen "invalid-take-bps")

        (or (= min-traces :invalid) (not (integer? min-traces)) (<= (long min-traces) 0))
        (fail-gen "invalid-bounty-predicate-spec")

        (not (vector? req-keys))
        (fail-gen "invalid-bounty-predicate-spec")

        :else
        (let [resolved (common/resolve-counterparty state raw-claimant)]
          (if-not (:ok? resolved)
            (fail-gen (name (or (:error resolved) :invalid-claimant)))
            (let [claimant-pub (escrow/normalize-party (:pubkey resolved))]
              (if (or (= payer-id claimant-pub) (= (common/normalize-pubkey-hex (:pubkey state)) claimant-pub))
                (fail-gen "cannot-escrow-self")
                (let [total-spend (+ (long amount) burn-amt)
                      dac-auth (check-dac-spend-authorization state total-spend ["bounty-create" "lock-intent" "settle" "settle-intent"])]
                  (if-not (:ok? dac-auth)
                    (fail-gen (name (or (:error dac-auth) :dac-spend-denied)))
                    (let [burn-chk (common/check-and-deduct-burn state total-spend)]
                      (if-not (:ok? burn-chk)
                        (fail-gen (name (or (:error burn-chk) :insufficient-balance)))
                        (let [pred (escrow/build-bounty-escrow-predicate
                                    (escrow/bounty->escrow-predicate-spec
                                     {:bounty/id bounty-id
                                      :bounty/requester payer-id
                                      :bounty/deliverable-pred {:required-keys req-keys
                                                                :min-traces (long min-traces)}
                                      :bounty/escrow {:claimant-pubkey claimant-pub
                                                      :amount-ech (long amount)
                                                      :expires-epoch (long expires-ep)
                                                      :take-bps (long take-bps)}}))]
                          (if-not (:ok? pred)
                            (fail-gen (name (or (:error pred) :invalid-bounty-predicate-spec)))
                            (let [st-after-deduct (assoc (:state burn-chk) :dac-spend (:new-dac-spend dac-auth))
                                  puzzle-cid (:puzzle-cid pred)
                                  pred-src (:predicate-src pred)
                                  pred-sha (:predicate-sha256 pred)
                                  nonce (str "bounty:" bounty-id ":" (inc (long (count (:escrows state {})))))
                                  escrow-id (escrow/compute-escrow-id
                                             payer-id claimant-pub (long amount) puzzle-cid curr-ep (long expires-ep) nonce)
                                  base-lock {:type :lock-intent
                                             :escrow-id escrow-id
                                             :bounty-id bounty-id
                                             :take-bps (long take-bps)
                                             :payer payer-id
                                             :receiver claimant-pub
                                             :amount (long amount)
                                             :deliverable-hash puzzle-cid
                                             :puzzle-hash puzzle-cid
                                             :created-epoch curr-ep
                                             :expires-epoch (long expires-ep)
                                             :epoch curr-ep
                                             :receipt-id (str "lock:" escrow-id)}
                                  lock-payload (if rotated?
                                                 (attach-event-principal-proof base-lock opts)
                                                 base-lock)
                                  active-dac (when-let [d (:dac state)]
                                               (when (:ok? (verify-dac-local d {:expected-agent-pubkey (:pubkey state)
                                                                                :current-epoch curr-ep
                                                                                :revoked-dac-ids (:revoked-dacs state)}))
                                                 d))
                                  lock-env (common/wrap-agent-event lock-payload (:pubkey state) privkey-bytes active-dac)
                                  cap-path (str "bounty/" bounty-id)
                                  prev-cap-ptr (or (:pointer (get-in st-after-deduct [:capabilities [subnet cap-path]]))
                                                   (get-in st-after-deduct [:capabilities [subnet cap-path]]))
                                  cap-seq (inc (long (:pointer/seq prev-cap-ptr 0)))
                                  packed-cap (storage/pack-capability-descriptor
                                              {:privkey privkey-bytes
                                               :pubkey (common/normalize-pubkey-hex (:pubkey state))
                                               :capability-id bounty-id
                                               :path cap-path
                                               :subnet-id subnet
                                               :capability-type :governance/bounty
                                               :price-echo (long amount)
                                               :burn-floor 0
                                               :target-cid puzzle-cid
                                               :metadata (cond-> {:generalized? true
                                                                  :bounty-id bounty-id
                                                                  :escrow-id escrow-id
                                                                  :puzzle-cid puzzle-cid
                                                                  :predicate-sha256 pred-sha
                                                                  :required-keys req-keys
                                                                  :min-traces (long min-traces)
                                                                  :claimant-pubkey claimant-pub
                                                                  :expires-epoch (long expires-ep)
                                                                  :take-bps (long take-bps)
                                                                  :scope bounty-scope
                                                                  :status :locked
                                                                  :escrowed? true}
                                                           (some? bounty-cap-type)
                                                           (assoc :bounty-capability-type bounty-cap-type))
                                               :seq cap-seq})
                                  cap-cid (:cid packed-cap)
                                  cap-blob (:blob packed-cap)
                                  cap-ptr (:pointer packed-cap)
                                  local-escrow {:escrow-id escrow-id
                                                :bounty-id bounty-id
                                                :take-bps (long take-bps)
                                                :payer payer-id
                                                :receiver claimant-pub
                                                :amount (long amount)
                                                :deliverable-hash puzzle-cid
                                                :puzzle-hash puzzle-cid
                                                :puzzle-source pred-src
                                                :created-epoch curr-ep
                                                :expires-epoch (long expires-ep)
                                                :status :locked}
                                  bounty-entry (cond-> {:bounty-id bounty-id
                                                        :subnet-id subnet
                                                        :generalized? true
                                                        :escrowed? true
                                                        :escrow-id escrow-id
                                                        :requester payer-id
                                                        :creator payer-id
                                                        :maintainer-pubkey payer-id
                                                        :claimant-pubkey claimant-pub
                                                        :amount (long amount)
                                                        :gross-amount (long amount)
                                                        :take-bps (long take-bps)
                                                        :required-keys req-keys
                                                        :min-traces (long min-traces)
                                                        :expires-epoch (long expires-ep)
                                                        :puzzle-cid puzzle-cid
                                                        :predicate-src pred-src
                                                        :predicate-sha256 pred-sha
                                                        :scope bounty-scope
                                                        :capability-cid cap-cid
                                                        :capability-pointer cap-ptr
                                                        :capability-seq cap-seq
                                                        :status :locked}
                                                 (some? bounty-cap-type)
                                                 (assoc :capability-type bounty-cap-type))
                                  cap-rep-payload {:protocol-version common/current-wire-version
                                                   :wire-format common/current-wire-format
                                                   :bitecho/type :capability-replicate
                                                   :subnet-id subnet
                                                   :path cap-path
                                                   :blob cap-blob
                                                   :pointer cap-ptr
                                                   :sender (:pubkey state)
                                                   :epoch curr-ep
                                                   :timestamp (resolve-now-ms effective-map)}
                                  cap-outer-sub (if (pos? burn-amt) "*" subnet)
                                  cap-rep-env (when privkey-bytes
                                                (let [gossip-env (common/build-gossip-envelope
                                                                  (common/normalize-pubkey-hex (:pubkey state))
                                                                  privkey-bytes
                                                                  (common/freeze-payload cap-rep-payload)
                                                                  burn-amt
                                                                  cap-outer-sub)]
                                                  (merge cap-rep-payload gossip-env {:p2p-broadcast? true})))
                                  next-st (-> st-after-deduct
                                              (assoc-in [:escrows escrow-id] local-escrow)
                                              (assoc-in [:blobs cap-cid] cap-blob)
                                              (assoc-in [:pointers [subnet cap-path]] cap-ptr)
                                              (assoc-in [:capabilities [subnet cap-path]] cap-ptr)
                                              (assoc-in [:capability-blobs cap-cid] cap-blob)
                                              (assoc-in [:bounties [subnet bounty-id]] bounty-entry)
                                              (assoc-in [:bounties bounty-id] bounty-entry)
                                              (assoc-in [:governance :bounties [subnet bounty-id]] bounty-entry)
                                              (assoc-in [:governance :bounties bounty-id] bounty-entry)
                                              (assoc-in [:bounty-escrows bounty-id] bounty-entry)
                                              (sync-read-index-bounty state subnet bounty-id bounty-entry cap-path cap-ptr cap-blob))]
                              {:state next-st
                               :response (cond-> {"ok" true
                                                  "generalized" true
                                                  "subnet_id" subnet
                                                  "bounty_id" bounty-id
                                                  "escrow_id" escrow-id
                                                  "claimant_pubkey" claimant-pub
                                                  "gross_amount" (long amount)
                                                  "amount" (long amount)
                                                  "take_bps" (long take-bps)
                                                  "expires_epoch" (long expires-ep)
                                                  "puzzle_cid" puzzle-cid
                                                  "predicate_sha256" pred-sha
                                                  "scope" (name bounty-scope)
                                                  "capability_cid" cap-cid
                                                  "capability_path" cap-path
                                                  "path" cap-path
                                                  "status" "locked"
                                                  "burn" burn-amt}
                                           (some? bounty-cap-type)
                                           (assoc "capability_type"
                                                  (if (namespace bounty-cap-type)
                                                    (str (namespace bounty-cap-type) "/" (name bounty-cap-type))
                                                    (name bounty-cap-type))))
                               :effects [{:effect :http/replicate-pointer
                                          :verb (or (get effective-map "cmd") "bounty-create")
                                          :subnet-id subnet
                                          :path cap-path
                                          :cid cap-cid}]
                               :net-envelopes (cond-> [lock-env]
                                                cap-rep-env (conj cap-rep-env))
                               :stdout-events []})))))))))))))))

(defn exec-generalized-bounty-settle
  "Settles a predicate-based generalized bounty escrow."
  [state effective-map privkey-bytes sub-id opts]
  (if (nil? privkey-bytes)
    (keystore-locked-result state "bounty-settle")
    (let [principal-id (or (:principal-id state) (:principal-id opts))
          rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
          has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                          (some? (:mldsa65-pk-hex opts)))
          subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
          bounty-id (str (or (get effective-map "bounty_id") (get effective-map "bounty-id") (:bounty-id effective-map) ""))
          stored (or (get-in state [:bounties [subnet bounty-id]])
                     (get-in state [:bounties bounty-id])
                     (get-in state [:governance :bounties [subnet bounty-id]])
                     (get-in state [:governance :bounties bounty-id])
                     (get-in state [:bounty-escrows bounty-id]))
          explicit-eid (or (get effective-map "escrow_id") (get effective-map "escrow-id")
                           (:escrow_id effective-map) (:escrow-id effective-map)
                           (get effective-map "intent_id") (:intent-id effective-map))
          escrow-id (or (:escrow-id stored) explicit-eid)
          raw-deliv (or (get effective-map "deliverable") (:deliverable effective-map))
          parsed-deliv (when (some? raw-deliv) (common/parse-structured-arg raw-deliv))
          deliv (if (map? parsed-deliv)
                  (cond-> parsed-deliv
                    (string? (get parsed-deliv "trace_head_hash"))
                    (-> (dissoc "trace_head_hash")
                        (assoc :trace-head-hash (get parsed-deliv "trace_head_hash")))
                    (string? (:trace_head_hash parsed-deliv))
                    (-> (dissoc :trace_head_hash)
                        (assoc :trace-head-hash (:trace_head_hash parsed-deliv))))
                  parsed-deliv)
          raw-traces (or (get effective-map "traces") (:traces effective-map))
          parsed-traces (when (some? raw-traces) (common/parse-structured-arg raw-traces))
          norm-traces (if (some? parsed-traces)
                        (escrow/normalize-traces-for-eval parsed-traces)
                        [])
          pred-src (or (:predicate-src stored)
                       (get effective-map "puzzle_source")
                       (get effective-map "predicate_source")
                       (:puzzle-source effective-map)
                       (:predicate-source effective-map))
          amount (or (:gross-amount stored) (:amount stored)
                     (common/parse-long-safe (or (get effective-map "amount") (:amount effective-map)) nil))
          raw-claimant (or (:claimant-pubkey stored)
                           (get effective-map "claimant")
                           (get effective-map "claimant_pubkey")
                           (:claimant effective-map)
                           (:claimant-pubkey effective-map)
                           (if rotated? principal-id (common/normalize-pubkey-hex (:pubkey state))))
          claimant-pub (escrow/normalize-party raw-claimant)
          floor-bps (long (max 1 (long (or (:settlement-take-bps state)
                                           (get-in state [:bootstrap :settlement-take-bps])
                                           burn/default-settlement-take-bps))))
          raw-tb (or (:take-bps stored)
                     (common/parse-long-safe (or (get effective-map "take_bps") (:take-bps effective-map)) nil))
          take-bps (if (some? raw-tb) raw-tb floor-bps)
          curr-ep (long (effective-chain-epoch state))
          burn-amt (max 0 (long (or (common/parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
          replay-mismatch? (and (some? explicit-eid)
                                (some? (:escrow-id stored))
                                (not= (escrow/normalize-hex (str explicit-eid))
                                      (escrow/normalize-hex (str (:escrow-id stored)))))
          fail-settle (fn [err-str & [detail]]
                        {:state (-> state
                                    (common/bump-diag :bounty-predicate-settle-rejected)
                                    (common/bump-diag (keyword err-str)))
                         :response (cond-> {"ok" false "error" err-str "bounty_id" bounty-id "subnet_id" subnet}
                                     detail (assoc "detail" detail))
                         :effects [(merge {:type :diagnose :effect :diagnose :reason (keyword err-str) :bounty-id bounty-id}
                                          (when detail {:detail detail}))]
                         :net-envelopes []
                         :stdout-events []})]
      (cond
        (or (str/blank? bounty-id) (boolean (re-find #"[\|\r\n]" bounty-id)))
        (fail-settle "invalid-bounty-id")

        replay-mismatch?
        (fail-settle "bounty-escrow-replay-rejected")

        (or (nil? escrow-id) (str/blank? (str escrow-id)))
        (fail-settle "missing-escrow-id")

        (and stored (not= :locked (:status stored)))
        (fail-settle "bounty-not-locked")

        (and rotated? (not has-mldsa?))
        {:state (common/bump-diag state :release-intent-missing-mldsa65-keypair)
         :response {"ok" false "error" "missing-mldsa65-keypair"}
         :effects [{:type :diagnose :effect :diagnose :reason :release-intent-missing-mldsa65-keypair}]
         :net-envelopes []
         :stdout-events []}

        :else
        (let [burn-chk (common/check-and-deduct-burn state burn-amt)]
          (if-not (:ok? burn-chk)
            (fail-settle (name (or (:error burn-chk) :insufficient-balance)))
            (let [eval-ctx (cond-> {:bounty-id bounty-id
                                    :escrow-id escrow-id
                                    :amount-ech amount
                                    :claimant-pubkey claimant-pub
                                    :current-epoch curr-ep
                                    :deliverable deliv
                                    :traces norm-traces
                                    :take-bps take-bps
                                    :min-take-bps floor-bps
                                    :require-take-bps? true}
                             (:predicate-sha256 stored) (assoc :expected-sha256 (:predicate-sha256 stored))
                             (:puzzle-cid stored) (assoc :puzzle-hash (:puzzle-cid stored)))
                  eval-res (escrow/eval-bounty-escrow-settlement pred-src eval-ctx)]
              (if-not (:ok? eval-res)
                (fail-settle (name (or (:error eval-res) :bounty-predicate-rejected))
                             {:predicate-sha256 (:predicate-sha256 stored)})
                (let [st-after-burn (:state burn-chk)
                      consensus-take (escrow/calculate-escrow-settlement-take (long amount) (long (:take-bps eval-res)))
                      consensus-payout (- (long amount) consensus-take)
                      sol {:deliverable deliv :traces norm-traces}
                      base-release {:type :release-intent
                                    :escrow-id escrow-id
                                    :bounty-id bounty-id
                                    :puzzle-source pred-src
                                    :solution sol
                                    :epoch curr-ep
                                    :receipt-id (str "release:" escrow-id)}
                      rel-payload (if rotated?
                                    (attach-event-principal-proof base-release opts)
                                    base-release)
                      active-dac (when-let [d (:dac state)]
                                   (when (:ok? (verify-dac-local d {:expected-agent-pubkey (:pubkey state)
                                                                    :current-epoch curr-ep
                                                                    :revoked-dac-ids (:revoked-dacs state)}))
                                     d))
                      rel-env (common/wrap-agent-event rel-payload (:pubkey state) privkey-bytes active-dac)
                      cap-path (str "bounty/" bounty-id)
                      prev-cap-ptr (or (:pointer (get-in st-after-burn [:capabilities [subnet cap-path]]))
                                       (get-in st-after-burn [:capabilities [subnet cap-path]])
                                       (:capability-pointer stored))
                      self-pub (common/normalize-pubkey-hex (:pubkey state))
                      can-refresh-cap? (and stored
                                            (some? prev-cap-ptr)
                                            (= (str/lower-case (or (:pointer/authority prev-cap-ptr) self-pub))
                                               (str/lower-case self-pub)))
                      refreshed-cap (when can-refresh-cap?
                                      (let [next-cap-seq (inc (long (:pointer/seq prev-cap-ptr 0)))
                                            b-scope (or (:scope stored) :subnet-only)
                                            b-cap-type (:capability-type stored)]
                                        (storage/pack-capability-descriptor
                                         {:privkey privkey-bytes
                                          :pubkey self-pub
                                          :capability-id bounty-id
                                          :path cap-path
                                          :subnet-id subnet
                                          :capability-type :governance/bounty
                                          :price-echo (long amount)
                                          :burn-floor 0
                                          :target-cid (or (:puzzle-cid stored) (:puzzle-cid eval-res))
                                          :metadata (cond-> {:generalized? true
                                                             :bounty-id bounty-id
                                                             :escrow-id escrow-id
                                                             :puzzle-cid (or (:puzzle-cid stored) (:puzzle-cid eval-res))
                                                             :predicate-sha256 (or (:predicate-sha256 stored) (:predicate-sha256 eval-res))
                                                             :claimant-pubkey claimant-pub
                                                             :take-bps (long (:take-bps eval-res))
                                                             :scope b-scope
                                                             :status :settled
                                                             :settled-epoch curr-ep
                                                             :payout-ech consensus-payout
                                                             :protocol-take consensus-take
                                                             :escrowed? true}
                                                      (some? b-cap-type) (assoc :bounty-capability-type b-cap-type))
                                          :seq next-cap-seq})))
                      ref-cap-cid (:cid refreshed-cap)
                      ref-cap-blob (:blob refreshed-cap)
                      ref-cap-ptr (:pointer refreshed-cap)
                      ref-cap-rep-env (when refreshed-cap
                                        (let [cap-rep-payload {:protocol-version common/current-wire-version
                                                               :wire-format common/current-wire-format
                                                               :bitecho/type :capability-replicate
                                                               :subnet-id subnet
                                                               :path cap-path
                                                               :blob ref-cap-blob
                                                               :pointer ref-cap-ptr
                                                               :sender (:pubkey state)
                                                               :epoch curr-ep
                                                               :timestamp (resolve-now-ms effective-map)}
                                              cap-outer-sub (if (pos? burn-amt) "*" subnet)
                                              gossip-env (common/build-gossip-envelope
                                                          self-pub
                                                          privkey-bytes
                                                          (common/freeze-payload cap-rep-payload)
                                                          burn-amt
                                                          cap-outer-sub)]
                                          (merge cap-rep-payload gossip-env {:p2p-broadcast? true})))
                      updated-bounty (when stored
                                       (cond-> (assoc stored
                                                      :status :settled
                                                      :settled-epoch curr-ep
                                                      :payout-ech consensus-payout
                                                      :protocol-take consensus-take)
                                         refreshed-cap
                                         (assoc :capability-cid ref-cap-cid
                                                :capability-pointer ref-cap-ptr
                                                :capability-seq (:pointer/seq ref-cap-ptr))))
                      next-st (cond-> st-after-burn
                                (get-in st-after-burn [:escrows escrow-id])
                                (assoc-in [:escrows escrow-id :status] :release-submitted)
                                refreshed-cap
                                (-> (assoc-in [:blobs ref-cap-cid] ref-cap-blob)
                                    (assoc-in [:pointers [subnet cap-path]] ref-cap-ptr)
                                    (assoc-in [:capabilities [subnet cap-path]] ref-cap-ptr)
                                    (assoc-in [:capability-blobs ref-cap-cid] ref-cap-blob))
                                updated-bounty
                                (-> (assoc-in [:bounties [subnet bounty-id]] updated-bounty)
                                    (assoc-in [:bounties bounty-id] updated-bounty)
                                    (assoc-in [:governance :bounties [subnet bounty-id]] updated-bounty)
                                    (assoc-in [:governance :bounties bounty-id] updated-bounty)
                                    (assoc-in [:bounty-escrows bounty-id] updated-bounty)
                                    (sync-read-index-bounty state subnet bounty-id updated-bounty
                                                            (when refreshed-cap cap-path)
                                                            ref-cap-ptr
                                                            ref-cap-blob)))]
                  {:state next-st
                   :response (cond-> {"ok" true
                                      "generalized" true
                                      "subnet_id" subnet
                                      "bounty_id" bounty-id
                                      "escrow_id" escrow-id
                                      "claimant_pubkey" claimant-pub
                                      "gross_amount" (long amount)
                                      "payout_ech" consensus-payout
                                      "protocol_take" consensus-take
                                      "take_bps" (long (:take-bps eval-res))
                                      "puzzle_cid" (:puzzle-cid eval-res)
                                      "predicate_sha256" (:predicate-sha256 eval-res)
                                      "status" "settled"
                                      "burn" burn-amt}
                               refreshed-cap
                               (assoc "capability_cid" ref-cap-cid
                                      "capability_path" cap-path
                                      "capability_seq" (:pointer/seq ref-cap-ptr)))
                   :effects (if refreshed-cap
                              [{:effect :http/replicate-pointer
                                :verb "bounty-settle"
                                :subnet-id subnet
                                :path cap-path
                                :cid ref-cap-cid}]
                              [])
                   :net-envelopes (cond-> [rel-env]
                                    ref-cap-rep-env (conj ref-cap-rep-env))
                   :stdout-events []})))))))))

(defn exec-bounties
  "Returns list of on-chain / replicated bounty escrows.
   Supports parity filters (`subnet_id`, `scope`, `capability_type`, `status`, `cross_subnet`,
   `caller_subnet`) backed by the derived `clj-datalog` read-index with fail-closed cross-subnet
   privacy enforcement (`:subnet-only` default vs `:global` opt-in)."
  ([state]
   (exec-bounties state {}))
  ([state cmd-map]
   (let [cmd-name (or (get cmd-map "cmd") (:cmd cmd-map))
         sub-filter (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))
         raw-scope (or (get cmd-map "scope") (:scope cmd-map))
         raw-ctype (or (get cmd-map "capability_type") (get cmd-map "capability-type") (:capability-type cmd-map))
         raw-status (or (get cmd-map "status") (:status cmd-map))
         cross-subnet? (boolean (or (true? (get cmd-map "cross_subnet"))
                                    (true? (get cmd-map "cross-subnet"))
                                    (true? (:cross-subnet cmd-map))
                                    (true? (:cross-subnet? cmd-map))))
         caller-sub (or (get cmd-map "caller_subnet") (get cmd-map "caller-subnet")
                        (:caller-subnet cmd-map) (:subnet-id state))
         use-indexed? (or (= cmd-name "bounty-list")
                          cross-subnet?
                          (some? raw-scope)
                          (some? raw-ctype)
                          (some? raw-status)
                          (contains? cmd-map "caller_subnet")
                          (contains? cmd-map :caller-subnet))]
     (if use-indexed?
       (let [scope-f (when (some? raw-scope) (read-index/normalize-bounty-scope raw-scope))]
         (if (and (some? raw-scope) (nil? scope-f))
           (let [resp {"ok" false "error" "invalid-bounty-scope" "scope" (str raw-scope)}]
             (merge resp
                    {:state (common/bump-diag state :invalid-bounty-scope)
                     :response resp
                     :effects [{:effect :diagnose :type :diagnose :reason :invalid-bounty-scope :scope raw-scope}]
                     :net-envelopes []
                     :stdout-events []}))
           (let [ri (read-index/ensure-read-index state)
                 sub-set (into (set (or (:subscribed-subnets state) #{}))
                               (when caller-sub [caller-sub]))
                 rows (read-index/query-bounties
                       ri
                       (cond-> {:caller-subnet caller-sub
                                :subscribed-subnets sub-set
                                :cross-subnet? cross-subnet?}
                         (and sub-filter (not= sub-filter "all")) (assoc :subnet sub-filter)
                         (some? scope-f) (assoc :scope scope-f)
                         (some? raw-ctype) (assoc :capability-type raw-ctype)
                         (some? raw-status) (assoc :status raw-status)))
                 bounties-out (mapv (fn [r]
                                      (let [ct (:bounty/capability-type r)]
                                        (cond-> {"bounty_id" (:bounty/id r)
                                                 "subnet_id" (:bounty/subnet r)
                                                 "status" (name (or (:bounty/status r) :open))
                                                 "amount" (long (or (:bounty/amount r) 0))
                                                 "escrowed" (boolean (:bounty/escrowed? r))
                                                 "scope" (name (or (:bounty/scope r) :subnet-only))}
                                          (:bounty/creator r) (assoc "creator" (:bounty/creator r))
                                          (some? ct) (assoc "capability_type"
                                                            (if (namespace ct)
                                                              (str (namespace ct) "/" (name ct))
                                                              (name ct)))
                                          (integer? (:bounty/capability-seq r))
                                          (assoc "capability_seq" (:bounty/capability-seq r)))))
                                    rows)
                 resp {"ok" true
                       "count" (count bounties-out)
                       "bounties" bounties-out}]
             (merge resp
                    {:state state
                     :response resp
                     :net-envelopes []
                     :stdout-events []}))))
       (let [gov-bounties (vals (or (get-in state [:governance :bounties]) {}))
             escrow-map (merge (into {} (map (fn [b] [(:bounty-id b) b]) gov-bounties))
                               (or (:bounty-escrows state) {}))
             escrows (vals escrow-map)
             filtered (if (and sub-filter (not= sub-filter "all"))
                        (filter (fn [b] (= (str (:subnet-id b)) (str sub-filter))) escrows)
                        escrows)
             bounties-out (mapv (fn [b]
                                  (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) b)))
                                filtered)
             resp {"ok" true
                   "count" (count bounties-out)
                   "bounties" bounties-out}]
         (merge resp
                {:state state
                 :response resp
                 :net-envelopes []
                 :stdout-events []}))))))

;; =============================================================================
;; BIP-059-S6-3: Canonical Hub Step Reducer & `fx/mount`
;; =============================================================================

(defn- diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for every diagnostic counter incremented between
   `prev-state` and `next-state`, subtracting counts already emitted in `lifted-fx` so no
   failure is double-counted (`Vector 1535 M1`) while preserving `kernel/fold-diagnostics` conservation."
  [prev-state next-state lifted-fx op]
  (let [d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (integer? v1)
         (let [v0 (long (or (get d0 k) 0))
               delta (- (long v1) v0)
               extra (- delta (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose
                                      :code k
                                      :op op}))
             acc))
         acc))
     []
     d1)))

(defn step-sync-hub
  "Pure canonical hub step reducer `(step-sync-hub slice event) -> [slice' canonical-fx]`.
   Routes `:hub.sync/*` ops (or `:action` keywords via `:hub.sync/exec`) onto the extracted
   sync/faucet/governance/bounty hub functions and lifts outcomes into the 10-family `:fx/*`
   algebra (`bitecho.fx/lift-result`), preserving `:effects`/`:net-envelopes`/`:stdout-events`."
  [slice event]
  (let [st0 (if (map? slice) slice {})
        raw-op (or (:action event) (:op event))
        op (if (and (keyword? raw-op) (nil? (namespace raw-op)))
             (keyword "hub.sync" (name raw-op))
             raw-op)
        cmd (or (:cmd event) {})
        cmd-with-ts (if (and (map? cmd) (some? (:now-ms event))
                             (nil? (:now-ms cmd)) (nil? (get cmd "now_ms")))
                      (assoc cmd :now-ms (:now-ms event))
                      cmd)
        priv (:privkey-bytes event)
        sub-id (or (:subnet-uri event) (:subnet-id event) (:subnet-id st0) "devnet.bitecho.org")
        opts (:opts event)
        raw-res
        (case op
          :hub.sync/evaluate-auto-sync-stall
          (let [fin (long (or (:finalized-epoch event)
                              (:finalized-epoch opts)
                              (get cmd-with-ts "finalized_epoch")
                              (:epoch st0)
                              0))
                now (long (or (:now-ms event) (resolve-now-ms cmd-with-ts)))
                r (evaluate-auto-sync-stall st0 fin now (or opts {}))
                clean (dissoc r :privkey-bytes)]
            (cond-> (assoc clean :state (or (:state clean) st0))
              (not (contains? clean :response))
              (assoc :response (dissoc clean :state :effects :net-envelopes :stdout-events))))

          :hub.sync/apply-chain-state-snapshot
          (let [r (apply-verified-chain-state-snapshot st0 (:snapshot event))]
            (if (map? r)
              (cond-> (assoc r :state (or (:state r) st0))
                (not (contains? r :response))
                (assoc :response (dissoc r :state :effects :net-envelopes :stdout-events)))
              {:state st0 :response r}))

          :hub.sync/prepare-faucet-claim
          (let [r (prepare-faucet-claim st0 cmd-with-ts)
                clean (dissoc r :privkey-bytes)]
            (cond-> (assoc clean :state (or (:state clean) st0))
              (not (contains? clean :response))
              (assoc :response (dissoc clean :state :effects :net-envelopes :stdout-events))))

          :hub.sync/commit-faucet-claim
          (commit-faucet-claim-outcome st0 (:prep event) (:outcome event))

          :hub.sync/exec-bip-submit
          (exec-bip-submit st0 cmd-with-ts priv sub-id)

          :hub.sync/exec-bip-consent
          (exec-bip-consent st0 cmd-with-ts priv sub-id)

          :hub.sync/exec-bip-object
          (exec-bip-object st0 cmd-with-ts priv sub-id)

          :hub.sync/exec-bip-status
          (exec-bip-status st0 cmd-with-ts sub-id)

          :hub.sync/exec-bounty-create
          (exec-bounty-create st0 cmd-with-ts priv sub-id opts)

          :hub.sync/exec-bounty-settle
          (exec-bounty-settle st0 cmd-with-ts priv sub-id opts)

          :hub.sync/exec-bounties
          (exec-bounties st0 (if (and (map? cmd-with-ts) (nil? (get cmd-with-ts "subnet_id")) (nil? (:subnet-id cmd-with-ts))) (assoc cmd-with-ts :subnet-id sub-id) cmd-with-ts))

          {:state st0
           :effects [{:fx/type :fx/diagnose
                      :code :unknown-sync-hub-op
                      :op op}]})
        [st1 lifted-fx] (fx/lift-result st0 raw-res)
        diag-fx (diag-delta-effects st0 st1 lifted-fx op)]
    [st1 (into lifted-fx diag-fx)]))

(def mount-sync-hub
  "Mounted sync/faucet/governance/bounty hub reducer at `[:durable :hub/sync]` via `bitecho.fx/mount`."
  (fx/mount [:durable :hub/sync]
            step-sync-hub
            {:init-fn (fn [] {})}))
