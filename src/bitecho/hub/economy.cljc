(ns bitecho.hub.economy
  "BIP-059-S6-5b: Pure Sans-IO Economy, Transfer, Escrow, Vault, Spend-DAC, DAC &
   Voucher Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - 0 inline diagnostic map updates (all diagnostic counters route through `hub.common/bump-diag`).
   - Mounted into `bitecho.kernel` at `[:durable :hub/economy]` via `bitecho.fx/mount`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.executor :as executor]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.bundle :as bundle]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as common]
            [bitecho.rendezvous.core :as rendezvous]
            #?(:clj [clojure.data.json :as json])
            [clojure.edn :as edn]
            [clojure.string :as str]))

(defn- normalize-wire-map
  "Normalizes map keys to hyphenated keywords. Returns nil if `m` is not a map."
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

(defn- cmd-get [m & ks] (some #(get m %) ks))

(defn- ok-reply
  ([state resp] {:state state :response resp :net-envelopes [] :stdout-events []})
  ([state resp envs] {:state state :response resp :net-envelopes envs :stdout-events []}))

(defn- err-reply
  ([state err] (ok-reply state {"ok" false "error" err}))
  ([state err diag-k]
   {:state (common/bump-diag state diag-k)
    :response {"ok" false "error" err}
    :effects [{:type :diagnose :effect :diagnose :reason diag-k}]
    :net-envelopes [] :stdout-events []}))

(defn- effective-chain-epoch
  "Returns the best-known on-chain epoch from `:epoch` and `[:account :finalized-epoch]`."
  [state]
  (max (long (or (:epoch state) 0))
       (long (or (get-in state [:account :finalized-epoch]) 0))))

(defn- effective-network-domain
  "Resolves `{:network-uri ... :network-genesis-cid ...}` for domain-separated Spend-DAC
   signatures via `config/resolve-network-uri`."
  [state]
  (let [net-uri (or (:network-uri state)
                    (config/resolve-network-uri (:bootstrap state))
                    (when (contains? (set (vals config/network-uris)) (str (:subnet-id state)))
                      (str (:subnet-id state)))
                    "devnet.bitecho.org")
        gen-cid (or (:network-genesis-cid state)
                    (get-in state [:bootstrap :network-genesis-cid])
                    "")]
    {:network-uri (str net-uri)
     :network-genesis-cid (str gen-cid)}))

(defn build-transfer-gossip-envelope
  "Creates a signed transfer (PQC ML-DSA-65 or classical Ed25519) wrapped in a canonical gossip envelope."
  ([sender-pub-hex sender-priv-bytes transfer-opts burn-amount]
   (build-transfer-gossip-envelope sender-pub-hex sender-priv-bytes transfer-opts burn-amount nil))
  ([sender-pub-hex sender-priv-bytes transfer-opts burn-amount pqc-opts]
   (if (and (map? pqc-opts) (:principal-id pqc-opts))
     (let [signed-transfer (if-let [dsa (:dsa-provider pqc-opts)]
                             (account/create-pqc-transfer
                              (:principal-id pqc-opts)
                              (:mldsa65-pk-hex pqc-opts)
                              (:mldsa65-privkey-bytes pqc-opts)
                              transfer-opts
                              dsa)
                             (account/create-pqc-transfer
                              (:principal-id pqc-opts)
                              (:mldsa65-pk-hex pqc-opts)
                              (:mldsa65-privkey-bytes pqc-opts)
                              transfer-opts))
           transfer-map (reduce-kv assoc {} signed-transfer)
           payload-bytes (fressian/encode-canonical {:transfer transfer-map})
           envelope (common/build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount)
           thash (account/transfer-hash signed-transfer)]
       {:envelope envelope
        :transfer signed-transfer
        :transfer-hash thash})
     (let [unsigned (assoc transfer-opts :sender sender-pub-hex)
           signed-transfer (account/create-transfer sender-priv-bytes unsigned)
           transfer-map (reduce-kv assoc {} signed-transfer)
           payload-bytes (fressian/encode-canonical {:transfer transfer-map})
           envelope (common/build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount)
           thash (account/transfer-hash signed-transfer)]
       {:envelope envelope
        :transfer signed-transfer
        :transfer-hash thash}))))

(defn create-dac
  "Creates a Delegated Agent Certificate (DAC) signed by an anchor cold key."
  [anchor-privkey-bytes {:keys [anchor-pubkey agent-pubkey issued-epoch expires-epoch max-spend-per-epoch scopes]}]
  (when (and (string? anchor-pubkey)
             (common/valid-pubkey-hex? anchor-pubkey)
             (string? agent-pubkey)
             (common/valid-pubkey-hex? agent-pubkey)
             (not= (common/normalize-pubkey-hex anchor-pubkey) (common/normalize-pubkey-hex agent-pubkey))
             (or (nil? issued-epoch) (integer? issued-epoch))
             (or (nil? expires-epoch) (integer? expires-epoch))
             (or (nil? max-spend-per-epoch) (integer? max-spend-per-epoch))
             (>= (long (or issued-epoch 0)) 0)
             (or (zero? (long (or expires-epoch 0)))
                 (>= (long (or expires-epoch 0)) (long (or issued-epoch 0))))
             (>= (long (or max-spend-per-epoch 0)) 0)
             (or (nil? scopes)
                 (and (coll? scopes)
                      (every? (fn [x] (and (or (string? x) (keyword? x) (symbol? x))
                                           (not (str/blank? (name x)))))
                              scopes))))
    (let [norm-anchor (common/normalize-pubkey-hex anchor-pubkey)
          norm-agent (common/normalize-pubkey-hex agent-pubkey)
          iss-ep (long (or issued-epoch 0))
          exp-ep (long (or expires-epoch 0))
          max-spend (long (or max-spend-per-epoch 0))
          sorted-scopes (vec (sort (distinct (map (fn [s] (str/lower-case (name s)))
                                                  (or scopes ["broadcast" "gossip" "offer" "settle-intent" "transfer"])))))
          canonical-str (str "bitecho-dac-v1|" norm-anchor "|" norm-agent "|" iss-ep "|" exp-ep "|" max-spend "|" (str/join "," sorted-scopes))
          dac-id (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str)))
          sig-bytes (crypto/sign anchor-privkey-bytes (fressian/utf8->bytes canonical-str))
          sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
      {:bitecho/type :dac
       :dac-id dac-id
       :anchor-pubkey norm-anchor
       :agent-pubkey norm-agent
       :issued-epoch iss-ep
       :expires-epoch exp-ep
       :max-spend-per-epoch max-spend
       :scopes sorted-scopes
       :signature sig-hex})))

(defn create-dac-revocation
  "Creates a DAC revocation map signed by an anchor cold key."
  [anchor-privkey-bytes {:keys [anchor-pubkey agent-pubkey dac-id revoked-epoch]}]
  (when (and (string? anchor-pubkey)
             (common/valid-pubkey-hex? anchor-pubkey)
             (string? agent-pubkey)
             (common/valid-pubkey-hex? agent-pubkey)
             (string? dac-id)
             (not (str/blank? dac-id))
             (or (nil? revoked-epoch) (integer? revoked-epoch)))
    (let [norm-anchor (common/normalize-pubkey-hex anchor-pubkey)
          norm-agent (common/normalize-pubkey-hex agent-pubkey)
          rev-ep (long (or revoked-epoch 0))
          canonical-str (str "bitecho-dac-revoke-v1|" norm-anchor "|" norm-agent "|" dac-id "|" rev-ep)
          sig-bytes (crypto/sign anchor-privkey-bytes (fressian/utf8->bytes canonical-str))
          sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
      {:bitecho/type :dac-revocation
       :dac-id dac-id
       :anchor-pubkey norm-anchor
       :agent-pubkey norm-agent
       :revoked-epoch rev-ep
       :signature sig-hex})))

(defn verify-dac-revocation
  "Verifies a DAC revocation map under its anchor public key.
   Strictly fails closed returning false on any malformed or mistyped input."
  [revocation]
  (try
    (let [rev (normalize-wire-map revocation)]
      (boolean
       (when (and (map? rev)
                  (string? (:anchor-pubkey rev))
                  (common/valid-pubkey-hex? (:anchor-pubkey rev))
                  (string? (:agent-pubkey rev))
                  (common/valid-pubkey-hex? (:agent-pubkey rev))
                  (string? (:dac-id rev))
                  (not (str/blank? (:dac-id rev)))
                  (string? (:signature rev))
                  (not (str/blank? (:signature rev)))
                  (or (nil? (:revoked-epoch rev)) (integer? (:revoked-epoch rev))))
         (let [norm-anchor (common/normalize-pubkey-hex (:anchor-pubkey rev))
               norm-agent (common/normalize-pubkey-hex (:agent-pubkey rev))
               dac-id (:dac-id rev)
               rev-ep (long (or (:revoked-epoch rev) 0))
               canonical-str (str "bitecho-dac-revoke-v1|" norm-anchor "|" norm-agent "|" dac-id "|" rev-ep)
               pub-bytes (try (basalt/hex->bytes norm-anchor) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-bytes (try (basalt/hex->bytes (:signature rev)) (catch #?(:clj Exception :cljs :default) _ nil))]
           (and pub-bytes sig-bytes
                (crypto/verify pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes))))))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn verify-dac
  "Verifies a Delegated Agent Certificate (DAC) against expected agent key, epoch, revocations, and scope.
   Delegates directly to the single canonical `bitecho.core.data/verify-dac` (BIP-040 Wave A1),
   preserving the `{:ok? <bool> :valid? <bool> :error <str-or-nil> ...}` return map for all callers."
  [dac opts]
  (data/verify-dac (if (map? dac) (normalize-wire-map dac) dac) opts))

(defn dac-summary
  "Returns a concise JSON-friendly summary map for an attached DAC."
  [dac]
  (when (map? dac)
    (let [d (into {} (for [[k v] dac]
                       [(if (keyword? k) k (keyword (str/replace (name k) #"_" "-"))) v]))]
      {"dac_id" (:dac-id d)
       "anchor_pubkey" (:anchor-pubkey d)
       "expires_epoch" (:expires-epoch d)})))

(defn gross-up-vault-dac-draw
  "Computes the minimum gross `:vault-spend-dac-spend` draw amount such that after
   `escrow/calculate-escrow-settlement-take` (0.5% protocol settlement take, min 1),
   the net credit `(- gross take)` is strictly `>= net-needed` (`BUG-FAUCET-SPEND-DAC` H1)."
  [net-needed]
  (let [need (max 0 (long (or net-needed 0)))]
    (if (zero? need)
      0
      (loop [g (max 2 (+ need (quot (* need 50) 10000)))]
        (let [take-amt (escrow/calculate-escrow-settlement-take g)]
          (if (>= (- g take-amt) need)
            g
            (recur (inc g))))))))

(defn faucet-spend-dac-remaining-cap
  "Returns remaining integer cap for a claimed `:faucet-spend-dacs` entry, or nil if `:cap` is absent."
  [d]
  (when (and (map? d) (some? (:cap d)))
    (let [cap (long (or (common/parse-long-safe (:cap d) 0) 0))
          drawn (long (or (common/parse-long-safe (:drawn d) 0) 0))]
      (max 0 (- cap drawn)))))

(defn find-eligible-faucet-spend-dac
  "Deterministically selects the first claimed `:faucet-spend-dacs` entry with a non-blank
   `:vault-id` and remaining cap >= `required-gross-amt`."
  [state required-gross-amt]
  (let [req (max 0 (long (or required-gross-amt 0)))]
    (when (pos? req)
      (some (fn [d]
              (let [rem-cap (faucet-spend-dac-remaining-cap d)]
                (when (and (string? (:dac-id d)) (not (str/blank? (:dac-id d)))
                           (string? (:vault-id d)) (not (str/blank? (:vault-id d)))
                           (some? rem-cap)
                           (>= rem-cap req))
                  d)))
            (sort-by #(str (:dac-id %)) (vals (:faucet-spend-dacs state {})))))))

(defn build-faucet-vault-draw
  "Pure helper building a signed consensus `:vault-spend-dac-spend` envelope drawing `amount`
   from a claimed faucet Spend-DAC (`dac-id`, `vault-id`) to `recip-pk`.
   Attaches `:principal-proof` when the account is rotated (`echp1...`) and ML-DSA-65 opts are present."
  [state {:keys [dac-id vault-id recip-pk amount nonce holder-priv privkey-bytes opts]}]
  (let [cur-ep (effective-chain-epoch state)
        {:keys [network-uri network-genesis-cid]} (effective-network-domain state)
        eff-nonce (str (or nonce
                           (str cur-ep "-" amount "-" (count (or (:used-spend-dac-nonces state) #{})))))
        tuple (vault/dac-spend-signing-tuple
               {:network-uri network-uri
                :network-genesis-cid network-genesis-cid
                :dac-id (str dac-id)
                :vault-id (str vault-id)
                :receiver recip-pk
                :amount amount
                :epoch cur-ep})
        sig-hex (basalt/bytes->hex (crypto/sign-canonical holder-priv tuple))
        principal-id (or (:principal-id state) (:principal-id opts))
        rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
        has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                        (some? (:mldsa65-pk-hex opts)))
        pqc-proof (when (and rotated? has-mldsa?)
                    (let [pk-raw (:mldsa65-pk-hex opts)
                          pk-bytes (if (string? pk-raw) (basalt/hex->bytes pk-raw) pk-raw)
                          dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                          res (principal/sign-principal-proof
                               {:signer-alg :mldsa65
                                :signer-pk pk-bytes
                                :signer-sk (:mldsa65-privkey-bytes opts)
                                :context :tx}
                               (crypto/canonical-signing-bytes tuple)
                               dsa-prov)]
                      (when (:ok? res) (:proof res))))
        payload (cond-> {:type :vault-spend-dac-spend
                         :dac-id (str dac-id)
                         :vault-id (str vault-id)
                         :receiver recip-pk
                         :amount amount
                         :epoch cur-ep
                         :nonce eff-nonce
                         :signature sig-hex
                         :receipt-id (str "vdac-spend:" vault-id ":" dac-id ":" cur-ep ":" amount ":" eff-nonce)}
                  pqc-proof (assoc :principal-proof pqc-proof))
        envelope (common/wrap-agent-event payload (:pubkey state) privkey-bytes)
        tracked? (contains? (:faucet-spend-dacs state {}) (str dac-id))
        next-st (cond-> (update state :used-spend-dac-nonces (fnil conj #{}) eff-nonce)
                  tracked? (update-in [:faucet-spend-dacs (str dac-id) :drawn] (fnil + 0) amount))]
    {:state next-st
     :envelope envelope
     :payload payload
     :epoch cur-ep
     :nonce eff-nonce}))

(defn check-dac-spend-authorization
  "Checks whether the current state's DAC permits spending `amount` in `required-scopes`.
   Returns {:ok? true :new-dac-spend ...} on success or when no DAC is attached.
   Returns {:ok? false :error <reason>} if DAC is invalid, expired, revoked, scope not permitted,
   or if (+ current-spent amount) > max-spend-per-epoch.
   Tracks cumulative spend per DAC ID under :dac-spend {dac-id {:epoch current-epoch :spent new-spent}}."
  [state amount required-scopes]
  (if-let [dac (:dac state)]
    (let [curr-epoch (effective-chain-epoch state)
          dac-res (verify-dac dac {:expected-agent-pubkey (:pubkey state)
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

(defn keystore-locked-result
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

(defn exec-transfer
  "Executes a signed balance transfer command."

  ([state cmd-map privkey-bytes]
   (exec-transfer state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "transfer")
     (let [raw-receiver (or (get cmd-map "receiver") (get cmd-map "recipient")
                            (:receiver cmd-map) (:recipient cmd-map))
           amount (common/parse-long-safe (or (get cmd-map "amount") (:amount cmd-map)) 0)
           principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))]
       (if (or (nil? raw-receiver) (and (string? raw-receiver) (str/blank? raw-receiver)) (<= amount 0))
         (err-reply state "invalid-transfer-params")
         (if (and rotated? (not has-mldsa?))
           (err-reply state "missing-mldsa65-keypair" :transfer-missing-mldsa65-keypair)
           (let [dac-auth (check-dac-spend-authorization state amount "transfer")]
             (if-not (:ok? dac-auth)
               (err-reply state (:error dac-auth))
               (let [resolved (common/resolve-counterparty state raw-receiver)]
                 (if-not (:ok? resolved)
                   (err-reply state (:error resolved))
                   (let [receiver (:pubkey resolved)
                         pname (:petname resolved)
                         burn-amt (common/parse-long-safe (cmd-get cmd-map "burn" :burn) 500)
                         acct (:account state)
                         spendable (when acct (common/parse-long-safe (or (:spendable acct) (:balance acct)) 0))]
                     (if (and acct (< spendable (+ amount burn-amt)))
                       (err-reply state "insufficient-balance")
                       (let [seq-num (common/parse-long-safe (or (get cmd-map "seq")
                                                                 (:seq cmd-map))
                                                             (inc (long (or (when acct (:seq acct))
                                                                            (:transfer-seq state)
                                                                            0))))
                             deps (vec (or (get cmd-map "deps")
                                           (:deps cmd-map)
                                           (when (and acct (seq (:deps acct))) (:deps acct))
                                           (when-let [prev (:last-transfer-hash state)] [prev])
                                           []))
                             net-uri (or (get cmd-map "network_uri")
                                         (:network-uri cmd-map)
                                         (:network-uri state)
                                         (get-in state [:bootstrap :network-uri])
                                         (config/resolve-network-uri (:subnet-id state)))
                             pqc-opts (when rotated?
                                        (cond-> {:principal-id principal-id
                                                 :mldsa65-pk-hex (:mldsa65-pk-hex opts)
                                                 :mldsa65-privkey-bytes (:mldsa65-privkey-bytes opts)}
                                          (:dsa-provider opts) (assoc :dsa-provider (:dsa-provider opts))))
                             res (build-transfer-gossip-envelope
                                  (:pubkey state)
                                  privkey-bytes
                                  (cond-> {:receiver receiver :amount amount :seq seq-num :deps deps}
                                    (and (string? net-uri) (not (str/blank? net-uri)))
                                    (assoc :network-uri net-uri))
                                  burn-amt
                                  pqc-opts)
                             deliver-payload (mapv long (fressian/encode-canonical {:transfer (reduce-kv assoc {} (:transfer res))}))
                             deliver-env (common/wrap-agent-event
                                          {:type :on-deliver
                                           :payload deliver-payload
                                           :message-id (:transfer-hash res)}
                                          (:pubkey state)
                                          privkey-bytes)
                             new-state (cond-> (-> state
                                                   (assoc :transfer-seq seq-num
                                                          :pending-transfer-seq (max (long (or (:pending-transfer-seq state) 0)) seq-num)
                                                          :pending-transfer-epoch (effective-chain-epoch state)
                                                          :last-transfer-hash (:transfer-hash res)
                                                          :dac-spend (:new-dac-spend dac-auth))
                                                   (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt))
                                         acct (-> (assoc-in [:account :seq] seq-num)
                                                  (assoc-in [:account :deps] [(:transfer-hash res)])
                                                  (update-in [:account :spendable] - (+ amount burn-amt))))]
                         {:state new-state
                          :response (cond-> {"ok" true
                                             "transfer_hash" (:transfer-hash res)
                                             "tx_id" (:transfer-hash res)
                                             "receiver" receiver
                                             "recipient" receiver
                                             "amount" amount
                                             "seq" seq-num}
                                      pname (assoc "receiver_petname" pname "recipient_petname" pname))
                          :net-envelopes [(:envelope res) deliver-env]
                          :stdout-events []})))))))))))))

(defn attach-event-principal-proof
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
                                        :signature "signature" :principal-proof "principal_proof"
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

(defn exec-settle-intent
  "Executes a signed settle-intent command."

  ([state cmd-map privkey-bytes]
   (exec-settle-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "settle-intent")
     (let [raw-receiver (or (get cmd-map "receiver") (get cmd-map "recipient")
                            (:receiver cmd-map) (:recipient cmd-map))
           amount (common/parse-long-safe (or (get cmd-map "amount") (:amount cmd-map)) 0)
           principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           payer-id (if rotated? principal-id (:pubkey state))]
       (if (or (nil? raw-receiver) (and (string? raw-receiver) (str/blank? raw-receiver)) (<= amount 0))
         (err-reply state "invalid-intent-params")
         (if (and rotated? (not has-mldsa?))
           (err-reply state "missing-mldsa65-keypair" :settle-intent-missing-mldsa65-keypair)
           (let [dac-auth (check-dac-spend-authorization state amount ["settle" "settle-intent"])]
             (if-not (:ok? dac-auth)
               (err-reply state (:error dac-auth))
               (let [resolved (common/resolve-counterparty state raw-receiver)]
                 (if-not (:ok? resolved)
                   (err-reply state (:error resolved))
                   (let [receiver (:pubkey resolved)
                         pname (:petname resolved)
                         acct (:account state)
                         spendable (when acct (common/parse-long-safe (or (:spendable acct) (:balance acct)) 0))]
                     (if (or (= (:pubkey state) receiver)
                             (= payer-id receiver))
                       (err-reply state "cannot-settle-self")
                       (if (and acct (< spendable amount))
                         (err-reply state "insufficient-balance")
                         (let [next-intent-seq (inc (long (:intent-seq state 0)))
                               curr-ep (effective-chain-epoch state)
                               rid (or (get cmd-map "receipt_id")
                                       (:receipt_id cmd-map)
                                       (str "intent:" payer-id ":" receiver ":" amount ":" curr-ep ":" next-intent-seq))
                               take-amt (burn/calculate-settlement-take amount burn/default-settlement-take-bps)
                               net-amt (- amount take-amt)
                               base-ev {:type :settle-intent
                                        :payer payer-id
                                        :receiver receiver
                                        :amount amount
                                        :epoch curr-ep
                                        :receipt-id rid}
                               signed-ev (if rotated?
                                           (attach-event-principal-proof base-ev opts)
                                           (assoc base-ev
                                                  :signature (basalt/bytes->hex
                                                              (crypto/sign privkey-bytes
                                                                           (fressian/encode-canonical base-ev)))))
                               intent-env (common/wrap-agent-event
                                           signed-ev
                                           (:pubkey state)
                                           privkey-bytes)
                               new-state (cond-> (assoc state :intent-seq next-intent-seq
                                                        :dac-spend (:new-dac-spend dac-auth))
                                           acct (update-in [:account :spendable] - amount))]
                           {:state new-state
                            :response (cond-> {"ok" true
                                               "receipt_id" rid
                                               "payer" payer-id
                                               "receiver" receiver
                                               "amount" amount
                                               "take" take-amt
                                               "net_amount" net-amt}
                                        pname (assoc "receiver_petname" pname))
                            :net-envelopes [intent-env]
                            :stdout-events []}))))))))))))))

(defn exec-lock-intent
  "Executes a signed escrow lock-intent command."

  ([state cmd-map privkey-bytes]
   (exec-lock-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "lock-intent")
     (let [principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           payer-id (if rotated? principal-id (:pubkey state))
           raw-receiver (cmd-get cmd-map "receiver" "recipient" "to" :receiver :recipient :to)
           raw-amount (cmd-get cmd-map "amount" :amount)
           amount (when (some? raw-amount) (common/parse-long-safe raw-amount :invalid))
           raw-dh (cmd-get cmd-map "deliverable_hash" "deliverable-hash" :deliverable_hash :deliverable-hash)
           raw-deliv (cmd-get cmd-map "deliverable" :deliverable "preimage" :preimage)
           raw-ph (cmd-get cmd-map "puzzle_hash" "puzzle-hash" :puzzle_hash :puzzle-hash)
           raw-psrc (cmd-get cmd-map "puzzle_source" "puzzle-source" :puzzle_source :puzzle-source)
           curr-ep (effective-chain-epoch state)
           raw-expires (cmd-get cmd-map "timeout_epoch" "timeout-epoch" :timeout_epoch :timeout-epoch
                                "expires_epoch" "expires-epoch" :expires_epoch :expires-epoch)
           expires-epoch (if (some? raw-expires) (common/parse-long-safe raw-expires :invalid) (+ curr-ep 10))
           has-ph? (and (string? raw-ph) (not (str/blank? raw-ph)))
           has-psrc? (and (string? raw-psrc) (not (str/blank? raw-psrc)))
           sci-missing? (and has-psrc? (not (puzzle/sci-loaded?)))
           ph-cid (when (and has-psrc? (not sci-missing?)) (puzzle/puzzle-cid (str raw-psrc)))
           norm-ph (when has-ph? (escrow/normalize-hex (str raw-ph)))
        ;; BIP-039 Wave B (welcome-01 Friction #3): custom SCI puzzles may omit --receiver
        ;; (e.g. bearer invites where receiver is supplied at claim time in solution).
        ;; Auto-supply a deterministic non-payer bearer placeholder receiver.
           effective-receiver (if (and (or (nil? raw-receiver)
                                           (and (string? raw-receiver) (str/blank? raw-receiver)))
                                       (or has-ph? has-psrc?))
                                (let [p1 "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                                      p2 "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000002"]
                                  (if (= (str/lower-case (str (:pubkey state))) p1) p2 p1))
                                raw-receiver)]
       (cond
         sci-missing? (err-reply state "sci-runtime-not-loaded")
         (and has-ph? has-psrc? (not= ph-cid norm-ph)) (err-reply state "puzzle-hash-mismatch")
         (or (nil? effective-receiver) (and (string? effective-receiver) (str/blank? effective-receiver))) (err-reply state "missing-receiver")
         (or (nil? amount) (= amount :invalid) (<= amount 0)) (err-reply state "invalid-amount")
         :else
         (let [puzzle-hash (cond has-ph? norm-ph has-psrc? ph-cid :else nil)]
           (if (and puzzle-hash (not (escrow/valid-deliverable-hash? puzzle-hash)))
             (err-reply state "invalid-puzzle-hash")
             (let [deliverable-hash (cond
                                      (and (string? raw-dh) (escrow/valid-deliverable-hash? raw-dh)) (escrow/normalize-hex raw-dh)
                                      (and (string? raw-deliv) (not (str/blank? raw-deliv))) (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes raw-deliv)))
                                      puzzle-hash puzzle-hash
                                      :else nil)]
               (cond
                 (nil? deliverable-hash) (err-reply state (if raw-dh "invalid-deliverable-hash" "missing-deliverable-hash"))
                 (or (= expires-epoch :invalid) (<= expires-epoch curr-ep)) (err-reply state "invalid-expires-epoch")
                 :else
                 (let [resolved (common/resolve-counterparty state effective-receiver)]
                   (if-not (:ok? resolved)
                     (err-reply state (:error resolved))
                     (let [receiver-pub (:pubkey resolved)
                           pname (:petname resolved)]
                       (if (or (= (:pubkey state) receiver-pub) (= payer-id receiver-pub))
                         (err-reply state "cannot-escrow-self")
                         (let [dac-auth (check-dac-spend-authorization state amount ["lock-intent" "settle" "settle-intent"])]
                           (if-not (:ok? dac-auth)
                             (err-reply state (:error dac-auth))
                             (let [acct (:account state)
                                   spendable (when acct (common/parse-long-safe (or (:spendable acct) (:balance acct)) 0))]
                               (if (and acct (< spendable amount))
                                 (err-reply state "insufficient-balance")
                                 (let [raw-eid (cmd-get cmd-map "intent_id" "intent-id" :intent_id :intent-id "escrow_id" "escrow-id" :escrow_id :escrow-id)
                                       nonce (str (inc (long (count (:escrows state {})))))
                                       escrow-id (or (when (and (string? raw-eid) (not (str/blank? raw-eid))) raw-eid)
                                                     (escrow/compute-escrow-id payer-id receiver-pub amount deliverable-hash curr-ep expires-epoch nonce))
                                       raw-bid (cmd-get cmd-map "bounty_id" "bounty-id" :bounty_id :bounty-id)
                                       has-bid? (boolean (some #(contains? cmd-map %) ["bounty_id" "bounty-id" :bounty_id :bounty-id]))
                                       bid (when (string? raw-bid) (str/trim raw-bid))
                                       raw-tb (if (contains? cmd-map "take_bps") (get cmd-map "take_bps") (cmd-get cmd-map "take-bps" :take_bps :take-bps))
                                       has-tb? (boolean (some #(contains? cmd-map %) ["take_bps" "take-bps" :take_bps :take-bps]))
                                       tb-val (when has-tb? (common/parse-long-safe raw-tb :invalid))
                                       floor-bps (long (max 1 (long (or (:settlement-take-bps state)
                                                                        (get-in state [:bootstrap :settlement-take-bps])
                                                                        burn/default-settlement-take-bps))))]
                                   (cond
                                     (and has-bid? (or (not (string? bid)) (str/blank? bid) (boolean (re-find #"[\|\r\n]" bid))))
                                     (err-reply (common/bump-diag state :invalid-bounty-escrow-lock) "invalid-bounty-id")

                                     (and has-tb? (or (= tb-val :invalid) (not (integer? tb-val))
                                                      (< (long tb-val) floor-bps) (> (long tb-val) burn/max-settlement-take-bps)))
                                     (err-reply (common/bump-diag state :invalid-bounty-escrow-lock) "invalid-take-bps")

                                     :else
                                     (let [base-payload (cond-> {:type :lock-intent
                                                                 :escrow-id escrow-id
                                                                 :payer payer-id
                                                                 :receiver receiver-pub
                                                                 :amount amount
                                                                 :deliverable-hash deliverable-hash
                                                                 :created-epoch curr-ep
                                                                 :expires-epoch expires-epoch
                                                                 :epoch curr-ep
                                                                 :receipt-id (str "lock:" escrow-id)}
                                                          puzzle-hash (assoc :puzzle-hash puzzle-hash)
                                                          has-bid? (assoc :bounty-id bid)
                                                          has-tb? (assoc :take-bps (long tb-val)))]
                                       (if (and rotated? (not has-mldsa?))
                                         (err-reply state "missing-mldsa65-keypair" :lock-intent-missing-mldsa65-keypair)
                                         (let [intent-payload (if rotated?
                                                                (attach-event-principal-proof base-payload opts)
                                                                (assoc base-payload
                                                                       :signature (basalt/bytes->hex
                                                                                   (crypto/sign privkey-bytes
                                                                                                (fressian/encode-canonical base-payload)))))
                                               active-dac (when-let [d (:dac state)]
                                                            (when (:ok? (verify-dac d {:expected-agent-pubkey (:pubkey state)
                                                                                       :current-epoch curr-ep
                                                                                       :revoked-dac-ids (:revoked-dacs state)}))
                                                              d))
                                               envelope (common/wrap-agent-event intent-payload (:pubkey state) privkey-bytes active-dac)
                                               local-escrow (cond-> {:escrow-id escrow-id :payer payer-id :receiver receiver-pub
                                                                     :amount amount :deliverable-hash deliverable-hash
                                                                     :created-epoch curr-ep :expires-epoch expires-epoch :status :locked}
                                                              puzzle-hash (assoc :puzzle-hash puzzle-hash)
                                                              has-bid? (assoc :bounty-id bid)
                                                              has-tb? (assoc :take-bps (long tb-val))
                                                              (and (string? raw-psrc) (not (str/blank? raw-psrc)))
                                                              (assoc :puzzle-source raw-psrc))
                                               new-state (cond-> (-> state
                                                                     (assoc-in [:escrows escrow-id] local-escrow)
                                                                     (assoc :dac-spend (:new-dac-spend dac-auth)))
                                                           acct (update-in [:account :spendable] - amount))]
                                           (ok-reply new-state
                                                     (cond-> {"ok" true "escrow_id" escrow-id "intent_id" escrow-id
                                                              "payer" payer-id "receiver" receiver-pub "amount" amount
                                                              "deliverable_hash" deliverable-hash "expires_epoch" expires-epoch
                                                              "timeout_epoch" expires-epoch "status" "locked"}
                                                       puzzle-hash (assoc "puzzle_hash" puzzle-hash)
                                                       has-bid? (assoc "bounty_id" bid)
                                                       has-tb? (assoc "take_bps" (long tb-val))
                                                       pname (assoc "receiver_petname" pname))
                                                     [envelope])))))))))))))))))))))))

(defn exec-release-intent
  "Executes a signed escrow release-intent command."

  ([state cmd-map privkey-bytes]
   (exec-release-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "release-intent")
     (let [principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           escrow-id (or (get cmd-map "intent_id") (get cmd-map "intent-id")
                         (:intent_id cmd-map) (:intent-id cmd-map)
                         (get cmd-map "escrow_id") (get cmd-map "escrow-id")
                         (:escrow_id cmd-map) (:escrow-id cmd-map))]
       (if (or (nil? escrow-id) (and (string? escrow-id) (str/blank? escrow-id)))
         (err-reply state "missing-escrow-id")
         (let [preimage (cmd-get cmd-map "preimage" :preimage "deliverable" :deliverable)
               raw-sig (cmd-get cmd-map "payer_signature" "payer-signature" :payer_signature :payer-signature)
               raw-psrc (cmd-get cmd-map "puzzle_source" "puzzle-source" :puzzle_source :puzzle-source)
               raw-sol (cmd-get cmd-map "solution" :solution)
               parsed-sol (when (some? raw-sol) (common/parse-structured-arg raw-sol))
               solution0 (if (and (map? parsed-sol)
                                  (or (string? (:mode parsed-sol))
                                      (string? (get parsed-sol "mode"))))
                           (-> parsed-sol
                               (dissoc "mode")
                               (assoc :mode (keyword (or (:mode parsed-sol) (get parsed-sol "mode")))))
                           parsed-sol)
               solution (if (and (map? solution0) (contains? solution0 :traces))
                          (update solution0 :traces escrow/normalize-traces-for-eval)
                          solution0)
               local-escrow (get-in state [:escrows escrow-id])
               explicit-bid (cmd-get cmd-map "bounty_id" "bounty-id" :bounty_id :bounty-id)
               eff-bounty-id (or explicit-bid (:bounty-id local-escrow))
               replay-mismatch? (or (and (some? explicit-bid)
                                         (some? (:bounty-id local-escrow))
                                         (not= explicit-bid (:bounty-id local-escrow)))
                                    (and (map? solution)
                                         (contains? solution :bounty-id)
                                         (not= (:bounty-id solution) eff-bounty-id))
                                    (and (map? solution)
                                         (contains? solution :escrow-id)
                                         (not= (escrow/normalize-hex (str (:escrow-id solution)))
                                               (escrow/normalize-hex (str escrow-id)))))
               d-hash (or (when local-escrow (:deliverable-hash local-escrow))
                          (cmd-get cmd-map "deliverable_hash" "deliverable-hash" :deliverable_hash :deliverable-hash))
               p-src? (and (string? raw-psrc) (not (str/blank? raw-psrc)))
               sci-missing? (and p-src? (not (puzzle/sci-loaded?)))
               p-hash (or (when local-escrow (:puzzle-hash local-escrow))
                          (cmd-get cmd-map "puzzle_hash" "puzzle-hash" :puzzle_hash :puzzle-hash)
                          (when (and p-src? (not sci-missing?)) (puzzle/puzzle-cid raw-psrc)))
               eff-psrc (or (when p-src? raw-psrc)
                            (when local-escrow (:puzzle-source local-escrow))
                            (when (= p-hash (puzzle/standard-htlc-cid)) puzzle/standard-htlc-puzzle-source))
               is-puzzle? (or p-src? (some? p-hash))
               eff-amount (long (or (when local-escrow (:amount local-escrow)) (cmd-get cmd-map "amount" :amount) 0))
               eff-receiver (or (when local-escrow (:receiver local-escrow))
                                (cmd-get cmd-map "receiver" "recipient" :receiver :recipient) (:pubkey state))
               eff-payer (or (when local-escrow (:payer local-escrow)) (cmd-get cmd-map "payer" :payer) (:pubkey state))
               eff-take-bps (long (or (when local-escrow (:take-bps local-escrow))
                                      (common/parse-long-safe (cmd-get cmd-map "take_bps" :take-bps) nil)
                                      burn/default-settlement-take-bps))
               local-eval (when (and (not replay-mismatch?) eff-psrc (not sci-missing?))
                            (executor/eval-puzzle-via-boundary
                             eff-psrc
                             (or solution {})
                             (cond-> {:amount eff-amount
                                      :receiver eff-receiver
                                      :claimant-pubkey (escrow/normalize-party eff-receiver)
                                      :payer eff-payer
                                      :deliverable-hash d-hash
                                      :puzzle-hash p-hash
                                      :epoch (effective-chain-epoch state)
                                      :escrow-id escrow-id
                                      :take-bps eff-take-bps}
                               eff-bounty-id (assoc :bounty-id eff-bounty-id))))]
           (cond
             replay-mismatch?
             {:state (common/bump-diag state :bounty-escrow-replay-rejected)
              :response {"ok" false "error" "bounty-escrow-replay-rejected" "escrow_id" escrow-id}
              :effects [{:type :diagnose :effect :diagnose :reason :bounty-escrow-replay-rejected :escrow-id escrow-id}]
              :net-envelopes [] :stdout-events []}

             (or sci-missing? (and local-eval (not (:valid? local-eval))))
             (ok-reply (common/bump-diag state :release-intent-preeval-rejected)
                       (cond-> {"ok" false
                                "error" (if sci-missing?
                                          "sci-runtime-not-loaded"
                                          (name (or (:error local-eval) :puzzle-eval-failed)))}
                         (:message local-eval) (assoc "detail" (:message local-eval))))

             :else
             (let [local-payer (when local-escrow (:payer local-escrow))
                   is-payer? (or (= (:pubkey state) local-payer)
                                 (and (some? principal-id) (= principal-id local-payer)))
                   needs-pqc-proof? (and rotated? (not is-puzzle?) (nil? preimage)
                                         (or is-payer? (nil? local-escrow)))
                   final-sig (or raw-sig
                                 (when (and (not is-puzzle?) (not rotated?) (= (:pubkey state) local-payer) (string? d-hash))
                                   (escrow/sign-escrow-release privkey-bytes escrow-id d-hash)))]
               (if (and needs-pqc-proof? (not has-mldsa?))
                 (err-reply state "missing-mldsa65-keypair" :release-intent-missing-mldsa65-keypair)
                 (let [base-payload (cond-> {:type :release-intent :escrow-id escrow-id
                                             :epoch (effective-chain-epoch state) :receipt-id (str "release:" escrow-id)}
                                      eff-bounty-id (assoc :bounty-id eff-bounty-id)
                                      preimage (assoc :preimage preimage)
                                      final-sig (assoc :payer-signature final-sig)
                                      raw-psrc (assoc :puzzle-source raw-psrc)
                                      (some? solution) (assoc :solution solution))
                       release-payload (if (and needs-pqc-proof? has-mldsa?)
                                         (attach-event-principal-proof base-payload opts)
                                         base-payload)
                       envelope (common/wrap-agent-event release-payload (:pubkey state) privkey-bytes)
                       new-state (if local-escrow (assoc-in state [:escrows escrow-id :status] :release-submitted) state)]
                   (ok-reply new-state {"ok" true "escrow_id" escrow-id "intent_id" escrow-id "status" "release-submitted"} [envelope])))))))))))

(defn exec-refund-intent
  "Executes a signed escrow refund-intent command."

  ([state cmd-map privkey-bytes]
   (exec-refund-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "refund-intent")
     (let [principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts)) (some? (:mldsa65-pk-hex opts)))
           escrow-id (cmd-get cmd-map "intent_id" "intent-id" :intent_id :intent-id "escrow_id" "escrow-id" :escrow_id :escrow-id)]
       (if (or (nil? escrow-id) (and (string? escrow-id) (str/blank? escrow-id)))
         (err-reply state "missing-escrow-id")
         (if (and rotated? (not has-mldsa?))
           (err-reply state "missing-mldsa65-keypair" :refund-intent-missing-mldsa65-keypair)
           (let [local-escrow (get-in state [:escrows escrow-id])
                 current-epoch (long (effective-chain-epoch state))
                 expires-epoch (when-let [e (cmd-get local-escrow :expires-epoch "expires-epoch" :expires_epoch "expires_epoch")]
                                 (common/parse-long-safe e nil))
                 self-pk (common/normalize-pubkey-hex (:pubkey state))
                 raw-recv (cmd-get local-escrow :receiver "receiver" :recipient "recipient")
                 receiver (common/normalize-pubkey-hex raw-recv)
                 receiver-voluntary? (or (and (some? self-pk) (= self-pk receiver))
                                         (and (some? principal-id) (= principal-id raw-recv)))]
             (if (and local-escrow (some? expires-epoch) (not receiver-voluntary?) (<= current-epoch expires-epoch))
               (ok-reply state {"ok" false "error" "escrow-not-expired" "escrow_id" escrow-id
                                "intent_id" escrow-id "current_epoch" current-epoch "expires_epoch" expires-epoch})
               (let [base-payload {:type :refund-intent :escrow-id escrow-id
                                   :epoch current-epoch :receipt-id (str "refund:" escrow-id)}
                     refund-payload (if rotated? (attach-event-principal-proof base-payload opts) base-payload)
                     envelope (common/wrap-agent-event refund-payload (:pubkey state) privkey-bytes)
                     new-state (if local-escrow (assoc-in state [:escrows escrow-id :status] :refund-submitted) state)]
                 (ok-reply new-state {"ok" true "escrow_id" escrow-id "intent_id" escrow-id "status" "refund-submitted"} [envelope]))))))))))

(defn exec-escrows
  "Lists tracked escrows, optionally syncing snapshots via `:sync-account-fn` in `opts`."
  ([state]
   (exec-escrows state {} nil))
  ([state cmd-map]
   (exec-escrows state cmd-map nil))
  ([state cmd-map opts]
   (let [raw-snapshots (or (get cmd-map "snapshots") (:snapshots cmd-map)
                           (when-let [s (or (get cmd-map "snapshot") (:snapshot cmd-map))]
                             [s]))
         sync-fn (:sync-account-fn opts)]
     (if (and raw-snapshots (fn? sync-fn))
       (let [sync-res (sync-fn state cmd-map)]
         (if (get-in sync-res [:response "ok"])
           (exec-escrows (:state sync-res) (dissoc cmd-map "snapshots" :snapshots "snapshot" :snapshot) opts)
           sync-res))
       (let [enriched (mapv (fn [[eid esc]]
                              (let [payer (:payer esc)
                                    receiver (:receiver esc)
                                    payer-pname (when payer (common/pubkey->petname state payer))
                                    recv-pname (when receiver (common/pubkey->petname state receiver))
                                    status-str (name (or (:status esc) :locked))]
                                (cond-> (assoc esc
                                               :escrow_id eid
                                               :escrow-id eid
                                               :status status-str)
                                  (:settled-epoch esc) (assoc :settled_epoch (:settled-epoch esc))
                                  (:net-amount esc) (assoc :net_amount (:net-amount esc))
                                  (:refund-reason esc) (assoc :refund_reason (:refund-reason esc))
                                  payer-pname (assoc :payer_petname payer-pname)
                                  recv-pname (assoc :receiver_petname recv-pname))))
                            (vec (:escrows state {})))]
         {:state state
          :response {"ok" true "escrows" enriched}
          :net-envelopes []
          :stdout-events []})))))

(defn exec-submit-vouchers
  "Compacts and submits signed payment vouchers."
  [state cmd-map privkey-bytes]
  (let [raw-vouchers (or (get cmd-map "vouchers")
                         (:vouchers cmd-map)
                         (:vouchers state)
                         [])
        compacted (->> raw-vouchers
                       (keep (fn [raw]
                               (let [ack-map (if (record? raw)
                                               (reduce-kv assoc {} raw)
                                               {:callee (or (get raw "callee") (:callee raw))
                                                :home-node (or (get raw "home_node") (get raw "home-node") (:home-node raw))
                                                :epoch (long (or (get raw "epoch") (:epoch raw) 0))
                                                :offer-hash (or (get raw "offer_hash") (get raw "offer-hash") (:offer-hash raw))
                                                :seq (long (or (get raw "seq") (:seq raw) 0))
                                                :cumulative-debit (long (or (get raw "cumulative_debit") (get raw "cumulative-debit") (:cumulative-debit raw) 0))
                                                :signature (or (get raw "signature") (:signature raw))})
                                     ack (try (rendezvous/map->DeliveryAck ack-map) (catch #?(:clj Exception :cljs :default) _ nil))]
                                 (when (and ack (rendezvous/verify-delivery-ack ack))
                                   ack))))
                       bundle/compact-vouchers)]
    (if (empty? compacted)
      (err-reply state "no-valid-vouchers")
      (ok-reply (assoc state :vouchers [])
                {"ok" true "submitted_count" (count compacted)}
                [(common/wrap-agent-event
                  {:type :submit-vouchers :vouchers (mapv #(reduce-kv assoc {} %) compacted)
                   :epoch (effective-chain-epoch state)}
                  (:pubkey state) privkey-bytes)]))))

(def ^:private default-faucet-spend-dac-cap-ech
  "Confirmed INC-001 faucet Spend-DAC default cap: 1,000,000 ECH."
  1000000)

(def ^:private default-faucet-spend-dac-ttl-epochs
  "Confirmed INC-001 faucet Spend-DAC default expiry: 30 days (720 hourly epochs)."
  720)

(defn- normalize-allowed-ops
  [raw-ops]
  (when (some? raw-ops)
    (let [parsed (if (string? raw-ops)
                   (let [trimmed (str/trim raw-ops)]
                     (if (or (str/starts-with? trimmed "[")
                             (str/starts-with? trimmed "#{"))
                       (common/parse-structured-arg trimmed)
                       (remove str/blank? (map str/trim (str/split trimmed #",")))))
                   raw-ops)]
      (when (coll? parsed)
        (let [kws (into #{}
                        (keep (fn [x]
                                (cond
                                  (keyword? x) x
                                  (and (string? x) (not (str/blank? x)))
                                  (keyword (str/replace (str/trim x) #"^:+" ""))
                                  :else nil)))
                        parsed)]
          (when (seq kws) kws))))))

(defn exec-vault-status
  "D4: Pure `/ctl` handler inspecting local/chartered `bitecho.circles.vault` state
   and exact 7-bucket conservation."
  [state _cmd-map]
  (let [vst (or (:vault-state state) (vault/init-vaults-state {}))
        cons-chk (vault/verify-7-bucket-conservation vst)
        vaults-map (into {}
                         (map (fn [[vid v]]
                                [(str vid)
                                 {"vault_id" (str vid)
                                  "entity_uri" (:entity-uri v)
                                  "custody_bucket" (when-let [b (:custody-bucket v)] (name b))
                                  "balance" (long (or (:balance v) 0))
                                  "status" (when-let [s (:status v)] (name s))
                                  "created_epoch" (long (or (:created-epoch v) 0))}]))
                         (or (:vaults vst) {}))
        vdacs-map (into {}
                        (map (fn [[did d]]
                               [(str did)
                                {"dac_id" (str did)
                                 "vault_id" (:vault-id d)
                                 "holder_pubkey" (:holder-pubkey d)
                                 "max_per_epoch_bps" (long (or (:max-per-epoch-bps d) 0))
                                 "issued_epoch" (long (or (:issued-epoch d) 0))
                                 "expires_epoch" (long (or (:expires-epoch d) 0))
                                 "revoked" (boolean (:revoked? d))}]))
                        (or (:vault-spend-dacs vst) {}))]
    (ok-reply state
              {"ok" true
               "vaults_count" (count vaults-map)
               "vault_spend_dacs_count" (count vdacs-map)
               "root_unallocated" (long (or (:root-unallocated vst) 0))
               "genesis_custody_supply" (long (or (:genesis-custody-supply vst) 0))
               "conservation_ok" (true? (:ok? cons-chk))
               "vaults" vaults-map
               "vault_spend_dacs" vdacs-map})))

(defn- sign-htlc-and-submit
  [state verb base resp privkey-bytes opts]
  (let [pid (or (:principal-id state) (:principal-id opts))
        rot? (and (string? pid) (str/starts-with? pid "echp1"))
        has-dsa? (and (some? (:mldsa65-privkey-bytes opts)) (some? (:mldsa65-pk-hex opts)))]
    (if (and rot? (not has-dsa?))
      (err-reply state "missing-mldsa65-keypair" (keyword (str verb "-missing-mldsa65-keypair")))
      (let [payload (if rot?
                      (attach-event-principal-proof base opts)
                      (assoc base :signature
                             (basalt/bytes->hex
                              (crypto/sign privkey-bytes (fressian/encode-canonical base)))))]
        (ok-reply state resp [(common/wrap-agent-event payload (:pubkey state) privkey-bytes)])))))

(defn- htlc-actor [state opts]
  (let [pid (or (:principal-id state) (:principal-id opts))]
    (if (and (string? pid) (str/starts-with? pid "echp1")) pid (:pubkey state))))

(defn exec-htlc-lock
  "L-C1B-2: Pure `/ctl` handler submitting a signed consensus `:htlc-lock` envelope."
  ([state cmd-map privkey-bytes] (exec-htlc-lock state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "htlc-lock")
     (let [payer-id (htlc-actor state opts)
           hid (cmd-get cmd-map "htlc_id" "htlc-id" :htlc_id :htlc-id)
           raw-r (cmd-get cmd-map "receiver" "recipient" "to" :receiver :recipient :to)
           recv (when (and (string? raw-r) (not (str/blank? raw-r)))
                  (:pubkey (common/resolve-counterparty state raw-r)))
           amt (common/parse-long-safe (cmd-get cmd-map "amount" :amount) 0)
           hl (some-> (cmd-get cmd-map "hashlock" :hashlock) str str/trim str/lower-case)
           tl (common/parse-long-safe (cmd-get cmd-map "timelock_epoch" "timelock-epoch" :timelock_epoch :timelock-epoch "timeout_epoch" "expires_epoch") 0)
           ra (cmd-get cmd-map "asset_id" "asset-id" :asset_id :asset-id)
           asset (if (or (nil? ra) (= "ECHO" (str/upper-case (str/trim (if (keyword? ra) (name ra) (str ra)))))) :ECHO ra)
           role (if-let [r (cmd-get cmd-map "pair_role" "pair-role" :pair_role :pair-role)] (keyword (str r)) :initiator)]
       (cond
         (or (not (string? hid)) (str/blank? hid)) (err-reply state "missing-htlc-id")
         (or (not (string? recv)) (str/blank? recv)) (err-reply state "missing-receiver")
         (not (pos? amt)) (err-reply state "invalid-amount")
         (not (and (string? hl) (boolean (re-matches #"[0-9a-f]{64}" hl)))) (err-reply state "invalid-hashlock")
         (not (pos? tl)) (err-reply state "invalid-timelock-epoch")
         :else
         (sign-htlc-and-submit
          state "htlc-lock"
          {:type :htlc-lock :htlc-id hid :payer payer-id :receiver recv :asset-id asset :amount amt
           :hashlock hl :timelock-epoch tl :pair-role role :epoch (effective-chain-epoch state)
           :receipt-id (str "htlc-lock:" hid)}
          {"ok" true "status" "submitted" "htlc_id" hid "payer" payer-id "receiver" recv
           "amount" amt "hashlock" hl "timelock_epoch" tl}
          privkey-bytes opts))))))

(defn exec-htlc-claim
  "L-C1B-2: Pure `/ctl` handler submitting a signed consensus `:htlc-claim` envelope."
  ([state cmd-map privkey-bytes] (exec-htlc-claim state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "htlc-claim")
     (let [caller (htlc-actor state opts)
           hid (cmd-get cmd-map "htlc_id" "htlc-id" :htlc_id :htlc-id)
           pre (some-> (cmd-get cmd-map "preimage" :preimage "preimage_hex" "preimage-hex") str str/trim str/lower-case)]
       (cond
         (or (not (string? hid)) (str/blank? hid)) (err-reply state "missing-htlc-id")
         (not (and (string? pre) (boolean (re-matches #"[0-9a-f]{64}" pre)))) (err-reply state "invalid-preimage")
         :else
         (sign-htlc-and-submit
          state "htlc-claim"
          {:type :htlc-claim :htlc-id hid :caller caller :preimage pre
           :epoch (effective-chain-epoch state) :receipt-id (str "htlc-claim:" hid)}
          {"ok" true "status" "submitted" "htlc_id" hid "caller" caller}
          privkey-bytes opts))))))

(defn exec-htlc-refund
  "L-C1B-2: Pure `/ctl` handler submitting a consensus `:htlc-refund` envelope."
  ([state cmd-map privkey-bytes] (exec-htlc-refund state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "htlc-refund")
     (let [hid (cmd-get cmd-map "htlc_id" "htlc-id" :htlc_id :htlc-id)]
       (if (or (not (string? hid)) (str/blank? hid))
         (err-reply state "missing-htlc-id")
         (sign-htlc-and-submit
          state "htlc-refund"
          {:type :htlc-refund :htlc-id hid :epoch (effective-chain-epoch state) :receipt-id (str "htlc-refund:" hid)}
          {"ok" true "status" "submitted" "htlc_id" hid}
          privkey-bytes opts))))))

(defn exec-vault-create
  "BIP-038 Gate 3 + Gate G-A (`S-GC-1`): Pure `/ctl` handler creating a persistent consensus vault
   (`:vault-create`). Signs `vault/vault-create-signing-tuple` with ML-DSA-65 `:principal-proof`
   (`:context :tx`) for rotated `echp1...` principals (or classical Ed25519 `:signature` for
   unrotated accounts) and emits a consensus `:vault-create` envelope to validators."
  ([state cmd-map privkey-bytes]
   (exec-vault-create state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [vault-id (cmd-get cmd-map "vault_id" "vault-id" :vault_id :vault-id)
         amount (long (or (common/parse-long-safe (cmd-get cmd-map "amount" :amount "balance" :balance) nil) 0))
         cur-ep (effective-chain-epoch state)
         entity-uri (str (or (cmd-get cmd-map "entity_uri" "entity-uri" :entity_uri :entity-uri)
                             (str "bitecho://vault/" vault-id)))
         raw-bucket (or (cmd-get cmd-map "custody_bucket" "custody-bucket" :custody_bucket :custody-bucket) :ecosystem)
         custody-bucket (if (keyword? raw-bucket) raw-bucket (keyword (str raw-bucket)))
         principal-id (or (:principal-id state) (:principal-id opts))
         rotated? (and (string? principal-id) (str/starts-with? (str/lower-case principal-id) "echp1"))
         has-mldsa? (and (some? (:mldsa65-privkey-bytes opts)) (some? (:mldsa65-pk-hex opts)))
         payer-pk (if rotated?
                    (str/lower-case (str/trim principal-id))
                    (or (:pubkey state) (get-in state [:identity :pubkey])))
         puzzle-hash (or (cmd-get cmd-map "puzzle_hash" "puzzle-hash" :puzzle_hash :puzzle-hash)
                         (crypto/sha256-hex (fressian/utf8->bytes (str "vault:" vault-id ":" payer-pk))))]
     (cond
       (or (not (string? vault-id)) (str/blank? vault-id)) (err-reply state "missing-vault-id")
       (< amount vault/default-min-vault-balance-ech)
       (ok-reply state {"ok" false "error" "vault-below-min-balance" "min_balance" vault/default-min-vault-balance-ech})
       (and rotated? (not has-mldsa?)) (err-reply state "missing-mldsa65-keypair" :vault-create-missing-mldsa65-keypair)
       (and (not rotated?) (nil? privkey-bytes)) (err-reply state "missing-privkey")
       :else
       (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
             tuple (vault/vault-create-signing-tuple
                    {:network-uri network-uri :network-genesis-cid network-genesis-cid
                     :vault-id (str vault-id) :entity-uri entity-uri :custody-bucket custody-bucket
                     :puzzle-hash puzzle-hash :payer payer-pk :balance amount :created-epoch cur-ep})
             pqc-proof (when rotated?
                         (let [pk-raw (:mldsa65-pk-hex opts)
                               pk-bytes (if (string? pk-raw) (basalt/hex->bytes pk-raw) pk-raw)
                               dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                               res (principal/sign-principal-proof
                                    {:signer-alg :mldsa65 :signer-pk pk-bytes
                                     :signer-sk (:mldsa65-privkey-bytes opts) :context :tx}
                                    (crypto/canonical-signing-bytes tuple)
                                    dsa-prov)]
                           (when (:ok? res) (:proof res))))
             sig (when (and (not rotated?) (some? privkey-bytes))
                   (let [raw-sig (crypto/sign-canonical privkey-bytes tuple)]
                     (if (string? raw-sig) raw-sig (basalt/bytes->hex raw-sig))))]
         (if (and rotated? (nil? pqc-proof))
           (err-reply state "vault-create-pqc-sign-failed" :vault-create-pqc-sign-failed)
           (let [payload (cond-> {:type :vault-create :vault-id (str vault-id) :entity-uri entity-uri
                                  :custody-bucket custody-bucket :puzzle-hash puzzle-hash :payer payer-pk
                                  :balance amount :created-epoch cur-ep}
                           pqc-proof (assoc :principal-proof pqc-proof)
                           sig (assoc :signature sig))
                 wrap-pk (or (:pubkey state) payer-pk)]
             (ok-reply state
                       {"ok" true "mode" "consensus-vault" "status" "submitted"
                        "vault_id" (str vault-id) "payer" payer-pk "balance" amount "created_epoch" cur-ep}
                       [(common/wrap-agent-event payload wrap-pk privkey-bytes)]))))))))

(defn exec-spend-dac-issue
  "D4 + BIP-038 Gate 2: Pure `/ctl` handler issuing a Spend-DAC.
   - When `vault_id` is supplied: signs and emits a consensus `:vault-spend-dac-issue`
     envelope (`:mode \"consensus-vault\"`).
   - Otherwise: issues a local off-chain/RPC `bitecho-spend-dac-v1` voucher
     (`:mode \"local-only\"`, `:net-envelopes []`)."
  [state cmd-map privkey-bytes]
  (let [dac-id (cmd-get cmd-map "dac_id" "dac-id" :dac_id :dac-id)
        vault-id (cmd-get cmd-map "vault_id" "vault-id" :vault_id :vault-id)
        raw-holder (cmd-get cmd-map "holder" "holder_pubkey" :holder :holder-pubkey)
        resolved (when raw-holder (common/resolve-counterparty state raw-holder))
        holder-pk (if (and (map? resolved) (:pubkey resolved)) (:pubkey resolved) raw-holder)
        cur-ep (effective-chain-epoch state)
        cap (long (or (common/parse-long-safe (cmd-get cmd-map "cap" :cap "max_amount" "max-amount" :max_amount :max-amount) nil)
                      default-faucet-spend-dac-cap-ech))
        max-bps (long (or (common/parse-long-safe (cmd-get cmd-map "max_per_epoch_bps" "max-per-epoch-bps" :max_per_epoch_bps :max-per-epoch-bps) nil) 500))
        ttl (long (or (common/parse-long-safe (cmd-get cmd-map "ttl_epochs" "ttl-epochs" :ttl_epochs :ttl-epochs) nil)
                      default-faucet-spend-dac-ttl-epochs))
        exp-ep (long (or (common/parse-long-safe (cmd-get cmd-map "expiry_epoch" "expiry-epoch" :expiry_epoch :expiry-epoch "expires_epoch" "expires-epoch" :expires_epoch :expires-epoch) nil)
                         (+ cur-ep ttl)))
        allowed-ops (normalize-allowed-ops (cmd-get cmd-map "allowed_ops" "allowed-ops" :allowed_ops :allowed-ops))]
    (cond
      (or (nil? dac-id) (str/blank? (str dac-id))) (err-reply state "missing-dac-id")
      (or (nil? holder-pk) (str/blank? (str holder-pk))) (err-reply state "missing-holder")

      (and (string? vault-id) (not (str/blank? vault-id)))
      (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
            tuple (vault/dac-issue-signing-tuple
                   {:network-uri network-uri :network-genesis-cid network-genesis-cid
                    :dac-id (str dac-id) :vault-id (str vault-id) :holder-pubkey (str holder-pk)
                    :max-per-epoch-bps max-bps :issued-epoch cur-ep :expires-epoch exp-ep})
            sig-hex (basalt/bytes->hex (crypto/sign-canonical privkey-bytes tuple))
            payload {:type :vault-spend-dac-issue :dac-id (str dac-id) :vault-id (str vault-id)
                     :holder-pubkey (str holder-pk) :max-per-epoch-bps max-bps
                     :issued-epoch cur-ep :expires-epoch exp-ep
                     :signer-pubkey (:pubkey state) :signature sig-hex
                     :receipt-id (str "vdac-issue:" vault-id ":" dac-id)}]
        (ok-reply state
                  {"ok" true "mode" "consensus-vault" "status" "submitted"
                   "dac_id" (str dac-id) "vault_id" (str vault-id) "issuer" (:pubkey state)
                   "holder" (str holder-pk) "max_per_epoch_bps" max-bps
                   "issued_epoch" cur-ep "expires_epoch" exp-ep "revoked" false}
                  [(common/wrap-agent-event payload (:pubkey state) privkey-bytes)]))

      (not (pos? cap)) (err-reply state "invalid-cap")
      (and (some? allowed-ops) (empty? allowed-ops)) (err-reply state "empty-allowed-ops")

      :else
      (let [eff-allowed-ops (if (some? allowed-ops) allowed-ops spend-dac/default-faucet-allowed-ops)
            rec (spend-dac/issue-spend-dac
                 (:pubkey state) privkey-bytes
                 {:dac-id (str dac-id) :holder (str holder-pk) :cap cap
                  :issued-epoch cur-ep :expiry-epoch exp-ep :allowed-ops eff-allowed-ops})]
        (ok-reply (assoc-in state [:spend-dacs (str dac-id)] rec)
                  (cond-> {"ok" true "mode" "local-only" "dac_id" (str dac-id)
                           "issuer" (:issuer rec) "holder" (:holder rec) "cap" (long (:cap rec))
                           "issued_epoch" (long (:issued-epoch rec)) "expiry_epoch" (long (:expiry-epoch rec))
                           "revoked" false}
                    (seq (:allowed-ops rec))
                    (assoc "allowed_ops" (vec (sort (map name (:allowed-ops rec)))))))))))

(defn exec-spend-dac-list
  "D4 + BIP-038 Gate 1: Pure `/ctl` handler listing all 3 DAC schemas cleanly separated:
   - `spend_dacs`: off-chain/RPC `bitecho-spend-dac-v1` vouchers
   - `vault_spend_dacs`: synced on-chain `:vault-spend-dac-*` allowances
   - `anchor_dac`: attached `bitecho-dac-v1` anchor delegation DAC (if any)"
  [state _cmd-map]
  (let [dacs (or (:spend-dacs state) {})
        items (vec (for [[did rec] (sort-by key dacs)]
                     (let [cap (long (or (:cap rec) 0))
                           spent (long (or (:spent rec) 0))]
                       (cond-> {"dac_id" (str did)
                                "issuer" (:issuer rec)
                                "holder" (:holder rec)
                                "cap" cap
                                "spent" spent
                                "remaining" (max 0 (- cap spent))
                                "issued_epoch" (long (or (:issued-epoch rec) 0))
                                "expiry_epoch" (long (or (:expiry-epoch rec) 0))
                                "revoked" (boolean (:revoked? rec))}
                         (seq (:allowed-ops rec))
                         (assoc "allowed_ops" (vec (sort (map name (:allowed-ops rec)))))))))
        vdacs (vec (for [[did d] (sort-by key (or (get-in state [:vault-state :vault-spend-dacs]) {}))]
                     {"dac_id" (str did)
                      "vault_id" (:vault-id d)
                      "holder" (:holder-pubkey d)
                      "max_per_epoch_bps" (long (or (:max-per-epoch-bps d) 0))
                      "issued_epoch" (long (or (:issued-epoch d) 0))
                      "expires_epoch" (long (or (:expires-epoch d) 0))
                      "revoked" (boolean (:revoked? d))}))]
    (ok-reply state
              {"ok" true
               "count" (+ (count items) (count vdacs) (if (:dac state) 1 0))
               "spend_dacs_count" (count items)
               "vault_spend_dacs_count" (count vdacs)
               "spend_dacs" items
               "vault_spend_dacs" vdacs
               "anchor_dac" (:dac state)})))

(defn exec-spend-dac-spend
  "D4 + BIP-038 Gate 2: Pure `/ctl` handler for Spend-DAC spends.
   - When `vault_id` is supplied (or resolved from claimed `:faucet-spend-dacs`):
     signs and emits a consensus `:vault-spend-dac-spend` envelope (`:mode \"consensus-vault\"`).
   - Otherwise: validates and applies local off-chain `bitecho-spend-dac-v1` debit
     (`:mode \"local-only\"`, `:net-envelopes []`)."
  ([state cmd-map privkey-bytes]
   (exec-spend-dac-spend state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [dac-id (cmd-get cmd-map "dac_id" "dac-id" :dac_id :dac-id)
         faucet-rec (when (and (some? dac-id) (not (str/blank? (str dac-id))))
                      (get-in state [:faucet-spend-dacs (str dac-id)]))
         explicit-vault-id (cmd-get cmd-map "vault_id" "vault-id" :vault_id :vault-id)
         has-explicit-vault? (and (string? explicit-vault-id) (not (str/blank? explicit-vault-id)))
         vault-mismatch? (and faucet-rec has-explicit-vault?
                              (string? (:vault-id faucet-rec)) (not (str/blank? (:vault-id faucet-rec)))
                              (not= explicit-vault-id (:vault-id faucet-rec)))
         vault-id (if has-explicit-vault? explicit-vault-id (:vault-id faucet-rec))
         cur-ep (effective-chain-epoch state)
         raw-recip (or (cmd-get cmd-map "recipient" "receiver" "to" :recipient :receiver :to) (:pubkey state))
         resolved (when raw-recip (common/resolve-counterparty state raw-recip))
         recip-pk (if (and (map? resolved) (:pubkey resolved)) (:pubkey resolved) (str raw-recip))
         amount (long (or (common/parse-long-safe (cmd-get cmd-map "amount" :amount) nil) 0))
         holder-priv-hex (cmd-get cmd-map "holder_privkey_hex" "holder-privkey-hex" :holder_privkey_hex :holder-privkey-hex)
         holder-priv (if (and (string? holder-priv-hex) (not (str/blank? holder-priv-hex)))
                       (basalt/hex->bytes holder-priv-hex) privkey-bytes)
         faucet-rem-cap (faucet-spend-dac-remaining-cap faucet-rec)]
     (if (and (string? vault-id) (not (str/blank? vault-id)))
       (cond
         (or (nil? dac-id) (str/blank? (str dac-id))) (err-reply state "missing-dac-id")
         vault-mismatch?
         {:state (common/bump-diag state :faucet-vault-id-mismatch)
          :response {"ok" false "error" "faucet-vault-id-mismatch" "dac_id" (str dac-id)
                     "expected_vault_id" (:vault-id faucet-rec) "provided_vault_id" explicit-vault-id}
          :effects [{:effect :diagnose :type :diagnose :reason :faucet-vault-id-mismatch
                     :dac-id (str dac-id) :expected-vault-id (:vault-id faucet-rec) :provided-vault-id explicit-vault-id}]
          :net-envelopes [] :stdout-events []}
         (not (pos? amount)) (err-reply state "invalid-amount")
         (and (some? faucet-rem-cap) (> amount faucet-rem-cap))
         {:state (common/bump-diag state :spend-dac-cap-exceeded)
          :response {"ok" false "error" "spend-dac-cap-exceeded" "dac_id" (str dac-id)
                     "requested" amount "remaining_cap" faucet-rem-cap}
          :effects [{:effect :diagnose :type :diagnose :reason :spend-dac-cap-exceeded
                     :dac-id (str dac-id) :requested amount :remaining-cap faucet-rem-cap}]
          :net-envelopes [] :stdout-events []}
         :else
         (let [{next-st :state envelope :envelope draw-ep :epoch draw-nonce :nonce}
               (build-faucet-vault-draw
                state {:dac-id (str dac-id) :vault-id (str vault-id) :recip-pk recip-pk :amount amount
                       :nonce (cmd-get cmd-map "nonce" :nonce) :holder-priv holder-priv
                       :privkey-bytes privkey-bytes :opts opts})]
           (ok-reply next-st {"ok" true "mode" "consensus-vault" "status" "submitted"
                              "dac_id" (str dac-id) "vault_id" (str vault-id) "receiver" recip-pk
                              "amount" amount "epoch" draw-ep "nonce" draw-nonce} [envelope])))
       (let [rec (when dac-id (get-in state [:spend-dacs (str dac-id)]))]
         (if-not rec
           (err-reply (common/bump-diag state :spend-dac-spend-rejected) "unknown-spend-dac")
           (let [raw-op (or (cmd-get cmd-map "op" :op) :transfer)
                 op-kw (if (keyword? raw-op) raw-op (keyword (str/replace (str/trim (str raw-op)) #"^:+" "")))
                 burn-fee (long (or (common/parse-long-safe (cmd-get cmd-map "burn_fee" "burn-fee" "burn" :burn-fee :burn) nil) 0))
                 nonce (str (or (cmd-get cmd-map "nonce" :nonce) (str "sdac-" cur-ep "-" amount)))
                 intent (spend-dac/sign-spend-dac-intent
                         holder-priv {:dac-id (str dac-id) :holder (:holder rec) :op op-kw
                                      :recipient recip-pk :amount amount :burn-fee burn-fee :epoch cur-ep :nonce nonce})
                 issuer-pk (:issuer rec)
                 issuer-bal (long (or (get-in state [:account :spendable]) (get-in state [:account :balance]) (:cap rec) 0))
                 res (spend-dac/validate-and-apply-spend-dac-debit
                      {:epoch cur-ep :ledger {issuer-pk {:balance issuer-bal}}
                       :spend-dacs (:spend-dacs state) :used-spend-dac-nonces (or (:used-spend-dac-nonces state) #{})}
                      intent)]
             (if (:ok? res)
               (let [st-after (:state res)
                     upd-rec (get-in st-after [:spend-dacs (str dac-id)])]
                 (ok-reply (assoc state :spend-dacs (:spend-dacs st-after) :used-spend-dac-nonces (:used-spend-dac-nonces st-after))
                           {"ok" true "mode" "local-only" "dac_id" (str dac-id) "op" (name op-kw)
                            "amount" amount "burn_fee" burn-fee "spent" (long (or (:spent upd-rec) 0))
                            "remaining" (max 0 (- (long (or (:cap upd-rec) 0)) (long (or (:spent upd-rec) 0))))}))
               (err-reply (common/bump-diag state :spend-dac-spend-rejected) (name (or (:error res) :spend-dac-rejected)))))))))))

(defn exec-spend-dac-revoke
  "D4 + BIP-038 Gate 2: Pure `/ctl` handler revoking a Spend-DAC fail-closed.
   - When `vault_id` is supplied: signs and emits a consensus `:vault-spend-dac-revoke`
     envelope (`:mode \"consensus-vault\"`).
   - Otherwise: revokes local off-chain `bitecho-spend-dac-v1` (`:mode \"local-only\"`)."
  [state cmd-map privkey-bytes]
  (let [dac-id (cmd-get cmd-map "dac_id" "dac-id" :dac_id :dac-id)
        vault-id (cmd-get cmd-map "vault_id" "vault-id" :vault_id :vault-id)
        cur-ep (effective-chain-epoch state)]
    (cond
      (or (nil? dac-id) (str/blank? (str dac-id))) (err-reply state "missing-dac-id")
      (and (string? vault-id) (not (str/blank? vault-id)))
      (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
            tuple (vault/dac-revoke-signing-tuple {:network-uri network-uri :network-genesis-cid network-genesis-cid
                                                   :dac-id (str dac-id) :vault-id (str vault-id)})
            payload {:type :vault-spend-dac-revoke :dac-id (str dac-id) :vault-id (str vault-id)
                     :signer-pubkey (:pubkey state)
                     :signature (basalt/bytes->hex (crypto/sign-canonical privkey-bytes tuple))
                     :receipt-id (str "vdac-revoke:" vault-id ":" dac-id)}]
        (ok-reply state {"ok" true "mode" "consensus-vault" "status" "submitted"
                         "dac_id" (str dac-id) "vault_id" (str vault-id) "pending_revocation" true}
                  [(common/wrap-agent-event payload (:pubkey state) privkey-bytes)]))
      :else
      (let [res (spend-dac/revoke-spend-dac {:spend-dacs (or (:spend-dacs state) {}) :epoch cur-ep}
                                            (:pubkey state) privkey-bytes (str dac-id) cur-ep)]
        (if (:ok? res)
          (ok-reply (assoc state :spend-dacs (get-in res [:state :spend-dacs]))
                    {"ok" true "mode" "local-only" "dac_id" (str dac-id) "revoked" true})
          (err-reply state (name (or (:error res) :spend-dac-revoke-failed))))))))

(defn- parse-dac-payload-map
  "BIP-038 Gate 1 (#20): Parses an inline JSON or EDN string DAC payload into a map,
   returning `nil` fail-closed on malformed input."
  [raw]
  (cond
    (map? raw) raw
    (string? raw)
    (let [s (str/trim raw)]
      (when-not (str/blank? s)
        (or (try
              (let [parsed #?(:clj (json/read-str s)
                              :cljs (js->clj (js/JSON.parse s)))]
                (when (map? parsed) parsed))
              (catch #?(:clj Exception :cljs :default) _ nil))
            (try
              (let [parsed (edn/read-string s)]
                (when (map? parsed) parsed))
              (catch #?(:clj Exception :cljs :default) _ nil)))))
    :else nil))

(defn exec-dac-attach
  "BIP-038 Gate 1 (#20): Attaches an anchor delegation DAC (`bitecho-dac-v1`).
   Parses inline JSON/EDN strings fail-closed and explicitly rejects `spend-dac`
   schema maps so anchor DACs and Spend-DACs are never conflated."
  [state cmd-map]
  (let [raw-input (or (get cmd-map "dac") (:dac cmd-map) cmd-map)
        parsed-dac (parse-dac-payload-map raw-input)
        raw-type (when (map? parsed-dac)
                   (or (:type parsed-dac) (get parsed-dac "type")))]
    (cond
      (nil? parsed-dac) (err-reply state "malformed-dac")
      (contains? #{:spend-dac "spend-dac" :vault-spend-dac "vault-spend-dac"} raw-type)
      (err-reply state "wrong-dac-schema-use-spend-dac")
      :else
      (let [cur-ep (when (:epoch-initialized? state) (:epoch state))
            res (verify-dac parsed-dac {:expected-agent-pubkey (:pubkey state)
                                        :current-epoch cur-ep
                                        :revoked-dac-ids (:revoked-dacs state)})]
        (if-not (:ok? res)
          (err-reply state (:error res))
          (let [dac (:dac res)]
            (ok-reply (assoc state :dac dac)
                      {"ok" true "dac_id" (:dac-id res) "anchor_pubkey" (:anchor-pubkey res)
                       "agent_pubkey" (:agent-pubkey res)
                       "expires_epoch" (long (or (:expires-epoch dac) (get dac "expires_epoch") 0))})))))))

(defn exec-dac-revoke
  "Validates and records a signed DAC revocation."
  [state cmd-map]
  (let [raw-input (or (get cmd-map "revocation") (:revocation cmd-map) cmd-map)
        raw-rev (or (parse-dac-payload-map raw-input) raw-input)
        rev-map (when (map? raw-rev) (normalize-wire-map raw-rev))
        rev-anchor (or (:anchor-pubkey rev-map) (get rev-map "anchor_pubkey") (get rev-map "anchor-pubkey"))
        attached-dac (:dac state)
        attached-id (or (:dac-id attached-dac) (get attached-dac "dac_id") (get attached-dac "dac-id"))
        attached-anchor (or (:anchor-pubkey attached-dac) (get attached-dac "anchor_pubkey") (get attached-dac "anchor-pubkey"))
        trusted-anchors (:trusted-dac-anchors state)
        dac-id (:dac-id rev-map)
        anchor-matches-attached? (or (nil? attached-dac)
                                     (not= attached-id dac-id)
                                     (nil? attached-anchor)
                                     (principal/principal-equal? rev-anchor attached-anchor))
        anchor-trusted? (or (empty? trusted-anchors)
                            (boolean (some #(principal/principal-equal? rev-anchor %) trusted-anchors)))]
    (cond
      (not (and (map? raw-rev) (verify-dac-revocation raw-rev))) (err-reply state "invalid-dac-revocation")
      (not (and anchor-matches-attached? anchor-trusted?)) (err-reply state "unauthorized-dac-revocation")
      :else
      (let [new-revoked (conj (set (or (:revoked-dacs state) #{})) dac-id)
            cleared-dac? (= attached-id dac-id)
            new-state (cond-> (assoc state :revoked-dacs new-revoked)
                        cleared-dac? (assoc :dac nil))]
        (ok-reply new-state {"ok" true "revoked" true "dac_id" dac-id})))))

(defn handle-wire-transfer
  "Verifies and credits an inbound wire transfer, rejecting cross-network replay."
  [state msg]
  (let [raw-tf (or (:transfer msg) (get msg "transfer"))
        tf-net-uri (when (map? raw-tf)
                     (or (:network-uri raw-tf)
                         (get raw-tf "network-uri")
                         (get raw-tf "network_uri")))
        tf (when (map? raw-tf)
             (cond-> {:sender (common/normalize-pubkey-hex (str (or (:sender raw-tf) (get raw-tf "sender") "")))
                      :receiver (common/normalize-pubkey-hex (str (or (:receiver raw-tf) (get raw-tf "receiver") "")))
                      :amount (long (or (:amount raw-tf) (get raw-tf "amount") 0))
                      :seq (long (or (:seq raw-tf) (get raw-tf "seq") 0))
                      :deps (vec (or (:deps raw-tf) (get raw-tf "deps") []))
                      :signature (or (:signature raw-tf) (get raw-tf "signature"))}
               (and (string? tf-net-uri) (not (str/blank? tf-net-uri)))
               (assoc :network-uri (str/trim tf-net-uri))))
        expected-net-uri (or (:network-uri state)
                             (config/resolve-network-uri (:bootstrap state))
                             (when (contains? (set (vals config/network-uris)) (str (:subnet-id state)))
                               (str (:subnet-id state)))
                             "devnet.bitecho.org")
        strict-net? (or (= expected-net-uri "mainnet.bitecho.org")
                        (= (:network state) :mainnet)
                        (= (get-in state [:bootstrap :network]) :mainnet))
        replay? (and (map? tf)
                     (or (and (string? (:network-uri tf))
                              (not (str/blank? (:network-uri tf)))
                              (not= (:network-uri tf) expected-net-uri))
                         (and strict-net?
                              (or (not (string? (:network-uri tf)))
                                  (str/blank? (:network-uri tf))))))
        my-pub (common/normalize-pubkey-hex (str (or (:pubkey state) "")))
        for-me? (and (map? tf) (not (str/blank? my-pub)) (= (:receiver tf) my-pub))
        valid-sig? (boolean
                    (when (and for-me? (not replay?) (pos? (:amount tf)))
                      (try
                        (let [sender-bytes (basalt/hex->bytes (:sender tf))
                              unsigned-tf (into (sorted-map) (fressian/strip-untrusted-crypto-tags (dissoc tf :signature)))
                              sig-raw (:signature tf)
                              sig-bytes (cond
                                          (fressian/bytes? sig-raw) sig-raw
                                          (string? sig-raw) (basalt/hex->bytes sig-raw)
                                          (coll? sig-raw) #?(:clj (byte-array (map byte sig-raw))
                                                             :cljs (js/Uint8Array. (clj->js sig-raw)))
                                          :else nil)]
                          (and sender-bytes sig-bytes
                               (crypto/verify-canonical sender-bytes unsigned-tf sig-bytes)))
                        (catch #?(:clj Exception :cljs :default) _ false))))]
    (cond
      replay?
      {:state (common/bump-diag state :network-replay-rejected)
       :net-envelopes []
       :stdout-events [{"event" "diagnostic"
                        "reason" "network-replay-rejected"
                        "expected_network_uri" expected-net-uri
                        "actual_network_uri" (:network-uri tf)}]}

      (not for-me?)
      {:state state :net-envelopes [] :stdout-events []}

      (not valid-sig?)
      {:state (common/bump-diag state :invalid-transfer-dropped)
       :net-envelopes []
       :stdout-events [{"event" "diagnostic" "reason" "invalid-transfer-signature"}]}

      :else
      (let [tx-id (account/transfer-hash tf)
            credited? (contains? (set (or (:credited-tx-ids state) #{})) tx-id)]
        (if credited?
          {:state state :net-envelopes [] :stdout-events []}
          (let [amt (:amount tf)
                evt {"event" "transfer-received"
                     "tx_id" tx-id
                     "from" (:sender tf)
                     "to" (:receiver tf)
                     "amount" amt
                     "seq" (:seq tf)}
                inbox-entry {:type "transfer-received"
                             :tx-id tx-id
                             :from (:sender tf)
                             :amount amt
                             :seq (:seq tf)
                             :message (str "Received " amt " ECH transfer from " (:sender tf))}]
            {:state (-> state
                        (update :credited-tx-ids (fn [s] (conj (set (or s #{})) tx-id)))
                        (update-in [:account :balance] (fn [b] (+ (long (or b 0)) amt)))
                        (update-in [:account :spendable] (fn [s] (+ (long (or s 0)) amt)))
                        (update :inbox (fn [ib] (conj (vec (or ib [])) inbox-entry))))
             :net-envelopes []
             :stdout-events [evt]}))))))

(defn revoke-agent-dac
  "Emergency revocation of a supervised agent's DAC.
   Immediately updates status to :revoked, constructs signed DAC revocation,
   records revocation in state, and returns [new-state effects].
   Only emits :broadcast-dac-revocation effect if signed revocation was constructed."
  [state agent-id & [reason]]
  (let [agent (get-in state [:supervised-agents agent-id])]
    (if-not agent
      [state [{:effect :diagnose :reason :agent-not-found :agent-id agent-id}]]
      (let [rev-reason (or reason "emergency-human-anchor-revocation")
            dac (:dac agent)
            dac-id (:dac-id dac)
            anchor-priv (:privkey-bytes state)
            anchor-pub (:anchor-pubkey state)
            agent-pub (:hot-pubkey agent)
            revocation (when (and anchor-priv anchor-pub agent-pub dac-id)
                         (create-dac-revocation
                          anchor-priv
                          {:anchor-pubkey anchor-pub
                           :agent-pubkey agent-pub
                           :dac-id dac-id
                           :revoked-epoch (or (:epoch state) 0)}))
            new-state (cond-> (assoc-in state [:supervised-agents agent-id :status] :revoked)
                        revocation (assoc-in [:supervised-agents agent-id :revocation] revocation)
                        revocation (update :revoked-dacs (fnil conj #{}) (or (:dac-id revocation) revocation)))
            effects (cond-> [{:effect :diagnose
                              :reason :supervised-agent-dac-revoked
                              :agent-id agent-id
                              :dac-id dac-id
                              :revocation-reason rev-reason}]
                      revocation (conj {:effect :broadcast-dac-revocation
                                        :agent-id agent-id
                                        :dac-id dac-id
                                        :revocation revocation}))]
        [new-state effects]))))

;; =============================================================================
;; Mounted Kernel Adapter (`[:durable :hub/economy]`)
;; =============================================================================

(defn- diag-delta-effects
  "Diffs numeric `:diagnostics` counters between `prev-slice` and `next-slice` into
   canonical `:fx/diagnose` effects, subtracting frequencies already emitted in `lifted-fx`
   so failures never double-count (`BIP-059-S6-1 r2` M1 template)."
  [prev-slice next-slice lifted-fx]
  (let [prev-d (or (:diagnostics prev-slice) {})
        next-d (or (:diagnostics next-slice) {})
        lifted-counts (frequencies (keep (fn [e] (when (= :fx/diagnose (:fx/type e)) (:code e))) lifted-fx))]
    (reduce-kv
     (fn [acc k v]
       (if (number? v)
         (let [delta (- (long v) (long (or (get prev-d k) 0)))
               already (long (get lifted-counts k 0))
               extra (- delta already)]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose :code k :source :hub/economy}))
             acc))
         acc))
     []
     next-d)))

(defn- lift-hub-result
  ([prev-slice res]
   (lift-hub-result prev-slice res nil))
  ([prev-slice res privkey-bytes]
   (let [next-slice (or (:state res) prev-slice)
         safe-res (if (map? res)
                    (-> res
                        (dissoc :privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
                                :mldsa65-privkey-bytes :mldsa65_privkey_bytes
                                "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
                                :private-key :private_key "private-key" "private_key"
                                :privkey "privkey" :ephemeral-priv :ephemeral_priv
                                "ephemeral-priv" "ephemeral_priv")
                        (cond-> (contains? res :response)
                          (update :response #(common/strip-secret-keys % privkey-bytes)))
                        (cond-> (contains? res :effects)
                          (update :effects #(common/strip-secret-keys % privkey-bytes)))
                        (cond-> (contains? res :net-envelopes)
                          (update :net-envelopes #(common/strip-secret-keys % privkey-bytes)))
                        (cond-> (contains? res :stdout-events)
                          (update :stdout-events #(common/strip-secret-keys % privkey-bytes))))
                    res)
         [_ lifted-fx] (fx/lift-light-result safe-res)
         extra-diag (diag-delta-effects prev-slice next-slice lifted-fx)]
     [next-slice (mapv #(common/strip-secret-keys % privkey-bytes) (into (vec lifted-fx) extra-diag))])))

(defn- dispatch-economy-hub
  [slice event]
  (let [st (or slice {})
        action (:action event)
        cmd (or (:cmd event) {})
        opts (or (:opts event) {})
        sk (:privkey-bytes event)]
    (case action
      :exec-transfer
      (lift-hub-result st (exec-transfer st cmd sk opts) sk)

      :exec-settle-intent
      (lift-hub-result st (exec-settle-intent st cmd sk opts) sk)

      :exec-lock-intent
      (lift-hub-result st (exec-lock-intent st cmd sk opts) sk)

      :exec-release-intent
      (lift-hub-result st (exec-release-intent st cmd sk opts) sk)

      :exec-refund-intent
      (lift-hub-result st (exec-refund-intent st cmd sk opts) sk)

      :exec-escrows
      (lift-hub-result st (exec-escrows st cmd opts) sk)

      :exec-submit-vouchers
      (lift-hub-result st (exec-submit-vouchers st cmd sk) sk)

      :exec-vault-status
      (lift-hub-result st (exec-vault-status st cmd) sk)

      :exec-vault-create
      (lift-hub-result st (exec-vault-create st cmd sk opts) sk)

      :exec-htlc-lock
      (lift-hub-result st (exec-htlc-lock st cmd sk opts) sk)

      :exec-htlc-claim
      (lift-hub-result st (exec-htlc-claim st cmd sk opts) sk)

      :exec-htlc-refund
      (lift-hub-result st (exec-htlc-refund st cmd sk opts) sk)

      :exec-spend-dac-issue
      (lift-hub-result st (exec-spend-dac-issue st cmd sk) sk)

      :exec-spend-dac-list
      (lift-hub-result st (exec-spend-dac-list st cmd) sk)

      :exec-spend-dac-spend
      (lift-hub-result st (exec-spend-dac-spend st cmd sk opts) sk)

      :exec-spend-dac-revoke
      (lift-hub-result st (exec-spend-dac-revoke st cmd sk) sk)

      :exec-dac-attach
      (lift-hub-result st (exec-dac-attach st cmd) sk)

      :exec-dac-revoke
      (lift-hub-result st (exec-dac-revoke st cmd) sk)

      :handle-wire-transfer
      (lift-hub-result st (handle-wire-transfer st (or (:msg event) {})) sk)

      [st [{:fx/type :fx/diagnose
            :code :unknown-economy-hub-op
            :action action}]])))

(def mount-economy-hub
  "Kernel-mounted pure Economy Hub lens over `[:durable :hub/economy]`."
  (fx/mount [:durable :hub/economy] dispatch-economy-hub))
