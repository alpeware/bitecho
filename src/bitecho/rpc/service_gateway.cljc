(ns bitecho.rpc.service-gateway
  "BIP-057 Phase 1a: Pure Sans-IO Unified Paid RPC Service Gateway (`Rule 2`, `Rule 4`, `Rule 5`).
   - Zero atoms, zero I/O, zero static `sci.core`/`edamame` requires (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`).
   - Dependency direction strictly `plugin_rpc -> service-gateway` (never reverse).
   - Implements:
     * Canonical Fressian hashing (`canonical-payload-sha256`, `compute-local-service-spec-hash`,
       `compute-quote-hash`, `compute-receipt-id`) — never `pr-str`.
     * Dual-signed settlement receipts (`:caller-auth` binding `[req-id payload-sha256]` + `:provider-sig`)
       with `BIP-049` `min-burn-floor-bps = 2500` (`physics/receipt/split-rollup-charge`) on `:escrow`.
     * Faucet Spend-DAC `:escrow` block (`:rpc-faucet-escrow-forbidden`) and deferred `:transfer`
       fail-closed (`:rpc-settlement-mode-unsupported`).
     * Two-phase `:reserve -> :commit / :release` reducer `(transition-gateway state event)` with
       `<= 1` active reserve per `BIP-049` HWM channel, `<= 2` per `(sender, service-id)` for `:burn`,
       per-service reserve TTL, queue-promotion liveness re-check, lifecycle `:release-service-reserves`,
       and late/stale-generation response suppression (`:rpc-late-commit-dropped`).
     * 3-table WAL replay (`:channel-hwm`, `:active-reserves`, `:committed-receipts` pinning unclaimed
       `:escrow`), boot-time active reserve sweep, torn-tail truncation vs interior-corruption halt,
       and escrow refund guard (`can-refund-escrow?`)."
  (:require
   [bitecho.core.storage :as core-storage]
   [bitecho.crypto :as crypto]
   [bitecho.crypto.pqc :as pqc]
   [bitecho.crypto.principal :as principal]
   [bitecho.economy.cell-shadow :as cell-shadow]
   [bitecho.fressian :as fressian]
   [bitecho.physics.receipt :as receipt]
   [bitecho.rpc.registry :as registry]
   [bitecho.transport.rpc :as rpc]
   [clojure.edn :as edn]
   [clojure.string :as str]))

(def quote-schema
  "Canonical schema keyword for `BIP-057` RPC quotes."
  :bitecho.rpc.quote/v1)
(def settlement-receipt-schema
  "Canonical schema keyword for dual-signed `BIP-057` settlement receipts."
  :bitecho.rpc.settlement-receipt/v1)

(def max-safe-integer
  "JS/CLJS safe integer ceiling (`2^53 - 1`)."
  receipt/max-safe-integer)
(def min-burn-floor-bps
  "Hard protocol burn floor (`2500 bps` = 25%) for `:escrow` settlements."
  receipt/min-burn-floor-bps)
(def default-committed-ring-cap
  "Default FIFO ring capacity for cached committed receipts (excluding pinned unclaimed `:escrow`)."
  2048)
(def default-active-reserve-cap
  "Default hard cap on total concurrent `:active-reserves` before fail-closed `:rpc-reserve-table-full`."
  256)
(def default-max-pinned-escrows
  "Default hard cap on simultaneously pinned unclaimed `:escrow` receipts (`BIP-059 S4 H5`)."
  512)
(def default-replay-window-epochs
  "Default replay-window buffer past `:claim-deadline-epoch` before auto-unpinning escrows (`Axiom 2847 M1`)."
  64)
(def default-max-burn-reserves-per-caller
  "Default max concurrent `:burn` reserves per `(sender, service-id)`."
  2)
(def max-hwm-reserves-per-channel
  "Strict `<= 1` concurrent reserve limit per `BIP-049` HWM channel (`Lumen #1` / `Prism M3`)."
  1)
(def default-reserve-ttl-ms
  "Default reserve TTL (`60s >= 9 * 5s + 15s`), overridable per service."
  60000)
(def default-wal-compaction-records
  "Default WAL compaction trigger in records (`Prism L2`)."
  8192)
(def default-wal-compaction-bytes
  "Default WAL compaction trigger in bytes (`4 MiB`, `Prism L2`)."
  (* 4 1024 1024))

(def supported-settlement-modes
  "Active Phase 1–2 settlement modes (`:transfer` deferred fail-closed)."
  #{:burn :escrow})
(def supported-pricing-models
  "Supported RPC pricing models (`:escrow` Phase 1 constrained to `:flat`)."
  #{:flat :fuel-ceiling})

(defn- diag
  [reason extra]
  (merge {:effect :diagnose :type :diagnose :reason reason} extra))

(defn- bump-gw-diag
  [state reason]
  (assoc state :diagnostics (update (or (:diagnostics state) {}) reason (fnil inc 0))))

(defn- fail-ev
  [state reason extra]
  [(bump-gw-diag state reason)
   [(diag reason extra)]])

(defn- norm-cid64
  [v]
  (when (some? v)
    (let [s (str/lower-case (str/trim (str v)))]
      (when (re-matches #"[0-9a-f]{64}" s) s))))

(defn- norm-str
  [v]
  (when (some? v)
    (let [s (str/trim (str v))]
      (when-not (str/blank? s) s))))

(defn safe-ech-int?
  "True iff `x` is a non-negative integer within `[0, max-safe-integer]`."
  [x]
  (receipt/safe-nat-int? x))

(defn safe-pos-seq?
  "True iff `x` is a positive integer within `[1, max-safe-integer]`."
  [x]
  (boolean (and (integer? x) (>= x 1) (<= x max-safe-integer))))

(defn canonical-payload-sha256
  "Canonical SHA-256 hex digest of `payload` unified onto `registry/canonical-payload-sha256`
   (BIP-059 S5-1a cross-version replay conservation; never `pr-str`)."
  [payload]
  (registry/canonical-payload-sha256 payload))

(defn compute-local-service-spec-hash
  "BIP-057 §4.2 (`Axiom L1`): Canonical Phase 1 `local-service-spec-hash`."
  [{:keys [service-id version manifest-cid ops settlement-mode recipient-principal]}]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-local-spec-v1"
     {:service-id (str service-id)
      :version (long (or version 1))
      :manifest-cid (norm-cid64 manifest-cid)
      :ops (vec (sort (map str (or ops []))))
      :settlement-mode settlement-mode
      :recipient-principal (rpc/canonical-principal-str recipient-principal)}])))

(defn make-quote
  "Constructs a canonical `bitecho.rpc.quote/v1` map."
  [{:keys [service-id op manifest-cid descriptor-hash pricing-model max-price-ech
           settlement-mode recipient-principal quoted-epoch quote-expires-epoch]}]
  {:schema quote-schema
   :service-id (str service-id)
   :op op
   :manifest-cid (norm-cid64 manifest-cid)
   :descriptor-hash (norm-cid64 descriptor-hash)
   :pricing-model (or pricing-model :flat)
   :max-price-ech (long (or max-price-ech 0))
   :settlement-mode settlement-mode
   :recipient-principal (when recipient-principal (rpc/canonical-principal-str recipient-principal))
   :quoted-epoch (long (or quoted-epoch 0))
   :quote-expires-epoch (long (or quote-expires-epoch 0))})

(defn compute-quote-hash
  "Canonical SHA-256 hex digest of a `bitecho.rpc.quote/v1` map."
  [quote-map]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-quote-v1" (make-quote quote-map)])))

(defn canonical-caller-auth-payload
  "Canonical signing payload for `:caller-auth` binding `[req-id payload-sha256]` (`Axiom M1`)."
  [{:keys [channel-id holder recipient-principal settlement-mode max-price-ech seq quote-hash req-id payload-sha256]}]
  ["bitecho-rpc-caller-auth-v1"
   {:channel-id (str channel-id)
    :holder (rpc/canonical-principal-str holder)
    :recipient-principal (when recipient-principal (rpc/canonical-principal-str recipient-principal))
    :settlement-mode settlement-mode
    :max-price-ech (long (or max-price-ech 0))
    :seq (long (or seq 0))
    :quote-hash (norm-cid64 quote-hash)
    :req-id (str req-id)
    :payload-sha256 (norm-cid64 payload-sha256)}])

(def ^:private principal-proof-context
  "Domain-separated principal proof context for BIP-057 caller-auth and settlement receipts."
  :tx)

(defn- principals-match?
  [a b rotation-registry]
  (cond
    (and (nil? a) (nil? b)) true
    (or (nil? a) (nil? b)) false
    (principal/principal-equal? a b rotation-registry) true
    :else (= (rpc/canonical-principal-str a) (rpc/canonical-principal-str b))))

(defn- sign-principal-proof-for-gateway
  [signer msg]
  (let [dsa-prov (or (:dsa-provider signer) (pqc/default-mldsa65-provider))]
    (if (= :multisig-mldsa65 (:signer-alg signer))
      (let [mps (or (:member-proofs signer)
                    (mapv (fn [ms]
                            (:proof (principal/sign-principal-proof
                                     (assoc ms :context principal-proof-context)
                                     msg
                                     dsa-prov)))
                          (:member-signers signer)))]
        {:principal-id (:principal-id signer)
         :signer-alg :multisig-mldsa65
         :multisig-descriptor (:multisig-descriptor signer)
         :member-proofs mps
         :context principal-proof-context})
      (:proof (principal/sign-principal-proof
               (assoc signer :context principal-proof-context)
               msg
               dsa-prov)))))

(defn- verify-gateway-principal-proof
  [proof expected-principal msg {:keys [rotation-registry require-pqc-identity?]}]
  (cond
    (not (map? proof))
    {:ok? false :error :invalid-principal-proof}

    (and (true? require-pqc-identity?)
         (not (principal/pqc-signer-alg? (:signer-alg proof))))
    {:ok? false :error :rpc-pqc-identity-required}

    :else
    (let [proof-pid (or (:principal-id proof) expected-principal)]
      (if-not (principals-match? proof-pid expected-principal rotation-registry)
        {:ok? false :error :principal-mismatch}
        (principal/verify-principal-proof
         proof-pid msg proof (pqc/default-mldsa65-provider)
         {:context principal-proof-context
          :allow-v0? (not (true? require-pqc-identity?))})))))

(defn sign-caller-auth
  "Signs a caller payment authorization (`:caller-auth`) over canonical Fressian bytes.
   Accepts a PQC/principal signer map (`0x03` `:mldsa65`, `0x04` `:multisig-mldsa65`,
   `:hybrid-ed25519-mldsa65`, or `:ed25519` -> `:principal-proof` under `:tx` context),
   a 1-arg signer fn, or raw Ed25519 private key bytes."
  [signer-or-privkey auth-map]
  (let [canonical-map (second (canonical-caller-auth-payload auth-map))
        msg (fressian/encode-canonical (canonical-caller-auth-payload canonical-map))
        holder-str (str (:holder auth-map))]
    (cond
      (map? signer-or-privkey)
      (assoc canonical-map
             :principal-proof (sign-principal-proof-for-gateway signer-or-privkey msg)
             :holder-pubkey holder-str)

      (fn? signer-or-privkey)
      (let [v (signer-or-privkey msg)]
        (if (map? v)
          (assoc canonical-map :principal-proof v :holder-pubkey holder-str)
          (assoc canonical-map
                 :sig (if (string? v) v (fressian/bytes->hex v))
                 :holder-pubkey holder-str)))

      :else
      (let [sig-hex (fressian/bytes->hex (crypto/sign signer-or-privkey msg))]
        (assoc canonical-map :sig sig-hex :holder-pubkey holder-str)))))

(defn- hex->pk-bytes
  [pk-str]
  (when (string? pk-str)
    (let [s (str/lower-case (str/trim pk-str))]
      (when (and (even? (count s)) (re-matches #"[0-9a-f]+" s))
        (try (fressian/hex->bytes s)
             (catch #?(:clj Throwable :cljs :default) _ nil))))))

(defn verify-caller-auth
  "Verifies a caller-signed `:caller-auth` against expected request/quote/payload fields (`Axiom M1`).
   Supports PQC `0x03`/`0x04` `echp1...` callers via `:principal-proof` (`:tx` context) and
   `:rotation-registry` equivalence; preserves Ed25519 compatibility unless `:require-pqc-identity?` is true."
  [caller-auth {:keys [channel-id holder recipient-principal settlement-mode max-price-ech
                       quote-hash req-id payload-sha256 rotation-registry require-pqc-identity?]}]
  (if-not (map? caller-auth)
    {:ok? false :error :rpc-caller-auth-missing}
    (let [pproof (:principal-proof caller-auth)
          has-proof? (map? pproof)
          sig-hex (:sig caller-auth)
          pk-hex (or (:holder-pubkey caller-auth) (:holder caller-auth))
          pk-bytes (when-not has-proof? (hex->pk-bytes pk-hex))
          sig-bytes (when-not has-proof? (hex->pk-bytes sig-hex))
          auth-seq (:seq caller-auth)
          auth-max (:max-price-ech caller-auth)]
      (cond
        (and (not has-proof?) (not (and pk-bytes sig-bytes)))
        {:ok? false :error :rpc-caller-auth-invalid}

        (not (safe-pos-seq? auth-seq))
        {:ok? false :error :rpc-caller-auth-invalid-seq}

        (not (safe-ech-int? auth-max))
        {:ok? false :error :rpc-caller-auth-invalid-price}

        (or (not= (str (:channel-id caller-auth)) (str channel-id))
            (not (principals-match? (:holder caller-auth) holder rotation-registry))
            (and (not has-proof?) (not (principals-match? pk-hex holder rotation-registry)))
            (not (principals-match? (:recipient-principal caller-auth) recipient-principal rotation-registry))
            (not= (:settlement-mode caller-auth) settlement-mode)
            (not= (long auth-max) (long max-price-ech))
            (not= (norm-cid64 (:quote-hash caller-auth)) (norm-cid64 quote-hash))
            (not= (str (:req-id caller-auth)) (str req-id))
            (not= (norm-cid64 (:payload-sha256 caller-auth)) (norm-cid64 payload-sha256)))
        {:ok? false :error :rpc-caller-auth-mismatch}

        has-proof?
        (let [msg (fressian/encode-canonical (canonical-caller-auth-payload caller-auth))
              vres (verify-gateway-principal-proof
                    pproof holder msg
                    {:rotation-registry rotation-registry
                     :require-pqc-identity? require-pqc-identity?})]
          (cond
            (:ok? vres) {:ok? true :seq (long auth-seq) :max-price-ech (long auth-max)}
            (= :rpc-pqc-identity-required (:error vres)) {:ok? false :error :rpc-pqc-identity-required}
            :else {:ok? false :error :rpc-caller-auth-invalid-sig}))

        (true? require-pqc-identity?)
        {:ok? false :error :rpc-pqc-identity-required}

        :else
        (let [msg (fressian/encode-canonical (canonical-caller-auth-payload caller-auth))
              ok? (try (boolean (crypto/verify pk-bytes msg sig-bytes))
                       (catch #?(:clj Throwable :cljs :default) _ false))]
          (if ok?
            {:ok? true :seq (long auth-seq) :max-price-ech (long auth-max)}
            {:ok? false :error :rpc-caller-auth-invalid-sig}))))))

(defn compute-receipt-id
  "BIP-057 §4.4 (`Twin A L2`): Provider-scoped canonical `:receipt-id`."
  [{:keys [provider-principal sender service-id op req-id dac-id voucher-nonce]}]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-receipt-id-v1"
     (rpc/canonical-principal-str provider-principal)
     (rpc/canonical-principal-str sender)
     (str service-id)
     (str op)
     (str req-id)
     (str dac-id)
     (str voucher-nonce)])))

(defn- settlement-receipt-signing-body
  [receipt]
  (dissoc receipt :provider-sig :provider-principal-proof))

(defn sign-settlement-receipt
  "Signs a `bitecho.rpc.settlement-receipt/v1` body with a transient provider signer
   (1-arg `(fn [msg-bytes] -> proof-map | sig-bytes | sig-hex)`, PQC/principal signer map,
   or raw Ed25519 private key bytes). Attaches `:provider-principal-proof` for principal proofs
   or `:provider-sig` hex for classical Ed25519.
   BIP-059 S0: never reads private key material from reducer state."
  [provider-signer-or-privkey receipt-body]
  (let [body (assoc receipt-body :schema settlement-receipt-schema)
        msg (fressian/encode-canonical ["bitecho-rpc-settlement-receipt-v1" (settlement-receipt-signing-body body)])
        sig-val (cond
                  (fn? provider-signer-or-privkey) (provider-signer-or-privkey msg)
                  (map? provider-signer-or-privkey) (sign-principal-proof-for-gateway provider-signer-or-privkey msg)
                  (some? provider-signer-or-privkey) (crypto/sign provider-signer-or-privkey msg)
                  :else nil)]
    (if (map? sig-val)
      (assoc body :provider-principal-proof sig-val)
      (let [sig-hex (when (some? sig-val)
                      (if (string? sig-val) sig-val (fressian/bytes->hex sig-val)))]
        (assoc body :provider-sig sig-hex)))))

(defn verify-settlement-receipt
  "Verifies a dual-signed `bitecho.rpc.settlement-receipt/v1`:
   - Both `:caller-auth` AND `:provider-sig` / `:provider-principal-proof` must verify cryptographically (`Twin A H2`).
   - Canonical `:provider-principal == provider-pubkey` (with `:rotation-registry`) and recomputed `:receipt-id == compute-receipt-id` (`Lumen M3`).
   - `actual-charge-ech <= quoted-ceiling-ech <= MAX_SAFE_INTEGER`.
   - For `:escrow`, enforces overflow-safe `quot`/`rem` `burn-ech >= ceil(actual * 2500 / 10000)` and exact conservation (`Lumen H1`).
   - For `:burn`, enforces `burn-ech == actual` and `provider-credit-ech == 0` (`Lumen M3`)."
  [receipt {:keys [provider-pubkey rotation-registry require-pqc-identity?]}]
  (if-not (map? receipt)
    {:ok? false :error :invalid-receipt}
    (let [prov-proof (:provider-principal-proof receipt)
          has-prov-proof? (map? prov-proof)
          pk-bytes (when-not has-prov-proof? (hex->pk-bytes provider-pubkey))
          sig-bytes (when-not has-prov-proof? (hex->pk-bytes (:provider-sig receipt)))
          actual (:actual-charge-ech receipt)
          ceiling (:quoted-ceiling-ech receipt)
          burn-ech (:burn-ech receipt)
          credit-ech (:provider-credit-ech receipt)
          mode (:settlement-mode receipt)]
      (cond
        (not= settlement-receipt-schema (:schema receipt))
        {:ok? false :error :invalid-receipt-schema}

        (and (not has-prov-proof?) (not (and pk-bytes sig-bytes)))
        {:ok? false :error :invalid-provider-sig}

        (not (principals-match? (:provider-principal receipt) provider-pubkey rotation-registry))
        {:ok? false :error :provider-principal-mismatch}

        (not= (:receipt-id receipt) (compute-receipt-id receipt))
        {:ok? false :error :receipt-id-mismatch}

        (not (and (safe-ech-int? actual) (safe-ech-int? ceiling) (<= actual ceiling)))
        {:ok? false :error :invalid-charge-amount}

        (not (and (safe-ech-int? burn-ech) (safe-ech-int? credit-ech)))
        {:ok? false :error :invalid-split-amounts}

        (and (= :burn mode)
             (or (not= (long burn-ech) (long actual))
                 (not= (long credit-ech) 0)))
        {:ok? false :error :invalid-burn-split}

        (and (= :escrow mode)
             (let [q (quot (long actual) receipt/bps-denominator)
                   r (rem (long actual) receipt/bps-denominator)
                   min-burn (+ (* q min-burn-floor-bps)
                               (quot (+ (* r min-burn-floor-bps) (dec receipt/bps-denominator))
                                     receipt/bps-denominator))]
               (or (< (long burn-ech) min-burn)
                   (not= (+ (long burn-ech) (long credit-ech)) (long actual)))))
        {:ok? false :error :burn-floor-violated}

        :else
        (let [ca-res (verify-caller-auth
                      (:caller-auth receipt)
                      {:channel-id (:dac-id receipt)
                       :holder (:sender receipt)
                       :recipient-principal (:recipient-principal receipt)
                       :settlement-mode mode
                       :max-price-ech ceiling
                       :quote-hash (:quote-hash receipt)
                       :req-id (:req-id receipt)
                       :payload-sha256 (:payload-sha256 receipt)
                       :rotation-registry rotation-registry
                       :require-pqc-identity? require-pqc-identity?})
              msg (fressian/encode-canonical ["bitecho-rpc-settlement-receipt-v1" (settlement-receipt-signing-body receipt)])
              prov-res (cond
                         has-prov-proof?
                         (verify-gateway-principal-proof
                          prov-proof provider-pubkey msg
                          {:rotation-registry rotation-registry
                           :require-pqc-identity? require-pqc-identity?})

                         (true? require-pqc-identity?)
                         {:ok? false :error :rpc-pqc-identity-required}

                         :else
                         (if (try (boolean (crypto/verify pk-bytes msg sig-bytes))
                                  (catch #?(:clj Throwable :cljs :default) _ false))
                           {:ok? true}
                           {:ok? false :error :invalid-provider-sig}))]
          (cond
            (not (:ok? ca-res))
            {:ok? false :error (:error ca-res)}

            (not (:ok? prov-res))
            {:ok? false :error (if (= :rpc-pqc-identity-required (:error prov-res))
                                 :rpc-pqc-identity-required
                                 :invalid-provider-sig)}

            :else
            {:ok? true :receipt-id (:receipt-id receipt)}))))))

(defn init-gateway-state
  "Initializes single-authority pure Sans-IO gateway state (`Rule 4`, 0 atoms).
   BIP-059 S0: NEVER stores `:provider-privkey` in reducer state — only stores the boolean
   `:signing-configured?` flag; receipt signing receives a transient `:provider-sign-fn` or
   `:provider-privkey` on `:complete-paid-rpc`."
  [{:keys [provider-principal provider-privkey provider-sign-fn signing-configured?
           committed-ring-cap active-reserve-cap max-pinned-escrows replay-window-epochs]}]
  {:generation 1
   :paid-admission-halted? false
   :provider-principal (when provider-principal (rpc/canonical-principal-str provider-principal))
   :signing-configured? (boolean (or signing-configured? (some? provider-privkey) (fn? provider-sign-fn)))
   :committed-ring-cap (if (and (safe-ech-int? committed-ring-cap) (pos? (long committed-ring-cap)))
                         (long committed-ring-cap)
                         default-committed-ring-cap)
   :active-reserve-cap (if (and (safe-ech-int? active-reserve-cap) (pos? (long active-reserve-cap)))
                         (long active-reserve-cap)
                         default-active-reserve-cap)
   :max-pinned-escrows (if (and (safe-ech-int? max-pinned-escrows) (pos? (long max-pinned-escrows)))
                         (long max-pinned-escrows)
                         default-max-pinned-escrows)
   :replay-window-epochs (if (safe-ech-int? replay-window-epochs)
                           (long replay-window-epochs)
                           default-replay-window-epochs)
   :lease-seq 0
   :replay-hits-count 0
   :services {}
   :channel-hwm {}
   :active-reserves {}
   :active-by-idemp {}
   :committed-receipts {}
   :committed-order []
   :wal-record-count 0
   :diagnostics {}})

(defn- pinned-escrow-count
  [state]
  (reduce-kv (fn [n _ entry]
               (if (:pinned-unclaimed-escrow? entry) (inc n) n))
             0
             (:committed-receipts state)))

(defn- active-escrow-count
  [state]
  (reduce-kv (fn [n _ lease]
               (if (= :escrow (:settlement-mode lease)) (inc n) n))
             0
             (:active-reserves state)))

(defn- active-reserved-for-channel
  [state channel-id]
  (reduce (fn [acc [_ r]]
            (if (= (:channel-id r) channel-id)
              (+ acc (long (:reserved-ech r)))
              acc))
          0
          (:active-reserves state)))

(defn- active-count-for-channel
  [state channel-id]
  (reduce (fn [acc [_ r]]
            (if (= (:channel-id r) channel-id) (inc acc) acc))
          0
          (:active-reserves state)))

(defn- active-count-for-caller-service
  [state sender service-id]
  (reduce (fn [acc [_ r]]
            (if (and (= (:sender r) sender) (= (:service-id r) service-id)) (inc acc) acc))
          0
          (:active-reserves state)))

(defn- record-committed-receipt
  "Inserts `entry` into `:committed-receipts` enforcing ring cap `committed-ring-cap`
   while NEVER evicting pinned unclaimed `:escrow` receipts (`Twin B L2`)."
  [state idemp-key entry]
  (let [cap (long (or (:committed-ring-cap state) default-committed-ring-cap))
        order1 (conj (vec (:committed-order state)) idemp-key)
        rcpts1 (assoc (:committed-receipts state) idemp-key entry)]
    (if (<= (count order1) cap)
      (assoc state :committed-receipts rcpts1 :committed-order order1)
      (loop [ord order1
             rmap rcpts1
             kept []]
        (if (or (empty? ord) (<= (+ (count kept) (count ord)) cap))
          (assoc state :committed-receipts rmap :committed-order (into kept ord))
          (let [k (first ord)
                e (get rmap k)]
            (if (:pinned-unclaimed-escrow? e)
              (recur (subvec ord 1) rmap (conj kept k))
              (recur (subvec ord 1) (dissoc rmap k) kept))))))))

(defn- active-seq-in-flight?
  [state channel-id vseq]
  (boolean
   (some (fn [[_ r]]
           (and (= (:channel-id r) channel-id)
                (= (long (:seq r)) (long vseq))))
         (:active-reserves state))))

(defn can-refund-escrow?
  "BIP-057 §4.3 (`Axiom M3` / `Prism M3` / `Lumen H2`): Returns `false` if EITHER an active
   in-flight reserve exists on `channel-id` OR any pinned unclaimed `:escrow` receipt exists
   for `channel-id` within its claim window (`current-epoch <= claim-deadline-epoch`),
   blocking caller refund so provider cannot execute-then-go-unpaid."
  [state channel-id current-epoch]
  (let [cur-ep (long (or current-epoch 0))
        has-active? (boolean (some (fn [[_ r]] (= channel-id (:channel-id r)))
                                   (:active-reserves state)))
        has-pinned? (boolean (some (fn [[_ entry]]
                                     (and (:pinned-unclaimed-escrow? entry)
                                          (= channel-id (get-in entry [:receipt :dac-id]))
                                          (<= cur-ep (long (or (:claim-deadline-epoch entry) max-safe-integer)))))
                                   (:committed-receipts state)))]
    (not (or has-active? has-pinned?))))

(defn needs-wal-compaction?
  "BIP-057 §4.3 (`Prism L2`): Returns true when WAL exceeds record or byte compaction threshold."
  [state wal-bytes]
  (boolean
   (or (>= (long (or (:wal-record-count state) 0)) default-wal-compaction-records)
       (>= (long (or wal-bytes 0)) default-wal-compaction-bytes))))

(defn- release-lease
  [state lease-id]
  (if-let [r (get-in state [:active-reserves lease-id])]
    (-> state
        (update :active-reserves dissoc lease-id)
        (update :active-by-idemp dissoc (:idemp-key r)))
    state))

(declare normalize-wire-payment)

(defn transition-gateway
  "Single pure Sans-IO state transition reducer `(transition-gateway state event) -> [new-state effects]`."
  [state event]
  (case (:type event)
    :register-service
    (let [svc (:service event)
          sid (norm-str (:service-id svc))
          price (or (:price-ech svc) 0)
          mode (:settlement-mode svc)
          pmodel (or (:pricing-model svc) :flat)
          raw-ttl (:reserve-ttl-ms svc)
          ttl-ok? (or (nil? raw-ttl)
                      (and (integer? raw-ttl) (>= raw-ttl 1000) (<= raw-ttl 3600000)))
          sp (or (:split-policy svc) receipt/default-split-policy)
          sp-res (receipt/validate-split-policy sp)]
      (cond
        (nil? sid)
        (fail-ev state :rpc-invalid-service {:service-id (:service-id svc)})

        (not (safe-ech-int? price))
        (fail-ev state :rpc-invalid-price {:service-id sid :price-ech price})

        (not ttl-ok?)
        (fail-ev state :rpc-invalid-reserve-ttl {:service-id sid :reserve-ttl-ms raw-ttl})

        (and (pos? (long price)) (not (contains? supported-settlement-modes mode)))
        (fail-ev state :rpc-settlement-mode-unsupported {:service-id sid :settlement-mode mode})

        (not (contains? supported-pricing-models pmodel))
        (fail-ev state :rpc-pricing-model-unsupported {:service-id sid :pricing-model pmodel})

        (and (pos? (long price)) (= :escrow mode) (not= :flat pmodel))
        (fail-ev state :rpc-escrow-flat-only {:service-id sid :pricing-model pmodel})

        (and (pos? (long price)) (= :escrow mode) (nil? (rpc/canonical-principal-str (:recipient-principal svc))))
        (fail-ev state :rpc-missing-recipient-principal {:service-id sid})

        (= :paid-rpc-validator-diversion-forbidden (:error sp-res))
        (fail-ev state :paid-rpc-validator-diversion-forbidden
                 {:service-id sid :validator-bps (:validator-bps sp)})

        (not (:ok? sp-res))
        (fail-ev state :rpc-invalid-split-policy {:service-id sid :detail (:error sp-res)})

        (not= 0 (long (or (:subnet-bps sp) 0)))
        (fail-ev state :rpc-unsupported-subnet-split {:service-id sid :subnet-bps (:subnet-bps sp)})

        :else
        (let [norm-svc (-> svc
                           (assoc :service-id sid
                                  :price-ech (long price)
                                  :pricing-model pmodel
                                  :reserve-ttl-ms (long (or raw-ttl default-reserve-ttl-ms))
                                  :split-policy sp)
                           (update :recipient-principal #(when % (rpc/canonical-principal-str %))))
              next-gen (inc (long (or (:generation state) 1)))]
          [(-> state
               (assoc :generation next-gen)
               (assoc-in [:services sid] norm-svc))
           []])))

    :admit-paid-rpc
    (let [sender (rpc/canonical-principal-str (:sender event))
          sid (norm-str (:service-id event))
          op (:op event)
          req-id (norm-str (:req-id event))
          svc (get-in state [:services sid])
          now-ms (long (or (:now-ms event) 0))
          cur-ep (long (or (:current-epoch event) 0))
          payload-sha (canonical-payload-sha256 (:payload event))
          idemp-key [sender sid op req-id]]
      (cond
        (nil? sender)
        (fail-ev state :rpc-unverified-sender {:service-id sid :op op})

        (or (nil? sid) (nil? req-id))
        (fail-ev state :rpc-invalid-request {:service-id sid :req-id req-id})

        (nil? svc)
        (fail-ev state :rpc-service-not-registered {:service-id sid})

        ;; Free path (:price-ech == 0) requires zero payment & zero WAL
        (zero? (long (:price-ech svc)))
        [state [{:effect :dispatch-gateway-service
                 :free? true
                 :generation (:generation state)
                 :sender sender
                 :service-id sid
                 :op op
                 :req-id req-id
                 :payload (:payload event)
                 :payload-sha256 payload-sha}]]

        (true? (:paid-admission-halted? state))
        (fail-ev state :rpc-paid-admission-halted {:service-id sid})

        ;; Idempotency hit on committed receipt (Axiom 2847 L1: cheap non-charging replay-hit counter)
        (contains? (:committed-receipts state) idemp-key)
        (let [entry (get-in state [:committed-receipts idemp-key])]
          (if (= (:payload-sha256 entry) payload-sha)
            [(-> state
                 (update :replay-hits-count (fnil inc 0))
                 (bump-gw-diag :rpc-idempotent-replay-hit))
             [{:effect :return-cached-gateway-response
               :idempotent-replay? true
               :sender sender
               :service-id sid
               :op op
               :req-id req-id
               :result (:response entry)
               :settlement-receipt (:receipt entry)}]]
            (fail-ev state :rpc-idempotency-payload-mismatch {:service-id sid :req-id req-id})))

        ;; Duplicate in-flight reserve
        (contains? (:active-by-idemp state) idemp-key)
        (fail-ev state :rpc-request-in-flight {:service-id sid :req-id req-id})

        :else
        (let [payment (normalize-wire-payment (:payment event))
              mode (:settlement-mode svc)
              pmodel (:pricing-model svc)
              eff-price (long (:price-ech svc))
              q (:quote-binding payment)
              max-p (:max-price-ech payment)
              caller-auth (:caller-auth payment)
              ev-ch-id (norm-str (:channel-id event))
              pay-dac-id (norm-str (:dac-id payment))
              channel-id (or ev-ch-id pay-dac-id)
              ch-cap (or (:channel-cap event) 0)
              ch-exp (long (or (:channel-expiry-epoch event) (+ cur-ep 1000)))
              reserve-amt (if (= :flat pmodel) eff-price (if (safe-ech-int? max-p) (long max-p) 0))
              q-quoted-ep (when (map? q) (:quoted-epoch q))
              q-exp-ep (when (map? q) (:quote-expires-epoch q))
              q-max-p (when (map? q) (:max-price-ech q))]
          (cond
            (not (or (true? (:signing-configured? state))
                     (fn? (:provider-sign-fn event))
                     (some? (:provider-privkey event))))
            (fail-ev state :rpc-missing-provider-key {:service-id sid})

            (not (map? payment))
            (fail-ev state :rpc-payment-required {:service-id sid :price-ech eff-price})

            (and ev-ch-id pay-dac-id (not= ev-ch-id pay-dac-id))
            (fail-ev state :rpc-channel-id-mismatch {:service-id sid :channel-id ev-ch-id :dac-id pay-dac-id})

            (and (= :escrow mode) (true? (:faucet-dac? event)))
            (fail-ev state :rpc-faucet-escrow-forbidden {:service-id sid :channel-id channel-id})

            (not (and (safe-ech-int? max-p) (safe-ech-int? ch-cap)))
            (fail-ev state :rpc-invalid-price {:service-id sid :max-price-ech max-p})

            (and (some? (:channel-spent event)) (not (safe-ech-int? (:channel-spent event))))
            (fail-ev state :rpc-invalid-price {:service-id sid :detail :invalid-channel-spent :channel-spent (:channel-spent event)})

            (> eff-price (long max-p))
            (fail-ev state :rpc-price-exceeded {:service-id sid :effective-price-ech eff-price :max-price-ech max-p})

            (not (and (map? q)
                      (safe-ech-int? q-quoted-ep)
                      (safe-ech-int? q-exp-ep)
                      (safe-ech-int? q-max-p)
                      (<= (long q-quoted-ep) (long q-exp-ep))
                      (<= (long q-quoted-ep) cur-ep)))
            (fail-ev state :rpc-quote-binding-mismatch {:service-id sid :detail :invalid-quote-bounds})

            (> cur-ep (long q-exp-ep))
            (fail-ev state :rpc-quote-expired {:service-id sid :current-epoch cur-ep :quote-expires-epoch (long q-exp-ep)})

            (or (not= (str (:service-id q)) sid)
                (not= (:op q) op)
                (not= (norm-cid64 (:manifest-cid q)) (norm-cid64 (:manifest-cid svc)))
                (not= (norm-cid64 (:descriptor-hash q)) (norm-cid64 (:descriptor-hash svc)))
                (not= (:settlement-mode q) mode)
                (not= (when (:recipient-principal q) (rpc/canonical-principal-str (:recipient-principal q)))
                      (:recipient-principal svc))
                (not= (:pricing-model q) pmodel)
                (not= (long q-max-p) (long max-p)))
            (fail-ev state :rpc-quote-binding-mismatch {:service-id sid :op op})

            (nil? channel-id)
            (fail-ev state :rpc-missing-channel-id {:service-id sid})

            (>= (count (:active-reserves state)) (long (:active-reserve-cap state)))
            (fail-ev state :rpc-reserve-table-full {:service-id sid})

            (and (= :escrow mode)
                 (>= (+ (pinned-escrow-count state) (active-escrow-count state))
                     (long (or (:max-pinned-escrows state) default-max-pinned-escrows))))
            (fail-ev state :rpc-escrow-pin-table-full {:service-id sid})

            (and (= :escrow mode)
                 (>= (active-count-for-channel state channel-id) max-hwm-reserves-per-channel))
            (fail-ev state :rpc-hwm-channel-busy {:service-id sid :channel-id channel-id})

            (and (= :burn mode)
                 (>= (active-count-for-caller-service state sender sid) default-max-burn-reserves-per-caller))
            (fail-ev state :rpc-caller-concurrency-limit {:service-id sid :sender sender})

            :else
            (let [q-hash (compute-quote-hash q)
                  ca-res (verify-caller-auth
                          caller-auth
                          {:channel-id channel-id
                           :holder sender
                           :recipient-principal (:recipient-principal svc)
                           :settlement-mode mode
                           :max-price-ech max-p
                           :quote-hash q-hash
                           :req-id req-id
                           :payload-sha256 payload-sha
                           :rotation-registry (:rotation-registry event)
                           :require-pqc-identity? (:require-pqc-identity? event)})
                  prior-hwm (long (get-in state [:channel-hwm channel-id :seq] 0))
                  prior-spent (long (get-in state [:channel-hwm channel-id :spent] 0))
                  in-flight-ech (active-reserved-for-channel state channel-id)
                  ;; H3 fix: when :channel-raw-cap is supplied (e.g. from resolve-local-channel-meta),
                  ;; deduct max(core-spent, hwm-spent) against raw-cap (NEVER double-subtract!).
                  has-raw-cap? (safe-ech-int? (:channel-raw-cap event))
                  eff-cap (if has-raw-cap? (long (:channel-raw-cap event)) (long ch-cap))
                  eff-spent (if has-raw-cap?
                              (max (long (or (when (safe-ech-int? (:channel-spent event)) (:channel-spent event)) 0))
                                   prior-spent)
                              prior-spent)
                  rem-bal (if (> eff-spent eff-cap)
                            0
                            (- (- eff-cap eff-spent) in-flight-ech))]
              (cond
                (not (:ok? ca-res))
                (fail-ev state :rpc-caller-auth-invalid {:service-id sid :detail (:error ca-res)})

                (or (<= (long (:seq ca-res)) prior-hwm)
                    (active-seq-in-flight? state channel-id (:seq ca-res)))
                (fail-ev state :rpc-voucher-replay {:service-id sid :channel-id channel-id :seq (:seq ca-res) :hwm prior-hwm})

                (< rem-bal reserve-amt)
                (fail-ev state :rpc-insufficient-balance {:service-id sid :required reserve-amt :remaining rem-bal})

                :else
                (let [next-lseq (inc (long (or (:lease-seq state) 0)))
                      lease-id (str "lease-" (:generation state) "-" next-lseq)
                      ttl-ms (long (or (:reserve-ttl-ms svc) default-reserve-ttl-ms))
                      lease {:lease-id lease-id
                             :idemp-key idemp-key
                             :generation (:generation state)
                             :channel-id channel-id
                             :channel-expiry-epoch ch-exp
                             :sender sender
                             :service-id sid
                             :op op
                             :req-id req-id
                             :payload-sha256 payload-sha
                             :settlement-mode mode
                             :pricing-model pmodel
                             :recipient-principal (:recipient-principal svc)
                             :manifest-cid (:manifest-cid svc)
                             :descriptor-hash (:descriptor-hash svc)
                             :split-policy (:split-policy svc)
                             :quoted-ceiling-ech (long max-p)
                             :reserved-ech reserve-amt
                             :reserve-base-spent eff-spent
                             :seq (:seq ca-res)
                             :quote-hash q-hash
                             :caller-auth caller-auth
                             :dac-id (str (or (:dac-id payment) channel-id))
                             :voucher-nonce (str (or (:voucher-nonce payment) req-id))
                             :expires-at-ms (+ now-ms ttl-ms)}
                      wal-rec {:kind :reserve :lease lease :now-ms now-ms}
                      st' (-> state
                              (assoc :lease-seq next-lseq)
                              (assoc-in [:active-reserves lease-id] lease)
                              (assoc-in [:active-by-idemp idemp-key] lease-id)
                              (update :wal-record-count (fnil inc 0)))]
                  [st'
                   [{:effect :wal-append-fsync :record wal-rec}
                    {:effect :dispatch-gateway-service
                     :free? false
                     :lease-id lease-id
                     :generation (:generation state)
                     :sender sender
                     :service-id sid
                     :op op
                     :req-id req-id
                     :payload (:payload event)
                     :payload-sha256 payload-sha}]])))))))

    :check-reserve-liveness
    (let [lease-id (:lease-id event)
          now-ms (long (or (:now-ms event) 0))
          lease (get-in state [:active-reserves lease-id])]
      (if (and lease (< now-ms (long (:expires-at-ms lease))))
        [state [{:effect :reserve-alive :lease-id lease-id}]]
        (let [st' (release-lease state lease-id)]
          [(update-in st' [:diagnostics :rpc-reserve-expired] (fnil inc 0))
           [(diag :rpc-reserve-expired {:lease-id lease-id})]])))

    :complete-paid-rpc
    (let [lease-id (:lease-id event)
          ev-gen (:generation event)
          now-ms (long (or (:now-ms event) 0))
          cur-ep (long (or (:current-epoch event) 0))
          lease (get-in state [:active-reserves lease-id])]
      (cond
        (nil? lease)
        [(bump-gw-diag state :rpc-late-commit-dropped)
         [(diag :rpc-late-commit-dropped {:lease-id lease-id :ok? (:ok? event)})]]

        ;; H2a fix: stale ev-gen != lease-gen MUST NOT release an unexpired live lease!
        (not (and (integer? ev-gen) (= (long ev-gen) (long (:generation lease)))))
        [(bump-gw-diag state :rpc-stale-generation-callback)
         [(diag :rpc-stale-generation-callback {:lease-id lease-id
                                                :expected-generation (:generation lease)
                                                :actual-generation ev-gen
                                                :ok? (:ok? event)})]]

        (>= now-ms (long (:expires-at-ms lease)))
        (let [st' (release-lease state lease-id)]
          [(bump-gw-diag st' :rpc-late-commit-dropped)
           [(diag :rpc-late-commit-dropped {:lease-id lease-id :detail :expired :ok? (:ok? event)})]])

        (not (true? (:ok? event)))
        (let [st' (-> (release-lease state lease-id)
                      (update :wal-record-count (fnil inc 0))
                      (update-in [:diagnostics :rpc-reserve-released] (fnil inc 0)))
              wal-rec {:kind :release :lease-id lease-id :reason (or (:error event) :handler-failed) :now-ms now-ms}]
          [st'
           [{:effect :wal-append-fsync :record wal-rec}
            (diag :rpc-reserve-released {:lease-id lease-id :error (:error event)})
            {:effect :send-gateway-error
             :sender (:sender lease)
             :service-id (:service-id lease)
             :op (:op lease)
             :req-id (:req-id lease)
             :error (or (:error event) :rpc-handler-failed)}]])

        :else
        (let [reserved (long (:reserved-ech lease))
              raw-actual (if (= :flat (:pricing-model lease))
                           reserved
                           (long (or (:actual-charge-ech event) reserved)))
              actual (min reserved (max 0 raw-actual))
              mode (:settlement-mode lease)
              [burn-ech credit-ech]
              (if (= :escrow mode)
                (let [sp (receipt/split-rollup-charge actual (:split-policy lease))]
                  [(long (:burned sp)) (long (:operator-credit sp))])
                [actual 0])
              result-sha (canonical-payload-sha256 (:result event))
              rcpt-id (compute-receipt-id
                       {:provider-principal (:provider-principal state)
                        :sender (:sender lease)
                        :service-id (:service-id lease)
                        :op (:op lease)
                        :req-id (:req-id lease)
                        :dac-id (:dac-id lease)
                        :voucher-nonce (:voucher-nonce lease)})
              rcpt-body {:schema settlement-receipt-schema
                         :receipt-id rcpt-id
                         :provider-principal (:provider-principal state)
                         :sender (:sender lease)
                         :recipient-principal (:recipient-principal lease)
                         :settlement-mode mode
                         :service-id (:service-id lease)
                         :op (:op lease)
                         :req-id (:req-id lease)
                         :payload-sha256 (:payload-sha256 lease)
                         :result-sha256 result-sha
                         :quote-hash (:quote-hash lease)
                         :descriptor-hash (:descriptor-hash lease)
                         :manifest-cid (:manifest-cid lease)
                         :pricing-model (:pricing-model lease)
                         :quoted-ceiling-ech (:quoted-ceiling-ech lease)
                         :actual-charge-ech actual
                         :burn-ech burn-ech
                         :provider-credit-ech credit-ech
                         :fuel-used (long (or (:fuel-used event) 0))
                         :dac-id (:dac-id lease)
                         :voucher-nonce (:voucher-nonce lease)
                         :epoch cur-ep
                         :caller-auth (:caller-auth lease)}
              transient-signer (or (:provider-sign-fn event) (:provider-privkey event))]
          (if (nil? transient-signer)
            (let [wal-rec {:kind :release
                           :lease-id lease-id
                           :reason :rpc-missing-provider-key
                           :now-ms now-ms}
                  st' (-> (release-lease state lease-id)
                          (update-in [:diagnostics :rpc-missing-provider-key] (fnil inc 0))
                          (update :wal-record-count (fnil inc 0)))]
              [st'
               [{:effect :wal-append-fsync :record wal-rec}
                {:effect :diagnose
                 :type :diagnose
                 :reason :rpc-missing-provider-key
                 :lease-id lease-id
                 :service-id (:service-id lease)}
                {:effect :send-gateway-error
                 :sender (:sender lease)
                 :service-id (:service-id lease)
                 :op (:op lease)
                 :req-id (:req-id lease)
                 :error :rpc-missing-provider-key}]])
            (let [signed-rcpt (sign-settlement-receipt transient-signer rcpt-body)
                  ch-id (:channel-id lease)
                  prior-spent (long (get-in state [:channel-hwm ch-id :spent] 0))
                  base-spent (max prior-spent (long (or (:reserve-base-spent lease) 0)))
                  prior-seq (long (get-in state [:channel-hwm ch-id :seq] 0))
                  prior-exp (long (get-in state [:channel-hwm ch-id :expiry-epoch] 0))
                  new-hwm {:seq (max prior-seq (long (:seq lease)))
                           :spent (+ base-spent actual)
                           :expiry-epoch (max prior-exp (long (:channel-expiry-epoch lease)))}
                  claim-deadline (long (or (:claim-deadline-epoch event) (+ cur-ep 100)))
                  commit-entry {:receipt signed-rcpt
                                :response (:result event)
                                :payload-sha256 (:payload-sha256 lease)
                                :pinned-unclaimed-escrow? (= :escrow mode)
                                :claim-deadline-epoch claim-deadline}
                  wal-rec {:kind :commit
                           :lease-id lease-id
                           :idemp-key (:idemp-key lease)
                           :channel-id ch-id
                           :hwm new-hwm
                           :actual-charge-ech actual
                           :reserve-base-spent (long (or (:reserve-base-spent lease) 0))
                           :seq (long (:seq lease))
                           :expiry-epoch (long (:channel-expiry-epoch lease))
                           :entry commit-entry
                           :now-ms now-ms}
                  st' (-> (release-lease state lease-id)
                          (assoc-in [:channel-hwm ch-id] new-hwm)
                          (record-committed-receipt (:idemp-key lease) commit-entry)
                          (update :wal-record-count (fnil inc 0)))]
              [st'
               [{:effect :wal-append-fsync :record wal-rec}
                {:effect :send-gateway-response
                 :sender (:sender lease)
                 :service-id (:service-id lease)
                 :op (:op lease)
                 :req-id (:req-id lease)
                 :result (:result event)
                 :settlement-receipt signed-rcpt}]])))))

    :release-service-reserves
    (let [sid (norm-str (:service-id event))
          reason (or (:reason event) :plugin-cancelled-by-lifecycle)
          matching (filter (fn [[_ r]] (= (:service-id r) sid)) (:active-reserves state))]
      (reduce (fn [[st fx] [lid _]]
                [(-> (release-lease st lid)
                     (update :wal-record-count (fnil inc 0))
                     (update-in [:diagnostics :rpc-reserve-released] (fnil inc 0)))
                 (conj fx
                       {:effect :wal-append-fsync :record {:kind :release :lease-id lid :reason reason}}
                       (diag :rpc-reserve-released {:lease-id lid :service-id sid :reason reason}))])
              [state []]
              matching))

    :unregister-service
    (let [sid (norm-str (:service-id event))]
      [(if sid (update state :services dissoc sid) state) []])

    :sweep-expired-reserves
    (let [now-ms (long (or (:now-ms event) 0))
          expired (filter (fn [[_ r]] (>= now-ms (long (:expires-at-ms r)))) (:active-reserves state))]
      (reduce (fn [[st fx] [lid _]]
                [(-> (release-lease st lid)
                     (update-in [:diagnostics :rpc-reserve-expired] (fnil inc 0)))
                 (conj fx (diag :rpc-reserve-expired {:lease-id lid}))])
              [state []]
              expired))

    :mark-escrow-settled
    (let [k (:idemp-key event)]
      (if (contains? (:committed-receipts state) k)
        [(-> state
             (assoc-in [:committed-receipts k :pinned-unclaimed-escrow?] false)
             (update :wal-record-count (fnil inc 0)))
         [{:effect :wal-append-fsync :record {:kind :escrow-settled :idemp-key k}}]]
        [state []]))

    :prune-expired-channels
    ;; H5 + Axiom 2847 M1: auto-unpin escrows strictly past BOTH claim-deadline-epoch AND
    ;; replay-window-epochs, and NEVER prune a channel referenced by an active reserve or
    ;; a still-pinned unclaimed escrow!
    (let [cur-ep (long (or (:current-epoch event) 0))
          rwin (long (or (:replay-window-epochs state) default-replay-window-epochs))
          [st1 unpin-fx]
          (reduce-kv (fn [[st fx] k entry]
                       (let [dl (long (or (:claim-deadline-epoch entry) max-safe-integer))]
                         (if (and (:pinned-unclaimed-escrow? entry)
                                  (> cur-ep dl)
                                  (> cur-ep (+ dl rwin)))
                           [(-> st
                                (assoc-in [:committed-receipts k :pinned-unclaimed-escrow?] false)
                                (update :wal-record-count (fnil inc 0)))
                            (conj fx {:effect :wal-append-fsync :record {:kind :escrow-settled :idemp-key k}})]
                           [st fx])))
                     [state []]
                     (:committed-receipts state))
          active-chs (into #{} (keep :channel-id) (vals (:active-reserves st1)))
          pinned-chs (into #{}
                           (keep (fn [[_ e]]
                                   (when (:pinned-unclaimed-escrow? e)
                                     (get-in e [:receipt :dac-id]))))
                           (:committed-receipts st1))
          kept (into {}
                     (filter (fn [[ch-id v]]
                               (or (contains? active-chs ch-id)
                                   (contains? pinned-chs ch-id)
                                   (>= (long (or (:expiry-epoch v) max-safe-integer)) cur-ep))))
                     (:channel-hwm st1))]
      [(assoc st1 :channel-hwm kept) unpin-fx])

    (fail-ev state :rpc-unknown-gateway-event {:event-type (:type event)})))

(defn replay-wal-lines
  "BIP-057 §4.3 (`Lumen #3`, `Prism M2/L1`): Pure WAL boot recovery from a sequence of EDN lines.
   - Parses with `(edn/read-string {:readers {}} ...)`.
   - Incomplete final line (torn tail) is trimmed with counted `:rpc-wal-torn-tail-trimmed`.
   - Any interior corruption halts paid admission fail-closed (`:paid-admission-halted? true`,
     counted `:rpc-receipts-load-failed`).
   - Immediately sweeps/expires all loaded `:active-reserves` on boot (`:rpc-reserve-boot-expired`)
     because in-flight executors did not survive restart."
  [init-opts lines now-ms]
  (let [non-blank (vec (remove #(or (nil? %) (str/blank? (str %))) (or lines [])))
        total (count non-blank)]
    (loop [idx 0
           st (init-gateway-state init-opts)
           diags []]
      (if (>= idx total)
        ;; Boot-expire all surviving active reserves (in-flight executors did not survive restart)
        (let [surviving (keys (:active-reserves st))]
          (if (empty? surviving)
            {:state st :diagnostics diags}
            (let [[st2 d2]
                  (reduce (fn [[acc-st acc-d] lid]
                            [(-> (release-lease acc-st lid)
                                 (update-in [:diagnostics :rpc-reserve-boot-expired] (fnil inc 0)))
                             (conj acc-d (diag :rpc-reserve-boot-expired {:lease-id lid :now-ms now-ms}))])
                          [st diags]
                          surviving)]
              {:state st2 :diagnostics d2})))
        (let [line (nth non-blank idx)
              last-line? (= idx (dec total))
              parsed (try {:ok? true :val (edn/read-string {:readers {}} line)}
                          (catch #?(:clj Throwable :cljs :default) e
                            {:ok? false :err (str e)}))]
          (if-not (:ok? parsed)
            (if last-line?
              ;; Torn final line -> trim cleanly & continue to boot sweep
              (recur (inc idx)
                     (update-in st [:diagnostics :rpc-wal-torn-tail-trimmed] (fnil inc 0))
                     (conj diags (diag :rpc-wal-torn-tail-trimmed {:line-index idx})))
              ;; Interior corruption -> fail closed, halt paid admission!
              {:state (-> st
                          (assoc :paid-admission-halted? true)
                          (update-in [:diagnostics :rpc-receipts-load-failed] (fnil inc 0)))
               :diagnostics (conj diags (diag :rpc-receipts-load-failed {:line-index idx :detail (:err parsed)}))})
            (let [rec (:val parsed)]
              (if-not (and (map? rec) (keyword? (:kind rec)))
                (if last-line?
                  (recur (inc idx)
                         (update-in st [:diagnostics :rpc-wal-torn-tail-trimmed] (fnil inc 0))
                         (conj diags (diag :rpc-wal-torn-tail-trimmed {:line-index idx})))
                  {:state (-> st
                              (assoc :paid-admission-halted? true)
                              (update-in [:diagnostics :rpc-receipts-load-failed] (fnil inc 0)))
                   :diagnostics (conj diags (diag :rpc-receipts-load-failed {:line-index idx :detail :invalid-record}))})
                (let [valid-rec? (case (:kind rec)
                                   :reserve (and (map? (:lease rec)) (string? (get-in rec [:lease :lease-id])))
                                   :commit (and (string? (:lease-id rec)) (vector? (:idemp-key rec)) (string? (:channel-id rec)) (map? (:hwm rec)) (map? (:entry rec)))
                                   :release (string? (:lease-id rec))
                                   :escrow-settled (vector? (:idemp-key rec))
                                   :compaction-meta (and (safe-ech-int? (:generation rec))
                                                         (safe-ech-int? (:lease-seq rec)))
                                   false)]
                  (if-not valid-rec?
                    (if last-line?
                      (recur (inc idx)
                             (update-in st [:diagnostics :rpc-wal-torn-tail-trimmed] (fnil inc 0))
                             (conj diags (diag :rpc-wal-torn-tail-trimmed {:line-index idx :kind (:kind rec)})))
                      {:state (-> st
                                  (assoc :paid-admission-halted? true)
                                  (update-in [:diagnostics :rpc-receipts-load-failed] (fnil inc 0)))
                       :diagnostics (conj diags (diag :rpc-receipts-load-failed {:line-index idx :detail :unknown-or-malformed-wal-record :kind (:kind rec)}))})
                    (let [st' (case (:kind rec)
                                :reserve
                                (let [lease (:lease rec)]
                                  (-> st
                                      (update :lease-seq (fnil inc 0))
                                      (assoc-in [:active-reserves (:lease-id lease)] lease)
                                      (assoc-in [:active-by-idemp (:idemp-key lease)] (:lease-id lease))
                                      (update :wal-record-count (fnil inc 0))))

                                :commit
                                (let [ch-id (:channel-id rec)
                                      cur-hwm (get-in st [:channel-hwm ch-id])
                                      cur-seq (long (or (:seq cur-hwm) 0))
                                      cur-spent (long (or (:spent cur-hwm) 0))
                                      cur-exp (long (or (:expiry-epoch cur-hwm) 0))
                                      rec-hwm (:hwm rec)
                                      rec-seq (long (or (:seq rec) (:seq rec-hwm) 0))
                                      rec-exp (long (or (:expiry-epoch rec) (:expiry-epoch rec-hwm) 0))
                                      merged-spent (if (safe-ech-int? (:actual-charge-ech rec))
                                                     (+ (max cur-spent (long (or (:reserve-base-spent rec) 0)))
                                                        (long (:actual-charge-ech rec)))
                                                     (max cur-spent (long (or (:spent rec-hwm) 0))))
                                      merged-hwm {:seq (max cur-seq rec-seq)
                                                  :spent merged-spent
                                                  :expiry-epoch (max cur-exp rec-exp)}]
                                  (-> (release-lease st (:lease-id rec))
                                      (assoc-in [:channel-hwm ch-id] merged-hwm)
                                      (record-committed-receipt (:idemp-key rec) (:entry rec))
                                      (update :wal-record-count (fnil inc 0))))

                                :release
                                (-> (release-lease st (:lease-id rec))
                                    (update :wal-record-count (fnil inc 0)))

                                :escrow-settled
                                (cond-> (update st :wal-record-count (fnil inc 0))
                                  (contains? (:committed-receipts st) (:idemp-key rec))
                                  (assoc-in [:committed-receipts (:idemp-key rec) :pinned-unclaimed-escrow?] false))

                                :compaction-meta
                                (-> st
                                    (update :generation #(max (long (or % 1)) (long (:generation rec))))
                                    (update :lease-seq #(max (long (or % 0)) (long (:lease-seq rec))))
                                    (update :wal-record-count (fnil inc 0))))]
                      (recur (inc idx) st' diags))))))))))))

(defn- norm-kw-key
  [k]
  (cond
    (keyword? k) k
    (string? k) (keyword (str/replace (str/trim k) "_" "-"))
    :else k))

(defn- norm-enum-kw
  [v]
  (cond
    (keyword? v) v
    (string? v) (let [s (str/trim v)]
                  (when (not (str/blank? s))
                    (let [s (if (str/starts-with? s ":") (subs s 1) s)
                          idx (str/index-of s "/")]
                      (if idx
                        (keyword (subs s 0 idx) (subs s (inc idx)))
                        (keyword s)))))
    :else nil))

(defn normalize-wire-payment
  "BIP-057 Phase 1b (`Lumen M3`): Normalizes wire `:payment` maps (including string `snake_case`
   JSON-parsed maps from `parse-json-safe`) into canonical keyword kebab-case maps with keyword
   enums (`:settlement-mode`, `:pricing-model`, `:op`) for `service-gateway`."
  [p]
  (when (map? p)
    (let [norm-map (fn [m]
                     (reduce-kv (fn [acc k v] (assoc acc (norm-kw-key k) v)) {} m))
          m0 (norm-map p)
          qb (when (map? (:quote-binding m0))
               (let [q (norm-map (:quote-binding m0))]
                 (cond-> q
                   (contains? q :settlement-mode) (update :settlement-mode norm-enum-kw)
                   (contains? q :pricing-model) (update :pricing-model norm-enum-kw)
                   (contains? q :op) (update :op norm-enum-kw))))
          ca (when (map? (:caller-auth m0))
               (let [c (norm-map (:caller-auth m0))]
                 (cond-> c
                   (contains? c :settlement-mode) (update :settlement-mode norm-enum-kw))))]
      (cond-> m0
        (contains? m0 :settlement-mode) (update :settlement-mode norm-enum-kw)
        (contains? m0 :pricing-model) (update :pricing-model norm-enum-kw)
        (map? qb) (assoc :quote-binding qb)
        (map? ca) (assoc :caller-auth ca)))))

(defn- canonical-principal-key
  "Normalizes 88-hex Ed25519 SPKI, 64-hex raw Ed25519, ech1, and echp1 principals to a canonical lowercase form."
  [v]
  (when-let [s (norm-str v)]
    (or (principal/canonical-raw32-hex s)
        (principal/canonical-principal-id s {:allow-v0? true})
        (str/lower-case s))))

(defn resolve-local-channel-meta
  "BIP-057 Phase 1b/2 (`Axiom L2`, `Lumen H2/L3`, `Prism L2`): Derives `:channel-cap`,
   `:channel-expiry-epoch`, and `:faucet-dac?` strictly from local verified `core-st` maps
   (`:escrow-channels`, `[:rollup-ledger :escrows]`, `:spend-dacs`, `:faucet-spend-dacs`).
   - Enforces canonical holder == sender (supporting 64/88-hex Ed25519 equivalence) and rejects
     revoked DACs and `:refunded?` escrows fail-closed (`cap 0`).
   - Subtracts pre-existing `:spent` on the local record.
   - For `:escrow` mode, requires a real local escrow entry (NEVER falls back to an un-escrowed Spend-DAC)."
  ([core-st channel-id current-epoch]
   (resolve-local-channel-meta core-st channel-id current-epoch nil))
  ([core-st channel-id current-epoch {:keys [sender settlement-mode require-explicit-holder? rotation-registry]}]
   (let [ch-id (when (and (string? channel-id) (not (str/blank? channel-id))) channel-id)
         cur-ep (long (or current-epoch 0))
         sender-norm (canonical-principal-key sender)
         faucet-map (:faucet-spend-dacs core-st)
         spend-map (:spend-dacs core-st)
         faucet-entry (cond
                        (and ch-id (map? faucet-map)) (get faucet-map ch-id)
                        (and ch-id (sequential? faucet-map)) (some #(when (= (:dac-id %) ch-id) %) faucet-map)
                        :else nil)
         spend-entry (cond
                       (and ch-id (map? spend-map)) (get spend-map ch-id)
                       (and ch-id (sequential? spend-map)) (some #(when (= (:dac-id %) ch-id) %) spend-map)
                       :else nil)
         escrow-entry (cell-shadow/resolve-voucher-channel core-st ch-id)
         dac-entry (or spend-entry faucet-entry)
         revoked-set (set (or (:revoked-dacs core-st) #{}))
         dac-revoked? (or (true? (:revoked? dac-entry))
                          (and ch-id (contains? revoked-set ch-id)))
         holder-ok? (fn [entry]
                      (let [h (canonical-principal-key (or (:holder entry) (:holder-pubkey entry) (:owner entry) (:payer entry)))]
                        (cond
                          (nil? sender-norm) true
                          (nil? h) (not (true? require-explicit-holder?))
                          :else (principals-match? h sender-norm rotation-registry))))
         escrow-valid? (and (map? escrow-entry)
                            (not (true? (:refunded? escrow-entry)))
                            (holder-ok? escrow-entry))
         dac-valid? (and (map? dac-entry) (not dac-revoked?) (holder-ok? dac-entry))
         use-escrow? (or (= :escrow settlement-mode) (and (nil? settlement-mode) escrow-valid?))
         raw-cap (cond
                   use-escrow?
                   (if escrow-valid?
                     (long (or (:locked-ech escrow-entry) (:cap escrow-entry) 0))
                     0)

                   dac-valid?
                   (long (or (:cap dac-entry)
                             (get-in faucet-entry [:spend-dac "cap"])
                             (get-in faucet-entry [:spend-dac :cap])
                             0))

                   :else 0)
         pre-spent (cond
                     (and use-escrow? escrow-valid?) (long (or (:spent escrow-entry) 0))
                     dac-valid? (long (or (:spent dac-entry) 0))
                     :else 0)
         eff-cap (max 0 (- raw-cap pre-spent))
         exp (cond
               (and use-escrow? escrow-valid?)
               (long (or (:expiry-epoch escrow-entry) (+ cur-ep 100)))

               dac-valid?
               (long (or (:expiry-epoch dac-entry)
                         (get-in faucet-entry [:spend-dac "expiry_epoch"])
                         (get-in faucet-entry [:spend-dac :expiry-epoch])
                         (+ cur-ep 100)))

               :else (+ cur-ep 100))]
     (cond-> {:channel-id ch-id
              :channel-cap eff-cap
              :channel-expiry-epoch exp
              :faucet-dac? (boolean (and faucet-entry (not use-escrow?)))}
       (pos? pre-spent)
       (assoc :channel-raw-cap raw-cap
              :channel-spent pre-spent)))))

;; =============================================================================
;; 7. Phase 2: Compact `:capability/rpc-service` Metadata & Dry-Run Quote
;; =============================================================================

(defn build-rpc-service-capability-metadata
  "BIP-057 Phase 2 (`Lumen #4`): Projects opt-in advertised (`:advertise? true`) service specs
   into a compact, non-cyclic `:capability/rpc-service` metadata map. Excludes private services
   and omits `:descriptor-hash` (the blob's own `:blob/cid` IS the descriptor hash)."
  [services]
  (let [entries (->> (or services [])
                     (filter #(and (map? %) (true? (:advertise? %))))
                     (sort-by #(str (:service-id %)))
                     (mapv (fn [s]
                             (cond-> {:service-id (:service-id s)
                                      :version (long (or (:version s) 1))
                                      :ops (vec (or (:ops s) []))
                                      :pricing-model (or (:pricing-model s) :flat)
                                      :price-ech (long (or (:price-ech s) 0))
                                      :settlement-mode (or (:settlement-mode s) :burn)
                                      :reserve-ttl-ms (long (or (:reserve-ttl-ms s) default-reserve-ttl-ms))}
                               (:manifest-cid s) (assoc :manifest-cid (:manifest-cid s))
                               (:recipient-principal s) (assoc :recipient-principal (:recipient-principal s))))))]
    {:schema :bitecho.rpc.services/v1
     :rpc-services entries}))

(def max-quote-ttl-epochs
  "BIP-057 Phase 2 (`Axiom L2`, `Lumen L1`): Canonical upper bound for dry-run quote TTL (epochs)."
  120)

(defn list-registered-services
  "BIP-057 Phase 2 (`Lumen H2`): Purely lists registered gateway services for `ctl service list`.
   Defaults to advertised (`:advertise? true`) services only unless `{:include-private? true}`
   is explicitly passed by a local operator."
  ([state]
   (list-registered-services state nil))
  ([state {:keys [include-private?]}]
   (->> (vals (or (:services state) {}))
        (filter #(or (true? include-private?) (true? (:advertise? %))))
        (sort-by #(str (:service-id %)))
        (mapv (fn [s]
                {:service-id (:service-id s)
                 :version (long (or (:version s) 1))
                 :manifest-cid (:manifest-cid s)
                 :ops (vec (or (:ops s) []))
                 :pricing-model (or (:pricing-model s) :flat)
                 :price-ech (long (or (:price-ech s) 0))
                 :settlement-mode (or (:settlement-mode s) :burn)
                 :recipient-principal (:recipient-principal s)
                 :descriptor-hash (:descriptor-hash s)
                 :reserve-ttl-ms (long (or (:reserve-ttl-ms s) default-reserve-ttl-ms))
                 :advertise? (boolean (:advertise? s))})))))

(defn dry-run-quote-service
  "BIP-057 Phase 2/3 (`Axiom M1`, `Lumen L1`): Purely computes a canonical `:bitecho.rpc.quote/v1`
   dry-run quote for `ctl service quote` without mutating gateway state or reserving balance.
   Refuses `:advertise? false` private services unless `{:include-private? true}` is explicitly passed."
  [state {:keys [service-id op current-epoch ttl-epochs include-private?]}]
  (let [sid (norm-str service-id)
        svc (when sid (get-in state [:services sid]))
        op-kw (norm-enum-kw op)
        cur-ep (long (or current-epoch 0))
        ttl (max 1 (min max-quote-ttl-epochs (long (or ttl-epochs max-quote-ttl-epochs))))]
    (cond
      (or (nil? svc)
          (and (not (true? include-private?))
               (not (true? (:advertise? svc)))))
      {:ok? false :error :rpc-service-not-registered :service-id sid}

      (not (some #(= % op-kw) (:ops svc)))
      {:ok? false :error :rpc-op-not-registered :service-id sid :op op-kw}

      :else
      (let [q (make-quote {:service-id sid
                           :op op-kw
                           :manifest-cid (:manifest-cid svc)
                           :descriptor-hash (:descriptor-hash svc)
                           :pricing-model (or (:pricing-model svc) :flat)
                           :max-price-ech (long (or (:price-ech svc) 0))
                           :settlement-mode (or (:settlement-mode svc) :burn)
                           :recipient-principal (:recipient-principal svc)
                           :quoted-epoch cur-ep
                           :quote-expires-epoch (+ cur-ep ttl)})]
        {:ok? true
         :quote q
         :quote-hash (compute-quote-hash q)}))))

(defn resolve-remote-rpc-services
  "BIP-057 Phase 2 (`Lumen H2/H_r2_1`, `Axiom L2`): Purely resolves verified `:capability/rpc-service`
   descriptors from `core-st` (`:capabilities` + `:capability-blobs`/`:blobs`), verifying each
   descriptor fail-closed via `core-storage/unpack-capability-descriptor` (including `<= 192 KiB`
   cap & 3-way authority binding).
   - Computes `:descriptor-hash` via `(or (:descriptor-hash s) (compute-local-service-spec-hash s))`
     so remote quotes match provider `admit-paid-rpc` verbatim, preserving `:capability-cid (:cid unp)`.
   - Dedupes by `[canonical-provider service-id]` keeping the highest `:seq` descriptor."
  ([core-st]
   (resolve-remote-rpc-services core-st nil))
  ([core-st {:keys [peer subnet-id]}]
   (let [peer-canon (canonical-principal-key peer)
         sub-filter (norm-str subnet-id)
         caps-map (or (:capabilities core-st) {})
         blobs-map (merge (or (:blobs core-st) {}) (or (:capability-blobs core-st) {}))
         raw-entries
         (->> caps-map
              (keep (fn [[k ptr]]
                      (let [ptr-map (if (and (map? ptr) (:pointer ptr)) (:pointer ptr) ptr)
                            sub-k (if (vector? k) (first k) (:pointer/subnet ptr-map))
                            path-k (if (vector? k) (second k) (:pointer/path ptr-map))
                            cid (:pointer/target ptr-map)
                            blob (when cid (get blobs-map cid))]
                        (when (and (map? ptr-map) (map? blob)
                                   (or (nil? sub-filter) (= sub-filter (str sub-k))))
                          (let [unp (core-storage/unpack-capability-descriptor
                                     {:blob blob :pointer ptr-map :expected-path path-k})]
                            (when (and (:ok? unp)
                                       (= :capability/rpc-service (get-in unp [:capability :capability/type])))
                              (let [prov (:capability/provider (:capability unp))
                                    prov-canon (canonical-principal-key prov)
                                    seq-num (long (or (:seq unp) (:pointer/seq ptr-map) 0))]
                                (when (or (nil? peer-canon) (= peer-canon prov-canon))
                                  (let [svcs (get-in unp [:capability :capability/metadata :rpc-services])]
                                    (keep (fn [s]
                                            (let [ops-raw (:ops s)
                                                  ops-norm (when (and (sequential? ops-raw) (seq ops-raw))
                                                             (let [ks (mapv norm-enum-kw ops-raw)]
                                                               (when (every? keyword? ks) ks)))
                                                  ver (:version s)
                                                  ver-ok? (and (integer? ver) (pos? (long ver)))
                                                  raw-dh (:descriptor-hash s)
                                                  dh-ok? (or (nil? raw-dh)
                                                             (and (string? raw-dh)
                                                                  (boolean (re-matches #"[0-9a-fA-F]{64}" raw-dh))))]
                                              (when (and (map? s)
                                                         (string? (:service-id s))
                                                         (not (str/blank? (:service-id s)))
                                                         ver-ok?
                                                         ops-norm
                                                         dh-ok?
                                                         (safe-ech-int? (or (:price-ech s) 0)))
                                                (let [s-norm (assoc s :ops ops-norm :version (long ver))
                                                      dhash (or raw-dh
                                                                (compute-local-service-spec-hash s-norm))]
                                                  (assoc s-norm
                                                         :provider prov
                                                         :provider-canon prov-canon
                                                         :subnet-id (str sub-k)
                                                         :descriptor-hash dhash
                                                         :capability-cid (:cid unp)
                                                         :descriptor-seq seq-num
                                                         :advertise? true)))))
                                          (or svcs [])))))))))))
              (apply concat))
         deduped (reduce (fn [acc item]
                           (let [dk [(:provider-canon item) (:service-id item)]
                                 prev (get acc dk)]
                             (if (or (nil? prev)
                                     (> (long (:descriptor-seq item)) (long (:descriptor-seq prev))))
                               (assoc acc dk item)
                               acc)))
                         {}
                         raw-entries)]
     (->> (vals deduped)
          (mapv #(dissoc % :provider-canon))
          (sort-by #(vector (str (:provider %)) (str (:service-id %))))
          vec))))

(defn dry-run-quote-remote-service
  "BIP-057 Phase 2 (`Lumen H2`): Purely computes a canonical `:bitecho.rpc.quote/v1` dry-run quote
   from a peer's verified `:capability/rpc-service` descriptor in `core-st`. NEVER falls back to
   local `:service-gateway`."
  [core-st {:keys [peer service-id op subnet-id current-epoch ttl-epochs]}]
  (let [sid (norm-str service-id)
        op-kw (norm-enum-kw op)
        cur-ep (long (or current-epoch 0))
        ttl (max 1 (min max-quote-ttl-epochs (long (or ttl-epochs max-quote-ttl-epochs))))
        remote-svcs (resolve-remote-rpc-services core-st {:peer peer :subnet-id subnet-id})
        svc (first (filter #(= sid (:service-id %)) remote-svcs))]
    (cond
      (nil? svc)
      {:ok? false :error :rpc-service-not-registered :service-id sid :peer peer}

      (not (some #(= % op-kw) (:ops svc)))
      {:ok? false :error :rpc-op-not-registered :service-id sid :op op-kw :peer peer}

      :else
      (let [q (make-quote {:service-id sid
                           :op op-kw
                           :manifest-cid (:manifest-cid svc)
                           :descriptor-hash (:descriptor-hash svc)
                           :pricing-model (or (:pricing-model svc) :flat)
                           :max-price-ech (long (or (:price-ech svc) 0))
                           :settlement-mode (or (:settlement-mode svc) :burn)
                           :recipient-principal (:recipient-principal svc)
                           :quoted-epoch cur-ep
                           :quote-expires-epoch (+ cur-ep ttl)})]
        {:ok? true
         :peer (:provider svc)
         :subnet-id (:subnet-id svc)
         :quote q
         :quote-hash (compute-quote-hash q)}))))

;; =============================================================================
;; 8. Phase 3 Pilot: Native `:datalog-query` Mode B (`100 ECH`/read) Convergence
;; =============================================================================

(def native-datalog-service-id
  "Canonical service-id for native Mode B `:datalog-query` in `service-gateway` (`BIP-057` Phase 3)."
  "core.datalog")

(def native-datalog-default-price-ech
  "Bit-exact Mode B `:datalog-query` read price (`100 ECH`/read, `S-BIP057-R6`)."
  100)

(defn make-native-datalog-service-spec
  "BIP-057 Phase 3 (`S-BIP057-R6`): Builds a canonical `service-gateway` registration spec
   for native Mode B `:datalog-query` (`100 ECH`/read default, zero wire op-name changes)."
  ([] (make-native-datalog-service-spec nil))
  ([{:keys [price-ech settlement-mode recipient-principal reserve-ttl-ms split-policy advertise?]}]
   (let [eff-price (long (if (some? price-ech) price-ech native-datalog-default-price-ech))
         eff-mode (or settlement-mode :burn)
         ttl (max 1000 (min 90000 (long (or reserve-ttl-ms 30000))))
         base (cond-> {:service-id native-datalog-service-id
                       :version 1
                       :manifest-cid nil
                       :ops [:datalog-query]
                       :settlement-mode eff-mode
                       :recipient-principal recipient-principal
                       :pricing-model :flat
                       :price-ech eff-price
                       :reserve-ttl-ms ttl
                       :advertise? (boolean advertise?)}
                split-policy (assoc :split-policy split-policy))]
     (assoc base :descriptor-hash (compute-local-service-spec-hash base)))))

(defn admit-native-datalog-gateway-request
  "BIP-057 Phase 3 (`S-BIP057-R6`): Pure admission adapter for native `:datalog-query`
   requests carrying a `BIP-057` `:payment` map. Preserves two-phase reserve, HWM replay
   protection, and idempotent receipt caching without altering `:datalog-query` wire op-name."
  [gw-state req]
  (let [[gw' fx] (transition-gateway
                  gw-state
                  (assoc req
                         :type :admit-paid-rpc
                         :service-id native-datalog-service-id
                         :op :datalog-query))
        cached (first (filter #(= :return-cached-gateway-response (:effect %)) fx))
        disp (first (filter #(= :dispatch-gateway-service (:effect %)) fx))
        diag-fx (first (filter #(= :diagnose (:effect %)) fx))]
    (cond
      cached
      {:ok? true
       :cached? true
       :gateway gw'
       :result (:result cached)
       :settlement-receipt (:settlement-receipt cached)
       :effects fx}

      disp
      {:ok? true
       :cached? false
       :free? (boolean (:free? disp))
       :gateway gw'
       :lease-id (:lease-id disp)
       :generation (:generation disp)
       :effects fx}

      :else
      {:ok? false
       :gateway gw'
       :error (or (:reason diag-fx) :rpc-payment-rejected)
       :diagnose diag-fx
       :effects fx})))

(defn complete-native-datalog-gateway-request
  "BIP-057 Phase 3 (`S-BIP057-R6`): Pure completion/release adapter for native `:datalog-query`
   gateway execution, emitting dual-signed `:settlement-receipt` on success or releasing the
   reserve cleanly on failure."
  [gw-state req]
  (let [[gw' fx] (transition-gateway
                  gw-state
                  (assoc req :type :complete-paid-rpc))
        res-fx (first (filter #(= :send-gateway-response (:effect %)) fx))
        err-fx (first (filter #(= :send-gateway-error (:effect %)) fx))
        diag-fx (first (filter #(= :diagnose (:effect %)) fx))]
    (if res-fx
      {:ok? true
       :gateway gw'
       :result (:result res-fx)
       :settlement-receipt (:settlement-receipt res-fx)
       :effects fx}
      {:ok? false
       :gateway gw'
       :error (or (:error err-fx) (:reason diag-fx) :datalog-query-failed)
       :diagnose diag-fx
       :effects fx})))

;; =============================================================================
;; 11. Phase 3 Dormant Enablement Wiring (Default-OFF CLI Flags & WAL Init)
;; =============================================================================

(defn- parse-pos-ech-int-strict
  [raw flag-name]
  (let [s (str/trim (str raw))]
    (when-not (re-matches #"[0-9]+" s)
      (throw (ex-info (str "Invalid " flag-name ": " (pr-str raw) " (expected positive integer)")
                      {:error :invalid-service-gateway-flag :flag flag-name :value raw})))
    (let [n #?(:clj (Long/parseLong s) :cljs (js/parseInt s 10))]
      (when-not (and (safe-ech-int? n) (pos? n))
        (throw (ex-info (str "Invalid " flag-name ": " (pr-str raw) " (expected positive integer)")
                        {:error :invalid-service-gateway-flag :flag flag-name :value raw})))
      n)))

(defn- parse-settlement-mode-strict
  [raw flag-name]
  (let [s (str/lower-case (str/trim (str (if (keyword? raw) (name raw) raw))))]
    (case s
      "burn" :burn
      "escrow" :escrow
      (throw (ex-info (str "Invalid " flag-name ": " (pr-str raw) " (expected burn or escrow)")
                      {:error :invalid-service-gateway-flag :flag flag-name :value raw})))))

(defn parse-service-gateway-cli-flags
  "BIP-057 Phase 3 (`L1`–`L3`): Purely parses optional operator CLI flags for the native
   `:datalog-query` service gateway (`--enable-datalog-service-gateway`,
   `--datalog-service-price-ech <pos-int>`, `--datalog-service-settlement-mode burn|escrow`,
   `--datalog-service-advertise`). Returns `{}` when omitted (strictly default-OFF); fails
   closed with `ex-info` on invalid or missing flag values."
  [args]
  (let [argv (vec (or args []))]
    (loop [i 0
           acc {}]
      (if (>= i (count argv))
        acc
        (let [a (str (nth argv i))]
          (cond
            (= a "--enable-datalog-service-gateway")
            (recur (inc i) (assoc acc :enable-datalog-service-gateway? true))

            (= a "--datalog-service-advertise")
            (recur (inc i) (assoc acc :datalog-service-advertise? true))

            (= a "--datalog-service-price-ech")
            (if (< (inc i) (count argv))
              (recur (+ i 2)
                     (assoc acc :datalog-service-price-ech
                            (parse-pos-ech-int-strict (nth argv (inc i)) "--datalog-service-price-ech")))
              (throw (ex-info "Missing value for --datalog-service-price-ech"
                              {:error :missing-flag-value :flag "--datalog-service-price-ech"})))

            (str/starts-with? a "--datalog-service-price-ech=")
            (let [v (subs a (count "--datalog-service-price-ech="))]
              (recur (inc i)
                     (assoc acc :datalog-service-price-ech
                            (parse-pos-ech-int-strict v "--datalog-service-price-ech"))))

            (= a "--datalog-service-settlement-mode")
            (if (< (inc i) (count argv))
              (recur (+ i 2)
                     (assoc acc :datalog-service-settlement-mode
                            (parse-settlement-mode-strict (nth argv (inc i)) "--datalog-service-settlement-mode")))
              (throw (ex-info "Missing value for --datalog-service-settlement-mode"
                              {:error :missing-flag-value :flag "--datalog-service-settlement-mode"})))

            (str/starts-with? a "--datalog-service-settlement-mode=")
            (let [v (subs a (count "--datalog-service-settlement-mode="))]
              (recur (inc i)
                     (assoc acc :datalog-service-settlement-mode
                            (parse-settlement-mode-strict v "--datalog-service-settlement-mode"))))

            :else
            (recur (inc i) acc)))))))

(defn resolve-native-datalog-gateway-policy
  "BIP-057 Phase 3 (`L1`–`L3`): Purely validates and resolves the native `:datalog-query`
   service gateway policy from `cfg`. Strictly default-OFF (`{:enabled? false}`) unless
   `:enable-datalog-service-gateway?` is explicitly `true`."
  [cfg]
  (let [m (or cfg {})
        raw-en (:enable-datalog-service-gateway? m)
        _ (when (and (some? raw-en) (not (boolean? raw-en)))
            (throw (ex-info (str "Invalid :enable-datalog-service-gateway?: " (pr-str raw-en))
                            {:error :invalid-service-gateway-config :key :enable-datalog-service-gateway?})))
        raw-adv (:datalog-service-advertise? m)
        _ (when (and (some? raw-adv) (not (boolean? raw-adv)))
            (throw (ex-info (str "Invalid :datalog-service-advertise?: " (pr-str raw-adv))
                            {:error :invalid-service-gateway-config :key :datalog-service-advertise?})))
        price (if (contains? m :datalog-service-price-ech)
                (parse-pos-ech-int-strict (:datalog-service-price-ech m) ":datalog-service-price-ech")
                100)
        mode (if (contains? m :datalog-service-settlement-mode)
               (parse-settlement-mode-strict (:datalog-service-settlement-mode m) ":datalog-service-settlement-mode")
               :burn)]
    {:enabled? (true? raw-en)
     :price-ech price
     :settlement-mode mode
     :advertise? (true? raw-adv)}))

(defn init-native-datalog-gateway-state
  "BIP-057 Phase 3 (`L1`–`L3`) + BIP-059 S0: Purely initializes a native `:datalog-query`
   `service-gateway` state without storing `:provider-privkey` in reducer state, replaying any
   persisted `wal-lines` via `replay-wal-lines`, preserving replay `:boot-diagnostics` (Rule 5),
   and registering `make-native-datalog-service-spec` (`core.datalog`)."
  [{:keys [provider-principal provider-privkey provider-sign-fn signing-configured?
           price-ech settlement-mode advertise? wal-lines now-ms]}]
  (let [init-opts {:provider-principal provider-principal
                   :signing-configured? (boolean (or signing-configured? (some? provider-privkey) (fn? provider-sign-fn)))}
        {:keys [state diagnostics]} (if (seq wal-lines)
                                      (replay-wal-lines init-opts wal-lines (long (or now-ms 0)))
                                      {:state (init-gateway-state init-opts) :diagnostics []})
        spec (make-native-datalog-service-spec
              (cond-> {:advertise? (true? advertise?)}
                (some? price-ech) (assoc :price-ech price-ech)
                (some? settlement-mode) (assoc :settlement-mode settlement-mode)))
        [st' reg-fx] (transition-gateway state {:type :register-service :service spec})
        reg-diags (filterv #(= :diagnose (:effect %)) reg-fx)]
    (assoc st' :boot-diagnostics (into (vec (or diagnostics [])) reg-diags))))

(defn format-service-wire
  "Formats a service descriptor map into canonical JSON/wire string-keyed map."
  ([s] (format-service-wire s nil))
  ([s {:keys [advertise-override]}]
   (cond-> {"service_id" (:service-id s)
            "version" (:version s)
            "manifest_cid" (:manifest-cid s)
            "ops" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) (:ops s))
            "pricing_model" (name (or (:pricing-model s) :flat))
            "price_ech" (:price-ech s)
            "settlement_mode" (name (or (:settlement-mode s) :burn))
            "recipient_principal" (:recipient-principal s)
            "descriptor_hash" (:descriptor-hash s)
            "advertise" (if (some? advertise-override) advertise-override (boolean (:advertise? s)))}
     (:provider s) (assoc "provider" (:provider s))
     (:subnet-id s) (assoc "subnet_id" (:subnet-id s)))))

(defn format-quote-response-wire
  "Formats a `dry-run-quote-*` result into canonical JSON/wire response map."
  [q-res sid]
  (if (:ok? q-res)
    (let [q (:quote q-res)]
      (cond-> {"ok" true
               "quote_hash" (:quote-hash q-res)
               "quote" {"schema" (subs (str (:schema q)) 1)
                        "service_id" (:service-id q)
                        "op" (if (keyword? (:op q)) (subs (str (:op q)) 1) (str (:op q)))
                        "manifest_cid" (:manifest-cid q)
                        "descriptor_hash" (:descriptor-hash q)
                        "pricing_model" (name (:pricing-model q))
                        "max_price_ech" (:max-price-ech q)
                        "settlement_mode" (name (:settlement-mode q))
                        "recipient_principal" (:recipient-principal q)
                        "quoted_epoch" (:quoted-epoch q)
                        "quote_expires_epoch" (:quote-expires-epoch q)}}
        (:peer q-res) (assoc "peer" (:peer q-res))
        (:subnet-id q-res) (assoc "subnet_id" (:subnet-id q-res))))
    {"ok" false
     "error" (name (or (:error q-res) :rpc-quote-failed))
     "service_id" sid}))
