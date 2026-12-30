(ns bitecho.rpc.service-gateway
  "BIP-057 Pure Sans-IO Paid RPC Protocol, Crypto, Quote & CLI Helpers (`Rule 2`).
   - Zero atoms, zero I/O, zero static `sci.core`/`edamame` requires (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`).
   - Stateful RPC admission, two-phase WAL leases, and WAL replay live exclusively in
     `bitecho.rpc.pipeline` (consolidated in BIP-063 Wave 2).
   - Implements:
     * Canonical Fressian hashing (`canonical-payload-sha256`, `compute-local-service-spec-hash`,
       `compute-quote-hash`, `compute-receipt-id`) — never `pr-str`.
     * Dual-signed settlement receipts (`:caller-auth` binding `[req-id payload-sha256]` + `:provider-sig`)
       with `BIP-049` `min-burn-floor-bps = 2500` (`physics/receipt/split-rollup-charge`) on `:escrow`.
     * Wire payment normalization (`normalize-wire-payment`), local channel metadata derivation
       (`resolve-local-channel-meta`), escrow refund guard (`can-refund-escrow?`), dry-run quotes,
       and native `:datalog-query` CLI flag / policy helpers."
  (:require
   [bitecho.crypto :as crypto]
   [bitecho.crypto.pqc :as pqc]
   [bitecho.crypto.principal :as principal]
   [bitecho.economy.account :as account]
   [bitecho.fressian :as fressian]
   [bitecho.hub.common :as hub-common]
   [bitecho.physics.receipt :as receipt]
   [bitecho.rpc.registry :as registry]
   [bitecho.storage.chunk-constants :as chunk-const]
   [clojure.string :as str]
   [clojure.walk :as walk]))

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

(def ^:private norm-str hub-common/svc-norm-str)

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

(def compute-local-service-spec-hash "Re-export of `bitecho.hub.common/compute-local-service-spec-hash`." hub-common/compute-local-service-spec-hash)

(def make-quote "Re-export of `bitecho.hub.common/make-quote`." hub-common/make-quote)

(def compute-quote-hash "Re-export of `bitecho.hub.common/compute-quote-hash`." hub-common/compute-quote-hash)

(defn- gw-canonical-principal
  [v]
  (when (some? v)
    (let [s (str/lower-case (str/trim (str v)))]
      (when-not (str/blank? s)
        (or (principal/canonical-raw32-hex s)
            (principal/canonical-principal-id s {:allow-v0? true})
            s)))))

(defn canonical-caller-auth-payload
  "Canonical signing payload for `:caller-auth` binding `[req-id payload-sha256]` (`Axiom M1`)."
  [{:keys [channel-id holder recipient-principal settlement-mode max-price-ech seq quote-hash req-id payload-sha256]}]
  ["bitecho-rpc-caller-auth-v1"
   {:channel-id (str channel-id)
    :holder (gw-canonical-principal holder)
    :recipient-principal (when recipient-principal (gw-canonical-principal recipient-principal))
    :settlement-mode settlement-mode
    :max-price-ech (long (or max-price-ech 0))
    :seq (long (or seq 0))
    :quote-hash (chunk-const/normalize-cid64 quote-hash)
    :req-id (str req-id)
    :payload-sha256 (chunk-const/normalize-cid64 payload-sha256)}])

(def ^:private principal-proof-context
  "Domain-separated principal proof context for BIP-057 caller-auth and settlement receipts."
  :tx)

(defn- principals-match?
  [a b rotation-registry]
  (cond
    (and (nil? a) (nil? b)) true
    (or (nil? a) (nil? b)) false
    (principal/principal-equal? a b rotation-registry) true
    :else (= (gw-canonical-principal a) (gw-canonical-principal b))))

(defn hex-normalize-proof
  "Recursively converts raw byte arrays (`fressian/bytes?`) inside PQC proof/WAL
   structures to lowercase hex strings so `(pr-str record)` emits readable EDN
   without `#object[...]` tags across JVM and CLJS."
  [v]
  (walk/postwalk #(if (fressian/bytes? %) (fressian/bytes->hex %) %) v))

(defn- sign-principal-proof-for-gateway
  [signer msg]
  (let [dsa-prov (or (:dsa-provider signer) (pqc/default-mldsa65-provider))
        sign-one #(:proof (principal/sign-principal-proof (assoc % :context principal-proof-context) msg dsa-prov))]
    (hex-normalize-proof
     (if (= :multisig-mldsa65 (:signer-alg signer))
       {:principal-id (:principal-id signer)
        :signer-alg :multisig-mldsa65
        :multisig-descriptor (:multisig-descriptor signer)
        :member-proofs (or (:member-proofs signer) (mapv sign-one (:member-signers signer)))
        :context principal-proof-context}
       (sign-one signer)))))

(declare normalize-proof-map)

(defn- verify-gateway-principal-proof
  [proof expected-principal msg {:keys [rotation-registry require-pqc-identity?]}]
  (let [proof (normalize-proof-map proof)]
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
            :allow-v0? (not (true? require-pqc-identity?))}))))))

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
            (not= (chunk-const/normalize-cid64 (:quote-hash caller-auth)) (chunk-const/normalize-cid64 quote-hash))
            (not= (str (:req-id caller-auth)) (str req-id))
            (not= (chunk-const/normalize-cid64 (:payload-sha256 caller-auth)) (chunk-const/normalize-cid64 payload-sha256)))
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
     (gw-canonical-principal provider-principal)
     (gw-canonical-principal sender)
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
      (assoc body :provider-principal-proof (hex-normalize-proof sig-val))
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

(defn can-refund-escrow?
  "BIP-057 §4.3 (`Axiom M3` / `Prism M3` / `Lumen H2`): Returns `false` if EITHER an active
   in-flight lease exists on `channel-id` OR any pinned unclaimed `:escrow` receipt exists
   for `channel-id` within its claim window (`current-epoch <= claim-deadline-epoch`),
   blocking caller refund so provider cannot execute-then-go-unpaid."
  [state channel-id current-epoch]
  (let [cur-ep (long (or current-epoch 0))
        has-active? (boolean (some (fn [[_ r]] (= channel-id (:channel-id r)))
                                   (:active-leases state)))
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

(defn- norm-kw-key
  [k]
  (if (string? k) (keyword (str/replace (str/replace (str/trim k) #"^:+" "") "_" "-")) k))

(def ^:private norm-enum-kw hub-common/svc-norm-enum-kw)

(defn- norm-map
  [m]
  (when (map? m) (reduce-kv #(assoc %1 (norm-kw-key %2) %3) {} m)))

(defn- norm-enums
  [m ks]
  (reduce #(if (contains? %1 %2) (update %1 %2 norm-enum-kw) %1) m ks))

(defn normalize-proof-map
  "Recursively normalizes JSON/wire `:principal-proof` / `:provider-principal-proof` maps."
  [p]
  (when-let [m (norm-map p)]
    (cond-> (norm-enums m [:signer-alg :context])
      (map? (:signer-pk m)) (update :signer-pk norm-map)
      (map? (:sig m)) (update :sig #(-> % norm-map (norm-enums [:sig-alg])))
      (map? (:multisig-descriptor m)) (update :multisig-descriptor norm-map)
      (sequential? (:member-proofs m)) (update :member-proofs #(mapv normalize-proof-map %)))))

(defn normalize-wire-payment
  "BIP-057 Phase 1b (`Lumen M3`) & Gate HH-1b (`L1`): Normalizes wire `:payment` maps
   (including string `snake_case` JSON maps and nested `:principal-proof` maps)."
  [p]
  (when-let [m0 (norm-map p)]
    (cond-> (norm-enums m0 [:settlement-mode :pricing-model])
      (map? (:principal-proof m0)) (update :principal-proof normalize-proof-map)
      (map? (:provider-principal-proof m0)) (update :provider-principal-proof normalize-proof-map)
      (map? (:quote-binding m0)) (update :quote-binding #(-> % norm-map (norm-enums [:settlement-mode :pricing-model :op])))
      (map? (:caller-auth m0)) (update :caller-auth #(let [c (-> % norm-map (norm-enums [:settlement-mode]))]
                                                       (cond-> c
                                                         (map? (:principal-proof c))
                                                         (update :principal-proof normalize-proof-map)))))))

(def ^:private canonical-principal-key hub-common/svc-canonical-principal)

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
         find-entry #(cond (and ch-id (map? %)) (get % ch-id)
                           (and ch-id (sequential? %)) (some (fn [e] (when (= (:dac-id e) ch-id) e)) %))
         faucet-entry (find-entry (:faucet-spend-dacs core-st))
         spend-entry (find-entry (:spend-dacs core-st))
         escrow-entry (account/resolve-voucher-channel core-st ch-id)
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

(defn- project-service-base
  [s]
  {:service-id (:service-id s)
   :version (long (or (:version s) 1))
   :ops (vec (or (:ops s) []))
   :pricing-model (or (:pricing-model s) :flat)
   :price-ech (long (or (:price-ech s) 0))
   :settlement-mode (or (:settlement-mode s) :burn)
   :reserve-ttl-ms (long (or (:reserve-ttl-ms s) default-reserve-ttl-ms))})

(defn build-rpc-service-capability-metadata
  "BIP-057 Phase 2 (`Lumen #4`): Projects opt-in advertised (`:advertise? true`) service specs
   into a compact, non-cyclic `:capability/rpc-service` metadata map. Excludes private services
   and omits `:descriptor-hash` (the blob's own `:blob/cid` IS the descriptor hash)."
  [services]
  {:schema :bitecho.rpc.services/v1
   :rpc-services (->> (or services [])
                      (filter #(and (map? %) (true? (:advertise? %))))
                      (sort-by #(str (:service-id %)))
                      (mapv (fn [s]
                              (cond-> (project-service-base s)
                                (:manifest-cid s) (assoc :manifest-cid (:manifest-cid s))
                                (:recipient-principal s) (assoc :recipient-principal (:recipient-principal s))))))})

(def max-quote-ttl-epochs "Re-export of `bitecho.hub.common/max-quote-ttl-epochs`." hub-common/max-quote-ttl-epochs)

(defn list-registered-services
  "BIP-057 Phase 2 (`Lumen H2`): Purely lists registered gateway services for `ctl service list`.
   Defaults to advertised (`:advertise? true`) services only unless `{:include-private? true}`
   is explicitly passed by a local operator."
  ([state]
   (list-registered-services state nil))
  ([state {:keys [include-private?]}]
   (->> (vals (or (get-in state [:registry :services]) (:services state) {}))
        (filter #(or (true? include-private?) (true? (:advertise? %))))
        (sort-by #(str (:service-id %)))
        (mapv #(assoc (project-service-base %)
                      :manifest-cid (:manifest-cid %)
                      :recipient-principal (:recipient-principal %)
                      :descriptor-hash (:descriptor-hash %)
                      :advertise? (boolean (:advertise? %)))))))

(defn dry-run-quote-service
  "BIP-057 Phase 2/3 (`Axiom M1`, `Lumen L1`): Purely computes a canonical `:bitecho.rpc.quote/v1`
   dry-run quote for `ctl service quote` without mutating gateway state or reserving balance.
   Refuses `:advertise? false` private services unless `{:include-private? true}` is explicitly passed."
  [state {:keys [service-id op current-epoch ttl-epochs include-private?]}]
  (let [sid (norm-str service-id)
        svc (when sid (or (get-in state [:registry :services sid]) (get-in state [:services sid])))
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

(def resolve-remote-rpc-services "Re-export of `bitecho.hub.common/resolve-remote-rpc-services`." hub-common/resolve-remote-rpc-services)

(def dry-run-quote-remote-service "Re-export of `bitecho.hub.common/dry-run-quote-remote-service`." hub-common/dry-run-quote-remote-service)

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

;; =============================================================================
;; 11. Phase 3 Dormant Enablement Wiring (Default-OFF CLI Flags & WAL Init)
;; =============================================================================

(defn- parse-pos-ech-int-strict
  [raw flag-name]
  (let [s (str/trim (str raw))
        n (when (re-matches #"[0-9]+" s) #?(:clj (Long/parseLong s) :cljs (js/parseInt s 10)))]
    (if (and (number? n) (safe-ech-int? n) (pos? n))
      n
      (throw (ex-info (str "Invalid " flag-name ": " (pr-str raw) " (expected positive integer)")
                      {:error :invalid-service-gateway-flag :flag flag-name :value raw})))))

(defn- parse-settlement-mode-strict
  [raw flag-name]
  (case (str/lower-case (str/trim (str (if (keyword? raw) (name raw) raw))))
    "burn" :burn
    "escrow" :escrow
    (throw (ex-info (str "Invalid " flag-name ": " (pr-str raw) " (expected burn or escrow)")
                    {:error :invalid-service-gateway-flag :flag flag-name :value raw}))))

(defn parse-service-gateway-cli-flags
  "BIP-057 Phase 3 (`L1`–`L3`): Purely parses optional operator CLI flags for the native
   `:datalog-query` service gateway (`--enable-datalog-service-gateway`,
   `--datalog-service-price-ech <pos-int>`, `--datalog-service-settlement-mode burn|escrow`,
   `--datalog-service-advertise`). Returns `{}` when omitted (strictly default-OFF); fails
   closed with `ex-info` on invalid or missing flag values."
  [args]
  (let [argv (vec (or args []))
        bool-flags {"--enable-datalog-service-gateway" :enable-datalog-service-gateway?
                    "--datalog-service-advertise" :datalog-service-advertise?}
        val-flags {"--datalog-service-price-ech" [:datalog-service-price-ech parse-pos-ech-int-strict]
                   "--datalog-service-settlement-mode" [:datalog-service-settlement-mode parse-settlement-mode-strict]}]
    (loop [i 0 acc {}]
      (if (>= i (count argv))
        acc
        (let [a (str (nth argv i))
              eq-idx (str/index-of a "=")
              flag (if eq-idx (subs a 0 eq-idx) a)]
          (cond
            (and (not eq-idx) (contains? bool-flags a))
            (recur (inc i) (assoc acc (get bool-flags a) true))

            (contains? val-flags flag)
            (let [[k parse-fn] (get val-flags flag)]
              (if eq-idx
                (recur (inc i) (assoc acc k (parse-fn (subs a (inc eq-idx)) flag)))
                (if (< (inc i) (count argv))
                  (recur (+ i 2) (assoc acc k (parse-fn (nth argv (inc i)) flag)))
                  (throw (ex-info (str "Missing value for " flag)
                                  {:error :missing-flag-value :flag flag})))))

            :else
            (recur (inc i) acc)))))))

(defn resolve-native-datalog-gateway-policy
  "BIP-057 Phase 3 (`L1`–`L3`): Purely validates and resolves the native `:datalog-query`
   service gateway policy from `cfg`. Strictly default-OFF (`{:enabled? false}`) unless
   `:enable-datalog-service-gateway?` is explicitly `true`."
  [cfg]
  (let [m (or cfg {})]
    (doseq [k [:enable-datalog-service-gateway? :datalog-service-advertise?]]
      (let [v (get m k)]
        (when (and (some? v) (not (boolean? v)))
          (throw (ex-info (str "Invalid " k ": " (pr-str v))
                          {:error :invalid-service-gateway-config :key k})))))
    {:enabled? (true? (:enable-datalog-service-gateway? m))
     :price-ech (if (contains? m :datalog-service-price-ech)
                  (parse-pos-ech-int-strict (:datalog-service-price-ech m) ":datalog-service-price-ech")
                  100)
     :settlement-mode (if (contains? m :datalog-service-settlement-mode)
                        (parse-settlement-mode-strict (:datalog-service-settlement-mode m) ":datalog-service-settlement-mode")
                        :burn)
     :advertise? (true? (:datalog-service-advertise? m))}))

(def format-service-wire "Re-export of `bitecho.hub.common/format-service-wire`." hub-common/format-service-wire)

(def format-quote-response-wire "Re-export of `bitecho.hub.common/format-quote-response-wire`." hub-common/format-quote-response-wire)
