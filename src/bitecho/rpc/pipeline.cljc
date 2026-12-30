(ns bitecho.rpc.pipeline
  "BIP-059 Phase A Wave S4 (`S4a-1`): Single-Authority Pure Sans-IO 8-Stage Call Pipeline
   & Two-Phase WAL Commit Barrier.
   - Integrates S1 (`bitecho.fx`, `bitecho.util.bucket`, `bitecho.util.window`),
     S2 (`bitecho.crypto.principal`, live `bitecho.core.grant/authorized?`), and
     S4 (`bitecho.rpc.registry`).
   - Enforces the strict 5-tag WAL freeze (`:reserve`, `:commit`, `:release`, `:escrow-settled`,
     `:compaction-meta`) for lossless canary rollback to `7ba412c`.
   - Enforces two-phase WAL atomicity (`H1`): RAM `:committed-receipts` / `:channel-hwm` and
     `:fx/send` NEVER fire until shell WAL fsync returns `{:ok? true}`.
   - Enforces per-service + per-lease generation fencing (`H2a`/`H2b`): stale callbacks NEVER
     release live leases; disabling Service B NEVER wedges Service A.
   - Enforces Axiom `2847` M1 (`:durable-ring` fail-closed `:devops-idempotency-ring-full`,
     `:wal-pinned` escrow auto-unpin strictly past BOTH `claim-deadline-epoch` AND
     `:replay-window-epochs`, plus `:max-pinned-escrows` cap) and L1 (cheap non-charging
     `:replay-hits-count` + `:rpc-idempotent-replay-hit` diagnose).
   - `0` atoms, `0` wall-clock, `0` private keys in state, `0` `pr-str`, `0` SCI/Edamame,
     `0` direct `:diagnostics` updates."
  (:require [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rpc.registry :as registry]
            [bitecho.schema :as schema]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.util.bucket :as bucket]
            [bitecho.util.window :as window]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.walk :as walk]))

(def settlement-receipt-schema
  "Canonical schema keyword for dual-signed `BIP-057` settlement receipts."
  :bitecho.rpc.settlement-receipt/v1)

(def ^:const default-reserve-ttl-ms
  "Default reserve TTL (`60s >= 9 * 5s + 15s`), overridable per service."
  60000)

(def ^:const default-wal-compaction-records
  "Default WAL compaction trigger in records (`Prism L2`)."
  8192)

(def ^:const default-wal-compaction-bytes
  "Default WAL compaction trigger in bytes (`4 MiB`, `Prism L2`)."
  (* 4 1024 1024))

(defn safe-ech-int?
  "True iff `x` is a non-negative integer within `[0, max-safe-integer]`."
  [x]
  (receipt/safe-nat-int? x))

(defn safe-pos-seq?
  "True iff `x` is a positive integer within `[1, max-safe-integer]`."
  [x]
  (boolean (and (integer? x) (>= x 1) (<= x receipt/max-safe-integer))))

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

(defn- norm-kw-key
  [k]
  (if (string? k) (keyword (str/replace (str/replace (str/trim k) #"^:+" "") "_" "-")) k))

(defn- norm-map
  [m]
  (when (map? m) (reduce-kv #(assoc %1 (norm-kw-key %2) %3) {} m)))

(defn- norm-enums
  [m ks]
  (reduce #(if (contains? %1 %2) (update %1 %2 hub-common/svc-norm-enum-kw) %1) m ks))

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
  "Verifies a dual-signed `bitecho.rpc.settlement-receipt/v1`."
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
                   min-burn (+ (* q receipt/min-burn-floor-bps)
                               (quot (+ (* r receipt/min-burn-floor-bps) (dec receipt/bps-denominator))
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
   for `channel-id` within its claim window (`current-epoch <= claim-deadline-epoch`)."
  [state channel-id current-epoch]
  (let [cur-ep (long (or current-epoch 0))
        has-active? (boolean (some (fn [[_ r]] (= channel-id (:channel-id r)))
                                   (:active-leases state)))
        has-pinned? (boolean (some (fn [[_ entry]]
                                     (and (:pinned-unclaimed-escrow? entry)
                                          (= channel-id (get-in entry [:receipt :dac-id]))
                                          (<= cur-ep (long (or (:claim-deadline-epoch entry) receipt/max-safe-integer)))))
                                   (:committed-receipts state)))]
    (not (or has-active? has-pinned?))))

(defn needs-wal-compaction?
  "BIP-057 §4.3 (`Prism L2`): Returns true when WAL exceeds record or byte compaction threshold."
  [state wal-bytes]
  (boolean
   (or (>= (long (or (:wal-record-count state) 0)) default-wal-compaction-records)
       (>= (long (or wal-bytes 0)) default-wal-compaction-bytes))))

(defn resolve-local-channel-meta
  "BIP-057 Phase 1b/2 (`Axiom L2`, `Lumen H2/L3`, `Prism L2`): Derives `:channel-cap`,
   `:channel-expiry-epoch`, and `:faucet-dac?` strictly from local verified `core-st` maps."
  ([core-st channel-id current-epoch]
   (resolve-local-channel-meta core-st channel-id current-epoch nil))
  ([core-st channel-id current-epoch {:keys [sender settlement-mode require-explicit-holder? rotation-registry]}]
   (let [ch-id (when (and (string? channel-id) (not (str/blank? channel-id))) channel-id)
         cur-ep (long (or current-epoch 0))
         sender-norm (hub-common/svc-canonical-principal sender)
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
                      (let [h (hub-common/svc-canonical-principal (or (:holder entry) (:holder-pubkey entry) (:owner entry) (:payer entry)))]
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
   into a compact, non-cyclic `:capability/rpc-service` metadata map."
  [services]
  {:schema :bitecho.rpc.services/v1
   :rpc-services (->> (or services [])
                      (filter #(and (map? %) (true? (:advertise? %))))
                      (sort-by #(str (:service-id %)))
                      (mapv (fn [s]
                              (cond-> (project-service-base s)
                                (:manifest-cid s) (assoc :manifest-cid (:manifest-cid s))
                                (:recipient-principal s) (assoc :recipient-principal (:recipient-principal s))))))})

(defn list-registered-services
  "BIP-057 Phase 2 (`Lumen H2`): Purely lists registered gateway services for `ctl service list`."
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
   dry-run quote for `ctl service quote` without mutating gateway state or reserving balance."
  [state {:keys [service-id op current-epoch ttl-epochs include-private?]}]
  (let [sid (hub-common/svc-norm-str service-id)
        svc (when sid (or (get-in state [:registry :services sid]) (get-in state [:services sid])))
        op-kw (hub-common/svc-norm-enum-kw op)
        cur-ep (long (or current-epoch 0))
        ttl (max 1 (min hub-common/max-quote-ttl-epochs (long (or ttl-epochs hub-common/max-quote-ttl-epochs))))]
    (cond
      (or (nil? svc)
          (and (not (true? include-private?))
               (not (true? (:advertise? svc)))))
      {:ok? false :error :rpc-service-not-registered :service-id sid}

      (not (some #(= % op-kw) (:ops svc)))
      {:ok? false :error :rpc-op-not-registered :service-id sid :op op-kw}

      :else
      (let [q (hub-common/make-quote {:service-id sid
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
         :quote-hash (hub-common/compute-quote-hash q)}))))

(def frozen-wal-kinds
  "Strict Phase-A 5-tag WAL freeze matching `7ba412c` `service_gateway/replay-wal-lines`."
  #{:reserve :commit :release :escrow-settled :compaction-meta})

(def ^:const default-active-reserve-cap
  "Default maximum concurrent active leases across all services."
  256)

(def ^:const default-committed-ring-cap
  "Default maximum non-pinned committed receipts retained in `:committed-receipts`."
  1024)

(def ^:const default-durable-ring-cap
  "Default bounded capacity of `:durable-ring` DevOps idempotency map (fail-closed when full)."
  1024)

(def ^:const default-max-pinned-escrows
  "Default maximum simultaneously pinned unclaimed `:escrow` receipts."
  512)

(def ^:const default-replay-window-epochs
  "Default replay-window buffer past `:claim-deadline-epoch` before auto-unpinning escrows."
  64)

(def ^:const max-hwm-reserves-per-channel
  "Maximum concurrent in-flight reserves per `:escrow` HWM channel (`1`)."
  1)

(def ^:const max-burn-reserves-per-caller
  "Maximum concurrent in-flight reserves per `[sender service-id]` for `:burn`."
  2)

(def ^:const default-nullifier-retention-epochs
  "Retention window in epochs for committed Spend-DAC storage voucher nullifiers."
  64)

(defn- send-fx
  [lease extra]
  (merge {:fx/type :fx/send} (select-keys lease [:sender :service-id :op :req-id]) extra))

(defn- wal-fx
  [lease-id rec]
  {:fx/type :fx/persist :op :wal-append-fsync :lease-id lease-id :record rec})

(defn- release-wal-fx
  [lease-id reason now-ms]
  (wal-fx lease-id {:kind :release :lease-id lease-id :reason reason :now-ms now-ms}))

(defn- norm-cid64
  [x]
  (when-let [s (schema/norm-str x)]
    (let [lc (str/lower-case s)]
      (when (schema/valid-cid64? lc) lc))))

(defn- pos-or [v d] (long (max 1 (if (schema/pos-int-val? v) v d))))

(defn init-pipeline-state
  "Initializes the pure Sans-IO single-authority Call pipeline state (`0` private keys in state)."
  ([] (init-pipeline-state {}))
  ([{:keys [provider-principal signing-configured? role
            active-reserve-cap committed-ring-cap durable-ring-cap
            max-pinned-escrows replay-window-epochs
            bucket-opts window-opts]}]
   {:generation 1
    :lease-seq 0
    :paid-admission-halted? false
    :provider-principal (when provider-principal
                          (principal/canonical-principal-id provider-principal {:allow-v0? true}))
    :signing-configured? (boolean signing-configured?)
    :registry (registry/init-registry {:role (or role :node)})
    :buckets (bucket/init-buckets (merge {:capacity 120 :refill-per-sec 20 :max-keys 4096 :max-concurrency 32}
                                         bucket-opts))
    :window (window/init-window (merge {:max-seen 4096 :ttl-ms 300000} window-opts))
    :active-reserve-cap (pos-or active-reserve-cap default-active-reserve-cap)
    :committed-ring-cap (pos-or committed-ring-cap default-committed-ring-cap)
    :durable-ring-cap (pos-or durable-ring-cap default-durable-ring-cap)
    :max-pinned-escrows (pos-or max-pinned-escrows default-max-pinned-escrows)
    :replay-window-epochs (long (max 0 (if (schema/nat-int-val? replay-window-epochs) replay-window-epochs default-replay-window-epochs)))
    :active-leases {}
    :active-by-idemp {}
    :committed-receipts {}
    :committed-order []
    :idempotency-ring {}
    :window-cache {}
    :window-cache-order []
    :channel-hwm {}
    :seen-nullifiers-by-epoch {}
    :voucher-stats {:charged 0 :replayed 0 :cap-exceeded 0 :invalid-voucher 0}
    :replay-hits-count 0
    :wal-record-count 0}))

(defn register-service
  "Registers a service descriptor into the pipeline's registry."
  [state desc]
  (let [[reg' fx] (registry/register-service (:registry state) desc)]
    [(assoc state :registry reg') fx]))

(defn lease-alive?
  "Returns true iff `lease-id` is currently `:executing` in `state` and not expired at `now-ms`."
  [state lease-id now-ms]
  (let [lease (get-in state [:active-leases lease-id])]
    (boolean (and (map? lease)
                  (= :executing (:phase lease))
                  (< (long (or now-ms 0)) (long (:expires-at-ms lease)))))))

(defn- count-vals [m pred] (reduce-kv #(if (pred %3) (inc %1) %1) 0 m))
(defn- pinned-escrow-count [state] (count-vals (:committed-receipts state) :pinned-unclaimed-escrow?))
(defn- active-escrow-count [state] (count-vals (:active-leases state) #(= :escrow (:settlement-mode %))))
(defn- active-count-for-retention [state retention] (count-vals (:active-leases state) #(= retention (:retention %))))

(defn- merge-commit-hwm
  "Monotonically merges a `:commit` delta into `:channel-hwm` (closing Nexus H1 concurrent `:burn`
   race + Lumen H1 cold-gateway `core-spent` floor) while staying compatible with legacy WAL records."
  [cur-hwm {:keys [seq actual-charge-ech reserve-base-spent expiry-epoch hwm]}]
  (let [cur-seq (long (or (:seq cur-hwm) 0))
        cur-spent (long (or (:spent cur-hwm) 0))
        cur-exp (long (or (:expiry-epoch cur-hwm) 0))
        rec-seq (long (or seq (:seq hwm) 0))
        rec-exp (long (or expiry-epoch (:expiry-epoch hwm) 0))
        base-spent (if (schema/nat-int-val? reserve-base-spent) (long reserve-base-spent) 0)
        merged-spent (if (schema/nat-int-val? actual-charge-ech)
                       (+ (max cur-spent base-spent) (long actual-charge-ech))
                       (max cur-spent (long (or (:spent hwm) 0))))]
    {:seq (max cur-seq rec-seq)
     :spent merged-spent
     :expiry-epoch (max cur-exp rec-exp)}))

(defn- active-reserved-for-channel [state ch-id]
  (reduce-kv #(if (= ch-id (:channel-id %3)) (+ %1 (long (or (:reserved-ech %3) 0))) %1) 0 (:active-leases state)))
(defn- active-count-for-channel [state ch-id] (count-vals (:active-leases state) #(= ch-id (:channel-id %))))
(defn- active-count-for-caller-service [state sender sid rot-reg]
  (count-vals (:active-leases state)
              #(and (= sid (:service-id %))
                    (or (= sender (:sender %))
                        (and (map? rot-reg) (principal/principal-equal? (:sender %) sender rot-reg))))))

(defn- active-seq-in-flight?
  [state ch-id vseq]
  (boolean
   (some (fn [[_ l]]
           (and (= ch-id (:channel-id l))
                (some? (:seq l))
                (= (long (:seq l)) (long vseq))))
         (:active-leases state))))

(defn- active-nonce-in-flight?
  [state ch-id nonce]
  (boolean
   (and (string? nonce) (not (str/blank? nonce))
        (some (fn [[_ l]]
                (and (= ch-id (:channel-id l))
                     (= nonce (:nonce l))))
              (:active-leases state)))))

(defn- prune-nullifiers
  [by-epoch cur-ep retention-epochs]
  (let [min-keep-ep (- (long cur-ep) (long (or retention-epochs default-nullifier-retention-epochs)))]
    (into {}
          (filter (fn [[ep _]] (>= (long ep) min-keep-ep)))
          (or by-epoch {}))))

(defn channel-reserved
  "Returns total ECH currently reserved in-flight across ALL modes (`:escrow`, `:burn`, `:storage`)
   in `:active-leases` for `ch-id`."
  [state ch-id]
  (if (and (map? state) (string? ch-id))
    (active-reserved-for-channel state ch-id)
    0))

(defn channel-used
  "Exact algebraic spend+reserve total for `ch-id` against on-chain `core-spent`:
   `max(core_spent, hwm_spent) + active_reserved`."
  ([state ch-id] (channel-used state ch-id 0))
  ([state ch-id core-spent]
   (if-not (string? ch-id)
     0
     (let [hwm-spent (long (or (get-in state [:channel-hwm ch-id :spent]) 0))
           base (if (schema/nat-int-val? core-spent) (long core-spent) 0)]
       (+ (max base hwm-spent) (channel-reserved state ch-id))))))

(defn channel-seq-hwm
  "Returns the single-authority strictly monotonic `:seq` high-water mark for `ch-id`."
  [state ch-id]
  (if (and (map? state) (string? ch-id))
    (long (or (get-in state [:channel-hwm ch-id :seq]) 0))
    0))

(defn storage-voucher-replayed?
  "Checks whether `[ch-id vseq nonce]` violates the single-authority `:channel-hwm`,
   in-flight `:active-leases`, or `:seen-nullifiers-by-epoch` window."
  ([state ch-id vseq nonce cur-ep]
   (storage-voucher-replayed? state ch-id vseq nonce cur-ep default-nullifier-retention-epochs))
  ([state ch-id vseq nonce cur-ep retention-epochs]
   (boolean
    (and (map? state) (string? ch-id)
         (or (and (schema/pos-int-val? vseq)
                  (or (<= (long vseq) (channel-seq-hwm state ch-id))
                      (active-seq-in-flight? state ch-id vseq)))
             (active-nonce-in-flight? state ch-id nonce)
             (and (string? nonce) (not (str/blank? nonce))
                  (let [pruned (prune-nullifiers (:seen-nullifiers-by-epoch state)
                                                 (if (schema/nat-int-val? cur-ep) (long cur-ep) 0)
                                                 retention-epochs)]
                    (boolean (some #(contains? % [ch-id nonce]) (vals pruned))))))))))

(defn reserve-storage-lease
  "Reserves a `:storage` voucher lease directly in `pipeline`'s single-authority `:active-leases`
   against `:channel-hwm` (shared atomically with `:escrow` and `:burn`). Never advances `:channel-hwm`
   until `commit-storage-lease` succeeds. Returns `[state' result]`."
  [state {:keys [channel-id op req-id charge-amount channel-cap core-spent seq nonce
                 expiry-epoch current-epoch now-ms ttl-ms]}]
  (let [st (if (map? state) state (init-pipeline-state))
        amt (if (schema/nat-int-val? charge-amount) (long charge-amount) -1)
        cap (if (schema/nat-int-val? channel-cap) (long channel-cap) 0)
        base-core (if (schema/nat-int-val? core-spent) (long core-spent) 0)
        cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
        t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        fail (fn [code detail extra]
               [st (merge {:ok? false :error code :diagnose (fx/diag-fx code detail)} extra)])]
    (cond
      (neg? amt)
      (fail :invalid-charge-amount {:op op :charge-amount charge-amount} nil)

      (not (schema/non-blank-str? channel-id))
      (fail :invalid-voucher {:op op} nil)

      (storage-voucher-replayed? st channel-id seq nonce cur-ep)
      (fail :voucher-replay {:op op :dac-id channel-id :seq seq} nil)

      :else
      (let [hwm-spent (long (or (get-in st [:channel-hwm channel-id :spent]) 0))
            eff-spent (max base-core hwm-spent)
            in-flight (active-reserved-for-channel st channel-id)
            rem-bal (max 0 (- (- cap eff-spent) in-flight))]
        (if (< rem-bal amt)
          (fail :storage-voucher-insufficient
                {:op op :dac-id channel-id :required amt :remaining rem-bal}
                {:remaining rem-bal :required amt})
          (let [next-lseq (inc (long (or (:lease-seq st) 0)))
                gen-id (long (or (:generation st) 1))
                lid (str "st-lease-" gen-id "-" next-lseq)
                ch-exp (if (schema/nat-int-val? expiry-epoch) (long expiry-epoch) (+ cur-ep 1000))
                lease {:lease-id lid
                       :phase :executing
                       :settlement-mode :storage
                       :channel-id channel-id
                       :channel-expiry-epoch ch-exp
                       :op op
                       :req-id req-id
                       :reserved-ech amt
                       :reserve-base-spent eff-spent
                       :seq (when (schema/pos-int-val? seq) (long seq))
                       :nonce (when (string? nonce) nonce)
                       :expires-at-ms (+ t (if (schema/pos-int-val? ttl-ms) (long ttl-ms) registry/default-reserve-ttl-ms))}]
            [(-> st
                 (assoc :lease-seq next-lseq)
                 (assoc-in [:active-leases lid] lease))
             {:ok? true
              :lease-id lid
              :reserve-id lid
              :dac-id channel-id
              :charge-amount amt
              :remaining (- rem-bal amt)}]))))))

(defn commit-storage-lease
  "Commits an in-flight `:storage` lease into the single-authority `:channel-hwm` via
   `merge-commit-hwm` and records its nullifier. Returns `[state' result]`."
  [state lease-id {:keys [current-epoch]}]
  (let [st (if (map? state) state (init-pipeline-state))
        lease (get-in st [:active-leases lease-id])]
    (if-not (and (map? lease) (= :storage (:settlement-mode lease)))
      [st {:ok? false :error :unknown-storage-reserve
           :diagnose (fx/diag-fx :unknown-storage-reserve {:reserve-id lease-id})}]
      (let [ch-id (:channel-id lease)
            amt (long (or (:reserved-ech lease) 0))
            cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
            nonce (str (or (:nonce lease) (:req-id lease) ""))
            pruned (prune-nullifiers (:seen-nullifiers-by-epoch st) cur-ep default-nullifier-retention-epochs)
            ep-seen (conj (set (or (get pruned cur-ep) #{})) [ch-id nonce])
            hwm-delta {:seq (:seq lease)
                       :actual-charge-ech amt
                       :reserve-base-spent (:reserve-base-spent lease)
                       :expiry-epoch (:channel-expiry-epoch lease)}
            new-hwm (merge-commit-hwm (get-in st [:channel-hwm ch-id]) hwm-delta)
            st' (-> st
                    (update :active-leases dissoc lease-id)
                    (assoc-in [:channel-hwm ch-id] new-hwm)
                    (assoc :seen-nullifiers-by-epoch
                           (if (str/blank? nonce) pruned (assoc pruned cur-ep ep-seen)))
                    (update-in [:voucher-stats :charged] (fnil inc 0)))]
        [st' {:ok? true
              :dac-id ch-id
              :epoch cur-ep
              :charged-ech amt
              :spent (:spent new-hwm)
              :hwm new-hwm}]))))

(defn release-storage-lease
  "Releases an in-flight `:storage` lease cleanly on write failure, leaving `:channel-hwm`
   and `:seen-nullifiers-by-epoch` 100% unadvanced. Returns `[state' result]`."
  [state lease-id]
  (let [st (if (map? state) state (init-pipeline-state))
        lease (get-in st [:active-leases lease-id])]
    (if (and (map? lease) (= :storage (:settlement-mode lease)))
      [(update st :active-leases dissoc lease-id)
       {:ok? true :released? true :reserve-id lease-id}]
      [st {:ok? false :error :unknown-storage-reserve}])))

(defn record-direct-voucher-charge
  "Records a direct (non-reserved) Spend-DAC voucher charge into `:channel-hwm`,
   `:seen-nullifiers-by-epoch`, and `:voucher-stats` (single HWM authority)."
  [state {:keys [channel-id charge-amount vseq nonce cur-ep core-spent expiry-epoch retention-epochs]}]
  (let [st (if (map? state) state (init-pipeline-state))
        ep (if (schema/nat-int-val? cur-ep) (long cur-ep) 0)
        amt (if (schema/nat-int-val? charge-amount) (long charge-amount) 0)
        base (if (schema/nat-int-val? core-spent) (long core-spent) 0)
        pruned (prune-nullifiers (:seen-nullifiers-by-epoch st) ep retention-epochs)
        ep-seen (conj (set (or (get pruned ep) #{})) [channel-id (str (or nonce ""))])
        new-hwm (merge-commit-hwm (get-in st [:channel-hwm channel-id])
                                  {:seq vseq
                                   :actual-charge-ech amt
                                   :reserve-base-spent base
                                   :expiry-epoch (or expiry-epoch (+ ep 1000))})]
    (-> st
        (assoc :seen-nullifiers-by-epoch (assoc pruned ep ep-seen))
        (assoc-in [:channel-hwm channel-id] new-hwm)
        (update-in [:voucher-stats :charged] (fnil inc 0)))))

(defn record-voucher-stat
  "Increments a voucher rejection/stat counter in `:voucher-stats` and optionally updates
   pruned `:seen-nullifiers-by-epoch`."
  [state stat-key pruned-buckets]
  (let [st (if (map? state) state (init-pipeline-state))]
    (cond-> (if stat-key (update-in st [:voucher-stats stat-key] (fnil inc 0)) st)
      pruned-buckets (assoc :seen-nullifiers-by-epoch pruned-buckets))))

(defn- release-lease-and-bucket
  [state lease-id]
  (if-let [lease (get-in state [:active-leases lease-id])]
    (let [bkey (:bucket-key lease)
          b-res (if bkey
                  (bucket/release-lease (:buckets state) bkey lease-id)
                  {:buckets (:buckets state)})]
      (-> state
          (assoc :buckets (:buckets b-res))
          (update :active-leases dissoc lease-id)
          (update :active-by-idemp dissoc (:idemp-key lease))))
    state))

(defn release-service-leases
  "Releases all non-committing active leases for `service-id` (e.g. on plugin disable/remove/rollback),
   emitting `:fx/persist` `:release` WAL records for paid leases and `:rpc-reserve-released` diagnostics."
  [state service-id reason now-ms]
  (let [sid (schema/norm-str service-id)
        t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        matching (filter (fn [[_ l]]
                           (and (= sid (:service-id l))
                                (not= :wal-commit-pending (:phase l))))
                         (:active-leases state))]
    (reduce (fn [[st fx] [lid lease]]
              (let [paid? (not= :free (:settlement-mode lease))
                    s' (release-lease-and-bucket st lid)]
                [(if paid? (update s' :wal-record-count (fnil inc 0)) s')
                 (cond-> (conj fx (fx/diag-fx :rpc-reserve-released :info {:lease-id lid :service-id sid :reason reason}))
                   paid? (conj (release-wal-fx lid reason t)))]))
            [state []]
            matching)))

(defn- record-committed-receipt
  [state idemp-key entry]
  (let [cap (long (:committed-ring-cap state))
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

(defn- record-window-cache
  [state idemp-key entry]
  (let [cap (long (get-in state [:window :max-seen] 4096))
        prev (:window-cache state)
        ord0 (vec (:window-cache-order state))
        ord1 (if (contains? prev idemp-key) ord0 (conj ord0 idemp-key))
        m1 (assoc prev idemp-key entry)]
    (if (<= (count ord1) cap)
      (assoc state :window-cache m1 :window-cache-order ord1)
      (let [drop-n (- (count ord1) cap)
            evict-ks (subvec ord1 0 drop-n)
            keep-ord (subvec ord1 drop-n)]
        (assoc state
               :window-cache (apply dissoc m1 evict-ks)
               :window-cache-order keep-ord)))))

(defn- lookup-idempotency-hit
  [state retention idemp-key]
  (case retention
    :wal-pinned (get-in state [:committed-receipts idemp-key])
    :durable-ring (get-in state [:idempotency-ring idemp-key])
    :window-ttl (get-in state [:window-cache idemp-key])
    nil))

(defn- check-grant-authorization
  [req ctx sender svc op cur-ep payment]
  (let [grant-map (:grant req)
        require-grant? (or (true? (:require-grant? ctx))
                           (true? (:require-grant? svc)))]
    (cond
      (and (not require-grant?) (nil? grant-map))
      {:ok? true}

      (nil? grant-map)
      {:ok? false :error :rpc-unauthorized
       :effects [(fx/diag-fx :rpc-unauthorized {:service-id (:service-id svc) :op op :detail :missing-grant})]}

      :else
      (let [raw-pol (merge {:current-epoch cur-ep} (:grant-policy ctx))
            eff-anchors (or (:trust-anchors raw-pol) (:trusted-dac-anchors ctx))
            eff-revoked (into (set (or (:revoked-ids raw-pol) #{}))
                              (concat (:revoked-ids ctx)
                                      (:revoked-dacs ctx)
                                      (get-in ctx [:grant-revocations :revoked-ids])))
            pol (-> raw-pol
                    (dissoc :allow-self-signed-root? :legacy-adapter-verified? :allow-legacy-adapter?)
                    (assoc :trust-anchors eff-anchors
                           :revoked-ids eff-revoked))
            pol-ep (:current-epoch pol)
            budget-kind (get-in grant-map [:grant/budget :kind])
            budgeted-grant? (or (contains? #{:spend :vault-spend} (:grant/kind grant-map))
                                (contains? #{:cap-ech :bps} budget-kind))
            paid? (not= :free (:settlement-mode svc))
            pay-max (when (map? payment) (:max-price-ech payment))]
        (cond
          (not (seq eff-anchors))
          {:ok? false :error :rpc-unauthorized
           :effects [(fx/diag-fx :rpc-unauthorized {:service-id (:service-id svc) :op op :detail :missing-trust-anchors})]}

          (not (schema/nat-int-val? pol-ep))
          {:ok? false :error :rpc-unauthorized
           :effects [(fx/diag-fx :rpc-unauthorized {:service-id (:service-id svc) :op op :detail :invalid-current-epoch})]}

          (and budgeted-grant? paid? (= :fuel-ceiling (:pricing-model svc))
               (not (schema/pos-int-val? pay-max)))
          {:ok? false :error :rpc-invalid-price
           :effects [(fx/diag-fx :rpc-invalid-price {:service-id (:service-id svc) :op op :max-price-ech pay-max})]}

          :else
          (let [auth-amt (when (and budgeted-grant? paid?)
                           (max (long (:price-ech svc))
                                (if (schema/nat-int-val? pay-max) (long pay-max) 0)))
                auth-req (cond-> {:subnet (or (:subnet ctx) (:subnet req) "global")
                                  :op op
                                  :path (:path req)
                                  :actor sender}
                           (some? auth-amt)
                           (assoc :amount auth-amt))
                res (grant/authorized? {:grant grant-map
                                        :parent-chain (:parent-chain req)
                                        :request auth-req
                                        :policy pol})]
            (if (:ok? res)
              {:ok? true}
              {:ok? false
               :error :rpc-unauthorized
               :effects (into [(fx/diag-fx :rpc-unauthorized
                                           {:service-id (:service-id svc)
                                            :op op
                                            :grant-error (:error res)})]
                              (:effects res))})))))))

(defn admit-call
  "Runs the pure 8-stage Call admission fold `(admit-call state req ctx) -> [state' canonical-fx]`:
   1. `validate` -> 2. `authn` -> 3. `authorize` (live S2 `grant/authorized?`) ->
   4. `idempotency` (BEFORE window/bucket/reserve!) -> 5. `window` -> 6. `bucket` ->
   7. `price/reserve (+WAL)` -> 8. `dispatch` (immediate for `:free`, post-WAL-ack for paid)."
  ([state req] (admit-call state req {}))
  ([state req ctx]
   (let [sid (schema/norm-str (:service-id req))
         op (let [o (:op req)] (if (keyword? o) o (when (string? o) (keyword o))))
         req-id (schema/norm-str (or (:dedup-id req) (:req-id req)))
         raw-now-ms (:now-ms req)
         raw-cur-ep (:current-epoch req)
         now-ms-valid? (or (nil? raw-now-ms) (schema/safe-long-int? raw-now-ms))
         cur-ep-valid? (or (nil? raw-cur-ep) (schema/nat-int-val? raw-cur-ep))
         now-ms (if (schema/safe-long-int? raw-now-ms) (long raw-now-ms) 0)
         cur-ep (if (schema/nat-int-val? raw-cur-ep) (long raw-cur-ep) 0)
         svc (registry/lookup-service (:registry state) sid)
         role (get-in state [:registry :role])
         sender (principal/canonical-principal-id (:sender req) {:allow-v0? true})
         raw-outer (:outer-sender req)
         outer-sender (when (some? raw-outer)
                        (principal/canonical-principal-id raw-outer {:allow-v0? true}))
         payment (normalize-wire-payment (:payment req))
         fail (fn [c d] [state [(fx/diag-fx c d)]])]
     ;; Stage 1: Validate
     (cond
       (or (nil? sid) (nil? op) (nil? req-id) (not now-ms-valid?) (not cur-ep-valid?))
       (fail :rpc-malformed-request {:service-id sid :op op :req-id req-id})

       (nil? svc)
       (fail :rpc-unknown-service {:service-id sid})

       (not (contains? (:ops svc) op))
       (fail :rpc-unsupported-op {:service-id sid :op op})

       (not (registry/op-allowed-for-role? svc role))
       (fail :rpc-role-forbidden {:service-id sid :role role})

       ;; Stage 2: Authn (canonical sender + inner==outer anti-spoof, fail-closed on malformed outer-sender)
       (nil? sender)
       (fail :rpc-unauthenticated-sender {:service-id sid})

       (and (some? raw-outer)
            (or (nil? outer-sender)
                (not (principal/principal-equal? sender outer-sender))))
       (fail :rpc-sender-spoof-rejected {:service-id sid :sender sender :outer-sender raw-outer})

       :else
       ;; Stage 3: Authorize (live S2 grant/authorized? + DevOps/durable-ring default require-grant?)
       (let [auth-res (check-grant-authorization req ctx sender svc op cur-ep payment)]
         (if-not (:ok? auth-res)
           [state (:effects auth-res)]
           (let [canon-payload (registry/canonicalize-call-payload (:payload req))
                 payload-sha (registry/canonical-payload-sha256 canon-payload)
                 idemp-key [sender sid op req-id]
                 retention (:retention svc)
                 committed-hit (lookup-idempotency-hit state retention idemp-key)]
             ;; Stage 4: Idempotency (BEFORE window/bucket/reserve!)
             (cond
               (some? committed-hit)
               (if (= (:payload-sha256 committed-hit) payload-sha)
                 [(update state :replay-hits-count (fnil inc 0))
                  [(fx/diag-fx :rpc-idempotent-replay-hit :info {:sender sender :service-id sid :op op :req-id req-id})
                   {:fx/type :fx/send :idempotent-replay? true :sender sender :service-id sid :op op :req-id req-id
                    :result (:response committed-hit) :settlement-receipt (:receipt committed-hit)}]]
                 (fail :rpc-idempotency-payload-mismatch {:sender sender :service-id sid :op op :req-id req-id}))

               (contains? (:active-by-idemp state) idemp-key)
               (fail :rpc-request-in-flight {:sender sender :service-id sid :op op :req-id req-id})

               (and (= :durable-ring retention)
                    (>= (+ (count (:idempotency-ring state)) (active-count-for-retention state :durable-ring))
                        (long (:durable-ring-cap state))))
               ;; Axiom 2847 M1 + Nexus M3: fail closed counting BOTH committed AND in-flight :durable-ring leases!
               (fail :devops-idempotency-ring-full {:service-id sid :op op :req-id req-id :cap (:durable-ring-cap state)})

               (>= (count (:active-leases state)) (long (:active-reserve-cap state)))
               (fail :rpc-reserve-table-full {:service-id sid :cap (:active-reserve-cap state)})

               :else
               ;; Stage 5: Window (committed :window-cache + in-flight :active-by-idemp already checked in Stage 4;
               ;; window recording happens ONLY on successful commit so Stage 6/7 & transient failures never poison H4 retries!)
               ;; Stage 6: Bucket (rate limit + concurrency lease)
               (let [bkey [sender sid]
                     next-lseq (inc (long (:lease-seq state)))
                     svc-gen (registry/service-generation (:registry state) sid)
                     lease-id (str "lease-" (:generation state) "-" svc-gen "-" next-lseq)
                     tok-res (bucket/consume-token (:buckets state) bkey now-ms 1)]
                 (if-not (:ok? tok-res)
                   [(assoc state :buckets (:buckets tok-res))
                    (:effects tok-res)]
                   (let [acq-res (bucket/acquire-lease (:buckets tok-res) bkey lease-id)]
                     (if-not (:ok? acq-res)
                       [(assoc state :buckets (:buckets acq-res))
                        (:effects acq-res)]
                       ;; Stage 7: Price / Reserve (+WAL for paid)
                       (let [st-b (assoc state :buckets (:buckets acq-res))
                             fail-after-bucket (fn [code detail]
                                                 (let [rel (bucket/release-lease (:buckets st-b) bkey lease-id)]
                                                   [(assoc st-b :buckets (:buckets rel))
                                                    [(fx/diag-fx code (merge {:service-id sid :op op :req-id req-id} detail))]]))
                             smode (:settlement-mode svc)
                             pmodel (:pricing-model svc)
                             ttl-ms (long (:reserve-ttl-ms svc))]
                         (if (= :free smode)
                           ;; Stage 8 (Free): immediate :executing lease + :fx/exec + :fx/timer
                           (let [lease {:lease-id lease-id
                                        :phase :executing
                                        :idemp-key idemp-key
                                        :bucket-key bkey
                                        :lease-generation (long (:generation st-b))
                                        :service-generation svc-gen
                                        :sender sender
                                        :service-id sid
                                        :op op
                                        :req-id req-id
                                        :payload-sha256 payload-sha
                                        :settlement-mode :free
                                        :pricing-model pmodel
                                        :retention retention
                                        :expires-at-ms (+ now-ms ttl-ms)}]
                             [(-> st-b
                                  (assoc :lease-seq next-lseq)
                                  (assoc-in [:active-leases lease-id] lease)
                                  (assoc-in [:active-by-idemp idemp-key] lease-id))
                              [{:fx/type :fx/exec
                                :executor-id (:executor-id svc)
                                :free? true
                                :lease-id lease-id
                                :lease-generation (:lease-generation lease)
                                :service-generation svc-gen
                                :sender sender
                                :service-id sid
                                :op op
                                :req-id req-id
                                :payload canon-payload
                                :payload-sha256 payload-sha}
                               {:fx/type :fx/timer
                                :timer-id [:rpc/lease-ttl lease-id]
                                :delay-ms ttl-ms
                                :deadline-ms (:expires-at-ms lease)}]])
                           ;; Paid path (:flat / :fuel-ceiling)
                           (let [eff-price (long (:price-ech svc))
                                 q (:quote-binding payment)
                                 max-p (:max-price-ech payment)
                                 caller-auth (:caller-auth payment)
                                 ev-ch-id (schema/norm-str (:channel-id req))
                                 pay-dac-id (schema/norm-str (:dac-id payment))
                                 ch-id (or ev-ch-id pay-dac-id)
                                 has-raw-cap? (schema/nat-int-val? (:channel-raw-cap req))
                                 raw-cap-bad? (and (some? (:channel-raw-cap req)) (not has-raw-cap?))
                                 ch-cap-valid? (if has-raw-cap? true (schema/nat-int-val? (:channel-cap req)))
                                 eff-cap (if has-raw-cap?
                                           (long (:channel-raw-cap req))
                                           (if (schema/nat-int-val? (:channel-cap req)) (long (:channel-cap req)) 0))
                                 ch-spent-bad? (and (some? (:channel-spent req))
                                                    (not (schema/nat-int-val? (:channel-spent req))))
                                 core-spent (if (and has-raw-cap? (schema/nat-int-val? (:channel-spent req)))
                                              (long (:channel-spent req))
                                              0)
                                 ch-exp (if (schema/nat-int-val? (:channel-expiry-epoch req))
                                          (long (:channel-expiry-epoch req))
                                          (+ cur-ep 1000))
                                 reserve-amt (if (= :flat pmodel)
                                               eff-price
                                               (if (schema/nat-int-val? max-p) (long max-p) 0))
                                 q-quoted-ep (when (map? q) (:quoted-epoch q))
                                 q-exp-ep (when (map? q) (:quote-expires-epoch q))
                                 q-max-p (when (map? q) (:max-price-ech q))]
                             (cond
                               (true? (:paid-admission-halted? st-b))
                               (fail-after-bucket :rpc-paid-admission-halted {})

                               (not (or (true? (:signing-configured? st-b))
                                        (fn? (:provider-sign-fn req))
                                        (some? (:provider-privkey req))))
                               (fail-after-bucket :rpc-missing-provider-key {})

                               (and (= :escrow smode)
                                    (>= (+ (pinned-escrow-count st-b) (active-escrow-count st-b))
                                        (long (:max-pinned-escrows st-b))))
                               (fail-after-bucket :rpc-escrow-pin-table-full {:max-pinned-escrows (:max-pinned-escrows st-b)})

                               (not (map? payment))
                               (fail-after-bucket :rpc-payment-required {:price-ech eff-price})

                               (and ev-ch-id pay-dac-id (not= ev-ch-id pay-dac-id))
                               (fail-after-bucket :rpc-channel-id-mismatch {:channel-id ev-ch-id :dac-id pay-dac-id})

                               (and (= :escrow smode) (true? (:faucet-dac? req)))
                               (fail-after-bucket :rpc-faucet-escrow-forbidden {:channel-id ch-id})

                               (or raw-cap-bad? ch-spent-bad?
                                   (not (and (schema/nat-int-val? max-p) ch-cap-valid?)))
                               (fail-after-bucket :rpc-invalid-price {:max-price-ech max-p})

                               (> eff-price (long max-p))
                               (fail-after-bucket :rpc-price-exceeded {:effective-price-ech eff-price :max-price-ech (long max-p)})

                               (not (and (map? q)
                                         (schema/nat-int-val? q-quoted-ep)
                                         (schema/nat-int-val? q-exp-ep)
                                         (schema/nat-int-val? q-max-p)
                                         (<= (long q-quoted-ep) (long q-exp-ep))
                                         (<= (long q-quoted-ep) cur-ep)))
                               (fail-after-bucket :rpc-quote-binding-mismatch {:detail :invalid-quote-bounds})

                               (> cur-ep (long q-exp-ep))
                               (fail-after-bucket :rpc-quote-expired {:current-epoch cur-ep :quote-expires-epoch (long q-exp-ep)})

                               (or (not= (str (:service-id q)) sid)
                                   (not= (:op q) op)
                                   (not= (norm-cid64 (:manifest-cid q)) (norm-cid64 (:manifest-cid svc)))
                                   (not= (norm-cid64 (:descriptor-hash q)) (norm-cid64 (:descriptor-hash svc)))
                                   (not= (:settlement-mode q) smode)
                                   (not= (principal/canonical-principal-id (:recipient-principal q) {:allow-v0? true})
                                         (:recipient-principal svc))
                                   (not= (:pricing-model q) pmodel)
                                   (not= (long q-max-p) (long max-p)))
                               (fail-after-bucket :rpc-quote-binding-mismatch {})

                               (nil? ch-id)
                               (fail-after-bucket :rpc-missing-channel-id {})

                               (and (= :escrow smode)
                                    (>= (active-count-for-channel st-b ch-id) max-hwm-reserves-per-channel))
                               (fail-after-bucket :rpc-hwm-channel-busy {:channel-id ch-id})

                               (and (= :burn smode)
                                    (>= (active-count-for-caller-service st-b sender sid (:rotation-registry req)) max-burn-reserves-per-caller))
                               (fail-after-bucket :rpc-caller-concurrency-limit {:sender sender})

                               :else
                               (let [q-hash (hub-common/compute-quote-hash q)
                                     ca-res (verify-caller-auth
                                             caller-auth
                                             (cond-> {:channel-id ch-id
                                                      :holder sender
                                                      :recipient-principal (:recipient-principal svc)
                                                      :settlement-mode smode
                                                      :max-price-ech (long max-p)
                                                      :quote-hash q-hash
                                                      :req-id req-id
                                                      :payload-sha256 payload-sha}
                                               (map? (:rotation-registry req)) (assoc :rotation-registry (:rotation-registry req))
                                               (true? (:require-pqc-identity? req)) (assoc :require-pqc-identity? true)))
                                     prior-hwm (long (get-in st-b [:channel-hwm ch-id :seq] 0))
                                     hwm-spent (long (get-in st-b [:channel-hwm ch-id :spent] 0))
                                     ;; H3 + Lumen H1: max(core-spent, hwm-spent) against raw-cap (NEVER double-subtract or erase core-spent!)
                                     eff-spent (max core-spent hwm-spent)
                                     in-flight-ech (active-reserved-for-channel st-b ch-id)
                                     rem-bal (if (> eff-spent eff-cap)
                                               0
                                               (- (- eff-cap eff-spent) in-flight-ech))]
                                 (cond
                                   (not (:ok? ca-res))
                                   (fail-after-bucket :rpc-caller-auth-invalid {:detail (:error ca-res)})

                                   (or (<= (long (:seq ca-res)) prior-hwm)
                                       (active-seq-in-flight? st-b ch-id (:seq ca-res)))
                                   (fail-after-bucket :rpc-voucher-replay {:channel-id ch-id :seq (:seq ca-res) :hwm prior-hwm})

                                   (< rem-bal reserve-amt)
                                   (fail-after-bucket :rpc-insufficient-balance {:required reserve-amt :remaining rem-bal})

                                   :else
                                   (let [lease {:lease-id lease-id
                                                :phase :wal-reserve-pending
                                                :idemp-key idemp-key
                                                :bucket-key bkey
                                                :lease-generation (long (:generation st-b))
                                                :service-generation svc-gen
                                                :channel-id ch-id
                                                :channel-expiry-epoch ch-exp
                                                :sender sender
                                                :service-id sid
                                                :op op
                                                :req-id req-id
                                                :payload canon-payload
                                                :payload-sha256 payload-sha
                                                :settlement-mode smode
                                                :pricing-model pmodel
                                                :retention retention
                                                :executor-id (:executor-id svc)
                                                :recipient-principal (:recipient-principal svc)
                                                :manifest-cid (:manifest-cid svc)
                                                :descriptor-hash (:descriptor-hash svc)
                                                :split-policy (:split-policy svc)
                                                :quoted-ceiling-ech (long max-p)
                                                :reserved-ech reserve-amt
                                                :reserve-base-spent eff-spent
                                                :seq (long (:seq ca-res))
                                                :quote-hash q-hash
                                                :caller-auth caller-auth
                                                :dac-id (str (or (:dac-id payment) ch-id))
                                                :voucher-nonce (str (or (:voucher-nonce payment) req-id))
                                                :ttl-ms ttl-ms
                                                :expires-at-ms (+ now-ms ttl-ms)}
                                         wal-rec {:kind :reserve
                                                  :lease (dissoc lease :payload :bucket-key :phase :executor-id :ttl-ms)
                                                  :now-ms now-ms}]
                                     [(-> st-b
                                          (assoc :lease-seq next-lseq)
                                          (assoc-in [:active-leases lease-id] lease)
                                          (assoc-in [:active-by-idemp idemp-key] lease-id))
                                      [(wal-fx lease-id wal-rec)]])))))))))))))))))))

(defn complete-wal-write
  "Two-phase WAL barrier completion (`H1`):
   - `:reserve` + `:ok? true` -> transitions lease `:wal-reserve-pending -> :executing` and emits `:fx/exec` + `:fx/timer`.
   - `:reserve` + `:ok? false` -> rolls back lease & bucket cleanly, emits `:wal-write-failed` + `:fx/send` error.
   - `:commit` + `:ok? true` -> commits RAM `:committed-receipts` & `:channel-hwm`, releases lease & bucket, emits `:fx/send` receipt.
   - `:commit` + `:ok? false` -> rolls back staged commit WITHOUT touching RAM `:committed-receipts` / `:channel-hwm`!"
  [state {:keys [lease-id kind ok? error]}]
  (let [lease (get-in state [:active-leases lease-id])
        wal-fail #(vector (release-lease-and-bucket state lease-id)
                          [(fx/diag-fx :wal-write-failed {:lease-id lease-id :kind kind :error error})
                           (send-fx lease {:ok? false :error :wal-write-failed})])]
    (cond
      (nil? lease)
      [state [(fx/diag-fx :wal-ack-unknown-lease {:lease-id lease-id :kind kind})]]

      (= :reserve kind)
      (if (not= :wal-reserve-pending (:phase lease))
        [state [(fx/diag-fx :wal-ack-phase-mismatch {:lease-id lease-id :kind kind :phase (:phase lease)})]]
        (if (true? ok?)
          [(-> state
               (assoc-in [:active-leases lease-id :phase] :executing)
               (update :wal-record-count (fnil inc 0)))
           [(merge {:fx/type :fx/exec :free? false :lease-id lease-id}
                   (select-keys lease [:executor-id :lease-generation :service-generation
                                       :sender :service-id :op :req-id :payload :payload-sha256]))
            {:fx/type :fx/timer
             :timer-id [:rpc/lease-ttl lease-id]
             :delay-ms (long (or (:ttl-ms lease) registry/default-reserve-ttl-ms))
             :deadline-ms (:expires-at-ms lease)}]]
          (wal-fail)))

      (= :commit kind)
      (if (not= :wal-commit-pending (:phase lease))
        [state [(fx/diag-fx :wal-ack-phase-mismatch {:lease-id lease-id :kind kind :phase (:phase lease)})]]
        (if (true? ok?)
          (let [{:keys [channel-id commit-entry result signed-rcpt] :as staged} (:staged-commit lease)]
            [(-> (release-lease-and-bucket state lease-id)
                 (update-in [:channel-hwm channel-id] merge-commit-hwm staged)
                 (record-committed-receipt (:idemp-key lease) commit-entry)
                 (update :wal-record-count (fnil inc 0)))
             [(send-fx lease {:ok? true :result result :settlement-receipt signed-rcpt})]])
          ;; Commit WAL failure: RAM :committed-receipts & :channel-hwm stay 100% UNMUTATED!
          (wal-fail)))

      :else
      [state [(fx/diag-fx :wal-ack-unsupported-kind {:lease-id lease-id :kind kind})]])))

(defn complete-execution
  "Completes an `:executing` lease with per-service + per-lease generation fence (`H2a`/`H2b`):
   - Stale `:lease-generation` or `:service-generation` leaves live lease 100% UNTOUCHED!
   - Transient failures (`:ok? false`) release lease & NEVER cache into idempotency ring (`H4`).
   - Paid successes stage `:wal-commit-pending` and emit `:fx/persist {:kind :commit}` (two-phase barrier `H1`)."
  [state {:keys [lease-id lease-generation service-generation now-ms current-epoch
                 ok? result error actual-charge-ech fuel-used claim-deadline-epoch
                 provider-sign-fn provider-privkey]}]
  (let [t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
        lease (get-in state [:active-leases lease-id])
        cur-svc-gen (when lease (registry/service-generation (:registry state) (:service-id lease)))]
    (cond
      (or (nil? lease) (not= :executing (:phase lease)))
      [state [(fx/diag-fx :rpc-late-commit-dropped {:lease-id lease-id :phase (:phase lease)})]]

      ;; H2a & H2b: stale or missing generation NEVER releases or mutates a live lease!
      (or (not (and (schema/safe-long-int? lease-generation)
                    (= (long lease-generation) (long (:lease-generation lease)))))
          (not (and (schema/safe-long-int? service-generation)
                    (= (long service-generation) (long (:service-generation lease)) (long cur-svc-gen)))))
      [state [(fx/diag-fx :rpc-stale-generation-callback
                          {:lease-id lease-id
                           :service-id (:service-id lease)
                           :expected-lease-gen (:lease-generation lease)
                           :actual-lease-gen lease-generation
                           :expected-service-gen cur-svc-gen
                           :actual-service-gen service-generation})]]

      ;; Lease expired -> release cleanly (+ WAL :release if paid)
      (>= t (long (:expires-at-ms lease)))
      (let [st' (release-lease-and-bucket state lease-id)
            paid? (not= :free (:settlement-mode lease))
            fx (cond-> [(fx/diag-fx :rpc-late-commit-dropped {:lease-id lease-id :reason :expired})]
                 paid? (conj (release-wal-fx lease-id :expired t)))]
        [(if paid? (update st' :wal-record-count (fnil inc 0)) st') fx])

      ;; Transient failure -> NEVER cache in idempotency ring (`H4`)!
      (not (true? ok?))
      (let [st' (release-lease-and-bucket state lease-id)
            paid? (not= :free (:settlement-mode lease))
            err (or error :rpc-handler-failed)
            fx (cond-> [(fx/diag-fx :rpc-reserve-released {:lease-id lease-id :error err})
                        (send-fx lease {:ok? false :error err})]
                 paid? (conj (release-wal-fx lease-id err t)))]
        [(if paid? (update st' :wal-record-count (fnil inc 0)) st') fx])

      ;; Free service success
      (= :free (:settlement-mode lease))
      (let [st0 (release-lease-and-bucket state lease-id)
            ret (:retention lease)
            entry {:response result :payload-sha256 (:payload-sha256 lease) :committed-ms t}
            st' (case ret
                  :durable-ring (assoc-in st0 [:idempotency-ring (:idemp-key lease)] entry)
                  :window-ttl (let [w-res (window/check-and-record-id (:window st0) (:idemp-key lease) t)]
                                (-> st0
                                    (assoc :window (:window w-res))
                                    (record-window-cache (:idemp-key lease) entry)))
                  st0)]
        [st' [(send-fx lease {:ok? true :result result})]])

      ;; Paid service success -> two-phase WAL commit barrier (`H1`)
      :else
      (let [transient-signer (or provider-sign-fn provider-privkey)]
        (if (nil? transient-signer)
          [(-> (release-lease-and-bucket state lease-id)
               (update :wal-record-count (fnil inc 0)))
           [(release-wal-fx lease-id :rpc-missing-provider-key t)
            (fx/diag-fx :rpc-missing-provider-key {:lease-id lease-id :service-id (:service-id lease)})
            (send-fx lease {:ok? false :error :rpc-missing-provider-key})]]
          (let [reserved (long (:reserved-ech lease))
                raw-actual (if (= :flat (:pricing-model lease))
                             reserved
                             (if (schema/nat-int-val? actual-charge-ech) (long actual-charge-ech) reserved))
                actual (min reserved (max 0 raw-actual))
                smode (:settlement-mode lease)
                [burn-ech credit-ech]
                (if (= :escrow smode)
                  (let [sp (receipt/split-rollup-charge actual (:split-policy lease))]
                    [(long (:burned sp)) (long (:operator-credit sp))])
                  [actual 0])
                result-sha (registry/canonical-payload-sha256 result)
                rcpt-id (compute-receipt-id (assoc lease :provider-principal (:provider-principal state)))
                rcpt-body (merge (select-keys lease [:sender :recipient-principal :settlement-mode :service-id :op :req-id
                                                     :payload-sha256 :quote-hash :descriptor-hash :manifest-cid :pricing-model
                                                     :quoted-ceiling-ech :dac-id :voucher-nonce :caller-auth])
                                 {:schema settlement-receipt-schema :receipt-id rcpt-id
                                  :provider-principal (:provider-principal state) :result-sha256 result-sha
                                  :actual-charge-ech actual :burn-ech burn-ech :provider-credit-ech credit-ech
                                  :fuel-used (long (if (schema/nat-int-val? fuel-used) fuel-used 0)) :epoch cur-ep})
                signed-rcpt (sign-settlement-receipt transient-signer rcpt-body)
                ch-id (:channel-id lease)
                base-spent (long (or (:reserve-base-spent lease) 0))
                hwm-delta {:seq (long (:seq lease))
                           :actual-charge-ech actual
                           :reserve-base-spent base-spent
                           :expiry-epoch (long (:channel-expiry-epoch lease))}
                new-hwm (merge-commit-hwm (get-in state [:channel-hwm ch-id]) hwm-delta)
                claim-dl (long (if (schema/nat-int-val? claim-deadline-epoch) claim-deadline-epoch (+ cur-ep 100)))
                commit-entry {:receipt signed-rcpt
                              :response result
                              :payload-sha256 (:payload-sha256 lease)
                              :pinned-unclaimed-escrow? (= :escrow smode)
                              :claim-deadline-epoch claim-dl}
                wal-rec (merge hwm-delta
                               {:kind :commit
                                :lease-id lease-id
                                :idemp-key (:idemp-key lease)
                                :channel-id ch-id
                                :hwm new-hwm
                                :entry commit-entry
                                :now-ms t})
                staged (merge hwm-delta
                              {:channel-id ch-id
                               :hwm new-hwm
                               :commit-entry commit-entry
                               :result result
                               :signed-rcpt signed-rcpt})
                st' (-> state
                        (assoc-in [:active-leases lease-id :phase] :wal-commit-pending)
                        (assoc-in [:active-leases lease-id :staged-commit] staged))]
            [st' [(wal-fx lease-id wal-rec)]]))))))

(defn tick-and-prune
  "Sweeps expired active leases, auto-unpins `:wal-pinned` escrows strictly past BOTH
   `:claim-deadline-epoch` AND `:replay-window-epochs` (`Axiom 2847 M1`), and prunes expired
   `:channel-hwm` entries ONLY when unreferenced by any active lease or live pinned escrow (`H5`)."
  [state {:keys [now-ms current-epoch]}]
  (let [t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
        rwin (long (:replay-window-epochs state))
        ;; 1. Sweep expired active leases (only :executing or :wal-reserve-pending)
        expired-leases (filter (fn [[_ l]]
                                 (and (not= :wal-commit-pending (:phase l))
                                      (>= t (long (:expires-at-ms l)))))
                               (:active-leases state))
        [st1 fx1]
        (reduce (fn [[st fx] [lid lease]]
                  (let [smode (:settlement-mode lease)
                        paid? (and (not= :free smode) (not= :storage smode))
                        s' (release-lease-and-bucket st lid)]
                    [(if paid? (update s' :wal-record-count (fnil inc 0)) s')
                     (cond-> (conj fx (fx/diag-fx :rpc-reserve-expired {:lease-id lid :service-id (:service-id lease)}))
                       paid? (conj (release-wal-fx lid :expired t)))]))
                [state []]
                expired-leases)
        ;; 2. Auto-unpin escrows strictly past BOTH claim-deadline-epoch AND replay-window-epochs!
        [st2 fx2]
        (reduce-kv (fn [[st fx] idemp-k entry]
                     (let [dl (long (or (:claim-deadline-epoch entry) receipt/max-safe-integer))]
                       (if (and (:pinned-unclaimed-escrow? entry)
                                (> cur-ep dl)
                                (> cur-ep (+ dl rwin)))
                         [(-> st
                              (assoc-in [:committed-receipts idemp-k :pinned-unclaimed-escrow?] false)
                              (update :wal-record-count (fnil inc 0)))
                          (conj fx
                                {:fx/type :fx/persist
                                 :op :wal-append-fsync
                                 :record {:kind :escrow-settled :idemp-key idemp-k}}
                                (fx/diag-fx :rpc-escrow-auto-unpinned :info
                                            {:idemp-key idemp-k :claim-deadline-epoch dl :current-epoch cur-ep}))]
                         [st fx])))
                   [st1 fx1]
                   (:committed-receipts st1))
        ;; 3. Prune expired :channel-hwm ONLY when NOT referenced by active lease or live pinned escrow!
        active-chs (into #{} (keep :channel-id) (vals (:active-leases st2)))
        pinned-chs (into #{}
                         (keep (fn [[_ e]]
                                 (when (:pinned-unclaimed-escrow? e)
                                   (get-in e [:receipt :dac-id]))))
                         (:committed-receipts st2))
        kept-hwm (into {}
                       (filter (fn [[ch-id v]]
                                 (or (contains? active-chs ch-id)
                                     (contains? pinned-chs ch-id)
                                     (>= (long (or (:expiry-epoch v) receipt/max-safe-integer)) cur-ep))))
                       (:channel-hwm st2))
        ;; 4. Prune expired :window-cache entries past (:window :ttl-ms)
        win-ttl (get-in st2 [:window :ttl-ms])
        st3 (if (and (schema/pos-int-val? win-ttl) (seq (:window-cache st2)))
              (let [cutoff (- t (long win-ttl))
                    kept-ord (filterv (fn [k]
                                        (let [e (get-in st2 [:window-cache k])]
                                          (and (some? e) (>= (long (or (:committed-ms e) 0)) cutoff))))
                                      (:window-cache-order st2))]
                (assoc st2
                       :window-cache (select-keys (:window-cache st2) kept-ord)
                       :window-cache-order kept-ord))
              st2)]
    [(assoc st3 :channel-hwm kept-hwm) fx2]))

(defn replay-wal-lines
  "Pure boot recovery from EDN WAL lines honoring the strict 5-tag WAL freeze
   (`:reserve`, `:commit`, `:release`, `:escrow-settled`, `:compaction-meta`):
   - Torn final line -> trims with `:rpc-wal-torn-tail-trimmed`.
   - Any interior corruption or unknown `:kind` -> fail-closed `:paid-admission-halted? true`
     and `:rpc-receipts-load-failed`.
   - Boot-expires surviving `:active-leases` (`:rpc-reserve-boot-expired`)."
  [init-opts lines now-ms]
  (let [non-blank (vec (remove #(or (nil? %) (str/blank? (str %))) (or lines [])))
        total (count non-blank)]
    (loop [idx 0
           st (init-pipeline-state init-opts)
           diags []]
      (if (>= idx total)
        (let [surviving (keys (:active-leases st))]
          (if (empty? surviving)
            {:state st :diagnostics diags}
            (let [[st2 d2]
                  (reduce (fn [[acc-st acc-d] lid]
                            [(release-lease-and-bucket acc-st lid)
                             (conj acc-d (fx/diag-fx :rpc-reserve-boot-expired {:lease-id lid :now-ms now-ms}))])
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
              (recur (inc idx) st (conj diags (fx/diag-fx :rpc-wal-torn-tail-trimmed {:line-index idx})))
              {:state (assoc st :paid-admission-halted? true)
               :diagnostics (conj diags (fx/diag-fx :rpc-receipts-load-failed {:line-index idx :detail (:err parsed)}))})
            (let [rec (:val parsed)
                  k (when (map? rec) (:kind rec))
                  valid? (and (contains? frozen-wal-kinds k)
                              (case k
                                :reserve (and (map? (:lease rec)) (string? (get-in rec [:lease :lease-id])))
                                :commit (and (string? (:lease-id rec)) (vector? (:idemp-key rec))
                                             (string? (:channel-id rec)) (map? (:hwm rec)) (map? (:entry rec)))
                                :release (string? (:lease-id rec))
                                :escrow-settled (vector? (:idemp-key rec))
                                :compaction-meta (and (schema/nat-int-val? (:generation rec))
                                                      (schema/nat-int-val? (:lease-seq rec)))
                                false))]
              (if-not valid?
                (if last-line?
                  (recur (inc idx) st (conj diags (fx/diag-fx :rpc-wal-torn-tail-trimmed {:line-index idx :kind k})))
                  {:state (assoc st :paid-admission-halted? true)
                   :diagnostics (conj diags (fx/diag-fx :rpc-receipts-load-failed {:line-index idx :kind k :detail :unknown-or-malformed-wal-record}))})
                (let [st' (case k
                            :reserve
                            (let [lease (assoc (:lease rec) :phase :executing)]
                              (-> st
                                  (update :lease-seq (fnil inc 0))
                                  (assoc-in [:active-leases (:lease-id lease)] lease)
                                  (assoc-in [:active-by-idemp (:idemp-key lease)] (:lease-id lease))
                                  (update :wal-record-count (fnil inc 0))))

                            :commit
                            (-> (release-lease-and-bucket st (:lease-id rec))
                                (update-in [:channel-hwm (:channel-id rec)] merge-commit-hwm rec)
                                (record-committed-receipt (:idemp-key rec) (:entry rec))
                                (update :wal-record-count (fnil inc 0)))

                            :release
                            (-> (release-lease-and-bucket st (:lease-id rec))
                                (update :wal-record-count (fnil inc 0)))

                            :escrow-settled
                            (let [ik (:idemp-key rec)]
                              (cond-> (update st :wal-record-count (fnil inc 0))
                                (contains? (:committed-receipts st) ik)
                                (assoc-in [:committed-receipts ik :pinned-unclaimed-escrow?] false)))

                            :compaction-meta
                            (-> st
                                (assoc :generation (max (long (:generation st)) (long (:generation rec))))
                                (assoc :lease-seq (max (long (:lease-seq st)) (long (:lease-seq rec))))
                                (update :wal-record-count (fnil inc 0))))]
                  (recur (inc idx) st' diags))))))))))
