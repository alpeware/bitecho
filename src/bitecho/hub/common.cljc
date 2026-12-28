(ns bitecho.hub.common
  "BIP-059-S6 Shared Pure Hub Primitives (Sans-IO `.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Reused across S6-1 (`hub/storage`), S6-2 (`hub/messaging`), and S6-3 (`hub/sync`)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.burn :as burn]
            [bitecho.fressian :as fressian]
            [bitecho.index.datalog :as read-index]
            [bitecho.physics.receipt :as receipt]
            [bitecho.sieve.core :as sieve]
            [bitecho.storage.chunk-constants :as chunk-const]
            #?(:clj [clojure.data.json :as json])
            [clojure.edn :as edn]
            [clojure.string :as str]))

(def bytes?
  "Portable byte-array predicate (`byte-array` on JVM, `Uint8Array` on CLJS)."
  fressian/bytes?)

(def current-wire-version
  "Current Bitecho wire protocol envelope version."
  1)

(def min-supported-wire-version
  "Minimum supported Bitecho wire protocol version."
  1)

(def max-supported-wire-version
  "Maximum supported Bitecho wire protocol version."
  2)

(def current-wire-format
  "Current default wire encoding format."
  "fressian-v1")

(defn safe-map-get
  "Safe lookup that never throws CLJS CompareError when probing keyword keys
   on a string-keyed sorted-map (e.g. :petnames)."
  ([m k] (safe-map-get m k nil))
  ([m k not-found]
   (if (map? m)
     (try
       (get m k not-found)
       (catch #?(:clj Exception :cljs :default) _
         not-found))
     not-found)))

(def secret-key-names
  "BIP-059-S6-5d (Lumen 464 L1 + Axiom 2896/2897/2899/2901 L1): Single-source canonical
   set of secret/private key names scrubbed across kernel, economy, identity, airgap, and ops."
  #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
    :mldsa65-privkey-bytes :mldsa65_privkey_bytes "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
    :private-key :private_key "private-key" "private_key"
    :privkey "privkey"
    :ephemeral-priv :ephemeral_priv "ephemeral-priv" "ephemeral_priv"})

(defn strip-secret-keys
  "Single-source recursive secret scrubber shared by `kernel`, `hub/economy`, `hub/identity`,
   `hub/airgap`, and `hub/ops`. Strips all keys in `secret-key-names` and (in 2-arg form)
   any value `identical?` to `privkey-bytes`. CLJS string-keyed `sorted-map`-safe."
  ([x]
   (strip-secret-keys x nil))
  ([x privkey-bytes]
   (cond
     (and (some? privkey-bytes) (identical? x privkey-bytes))
     nil

     (map? x)
     (reduce-kv
      (fn [acc k v]
        (if (or (contains? secret-key-names k)
                (and (some? privkey-bytes) (identical? v privkey-bytes)))
          acc
          (assoc acc k (strip-secret-keys v privkey-bytes))))
      (if (sorted? x) (empty x) {})
      x)

     (vector? x)
     (mapv #(strip-secret-keys % privkey-bytes) x)

     (set? x)
     (into (empty x) (map #(strip-secret-keys % privkey-bytes)) x)

     (sequential? x)
     (doall (map #(strip-secret-keys % privkey-bytes) x))

     :else x)))

(defn dac-summary
  "Returns a concise JSON-friendly summary map for an attached DAC."
  [dac]
  (when (map? dac)
    (let [d (into {} (for [[k v] dac]
                       [(if (keyword? k) k (keyword (str/replace (name k) #"_" "-"))) v]))]
      {"dac_id" (:dac-id d)
       "anchor_pubkey" (:anchor-pubkey d)
       "expires_epoch" (:expires-epoch d)})))

(defn bump-diag
  "Single canonical diagnostic counter helper for pure S6 hubs (`DIAG_UPDATE_IN` ratchet).
   Increments `[:diagnostics k]` by `delta` (default 1)."
  ([state k]
   (bump-diag state k 1))
  ([state k delta]
   (update-in state [:diagnostics k] (fnil + 0) (long delta))))

(defn parse-long-safe
  "Parses a number or string into a long safely. Returns `default-val` (default nil) on failure or nil."
  ([v] (parse-long-safe v nil))
  ([v default-val]
   (cond
     (integer? v) (long v)
     (number? v) #?(:clj (if (Double/isFinite (double v)) (long v) default-val)
                    :cljs (if (js/Number.isFinite v) (js/Math.trunc v) default-val))
     (string? v) (try
                   #?(:clj (Long/parseLong (str/trim v))
                      :cljs (let [s (str/trim v)]
                              (if (re-matches #"^[+-]?\d+$" s)
                                (let [n (js/parseInt s 10)]
                                  (if (js/Number.isSafeInteger n) n default-val))
                                default-val)))
                   (catch #?(:clj Exception :cljs :default) _ default-val))
     :else default-val)))

(defn parse-json-str
  "Pure JSON parser across JVM and CLJS returning nil on malformed input."
  ([s] (parse-json-str s false))
  ([s keywordize?]
   (try
     #?(:clj (json/read-str s :key-fn (if keywordize? keyword identity))
        :cljs (let [obj (js/JSON.parse s)]
                (js->clj obj :keywordize-keys keywordize?)))
     (catch #?(:clj Exception :cljs :default) _ nil))))

(defn keywordize-structured-arg
  "Recursively converts string map keys to keywords into fresh hash-maps
   (CLJS `sorted-map`-safe) while preserving vectors and scalars."
  [x]
  (cond
    (map? x)
    (reduce-kv (fn [acc k v]
                 (assoc acc
                        (if (string? k) (keyword k) k)
                        (keywordize-structured-arg v)))
               {}
               x)
    (vector? x)
    (mapv keywordize-structured-arg x)
    :else x))

(defn parse-structured-arg
  "Parses a JSON/EDN string or keywordizes an already-structured map/vector argument."
  [val]
  (if (string? val)
    (let [trimmed (str/trim val)]
      (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed "["))
        (try
          (let [parsed (parse-json-str trimmed true)]
            (if (or (map? parsed) (vector? parsed))
              parsed
              (edn/read-string trimmed)))
          (catch #?(:clj Exception :cljs :default) _
            (try
              (edn/read-string trimmed)
              (catch #?(:clj Exception :cljs :default) _ val))))
        val))
    (keywordize-structured-arg val)))

(defn freeze-payload
  "Encodes a wire payload using Fressian wire codec (`encode-wire`)."
  [payload]
  (fressian/encode-wire payload))

(defn thaw-payload-detailed
  "Wave 31B (Risk 10) + Wave 32B: Bounded Fressian wire decode returning `{:ok? true :value v}` or
   `{:ok? false :error err-kw :diagnose {...}}` so light/browser ingress counts bounds
   violations (`:wire-bounds-exceeded`) and never drops frames silently.
   Bases v1-compat dual-read on `fressian/default-v1-compat-decode-opts` while allowing
   callers to pass stricter `opts` (e.g. `fressian/default-bounded-decode-opts`)."
  ([payload-bytes] (thaw-payload-detailed payload-bytes nil))
  ([payload-bytes opts]
   (if-not (bytes? payload-bytes)
     {:ok? false
      :error :wire-malformed
      :diagnose {:fx/type :fx/diagnose :type :diagnose :reason :wire-malformed}}
     (let [decode-opts (merge fressian/default-v1-compat-decode-opts opts)
           res (try (fressian/decode-wire-bounded payload-bytes decode-opts)
                    (catch #?(:clj Exception :cljs :default) e
                      {:ok? false :error :wire-malformed :detail (str e)}))]
       (if (:ok? res)
         res
         (let [err (or (:error res) :wire-malformed)]
           {:ok? false
            :error err
            :diagnose {:fx/type :fx/diagnose :type :diagnose :reason err}}))))))

(defn thaw-payload
  "Decodes a wire payload using bounded Fressian wire codec (`decode-wire-bounded`, Wave 31B Risk 10).
   Throws `ex-info` with `:error` and `:diagnose` on bounds violation or malformed wire bytes."
  [payload-bytes]
  (let [res (thaw-payload-detailed payload-bytes)]
    (if (:ok? res)
      (:value res)
      (throw (ex-info (str "thaw-payload failed: " (name (or (:error res) :wire-malformed)))
                      {:error (:error res) :diagnose (:diagnose res)})))))

(defn sync-read-index-pointer
  "Incrementally updates `:read-index` with a verified pointer or rehydrates if stale."
  [state prev-state subnet path kind ptr]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/upsert-pointer prev-ri subnet path kind ptr)
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(defn sync-read-index-tombstone
  "Incrementally tombstones a pointer in `:read-index` or rehydrates if stale."
  [state prev-state subnet path kind ptr]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/tombstone-pointer prev-ri subnet path kind ptr)
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(defn sync-read-index-capability
  "Incrementally updates `:read-index` with a verified capability pointer+blob or rehydrates if stale."
  [state prev-state subnet path ptr blob]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/upsert-capability prev-ri subnet path ptr blob)
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(defn effective-signaling-burn-floor
  "Computes the effective signaling burn floor for P2P signaling envelopes."
  [state]
  (burn/effective-signaling-burn-floor state))

(defn check-and-deduct-burn
  "Validates spendable balance against `burn-amt` and updates local accounting."
  [state burn-amt]
  (let [burn (max 0 (long (or burn-amt 0)))
        acct (:account state)
        has-bal? (and (map? acct) (or (some? (:spendable acct)) (some? (:balance acct))))
        spendable (when has-bal? (long (parse-long-safe (or (:spendable acct) (:balance acct)) 0)))]
    (if (and (pos? burn) has-bal? (< spendable burn))
      {:ok? false :error "insufficient-funds" :state state}
      {:ok? true
       :burn burn
       :state (cond-> (update-in state [:local-accounting :burned-ech] (fnil + 0) burn)
                (and (pos? burn) (some? (:spendable acct)))
                (update-in [:account :spendable] - burn)
                (and (pos? burn) (some? (:balance acct)))
                (update-in [:account :balance] - burn))})))

(def ^:private pubkey-88-pattern (re-pattern (str "^" principal/ed25519-spki-prefix-hex "[0-9a-f]{64}$")))
(def ^:private pubkey-64-pattern #"^[0-9a-f]{64}$")
(def ^:private petname-pattern #"^[a-zA-Z0-9._-]{1,64}$")

(defn valid-pubkey-hex?
  "Returns true iff `s` is a checksum-verified v1 `echp1...` Principal ID,
   an 88-char DER SPKI hex string, or a 64-char raw Ed25519 hex string."
  [s]
  (boolean
   (when (and (string? s) (not (str/blank? s)))
     (let [t (str/trim s)
           tl (str/lower-case t)]
       (cond
         (str/starts-with? tl "echp1")
         (true? (:ok? (bech32m/bech32m->principal tl)))

         (re-matches pubkey-88-pattern tl)
         (try
           (let [b (basalt/hex->bytes tl)]
             (and (some? b) (= 44 (fressian/count-bytes b))))
           (catch #?(:clj Exception :cljs :default) _ false))

         (re-matches pubkey-64-pattern tl)
         (try
           (let [b (basalt/hex->bytes tl)]
             (and (some? b) (= 32 (fressian/count-bytes b))))
           (catch #?(:clj Exception :cljs :default) _ false))

         :else false)))))

(defn normalize-pubkey-hex
  "Returns canonical lowercase v1 `echp1...` Principal ID or 88-char DER SPKI pubkey hex string
   when `valid-pubkey-hex?`, else nil."
  [s]
  (when (valid-pubkey-hex? s)
    (let [t (str/lower-case (str/trim s))]
      (cond
        (str/starts-with? t "echp1") t
        (= (count t) 64) (str principal/ed25519-spki-prefix-hex t)
        :else t))))

(defn valid-petname?
  "Returns true iff `s` is a valid petname (non-pubkey, non-Bech32m, matching `^[a-zA-Z0-9._-]{1,64}$`)."
  [s]
  (boolean
   (when (and (string? s) (not (str/blank? s)))
     (let [t (str/trim s)
           stripped (if (str/starts-with? t "@") (subs t 1) t)]
       (and (not (str/blank? stripped))
            (not (valid-pubkey-hex? t))
            (not (valid-pubkey-hex? stripped))
            (not (and (str/starts-with? (str/lower-case t) "ech1")
                      (some? (bech32m/bech32m->pubkey t))))
            (boolean (re-matches petname-pattern stripped)))))))

(defn normalize-petname
  "Trims `s`, strips a single leading `@`, and lowercases when `valid-petname?`, else nil."
  [s]
  (when (valid-petname? s)
    (let [t (str/trim s)
          stripped (if (str/starts-with? t "@") (subs t 1) t)]
      (str/lower-case stripped))))

(defn pubkey->petname
  "Reverse lookup returning canonical petname bound to `(normalize-pubkey-hex pubkey)`, or nil."
  [state pubkey]
  (when-let [norm-pub (normalize-pubkey-hex pubkey)]
    (let [ri (:read-index state)]
      (if (and (map? ri) (read-index/source-refs-fresh? ri state))
        (read-index/query-petname-by-pubkey ri norm-pub)
        (some (fn [[p k]] (when (= (normalize-pubkey-hex k) norm-pub) p)) (:petnames state))))))

(defn petname->pubkey
  "Forward lookup in `(:petnames state)` returning pubkey bound to `(normalize-petname petname)`, or nil."
  [state petname]
  (when-let [norm-pname (normalize-petname petname)]
    (get-in state [:petnames norm-pname])))

(defn resolve-counterparty
  "Resolves a counterparty identifier (petname, Bech32m address, or 64/88-hex pubkey)."
  [state target]
  (if (or (nil? target) (and (string? target) (str/blank? target)))
    {:ok? false :error "missing-counterparty"}
    (let [norm-pname (normalize-petname target)]
      (cond
        (and norm-pname (contains? (:petnames state) norm-pname))
        (let [pk (get-in state [:petnames norm-pname])]
          {:ok? true :pubkey (normalize-pubkey-hex pk) :petname norm-pname})

        (and (string? target)
             (str/starts-with? (str/lower-case (str/trim target)) "ech1")
             (bech32m/bech32m->pubkey (str/trim target)))
        (let [pk (bech32m/bech32m->pubkey (str/trim target))
              norm-pub (normalize-pubkey-hex (or (:spki-hex pk) (:hex pk)))]
          {:ok? true :pubkey norm-pub :petname (pubkey->petname state norm-pub)})

        (valid-pubkey-hex? target)
        (let [norm-pub (normalize-pubkey-hex target)]
          {:ok? true :pubkey norm-pub :petname (pubkey->petname state norm-pub)})

        :else
        {:ok? false :error "unknown-petname"}))))

(defn derive-parent-subnet-id
  "BIP-026 S4.1: Derives parent subnet ID from explicit parent, hierarchical prefix, state subnet, or \"global\"."
  [state sub-id explicit-parent]
  (cond
    (and (string? explicit-parent) (not (str/blank? explicit-parent)))
    explicit-parent

    (and (string? sub-id) (str/includes? sub-id "/"))
    (let [idx (.lastIndexOf ^String sub-id "/")]
      (if (pos? idx) (subs sub-id 0 idx) (or (:subnet-id state) "global")))

    (and (string? (:subnet-id state))
         (not (str/blank? (:subnet-id state)))
         (not= (:subnet-id state) sub-id))
    (:subnet-id state)

    :else
    "global"))

(defn wrap-agent-event
  "Pure portable `.cljc` agent envelope wrapper (identical wire layout across JVM and CLJS,
   zero dependency on `bitecho.core.mesh` or `bitecho.rpc.*`).
   5-arity accepts optional `opts`; when `:envelope-v2-emit?` is strictly `true`, signs
   directly as `:v 2` ONCE via `:envelope-v2-encoder` (zero Ed25519 `crypto/sign`) and fails
   closed without falling back to Ed25519 if v2 encoding fails (or emits canonical deferred
   `{:fx/type :fx/crypto :op :sign-and-emit ...}` when `privkey` is `nil` / `:defer-crypto`)."
  ([event pubkey privkey]
   (wrap-agent-event event pubkey privkey nil nil))
  ([event pubkey privkey dac]
   (wrap-agent-event event pubkey privkey dac nil))
  ([event pubkey privkey dac opts]
   (let [sub-id (str (or (:subnet-id event) "global"))
         clean (dissoc event :sender :sender-pubkey-bytes :rng)
         effective-dac (or dac (:dac event))
         v2-emit? (and (map? opts) (true? (:envelope-v2-emit? opts)))
         v2-raw (when (and v2-emit? (fn? (:envelope-v2-encoder opts)))
                  ((:envelope-v2-encoder opts) clean pubkey privkey effective-dac opts))
         v2-cand (if (and (map? v2-raw) (map? (:envelope v2-raw))) (:envelope v2-raw) v2-raw)]
     (cond
       (and (map? v2-cand) (= 2 (:v v2-cand)) (map? (:proof v2-cand)))
       v2-cand

       (or (nil? privkey) (= :defer-crypto privkey))
       (let [base (cond-> {:protocol-version current-wire-version :wire-format current-wire-format
                           :subnet-id sub-id :agent-pubkey pubkey :event clean}
                    effective-dac (assoc :dac effective-dac))]
         (assoc base :crypto-effect {:fx/type :fx/crypto :op :sign-and-emit :effect :sign-and-emit
                                     :sender pubkey :signature-field :signature :envelope base
                                     :signing-payload [(or pubkey "") (crypto/canonicalize-agent-event clean)]}))

       v2-emit?
       (let [reason (or (get-in v2-raw [:diagnose :reason]) (:error v2-raw) (:reason v2-raw)
                        (when-not (fn? (:envelope-v2-encoder opts)) :env2-encoder-missing)
                        :env2-sign-failed)]
         {:ok? false :v2-failed? true :error reason :reason reason
          :diagnose (or (:diagnose v2-raw) {:fx/type :fx/diagnose :code reason :reason reason :event-type (:type clean)})
          :subnet-id sub-id :agent-pubkey pubkey :event clean})

       :else
       (let [sig (crypto/sign privkey (crypto/canonical-signing-bytes [(or pubkey "") (crypto/canonicalize-agent-event clean)]))
             sig-hex (if (string? sig) sig (basalt/bytes->hex sig))]
         (cond-> {:protocol-version current-wire-version :wire-format current-wire-format
                  :subnet-id sub-id :agent-pubkey pubkey :event clean :signature sig-hex}
           effective-dac (assoc :dac effective-dac)))))))

(defn build-gossip-envelope
  "Builds and signs a `:receive-gossip` agent envelope purely across JVM and CLJS."
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount]
   (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount "global" nil))
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id]
   (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id nil))
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id opts]
   (let [pub-bytes (if (fressian/bytes? sender-pub-hex) sender-pub-hex (basalt/hex->bytes sender-pub-hex))
         pub-hex (if (string? sender-pub-hex) sender-pub-hex (basalt/bytes->hex sender-pub-hex))
         sieve-msg (sieve/wrap-message payload-bytes sender-priv-bytes pub-bytes burn-amount)
         message-id (basalt/bytes->hex (crypto/sha256 payload-bytes))
         agent-event {:type :receive-gossip
                      :subnet-id (str (or subnet-id "global"))
                      :message (assoc sieve-msg :message-id message-id)}]
     (wrap-agent-event agent-event pub-hex sender-priv-bytes nil opts))))

(def stale-chain-cache-dissoc-keys
  "Chain/consensus cache keys cleared on Option B genesis CID or network-generation reset."
  [:validator-set-mirror :chain-state-qc :last-verified-chain-state-qc
   :latest-checkpoint :auto-sync-stall-tracker :auto-sync-last-error
   :pending-transfer-seq :pending-transfer-epoch :latest-finalized-block-hash :state-root
   :checkpoints :snapshots :headers :block-headers :sync-cursor
   :verified-snapshots :chain-state])

(defn evict-future-vouchers
  "Pure helper (Option B OB-2 / L1): drops cached `:spend-dacs` / `:faucet-spend-dacs`
   entries whose `:issued-epoch` (numeric or numeric string) exceeds `max-epoch`."
  [m max-epoch]
  (when (map? m)
    (let [cap (long max-epoch)]
      (into {}
            (remove (fn [[_ v]]
                      (let [d (or (:spend-dac v) v)
                            ie (when (map? d)
                                 (or (:issued-epoch d) (get d "issued_epoch") (get d "issued-epoch")))
                            ep (parse-long-safe ie nil)]
                        (and ep (> ep cap)))))
            m))))

(defn clear-stale-chain-cache-fields
  "Pure shared helper (Option B M2): clears all stale chain/consensus cache fields and
   evicts cached `:spend-dacs`/`:faucet-spend-dacs` with `:issued-epoch > (+ fin-epoch 15)`.
   When stale Spend-DACs are evicted, increments `[:diagnostics :spend-dacs-cleared-on-generation-reset]`.
   Strictly preserves identity, keystores, ML-DSA-65/KEM keys, petnames, E2EE keyboxes,
   subscriptions, sessions, inbox/outbox, pins, pointers, env2-state, and Mode-B floors."
  [state fin-epoch]
  (let [ep (long (or fin-epoch 0))
        voucher-cap (+ ep 15)
        old-sd (:spend-dacs state)
        new-sd (when (map? old-sd) (evict-future-vouchers old-sd voucher-cap))
        old-fsd (:faucet-spend-dacs state)
        new-fsd (when (map? old-fsd) (evict-future-vouchers old-fsd voucher-cap))
        evicted (+ (if (map? old-sd) (- (count old-sd) (count new-sd)) 0)
                   (if (map? old-fsd) (- (count old-fsd) (count new-fsd)) 0))]
    (-> (apply dissoc state stale-chain-cache-dissoc-keys)
        (assoc :epoch ep :finalized-epoch ep :epoch-initialized? false
               :account nil :escrows {} :chain-state-snapshots {}
               :validator-set-history {} :transfer-seq 0 :last-transfer-hash nil)
        (cond-> (map? old-sd) (assoc :spend-dacs new-sd)
                (map? old-fsd) (assoc :faucet-spend-dacs new-fsd)
                (pos? evicted) (bump-diag :spend-dacs-cleared-on-generation-reset evicted)))))

(def initial-delivery-telemetry
  "Initial pure Sans-IO Pillar 1-3 delivery telemetry structure."
  {:ring-buffer []
   :sent 0
   :acked 0
   :evicted-by-reason {:retries-exhausted 0 :epoch-skew 0 :session-not-open 0
                       :mesh-disconnected 0 :capacity-overflow 0 :expired 0 :rollback-collision 0}
   :received-but-not-emitted {:cursor-skip 0 :subnet-mismatch 0 :session-mismatch 0
                              :event-type-mismatch 0 :min-seq-filter 0 :min-broadcast-seq-filter 0
                              :after-ts-filter 0 :duplicate-replay 0 :queue-overflow 0
                              :foreign-unicast 0 :watcher-closed 0 :admission-drop 0
                              :broadcast-malformed 0 :broadcast-sig-invalid 0
                              :dac-required-missing 0 :broadcast-dac-invalid 0}
   :fanout {:mesh-submitted 0 :p2p-direct 0 :peers-targeted 0 :mesh-submit-failed 0}})

(def ^:private hub-result-secret-keys
  [:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
   :mldsa65-privkey-bytes :mldsa65_privkey_bytes "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
   :private-key :private_key "private-key" "private_key"
   :privkey "privkey" :ephemeral-priv :ephemeral_priv "ephemeral-priv" "ephemeral_priv"])

(defn sanitize-hub-result
  "Dissocs secret key fields and recursively scrubs `:response`/`:effects`/`:net-envelopes`/`:stdout-events`."
  [raw-res priv]
  (if (map? raw-res)
    (reduce (fn [m k] (if (contains? m k) (update m k #(strip-secret-keys % priv)) m))
            (apply dissoc raw-res hub-result-secret-keys)
            [:response :effects :net-envelopes :stdout-events])
    raw-res))

(defn diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for diagnostic counters incremented between
   `prev-state` and `next-state`, subtracting already-lifted `:fx/diagnose` frequencies
   (`S6-1 r2 M1`) so failure paths never double-count."
  [prev-state next-state lifted-fx op-or-opts]
  (let [m-opts (if (map? op-or-opts) op-or-opts {:op op-or-opts})
        d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        excl (:exclude-keys m-opts)
        extra-kv (select-keys m-opts [:op :source])
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (and (number? v1) (not (and excl (contains? excl k))))
         (let [extra (- (- (long v1) (long (or (get d0 k) 0))) (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra (assoc extra-kv :fx/type :fx/diagnose :code k)))
             acc))
         acc))
     []
     d1)))

;; =============================================================================
;; Remote RPC Service Discovery & Dry-Run Quote Helpers
;; (Extracted from `bitecho.rpc.service-gateway` in BIP-060 Wave 1B)
;; =============================================================================

(def max-quote-ttl-epochs
  "BIP-057 Phase 2 (`Axiom L2`, `Lumen L1`): Canonical upper bound for dry-run quote TTL (epochs)."
  120)

(defn svc-norm-str
  "Trims `v` to a non-blank string, or returns nil."
  [v]
  (when (some? v)
    (let [s (str/trim (str v))]
      (when-not (str/blank? s) s))))

(defn svc-norm-enum-kw
  "Coerces keyword or string token `v` into a keyword."
  [v]
  (cond
    (keyword? v) v
    (string? v) (let [s (str/replace (str/trim v) #"^:+" "")]
                  (when-not (str/blank? s)
                    (apply keyword (str/split s #"/" 2))))))

(defn svc-canonical-principal
  "Normalizes 88-hex Ed25519 SPKI, 64-hex raw Ed25519, ech1, and echp1 principals to canonical lowercase."
  [v]
  (when-let [s (svc-norm-str v)]
    (or (principal/canonical-raw32-hex s)
        (principal/canonical-principal-id s {:allow-v0? true})
        (str/lower-case s))))

(defn compute-local-service-spec-hash
  "BIP-057 §4.2 (`Axiom L1`): Canonical Phase 1 `local-service-spec-hash`."
  [{:keys [service-id version manifest-cid ops settlement-mode recipient-principal]}]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-local-spec-v1"
     {:service-id (str service-id)
      :version (long (or version 1))
      :manifest-cid (chunk-const/normalize-cid64 manifest-cid)
      :ops (vec (sort (map str (or ops []))))
      :settlement-mode settlement-mode
      :recipient-principal (svc-canonical-principal recipient-principal)}])))

(defn make-quote
  "Constructs a canonical `bitecho.rpc.quote/v1` map."
  [{:keys [service-id op manifest-cid descriptor-hash pricing-model max-price-ech
           settlement-mode recipient-principal quoted-epoch quote-expires-epoch]}]
  {:schema :bitecho.rpc.quote/v1
   :service-id (str service-id)
   :op op
   :manifest-cid (chunk-const/normalize-cid64 manifest-cid)
   :descriptor-hash (chunk-const/normalize-cid64 descriptor-hash)
   :pricing-model (or pricing-model :flat)
   :max-price-ech (long (or max-price-ech 0))
   :settlement-mode settlement-mode
   :recipient-principal (when recipient-principal (svc-canonical-principal recipient-principal))
   :quoted-epoch (long (or quoted-epoch 0))
   :quote-expires-epoch (long (or quote-expires-epoch 0))})

(defn compute-quote-hash
  "Canonical SHA-256 hex digest of a `bitecho.rpc.quote/v1` map."
  [quote-map]
  (crypto/sha256-hex
   (fressian/encode-canonical
    ["bitecho-rpc-quote-v1" (make-quote quote-map)])))

(defn resolve-remote-rpc-services
  "BIP-057 Phase 2 (`Lumen H2/H_r2_1`, `Axiom L2`): Purely resolves verified `:capability/rpc-service`
   descriptors from `core-st` (`:capabilities` + `:capability-blobs`/`:blobs`), verifying each
   descriptor fail-closed via `core-storage/unpack-capability-descriptor` (including `<= 192 KiB`
   cap & 3-way authority binding)."
  ([core-st]
   (resolve-remote-rpc-services core-st nil))
  ([core-st {:keys [peer subnet-id]}]
   (let [peer-canon (svc-canonical-principal peer)
         sub-filter (svc-norm-str subnet-id)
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
                                    prov-canon (svc-canonical-principal prov)
                                    seq-num (long (or (:seq unp) (:pointer/seq ptr-map) 0))]
                                (when (or (nil? peer-canon) (= peer-canon prov-canon))
                                  (let [svcs (get-in unp [:capability :capability/metadata :rpc-services])]
                                    (keep (fn [s]
                                            (let [ops-raw (:ops s)
                                                  ops-norm (when (and (sequential? ops-raw) (seq ops-raw))
                                                             (let [ks (mapv svc-norm-enum-kw ops-raw)]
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
                                                         (receipt/safe-nat-int? (or (:price-ech s) 0)))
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
  (let [sid (svc-norm-str service-id)
        op-kw (svc-norm-enum-kw op)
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

(defn- svc-kw-str [x] (if (keyword? x) (subs (str x) 1) (str x)))

(defn- svc-pick-wire-keys
  [m ks]
  (reduce #(assoc %1 (str/replace (name %2) "-" "_") (get m %2)) {} ks))

(defn format-service-wire
  "Formats a service descriptor map into canonical JSON/wire string-keyed map."
  ([s] (format-service-wire s nil))
  ([s {:keys [advertise-override]}]
   (cond-> (merge (svc-pick-wire-keys s [:service-id :version :manifest-cid :price-ech :recipient-principal :descriptor-hash])
                  {"ops" (mapv svc-kw-str (:ops s))
                   "pricing_model" (name (or (:pricing-model s) :flat))
                   "settlement_mode" (name (or (:settlement-mode s) :burn))
                   "advertise" (if (some? advertise-override) advertise-override (boolean (:advertise? s)))})
     (:provider s) (assoc "provider" (:provider s))
     (:subnet-id s) (assoc "subnet_id" (:subnet-id s)))))

(defn format-quote-response-wire
  "Formats a `dry-run-quote-*` result into canonical JSON/wire response map."
  [q-res sid]
  (if (:ok? q-res)
    (let [q (:quote q-res)]
      (cond-> {"ok" true
               "quote_hash" (:quote-hash q-res)
               "quote" (merge (svc-pick-wire-keys q [:service-id :manifest-cid :descriptor-hash :max-price-ech
                                                     :recipient-principal :quoted-epoch :quote-expires-epoch])
                              {"schema" (svc-kw-str (:schema q))
                               "op" (svc-kw-str (:op q))
                               "pricing_model" (name (:pricing-model q))
                               "settlement_mode" (name (:settlement-mode q))})}
        (:peer q-res) (assoc "peer" (:peer q-res))
        (:subnet-id q-res) (assoc "subnet_id" (:subnet-id q-res))))
    {"ok" false "error" (name (or (:error q-res) :rpc-quote-failed)) "service_id" sid}))
