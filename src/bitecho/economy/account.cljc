(ns bitecho.economy.account
  "Account ledger state and transfer transactions.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

(defrecord ^{:doc "Account ledger state record holding balance, seq, and transaction dependency hashes."} AccountState [balance seq deps])

(defrecord ^{:doc "Transfer transaction record with signature and dependencies."} Transfer [sender receiver amount seq deps signature])

(defn create-transfer
  "Creates and signs a transfer using canonical Fressian signing bytes."
  [privkey unsigned-transfer]
  (let [m (reduce-kv assoc {} unsigned-transfer)]
    (map->Transfer (assoc m :signature (vec (basalt/hex->bytes (:sig (principal/prove privkey m))))))))

(defn create-pqc-transfer
  "Creates and signs a transfer with an ML-DSA-65 `:principal-proof` (BIP-032 §2.3)
   using canonical Fressian signing bytes and `:context :tx`."
  ([principal-id mldsa65-pk mldsa65-privkey-bytes unsigned-transfer]
   (create-pqc-transfer principal-id mldsa65-pk mldsa65-privkey-bytes unsigned-transfer
                        (pqc/default-mldsa65-provider)))
  ([principal-id mldsa65-pk mldsa65-privkey-bytes unsigned-transfer dsa-provider]
   (let [pk-bytes (if (string? mldsa65-pk) (basalt/hex->bytes mldsa65-pk) mldsa65-pk)
         base-tx (into (sorted-map)
                       (fressian/strip-untrusted-crypto-tags
                        (assoc (dissoc unsigned-transfer :signature :principal-proof)
                               :sender principal-id)))
         tx-bytes (fressian/encode-canonical base-tx)
         proof-res (principal/sign-principal-proof
                    {:signer-alg :mldsa65
                     :signer-pk pk-bytes
                     :signer-sk mldsa65-privkey-bytes
                     :context :tx}
                    tx-bytes
                    dsa-provider)]
     (when-not (:ok? proof-res)
       (throw (ex-info (str "Failed to sign PQC transfer: " (or (:error proof-res) :sign-failed))
                       {:error (:error proof-res)})))
     (map->Transfer (merge (reduce-kv assoc {} base-tx)
                           {:signature []
                            :principal-proof (:proof proof-res)})))))

(defn transfer-hash
  "Calculates the SHA-256 hash of a transfer using canonical Fressian encoding."
  [transfer]
  (let [sig-hex (if (string? (:signature transfer))
                  (:signature transfer)
                  (let [sig-col (:signature transfer)]
                    (basalt/bytes->hex (if (fressian/bytes? sig-col)
                                         sig-col
                                         #?(:clj (byte-array (map byte sig-col))
                                            :cljs (js/Uint8Array. (clj->js sig-col)))))))
        safe-transfer (assoc (fressian/strip-untrusted-crypto-tags (reduce-kv assoc {} transfer)) :signature sig-hex)]
    (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical safe-transfer)))))

(defn validate-transfer
  "Validates a transfer against a current account state.
   Supports N/N-1 rolling verification (v2 canonical Fressian with v1 pr-str fallback)
   and optional cross-network replay protection via (:network-uri opts) and (:strict-network-uri? opts)."
  ([current-state transfer]
   (validate-transfer current-state transfer nil))
  ([current-state transfer opts]
   (try
     (let [expected-uri (when (map? opts) (:network-uri opts))
           strict-uri? (or (boolean (when (map? opts) (:strict-network-uri? opts)))
                           (= "mainnet.bitecho.org" expected-uri))
           tx-uri (or (:network-uri transfer) (get transfer "network-uri") (get transfer "network_uri"))
           valid-network-uri? (cond
                                (and strict-uri? (or (nil? tx-uri) (str/blank? (str tx-uri))))
                                false

                                (and (string? expected-uri) (not (str/blank? expected-uri))
                                     (string? tx-uri) (not (str/blank? tx-uri)))
                                (= (str/trim expected-uri) (str/trim tx-uri))

                                :else true)
           sender (:sender transfer)
           rot-reg (:rotation-registry opts)
           not-retired? (if rot-reg
                          (true? (:ok? (principal/check-dual-identity-write rot-reg sender)))
                          true)
           valid-seq? (= (:seq transfer) (inc (:seq current-state)))
           valid-deps? (= (:deps transfer) (:deps current-state))
           valid-balance? (>= (:balance current-state) (:amount transfer))

           principal-proof (:principal-proof transfer)
           valid-signature?
           (if principal-proof
             (let [unsigned-tx (reduce-kv assoc (sorted-map)
                                          (fressian/strip-untrusted-crypto-tags
                                           (dissoc (reduce-kv assoc {} transfer) :signature :principal-proof)))
                   tx-bytes (fressian/encode-canonical unsigned-tx)
                   dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                   ver (principal/verify-principal-proof sender tx-bytes principal-proof dsa-prov
                                                         {:context :tx
                                                          :allow-v0? (boolean (:allow-v0? opts))})]
               (true? (:ok? ver)))
             ;; Wave 1D H1 / L4: fail closed on legacy :signature branch when :allow-v0? is false.
             ;; `apply-transfer` delegates all authorization to `validate-transfer`, so this gate
             ;; also protects every ledger mutation path under `:require-pqc-identity?`.
             (if (= false (:allow-v0? opts))
               false
               (let [unsigned-transfer (reduce-kv assoc (sorted-map)
                                                  (fressian/strip-untrusted-crypto-tags
                                                   (dissoc (reduce-kv assoc {} transfer) :signature)))
                     sig-bytes (if (coll? (:signature transfer))
                                 #?(:clj (byte-array (map byte (:signature transfer)))
                                    :cljs (js/Uint8Array. (clj->js (:signature transfer))))
                                 (:signature transfer))]
                 (:ok? (principal/verify sender unsigned-transfer sig-bytes)))))]

       (and valid-network-uri? not-retired? valid-seq? valid-deps? valid-balance? (boolean valid-signature?)))
     (catch #?(:clj Exception :cljs :default) _
       false))))

(defn apply-transfer
  "Applies a transfer to the given ledger (a map of pubkeys to AccountState).
   Validates the transfer against the sender's current state (and optional opts).
   If valid, decrements the sender's balance, increments the sender's seq,
   updates the sender's deps to the transfer hash, and increments the receiver's balance.
   If invalid, returns the ledger unmodified."
  ([ledger transfer]
   (apply-transfer ledger transfer nil))
  ([ledger transfer opts]
   (let [sender (:sender transfer)
         rot-reg (when (map? opts) (:rotation-registry opts))
         prev->new (:prev->new rot-reg)
         raw-receiver (:receiver transfer)
         receiver (if (and (seq prev->new) (string? raw-receiver))
                    (let [norm (principal/normalize-id raw-receiver {:allow-v0? true})
                          start-id (if (:ok? norm) (:principal-id norm) raw-receiver)]
                      (if (contains? prev->new start-id)
                        (principal/resolve-authoritative-id rot-reg start-id)
                        raw-receiver))
                    raw-receiver)
         sender-state (get ledger sender)
         amount (:amount transfer)]
     (if (and sender-state (validate-transfer sender-state transfer opts))
       (let [t-hash (transfer-hash transfer)
             new-sender-state (map->AccountState
                               {:balance (- (:balance sender-state) amount)
                                :seq (:seq transfer)
                                :deps [t-hash]})
             ledger-after-send (assoc ledger sender new-sender-state)
             receiver-state (get ledger-after-send receiver (map->AccountState {:balance 0 :seq 0 :deps []}))
             new-receiver-state (assoc receiver-state :balance (+ (:balance receiver-state) amount))]
         (assoc ledger-after-send receiver new-receiver-state))
       ledger))))

(defn apply-mint
  "Applies mint allocations to the given ledger.
   Can accept [ledger receiver amount] for a single credit,
   or [ledger allocations] where allocations is a map of {receiver -> amount}.
   Credits receivers (creating zero-balance AccountState if absent).
   If any amount is negative, returns the ledger unmodified."
  ([ledger receiver amount]
   (if (and (string? receiver) (integer? amount) (not (neg? amount)))
     (if (zero? amount)
       ledger
       (let [curr-state (get ledger receiver (map->AccountState {:balance 0 :seq 0 :deps []}))
             new-state (assoc curr-state :balance (+ (:balance curr-state) amount))]
         (assoc ledger receiver new-state)))
     ledger))
  ([ledger allocations]
   (if (some (fn [[_ amt]] (or (not (integer? amt)) (neg? amt))) allocations)
     ledger
     (reduce-kv
      (fn [l recv amt]
        (if (pos? amt)
          (let [curr-state (get l recv (map->AccountState {:balance 0 :seq 0 :deps []}))]
            (assoc l recv (assoc curr-state :balance (+ (:balance curr-state) amt))))
          l))
      ledger
      allocations))))

;; =============================================================================
;; Pure Vault Signing-Tuple & 7-Bucket Conservation Helpers
;; (Extracted from `bitecho.circles.vault` in BIP-060 Wave 1B)
;; =============================================================================

(def default-min-vault-balance-ech
  "Default minimum balance dust floor (1,000 ECHO) for TTL-exempt persistent vaults."
  1000)

(defn vault-long0
  "Coerces `x` or `(get m k)` to long with default 0 (or `d`)."
  ([x] (long (or x 0)))
  ([m k] (long (or (get m k) 0)))
  ([m k d] (long (or (get m k) d))))

(defn default-bootstrap-sunset-epoch-for-length
  "Computes epoch-duration-aware 3-year bootstrap sunset epoch count for `epoch-length-ms`."
  [epoch-length-ms]
  (if (and (number? epoch-length-ms) (pos? epoch-length-ms))
    (let [len-ms (max 1 (long epoch-length-ms))]
      (max 1 (long (quot (+ 94608000000 (dec len-ms)) len-ms))))
    26280))

(defn- effective-vault-bootstrap-sunset-epoch
  [explicit-sunset epoch-length-ms]
  (if (and (number? explicit-sunset) (pos? explicit-sunset))
    (long explicit-sunset)
    (default-bootstrap-sunset-epoch-for-length epoch-length-ms)))

(defn init-vaults-state
  "Initializes pure Sans-IO persistent vaults & 7-bucket conservation state."
  ([] (init-vaults-state {}))
  ([opts]
   {:network-uri            (or (:network-uri opts) "devnet.bitecho.org")
    :network-genesis-cid    (or (:network-genesis-cid opts) "")
    :max-vaults             (vault-long0 opts :max-vaults 4096)
    :min-vault-balance-ech  (vault-long0 opts :min-vault-balance-ech default-min-vault-balance-ech)
    :settlement-take-bps    (vault-long0 opts :settlement-take-bps 50)
    :advisory-twin-pubkeys  (set (or (:advisory-twin-pubkeys opts) #{}))
    :max-attestation-lag    (vault-long0 opts :max-attestation-lag 10)
    :bootstrap-sunset-epoch (effective-vault-bootstrap-sunset-epoch
                             (:bootstrap-sunset-epoch opts)
                             (or (:epoch-length-ms opts)
                                 (:tick-interval-ms opts)
                                 (get-in opts [:config :epoch-length-ms])
                                 (get-in opts [:config :tick-interval-ms])))
    :genesis-custody-supply (vault-long0 opts :genesis-custody-supply)
    :total-minted           (vault-long0 opts :total-minted)
    :root-unallocated       (vault-long0 opts :root-unallocated)
    :total-burned           (vault-long0 opts :total-burned)
    :sunset-custody-burned  (vault-long0 opts :sunset-custody-burned)
    :ledger                 (or (:ledger opts) {})
    :escrows                (or (:escrows opts) {})
    :bounty-escrows         (or (:bounty-escrows opts) {})
    :vaults                 (or (:vaults opts) {})
    :chartered-vaults       (set (or (:chartered-vaults opts) #{}))
    :vault-spend-dacs       (or (:vault-spend-dacs opts) {})
    :diagnostics            (or (:diagnostics opts) {})}))

(defn- vault-tuple-prefix
  [tag network-uri network-genesis-cid]
  [tag (str network-uri) (str/lower-case (str network-genesis-cid))])

(defn vault-create-signing-tuple
  "Returns the domain-separated Canonical Fressian tuple for `:vault-create` authorization (BIP-026 §1.1 P1.4, B1):
   [\"bitecho-vault-create-v1\" network-uri network-genesis-cid vault-id entity-uri custody-bucket puzzle-hash payer balance created-epoch]."
  [{:keys [network-uri network-genesis-cid vault-id entity-uri custody-bucket puzzle-hash payer balance created-epoch]}]
  (into (vault-tuple-prefix "bitecho-vault-create-v1" network-uri network-genesis-cid)
        [(str vault-id)
         (str entity-uri)
         custody-bucket
         (str/lower-case (str/trim (str puzzle-hash)))
         (when payer (or (principal/normalize-spki-pubkey payer) (str payer)))
         (vault-long0 balance)
         (vault-long0 created-epoch)]))

(defn dac-issue-signing-tuple
  "Domain-separated Canonical Fressian tuple for `:vault-spend-dac-issue` authorization (BIP-026 B1)."
  [{:keys [network-uri network-genesis-cid dac-id vault-id holder-pubkey max-per-epoch-bps issued-epoch expires-epoch]}]
  (into (vault-tuple-prefix "bitecho-vault-dac-issue-v1" network-uri network-genesis-cid)
        [(str dac-id)
         (str vault-id)
         (or (principal/normalize-spki-pubkey holder-pubkey) (str holder-pubkey))
         (long (or max-per-epoch-bps 500))
         (vault-long0 issued-epoch)
         (vault-long0 expires-epoch)]))

(defn dac-revoke-signing-tuple
  "Domain-separated Canonical Fressian tuple for `:vault-spend-dac-revoke` authorization (BIP-026 B1)."
  [{:keys [network-uri network-genesis-cid dac-id vault-id]}]
  (into (vault-tuple-prefix "bitecho-vault-dac-revoke-v1" network-uri network-genesis-cid)
        [(str dac-id) (str vault-id)]))

(defn dac-spend-signing-tuple
  "Domain-separated Canonical Fressian tuple for `:vault-spend-dac-spend` authorization (BIP-026 B1)."
  [{:keys [network-uri network-genesis-cid dac-id vault-id receiver amount epoch nonce]}]
  (cond-> (into (vault-tuple-prefix "bitecho-vault-dac-spend-v1" network-uri network-genesis-cid)
                [(str dac-id)
                 (str vault-id)
                 (or (principal/normalize-spki-pubkey receiver) (str receiver))
                 (vault-long0 amount)
                 (vault-long0 epoch)])
    (and (some? nonce) (not (str/blank? (str nonce)))) (conj (str nonce))))

(defn sum-live-echo-cells
  "Returns the total `:amount` of `:live` `:ECHO` Cells in `st` matching `ok` (or all if nil)."
  ([st] (sum-live-echo-cells st nil))
  ([st ok]
   (reduce-kv (fn [acc _ c]
                (if (and (map? c) (= :live (:status c)) (= :ECHO (or (:asset-id c) :ECHO))
                         (or (nil? ok) (= ok (:origin-kind c))))
                  (+ acc (long (or (:amount c) 0)))
                  acc))
              0
              (or (:cells st) (get-in st [:cell-shadow :cells]) {}))))

(def valid-cell-modes
  "Ratified 4-state default-OFF Cell-Shadow lifecycle modes."
  #{:disabled :shadow-read-only :genesis-reserved :active-cutover})

(defn- cell-schema-v3?
  [s]
  (>= (long (or (get-in s [:config :snapshot-schema-version]) (:snapshot-schema-version s) 1)) 3))

(defn cell-cutover-genesis?
  "Returns true iff `s` carries an immutable genesis/schema Cell cutover marker."
  [s]
  (boolean
   (and (map? s)
        (or (cell-schema-v3? s)
            (true? (or (:cell-cutover-genesis? s) (get-in s [:config :cell-cutover-genesis?])))
            (and (not= false (:cell-cutover-genesis? s)) (not= false (get-in s [:config :cell-cutover-genesis?]))
                 (let [tv (or (get-in s [:config :tokenomics-version]) (:tokenomics-version s))]
                   (and (integer? tv) (>= (long tv) 2))))))))

(defn- raw-cell-mode
  [s]
  (when (map? s)
    (or (:cell-shadow-mode s) (get-in s [:config :cell-shadow-mode]) (get-in s [:cell-shadow :mode]))))

(defn has-legacy-locked-maps?
  "Returns true when `state` carries non-empty legacy locked maps while `:cells` are empty."
  [s]
  (boolean
   (and (map? s) (not-any? seq [(:cells s) (get-in s [:cell-shadow :cells])])
        (some seq [(:escrows s) (:bounty-escrows s) (:vaults s) (:htlcs s)
                   (get-in s [:rollup-ledger :escrows]) (get-in s [:durable :bridge/htlc :htlcs])]))))

(defn unset-cell-mode?
  "Returns true when `state` has no explicit valid `:cell-shadow-mode` or genesis cutover marker."
  [s]
  (and (map? s) (not (cell-cutover-genesis? s)) (not (contains? valid-cell-modes (raw-cell-mode s)))))

(defn resolve-cell-mode
  "Single-authority Cell lifecycle mode resolver across `state`.
   Immutable genesis/schema cutover markers (`cell-cutover-genesis?`) ALWAYS resolve to `:active-cutover`.
   Unset states carrying non-empty legacy locked maps with empty `:cells` safely resolve to `:disabled`
   so locked funds are never silently zeroed (BIP-072A R2a).
   Fresh unset states default to `:active-cutover` (BIP-065 Wave 2A)."
  [state]
  (let [m (raw-cell-mode state)]
    (cond
      (or (not (map? state)) (cell-cutover-genesis? state)) :active-cutover
      (contains? valid-cell-modes m) m
      (has-legacy-locked-maps? state) :disabled
      :else :active-cutover)))

(defn resolve-voucher-channel
  "Resolves a rollup escrow channel entry from single-authority `:cells` (falling back to `:escrow-channels` or legacy `[:rollup-ledger :escrows]` for read-only compatibility)."
  [st ch-id]
  (when (and (map? st) (string? ch-id) (not (str/blank? ch-id)))
    (let [cs (or (:cells st) (get-in st [:cell-shadow :cells]) {})
          bo (or (:by-origin st) (get-in st [:cell-shadow :by-origin]))
          hit (when (map? bo) (get cs (get bo [:voucher-channel ch-id])))
          live? #(and (map? %) (= :live (:status %)) (= :voucher-channel (:origin-kind %)) (= ch-id (:origin-id %)))
          c (if (live? hit) hit (some #(when (live? %) %) (vals cs)))]
      (or (when c
            (let [m (or (:meta c) {}) rem-a (long (or (:amount c) 0)) cap (long (or (:cap m) rem-a))
                  base {:dac-id (:origin-id c) :payer (:owner c) :operator (:operator m)
                        :subnet-id (:subnet-id m) :asset-id (or (:asset-id c) :ECHO)
                        :cap cap :spent (max 0 (- cap rem-a)) :expiry-epoch (:expires-epoch c)
                        :settlement-grace-epochs (long (or (:settlement-grace-epochs m) 2))
                        :refunded? (not= :live (:status c))}]
              (if-some [gc (:genesis-cid m)] (assoc base :genesis-cid gc) base)))
          (when (map? (:escrow-channels st)) (get (:escrow-channels st) ch-id))
          (when (map? (get-in st [:rollup-ledger :escrows])) (get-in st [:rollup-ledger :escrows ch-id]))))))

(defn sum-vault-buckets
  "Sums all 9 conservation buckets across legacy maps or active-cutover consensus Cells."
  [state]
  (let [cut? (= :active-cutover (resolve-cell-mode state))
        sc #(sum-live-echo-cells state %)
        sum-k (fn [m f] (reduce + 0 (keep (fn [[_ v]] (f v)) m)))
        sum-bal #(sum-k % (fn [v] (vault-long0 (or (:balance v) (:amount v)))))]
    {:liquid (sum-bal (:ledger state))
     :escrows (if cut? (sc :escrow) (sum-k (:escrows state) #(when (= :locked (:status %)) (vault-long0 % :amount))))
     :bounties (if cut? (sc :bounty-escrow)
                   (sum-k (:bounty-escrows state)
                          #(when (#{:open :locked} (:status %)) (vault-long0 (or (:gross-amount %) (:reward-amount %) (:amount %))))))
     :vaults (if cut? (sc :vault) (sum-bal (:vaults state)))
     :rollup-escrows (if cut? (sc :voucher-channel)
                         (sum-k (get-in state [:rollup-ledger :escrows])
                                #(when (and (map? %) (not (:refunded? %)) (= :ECHO (or (:asset-id %) :ECHO)))
                                   (max 0 (- (vault-long0 % :cap) (vault-long0 % :spent))))))
     :htlcs (if cut? (sc :htlc)
                (sum-k (or (seq (get-in state [:durable :bridge/htlc :htlcs])) (:htlcs state))
                       #(when (and (map? %) (= :locked (:status %)) (= :ECHO (or (:asset-id %) :ECHO))) (vault-long0 % :amount))))
     :root-unallocated (vault-long0 state :root-unallocated)
     :total-burned (vault-long0 state :total-burned)
     :sunset-custody-burned (vault-long0 state :sunset-custody-burned)}))

(defn sum-legacy-locked-echo
  "Sums locked non-chartered ECHO across legacy ledger maps (reusing `sum-vault-buckets`)."
  [st]
  (let [ch (or (:chartered-vaults st) #{})
        b (sum-vault-buckets (assoc st :cell-shadow-mode :disabled :cell-cutover-genesis? false
                                    :snapshot-schema-version 1 :tokenomics-version 1 :config nil
                                    :vaults (into {} (remove (fn [[k v]] (or (= :dissolved (:status v)) (:chartered? v) (contains? ch k)))) (:vaults st))))]
    (reduce + 0 (map b [:escrows :bounties :vaults :rollup-escrows :htlcs]))))

(defn verify-7-bucket-conservation
  "Enforces the full 7-bucket 42B `INV-C1` conservation law."
  [state]
  (let [b (dissoc (sum-vault-buckets state) :rollup-escrows :htlcs)
        lhs (reduce + 0 (vals b))
        rhs (+ (vault-long0 state :genesis-custody-supply) (vault-long0 state :total-minted))]
    (cond
      (> rhs 42000000000) {:ok? false :error :supply-cap-exceeded :lhs lhs :rhs rhs}
      (not= lhs rhs) {:ok? false :error :conservation-law-violated :lhs lhs :rhs rhs :buckets b}
      :else {:ok? true :total-supply rhs})))
