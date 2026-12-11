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
  (let [signature-bytes (crypto/sign-canonical privkey (reduce-kv assoc {} unsigned-transfer))]
    (map->Transfer (merge (reduce-kv assoc {} unsigned-transfer)
                          {:signature (vec signature-bytes)}))))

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
               (let [sender-bytes (if (string? sender)
                                    (basalt/hex->bytes sender)
                                    sender)
                     unsigned-transfer (reduce-kv assoc (sorted-map)
                                                  (fressian/strip-untrusted-crypto-tags
                                                   (dissoc (reduce-kv assoc {} transfer) :signature)))
                     sig-bytes (if (coll? (:signature transfer))
                                 #?(:clj (byte-array (map byte (:signature transfer)))
                                    :cljs (js/Uint8Array. (clj->js (:signature transfer))))
                                 (:signature transfer))]
                 (crypto/verify-canonical sender-bytes unsigned-transfer sig-bytes))))]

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
