(ns bitecho.rpc.service-gateway
  "BIP-057 Server-Only Native `:datalog-query` Service Gateway Policy & CLI Flags (`Rule 2`).
   - Zero atoms, zero I/O, zero static `sci.core`/`edamame` requires.
   - Canonical RPC admission, caller-auth, dual-signed settlement receipts, WAL leases,
     channel-meta derivation, and dry-run quotes live in `bitecho.rpc.pipeline`."
  (:require [bitecho.hub.common :as hub-common]
            [bitecho.physics.receipt :as receipt]
            [clojure.string :as str]))

(def quote-schema
  "Canonical schema keyword for `BIP-057` RPC quotes."
  :bitecho.rpc.quote/v1)

(def supported-settlement-modes
  "Active Phase 1–2 settlement modes (`:transfer` deferred fail-closed)."
  #{:burn :escrow})

(def supported-pricing-models
  "Supported RPC pricing models (`:escrow` Phase 1 constrained to `:flat`)."
  #{:flat :fuel-ceiling})

;; =============================================================================
;; Native `:datalog-query` Mode B (`100 ECH`/read) Policy & CLI Flags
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
     (assoc base :descriptor-hash (hub-common/compute-local-service-spec-hash base)))))

(defn- parse-pos-ech-int-strict
  [raw flag-name]
  (let [s (str/trim (str raw))
        n (when (re-matches #"[0-9]+" s) #?(:clj (Long/parseLong s) :cljs (js/parseInt s 10)))]
    (if (and (number? n) (receipt/safe-nat-int? n) (pos? n))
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
