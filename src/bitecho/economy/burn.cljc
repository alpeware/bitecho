(ns bitecho.economy.burn
  "Fee constants and pure burn accounting for Bitecho 42B-scale economy.")

(def min-signaling-burn
  "The minimum base fee burned per signaling/broadcast event (in base ECHO units)."
  100)

(def default-settlement-take-bps
  "Default settlement take in basis points (50 bps = 0.50%)."
  50)

(def min-settlement-take-bps
  "Minimum allowable settlement take in basis points (0 bps = 0.00%)."
  0)

(def max-settlement-take-bps
  "Maximum allowable settlement take in basis points (200 bps = 2.00%)."
  200)

(def routing-fee
  "Backward-compatible alias for min-signaling-burn."
  min-signaling-burn)

(def default-fee-scale-bps
  "BIP-058 §3 / §8 baseline nominal EIP-1559 fee scale in basis points (10000 bps = 1.00x)."
  10000)

(def min-fee-scale-bps
  "BIP-058 §3 starvation-safe minimum EIP-1559 fee scale in basis points (100 bps = 0.01x)."
  100)

(def max-fee-scale-bps
  "BIP-058 §3 / §8 default maximum EIP-1559 fee scale in basis points (100000 bps = 10.00x)."
  100000)

(defn- pos-long
  [x]
  (when (and (number? x) (pos? (long x)))
    (long x)))

(defn- scale-mul-div-floor
  [base-amt scale-bps]
  (let [na (max 0 (long base-amt))
        nb (max 0 (long scale-bps))]
    #?(:clj (long (quot (* (bigint na) (bigint nb)) 10000N))
       :cljs (let [ba (js/BigInt (js/Math.trunc na))
                   bb (js/BigInt (js/Math.trunc nb))
                   bd (js/BigInt 10000)]
               (js/Number (js* "(~{} * ~{}) / ~{}" ba bb bd))))))

(defn scale-burn-amount
  "BIP-058 §3 pure integer EIP-1559 burn scaler:
     max(eff-min-floor, floor(base-amount * clamped-scale-bps / 10000))
   Overflow-safe across JVM and CLJS (zero floats, bit-identical).
   Returns 0 when `base-amount <= 0`; preserves at least `min-floor` (default 1)
   when `base-amount > 0` so spam/Sybil burns never collapse to zero."
  ([base-amount fee-scale-bps]
   (scale-burn-amount base-amount fee-scale-bps 1))
  ([base-amount fee-scale-bps min-floor]
   (let [safe-base (max 0 (long (or base-amount 0)))
         safe-min (max 0 (long (or min-floor 1)))]
     (if (zero? safe-base)
       0
       (let [eff-scale (max min-fee-scale-bps
                            (min max-fee-scale-bps
                                 (long (or fee-scale-bps default-fee-scale-bps))))
             scaled (scale-mul-div-floor safe-base eff-scale)]
         (max safe-min scaled))))))

(defn- resolve-flag
  [state k default]
  (let [cfg (:config state)]
    (boolean (cond
               (and (map? cfg) (contains? cfg k)) (get cfg k)
               (contains? state k) (get state k)
               :else (get-in state [:bootstrap k] default)))))

(defn resolve-fee-scale-bps
  "Resolves the effective clamped EIP-1559 fee scale in basis points for `state`
   (default `10000` bps = `1.00x`). Prefers live state/treasury `:fee-scale-bps`
   over static `:config` / `:bootstrap` genesis defaults."
  [state]
  (let [raw (or (some pos-long [(get-in state [:treasury :fee-scale-bps])
                                (:fee-scale-bps state)
                                (get-in state [:config :fee-scale-bps])
                                (get-in state [:bootstrap :fee-scale-bps])])
                default-fee-scale-bps)]
    (max min-fee-scale-bps (min max-fee-scale-bps (long raw)))))

(defn- base-signaling-burn-floor
  [state]
  (if-not (resolve-flag state :economy-enabled? true)
    0
    (let [cfg (:config state)
          boot (:bootstrap state)]
      (or (some pos-long [(:min-signaling-burn cfg) (:min-signaling-burn state) (:min-signaling-burn boot)
                          (:burn-floor cfg) (:burn-floor state) (:burn-floor boot)])
          min-signaling-burn))))

(defn scaled-signaling-burn-floor
  "Pure helper computing `(scale-burn-amount base-floor fee-scale-bps min-floor)`
   on top of the unscaled positive base burn floor (returns 0 when economy disabled)."
  ([state]
   (scaled-signaling-burn-floor state (resolve-fee-scale-bps state) 1))
  ([state fee-scale-bps]
   (scaled-signaling-burn-floor state fee-scale-bps 1))
  ([state fee-scale-bps min-floor]
   (let [base-floor (base-signaling-burn-floor state)]
     (if (zero? base-floor) 0 (scale-burn-amount base-floor fee-scale-bps min-floor)))))

(defn effective-signaling-burn-floor
  "Computes the effective signaling burn floor for a validator or light-node state map.
   Returns 0 when economy is disabled (`:economy-enabled? false`).
   Otherwise resolves the first positive (`pos?`) base floor among `:min-signaling-burn`
   and `:burn-floor` in `[:config ...]`, top-level `state`, or `[:bootstrap ...]`, defaulting
   to `min-signaling-burn` (100). When `:fee-controller-enabled?` is true, scales that
   floor deterministically by `resolve-fee-scale-bps` (>= `:min-scaled-burn-floor` / 1)."
  [state]
  (let [base-floor (base-signaling-burn-floor state)]
    (cond
      (zero? base-floor) 0
      (resolve-flag state :fee-controller-enabled? false)
      (scale-burn-amount base-floor
                         (resolve-fee-scale-bps state)
                         (or (some pos-long [(get-in state [:config :min-scaled-burn-floor])
                                             (:min-scaled-burn-floor state)])
                             1))
      :else base-floor)))

(defn- deduct-account-burn
  [account-state burn-amount]
  (when (and (map? account-state)
             (contains? account-state :balance)
             (number? burn-amount)
             (>= burn-amount min-signaling-burn))
    (let [bal (:balance account-state)]
      (when (and (number? bal) (>= bal burn-amount))
        (let [new-bal (- bal burn-amount)
              updated-acct (assoc account-state :balance new-bal)]
          {:account-state updated-acct
           :burn-amount burn-amount
           :balance new-bal})))))

(defn deduct-signaling-burn
  "Deducts signaling burn from an account state or from a sender within a ledger.
   Supports:
     (deduct-signaling-burn account-state)
     (deduct-signaling-burn account-state burn-amount)
     (deduct-signaling-burn ledger sender)
     (deduct-signaling-burn ledger sender burn-amount)
   Returns a map with :account-state, :burn-amount, :balance (and :ledger if called with ledger),
   or nil if burn < min-signaling-burn or balance < burn-amount or sender not found."
  ([target]
   (deduct-signaling-burn target min-signaling-burn))
  ([target arg]
   (if (or (number? arg) (contains? target :balance))
     (deduct-account-burn target arg)
     (deduct-signaling-burn target arg min-signaling-burn)))
  ([ledger sender burn-amount]
   (when (and (map? ledger) (some? sender))
     (when-let [sender-state (get ledger sender)]
       (when-let [res (deduct-account-burn sender-state burn-amount)]
         (assoc res :ledger (assoc ledger sender (:account-state res))))))))

(defn calculate-settlement-take
  "Calculates the integer settlement take in basis points (bps) using overflow-safe
   BigInt intermediates (bit-identical to legacy `(quot (* amount bps) 10000)` on safe
   ranges and exact up to BIP-058 `4.2e15` sub-unit scale).
   Defaults to default-settlement-take-bps (50 bps).
   bps is clamped to [min-settlement-take-bps, max-settlement-take-bps] ([0, 200])."
  ([amount]
   (calculate-settlement-take amount default-settlement-take-bps))
  ([amount bps]
   (let [effective-bps (max min-settlement-take-bps
                            (min max-settlement-take-bps (or bps default-settlement-take-bps)))
         safe-amount (max 0 (or amount 0))]
     (scale-mul-div-floor safe-amount effective-bps))))

(defn deduct-routing-fee
  "Deducts the routing fee from the sender's account state in the ledger,
   effectively burning it from the total supply.
   Returns the updated ledger, or the original ledger if the sender has insufficient funds."
  [ledger transfer]
  (if-let [res (deduct-signaling-burn ledger (:sender transfer) routing-fee)]
    (:ledger res)
    ledger))
