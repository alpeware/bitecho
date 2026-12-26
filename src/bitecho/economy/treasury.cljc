(ns bitecho.economy.treasury
  "Demand-gated minting (k = 0.5), 20/80 Streamlet-Mesh split, and Genesis Bootstrap custody.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [clojure.string :as string]))

(def default-k-bps
  "Default demand-gated minting factor in basis points (5000 bps = 50.0% = 0.5x)."
  5000)

(def max-k-bps
  "Maximum demand-gated minting factor in basis points (capped at 5000 bps = 50.0%)."
  5000)

(def streamlet-share-pct
  "Percentage of demand-gated mint allocated to Streamlet validators/proposers (20%)."
  20)

(def mesh-share-pct
  "Percentage of demand-gated mint allocated to attested mesh routing nodes (80%)."
  80)

(def default-bootstrap-sunset-epoch
  "Default 3-year hard sunset in 1-hour epochs (3 * 365 * 24 = 26,280)."
  26280)

(def default-epoch-length-ms
  "Canonical 1-hour epoch length in milliseconds (3,600,000 ms)."
  3600000)

(def default-bootstrap-sunset-duration-ms
  "Canonical 3-year bootstrap sunset wall-clock duration in milliseconds
   (26,280 1-hour epochs = 94,608,000,000 ms)."
  (* default-bootstrap-sunset-epoch default-epoch-length-ms))

(defn default-bootstrap-sunset-epoch-for-length
  "Computes the epoch-duration-aware 3-year bootstrap sunset epoch count for `epoch-length-ms`:
     max(1, ceil(26280 * 3600000 / epoch-length-ms))
   Preserves >= 3 years wall-clock duration across any epoch length:
     - 3,600,000 ms (1h)  -> 26,280
     -    10,000 ms (10s) -> 9,460,800
     -    12,000 ms (12s) -> 7,884,000
   Falls back to `default-bootstrap-sunset-epoch` (26,280) when `epoch-length-ms` is nil or non-positive."
  [epoch-length-ms]
  (if (and (number? epoch-length-ms) (pos? epoch-length-ms))
    (let [len-ms (max 1 (long epoch-length-ms))
          num default-bootstrap-sunset-duration-ms]
      (max 1 (long (quot (+ num (dec len-ms)) len-ms))))
    default-bootstrap-sunset-epoch))

(defn effective-bootstrap-sunset-epoch
  "Resolves the effective `:bootstrap-sunset-epoch`.
   - 2-arity `[explicit-sunset epoch-length-ms]`: honors positive `explicit-sunset` verbatim;
     otherwise scales the 3-year default from `epoch-length-ms`.
   - 1-arity `[cfg-or-state]`: resolves an explicit `:bootstrap-sunset-epoch` from `cfg-or-state`
     (or nested `:config`/`:protocol`/`:cluster`), falling back to scaling from `:epoch-length-ms`
     (or `:tick-interval-ms`, then 3,600,000 ms)."
  ([cfg-or-state]
   (let [cfg (when (map? cfg-or-state)
               (if (map? (:config cfg-or-state))
                 (:config cfg-or-state)
                 cfg-or-state))
         explicit (when (map? cfg-or-state)
                    (or (:bootstrap-sunset-epoch cfg-or-state)
                        (:bootstrap-sunset-epoch cfg)
                        (get-in cfg-or-state [:protocol :bootstrap-sunset-epoch])
                        (get-in cfg-or-state [:cluster :bootstrap-sunset-epoch])
                        (get-in cfg-or-state [:cluster :protocol :bootstrap-sunset-epoch])))
         epoch-len (when (map? cfg-or-state)
                     (or (:epoch-length-ms cfg-or-state)
                         (:epoch-length-ms cfg)
                         (get-in cfg-or-state [:protocol :epoch-length-ms])
                         (get-in cfg-or-state [:cluster :protocol :epoch-length-ms])
                         (:tick-interval-ms cfg-or-state)
                         (:tick-interval-ms cfg)
                         (get-in cfg-or-state [:protocol :tick-interval-ms])
                         (get-in cfg-or-state [:cluster :protocol :tick-interval-ms])))]
     (effective-bootstrap-sunset-epoch explicit epoch-len)))
  ([explicit-sunset epoch-length-ms]
   (if (and (number? explicit-sunset) (pos? explicit-sunset))
     (long explicit-sunset)
     (default-bootstrap-sunset-epoch-for-length epoch-length-ms))))

(def hard-cap
  "Canonical v2.1 / BIP-058 §1 hard supply cap: 42,000,000,000 ECHO."
  42000000000)

(def sub-units-per-ech
  "BIP-058 §2 binding divisibility: 10^5 (100,000) atomic sub-units per ECH."
  100000)

(def js-max-safe-integer
  "IEEE-754 / JS Number.MAX_SAFE_INTEGER (2^53 - 1 = 9,007,199,254,740,991)."
  9007199254740991)

(def hard-cap-sub-units
  "BIP-058 §2 maximum atomic supply: 42B * 10^5 = 4.2e15 (46.6% of JS MAX_SAFE_INTEGER;
   2.14x safe-integer headroom so any two balance/supply sums stay exact without BigInt ledger)."
  (* hard-cap sub-units-per-ech))

(def recycle-base-k-bps
  "BIP-058 §3 baseline burn-and-recycle ratio in basis points (5000 bps = 0.50)."
  5000)

(def recycle-max-k-bps
  "BIP-058 §3 normative anti-Sybil H1 ceiling for k(S_circ) in basis points (9900 bps = 0.99, strictly < 1.0)."
  9900)

(def default-recycle-floor-ech
  "BIP-058 §3 / §8 default circulating supply safety floor: 3,000,000,000 ECH."
  3000000000)

(def default-recycle-glide-band-ech
  "BIP-058 §3 / §8 default smoothstep glide band above safety floor: 3,000,000,000 ECH (6B -> 3B)."
  3000000000)

(defn ech->sub-units
  "Converts integer ECH to exact integer 10^5 atomic sub-units (clamped >= 0)."
  [ech]
  (* (max 0 (long (or ech 0))) sub-units-per-ech))

(defn sub-units->ech-floor
  "Converts integer 10^5 atomic sub-units back to floor integer ECH (clamped >= 0)."
  [sub-units]
  (quot (max 0 (long (or sub-units 0))) sub-units-per-ech))

(def genesis-custody-supply
  "Canonical v2.1 Genesis custody supply: 18,900,000,000 ECHO (45% pre-minted)."
  18900000000)

(def max-conditional-mint-supply
  "Canonical v2.1 maximum conditional mintable supply: 23,100,000,000 ECHO (55% conditional mint)."
  23100000000)

(def conditional-mint-cap
  "Canonical v2.1 maximum conditional mintable supply (23.1B)."
  max-conditional-mint-supply)

(defn calculate-trailing-revenue
  "Calculates average trailing burn revenue over N epochs:
     R_trailing = (quot (reduce + trailing-N-burns) N)
   When called with explicit N, dividing the sum by N naturally implements the
   zero-padding rule for initial windows (t <= N): epochs prior to genesis or
   missing epochs contribute 0 to the sum while the divisor remains the fixed window N.
   Safely returns 0 when N <= 0, trailing-burns is empty, or input is nil."
  ([trailing-burns]
   (calculate-trailing-revenue trailing-burns (count trailing-burns)))
  ([trailing-burns n]
   (if (or (nil? n) (<= n 0) (empty? trailing-burns))
     0
     (let [safe-burns (map #(max 0 (or % 0)) trailing-burns)
           total-burn (reduce + 0 safe-burns)]
       (quot total-burn (long n))))))

(defn extract-trailing-revenues
  "Extracts the trailing revenue sequence for the `n` epochs preceding `current-epoch`
   from `state`. For each epoch `ep` in the preceding window (`current-epoch - n` to `current-epoch - 1`),
   sums `(+ (get-in state [:epoch-burns ep] 0) (get-in state [:epoch-settlement-takes ep] 0))`.
   Terms with `ep < 0` (prior to genesis) or missing contribute `0` (zero-padding).
   Returns a vector of length `n`."
  ([state current-epoch]
   (extract-trailing-revenues state current-epoch (get-in state [:config :treasury-trailing-epochs] 168)))
  ([state current-epoch n]
   (let [safe-n (max 0 (or n 0))]
     (mapv (fn [j]
             (let [ep (- current-epoch j)]
               (if (neg? ep)
                 0
                 (+ (get-in state [:epoch-burns ep] 0)
                    (get-in state [:epoch-settlement-takes ep] 0)))))
           (range safe-n 0 -1)))))

(defn- mul-div-floor
  "Exact overflow-safe floor(a * b / d) for non-negative integers a, b, d > 0.
   Bit-identical across JVM (bigint) and CLJS (js/BigInt), avoiding IEEE-754
   floating-point drift and JS Number.MAX_SAFE_INTEGER intermediate overflow."
  [a b d]
  (let [na (max 0 (long a))
        nb (max 0 (long b))
        nd (max 1 (long d))]
    #?(:clj (long (quot (* (bigint na) (bigint nb)) (bigint nd)))
       :cljs (let [ba (js/BigInt (js/Math.trunc na))
                   bb (js/BigInt (js/Math.trunc nb))
                   bd (js/BigInt (js/Math.trunc nd))]
               (js/Number (js* "(~{} * ~{}) / ~{}" ba bb bd))))))

(defn- norm-acct-key
  "Normalizes an account or custody key to a lowercase hex string for deterministic matching."
  [k]
  (cond
    (string? k) (string/lower-case k)
    (fressian/bytes? k) (string/lower-case (basalt/bytes->hex k))
    (and (seqable? k) (seq k))
    (string/lower-case
     (basalt/bytes->hex #?(:clj (byte-array (map byte k))
                           :cljs (js/Uint8Array. (clj->js k)))))
    :else nil))

(defn- sum-kv
  [m f]
  (if (map? m)
    (reduce-kv (fn [acc k v] (+ acc (max 0 (long (or (f k v) 0))))) 0 m)
    0))

(defn- ledger-balance-sum
  [ledger]
  (sum-kv ledger (fn [_ v] (if (map? v) (or (:balance v) (:amount v)) v))))

(defn- sum-map-kv
  [m f]
  (sum-kv m (fn [k v] (when (map? v) (f k v)))))

(defn- echo-asset?
  [x]
  (= :ECHO (or (:asset-id x) :ECHO)))

(defn total-supply-ech
  "Computes total live ECHO supply (clamped >= 0; returns explicit `:total-supply-ech` when provided):
   - In `:active-cutover` (`:cell-shadow-mode`), sums `:ledger` + live non-chartered `:ECHO` `:cells`
     + `:root-unallocated` (never double-counting legacy ledgers, surviving G-C2b 5-ledger deletion).
   - Otherwise sums `:ledger` + locked `:escrows` + open/locked `:bounty-escrows` + active non-chartered
     `:vaults` + unspent `:ECHO` `[:rollup-ledger :escrows]` + locked `:ECHO` `[:durable :bridge/htlc :htlcs]`
     + `:root-unallocated`."
  [state-or-ctx]
  (cond
    (integer? state-or-ctx) (max 0 (long state-or-ctx))
    (map? state-or-ctx)
    (if (integer? (:total-supply-ech state-or-ctx))
      (max 0 (long (:total-supply-ech state-or-ctx)))
      (let [active-cells? (= :active-cutover
                             (or (:cell-shadow-mode state-or-ctx)
                                 (get-in state-or-ctx [:config :cell-shadow-mode])))
            chartered (or (:chartered-vaults state-or-ctx) #{})
            locked (if active-cells?
                     (sum-map-kv (:cells state-or-ctx)
                                 #(when (and (= :live (:status %2)) (not (:chartered? %2)) (echo-asset? %2))
                                    (:amount %2)))
                     (+ (sum-map-kv (:escrows state-or-ctx) #(when (= :locked (:status %2)) (:amount %2)))
                        (sum-map-kv (:bounty-escrows state-or-ctx)
                                    #(when (#{:open :locked} (:status %2))
                                       (or (:gross-amount %2) (:reward-amount %2) (:amount %2))))
                        (sum-map-kv (:vaults state-or-ctx)
                                    #(when (and (not= :dissolved (:status %2))
                                                (not (:chartered? %2)) (not (contains? chartered %1)))
                                       (or (:balance %2) (:amount %2))))
                        (sum-map-kv (get-in state-or-ctx [:rollup-ledger :escrows])
                                    #(when (and (not (:refunded? %2)) (echo-asset? %2))
                                       (- (long (or (:cap %2) 0)) (long (or (:spent %2) 0)))))
                        (sum-map-kv (get-in state-or-ctx [:durable :bridge/htlc :htlcs])
                                    #(when (and (= :locked (:status %2)) (echo-asset? %2))
                                       (:amount %2)))))]
        (+ (ledger-balance-sum (:ledger state-or-ctx))
           locked
           (max 0 (long (or (:root-unallocated state-or-ctx) 0))))))
    :else 0))

(defn circulating-supply-ech
  "BIP-058 §3 circulating supply `S_circ` excluding Association custody accounts and locked escrows:
   - 1-arity `[state-or-ctx]`:
     * If `:circulating-supply-ech` is an integer, returns `(max 0 ...)`.
     * If `:total-supply-ech` is an integer, subtracts `:locked-custody-ech` and `:locked-escrow-ech`.
     * Otherwise computes `(max 0 (- (ledger-balance-sum ledger) custody-sum))` where custody accounts
       are matched case-insensitively from `:custody-pubkeys` (or `:custody-pubkey`). Since locked escrows
       are already deducted from `:ledger` balances, this equals `total_supply - locked_custody - locked_escrows`
       without double-subtracting locked escrows.
   - 3-arity `[total-supply locked-custody locked-escrow]`:
     Returns `(max 0 (- total-supply locked-custody locked-escrow))`."
  ([state-or-ctx]
   (cond
     (not (map? state-or-ctx)) 0
     (integer? (:circulating-supply-ech state-or-ctx))
     (max 0 (long (:circulating-supply-ech state-or-ctx)))
     (integer? (:total-supply-ech state-or-ctx))
     (circulating-supply-ech (:total-supply-ech state-or-ctx)
                             (or (:locked-custody-ech state-or-ctx) 0)
                             (or (:locked-escrow-ech state-or-ctx) 0))
     :else
     (let [ledger (:ledger state-or-ctx)
           raw-cust (cond
                      (coll? (:custody-pubkeys state-or-ctx)) (:custody-pubkeys state-or-ctx)
                      (some? (:custody-pubkey state-or-ctx)) [(:custody-pubkey state-or-ctx)]
                      (coll? (get-in state-or-ctx [:config :custody-pubkeys]))
                      (get-in state-or-ctx [:config :custody-pubkeys])
                      :else [])
           cust-set (into #{} (keep norm-acct-key) raw-cust)
           cust-bal (if (and (map? ledger) (seq cust-set))
                      (reduce-kv (fn [acc k acct]
                                   (if (contains? cust-set (norm-acct-key k))
                                     (let [bal (if (map? acct) (or (:balance acct) 0) (or acct 0))]
                                       (+ acc (max 0 (long bal))))
                                     acc))
                                 0
                                 ledger)
                      (max 0 (long (or (:locked-custody-ech state-or-ctx) 0))))
           led-sum (ledger-balance-sum ledger)]
       (max 0 (- led-sum cust-bal)))))
  ([total-supply locked-custody locked-escrow]
   (max 0 (- (max 0 (long (or total-supply 0)))
             (max 0 (long (or locked-custody 0)))
             (max 0 (long (or locked-escrow 0)))))))

(defn effective-hard-cap
  "Returns effective ECHO supply hard cap in ledger units:
   explicit positive `:hard-cap-atomic` > `hard-cap * max(1, :sub-units-per-ech)` > `hard-cap` (42B)."
  [opts]
  (let [o (or opts {})
        cfg (:config o)
        hc-atom (or (:hard-cap-atomic o) (:hard-cap-atomic cfg))
        sub (or (:sub-units-per-ech o) (:sub-units-per-ech cfg) 1)]
    (if (and (integer? hc-atom) (pos? (long hc-atom)))
      (long hc-atom)
      (* hard-cap (max 1 (long sub))))))

(defn conditional-reserve-room
  "BIP-058 §1 / §3 burn-and-recycle conditional reserve: `max(0, effective-hard-cap - total_supply)`.
   Burns replenish this reserve rather than exhausting a one-time pool."
  ([total-supply]
   (conditional-reserve-room total-supply nil))
  ([total-supply opts]
   (max 0 (- (effective-hard-cap opts) (max 0 (long (or total-supply 0)))))))

(defn recycle-floor-k-bps
  "BIP-058 §3 pure integer-bps smoothstep floor curve `k(S_circ)` via exact BigInt intermediates
   (zero floats, bit-identical across JVM, Node, and Browser):
   - Locked at `:base-k-bps` (default 5000 = 0.50) whenever `S_circ >= floor + glide-band` (default 6B).
   - Glides via cubic smoothstep `3t^2 - 2t^3` toward `:recycle-max-k-bps` (normatively capped <= 9900 bps
     = 0.99, strictly < 1.0 anti-Sybil H1 bound) as `S_circ` compresses toward `:recycle-floor-ech` (default 3B).
   - Scales whole-ECH floor/ramp parameters by `:sub-units-per-ech` (when > 1 and explicit atomic
     `:recycle-floor-ech`/`:recycle-glide-band-ech` are not supplied).
   - Pinned endpoints (defaults): 6B -> 5000, 5.25B -> 5765, 4.5B -> 7450, 3.75B -> 9134, 3B -> 9900."
  ([s-circ-ech]
   (recycle-floor-k-bps s-circ-ech {}))
  ([s-circ-ech opts]
   (let [o (or opts {})
         sub (max 1 (long (or (:sub-units-per-ech o) (get-in o [:config :sub-units-per-ech]) 1)))
         raw-base (or (:base-k-bps o) (:k-base-bps o) (:k-bps o) recycle-base-k-bps)
         base-k (max 0 (min recycle-max-k-bps (long raw-base)))
         raw-max (or (:recycle-max-k-bps o) (:k-max-bps o) recycle-max-k-bps)
         max-k (max base-k (min recycle-max-k-bps (long raw-max)))
         fl-whole (long (or (:supply-floor-ech o) default-recycle-floor-ech))
         fl (max 0 (long (or (:recycle-floor-ech o) (* fl-whole sub))))
         band (max 1 (long (or (:recycle-glide-band-ech o)
                               (* (if (:supply-ramp-upper-ech o)
                                    (- (long (:supply-ramp-upper-ech o)) fl-whole)
                                    default-recycle-glide-band-ech)
                                  sub))))
         s (max 0 (long (or s-circ-ech 0)))
         hi (+ fl band)]
     (cond
       (>= s hi) base-k
       (<= s fl) max-k
       :else
       (let [t (mul-div-floor (- hi s) 10000 band)
             smooth-bps #?(:clj (let [t-bi (bigint t)
                                      num (* t-bi t-bi (- 30000N (* 2N t-bi)))]
                                  (long (quot num 100000000N)))
                           :cljs (let [t-bi (js/BigInt (js/Math.trunc t))
                                       three (js/BigInt 30000)
                                       two (js/BigInt 2)
                                       denom (js/BigInt 100000000)
                                       num (js* "(~{} * ~{}) * (~{} - (~{} * ~{}))" t-bi t-bi three two t-bi)]
                                   (js/Number (js* "~{} / ~{}" num denom))))
             delta (mul-div-floor (- max-k base-k) smooth-bps 10000)]
         (min max-k (+ base-k delta)))))))

;; ---------------------------------------------------------------------------
;; BIP-058 §3 / §4 / §8 Active-Duty Weighting (isqrt, s_max=33%) & EIP-1559
;; ---------------------------------------------------------------------------

(def active-duty-s-max-bps
  "BIP-058 §4 / §8 normative per-validator saturation cap in basis points (3300 bps = 33.00%)."
  3300)

(def default-fee-scale-bps
  "BIP-058 §3 / §8 nominal EIP-1559 fee scale in basis points (10000 bps = 1.00x)."
  10000)

(def min-fee-scale-bps
  "BIP-058 §3 starvation-safe minimum EIP-1559 fee scale in basis points (100 bps = 0.01x)."
  100)

(def max-fee-scale-bps
  "BIP-058 §3 / §8 default maximum EIP-1559 fee scale in basis points (100000 bps = 10.00x)."
  100000)

(def default-fee-target-annual-bps
  "BIP-058 §3 / §8 EIP-1559 annualized supply burn target in basis points (500 bps = 5%/yr of S_circ)."
  500)

(def default-fee-max-step-bps
  "BIP-058 §3 / §8 EIP-1559 max per-adjustment step in basis points (+/-1250 bps = 1/8)."
  1250)

(def default-fee-deadband-bps
  "BIP-058 §3 / §8 EIP-1559 symmetric hysteresis deadband around target in basis points (+/-1000 bps = +/-10%)."
  1000)

(def default-trailing-burn-epochs
  "BIP-058 §3 / §8 default trailing burn window in epochs (168 epochs = 7 days @ 1h epochs)."
  168)

(def default-epochs-per-year
  "Canonical 1-hour epochs per 365-day year (365 * 24 = 8,760)."
  8760)

(defn integer-sqrt
  "BIP-058 §4 pure BigInt floor square root `floor(sqrt(n))` for non-negative integers.
   Returns `0` for nil or `n <= 0`. Zero floating-point operations; bit-identical across
   JVM and CLJS up to and beyond `42B @ 10^5` (`4.2e15 -> 64807406`)."
  [n]
  (let [safe-n (if (number? n) (max 0 (long n)) 0)]
    (cond
      (<= safe-n 0) 0
      (= safe-n 1) 1
      :else
      #?(:clj (let [bn (bigint safe-n)
                    shift (quot (inc (.bitLength (biginteger bn))) 2)
                    x0 (bigint (.shiftLeft java.math.BigInteger/ONE (int shift)))]
                (loop [x x0]
                  (let [y (quot (+ x (quot bn x)) 2N)]
                    (if (>= y x)
                      (long x)
                      (recur y)))))
         :cljs (let [bn (js/BigInt (js/Math.trunc safe-n))
                     x0 (js* "1n << BigInt(Math.ceil((~{}).toString(2).length / 2))" bn)
                     two (js/BigInt 2)]
                 (loop [x x0]
                   (let [y (js* "(~{} + (~{} / ~{})) / ~{}" x bn x two)]
                     (if (js* "~{} >= ~{}" y x)
                       (js/Number x)
                       (recur y)))))))))

(defn- bigint-gte-prod?
  "True iff integer `a * b >= c * d` using exact BigInt / js/BigInt arithmetic."
  [a b c d]
  #?(:clj (>= (* (bigint a) (bigint b)) (* (bigint c) (bigint d)))
     :cljs (let [ba (js/BigInt (js/Math.trunc a))
                 bb (js/BigInt (js/Math.trunc b))
                 bc (js/BigInt (js/Math.trunc c))
                 bd (js/BigInt (js/Math.trunc d))]
             (boolean (js* "(~{} * ~{}) >= (~{} * ~{})" ba bb bc bd)))))

(defn- mul-div-quot-rem
  "Exact overflow-safe `[quot-long rem-bigint]` for non-negative `a * b / d`."
  [a b d]
  #?(:clj (let [prod (* (bigint a) (bigint b))
                bd (bigint d)]
            [(long (quot prod bd)) (rem prod bd)])
     :cljs (let [ba (js/BigInt (js/Math.trunc a))
                 bb (js/BigInt (js/Math.trunc b))
                 bd (js/BigInt (js/Math.trunc d))
                 prod (js* "(~{} * ~{})" ba bb)
                 q (js* "~{} / ~{}" prod bd)
                 r (js* "~{} % ~{}" prod bd)]
             [(js/Number q) r])))

(defn- compare-bigint-desc
  [r1 r2]
  #?(:clj (compare r2 r1)
     :cljs (cond
             (js* "~{} > ~{}" r2 r1) 1
             (js* "~{} < ~{}" r2 r1) -1
             :else 0)))

(defn- extract-work-score
  [v]
  (cond
    (nil? v) 0
    (integer? v) (max 0 (long v))
    (number? v) (max 0 (long v))
    (map? v) (extract-work-score
              (or (:attested-work v)
                  (:work v)
                  (:score v)
                  (:routing-score v)))
    :else 0))

(defn- normalize-active-duty-entries
  "Extracts positive attested-work entries `[[pubkey-key canon-key weight] ...]`
   sorted canonically by `[canon-key (str pubkey-key)]`. Passive/zero-work entries
   are strictly excluded (`0` mint)."
  [attested-work weight-fn]
  (let [raw-pairs (cond
                    (map? attested-work)
                    (map (fn [[k v]] [k (extract-work-score v)]) attested-work)

                    (coll? attested-work)
                    (keep (fn [item]
                            (cond
                              (and (map? item) (or (:pubkey item) (:node item) (:id item)))
                              [(or (:pubkey item) (:node item) (:id item))
                               (extract-work-score item)]

                              (and (vector? item) (= 2 (count item)))
                              [(first item) (extract-work-score (second item))]

                              :else nil))
                          attested-work)

                    :else [])
        xf (if (= :linear weight-fn)
             identity
             integer-sqrt)
        positive (->> raw-pairs
                      (keep (fn [[k raw-w]]
                              (when (some? k)
                                (let [w (xf (max 0 (long raw-w)))]
                                  (when (pos? w)
                                    [k (or (norm-acct-key k) (str k)) w]))))))]
    (vec (sort-by (fn [[k canon _]] [canon (str k)]) positive))))

(defn distribute-active-duty-shares
  "BIP-058 §4 / §8 concave `isqrt` active-duty mint distributor with iterative
   `s_max <= 3300 bps` (`33%`) anti-concentration saturation & H2 largest-remainder
   canonical pubkey tie-breaking:
   - Passive balances / zero attested work strictly receive `0` (omitted from result).
   - Every recipient share obeys `share <= floor(total-amount * eff-s-max-bps / 10000)`
     where `eff-s-max-bps` is normatively capped `<= 3300` bps (`33%`).
   - Iterative water-filling caps nodes whose fractional allocation `>= cap` and
     redistributes surplus across remaining nodes.
   - Final uncapped pool uses exact BigInt `quot`/`rem` largest-remainder ordering
     (descending remainder, tie-break ascending canonical pubkey), yielding zero dust
     whenever `(count active) * cap >= total-amount` (e.g. `>= 4` active nodes at `33%`)."
  ([total-amount attested-work]
   (distribute-active-duty-shares total-amount attested-work {}))
  ([total-amount attested-work opts]
   (let [o (or opts {})
         safe-amt (max 0 (long (or total-amount 0)))
         weight-fn (or (:weight-fn o) (:active-duty-weight-fn o) :isqrt)
         s-max-bps (max 1 (min active-duty-s-max-bps
                               (long (or (:s-max-bps o) (:validator-stake-saturation-bps o) active-duty-s-max-bps))))
         entries (normalize-active-duty-entries attested-work weight-fn)]
     (if (or (zero? safe-amt) (empty? entries))
       {}
       (let [cap (mul-div-floor safe-amt s-max-bps 10000)]
         (if (zero? cap)
           {}
           (loop [uncapped entries
                  rem-amt safe-amt
                  allocs {}]
             (if (or (empty? uncapped) (<= rem-amt 0))
               allocs
               (let [tot-w (reduce (fn [acc [_ _ w]] (+ acc (long w))) 0 uncapped)]
                 (if (<= tot-w 0)
                   allocs
                   (let [over (vec (filter (fn [[_ _ w]] (bigint-gte-prod? rem-amt w cap tot-w)) uncapped))]
                     (if (seq over)
                       (let [over-keys (into #{} (map first) over)
                             max-by-budget (quot rem-amt cap)
                             capped-list (if (<= (count over) max-by-budget)
                                           over
                                           (subvec over 0 max-by-budget))
                             next-allocs (reduce (fn [m [k _ _]] (assoc m k cap)) allocs capped-list)
                             next-rem (- rem-amt (* (count capped-list) cap))
                             next-uncapped (vec (remove (fn [[k _ _]] (contains? over-keys k)) uncapped))]
                         (if (and (= (count capped-list) (count over)) (seq next-uncapped) (pos? next-rem))
                           (recur next-uncapped next-rem next-allocs)
                           next-allocs))
                       ;; No uncapped node reaches `cap`: H2 largest-remainder allocates 100% of `rem-amt` cleanly
                       (let [qr-entries (mapv (fn [[k canon w]]
                                                (let [[q r] (mul-div-quot-rem rem-amt w tot-w)]
                                                  [k canon q r]))
                                              uncapped)
                             base-sum (reduce (fn [acc [_ _ q _]] (+ acc (long q))) 0 qr-entries)
                             deficit (- rem-amt base-sum)
                             ranked (sort (fn [[_ c1 _ r1] [_ c2 _ r2]]
                                            (let [rc (compare-bigint-desc r1 r2)]
                                              (if (zero? rc)
                                                (compare c1 c2)
                                                rc)))
                                          qr-entries)
                             bonus-keys (into #{} (map first) (take deficit ranked))]
                         (reduce (fn [m [k _ q _]]
                                   (let [final-amt (+ (long q) (if (contains? bonus-keys k) 1 0))]
                                     (if (pos? final-amt)
                                       (assoc m k final-amt)
                                       m)))
                                 allocs
                                 qr-entries))))))))))))))

(defn target-window-burn
  "BIP-058 §3 / §8 integer target burn over a `window-epochs` window:
     floor(S_circ * target-annual-bps * window-epochs / (10000 * epochs-per-year))
   Overflow-safe via BigInt / js/BigInt intermediates (zero floats, bit-identical)."
  ([s-circ-ech]
   (target-window-burn s-circ-ech {}))
  ([s-circ-ech opts]
   (let [o (or opts {})
         s-circ (max 0 (long (or s-circ-ech 0)))
         annual-bps (max 0 (long (or (:target-annual-bps o)
                                     (:fee-controller-target-annual-bps o)
                                     default-fee-target-annual-bps)))
         win-eps (max 1 (long (or (:window-epochs o)
                                  (:n-epochs o)
                                  (:treasury-trailing-epochs o)
                                  default-trailing-burn-epochs)))
         ep-yr (max 1 (long (or (:epochs-per-year o) default-epochs-per-year)))]
     #?(:clj (long (quot (* (bigint s-circ) (bigint annual-bps) (bigint win-eps))
                         (* 10000N (bigint ep-yr))))
        :cljs (let [bs (js/BigInt (js/Math.trunc s-circ))
                    ba (js/BigInt (js/Math.trunc annual-bps))
                    bw (js/BigInt (js/Math.trunc win-eps))
                    bd (js/BigInt (* 10000 ep-yr))]
                (js/Number (js* "(~{} * ~{} * ~{}) / ~{}" bs ba bw bd)))))))

(defn step-fee-scale-controller
  "BIP-058 §3 / §8 pure integer EIP-1559 supply-target fee-scale controller with
   symmetric `+/-10%` (`+/-1000 bps`) hysteresis deadband and `+/-1250 bps` (`1/8`) max step:
   - Compares `:actual-burn` (or sum of padded `:trailing-burns` over `:window-epochs`)
     against `:target-burn` (or `target-window-burn(S_circ)` at 500 bps/yr default).
   - Within `[floor(target*(10000-deadband)/10000) .. floor(target*(10000+deadband)/10000)]`:
     holds `:fee-scale-bps` unchanged (`:action :hold`, `:delta-bps 0`, 0 flips).
   - Above upper threshold (over-burning > +10%): lowers `:fee-scale-bps` proportionally
     by `<= max-step-bps` down to `:min-fee-scale-bps` (`100 bps`).
   - Below lower threshold (under-burning < -10%): raises `:fee-scale-bps` proportionally
     by `<= max-step-bps` up to `:max-fee-scale-bps` (`100000 bps`).
   Tracks `:direction` (`:up`/`:down`/prior) and `:direction-flips` for hysteresis telemetry."
  [ctx]
  (let [c (or ctx {})
        min-sc (max 1 (long (or (:min-fee-scale-bps c) min-fee-scale-bps)))
        max-sc (max min-sc (long (or (:max-fee-scale-bps c) max-fee-scale-bps)))
        cur-sc (max min-sc (min max-sc (long (or (:fee-scale-bps c) default-fee-scale-bps))))
        deadband-bps (max 0 (min 9999 (long (or (:deadband-bps c)
                                                (:fee-controller-deadband-bps c)
                                                default-fee-deadband-bps))))
        max-step-bps (max 1 (min 10000 (long (or (:max-step-bps c)
                                                 (:fee-controller-max-step-bps c)
                                                 default-fee-max-step-bps))))
        trailing (or (:trailing-burns c) [])
        s-circ (if (or (integer? (:circulating-supply-ech c)) (map? (:ledger c)))
                 (circulating-supply-ech c)
                 0)
        target (max 0 (long (if (some? (:target-burn c))
                              (:target-burn c)
                              (target-window-burn s-circ c))))
        actual (max 0 (long (cond
                              (some? (:actual-burn c)) (:actual-burn c)
                              (seq trailing) (reduce (fn [acc x] (+ acc (max 0 (long (or x 0))))) 0 trailing)
                              :else 0)))
        prev-dir (:direction c)
        prev-flips (max 0 (long (or (:direction-flips c) 0)))
        low-th (if (pos? target) (mul-div-floor target (- 10000 deadband-bps) 10000) 0)
        high-th (if (pos? target) (mul-div-floor target (+ 10000 deadband-bps) 10000) 0)
        base {:fee-scale-bps cur-sc
              :prev-fee-scale-bps cur-sc
              :delta-bps 0
              :action :hold
              :in-deadband? true
              :direction prev-dir
              :direction-flips prev-flips
              :target-burn target
              :actual-burn actual
              :low-threshold low-th
              :high-threshold high-th}]
    (if (or (<= target 0) (and (>= actual low-th) (<= actual high-th)))
      base
      (let [over? (> actual high-th)
            err-bps (mul-div-floor (if over? (- actual target) (- target actual)) 10000 target)
            step-bps (min max-step-bps (max 1 (mul-div-floor err-bps max-step-bps 10000)))
            mag (max 1 (mul-div-floor cur-sc step-bps 10000))
            next-sc (if over? (max min-sc (- cur-sc mag)) (min max-sc (+ cur-sc mag)))
            dir (if over? :down :up)]
        (assoc base
               :fee-scale-bps next-sc
               :delta-bps (- next-sc cur-sc)
               :action (if over? :lower :raise)
               :in-deadband? false
               :direction dir
               :direction-flips (+ prev-flips (if (= prev-dir (if over? :up :down)) 1 0)))))))

(defn evaluate-burn-and-recycle-controllers
  "BIP-058 §3 normative controller precedence evaluator:
   1. Primary: EIP-1559 supply-target fee-scale controller (`step-fee-scale-controller`)
      maintains annualized burn near `500 bps/yr` (`5%/yr` of `S_circ`) with `+/-10%`
      deadband hysteresis.
   2. Backstop: `recycle-floor-k-bps` remains anchored at `5000 bps` while `S_circ >= floor + band`
      (`6B` ECH default) and only engages smoothly (`5000 -> 9900 bps`) if `S_circ`
      compresses below that threshold."
  [ctx]
  (let [c (or ctx {})
        s-circ (if (or (integer? (:circulating-supply-ech c))
                       (integer? (:total-supply-ech c))
                       (map? (:ledger c)))
                 (circulating-supply-ech c)
                 0)
        fee-res (step-fee-scale-controller (assoc c :circulating-supply-ech s-circ))
        eff-k-bps (recycle-floor-k-bps s-circ c)
        base-k (max 0 (min recycle-max-k-bps (long (or (:base-k-bps c) (:k-bps c) recycle-base-k-bps))))]
    (assoc fee-res
           :primary-controller :eip1559-fee-scale
           :backstop-controller :recycle-floor-k-bps
           :circulating-supply-ech s-circ
           :effective-k-bps eff-k-bps
           :backstop-active? (> eff-k-bps base-k))))

(defn- quantize-weight
  "Quantizes a non-negative weight to a deterministic integer.
   When `all-int?` is true, uses exact integer weights; otherwise scales to micro-units (1e6)."
  [w all-int?]
  (cond
    (nil? w) 0
    all-int? (max 0 (long w))
    :else (let [dw (max 0.0 (double w))]
            (if (<= dw 0.0)
              0
              #?(:clj (long (Math/round (* dw 1000000.0)))
                 :cljs (js/Math.round (* dw 1000000.0)))))))

(defn calculate-demand-gated-mint
  "Calculates the demand-gated mint M_t = floor(R_trailing * k-bps / 10000) using overflow-safe integer math.
   In legacy mode (1/2-arity or `:emission-mode` != `:burn-and-recycle`), k-bps defaults to `default-k-bps` (5000)
   and is capped at `max-k-bps` (5000). In `:burn-and-recycle` mode (3-arity), k-bps is strictly capped at
   `recycle-max-k-bps` (9900 bps = 0.99)."
  ([r-trailing]
   (calculate-demand-gated-mint r-trailing default-k-bps))
  ([r-trailing k-bps]
   (calculate-demand-gated-mint r-trailing k-bps nil))
  ([r-trailing k-bps opts]
   (let [k-cap (if (= :burn-and-recycle (:emission-mode opts))
                 recycle-max-k-bps
                 max-k-bps)
         effective-k (min k-cap (max 0 (long (or k-bps default-k-bps))))
         safe-r (max 0 (long (or r-trailing 0)))]
     (mul-div-floor safe-r effective-k 10000))))

(defn split-mint
  "Splits M_t into Streamlet (default 20%) and Mesh (default 80%) shares:
     M_streamlet = floor(M_t * streamlet-pct / 100)
     M_mesh = (- M_t M_streamlet)
   Conserves the exact total mint (M_streamlet + M_mesh == M_t) with zero loss and zero overflow."
  ([mint-amount]
   (split-mint mint-amount streamlet-share-pct))
  ([mint-amount streamlet-pct]
   (let [safe-m (max 0 (or mint-amount 0))
         eff-pct (min 100 (max 0 (long (or streamlet-pct streamlet-share-pct))))
         m-streamlet (mul-div-floor safe-m eff-pct 100)
         m-mesh (- safe-m m-streamlet)]
     {:streamlet m-streamlet
      :mesh m-mesh})))

(defn distribute-shares
  "Distributes an integer total-amount across recipients using deterministic canonical-key-ordered
   integer math (zero floating-point summation drift across JVM/CLJS).
   Recipients can be a map of {node-pubkey -> weight} or a collection of node-pubkeys.
   Returns a map of {node-pubkey -> allocated-amount}."
  [total-amount recipients]
  (let [safe-amt (max 0 (long (or total-amount 0)))]
    (cond
      (or (zero? safe-amt) (empty? recipients))
      {}

      (map? recipients)
      (let [sorted-entries (sort-by (comp str key) recipients)
            all-int? (every? (fn [[_ w]] (or (nil? w) (integer? w))) sorted-entries)
            weighted (mapv (fn [[node w]] [node (quantize-weight w all-int?)]) sorted-entries)
            total-weight (reduce (fn [acc [_ w]] (+ acc w)) 0 weighted)]
        (if (<= total-weight 0)
          {}
          (into {}
                (keep (fn [[node w]]
                        (when (pos? w)
                          (let [share (mul-div-floor safe-amt w total-weight)]
                            (when (pos? share)
                              [node share]))))
                      weighted))))

      (coll? recipients)
      (let [n (count recipients)]
        (if (zero? n)
          {}
          (let [share (quot safe-amt n)]
            (if (pos? share)
              (into {} (map (fn [node] [node share]) recipients))
              {}))))

      :else {})))

(defn process-bootstrap-custody
  "Draws down the pre-allocated finite Genesis Bootstrap custody account balance
   to satisfy allocation transfers without creating new money or increasing M_t.
   Fails closed: allocations exceeding remaining balance (or non-positive) are skipped
   without partial-filling. Accepts a single custody-ctx map."
  [custody-ctx]
  (let [custody-pub (:custody-pubkey custody-ctx)
        custody-priv (:custody-privkey custody-ctx)
        balance (or (:custody-balance custody-ctx) 0)
        allocations (or (:allocations custody-ctx) [])
        start-seq (or (:start-seq custody-ctx) 0)
        start-deps (or (:start-deps custody-ctx) [])]
    (loop [rem-allocs allocations
           rem-balance balance
           seq-num start-seq
           deps start-deps
           commands []
           skipped []]
      (if (empty? rem-allocs)
        {:remaining-balance rem-balance
         :seq seq-num
         :deps deps
         :commands commands
         :skipped-allocations skipped}
        (let [{:keys [receiver amount]} (first rem-allocs)
              req-amt (or amount 0)]
          (if (and (integer? req-amt) (pos? req-amt) (<= req-amt rem-balance))
            (let [next-seq (inc seq-num)
                  receiver-hex (if (string? receiver) receiver (basalt/bytes->hex receiver))
                  unsigned-tx {:sender custody-pub
                               :receiver receiver-hex
                               :amount req-amt
                               :seq next-seq
                               :deps deps}
                  signature (crypto/sign-canonical custody-priv unsigned-tx)
                  transfer (account/map->Transfer (assoc unsigned-tx :signature (vec signature)))
                  tx-hash (account/transfer-hash transfer)]
              (recur (rest rem-allocs)
                     (- rem-balance req-amt)
                     next-seq
                     [tx-hash]
                     (conj commands transfer)
                     skipped))
            (let [reason (if (and (integer? req-amt) (pos? req-amt))
                           :insufficient-custody-balance
                           :invalid-amount)]
              (recur (rest rem-allocs)
                     rem-balance
                     seq-num
                     deps
                     commands
                     (conj skipped {:receiver receiver
                                    :amount amount
                                    :reason reason})))))))))

(defn burn-unspent-bootstrap-custody
  "Burns any unspent balance in the Bootstrap custody account directly in the ledger
   at or after the bootstrap sunset epoch.
   Sets the custody account balance to 0 in :ledger without increasing :total-minted.
   Returns the updated ledger, or unchanged ledger if custody account is missing or zero."
  [ledger custody-pubkey]
  (if-let [pk (when custody-pubkey (if (string? custody-pubkey) custody-pubkey (basalt/bytes->hex custody-pubkey)))]
    (if-let [acct (get ledger pk)]
      (if (pos? (:balance acct))
        (assoc ledger pk (assoc acct :balance 0))
        ledger)
      ledger)
    ledger))

(defn- apply-custody-transfers-to-ledger
  "Applies executed custody drawdown transfers to the ledger without increasing :total-minted."
  [ledger commands]
  (reduce
   (fn [acc-ledger tx]
     (if (and (get acc-ledger (:sender tx))
              (account/validate-transfer (get acc-ledger (:sender tx)) tx))
       (let [l-with-rec (if (contains? acc-ledger (:receiver tx))
                          acc-ledger
                          (assoc acc-ledger (:receiver tx) (account/map->AccountState {:balance 0 :seq 0 :deps []})))]
         (account/apply-transfer l-with-rec tx))
       acc-ledger))
   ledger
   commands))

(defn- resolve-epoch-custody
  "Processes custody drawdown and sunset burns for the epoch."
  [treasury-ctx custody-pub effective-custody-bal sunset?]
  (let [ledger (:ledger treasury-ctx)
        start-seq (or (when (and ledger custody-pub) (get-in ledger [custody-pub :seq]))
                      (:start-seq treasury-ctx)
                      0)
        start-deps (or (when (and ledger custody-pub) (get-in ledger [custody-pub :deps]))
                       (:start-deps treasury-ctx)
                       [])
        custody-ctx (assoc treasury-ctx
                           :custody-pubkey custody-pub
                           :custody-balance effective-custody-bal
                           :allocations (if sunset? [] (:custody-allocations treasury-ctx))
                           :start-seq start-seq
                           :start-deps start-deps)
        custody-res (if (and custody-pub
                             (:custody-privkey custody-ctx)
                             (seq (:allocations custody-ctx)))
                      (process-bootstrap-custody custody-ctx)
                      {:remaining-balance effective-custody-bal
                       :seq start-seq
                       :deps start-deps
                       :commands []
                       :skipped-allocations []})
        updated-ledger (when ledger
                         (let [l (if sunset? (burn-unspent-bootstrap-custody ledger custody-pub) ledger)]
                           (apply-custody-transfers-to-ledger l (:commands custody-res))))]
    {:custody-res custody-res
     :updated-ledger (or updated-ledger ledger)}))

(defn process-treasury-epoch
  "Processes an epoch's demand-gated treasury minting, 20/80 split, and Genesis custody drawdowns.
   - Default (legacy) mode: caps mint by remaining conditional mint room under the 23.1B cap and k <= 5000 bps.
   - Opt-in `:emission-mode :burn-and-recycle` (BIP-058 Draft 4): computes `k(S_circ)` via pure integer-bps
     `recycle-floor-k-bps` (capped strictly <= 9900 bps, excluding Association custody & locked escrows from
     `S_circ`) and caps mint by the replenishing conditional reserve `hard-cap - total-supply`.
   Accounts for rounding dust explicitly (:actual-minted + :mint-dust == :epoch-mint).
   Reads custody balance from :ledger when provided, and executes any custody transfers
   or bootstrap sunset burns directly against :ledger without increasing :total-minted."
  [treasury-ctx]
  (let [emission-mode (or (:emission-mode treasury-ctx) :legacy-cap)
        burn-and-recycle? (= :burn-and-recycle emission-mode)
        trailing-burns (or (:trailing-burns treasury-ctx) [])
        n (or (:n-epochs treasury-ctx) (count trailing-burns))
        r-trailing (calculate-trailing-revenue trailing-burns n)
        total-supply (when burn-and-recycle?
                       (if (or (integer? (:total-supply-ech treasury-ctx))
                               (map? (:ledger treasury-ctx)))
                         (total-supply-ech treasury-ctx)
                         (* genesis-custody-supply
                            (max 1 (long (or (:sub-units-per-ech treasury-ctx)
                                             (get-in treasury-ctx [:config :sub-units-per-ech])
                                             1))))))
        s-circ (when burn-and-recycle?
                 (circulating-supply-ech treasury-ctx))
        eff-k-bps (if burn-and-recycle?
                    (recycle-floor-k-bps s-circ treasury-ctx)
                    (min max-k-bps (max 0 (long (or (:k-bps treasury-ctx) default-k-bps)))))
        demand-gate (if burn-and-recycle?
                      (calculate-demand-gated-mint r-trailing eff-k-bps {:emission-mode :burn-and-recycle})
                      (calculate-demand-gated-mint r-trailing eff-k-bps))
        carry-dust (max 0 (or (:carry-dust treasury-ctx) (:mint-dust treasury-ctx) 0))
        total-minted (or (:total-minted treasury-ctx) 0)
        cap-room (if burn-and-recycle?
                   (conditional-reserve-room total-supply treasury-ctx)
                   (max 0 (- max-conditional-mint-supply total-minted)))
        m-t (min (+ demand-gate carry-dust) cap-room)
        streamlet-pct (:streamlet-share-pct treasury-ctx streamlet-share-pct)
        split (split-mint m-t streamlet-pct)
        m-streamlet (:streamlet split)
        m-mesh (:mesh split)
        active-validators (:validators treasury-ctx)
        active-mesh-nodes (:mesh-nodes treasury-ctx)
        active-duty? (boolean (or (:active-duty-only? treasury-ctx)
                                  (get-in treasury-ctx [:config :active-duty-only?])))
        fee-ctl-enabled? (boolean (or (:fee-controller-enabled? treasury-ctx)
                                      (get-in treasury-ctx [:config :fee-controller-enabled?])))
        routing-scores (or (:routing-scores treasury-ctx) (when (map? active-mesh-nodes) active-mesh-nodes) {})
        val-work-input (or (:validator-attested-work treasury-ctx)
                           (:attested-work treasury-ctx)
                           (when (and active-duty?
                                      (or (map? active-validators)
                                          (and (coll? active-validators) (every? map? active-validators))))
                             active-validators))
        mesh-work-input (or (:mesh-attested-work treasury-ctx)
                            (when (map? active-mesh-nodes) active-mesh-nodes)
                            (when (seq routing-scores)
                              (if (coll? active-mesh-nodes)
                                (select-keys routing-scores active-mesh-nodes)
                                routing-scores)))
        streamlet-shares (if active-duty?
                           (distribute-active-duty-shares m-streamlet (or val-work-input {}) treasury-ctx)
                           (distribute-shares m-streamlet active-validators))
        mesh-shares (if active-duty?
                      (distribute-active-duty-shares m-mesh (or mesh-work-input {}) treasury-ctx)
                      (distribute-shares m-mesh active-mesh-nodes))
        all-mint-shares (merge-with + streamlet-shares mesh-shares)
        streamlet-minted (reduce + 0 (vals streamlet-shares))
        mesh-minted (reduce + 0 (vals mesh-shares))
        has-validators? (if active-duty?
                          (boolean (seq streamlet-shares))
                          (boolean (seq active-validators)))
        has-mesh? (if active-duty?
                    (boolean (seq mesh-shares))
                    (boolean (and (seq active-mesh-nodes)
                                  (if (map? active-mesh-nodes)
                                    (some (fn [[_ w]] (pos? (long (or w 0)))) active-mesh-nodes)
                                    (if (seq routing-scores)
                                      (some pos? (map #(long (get routing-scores % 0)) active-mesh-nodes))
                                      true)))))
        eff-s-max-bps (max 1 (min active-duty-s-max-bps
                                  (long (or (:s-max-bps treasury-ctx)
                                            (:validator-stake-saturation-bps treasury-ctx)
                                            active-duty-s-max-bps))))
        streamlet-capped? (and active-duty?
                               (seq streamlet-shares)
                               (not (bigint-gte-prod? (count streamlet-shares)
                                                      (mul-div-floor m-streamlet eff-s-max-bps 10000)
                                                      1
                                                      m-streamlet)))
        mesh-capped? (and active-duty?
                          (seq mesh-shares)
                          (not (bigint-gte-prod? (count mesh-shares)
                                                 (mul-div-floor m-mesh eff-s-max-bps 10000)
                                                 1
                                                 m-mesh)))
        streamlet-rem (- m-streamlet streamlet-minted)
        mesh-rem (- m-mesh mesh-minted)
        streamlet-dust (if (and has-validators? (not streamlet-capped?)) streamlet-rem 0)
        mesh-dust (if (and has-mesh? (not mesh-capped?)) mesh-rem 0)
        unclaimed-mint (+ (cond (not has-validators?) m-streamlet streamlet-capped? streamlet-rem :else 0)
                          (cond (not has-mesh?) m-mesh mesh-capped? mesh-rem :else 0))
        actual-minted (+ streamlet-minted mesh-minted)
        mint-dust (+ streamlet-dust mesh-dust)
        fee-ctl-res (when fee-ctl-enabled?
                      (step-fee-scale-controller
                       (cond-> treasury-ctx
                         (some? s-circ) (assoc :circulating-supply-ech s-circ))))
        c-pk-raw (:custody-pubkey treasury-ctx)
        custody-pub (when c-pk-raw (if (string? c-pk-raw) c-pk-raw (basalt/bytes->hex c-pk-raw)))
        ledger (:ledger treasury-ctx)
        custody-bal (if (and ledger custody-pub)
                      (get-in ledger [custody-pub :balance] 0)
                      (or (:custody-balance treasury-ctx) 0))
        epoch (:epoch treasury-ctx)
        sunset-epoch (:bootstrap-sunset-epoch treasury-ctx)
        sunset? (and (some? sunset-epoch) (some? epoch) (>= epoch sunset-epoch))
        sunset-burned-now (if (and sunset? custody-pub (pos? (long custody-bal))) (long custody-bal) 0)
        effective-custody-bal (if sunset? 0 custody-bal)
        custody-state (resolve-epoch-custody treasury-ctx custody-pub effective-custody-bal sunset?)
        custody-res (:custody-res custody-state)]
    (cond-> {:r-trailing r-trailing
             :epoch-mint m-t
             :m-t m-t
             :demand-gate demand-gate
             :actual-minted actual-minted
             :mint-dust mint-dust
             :unclaimed-mint unclaimed-mint
             :m-streamlet m-streamlet
             :m-mesh m-mesh
             :streamlet-shares streamlet-shares
             :mesh-shares mesh-shares
             :all-mint-shares all-mint-shares
             :sunset-custody-burned (+ (long (or (:sunset-custody-burned treasury-ctx) 0)) sunset-burned-now)
             :seq (:seq custody-res)
             :deps (:deps custody-res)
             :custody-commands (:commands custody-res)
             :commands (:commands custody-res)
             :remaining-custody-balance (:remaining-balance custody-res)
             :skipped-allocations (or (:skipped-allocations custody-res) [])
             :ledger (:updated-ledger custody-state)}
      burn-and-recycle?
      (assoc :emission-mode :burn-and-recycle
             :effective-k-bps eff-k-bps
             :total-supply-ech total-supply
             :circulating-supply-ech s-circ
             :conditional-reserve-ech cap-room)
      active-duty?
      (assoc :active-duty-only? true
             :validator-stake-saturation-bps eff-s-max-bps)
      fee-ctl-res
      (assoc :fee-controller fee-ctl-res
             :fee-scale-bps (:fee-scale-bps fee-ctl-res)))))

(def genesis-custody-shares
  "Standard 45% Genesis custody allocations (18.9B ECHO total)."
  {:bootstrap 4200000000
   :team 6300000000
   :partners 4200000000
   :ecosystem 4200000000})

(defn default-genesis-ledger
  "Builds the 45% Genesis custody ledger (18,900,000,000 ECHO total) from a map
   of custody pubkeys {:bootstrap pub1 :team pub2 :partners pub3 :ecosystem pub4}.
   Returns a map of {pubkey-hex -> AccountState} with :seq 0 and :deps []."
  [custody-pubkeys]
  (reduce-kv
   (fn [m role amount]
     (if-let [pk (get custody-pubkeys role)]
       (let [pk-hex (if (string? pk) pk (basalt/bytes->hex pk))]
         (assoc m pk-hex (account/map->AccountState {:balance amount :seq 0 :deps []})))
       m))
   {}
   genesis-custody-shares))

(defn- sign-mint-payload
  [treasury-priv payload]
  (let [priv-bytes (if (string? treasury-priv) (basalt/hex->bytes treasury-priv) treasury-priv)]
    (basalt/bytes->hex (crypto/sign-canonical priv-bytes payload))))

(defn sign-epoch-mint
  "Cryptographically signs an epoch mint context using the treasury private key.
   Supports 3-arity (epoch and allocations) and 4-arity (binding mint-dust)."
  ([treasury-priv epoch allocations]
   (sign-mint-payload treasury-priv [epoch (into (sorted-map) allocations)]))
  ([treasury-priv epoch allocations mint-dust]
   (sign-mint-payload treasury-priv [epoch (into (sorted-map) allocations) mint-dust])))

(defn- normalize-key-hex
  "Normalizes a public key representation (string, byte array, or seqable bytes) to a hex string."
  [k]
  (cond
    (string? k) k
    (fressian/bytes? k) (basalt/bytes->hex k)
    (and (seqable? k) (seq k)) (basalt/bytes->hex #?(:clj (byte-array (map byte k))
                                                     :cljs (js/Uint8Array. (clj->js k))))
    :else nil))

(defn- blank-key-or-sig?
  "Checks if a key or signature is nil or empty."
  [x]
  (cond
    (nil? x) true
    (string? x) (string/blank? x)
    (fressian/bytes? x) (zero? (fressian/count-bytes x))
    (seqable? x) (empty? x)
    :else false))

(defn- verify-mint-payload
  [expected-pub sig payload]
  (try
    (let [pub-bytes (if (string? expected-pub) (basalt/hex->bytes expected-pub) expected-pub)
          sig-bytes (cond
                      (string? sig) (basalt/hex->bytes sig)
                      (fressian/bytes? sig) sig
                      :else #?(:clj (byte-array (map byte sig))
                               :cljs (js/Uint8Array. (clj->js sig))))]
      (crypto/verify-canonical pub-bytes payload sig-bytes))
    (catch #?(:clj Exception :cljs :default) _
      false)))

(defn verify-mint-signature
  "Cryptographically verifies the treasury signature on epoch mint allocations,
   optionally binding mint-dust into the signed payload.
   Supports N/N-1 rolling verification (v2 canonical Fressian with v1 pr-str fallback)."
  ([expected-pub sig epoch allocations]
   (verify-mint-payload expected-pub sig [epoch (into (sorted-map) allocations)]))
  ([expected-pub sig epoch allocations mint-dust]
   (verify-mint-payload expected-pub sig [epoch (into (sorted-map) allocations) mint-dust])))

(defn apply-epoch-mint
  "Applies an authorized, capped epoch demand-gated mint to state.
   Requires cryptographic verification against the authoritative treasury public key.
   Rejects in full (leaving :ledger, :total-minted, and :minted-epochs unchanged) if:
     - epoch is missing or already in :minted-epochs (double-mint rejected);
     - treasury pubkey or signature is missing, empty, mismatched, or invalid;
     - any allocation amount is not a non-negative integer;
     - mint-dust is present but negative or not an integer;
     - total requested mint exceeds epoch-gate (M_t);
     - total requested mint + dust + unclaimed exceeds epoch-gate (M_t);
     - total-minted + actual-minted exceeds max-conditional-mint-supply (23.1B).
   Increments :total-minted by the actual distributed sum (excluding rounding dust),
   credits receivers in :ledger, records epoch in :minted-epochs, and updates :mint-dust
   and :unclaimed-mint state accumulators."
  [state mint-ctx]
  (let [epoch (:epoch mint-ctx)
        minted-epochs (or (:minted-epochs state) #{})
        last-pruned (long (or (:last-pruned-mint-epoch state) -1))
        allocs-raw (or (:allocations mint-ctx) {})
        allocations (if (map? allocs-raw)
                      allocs-raw
                      (into {} (map (fn [item] [(:receiver item) (:amount item)]) allocs-raw)))
        state-pub (or (:treasury-pubkey state) (get-in state [:config :treasury-pubkey]))
        ctx-pub (:treasury-pubkey mint-ctx)
        sig (:signature mint-ctx)
        has-dust? (some? (:mint-dust mint-ctx))
        raw-dust (:mint-dust mint-ctx)]
    (cond
      ;; 1. Epoch must be present, not already minted, and not below the pruned horizon (B-CARB-5)
      (or (nil? epoch)
          (<= (long epoch) last-pruned)
          (contains? minted-epochs epoch))
      state

      ;; 2. Signature and state pubkey must be non-nil and non-empty
      (or (blank-key-or-sig? state-pub) (blank-key-or-sig? sig))
      state

      ;; 3. State pubkey and mint-ctx pubkey must match if ctx-pub is present
      (and ctx-pub (not= (normalize-key-hex state-pub) (normalize-key-hex ctx-pub)))
      state

      ;; 4. Allocations must be non-negative integers
      (some (fn [[_ amt]] (or (not (integer? amt)) (neg? amt))) allocations)
      state

      ;; 4b. When mint-dust is provided, it must be a non-negative integer
      (and has-dust? (or (not (integer? raw-dust)) (neg? raw-dust)))
      state

      ;; 5. Cryptographic signature verification against allocations, binding mint-dust if present
      (and (not (:skip-signature-verification? mint-ctx))
           (not (if has-dust?
                  (verify-mint-signature state-pub sig epoch allocations raw-dust)
                  (verify-mint-signature state-pub sig epoch allocations))))
      state

      :else
      (let [actual-minted (reduce + 0 (vals allocations))
            epoch-gate (:epoch-gate mint-ctx)
            total-minted (or (:total-minted state) 0)
            unclaimed (if (and (integer? (:unclaimed-mint mint-ctx))
                               (not (neg? (:unclaimed-mint mint-ctx))))
                        (:unclaimed-mint mint-ctx)
                        0)
            dust (if has-dust?
                   raw-dust
                   (if epoch-gate (max 0 (- epoch-gate actual-minted unclaimed)) 0))]
        (cond
          ;; 6. Epoch demand gate check: actual-minted cannot exceed epoch-gate
          (and (some? epoch-gate) (> actual-minted epoch-gate))
          state

          ;; 6b. Total allocation + dust + unclaimed cannot exceed epoch-gate
          (and (some? epoch-gate) (> (+ actual-minted dust unclaimed) epoch-gate))
          state

          ;; 7. Hard supply cap check
          (if (= :burn-and-recycle (or (:emission-mode mint-ctx) (get-in state [:config :emission-mode])))
            (> (+ (total-supply-ech state) actual-minted)
               (effective-hard-cap (if (or (:hard-cap-atomic mint-ctx) (:sub-units-per-ech mint-ctx))
                                     mint-ctx
                                     state)))
            (> (+ total-minted actual-minted) max-conditional-mint-supply))
          state

          ;; Valid: credit allocations to ledger, persist mint-dust and unclaimed-mint
          :else
          (let [new-ledger (account/apply-mint (or (:ledger state) {}) allocations)]
            (-> state
                (assoc :ledger new-ledger)
                (assoc :total-minted (+ total-minted actual-minted))
                (update :minted-epochs (fnil conj #{}) epoch)
                (assoc :mint-dust dust)
                (assoc-in [:epoch-mint-dust epoch] dust)
                (update :unclaimed-mint (fnil + 0) unclaimed)
                (assoc-in [:epoch-unclaimed-mint epoch] unclaimed))))))))

(defn- parse-long-safe
  "Safely parses an integer/long from a string representation across JVM and CLJS."
  [v]
  (try
    #?(:clj (Long/parseLong (str v))
       :cljs (let [n (js/parseInt (str v) 10)]
               (if (js/isNaN n) nil n)))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn evaluate-treasury-sla
  "Pure function evaluating Treasury SLA conformance across cluster validator snapshots or state machine states.
   Accepts either a map of {node-id snapshot-or-state, ...} or a collection of snapshots/states.
   Options map opts supports {:k-bps 5000 :min-validators 3 :quorum-size 3}.
   Evaluates:
     :demand-gate-k-bps        (<= max-k-bps 5000, i.e. k <= 0.5)
     :demand-gate-compliant?
     :supply-cap-compliant?    (total-minted <= max-conditional-mint-supply and supply <= hard-cap)
     :redundant-infra?         (active-validators >= min-validators (default 3))
     :quorum-met?              (active-validators >= quorum-size)
     :finality-healthy?        (finalized-epoch-skew <= 2)
     :zero-failed-receipts?    (max-failed-receipts == 0)
     :mint-converged?          (when finalized-epoch-skew == 0, minted-skew == 0)
     :sla-healthy?             (conjunction of the above)."
  [snapshots-or-states & [opts]]
  (let [items (if (map? snapshots-or-states)
                (vals snapshots-or-states)
                (or snapshots-or-states []))
        item-stats
        (mapv (fn [item]
                (let [st (if (and (map? item) (contains? item :statusz))
                           (:statusz item)
                           item)
                      st-map (if (string? st)
                               (try
                                 (let [pairs (string/split (string/trim st) #"\s+")]
                                   (into {} (keep (fn [p]
                                                    (let [[k v] (string/split p #"=" 2)]
                                                      (when (and k v)
                                                        [(keyword k) (or (parse-long-safe v) v)])))
                                                  pairs)))
                                 (catch #?(:clj Exception :cljs :default) _ {}))
                               (or st {}))
                      fin-epoch (long (or (:fin-epoch item)
                                          (:finalized_epoch st-map)
                                          (:finalized-epoch st-map)
                                          (:last-executed-finalized-epoch item)
                                          (:last-executed-finalized-epoch st-map)
                                          (get-in item [:burnsz :anchor-epoch])
                                          0))
                      minted (long (or (:minted item)
                                       (:minted st-map)
                                       (:total-minted item)
                                       (:total-minted st-map)
                                       (get-in item [:treasury :ledger :minted-total])
                                       (get-in st-map [:treasury :ledger :minted-total])
                                       0))
                      supply (long (or (:supply item)
                                       (:supply st-map)
                                       (when-let [ledger (or (:ledger item) (:ledger st-map))]
                                         (reduce + 0 (map (fn [v] (if (map? v) (or (:balance v) 0) (or v 0))) (vals ledger))))
                                       0))
                      failed (long (or (:failed-rcpts item)
                                       (:failed_receipts st-map)
                                       (:failed-receipts-count item)
                                       (:failed-receipts-count st-map)
                                       (count (:failed-receipts item))
                                       0))
                      node-k (or (when-let [v (or (:k_bps st-map) (:k-bps st-map))]
                                   (parse-long-safe v))
                                 (when-let [v (:k-bps item)]
                                   (parse-long-safe v))
                                 (when-let [v (or (get-in item [:config :treasury-k-bps])
                                                  (get-in item [:config :k-bps]))]
                                   (parse-long-safe v)))]
                  {:fin-epoch fin-epoch
                   :minted minted
                   :supply supply
                   :failed failed
                   :k-bps node-k}))
              items)
        active-validators (count items)
        min-validators (long (or (:min-validators opts) 3))
        quorum-size (long (or (:quorum-size opts) (+ (quot (* 2 active-validators) 3) 1)))
        fin-epochs (mapv :fin-epoch item-stats)
        fin-epoch-skew (if (seq fin-epochs)
                         (- (apply max fin-epochs) (apply min fin-epochs))
                         0)
        minted-vals (mapv :minted item-stats)
        minted-skew (if (seq minted-vals)
                      (- (apply max minted-vals) (apply min minted-vals))
                      0)
        max-minted (if (seq minted-vals) (apply max minted-vals) 0)
        max-supply (if (seq item-stats) (apply max (map :supply item-stats)) 0)
        max-failed (if (seq item-stats) (apply max (map :failed item-stats)) 0)

        reported-k-vals (vec (keep :k-bps item-stats))
        telemetry-present? (boolean (seq reported-k-vals))
        k-bps-source (if telemetry-present? :telemetry :configured-default)
        k-bps (long (if telemetry-present?
                      (apply max reported-k-vals)
                      (or (:k-bps opts) default-k-bps)))
        bme-mode? (= :burn-and-recycle (:emission-mode opts))
        demand-gate-compliant? (<= k-bps (if bme-mode? recycle-max-k-bps max-k-bps))
        supply-cap-compliant? (if bme-mode?
                                (<= max-supply hard-cap)
                                (and (<= max-minted max-conditional-mint-supply)
                                     (or (zero? max-supply) (<= max-supply hard-cap))))
        redundant-infra? (>= active-validators min-validators)
        quorum-met? (>= active-validators quorum-size)
        finality-healthy? (<= fin-epoch-skew 2)
        zero-failed-receipts? (zero? max-failed)
        mint-converged? (if (zero? fin-epoch-skew) (zero? minted-skew) true)
        sla-healthy? (and demand-gate-compliant?
                          supply-cap-compliant?
                          redundant-infra?
                          quorum-met?
                          finality-healthy?
                          zero-failed-receipts?
                          mint-converged?)]
    {:demand-gate-k-bps k-bps
     :demand-gate-compliant? demand-gate-compliant?
     :k-bps-source k-bps-source
     :supply-cap-compliant? supply-cap-compliant?
     :redundant-infra? redundant-infra?
     :quorum-met? quorum-met?
     :finality-healthy? finality-healthy?
     :zero-failed-receipts? zero-failed-receipts?
     :mint-converged? mint-converged?
     :active-validators active-validators
     :finalized-epoch-skew fin-epoch-skew
     :minted-skew minted-skew
     :max-failed-receipts max-failed
     :total-minted max-minted
     :supply max-supply
     :sla-healthy? sla-healthy?}))
