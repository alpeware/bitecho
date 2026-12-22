(ns bitecho.util.bucket
  "BIP-059 Phase A Wave S1: Pure Sans-IO shared `Bucket` utility.
   Consolidates deterministic exact-integer token-bucket rate limiting (JVM/CLJS
   bit-identical via scaled milli-tokens, zero float drift) and concurrency-cap
   lease tracking keyed by arbitrary tuples.
   - 0 atoms, 0 I/O, 0 wall-clock (caller passes `now-ms`), 0 unseeded rand (Rule 2).
   - Strictly bounded memory: `<= max-keys`.
   - Zero silent drops: every rejection emits a counted `:fx/diagnose` (Rule 5).")

(def ^:const max-safe-milli-tokens
  "Maximum safe integer token burst/cost so `tokens * 1000 <= Number.MAX_SAFE_INTEGER` (Axiom 2846 L1)."
  9007199254740)

(def ^:const default-capacity
  "Default maximum integer token burst per bucket key."
  60)

(def ^:const default-refill-per-sec
  "Default integer token replenishment rate per 1000ms."
  1)

(def ^:const default-max-keys
  "Default FIFO ceiling on tracked rate-limit keys."
  4096)

(def ^:const default-max-concurrency
  "Default maximum simultaneous leases permitted per bucket key."
  4)

(defn init-buckets
  "Initializes a pure `Bucket` rate-limit and concurrency-cap table.
   Memory bounds (Axiom 2846 L2): `:tokens` and `:leases` enforce separate `<= :max-keys`
   ceilings (`<= max-keys` token keys and `<= max-keys` active lease keys).
   Options:
   - `:capacity` (default 60, clamped to `[1, max-safe-milli-tokens]`): maximum integer token burst per key.
   - `:refill-per-sec` (default 1, clamped to `[0, max-safe-milli-tokens]`): integer tokens replenished per 1000ms.
   - `:max-keys` (default 4096): hard cap on tracked rate-limit keys and distinct active lease keys.
   - `:max-concurrency` (default 4): maximum active leases per key."
  ([] (init-buckets {}))
  ([{:keys [capacity refill-per-sec max-keys max-concurrency]}]
   (let [cap-in (if (and (integer? capacity) (not (boolean? capacity))) capacity default-capacity)
         rate-in (if (and (integer? refill-per-sec) (not (boolean? refill-per-sec))) refill-per-sec default-refill-per-sec)
         mk-in (if (and (integer? max-keys) (not (boolean? max-keys))) max-keys default-max-keys)
         mc-in (if (and (integer? max-concurrency) (not (boolean? max-concurrency))) max-concurrency default-max-concurrency)]
     {:capacity (long (min max-safe-milli-tokens (max 1 cap-in)))
      :refill-per-sec (long (min max-safe-milli-tokens (max 0 rate-in)))
      :max-keys (long (min max-safe-milli-tokens (max 1 mk-in)))
      :max-concurrency (long (min max-safe-milli-tokens (max 1 mc-in)))
      :tokens {}
      :token-order []
      :leases {}})))

(defn- diag-fx
  [code detail]
  (merge {:fx/type :fx/diagnose
          :code code
          :severity :error}
         detail))

(defn- put-token-entry
  [buckets k entry]
  (let [toks (:tokens buckets)
        exists? (contains? toks k)
        order (if exists? (:token-order buckets) (conj (:token-order buckets) k))
        toks1 (assoc toks k entry)
        max-k (long (:max-keys buckets))]
    (if (<= (count toks1) max-k)
      (assoc buckets :tokens toks1 :token-order order)
      (let [drop-n (- (count order) max-k)
            evict-ks (subvec order 0 drop-n)
            keep-order (subvec order drop-n)]
        (assoc buckets
               :tokens (apply dissoc toks1 evict-ks)
               :token-order keep-order)))))

(defn consume-token
  "Attempts to consume integer `cost` tokens (default 1) for `bucket-key` at explicit `now-ms`.
   Uses exact integer milli-tokens (`1 token = 1000 milli-tokens`) for JVM/CLJS bit-identity
   and clamps backwards clocks (`elapsed-ms = max(0, now-ms - last-ms)`).
   Returns `{:ok? bool :buckets buckets' :remaining-tokens long :effects [...] :error kw?}`."
  ([buckets bucket-key now-ms]
   (consume-token buckets bucket-key now-ms 1))
  ([buckets bucket-key now-ms cost]
   (let [cap (long (:capacity buckets))
         cap-milli (* cap 1000)
         rate (long (:refill-per-sec buckets))
         t (long (or now-ms 0))
         cur (get-in buckets [:tokens bucket-key])
         last-ms (long (or (:last-ms cur) t))
         elapsed-ms (max 0 (- t last-ms))
         base-milli (long (if cur (:milli-tokens cur) cap-milli))
         needed-milli (max 0 (- cap-milli base-milli))
         added-milli (if (and (pos? rate) (pos? needed-milli))
                       (let [max-elapsed (inc (quot needed-milli rate))
                             safe-elapsed (min elapsed-ms max-elapsed)]
                         (* safe-elapsed rate))
                       0)
         refilled-milli (min cap-milli (+ base-milli added-milli))
         next-ms (max last-ms t)]
     (cond
       (or (not (integer? cost)) (<= cost 0))
       {:ok? false
        :buckets buckets
        :remaining-tokens (quot refilled-milli 1000)
        :error :bucket-invalid-cost
        :effects [(diag-fx :bucket-invalid-cost {:key bucket-key :cost cost})]}

       (> cost max-safe-milli-tokens)
       {:ok? false
        :buckets buckets
        :remaining-tokens (quot refilled-milli 1000)
        :error :bucket-cost-overflow
        :effects [(diag-fx :bucket-cost-overflow {:key bucket-key :cost cost :max max-safe-milli-tokens})]}

       :else
       (let [cost-milli (* (long cost) 1000)]
         (if (< refilled-milli cost-milli)
           (let [b' (put-token-entry buckets bucket-key {:milli-tokens refilled-milli :last-ms next-ms})]
             {:ok? false
              :buckets b'
              :remaining-tokens (quot refilled-milli 1000)
              :error :bucket-rate-limited
              :effects [(diag-fx :bucket-rate-limited {:key bucket-key
                                                       :cost (long cost)
                                                       :remaining-tokens (quot refilled-milli 1000)})]})
           (let [after-milli (- refilled-milli cost-milli)
                 b' (put-token-entry buckets bucket-key {:milli-tokens after-milli :last-ms next-ms})]
             {:ok? true
              :buckets b'
              :remaining-tokens (quot after-milli 1000)
              :effects []})))))))

(defn acquire-lease
  "Acquires a concurrency-cap lease `lease-id` under `bucket-key`, enforcing
   `<= (:max-keys buckets)` distinct active lease keys and `active-count < (:max-concurrency buckets)`
   while rejecting duplicate lease IDs."
  [buckets bucket-key lease-id]
  (let [max-c (long (:max-concurrency buckets))
        max-k (long (:max-keys buckets))
        leases (:leases buckets)
        key-present? (contains? leases bucket-key)
        active (or (get leases bucket-key) #{})]
    (cond
      (nil? lease-id)
      {:ok? false
       :buckets buckets
       :active-count (count active)
       :error :bucket-invalid-lease-id
       :effects [(diag-fx :bucket-invalid-lease-id {:key bucket-key})]}

      (and (not key-present?) (>= (count leases) max-k))
      {:ok? false
       :buckets buckets
       :active-count 0
       :error :bucket-max-keys-exceeded
       :effects [(diag-fx :bucket-max-keys-exceeded {:key bucket-key
                                                     :lease-id lease-id
                                                     :active-keys (count leases)
                                                     :max-keys max-k})]}

      (contains? active lease-id)
      {:ok? false
       :buckets buckets
       :active-count (count active)
       :error :bucket-duplicate-lease
       :effects [(diag-fx :bucket-duplicate-lease {:key bucket-key :lease-id lease-id})]}

      (>= (count active) max-c)
      {:ok? false
       :buckets buckets
       :active-count (count active)
       :error :bucket-concurrency-exceeded
       :effects [(diag-fx :bucket-concurrency-exceeded {:key bucket-key
                                                        :lease-id lease-id
                                                        :active-count (count active)
                                                        :max-concurrency max-c})]}

      :else
      (let [next-active (conj active lease-id)]
        {:ok? true
         :buckets (assoc-in buckets [:leases bucket-key] next-active)
         :active-count (count next-active)
         :effects []}))))

(defn release-lease
  "Releases an active concurrency lease `lease-id` under `bucket-key`.
   Unknown releases fail visibly with `:bucket-unknown-lease` (Rule 5)."
  [buckets bucket-key lease-id]
  (let [active (or (get-in buckets [:leases bucket-key]) #{})]
    (if-not (contains? active lease-id)
      {:ok? false
       :buckets buckets
       :active-count (count active)
       :error :bucket-unknown-lease
       :effects [(diag-fx :bucket-unknown-lease {:key bucket-key :lease-id lease-id})]}
      (let [next-active (disj active lease-id)
            b' (if (empty? next-active)
                 (update buckets :leases dissoc bucket-key)
                 (assoc-in buckets [:leases bucket-key] next-active))]
        {:ok? true
         :buckets b'
         :active-count (count next-active)
         :effects []}))))
