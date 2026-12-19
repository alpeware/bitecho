(ns bitecho.bridge.fx
  "BIP-051 Wave 1 + Wave 2: Pure 0-atom Permissionless Cross-Asset FX Quotes,
   Overflow-Free Integer Conversion, Maker Escrow, & Atomic `:bridge/swap` (`SC-1`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Rate bounds `[1, 2^26]` guarantee `r * rate-num < 2^52 < Number.MAX_SAFE_INTEGER`
     so JVM `long` and JS `Number` produce bit-identical `floor(in * num / den)` results.
   - Domain-separated `[\"bitecho-bridge-fx-quote-v1\" network-uri subnet-id ...]` prevents
     cross-network / cross-subnet quote replay (`Axiom/Prism M1`).
   - Wave 2 enforces maker escrow locking (`:fx-escrow-insufficient`), single-use consumed
     `quote-id` (`:fx-quote-already-consumed`), bounded TTL (`:fx-quote-ttl-exceeded`),
     and `<= Number.MAX_SAFE_INTEGER` credit overflow guards on every leg."
  (:require [bitecho.crypto :as crypto]
            [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def max-safe-integer
  "IEEE-754 / JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), enforced identically on JVM and CLJS."
  receipt/max-safe-integer)

(def max-rate-component
  "Hard ceiling (`2^26 = 67,108,864`) on `:rate-num` and `:rate-den` guaranteeing
   `r * rate-num < 2^52 < Number.MAX_SAFE_INTEGER` across JVM `long` and JS `Number`."
  67108864)

(def max-fee-bps
  "Maximum permitted bridge relay fee in basis points (`1000 bps` = 10%)."
  1000)

(def bps-denominator
  "Basis-points denominator (`10000` = 100%)."
  10000)

(def default-max-quote-ttl-epochs
  "Default bounded TTL for signed FX quotes above `current-epoch` (`240` epochs ~40 min)."
  240)

(def default-max-consumed-quotes
  "Bounded cap on `:consumed-quotes` set in an FX ledger before pruning is required."
  8192)

(defn- normalize-hex [s]
  (when (string? s) (str/lower-case (str/trim s))))

(defn- normalize-asset-id
  [asset-id]
  (if (and (vector? asset-id) (= 2 (count asset-id)) (string? (first asset-id)))
    [(str/lower-case (first asset-id)) (second asset-id)]
    asset-id))

(defn- safe-add-ok?
  [cur delta]
  (and (integer? cur) (integer? delta)
       (>= cur 0) (>= delta 0)
       (<= cur (- max-safe-integer delta))))

(defn convert-amount
  "Overflow-safe integer conversion `floor((in-amt * rate-num) / rate-den)`:
   - Enforces `1 <= rate-num <= 2^26` and `1 <= rate-den <= 2^26` (`:fx-rate-out-of-range`).
   - Enforces `1 <= in-amt <= Number.MAX_SAFE_INTEGER` (`:fx-invalid-amount` / `:fx-amount-exceeds-safe-int`).
   - Pre-multiply guard `(> q (quot MAX rate-num))` and sum guard `(> a (- MAX b))`
     reject overflow fail-closed (`:fx-amount-exceeds-safe-int`).
   - Rejects zero-output dust conversion (`:fx-zero-output-rejected`, `Axiom/Prism M1`)."
  [in-amt rate-num rate-den]
  (cond
    (or (not (integer? rate-num)) (not (integer? rate-den))
        (< rate-num 1) (> rate-num max-rate-component)
        (< rate-den 1) (> rate-den max-rate-component))
    {:ok? false :error :fx-rate-out-of-range :rate-num rate-num :rate-den rate-den}

    (or (not (integer? in-amt)) (< in-amt 1))
    {:ok? false :error :fx-invalid-amount :in-amt in-amt}

    (> in-amt max-safe-integer)
    {:ok? false :error :fx-amount-exceeds-safe-int :in-amt in-amt}

    :else
    (let [q (quot in-amt rate-den)
          r (rem in-amt rate-den)]
      (if (> q (quot max-safe-integer rate-num))
        {:ok? false :error :fx-amount-exceeds-safe-int :in-amt in-amt :rate-num rate-num :rate-den rate-den}
        (let [a (* q rate-num)
              b (quot (* r rate-num) rate-den)]
          (if (> a (- max-safe-integer b))
            {:ok? false :error :fx-amount-exceeds-safe-int :in-amt in-amt :rate-num rate-num :rate-den rate-den}
            (let [out (+ a b)]
              (if (< out 1)
                {:ok? false :error :fx-zero-output-rejected :in-amt in-amt :rate-num rate-num :rate-den rate-den}
                {:ok? true :out-amt out}))))))))

(defn compute-fee-split
  "Computes optional paid `:overlay` relay fee (`0 <= fee-bps <= 1000`) and delegates
   fee conservation directly to `bitecho.physics.receipt/split-rollup-charge` (`burn-bps >= 2500`)."
  [gross-amt fee-bps split-policy asset-id]
  (cond
    (or (not (integer? fee-bps)) (< fee-bps 0) (> fee-bps max-fee-bps))
    {:ok? false :error :fx-invalid-fee-bps :fee-bps fee-bps}

    (or (not (integer? gross-amt)) (< gross-amt 1) (> gross-amt max-safe-integer))
    {:ok? false :error :fx-invalid-amount :gross-amt gross-amt}

    (zero? fee-bps)
    {:ok? true
     :fee-amt 0
     :net-amt gross-amt
     :burned 0
     :operator-credit 0
     :subnet-credit 0
     :echo-burn-for-mint 0}

    :else
    (let [q (quot gross-amt bps-denominator)
          r (rem gross-amt bps-denominator)
          fee-amt (+ (* q fee-bps) (quot (* r fee-bps) bps-denominator))
          net-amt (- gross-amt fee-amt)]
      (if (< net-amt 1)
        {:ok? false :error :fx-zero-output-rejected :gross-amt gross-amt :fee-amt fee-amt}
        (let [sp (receipt/split-rollup-charge fee-amt (or split-policy receipt/default-split-policy) {:asset-id asset-id})]
          (if-not (:ok? sp)
            sp
            (assoc sp :fee-amt fee-amt :net-amt net-amt)))))))

(defn quote-signing-tuple
  "Domain-separated canonical signing tuple for `:bridge/quote` (`Axiom/Prism M1`).
   Binds `:network-uri` and `:subnet-id` to prevent cross-network / cross-subnet replay."
  [{:keys [network-uri subnet-id quote-id maker asset-in asset-out
           rate-num rate-den min-amt max-amt expiry-epoch fee-bps]}]
  ["bitecho-bridge-fx-quote-v1"
   (str network-uri)
   (str subnet-id)
   (str quote-id)
   (normalize-hex maker)
   (normalize-asset-id asset-in)
   (normalize-asset-id asset-out)
   (long rate-num)
   (long rate-den)
   (long min-amt)
   (long max-amt)
   (long expiry-epoch)
   (long (or fee-bps 0))])

(defn- fx-fail
  [code generation detail]
  {:ok? false
   :error code
   :effects [(merge {:fx/type :fx/diagnose
                     :code code
                     :phase :fx-quote
                     :generation (long (or generation 0))
                     :last-error code
                     :dropped 1}
                    detail)]})

(defn evaluate-quote
  "Purely validates a signed `:bridge/quote` against requested `{:in-amt :min-out-amt}`
   and QC-verified finalized consensus epoch `:current-epoch`.
   Guards all numeric/domain/TTL fields BEFORE calling `quote-signing-tuple` (`Vector L1`, `Lumen M1`, `Axiom L1`)."
  [quote {:keys [in-amt min-out-amt] :or {min-out-amt 1}}
   {:keys [network-uri subnet-id current-epoch generation split-policy max-quote-ttl-epochs]
    :or {generation 1 max-quote-ttl-epochs default-max-quote-ttl-epochs}}]
  (let [{:keys [quote-id maker asset-in asset-out rate-num rate-den
                min-amt max-amt expiry-epoch fee-bps signature]} quote
        norm-in (normalize-asset-id asset-in)
        norm-out (normalize-asset-id asset-out)
        eff-fee-bps (if (nil? fee-bps) 0 fee-bps)
        eff-max-ttl (if (and (integer? max-quote-ttl-epochs) (pos? (long max-quote-ttl-epochs)))
                      (long max-quote-ttl-epochs)
                      default-max-quote-ttl-epochs)]
    (cond
      (or (not (map? quote)) (not= :bridge/quote (:entity/type quote)))
      (fx-fail :fx-invalid-quote generation {})

      (not (schema/non-blank-string? quote-id))
      (fx-fail :fx-invalid-quote generation {:reason :missing-quote-id})

      (or (not (schema/non-blank-string? (:network-uri quote)))
          (not (schema/non-blank-string? (:subnet-id quote)))
          (not (schema/non-blank-string? network-uri))
          (not (schema/non-blank-string? subnet-id))
          (not= (:network-uri quote) network-uri)
          (not= (:subnet-id quote) subnet-id))
      (fx-fail :fx-quote-domain-mismatch generation
               {:expected-network network-uri :expected-subnet subnet-id})

      (or (not (schema/valid-asset-id? asset-in))
          (not (schema/valid-asset-id? asset-out))
          (= :none asset-in)
          (= :none asset-out))
      (fx-fail :fx-invalid-asset generation {:asset-in asset-in :asset-out asset-out})

      (= norm-in norm-out)
      (fx-fail :fx-same-asset-rejected generation {:asset-in norm-in})

      (or (not (integer? rate-num)) (not (integer? rate-den))
          (< rate-num 1) (> rate-num max-rate-component)
          (< rate-den 1) (> rate-den max-rate-component))
      (fx-fail :fx-rate-out-of-range generation {:rate-num rate-num :rate-den rate-den})

      (or (not (integer? eff-fee-bps)) (< eff-fee-bps 0) (> eff-fee-bps max-fee-bps))
      (fx-fail :fx-invalid-fee-bps generation {:fee-bps eff-fee-bps})

      (or (not (integer? min-amt)) (not (integer? max-amt))
          (< min-amt 1) (< max-amt min-amt) (> max-amt max-safe-integer))
      (fx-fail :fx-invalid-quote-bounds generation {:min-amt min-amt :max-amt max-amt})

      (or (not (integer? current-epoch)) (< current-epoch 0)
          (not (integer? expiry-epoch)) (< expiry-epoch 0)
          (> current-epoch expiry-epoch))
      (fx-fail :fx-quote-expired generation {:current-epoch current-epoch :expiry-epoch expiry-epoch})

      (> (- expiry-epoch current-epoch) eff-max-ttl)
      (fx-fail :fx-quote-ttl-exceeded generation
               {:ttl (- expiry-epoch current-epoch) :max-quote-ttl-epochs eff-max-ttl})

      (or (not (integer? min-out-amt)) (< min-out-amt 1) (> min-out-amt max-safe-integer))
      (fx-fail :fx-invalid-min-out-amt generation {:min-out-amt min-out-amt})

      (or (not (string? maker)) (not (schema/valid-principal? maker))
          (not (string? signature))
          (not (crypto/verify-canonical (normalize-hex maker) (quote-signing-tuple quote) signature)))
      (fx-fail :fx-invalid-quote-signature generation {:quote-id quote-id})

      (or (not (integer? in-amt)) (< in-amt min-amt) (> in-amt max-amt))
      (fx-fail :fx-amount-out-of-bounds generation {:in-amt in-amt :min-amt min-amt :max-amt max-amt})

      :else
      (let [conv (convert-amount in-amt rate-num rate-den)]
        (if-not (:ok? conv)
          (fx-fail (:error conv) generation (dissoc conv :ok? :error))
          (let [out-gross (:out-amt conv)
                fee-res (compute-fee-split out-gross eff-fee-bps split-policy norm-out)]
            (if-not (:ok? fee-res)
              (fx-fail (:error fee-res) generation (dissoc fee-res :ok? :error))
              (let [out-net (:net-amt fee-res)]
                (if (< out-net min-out-amt)
                  (fx-fail :fx-slippage-exceeded generation {:out-net out-net :min-out-amt min-out-amt})
                  {:ok? true
                   :advisory? true
                   :quote-id quote-id
                   :in-amt in-amt
                   :out-gross out-gross
                   :out-net out-net
                   :fee-split fee-res
                   :effects []})))))))))

;; =============================================================================
;; Wave 2: Pure Maker Escrow & Atomic Same-Ledger `:bridge/swap` (`BIP-051 §2.3, §3.1`)
;; =============================================================================

(defn- normalize-balance-map
  "Normalizes `[principal asset]` keys to lowercase hex and merge-sums colliding case-variant
   entries (`Axiom seq 2661 L1`) so funds are never silently dropped by last-wins `into {}`."
  [m]
  (reduce-kv
   (fn [acc [p a] v]
     (let [k [(normalize-hex p) (normalize-asset-id a)]
           cur (long (get acc k 0))
           amt (long (or v 0))]
       (assoc acc k (if (safe-add-ok? cur amt) (+ cur amt) max-safe-integer))))
   {}
   (or m {})))

(defn init-fx-ledger
  "Initializes a pure 0-atom FX swap ledger with maker escrow and consumed-quote tracking.
   Note (`Axiom L2`): pre-patch legacy `:consumed-quotes` entries lacking `:consumed-quote-expiries`
   are intentionally retained conservatively until explicitly backfilled."
  ([] (init-fx-ledger {}))
  ([{:keys [balances escrow consumed-quotes consumed-quote-expiries burned]}]
   {:balances (normalize-balance-map balances)
    :escrow (normalize-balance-map escrow)
    :consumed-quotes (or consumed-quotes #{})
    :consumed-quote-expiries (or consumed-quote-expiries {})
    :burned (or burned {})
    :echo-burn-for-mint 0}))

(defn prune-consumed-quotes
  "Purely prunes consumed quote IDs whose `:expiry-epoch < current-epoch` (`Axiom L2`).
   Since expired quotes are already rejected by `current-epoch > expiry-epoch`, pruning them
   is strictly replay-safe and prevents cheap-quote cap exhaustion."
  [ledger {:keys [current-epoch]}]
  (if (or (not (integer? current-epoch)) (< current-epoch 0))
    ledger
    (let [exp-map (or (:consumed-quote-expiries ledger) {})
          expired-ids (into #{}
                            (keep (fn [[qid exp]]
                                    (when (and (integer? exp) (< exp current-epoch))
                                      qid)))
                            exp-map)]
      (if (empty? expired-ids)
        ledger
        (-> ledger
            (update :consumed-quotes #(apply disj (or % #{}) expired-ids))
            (update :consumed-quote-expiries #(apply dissoc (or % {}) expired-ids)))))))

(defn lock-maker-escrow
  "Atomically moves `amount` of `asset-id` from `maker`'s balance into maker bridge escrow."
  [ledger {:keys [maker asset-id amount]}]
  (let [norm-maker (normalize-hex maker)
        norm-asset (normalize-asset-id asset-id)
        bal (long (get-in ledger [:balances [norm-maker norm-asset]] 0))
        esc (long (get-in ledger [:escrow [norm-maker norm-asset]] 0))]
    (cond
      (not (schema/valid-principal? norm-maker))
      {:ok? false :error :fx-invalid-principal}

      (or (not (schema/valid-asset-id? norm-asset)) (= :none norm-asset))
      {:ok? false :error :fx-invalid-asset}

      (or (not (integer? amount)) (< amount 1) (> amount max-safe-integer))
      {:ok? false :error :fx-invalid-amount}

      (< bal amount)
      {:ok? false :error :fx-insufficient-balance :balance bal :required amount}

      (not (safe-add-ok? esc amount))
      {:ok? false :error :fx-balance-overflow}

      :else
      {:ok? true
       :ledger (-> ledger
                   (assoc-in [:balances [norm-maker norm-asset]] (- bal amount))
                   (assoc-in [:escrow [norm-maker norm-asset]] (+ esc amount)))})))

(defn unlock-maker-escrow
  "Atomically returns `amount` of `asset-id` from maker bridge escrow back to `maker`'s balance."
  [ledger {:keys [maker asset-id amount]}]
  (let [norm-maker (normalize-hex maker)
        norm-asset (normalize-asset-id asset-id)
        bal (long (get-in ledger [:balances [norm-maker norm-asset]] 0))
        esc (long (get-in ledger [:escrow [norm-maker norm-asset]] 0))]
    (cond
      (not (schema/valid-principal? norm-maker))
      {:ok? false :error :fx-invalid-principal}

      (or (not (schema/valid-asset-id? norm-asset)) (= :none norm-asset))
      {:ok? false :error :fx-invalid-asset}

      (or (not (integer? amount)) (< amount 1) (> amount max-safe-integer))
      {:ok? false :error :fx-invalid-amount}

      (< esc amount)
      {:ok? false :error :fx-escrow-insufficient :escrow esc :required amount}

      (not (safe-add-ok? bal amount))
      {:ok? false :error :fx-balance-overflow}

      :else
      {:ok? true
       :ledger (-> ledger
                   (assoc-in [:escrow [norm-maker norm-asset]] (- esc amount))
                   (assoc-in [:balances [norm-maker norm-asset]] (+ bal amount)))})))

(defn verify-quote-escrow
  "Verifies that `maker` has enough locked escrow to back `convert(max-amt)` (`BIP-051 §2.3`)."
  [ledger quote]
  (let [norm-maker (normalize-hex (:maker quote))
        norm-out (normalize-asset-id (:asset-out quote))
        conv (convert-amount (:max-amt quote) (:rate-num quote) (:rate-den quote))]
    (if-not (:ok? conv)
      conv
      (let [esc (long (get-in ledger [:escrow [norm-maker norm-out]] 0))
            req (:out-amt conv)]
        (if (< esc req)
          {:ok? false :error :fx-escrow-insufficient :escrow esc :required req}
          {:ok? true :escrow esc :required req})))))

(defn execute-atomic-swap
  "Executes an atomic same-ledger `:bridge/swap` (`BIP-051 §3.1`, `Axiom M1`):
   - Rejects duplicate `quote-id` (`:fx-quote-already-consumed`) and self-swap (`:fx-self-swap-rejected`).
   - Validates signed quote, domain, TTL, conversion, fee split, and slippage via `evaluate-quote`.
   - Enforces locked maker escrow (`:fx-escrow-insufficient`) and taker balance (`:fx-insufficient-taker-balance`).
   - Enforces `<= max-safe-integer` sum guards on every credited account and burned counter.
   - Atomically consumes `quote-id` and settles both legs with exact conservation."
  [ledger quote {:keys [taker in-amt min-out-amt operator subnet-treasury] :or {min-out-amt 1}}
   {:keys [network-uri subnet-id current-epoch generation split-policy max-quote-ttl-epochs]
    :or {generation 1 max-quote-ttl-epochs default-max-quote-ttl-epochs}}]
  (let [ledger (if (and (integer? current-epoch)
                        (>= (count (:consumed-quotes ledger)) default-max-consumed-quotes))
                 (prune-consumed-quotes ledger {:current-epoch current-epoch})
                 ledger)
        norm-taker (normalize-hex taker)
        norm-maker (normalize-hex (:maker quote))
        norm-op (when operator (normalize-hex operator))
        norm-tr (when subnet-treasury (normalize-hex subnet-treasury))
        qid (:quote-id quote)]
    (cond
      (not (schema/valid-principal? norm-taker))
      (fx-fail :fx-invalid-principal generation {:taker taker})

      (= norm-taker norm-maker)
      (fx-fail :fx-self-swap-rejected generation {:maker norm-maker})

      (contains? (:consumed-quotes ledger) qid)
      (fx-fail :fx-quote-already-consumed generation {:quote-id qid})

      (>= (count (:consumed-quotes ledger)) default-max-consumed-quotes)
      (fx-fail :fx-consumed-quotes-cap-exceeded generation {:count (count (:consumed-quotes ledger))})

      :else
      (let [eff-ttl (if (and (integer? max-quote-ttl-epochs) (pos? (long max-quote-ttl-epochs)))
                      (min (long max-quote-ttl-epochs) default-max-quote-ttl-epochs)
                      default-max-quote-ttl-epochs)
            ev (evaluate-quote quote {:in-amt in-amt :min-out-amt min-out-amt}
                               {:network-uri network-uri
                                :subnet-id subnet-id
                                :current-epoch current-epoch
                                :generation generation
                                :split-policy split-policy
                                :max-quote-ttl-epochs eff-ttl})]
        (if-not (:ok? ev)
          ev
          (let [norm-in (normalize-asset-id (:asset-in quote))
                norm-out (normalize-asset-id (:asset-out quote))
                out-gross (:out-gross ev)
                out-net (:out-net ev)
                {:keys [burned operator-credit subnet-credit echo-burn-for-mint]} (:fee-split ev)
                taker-in-bal (long (get-in ledger [:balances [norm-taker norm-in]] 0))
                maker-esc (long (get-in ledger [:escrow [norm-maker norm-out]] 0))
                op-pk (or norm-op norm-maker)
                tr-pk (or norm-tr norm-maker)
                ;; Aggregate all credits per [principal asset] before safe-add check (Axiom L1)
                credit-deltas (reduce (fn [acc [k amt]]
                                        (if (pos? amt)
                                          (update acc k (fnil + 0) amt)
                                          acc))
                                      {}
                                      [[[norm-maker norm-in] in-amt]
                                       [[norm-taker norm-out] out-net]
                                       [[op-pk norm-out] operator-credit]
                                       [[tr-pk norm-out] subnet-credit]])
                credits-safe? (every? (fn [[k total-delta]]
                                        (let [cur (long (get-in ledger [:balances k] 0))]
                                          (safe-add-ok? cur total-delta)))
                                      credit-deltas)
                burned-cur (long (get-in ledger [:burned norm-out] 0))
                echo-burn-cur (long (or (:echo-burn-for-mint ledger) 0))]
            (cond
              (< maker-esc out-gross)
              (fx-fail :fx-escrow-insufficient generation {:escrow maker-esc :required out-gross})

              (< taker-in-bal in-amt)
              (fx-fail :fx-insufficient-taker-balance generation {:balance taker-in-bal :required in-amt})

              (or (not credits-safe?)
                  (not (safe-add-ok? burned-cur burned))
                  (not (safe-add-ok? echo-burn-cur echo-burn-for-mint)))
              (fx-fail :fx-balance-overflow generation {:quote-id qid})

              :else
              (let [base-ledger (-> ledger
                                    (update :consumed-quotes conj qid)
                                    (assoc-in [:consumed-quote-expiries qid] (:expiry-epoch quote))
                                    (assoc-in [:balances [norm-taker norm-in]] (- taker-in-bal in-amt))
                                    (assoc-in [:escrow [norm-maker norm-out]] (- maker-esc out-gross)))
                    ledger' (-> (reduce-kv (fn [l k delta]
                                             (update-in l [:balances k] (fnil + 0) delta))
                                           base-ledger
                                           credit-deltas)
                                (cond-> (pos? burned)
                                  (update-in [:burned norm-out] (fnil + 0) burned))
                                (cond-> (pos? echo-burn-for-mint)
                                  (update :echo-burn-for-mint (fnil + 0) echo-burn-for-mint)))]
                {:ok? true
                 :quote-id qid
                 :in-amt in-amt
                 :out-gross out-gross
                 :out-net out-net
                 :fee-split (:fee-split ev)
                 :ledger ledger'
                 :effects []}))))))))
