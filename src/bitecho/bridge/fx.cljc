(ns bitecho.bridge.fx
  "BIP-051 Wave 1: Pure 0-atom Permissionless Cross-Asset FX Quotes & Overflow-Free
   Integer Conversion (`SC-1`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Rate bounds `[1, 2^26]` guarantee `r * rate-num < 2^52 < Number.MAX_SAFE_INTEGER`
     so JVM `long` and JS `Number` produce bit-identical `floor(in * num / den)` results.
   - Wave 1 quotes are advisory signed offers; Wave 2 enforces maker escrow locking.
   - Domain-separated `[\"bitecho-bridge-fx-quote-v1\" network-uri subnet-id ...]` prevents
     cross-network / cross-subnet quote replay (`Axiom/Prism M1`)."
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

(defn- normalize-hex [s]
  (when (string? s) (str/lower-case (str/trim s))))

(defn- normalize-asset-id
  [asset-id]
  (if (and (vector? asset-id) (= 2 (count asset-id)) (string? (first asset-id)))
    [(str/lower-case (first asset-id)) (second asset-id)]
    asset-id))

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
  "Purely validates a signed `:bridge/quote` (advisory in Wave 1) against requested
   `{:in-amt :min-out-amt}` and QC-verified finalized consensus epoch `:current-epoch`."
  [quote {:keys [in-amt min-out-amt] :or {min-out-amt 1}}
   {:keys [network-uri subnet-id current-epoch generation split-policy]
    :or {generation 1}}]
  (let [{:keys [quote-id maker asset-in asset-out rate-num rate-den
                min-amt max-amt expiry-epoch fee-bps signature]} quote
        norm-in (normalize-asset-id asset-in)
        norm-out (normalize-asset-id asset-out)
        eff-fee-bps (if (nil? fee-bps) 0 fee-bps)]
    (cond
      (or (not (map? quote)) (not= :bridge/quote (:entity/type quote)))
      (fx-fail :fx-invalid-quote generation {})

      (not (schema/non-blank-string? quote-id))
      (fx-fail :fx-invalid-quote generation {:reason :missing-quote-id})

      (or (not= (str (:network-uri quote)) (str network-uri))
          (not= (str (:subnet-id quote)) (str subnet-id)))
      (fx-fail :fx-quote-domain-mismatch generation
               {:expected-network network-uri :expected-subnet subnet-id})

      (or (not (schema/valid-asset-id? asset-in))
          (not (schema/valid-asset-id? asset-out))
          (= :none asset-in)
          (= :none asset-out))
      (fx-fail :fx-invalid-asset generation {:asset-in asset-in :asset-out asset-out})

      (= norm-in norm-out)
      (fx-fail :fx-same-asset-rejected generation {:asset-in norm-in})

      (or (not (integer? eff-fee-bps)) (< eff-fee-bps 0) (> eff-fee-bps max-fee-bps))
      (fx-fail :fx-invalid-fee-bps generation {:fee-bps eff-fee-bps})

      (or (not (integer? min-amt)) (not (integer? max-amt))
          (< min-amt 1) (< max-amt min-amt) (> max-amt max-safe-integer))
      (fx-fail :fx-invalid-quote-bounds generation {:min-amt min-amt :max-amt max-amt})

      (or (not (integer? expiry-epoch)) (not (integer? current-epoch)) (> current-epoch expiry-epoch))
      (fx-fail :fx-quote-expired generation {:current-epoch current-epoch :expiry-epoch expiry-epoch})

      (or (not (string? maker)) (not (string? signature))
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
                (if (and (integer? min-out-amt) (< out-net min-out-amt))
                  (fx-fail :fx-slippage-exceeded generation {:out-net out-net :min-out-amt min-out-amt})
                  {:ok? true
                   :advisory? true
                   :quote-id quote-id
                   :in-amt in-amt
                   :out-gross out-gross
                   :out-net out-net
                   :fee-split fee-res
                   :effects []})))))))))
