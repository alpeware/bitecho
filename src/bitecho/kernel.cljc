(ns bitecho.kernel
  "Pure Sans-IO `.cljc` Mealy State Machine (`(step state events) -> [state' effects]`),
   multi-capability `[op tag-ns]` completion dispatch, deterministic sorted `defobserver`
   fanout, central generation fence, and diagnostic conservation fold.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (`SC-1`).
   - Root state split `{:durable ... :ephemeral ...}` (`SC-4a`).
   - `:dropped == (reduce + 0 (vals :causes))` holds after every `step-one` / `step` (`SC-3`)."
  #?(:cljs (:require-macros [bitecho.kernel]))
  (:require [bitecho.cap.vcs :as vcs]
            [bitecho.crypto :as crypto]
            [bitecho.economy.rollup :as rollup]
            [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as record]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.sync.core :as sync-core]
            [bitecho.util.window :as window]
            [clojure.string :as str]))

;; =============================================================================
;; Bridge FX Helpers (Consolidated from deleted `bitecho.bridge.fx` in BIP-081 W2)
;; =============================================================================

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

(defn- safe-add-ok?
  [cur delta]
  (and (integer? cur) (integer? delta)
       (>= cur 0) (>= delta 0)
       (<= cur (- rollup/max-safe-integer delta))))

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

    (> in-amt rollup/max-safe-integer)
    {:ok? false :error :fx-amount-exceeds-safe-int :in-amt in-amt}

    :else
    (let [q (quot in-amt rate-den)
          r (rem in-amt rate-den)]
      (if (> q (quot rollup/max-safe-integer rate-num))
        {:ok? false :error :fx-amount-exceeds-safe-int :in-amt in-amt :rate-num rate-num :rate-den rate-den}
        (let [a (* q rate-num)
              b (quot (* r rate-num) rate-den)]
          (if (> a (- rollup/max-safe-integer b))
            {:ok? false :error :fx-amount-exceeds-safe-int :in-amt in-amt :rate-num rate-num :rate-den rate-den}
            (let [out (+ a b)]
              (if (< out 1)
                {:ok? false :error :fx-zero-output-rejected :in-amt in-amt :rate-num rate-num :rate-den rate-den}
                {:ok? true :out-amt out}))))))))

(defn compute-fee-split
  "Computes optional paid `:overlay` relay fee (`0 <= fee-bps <= 1000`) and delegates
   fee conservation directly to `bitecho.economy.rollup/split-rollup-charge` (`burn-bps >= 2500`)."
  [gross-amt fee-bps split-policy asset-id]
  (cond
    (or (not (integer? fee-bps)) (< fee-bps 0) (> fee-bps max-fee-bps))
    {:ok? false :error :fx-invalid-fee-bps :fee-bps fee-bps}

    (or (not (integer? gross-amt)) (< gross-amt 1) (> gross-amt rollup/max-safe-integer))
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
        (let [sp (rollup/split-rollup-charge fee-amt (or split-policy rollup/default-split-policy) {:asset-id asset-id})]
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
   (schema/normalize-hex maker)
   (schema/normalize-asset-id asset-in)
   (schema/normalize-asset-id asset-out)
   (long rate-num)
   (long rate-den)
   (long min-amt)
   (long max-amt)
   (long expiry-epoch)
   (schema/long0 fee-bps)])

(defn- fx-fail
  [code generation detail]
  {:ok? false
   :error code
   :effects [(merge {:fx/type :fx/diagnose
                     :code code
                     :phase :fx-quote
                     :generation (schema/long0 generation)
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
        norm-in (schema/normalize-asset-id asset-in)
        norm-out (schema/normalize-asset-id asset-out)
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
          (< min-amt 1) (< max-amt min-amt) (> max-amt rollup/max-safe-integer))
      (fx-fail :fx-invalid-quote-bounds generation {:min-amt min-amt :max-amt max-amt})

      (or (not (integer? current-epoch)) (< current-epoch 0)
          (not (integer? expiry-epoch)) (< expiry-epoch 0)
          (> current-epoch expiry-epoch))
      (fx-fail :fx-quote-expired generation {:current-epoch current-epoch :expiry-epoch expiry-epoch})

      (> (- expiry-epoch current-epoch) eff-max-ttl)
      (fx-fail :fx-quote-ttl-exceeded generation
               {:ttl (- expiry-epoch current-epoch) :max-quote-ttl-epochs eff-max-ttl})

      (or (not (integer? min-out-amt)) (< min-out-amt 1) (> min-out-amt rollup/max-safe-integer))
      (fx-fail :fx-invalid-min-out-amt generation {:min-out-amt min-out-amt})

      (or (not (string? maker)) (not (schema/valid-principal? maker))
          (not (string? signature))
          (not (:ok? (principal/verify (schema/normalize-hex maker) (quote-signing-tuple quote) signature))))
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
     (let [k [(schema/normalize-hex p) (schema/normalize-asset-id a)]
           cur (long (get acc k 0))
           amt (schema/long0 v)]
       (assoc acc k (if (safe-add-ok? cur amt) (+ cur amt) rollup/max-safe-integer))))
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
  (let [norm-maker (schema/normalize-hex maker)
        norm-asset (schema/normalize-asset-id asset-id)
        bal (long (get-in ledger [:balances [norm-maker norm-asset]] 0))
        esc (long (get-in ledger [:escrow [norm-maker norm-asset]] 0))]
    (cond
      (not (schema/valid-principal? norm-maker))
      {:ok? false :error :fx-invalid-principal}

      (or (not (schema/valid-asset-id? norm-asset)) (= :none norm-asset))
      {:ok? false :error :fx-invalid-asset}

      (or (not (integer? amount)) (< amount 1) (> amount rollup/max-safe-integer))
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
  (let [norm-maker (schema/normalize-hex maker)
        norm-asset (schema/normalize-asset-id asset-id)
        bal (long (get-in ledger [:balances [norm-maker norm-asset]] 0))
        esc (long (get-in ledger [:escrow [norm-maker norm-asset]] 0))]
    (cond
      (not (schema/valid-principal? norm-maker))
      {:ok? false :error :fx-invalid-principal}

      (or (not (schema/valid-asset-id? norm-asset)) (= :none norm-asset))
      {:ok? false :error :fx-invalid-asset}

      (or (not (integer? amount)) (< amount 1) (> amount rollup/max-safe-integer))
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
        norm-taker (schema/normalize-hex taker)
        norm-maker (schema/normalize-hex (:maker quote))
        norm-op (when operator (schema/normalize-hex operator))
        norm-tr (when subnet-treasury (schema/normalize-hex subnet-treasury))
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
          (let [norm-in (schema/normalize-asset-id (:asset-in quote))
                norm-out (schema/normalize-asset-id (:asset-out quote))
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
                echo-burn-cur (schema/long0 (:echo-burn-for-mint ledger))]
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

(def async-completion-ops
  "Async shell completion ops that MUST carry an explicit `:generation` (`SC-3`)."
  #{:crypto/done :crypto/failed :persist/saved :persist/failed :stream/frame-rx})

(defn init-kernel-state
  "Returns a clean `{:durable ... :ephemeral ... :diagnostics ...}` kernel root state."
  ([]
   (init-kernel-state {}))
  ([durable-init]
   (let [d0 (if (map? durable-init) durable-init {})
         d1 (-> (if (contains? d0 :records) d0 (assoc d0 :records (record/init-record-table)))
                (cond-> (not (contains? d0 :cells)) (assoc :cells {})))]
     {:config d0
      :durable d1
      :ephemeral {:generations {}
                  :kernel/generations {}
                  :entity-db nil
                  :conns {}
                  :pending-sends []
                  :crypto-pending {}
                  :crypto-results {}}
      :diagnostics {:dropped 0
                    :causes {}
                    :info {}}})))

(defn kernel-root?
  "Returns true iff `x` is a canonical `{:durable ... :ephemeral ...}` kernel root map."
  [x]
  (boolean (and (map? x) (map? (:durable x)) (map? (:ephemeral x)))))

(defn light-state
  "Projects the light-node durable slice `[:durable :light]` from a kernel root,
   or returns a legacy flat light-state map with any nested `:kernel` stripped."
  [x]
  (cond
    (kernel-root? x) (or (get-in x [:durable :light]) {})
    (map? x) (dissoc x :kernel)
    :else {}))

(defn with-light-state
  "Mounts `light-st` cleanly at `[:durable :light]` of `root` without any nested `:kernel` key."
  [root light-st]
  (let [r0 (if (kernel-root? root) root (init-kernel-state))
        l0 (if (map? light-st) (dissoc light-st :kernel) {})]
    (assoc-in r0 [:durable :light] l0)))

(defn chain-state
  "Projects the validator durable slice `[:durable :chain]` from a kernel root,
   or returns a legacy flat chain-state map unchanged (backward-compatible snapshot load)."
  [x]
  (if (and (kernel-root? x) (contains? (:durable x) :chain))
    (get-in x [:durable :chain])
    x))

(defn with-chain-state
  "Mounts `chain-st` cleanly at `[:durable :chain]` of `root`."
  [root chain-st]
  (let [r0 (if (kernel-root? root) root (init-kernel-state))]
    (assoc-in r0 [:durable :chain] chain-st)))

(defn fold-diagnostics
  "Folds `:fx/diagnose` effects into `[:diagnostics]` preserving strict conservation:
   `:dropped == (reduce + 0 (vals :causes))`. Info-severity diagnostics (`:severity :info`)
   increment `[:diagnostics :info code]` without incrementing `:dropped`.
   When a positive timestamp is available (`:now-ms` on effect, `now-ms` arg, or state),
   also updates the bounded 5-minute `:recent-drop-timestamps` sliding window."
  ([state effects]
   (fold-diagnostics state effects nil))
  ([state effects now-ms]
   (let [fallback-now (or now-ms
                          (:now-ms state)
                          (get-in state [:ephemeral :now-ms])
                          (get-in state [:durable :light :now-ms]))
         next-state
         (reduce
          (fn [st fx]
            (if (= :fx/diagnose (:fx/type fx))
              (let [code (or (:code fx) :unknown-diagnostic)]
                (if (= :info (:severity fx))
                  (update-in st [:diagnostics :info code] schema/inc0)
                  (let [ts (or (:now-ms fx) fallback-now)]
                    (update st :diagnostics
                            (fn [d]
                              (let [d0 (or d {:dropped 0 :causes {} :info {}})
                                    d1 (-> d0
                                           (update :dropped schema/inc0)
                                           (update-in [:causes code] schema/inc0))]
                                (if (and (number? ts) (pos? (long ts)))
                                  (update d1 :recent-drop-timestamps window/record-windowed-drop (long ts))
                                  d1)))))))
              st))
          state
          effects)]
     [next-state (vec effects)])))

(defmulti apply-verb
  "Pure transition: `(apply-verb state conformed-event) -> [state' effects]`."
  (fn [_state event] (:op event)))

(defmethod apply-verb :default
  [state event]
  [state [{:fx/type :fx/diagnose
           :code :unknown-protocol-verb
           :event-op (:op event)}]])

(defmethod apply-verb :node/status
  [state _event]
  [state [{:fx/type :fx/emit
           :op :reply
           :channel :reply
           :payload {:durable-keys (vec (sort (keys (:durable state))))
                     :diagnostics (:diagnostics state)}}]])

(defmethod apply-verb :storage/get
  [state event]
  (let [rt (get-in state [:durable :records])
        sub (:subnet-uri event)
        path (:path event)
        cid (:cid event)
        ptr (when (and rt sub path) (get-in rt [:records [sub path]]))
        cid-matches-ptr? (or (nil? cid) (nil? ptr) (= cid (:cid ptr)))
        lookup-cid (when cid-matches-ptr? (or cid (:cid ptr)))
        blob (when lookup-cid (get-in state [:durable :blobs lookup-cid]))]
    (if (and blob cid-matches-ptr?)
      [state [{:fx/type :fx/emit
               :op :reply
               :channel :reply
               :payload {:cid (:cid blob)
                         :pointer ptr
                         :size-bytes (:size-bytes blob)}}]]
      [state [{:fx/type :fx/cas
               :op :get
               :cid (or cid (:cid ptr))
               :subnet-uri sub
               :path path}]])))

(defn seed-subnet-policies
  "Pure helper (`BIP-059 S3-D4`) seeding verified durable subnet policies into `[:durable :subnet-policies]`."
  [state policies-map]
  (if (map? policies-map)
    (update-in state [:durable :subnet-policies] (fnil merge {}) policies-map)
    state))

(defn- privileged-system-path?
  [path]
  (let [p (str path)]
    (boolean
     (or (= p "subnet/policy")
         (= p "web/app/release")
         (str/starts-with? p "dir/")
         (str/starts-with? p "config/")
         (str/starts-with? p "root/")))))

(defmethod apply-verb :storage/put
  [state event]
  (if (and (:subnet-uri event) (:path event) (:bytes event))
    (let [sub (:subnet-uri event)
          path (:path event)
          bs (:bytes event)
          ptr (:pointer event)
          actual-cid (crypto/sha256-hex bs)
          policy (get-in state [:durable :subnet-policies sub])
          allow-pin-only? (true? (get-in state [:durable :allow-replication-pin-only?]))
          cur-ep (or (get-in state [:durable :current-epoch])
                     (get-in state [:durable :consensus :finalized-epoch]))
          req-pqc? (get-in state [:durable :require-pqc-identity?])
          fail-put (fn [code extra]
                     [state [(merge {:fx/type :fx/diagnose
                                     :code code
                                     :event-op :storage/put
                                     :subnet-uri sub
                                     :path path}
                                    extra)]])]
      (cond
        (not (map? ptr))
        (fail-put :storage-put-unsigned {})

        (and (not (map? policy))
             (or (not allow-pin-only?)
                 (privileged-system-path? path)))
        (fail-put :missing-subnet-policy {})

        (or (and (some? (:seq event)) (not (schema/safe-long-int? (:seq event))))
            (and (some? (:leader-term event)) (not (schema/safe-long-int? (:leader-term event))))
            (not (schema/safe-long-int? (:pointer/seq ptr)))
            (and (some? (:pointer/leader-term ptr))
                 (not (schema/safe-long-int? (:pointer/leader-term ptr)))))
        (fail-put :malformed-pointer {})

        (or (not= (:pointer/subnet ptr) sub)
            (not= (:pointer/path ptr) path)
            (not= (:pointer/target ptr) actual-cid)
            (and (some? (:cid event)) (not= (:cid event) actual-cid))
            (and (some? (:seq event)) (not= (long (:seq event)) (long (:pointer/seq ptr))))
            (and (some? (:leader-term event))
                 (not= (long (:leader-term event)) (schema/long0 (:pointer/leader-term ptr))))
            (let [ptr-mode (or (:pointer/mode ptr) :full)
                  ev-mode (:mode event)]
              (or (and (= :delta ptr-mode) (some? ev-mode) (not= :delta ev-mode))
                  (and (not= :delta ptr-mode) (= :delta ev-mode))
                  (and (= :delta ptr-mode) (some? (:prev-cid event))
                       (not= (:prev-cid event) (:pointer/prev-cid ptr))))))
        (fail-put :storage-put-pointer-mismatch {:expected-cid actual-cid
                                                 :pointer-target (:pointer/target ptr)})

        :else
        (let [chk (data/validate-chunk actual-cid bs)
              v-ctx (cond-> (if (map? policy)
                              (assoc policy :subnet sub)
                              {:subnet sub :replication-pin-only? true})
                      (some? cur-ep) (assoc :current-epoch cur-ep)
                      (some? req-pqc?) (assoc :require-pqc-identity? req-pqc?))
              vres (when (:ok? chk) (record/verify-pointer ptr v-ctx))]
          (cond
            (not (:ok? chk))
            (fail-put (:error chk) {})

            (not (:ok? vres))
            (fail-put (or (:error vres) :storage-put-invalid-signature)
                      {:verify-error (:error vres)})

            :else
            (let [durable-ret (or (:retention-policy policy) :retention/latest)
                  rt0 (record/mount-record-table state {:retention-policy durable-ret})
                  ext-pins (get-in state [:durable :external-pinned-cids])
                  signed-ptr (:pointer vres)
                  eff-mode (if (= :delta (:pointer/mode signed-ptr))
                             :delta
                             (or (:mode event) :full))
                  eff-prev-cid (if (= :delta eff-mode)
                                 (:pointer/prev-cid signed-ptr)
                                 (:prev-cid event))
                  sz (:size-bytes chk)
                  rec-res (record/apply-record
                           rt0
                           (cond-> {:subnet sub
                                    :path path
                                    :target actual-cid
                                    :cid actual-cid
                                    :prev-cid eff-prev-cid
                                    :mode eff-mode
                                    :leader-term (schema/long0 (:pointer/leader-term signed-ptr))
                                    :seq (:pointer/seq signed-ptr)
                                    :size-bytes sz
                                    :authority (:pointer/authority signed-ptr)}
                             (:pointer/anchor-cid signed-ptr) (assoc :anchor-cid (:pointer/anchor-cid signed-ptr))
                             (:pointer/chain-depth signed-ptr) (assoc :chain-depth (:pointer/chain-depth signed-ptr)))
                           (cond-> {:retention-policy durable-ret
                                    :strict-delta? (boolean (or (:pointer/anchor-cid signed-ptr) (:pointer/chain-depth signed-ptr)))}
                             (:principal-type vres) (assoc :principal-type (:principal-type vres))
                             (some? cur-ep) (assoc :current-epoch cur-ep)))]
              (cond
                (not (:ok? rec-res))
                [state (schema/normalize-effects (:effects rec-res))]

                (:idempotent? rec-res)
                [state []]

                :else
                (let [rt1 (:table rec-res)
                      pinned (record/pinned-cids rt1 {:external-pinned-cids ext-pins
                                                      :current-epoch cur-ep})
                      blobs' (-> (or (get-in state [:durable :blobs]) {})
                                 (assoc actual-cid {:cid actual-cid :bytes bs :size-bytes sz})
                                 (select-keys pinned))
                      base-fx [{:fx/type :fx/cas :op :put :cid actual-cid :size-bytes sz}
                               {:fx/type :fx/persist :op :async :kind :pointer :subnet sub :path path :cid actual-cid}]]
                  [(-> state
                       (assoc-in [:durable :records] rt1)
                       (assoc-in [:durable :pinned-cids] pinned)
                       (assoc-in [:durable :blobs] blobs'))
                   (into base-fx (schema/normalize-effects (:effects rec-res)))])))))))
    (let [chk (data/validate-chunk (:cid event) (:bytes event))]
      (if (:ok? chk)
        [state [{:fx/type :fx/cas
                 :op :put
                 :cid (:cid chk)
                 :bytes (:bytes event)}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error chk)
                 :event-op :storage/put
                 :cid (:cid event)}]]))))

(defmethod apply-verb :storage/list
  [state event]
  (let [rt (get-in state [:durable :records])
        sub (:subnet-uri event)
        prefix (:prefix event)
        ptrs (->> (:records rt)
                  (filter (fn [[[s p] _]]
                            (and (or (nil? sub) (= s sub))
                                 (or (nil? prefix) (str/starts-with? (str p) (str prefix))))))
                  (mapv (fn [[[s p] entry]] (assoc entry :subnet s :path p))))]
    [state [{:fx/type :fx/emit
             :op :reply
             :channel :reply
             :payload {:pointers ptrs
                       :pinned-count (count (get-in state [:durable :pinned-cids]))}}]]))

(defmethod apply-verb :stream/open
  [state event]
  [state [{:fx/type :fx/stream
           :op :open
           :genesis-cid (:genesis-cid event)
           :stream-id (:stream-id event)
           :transport (:transport event)}]])

(defmethod apply-verb :stream/send
  [state event]
  [state [{:fx/type :fx/send
           :op :envelope
           :stream-id (:stream-id event)
           :topic (:topic event)
           :payload (:payload event)}]])

(defmethod apply-verb :stream/close
  [state event]
  [state [{:fx/type :fx/stream
           :op :close
           :genesis-cid (:genesis-cid event)
           :stream-id (:stream-id event)}]])

(defmethod apply-verb :cap/invoke
  [state event]
  [state [{:fx/type :fx/emit
           :op :event
           :topic :stdout
           :event {:type :cap/invoked
                   :cap-id (:cap-id event)
                   :target (:target event)}}]])

(defmethod apply-verb :persist/save
  [state event]
  (let [payload (:payload event)
        bad-keys (schema/find-forbidden-persist-keys payload)]
    (if (seq bad-keys)
      [state [{:fx/type :fx/diagnose
               :code :secret-persist-rejected
               :forbidden-keys bad-keys}]]
      (let [durable-data (if (contains? payload :durable) (:durable payload) payload)]
        [(assoc state :durable durable-data)
         [{:fx/type :fx/persist
           :op :barrier
           :seq (or (:seq event) 0)
           :durable durable-data}]]))))

(def ^:private supported-crypto-sign-ops
  #{:sign :agree :prf :sign-and-emit :sign-envelope-v2 :sign-ed25519 :sign-mldsa65})

(def ^:const max-crypto-pending
  "BIP-061 Wave 4A (`Lumen 1023` L1 / `Vector 2295` L1): Hard upper bound on
   in-flight `[:ephemeral :crypto-pending]` entries to prevent unbounded memory growth."
  256)

(defn current-generation
  "BIP-061 Wave 4A (`Lumen 1020` L2): Returns the maximum generation recorded in
   `[:ephemeral :kernel/generations]` (falling back to legacy
   `[:kernel :ephemeral :kernel/generations]` if present), or `1` when empty."
  [st]
  (let [gens (or (not-empty (get-in st [:ephemeral :kernel/generations]))
                 (get-in st [:kernel :ephemeral :kernel/generations]))]
    (reduce max 1 (vals gens))))

(defmethod apply-verb :crypto/sign
  [state event]
  (let [req-id (:req-id event)
        crypto-op (:crypto-op event)
        scope (or (:scope event) :crypto)
        pending (get-in state [:ephemeral :crypto-pending])
        cur-gen (schema/long0 (get-in state [:ephemeral :kernel/generations [(:genesis-cid event) scope]]))
        eff-gen (if (integer? (:generation event)) (long (:generation event)) (max 1 cur-gen))]
    (cond
      (contains? #{:wire :rpc :mcp} (:ingress event))
      [state [{:fx/type :fx/diagnose
               :code :crypto-sign-untrusted-ingress
               :event-op :crypto/sign
               :ingress (:ingress event)}]]

      (not (contains? supported-crypto-sign-ops crypto-op))
      [state [{:fx/type :fx/diagnose
               :code :crypto-unsupported-op
               :req-id req-id
               :crypto-op crypto-op}]]

      (contains? pending req-id)
      [state [{:fx/type :fx/diagnose
               :code :crypto-duplicate-req-id
               :req-id req-id}]]

      (>= (count pending) max-crypto-pending)
      [state [{:fx/type :fx/diagnose
               :code :crypto-pending-overflow
               :req-id req-id
               :limit max-crypto-pending}]]

      :else
      (let [entry (cond-> {:req-id req-id
                           :generation eff-gen
                           :scope scope
                           :crypto-op crypto-op}
                    (:alg event) (assoc :alg (:alg event))
                    (:envelope event) (assoc :envelope (:envelope event))
                    (:event event) (assoc :event (:event event))
                    (:on-done event) (assoc :on-done (:on-done event)))
            fx-item (cond-> {:fx/type :fx/crypto
                             :op crypto-op
                             :req-id req-id
                             :genesis-cid (:genesis-cid event)
                             :scope scope
                             :generation eff-gen}
                      (:envelope event) (assoc :envelope (:envelope event))
                      (:event event) (assoc :event (:event event))
                      (:payload event) (assoc :payload (:payload event))
                      (:alg event) (assoc :alg (:alg event))
                      (:opts event) (assoc :opts (:opts event)))]
        [(assoc-in state [:ephemeral :crypto-pending req-id] entry)
         [fx-item]]))))

(defmethod apply-verb :crypto/done
  [state event]
  (let [req-id (:req-id event)
        pending (get-in state [:ephemeral :crypto-pending req-id])
        ev-gen (long (:generation event))]
    (cond
      (nil? pending)
      [state [{:fx/type :fx/diagnose
               :code :crypto-unknown-req-id
               :req-id req-id}]]

      (< ev-gen (long (:generation pending 0)))
      [state [{:fx/type :fx/diagnose
               :code :stale-generation-ignored
               :req-id req-id
               :ev-gen ev-gen
               :cur-gen (long (:generation pending 0))}]]

      :else
      (let [res-map (cond-> (if (map? (:result event)) (:result event) {})
                      (:signed-envelope event) (assoc :signed-envelope (:signed-envelope event))
                      (:signature event) (assoc :signature (:signature event)))
            signed-env (:signed-envelope res-map)
            next-st (-> state
                        (update-in [:ephemeral :crypto-pending] dissoc req-id)
                        (assoc-in [:ephemeral :crypto-results req-id] res-map))
            fx (cond-> []
                 (map? signed-env)
                 (conj {:fx/type :fx/send
                        :op :envelope
                        :req-id req-id
                        :envelope signed-env})
                 true
                 (conj {:fx/type :fx/emit
                        :op :event
                        :topic :stdout
                        :event {:type :crypto/done
                                :req-id req-id}}))]
        [next-st fx]))))

(defmethod apply-verb :crypto/failed
  [state event]
  (let [req-id (:req-id event)
        pending (get-in state [:ephemeral :crypto-pending req-id])
        ev-gen (long (:generation event))
        reason (or (:reason event) (:error event) :crypto-sign-failed)]
    (cond
      (nil? pending)
      [state [{:fx/type :fx/diagnose
               :code :crypto-unknown-req-id
               :req-id req-id}]]

      (< ev-gen (long (:generation pending 0)))
      [state [{:fx/type :fx/diagnose
               :code :stale-generation-ignored
               :req-id req-id
               :ev-gen ev-gen
               :cur-gen (long (:generation pending 0))}]]

      :else
      [(update-in state [:ephemeral :crypto-pending] dissoc req-id)
       [(cond-> {:fx/type :fx/diagnose
                 :code :crypto-sign-failed
                 :reason reason
                 :req-id req-id
                 :error reason}
          (some? (:detail event)) (assoc :detail (:detail event)))]])))

(defn bridge-principal-authorized?
  "Enforces authenticated principal binding (`Axiom M1`) whenever `:authenticated-principal`
   is stamped on the event or `[:durable :bridge/config :require-authenticated-principal?]` is true."
  [state event expected-principal]
  (let [cfg (get-in state [:durable :bridge/config])
        require-auth? (boolean (:require-authenticated-principal? cfg))
        auth-pk (:authenticated-principal event)]
    (cond
      (some? auth-pk)
      (or (principal/principal-equal? auth-pk expected-principal)
          (= (some-> auth-pk str/trim str/lower-case)
             (some-> expected-principal str/trim str/lower-case)))
      require-auth? false
      :else true)))

(defn- apply-bridge-escrow
  [state event op-fn ok-ev-type]
  (if-not (bridge-principal-authorized? state event (:maker event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :event-op (:op event)}]]
    (let [fx-ledger (or (get-in state [:durable :bridge/fx]) (init-fx-ledger))
          res (op-fn fx-ledger event)]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/fx] (:ledger res))
         [{:fx/type :fx/emit
           :op :event
           :topic :stdout
           :event {:type ok-ev-type
                   :maker (:maker event)
                   :asset-id (:asset-id event)
                   :amount (:amount event)}}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod apply-verb :bridge/escrow-lock
  [state event]
  (apply-bridge-escrow state event lock-maker-escrow :bridge/escrow-locked))

(defmethod apply-verb :bridge/escrow-unlock
  [state event]
  (apply-bridge-escrow state event unlock-maker-escrow :bridge/escrow-unlocked))

(defmethod apply-verb :bridge/swap
  [state event]
  (if-not (bridge-principal-authorized? state event (:taker event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :event-op :bridge/swap}]]
    (let [cfg (get-in state [:durable :bridge/config])
          fx-ledger (or (get-in state [:durable :bridge/fx]) (init-fx-ledger))
          ;; Authoritative state/config fields override event-supplied trust fields (Axiom M1)
          eff-epoch (if (integer? (:current-epoch cfg)) (:current-epoch cfg) (:current-epoch event))
          eff-net (or (:network-uri cfg) (:network-uri event))
          eff-sub (or (:subnet-id cfg) (:subnet-id event))
          eff-policy (or (:split-policy cfg) (:split-policy event))
          eff-op (or (:operator cfg) (:operator event))
          eff-tr (or (:subnet-treasury cfg) (:subnet-treasury event))
          eff-ttl (if (integer? (:max-quote-ttl-epochs cfg))
                    (min (long (:max-quote-ttl-epochs cfg)) default-max-quote-ttl-epochs)
                    default-max-quote-ttl-epochs)
          res (execute-atomic-swap
               fx-ledger
               (:quote event)
               {:taker (:taker event)
                :in-amt (:in-amt event)
                :min-out-amt (or (:min-out-amt event) 1)
                :operator eff-op
                :subnet-treasury eff-tr}
               {:network-uri eff-net
                :subnet-id eff-sub
                :current-epoch eff-epoch
                :generation (or (:generation event) 1)
                :split-policy eff-policy
                :max-quote-ttl-epochs eff-ttl})]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/fx] (:ledger res))
         [{:fx/type :fx/emit
           :op :event
           :topic :stdout
           :event {:type :bridge/swapped
                   :quote-id (:quote-id res)
                   :in-amt (:in-amt res)
                   :out-gross (:out-gross res)
                   :out-net (:out-net res)}}]]
        [state (if (seq (:effects res))
                 (:effects res)
                 [{:fx/type :fx/diagnose
                   :code (:error res)
                   :detail (dissoc res :ok? :error)}])]))))

(defn- apply-hub-exec
  [state event mount-fn diag-code]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code diag-code
             :event-op (:op event)
             :action (:action event)
             :ingress (:ingress event)}]]
    (mount-fn state event)))

(defmethod apply-verb :hub.storage/exec
  [state event]
  (apply-hub-exec state event hub-storage/mount-storage-hub :hub-storage-untrusted-ingress))

(defmethod apply-verb :hub.economy/exec
  [state event]
  (apply-hub-exec state event hub-econ/mount-economy-hub :hub-economy-untrusted-ingress))

(defmethod apply-verb :hub.msg/exec
  [state event]
  (apply-hub-exec state event hub-msg/mount-messaging-hub :hub-msg-untrusted-ingress))

(defmethod apply-verb :hub.sync/exec
  [state event]
  (apply-hub-exec state event hub-sync/mount-sync-hub :hub-sync-untrusted-ingress))

(defmethod apply-verb :hub.identity/exec
  [state event]
  (apply-hub-exec state event hub-identity/mount-identity-hub :hub-identity-untrusted-ingress))

(defmethod apply-verb :hub.airgap/exec
  [state event]
  (apply-hub-exec state event hub-airgap/mount-airgap-hub :hub-airgap-untrusted-ingress))

(defmethod apply-verb :hub.session/exec
  [state event]
  (apply-hub-exec state event hub-session/mount-session-hub :hub-session-untrusted-ingress))

(defmethod apply-verb :hub.ops/exec
  [state event]
  (apply-hub-exec state event hub-ops/mount-ops-hub :hub-ops-untrusted-ingress))

(defmethod apply-verb :hub.storage/seed-policies
  [state event]
  (if (not= :boot (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :unauthorized-policy-seed
             :event-op :hub.storage/seed-policies
             :ingress (:ingress event)}]]
    (let [from-src (when (map? (:source-state event))
                     (hub-storage/seed-kernel-policies-from-state (:source-state event)))
          merged (merge (or from-src {}) (when (map? (:policies event)) (:policies event)))]
      (if (seq merged)
        [(seed-subnet-policies state merged)
         [{:fx/type :fx/emit
           :channel :reply
           :op :reply
           :payload {:ok? true :seeded-subnets (vec (sort (keys merged)))}}]]
        [state [{:fx/type :fx/diagnose
                 :code :empty-subnet-policies-seed
                 :event-op :hub.storage/seed-policies}]]))))

(def ^:private light-command-hub-routes
  "BIP-060 Wave 4B: Single-source direct hub routes derived from `schema/cli-verb-catalog`."
  (into {} (keep (fn [[v e]] (when-let [r (:hub-route e)] [v r])) schema/cli-verb-catalog)))

(def ^:const zero-genesis-cid
  "Fallback 64-hex genesis CID when a state map has not yet bound `:genesis-anchor-cid`."
  "0000000000000000000000000000000000000000000000000000000000000000")

(def ^:private hub-ns->mount
  "Slice P1-A: Direct mapping from hub action namespace to the 8 mounted native `[s fx]` hub reducers."
  {"hub.storage"  [:hub/storage   hub-storage/mount-storage-hub]
   "hub.economy"  [:hub/economy   hub-econ/mount-economy-hub]
   "hub.msg"      [:hub/messaging hub-msg/mount-messaging-hub]
   "hub.sync"     [:hub/sync      hub-sync/mount-sync-hub]
   "hub.identity" [:hub/identity  hub-identity/mount-identity-hub]
   "hub.ops"      [:hub/ops       hub-ops/mount-ops-hub]
   "hub.session"  [:hub/session   hub-session/mount-session-hub]
   "hub.airgap"   [:hub/airgap    hub-airgap/mount-airgap-hub]})

(defn- dispatch-mounted-hub-light-command
  "Routes `:light/command` directly through the 8 mounted native `[s fx]` hub reducers
   with zero special-case bypasses, zero lift/unlift roundtrips, and zero private key bytes
   (BIP-081 W3 / CC-7: deferred `:fx/crypto` only)."
  [action light-st cmd-map sub-id opts now-ms]
  (let [hub-ns (namespace action)
        cmd-with-ts (if (and (integer? now-ms) (map? cmd-map)
                             (nil? (get cmd-map "now_ms")) (nil? (:now-ms cmd-map)))
                      (assoc cmd-map :now-ms (long now-ms))
                      cmd-map)
        omit-ts? (or (#{"hub.session" "hub.airgap"} hub-ns)
                     (#{:hub.storage/exec-capability-list :hub.msg/exec-broadcast} action))
        eff-opts (cond-> (assoc (if (map? opts) opts {}) :defer-crypto? true)
                   (and (not omit-ts?) (integer? now-ms)) (assoc :now-ms (long now-ms)))
        sub (or sub-id (:subnet-id light-st))
        [slice-k mount-fn] (get hub-ns->mount hub-ns)
        hub-action (if (#{"hub.economy" "hub.session"} hub-ns) (keyword (name action)) action)
        hub-opts (if (= "hub.msg" hub-ns)
                   (merge {:retransmit-fn hub-session/retransmit-unacked-outbox} eff-opts)
                   eff-opts)
        hub-sub (if (= "hub.airgap" hub-ns) (or sub "global") sub)
        hub-ev (cond-> {:action hub-action
                        :cmd (if omit-ts? cmd-map cmd-with-ts)
                        :opts hub-opts}
                 (some? hub-sub) (assoc :subnet-id hub-sub)
                 (and (not omit-ts?) (integer? now-ms)) (assoc :now-ms (long now-ms)))
        [mounted-st hub-fx] (mount-fn {:durable {slice-k light-st}} hub-ev)]
    [(get-in mounted-st [:durable slice-k]) hub-fx]))

(defmethod apply-verb :light/command
  [state event]
  (let [cmd-map (or (:cmd-map event) {})
        cmd-name (schema/kget cmd-map "cmd" :cmd)]
    (if (contains? #{:wire :rpc :mcp} (:ingress event))
      [state [{:fx/type :fx/diagnose
               :code :light-command-untrusted-ingress
               :event-op :light/command
               :cmd cmd-name
               :ingress (:ingress event)}]]
      (let [light-st (or (get-in state [:durable :light]) (:light-state event) {})
            route (get light-command-hub-routes cmd-name)
            eff-opts (let [o (if (map? (:opts event)) (:opts event) {})]
                       (assoc o
                              :defer-crypto? true
                              :runtime-ctx (assoc (if (map? (:runtime-ctx o)) (:runtime-ctx o) {})
                                                  :kernel-diagnostics (:diagnostics state))))
            [raw-light-st raw-hub-fx]
            (if (some? route)
              (dispatch-mounted-hub-light-command
               route light-st cmd-map
               (:subnet-id event) eff-opts (:now-ms event))
              [(schema/record-diag light-st :protocol-mismatch)
               [(hub-common/reply-fx {"ok" false "error" "unknown-command" "failure_type" "protocol-mismatch" "cmd" cmd-name})
                {:fx/type :fx/diagnose :code :protocol-mismatch :reason :protocol-mismatch :cmd cmd-name}]])
            new-light-st (dissoc (or raw-light-st light-st) :kernel)
            safe-hub-fx (hub-common/strip-secret-keys (vec (or raw-hub-fx [])))
            safe-resp (hub-common/fx-reply safe-hub-fx)
            safe-envs (hub-common/fx-envelopes safe-hub-fx)
            forwarded-fx (filterv #(not (and (= :fx/emit (:fx/type %)) (= :reply (:channel %)))) safe-hub-fx)
            eff-gen (schema/long0 (:generation event) 1)
            [state-with-pending deferred-crypto-fx]
            (reduce-kv
             (fn [[st acc-fx] idx env]
               (if (and (map? env) (map? (:event env)) (or (map? (:crypto-effect env)) (not= 2 (:v env))))
                 (let [rid (str "crypto-" eff-gen "-" idx "-" (name (or (:type (:event env)) :env)))
                       pending (get-in st [:ephemeral :crypto-pending])]
                   (if (and (not (contains? pending rid))
                            (>= (count pending) max-crypto-pending))
                     [st (conj acc-fx {:fx/type :fx/diagnose
                                       :code :crypto-pending-overflow
                                       :req-id rid
                                       :limit max-crypto-pending})]
                     (let [entry {:req-id rid
                                  :generation eff-gen
                                  :scope :crypto
                                  :crypto-op :sign
                                  :mode :envelope-v2
                                  :event (:event env)
                                  :on-done {:action :send}}
                           cfx {:fx/type :fx/crypto
                                :op :sign
                                :mode :envelope-v2
                                :req-id rid
                                :genesis-cid (:genesis-cid event)
                                :scope :crypto
                                :generation eff-gen
                                :event (:event env)
                                :opts (select-keys eff-opts [:net :network-uri :subnet-id :allow-v0?])}]
                       [(assoc-in st [:ephemeral :crypto-pending rid] entry)
                        (conj acc-fx cfx)])))
                 [st acc-fx]))
             [state []]
             safe-envs)
            reply-fx {:fx/type :fx/emit
                      :channel :reply
                      :topic :reply
                      :op :reply
                      :payload safe-resp}]
        [(assoc-in state-with-pending [:durable :light] new-light-st)
         (into [reply-fx] (concat forwarded-fx deferred-crypto-fx))]))))

;; ---------------------------------------------------------------------------
;; BIP-061 Wave 1: Unified Single-Authority `:conn/*` Kernel Verbs
;; ---------------------------------------------------------------------------

(defn- init-conn-entry
  []
  {:phase :idle
   :generation 0
   :transport nil
   :target nil
   :last-error nil
   :shutdown? false
   :ignored-stale 0
   :dial-failures 0
   :close-count 0
   :dropped 0})

(defn- conn-stale-or-missing-gen
  [state peer-id entry event]
  (let [cur-gen (long (:generation entry 0))
        ev-gen (:generation event)
        op (:op event)]
    (cond
      (not (integer? ev-gen))
      [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped schema/inc0))
       [{:fx/type :fx/diagnose
         :code :conn-missing-generation
         :op op
         :peer-id peer-id
         :cur-gen cur-gen}]]

      (or (zero? cur-gen) (not= (long ev-gen) cur-gen))
      [(assoc-in state [:ephemeral :conns peer-id]
                 (-> entry
                     (update :ignored-stale schema/inc0)
                     (update :dropped schema/inc0)))
       [{:fx/type :fx/diagnose
         :code :conn-stale-generation-ignored
         :op op
         :peer-id peer-id
         :ev-gen (long ev-gen)
         :cur-gen cur-gen}]]

      :else nil)))

(defn- apply-conn-dial
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))
        cur-gen (long (:generation entry 0))]
    (if (:shutdown? entry)
      [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped schema/inc0))
       [{:fx/type :fx/diagnose
         :code :conn-dial-after-shutdown
         :op (:op event)
         :peer-id peer-id
         :cur-gen cur-gen}]]
      (let [next-gen (max (inc cur-gen) (schema/long0 (:generation event)))
            transport (or (:transport event) (:transport entry))
            target (or (:target event) (:target entry))
            next-entry (assoc entry
                              :phase :dialing
                              :generation next-gen
                              :transport transport
                              :target target
                              :last-error nil)
            fx (cond-> []
                 (#{:dialing :open} (:phase entry))
                 (conj {:fx/type :fx/stream
                        :op :close
                        :stream-id peer-id
                        :generation cur-gen
                        :reason :superseded})
                 true
                 (conj {:fx/type :fx/stream
                        :op :open
                        :stream-id peer-id
                        :generation next-gen
                        :transport transport
                        :target target}))]
        [(assoc-in state [:ephemeral :conns peer-id] next-entry) fx]))))

(defmethod apply-verb :conn/dial
  [state event]
  (apply-conn-dial state event))

(defmethod apply-verb :conn/reconnect
  [state event]
  (apply-conn-dial state event))

(defmethod apply-verb :conn/open
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))]
    (or (conn-stale-or-missing-gen state peer-id entry event)
        (if (= :dialing (:phase entry))
          (let [next-entry (assoc entry
                                  :phase :open
                                  :transport (or (:transport event) (:transport entry))
                                  :target (or (:target event) (:target entry))
                                  :last-error nil)]
            [(assoc-in state [:ephemeral :conns peer-id] next-entry)
             [{:fx/type :fx/emit
               :op :event
               :topic :stdout
               :event {:type :conn/opened
                       :peer-id peer-id
                       :generation (:generation entry)}}]])
          [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped schema/inc0))
           [{:fx/type :fx/diagnose
             :code :conn-open-unexpected-phase
             :peer-id peer-id
             :phase (:phase entry)
             :generation (:generation entry)}]]))))

(defmethod apply-verb :conn/fail
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))]
    (or (conn-stale-or-missing-gen state peer-id entry event)
        (if (and (not (:shutdown? entry)) (#{:dialing :open} (:phase entry)))
          (let [err (or (:error event) (:code event) :dial-failed)
                next-entry (-> entry
                               (assoc :phase :degraded :last-error err)
                               (update :dial-failures schema/inc0))]
            [(assoc-in state [:ephemeral :conns peer-id] next-entry)
             [{:fx/type :fx/diagnose
               :code (or (:code event) :conn-dial-failed)
               :peer-id peer-id
               :generation (:generation entry)
               :error err}]])
          [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped schema/inc0))
           [{:fx/type :fx/diagnose
             :code :conn-fail-unexpected-phase
             :peer-id peer-id
             :phase (:phase entry)
             :generation (:generation entry)}]]))))

(defmethod apply-verb :conn/close
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))]
    (or (conn-stale-or-missing-gen state peer-id entry event)
        (if (= :idle (:phase entry))
          [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped schema/inc0))
           [{:fx/type :fx/diagnose
             :code :conn-close-while-idle
             :peer-id peer-id
             :generation (:generation entry)}]]
          (let [next-entry (-> entry
                               (assoc :phase :closed)
                               (update :close-count schema/inc0))]
            [(assoc-in state [:ephemeral :conns peer-id] next-entry)
             [{:fx/type :fx/stream
               :op :close
               :stream-id peer-id
               :generation (:generation entry)
               :reason (or (:reason event) :closed)}]])))))

(defmethod apply-verb :conn/shutdown
  [state event]
  (let [target-peers (if-let [pid (:peer-id event)]
                       [pid]
                       (vec (sort (keys (get-in state [:ephemeral :conns])))))
        reason (or (:reason event) :shutdown)]
    (reduce
     (fn [[st fx] pid]
       (let [entry (merge (init-conn-entry) (get-in st [:ephemeral :conns pid]))
             cur-gen (long (:generation entry 0))
             next-gen (inc cur-gen)
             next-entry (-> entry
                            (assoc :phase :closed :generation next-gen :shutdown? true)
                            (update :close-count schema/inc0))
             fx' (if (#{:dialing :open} (:phase entry))
                   (conj fx {:fx/type :fx/stream
                             :op :close
                             :stream-id pid
                             :generation cur-gen
                             :reason reason})
                   fx)]
         [(assoc-in st [:ephemeral :conns pid] next-entry) fx']))
     [state []]
     target-peers)))

;; BIP-081 W6 (CC-3a): Kernel Relay Client & Quorum Chain-State Reducers
(defmethod apply-verb :relay/tick [state ev] (sync-core/step-relay-client state ev))
(defmethod apply-verb :relay/poll-ok [state ev] (sync-core/step-relay-client state ev))
(defmethod apply-verb :relay/ack-ok [state ev] (sync-core/step-relay-client state ev))
(defmethod apply-verb :relay/failed [state ev] (sync-core/step-relay-client state ev))
(defmethod apply-verb :sync/tick [state ev] (sync-core/step-quorum-chain-state state ev))
(defmethod apply-verb :sync/quorum-ok [state ev] (sync-core/step-quorum-chain-state state ev))
(defmethod apply-verb :sync/failed [state ev] (sync-core/step-quorum-chain-state state ev))
;; BIP-081 W7 (CC-3b): Kernel Read-Through Hydration & Connection Redial/Backoff Reducers
(defmethod apply-verb :hydration/start [state ev] (sync-core/step-hydration state ev))
(defmethod apply-verb :hydration/chunk-ok [state ev] (sync-core/step-hydration state ev))
(defmethod apply-verb :hydration/failed [state ev] (sync-core/step-hydration state ev))
(defmethod apply-verb :conn/redial-tick [state ev] (sync-core/step-conn-redial state ev))
(defmethod apply-verb :conn/redial-ok [state ev] (sync-core/step-conn-redial state ev))
(defmethod apply-verb :conn/redial-failed [state ev] (sync-core/step-conn-redial state ev))

(defn- strict-ingress?
  "SC-2: `:cli`, `:rpc`, `:mcp`, or missing `:ingress` MUST fail closed on `:excess`.
   Only `:wire` with a positive integer `:schema-version` is open-world."
  [raw-event]
  (let [ing (:ingress raw-event)
        sv (:schema-version raw-event)]
    (not (and (= :wire ing) (integer? sv) (pos? (long sv))))))

(defn contains-fn?
  "Pure recursive predicate returning true iff `x` is or contains any `fn?` value
   inside nested maps, vectors, sets, or lists (CLJS `sorted-map`-safe)."
  [x]
  (cond
    (fn? x) true
    (map? x) (boolean (some (fn [[k v]] (or (contains-fn? k) (contains-fn? v))) x))
    (or (vector? x) (set? x) (sequential? x)) (boolean (some contains-fn? x))
    :else false))

(def secret-event-key-names
  "BIP-081 W3 (CC-7.1): Closed set of secret key names forbidden anywhere inside ANY `kernel/step-one` event."
  (into #{} schema/forbidden-secret-key-names))

(defn contains-secret-key?
  "Pure recursive predicate returning true iff `x` contains any key in `secret-event-key-names`
   inside nested maps, vectors, sets, or lists (CLJS `sorted-map`-safe)."
  [x]
  (cond
    (map? x)
    (boolean (some (fn [[k v]]
                     (or (contains? secret-event-key-names k)
                         (contains-secret-key? k)
                         (contains-secret-key? v)))
                   x))

    (or (vector? x) (set? x) (sequential? x))
    (boolean (some contains-secret-key? x))

    :else false))

(defn step-one
  "Pure single-event transition enforcing pure-data event hygiene (0 `fn?`, 0 secret keys on
   ANY event per BIP-081 W3 / CC-7.1), central generation fencing (`SC-3`), declarative
   schema conformance (`SC-2`), and diagnostic conservation (`SC-3`). Returns `[state' effects]`."
  [state raw-event]
  (let [op (when (map? raw-event) (:op raw-event))
        ev-now (when (map? raw-event) (or (:now-ms raw-event) (get-in raw-event [:opts :now-ms])))]
    (cond
      (contains-fn? raw-event)
      (fold-diagnostics state [{:fx/type :fx/diagnose
                                :code :impure-event-fn-rejected
                                :op op}] ev-now)

      (contains-secret-key? raw-event)
      (fold-diagnostics state [{:fx/type :fx/diagnose
                                :code :secret-event-rejected
                                :op op}] ev-now)

      :else
      (let [scope [(:genesis-cid raw-event) (:scope raw-event)]
            ev-gen (:generation raw-event)
            cur-gen (schema/long0 (get-in state [:ephemeral :kernel/generations scope]))]
        (cond
          (and (contains? async-completion-ops op) (not (integer? ev-gen)))
          (fold-diagnostics state [{:fx/type :fx/diagnose
                                    :code :missing-generation
                                    :op op
                                    :scope scope}] ev-now)

          (and (integer? ev-gen) (< (long ev-gen) cur-gen))
          (fold-diagnostics state [{:fx/type :fx/diagnose
                                    :code :stale-generation-ignored
                                    :scope scope
                                    :ev-gen (long ev-gen)
                                    :cur-gen cur-gen}] ev-now)

          (= :vote/propose op)
          (let [[s1 effs] (apply-verb state raw-event)]
            (fold-diagnostics s1 effs ev-now))

          :else
          (let [{:keys [ok? unknown-op? value missing invalid excess valid-flags]} (schema/conform raw-event)]
            (cond
              unknown-op?
              (fold-diagnostics state [{:fx/type :fx/diagnose
                                        :code :unknown-protocol-verb
                                        :op op}] ev-now)

              (not ok?)
              (fold-diagnostics state [{:fx/type :fx/diagnose
                                        :code :invalid-verb-schema
                                        :op op
                                        :missing missing
                                        :invalid invalid}] ev-now)

              (and (strict-ingress? raw-event) (seq excess))
              (fold-diagnostics state [{:fx/type :fx/diagnose
                                        :code :unknown-cli-flag
                                        :op (:op value)
                                        :flags (vec (sort (keys excess)))
                                        :valid-flags valid-flags}] ev-now)

              :else
              (let [[state1 fx] (apply-verb state value)
                    untrusted? (boolean (some #(and (= :fx/diagnose (:fx/type %))
                                                    (keyword? (:code %))
                                                    (str/ends-with? (name (:code %)) "-untrusted-ingress"))
                                              fx))
                    state2 (if (and (not untrusted?) (integer? ev-gen) (> (long ev-gen) cur-gen))
                             (assoc-in state1 [:ephemeral :kernel/generations scope] (long ev-gen))
                             state1)
                    fx' (cond-> (vec fx)
                          (seq excess)
                          (conj {:fx/type :fx/diagnose
                                 :severity :info
                                 :code :unknown-wire-keys
                                 :op (:op value)
                                 :keys (vec (sort (keys excess)))}))]
                (fold-diagnostics state2 fx' ev-now)))))))))

;; =============================================================================
;; BIP-082 End-Architecture Mealy Machine (`init-state`, `handle-event`, `defobserver`, `step`)
;; =============================================================================

(def ^:private empty-event-queue
  #?(:clj clojure.lang.PersistentQueue/EMPTY
     :cljs #queue []))

(def ^:const max-internal-event-fuel
  "Hard upper bound on internal follow-up events drained per `step` batch."
  256)

(def shell-completion-ops
  "Shell completion ops routed via `[(:op event) tag-ns-kw]` (`BIP-082` R1)."
  #{:cas/loaded :crypto/signed :timer/fired :http/done :net/received})

(def broadcast-topic-ops
  "Internal/wire broadcast notification ops fanned out across sorted `defobserver` registrations (`BIP-082` R1)."
  #{:pointer/resolved :epoch/advanced})

(defn diag
  "Builds a kernel-internal `:fx/diagnose` effect map."
  ([code] {:fx/type :fx/diagnose :code code :severity :error})
  ([code detail] (assoc (diag code) :detail detail)))

(defn extract-completion-tag-ns
  "Extracts the capability namespace keyword from a shell completion event's `:req-id` or `:timer-id`
   (unwrapping vector tuples `[:sync/quorum 42]`). Returns `nil` when missing or unqualified."
  [event]
  (let [tag (or (:req-id event) (:timer-id event))
        kw  (if (vector? tag) (first tag) tag)]
    (when (qualified-keyword? kw)
      (keyword (namespace kw)))))

(defmulti handle-event
  "Open extension point (`BIP-082` R1):
   - Shell completion events (`#{:cas/loaded :crypto/signed :timer/fired :http/done :net/received}`)
     dispatch on `[(:op event) tag-ns-kw]`, failing closed via `:kernel/unqualified-completion-tag`
     when tag is missing or unqualified (`nil` namespace).
   - Direct commands/queries dispatch on `(:op event)`.
   Returns `[state' effects]` or `[state' effects next-internal-events]`."
  (fn [_state event]
    (let [op (:op event)]
      (if (contains? shell-completion-ops op)
        (if-let [tag-ns (extract-completion-tag-ns event)]
          [op tag-ns]
          :kernel/unqualified-completion-tag)
        op))))

(defmethod handle-event :kernel/unqualified-completion-tag
  [state event]
  [state [(diag :unqualified-completion-tag
                {:op (:op event) :tag (or (:req-id event) (:timer-id event))})]])

(defmethod handle-event :default
  [state event]
  [state [(diag :unmounted-capability-op {:op (:op event)})]])

(defmethod handle-event :vcs/apply-patch
  [state event]
  (vcs/step-vcs-apply-patch state event))

(defmulti topic-observer
  "Open deterministic broadcast notification registry (`BIP-082` R1).
   Observers register on `[topic-kw observer-id-kw]` via `defobserver`."
  (fn [topic-kw observer-id-kw _state _event] [topic-kw observer-id-kw]))

(defmacro defobserver
  "Registers a pure observer `(fn [state event] -> [state' fx] | [state' fx next-evs])`
   on `topic-kw` under deterministic sort key `observer-id-kw` (`BIP-082` R1)."
  [topic-kw observer-id-kw handler-fn]
  `(let [f# ~handler-fn]
     (defmethod topic-observer [~topic-kw ~observer-id-kw]
       [_topic# _id# state# event#]
       (f# state# event#))))

(defn- step-topic-observers
  [state event]
  (let [op (:op event)
        entries (->> (methods topic-observer)
                     (keep (fn [[k f]]
                             (when (and (vector? k) (= op (first k)))
                               [(second k) f])))
                     (sort-by first))]
    (reduce
     (fn [[st fx-acc ev-acc] [obs-id obs-fn]]
       (let [[st' fx' next-evs] (obs-fn op obs-id st event)]
         [st' (into fx-acc fx') (into ev-acc next-evs)]))
     [state [] []]
     entries)))

(defn- valid-host-fx?
  [fx]
  (and (map? fx)
       (when-let [spec (get schema/effect-catalog (:fx/type fx))]
         (and (contains? (:ops spec) (:op fx))
              (or (not= :fx/persist (:fx/type fx))
                  (empty? (schema/find-forbidden-persist-keys fx)))))))

(defn- fold-effects
  "Validates outbound effects against the 8-family `schema/effect-catalog` and folds
   kernel-internal `:fx/diagnose` maps into `[:diagnostics]` (`:dropped == sum(vals(:causes))`),
   returning ONLY valid host effects for `bitecho.shell/IShell`."
  [state raw-effects now-ms]
  (reduce
   (fn [[st out] fx]
     (cond
       (= :fx/diagnose (:fx/type fx)) [(first (fold-diagnostics st [fx] now-ms)) out]
       (valid-host-fx? fx)            [st (conj out fx)]
       :else                          [(first (fold-diagnostics st [(diag :invalid-outbound-effect)] now-ms)) out]))
   [state []]
   raw-effects))

(defn- stale-generation?
  [state {:keys [ingress scope generation]}]
  (let [cur-gen (schema/long0 (get-in state [:ephemeral :generations (or scope :global)]))]
    (and (= :shell ingress)
         (or (not (integer? generation)) (< (long generation) cur-gen)))))

(defn- step-event
  "Transitions a single event, returning `[state' host-fx next-internal-events]`."
  [state ev]
  (let [now-ms (when (map? ev) (:now-ms ev))
        op     (when (map? ev) (:op ev))]
    (cond
      (contains-fn? ev)
      [(first (fold-diagnostics state [(diag :impure-event-fn-rejected {:op op})] now-ms)) [] nil]

      (contains-secret-key? ev)
      [(first (fold-diagnostics state [(diag :secret-event-rejected {:op op})] now-ms)) [] nil]

      (stale-generation? state ev)
      [(first (fold-diagnostics state [(diag :stale-generation-ignored {:op op})] now-ms)) [] nil]

      (and (contains? shell-completion-ops op)
           (nil? (extract-completion-tag-ns ev)))
      [(first (fold-diagnostics state [(diag :unqualified-completion-tag
                                             {:op op :tag (or (:req-id ev) (:timer-id ev))})] now-ms))
       [] nil]

      :else
      (let [conf (schema/conform-event ev)]
        (if-not (:ok? conf)
          [(first (fold-diagnostics state [(diag (:code conf) (dissoc conf :ok?))] now-ms)) [] nil]
          (let [cev (:event conf)
                [st1 raw-fx next-evs] (if (contains? broadcast-topic-ops op)
                                        (step-topic-observers state cev)
                                        (handle-event state cev))
                [st2 host-fx] (fold-effects st1 raw-fx now-ms)]
            [st2 host-fx (when (seq next-evs) (mapv #(assoc % :ingress :internal) next-evs))]))))))

(defn step
  "Pure batch Mealy transition `(step state events) -> [state' effects]` (`BIP-082` Blueprint §3 Example 2 & R1).
   Drains pure internal follow-up events (`next-events`) boundedly inside the kernel (`fuel 256`)
   using a portable `.cljc` FIFO queue."
  [initial-state inbound-events]
  (loop [state   initial-state
         queue   (into empty-event-queue inbound-events)
         effects []
         fuel    max-internal-event-fuel]
    (cond
      (empty? queue)
      [state effects]

      (zero? fuel)
      [(first (fold-diagnostics state [(diag :internal-event-fuel-exhausted)])) effects]

      :else
      (let [[st' fx' next-evs] (step-event state (peek queue))]
        (recur st' (into (pop queue) next-evs) (into effects fx') (dec fuel))))))

(defn resolve-kernel-root
  "Reuses persistent `raw-k` if valid, else initializes `{:genesis-cid gcid}`, and computes
   `[k0 gcid eff-scope eff-gen]`. Never auto-increments `cur-gen` on ANY scope when `gen-opt` is `nil`."
  [raw-k raw-gcid scope gen-opt]
  (let [gcid (if (and (string? raw-gcid) (= 64 (count raw-gcid))) raw-gcid zero-genesis-cid)
        k0 (if (and (map? raw-k) (map? (:ephemeral raw-k))) raw-k (init-kernel-state {:genesis-cid gcid}))
        eff-scope (or scope :light/command)
        cur-gen (schema/long0 (get-in k0 [:ephemeral :kernel/generations [gcid eff-scope]]))]
    [k0 gcid eff-scope (if (integer? gen-opt)
                         (long gen-opt)
                         (max 1 cur-gen))]))

(defn dispatch-light-command-deferred
  "BIP-061 Wave 2B: Dispatches a `:light/command` through `step-one` with `:defer-crypto? true`
   and ZERO secret key bytes in the event, recording any outbound signing intents in
   `[:ephemeral :crypto-pending]` and emitting `{:fx/type :fx/crypto :op :sign-envelope-v2 ...}`
   for `IShell` `KeyProvider` execution."
  ([root cmd-map]
   (dispatch-light-command-deferred root cmd-map {}))
  ([root cmd-map opts]
   (let [o (if (map? opts) opts {})
         light-st (light-state root)
         [k0 gcid eff-scope eff-gen] (resolve-kernel-root
                                      root
                                      (or (:genesis-cid o) (:genesis-anchor-cid light-st))
                                      (or (:scope o) :light/command)
                                      (:generation o))
         clean-opts (-> (apply dissoc o secret-event-key-names)
                        (assoc :defer-crypto? true))]
     (step-one
      k0
      (cond-> {:op :light/command
               :ingress (or (:ingress o) :cli)
               :scope eff-scope
               :generation eff-gen
               :genesis-cid gcid
               :cmd-map cmd-map
               :opts clean-opts}
        (integer? (:now-ms o)) (assoc :now-ms (long (:now-ms o)))
        (string? (:subnet-id o)) (assoc :subnet-id (:subnet-id o)))))))

(defn step-chain-event
  "Slice P1-C / BIP-061 Wave 3A: Steps a live validator `state-machine` event through `kernel/step-one` (`:chain/event`),
   returning canonical `:fx/*` effects directly with zero `chain-fx->command` roundtrip."
  [kernel-state sm-event {:keys [genesis-cid ingress scope generation schema-version]}]
  (let [chain-st (get-in kernel-state [:durable :chain])
        [k0 gcid eff-scope eff-gen] (resolve-kernel-root kernel-state (or genesis-cid (get-in chain-st [:config :network-genesis-cid])) (or scope :chain) generation)
        eff-ingress (or ingress :internal)
        [k1 kfx] (step-one (assoc-in k0 [:durable :chain] chain-st)
                           (cond-> {:op :chain/event :genesis-cid gcid :ingress eff-ingress
                                    :scope eff-scope :generation eff-gen :event sm-event}
                             (= :wire eff-ingress) (assoc :schema-version (long (or schema-version 1)))))]
    {:kernel k1 :state (get-in k1 [:durable :chain]) :effects kfx}))

;; ---------------------------------------------------------------------------
;; SC-4b Pure Generation-Tagged Persist Reducer
;; ---------------------------------------------------------------------------

;; =============================================================================
;; Pure Runtime State & Vote-Floor Helpers (Consolidated from deleted `bitecho.runtime` in BIP-081 W2)
;; =============================================================================

(def ^:private ephemeral-only-keys
  "Keys that MUST never be serialized to disk (`SC-4a`)."
  #{:ephemeral :diagnostics :connected? :connection-error :conns :kernel
    :generations :persist :pending-sends :crypto-pending :crypto-results :pending-queue})

(defn init-runtime-state
  "Returns a clean `{:durable ... :ephemeral ... :diagnostics ...}` runtime root state."
  ([]
   (init-runtime-state {}))
  ([durable-init]
   (let [d (if (map? durable-init)
             (apply dissoc durable-init ephemeral-only-keys)
             {})
         d' (update d :voted-epochs #(if (coll? %) (set %) #{}))]
     {:durable d'
      :ephemeral {:generations {}
                  :persist {:generation 0 :phase :idle :last-acked-seq 0 :pending {}}
                  :crypto-pending {}
                  :crypto-results {}}
      :diagnostics {:dropped 0
                    :causes {}
                    :info {}}})))

(defn sanitize-persist-durable
  "SC-4a: Sanitizes an arbitrary durable map for disk persistence, stripping
   any top-level ephemeral keys and rejecting forbidden secret keys fail-closed."
  [durable-map]
  (let [d (if (map? durable-map)
            (apply dissoc durable-map ephemeral-only-keys)
            {})
        bad-keys (schema/find-forbidden-persist-keys d)]
    (if (seq bad-keys)
      {:ok? false :code :secret-persist-rejected :forbidden-keys bad-keys}
      {:ok? true :durable d})))

(defn strip-ephemeral-for-disk
  "SC-4a: Extracts `:durable` only and rejects forbidden secret keys or ephemeral
   leakage fail-closed."
  [rt-state]
  (sanitize-persist-durable (:durable rt-state)))

(defmethod apply-verb :vote/propose
  [state {:keys [epoch vote-envelope stream-id]}]
  (let [ok-ep? #(and (integer? %) (<= -9007199254740991 % 9007199254740991))
        diag #(vector state [(merge {:fx/type :fx/diagnose :code %1} %2)])]
    (cond
      (not (ok-ep? epoch)) (diag :invalid-vote-epoch {:epoch epoch})
      (not (map? vote-envelope)) (diag :invalid-vote-envelope {:epoch (long epoch)})
      (let [eep (:epoch vote-envelope)] (or (not (ok-ep? eep)) (not= (long epoch) (long eep))))
      (diag :vote-epoch-mismatch {:epoch (long epoch) :envelope-epoch (:epoch vote-envelope)})
      (contains? (set (get-in state [:durable :voted-epochs])) (long epoch))
      (diag :double-vote-prevented {:epoch (long epoch)})
      :else
      (let [san (sanitize-persist-durable
                 (-> (or (:durable state) {})
                     (assoc :epoch (max (schema/long0 (get-in state [:durable :epoch])) (long epoch)))
                     (update :voted-epochs (fnil conj #{}) (long epoch))))]
        (if-not (:ok? san)
          (diag (:code san) {:forbidden-keys (:forbidden-keys san)})
          [state
           [{:fx/type :fx/persist :op :barrier :durable (:durable san)}
            {:fx/type :fx/send :op :envelope :stream-id (or stream-id "bft-mesh")
             :topic :streamlet/vote :payload vote-envelope}]])))))

(defn- parse-binding-id
  [m k]
  (if-not (contains? m k)
    {:state :absent :value nil}
    (let [v (get m k)]
      (cond
        (nil? v) {:state :absent :value nil}
        (schema/non-blank-str? v) {:state :valid :value (schema/lower-trim v)}
        :else {:state :malformed :value v}))))

(defn validate-cold-start-keystore-state
  "SC-4c (`BIP-048` §8 + Wave 2.5 Patch 4 M1): Cold-start keystore-state desync guard.
   `keystore.enc.edn` is the sole secret source on boot/restore; fails closed on:
   - malformed non-string/blank principal or pubkey bindings (`:malformed-state-binding`),
   - any bound state principal/pubkey lacking its counterpart keystore principal/pubkey
     (`:keystore-missing-for-state`),
   - any principal or pubkey mismatch (`:keystore-state-desync`)."
  [opts]
  (let [m (if (map? opts) opts {})
        kp (parse-binding-id m :keystore-principal)
        sp (parse-binding-id m :state-principal)
        kk (parse-binding-id m :keystore-pubkey)
        sk (parse-binding-id m :state-pubkey)
        fail (fn [code extra]
               (assoc extra :ok? false :error code
                      :diagnose (assoc extra :fx/type :fx/diagnose :code code)))]
    (cond
      (some #(= :malformed (:state %)) [kp sp kk sk])
      (fail :malformed-state-binding {})

      (and (= :valid (:state sp)) (not= :valid (:state kp)))
      (fail :keystore-missing-for-state {:state-principal (:value sp)})

      (and (= :valid (:state sk)) (not= :valid (:state kk)))
      (fail :keystore-missing-for-state {:state-pubkey (:value sk)})

      (and (= :valid (:state kp)) (= :valid (:state sp)) (not= (:value kp) (:value sp)))
      (fail :keystore-state-desync {:keystore-principal (:value kp) :state-principal (:value sp)})

      (and (= :valid (:state kk)) (= :valid (:state sk)) (not= (:value kk) (:value sk)))
      (fail :keystore-state-desync {:keystore-pubkey (:value kk) :state-pubkey (:value sk)})

      :else
      {:ok? true})))

(defn- normalize-node-role
  [role]
  (cond
    (keyword? role) (keyword (str/lower-case (name role)))
    (schema/non-blank-str? role) (keyword (schema/lower-trim role))
    :else nil))

(defn- volatile-tmp-path?
  [dir]
  (when (schema/non-blank-str? dir)
    (let [norm (-> (str/trim dir)
                   str/lower-case
                   (str/replace #"\\+" "/")
                   (str/replace #"/+" "/")
                   (str/replace #"^\./" "")
                   (str/replace #"/$" ""))]
      (boolean (some #(or (= norm %) (str/starts-with? norm (str % "/")))
                     ["/tmp" "/private/tmp" "/var/tmp" "/dev/shm" "/run/user" "tmp"])))))

(defn validate-state-dir-durability
  "SC-4c (`BIP-048` §8 + Wave 2.5 Patch 4 L1): Volatile `/tmp` state-dir prohibition.
   Normalizes string/keyword `:node-role` and fails closed (`:volatile-state-dir-prohibited`)
   for non-`:light-node` roles (including nil/unknown roles), while permitting ephemeral
   `:light-node` runs with a counted `:ephemeral-tmp-state-dir` diagnostic warning.
   Wiring shells should pass canonicalized/realpath state-dir paths."
  [{:keys [node-role state-dir]}]
  (let [volatile? (volatile-tmp-path? state-dir)
        role (normalize-node-role node-role)]
    (cond
      (not volatile?)
      {:ok? true}

      (= :light-node role)
      {:ok? true
       :warning :ephemeral-tmp-state-dir
       :node-role role
       :state-dir state-dir
       :diagnose {:fx/type :fx/diagnose
                  :severity :info
                  :code :ephemeral-tmp-state-dir
                  :node-role role
                  :state-dir state-dir}}

      :else
      {:ok? false
       :error :volatile-state-dir-prohibited
       :node-role role
       :state-dir state-dir
       :diagnose {:fx/type :fx/diagnose
                  :code :volatile-state-dir-prohibited
                  :node-role role
                  :state-dir state-dir}})))

(defn vote-shaped-command?
  "SC-4: Returns true iff `cmd` is a BFT consensus vote/proposal command or canonical `:fx/send`
   (`:send-vote` or `:send-propose`) that MUST pass through the durable persist-before-vote barrier
   before network transmission."
  [cmd]
  (boolean (and (map? cmd)
                (let [op (if (= :fx/send (:fx/type cmd)) (schema/kget cmd :action :op) (:type cmd))]
                  (contains? #{:send-vote :send-propose} op)))))

(defn vote-command-epoch
  "SC-4: Extracts the integer epoch from an outbound BFT consensus command or canonical `:fx/send`
   (`:send-vote` or `:send-propose`), or returns `nil` for non-vote commands."
  [cmd]
  (when (map? cmd)
    (let [op (if (= :fx/send (:fx/type cmd)) (schema/kget cmd :action :op) (:type cmd))
          ep (case op
               :send-vote (get-in cmd [:vote :epoch])
               :send-propose (get-in cmd [:block :epoch])
               nil)]
      (when (schema/safe-long-int? ep)
        (long ep)))))

(defn merge-voted-floor-into-state
  "SC-4 boot merge: unions durable `:voted-epochs` from `voted-floor.fressian`
   into a restored validator `state` map so a lagged 60s snapshot can never cause
   post-restart equivocation."
  [state floor-durable]
  (let [base (if (map? state) state {})
        floor-voted (set (filter schema/safe-long-int? (or (:voted-epochs floor-durable) #{})))
        base-voted (set (or (:voted-epochs base) #{}))
        merged-voted (into base-voted (map long floor-voted))]
    (assoc base :voted-epochs merged-voted)))

(defn step-validator-root
  "Pure atomic validator root reducer (`SC-4b` + `INC-2026-12-28` wire-generation guard):
   Steps `root0` with `ev` via `step-chain-event` using shell-owned `cur-gen`
   (NEVER trusting wire `:generation` or `:ingress`), staging `:pending-vote-barrier`
   when `persist?` is true and vote-shaped commands are emitted."
  [root0 ev {:keys [from-network? persist?]}]
  (let [gcid (or (get-in root0 [:durable :chain :config :network-genesis-cid])
                 zero-genesis-cid)
        cur-gen (schema/long0 (get-in root0 [:ephemeral :generations [gcid :chain]]) 1)
        res (try
              (step-chain-event
               root0 ev
               {:genesis-cid gcid
                :ingress (if from-network?
                           :wire
                           (or (:ingress ev) (if (= (:type ev) :tick) :timer :internal)))
                :scope :chain
                :generation cur-gen})
              (catch #?(:clj Throwable :cljs :default) t {:exception t}))]
    (if-let [t (:exception res)]
      (let [msg (schema/err-msg t)]
        [(-> root0
             (update-in [:durable :chain :event-errors-count] schema/inc0)
             (assoc-in [:durable :chain :last-event-error] msg))
         [{:fx/type :fx/diagnose :code :validator-event-error :event-type (:type ev) :detail msg}]])
      (let [{new-state :state effects :effects k1 :kernel} res
            v-cmds (when persist? (filterv vote-shaped-command? effects))
            v-eps (keep vote-command-epoch v-cmds)
            root1 (cond-> (merge root0 (select-keys k1 [:durable :ephemeral :diagnostics]))
                    (seq v-cmds)
                    (assoc-in [:ephemeral :pending-vote-barrier]
                              {:prev (select-keys root0 [:durable :ephemeral :diagnostics])
                               :max-ep (reduce max 0 v-eps)
                               :voted-epochs (into (set (or (:voted-epochs new-state) #{})) v-eps)
                               :cmd-type (or (:op (first v-cmds)) (:type (first v-cmds)))})
                    (empty? v-cmds)
                    (update :ephemeral dissoc :pending-vote-barrier))]
        [root1 effects]))))

(defn merge-bounded-voted-floor
  "Purely unions `incoming` epochs into `prev-floor`, bounding to the latest 1024 epochs."
  [prev-floor incoming]
  (let [u (into (set (or prev-floor #{})) (or incoming #{}))]
    (if (> (count u) 1024) (set (take-last 1024 (sort u))) u)))

(defn rollback-pending-vote-barrier
  "Pure `SC-4b` rollback helper restoring `:prev` kernel slices when vote-floor persistence fails."
  [st]
  (if-let [prev (get-in st [:ephemeral :pending-vote-barrier :prev])]
    (-> (merge st prev) (update :ephemeral dissoc :pending-vote-barrier))
    st))

(defn conn-close-event
  "Builds a schema-valid `:conn/close` event using `rt-state`'s current generation for `peer-id`."
  [rt-state gc peer-id]
  {:op :conn/close :ingress :shell
   :genesis-cid (if (schema/valid-cid64? gc) gc zero-genesis-cid)
   :scope :conn
   :generation (long (or (get-in rt-state [:ephemeral :conns peer-id :generation])
                         (current-generation rt-state)))
   :peer-id peer-id :reason :shutdown})

;; =============================================================================
;; Persistence Sanitizers (Consolidated from deleted `bitecho.state.root` per BIP-081 CC-1.5)
;; =============================================================================

(def forbidden-persistence-keys
  "Keys that MUST NEVER survive persistence sanitization (runtime liveness, sockets, secrets)."
  #{:connected?
    :connection-error
    :node-privkey
    :private-key
    :privkey
    :tls-secret
    :key-pem
    :socket
    :channel
    :node
    :read-index
    :read-index-ops
    :storage-read-cache
    :datalog
    :datalog-in-flight
    :bridge-preimages
    :archival-keyboxes
    :trusted-root-anchors
    :deks
    :unsealed-telemetry
    :witness-privkeys
    :rt-slots})

(defn- strip-forbidden-recursive
  "Recursively removes `forbidden-persistence-keys` from nested maps without probing
   string-keyed `sorted-map`s with keyword lookups (CLJS `CompareError` safe).
   When `skip-top` is non-empty, top-level keys in `skip-top` are preserved untouched."
  ([x] (strip-forbidden-recursive x nil))
  ([x skip-top]
   (cond
     (map? x)
     (let [rec? (record? x)]
       (reduce-kv
        (fn [acc k v]
          (cond
            (and (keyword? k)
                 (or (= "shell" (namespace k))
                     (contains? forbidden-persistence-keys k)))
            (if rec? (dissoc acc k) acc)

            (and skip-top (keyword? k) (contains? skip-top k))
            (if rec? acc (assoc acc k v))

            :else
            (assoc acc k (strip-forbidden-recursive v))))
        (if rec? x (empty x))
        x))

     (vector? x) (mapv strip-forbidden-recursive x)
     (set? x) (into (empty x) (map strip-forbidden-recursive) x)
     (seq? x) (doall (map strip-forbidden-recursive x))
     :else x)))

(defn sanitize-validator-snapshot-for-persistence
  "BIP-066 Wave 1: O(1)-bulk validator snapshot persistence sanitizer.
   Drops top-level `:shell/*` and `forbidden-persistence-keys`, preserves values under
   `skip-bulk-keys` untouched (`identical?`, zero walk/copy), recursively strips all
   remaining keys, and preserves any custom `[:shell/persistence :sanitizer]` hook."
  [root skip-bulk-keys]
  (let [custom-fn (when (map? root)
                    (some-> (schema/safe-map-get root :shell/persistence)
                            (schema/safe-map-get :sanitizer)))
        base (strip-forbidden-recursive root skip-bulk-keys)]
    (if (fn? custom-fn)
      (strip-forbidden-recursive (custom-fn base) skip-bulk-keys)
      base)))

(defn sanitize-state-root-for-persistence
  "BIP-028 §2.3: Strips all `:shell/*` keys and forbidden runtime/secret keys from `root`,
   then applies any registered `:shell/persistence :sanitizer` fn."
  [root]
  (sanitize-validator-snapshot-for-persistence root nil))

