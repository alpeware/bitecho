(ns bitecho.core.executor
  "Pure Sans-IO `.cljc` Isolated Fuel-Bounded Executor Boundary & Code-as-CID
   Contract (`BIP-037` Wave 5 §C `#6` & §D `#9`; Rules 2 & 5).

   Design invariants:
   - Unprivileged executor has ZERO store-write authority (`:store-write-authority :none`).
   - Every behavior program is addressed by canonical content hash (`compute-behavior-cid`).
   - Evaluation is strictly fuel-bounded; exhaustion fails closed with typed `:fuel-exhausted`
     and commits nothing.
   - Any store-write attempt (in request authority, untrusted AST/SCI code, or returned
     proposal effects) fails closed with typed `:store-write-denied`, commits nothing,
     and emits a counted `:diagnose` event.
   - Only the runtime commits validated proposals via `commit-executor-outcome`.
   - Includes pure small-step tx trace recording and deterministic replay (`record-tx-trace`,
     `replay-tx-trace`)."
  (:require [bitecho.core.data :as data]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Contract Constants & Canonical Code-as-CID (#6)
;; =============================================================================

(def executor-contract-version
  "Canonical version string for the Wave 5 `#9` isolated executor boundary contract."
  "bitecho.executor/v1")

(def default-fuel-budget
  "Default per-turn evaluation fuel budget."
  puzzle/default-max-steps)

(def forbidden-store-write-symbols
  "Symbol names representing host/store write capabilities forbidden inside
   unprivileged executor code."
  #{"spit" "swap!" "reset!" "atom" "alter-var-root!" "vswap!" "vreset!"
    "send" "send-off" "commute" "alter" "ref-set"
    "put-blob" "publish-pointer" "save-state!"})

(def forbidden-proposal-effects
  "Effect keywords that an unprivileged executor is never permitted to emit directly."
  #{:store-write :put-blob-direct :save-state :mutate-store :write-disk})

(defn valid-cid64?
  "True iff `s` is a valid 64-char hex CID string."
  [s]
  (boolean (and (string? s)
                (re-matches #"(?i)[0-9a-f]{64}" (str/trim s)))))

(defn normalize-cid64
  "Normalizes a valid 64-char hex CID to lowercase, or returns nil."
  [s]
  (when (valid-cid64? s)
    (str/lower-case (str/trim s))))

(defn compute-behavior-cid
  "Computes the canonical 64-hex SHA-256 behavior CID (`#6`) for `program`:
   - String source code: AST-canonicalized via `puzzle/puzzle-cid` (comments,
     whitespace, and line/col metadata stripped).
   - Structured data / bytes: canonical Fressian SHA-256 via `data/compute-cid`."
  [program]
  (cond
    (string? program)
    (puzzle/puzzle-cid program)

    (fressian/bytes? program)
    (data/compute-cid program)

    :else
    (data/compute-cid (fressian/encode-canonical program))))

(defn verify-behavior-cid
  "Verifies that `program` hashes to `expected-cid` (`#6`).
   Fails closed with `{:ok? false :error :behavior-cid-mismatch :failure-type :behavior-cid-mismatch ...}`."
  [expected-cid program]
  (let [exp (normalize-cid64 expected-cid)
        actual (when (some? program) (compute-behavior-cid program))]
    (if (and exp actual (= exp actual))
      {:ok? true
       :behavior-cid actual}
      {:ok? false
       :error :behavior-cid-mismatch
       :failure-type :behavior-cid-mismatch
       :expected exp
       :actual actual})))

;; =============================================================================
;; 2. Executor Request & Outcome Constructors (#9)
;; =============================================================================

(defn make-exec-request
  "Constructs a canonical `#9` executor boundary request map.
   Always pins `:store-write-authority :none`.
   Preserves an explicit `:behavior-cid` verbatim (even if malformed) and avoids
   throwing on non-integer `:fuel-budget` so `validate-exec-request` / `verify-behavior-cid`
   always fail closed instead of silently coercing."
  [{:keys [behavior-cid behavior-source state-ref message env fuel-budget] :as opts}]
  (let [explicit-cid? (contains? opts :behavior-cid)
        cid (if explicit-cid?
              (or (normalize-cid64 behavior-cid) behavior-cid)
              (when (some? behavior-source)
                (compute-behavior-cid behavior-source)))
        budget (if (contains? opts :fuel-budget)
                 (if (integer? fuel-budget) (long fuel-budget) fuel-budget)
                 default-fuel-budget)]
    {:contract-version executor-contract-version
     :behavior-cid cid
     :behavior-source behavior-source
     :state-ref state-ref
     :message message
     :env (or env {})
     :fuel-budget budget
     :store-write-authority :none}))

(defn- make-error-outcome
  [reason behavior-cid fuel-budget fuel-used extra]
  (let [safe-budget (if (integer? fuel-budget) (long fuel-budget) 0)
        diag (merge {:fx/type :fx/diagnose
                     :type :diagnose
                     :reason reason
                     :behavior-cid behavior-cid
                     :fuel-budget safe-budget
                     :fuel-used fuel-used}
                    extra)]
    (merge {:ok? false
            :status :error
            :error reason
            :failure-type reason
            :behavior-cid behavior-cid
            :fuel-budget safe-budget
            :fuel-used fuel-used
            :proposal nil
            :diagnostics [diag]}
           extra)))

(defn- find-forbidden-store-write-symbol
  "Walks a canonical AST from `puzzle/canonicalize-puzzle-ast` and returns the
   first forbidden store-write symbol name, or nil if clean."
  [node]
  (cond
    (and (vector? node) (= :sym (first node)))
    (let [sym-name (nth node 2 nil)]
      (when (contains? forbidden-store-write-symbols sym-name)
        sym-name))

    (sequential? node)
    (some find-forbidden-store-write-symbol node)

    :else nil))

(defn validate-exec-request
  "Validates an executor request fail-closed before evaluation."
  [req]
  (let [auth (:store-write-authority req)
        budget (:fuel-budget req)
        cid (:behavior-cid req)]
    (cond
      (not (map? req))
      (make-error-outcome :invalid-exec-request nil 0 0 {:detail "request-not-a-map"})

      (not= :none auth)
      (make-error-outcome :store-write-denied cid budget 0
                          {:detail (str "forbidden-authority:" (pr-str auth))})

      (or (not (integer? budget)) (<= (long budget) 0))
      (make-error-outcome :invalid-fuel-budget cid budget 0
                          {:detail "fuel-budget-must-be-positive"})

      :else
      {:ok? true})))

;; =============================================================================
;; 3. SCI Puzzle Evaluator Behind the #9 Boundary
;; =============================================================================

(defn execute-sci-puzzle
  "Executes an untrusted SCI puzzle program behind the `#9` isolated fuel-bounded
   boundary with zero store-write authority.
   Returns a pure proposal map on success or a typed, counted failure outcome
   (`:fuel-exhausted`, `:store-write-denied`, `:behavior-cid-mismatch`, etc.)."
  [req]
  (let [v (validate-exec-request req)]
    (if-not (:ok? v)
      v
      (let [src (:behavior-source req)
            budget (long (:fuel-budget req))
            req-cid (:behavior-cid req)
            env-ctx (or (:env req) {})
            solution (or (:message req) {})]
        (if-not (and (string? src) (not (str/blank? src)))
          (make-error-outcome :missing-behavior-source req-cid budget 0 {})
          (if-not (puzzle/sci-loaded?)
            (make-error-outcome :sci-runtime-not-loaded req-cid budget 0 {})
            (let [actual-cid (compute-behavior-cid src)
                  cid-check (if req-cid
                              (verify-behavior-cid req-cid src)
                              {:ok? true :behavior-cid actual-cid})]
              (if-not (:ok? cid-check)
                (make-error-outcome :behavior-cid-mismatch req-cid budget 0
                                    {:expected (:expected cid-check)
                                     :actual (:actual cid-check)})
                (let [ast (puzzle/canonicalize-puzzle-ast src)
                      forbidden-sym (when ast (find-forbidden-store-write-symbol ast))]
                  (if forbidden-sym
                    (make-error-outcome :store-write-denied actual-cid budget 0
                                        {:symbol forbidden-sym
                                         :detail (str "forbidden-store-write-symbol:" forbidden-sym)})
                    (let [res (puzzle/eval-puzzle src solution env-ctx {:max-steps budget})]
                      (if (:valid? res)
                        {:ok? true
                         :status :ok
                         :behavior-cid actual-cid
                         :fuel-budget budget
                         :fuel-used (long (or (:steps res) 1))
                         :proposal {:valid? true
                                    :conditions (vec (or (:conditions res) []))
                                    :effects []}
                         :diagnostics []}
                        (let [raw-err (:error res)
                              mapped-err (case raw-err
                                           :puzzle-budget-exceeded :fuel-exhausted
                                           :puzzle-hash-mismatch :behavior-cid-mismatch
                                           (or raw-err :executor-failed))]
                          (make-error-outcome mapped-err actual-cid budget
                                              (long (or (:steps res)
                                                        (if (= :fuel-exhausted mapped-err) budget 1)))
                                              (cond-> {:raw-error raw-err}
                                                (:message res) (assoc :message (:message res)))))))))))))))))

(defn eval-puzzle-via-boundary
  "Evaluates an SCI puzzle source through the `#9` isolated fuel-bounded executor
   boundary (`make-exec-request` -> `execute-sci-puzzle`), returning a
   `puzzle/eval-puzzle`-compatible map `{:valid? bool :conditions [...] :error kw :steps n :behavior-cid hex}`.
   Used by light-node pre-validation (`release-intent`) so untrusted puzzle sources
   always pass through the 3-layer no-store-write boundary.
   (Note: consensus `bitecho.state-machine` calls step-bounded, zero-interop
   `puzzle/eval-puzzle` directly as an explicit Wave 6 exception to keep consensus
   impact strictly `:none`.)"
  ([puzzle-source solution env-ctx]
   (eval-puzzle-via-boundary puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (if-not (puzzle/sci-loaded?)
     {:valid? false
      :error :sci-runtime-not-loaded
      :failure-type :sci-runtime-not-loaded
      :steps 0
      :behavior-cid (:puzzle-hash env-ctx)}
     (let [req (make-exec-request
                (cond-> {:behavior-source puzzle-source
                         :message solution
                         :env env-ctx
                         :fuel-budget (long (or (:max-steps opts) (:fuel-budget opts) default-fuel-budget))}
                  (:puzzle-hash env-ctx) (assoc :behavior-cid (:puzzle-hash env-ctx))))
           out (execute-sci-puzzle req)]
       (if (:ok? out)
         {:valid? true
          :conditions (get-in out [:proposal :conditions] [])
          :steps (:fuel-used out)
          :behavior-cid (:behavior-cid out)}
         (cond-> {:valid? false
                  :error (:error out)
                  :failure-type (:failure-type out)
                  :steps (:fuel-used out)
                  :behavior-cid (:behavior-cid out)}
           (:message out) (assoc :message (:message out))))))))

;; =============================================================================
;; 4. Pure Runtime Commit Reducer (`commit-executor-outcome`)
;; =============================================================================

(defn- forbidden-effect?
  [eff]
  (let [k (or (:op eff) (:effect eff) (:type eff))]
    (contains? forbidden-proposal-effects k)))

(defn commit-executor-outcome
  "Pure runtime commit reducer for an executor boundary outcome (`BIP-037` Wave 5 `#9`).
   - On `:ok? true`: verifies no proposal effect attempts a direct store write; if clean,
     increments `[:diagnostics :executor-ok]` and returns committed proposal + effects.
   - On `:ok? false` (or forbidden proposal effect): commits NOTHING to store/state,
     increments `[:diagnostics <reason>]`, and emits dead-letter `:diagnose` effects."
  [state outcome]
  (let [ok? (true? (:ok? outcome))
        proposal (:proposal outcome)
        prop-effects (vec (or (:effects proposal) []))]
    (cond
      (not ok?)
      (let [reason (or (:failure-type outcome) (:error outcome) :executor-failed)
            diags (vec (or (seq (:diagnostics outcome))
                           [{:fx/type :fx/diagnose
                             :type :diagnose
                             :reason reason
                             :behavior-cid (:behavior-cid outcome)}]))
            st' (update-in state [:diagnostics reason] (fnil inc 0))]
        {:state st'
         :committed? false
         :error reason
         :failure-type reason
         :proposal nil
         :effects diags})

      (some forbidden-effect? prop-effects)
      (let [bad (first (filter forbidden-effect? prop-effects))
            diag {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :store-write-denied
                  :behavior-cid (:behavior-cid outcome)
                  :detail (str "forbidden-proposal-effect:" (pr-str (or (:op bad) (:effect bad) (:type bad))))}
            st' (update-in state [:diagnostics :store-write-denied] (fnil inc 0))]
        {:state st'
         :committed? false
         :error :store-write-denied
         :failure-type :store-write-denied
         :proposal nil
         :effects [diag]})

      :else
      (let [st' (update-in state [:diagnostics :executor-ok] (fnil inc 0))]
        {:state st'
         :committed? true
         :proposal proposal
         :effects prop-effects}))))

;; =============================================================================
;; 5. Stretch: Small-Step Tx Trace Recording & Deterministic Replay
;; =============================================================================

(defn record-tx-trace
  "Executes `requests` sequentially through `exec-fn` and `commit-executor-outcome`
   starting from `initial-state`, returning `{:final-state ... :trace {:initial-state ... :txs [...] :outcome-cid ...}}`."
  [initial-state requests exec-fn]
  (let [{:keys [state txs]}
        (reduce (fn [{:keys [state txs idx]} req]
                  (let [outcome (exec-fn req)
                        committed (commit-executor-outcome state outcome)
                        tx {:seq idx
                            :request req
                            :outcome (select-keys outcome [:ok? :status :error :failure-type :behavior-cid :fuel-budget :fuel-used])
                            :committed? (:committed? committed)}]
                    {:state (:state committed)
                     :txs (conj txs tx)
                     :idx (inc idx)}))
                {:state initial-state :txs [] :idx 1}
                requests)
        outcome-cid (compute-behavior-cid (mapv :outcome txs))]
    {:final-state state
     :trace {:contract-version executor-contract-version
             :initial-state initial-state
             :txs txs
             :outcome-cid outcome-cid}}))

(defn replay-tx-trace
  "Replays a recorded tx trace from `:initial-state` through `exec-fn` and
   `commit-executor-outcome`, gating `:ok?` on `:trace-verified?` fail-closed.
   When `:outcome-cid` or recorded tx outcomes do not match the replayed run,
   returns `{:ok? false :trace-verified? false :error :tx-trace-tampered :failure-type :tx-trace-tampered ...}`."
  [trace exec-fn]
  (let [init-st (:initial-state trace)
        reqs (mapv :request (:txs trace))
        replayed (record-tx-trace init-st reqs exec-fn)
        expected-cid (:outcome-cid trace)
        actual-cid (get-in replayed [:trace :outcome-cid])
        recorded-outcomes (mapv :outcome (:txs trace))
        replayed-outcomes (mapv :outcome (get-in replayed [:trace :txs]))
        verified? (and (string? expected-cid)
                       (= expected-cid actual-cid)
                       (= recorded-outcomes replayed-outcomes))]
    (cond-> (assoc replayed
                   :ok? verified?
                   :trace-verified? verified?
                   :expected-outcome-cid expected-cid
                   :replayed-outcome-cid actual-cid)
      (not verified?)
      (assoc :error :tx-trace-tampered
             :failure-type :tx-trace-tampered))))
