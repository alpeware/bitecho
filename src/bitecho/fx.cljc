(ns bitecho.fx
  "BIP-059 / BIP-060 / BIP-061: Canonical 10-family `:fx/*` execution algebra, `IShell` protocol,
   strict idempotent effect normalizer, and native `[state' effects]` `mount` lens combinator.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (Rule 2).
   - Zero silent drops: every unknown or malformed effect normalizes to a counted
     `:fx/diagnose` (`:unknown-effect-kind`, Rule 5)."
  (:require [bitecho.schema :as schema]))

(def effect-families
  "Canonical BIP-059/060 10-family `:fx/*` effect budget (single source: `bitecho.schema/effect-families`)."
  schema/effect-families)

(def canonical-effect-families
  "The canonical `:fx/*` effect families permitted across `IShell` boundaries."
  #{:fx/stream
    :fx/cas
    :fx/persist
    :fx/crypto
    :fx/timer
    :fx/emit
    :fx/diagnose})

(defn ishell-effect?
  "Returns true iff `effect` is a map whose `:fx/type` belongs to `canonical-effect-families`."
  [effect]
  (boolean (and (map? effect)
                (contains? canonical-effect-families (:fx/type effect)))))

(defn diagnose?
  "Returns true iff `e` is a canonical `{:fx/type :fx/diagnose ...}` effect."
  [e]
  (boolean (and (map? e)
                (= :fx/diagnose (:fx/type e)))))

(defn diag-fx
  "Builds a canonical `{:fx/type :fx/diagnose :code code :severity severity ...}` effect map."
  ([code detail] (diag-fx code :error detail))
  ([code severity detail]
   (merge {:fx/type :fx/diagnose
           :code code
           :severity severity}
          detail)))

(defn typed-diag-fx
  "Builds a canonical `{:fx/type :fx/diagnose :reason reason ...}` effect map."
  ([reason] {:fx/type :fx/diagnose :reason reason})
  ([reason extra] (merge {:fx/type :fx/diagnose :reason reason} extra)))

(defn fail-diag
  "Builds a fail-closed `{:ok? false :error reason :diagnose {:fx/type :fx/diagnose :reason reason ...}}` result map."
  ([reason] (fail-diag reason {}))
  ([reason detail]
   {:ok? false
    :error reason
    :diagnose (merge {:fx/type :fx/diagnose :reason reason} detail)}))

(defn record-diag
  "Single canonical pure diagnostic-counter helper (`BIP-068 Wave 2B`, Rule 5).
   Increments `[:diagnostics k]` by `delta` (default 1) and optionally merges
   `extra-fields` into `:diagnostics`. Strictly for map-backed `:diagnostics`
   counters (NOT `shell-atom` vector rings, which use `apply-shell-event!`)."
  ([state k]
   (record-diag state k 1 nil))
  ([state k delta]
   (record-diag state k delta nil))
  ([state k delta extra-fields]
   (let [d0 (or (:diagnostics state) {})
         d1 (if (some? k)
              (assoc d0 k (+ (long (or (get d0 k) 0)) (long delta)))
              d0)
         d2 (if (map? extra-fields) (merge d1 extra-fields) d1)]
     (assoc state :diagnostics d2))))

(defn partition-effects
  "Partitions a sequence of effect maps into `{:valid [...] :invalid [...]}`."
  [effects]
  (reduce
   (fn [acc fx]
     (if (or (schema/valid-effect? fx) (ishell-effect? fx))
       (update acc :valid conj fx)
       (update acc :invalid conj fx)))
   {:valid [] :invalid []}
   (or effects [])))

(defprotocol IShell
  (exec-effects! [shell effects enqueue-events!]
    "Executes declarative effect maps from the canonical `:fx/*` families and
     reports async completions/failures strictly as typed Event maps via
     `(enqueue-events! [event ...])`."))

(defn- normalize-diagnose
  [fx]
  (let [code (or (:code fx) (:reason fx) (:error fx) :unknown-diagnostic)]
    (assoc fx
           :fx/type :fx/diagnose
           :code code
           :severity (or (:severity fx) :error))))

(defn normalize-effect
  "Idempotently normalizes a canonical 10-family `:fx/*` effect map.
   Non-maps and unrecognized tags never drop silently:
   they become `{:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}`."
  [fx]
  (if-not (map? fx)
    {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}
    (let [tag (:fx/type fx)]
      (cond
        (= :fx/diagnose tag)
        (normalize-diagnose fx)

        (effect-families tag)
        fx

        :else
        {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw-tag tag :raw fx}))))

(defn normalize-effects
  "Normalizes a sequence of canonical effects into a vector of canonical `:fx/*` maps."
  [effects]
  (mapv normalize-effect (or effects [])))

(defn to-ishell-effects
  "Bridges canonical 10-family `:fx/*` effects onto `canonical-effect-families`
   so existing `IShell` implementations can execute normalized S1 effects with zero behavior change."
  [effects]
  (mapv (fn [raw]
          (let [fx (normalize-effect raw)]
            (case (:fx/type fx)
              :fx/send (assoc fx :fx/type :fx/stream :op (or (:op fx) :send))
              :fx/emit (assoc fx :op (or (:op fx) :emit-event))
              :fx/diagnose (assoc fx :op (or (:op fx) :diagnose))
              :fx/exec (assoc fx :fx/type :fx/emit :op (or (:op fx) :exec))
              :fx/host (assoc fx :fx/type :fx/emit :op (or (:op fx) :host))
              fx)))
        (or effects [])))

;; =============================================================================
;; `mount` Lens Combinator
;; =============================================================================

(defn normalize-step-result
  "Validates a native `[state' fx]` reducer result and normalizes its effects.
   Non-tuple results fail closed with a counted `:invalid-reducer-result` diagnostic."
  [fallback-state res]
  (if (and (vector? res) (= 2 (count res)))
    [(first res) (normalize-effects (second res))]
    [fallback-state [{:fx/type :fx/diagnose
                      :code :invalid-reducer-result
                      :severity :error
                      :raw res}]]))

(defn mount
  "Lifts a native `[slice' fx]` slice reducer `(sub-reducer slice event)` onto `path` inside
   a root state map, returning `(fn [root-state event] -> [root-state' canonical-effects])`.
   - Extracts `(get-in root-state path)` (initializing with `:init-fn` when `nil`).
   - Normalizes all emitted effects via `normalize-step-result` (malformed results fail closed
     with `:invalid-reducer-result` instead of dropping silently).
   - Stamps `:scope path` on `:fx/diagnose` effects that do not already declare `:scope`.
   - Preserves all untouched siblings of `root-state`."
  ([path sub-reducer]
   (mount path sub-reducer {}))
  ([path sub-reducer {:keys [init-fn]}]
   (let [path-v (vec path)]
     (fn [root-state event]
       (let [cur-slice (get-in root-state path-v)
             slice0 (if (and (nil? cur-slice) (fn? init-fn))
                      (init-fn)
                      cur-slice)
             [slice' raw-fx] (normalize-step-result slice0 (sub-reducer slice0 event))
             tagged-fx (mapv (fn [fx]
                               (if (and (= :fx/diagnose (:fx/type fx))
                                        (nil? (:scope fx)))
                                 (assoc fx :scope path-v)
                                 fx))
                             raw-fx)]
         [(assoc-in root-state path-v slice') tagged-fx])))))

(defn fold-state-fx
  "Folds any `:fx/diagnose` effects in `effs` into `state` via `record-diag`."
  ([state effs] (fold-state-fx state effs :diagnose))
  ([state effs default-reason]
   (reduce #(if (diagnose? %2) (record-diag %1 (or (:reason %2) (:code %2) default-reason)) %1) state effs)))
