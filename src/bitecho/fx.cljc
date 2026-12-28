(ns bitecho.fx
  "BIP-059 / BIP-060: Canonical 10-family `:fx/*` execution algebra, `IShell` protocol,
   strict idempotent effect normalizer, return-shape lift adapters (`[state' effects]`),
   and `mount` lens combinator.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (Rule 2).
   - Zero silent drops: every unknown or malformed effect normalizes to a counted
     `:fx/diagnose` (`:unknown-effect-kind`, Rule 5)."
  (:require [bitecho.schema :as schema]))

(def effect-families
  "Canonical BIP-059/060 10-family `:fx/*` effect budget (single source: `bitecho.schema/effect-families`)."
  schema/effect-families)

(def canonical-effect-families
  "The 6 canonical `:fx/*` effect families permitted across `IShell` boundaries."
  #{:fx/stream
    :fx/cas
    :fx/persist
    :fx/crypto
    :fx/timer
    :fx/telemetry})

(def valid-effect?
  "Returns true iff `fx` conforms to `bitecho.schema/effect-registry`."
  schema/valid-effect?)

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
  "Builds a `{:fx/type :fx/diagnose :type :diagnose :reason reason ...}` effect map."
  ([reason] {:fx/type :fx/diagnose :type :diagnose :reason reason})
  ([reason extra] (merge {:fx/type :fx/diagnose :type :diagnose :reason reason} extra)))

(defn fail-diag
  "Builds a fail-closed `{:ok? false :error reason :diagnose {:fx/type :fx/diagnose :reason reason ...}}` result map."
  ([reason] (fail-diag reason {}))
  ([reason detail]
   {:ok? false
    :error reason
    :diagnose (merge {:fx/type :fx/diagnose :reason reason} detail)}))

(defn partition-effects
  "Partitions a sequence of effect maps into `{:valid [...] :invalid [...]}`."
  [effects]
  (reduce
   (fn [acc fx]
     (if (or (valid-effect? fx) (ishell-effect? fx))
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
  "Idempotently normalizes a canonical 10-family `:fx/*` (or `:fx/telemetry` IShell bridge)
   effect map. Non-maps and unrecognized tags never drop silently:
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

        (= :fx/telemetry tag)
        (if (= :diagnose (:op fx))
          (normalize-diagnose (merge (dissoc fx :fx/type :op :diagnostic)
                                     (when (map? (:diagnostic fx)) (:diagnostic fx))))
          (assoc fx
                 :fx/type :fx/emit
                 :channel (or (:channel fx) (if (= :rpc-reply (:op fx)) :reply :event))))

        :else
        {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw-tag tag :raw fx}))))

(defn normalize-effects
  "Normalizes a sequence of canonical effects into a vector of canonical `:fx/*` maps."
  [effects]
  (mapv normalize-effect (or effects [])))

(defn to-ishell-effects
  "Bridges canonical 10-family `:fx/*` effects onto the 6 BIP-048 `canonical-effect-families`
   so existing `IShell` implementations can execute normalized S1 effects with zero behavior change."
  [effects]
  (mapv (fn [raw]
          (let [fx (normalize-effect raw)]
            (case (:fx/type fx)
              :fx/send (assoc fx :fx/type :fx/stream :op (or (:op fx) :send))
              :fx/emit (assoc fx :fx/type :fx/telemetry :op (or (:op fx) :emit-event))
              :fx/diagnose {:fx/type :fx/telemetry :op :diagnose :diagnostic fx}
              :fx/exec (assoc fx :fx/type :fx/telemetry :op (or (:op fx) :exec))
              :fx/host (assoc fx :fx/type :fx/telemetry :op (or (:op fx) :host))
              fx)))
        (or effects [])))

;; =============================================================================
;; Return-Shape Lift Adapters -> `[state' canonical-effects]`
;; =============================================================================

(defn lift-commands-result
  "Lifts a `{:state s :commands cmds}` reducer map into `[s (normalize-effects cmds)]`."
  [{:keys [state commands]}]
  [state (normalize-effects commands)])

(defn lift-effects-result
  "Lifts a `{:state s :effects effs}` reducer map into `[s (normalize-effects effs)]`."
  [{:keys [state effects]}]
  [state (normalize-effects effects)])

(defn lift-light-result
  "Lifts a light-node `{:state s :response r :net-envelopes envs :stdout-events evts :effects effs}`
   map into `[s canonical-effects]` via `:fx/send` and `:fx/emit`."
  [{:keys [state response net-envelopes stdout-events effects]}]
  (let [send-fx (mapv (fn [env]
                        {:fx/type :fx/send
                         :op :net-envelope
                         :envelope env})
                      (or net-envelopes []))
        stdout-fx (mapv (fn [evt]
                          {:fx/type :fx/emit
                           :channel :stdout
                           :op :stdout-event
                           :event evt})
                        (or stdout-events []))
        resp-fx (if (some? response)
                  [{:fx/type :fx/emit
                    :channel :reply
                    :op :response
                    :payload response}]
                  [])
        extra-fx (normalize-effects effects)]
    [state (into [] (concat send-fx resp-fx stdout-fx extra-fx))]))

(defn lift-result
  "Polymorphically lifts legacy reducer return shapes (`[s fx]`, `{:state :commands}`,
   `{:state :effects}`, `{:state :response :net-envelopes :stdout-events}`) into canonical
   `[state' canonical-effects]`. Malformed results emit a counted `:invalid-reducer-result`."
  ([result] (lift-result nil result))
  ([fallback-state result]
   (cond
     (and (vector? result) (= 2 (count result)))
     [(first result) (normalize-effects (second result))]

     (and (map? result) (contains? result :state))
     (cond
       (contains? result :commands) (lift-commands-result result)
       (or (contains? result :net-envelopes)
           (contains? result :stdout-events)
           (contains? result :response)) (lift-light-result result)
       (contains? result :effects) (lift-effects-result result)
       :else [(:state result) []])

     :else
     [fallback-state [{:fx/type :fx/diagnose
                       :code :invalid-reducer-result
                       :severity :error
                       :raw result}]])))

;; =============================================================================
;; `mount` Lens Combinator
;; =============================================================================

(defn mount
  "Lifts a slice reducer `(sub-reducer slice event)` onto `path` inside a root state map,
   returning `(fn [root-state event] -> [root-state' canonical-effects])`.
   - Extracts `(get-in root-state path)` (initializing with `:init-fn` when `nil`).
   - Normalizes all emitted effects via `lift-result`.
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
             [slice' raw-fx] (lift-result slice0 (sub-reducer slice0 event))
             tagged-fx (mapv (fn [fx]
                               (if (and (= :fx/diagnose (:fx/type fx))
                                        (nil? (:scope fx)))
                                 (assoc fx :scope path-v)
                                 fx))
                             raw-fx)]
         [(assoc-in root-state path-v slice') tagged-fx])))))
