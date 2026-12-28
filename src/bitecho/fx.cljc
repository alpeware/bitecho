(ns bitecho.fx
  "BIP-059 Phase A Wave S1: Canonical 10-family `:fx/*` execution algebra,
   idempotent effect normalizer, return-shape lift adapters (`[state' effects]`),
   `mount` lens combinator, and `IShell` bridge.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (Rule 2).
   - Zero silent drops: every unknown or malformed effect normalizes to a counted
     `:fx/diagnose` (`:unknown-effect-kind`, Rule 5)."
  (:require [bitecho.schema :as schema]
            [clojure.string :as str]))

(def effect-families
  "Canonical BIP-059 10-family `:fx/*` effect budget (single source: `bitecho.schema/effect-families`)."
  schema/effect-families)

(def valid-effect?
  "Returns true iff `fx` conforms to `bitecho.schema/effect-registry`."
  schema/valid-effect?)

(defn diagnose?
  "Returns true iff `e` is a canonical `{:fx/type :fx/diagnose ...}` or legacy `{:effect :diagnose ...}` effect."
  [e]
  (boolean (and (map? e)
                (or (= :fx/diagnose (:fx/type e))
                    (= :diagnose (:effect e))))))

(defn partition-effects
  "Partitions a sequence of effect maps into `{:valid [...] :invalid [...]}`."
  [effects]
  (reduce
   (fn [acc fx]
     (if (valid-effect? fx)
       (update acc :valid conj fx)
       (update acc :invalid conj fx)))
   {:valid [] :invalid []}
   (or effects [])))

(defn- raw-effect-tag
  [fx]
  (or (:fx/type fx) (:effect fx) (:type fx) (:kind fx)))

(defn- strip-legacy-tag-keys
  [fx]
  (dissoc fx :effect :kind))

(defn- normalize-diagnose
  [fx]
  (assoc (dissoc fx :effect :type :kind :reason :error)
         :fx/type :fx/diagnose
         :code (or (:code fx) (:reason fx) (:error fx) :unknown-diagnostic)
         :severity (or (:severity fx) :error)))

(defn- kw-name-str
  [k]
  (cond
    (keyword? k) (name k)
    (string? k) k
    :else ""))

(def ^:private exact-tag->fx-op
  {:fx/stream-open [:fx/stream :open]
   :fx/stream-send [:fx/stream :send]
   :fx/stream-recv [:fx/stream :recv]
   :fx/stream-close [:fx/stream :close]
   :stream-open [:fx/stream :open]
   :open-stream [:fx/stream :open]
   :stream-send [:fx/stream :send]
   :stream-recv [:fx/stream :recv]
   :stream-close [:fx/stream :close]
   :close-stream [:fx/stream :close]
   :close-node [:fx/stream :close]
   :fetch-blob [:fx/cas :get]
   :blob-get [:fx/cas :get]
   :get-chunk [:fx/cas :get]
   :cache-put [:fx/cas :put]
   :put-cache-blob [:fx/cas :put]
   :blob-put [:fx/cas :put]
   :put-chunk [:fx/cas :put]
   :eager-push [:fx/cas :put]
   :cas-stat [:fx/cas :stat]
   :blob-stat [:fx/cas :stat]
   :cas-delete [:fx/cas :delete]
   :blob-delete [:fx/cas :delete]
   :timer-set [:fx/timer :set]
   :schedule-timer [:fx/timer :set]
   :set-timer [:fx/timer :set]
   :timer-cancel [:fx/timer :cancel]
   :cancel-timer [:fx/timer :cancel]})

(defn normalize-effect
  "Idempotently normalizes a legacy or canonical effect map into the 10-family
   BIP-059 `:fx/*` algebra. Non-maps and unrecognized tags never drop silently:
   they become `{:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}`."
  [fx]
  (if-not (map? fx)
    {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}
    (let [tag (raw-effect-tag fx)
          tname (kw-name-str tag)
          retag (fn [ft op] (assoc (dissoc fx :effect :kind :type) :fx/type ft :op op))]
      (cond
        (#{:fx/diagnose :diagnose :audit :obs-record} tag)
        (normalize-diagnose fx)

        (effect-families tag)
        (assoc (strip-legacy-tag-keys fx) :fx/type tag)

        (= :fx/telemetry tag)
        (if (= :diagnose (:op fx))
          (normalize-diagnose (merge (dissoc fx :fx/type :op :diagnostic)
                                     (when (map? (:diagnostic fx)) (:diagnostic fx))))
          (assoc (strip-legacy-tag-keys fx)
                 :fx/type :fx/emit
                 :channel (or (:channel fx) (if (= :rpc-reply (:op fx)) :reply :event))))

        (contains? exact-tag->fx-op tag)
        (let [[ft op] (get exact-tag->fx-op tag)]
          (if (str/starts-with? (str tag) ":fx/")
            (assoc (strip-legacy-tag-keys fx) :fx/type ft :op op)
            (retag ft op)))

        (or (#{:send :broadcast :net-envelope :relay-send :http/replicate-pointer :http/replicate-blob} tag)
            (str/starts-with? tname "send-"))
        (retag :fx/send (or (:op fx) tag))

        (or (#{:wal-append :wal-append-fsync :save-root :save-state :save-snapshot} tag)
            (str/starts-with? tname "persist-"))
        (retag :fx/persist (or (:op fx) tag))

        (or (#{:crypto-sign :crypto-agree :verify-batch :sign :agree} tag)
            (str/starts-with? tname "crypto-"))
        (retag :fx/crypto (or (:op fx) tag))

        (#{:execute-plugin-invoke :execute-mealy-turn :dispatch-gateway-service} tag)
        (retag :fx/exec (or (:op fx) tag))

        (#{:kexec :swap-bundle :restart-node :apply-update} tag)
        (retag :fx/host (or (:op fx) tag))

        (#{:emit :emit-event :rpc-reply :stdout :response :telemetry} tag)
        (assoc (retag :fx/emit (or (:op fx) tag))
               :channel (or (:channel fx)
                            (case tag (:rpc-reply :response) :reply :stdout :stdout :event)))

        :else
        {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw-tag tag :raw fx}))))

(defn normalize-effects
  "Normalizes a sequence of legacy/canonical effects into a vector of canonical `:fx/*` maps."
  [effects]
  (mapv normalize-effect (or effects [])))

(defn to-ishell-effects
  "Bridges canonical 10-family `:fx/*` effects onto the 6 BIP-048 `bitecho.shell/canonical-effect-families`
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
