(ns bitecho.fx
  "BIP-059 Phase A Wave S1: Canonical 10-family `:fx/*` execution algebra,
   idempotent effect normalizer, return-shape lift adapters (`[state' effects]`),
   `mount` lens combinator, and `IShell` bridge.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (Rule 2).
   - Zero silent drops: every unknown or malformed effect normalizes to a counted
     `:fx/diagnose` (`:unknown-effect-kind`, Rule 5)."
  (:require [clojure.string :as str]))

(def effect-families
  "Canonical BIP-059 10-family `:fx/*` effect budget."
  #{:fx/send
    :fx/stream
    :fx/cas
    :fx/persist
    :fx/crypto
    :fx/timer
    :fx/exec
    :fx/host
    :fx/emit
    :fx/diagnose})

(defn valid-effect?
  "Returns true iff `fx` is a map whose `:fx/type` belongs to `effect-families`."
  [fx]
  (boolean (and (map? fx)
                (contains? effect-families (:fx/type fx)))))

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
  (let [code (or (:code fx) (:reason fx) (:error fx) :unknown-diagnostic)
        severity (or (:severity fx) :error)
        base (-> fx
                 (dissoc :effect :type :kind :reason :error)
                 (assoc :fx/type :fx/diagnose
                        :code code
                        :severity severity))]
    base))

(defn- kw-name-str
  [k]
  (cond
    (keyword? k) (name k)
    (string? k) k
    :else ""))

(defn normalize-effect
  "Idempotently normalizes a legacy or canonical effect map into the 10-family
   BIP-059 `:fx/*` algebra. Non-maps and unrecognized tags never drop silently:
   they become `{:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}`."
  [fx]
  (if-not (map? fx)
    {:fx/type :fx/diagnose
     :code :unknown-effect-kind
     :severity :error
     :raw fx}
    (let [tag (raw-effect-tag fx)
          tname (kw-name-str tag)]
      (cond
        ;; Already canonical :fx/diagnose (or legacy diagnose/audit/obs)
        (contains? #{:fx/diagnose :diagnose :audit :obs-record} tag)
        (normalize-diagnose fx)

        ;; Already one of the other 9 canonical families
        (contains? effect-families tag)
        (-> (strip-legacy-tag-keys fx)
            (assoc :fx/type tag))

        ;; Legacy BIP-048 :fx/telemetry -> :fx/emit (or :fx/diagnose when :op :diagnose)
        (= :fx/telemetry tag)
        (if (= :diagnose (:op fx))
          (normalize-diagnose (merge (dissoc fx :fx/type :op :diagnostic)
                                     (when (map? (:diagnostic fx)) (:diagnostic fx))))
          (-> (strip-legacy-tag-keys fx)
              (assoc :fx/type :fx/emit
                     :channel (or (:channel fx)
                                  (if (= :rpc-reply (:op fx)) :reply :event)))))

        ;; Stream family
        (= :fx/stream-open tag)
        (-> (strip-legacy-tag-keys fx) (assoc :fx/type :fx/stream :op :open))
        (= :fx/stream-send tag)
        (-> (strip-legacy-tag-keys fx) (assoc :fx/type :fx/stream :op :send))
        (= :fx/stream-recv tag)
        (-> (strip-legacy-tag-keys fx) (assoc :fx/type :fx/stream :op :recv))
        (= :fx/stream-close tag)
        (-> (strip-legacy-tag-keys fx) (assoc :fx/type :fx/stream :op :close))
        (contains? #{:stream-open :open-stream} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/stream :op :open))
        (contains? #{:stream-send} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/stream :op :send))
        (contains? #{:stream-recv} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/stream :op :recv))
        (contains? #{:stream-close :close-stream :close-node} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/stream :op :close))

        ;; Send family (:send, :send-*, :broadcast, :net-envelope, :relay-send, :http/replicate-*)
        (or (contains? #{:send :broadcast :net-envelope :relay-send :http/replicate-pointer :http/replicate-blob} tag)
            (str/starts-with? tname "send-"))
        (-> (strip-legacy-tag-keys fx)
            (dissoc :type)
            (assoc :fx/type :fx/send
                   :op (or (:op fx) tag)))

        ;; CAS family
        (contains? #{:fetch-blob :blob-get :get-chunk} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/cas :op :get))
        (contains? #{:cache-put :put-cache-blob :blob-put :put-chunk :eager-push} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/cas :op :put))
        (contains? #{:cas-stat :blob-stat} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/cas :op :stat))
        (contains? #{:cas-delete :blob-delete} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/cas :op :delete))

        ;; Persist family
        (or (contains? #{:wal-append :wal-append-fsync :save-root :save-state :save-snapshot} tag)
            (str/starts-with? tname "persist-"))
        (-> (strip-legacy-tag-keys fx)
            (dissoc :type)
            (assoc :fx/type :fx/persist
                   :op (or (:op fx) tag)))

        ;; Crypto family
        (or (contains? #{:crypto-sign :crypto-agree :verify-batch :sign :agree} tag)
            (str/starts-with? tname "crypto-"))
        (-> (strip-legacy-tag-keys fx)
            (dissoc :type)
            (assoc :fx/type :fx/crypto
                   :op (or (:op fx) tag)))

        ;; Timer family
        (contains? #{:timer-set :schedule-timer :set-timer} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/timer :op :set))
        (contains? #{:timer-cancel :cancel-timer} tag)
        (-> (strip-legacy-tag-keys fx) (dissoc :type) (assoc :fx/type :fx/timer :op :cancel))

        ;; Exec family
        (contains? #{:execute-plugin-invoke :execute-mealy-turn :dispatch-gateway-service} tag)
        (-> (strip-legacy-tag-keys fx)
            (dissoc :type)
            (assoc :fx/type :fx/exec
                   :op (or (:op fx) tag)))

        ;; Host family
        (contains? #{:kexec :swap-bundle :restart-node :apply-update} tag)
        (-> (strip-legacy-tag-keys fx)
            (dissoc :type)
            (assoc :fx/type :fx/host
                   :op (or (:op fx) tag)))

        ;; Emit family
        (contains? #{:emit :emit-event :rpc-reply :stdout :response :telemetry} tag)
        (-> (strip-legacy-tag-keys fx)
            (dissoc :type)
            (assoc :fx/type :fx/emit
                   :channel (or (:channel fx)
                                (case tag
                                  (:rpc-reply :response) :reply
                                  :stdout :stdout
                                  :event))
                   :op (or (:op fx) tag)))

        :else
        {:fx/type :fx/diagnose
         :code :unknown-effect-kind
         :severity :error
         :raw-tag tag
         :raw fx}))))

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
