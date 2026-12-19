(ns bitecho.runtime
  "BIP-048 Wave 2: Pure `{:durable ... :ephemeral ...}` runtime coordinator and
   `SC-4` Persist-Before-Vote durable barrier.
   - Pure transition core (`init-runtime-state`, `strip-ephemeral-for-disk`,
     `request-durable-vote`, `handle-persist-completion`, `dispatch-runtime-event`).
   - Thin single-root-atom host loop (`create-runtime`, `enqueue-events!`, `<= 1` atom).
   - 0 wall-clock calls, 0 unseeded rand (`SC-1`, `SC-5`)."
  (:require [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.shell :as shell]))

(def ^:private ephemeral-only-keys
  "Keys that MUST never be serialized to disk (`SC-4a`)."
  #{:ephemeral :kernel/generations :persist :pending-sends :crypto-results :pending-queue})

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
      :ephemeral {:kernel/generations {}
                  :persist (kernel/init-persist-conn d')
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

(defn- normalize-diag-fx
  "Converts `:fx/diagnose` effects into canonical `:fx/telemetry` `:diagnose`
   effects for `IShell` execution while folding counts into `rt-state`."
  [rt-state effects]
  (let [[st' folded] (kernel/fold-diagnostics rt-state effects)
        shell-fx (mapv (fn [fx]
                         (if (= :fx/diagnose (:fx/type fx))
                           {:fx/type :fx/telemetry
                            :op :diagnose
                            :diagnostic fx}
                           fx))
                       folded)]
    [st' shell-fx]))

(defn- safe-long-int?
  "Returns true iff `x` is an integer within signed 64-bit `long` range (guards against BigInt overflow)."
  [x]
  (boolean (and (integer? x)
                (>= x -9223372036854775808)
                (<= x 9223372036854775807))))

(defn request-durable-vote
  "SC-4 Persist-Before-Vote Durable Barrier:
   - Rejects non-integer or out-of-range `:epoch`, nil/non-map `:vote-envelope`, or
     mismatched `(:epoch event)` vs `(:epoch :vote-envelope)` fail-closed (`M2`/`L2`).
   - Rejects any `:epoch` already recorded in `[:durable :voted-epochs]` fail-closed
     with `:double-vote-prevented` (equivocation safety across crash/restart).
   - Enforces `strip-ephemeral-for-disk` (`SC-4a` / `M1`) before constructing
     `:persist/request`, gating the outbound `:fx/stream` vote as `:pending-send`
     until `:persist/saved`."
  [rt-state event]
  (let [ep (:epoch event)
        env (:vote-envelope event)
        env-ep (when (map? env) (:epoch env))
        voted (set (or (get-in rt-state [:durable :voted-epochs]) #{}))]
    (cond
      (not (safe-long-int? ep))
      (normalize-diag-fx rt-state [{:fx/type :fx/diagnose
                                    :code :invalid-vote-epoch
                                    :epoch ep}])

      (not (map? env))
      (normalize-diag-fx rt-state [{:fx/type :fx/diagnose
                                    :code :invalid-vote-envelope
                                    :epoch (long ep)}])

      (or (not (safe-long-int? env-ep)) (not= (long ep) (long env-ep)))
      (normalize-diag-fx rt-state [{:fx/type :fx/diagnose
                                    :code :vote-epoch-mismatch
                                    :epoch (long ep)
                                    :envelope-epoch env-ep}])

      (contains? voted (long ep))
      (normalize-diag-fx rt-state [{:fx/type :fx/diagnose
                                    :code :double-vote-prevented
                                    :epoch (long ep)}])

      :else
      (let [candidate-durable (-> (:durable rt-state)
                                  (assoc :epoch (max (long (or (get-in rt-state [:durable :epoch]) 0)) (long ep)))
                                  (update :voted-epochs (fnil conj #{}) (long ep)))
            san (sanitize-persist-durable candidate-durable)]
        (if-not (:ok? san)
          (normalize-diag-fx rt-state [{:fx/type :fx/diagnose
                                        :code (:code san)
                                        :forbidden-keys (:forbidden-keys san)}])
          (let [next-durable (:durable san)
                pending-send {:fx/type :fx/stream
                              :op :send
                              :stream-id (or (:stream-id event) "bft-mesh")
                              :topic :streamlet/vote
                              :payload env}
                pconn (get-in rt-state [:ephemeral :persist])
                [pconn' fx] (kernel/transition-persist pconn {:op :persist/request
                                                              :durable next-durable
                                                              :pending-send pending-send})
                st1 (-> rt-state
                        (assoc :durable (:durable pconn'))
                        (assoc-in [:ephemeral :persist] pconn'))]
            (normalize-diag-fx st1 fx)))))))

(defn handle-persist-completion
  "SC-4 / SC-4b: Handles `:persist/saved` or `:persist/failed` from `IShell`.
   - On `:persist/saved`: commits `:durable` and releases gated `:pending-sends`
     (converting `:fx/release-sends` into their underlying `:fx/stream`/`:fx/telemetry` effects).
   - On `:persist/failed`: rolls `:durable` back to `:committed`, suppresses all
     dependent sends, increments `:gen` to fence late callbacks, and folds `:fx/diagnose`."
  [rt-state event]
  (let [pconn (get-in rt-state [:ephemeral :persist])
        [pconn' raw-fx] (kernel/transition-persist pconn event)
        expanded-fx (reduce
                     (fn [acc fx]
                       (if (= :fx/release-sends (:fx/type fx))
                         (into acc (map :send (:sends fx)))
                         (conj acc fx)))
                     []
                     raw-fx)
        st1 (-> rt-state
                (assoc :durable (:durable pconn'))
                (assoc-in [:ephemeral :persist] pconn'))]
    (normalize-diag-fx st1 expanded-fx)))

(defn dispatch-runtime-event
  "Pure single-event runtime router: `(dispatch-runtime-event rt-state event) -> [rt-state' shell-fx]`."
  [rt-state event]
  (case (:op event)
    :vote/propose
    (request-durable-vote rt-state event)

    (:persist/saved :persist/failed)
    (handle-persist-completion rt-state event)

    (let [[st' fx] (kernel/step-one rt-state event)]
      (normalize-diag-fx st' fx))))

(defn vote-shaped-command?
  "SC-4: Returns true iff `cmd` is a BFT consensus vote/proposal command (`:send-vote` or `:send-propose`)
   that MUST pass through the durable persist-before-vote barrier before network transmission."
  [cmd]
  (boolean (and (map? cmd)
                (contains? #{:send-vote :send-propose} (:type cmd)))))

(defn vote-command-epoch
  "SC-4: Extracts the integer epoch from an outbound BFT consensus command
   (`:send-vote` or `:send-propose`), or returns `nil` for non-vote commands."
  [cmd]
  (when (map? cmd)
    (let [ep (case (:type cmd)
               :send-vote (get-in cmd [:vote :epoch])
               :send-propose (get-in cmd [:block :epoch])
               nil)]
      (when (safe-long-int? ep)
        (long ep)))))

(defn merge-voted-floor-into-state
  "SC-4 boot merge: unions durable `:voted-epochs` from `voted-floor.fressian`
   into a restored validator `state` map so a lagged 60s snapshot can never cause
   post-restart equivocation."
  [state floor-durable]
  (let [base (if (map? state) state {})
        floor-voted (set (filter safe-long-int? (or (:voted-epochs floor-durable) #{})))
        base-voted (set (or (:voted-epochs base) #{}))
        merged-voted (into base-voted (map long floor-voted))]
    (assoc base :voted-epochs merged-voted)))

(defn step-runtime
  "Pure batch runtime transition: `(step-runtime rt-state events) -> {:state rt-state' :effects shell-fx}`."
  [rt-state events]
  (let [[st' fx]
        (reduce
         (fn [[st acc] ev]
           (let [[st1 efx] (dispatch-runtime-event st ev)]
             [st1 (into acc efx)]))
         [rt-state []]
         (or events []))]
    {:state st'
     :effects fx}))

;; ---------------------------------------------------------------------------
;; Thin Single-Root-Atom Host Coordinator (SC-1: <= 1 root atom per runtime)
;; ---------------------------------------------------------------------------

(defn create-runtime
  "Creates a runtime instance with a single `{:durable ... :ephemeral ...}` root atom
   bound to `shell` (implementing `bitecho.shell/IShell`)."
  [initial-durable shell-impl]
  {:state-atom (atom (init-runtime-state initial-durable))
   :shell shell-impl})

(defn enqueue-events!
  "Applies `events` atomically through pure `step-runtime` and dispatches resulting
   canonical `:fx/*` effects to `IShell` outside the state transition."
  [rt events]
  (when (seq events)
    (let [dispatched-fx
          (loop [old-st @(:state-atom rt)]
            (let [{:keys [state effects]} (step-runtime old-st events)]
              (if (compare-and-set! (:state-atom rt) old-st state)
                effects
                (recur @(:state-atom rt)))))
          {:keys [valid invalid]} (shell/partition-effects dispatched-fx)
          invalid-diag-fx (when (seq invalid)
                            (let [diags (mapv (fn [bad]
                                                {:fx/type :fx/diagnose
                                                 :code :unknown-effect-family
                                                 :fx-type (:fx/type bad)})
                                              invalid)]
                              (swap! (:state-atom rt)
                                     (fn [st]
                                       (first (kernel/fold-diagnostics st diags))))
                              (mapv (fn [d]
                                      {:fx/type :fx/telemetry
                                       :op :diagnose
                                       :diagnostic d})
                                    diags)))
          all-valid (into valid (or invalid-diag-fx []))]
      (when (and (seq all-valid) (:shell rt))
        (shell/exec-effects! (:shell rt) all-valid #(enqueue-events! rt %)))
      dispatched-fx)))
