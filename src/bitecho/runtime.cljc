(ns bitecho.runtime
  "BIP-048 Wave 2: Pure `{:durable ... :ephemeral ...}` runtime coordinator and
   `SC-4` Persist-Before-Vote durable barrier.
   - Pure transition core (`init-runtime-state`, `strip-ephemeral-for-disk`,
     `request-durable-vote`, `handle-persist-completion`, `dispatch-runtime-event`).
   - Thin single-root-atom host loop (`create-runtime`, `enqueue-events!`, `<= 1` atom).
   - 0 wall-clock calls, 0 unseeded rand (`SC-1`, `SC-5`)."
  (:require [bitecho.fx :as fx]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def ^:private ephemeral-only-keys
  "Keys that MUST never be serialized to disk (`SC-4a`)."
  #{:ephemeral :diagnostics :connected? :connection-error :conns :kernel
    :kernel/generations :persist :pending-sends :crypto-pending :crypto-results :pending-queue})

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

(defn- parse-binding-id
  [m k]
  (if-not (contains? m k)
    {:state :absent :value nil}
    (let [v (get m k)]
      (cond
        (nil? v) {:state :absent :value nil}
        (and (string? v) (not (str/blank? v))) {:state :valid :value (str/lower-case (str/trim v))}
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
        sk (parse-binding-id m :state-pubkey)]
    (cond
      (some #(= :malformed (:state %)) [kp sp kk sk])
      {:ok? false
       :error :malformed-state-binding
       :diagnose {:fx/type :fx/diagnose
                  :code :malformed-state-binding}}

      (and (= :valid (:state sp)) (not= :valid (:state kp)))
      {:ok? false
       :error :keystore-missing-for-state
       :state-principal (:value sp)
       :diagnose {:fx/type :fx/diagnose
                  :code :keystore-missing-for-state
                  :state-principal (:value sp)}}

      (and (= :valid (:state sk)) (not= :valid (:state kk)))
      {:ok? false
       :error :keystore-missing-for-state
       :state-pubkey (:value sk)
       :diagnose {:fx/type :fx/diagnose
                  :code :keystore-missing-for-state
                  :state-pubkey (:value sk)}}

      (and (= :valid (:state kp)) (= :valid (:state sp)) (not= (:value kp) (:value sp)))
      {:ok? false
       :error :keystore-state-desync
       :keystore-principal (:value kp)
       :state-principal (:value sp)
       :diagnose {:fx/type :fx/diagnose
                  :code :keystore-state-desync
                  :keystore-principal (:value kp)
                  :state-principal (:value sp)}}

      (and (= :valid (:state kk)) (= :valid (:state sk)) (not= (:value kk) (:value sk)))
      {:ok? false
       :error :keystore-state-desync
       :keystore-pubkey (:value kk)
       :state-pubkey (:value sk)
       :diagnose {:fx/type :fx/diagnose
                  :code :keystore-state-desync
                  :keystore-pubkey (:value kk)
                  :state-pubkey (:value sk)}}

      :else
      {:ok? true})))

(defn- normalize-node-role
  [role]
  (cond
    (keyword? role) (keyword (str/lower-case (name role)))
    (and (string? role) (not (str/blank? role))) (keyword (str/lower-case (str/trim role)))
    :else nil))

(defn- volatile-tmp-path?
  [dir]
  (when (and (string? dir) (not (str/blank? dir)))
    (let [norm (-> (str/trim dir)
                   str/lower-case
                   (str/replace #"\\+" "/")
                   (str/replace #"/+" "/")
                   (str/replace #"^\./" "")
                   (str/replace #"/$" ""))]
      (boolean (or (= norm "/tmp")
                   (str/starts-with? norm "/tmp/")
                   (= norm "/private/tmp")
                   (str/starts-with? norm "/private/tmp/")
                   (= norm "/var/tmp")
                   (str/starts-with? norm "/var/tmp/")
                   (= norm "/dev/shm")
                   (str/starts-with? norm "/dev/shm/")
                   (= norm "/run/user")
                   (str/starts-with? norm "/run/user/")
                   (= norm "tmp")
                   (str/starts-with? norm "tmp/"))))))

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
  [x]
  (schema/safe-long-int? x))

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
  "SC-4: Returns true iff `cmd` is a BFT consensus vote/proposal command or canonical `:fx/send`
   (`:send-vote` or `:send-propose`) that MUST pass through the durable persist-before-vote barrier
   before network transmission."
  [cmd]
  (boolean (and (map? cmd)
                (let [op (if (= :fx/send (:fx/type cmd)) (:op cmd) (:type cmd))]
                  (contains? #{:send-vote :send-propose} op)))))

(defn vote-command-epoch
  "SC-4: Extracts the integer epoch from an outbound BFT consensus command or canonical `:fx/send`
   (`:send-vote` or `:send-propose`), or returns `nil` for non-vote commands."
  [cmd]
  (when (map? cmd)
    (let [op (if (= :fx/send (:fx/type cmd)) (:op cmd) (:type cmd))
          ep (case op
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

(defn step-validator-root
  "Pure atomic validator root reducer (`SC-4b` + `INC-2026-12-28` wire-generation guard):
   Steps `root0` with `ev` via `kernel/step-chain-event` using shell-owned `cur-gen`
   (NEVER trusting wire `:generation` or `:ingress`), staging `:pending-vote-barrier`
   when `persist?` is true and vote-shaped commands are emitted."
  [root0 ev {:keys [from-network? persist?]}]
  (let [gcid (or (get-in root0 [:durable :chain :config :network-genesis-cid])
                 kernel/zero-genesis-cid)
        cur-gen (long (or (get-in root0 [:ephemeral :kernel/generations [gcid :chain]]) 1))
        res (try
              (kernel/step-chain-event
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
             (update-in [:durable :chain :event-errors-count] (fnil inc 0))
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
   bound to `shell` (implementing `bitecho.fx/IShell`)."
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
          {:keys [valid invalid]} (fx/partition-effects dispatched-fx)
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
        (fx/exec-effects! (:shell rt) all-valid #(enqueue-events! rt %)))
      dispatched-fx)))
