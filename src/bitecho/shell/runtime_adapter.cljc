(ns bitecho.shell.runtime-adapter
  "BIP-059-S6-4: Pure Sans-IO `IShell` effect adapter & single-authority
   generation-fenced shell lifecycle state machine (`AGENTS.md` Rules 4 & 5).
   - 0 atoms, 0 wall-clock calls, 0 unseeded RNG, 0 direct I/O.
   - Executes all 6 canonical `:fx/*` families (`:fx/stream`, `:fx/cas`,
     `:fx/persist`, `:fx/crypto`, `:fx/timer`, `:fx/telemetry`) through
     injectable platform handlers with fail-closed zero-silent-drop diagnostics."
  (:require [bitecho.shell :as shell]))

(def ^:private fx-family->handler-key
  {:fx/stream :stream
   :fx/cas :cas
   :fx/persist :persist
   :fx/crypto :crypto
   :fx/timer :timer
   :fx/telemetry :telemetry})

(defn init-shell-lifecycle
  "Initializes a single-authority generation-tagged shell connection/persist lifecycle map.
   Never stores derived runtime liveness booleans (`:connected?`) as competing authorities;
   callers derive liveness solely from `(= :open (:phase state))` via `connected?`."
  ([]
   (init-shell-lifecycle {}))
  ([{:keys [peer-id] :or {peer-id :default}}]
   {:peer-id peer-id
    :phase :idle
    :generation 0
    :pending-persist nil
    :last-error nil
    :ignored-stale 0
    :dial-failures 0
    :close-count 0
    :dropped 0}))

(defn connected?
  "Derived liveness predicate over single-authority lifecycle state."
  [state]
  (= :open (:phase state)))

(defn- stale-gen-check
  [state event]
  (let [cur-gen (long (or (:generation state) 0))
        ev-gen (:generation event)]
    (and (some? ev-gen) (not= (long ev-gen) cur-gen))))

(defn transition-shell-lifecycle
  "Pure single-authority reducer `(transition-shell-lifecycle state event) -> [state' fx]`.
   Enforces monotonic `:generation`, ignores stale callbacks (`gen != current`) with
   a counted `:stale-generation-ignored` `:fx/diagnose` effect, and never fails silently."
  [state event]
  (let [st (if (map? state) state (init-shell-lifecycle))
        op (:op event)
        cur-gen (long (or (:generation st) 0))]
    (case op
      :dial-start
      (let [next-gen (inc cur-gen)]
        [(assoc st :phase :dialing :generation next-gen :last-error nil)
         [{:fx/type :fx/stream
           :op :dial
           :peer-id (:peer-id st)
           :generation next-gen}]])

      :reconnect
      (let [next-gen (inc cur-gen)]
        [(-> st
             (assoc :phase :dialing :generation next-gen :last-error nil)
             (update :close-count (fnil inc 0)))
         [{:fx/type :fx/stream
           :op :close-node
           :peer-id (:peer-id st)
           :generation cur-gen}
          {:fx/type :fx/stream
           :op :dial
           :peer-id (:peer-id st)
           :generation next-gen}]])

      :dial-open
      (if (stale-gen-check st event)
        [(-> st
             (update :ignored-stale (fnil inc 0))
             (update :dropped (fnil inc 0)))
         [{:fx/type :fx/diagnose
           :code :stale-generation-ignored
           :op :dial-open
           :expected-generation cur-gen
           :actual-generation (:generation event)}]]
        [(assoc st :phase :open :last-error nil)
         [{:fx/type :fx/telemetry
           :op :lifecycle-phase
           :peer-id (:peer-id st)
           :phase :open
           :generation cur-gen}]])

      :dial-fail
      (if (stale-gen-check st event)
        [(-> st
             (update :ignored-stale (fnil inc 0))
             (update :dropped (fnil inc 0)))
         [{:fx/type :fx/diagnose
           :code :stale-generation-ignored
           :op :dial-fail
           :expected-generation cur-gen
           :actual-generation (:generation event)}]]
        (let [err (or (:error event) :dial-failed)]
          [(-> st
               (assoc :phase :degraded :last-error err)
               (update :dial-failures (fnil inc 0))
               (update :dropped (fnil inc 0)))
           [{:fx/type :fx/diagnose
             :code :shell-dial-failed
             :error err
             :peer-id (:peer-id st)
             :generation cur-gen}]]))

      :close
      (if (stale-gen-check st event)
        [(-> st
             (update :ignored-stale (fnil inc 0))
             (update :dropped (fnil inc 0)))
         [{:fx/type :fx/diagnose
           :code :stale-generation-ignored
           :op :close
           :expected-generation cur-gen
           :actual-generation (:generation event)}]]
        [(-> st
             (assoc :phase :closed :last-error (:reason event))
             (update :close-count (fnil inc 0)))
         [{:fx/type :fx/stream
           :op :close-node
           :peer-id (:peer-id st)
           :generation cur-gen}
          {:fx/type :fx/telemetry
           :op :lifecycle-phase
           :peer-id (:peer-id st)
           :phase :closed
           :generation cur-gen}]])

      :persist-start
      (let [req-id (:req-id event)]
        [(assoc st :pending-persist {:req-id req-id :generation cur-gen})
         [{:fx/type :fx/persist
           :op :save
           :req-id req-id
           :generation cur-gen}]])

      :persist-ack
      (if (stale-gen-check st event)
        [(-> st
             (update :ignored-stale (fnil inc 0))
             (update :dropped (fnil inc 0)))
         [{:fx/type :fx/diagnose
           :code :stale-generation-ignored
           :op :persist-ack
           :expected-generation cur-gen
           :actual-generation (:generation event)}]]
        [(if (= (:req-id event) (get-in st [:pending-persist :req-id]))
           (assoc st :pending-persist nil :last-error nil)
           st)
         [{:fx/type :fx/telemetry
           :op :persist-committed
           :req-id (:req-id event)
           :generation cur-gen}]])

      :persist-fail
      (if (stale-gen-check st event)
        [(-> st
             (update :ignored-stale (fnil inc 0))
             (update :dropped (fnil inc 0)))
         [{:fx/type :fx/diagnose
           :code :stale-generation-ignored
           :op :persist-fail
           :expected-generation cur-gen
           :actual-generation (:generation event)}]]
        (let [err (or (:error event) :persist-failed)]
          [(-> st
               (assoc :pending-persist nil :last-error err)
               (update :dropped (fnil inc 0)))
           [{:fx/type :fx/diagnose
             :code :shell-persist-failed
             :error err
             :req-id (:req-id event)
             :generation cur-gen}]]))

      [(update st :dropped (fnil inc 0))
       [{:fx/type :fx/diagnose
         :code :unknown-shell-lifecycle-op
         :op op}]])))

(defn make-platform-shell
  "Constructs a concrete `bitecho.shell/IShell` implementation backed by a map of
   platform effect handlers `{:stream :cas :persist :crypto :timer :telemetry}`.
   - Validates every effect through `bitecho.shell/partition-effects`.
   - Never drops invalid, unhandled, or throwing effects silently: every failure
     enqueues a counted `:fx/diagnose` event via `enqueue-events!`."
  [handlers]
  (let [hmap (if (map? handlers) handlers {})]
    (reify shell/IShell
      (exec-effects! [_ effects enqueue-events!]
        (let [{:keys [valid invalid]} (shell/partition-effects effects)
              enq! (if (fn? enqueue-events!) enqueue-events! (fn [_] nil))]
          (when (seq invalid)
            (enq! (mapv (fn [bad-fx]
                          {:op :shell/diagnose
                           :fx/type :fx/diagnose
                           :code :invalid-shell-effect
                           :effect-type (:fx/type bad-fx)})
                        invalid)))
          (reduce
           (fn [acc fx]
             (let [hkey (get fx-family->handler-key (:fx/type fx))
                   hfn (get hmap hkey)]
               (if-not (fn? hfn)
                 (do
                   (enq! [{:op :shell/diagnose
                           :fx/type :fx/diagnose
                           :code :unhandled-shell-effect
                           :effect-type (:fx/type fx)
                           :effect-op (:op fx)}])
                   (update acc :unhandled inc))
                 (try
                   (hfn fx enq!)
                   (update acc :executed inc)
                   (catch #?(:clj Throwable :cljs :default) e
                     (enq! [{:op :shell/diagnose
                             :fx/type :fx/diagnose
                             :code :shell-effect-failed
                             :effect-type (:fx/type fx)
                             :effect-op (:op fx)
                             :error (or #?(:clj (.getMessage ^Throwable e)
                                           :cljs (.-message e))
                                        (str e))}])
                     (-> acc
                         (update :executed inc)
                         (update :errors inc)))))))
           {:executed 0 :errors 0 :unhandled 0 :invalid (count invalid)}
           valid))))))
