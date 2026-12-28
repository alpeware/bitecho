(ns bitecho.light-node.conn
  "Shared pure Sans-IO single-authority connection lifecycle reducer (`Rule 4`, `BIP-037` Wave 4 §A4).
   Consumed identically by Node.js (`node_main.cljs`), JVM (`shell/light_node.clj`),
   and browser/sim shells so zero connection state-machine logic is duplicated across shells."
  (:require [bitecho.core.transport-disco :as disco]
            [bitecho.fx :as fx]))

(defn init-conn-state
  "Initializes the pure single-authority connection lifecycle state map."
  []
  {:generation 0
   :phase :down
   :ok? false
   :channel-id nil
   :send-fn nil
   :node nil
   :error nil
   :last-error nil
   :dropped 0
   :ignored-stale 0
   :consecutive-send-failures 0
   :validator-id nil
   :validator-cursor 0
   :failover-count 0
   :disco (disco/init-disco-state)
   :diagnostics []})

(defn push-diagnostic
  "Appends a bounded diagnostic effect (max 64) to `conn`."
  [conn eff]
  (-> conn
      (assoc :last-diagnostic eff)
      (update :diagnostics (fn [ds] (vec (take-last 64 (conj (vec ds) eff)))))))

(defn transition-conn
  "Pure reducer transitioning connection lifecycle state and returning `[new-conn effects]`.
   Phases: `:down`, `:dialing`, `:open`, `:closing`, `:failed`.
   Ignores stale generation callbacks (`< (:generation event) (:generation conn)`) without mutating
   connection phase, liveness, or active resources, incrementing only `:ignored-stale`."
  [conn event]
  (let [conn (merge (init-conn-state) conn)]
    (if (and (contains? event :generation)
             (some? (:generation event))
             (< (:generation event) (:generation conn 0)))
      (let [eff {:fx/type :fx/diagnose :op :ignore-stale :code :ignore-stale :severity :info :generation (:generation event)}]
        [(-> conn
             (update :ignored-stale (fnil inc 0))
             (push-diagnostic eff))
         [eff]])
      (case (:type event)
        :dial-started
        (let [next-gen (long (or (:generation event) (inc (:generation conn 0))))
              node-to-close (:node conn)
              effects (if node-to-close
                        [{:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)}]
                        [])
              new-conn (assoc conn
                              :generation next-gen
                              :phase :dialing
                              :ok? false
                              :channel-id nil
                              :send-fn nil
                              :node nil
                              :error nil)]
          [new-conn effects])

        :dial-ok
        (let [node-to-close (:node conn)
              target-gen (long (or (:generation event) (:generation conn 0)))
              failed-nodes (vec (or (:failed-nodes event) []))
              failover-attempts (long (or (:failover-attempts event) (count failed-nodes)))
              failed-drop-count (long (count failed-nodes))
              diag-effects (mapv (fn [fn-info]
                                   {:fx/type :fx/diagnose
                                    :reason :dial-failover
                                    :validator-id (:validator-id fn-info)
                                    :error (or (:error fn-info) "listener-disabled")})
                                 failed-nodes)
              effects (cond-> (if (and node-to-close (not= node-to-close (:node event)))
                                [{:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)}]
                                [])
                        (seq diag-effects) (into diag-effects))
              new-conn (-> (assoc conn
                                  :generation target-gen
                                  :phase :open
                                  :ok? true
                                  :channel-id (:channel-id event)
                                  :send-fn (:send-fn event)
                                  :node (:node event)
                                  :validator-id (:validator-id event)
                                  :transport (:transport event)
                                  :failover-count (+ (:failover-count conn 0) failover-attempts)
                                  :dropped (+ (:dropped conn 0) failed-drop-count)
                                  :consecutive-send-failures 0
                                  :error nil)
                           (as-> c (reduce push-diagnostic c diag-effects)))]
          [new-conn effects])

        :dial-failed
        (let [err (or (:error event) "listener-disabled")
              node-to-close (or (:node event) (:node conn))
              diag-eff {:fx/type :fx/diagnose :reason :dial-failed :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err
                                  :dropped (inc (:dropped conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :on-close
        (let [err (or (:error event) "connection-closed")
              node-to-close (:node conn)
              diag-eff {:fx/type :fx/diagnose :reason :on-close :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err)
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :encode-failed
        (let [err (or (:error event) "encode-failed")
              diag-eff {:fx/type :fx/diagnose :reason :encode-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (:dropped conn 0))
                                  :consecutive-send-failures (inc (:consecutive-send-failures conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :send-rejected
        (let [err (or (:error event) "send-rejected")
              diag-eff (cond-> {:fx/type :fx/diagnose
                                :reason :send-rejected
                                :error err}
                         (some? (:status event)) (assoc :status (:status event)))
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :send-failed
        (let [err (or (:error event) "send-failed")
              node-to-close (:node conn)
              diag-eff {:fx/type :fx/diagnose :reason :send-failed :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err
                                  :dropped (inc (:dropped conn 0))
                                  :consecutive-send-failures (inc (:consecutive-send-failures conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :persist-failed
        (let [err (or (:error event) "persist-failed")
              diag-eff {:fx/type :fx/diagnose :reason :persist-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :legacy-nippy-snapshot-rejected
        (let [err (or (:error event) "legacy-nippy-snapshot-rejected")
              diag-eff {:fx/type :fx/diagnose :reason :legacy-nippy-snapshot-rejected :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :auto-sync-failed
        (let [err (or (:error event) "auto-sync-failed")
              diag-eff {:fx/type :fx/diagnose :reason :auto-sync-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err)
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :finalized-epoch-stalled
        (let [diag-eff (or (:diagnose event)
                           {:fx/type :fx/diagnose
                            :type :diagnose
                            :reason :finalized-epoch-stalled
                            :finalized-epoch (:finalized-epoch event)
                            :stall-duration-ms (:stall-duration-ms event)})
              new-conn (-> conn
                           (assoc :last-error "finalized-epoch-stalled")
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :disco/floor-loaded
        (let [[new-disco effs] (disco/transition-disco (:disco conn) (assoc event :type :floor-loaded))
              diag-cnt (count (filter fx/diagnose? effs))
              new-conn (-> conn
                           (assoc :disco new-disco)
                           (cond-> (pos? diag-cnt)
                             (update :dropped (fnil + 0) diag-cnt))
                           (as-> c (reduce push-diagnostic c effs)))]
          [new-conn effs])

        :disco/descriptor-received
        (let [[new-disco effs] (disco/transition-disco (:disco conn) (assoc event :type :descriptor-received))
              diag-cnt (count (filter fx/diagnose? effs))
              last-err (some :reason effs)
              new-conn (-> conn
                           (assoc :disco new-disco)
                           (cond-> last-err (assoc :last-error (name last-err))
                                   (pos? diag-cnt) (update :dropped (fnil + 0) diag-cnt))
                           (as-> c (reduce push-diagnostic c effs)))]
          [new-conn effs])

        :shutdown
        (let [node-to-close (:node conn)
              effects (if node-to-close
                        [{:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)}]
                        [])
              new-conn (assoc conn
                              :phase :down
                              :ok? false
                              :channel-id nil
                              :send-fn nil
                              :node nil
                              :error nil)]
          [new-conn effects])

        [conn []]))))
