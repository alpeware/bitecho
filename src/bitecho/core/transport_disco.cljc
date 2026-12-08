(ns bitecho.core.transport-disco
  "BIP-042 Stage 1: Pure Sans-IO Transport Discovery Sub-Reducer (composed inside `conn.cljc`)."
  (:require [clojure.string :as str]))

(def default-skew-tolerance-ms
  "Default clock-skew tolerance for transport descriptor expiry (`120000 ms`)."
  120000)

(def browser-allowed-transports
  "Allowed transport kinds for browser runtimes (never `:tcp` or `:udp`)."
  #{:webrtc :http-relay})

(defn init-disco-state
  "Initializes the pure bounded transport discovery sub-state."
  ([] (init-disco-state {}))
  ([_opts]
   {:floor-ready? false
    :cold-boot? false
    :floor-generation 0
    :max-entries 256
    :seeds #{}
    :pending-cold {}
    :hwm {}
    :tick 0}))

(defn build-floor-snapshot
  "Builds a generation-tagged anti-rollback floor snapshot (never persists liveness)."
  [_disco _generation]
  {:generation 0 :floors {}})

(defn select-transports
  "Pure runtime-filtered transport selector."
  [_disco _pk _runtime]
  {:transports [] :effects []})

(defn transition-disco
  "Pure `(transition disco event) -> [disco' effects]` sub-reducer."
  [disco _event]
  [disco []])
