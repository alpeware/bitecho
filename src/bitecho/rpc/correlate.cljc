(ns bitecho.rpc.correlate
  "BIP-059 Phase A Wave S4 (`S4a-1`): Pure Sans-IO Unified Client Call Correlation Reducer.
   Replaces fragmented client pending maps with one generation-fenced correlation table:
   - Keyed by `[peer-key req-id]` (eliminates cross-peer `req-id` collision/spoofing).
   - Dual generation fence: global `:generation` (transport reset) + `:peer-generations`
     per-peer session reset (closing Session 1 never disturbs Session 2).
   - Supports both 1-arity global `(bump-generation state)` and 2-arity per-peer
     `(bump-generation state peer-key)`.
   - Bounded by `:max-pending` (default `256`), `0` atoms, `0` wall-clock, `0` SCI/Edamame,
     `0` direct `:diagnostics` updates (emits canonical `bitecho.schema` effects only)."
  (:require [bitecho.schema :as schema]
            [clojure.string :as str]))

(def ^:const default-max-pending
  "Default maximum simultaneous in-flight client RPC calls."
  256)

(def ^:const default-timeout-ms
  "Default client RPC timeout in milliseconds."
  30000)

(def ^:const default-max-peer-generations
  "Default maximum tracked peer generation entries (idle peers evicted FIFO)."
  4096)

(defn- non-blank-key
  [x]
  (when (and (some? x) (not (str/blank? (str x))))
    (str/trim (str x))))

(defn init-correlate-state
  "Initializes a pure Sans-IO client Call correlation table."
  ([] (init-correlate-state {}))
  ([opts]
   (let [m (when (map? opts) opts)
         max-p (:max-pending m)
         ttl (:default-timeout-ms m)
         max-pg (:max-peer-generations m)]
     {:generation 1
      :peer-generations {}
      :peer-gen-order []
      :pending {}
      :max-pending (long (max 1 (if (schema/safe-long-int? max-p) (long max-p) default-max-pending)))
      :default-timeout-ms (long (max 1 (if (schema/safe-long-int? ttl) (long ttl) default-timeout-ms)))
      :max-peer-generations (long (max 1 (if (schema/safe-long-int? max-pg) (long max-pg) default-max-peer-generations)))})))

(defn peer-generation
  "Returns the active dual generation tuple `[global-gen peer-gen]` for `peer-key`."
  [state peer-key]
  [(schema/long0 (:generation state) 1)
   (long (get-in state [:peer-generations peer-key] 1))])

(defn bump-generation
  "Resets client correlation generation and aborts affected pending calls cleanly:
   - 1-arity `(bump-generation state)`: global transport reset; bumps `:generation` and aborts all pending calls.
   - 2-arity `(bump-generation state peer-key)`: per-peer session reset; bumps `[:peer-generations peer-key]`
     and aborts ONLY `peer-key`'s pending calls (leaving sibling peers completely untouched).
     Idle peer generation entries are FIFO-evicted down to `:max-peer-generations` while active peers
     with live pending calls are retained (bounded by `:max-pending`)."
  ([state]
   (let [next-gen (inc (schema/long0 (:generation state) 1))
         dropped (vals (:pending state))
         fx (into [(schema/diag-fx :rpc-global-generation-bumped :info {:generation next-gen :aborted-count (count dropped)})]
                  (mapcat (fn [entry]
                            [(schema/diag-fx :rpc-pending-aborted-by-reset
                                             {:peer-key (:peer-key entry)
                                              :req-id (:req-id entry)
                                              :op (:op entry)
                                              :reason :global-reset})
                             {:fx/type :fx/emit
                              :topic :rpc/error
                              :peer-key (:peer-key entry)
                              :req-id (:req-id entry)
                              :op (:op entry)
                              :error :rpc-transport-reset}])
                          dropped))]
     [(assoc state :generation next-gen :pending {}) fx]))
  ([state peer-key]
   (let [pk (non-blank-key peer-key)]
     (if-not pk
       [state [(schema/diag-fx :rpc-invalid-peer-key {:peer-key peer-key})]]
       (let [next-pgen (inc (long (get-in state [:peer-generations pk] 1)))
             [to-drop to-keep]
             (reduce-kv (fn [[d k] [p _ :as key-pair] entry]
                          (if (= p pk)
                            [(conj d entry) k]
                            [d (assoc k key-pair entry)]))
                        [[] {}]
                        (:pending state))
             fx (into [(schema/diag-fx :rpc-peer-generation-bumped :info
                                       {:peer-key pk :peer-generation next-pgen :aborted-count (count to-drop)})]
                      (mapcat (fn [entry]
                                [(schema/diag-fx :rpc-pending-aborted-by-reset
                                                 {:peer-key pk
                                                  :req-id (:req-id entry)
                                                  :op (:op entry)
                                                  :reason :peer-reset})
                                 {:fx/type :fx/emit
                                  :topic :rpc/error
                                  :peer-key pk
                                  :req-id (:req-id entry)
                                  :op (:op entry)
                                  :error :rpc-peer-reset}])
                              to-drop))
             pg0 (assoc (:peer-generations state) pk next-pgen)
             ord0 (let [o (vec (or (:peer-gen-order state) []))]
                    (if (contains? (:peer-generations state) pk) o (conj o pk)))
             max-pg (schema/long0 (:max-peer-generations state) default-max-peer-generations)
             active-peers (into #{} (map first) (keys to-keep))
             [pg1 ord1]
             (if (<= (count ord0) max-pg)
               [pg0 ord0]
               (loop [rem-o ord0
                      m pg0
                      kept []]
                 (if (or (empty? rem-o) (<= (+ (count kept) (count rem-o)) max-pg))
                   [m (into kept rem-o)]
                   (let [cand (first rem-o)]
                     (if (or (= cand pk) (contains? active-peers cand))
                       (recur (subvec rem-o 1) m (conj kept cand))
                       (recur (subvec rem-o 1) (dissoc m cand) kept))))))]
         [(assoc state
                 :peer-generations pg1
                 :peer-gen-order ord1
                 :pending to-keep)
          fx])))))

(defn transition
  "Single pure Sans-IO state transition `(transition state event) -> [new-state canonical-fx]`.
   Events: `:call/send`, `:call/reply`, `:call/tick`, `:call/reset-peer`, `:call/reset-all`."
  [state event]
  (case (:type event)
    :call/send
    (let [pk (non-blank-key (:peer-key event))
          rid (non-blank-key (:req-id event))
          now-ms (if (schema/safe-long-int? (:now-ms event)) (long (:now-ms event)) 0)
          raw-ttl (:timeout-ms event)
          ttl-ms (if (and (schema/safe-long-int? raw-ttl) (pos? (long raw-ttl)))
                   (long raw-ttl)
                   (long (:default-timeout-ms state)))
          key-pair [pk rid]
          max-p (long (:max-pending state))]
      (cond
        (or (nil? pk) (nil? rid))
        [state [(schema/diag-fx :rpc-invalid-call-key {:peer-key (:peer-key event) :req-id (:req-id event)})]]

        (contains? (:pending state) key-pair)
        [state [(schema/diag-fx :rpc-duplicate-pending-req-id {:peer-key pk :req-id rid})]]

        (>= (count (:pending state)) max-p)
        [state [(schema/diag-fx :rpc-pending-table-full {:peer-key pk :req-id rid :max-pending max-p})]]

        :else
        (let [gen-tuple (peer-generation state pk)
              deadline (+ now-ms ttl-ms)
              entry {:peer-key pk
                     :req-id rid
                     :op (:op event)
                     :gen-tuple gen-tuple
                     :sent-ms now-ms
                     :deadline-ms deadline
                     :meta (:meta event)}]
          [(assoc-in state [:pending key-pair] entry)
           [{:fx/type :fx/send
             :peer-key pk
             :req-id rid
             :op (:op event)
             :payload (:payload event)
             :generation gen-tuple}
            {:fx/type :fx/timer
             :timer-id [:rpc/timeout pk rid]
             :delay-ms ttl-ms
             :deadline-ms deadline
             :generation gen-tuple}]])))

    :call/reply
    (let [pk (non-blank-key (:peer-key event))
          rid (non-blank-key (:req-id event))
          key-pair [pk rid]
          entry (when (and pk rid) (get-in state [:pending key-pair]))
          ev-gen (:generation event)]
      (cond
        (nil? entry)
        [state [(schema/diag-fx :rpc-unmatched-reply {:peer-key pk :req-id rid})]]

        ;; Axiom 2852 L1 / Rule 4: :generation MUST be present and match (:gen-tuple entry)!
        (or (nil? ev-gen) (not= ev-gen (:gen-tuple entry)))
        ;; Rule 4 / H2a: stale/missing generation callback NEVER drops or mutates a live pending entry!
        [state [(schema/diag-fx :rpc-stale-reply-dropped
                                {:peer-key pk
                                 :req-id rid
                                 :expected-generation (:gen-tuple entry)
                                 :actual-generation ev-gen})]]

        :else
        [(update state :pending dissoc key-pair)
         [{:fx/type :fx/emit
           :topic :rpc/reply
           :peer-key pk
           :req-id rid
           :op (:op entry)
           :ok? (boolean (:ok? event))
           :result (:result event)
           :error (:error event)
           :settlement-receipt (:settlement-receipt event)
           :meta (:meta entry)}]]))

    :call/tick
    (let [now-ms (if (schema/safe-long-int? (:now-ms event)) (long (:now-ms event)) 0)
          [expired kept]
          (reduce-kv (fn [[exp kp] k entry]
                       (if (>= now-ms (long (:deadline-ms entry)))
                         [(conj exp entry) kp]
                         [exp (assoc kp k entry)]))
                     [[] {}]
                     (:pending state))
          fx (vec (mapcat (fn [entry]
                            [(schema/diag-fx :rpc-call-timeout
                                             {:peer-key (:peer-key entry)
                                              :req-id (:req-id entry)
                                              :op (:op entry)
                                              :deadline-ms (:deadline-ms entry)
                                              :now-ms now-ms})
                             {:fx/type :fx/emit
                              :topic :rpc/timeout
                              :peer-key (:peer-key entry)
                              :req-id (:req-id entry)
                              :op (:op entry)
                              :error :rpc-timeout}])
                          expired))]
      [(assoc state :pending kept) fx])

    :call/reset-peer
    (bump-generation state (:peer-key event))

    :call/reset-all
    (bump-generation state)

    [state [(schema/diag-fx :rpc-unknown-correlate-event {:event-type (:type event)})]]))
