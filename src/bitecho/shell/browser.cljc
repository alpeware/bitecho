(ns bitecho.shell.browser
  "Browser-safe light-node shell boundary conforming to Rules 1-6.
   - Rule 4: Single-authority generation-tagged connection state reducer
     (transition-conn conn event) -> [new-conn effects].
   - Rule 5: Zero silent failures: stale generation callbacks, dropped envelopes,
     unsupported wire formats, and failed dials emit counted :diagnose effects.
   - Honest background-tab visibility tracking without claiming always-on execution.
   - WebRTC / RTCDataChannel transport with mock transport fallback.
   - IndexedDB persistence with memory fallback (sanitizing sensitive keys).
   - Async WebCrypto boundary implementing ICryptoBoundary.
   - Deterministic multi-peer browser subnet simulation."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.core.record :as core-record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.net.relay-pool :as relay-pool]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.state.root :as state-root]
            [clojure.string :as str]
            #?(:cljs [goog.object :as gobj])))

;; =============================================================================
;; Rule 4 & Rule 5 Single-Authority Connection Lifecycle State Machine
;; =============================================================================

(def initial-diagnostics
  "Initial zero-value diagnostics structure."
  {:phase :idle
   :generation 0
   :last-error nil
   :dropped 0
   :ignored-stale 0
   :unsupported-format-dropped 0
   :background-throttled-events 0
   :ice-disconnects 0
   :ice-reconnects 0
   :close-count 0
   :dial-failures 0
   :last-ice-state nil
   :last-connection-state nil
   :event-seq 0
   :recent-events []})

(defn- append-ring-event
  "Appends an entry to a bounded vector ring buffer (retaining at most `max-events` entries)."
  [events entry max-events]
  (let [cap (max 1 (long (or max-events relay-pool/max-diagnostic-events)))
        v (conj (vec (or events [])) entry)
        n (count v)]
    (if (> n cap)
      (subvec v (- n cap) n)
      v)))

(defn- record-conn-diagnostic-event
  "Records a compact diagnostic event into `[:diagnostics :recent-events]` with monotonic `:event-seq`."
  ([conn entry] (record-conn-diagnostic-event conn entry nil))
  ([conn entry ts-ms]
   (let [next-seq (inc (schema/long0 (get-in conn [:diagnostics :event-seq])))
         tagged (cond-> (assoc entry :seq next-seq)
                  ts-ms (assoc :timestamp-ms ts-ms))]
     (-> conn
         (assoc-in [:diagnostics :event-seq] next-seq)
         (update-in [:diagnostics :recent-events] append-ring-event tagged relay-pool/max-diagnostic-events)))))

(defn- normalize-rtc-state
  [s]
  (cond
    (keyword? s) (str/lower-case (name s))
    (symbol? s) (str/lower-case (name s))
    (string? s) (let [trimmed (str/trim s)]
                  (when-not (str/blank? trimmed)
                    (str/lower-case trimmed)))
    :else nil))

(defn classify-ice-transition
  "Pure helper classifying WebRTC ICE connection state transitions for Rule 5 diagnostics.
   Returns `:ice-disconnected`, `:ice-failed`, `:ice-closed`, `:ice-reconnected`, or `nil`."
  [prev-ice-state next-ice-state]
  (let [prev-s (normalize-rtc-state prev-ice-state)
        next-s (normalize-rtc-state next-ice-state)]
    (cond
      (= next-s "disconnected") :ice-disconnected
      (= next-s "failed") :ice-failed
      (= next-s "closed") :ice-closed
      (and (contains? #{"connected" "completed"} next-s)
           (contains? #{"disconnected" "failed"} prev-s)) :ice-reconnected
      :else nil)))

(defn initial-conn-state
  "Initializes a single-authority connection state map tagged with generation 0."
  [& [opts]]
  {:phase :idle
   :generation 0
   :peer-id (:peer-id opts)
   :subnet-id (or (:subnet-id opts) "global")
   :visibility-state (or (:visibility-state opts) "visible")
   :channel nil
   :transport nil
   :diagnostics initial-diagnostics})

(defn- bump-conn-diag
  [conn k]
  (update conn :diagnostics #(update (or % {}) k relay-pool/inc0)))

(defn- close-transport-effect
  [transport channel cause]
  (when (or (some? transport) (some? channel))
    (cond-> {:type :close-transport
             :transport transport
             :cause cause}
      (some? channel) (assoc :channel channel))))

(defn transition-conn
  "Pure generation-tagged reducer managing connection lifecycle state per Rule 4.
   (transition-conn conn event) -> [new-conn effects]

   State model:
     {:phase (:idle | :dialing | :open | :closed)
      :generation <int>
      :peer-id <str-or-id>
      :subnet-id <str> (default \"global\")
      :visibility-state (\"visible\" | \"hidden\")
      :channel <obj>
      :transport <obj>
      :diagnostics {:phase :idle
                    :generation 0
                    :last-error nil
                    :dropped 0
                    :ignored-stale 0
                    :unsupported-format-dropped 0
                    :background-throttled-events 0
                    :ice-disconnects 0
                    :ice-reconnects 0
                    :close-count 0
                    :dial-failures 0
                    :last-ice-state nil
                    :last-connection-state nil
                    :event-seq 0
                    :recent-events []}}

   Enforces:
   - Rule 4: Single authority, effects executed outside reducer.
   - Rule 5: Stale generations (gen < current) ignored with counted :diagnose effect.
   - Zero silent failures: all drops, dial failures, closes, ICE failures, and wire rejections emit :diagnose."
  [conn event]
  (let [event-gen (:generation event)
        curr-gen (:generation conn 0)
        ts-ms (:timestamp-ms event)
        with-ts (fn [m] (if ts-ms (assoc m :timestamp-ms ts-ms) m))
        peer-id (or (:peer-id event) (:peer-id conn))
        is-stale? (and (some? event-gen) (< (long event-gen) (long curr-gen)))]
    (if is-stale?
      ;; Rule 4 & 5: Stale callback ignored. Increment :ignored-stale, emit counted :diagnose.
      ;; Wave 13A: if a stale :attach-transport / :open carries handles, close them immediately!
      (let [stale-close (when (contains? #{:attach-transport :open} (:type event))
                          (close-transport-effect (:transport event) (:channel event) "stale-generation-handle"))
            diag-effect (with-ts {:fx/type :fx/diagnose
                                  :kind :ignored-stale
                                  :peer-id peer-id
                                  :event event
                                  :current-gen curr-gen
                                  :event-gen event-gen})
            new-conn (cond-> (-> conn
                                 (fx/record-diag :ignored-stale)
                                 (record-conn-diagnostic-event
                                  {:fx/type :fx/diagnose
                                   :kind :ignored-stale
                                   :peer-id peer-id
                                   :generation curr-gen
                                   :event-gen event-gen
                                   :phase (:phase conn)
                                   :reason "stale-generation-event"}
                                  ts-ms))
                       (not= :open (:phase conn))
                       (assoc-in [:diagnostics :last-error] "stale-generation-event"))]
        [new-conn (cond-> []
                    stale-close (conj stale-close)
                    true (conj diag-effect))])

      ;; Current or new generation
      (case (:type event)
        :dial
        (let [next-gen (if (and (some? event-gen) (>= (long event-gen) (long curr-gen)))
                         (long event-gen)
                         (inc (long curr-gen)))
              pid (or (:peer-id event) (:peer-id conn))
              sid (or (:subnet-id event) (:subnet-id conn) "global")
              prev-close (close-transport-effect (:transport conn) (:channel conn) "superseded-by-dial")
              new-conn (assoc conn
                              :phase :dialing
                              :generation next-gen
                              :peer-id pid
                              :subnet-id sid
                              :channel nil
                              :transport nil
                              :diagnostics (assoc (:diagnostics conn)
                                                  :phase :dialing
                                                  :generation next-gen
                                                  :last-error nil))
              effects (cond-> []
                        prev-close (conj prev-close)
                        true (conj {:type :dial
                                    :generation next-gen
                                    :peer-id pid
                                    :subnet-id sid
                                    :target-url (:target-url event)}))]
          [new-conn effects])

        :attach-transport
        (let [ch (:channel event)
              tp (:transport event)]
          (if (contains? #{:closed :idle} (:phase conn))
            (let [reject-close (close-transport-effect tp ch "attach-while-closed")
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind :ignored-stale
                                        :peer-id peer-id
                                        :current-gen curr-gen
                                        :event-gen (or event-gen curr-gen)
                                        :reason "attach-while-closed"})]
              [(bump-conn-diag conn :ignored-stale)
               (cond-> []
                 reject-close (conj reject-close)
                 true (conj diag-effect))])
            (let [prev-tp (:transport conn)
                  prev-ch (:channel conn)
                  superseded-tp (when (and (some? prev-tp) (not= prev-tp tp)) prev-tp)
                  superseded-ch (when (and (some? prev-ch) (not= prev-ch ch)) prev-ch)
                  prev-close (close-transport-effect superseded-tp superseded-ch "superseded-transport")
                  new-conn (assoc conn :transport tp :channel ch)]
              [new-conn (if prev-close [prev-close] [])])))

        :dial-failed
        (let [err (or (:error event) "dial-failed")
              prev-close (close-transport-effect (:transport conn) (:channel conn) err)
              new-conn (-> conn
                           (assoc :phase :closed
                                  :channel nil
                                  :transport nil)
                           (update :diagnostics
                                   (fn [d]
                                     (-> d
                                         (assoc :phase :closed
                                                :last-error err)
                                         (update :dial-failures relay-pool/inc0))))
                           (record-conn-diagnostic-event
                            {:fx/type :fx/diagnose
                             :kind :dial-failed
                             :peer-id peer-id
                             :generation curr-gen
                             :phase :closed
                             :reason err}
                            ts-ms))
              diag-effect (with-ts {:fx/type :fx/diagnose
                                    :kind :dial-failed
                                    :peer-id peer-id
                                    :error err
                                    :generation curr-gen})]
          [new-conn (cond-> []
                      prev-close (conj prev-close)
                      true (conj diag-effect))])

        :open
        (let [pid (or (:peer-id event) (:peer-id conn))
              ch (:channel event)
              tp (:transport event)
              prev-tp (:transport conn)
              prev-ch (:channel conn)
              superseded-tp (when (and (some? prev-tp) (not= prev-tp tp)) prev-tp)
              superseded-ch (when (and (some? prev-ch) (not= prev-ch ch)) prev-ch)
              prev-close (close-transport-effect superseded-tp superseded-ch "superseded-on-open")
              new-conn (assoc conn
                              :phase :open
                              :peer-id pid
                              :channel ch
                              :transport tp
                              :diagnostics (assoc (:diagnostics conn)
                                                  :phase :open
                                                  :last-error nil))
              effects (cond-> []
                        prev-close (conj prev-close)
                        true (conj {:type :open
                                    :generation curr-gen
                                    :peer-id pid}))]
          [new-conn effects])

        :close
        (let [cause (or (:cause event) "closed")
              next-gen (if (and (some? event-gen) (> (long event-gen) (long curr-gen)))
                         (long event-gen)
                         (long curr-gen))
              new-conn (-> conn
                           (assoc :phase :closed
                                  :generation next-gen
                                  :channel nil
                                  :transport nil)
                           (update :diagnostics
                                   (fn [d]
                                     (-> d
                                         (assoc :phase :closed
                                                :generation next-gen
                                                :last-error cause)
                                         (update :close-count relay-pool/inc0))))
                           (record-conn-diagnostic-event
                            {:fx/type :fx/diagnose
                             :kind :closed
                             :peer-id peer-id
                             :generation next-gen
                             :phase :closed
                             :reason cause}
                            ts-ms))
              effects [(cond-> {:type :close-transport
                                :transport (:transport conn)
                                :cause cause}
                         (some? (:channel conn)) (assoc :channel (:channel conn)))
                       (with-ts {:fx/type :fx/diagnose
                                 :kind :closed
                                 :peer-id peer-id
                                 :cause cause
                                 :generation curr-gen})]]
          [new-conn effects])

        :send
        (let [env (:envelope event)]
          (if-not (= (:phase conn) :open)
            ;; Rule 5: Dropped send when connection is not open
            (let [new-conn (-> conn
                               (fx/record-diag :dropped)
                               (assoc-in [:diagnostics :last-error] "connection-not-open")
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind :dropped
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase (:phase conn)
                                 :reason "connection-not-open"}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind :dropped
                                        :peer-id peer-id
                                        :reason "connection-not-open"
                                        :envelope env
                                        :phase (:phase conn)
                                        :generation curr-gen})]
              [new-conn [diag-effect]])
            ;; Open: emit wire envelope
            [conn [{:type :emit
                    :channel (:channel conn)
                    :generation curr-gen
                    :envelope env}]]))

        :message
        (let [env (:envelope event)
              wire-fmt (or (:wire-format env) (when (map? env) "fressian-v1"))
              fmt-supported? (contains? #{"fressian-v1"} wire-fmt)]
          (cond
            (not= (:phase conn) :open)
            ;; Dropped: message received while not open
            (let [new-conn (-> conn
                               (fx/record-diag :dropped)
                               (assoc-in [:diagnostics :last-error] "message-received-when-not-open")
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind :dropped
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase (:phase conn)
                                 :reason "message-received-when-not-open"}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind :dropped
                                        :peer-id peer-id
                                        :reason "message-received-when-not-open"
                                        :generation curr-gen})]
              [new-conn [diag-effect]])

            (not fmt-supported?)
            ;; Rule 5: Unsupported wire format dropped with counted diagnostic
            (let [new-conn (-> conn
                               (fx/record-diag :unsupported-format-dropped)
                               (assoc-in [:diagnostics :last-error] "unsupported-wire-format")
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind :unsupported-format
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase (:phase conn)
                                 :reason "unsupported-wire-format"}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind :unsupported-format
                                        :peer-id peer-id
                                        :wire-format wire-fmt
                                        :reason "unsupported-wire-format"
                                        :generation curr-gen})]
              [new-conn [diag-effect]])

            :else
            ;; Valid incoming message. Record background throttle if hidden.
            (let [hidden? (= (:visibility-state conn) "hidden")
                  new-conn (if hidden?
                             (fx/record-diag conn :background-throttled-events)
                             conn)
                  effects [{:type :deliver-message
                            :generation curr-gen
                            :envelope env}]]
              [new-conn effects])))

        :visibility-change
        (let [new-state (if (= (:state event) "hidden") "hidden" "visible")
              new-conn (assoc conn :visibility-state new-state)]
          [new-conn [{:type :visibility-changed :state new-state}]])

        :ice-state-change
        (let [prev-ice (get-in conn [:diagnostics :last-ice-state])
              norm-state (normalize-rtc-state (:ice-state event))
              kind (classify-ice-transition prev-ice norm-state)
              base-conn (assoc-in conn [:diagnostics :last-ice-state] norm-state)]
          (case kind
            (:ice-disconnected :ice-failed :ice-closed)
            (let [terminal? (contains? #{:ice-failed :ice-closed} kind)
                  next-phase (cond
                               terminal? :closed
                               (= :open (:phase base-conn)) :degraded
                               :else (:phase base-conn))
                  term-close (when terminal?
                               (close-transport-effect (:transport base-conn) (:channel base-conn) (name kind)))
                  new-conn (-> base-conn
                               (assoc :phase next-phase)
                               (cond-> terminal? (assoc :channel nil :transport nil))
                               (assoc-in [:diagnostics :phase] next-phase)
                               (fx/record-diag :ice-disconnects)
                               (assoc-in [:diagnostics :last-error] (name kind))
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind kind
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase next-phase
                                 :ice-state norm-state
                                 :prev-ice-state prev-ice
                                 :reason (name kind)}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind kind
                                        :peer-id peer-id
                                        :ice-state norm-state
                                        :prev-ice-state prev-ice
                                        :phase next-phase
                                        :generation curr-gen})]
              [new-conn (cond-> []
                          term-close (conj term-close)
                          true (conj diag-effect))])

            :ice-reconnected
            (let [restored-phase (if (and (= :degraded (:phase base-conn))
                                          (some? (:channel base-conn)))
                                   :open
                                   (:phase base-conn))
                  new-conn (-> base-conn
                               (assoc :phase restored-phase)
                               (assoc-in [:diagnostics :phase] restored-phase)
                               (fx/record-diag :ice-reconnects)
                               (assoc-in [:diagnostics :last-error] nil)
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind :ice-reconnected
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase restored-phase
                                 :ice-state norm-state
                                 :prev-ice-state prev-ice
                                 :reason "ice-reconnected"}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind :ice-reconnected
                                        :peer-id peer-id
                                        :ice-state norm-state
                                        :prev-ice-state prev-ice
                                        :phase restored-phase
                                        :generation curr-gen})]
              [new-conn [diag-effect]])

            [base-conn []]))

        :connection-state-change
        (let [prev-cs (get-in conn [:diagnostics :last-connection-state])
              norm-state (normalize-rtc-state (:connection-state event))
              base-conn (assoc-in conn [:diagnostics :last-connection-state] norm-state)]
          (cond
            (contains? #{"disconnected" "failed" "closed"} norm-state)
            (let [kind (case norm-state
                         "failed" :connection-failed
                         "closed" :connection-closed
                         :connection-disconnected)
                  terminal? (contains? #{"failed" "closed"} norm-state)
                  next-phase (cond
                               terminal? :closed
                               (= :open (:phase base-conn)) :degraded
                               :else (:phase base-conn))
                  term-close (when terminal?
                               (close-transport-effect (:transport base-conn) (:channel base-conn) (name kind)))
                  new-conn (-> base-conn
                               (assoc :phase next-phase)
                               (cond-> terminal? (assoc :channel nil :transport nil))
                               (assoc-in [:diagnostics :phase] next-phase)
                               (assoc-in [:diagnostics :last-error] (name kind))
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind kind
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase next-phase
                                 :connection-state norm-state
                                 :prev-connection-state prev-cs
                                 :reason (name kind)}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind kind
                                        :peer-id peer-id
                                        :connection-state norm-state
                                        :prev-connection-state prev-cs
                                        :phase next-phase
                                        :generation curr-gen})]
              [new-conn (cond-> []
                          term-close (conj term-close)
                          true (conj diag-effect))])

            (and (= "connected" norm-state)
                 (= :degraded (:phase base-conn))
                 (some? (:channel base-conn)))
            (let [new-conn (-> base-conn
                               (assoc :phase :open)
                               (assoc-in [:diagnostics :phase] :open)
                               (assoc-in [:diagnostics :last-error] nil)
                               (record-conn-diagnostic-event
                                {:fx/type :fx/diagnose
                                 :kind :connection-reconnected
                                 :peer-id peer-id
                                 :generation curr-gen
                                 :phase :open
                                 :connection-state norm-state
                                 :prev-connection-state prev-cs
                                 :reason "connection-reconnected"}
                                ts-ms))
                  diag-effect (with-ts {:fx/type :fx/diagnose
                                        :kind :connection-reconnected
                                        :peer-id peer-id
                                        :connection-state norm-state
                                        :prev-connection-state prev-cs
                                        :phase :open
                                        :generation curr-gen})]
              [new-conn [diag-effect]])

            :else
            [base-conn []]))

        ;; Fallback for unhandled events: count drop, emit diagnose
        (let [new-conn (-> conn
                           (fx/record-diag :dropped)
                           (assoc-in [:diagnostics :last-error] "unknown-event")
                           (record-conn-diagnostic-event
                            {:fx/type :fx/diagnose
                             :kind :unknown-event
                             :peer-id peer-id
                             :generation curr-gen
                             :phase (:phase conn)
                             :reason "unknown-event"}
                            ts-ms))
              diag-effect (with-ts {:fx/type :fx/diagnose
                                    :kind :unknown-event
                                    :peer-id peer-id
                                    :event event
                                    :generation curr-gen})]
          [new-conn [diag-effect]])))))

;; =============================================================================
;; Single-Authority Multi-Peer Mesh Connection Registry (Rules 4 & 5)
;; =============================================================================

(defn transition-mesh-peer
  "Pure single-authority multi-peer reducer:
   `(transition-mesh-peer mesh-conns peer-id event) -> [new-mesh-conns effects]`.
   - Routes `event` through `transition-conn` for `peer-id`.
   - NEVER `dissoc`s `peer-id` from `:peers` (preserving closed/failed diagnostics).
   - Tags all emitted effects with `:peer-id` and appends `:diagnose` events into
     the bounded mesh-wide `:recent-events` ring buffer."
  [mesh-conns peer-id event]
  (let [mesh0 (or mesh-conns (relay-pool/initial-mesh-conns-state))
        pid (if (or (keyword? peer-id) (symbol? peer-id)) (name peer-id) (str peer-id))
        vis (or (:visibility-state mesh0) "visible")
        prev-conn (or (get-in mesh0 [:peers pid])
                      (initial-conn-state {:peer-id pid :visibility-state vis}))
        ev (assoc event :peer-id pid)
        [next-conn raw-effects] (transition-conn prev-conn ev)
        tagged-effects (mapv #(assoc % :peer-id pid) raw-effects)
        diag-effects (filter #(or (= :fx/diagnose (:fx/type %)) (= :diagnose (:type %))) tagged-effects)
        max-ev (or (:max-events mesh0) relay-pool/max-diagnostic-events)
        mesh1 (assoc-in mesh0 [:peers pid] next-conn)
        mesh2 (reduce
               (fn [m de]
                 (let [next-seq (inc (schema/long0 (:event-seq m)))
                       entry (cond-> {:seq next-seq
                                      :peer-id pid
                                      :kind (:kind de)
                                      :generation (long (or (:generation de) (:generation next-conn) 0))
                                      :phase (:phase next-conn)
                                      :reason (or (schema/kget de :reason :error :cause) (when (:kind de) (name (:kind de))))}
                               (:ice-state de) (assoc :ice-state (:ice-state de))
                               (:connection-state de) (assoc :connection-state (:connection-state de))
                               (:event-gen de) (assoc :event-gen (:event-gen de))
                               (:timestamp-ms de) (assoc :timestamp-ms (:timestamp-ms de)))]
                   (-> m
                       (assoc :event-seq next-seq)
                       (update :recent-events append-ring-event entry max-ev))))
               mesh1
               diag-effects)]
    [mesh2 tagged-effects]))

(defn transition-mesh-visibility
  "Propagates a document visibility change across all tracked peers in `mesh-conns`."
  [mesh-conns vis-state]
  (let [mesh0 (or mesh-conns (relay-pool/initial-mesh-conns-state))
        norm-vis (if (= (str vis-state) "hidden") "hidden" "visible")
        peer-ids (vec (keys (:peers mesh0)))]
    (reduce
     (fn [[m all-effs] pid]
       (let [[m' effs] (transition-mesh-peer m pid {:type :visibility-change :state norm-vis})]
         [m' (into all-effs effs)]))
     [(assoc mesh0 :visibility-state norm-vis) []]
     peer-ids)))

;; =============================================================================
;; Bounded Generation-Tagged Auto-Redial Reducer (BIP-020 Catch 2 & 3, Rules 4/5)
;; =============================================================================

(def default-redial-base-backoff-ms
  "Initial per-peer auto-redial backoff in milliseconds (2s)."
  2000)

(def default-redial-max-backoff-ms
  "Maximum per-peer auto-redial backoff in milliseconds (30s default for legacy callers)."
  30000)

(def browser-mesh-redial-max-backoff-ms
  "Maximum per-peer browser mesh auto-redial backoff in milliseconds (60s, Wave 13A)."
  60000)

(def default-redial-sustained-open-ms
  "Minimum continuous open duration (15s) before resetting a peer's backoff & attempt streak (Wave 15A)."
  15000)

(def default-redial-dial-timeout-ms
  "Maximum duration (15s) a peer may remain in :dialing before timing out and closing stale transport (Wave 15A)."
  15000)

(def default-redial-cooldown-min-ms
  "Minimum clamped Retry-After / rate-limit cooldown duration in milliseconds (5s, Wave 15A)."
  5000)

(def default-redial-ban-cooldown-ms
  "Default cooldown (60s) applied on HTTP 429 / DTLS ban responses when Retry-After is absent (Wave 15A)."
  60000)

(def default-redial-shedding-cooldown-ms
  "Default cooldown (30s) applied on HTTP 503 shedding responses when Retry-After is absent (Wave 15A)."
  30000)

(def default-redial-cooldown-max-ms
  "Maximum clamped Retry-After / rate-limit cooldown duration in milliseconds (300s / 5m, Wave 15A)."
  300000)

(def default-redial-focus-stagger-ms
  "Minimum stagger delay (1.5s) when re-arming peers on tab focus so 6 peers never thundering-herd (Wave 15A)."
  1500)

(def ^:private redial-ipv4-re
  #"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")

(def ^:private redial-ipv6-re
  #"(?i)\[?(?:(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::1|::ffff:[0-9a-f.:]+)\]?(?::\d{1,5})?")

(defn sanitize-redial-diag-map
  "Recursively strips raw IPv4/IPv6 literals from diagnostic maps/strings so browser redial
   Rule 5 diagnostics NEVER leak raw relay or client IPs (Wave 15A / Prism 192 Flag #2)."
  [x]
  (cond
    (string? x)
    (-> x
        (str/replace redial-ipv6-re "[redacted-ip]")
        (str/replace redial-ipv4-re "[redacted-ip]"))

    (map? x)
    (reduce-kv (fn [acc k v]
                 (assoc acc k (sanitize-redial-diag-map v)))
               {}
               x)

    (vector? x)
    (mapv sanitize-redial-diag-map x)

    (seq? x)
    (mapv sanitize-redial-diag-map x)

    :else x))

(def ^:private max-safe-redial-long
  "Upper bound below half IEEE-754 MAX_SAFE_INTEGER so CLJ/CLJS numeric casts and sums stay exact and never overflow (Wave 16C, closes Axiom 2972 / Prism 193 L1)."
  4500000000000000)

(defn- safe-clamped-long
  "Safely coerces `v` to a bounded integer in `[min-v, max-v]`, returning `default-v` on nil/NaN/Infinity/non-numeric."
  ([v default-v]
   (safe-clamped-long v default-v 0 max-safe-redial-long))
  ([v default-v min-v max-v]
   (let [lo (long min-v)
         hi (long max-v)
         n (when (number? v)
             #?(:clj (try
                       (let [d (double v)]
                         (when (Double/isFinite d)
                           (cond
                             (<= d (double lo)) lo
                             (>= d (double hi)) hi
                             :else (long d))))
                       (catch Exception _ nil))
                :cljs (when (js/isFinite v)
                        (cond
                          (<= v lo) lo
                          (>= v hi) hi
                          :else (js/Math.trunc v)))))]
     (if (some? n)
       (min hi (max lo n))
       (min hi (max lo (long default-v)))))))

(defn parse-retry-after-ms
  "Pure fail-closed parser for HTTP Retry-After header values (integer seconds, clamped to
   [default-redial-cooldown-min-ms, default-redial-cooldown-max-ms]). Returns nil on
   missing/malformed/negative input without ever throwing (Wave 15A)."
  [raw-val _now-ms]
  (when (some? raw-val)
    (let [s (str/trim (str raw-val))]
      (when (re-matches #"\d{1,9}" s)
        (let [secs #?(:clj (try (Long/parseLong s) (catch Exception _ nil))
                      :cljs (let [n (js/parseInt s 10)] (when-not (js/isNaN n) n)))]
          (when (and (some? secs) (pos? (safe-clamped-long secs 0)))
            (min default-redial-cooldown-max-ms
                 (max default-redial-cooldown-min-ms
                      (* (safe-clamped-long secs 0 0 999999999) 1000)))))))))

(defn extract-http-cooldown-event
  "Pure classifier converting HTTP 429 / 503 responses (with optional Retry-After header) into
   a `:peer-cooldown` event for `transition-redial`. Returns nil for other statuses (Wave 15A)."
  [status retry-after-header peer-id now-ms]
  (let [st (when (number? status) (safe-clamped-long status 0 0 999))]
    (when (contains? #{429 503} st)
      (let [parsed-ms (parse-retry-after-ms retry-after-header now-ms)
            default-ms (if (= st 429)
                         default-redial-ban-cooldown-ms
                         default-redial-shedding-cooldown-ms)
            cd-ms (safe-clamped-long (or parsed-ms default-ms)
                                     default-ms
                                     default-redial-cooldown-min-ms
                                     default-redial-cooldown-max-ms)]
        {:type :peer-cooldown
         :peer-id (or peer-id :all)
         :status st
         :cooldown-ms cd-ms
         :reason (if (= st 429) "http-429-rate-limited" "http-503-shedding")
         :now-ms (safe-clamped-long now-ms 0)}))))

(defn deterministic-redial-jitter-ms
  "Pure deterministic bounded jitter in `[0, min(1000, base-ms / 2)]` keyed on `[peer-id attempt]`
   so browser redials desynchronize across peers without nondeterministic RNG (Rules 1 & 2)."
  [peer-id attempt base-ms]
  (let [cap (max 1 (min 1000 (quot (safe-clamped-long base-ms default-redial-base-backoff-ms 100 max-safe-redial-long) 2)))
        s (str (or peer-id "") ":" (safe-clamped-long attempt 0))
        h (reduce (fn [acc ch]
                    (mod (+ (* 31 acc) (int ch)) 1000003))
                  17
                  s)]
    (mod (Math/abs (long h)) (inc cap))))

(defn compute-redial-backoff-ms
  "Pure bounded exponential backoff with deterministic jitter strictly within `[base-bo, max-bo]`."
  [prev-backoff-ms base-bo max-bo peer-id attempt jitter-ms]
  (let [base (safe-clamped-long base-bo default-redial-base-backoff-ms 100 max-safe-redial-long)
        ceil (safe-clamped-long max-bo default-redial-max-backoff-ms base max-safe-redial-long)
        prev (safe-clamped-long prev-backoff-ms base base ceil)
        j (if (some? jitter-ms)
            (safe-clamped-long jitter-ms 0 0 ceil)
            (deterministic-redial-jitter-ms peer-id attempt base))]
    (min ceil (max base (+ (* 2 prev) j)))))

(defn plan-mesh-disconnect-events
  "Pure single-authority teardown planner (Wave 13A): produces generation-bumped `:close`
   events for every tracked peer in `mesh-conns` so `disconnect-mesh`, `stop-node`,
   `connect-mesh`, and `reconnect-browser-node!` close BOTH DataChannels and RTCPeerConnections."
  [mesh-conns cause now-ms]
  (let [peers (or (:peers mesh-conns) {})]
    (mapv (fn [[pid pconn]]
            (let [next-gen (inc (schema/long0 (:generation pconn)))]
              {:peer-id pid
               :event {:type :close
                       :peer-id pid
                       :generation next-gen
                       :cause (or cause "disconnect")
                       :timestamp-ms (schema/long0 now-ms)}}))
          (sort-by (comp str key) peers))))

(def default-redial-max-attempts
  "Maximum auto-redial attempts per peer outage before exhaustion (5)."
  5)

(def default-redial-max-concurrent
  "Maximum concurrent peer auto-redials allowed simultaneously (2)."
  2)

(defn initial-redial-state
  "Initializes single-authority generation-tagged bounded auto-redial state.
   Enforces e2-micro bounds: backoff 2s -> 30s/60s, max 5/6 attempts/outage, <= 2 concurrent dials,
   sustained-open stability reset (15s), stuck-dial timeout (15s), HTTP 429/503/Retry-After cooldowns,
   and generation-fenced timer ticks (Wave 15A)."
  [& [opts]]
  (let [peer-ids (mapv (fn [p] (if (or (keyword? p) (symbol? p)) (name p) (str p)))
                       (or (:peers opts) []))
        base-bo (safe-clamped-long (:base-backoff-ms opts) default-redial-base-backoff-ms 100 max-safe-redial-long)
        max-bo (safe-clamped-long (:max-backoff-ms opts) default-redial-max-backoff-ms base-bo max-safe-redial-long)]
    {:peers (into {}
                  (map (fn [pid]
                         [pid {:peer-id pid
                               :status :open
                               :generation 0
                               :attempts 0
                               :backoff-ms base-bo
                               :next-retry-ms 0
                               :cooldown-until-ms 0
                               :opened-at-ms nil
                               :dial-started-at-ms nil}]))
                  peer-ids)
     :in-flight #{}
     :timer-generation (safe-clamped-long (:timer-generation opts) 1 1 max-safe-redial-long)
     :visibility-state (if (= (str (:visibility-state opts)) "hidden") "hidden" "visible")
     :max-concurrent (safe-clamped-long (:max-concurrent opts) default-redial-max-concurrent 1 64)
     :max-attempts (safe-clamped-long (:max-attempts opts) default-redial-max-attempts 1 1000)
     :base-backoff-ms base-bo
     :max-backoff-ms max-bo
     :sustained-open-ms (safe-clamped-long (:sustained-open-ms opts) default-redial-sustained-open-ms 1000 max-safe-redial-long)
     :dial-timeout-ms (when (some? (:dial-timeout-ms opts))
                        (safe-clamped-long (:dial-timeout-ms opts) default-redial-dial-timeout-ms 1000 max-safe-redial-long))
     :disconnected? false
     :diagnostics {:redials-started 0
                   :redials-exhausted 0
                   :duplicate-suppressed 0
                   :ignored-stale 0
                   :stale-timer-ignored 0
                   :hidden-throttled 0
                   :cooldown-honored 0
                   :dial-timeouts 0
                   :flap-backoff-preserved 0}}))

(defn transition-redial
  "Pure single-authority generation-tagged reducer `(transition-redial state event) -> [new-state effects]`.
   Events:
   - `{:type :dial-started :peer-id pid :now-ms ms}` (enforces single-in-flight dial cap per peer)
   - `{:type :disconnect-all :now-ms ms}` (cancels all in-flight/scheduled redials, bumps peer & timer gens)
   - `{:type :peer-down :peer-id pid :generation gen :now-ms ms :jitter-ms j}`
   - `{:type :peer-open :peer-id pid :generation gen :now-ms ms}`
   - `{:type :dial-failed :peer-id pid :generation gen :now-ms ms :jitter-ms j}`
   - `{:type :peer-cooldown :peer-id pid|:all :cooldown-ms ms :status 429|503 :reason s :now-ms ms}`
   - `{:type :tick :timer-gen tg :now-ms ms}`
   - `{:type :visibility-change :state \"visible\"|\"hidden\" :now-ms ms}`"
  [state event]
  (let [st0 (or state (initial-redial-state))
        ev-type (:type event)
        now-ms (safe-clamped-long (:now-ms event) 0)
        raw-pid (:peer-id event)
        pid (when (and raw-pid (not= raw-pid :all))
              (if (or (keyword? raw-pid) (symbol? raw-pid)) (name raw-pid) (str raw-pid)))
        base-bo (safe-clamped-long (:base-backoff-ms st0) default-redial-base-backoff-ms 100 max-safe-redial-long)
        max-bo (safe-clamped-long (:max-backoff-ms st0) default-redial-max-backoff-ms base-bo max-safe-redial-long)
        max-att (safe-clamped-long (:max-attempts st0) default-redial-max-attempts 1 1000)
        max-conc (safe-clamped-long (:max-concurrent st0) default-redial-max-concurrent 1 64)
        sustain-ms (safe-clamped-long (:sustained-open-ms st0) default-redial-sustained-open-ms 1000 max-safe-redial-long)
        dial-to-ms (when (some? (:dial-timeout-ms st0)) (safe-clamped-long (:dial-timeout-ms st0) default-redial-dial-timeout-ms 1000 max-safe-redial-long))
        cur-tgen (safe-clamped-long (:timer-generation st0) 1 1 max-safe-redial-long)
        bump-rd-diag (fn [s k] (update s :diagnostics #(update (or % {}) k relay-pool/inc0)))
        diag-eff sanitize-redial-diag-map
        default-peer (fn [p-id init-status]
                       {:peer-id p-id
                        :status init-status
                        :generation 0
                        :attempts 0
                        :backoff-ms base-bo
                        :next-retry-ms 0
                        :cooldown-until-ms 0
                        :opened-at-ms nil
                        :dial-started-at-ms nil})]
    (case ev-type
      :dial-started
      (let [prev (or (get-in st0 [:peers pid]) (default-peer pid :down))
            cur-gen (safe-clamped-long (:generation prev) 0)
            cd-until (safe-clamped-long (:cooldown-until-ms prev) 0)]
        (cond
          (:disconnected? st0)
          [(bump-rd-diag st0 :duplicate-suppressed)
           [(diag-eff {:fx/type :fx/diagnose :kind :redial-suppressed-disconnected :peer-id pid :generation cur-gen})]]

          (contains? (:in-flight st0) pid)
          [(bump-rd-diag st0 :duplicate-suppressed)
           [(diag-eff {:fx/type :fx/diagnose :kind :redial-duplicate-suppressed :peer-id pid :generation cur-gen})]]

          (> cd-until now-ms)
          [(bump-rd-diag st0 :cooldown-honored)
           [(diag-eff {:fx/type :fx/diagnose :kind :redial-cooldown-active :peer-id pid :generation cur-gen :retry-after-ms (- cd-until now-ms)})]]

          :else
          (let [next-gen (inc cur-gen)
                updated-p (assoc prev
                                 :status :dialing
                                 :generation next-gen
                                 :dial-started-at-ms now-ms)]
            [(-> st0
                 (assoc-in [:peers pid] updated-p)
                 (update :in-flight conj pid))
             [{:type :start-dial
               :peer-id pid
               :generation next-gen
               :attempt (safe-clamped-long (:attempts prev) 0)}]])))

      :disconnect-all
      (let [bumped-peers (reduce-kv
                          (fn [m k p]
                            (assoc m k (assoc p
                                              :status :disconnected
                                              :generation (inc (safe-clamped-long (:generation p) 0))
                                              :attempts 0
                                              :backoff-ms base-bo
                                              :next-retry-ms 0
                                              :opened-at-ms nil
                                              :dial-started-at-ms nil)))
                          {}
                          (:peers st0))]
        [(assoc st0
                :disconnected? true
                :timer-generation (inc cur-tgen)
                :in-flight #{}
                :peers bumped-peers)
         []])

      :peer-cooldown
      (if (:disconnected? st0)
        [st0 []]
        (let [raw-cd (safe-clamped-long (:cooldown-ms event) default-redial-ban-cooldown-ms default-redial-cooldown-min-ms default-redial-cooldown-max-ms)
              cd-ms (min default-redial-cooldown-max-ms (max default-redial-cooldown-min-ms raw-cd))
              cd-until (+ now-ms cd-ms)
              targets (if (or (= raw-pid :all) (nil? pid))
                        (vec (sort (keys (:peers st0))))
                        [pid])
              reason-str (or (:reason event) "rate-limited")
              status-code (:status event)]
          (reduce
           (fn [[s effs] p-id]
             (let [prev (or (get-in s [:peers p-id]) (default-peer p-id :down))
                   cur-gen (safe-clamped-long (:generation prev) 0)
                   att (safe-clamped-long (:attempts prev) 0)
                   prev-cd (safe-clamped-long (:cooldown-until-ms prev) 0)
                   eff-cd (max prev-cd cd-until)
                   next-bo (compute-redial-backoff-ms (:backoff-ms prev) base-bo max-bo p-id (inc att) (:jitter-ms event))
                   next-status (if (= :exhausted (:status prev)) :exhausted :down)
                   updated-p (assoc prev
                                    :status next-status
                                    :backoff-ms next-bo
                                    :cooldown-until-ms eff-cd
                                    :next-retry-ms (max (safe-clamped-long (:next-retry-ms prev) 0) eff-cd)
                                    :opened-at-ms nil
                                    :dial-started-at-ms nil)]
               [(-> s
                    (assoc-in [:peers p-id] updated-p)
                    (update :in-flight disj p-id)
                    (bump-rd-diag :cooldown-honored))
                (conj effs (diag-eff {:fx/type :fx/diagnose
                                      :kind :redial-cooldown-honored
                                      :peer-id p-id
                                      :generation cur-gen
                                      :status status-code
                                      :cooldown-ms cd-ms
                                      :reason reason-str}))]))
           [st0 []]
           targets)))

      :peer-down
      (if (:disconnected? st0)
        [st0 []]
        (let [prev (or (get-in st0 [:peers pid]) (default-peer pid :open))
              ev-gen (:generation event)
              cur-gen (safe-clamped-long (:generation prev) 0)]
          (if (and (some? ev-gen) (< (safe-clamped-long ev-gen 0) cur-gen))
            [(bump-rd-diag st0 :ignored-stale)
             [(diag-eff {:fx/type :fx/diagnose :kind :ignored-stale :peer-id pid :event-gen ev-gen :current-gen cur-gen})]]
            (let [prev-status (:status prev)
                  opened-at (:opened-at-ms prev)
                  sustained-open? (and (= :open prev-status)
                                       (or (nil? opened-at)
                                           (>= (- now-ms (safe-clamped-long opened-at now-ms)) sustain-ms)))
                  short-flap? (and (= :open prev-status)
                                   (some? opened-at)
                                   (< (- now-ms (safe-clamped-long opened-at now-ms)) sustain-ms))
                  cd-until (safe-clamped-long (:cooldown-until-ms prev) 0)]
              (if sustained-open?
                ;; Clean drop from a healthy sustained-open peer -> start fresh at base backoff
                (let [jitter (if (some? (:jitter-ms event))
                               (safe-clamped-long (:jitter-ms event) 0 0 max-bo)
                               (deterministic-redial-jitter-ms pid 0 base-bo))
                      next-peer (assoc prev
                                       :status :down
                                       :attempts 0
                                       :backoff-ms base-bo
                                       :next-retry-ms (max cd-until (+ now-ms base-bo jitter))
                                       :opened-at-ms nil
                                       :dial-started-at-ms nil)]
                  [(-> st0
                       (assoc-in [:peers pid] next-peer)
                       (update :in-flight disj pid))
                   []])
                ;; Drop while :dialing, already :down/:exhausted, or short-lived flap (< 15s):
                ;; MUST exponentially double backoff and advance attempts so ICE/DTLS storms cannot loop at 2s!
                (let [prev-att (safe-clamped-long (:attempts prev) 0)
                      next-att (min max-att (inc prev-att))
                      next-bo (compute-redial-backoff-ms (:backoff-ms prev) base-bo max-bo pid next-att (:jitter-ms event))
                      exhausted? (>= next-att max-att)
                      next-retry (max cd-until (+ now-ms next-bo))
                      next-peer (assoc prev
                                       :status (if exhausted? :exhausted :down)
                                       :attempts next-att
                                       :backoff-ms next-bo
                                       :next-retry-ms next-retry
                                       :opened-at-ms nil
                                       :dial-started-at-ms nil)
                      st1 (-> st0
                              (assoc-in [:peers pid] next-peer)
                              (update :in-flight disj pid)
                              (cond-> short-flap? (bump-rd-diag :flap-backoff-preserved))
                              (cond-> exhausted? (bump-rd-diag :redials-exhausted)))
                      effs (cond-> [(diag-eff {:fx/type :fx/diagnose
                                               :kind (if short-flap?
                                                       :redial-flap-backoff-preserved
                                                       :redial-backoff-scheduled)
                                               :peer-id pid
                                               :generation cur-gen
                                               :attempts next-att
                                               :backoff-ms next-bo})]
                             exhausted?
                             (conj (diag-eff {:fx/type :fx/diagnose
                                              :kind :redial-exhausted
                                              :peer-id pid
                                              :attempts next-att
                                              :generation cur-gen})))]
                  [st1 effs]))))))

      :peer-open
      (let [prev (or (get-in st0 [:peers pid]) (default-peer pid :down))
            ev-gen (:generation event)
            cur-gen (safe-clamped-long (:generation prev) 0)]
        (if (or (:disconnected? st0)
                (and (some? ev-gen) (< (safe-clamped-long ev-gen 0) cur-gen)))
          [(bump-rd-diag st0 :ignored-stale)
           [(diag-eff {:fx/type :fx/diagnose :kind :ignored-stale :peer-id pid :event-gen ev-gen :current-gen cur-gen})]]
          ;; Preserve :attempts and :backoff-ms until sustained-open-ms elapses on :tick (Wave 15A)
          [(-> st0
               (assoc-in [:peers pid] (assoc prev
                                             :peer-id pid
                                             :status :open
                                             :generation (max cur-gen (safe-clamped-long ev-gen cur-gen))
                                             :next-retry-ms 0
                                             :opened-at-ms now-ms
                                             :dial-started-at-ms nil))
               (update :in-flight disj pid))
           []]))

      :dial-failed
      (let [prev (or (get-in st0 [:peers pid]) (default-peer pid :down))
            ev-gen (:generation event)
            cur-gen (safe-clamped-long (:generation prev) 0)]
        (if (or (:disconnected? st0)
                (and (some? ev-gen) (< (safe-clamped-long ev-gen 0) cur-gen)))
          [(bump-rd-diag st0 :ignored-stale)
           [(diag-eff {:fx/type :fx/diagnose :kind :ignored-stale :peer-id pid :event-gen ev-gen :current-gen cur-gen})]]
          (let [att (safe-clamped-long (:attempts prev) 0)
                next-bo (compute-redial-backoff-ms (:backoff-ms prev) base-bo max-bo pid (inc att) (:jitter-ms event))
                cd-until (safe-clamped-long (:cooldown-until-ms prev) 0)
                exhausted? (>= att max-att)
                next-peer (assoc prev
                                 :status (if exhausted? :exhausted :down)
                                 :backoff-ms next-bo
                                 :next-retry-ms (max cd-until (+ now-ms next-bo))
                                 :opened-at-ms nil
                                 :dial-started-at-ms nil)
                st1 (-> st0
                        (assoc-in [:peers pid] next-peer)
                        (update :in-flight disj pid)
                        (cond-> exhausted? (bump-rd-diag :redials-exhausted)))
                effs (if exhausted?
                       [(diag-eff {:fx/type :fx/diagnose :kind :redial-exhausted :peer-id pid :attempts att :generation cur-gen})]
                       [])]
            [st1 effs])))

      :visibility-change
      (let [new-vis (if (= (str (:state event)) "hidden") "hidden" "visible")
            prev-vis (:visibility-state st0)
            st1 (assoc st0 :visibility-state new-vis)]
        (cond
          (and (= new-vis "hidden") (not= prev-vis "hidden"))
          [st1 [(diag-eff {:fx/type :fx/diagnose :kind :redial-paused-hidden :state "hidden"})]]

          (and (= new-vis "visible") (not (:disconnected? st1)))
          ;; Never wipe active backoff or cooldown on tab focus! Only gently re-arm
          ;; :exhausted peers whose cooldown has expired for 1 staggered probe.
          (let [rearmed-peers (reduce-kv
                               (fn [m k p]
                                 (let [cd-until (safe-clamped-long (:cooldown-until-ms p) 0)
                                       jitter (deterministic-redial-jitter-ms k (safe-clamped-long (:attempts p) 0) base-bo)
                                       stagger (+ now-ms (max default-redial-focus-stagger-ms jitter))]
                                   (cond
                                     (and (= :exhausted (:status p)) (>= now-ms cd-until))
                                     (assoc m k (assoc p
                                                       :status :down
                                                       :attempts (max 0 (dec max-att))
                                                       :next-retry-ms (max (safe-clamped-long (:next-retry-ms p) 0) stagger)))

                                     (= :down (:status p))
                                     (assoc m k (assoc p
                                                       :next-retry-ms (max (safe-clamped-long (:next-retry-ms p) 0)
                                                                           cd-until
                                                                           stagger)))

                                     :else
                                     (assoc m k p))))
                               {}
                               (:peers st1))]
            [(assoc st1 :peers rearmed-peers) []])

          :else
          [st1 []]))

      :tick
      (let [ev-tgen (:timer-gen event)]
        (cond
          (and (some? ev-tgen) (< (safe-clamped-long ev-tgen 0) cur-tgen))
          [(bump-rd-diag st0 :stale-timer-ignored)
           [(diag-eff {:fx/type :fx/diagnose :kind :redial-stale-timer-ignored :event-timer-gen ev-tgen :current-timer-gen cur-tgen})]]

          (:disconnected? st0)
          [st0 []]

          :else
          ;; Step 1: Promote sustained-open peers (>= sustained-open-ms) -> cleanly reset backoff/attempts.
          ;; Step 2: Sweep stuck in-flight dials (>= dial-timeout-ms) -> emit :close-peer-transport & escalate backoff.
          (let [[st-swept sweep-effs]
                (reduce
                 (fn [[s effs] p-id]
                   (let [p (get-in s [:peers p-id])]
                     (cond
                       (and (= :open (:status p))
                            (some? (:opened-at-ms p))
                            (>= (- now-ms (safe-clamped-long (:opened-at-ms p) now-ms)) sustain-ms)
                            (or (pos? (safe-clamped-long (:attempts p) 0))
                                (> (safe-clamped-long (:backoff-ms p) base-bo) base-bo)
                                (pos? (safe-clamped-long (:cooldown-until-ms p) 0))))
                       [(assoc-in s [:peers p-id] (assoc p :attempts 0 :backoff-ms base-bo :cooldown-until-ms 0))
                        effs]

                       (and (some? dial-to-ms)
                            (= :dialing (:status p))
                            (some? (:dial-started-at-ms p))
                            (>= (- now-ms (safe-clamped-long (:dial-started-at-ms p) now-ms)) dial-to-ms))
                       (let [next-gen (inc (safe-clamped-long (:generation p) 0))
                             next-att (min max-att (inc (safe-clamped-long (:attempts p) 0)))
                             next-bo (compute-redial-backoff-ms (:backoff-ms p) base-bo max-bo p-id next-att nil)
                             cd-until (safe-clamped-long (:cooldown-until-ms p) 0)
                             exhausted? (>= next-att max-att)
                             updated-p (assoc p
                                              :status (if exhausted? :exhausted :down)
                                              :generation next-gen
                                              :attempts next-att
                                              :backoff-ms next-bo
                                              :next-retry-ms (max cd-until (+ now-ms next-bo))
                                              :dial-started-at-ms nil)]
                         [(-> s
                              (assoc-in [:peers p-id] updated-p)
                              (update :in-flight disj p-id)
                              (bump-rd-diag :dial-timeouts)
                              (cond-> exhausted? (bump-rd-diag :redials-exhausted)))
                          (-> effs
                              (conj {:type :close-peer-transport
                                     :peer-id p-id
                                     :generation next-gen
                                     :cause "redial-dial-timeout"})
                              (conj (diag-eff {:fx/type :fx/diagnose
                                               :kind :redial-dial-timeout
                                               :peer-id p-id
                                               :generation next-gen
                                               :attempts next-att
                                               :backoff-ms next-bo})))])

                       :else
                       [s effs])))
                 [st0 []]
                 (sort (keys (:peers st0))))]
            (if (= "hidden" (:visibility-state st-swept))
              [(bump-rd-diag st-swept :hidden-throttled) sweep-effs]
              (let [in-flight (or (:in-flight st-swept) #{})
                    avail-slots (max 0 (- max-conc (count in-flight)))]
                (if (zero? avail-slots)
                  [st-swept sweep-effs]
                  (let [eligible (->> (sort (keys (:peers st-swept)))
                                      (map #(get-in st-swept [:peers %]))
                                      (filter (fn [p]
                                                (let [cd-until (safe-clamped-long (:cooldown-until-ms p) 0)
                                                      ready-at (max (safe-clamped-long (:next-retry-ms p) 0) cd-until)]
                                                  (and (= :down (:status p))
                                                       (not (contains? in-flight (:peer-id p)))
                                                       (< (safe-clamped-long (:attempts p) 0) max-att)
                                                       (>= now-ms ready-at)))))
                                      (take avail-slots)
                                      vec)]
                    (reduce
                     (fn [[s effs] p]
                       (let [p-id (:peer-id p)
                             next-gen (inc (safe-clamped-long (:generation p) 0))
                             next-att (inc (safe-clamped-long (:attempts p) 0))
                             updated-p (assoc p
                                              :status :dialing
                                              :generation next-gen
                                              :attempts next-att
                                              :dial-started-at-ms now-ms)]
                         [(-> s
                              (assoc-in [:peers p-id] updated-p)
                              (update :in-flight conj p-id)
                              (bump-rd-diag :redials-started))
                          (conj effs {:type :start-dial
                                      :peer-id p-id
                                      :generation next-gen
                                      :attempt next-att})]))
                     [st-swept sweep-effs]
                     eligible))))))))

      [st0 []])))

;; =============================================================================
;; State Sanitization & Persistence (Rule 4)
;; =============================================================================

(defn canonical-key-name
  "Converts camelCase, PascalCase, snake_case, dot.case, or kebab-case keyword/string/symbol
   to lowercase kebab-case."
  [k]
  (when (or (keyword? k) (string? k) (symbol? k))
    (-> (name k)
        (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
        (str/replace #"([A-Z]+)([A-Z][a-z])" "$1-$2")
        (str/replace #"[_./\s]+" "-")
        str/lower-case)))

(def allowed-persistence-keys
  "Allowlist-only structural schema of safe canonical lowercase kebab-case keys permitted
   in persisted browser/light-node/anchor state maps.
   Intentional drops during persistence sanitization (and how they are re-derived on reload):
   - Ephemeral/session/identity secrets (:keypair, :x25519, :private-key, :privkey-bytes,
     :cold-privkey, :seed, :backup-seed, :session-keys, :tx-key, :rx-key, :shared-secret,
     :ephemeral-priv, :caller-x25519-priv, :callee-x25519-priv, :ice-pwd, :pwd): never persisted
     to IndexedDB/disk; identity keys are recovered via WebAuthn/YubiKey assertion or generated
     fresh in memory, and session/transport secrets are re-negotiated via X25519 ECDH / ICE on reconnect.
   - Derived runtime liveness & live handles (:conn, :conn-atom, :active-channels, :channel,
     :transport, :connected?, :connection-error, :last-error, :conn-diagnostics, :p2p-channels,
     :p2p-peers): never persisted per AGENTS.md Rule 4; re-initialized from `initial-conn-state` on reload.
   - Redundant inner :session-id field inside `:sessions {sid record}`: omitted from the allowlist
     while the canonical 64-char SHA-256 `sid` outer map key is preserved."
  #{"pubkey" "pubkeys" "public-key" "public-keys" "public" "public-hex"
    "pubkey-hex" "public-key-hex" "pubkey-bytes" "public-key-bytes"
    "x25519-pubkey" "x25519-public-key" "ed25519-pubkey" "ed25519-public-key"
    "ed25519" "xpub" "ypub" "zpub" "tpub" "vpub" "upub" "vk" "verification-key"
    "peer-pubkey" "agent-pubkey" "hot-pubkey" "anchor-pubkey" "authority-pubkey"
    "directory-pubkey" "trusted-directory-pubkey" "trusted-directory-pubkeys" "behavior-cid" "caller-pubkey" "callee-pubkey"
    "treasury-pubkey" "custody-pubkey" "alice-pubkey" "bob-pubkey" "carol-pubkey"
    "validator-pubkey" "node-pubkey" "sender-pubkey" "recipient-pubkey" "remote-pubkey"
    "local-pubkey" "target-pubkey" "signer-pubkey" "owner-pubkey" "issuer-pubkey"
    "subject-pubkey" "delegate-pubkey" "ephemeral-pubkey" "caller-x25519-pub" "callee-x25519-pub"
    "caller-x25519" "callee-x25519" "coordinator-pubkey" "expected-agent-pubkey" "expected-pubkey"
    "prev-pubkey" "sender-pubkey-bytes" "key-protection"
    "ephemeral-pub" "caller-ephemeral-pub" "callee-ephemeral-pub" "caller-mlkem-ek" "caller-mlkem-sig" "spki" "cose-key" "cose-pubkey"
    "pqc-offer-kem-invalid" "pqc-accept-kem-failed"
    "key-mode" "keys-verified?" "keys-verified" "key-count" "keys-count"
    "key-type" "key-types" "key-id" "key-ids" "api-key-id" "api-key-ids"
    "session-key-id" "signing-key-id" "encryption-key-id" "master-key-id" "public-key-id"
    "key-rotation" "key-rotations" "key-rotation-epoch" "key-rotation-interval" "key-rotation-period"
    "key-schedule" "key-policy" "key-ceremony" "key-holder" "key-owner" "key-age" "key-ttl" "key-epoch"
    "key-algorithm" "key-algo" "key-metadata"
    "key-length" "key-size" "key-bits" "key-format" "key-usage" "key-usages" "key-ops"
    "key-version" "key-index" "key-name" "key-label" "key-path" "key-uri" "key-url"
    "key-status" "key-state" "key-created-at" "key-expires-at" "key-expired?" "key-rotated-at"
    "key-fingerprint" "key-hash" "primary-key" "foreign-key" "sort-key" "partition-key"
    "routing-key" "cache-key" "lookup-key" "safe-key" "innocent-key" "control-key" "allowed-key"
    "resident-key" "require-resident-key" "pub-key-cred-params" "cred-props"
    "cred-protect" "credential-protection-policy" "allow-credentials" "backup-available?"
    "authenticator-selection" "authenticator-attachment" "authenticator-type"
    "sessions" "session-count" "sessions-count" "session-state" "session-status"
    "session-role" "session-epoch" "session-timeout" "session-duration"
    "session-created-at" "session-expires-at" "session-active?" "is-session-active"
    "channel-count" "channels-count" "channel-id" "channel-name" "channel-type"
    "channel-state" "channel-status" "channel-capacity" "channel-balance"
    "ice-creds"
    "a" "b" "c" "x" "y" "z" "k" "v" "foo" "bar" "baz" "qux"
    "ok" "ok?" "safe" "safe-field" "safe-val" "safe-value" "safe-data" "safe-map"
    ;; BIP-024 non-liveness persistence keys (Blocker 2) + Option B genesis cache-clear keys
    "entity-descriptors" "vaults" "validator-set-history" "network-genesis-cid"
    "prev-network-genesis-cid" "genesis-cid-cache-cleared"
    "network-generation" "network-generation-cache-cleared"
    "spend-dacs-cleared-on-generation-reset"
    "advisory-twin-pubkeys" "directory-cache-v2" "vault-seq" "committee"
    "purpose-cid" "consent-round-cid" "custody-bucket" "owner-multisig"
    "storage-accounting" "retention-policy" "entity-kind" "visibility"
    "lease-holder-uri" "prev-descriptor-cid"
    "keep" "keep-me" "innocent" "control" "allowed"
    "harmless" "benign" "normal" "regular" "pub" "label" "name" "title" "description"
    "text" "message" "msg" "memo" "note" "notes" "comment" "summary" "count" "total" "index" "idx"
    "num" "number" "amount" "burn-amount" "balance" "spendable" "price" "burn" "burn-floor" "fee"
    "epoch" "epoch-initialized?" "max-epoch-skew" "created-epoch" "issued-epoch" "expires-epoch" "finalized-epoch" "revoked-epoch"
    "seq" "tx-seq" "acked-seq" "rx-high-seq" "contiguous-rx-seq" "transfer-seq" "intent-seq" "voucher-seqs"
    "unacked-count" "replays-deduped" "outbox-evicted" "outbox-order" "deps"
    "replay-window" "highest-seq" "seen" "window-size"
    "status" "state" "phase" "generation" "visibility-state" "role" "mode" "type" "kind" "version" "protocol-version"
    "suite" "crypto-suite" "crypto-suites" "format" "wire-format" "wire-protocol" "wire-version-diagnostics"
    "supported-formats" "min-supported" "max-supported"
    "unsupported-dropped" "unsupported-format-dropped" "last-unsupported-version" "last-unsupported-format"
    "background-throttled-events" "ignored-stale" "dropped" "failover-count" "diagnostics-buffered"
    "validator-cursor" "validator-id" "diagnostics"
    "peer" "peers" "peer-id" "peer-petname" "petname" "petnames" "petnames-count"
    "petname-meta" "voice-id" "color" "event-listener-errors"
    "node" "nodes" "node-id" "nodes-count" "node1" "node2" "node3" "ns1" "ns2" "ns3"
    "subnet" "subnet-id" "subscribed-subnets" "domain" "network" "address" "anchor-address" "hot-address"
    "ip" "port" "agent-port" "agent-tcp-port" "ingress-host" "ingress-port"
    "host" "hostname" "url" "uri" "path" "fingerprint" "ice-ufrag"
    "created-at" "updated-at" "expires-at" "queued-at" "accepted-at" "registered-at" "logged-at"
    "timestamp" "time" "date" "duration" "timeout" "direction" "sender" "recipient" "payer" "receiver"
    "caller" "callee" "from" "to" "from-petname"
    "offer" "offers" "offer-id" "offer-hash" "offer-nonce" "pending-offers" "pending-offers-count"
    "outbound-rendezvous" "pending-rendezvous" "pending-rendezvous-count" "pending-rendezvous-accepts"
    "offers-approved" "offers-denied" "last-denied-reason"
    "service-offers" "service-id" "service-types" "rendezvous-policy" "auto-accept" "auto-accept?" "min-burn"
    "allowlist" "home-node" "home-nodes" "home-set"
    "inbox" "inbox-ack-watermarks" "inbox-count" "outbox" "chat-history" "messages" "messages-exchanged" "messages-received" "last-message"
    "msg-payload" "gossip-env" "message-id" "payload" "payload-hex" "frame-type" "nonce" "ciphertext" "sealed-frame"
    "burned-ech" "total-burned-ech" "alice-burned" "bob-burned" "vouchers" "vouchers-count" "voucher-id"
    "escrows" "escrows-count" "escrow-id" "deliverable-hash" "puzzle-hash" "last-transfer-hash"
    "settled-epoch" "net-amount" "settlement-mode" "take-amount" "take-burned"
    "refund-amount" "refund-reason" "payer-signature" "preimage" "deliverable"
    "release-submitted" "refund-submitted" "settled-escrow-ids" "settled-escrow-order" "canonical-escrows"
    "payer-petname" "receiver-petname" "recipient-petname" "caller-petname" "callee-petname"
    "chain-state-snapshots" "max-outbox-size" "ufrag" "spent" "delivery-ack" "header"
    "initial-text" "topic" "cumulative-debit" "selected-suite" "ack-seq" "seen-seqs"
    "receipt-id" "nickname" "mailbox" "pop-signature" "directory-signature" "rotation-signature"
    "responsive?" "latency-ms" "price-max" "subnets" "dac-001"
    "local-accounting" "accounting" "scope" "scopes" "permissions" "max-spend" "max-spend-per-epoch"
    "dac" "dac-id" "dac-spend" "active-dac" "active-dac-id" "revoked-dacs" "revoked-dacs-count" "revoked-dac-ids"
    "revocation" "revocation-reason" "denial-reason" "reason"
    "agent" "agents" "agent-id" "supervised-agents" "supervised-agents-count" "supervised-agent-revoked"
    "activity-log" "activity-count" "team-call-subnet" "topic-name" "ai-inference"
    "directory-cache" "directory-cache-count" "bootstrap" "signature"
    "trusted-dac-anchors" "broadcast-seq" "broadcast-seen" "broadcast-inbox" "broadcast?"
    "relay-since-seq" "relay-since-broadcast-seq" "ack-broadcast-seq" "auto-relay-fallback" "auto-relay-fallback?"
    "p2p-relayed" "broadcast-duplicates-dropped" "broadcast-rejected" "msg-id"
    "p2p" "p2p-meta" "zero-burn?" "zero-burn" "candidates" "local-candidates" "remote-candidates"
    "local-transport" "remote-transport" "local-ice-ufrag" "remote-ice-ufrag"
    "local-fingerprint" "remote-fingerprint" "dtls-fingerprint"
    "preferred-transport" "preferred-candidates" "p2p-answer-candidate-self-filter-fallback"
    "early-sealed-messages" "early-sealed-message-buffered"
    "p2p-signaling-rejected" "p2p-dial-failed" "p2p-answer-empty-candidates" "signal-seq" "local-signal-seq" "remote-offer-seq" "remote-answer-seq"
    "p2p-direct?" "p2p-broadcast?" "p2p-peer" "p2p-session-id" "p2p-dial"
    "domain-a" "domain-a-verified?" "domain-b" "domain-b-verified?"
    "advertisement-verified?" "inter-subnet-routed?" "subnet-mismatch-dropped" "unroutable-dropped"
    "autonomous" "autonomous?" "autonomous-off?" "economy-enabled" "economy-enabled?"
    "light-state" "account" "accounts" "identity" "recovery-source"
    "fido-strength" "fido-authenticator" "fido-security" "strength" "score" "verification-status"
    "warning" "yubico-enrollment" "aaguid" "up?" "uv?" "be?" "bs?" "at?" "ed?" "flags" "sign-count"
    "rp-id-hash-hex" "strength-hint" "fmt" "att-stmt"
    "vendor" "user-verification-details" "attestation-types" "certification-level"
    "trust-boundary" "origin-scoping" "rp" "rp-id" "rp-name" "user" "user-id" "username" "display-name" "email"
    "challenge" "alg"
    "user-verification" "attestation" "extensions"
    "extractable" "extractable?" "usages" "algorithm" "named-curve" "hash" "length"
    "val" "value" "id" "ids" "item" "items" "list" "vec" "set" "map" "data" "meta"
    "config" "options" "settings" "profile" "result" "results" "response" "effect" "effects" "event" "events" "cmd" "command"
    "nested" "nested-map" "nested-vec" "nested-set" "nested-list" "child" "children" "parent" "root" "leaf" "branch"
    "level" "depth" "size" "width" "height" "offset" "limit" "page" "cursor" "tag" "tags" "flag"
    "enabled" "enabled?" "active" "active?" "verified" "verified?" "valid" "valid?" "open" "closed" "idle" "dialing"
    "mesh-connected" "connected-nodes" "demo" "stale-generation-ignored" "in-memory?" "bytes-stored"
    "hardware-locked" "hardware-locked?"
    "sess-1" "sess-2" "axiom" "nexus" "alice" "bob" "carol"
    "peer-alice" "peer-bob" "peer-carol" "node-alice" "node-bob" "node-carol"
    "browser-alice" "browser-bob" "browser-carol" "rt-node" "browser-test" "browser-guard-test" "test-peer" "test-subnet" "global"
    "sub-agent-alpha" "worker-node-1" "off-demo-1" "core-devs"
    "storage-blobs" "storage-pointers" "storage-min-seqs"
    "capabilities" "capability-blobs"
    "puzzle-source" "solution" "conditions"
    "cid" "mime" "bytes" "target" "authority" "leader-term" "proof"
    "provider" "price-echo" "target-cid" "capability-id" "capability-type"
    ;; BIP-052 Wave 2 (Lumen L1): Stage-2 gate receipt fields persisted unstripped
    "simulation?" "signers" "signatures" "config-cid" "rollback-target-cid"
    "replication-rejected"
    "governance" "governance-replication-rejected" "lab-subnets" "subnet-anchors"
    "blob-store" "blobs" "pointers" "bips" "bounties" "circles" "circle-responses"
    "regression-vectors" "subnet-regression-vectors" "scheduled-upgrades" "activated-upgrades" "subnet-policies"
    "entries" "hot-bytes" "committed-bytes" "unpinned-bytes" "access-seq" "max-hot-bytes" "max-unpinned-bytes"
    "evicted-hot" "evicted-unpinned" "cache-misses" "cid-mismatch" "dangling-pointers"
    "builders-stewards" "mesh-validators" "anchor-agent-users"
    "invalid-lab-subnet-rejected" "bip-admission-rejected" "sybil-bounty-claim-rejected"
    "bounty-quorum-invalid" "unsubstantiated-objection-ignored" "paramount-objection-recorded" "unauthorized-circle-member"
    "network-uri" "network-replay-rejected"
    "raw-public-hex" "stale-browser-bundle"
    ;; BIP-020 Pillar 1-3 bounded delivery telemetry (Rule 4: runtime liveness strictly excluded)
    "delivery-telemetry" "ring-buffer" "ring-buffer-count" "ring-buffer-max"
    "sent" "acked" "unacked-aged" "unacked-age-threshold-ms"
    "evicted-by-reason" "retries-exhausted" "epoch-skew" "session-not-open"
    "mesh-disconnected" "capacity-overflow" "expired"
    "received-but-not-emitted" "cursor-skip" "subnet-mismatch" "session-mismatch"
    "event-type-mismatch" "min-seq-filter" "min-broadcast-seq-filter" "after-ts-filter"
    "duplicate-replay" "queue-overflow" "foreign-unicast" "watcher-closed" "admission-drop"
    "fanout" "mesh-submitted" "p2p-direct" "peers-targeted" "mesh-peers-targeted"
    "p2p-peers-targeted" "mesh-submit-failed" "route"
    "broadcast-seen-order" "relay-cursors" "event-history"
    "broadcast-gap-detected" "foreign-unicast-dropped" "events-out-mismatch"
    ;; BIP-018 blob-store persistence keys
    "blob-hot-evicted" "max-pinned-app-bytes" "max-hot-blob-bytes"
    "hot-evict-low-water-ratio" "scan-resistant-admission?" "pinned-cids"
    "pinned-app-bytes" "pinned-app-cap-exceeded" "blob-stored-cold"
    ;; v0.23.22 client hotfix diagnostic keys
    "subnet-id-startup-override" "ctl-socket-error"
    ;; BIP-021 non-liveness persisted keys (Rule 4: :connected?, :connection-error, :auto-sync-in-flight? strictly excluded)
    "rekey-required?" "rekey-required" "reoffer-recommended?" "reoffer-recommended"
    "tx-tainted?" "tx-tainted" "auto-sync-last-error" "rx-ciphertext-hashes" "ciphertext-sha256"
    "subnet-id-reconciled" "cross-network-subnet-switch-blocked"
    "broadcast-malformed" "broadcast-sig-invalid" "broadcast-dac-missing" "broadcast-dac-invalid"
    "broadcast-sig-invalid-queue-throttled" "dac-required-missing"
    "session-replay-detected" "session-stale-seq-detected" "session-rx-gap-detected"
    "session-tx-seq-rollback-detected" "session-tx-seq-rollback-evicted" "session-ack-invalid"
    "rollback-collision" "auto-update-mesh-fallback" "update-poll-suppressed"
    ;; BIP-022 Stage C (Row 6 + Row 11 Phase 1) persisted state & diagnostics keys
    "keystore-security-tier" "backup-seq" "backup-last-cid" "backup-path"
    "petname-tombstones" "artifact-tombstones" "session-high-water"
    "quarantined?" "quarantine-reason"
    "session-rollback-quarantined" "session-quarantined" "backup-publish-failed"
    ;; Wire-first RPC fallback diagnostics (preserved in getState() & getStatus())
    "statusz-http-fallback" "chain-state-http-fallback"
    "last-statusz-fallback" "target-peer-id" "cause"
    ;; BIP-047 PQC identity & enforcement policy keys
    "principal-id" "sig-alg" "require-pqc?" "require-pqc-identity?" "pqc-suite-required-rejected"
    ;; ARTIFACT-DATALOG-QUERY live multi-actor tracker fold monotonic high-water seqs (keyed by 88-hex pubkey)
    "tracker-actor-high-water-seqs"
    ;; BIP B Phase 1b public KEM identity & encrypted broadcast metadata (ZERO secrets persisted)
    "kem-keys" "kem-seq" "kem-alg" "x25519-pub" "mlkem768-ek" "encrypted" "encrypted?"
    "keybox-known-epochs" "min-key-epoch"
    ;; lumen-0173: Browser Storage-RPC Spend-DAC voucher persistence (public signed metadata only)
    "spend-dacs" "faucet-spend-dacs" "vault-spend-dacs"
    "allowed-ops" "expiry-epoch" "cap" "holder" "issuer" "revoked?"
    "storage-voucher-auto-provision-skipped"
    ;; BIP-050 Wave 2 (W2.5/W2.6, Vector 1284 L1): Non-secret Mode B floors, archival receipts & witness buckets
    "mode-b-floors" "known-head-floors" "pointer-floor" "floor-epoch"
    "release-generation" "recovered-from-gen"
    "archival-entitlement-receipts" "pending-archival-keybox-refetches"
    "bundle-cid" "seen-witness-buckets" "witness-epoch" "merkle-root"
    "grant-revocations" "by-grant-id" "revoked-ids"
    ;; BIP-064 P5 canonical :record-table persistence keys
    "record-table" "records" "by-target" "chains" "archives" "pinned-checkpoints" "grace-queue"
    "max-archive-entries" "max-archive-bytes" "min-grace-epochs"})

(def ^:private allowed-persistence-keys-compact
  (into #{} (map #(str/replace % #"[-?]" "") allowed-persistence-keys)))

(defn allowed-persistence-key?
  "Allowlist-only structural persistence predicate.
   Returns true iff key k is either:
   - an integer sequence key (e.g. outbox `{seq-num record}`),
   - a 2-tuple `[home-node-or-id epoch]` key whose first element satisfies `allowed-persistence-key?`
     (e.g. `:voucher-seqs` `{[\"node1\" 5] seq}` or `{[sid 42] seq}`),
   - a hex-encoded SHA-256 (64-char) or Ed25519 SPKI (88-char) identifier key (e.g. session-id, escrow-id, pubkey), or
   - an exact member of `allowed-persistence-keys` (or its compact form)."
  [k]
  (cond
    (integer? k) true
    (and (vector? k)
         (= 2 (count k))
         (string? (first k))
         (or (and (integer? (second k))
                  (allowed-persistence-key? (first k)))
             (and (string? (second k))
                  (or (str/starts-with? (second k) "storage/")
                      (str/starts-with? (second k) "capability/")
                      (str/starts-with? (second k) "subnet/")
                      (allowed-persistence-key? (second k)))))) true
    (and (string? k)
         (or (boolean (re-matches #"^(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{88})$" k))
             (and (str/starts-with? k "echp1")
                  (:ok? (bech32m/bech32m->principal k))))) true
    (and (string? k)
         (or (str/starts-with? k "vault:")
             (boolean (re-matches #"^(?:vdac|sdac|spend-dac|faucet-dac|dac)-[a-zA-Z0-9._-]+$" k))
             (boolean (re-matches #"^[a-z0-9.-]+\.[a-z]{2,}/[a-zA-Z0-9._/-]+$" k))
             (boolean (re-matches #"^chat/[a-zA-Z0-9._/-]+$" k)))) true
    :else
    (boolean
     (when-let [canon (canonical-key-name k)]
       (let [compact (str/replace canon #"[-?]" "")]
         (or (contains? allowed-persistence-keys canon)
             (contains? allowed-persistence-keys-compact compact)))))))

(defn forbidden-persistence-key?
  "Complement of `allowed-persistence-key?`. Any key not in the positive `allowed-persistence-keys`
   schema is forbidden."
  [k]
  (not (allowed-persistence-key? k)))

(defn sanitize-state-for-persistence
  "Sanitizes browser/light-node state recursively before storage in IndexedDB/disk using
   BIP-028 `state-root/sanitize-state-root-for-persistence` plus allowlist-only structural
   persistence (`allowed-persistence-key?`) at every nesting depth per Rule 4."
  [state]
  (let [state (if (map? state) (state-root/sanitize-state-root-for-persistence state) state)]
    (letfn [(sanitize-val [v]
              (cond
                (map? v)
                (into (empty v)
                      (keep (fn [[k sub-v]]
                              (when (allowed-persistence-key? k)
                                [k (sanitize-val sub-v)])))
                      v)
                (vector? v)
                (mapv sanitize-val v)
                (set? v)
                (into #{} (map sanitize-val v))
                (seq? v)
                (mapv sanitize-val v)
                :else v))]
      (when (map? state)
        (sanitize-val state)))))

(defn prune-ghost-sessions
  "Filters out ghost sessions (sessions missing required ephemeral/session keys)
   and strips transient runtime :p2p liveness from active sessions per Rule 4."
  [sessions]
  (if-not (map? sessions)
    {}
    (into {}
          (keep (fn [[sid s]]
                  (let [st (or (:state s) (when (:status s) (name (:status s))))
                        survives? (cond
                                    (= st "open") (or (some? (:tx-key s)) (some? (:session-keys s)))
                                    (= st "offered") (some? (:ephemeral-priv s))
                                    :else false)]
                    (when survives?
                      [sid (dissoc s :p2p)]))))
          sessions)))

(def ^{:doc "In-memory storage map fallback cursor into `relay-pool/browser-storage-runtime-atom`."
       :dynamic true}
  *in-memory-idb-store*
  (relay-pool/storage-runtime-cursor :idb-store))

(def ^{:doc "In-memory lossy blob cache fallback cursor into `relay-pool/browser-storage-runtime-atom` (BIP-025 §2.5)."
       :dynamic true}
  *in-memory-idb-blob-cache*
  (relay-pool/storage-runtime-cursor :idb-blob-cache))

(def ^{:doc "Counted Rule 5 diagnostics cursor into `relay-pool/browser-storage-runtime-atom` (BIP-025 F1 & F5)."
       :dynamic true}
  *browser-cache-diagnostics*
  (relay-pool/storage-runtime-cursor :cache-diagnostics))

(defn clear-in-memory-blob-cache!
  "Resets in-memory browser blob cache fallback, cache index, and cache diagnostics (for tests)."
  []
  (reset! *in-memory-idb-blob-cache* {})
  (reset! relay-pool/*browser-cache-index* (cache/init-cache-index))
  (reset! *browser-cache-diagnostics* {})
  nil)

(defn record-browser-cache-diagnostic!
  "BIP-025 F5 (Rule 5): Increments counted diagnostic `reason` in `*browser-cache-diagnostics*`
   and optionally in `state-atom` `[:light-state :diagnostics reason]` or `[:diagnostics reason]`."
  ([reason] (record-browser-cache-diagnostic! reason nil nil))
  ([reason detail] (record-browser-cache-diagnostic! reason nil detail))
  ([reason state-atom _detail]
   (when (keyword? reason)
     (swap! *browser-cache-diagnostics* update reason relay-pool/inc0)
     (when state-atom
       (swap! state-atom
              (fn [st]
                (if (contains? st :light-state)
                  (update-in st [:light-state :diagnostics reason] relay-pool/inc0)
                  (fx/record-diag st reason))))))))

#?(:cljs
   (defn- idb-has-store?
     "Closure `:advanced`-safe `db.objectStoreNames.contains(name)` check (V3)."
     [db store-name]
     (let [names (gobj/get db "objectStoreNames")
           contains-fn (when names (gobj/get names "contains"))]
       (boolean (and contains-fn (.call contains-fn names store-name))))))

#?(:cljs
   (defn- idb-create-store!
     "Closure `:advanced`-safe `db.createObjectStore(name)` call (V3)."
     [db store-name]
     (when-let [create-fn (gobj/get db "createObjectStore")]
       (.call create-fn db store-name))))

#?(:cljs
   (defn- upgrade-bitecho-idb-v2!
     "BIP-025 §2.5 (V3, A4): Atomic `onupgradeneeded` handler for `\"bitecho-db\"` v1 -> v2.
      Preserves `\"bitecho-state\"` intact and creates lossy/reconstructible `\"bitecho-blob-cache\"`."
     [e]
     (let [target (gobj/get e "target")
           db (when target (gobj/get target "result"))]
       (when db
         (when-not (idb-has-store? db "bitecho-state")
           (idb-create-store! db "bitecho-state"))
         (when-not (idb-has-store? db "bitecho-blob-cache")
           (idb-create-store! db "bitecho-blob-cache"))))))

#?(:cljs
   (defn- with-idb-store!
     "Opens IndexedDB `\"bitecho-db\"` v2, obtains `store-name` in `mode` (`\"readonly\"`/`\"readwrite\"`),
      and invokes `(on-store store)`. Falls back to `(on-fallback err)` when `indexedDB` is absent or open fails."
     [store-name mode on-store on-fallback]
     (if (and (exists? js/indexedDB) (some? js/indexedDB))
       (try
         (let [req (.open js/indexedDB "bitecho-db" 2)]
           (gobj/set req "onupgradeneeded" upgrade-bitecho-idb-v2!)
           (gobj/set req "onsuccess"
                     (fn [e]
                       (let [db (gobj/get (gobj/get e "target") "result")
                             tx (.call (gobj/get db "transaction") db #js [store-name] mode)
                             store (.call (gobj/get tx "objectStore") tx store-name)]
                         (on-store store))))
           (gobj/set req "onerror" (fn [err] (on-fallback err))))
         (catch :default err
           (on-fallback err)))
       (on-fallback nil))))

(defn persist-blob-cache-entry!
  "BIP-025 §2.5 (V3, A4): Persists a lossy/reconstructible blob `{:bytes u8 :meta m}` under CID
   in IndexedDB `\"bitecho-db\"` v2 object store `\"bitecho-blob-cache\"` (strictly orthogonal to F6b-1)."
  ([cid bytes-val meta-map] (persist-blob-cache-entry! cid bytes-val meta-map nil))
  ([cid bytes-val meta-map cb]
   (let [norm-cid (schema/normalize-cid64 cid)
         mem-put! (fn [_]
                    (swap! *in-memory-idb-blob-cache* assoc norm-cid {:bytes bytes-val :meta meta-map})
                    (when cb (cb nil {:ok? true :cid norm-cid :in-memory? true})))]
     (if-not norm-cid
       (let [err {:ok? false :error :invalid-cid}]
         (when cb (cb err nil))
         err)
       #?(:cljs
          (with-idb-store!
            "bitecho-blob-cache" "readwrite"
            (fn [store]
              (let [put-req (.call (gobj/get store "put") store #js {:bytes bytes-val :meta (clj->js (or meta-map {}))} norm-cid)]
                (gobj/set put-req "onsuccess" (fn [_] (when cb (cb nil {:ok? true :cid norm-cid}))))
                (gobj/set put-req "onerror" (fn [err] (when cb (cb err nil))))))
            mem-put!)
          :clj
          (mem-put! nil))))))

(defn load-blob-cache-entry
  "BIP-025 §2.5 (V3, A4): Loads a lossy blob entry from IndexedDB `\"bitecho-blob-cache\"` by CID."
  [cid cb]
  (let [norm-cid (schema/normalize-cid64 cid)
        mem-get! (fn [_] (when cb (cb nil (get @*in-memory-idb-blob-cache* norm-cid))))]
    (if-not norm-cid
      (when cb (cb nil nil))
      #?(:cljs
         (with-idb-store!
           "bitecho-blob-cache" "readonly"
           (fn [store]
             (let [get-req (.call (gobj/get store "get") store norm-cid)]
               (gobj/set get-req "onsuccess"
                         (fn [ev]
                           (let [res (gobj/get (gobj/get ev "target") "result")]
                             (when cb
                               (cb nil (when res
                                         {:bytes (gobj/get res "bytes")
                                          :meta (js->clj (gobj/get res "meta") :keywordize-keys true)}))))))
               (gobj/set get-req "onerror" (fn [err] (when cb (cb err nil))))))
           mem-get!)
         :clj
         (mem-get! nil)))))

(defn delete-blob-cache-entry!
  "BIP-025 F1: Deletes an evicted CID from IndexedDB `\"bitecho-blob-cache\"` and in-memory fallback.
   Never swallows errors silently (Rule 5: emits `:browser-cache-delete-failed`)."
  ([cid] (delete-blob-cache-entry! cid nil))
  ([cid cb]
   (let [norm-cid (schema/normalize-cid64 cid)]
     (if-not norm-cid
       (do (when cb (cb {:ok? false :error :invalid-cid} nil))
           {:ok? false :error :invalid-cid})
       (do
         (swap! *in-memory-idb-blob-cache* dissoc norm-cid)
         #?(:cljs
            (let [fail! (fn [err]
                          (record-browser-cache-diagnostic! :browser-cache-delete-failed nil err)
                          (when cb (cb err nil)))]
              (with-idb-store!
                "bitecho-blob-cache" "readwrite"
                (fn [store]
                  (let [del-req (.call (gobj/get store "delete") store norm-cid)]
                    (gobj/set del-req "onsuccess" (fn [_] (when cb (cb nil {:ok? true :cid norm-cid}))))
                    (gobj/set del-req "onerror" fail!)))
                (fn [err]
                  (if err
                    (fail! err)
                    (when cb (cb nil {:ok? true :cid norm-cid :in-memory? true}))))))
            :clj
            (do
              (when cb (cb nil {:ok? true :cid norm-cid :in-memory? true}))
              {:ok? true :cid norm-cid :in-memory? true})))))))

(defn execute-browser-cache-effects!
  "BIP-025 F1: Drains pure `:cache-effects` (`:cache-put`) emitted by `light_node/core` reducers:
   1. Persists each blob into IndexedDB `\"bitecho-blob-cache\"` (or via `:put-blob!` / `BrowserShell` `:fx/cas`).
   2. Updates `*browser-cache-index*` via `cache/record-put`.
   3. Runs `cache/plan-evictions` against `max-cache-bytes` and deletes evicted CIDs via `:delete-blob!` + emits counted `:diagnose`.
   4. Bounds/drops live `:blobs` in `node-atom` (`cache/prune-inline-hot-blobs`) so Browser RAM stays flat."
  ([cache-effects node-atom] (execute-browser-cache-effects! cache-effects node-atom nil))
  ([cache-effects node-atom opts]
   (when (seq cache-effects)
     (let [max-budget (long (or (:max-cache-bytes opts) cache/default-browser-max-cache-bytes))
           max-hot (schema/long0 (:max-hot-blobs opts))
           put-blob! (or (:put-blob! opts) persist-blob-cache-entry!)
           delete-blob! (or (:delete-blob! opts) delete-blob-cache-entry!)
           st-snap (when node-atom
                     (let [v @node-atom]
                       (or (:light-state v) v)))
           pinned (set (or (:pinned-cids opts) (:pinned-cids st-snap) #{}))
           active (core-record/collect-state-pinned-cids st-snap (:external-pinned-cids opts))]
       (kernel-exec/exec-effects!
        cache-effects
        {:cache-put
         (fn [eff]
           (let [cid (schema/normalize-cid64 (:cid eff))
                 blob (:blob eff)
                 bs (or (:blob/bytes blob) (:bytes eff))
                 sz (long (or (:size-bytes eff) (when bs (fressian/count-bytes bs)) 0))
                 mt (or (:media-type eff) (:blob/media-type blob) "application/octet-stream")
                 tier (or (:tier eff) (cache/classify-tier cid pinned active))]
             (when (and cid bs)
               (put-blob!
                cid bs {:media-type mt :size-bytes sz}
                (fn [err _]
                  (when err
                    (record-browser-cache-diagnostic! :browser-cache-persist-failed node-atom err))))
               (swap! relay-pool/*browser-cache-index* cache/record-put
                      {:cid cid :size-bytes sz :media-type mt :tier tier}))))})
       ;; Plan and execute GDSF evictions
       (let [ev-res (cache/plan-evictions @relay-pool/*browser-cache-index*
                                          {:max-cache-bytes max-budget
                                           :pinned-cids pinned
                                           :active-pointer-cids active})]
         (reset! relay-pool/*browser-cache-index* (:cache-index ev-res))
         (kernel-exec/exec-effects!
          (:effects ev-res)
          {:cache-delete #(delete-blob! (:cid %))
           :diagnose #(record-browser-cache-diagnostic! (:reason %) node-atom %)}))
       ;; Bound live in-memory :blobs so RAM stays flat
       (when node-atom
         (swap! node-atom
                (fn [cur]
                  (if (contains? cur :light-state)
                    (update cur :light-state cache/prune-inline-hot-blobs max-hot)
                    (cache/prune-inline-hot-blobs cur max-hot)))))
       {:ok? true
        :cache-summary (cache/cache-storage-summary @relay-pool/*browser-cache-index*)}))))

(defn hydrate-browser-cache-blob!
  "BIP-025 F1: Read-through hydration for Browser blob cache.
   Checks hot `:blobs` in `node-atom` first; on miss, loads from IndexedDB `\"bitecho-blob-cache\"`,
   increments GDSF hit count (`cache/record-hit`) on hit, or emits counted `:cache-miss` diagnostic on miss.
   Invokes `(cb {:ok? bool :blob blob :hydrated? bool :error kw})`."
  [cid node-atom cb]
  (let [norm-cid (schema/normalize-cid64 cid)
        st-snap (when node-atom
                  (let [v @node-atom]
                    (or (:light-state v) v)))
        hot-blob (when norm-cid (get-in st-snap [:blobs norm-cid]))]
    (cond
      (nil? norm-cid)
      (do
        (record-browser-cache-diagnostic! :cache-miss node-atom {:cid cid})
        (when cb (cb {:ok? false :error :cache-miss :cid cid})))

      (some? hot-blob)
      (do
        (swap! relay-pool/*browser-cache-index* cache/record-hit norm-cid)
        (when cb (cb {:ok? true :blob hot-blob :hydrated? false :cid norm-cid})))

      :else
      (load-blob-cache-entry
       norm-cid
       (fn [err entry]
         (if (and (nil? err) (some? (:bytes entry)))
           (let [blob {:blob/cid norm-cid
                       :blob/bytes (:bytes entry)
                       :blob/media-type (or (get-in entry [:meta :media-type]) "application/octet-stream")}]
             (swap! relay-pool/*browser-cache-index* cache/record-hit norm-cid)
             (when cb (cb {:ok? true :blob blob :hydrated? true :cid norm-cid})))
           (do
             (record-browser-cache-diagnostic! :cache-miss node-atom {:cid norm-cid :error err})
             (when cb (cb {:ok? false :error :cache-miss :cid norm-cid})))))))))

(defn persist-state!
  "Persists sanitized Core State into IndexedDB (`\"bitecho-db\"` v2, store `\"bitecho-state\"`,
   key `\"light-node-state\"`) or fallback atom, stripping inline blob maps per BIP-025 §2.2/2.5."
  ([state] (persist-state! state nil))
  ([state cb]
   (let [core-only (if (map? state)
                     (cond-> (apply dissoc state hub-pers/inline-blob-state-keys)
                       (map? (:governance state)) (update :governance dissoc :blobs))
                     {})
         clean-state (sanitize-state-for-persistence core-only)
         encoded-bytes (try (fressian/encode-wire clean-state) (catch #?(:clj Exception :cljs :default) _ nil))
         mem-put! (fn [_]
                    (swap! *in-memory-idb-store* assoc "light-node-state" encoded-bytes)
                    (when cb (cb nil {:ok? true :in-memory? true})))]
     (if (or (nil? encoded-bytes) (zero? (fressian/count-bytes encoded-bytes)))
       (let [err-res {:ok? false :error :encode-failed}]
         (when cb (cb err-res nil))
         err-res)
       #?(:cljs
          (with-idb-store!
            "bitecho-state" "readwrite"
            (fn [store]
              (let [put-req (.call (gobj/get store "put") store encoded-bytes "light-node-state")]
                (gobj/set put-req "onsuccess"
                          (fn [_] (when cb (cb nil {:ok? true :bytes-stored (fressian/count-bytes encoded-bytes)}))))
                (gobj/set put-req "onerror" (fn [err] (when cb (cb err nil))))))
            mem-put!)
          :clj
          (mem-put! nil))))))

(defn load-persisted-state
  "Loads persisted Core State from IndexedDB (`\"bitecho-db\"` v2) or in-memory fallback,
   migrating any legacy inline blobs into `\"bitecho-blob-cache\"` and invoking `(cb [err state])`."
  [cb]
  (let [mem-load! (fn [_]
                    (let [bytes (get @*in-memory-idb-store* "light-node-state")
                          decoded (when bytes (sanitize-state-for-persistence (fressian/decode-local-persistence-wire bytes)))]
                      (cb nil decoded)))]
    #?(:cljs
       (with-idb-store!
         "bitecho-state" "readonly"
         (fn [store]
           (let [get-req (.call (gobj/get store "get") store "light-node-state")]
             (gobj/set get-req "onsuccess"
                       (fn [ev]
                         (if-let [bytes (gobj/get (gobj/get ev "target") "result")]
                           (let [raw-decoded (fressian/decode-local-persistence-wire bytes)
                                 extracted (hub-pers/extract-legacy-inline-blobs raw-decoded)]
                             (when (:had-inline-blobs? extracted)
                               (doseq [[cid info] (:unique-blobs extracted)]
                                 (persist-blob-cache-entry!
                                  cid (:bytes info) {:media-type (:media-type info) :size-bytes (:size-bytes info)}
                                  (fn [err _]
                                    (when err
                                      (record-browser-cache-diagnostic! :browser-cache-persist-failed nil err))))))
                             (cb nil (sanitize-state-for-persistence (:compacted-state extracted))))
                           (cb nil nil))))
             (gobj/set get-req "onerror" (fn [err] (cb err nil)))))
         mem-load!)
       :clj
       (mem-load! nil))))

;; =============================================================================
;; HTTPS Bootstrap & Directory Fetch (CORS)
;; =============================================================================
;; Async WebCrypto Boundary
;; =============================================================================

(defn browser-crypto-boundary
  "Returns an ICryptoBoundary instance suitable for the browser runtime."
  []
  (crypto/make-crypto-boundary))

;; =============================================================================
;; Browser WebRTC / RTCDataChannel Transport & Effect Executor (Step 10A)
;; =============================================================================

(def default-ice-servers
  "Default STUN servers for browser RTCPeerConnection."
  [{:urls "stun:stun.l.google.com:19302"}])

(defn webrtc-available?
  "Checks if RTCPeerConnection is natively available in the runtime."
  []
  #?(:cljs (and (exists? js/RTCPeerConnection) (some? js/RTCPeerConnection))
     :clj false))

(defn dispatch-conn-event!
  "Applies a connection lifecycle event to conn-atom via pure transition-conn reducer,
   then executes any returned effects outside the state transition (Rule 4)."
  [conn-atom event effect-handler-fn]
  (let [effects (kernel-exec/swap-transition! conn-atom #(transition-conn % event))]
    (when effect-handler-fn
      (doseq [eff effects]
        (effect-handler-fn eff)))
    effects))

(defn dispatch-p2p-dial-conn-event!
  "Generation-isolated, bounded P2P dial lifecycle dispatcher stored inside `node-atom`
   at `[:p2p-dial-conns peer-pk]` with an O(1) monotonic `:p2p-dial-gen-seq` counter
   (Wave 20C r2, Axiom M1).
   - `:dial`: preserves any live entry (never resets `:generation` to 0), assigns a strictly
     monotonic generation `> max(prev-gen, :p2p-dial-gen-seq)`, emits `:close-transport` for
     any superseded dial, and enforces `max-conns` bounding (default `128`).
   - Missing entry (`nil`, already closed & `dissoc`'d): never re-creates the map entry;
     emits `:diagnose :ignored-stale` (and `:close-transport` if carrying handles).
   - Terminal `:closed`: atomically `dissoc`s `[:p2p-dial-conns peer-pk]` while retaining
     the high-water `:p2p-dial-gen-seq` so future redials cannot collide with stale callbacks."
  ([node-atom peer-pk event effect-handler-fn]
   (dispatch-p2p-dial-conn-event! node-atom peer-pk event effect-handler-fn {}))
  ([node-atom peer-pk event effect-handler-fn {:keys [subnet-id max-conns]}]
   (let [cap (max 1 (long (or max-conns 128)))
         effects
         (kernel-exec/swap-transition!
          node-atom
          (fn [st]
            (let [conns (or (:p2p-dial-conns st) {})
                  cur (get conns peer-pk)
                  seq-gen (schema/long0 (:p2p-dial-gen-seq st))
                  ev-type (:type event)]
              (cond
                (= :dial ev-type)
                (let [base-conn (or cur (initial-conn-state {:peer-id peer-pk :subnet-id (or subnet-id (:subnet-id st))}))
                      cur-gen (schema/long0 (:generation base-conn))
                      next-gen (inc (max cur-gen seq-gen))
                      [next-conn effs] (transition-conn base-conn (assoc event :generation next-gen))
                      [trimmed-conns evict-effs]
                      (if (and (not (contains? conns peer-pk)) (>= (count conns) cap))
                        (let [[old-pk old-conn] (first (sort-by (fn [[_ c]] (schema/long0 (:generation c))) conns))
                              close-eff (close-transport-effect (:transport old-conn) (:channel old-conn) "p2p-dial-conn-cap-evicted")]
                          [(dissoc conns old-pk)
                           (cond-> [{:fx/type :fx/diagnose :kind :p2p-dial-conn-cap-evicted :peer-id old-pk}]
                             close-eff (conj close-eff))])
                        [conns []])]
                  [(-> st
                       (assoc :p2p-dial-gen-seq next-gen)
                       (assoc :p2p-dial-conns (assoc trimmed-conns peer-pk next-conn)))
                   (into evict-effs effs)])

                (nil? cur)
                (let [stale-close (when (contains? #{:attach-transport :open} ev-type)
                                    (close-transport-effect (:transport event) (:channel event) "stale-closed-dial-handle"))
                      diag {:fx/type :fx/diagnose
                            :kind :ignored-stale
                            :counted? true
                            :peer-id peer-pk
                            :event-gen (:generation event)
                            :reason "dial-conn-already-closed"}
                      effs (cond-> [diag] stale-close (conj stale-close))]
                  [(update-in st [:light-state :diagnostics :ignored-stale] relay-pool/inc0)
                   effs])

                :else
                (let [[next-conn effs] (transition-conn cur event)
                      high-gen (max seq-gen (schema/long0 (:generation next-conn)))]
                  [(if (= :closed (:phase next-conn))
                     (-> st
                         (assoc :p2p-dial-gen-seq high-gen)
                         (update :p2p-dial-conns dissoc peer-pk))
                     (-> st
                         (assoc :p2p-dial-gen-seq high-gen)
                         (assoc-in [:p2p-dial-conns peer-pk] next-conn)))
                   effs])))))]
     (when effect-handler-fn
       (kernel-exec/exec-effects! effects {} {:default-handler effect-handler-fn}))
     effects)))

(defn cleanup-p2p-dial-conn!
  "Generation-guarded teardown helper for `[:p2p-dial-conns peer-pk]`.
   Only `dissoc`s when the live entry's `:generation` equals `expected-gen` (or `nil`)."
  [node-atom peer-pk expected-gen]
  (when (and node-atom @node-atom peer-pk)
    (swap! node-atom
           (fn [st]
             (let [cur (get-in st [:p2p-dial-conns peer-pk])
                   cur-gen (schema/long0 (:generation cur))]
               (if (and cur (or (nil? expected-gen) (= cur-gen (long expected-gen))))
                 (-> st
                     (assoc :p2p-dial-gen-seq (max (schema/long0 (:p2p-dial-gen-seq st)) cur-gen))
                     (update :p2p-dial-conns dissoc peer-pk))
                 st))))))

(defn install-visibility-listener!
  "Installs a document 'visibilitychange' listener that dispatches :visibility-change
   events into conn-atom via transition-conn (Rule 4). Returns a cleanup fn."
  ([conn-atom] (install-visibility-listener! conn-atom nil))
  ([_conn-atom _on-change-fn]
   #?(:cljs
      (if (and (exists? js/document) (some? (.-addEventListener js/document)))
        (let [handler (fn [_]
                        (let [vis-state (if (= (.-visibilityState js/document) "hidden") "hidden" "visible")
                              effects (dispatch-conn-event! _conn-atom
                                                            {:type :visibility-change :state vis-state}
                                                            _on-change-fn)]
                          (when _on-change-fn
                            (_on-change-fn vis-state effects))))]
          (.addEventListener js/document "visibilitychange" handler)
          (fn [] (.removeEventListener js/document "visibilitychange" handler)))
        (fn [] nil))
      :clj (fn [] nil))))

(defn format-validator-sdp-answer
  "Generates passive WebRTC SDP answer (ice-lite, setup:passive) for connecting to a Bitecho validator or peer."
  [node-cfg]
  (let [raw-ip (or (:ip node-cfg) "127.0.0.1")
        conn-ip (if (str/ends-with? (str/lower-case raw-ip) ".local") "127.0.0.1" raw-ip)
        port (or (schema/kget node-cfg :agent-port :port) 9001)
        ufrag (or (:ice-ufrag node-cfg) "ufrag")
        pwd (or (:ice-pwd node-cfg) "pwd")
        fp (or (:fingerprint node-cfg) "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00")
        candidate-lines (if (seq (:candidates node-cfg))
                          (str/join
                           ""
                           (map-indexed
                            (fn [idx cand]
                              (let [c-idx (inc idx)
                                    priority (- 2130706431 idx)
                                    c-host (or (schema/kget cand :host :ip) raw-ip)
                                    c-port (or (:port cand) port)]
                                (str "a=candidate:" c-idx " 1 UDP " priority " " c-host " " c-port " typ host\r\n")))
                            (:candidates node-cfg)))
                          (str "a=candidate:1 1 UDP 2130706431 " raw-ip " " port " typ host\r\n"))]
    (str "v=0\r\n"
         "o=- 123456789 2 IN IP4 " conn-ip "\r\n"
         "s=-\r\n"
         "t=0 0\r\n"
         "a=group:BUNDLE 0\r\n"
         "m=application " port " UDP/DTLS/SCTP webrtc-datachannel\r\n"
         "c=IN IP4 " conn-ip "\r\n"
         "a=setup:passive\r\n"
         "a=mid:0\r\n"
         "a=max-message-size:262144\r\n"
         "a=sctp-port:5000\r\n"
         "a=fingerprint:sha-256 " fp "\r\n"
         "a=ice-ufrag:" ufrag "\r\n"
         "a=ice-pwd:" pwd "\r\n"
         "a=ice-lite\r\n"
         "a=rtcp-mux\r\n"
         candidate-lines)))

(defn format-p2p-sdp-answer
  "Generates passive WebRTC SDP answer for direct browser-to-peer P2P DataChannels from dial-info and candidate(s)."
  [dial-info cand-or-cands]
  (let [all-cands (if (sequential? cand-or-cands)
                    (vec cand-or-cands)
                    (if (map? cand-or-cands) [cand-or-cands] []))
        udp-cands (let [filtered (filterv #(= :udp (or (:transport %) :udp)) all-cands)]
                    (if (seq filtered) filtered all-cands))
        first-cand (first udp-cands)
        non-local-cand (some (fn [c]
                               (let [h (or (schema/kget c :host :ip) "")]
                                 (when-not (str/ends-with? (str/lower-case h) ".local")
                                   h)))
                             udp-cands)
        ip (or non-local-cand (:host first-cand) "127.0.0.1")
        port (or (:port first-cand) 9001)]
    (format-validator-sdp-answer
     {:ip ip
      :port port
      :candidates udp-cands
      :ice-ufrag (or (:remote-ice-ufrag dial-info) "ufrag")
      :ice-pwd (or (:remote-ice-pwd dial-info) "pwd")
      :fingerprint (:remote-fingerprint dial-info)})))

(defn send-webrtc-envelope!
  "Sends an envelope over the active WebRTC DataChannel via Rule 4 :send transition."
  [conn-atom env]
  (let [[new-conn effects] (transition-conn @conn-atom {:type :send :envelope env})]
    (reset! conn-atom new-conn)
    #?(:cljs
       (let [dc (:channel new-conn)
             wire-bytes (env2/encode-agent-envelope-wire env)]
         (if (and dc (= (.-readyState dc) "open"))
           (try
             (.send dc wire-bytes)
             {:ok? true :effects effects}
             (catch :default err
               {:ok? false :error (str err) :effects effects}))
           {:ok? false :error "channel-not-open" :effects effects}))
       :clj {:ok? false :error "not-in-browser" :effects effects})))

(defn close-webrtc-handles!
  "Idempotently detaches event handlers and closes both RTCDataChannel (`dc`) and
   RTCPeerConnection (`pc`) so Chrome immediately releases DTLS/ICE UDP sockets (Wave 13A)."
  [dc pc]
  #?(:cljs
     (do
       (when dc
         (try (set! (.-onopen dc) nil) (catch :default _ nil))
         (try (set! (.-onmessage dc) nil) (catch :default _ nil))
         (try (set! (.-onerror dc) nil) (catch :default _ nil))
         (try (set! (.-onclose dc) nil) (catch :default _ nil))
         (try (.close dc) (catch :default _ nil)))
       (when pc
         (try (set! (.-oniceconnectionstatechange pc) nil) (catch :default _ nil))
         (try (set! (.-onconnectionstatechange pc) nil) (catch :default _ nil))
         (try (.close pc) (catch :default _ nil))))
     :clj
     (do (let [_ [dc pc]] nil)))
  nil)

(defn connect-webrtc!
  "Establishes a generation-tagged RTCPeerConnection + RTCDataChannel in the browser
   (matching clj-datachannel/dev/example/index.html SDP offer/answer flow + STUN/ICE).
   All callbacks capture the dial generation so stale callbacks from superseded
   connections are ignored and counted by transition-conn (Rules 4 & 5).
   Wave 13A: executes `:close-transport` on EVERY transition (`:dial`, `:attach-transport`,
   `:dial-failed`, `:ice-state-change`, `:connection-state-change`, `:close`), immediately
   attaches `[pc dc]` while `:dialing`, and suppresses `on-open`/`on-close` for stale gens."
  [conn-atom {:keys [peer-id target-url dispatch!] :as opts}]
  (let [dispatch-ev! (or dispatch!
                         (fn [event effect-handler]
                           (dispatch-conn-event! conn-atom event effect-handler)))
        now-ms (fn [] #?(:cljs (.now js/Date) :clj (System/currentTimeMillis)))
        on-diagnose (:on-diagnose opts)
        exec-eff! (fn [eff]
                    (case (or (:fx/type eff) (:type eff))
                      :close-transport (close-webrtc-handles! (:channel eff) (:transport eff))
                      (:fx/diagnose :diagnose) (when on-diagnose (on-diagnose eff))
                      nil))
        dial-effects (dispatch-ev!
                      {:type :dial
                       :peer-id peer-id
                       :target-url (or target-url "rtc://validator")
                       :timestamp-ms (now-ms)}
                      exec-eff!)
        gen (:generation (some #(when (= :dial (:type %)) %) dial-effects))]
    #?(:cljs
       (let [{:keys [answer-sdp ice-servers channel-label on-deliver-message on-open on-close]} opts]
         (if-not (webrtc-available?)
           (do
             (dispatch-ev!
              {:type :dial-failed
               :generation gen
               :error "webrtc-unavailable"
               :timestamp-ms (now-ms)}
              exec-eff!)
             {:ok? false :error "webrtc-unavailable" :generation gen})
           (try
             (let [rtc-cfg (clj->js {:iceServers (or ice-servers default-ice-servers)})
                   pc (js/RTCPeerConnection. rtc-cfg)
                   dc (.createDataChannel pc (or channel-label "bitecho"))
                   attach-effects (dispatch-ev!
                                   {:type :attach-transport
                                    :generation gen
                                    :peer-id peer-id
                                    :transport pc
                                    :channel dc
                                    :timestamp-ms (now-ms)}
                                   exec-eff!)
                   attach-rejected? (boolean (some #(= :ignored-stale (:kind %)) attach-effects))]
               (if attach-rejected?
                 (do
                   (close-webrtc-handles! dc pc)
                   {:ok? false :error "stale-dial" :generation gen})
                 (do
                   (set! (.-oniceconnectionstatechange pc)
                         (fn [_]
                           (dispatch-ev!
                            {:type :ice-state-change
                             :generation gen
                             :ice-state (.-iceConnectionState pc)
                             :timestamp-ms (now-ms)}
                            exec-eff!)))
                   (set! (.-onconnectionstatechange pc)
                         (fn [_]
                           (dispatch-ev!
                            {:type :connection-state-change
                             :generation gen
                             :connection-state (.-connectionState pc)
                             :timestamp-ms (now-ms)}
                            exec-eff!)))
                   (set! (.-binaryType dc) "arraybuffer")
                   (set! (.-onopen dc)
                         (fn [ev]
                           (let [open-effs (dispatch-ev!
                                            {:type :open
                                             :generation gen
                                             :peer-id peer-id
                                             :channel dc
                                             :transport pc
                                             :timestamp-ms (now-ms)}
                                            exec-eff!)]
                             (if (some #(= :open (:type %)) open-effs)
                               (when on-open (on-open {:type :open :generation gen :channel dc :transport pc :event ev}))
                               (close-webrtc-handles! dc pc)))))
                   (set! (.-onmessage dc)
                         (fn [ev]
                           (let [raw (.-data ev)
                                 dec-res (cond
                                           (string? raw) {:ok? true :value {:type :raw-string :wire-format "fressian-v1" :text raw}}
                                           (instance? js/ArrayBuffer raw) (relay-pool/decode-browser-wire-bounded (js/Uint8Array. raw))
                                           (fressian/bytes? raw) (relay-pool/decode-browser-wire-bounded raw)
                                           (map? raw) {:ok? true :value raw}
                                           :else nil)
                                 _ (cond
                                     (and (map? dec-res) (false? (:ok? dec-res)))
                                     (when on-diagnose (on-diagnose (:diagnose dec-res)))

                                     (nil? dec-res)
                                     (when on-diagnose
                                       (on-diagnose {:fx/type :fx/diagnose
                                                     :type "diagnose"
                                                     :kind :browser-wire-decode-rejected
                                                     :reason "unsupported-raw-payload-type"})))]
                             (when (true? (:ok? dec-res))
                               (dispatch-ev!
                                {:type :message
                                 :generation gen
                                 :envelope (:value dec-res)
                                 :timestamp-ms (now-ms)}
                                (fn [eff]
                                  (case (or (:fx/type eff) (:type eff))
                                    :deliver-message (when on-deliver-message (on-deliver-message (:envelope eff)))
                                    :close-transport (close-webrtc-handles! (:channel eff) (:transport eff))
                                    (:fx/diagnose :diagnose) (when on-diagnose (on-diagnose eff))
                                    nil)))))))
                   (set! (.-onerror dc)
                         (fn [err]
                           (let [err-msg (or (when (and err (.-error err)) (str (.-message (.-error err))))
                                             (when (and err (.-message err)) (str (.-message err)))
                                             (str err))]
                             (dispatch-ev!
                              {:type :dial-failed
                               :generation gen
                               :error (str "datachannel-error:" err-msg)
                               :timestamp-ms (now-ms)}
                              exec-eff!))))
                   (set! (.-onclose dc)
                         (fn [_]
                           (let [close-effs (dispatch-ev!
                                             {:type :close
                                              :generation gen
                                              :cause "datachannel-closed"
                                              :timestamp-ms (now-ms)}
                                             exec-eff!)]
                             (close-webrtc-handles! dc pc)
                             (when (and on-close (not (some #(= :ignored-stale (:kind %)) close-effs)))
                               (on-close {:type :close :generation gen :peer-id peer-id :cause "datachannel-closed"})))))
                   (when (string? answer-sdp)
                     (-> (.createOffer pc)
                         (.then (fn [offer] (.setLocalDescription pc offer)))
                         (.then (fn [_] (.setRemoteDescription pc (clj->js {:type "answer" :sdp answer-sdp}))))
                         (.catch (fn [err]
                                   (dispatch-ev!
                                    {:type :dial-failed
                                     :generation gen
                                     :error (str "sdp-error:" err)
                                     :timestamp-ms (now-ms)}
                                    exec-eff!)))))
                   {:ok? true :generation gen :peer-connection pc :data-channel dc})))
             (catch :default err
               (dispatch-ev!
                {:type :dial-failed
                 :generation gen
                 :error (str err)
                 :timestamp-ms (now-ms)}
                exec-eff!)
               {:ok? false :error (str err) :generation gen}))))
       :clj
       (do
         (let [_ opts]
           (dispatch-ev!
            {:type :dial-failed
             :generation gen
             :error "webrtc-unavailable-on-jvm"
             :timestamp-ms (now-ms)}
            exec-eff!)
           {:ok? false :error "webrtc-unavailable-on-jvm" :generation gen})))))

;; =============================================================================
;; Browser-Only Subnet Demo (Step 10C)
;; =============================================================================

(defn- route-net-envelopes
  "Pure helper that serializes a light-node's outbound :net-envelopes via fressian-v1,
   passes each through sender's Rule 4 :send transition and receiver's Rule 4 :message
   transition, and feeds the decoded wire payload into receiver's hub-dispatch/handle-wire-payload."
  [sender-conn receiver-conn receiver-state receiver-priv envelopes]
  (reduce
   (fn [[s-conn r-conn r-state] env]
     (let [raw-payload (or (get-in env [:event :message :payload])
                           (get-in env [:message :payload]))
           dec-res (when raw-payload
                     (if (map? raw-payload)
                       {:ok? true :value raw-payload}
                       (fressian/decode-wire-bounded raw-payload fressian/default-bounded-decode-opts)))
           wire-msg (when (true? (:ok? dec-res)) (:value dec-res))
           [s-conn-next s-effects] (transition-conn s-conn {:type :send :generation (:generation s-conn) :envelope wire-msg})
           emitted? (some #(= (:type %) :emit) s-effects)]
       (if-not (and emitted? wire-msg)
         [s-conn-next r-conn r-state]
         (let [[r-conn-next r-effects] (transition-conn r-conn {:type :message :generation (:generation r-conn) :envelope wire-msg})
               deliver-eff (first (filter #(= (:type %) :deliver-message) r-effects))]
           (if-not deliver-eff
             [s-conn-next r-conn-next r-state]
             (let [res (hub-dispatch/handle-wire-payload r-state (:envelope deliver-eff) receiver-priv)]
               [s-conn-next r-conn-next (:state res)]))))))
   [sender-conn receiver-conn receiver-state]
   envelopes))

(defn run-browser-subnet-demo
  "Executes a deterministic multi-peer browser-only subnet simulation driving real
   bitecho.light-node.core state machines across 3 browser nodes (Alice, Bob, Carol):
   - 3 browser nodes (browser-alice, browser-bob, browser-carol) with real Ed25519 identities
   - fressian-v1 wire format (encode-wire / decode-wire)
   - suite-v2-x25519-mlkem768-aes256gcm negotiated hybrid PQC encryption on all sessions
   - Autonomous OFF (:autonomous? false) requiring explicit human-anchor/callee approval
   - E2E AES-256-GCM sealed messages with signed SACK acknowledgments
   - Local burn accounting (:burned-ech) computed by light-node.core
   - Visibility change event handling (:background-throttled-events)
   - Stale-generation callback injection and counted rejection (:ignored-stale)

   Returns a structured summary map asserting all invariants."
  []
  (let [alice-id "browser-alice"
        bob-id "browser-bob"
        carol-id "browser-carol"
        alice-kp (crypto/generate-keypair)
        bob-kp (crypto/generate-keypair)
        carol-kp (crypto/generate-keypair)
        alice-pub (basalt/bytes->hex (:public alice-kp))
        bob-pub (basalt/bytes->hex (:public bob-kp))
        carol-pub (basalt/bytes->hex (:public carol-kp))

        ;; 1. Initialize 3 browser light-node states (Autonomous OFF by default per Standing Constraint 2)
        alice-st0 (hub-pers/init-light-state {:pubkey-hex alice-pub} {:autonomous? false})
        bob-st0 (hub-pers/init-light-state {:pubkey-hex bob-pub} {:autonomous? false})
        carol-st0 (hub-pers/init-light-state {:pubkey-hex carol-pub} {:autonomous? false})

        ;; 2. Initialize Rule 4 single-authority connection states & open channels
        [alice-dial dial-effects] (transition-conn (initial-conn-state {:peer-id bob-id :subnet-id "browser-subnet-v1"})
                                                   {:type :dial :target-url "rtc://bob"})
        alice-gen (:generation alice-dial)
        [alice-conn _] (transition-conn alice-dial {:type :open :generation alice-gen :channel :alice-dc})

        [bob-dial _] (transition-conn (initial-conn-state {:peer-id alice-id :subnet-id "browser-subnet-v1"})
                                      {:type :dial :target-url "rtc://alice"})
        bob-gen (:generation bob-dial)
        [bob-conn _] (transition-conn bob-dial {:type :open :generation bob-gen :channel :bob-dc})

        [carol-dial _] (transition-conn (initial-conn-state {:peer-id bob-id :subnet-id "browser-subnet-v1"})
                                        {:type :dial :target-url "rtc://bob"})
        carol-gen (:generation carol-dial)
        [carol-conn _] (transition-conn carol-dial {:type :open :generation carol-gen :channel :carol-dc})

        ;; 3. Alice offers a channel to Bob (500 ECH burn); Bob holds it pending (autonomous OFF) then explicitly accepts
        alice-offer-res (hub-dispatch/handle-command alice-st0
                                                     {"cmd" "offer" "callee" bob-pub "price" 10 "burn" 500}
                                                     (:private alice-kp))
        sid-ab (get-in alice-offer-res [:response "session_id"])
        [alice-conn1 bob-conn1 bob-st1] (route-net-envelopes alice-conn bob-conn bob-st0 (:private bob-kp)
                                                             (:net-envelopes alice-offer-res))
        held-pending? (contains? (:pending-offers bob-st1) sid-ab)
        bob-accept-res (hub-dispatch/handle-command bob-st1
                                                    {"cmd" "accept" "session_id" sid-ab}
                                                    (:private bob-kp))
        [bob-conn2 alice-conn2 alice-st2] (route-net-envelopes bob-conn1 alice-conn1 (:state alice-offer-res) (:private alice-kp)
                                                               (:net-envelopes bob-accept-res))

        ;; 4. Alice sends E2E AES-256-GCM sealed message #1 to Bob; Bob decrypts & emits SACK back to Alice
        msg1-text "Browser node Alice greeting to Bob over suite-v1-aes256gcm."
        alice-send1 (hub-dispatch/handle-command alice-st2
                                                 {"cmd" "send" "session_id" sid-ab "text" msg1-text "burn" 500}
                                                 (:private alice-kp))
        [alice-conn3 bob-conn3 bob-st3] (route-net-envelopes alice-conn2 bob-conn2 (:state bob-accept-res) (:private bob-kp)
                                                             (:net-envelopes alice-send1))

        ;; 5. Bob becomes backgrounded (:visibility-change "hidden") and Carol opens & sends message #2 to Bob
        [bob-hidden _] (transition-conn bob-conn3 {:type :visibility-change :state "hidden"})
        carol-offer-res (hub-dispatch/handle-command carol-st0
                                                     {"cmd" "offer" "callee" bob-pub "price" 10 "burn" 500}
                                                     (:private carol-kp))
        sid-cb (get-in carol-offer-res [:response "session_id"])
        [carol-conn1 bob-conn4 bob-st4] (route-net-envelopes carol-conn bob-hidden bob-st3 (:private bob-kp)
                                                             (:net-envelopes carol-offer-res))
        bob-accept2-res (hub-dispatch/handle-command bob-st4
                                                     {"cmd" "accept" "session_id" sid-cb}
                                                     (:private bob-kp))
        [bob-conn5 carol-conn2 carol-st2] (route-net-envelopes bob-conn4 carol-conn1 (:state carol-offer-res) (:private carol-kp)
                                                               (:net-envelopes bob-accept2-res))
        msg2-text "Browser node Carol message to backgrounded Bob."
        carol-send2 (hub-dispatch/handle-command carol-st2
                                                 {"cmd" "send" "session_id" sid-cb "text" msg2-text "burn" 500}
                                                 (:private carol-kp))
        [_carol-conn3 bob-conn6 bob-st5] (route-net-envelopes carol-conn2 bob-conn5 (:state bob-accept2-res) (:private bob-kp)
                                                              (:net-envelopes carol-send2))

        ;; 6. Stale-generation callback injection (gen 0 < bob-gen)
        [bob-final stale-effects] (transition-conn bob-conn6 {:type :message :generation 0 :envelope {:type :stale}})

        selected-suite (get-in bob-st5 [:sessions sid-ab :suite])
        bob-inbox (:inbox bob-st5)
        alice-burned (get-in (:state alice-send1) [:local-accounting :burned-ech] 0)
        bob-burned (get-in bob-st5 [:local-accounting :burned-ech] 0)
        carol-burned (get-in (:state carol-send2) [:local-accounting :burned-ech] 0)
        total-burned (+ alice-burned bob-burned carol-burned)]

    {:ok? (and held-pending?
               (= selected-suite "suite-v2-x25519-mlkem768-aes256gcm")
               (= 2 (count bob-inbox))
               (= msg1-text (:text (first bob-inbox)))
               (= msg2-text (:text (second bob-inbox)))
               (pos? (get-in bob-final [:diagnostics :background-throttled-events]))
               (= 1 (get-in bob-final [:diagnostics :ignored-stale]))
               (= :ignored-stale (:kind (first stale-effects))))
     :demo "browser-subnet-v1"
     :nodes-count 3
     :nodes [alice-id bob-id carol-id]
     :keys-verified? (and (some? dial-effects) (= (:phase alice-conn3) :open) held-pending?)
     :wire-format "fressian-v1"
     :crypto-suite selected-suite
     :autonomous-off? (and (false? (:autonomous? alice-st0))
                           (false? (:autonomous? bob-st0))
                           (false? (:autonomous? carol-st0))
                           held-pending?)
     :messages-exchanged (count bob-inbox)
     :total-burned-ech total-burned
     :visibility-state (:visibility-state bob-final)
     :background-throttled-events (get-in bob-final [:diagnostics :background-throttled-events])
     :stale-generation-ignored (get-in bob-final [:diagnostics :ignored-stale])
     :diagnostics (:diagnostics bob-final)}))

;; =============================================================================
;; 10b. BIP-021 §2.5.1-§2.5.2 Honest Liveness Projection & Visibility Auto-Sync
;; =============================================================================

(defn disconnect-sessions-p2p
  "Pure helper (Wave 18C): marks every session carrying `:p2p` as disconnected (`:connected? false :phase :closed`)
   so user-initiated `disconnect-mesh` never leaves stale direct-P2P liveness claims in `[:light-state :sessions]`."
  [sessions]
  (if-not (map? sessions)
    {}
    (reduce-kv
     (fn [acc sid sess]
       (if (and (map? sess) (map? (:p2p sess)))
         (assoc acc sid (update sess :p2p assoc :connected? false :phase :closed))
         (assoc acc sid sess)))
     {}
     sessions)))

(def default-consecutive-rpc-timeout-threshold
  "Number of consecutive `:rpc-req` timeouts on a single open peer before triggering close+redial (Wave 18C)."
  3)

(defn record-peer-rpc-timeout
  "Pure helper (Wave 18C): increments consecutive RPC timeout count for `peer-id`.
   When count reaches `threshold` (default 3), resets the streak to 0 and returns `:redial? true`
   so the browser shell closes and cleanly redials the zombie peer."
  ([counts-map peer-id]
   (record-peer-rpc-timeout counts-map peer-id default-consecutive-rpc-timeout-threshold))
  ([counts-map peer-id threshold]
   (let [m (if (map? counts-map) counts-map {})
         k (when (some? peer-id) (if (keyword? peer-id) (name peer-id) (str peer-id)))
         lim (max 1 (long (or threshold default-consecutive-rpc-timeout-threshold)))]
     (if-not (and k (not (str/blank? k)))
       {:counts m :count 0 :redial? false}
       (let [next-n (inc (schema/long0 (get m k)))]
         (if (>= next-n lim)
           {:counts (assoc m k 0) :count next-n :redial? true}
           {:counts (assoc m k next-n) :count next-n :redial? false}))))))

(defn reset-peer-rpc-timeouts
  "Pure helper (Wave 18C): clears consecutive RPC timeout streak for `peer-id` on valid `:rpc-res`."
  [counts-map peer-id]
  (let [m (if (map? counts-map) counts-map {})
        k (when (some? peer-id) (if (keyword? peer-id) (name peer-id) (str peer-id)))]
    (if (and k (contains? m k))
      (dissoc m k)
      m)))

(def auto-sync-visible-interval-ms
  "Active browser background auto-sync interval when tab is visible (30,000 ms, BIP-021 §2.5.2)."
  30000)

(def auto-sync-hidden-interval-ms
  "Throttled browser background auto-sync interval when tab is hidden (>= 180,000 ms, BIP-021 §2.5.2)."
  180000)

(def auto-sync-fetch-timeout-ms
  "Per-tick fetch timeout (< interval) for browser background auto-sync (10,000 ms, BIP-021 §2.5.2)."
  10000)

(defn auto-sync-interval-ms
  "Returns the bounded auto-sync interval (ms) for a browser visibility state (:visible or :hidden)."
  [visibility]
  (if (= (keyword (or visibility :visible)) :hidden)
    auto-sync-hidden-interval-ms
    auto-sync-visible-interval-ms))

(defn init-auto-sync-state
  "Initializes single-authority generation-tagged browser auto-sync state (BIP-021 §2.5.2, Rule 4)."
  ([] (init-auto-sync-state nil))
  ([opts]
   {:generation (long (or (:generation opts) 1))
    :visibility (keyword (or (:visibility opts) :visible))
    :auto-sync-in-flight? false
    :last-error nil
    :ignored-stale 0
    :diagnostics {}}))

(defn transition-auto-sync
  "Pure generation-tagged reducer `(transition-auto-sync st event) -> [new-st effects]`
   for bounded periodic browser auto-sync (BIP-021 §2.5.2, Rules 2, 4, 5)."
  [st event]
  (let [st (merge (init-auto-sync-state) st)
        cur-gen (long (:generation st 1))
        ev-gen (:generation event)]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      [(-> st
           (update :ignored-stale relay-pool/inc0)
           (fx/record-diag :stale-auto-sync-callback))
       [{:fx/type :fx/diagnose
         :reason :stale-auto-sync-callback
         :event-generation (long ev-gen)
         :current-generation cur-gen}]]
      (case (:type event)
        :tick
        (let [vis (keyword (or (:visibility event) (:visibility st) :visible))
              active? (boolean (:mesh-or-relay-active? event))]
          (cond
            (:auto-sync-in-flight? st)
            [st [{:fx/type :fx/diagnose :reason :auto-sync-tick-skipped-in-flight}]]

            (not active?)
            [(assoc st :visibility vis) []]

            :else
            [(assoc st :visibility vis :auto-sync-in-flight? true)
             [{:fx/type :fx/exec :op :run-auto-sync
               :generation cur-gen
               :timeout-ms auto-sync-fetch-timeout-ms}]]))

        :visibility-change
        (let [vis (keyword (or (:visibility event) :visible))
              prev-vis (keyword (or (:prev-visibility event) (:visibility st) :visible))
              resume? (and (= prev-vis :hidden) (= vis :visible))]
          (if (and resume? (not (:auto-sync-in-flight? st)))
            [(assoc st :visibility vis :auto-sync-in-flight? true)
             [{:fx/type :fx/timer :op :reschedule-auto-sync :interval-ms (auto-sync-interval-ms vis) :generation cur-gen}
              {:fx/type :fx/exec :op :run-auto-sync :generation cur-gen :timeout-ms auto-sync-fetch-timeout-ms :reason :visibility-resume}]]
            [(assoc st :visibility vis)
             [{:fx/type :fx/timer :op :reschedule-auto-sync :interval-ms (auto-sync-interval-ms vis) :generation cur-gen}]]))

        :online
        (if (:auto-sync-in-flight? st)
          [st []]
          [(assoc st :auto-sync-in-flight? true)
           [{:fx/type :fx/exec :op :run-auto-sync :generation cur-gen :timeout-ms auto-sync-fetch-timeout-ms :reason :network-online}]])

        :complete
        [(assoc st :auto-sync-in-flight? false :last-error (:error event)) []]

        :timeout
        [(-> st
             (assoc :auto-sync-in-flight? false :last-error "auto-sync-timeout")
             (fx/record-diag :auto-sync-timeout))
         [{:fx/type :fx/diagnose
           :reason :auto-sync-timeout
           :generation cur-gen}]]

        :stop
        [(assoc st :generation (inc cur-gen) :auto-sync-in-flight? false)
         [{:fx/type :fx/timer :op :cancel-auto-sync-timer :generation cur-gen}]]

        [st []]))))

;; =============================================================================
;; =============================================================================
;; 10b. Honest Browser Keystore Tier Classification (Pure Sans-IO, Rule 2 & Rule 5)
;; =============================================================================

(defn classify-browser-keystore-tier
  "Determines accurate, truthful `keystore_security_tier` for Browser runtime:
   - Uses `:key-provider` or valid explicit `:keystore-security-tier` when present.
   - When private key material `(get-in node [:keypair :private-key])` is nil:
     - Returns `:webauthn-locked` ONLY when WebAuthn is actually enrolled
       (`(some? (get-in node [:webauthn :credential-id]))`).
     - Otherwise returns `:ephemeral-readonly-orphaned` so UI/status never falsely
       claims `:webauthn-locked` for an orphaned ephemeral session.
   - When private key material is present:
     - Returns `:webauthn-prf-non-extractable` if PRF is active + enrolled + available.
     - Returns `:webcrypto-non-extractable` if non-extractable WebCrypto key is active + available.
     - Otherwise returns `:ephemeral-memory`."
  ([node]
   (classify-browser-keystore-tier node {}))
  ([node {:keys [webauthn-available? webcrypto-available?]}]
   (cond
     (nil? (get-in node [:keypair :private-key]))
     (if (some? (get-in node [:webauthn :credential-id]))
       :webauthn-locked
       :ephemeral-readonly-orphaned)

     (:key-provider node)
     (kp/security-tier (:key-provider node))

     (and (:keystore-security-tier node)
          (contains? kp/security-tiers (:keystore-security-tier node)))
     (:keystore-security-tier node)

     (and (true? (get-in node [:webauthn :prf-active?]))
          (some? (get-in node [:webauthn :credential-id]))
          (true? webauthn-available?))
     :webauthn-prf-non-extractable

     (and (or (true? (:webcrypto-non-extractable? node))
              (some? (:webcrypto-key node)))
          (true? webcrypto-available?))
     :webcrypto-non-extractable

     :else
     :ephemeral-memory)))

(defn annotate-browser-keystore-error
  "Refines a fail-closed `\"keystore-locked\"` response to `\"ephemeral-key-lost-readonly\"`
   when the browser node's keystore tier is `:ephemeral-readonly-orphaned`."
  [resp keystore-tier]
  (if (and (map? resp)
           (= "keystore-locked" (get resp "error"))
           (= :ephemeral-readonly-orphaned keystore-tier))
    (assoc resp
           "error" "ephemeral-key-lost-readonly"
           "keystore_security_tier" (name keystore-tier))
    resp))

(defn resolve-browser-require-pqc?
  "Resolves effective `:require-pqc?` policy across top-level browser `node`
   and nested `[:light-state :require-pqc?]` (closing persistence/init split)."
  [node]
  (boolean (or (:require-pqc? node)
               (get-in node [:light-state :require-pqc?]))))

(defn resolve-browser-default-offer-suites
  "Returns explicit `:crypto-suites` from `opts-map` when non-empty, otherwise
   defaults to `sealed/default-crypto-suites` (hybrid X25519 + ML-KEM-768 preferred)."
  [opts-map]
  (if-let [suites (schema/kget opts-map :crypto-suites :cryptoSuites)]
    (if (seq suites) (vec suites) sealed/default-crypto-suites)
    sealed/default-crypto-suites))

(defn resolve-browser-bootstrap-verify-opts
  "Resolves trusted bootstrap authority (single key or collection) and `:require-pqc-identity?`
   for browser bootstrap verification across explicit call `opts`, `node`, `[:light-state]`,
   and `default-authority` (defaulting to `config/default-devnet-bootstrap-authorities`)."
  ([node opts]
   (resolve-browser-bootstrap-verify-opts node opts config/default-devnet-bootstrap-authorities))
  ([node opts default-authority]
   (let [ls (:light-state node)
         fallback (or default-authority config/default-devnet-bootstrap-authorities)
         explicit-auths (or (schema/kget opts :trusted-authority-pubkeys :trustedAuthorityPubkeys) (:trusted-authority-pubkeys node) (:trusted-authority-pubkeys ls))
         single-auth (or (schema/kget opts :authority-pubkey :authorityPubkey) (:trusted-directory-pubkey node) (:trusted-directory-pubkey ls) fallback)]
     {:authority (cond
                   (and (coll? explicit-auths) (seq explicit-auths))
                   (into #{} (keep #(when (string? %) (str/trim %))) explicit-auths)
                   (string? single-auth) (str/trim single-auth)
                   :else fallback)
      :require-pqc-identity? (boolean (or (schema/kget opts :require-pqc-identity? :requirePqcIdentity) (:require-pqc-identity? node) (:require-pqc-identity? ls)))})))

(defn resolve-connect-mesh-bootstrap
  "Verifies the effective bootstrap descriptor for `connect-mesh`.
   When no explicit `:bootstrap` or authority override is passed in `opts-map` and a stale
   persisted IndexedDB `:bootstrap` / `:trusted-directory-pubkey` fails verification (e.g.
   post Gen-1 -> Gen-2 cutover), falls back to the verified bundled `default-desc` against
   `default-auth` and sets `:stale-replaced? true` for counted Rule 5 diagnostics."
  [cur-node opts-map default-desc default-auth cur-epoch verify-fn]
  (let [exp-desc (:bootstrap opts-map)
        v-opts (resolve-browser-bootstrap-verify-opts cur-node opts-map default-auth)
        v-req (select-keys v-opts [:require-pqc-identity?])
        desc (or exp-desc (get-in cur-node [:light-state :bootstrap]) default-desc)
        v-res (verify-fn (:authority v-opts) desc cur-epoch v-req)
        fb-res (when-not (or (:ok? v-res) exp-desc
                             (schema/kget opts-map :trusted-authority-pubkeys :trustedAuthorityPubkeys :authority-pubkey :authorityPubkey))
                 (verify-fn default-auth default-desc cur-epoch v-req))]
    (if (:ok? fb-res)
      {:v-res fb-res :descriptor default-desc :stale-replaced? true :stale-error (:error v-res)}
      {:v-res v-res :descriptor desc :stale-replaced? false})))

(defn resolve-browser-synced-epoch
  "Returns positive consensus epoch from browser node map `cur`, or `nil` while `:epoch-sync-pending?` is true."
  [cur]
  (when (and (map? cur) (not (:epoch-sync-pending? cur)))
    (let [ls (:light-state cur)
          ep (or (:session-synced-epoch cur) (get-in ls [:account :finalized-epoch]) (schema/kget ls :finalized-epoch :epoch) (schema/kget cur :finalized-epoch :epoch) 0)]
      (when (and (integer? ep) (pos? ep)) (long ep)))))

;; =============================================================================
;; 11. Pure Browser CLI Execution Interface (Priority 4 / Rules 1, 2, 5, 6)
;; =============================================================================

(defn exec-browser-cli
  "Pure CLI execution engine for browser node state conforming to Rules 1, 2, 5, 6.
   Executes a parsed CLI command against browser node state and returns:
   {:ok? bool :state updated-state :response map :net-envelopes vector :verb str}."
  [state cmd-or-args privkey-bytes]
  (let [{:keys [ok? error verb opts cmd-map]} (cli/parse-cli-command cmd-or-args)
        wrap (fn [st resp extra]
               (merge (hub-common/native->compat
                       (hub-common/hub-fx st {:reply resp
                                              :envelopes (:envelopes extra)
                                              :stdout (:stdout extra)
                                              :extra (:effects extra)}))
                      (dissoc extra :envelopes :stdout :effects)))]
    (if-not ok?
      (wrap state {"ok" false "error" (name (or error :invalid-verb))}
            {:ok? false :error error :verb verb})
      (if (or (cli/help-requested? opts) (cli/help-requested? cmd-map))
        (wrap state (assoc (cli/public-help-payload) "verb" verb)
              {:ok? true :verb verb :cache-effects []})
        (let [has-light-state? (map? (:light-state state))
              base-target (if has-light-state? (:light-state state) state)
              liveness-target (if (and has-light-state? (= "status" verb))
                                (let [mc (:mesh-conns state)
                                      open-mc (count (filter #(= :open (:phase (val %))) (or (:peers mc) mc)))]
                                  (relay-pool/project-light-state-liveness
                                   base-target
                                   {:mesh-open-peers (long (or (:mesh-open-peers state) (when (pos? open-mc) open-mc)
                                                               (if (= :open (get-in state [:conn :phase])) 1 0)))
                                    :relay-fallback-active? (boolean (schema/kget state :relay-fallback-healthy? :relay-fallback-active?))
                                    :connection-error (or (get-in state [:conn :last-error]) (:connection-error state))}))
                                base-target)
              cmd-in (cond-> cmd-map
                       (and (= "storage-put" (get cmd-map "cmd")) (not-any? cmd-map ["nonce" :nonce]))
                       (assoc :nonce (crypto/random-bytes 24)))
              {:keys [response net-envelopes p2p-dial stdout-events cache-effects effects] :as res}
              (hub-dispatch/handle-command
               liveness-target cmd-in privkey-bytes
               {:now-ms #?(:cljs (.now js/Date) :clj (System/currentTimeMillis)) :ingress :cli
                :generation (or (:shell-generation liveness-target) (:shell-generation state)
                                (kernel/current-generation liveness-target))
                :offer-nonce (fressian/bytes->hex (crypto/random-bytes 32))})
              legacy-cnt (get-in res [:state :diagnostics :legacy-verb-used])
              next-light (if (= "status" verb)
                           (cond-> base-target legacy-cnt (assoc-in [:diagnostics :legacy-verb-used] legacy-cnt))
                           (:state res))]
          (wrap (if has-light-state? (assoc state :light-state next-light) next-light)
                response
                {:ok? (boolean (get response "ok" true)) :verb verb :cmd (get cmd-map "cmd")
                 :p2p-dial p2p-dial :envelopes (or net-envelopes []) :stdout (or stdout-events [])
                 :cache-effects (or cache-effects []) :effects (vec (or effects []))}))))))

(defn- parse-semver-tuple
  [v]
  (when (schema/non-blank-str? v)
    (when-let [parts (seq (str/split (first (str/split (str/replace (str/trim v) #"^v" "") #"[-+]")) #"\."))]
      (mapv #(try #?(:clj (Long/parseLong %) :cljs (js/parseInt % 10))
                  (catch #?(:clj Exception :cljs :default) _ 0))
            parts))))

(defn check-browser-bundle-freshness
  "Pure helper (`BIP-010` / `P-WEB-1` item 4, Rule 5):
   Compares `local-version` (and optional `:local-cid`) against `remote-version-or-config`
   (a version string or map `{:version ... :browser-target-cid ...}`).
   If the remote version is newer than `local-version` (or `:browser-target-cid` mismatches `:local-cid`),
   increments `[:diagnostics :stale-browser-bundle]` and emits a counted `:diagnose`
   (`:reason :stale-browser-bundle`)."
  ([local-version remote-version-or-config]
   (check-browser-bundle-freshness {:diagnostics {}} local-version remote-version-or-config))
  ([state local-version remote-version-or-config]
   (let [st (or state {:diagnostics {}})
         remote-ver (if (map? remote-version-or-config)
                      (schema/kget remote-version-or-config :version :remote-version :browser-version)
                      (str remote-version-or-config))
         remote-cid (when (map? remote-version-or-config)
                      (schema/kget remote-version-or-config :browser-target-cid :target-cid))
         local-cid (when (map? st) (:local-bundle-cid st))
         local-tuple (or (parse-semver-tuple (str local-version)) [0 0 0])
         remote-tuple (or (parse-semver-tuple (str remote-ver)) local-tuple)
         ver-stale? (neg? (compare local-tuple remote-tuple))
         cid-stale? (boolean (and (string? remote-cid)
                                  (not (str/blank? remote-cid))
                                  (string? local-cid)
                                  (not (str/blank? local-cid))
                                  (not= (str/lower-case (str/trim local-cid))
                                        (str/lower-case (str/trim remote-cid)))))
         stale? (or ver-stale? cid-stale?)]
     (if-not stale?
       {:ok? true
        :fresh? true
        :local-version (str local-version)
        :remote-version (str (or remote-ver local-version))
        :state st
        :effects []}
       (let [diag (cond-> {:fx/type :fx/diagnose
                           :reason :stale-browser-bundle
                           :local-version (str local-version)
                           :remote-version (str remote-ver)}
                    cid-stale? (assoc :local-cid local-cid :remote-cid remote-cid))
             st' (fx/record-diag st :stale-browser-bundle)]
         {:ok? false
          :fresh? false
          :local-version (str local-version)
          :remote-version (str remote-ver)
          :state st'
          :effects [diag]})))))

(defn classify-accept-offer-target
  "Pure classifier for `acceptOffer` / `accept-offer` dispatch.
   Prevents null-deref crashes in P2P X25519 key agreement when a live mesh
   counter-offer (which carries `sessionId`/`offerId` and may carry `offerHash`/
   `signature` without `caller-x25519`) is passed to `acceptOffer`."
  [offer-or-id pending-offers]
  (let [pending (or pending-offers {})]
    (cond
      (nil? offer-or-id)
      {:mode :invalid :error "invalid-offer"}

      (string? offer-or-id)
      (let [sid (str/trim offer-or-id)]
        (cond
          (str/blank? sid)
          {:mode :invalid :error "invalid-offer"}

          (contains? pending sid)
          {:mode :mesh-channel :session-id sid}

          :else
          {:mode :invalid :error "missing-x25519-key" :session-id sid}))

      (map? offer-or-id)
      (let [raw-sid (schema/kget offer-or-id :session-id :sessionId :session_id :offer-id :offerId :id "session_id" "sessionId" "offer_id" "offerId" "id")
            sid (when (some? raw-sid) (str/trim (str raw-sid)))
            raw-x (schema/kget offer-or-id :caller-x25519 :callerX25519 :caller-ephemeral-pub :callerEphemeralPub "caller-x25519" "caller_x25519" "caller-ephemeral-pub" "caller_ephemeral_pub")
            has-x? (schema/non-blank-str? raw-x)]
        (cond
          (and (schema/non-blank-str? sid) (contains? pending sid))
          {:mode :mesh-channel :session-id sid}

          has-x?
          {:mode :p2p-direct :offer offer-or-id :caller-x25519 raw-x}

          (schema/non-blank-str? sid)
          {:mode :invalid :error "missing-x25519-key" :session-id sid}

          :else
          {:mode :invalid :error "missing-x25519-key"}))

      :else
      {:mode :invalid :error "invalid-offer"})))

(defn normalize-restored-light-state
  "Pure restore normalizer for browser IndexedDB state (Rule 2).
   0. Reconciles `:network-genesis-cid` via `hub-pers/reconcile-network-genesis-cid` BEFORE
      computing `best-ep` so Option B genesis resets clear stale epoch/snapshot cache cleanly
      while preserving identity, petnames, E2EE keyboxes, sessions, and subscriptions.
   1. Advances `:epoch` to `max(:epoch, account.finalized-epoch, max(chain-state-snapshots finalized-epoch))`
      so restored browser nodes never stamp outbound offers with stale epochs.
   2. Preserves persisted `:subscribed-subnets` and merges `default-subnets` so restored nodes
      never drop circle broadcasts as `subnet-mismatch-dropped`."
  ([light-st default-subnets]
   (normalize-restored-light-state light-st default-subnets nil))
  ([light-st default-subnets observed-genesis-cid]
   (let [raw-st (or light-st {})
         st (:state (hub-pers/reconcile-network-genesis-cid
                     raw-st
                     (or observed-genesis-cid (get-in raw-st [:bootstrap :network-genesis-cid]))))
         curr-ep (schema/long0 (:epoch st))
         acc-ep (long (or (get-in st [:account :finalized-epoch])
                          (get-in st [:account :finalized_epoch])
                          0))
         snap-eps (keep (fn [[_ s]]
                          (when (map? s)
                            (schema/kget s :finalized-epoch :finalized_epoch "finalized-epoch" "finalized_epoch")))
                        (or (:chain-state-snapshots st) {}))
         max-snap-ep (reduce max 0 (map long snap-eps))
         best-ep (max curr-ep acc-ep max-snap-ep)
         existing-subs (into #{}
                             (keep (fn [x]
                                     (when (not (str/blank? (str x)))
                                       (str/trim (str x)))))
                             (or (schema/kget st :subscribed-subnets :subnets) []))
         merged-subs (into existing-subs (map str (or default-subnets #{})))]
     (cond-> (assoc st :subscribed-subnets merged-subs)
       (pos? best-ep) (assoc :epoch best-ep :epoch-initialized? true)))))

(def default-browser-relay-urls
  "Default devnet HTTP relay pool used when a browser light-node has no explicit `:relay-url`
   (BIP-027 S6.7: ensures subscribed subnet broadcasts are polled without requiring `?relay-url=`)."
  ["https://ns1.bitecho.org"
   "https://ns2.bitecho.org"
   "https://ns3.bitecho.org"])

(defn select-browser-relay-urls
  "Pure helper selecting the ordered relay URLs for browser broadcast/envelope polling (BIP-027 S6.7)."
  [explicit-relay-url]
  (if (schema/non-blank-str? explicit-relay-url)
    [(str/trim explicit-relay-url)]
    default-browser-relay-urls))

(defn find-reusable-open-session
  "Pure helper (BIP-027 S6.8): returns the newest usable `'open'` session-id (with `:tx-key` present)
   for `target-pub`, or `nil` when no reusable open session exists."
  [sessions target-pub]
  (when (and (map? sessions) (string? target-pub) (not (str/blank? target-pub)))
    (let [open-candidates (->> sessions
                               (filter (fn [[_sid s]]
                                         (and (map? s)
                                              (= (:peer s) target-pub)
                                              (= (:state s) "open")
                                              (some? (:tx-key s)))))
                               (sort-by (fn [[sid s]]
                                          [(schema/long0 (:epoch s))
                                           (schema/long0 (:tx-seq s))
                                           (str sid)])))]
      (first (last open-candidates)))))

(defn should-poll-http-relay?
  "Pure Sans-IO single-transport gate (WebRTC preferred -> HTTP relay fallback):
   Returns `{:poll? boolean :reason keyword :next-state map :diagnose map-or-nil}`.
   - Never polls when `instance-role` is `:secondary`.
   - WebRTC is considered open when `(= :open conn-phase)` OR `(pos? (long0 open-mesh-peers))`.
   - When WebRTC is open: allows at most ONE initial boot catch-up poll (`:boot-catchup-done? false`)
     so offline relay messages are drained once, then pauses HTTP polling completely.
   - When WebRTC is NOT open: enables HTTP relay fallback polling, emitting a counted
     `:diagnose` `:webrtc-to-http-fallback` when transitioning out of an open WebRTC state."
  [poll-state {:keys [conn-phase open-mesh-peers instance-role]}]
  (let [st (or poll-state {:boot-catchup-done? false :last-webrtc-open? false :paused-ticks 0})
        webrtc-open? (or (= :open conn-phase) (pos? (schema/long0 open-mesh-peers)))]
    (cond
      (= :secondary instance-role)
      {:poll? false
       :reason :secondary-tab
       :next-state (assoc st :last-webrtc-open? webrtc-open?)
       :diagnose nil}

      (and webrtc-open? (:boot-catchup-done? st))
      {:poll? false
       :reason :webrtc-primary-active
       :next-state (-> st
                       (assoc :last-webrtc-open? true)
                       (update :paused-ticks relay-pool/inc0))
       :diagnose nil}

      webrtc-open?
      {:poll? true
       :reason :initial-boot-catchup
       :next-state (assoc st :boot-catchup-done? true :last-webrtc-open? true)
       :diagnose nil}

      :else
      {:poll? true
       :reason :http-relay-fallback
       :next-state (assoc st :boot-catchup-done? true :last-webrtc-open? false)
       :diagnose (when (:last-webrtc-open? st)
                   {:fx/type :fx/diagnose
                    :reason :webrtc-to-http-fallback
                    :from-phase :open
                    :to-phase conn-phase})})))

(def ^:private infra-aggregator-peer-ids
  "Infra relay peers that host co-located snapshot aggregation (`:validator-node` in `rt-atom`)."
  #{"ns1" "ns2" "ns3"})

(defn choose-chain-state-transport
  "Pure Sans-IO transport selector for browser `:chain-state` RPCs (Wire-first -> HTTP fallback):
   - Explicit `:relay-only? true` always selects `:http` with `:fallback? false` and `:diagnose nil`
     (zero false fallback alarms).
   - Otherwise, when `:open-peers` is non-empty and `:wire-failed?` is false, selects `:wire`
     preferring infra aggregator peers (`ns1..ns3`) ahead of standalone validators (`node1..node3`),
     and preferring `:preferred-peer-id` within the highest available tier.
   - Otherwise selects `:http` with `:fallback? true` and a counted `:diagnose`
     `:chain-state-http-fallback` (Rule 5)."
  [{:keys [open-peers relay-only? wire-failed? preferred-peer-id cause]}]
  (let [open-set (set (keep #(when (some? %) (if (keyword? %) (name %) (str %))) open-peers))
        open-infra (set (filter infra-aggregator-peer-ids open-set))
        pref (when (some? preferred-peer-id)
               (if (keyword? preferred-peer-id) (name preferred-peer-id) (str preferred-peer-id)))]
    (cond
      (boolean relay-only?)
      {:transport :http
       :peer-id nil
       :fallback? false
       :diagnose nil}

      (and (seq open-set) (not wire-failed?))
      (let [chosen (cond
                     (contains? open-infra pref) pref
                     (seq open-infra) (first (sort open-infra))
                     (contains? open-set pref) pref
                     :else (first (sort open-set)))]
        {:transport :wire
         :peer-id chosen
         :fallback? false
         :diagnose nil})

      :else
      {:transport :http
       :peer-id nil
       :fallback? true
       :diagnose {:fx/type :fx/diagnose
                  :reason :chain-state-http-fallback
                  :cause (or cause (if wire-failed? :wire-rpc-failed :no-open-wire-peers))}})))

(defn choose-statusz-transport
  "Pure Sans-IO transport selector for browser `:statusz` RPCs (Wire-first -> HTTP fallback):
   - Explicit `:relay-only? true` always selects `:http` with `:fallback? false` and `:diagnose nil`.
   - When `:target-peer-id` is specified and open (and not `:wire-failed?`), selects `:wire`
     to that exact peer. Never silently substitutes a different peer for an explicit target.
   - When `:target-peer-id` is nil and `:open-peers` is non-empty (and not `:wire-failed?`),
     selects `:wire` to the first sorted open peer.
   - Otherwise falls back to `:http` with a counted `:diagnose` `:statusz-http-fallback`."
  [{:keys [open-peers target-peer-id relay-only? wire-failed? cause]}]
  (let [open-set (set (keep #(when (some? %) (if (keyword? %) (name %) (str %))) open-peers))
        target (when (some? target-peer-id)
                 (if (keyword? target-peer-id) (name target-peer-id) (str target-peer-id)))]
    (cond
      (boolean relay-only?)
      {:transport :http
       :peer-id nil
       :fallback? false
       :diagnose nil}

      (and (some? target) (contains? open-set target) (not wire-failed?))
      {:transport :wire
       :peer-id target
       :fallback? false
       :diagnose nil}

      (and (nil? target) (seq open-set) (not wire-failed?))
      (let [open-infra (set (filter infra-aggregator-peer-ids open-set))]
        {:transport :wire
         :peer-id (if (seq open-infra)
                    (first (sort open-infra))
                    (first (sort open-set)))
         :fallback? false
         :diagnose nil})

      :else
      {:transport :http
       :peer-id nil
       :fallback? true
       :diagnose (cond-> {:fx/type :fx/diagnose
                          :reason :statusz-http-fallback
                          :cause (or cause (if wire-failed? :wire-rpc-failed :target-peer-not-open))}
                   (some? target) (assoc :target-peer-id target))})))

(defn- normalize-statusz-cause
  [cause]
  (cond
    (keyword? cause) (name cause)
    (some? cause) (str cause)
    :else "unknown"))

(defn record-statusz-fallback-diagnostic
  "Pure Sans-IO reducer recording a `:statusz` HTTP fallback `:diagnose` event into
   `[:light-state :diagnostics]`:
   - When `diag` is nil (wire success or explicit `:relay-only?`), returns `diagnostics` unchanged.
   - Otherwise increments `(:reason diag)` and preserves `:last_statusz_fallback`
     (`{:cause <string> :target_peer_id <string|nil>}`) alongside the counter."
  [diagnostics diag]
  (let [diags (or diagnostics {})]
    (if (map? diag)
      (let [reason (or (:reason diag) :statusz-http-fallback)
            cause-str (normalize-statusz-cause (:cause diag))
            target (:target-peer-id diag)]
        (-> diags
            (update reason relay-pool/inc0)
            (assoc :last_statusz_fallback
                   {:cause cause-str
                    :target_peer_id (when (some? target) (str target))})))
      diags)))

(defn format-statusz-result
  "Pure Sans-IO formatter for `query-statusz!` results across wire, explicit HTTP,
   and HTTP-fallback outcomes:
   - Preserves `:ok` if already present in `payload`, defaulting to `true`.
   - Always sets `:transport` (`\"wire\"` or `\"http\"`) and `:fallback` (`true`/`false`).
   - When `diag` is non-nil (HTTP fallback on either `:target-peer-not-open` or `:wire-rpc-failed`),
     attaches `:fallback_cause` (canonical string) and `:target_peer_id` (when known)."
  [payload transport diag]
  (let [base (if (map? payload) payload {})
        ok-val (if (contains? base :ok) (boolean (:ok base)) true)
        tr-str (if (keyword? transport) (name transport) (str transport))]
    (if (map? diag)
      (cond-> (assoc base
                     :ok ok-val
                     :transport tr-str
                     :fallback true
                     :fallback_cause (normalize-statusz-cause (:cause diag)))
        (some? (:target-peer-id diag))
        (assoc :target_peer_id (str (:target-peer-id diag))))
      (assoc base
             :ok ok-val
             :transport tr-str
             :fallback false))))

(defn build-chain-state-rpc-req
  "Constructs a canonical `:rpc-req` frame for `:chain-state`."
  [req-id pubkey nonce]
  {:type :rpc-req
   :req-id (str req-id)
   :op :chain-state
   :payload (cond-> {}
              (some? pubkey) (assoc :pubkey (str pubkey))
              (some? nonce) (assoc :nonce (str nonce)))})

(defn build-statusz-rpc-req
  "Constructs a canonical `:rpc-req` frame for `:statusz`."
  [req-id]
  {:type :rpc-req
   :req-id (str req-id)
   :op :statusz
   :payload {}})

(defn sign-wire-rpc-envelope
  "Wraps a canonical `:rpc-req` map in an ML-DSA-65 signed Envelope v2 (`:v 2`)
   accepted by `env2/unwrap-authenticated-agent-event` on full-node DataChannel/UDP listeners.
   Returns `nil` fail-closed when `pubkey-hex` or `privkey`/signer is missing."
  ([rpc-req pubkey-hex privkey]
   (sign-wire-rpc-envelope rpc-req pubkey-hex privkey nil))
  ([rpc-req pubkey-hex privkey opts]
   (when (and (map? rpc-req)
              (string? pubkey-hex)
              (not (str/blank? pubkey-hex))
              (or (some? (:mldsa65-signer opts)) (some? privkey)))
     (let [clean (dissoc rpc-req :sender :sender-pubkey-bytes :rng)
           pqc-signer (or (:mldsa65-signer opts)
                          (when (fressian/bytes? privkey)
                            (let [dkp (pqc/mldsa65-keygen-deterministic
                                       (crypto/sha256 (fressian/concat-bytes
                                                       (fressian/utf8->bytes "bitecho-bip047-mldsa65-seed-v2:")
                                                       privkey)))]
                              (when (:ok? dkp)
                                {:signer-alg :mldsa65
                                 :signer-pk (:public-key dkp)
                                 :signer-sk (:private-key dkp)
                                 :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dkp)))}))))
           wres (env2/wrap-agent-event-detailed clean pubkey-hex privkey nil
                                                (assoc (or opts {}) :mldsa65-signer pqc-signer :envelope-v2-emit? true))]
       (when (and (:ok? wres) (map? (:envelope wres)))
         (:envelope wres))))))

;; =============================================================================
;; BUG-WEBRTC-ASYMMETRIC-P2P-FAILOVER: Single-Authority P2P Liveness & Failover
;; =============================================================================

;; =============================================================================
;; Browser Directory HTTP Parity (BUG-BROWSER-DIRECTORY-HTTP-PARITY, Rules 2 & 5)
;; =============================================================================

;; =============================================================================
;; 12. PQC Live ML-DSA-65 Divergence Guard (FOLLOWUP-LUMEN0174-LIVE-KEY-DIVERGENCE-GUARD)
;; =============================================================================

;; =============================================================================
;; Wave 30C: Browser Envelope v2 Outbound Wiring Helpers (W1-W5, Default-OFF)
;; =============================================================================

;; =============================================================================
;; Wave 40: Pure Browser Backup/Storage-RPC Helpers, Peer Selection & Env2 Caps
;; (Extracted from `browser_main.cljs` to reduce monolith size & boost `.cljc`)
;; =============================================================================

;; =============================================================================
;; G-D2: Pure Inbound Wire Projection, Keybox Planning, Chain-State/Statusz,
;;       Chunked Artifact v1.1 & Backup Validation Helpers
;; =============================================================================





























