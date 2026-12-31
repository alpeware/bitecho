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
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as core-record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as tracker-dashboard]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.storage.chunk-fetch :as chunk-fetch]
            [clojure.string :as str]
            #?(:cljs [goog.object :as gobj])))

;; =============================================================================
;; Rule 4 & Rule 5 Single-Authority Connection Lifecycle State Machine
;; =============================================================================

(declare decode-browser-wire-bounded)
(def ^:private inc0 (fnil inc 0))

(def max-diagnostic-events
  "Maximum number of diagnostic lifecycle events retained in bounded ring buffers."
  64)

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
  (let [cap (max 1 (long (or max-events max-diagnostic-events)))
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
         (update-in [:diagnostics :recent-events] append-ring-event tagged max-diagnostic-events)))))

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
  (update conn :diagnostics #(update (or % {}) k inc0)))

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
                                         (update :dial-failures inc0))))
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
                                         (update :close-count inc0))))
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
              fmt-supported? (contains? #{"fressian-v1" "fressian-v2"} wire-fmt)]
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

(defn initial-mesh-conns-state
  "Initializes a single-authority multi-peer WebRTC connection registry.
   Tracks EVERY validator/peer connection lifecycle (active AND closed/failed)
   with a bounded diagnostic event ring buffer so peer losses are never silent."
  [& [opts]]
  {:peers {}
   :visibility-state (or (:visibility-state opts) "visible")
   :event-seq 0
   :recent-events []
   :max-events (max 1 (long (or (:max-events opts) max-diagnostic-events)))})

(defn transition-mesh-peer
  "Pure single-authority multi-peer reducer:
   `(transition-mesh-peer mesh-conns peer-id event) -> [new-mesh-conns effects]`.
   - Routes `event` through `transition-conn` for `peer-id`.
   - NEVER `dissoc`s `peer-id` from `:peers` (preserving closed/failed diagnostics).
   - Tags all emitted effects with `:peer-id` and appends `:diagnose` events into
     the bounded mesh-wide `:recent-events` ring buffer."
  [mesh-conns peer-id event]
  (let [mesh0 (or mesh-conns (initial-mesh-conns-state))
        pid (if (or (keyword? peer-id) (symbol? peer-id)) (name peer-id) (str peer-id))
        vis (or (:visibility-state mesh0) "visible")
        prev-conn (or (get-in mesh0 [:peers pid])
                      (initial-conn-state {:peer-id pid :visibility-state vis}))
        ev (assoc event :peer-id pid)
        [next-conn raw-effects] (transition-conn prev-conn ev)
        tagged-effects (mapv #(assoc % :peer-id pid) raw-effects)
        diag-effects (filter #(or (= :fx/diagnose (:fx/type %)) (= :diagnose (:type %))) tagged-effects)
        max-ev (or (:max-events mesh0) max-diagnostic-events)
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
  (let [mesh0 (or mesh-conns (initial-mesh-conns-state))
        norm-vis (if (= (str vis-state) "hidden") "hidden" "visible")
        peer-ids (vec (keys (:peers mesh0)))]
    (reduce
     (fn [[m all-effs] pid]
       (let [[m' effs] (transition-mesh-peer m pid {:type :visibility-change :state norm-vis})]
         [m' (into all-effs effs)]))
     [(assoc mesh0 :visibility-state norm-vis) []]
     peer-ids)))

(defn summarize-mesh-diagnostics
  "Pure projection summarizing single-authority multi-peer connection diagnostics.
   Surfaces aggregate counts, partitioned `:open-peers`/`:dialing-peers`/`:closed-peers`,
   `:degraded?`, per-peer diagnostic maps (active AND closed/failed), and the bounded
   `:recent-events` ring buffer."
  [mesh-conns]
  (let [mesh (or mesh-conns (initial-mesh-conns-state))
        peers-map (or (:peers mesh) {})
        sorted-pids (vec (sort (keys peers-map)))
        peer-summaries
        (into {}
              (map (fn [pid]
                     (let [c (get peers-map pid)
                           d (:diagnostics c)]
                       [pid {:peer-id pid
                             :phase (or (:phase c) :idle)
                             :generation (schema/long0 (:generation c))
                             :last-error (:last-error d)
                             :dropped (schema/long0 (:dropped d))
                             :ignored-stale (schema/long0 (:ignored-stale d))
                             :unsupported-format-dropped (schema/long0 (:unsupported-format-dropped d))
                             :background-throttled-events (schema/long0 (:background-throttled-events d))
                             :ice-disconnects (schema/long0 (:ice-disconnects d))
                             :ice-reconnects (schema/long0 (:ice-reconnects d))
                             :close-count (schema/long0 (:close-count d))
                             :dial-failures (schema/long0 (:dial-failures d))
                             :last-ice-state (:last-ice-state d)
                             :last-connection-state (:last-connection-state d)
                             :recent-events (vec (or (:recent-events d) []))}])))
              sorted-pids)
        open-peers (filterv #(= :open (get-in peer-summaries [% :phase])) sorted-pids)
        dialing-peers (filterv #(= :dialing (get-in peer-summaries [% :phase])) sorted-pids)
        closed-peers (filterv #(contains? #{:closed :degraded} (get-in peer-summaries [% :phase])) sorted-pids)
        sum-field (fn [k] (reduce + 0 (map #(schema/long0 (get-in peer-summaries [% k])) sorted-pids)))
        ice-disc (sum-field :ice-disconnects)
        ice-reconn (sum-field :ice-reconnects)
        close-cnt (sum-field :close-count)
        dial-fail (sum-field :dial-failures)
        recent-evs (vec (or (:recent-events mesh) []))
        all-open? (boolean (and (seq open-peers)
                                (= (count open-peers) (count sorted-pids))))
        active-peer-err (some #(get-in peer-summaries [% :last-error]) sorted-pids)
        latest-err (if (and all-open? (nil? active-peer-err))
                     nil
                     (or active-peer-err
                         (some (fn [e]
                                 (when (and (:reason e)
                                            (not (#{:ice-reconnected :connection-reconnected} (:kind e))))
                                   (:reason e)))
                               (rseq recent-evs))))
        agg-phase (cond
                    (seq open-peers) :open
                    (seq dialing-peers) :dialing
                    (seq closed-peers) :closed
                    :else :idle)
        primary-peer (or (get peer-summaries "node1")
                         (when (seq sorted-pids) (get peer-summaries (first sorted-pids))))
        max-gen (if (seq sorted-pids)
                  (apply max (map #(schema/long0 (get-in peer-summaries [% :generation])) sorted-pids))
                  0)
        degraded? (if (and all-open? (nil? active-peer-err))
                    false
                    (boolean (or (seq closed-peers)
                                 (pos? dial-fail)
                                 (> ice-disc ice-reconn)
                                 (some? active-peer-err))))]
    {:phase agg-phase
     :generation max-gen
     :visibility-state (or (:visibility-state mesh) "visible")
     :total-peers (count sorted-pids)
     :open-peers open-peers
     :dialing-peers dialing-peers
     :closed-peers closed-peers
     :degraded? degraded?
     :last-error latest-err
     :dropped (sum-field :dropped)
     :ignored-stale (sum-field :ignored-stale)
     :unsupported-format-dropped (sum-field :unsupported-format-dropped)
     :background-throttled-events (sum-field :background-throttled-events)
     :ice-disconnects ice-disc
     :ice-reconnects ice-reconn
     :close-count close-cnt
     :dial-failures dial-fail
     :last-ice-state (:last-ice-state primary-peer)
     :last-connection-state (:last-connection-state primary-peer)
     :peers peer-summaries
     :recent-events recent-evs}))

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
        bump-rd-diag (fn [s k] (update s :diagnostics #(update (or % {}) k inc0)))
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
    "revocations" "grants" "principals" "deploy-authorities" "leases"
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

(defonce ^:private browser-storage-runtime-atom
  (atom {:idb-store {}
         :idb-blob-cache {}
         :cache-index (cache/init-cache-index)
         :cache-diagnostics {}}))

(defn- storage-runtime-cursor
  "Zero-atom cursor lens into single-authority `browser-storage-runtime-atom`."
  [k]
  (rt-adapter/make-atom-cursor browser-storage-runtime-atom [k]))

(def ^{:doc "In-memory storage map fallback cursor into `browser-storage-runtime-atom`."
       :dynamic true}
  *in-memory-idb-store*
  (storage-runtime-cursor :idb-store))

(def ^{:doc "In-memory lossy blob cache fallback cursor into `browser-storage-runtime-atom` (BIP-025 §2.5)."
       :dynamic true}
  *in-memory-idb-blob-cache*
  (storage-runtime-cursor :idb-blob-cache))

(def ^{:doc "Pure Sans-IO local cache index cursor into `browser-storage-runtime-atom` (BIP-025 F1)."
       :dynamic true}
  *browser-cache-index*
  (storage-runtime-cursor :cache-index))

(def ^{:doc "Counted Rule 5 diagnostics cursor into `browser-storage-runtime-atom` (BIP-025 F1 & F5)."
       :dynamic true}
  *browser-cache-diagnostics*
  (storage-runtime-cursor :cache-diagnostics))

(defn clear-in-memory-blob-cache!
  "Resets in-memory browser blob cache fallback, cache index, and cache diagnostics (for tests)."
  []
  (reset! *in-memory-idb-blob-cache* {})
  (reset! *browser-cache-index* (cache/init-cache-index))
  (reset! *browser-cache-diagnostics* {})
  nil)

(defn record-browser-cache-diagnostic!
  "BIP-025 F5 (Rule 5): Increments counted diagnostic `reason` in `*browser-cache-diagnostics*`
   and optionally in `state-atom` `[:light-state :diagnostics reason]` or `[:diagnostics reason]`."
  ([reason] (record-browser-cache-diagnostic! reason nil nil))
  ([reason detail] (record-browser-cache-diagnostic! reason nil detail))
  ([reason state-atom _detail]
   (when (keyword? reason)
     (swap! *browser-cache-diagnostics* update reason inc0)
     (when state-atom
       (swap! state-atom
              (fn [st]
                (if (contains? st :light-state)
                  (update-in st [:light-state :diagnostics reason] inc0)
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
               (swap! *browser-cache-index* cache/record-put
                      {:cid cid :size-bytes sz :media-type mt :tier tier}))))})
       ;; Plan and execute GDSF evictions
       (let [ev-res (cache/plan-evictions @*browser-cache-index*
                                          {:max-cache-bytes max-budget
                                           :pinned-cids pinned
                                           :active-pointer-cids active})]
         (reset! *browser-cache-index* (:cache-index ev-res))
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
        :cache-summary (cache/cache-storage-summary @*browser-cache-index*)}))))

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
        (swap! *browser-cache-index* cache/record-hit norm-cid)
        (when cb (cb {:ok? true :blob hot-blob :hydrated? false :cid norm-cid})))

      :else
      (load-blob-cache-entry
       norm-cid
       (fn [err entry]
         (if (and (nil? err) (some? (:bytes entry)))
           (let [blob {:blob/cid norm-cid
                       :blob/bytes (:bytes entry)
                       :blob/media-type (or (get-in entry [:meta :media-type]) "application/octet-stream")}]
             (swap! *browser-cache-index* cache/record-hit norm-cid)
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
                  [(update-in st [:light-state :diagnostics :ignored-stale] inc0)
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
                                           (instance? js/ArrayBuffer raw) (decode-browser-wire-bounded (js/Uint8Array. raw))
                                           (fressian/bytes? raw) (decode-browser-wire-bounded raw)
                                           (map? raw) {:ok? true :value raw}
                                           :else nil)
                                 _ (cond
                                     (and (map? dec-res) (false? (:ok? dec-res)))
                                     (when on-diagnose (on-diagnose (assoc (:diagnose dec-res) :error (:error dec-res))))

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

(defn project-light-state-liveness
  "Pure Rule 4 liveness projector (BIP-021 §2.5.1).
   Overlays live transient mesh/relay liveness onto `light-state` for status queries
   WITHOUT persisting `:connected?`, `:connection-error`, or `:auto-sync-in-flight?`.
   Preserves Hive DEGRADED honesty: when `mesh-open-peers == 0` and only HTTPS relay
   fallback is active, keeps `:transport-healthy? false` and preserves `:connection-error`."
  [light-state {:keys [mesh-open-peers relay-fallback-active? connection-error mesh-connected?]}]
  (let [open-peers (schema/long0 mesh-open-peers)
        mesh-live? (or (pos? open-peers) (true? mesh-connected?))
        relay-fallback? (and (not mesh-live?) (boolean relay-fallback-active?))
        healthy? (and mesh-live? (nil? connection-error))]
    (assoc (or light-state {})
           :connected? mesh-live?
           :mesh-open-peers open-peers
           :relay-fallback-active? relay-fallback?
           :connection-error connection-error
           :transport-healthy? healthy?)))

(defn select-effective-browser-transport
  "Pure transport selector for browser status projection (Rule 2 / Rule 4).
   Returns `disconnected` when `:user-disconnected?` is true, and otherwise prefers
   WebRTC whenever at least one mesh DataChannel peer is open so WebRTC recovery
   immediately switches reported transport back from `http-relay` to `webrtc`
   without requiring a hard refresh."
  [{:keys [open-peer-count relay-fallback-active? conn-transport relay-url user-disconnected?]}]
  (let [open-n (long (max 0 (schema/long0 open-peer-count)))
        tr-name (when (or (keyword? conn-transport) (symbol? conn-transport) (string? conn-transport))
                  (let [s (name conn-transport)]
                    (when-not (or (str/blank? s) (= s "http-relay") (= s "disconnected")) s)))]
    (cond
      (true? user-disconnected?) "disconnected"
      (pos? open-n) (or tr-name "webrtc")
      (true? relay-fallback-active?) "http-relay"
      (some? tr-name) tr-name
      (schema/non-blank-str? relay-url) "http-relay"
      :else "webrtc")))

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
           (update :ignored-stale inc0)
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
                                  (project-light-state-liveness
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
                       (update :paused-ticks inc0))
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

(def ^:private known-mesh-peer-ids
  #{"ns1" "ns2" "ns3" "node1" "node2" "node3"})

(def ^:private infra-aggregator-peer-ids
  "Infra relay peers that host co-located snapshot aggregation (`:validator-node` in `rt-atom`)."
  #{"ns1" "ns2" "ns3"})

(defn relay-url->peer-id
  "Purely maps a relay/validator URL (e.g. `\"https://ns3.bitecho.org\"`) or bare
   peer identifier (`\"ns3\"` / `:ns3`) to its canonical mesh peer ID string, or
   `nil` when the input does not identify a specific mesh peer."
  [url-or-id]
  (when (some? url-or-id)
    (let [raw (str/lower-case (str/trim (if (keyword? url-or-id) (name url-or-id) (str url-or-id))))]
      (cond
        (contains? known-mesh-peer-ids raw)
        raw

        (not (str/blank? raw))
        (let [no-scheme (str/replace raw #"^https?://" "")
              host (first (str/split no-scheme #"[/:?#]"))
              label (first (str/split (or host "") #"\."))]
          (when (contains? known-mesh-peer-ids label)
            label))

        :else nil))))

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
            (update reason inc0)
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

(def default-p2p-stall-timeout-ms
  "Unacked outbound P2P TX stall threshold before automatic failover to mesh (15s)."
  15000)

(def default-p2p-ice-disconnect-grace-ms
  "Grace window for ICE 'disconnected' before automatic failover to mesh (5s)."
  5000)

(defn initial-p2p-liveness-state
  "Pure initial single-authority P2P liveness state map (Rule 4)."
  []
  {:peers {}
   :diagnostics {:asymmetric-stall-failovers 0
                 :ice-failovers 0
                 :reconnect-teardowns 0
                 :ignored-stale 0}})

(defn next-p2p-peer-generation
  "Pure helper (H1 fix): computes the next monotonic generation for `peer-pk` across BOTH
   active `:p2p-channels` and `:p2p-liveness` so post-teardown re-dials never reset to gen 1
   after `:close-p2p-peer` dissocs the channel entry."
  [p2p-channels p2p-liveness peer-pk]
  (let [ch-gen (schema/long0 (get-in p2p-channels [peer-pk :generation]))
        live-gen (schema/long0 (get-in p2p-liveness [:peers peer-pk :generation]))]
    (inc (max ch-gen live-gen))))

(def ^:private p2p-reply-expecting-types
  "Outbound P2P envelope types that expect a peer reply/ACK on the direct channel (Wave 13A).
   Includes `:sealed-message` (the real encrypted direct DM wire type) while excluding non-reply
   frames such as `:session-ack`, `:p2p-link-bind`, `:broadcast`, and `:rpc-res`."
  #{:sealed-message :session-message :channel-message :direct-message :message :session-msg :rpc-req :peer-rpc-req})

(defn p2p-tx-expects-ack?
  "Pure predicate (Wave 13A): returns `true` iff outbound direct P2P envelope `env` expects
   a peer ACK/reply on the DataChannel. Returns `false` for `:session-ack`, `:ack`,
   `:p2p-link-bind`, signaling frames, broadcasts, and `:rpc-res`."
  [env]
  (when (map? env)
    (let [raw-t (or (schema/kget env :type :bitecho/type "type" "event") (when (= 2 (:v env))
                                                                           (or (get-in env [:body :msg-type])
                                                                               (get-in env [:body :payload :event :type])
                                                                               (get-in env [:event :type]))))
          norm-k (cond
                   (keyword? raw-t) (keyword (str/lower-case (name raw-t)))
                   (string? raw-t) (let [s (str/trim raw-t)]
                                     (when (seq s) (keyword (str/lower-case s))))
                   :else nil)]
      (contains? p2p-reply-expecting-types norm-k))))

(defn normalize-wire-stdout-browser-event
  "Pure bridge (Wave 13A): maps wire `:stdout-events` from `hub/messaging` and `hub/session`
   (`p2p-offer-received`, `p2p-connected`, `p2p-disconnected`, `rendezvous-header-received`,
   `rendezvous-reveal-received`) into canonical browser UI event maps for `emit-browser-event!`
   (`chat.js`). Returns `nil` for unrelated events."
  [ev now-ms]
  (when (map? ev)
    (let [ev-name (schema/kget ev "event" :event)
          sid (schema/kget ev "session_id" "session-id" :session_id :session-id)
          from (schema/kget ev "from" :from)
          from-pet (schema/kget ev "from_petname" "from-petname" :from_petname :from-petname)
          peer (or (schema/kget ev "peer" :peer) from)
          peer-pet (or (schema/kget ev "peer_petname" "peer-petname" :peer_petname :peer-petname) from-pet)
          offer-hash (schema/kget ev "offer_hash" "offer-hash" :offer_hash :offer-hash)
          burn-val (schema/kget ev "burn" :burn)
          topic-val (schema/kget ev "topic" :topic)
          sub-val (schema/kget ev "subnet_id" "subnet-id" :subnet_id :subnet-id)
          ts (long (or (schema/kget ev "timestamp_ms" "timestamp-ms" :timestamp_ms :timestamp-ms) now-ms 0))]
      (case ev-name
        "p2p-offer-received"
        (cond-> {:type "p2p-offer-received"
                 :session-id sid
                 :from from
                 :transport (or (schema/kget ev "transport" :transport) "webrtc")
                 :candidates (vec (or (schema/kget ev "candidates" :candidates) []))
                 :timestamp-ms ts}
          from-pet (assoc :from-petname from-pet))

        "p2p-connected"
        (cond-> {:type "p2p-connected"
                 :session-id sid
                 :peer peer
                 :transport (or (schema/kget ev "transport" :transport) "webrtc")
                 :zero-burn (boolean (schema/kget ev "zero_burn" "zero-burn" :zero_burn :zero-burn))
                 :timestamp-ms ts}
          peer-pet (assoc :peer-petname peer-pet))

        "p2p-disconnected"
        (cond-> {:type "p2p-disconnected"
                 :session-id sid
                 :peer peer
                 :reason (or (schema/kget ev "reason" :reason) "disconnected")
                 :relay-fallback (boolean (if (contains? ev "relay_fallback")
                                            (get ev "relay_fallback")
                                            (get ev :relay-fallback true)))
                 :timestamp-ms ts}
          peer-pet (assoc :peer-petname peer-pet))

        "rendezvous-header-received"
        (cond-> {:type "rendezvous-header-received"
                 :offer-hash offer-hash
                 :from from
                 :timestamp-ms ts}
          sid (assoc :session-id sid)
          sub-val (assoc :subnet-id sub-val)
          from-pet (assoc :from-petname from-pet)
          (some? burn-val) (assoc :burn burn-val)
          (some? topic-val) (assoc :topic topic-val))

        "rendezvous-reveal-received"
        (cond-> {:type "rendezvous-reveal-received"
                 :offer-hash offer-hash
                 :timestamp-ms ts}
          sid (assoc :session-id sid)
          from (assoc :from from)
          from-pet (assoc :from-petname from-pet))

        nil))))

(defn- p2p-stale-event?
  [prev-peer ev-gen]
  (let [cur-gen (schema/long0 (:generation prev-peer))]
    (and (some? ev-gen) (< (long ev-gen) cur-gen))))

(defn transition-p2p-liveness
  "Pure single-authority generation-tagged reducer `(transition-p2p-liveness state event) -> [new-state effects]`.
   Detects half-open asymmetric WebRTC P2P stalls (unacked TX >= stall-timeout-ms), ICE failures/disconnects,
   ignores stale-generation callbacks with counted `:diagnose`, and tears down all open P2P peers on `:reconnect-teardown`."
  [state event]
  (let [st0 (or state (initial-p2p-liveness-state))
        ev-type (:type event)
        now-ms (schema/long0 (:now-ms event))
        pid (:peer-pk event)
        sid (:session-id event)
        ev-gen (:generation event)
        stale-drop (fn [prev]
                     [(fx/record-diag st0 :ignored-stale)
                      [{:fx/type :fx/diagnose :reason :ignored-stale :peer-pk pid :event-gen ev-gen :current-gen (:generation prev)}]])]
    (case ev-type
      :p2p-open
      (let [prev (get-in st0 [:peers pid])]
        (if (p2p-stale-event? prev ev-gen)
          (stale-drop prev)
          (let [next-gen (max (long (or ev-gen 1)) (schema/long0 (:generation prev)))]
            [(assoc-in st0 [:peers pid]
                       {:peer-pk pid
                        :session-id (or sid (:session-id prev))
                        :generation next-gen
                        :phase :open
                        :ice-state "connected"
                        :last-rx-ms now-ms
                        :last-tx-ms nil
                        :unacked-count 0
                        :unacked-since-ms nil
                        :ice-disconnected-since-ms nil})
             []])))

      :p2p-tx
      (let [prev (get-in st0 [:peers pid])
            expects-ack? (not (false? (:expects-ack? event)))]
        (cond
          (p2p-stale-event? prev ev-gen)
          (stale-drop prev)

          (not= :open (:phase prev))
          [st0 []]

          (not expects-ack?)
          [(assoc-in st0 [:peers pid] (assoc prev :last-tx-ms now-ms))
           []]

          :else
          [(assoc-in st0 [:peers pid]
                     (assoc prev
                            :last-tx-ms now-ms
                            :unacked-count (inc (schema/long0 (:unacked-count prev)))
                            :unacked-since-ms (or (:unacked-since-ms prev) now-ms)))
           []]))

      :p2p-rx
      (let [prev (get-in st0 [:peers pid])]
        (cond
          (p2p-stale-event? prev ev-gen)
          (stale-drop prev)

          (nil? prev)
          [st0 []]

          :else
          [(assoc-in st0 [:peers pid]
                     (assoc prev
                            :last-rx-ms now-ms
                            :unacked-count 0
                            :unacked-since-ms nil))
           []]))

      :p2p-ice-state
      (let [prev (get-in st0 [:peers pid])
            ice-s (str/lower-case (str (or (:state event) "")))]
        (cond
          (p2p-stale-event? prev ev-gen)
          (stale-drop prev)

          (nil? prev)
          [st0 []]

          (contains? #{"failed" "closed"} ice-s)
          (if (= :closed (:phase prev))
            [st0 []]
            (let [eff-sid (or sid (:session-id prev))]
              [(-> st0
                   (assoc-in [:peers pid] (assoc prev :phase :closed :ice-state ice-s :unacked-count 0 :unacked-since-ms nil))
                   (fx/record-diag :ice-failovers))
               [{:fx/type :fx/stream :op :close-p2p-peer :peer-pk pid :session-id eff-sid :generation (:generation prev)}
                {:fx/type :fx/stream :op :downgrade-to-mesh :peer-pk pid :session-id eff-sid :reason (str "p2p-ice-" ice-s)}
                {:fx/type :fx/diagnose :reason :p2p-ice-failover :peer-pk pid :session-id eff-sid :ice-state ice-s}]]))

          (= "disconnected" ice-s)
          [(assoc-in st0 [:peers pid]
                     (assoc prev
                            :ice-state "disconnected"
                            :ice-disconnected-since-ms (or (:ice-disconnected-since-ms prev) now-ms)))
           []]

          (contains? #{"connected" "completed"} ice-s)
          [(assoc-in st0 [:peers pid]
                     (assoc prev
                            :ice-state ice-s
                            :ice-disconnected-since-ms nil))
           []]

          :else
          [st0 []]))

      :tick
      (let [stall-ms (long (or (:stall-timeout-ms event) default-p2p-stall-timeout-ms))
            grace-ms (long (or (:ice-grace-ms event) default-p2p-ice-disconnect-grace-ms))]
        (reduce-kv
         (fn [[acc-st acc-effs] pk p]
           (if-not (= :open (:phase p))
             [acc-st acc-effs]
             (let [unacked? (and (pos? (schema/long0 (:unacked-count p)))
                                 (some? (:unacked-since-ms p))
                                 (>= (- now-ms (long (:unacked-since-ms p))) stall-ms))
                   ice-timed-out? (and (= "disconnected" (:ice-state p))
                                       (some? (:ice-disconnected-since-ms p))
                                       (>= (- now-ms (long (:ice-disconnected-since-ms p))) grace-ms))]
               (cond
                 unacked?
                 [(-> acc-st
                      (assoc-in [:peers pk] (assoc p :phase :closed :unacked-count 0 :unacked-since-ms nil))
                      (fx/record-diag :asymmetric-stall-failovers))
                  (into acc-effs
                        [{:fx/type :fx/stream :op :close-p2p-peer :peer-pk pk :session-id (:session-id p) :generation (:generation p)}
                         {:fx/type :fx/stream :op :downgrade-to-mesh :peer-pk pk :session-id (:session-id p) :reason "p2p-asymmetric-stall"}
                         {:fx/type :fx/diagnose :reason :p2p-asymmetric-stall-failover :peer-pk pk :session-id (:session-id p)}])]

                 ice-timed-out?
                 [(-> acc-st
                      (assoc-in [:peers pk] (assoc p :phase :closed :ice-state "failed" :ice-disconnected-since-ms nil))
                      (fx/record-diag :ice-failovers))
                  (into acc-effs
                        [{:fx/type :fx/stream :op :close-p2p-peer :peer-pk pk :session-id (:session-id p) :generation (:generation p)}
                         {:fx/type :fx/stream :op :downgrade-to-mesh :peer-pk pk :session-id (:session-id p) :reason "p2p-ice-disconnect-timeout"}
                         {:fx/type :fx/diagnose :reason :p2p-ice-failover :peer-pk pk :session-id (:session-id p) :ice-state "disconnected"}])]

                 :else
                 [acc-st acc-effs]))))
         [st0 []]
         (:peers st0)))

      :reconnect-teardown
      (reduce-kv
       (fn [[acc-st acc-effs] pk p]
         (let [next-gen (inc (schema/long0 (:generation p)))
               was-open? (= :open (:phase p))
               p' (assoc p
                         :generation next-gen
                         :phase :closed
                         :ice-state "closed"
                         :unacked-count 0
                         :unacked-since-ms nil
                         :ice-disconnected-since-ms nil)]
           (if was-open?
             [(-> acc-st
                  (assoc-in [:peers pk] p')
                  (fx/record-diag :reconnect-teardowns))
              (into acc-effs
                    [{:fx/type :fx/stream :op :close-p2p-peer :peer-pk pk :session-id (:session-id p) :generation next-gen}
                     {:fx/type :fx/stream :op :downgrade-to-mesh :peer-pk pk :session-id (:session-id p) :reason "reconnect-teardown"}
                     {:fx/type :fx/diagnose :reason :p2p-reconnect-teardown :peer-pk pk :session-id (:session-id p)}])]
             [(assoc-in acc-st [:peers pk] p') acc-effs])))
       [st0 []]
       (:peers st0))

      [st0 []])))

;; =============================================================================
;; Browser Directory HTTP Parity (BUG-BROWSER-DIRECTORY-HTTP-PARITY, Rules 2 & 5)
;; =============================================================================

(def trusted-directory-origins
  "Canonical trusted directory HTTP origins for browser POST/GET parity."
  #{"https://bitecho.org"
    "https://ns1.bitecho.org"
    "https://ns2.bitecho.org"
    "https://ns3.bitecho.org"})

(defn- normalize-valid-http-base-url
  [base-url]
  (when-let [norm (relay/normalize-relay-base-url base-url)]
    (when (re-matches #"(?i)^https?://[^\s/]+(?:/[^\s]*)?$" norm)
      norm)))

(defn allowed-directory-base-url?
  "Pure origin allowlist validator for browser directory HTTP requests.
   Accepts trusted Bitecho origins, `self-origin`, and loopback (`localhost`/`127.0.0.1`/`[::1]`)."
  [base-url {:keys [self-origin allowed-origins]}]
  (when-let [norm (normalize-valid-http-base-url base-url)]
    (let [origin (when-let [[_ m] (re-find #"^(https?://[^/?#]+)" norm)]
                   (str/lower-case m))
          eff-allowed (into (or allowed-origins trusted-directory-origins)
                            (when (schema/non-blank-str? self-origin)
                              [(str/lower-case (str/replace (str/trim self-origin) #"/+$" ""))]))]
      (boolean
       (and origin
            (or (contains? eff-allowed origin)
                (boolean (re-matches #"^https?://(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$" origin))))))))

(defn- ordered-directory-bases
  [primary-raw {:keys [self-origin allowed-origins]}]
  (let [norm-primary (normalize-valid-http-base-url primary-raw)
        norm-self (when (schema/non-blank-str? self-origin)
                    (normalize-valid-http-base-url self-origin))
        cands [norm-primary
               norm-self
               "https://bitecho.org"
               "https://ns1.bitecho.org"
               "https://ns2.bitecho.org"
               "https://ns3.bitecho.org"]]
    (vec (distinct (filter #(and (some? %)
                                 (allowed-directory-base-url? % {:self-origin norm-self
                                                                 :allowed-origins allowed-origins}))
                           cands)))))

(defn build-directory-http-post-request
  "Pure Sans-IO planner for browser `:http/post-directory` effects (`POST /directory/v1/<domain>/<nick>`).
   Validates `pop`, normalizes path, enforces trusted-origin allowlist when `:explicit-base?` is set,
   and returns `{:ok? true :path :urls :body-map}` or fail-closed `{:ok? false :error :diagnose}`."
  [dir-eff relay-url opts]
  (let [pop-map (:pop dir-eff)
        domain (some-> (:domain dir-eff) str str/trim str/lower-case not-empty)
        nick (some-> (:nickname dir-eff) str str/trim not-empty)
        path (or (when (and (string? (:path dir-eff)) (str/starts-with? (:path dir-eff) "/directory/v1/"))
                   (:path dir-eff))
                 (when (and domain nick)
                   (str "/directory/v1/" domain "/" nick)))
        explicit-base? (true? (:explicit-base? opts))
        norm-relay (normalize-valid-http-base-url relay-url)]
    (cond
      (or (not (map? pop-map))
          (empty? pop-map)
          (nil? path)
          (str/includes? path ".."))
      {:ok? false
       :error :missing-relay-url-or-pop
       :diagnose {:fx/type :fx/diagnose :reason :missing-relay-url-or-pop}}

      (and explicit-base?
           (some? relay-url)
           (not (str/blank? (str relay-url)))
           (not (allowed-directory-base-url? norm-relay opts)))
      {:ok? false
       :error :untrusted-directory-origin
       :diagnose {:fx/type :fx/diagnose
                  :reason :untrusted-directory-origin
                  :relay-url (str relay-url)}}

      :else
      (let [bases (ordered-directory-bases norm-relay opts)]
        (if (empty? bases)
          {:ok? false
           :error :missing-relay-url-or-pop
           :diagnose {:fx/type :fx/diagnose :reason :missing-relay-url-or-pop}}
          {:ok? true
           :path path
           :urls (mapv #(str % path) bases)
           :body-map {"pop" pop-map}})))))

(defn build-directory-http-get-candidates
  "Pure Sans-IO planner for browser `GET /directory/v1/<domain>/<nick>` read-through fallback.
   Parses qualified (`<domain>/<nick>`) or unqualified (`nickname` + `domain`) names via
   `hub-identity/split-qualified-directory-name`, validates nickname fail-closed, and returns
   ordered trusted candidate URLs."
  [cmd-map node-snap opts]
  (let [raw-nick (schema/kget cmd-map "nickname" :nickname "name" :name)
        raw-domain (schema/kget cmd-map "domain" :domain)
        [parsed-dom parsed-nick] (hub-identity/split-qualified-directory-name raw-nick raw-domain)]
    (if (or (nil? raw-nick)
            (str/includes? (str raw-nick) "..")
            (not (hub-identity/valid-directory-path? parsed-nick)))
      {:ok? false
       :error :invalid-nickname
       :diagnose {:fx/type :fx/diagnose
                  :reason :invalid-nickname
                  :nickname (str raw-nick)}}
      (let [norm-nick (hub-identity/normalize-directory-path parsed-nick)
            norm-dom (str/lower-case (str/trim (or parsed-dom "bitecho.org")))
            path (str "/directory/v1/" norm-dom "/" norm-nick)
            explicit-base (some-> (schema/kget cmd-map "base_url" "baseUrl" :base-url "relay_url" "relay-url" :relay-url)
                                  str str/trim not-empty)
            primary-raw (or explicit-base
                            (:relay-url node-snap))]
        (if (and explicit-base (not (allowed-directory-base-url? explicit-base opts)))
          {:ok? false
           :error :untrusted-directory-origin
           :diagnose {:fx/type :fx/diagnose
                      :reason :untrusted-directory-origin
                      :base-url explicit-base}}
          (let [bases (ordered-directory-bases primary-raw opts)]
            {:ok? true
             :domain norm-dom
             :nickname norm-nick
             :path path
             :urls (mapv #(str % path) bases)}))))))

(defn commit-directory-lookup-http-outcome
  "Pure Sans-IO outcome reducer for browser `GET /directory/v1/<domain>/<nick>` read-through.
   Parses text/map descriptors and verifies them strictly via `hub-dispatch/handle-command`
   (`verify-directory-descriptor` — never weakens verification). Caches only verified descriptors
   and emits counted diagnostics on verification or HTTP failures (Rule 5)."
  [light-state cmd-map outcome]
  (let [raw-nick (schema/kget cmd-map "nickname" :nickname "name" :name)
        raw-domain (schema/kget cmd-map "domain" :domain)
        [parsed-dom parsed-nick] (hub-identity/split-qualified-directory-name raw-nick raw-domain)
        norm-nick (when (hub-identity/valid-directory-path? parsed-nick)
                    (hub-identity/normalize-directory-path parsed-nick))
        norm-dom (str/lower-case (str/trim (or parsed-dom "bitecho.org")))
        mk (fn [ok? st resp effs]
             (assoc (hub-common/native->compat (hub-common/hub-fx st {:reply resp :extra effs}))
                    :ok? ok? :effects effs))]
    (if-not (true? (:ok? outcome))
      (let [st' (fx/record-diag light-state :directory-lookup-http-failed)
            err (or (:error outcome) "directory-entry-not-found")]
        (mk false st'
            (cond-> {"ok" false "error" (if (keyword? err) (name err) (str err))}
              (:status outcome) (assoc "http_status" (:status outcome)))
            [{:fx/type :fx/diagnose :reason :directory-lookup-http-failed :status (:status outcome)}]))
      (let [raw-desc (or (schema/kget outcome :descriptor "descriptor") (when (string? (:body-text outcome))
                                                                          (let [parsed (hub-identity/parse-directory-descriptor-text (:body-text outcome))]
                                                                            (if (and (map? parsed) (schema/kget parsed :descriptor "descriptor"))
                                                                              (schema/kget parsed :descriptor "descriptor")
                                                                              parsed))))]
        (if-not (and (map? raw-desc) (seq raw-desc) norm-nick)
          (mk false (fx/record-diag light-state :directory-lookup-verify-failed)
              {"ok" false "error" "directory-descriptor-invalid" "failure_type" "protocol-mismatch"}
              [{:fx/type :fx/diagnose :reason :directory-lookup-verify-failed}])
          (let [dir-pk (schema/kget cmd-map "directory_pubkey" "directory-pubkey" :directory-pubkey :directory_pubkey)
                verify-cmd (cond-> {"cmd" "directory-lookup" "domain" norm-dom
                                    "nickname" norm-nick "descriptor" raw-desc}
                             dir-pk (assoc "directory_pubkey" dir-pk))
                v-res (hub-dispatch/handle-command light-state verify-cmd nil
                                                   {:ingress :internal
                                                    :generation (or (:shell-generation light-state)
                                                                    (kernel/current-generation light-state))})]
            (if (true? (get-in v-res [:response "ok"]))
              (mk true (:state v-res)
                  (cond-> (assoc (:response v-res) "remote" true "verified" true)
                    (:url outcome) (assoc "source_url" (:url outcome)))
                  [])
              (mk false (fx/record-diag light-state :directory-lookup-verify-failed)
                  (assoc (or (:response v-res) {})
                         "ok" false
                         "error" (or (get-in v-res [:response "error"]) "directory-descriptor-invalid")
                         "failure_type" "protocol-mismatch")
                  [{:fx/type :fx/diagnose :reason :directory-lookup-verify-failed}]))))))))

;; =============================================================================
;; 12. PQC Live ML-DSA-65 Divergence Guard (FOLLOWUP-LUMEN0174-LIVE-KEY-DIVERGENCE-GUARD)
;; =============================================================================

(defn verify-live-mldsa65-principal-binding
  "Verifies that an unlocked/derived `:live-mldsa65` credential matches any rotated v1
   on-chain `[:light-state :principal-id]` (`echp1...`) via `:mldsa65` OR `:hybrid-ed25519-mldsa65`
   principal derivation. Legacy unrotated v0 accounts (`nil` / blank / 88-hex / `ech1...`)
   continue permitting ephemeral `:live-mldsa65` with `:bound? false`.
   Fails closed with a structured counted `:diagnose` map on divergence or invalid `echp1...`."
  ([expected-principal-id live-mldsa65]
   (verify-live-mldsa65-principal-binding expected-principal-id live-mldsa65 nil))
  ([expected-principal-id live-mldsa65 ed25519-pk]
   (cond
     (nil? expected-principal-id)
     {:ok? true :bound? false :live live-mldsa65}

     (not (string? expected-principal-id))
     {:ok? false
      :error :invalid-expected-principal-id
      :diagnose {:fx/type :fx/diagnose
                 :reason :live-mldsa65-principal-divergence
                 :cause :non-string-expected-principal-id
                 :expected-principal-id (pr-str expected-principal-id)
                 :guidance "Malformed non-string principal_id cannot bind :live-mldsa65; verify keystore principal_id or re-run rotatePrincipal."}}

     (str/blank? expected-principal-id)
     {:ok? true :bound? false :live live-mldsa65}

     :else
     (let [exp-raw (str/lower-case (str/trim expected-principal-id))]
       (if-not (str/starts-with? exp-raw "echp1")
         (let [v0-chk (principal/normalize-id exp-raw {:allow-v0? true})]
           (if (and (:ok? v0-chk) (= :v0 (:version v0-chk)))
             {:ok? true :bound? false :live live-mldsa65}
             {:ok? false
              :error :invalid-expected-principal-id
              :diagnose {:fx/type :fx/diagnose
                         :reason :live-mldsa65-principal-divergence
                         :cause :invalid-expected-principal-id
                         :expected-principal-id exp-raw
                         :guidance "Malformed principal_id cannot bind :live-mldsa65; verify keystore principal_id or re-run rotatePrincipal."}}))
         (let [v1-chk (principal/normalize-id exp-raw {:allow-v0? false})]
           (if-not (:ok? v1-chk)
             {:ok? false
              :error :invalid-expected-principal-id
              :diagnose {:fx/type :fx/diagnose
                         :reason :live-mldsa65-principal-divergence
                         :cause (or (:error v1-chk) :invalid-expected-principal-id)
                         :expected-principal-id exp-raw
                         :guidance "Invalid echp1 principal_id cannot bind :live-mldsa65; verify keystore principal_id or re-run rotatePrincipal."}}
             (let [norm-exp (:principal-id v1-chk)
                   pk (when (map? live-mldsa65)
                        (schema/kget live-mldsa65 :mldsa65-pk-hex :public-key))
                   dsa-res (when (some? pk)
                             (try
                               (principal/derive-principal-id :mldsa65 pk)
                               (catch #?(:clj Throwable :cljs :default) _ nil)))
                   hyb-res (when (and (some? pk) (some? ed25519-pk))
                             (try
                               (principal/derive-principal-id :hybrid-ed25519-mldsa65
                                                              {:ed25519-pk ed25519-pk
                                                               :mldsa65-pk pk})
                               (catch #?(:clj Throwable :cljs :default) _ nil)))
                   dsa-pid (when (:ok? dsa-res) (:principal-id dsa-res))
                   hyb-pid (when (:ok? hyb-res) (:principal-id hyb-res))]
               (if (and (some? dsa-pid) (or (= norm-exp dsa-pid) (= norm-exp hyb-pid)))
                 {:ok? true
                  :bound? true
                  :principal-id norm-exp
                  :live (assoc live-mldsa65 :principal-id norm-exp)}
                 {:ok? false
                  :error :live-mldsa65-principal-divergence
                  :expected-principal-id norm-exp
                  :derived-principal-id dsa-pid
                  :hybrid-principal-id hyb-pid
                  :diagnose {:fx/type :fx/diagnose
                             :reason :live-mldsa65-principal-divergence
                             :expected-principal-id norm-exp
                             :derived-principal-id dsa-pid
                             :hybrid-principal-id hyb-pid
                             :guidance "Derived :live-mldsa65 key diverges from rotated [:light-state :principal-id]; unlock with original WebAuthn PRF tap or re-run rotatePrincipal."}})))))))))

(defn close-p2p-channel-and-transport!
  "Idempotent browser P2P teardown helper (`Wave 12A` / Axiom L1, Rules 4 & 5):
   Closes BOTH the `RTCDataChannel` (`dc.close()`) AND the underlying `RTCPeerConnection`
   (`pc.close()`, emitting DTLS `close_notify` so remote Node/JVM peers never stay stuck on
   a half-closed `state=closing` SCTP stream).
   Supports both real JS handles (`:channel`, `:transport`) and test doubles
   (`:channel-close!`, `:transport-close!`). Never swallows errors silently."
  [entry]
  (if-not (map? entry)
    {:dc-closed? false :pc-closed? false :already-closed? false :error nil}
    (let [closed-a (:closed-atom entry)
          already-closed? (cond
                            (some? closed-a)
                            (not (compare-and-set! closed-a false true))

                            #?@(:cljs
                                [(and (some? (:channel entry))
                                      (true? (aget (:channel entry) "__bitechoP2pClosed")))
                                 true
                                 (and (some? (:transport entry))
                                      (true? (aget (:transport entry) "__bitechoP2pClosed")))
                                 true])

                            :else false)]
      (if already-closed?
        {:dc-closed? false :pc-closed? false :already-closed? true :error nil}
        (let [_ #?(:cljs (do
                           (when-let [ch (:channel entry)]
                             (try (aset ch "__bitechoP2pClosed" true) (catch :default _ nil)))
                           (when-let [pc (:transport entry)]
                             (try (aset pc "__bitechoP2pClosed" true) (catch :default _ nil))))
                   :clj nil)
              dc-res (let [dc-fn (or (:channel-close! entry)
                                     #?(:cljs (when-let [^js ch (:channel entry)]
                                                (fn [] (.close ch)))
                                        :clj nil))]
                       (if-not dc-fn
                         {:ok? false :err nil}
                         (try
                           (dc-fn)
                           {:ok? true :err nil}
                           (catch #?(:clj Throwable :cljs :default) ex
                             {:ok? false :err (str "dc-close:" (or (ex-message ex) (str ex)))}))))
              pc-res (let [pc-fn (or (:transport-close! entry)
                                     #?(:cljs (when-let [^js pc (:transport entry)]
                                                (fn [] (.close pc)))
                                        :clj nil))]
                       (if-not pc-fn
                         {:ok? false :err nil}
                         (try
                           (pc-fn)
                           {:ok? true :err nil}
                           (catch #?(:clj Throwable :cljs :default) ex
                             {:ok? false :err (str "pc-close:" (or (ex-message ex) (str ex)))}))))
              errs (vec (remove nil? [(:err dc-res) (:err pc-res)]))]
          {:dc-closed? (true? (:ok? dc-res))
           :pc-closed? (true? (:ok? pc-res))
           :already-closed? false
           :error (when (seq errs) (str/join "; " errs))})))))

(defn guard-browser-live-mldsa65-node
  "Pure node-map guard verifying `live-candidate` against `[:light-state :principal-id]`.
   On match or unrotated v0 identity, returns `{:ok? true :live ... :node (assoc node :live-mldsa65 ...)}`.
   On divergence, strips `:live-mldsa65`, increments `[:light-state :diagnostics :live-mldsa65-principal-divergence]`,
   and returns `{:ok? false :error ... :live nil :diagnose ... :node ...}` fail-closed."
  [node live-candidate]
  (if-not (map? live-candidate)
    {:ok? true :live nil :node node}
    (let [exp-pid (get-in node [:light-state :principal-id])
          ed-pk (or (get-in node [:light-state :pubkey])
                    (when-let [pk (get-in node [:keypair :public-key])]
                      (str/lower-case (basalt/bytes->hex pk))))
          chk (verify-live-mldsa65-principal-binding exp-pid live-candidate ed-pk)]
      (if (:ok? chk)
        {:ok? true
         :bound? (:bound? chk)
         :principal-id (:principal-id chk)
         :live (:live chk)
         :node (assoc node :live-mldsa65 (:live chk))}
        {:ok? false
         :error (:error chk)
         :live nil
         :diagnose (:diagnose chk)
         :node (-> node
                   (dissoc :live-mldsa65)
                   (update-in [:light-state :diagnostics :live-mldsa65-principal-divergence] inc0)
                   (assoc-in [:light-state :last-live-mldsa65-error] (name (:error chk))))}))))

;; =============================================================================
;; Wave 30C: Browser Envelope v2 Outbound Wiring Helpers (W1-W5, Default-OFF)
;; =============================================================================

(def ^:private default-browser-env2-policy
  {:ok? true
   :envelope-v2-read? true
   :envelope-v2-emit? true
   :envelope-v2-pin-enforce? true
   :env2-pin-status "enforcing"})

(def ^:private browser-env2-opt-specs
  [[:envelope-v2-read? :envelopeV2Read true]
   [:envelope-v2-emit? :envelopeV2Emit true]
   [:envelope-v2-pin-enforce? :envelopeV2PinEnforce true]])

(defn apply-browser-env2-opts
  "Pure Gate G-A (Wave 49b) helper: applies any explicitly provided kebab-case or camelCase
   Envelope v2 options from `opts-map` onto `[:light-state]`, `[:explicit-env2-keys]`, and
   `[:light-state :envelope-v2-explicit-cli-keys]`. Deprecated `:envelopeV2PinPersist` /
   `:envelope-v2-pin-persist?` keys are cleanly ignored as rolling-upgrade no-ops."
  [node opts-map]
  (if-not (and (map? node) (map? opts-map))
    node
    (reduce (fn [acc [k camel bool?]]
              (if-not (or (contains? opts-map k) (contains? opts-map camel))
                acc
                (let [raw (if (contains? opts-map k) (get opts-map k) (get opts-map camel))]
                  (if (and bool? (nil? raw))
                    acc
                    (-> acc
                        (assoc-in [:light-state k] (if bool? (boolean raw) raw))
                        (update :explicit-env2-keys (fnil conj #{}) k)
                        (update-in [:light-state :envelope-v2-explicit-cli-keys] (fnil conj #{}) k))))))
            node
            browser-env2-opt-specs)))

(defn preserve-restored-env2-light-state
  "Preserves active boot/explicit Envelope v2 flags from `curr` onto a restored `loaded-light`
   (IndexedDB / backup restore) so persisted snapshots never clobber boot flags."
  [curr loaded-light]
  (let [ks (set (or (:explicit-env2-keys curr)
                    (get-in curr [:light-state :envelope-v2-explicit-cli-keys])))]
    (if (seq ks)
      (merge loaded-light
             (select-keys (:light-state curr) ks)
             {:envelope-v2-explicit-cli-keys ks})
      loaded-light)))

(defn resolve-browser-env2-policy
  "Resolves effective browser Envelope v2 policy uniting explicit local/CLI flags
   with an optional verified 2-of-3 `:config-pointer-env2-override` (`:domains :envelope-v2`).
   Gate G-A (Wave 49b): defaults unconditionally to `:v 2` (`read/emit/pin-enforce = true`,
   `env2-pin-status = \"enforcing\"`) at `t=0` and fails closed to `:v 2`-only on invalid overrides."
  [node]
  (let [light-st (when (map? node) (:light-state node))
        explicit-keys (set (or (:explicit-env2-keys node) (schema/kget light-st :explicit-env2-keys :envelope-v2-explicit-cli-keys)))
        cli-flags (reduce (fn [m [k _ b?]]
                            (if (contains? light-st k)
                              (assoc m k (if b? (boolean (get light-st k)) (get light-st k)))
                              m))
                          {} browser-env2-opt-specs)
        ptr-ovr (or (when (map? node) (:config-pointer-env2-override node))
                    (when (map? light-st) (:config-pointer-env2-override light-st)))
        resolved (flags/resolve-effective-envelope-v2-policy
                  cli-flags
                  {:explicit-cli-keys explicit-keys
                   :config-pointer-override ptr-ovr})]
    (if-not (true? (:ok? resolved))
      (assoc default-browser-env2-policy
             :env2-pin-status "enforcing"
             :policy-error (or (:error resolved) :invalid-env2-policy))
      (assoc resolved :env2-pin-status (if (true? (:envelope-v2-pin-enforce? resolved))
                                         "enforcing"
                                         "disabled")))))

(defn browser-live-mldsa65-binding-request
  "Bug B4: Pure helper returning `{:dsa-pk-hex ... :binding-bytes ...}` when `node` has
   `:live-mldsa65` without cached `:mldsa65-pk-sig` and an Ed25519 pubkey."
  [node ed-pk]
  (let [live (when (map? node) (:live-mldsa65 node))
        dsa-pk (:mldsa65-pk-hex live)
        n64 (kp/normalize-pubkey-hex (or ed-pk (get-in node [:light-state :pubkey])
                                         (when-let [pk (get-in node [:keypair :public-key])] (basalt/bytes->hex pk))))]
    (when (and (map? live) (not (schema/non-blank-str? (:mldsa65-pk-sig live)))
               (schema/non-blank-str? dsa-pk) n64 (= 64 (count n64)))
      {:dsa-pk-hex dsa-pk :binding-bytes (pqc/mldsa65-pk-binding-bytes n64 dsa-pk)})))

(defn attach-browser-live-mldsa65-pk-sig
  "Bug B4: Pure updater caching `:mldsa65-pk-sig` on `[:live-mldsa65 :mldsa65-pk-sig]` iff
   `:mldsa65-pk-hex` still matches `dsa-pk-hex`."
  [node dsa-pk-hex sig-bytes]
  (if (and (map? node) (= dsa-pk-hex (get-in node [:live-mldsa65 :mldsa65-pk-hex]))
           (fressian/bytes? sig-bytes) (= 64 (fressian/count-bytes sig-bytes)))
    (assoc-in node [:live-mldsa65 :mldsa65-pk-sig] (str/lower-case (basalt/bytes->hex sig-bytes)))
    node))

(defn build-browser-mldsa65-signer
  "Returns canonical unlocked ML-DSA-65 signer map (aligned with Vector seq 1786):
   `{:signer-alg :mldsa65 :signer-pk <bytes> :signer-sk <bytes> :principal-id <str>}`
   when `:live-mldsa65` is present and passes principal-binding verification.
   Gracefully returns `nil` for legacy Ed25519-only/passkey identities (L1)."
  [node]
  (when-let [live (when (map? node) (:live-mldsa65 node))]
    (let [exp-pid (get-in node [:light-state :principal-id])
          ed-pk (or (get-in node [:light-state :pubkey])
                    (when-let [pk (get-in node [:keypair :public-key])]
                      (str/lower-case (basalt/bytes->hex pk))))
          chk (verify-live-mldsa65-principal-binding exp-pid live ed-pk)
          pk-bytes (or (schema/kget live :mldsa65-pubkey-bytes :public-key) (when-let [hex (:mldsa65-pk-hex live)]
                                                                              (try (basalt/hex->bytes hex)
                                                                                   (catch #?(:clj Throwable :cljs :default) _ nil))))
          sk-bytes (schema/kget live :mldsa65-privkey-bytes :private-key)]
      (when (and (:ok? chk) pk-bytes sk-bytes)
        (cond-> {:signer-alg :mldsa65
                 :signer-pk pk-bytes
                 :signer-sk sk-bytes
                 :principal-id (or (:principal-id chk) (:principal-id live) exp-pid)}
          (schema/non-blank-str? (:mldsa65-pk-sig live))
          (assoc :mldsa65-pk-sig (str/lower-case (str/trim (:mldsa65-pk-sig live)))))))))

(defn build-browser-env2-opts
  "Builds canonical Envelope v2 wrap opts for browser outbound paths.
   Safety Gate 0B (N4): unconditionally emits Envelope v2 (`:v 2`, ML-DSA-65 signed)."
  ([node] (build-browser-env2-opts node nil))
  ([node extra-opts]
   (let [e2 (or (:env2-state node) (get-in node [:light-state :env2-state]))]
     (merge {:envelope-v2-emit? true
             :mldsa65-signer (build-browser-mldsa65-signer node)}
            (when (map? e2) {:env2-state e2})
            (into {} (filter (fn [[k v]] (or (some? v) (= k :peer-supports-v2?)))
                             (select-keys extra-opts [:peer-id :peer-supports-v2? :net-uri :epoch])))))))

(defn bump-browser-env2-counter
  "Increments a counted Envelope v2 diagnostic counter in `[:light-state :diagnostics]`."
  [node counter-k]
  (update-in node [:light-state :diagnostics counter-k] inc0))

(defn- browser-identity-aliases
  [id alias-reg]
  (when (schema/non-blank-str? id)
    (let [norm (str/lower-case (str/trim id))
          r (or (get-in alias-reg [:aliases norm])
                (when (map? alias-reg) (principal/resolve-authoritative-id alias-reg norm)))
          root (when (schema/non-blank-str? r) (str/lower-case (str/trim r)))
          ids (if root [norm root] [norm])]
      (into (set ids) (mapcat #(principal/identity-alias-set % alias-reg) ids)))))

(defn p2p-link-bind-outer-from-matches?
  "G-E (`E3` / `Lumen 780 L1`): Ensures that for a `:v 2` `:p2p-link-bind` frame, the outer
   envelope `:from` matches inner `:sender` (exact normalized match or `:rotation-registry`
   canonical alias), preventing cross-principal pin/session spoofing."
  [v2? outer-from inner-sender alias-reg]
  (if-not v2?
    true
    (let [oa (browser-identity-aliases outer-from alias-reg)
          ia (browser-identity-aliases inner-sender alias-reg)]
      (boolean (and oa ia (some oa ia))))))

(defn p2p-link-bind-admissible?
  "Pure Wave 49 H1 predicate checking whether a verified `:p2p-link-bind` from `sender-pk`
   matches an open session `sess` in an admissible P2P phase."
  [sess sender-pk verified?]
  (boolean (and verified?
                (map? sess)
                (= "open" (:state sess))
                (string? (:peer sess))
                (= sender-pk (str/lower-case (str/trim (:peer sess))))
                (contains? #{:offered :offer-received :connecting :open :closed nil}
                           (get-in sess [:p2p :phase])))))

(defn record-browser-inbound-env2-event
  "Gate G-A (Wave 49b): Pure browser inbound Envelope v2 counter & unconditional `:v 1` rejection.
   - `:v2` authenticated -> bumps `:env2-rx-count`; unauthenticated -> bumps `:env2-unauthenticated-v2-ignored`.
   - `:rejected` -> bumps `:env2-rejected-count`.
   - `:v1` (or retired v1 agent frame) -> unconditionally rejects with `:env2-v1-wire-retired`,
     bumping `:env2-rejected-count` and `:env2-v1-wire-retired`, and setting
     `:last-env2-downgrade-rejected? true` / `:last-env2-downgrade-reason :env2-v1-wire-retired`."
  ([node env env2-kind]
   (record-browser-inbound-env2-event node env env2-kind nil nil))
  ([node env env2-kind _legacy-obs-fn]
   (record-browser-inbound-env2-event node env env2-kind nil nil))
  ([node _env env2-kind _legacy-obs-fn opts]
   (let [opts-m (if (map? opts) opts {})
         authenticated? (true? (:authenticated? opts-m))
         base-node (assoc node :last-env2-downgrade-rejected? false :last-env2-downgrade-reason nil)]
     (case env2-kind
       :v2
       (if-not authenticated?
         (bump-browser-env2-counter base-node :env2-unauthenticated-v2-ignored)
         (bump-browser-env2-counter base-node :env2-rx-count))

       :rejected
       (bump-browser-env2-counter base-node :env2-rejected-count)

       (if-not authenticated?
         (bump-browser-env2-counter base-node :env2-unauthenticated-v1-ignored)
         (-> base-node
             (bump-browser-env2-counter :env2-rejected-count)
             (bump-browser-env2-counter :env2-v1-wire-retired)
             (assoc :last-env2-downgrade-rejected? true
                    :last-env2-downgrade-reason :env2-v1-wire-retired)))))))

(defn build-browser-env2-counters
  "Returns unified wire-JSON Envelope v2 counter map for `getStatus()`."
  [light-st]
  (let [diag (or (:diagnostics light-st) {})
        lv #(schema/long0 (get %1 %2))
        explicit (set (or (schema/kget light-st :envelope-v2-explicit-cli-keys :explicit-env2-keys) #{}))
        pol (flags/resolve-effective-envelope-v2-policy
             (select-keys light-st [:envelope-v2-read? :envelope-v2-emit? :envelope-v2-pin-enforce?])
             {:explicit-cli-keys explicit :config-pointer-override (:config-pointer-env2-override light-st)})
        ok-pol? (true? (:ok? pol))]
    {"env2_tx_count" (lv diag :env2-tx-count)
     "env2_rx_count" (lv diag :env2-rx-count)
     "env2_rejected_count" (lv diag :env2-rejected-count)
     "env2_v1_wire_retired_count" (lv diag :env2-v1-wire-retired)
     "env2_forbidden_wire_backref" (lv diag :env2-forbidden-wire-backref)
     "env2_sign_failed" (lv diag :env2-sign-failed)
     "wire_bounds_exceeded" (lv diag :wire-bounds-exceeded)
     "env2_pin_status" (if (or (not ok-pol?) (true? (:envelope-v2-pin-enforce? pol)))
                         "enforcing"
                         "disabled")}))

(defn env2-rejection-detail-counter
  "Maps a bounded-decode or Envelope v2 error keyword to its specific W5 counter key, or `nil`."
  [err-kw]
  (let [nm (when (keyword? err-kw) (name err-kw))]
    (cond
      (= err-kw :env2-v1-wire-retired) :env2-v1-wire-retired
      (= err-kw :env2-forbidden-wire-backref) :env2-forbidden-wire-backref
      (or (contains? #{:wire-bounds-exceeded :wire-size-exceeded :wire-depth-exceeded
                       :wire-nodes-exceeded :wire-collection-len-exceeded :decompressed-size-exceeded}
                     err-kw)
          (and nm (str/starts-with? nm "wire-max-")))
      :wire-bounds-exceeded
      (= err-kw :env2-sign-failed) :env2-sign-failed
      :else nil)))

(defn upgrade-browser-outbound-envelope
  "Pure Gate G-A (Wave 49b) outbound Envelope v2 wrapper.
   Unconditionally wraps outbound agent frames as `:v 2` via `wrap-fn`; fails closed
   (`{:ok? false :envelope nil :counter-k :env2-sign-failed :error ... :diagnose ...}`)
   if PQC signer is missing or signing fails (NEVER falls back to `:v 1`)."
  [node env extra-opts wrap-fn]
  (let [wrap-opts (build-browser-env2-opts node extra-opts)
        env-pk (when (map? env) (schema/kget env :agent-pubkey :pubkey))
        fail (fn [err diag]
               {:ok? false
                :envelope nil
                :counter-k :env2-sign-failed
                :error (or err :env2-sign-failed)
                :diagnose (or diag {:fx/type :fx/diagnose :reason (or err :env2-sign-failed)})})]
    (cond
      (and (map? env) (= 2 (schema/kget env :v :wire-version)))
      {:ok? true :envelope env :counter-k :env2-tx-count}

      (and (map? env)
           (map? (:event env))
           (string? env-pk)
           (fn? wrap-fn))
      (let [wrapped (wrap-fn (:event env) env-pk (get-in node [:keypair :private-key]) (:dac env) wrap-opts)]
        (if (and (= :v2 (:wire-version wrapped)) (map? (:envelope wrapped)))
          {:ok? true :envelope (:envelope wrapped) :counter-k :env2-tx-count}
          (fail (schema/kget wrapped :error :reason) (:diagnose wrapped))))

      (and (map? env)
           (= :p2p-link-bind (schema/kget env :type :bitecho/type))
           (string? (:sender env))
           (fn? wrap-fn))
      (let [wrapped (wrap-fn env (:sender env) (get-in node [:keypair :private-key]) nil wrap-opts)]
        (if (and (= :v2 (:wire-version wrapped)) (map? (:envelope wrapped)))
          {:ok? true :envelope (:envelope wrapped) :counter-k :env2-tx-count}
          (fail (schema/kget wrapped :error :reason) (:diagnose wrapped))))

      :else
      (fail :env2-unsupported-outbound-envelope nil))))

(defn classify-inbound-env2-event
  "Classifies an inbound envelope/result for W5 RX/rejection counting (`:v2`, `:rejected`, or `nil`)."
  [env]
  (when (map? env)
    (let [v (schema/kget env :v :wire-version :envelope-version)
          err (:error env)]
      (cond
        (or (true? (:env2-rejected? env))
            (and (keyword? err) (str/starts-with? (name err) "env2-")))
        :rejected

        (= 2 v)
        :v2

        :else nil))))

(defn decode-browser-wire-bounded
  "BIP-060 Wave 3A strict v2 bounded browser wire decoder:
   - Enforces strict v2 bounds (`default-bounded-decode-opts`, `:class :cas-chunk`,
     `:allow-backrefs? false`) in a single bounded pass.
   - Unconditionally rejects non-v2 wire frames fail-closed with `:env2-v1-wire-retired`
     and a Rule 5 `:fx/diagnose` map (zero silent drops)."
  ([raw-or-bytes] (decode-browser-wire-bounded raw-or-bytes nil))
  ([raw-or-bytes opts]
   (let [v1-retired {:ok? false
                     :error :env2-v1-wire-retired
                     :env2-kind :rejected
                     :diagnose {:fx/type :fx/diagnose
                                :type "diagnose"
                                :kind :browser-wire-decode-rejected
                                :reason "env2-v1-wire-retired"}}]
     (if (map? raw-or-bytes)
       (if (= 2 (get raw-or-bytes :v))
         {:ok? true
          :value raw-or-bytes
          :env2-kind :v2}
         v1-retired)
       (let [strict-merged (merge (dissoc opts :strict-v2?)
                                  (assoc fressian/default-bounded-decode-opts
                                         :class :cas-chunk
                                         :allow-backrefs? false))
             dr (fressian/decode-wire-bounded raw-or-bytes strict-merged)]
         (if-not (true? (:ok? dr))
           (let [err-kw (or (:error dr) :wire-decode-failed)]
             {:ok? false
              :error err-kw
              :env2-kind :rejected
              :diagnose {:fx/type :fx/diagnose
                         :type "diagnose"
                         :kind :browser-wire-decode-rejected
                         :reason (name err-kw)}})
           (let [v (:value dr)]
             (if (and (map? v) (= 2 (get v :v)))
               {:ok? true
                :value v
                :env2-kind :v2
                :stats (:stats dr)}
               v1-retired))))))))

;; =============================================================================
;; Wave 40: Pure Browser Backup/Storage-RPC Helpers, Peer Selection & Env2 Caps
;; (Extracted from `browser_main.cljs` to reduce monolith size & boost `.cljc`)
;; =============================================================================

(def ^:private storage-rpc-relay-peer-order ["ns1" "ns2" "ns3"])

(defn normalize-browser-env2-peer-key
  "Normalizes a relay URL or peer ID to the canonical peer capability key matching
   `light-node-shared/normalize-env2-peer-key`."
  [peer-id]
  (when (some? peer-id)
    (let [s (str/trim (if (keyword? peer-id) (name peer-id) (str peer-id)))
          no-slash (str/replace s #"/+$" "")]
      (when-not (str/blank? no-slash)
        (if-let [[_ scheme host rest-path] (re-matches #"(?i)^(https?)://([^/]+)(.*)$" no-slash)]
          (str (str/lower-case scheme) "://" (str/lower-case host) rest-path)
          no-slash)))))

(defn statusz-supports-env2-read?
  "Returns true iff parsed `/statusz` map explicitly advertises `env2_read == true`."
  [statusz]
  (when (map? statusz)
    (let [sf (schema/kget statusz :security_flags "security_flags" :security-flags "security-flags")]
      (boolean
       (and (map? sf)
            (or (true? (:env2_read sf))
                (true? (get sf "env2_read"))
                (true? (:envelope-v2-read? sf))))))))

(defn record-browser-peer-env2-cap-from-statusz
  "Pure Wave 40 D2 reducer: updates `[:light-state :env2-state :peer-caps peer-key]`
   when `/statusz` advertises `env2_read == true`. Leaves unknown/v1-only peers absent."
  [node peer-id statusz]
  (if-not (and (map? node) (statusz-supports-env2-read? statusz))
    node
    (if-let [nk (normalize-browser-env2-peer-key peer-id)]
      (assoc-in node [:light-state :env2-state :peer-caps nk] {:min-v 1 :max-v 2})
      node)))

(defn select-open-storage-rpc-peer
  "Pure Wave 40 D1 helper: chooses an open relay peer (`ns1..ns3`) for WebRTC-first
   Storage RPC, preferring the peer derived from `:relay-url` if open, else deterministic
   order `ns1 -> ns2 -> ns3`. Returns `nil` when `:relay-only?` is true or none are open."
  [open-peers opts]
  (when-not (boolean (schema/kget opts :relay-only? :relayOnly))
    (let [open-set (set (map #(if (keyword? %) (name %) (str %)) open-peers))
          pref (when-let [ru (schema/kget opts :relay-url :relay_url :relayUrl)]
                 (relay-url->peer-id ru))]
      (cond
        (and pref (contains? open-set pref) (some #{pref} storage-rpc-relay-peer-order))
        pref

        :else
        (some #(when (contains? open-set %) %) storage-rpc-relay-peer-order)))))

(defn browser-artifact-base-url
  "Normalizes a browser relay URL to its artifact/storage root origin."
  [relay-url]
  (-> (if (str/blank? (str (or relay-url "")))
        "https://bitecho.org"
        (str/trim (str relay-url)))
      (str/replace #"/relay/v1/?$" "")
      (str/replace #"/+$" "")))

(defn resolve-backup-endpoint
  "Extracts canonical `{:sub-id :relay-base}` for browser backup put/restore."
  [opts node]
  {:sub-id (or (schema/kget opts :subnet-id :subnet_id :subnetId) "bitecho.org/infra")
   :relay-base (browser-artifact-base-url (or (schema/kget opts :relay-url :relay_url :relayUrl) (:relay-url node)))})

(defn format-statusz-node-entry
  "Normalizes a raw CLJ/JS `query-statusz!` response map into a canonical CLI statusz entry."
  [peer rj]
  (let [ok? (true? (get rj "ok"))
        cause (get rj "fallback_cause")]
    (cond-> {:ok ok?
             :peer peer
             :transport (get rj "transport")
             :fallback (boolean (get rj "fallback"))}
      (some? cause) (assoc :fallback_cause cause)
      ok? (assoc :statusz rj)
      (not ok?) (assoc :error (or (get rj "error") "statusz-failed")))))

(defn effective-dev-subnet
  "Returns non-blank `subnet-id` or defaults to `bitecho.org/dev`."
  [subnet-id]
  (str (or (when (schema/non-blank-str? subnet-id) subnet-id)
           "bitecho.org/dev")))

(defn backup-list-match->pointer-map
  "Converts a matched `/artifact/v1/list` pointer entry map into canonical `:pointer/*` map."
  [matched sub-id]
  (let [cid (schema/kget matched "cid" :cid)]
    {:cid cid
     :pointer {:pointer/subnet (or (schema/kget matched "subnet" :subnet) sub-id)
               :pointer/path (schema/kget matched "path" :path)
               :pointer/authority (schema/kget matched "authority" :authority)
               :pointer/seq (long (or (schema/kget matched "seq" :seq) 1))
               :pointer/leader-term (long (or (schema/kget matched "leader_term" :leader_term) 1))
               :pointer/target cid
               :pointer/proof {:proof/type :self}
               :pointer/sig (schema/kget matched "sig" :sig)}}))

(defn storage-rpc-error->http-status
  "Wave 42 D1a (`Lumen 715 L1`): Canonical fail-closed HTTP status mapper for Storage RPC errors:
   preserves explicit `:status`, defaults `429` for `:rate-limited`, `401` for
   `:storage-rpc-async-sign-failed`, and `402` otherwise."
  [rpc-res]
  (let [eff-rpc-err (schema/kget rpc-res :rpc-error :error)]
    (or (:status rpc-res)
        (case eff-rpc-err
          :rate-limited 429
          :storage-rpc-async-sign-failed 401
          402))))

(defn format-backup-restore-payment-error
  "Builds canonical fail-closed wire payload for a `402`/rate-limit/async-sign-refused backup restore RPC."
  [rpc-res]
  (let [eff-rpc-err (schema/kget rpc-res :rpc-error :error)
        st-code (storage-rpc-error->http-status rpc-res)]
    {:status st-code
     :error-name (when eff-rpc-err (name eff-rpc-err))
     :wire (cond-> {"ok" false "error" "backup-blob-fetch-failed" "status" st-code}
             eff-rpc-err (assoc "rpc_error" (name eff-rpc-err)))}))

(defn format-backup-put-success
  "Builds canonical wire payload for a succeeded backup put."
  [next-seq packed transport]
  (cond-> {"ok" true
           "seq" next-seq
           "cid" (:cid packed)
           "path" (:path packed)}
    transport (assoc "transport" (name transport))))

(defn format-backup-restore-success
  "Builds canonical wire payload for a succeeded backup restore."
  [unpacked merged]
  {"ok" true
   "restored" true
   "seq" (:seq unpacked)
   "cid" (:cid unpacked)
   "path" (:path unpacked)
   "summary" (:summary merged)})

(defn build-legacy-backup-pointer-body
  "Builds canonical wire map for legacy HTTP `POST /artifact/v1/pointer` backup fallback."
  [ptr]
  {"subnet" (:pointer/subnet ptr)
   "path" (:pointer/path ptr)
   "authority" (:pointer/authority ptr)
   "seq" (:pointer/seq ptr)
   "leader_term" (:pointer/leader-term ptr)
   "target" (:pointer/target ptr)
   "proof" {"type" "self"}
   "sig" (:pointer/sig ptr)})

(def ^:private mcp-policy-set-fields
  [[:allowed-tools [:allowedTools :allowed-tools :allowed_tools]]
   [:allowed-origins [:allowedOrigins :allowed-origins :allowed_origins]]
   [:allowed-subnets [:allowedSubnets :allowed-subnets :allowed_subnets]]
   [:allowed-peers [:allowedPeers :allowed-peers :allowed_peers]]
   [:allowed-ops [:allowedOps :allowed-ops :allowed_ops]]])

(def ^:private mcp-policy-str-fields
  [[:app-origin [:appOrigin :app-origin :app_origin]]
   [:app-cid [:appCid :app-cid :app_cid]]
   [:capability-scope [:capabilityScope :capability-scope :capability_scope]]
   [:mount-nonce [:mountNonce :mount-nonce :mount_nonce]]])

(defn parse-mcp-bridge-policy
  "Pure data-driven MCP App Bridge policy normalizer (extracted from `browser_main.cljs`)."
  [m]
  (let [m (if (map? m) m {})
        pick (fn [ks] (some #(get m %) ks))
        mut-raw (pick [:mutationPolicy :mutation-policy :mutation_policy])
        base {:mutation-policy (if (#{"allow-with-confirm" :allow-with-confirm} mut-raw) :allow-with-confirm :deny)
              :allow-sandboxed-null-origin? (boolean (pick [:sandboxedNullOrigin :allowSandboxedNullOrigin :allow-sandboxed-null-origin?]))
              :allow-same-origin-sandbox? (boolean (pick [:allowSameOriginSandbox :allow-same-origin-sandbox?]))
              :allow-broadcast-channel-mutations? (boolean (pick [:allowBroadcastChannelMutations :allow-broadcast-channel-mutations?]))}
        with-sets (reduce (fn [acc [tk ks]]
                            (if-some [v (pick ks)] (assoc acc tk (set (map str v))) acc))
                          base mcp-policy-set-fields)
        with-strs (reduce (fn [acc [tk ks]]
                            (if-some [v (pick ks)] (assoc acc tk (str v)) acc))
                          with-sets mcp-policy-str-fields)
        bid (pick [:bridgeId :bridge-id])]
    (cond-> with-strs
      (contains? m :allowLoopback) (assoc :allow-loopback? (boolean (:allowLoopback m)))
      (contains? m :allow-loopback?) (assoc :allow-loopback? (boolean (:allow-loopback? m)))
      (contains? m :requireScopedBcReply) (assoc :require-scoped-bc-reply? (boolean (:requireScopedBcReply m)))
      (contains? m :require-scoped-bc-reply?) (assoc :require-scoped-bc-reply? (boolean (:require-scoped-bc-reply? m)))
      (or (contains? m :bridgeId) (contains? m :bridge-id))
      (assoc :bridge-id (some-> bid str str/trim not-empty)))))

(defn match-attributed-app-pointer
  "Pure host pointer resolver for attributed artifact apps (extracted from `browser_main.cljs`)."
  [parsed norm-cid all-ptrs cached verify-ptr-fn]
  (let [live-matches
        (when (:ok? parsed)
          (keep (fn [p]
                  (when (and (map? p)
                             (= (:path parsed) (:pointer/path p))
                             (= (str/lower-case (:authority parsed))
                                (str/lower-case (str (or (:pointer/authority p) ""))))
                             (true? (:ok? (verify-ptr-fn p))))
                    {:authority (:pointer/authority p)
                     :path (:pointer/path p)
                     :target-cid (str/lower-case (str (or (:pointer/target p) "")))
                     :sig-ok? true}))
                all-ptrs))
        live-exact (some #(when (= norm-cid (:target-cid %)) %) live-matches)]
    (cond
      live-exact live-exact
      (seq live-matches) nil
      :else cached)))

(defn format-app-grant-modal-body
  "Pure modal permission prompt text formatter (extracted from `browser_main.cljs`)."
  [{:keys [app-origin cid authority scope tool cmd op peer paid-summary]}]
  (let [paid? (= :paid-mutation scope)]
    (str "App Origin: " app-origin "\n"
         "Author: " authority "\n"
         "Verified CID: " cid "\n"
         "Scope: " (name scope) "\n"
         "Tool: " tool (when-not (str/blank? (str cmd)) (str " / " cmd))
         (when-not (str/blank? (str op)) (str " (" op ")"))
         (when-not (str/blank? (str peer)) (str "\nTarget Peer: " peer))
         (when (and paid? (map? paid-summary))
           (str "\nService ID: " (or (:service-id paid-summary) "unknown")
                "\nOp: " (or (:op paid-summary) op)
                "\nMax Price (ECH): " (or (:max-price-ech paid-summary) "unspecified")
                "\nSettlement Mode: " (or (:settlement-mode paid-summary) "unspecified")
                "\nRecipient Principal: "
                (or (:recipient-principal paid-summary)
                    (if (= "burn" (str (:settlement-mode paid-summary)))
                      "burn"
                      "UNSPECIFIED (INVALID)")))))))

(defn prepare-attributed-app-rpc
  "Pure request normalizer for attributed artifact-app BroadcastChannel RPCs."
  [raw-req safe-params tool-name cmd id-chk]
  (let [force-peek? (or (#{"bitecho_inbox" "bitecho_wait"} tool-name)
                        (and (= tool-name "bitecho_ctl")
                             (#{"inbox" "wait" "wait-event"} cmd)))
        base-req (if (some? (get raw-req "params"))
                   (assoc raw-req "params" safe-params)
                   raw-req)]
    (cond-> base-req
      force-peek? (assoc-in ["params" "arguments" "peek"] true)
      (and force-peek? (= tool-name "bitecho_ctl")) (assoc-in ["params" "arguments" "args" "peek"] true)
      (and (= tool-name "bitecho_ctl") (= cmd "rpc"))
      (-> (assoc-in ["params" "arguments" "args" "app_origin"] (:app-origin id-chk))
          (assoc-in ["params" "arguments" "args" "app_cid"] (:cid id-chk))))))

(def ^:private browser-storage-rpc-env2-snapshot-keys
  [:env2-state
   :envelope-v2-read?
   :envelope-v2-emit?
   :envelope-v2-pin-enforce?
   :envelope-v2-explicit-cli-keys
   :config-pointer-env2-override])

(defn resolve-browser-principal-summary
  "Gate G-A (`Axiom 3262`): Derives effective browser `principal-id`, `sig-alg`, and
   `hybrid-broadcast-pqc?` from `[:light-state]` falling back to verified in-memory
   `:live-mldsa65` credentials (`principal/derive-principal-id :mldsa65 ...` / `\"mldsa65\"`)
   so `security_flags.principal_id` and `security_flags.sig_alg` never report `null` while
   actively signing `:v 2` frames with ML-DSA-65. Fails closed if `:live-mldsa65` diverges
   from rotated `[:light-state :principal-id]`."
  ([node] (resolve-browser-principal-summary node nil))
  ([node pubkey-hex]
   (let [light-st (when (map? node) (:light-state node))
         ls-pid (when (schema/non-blank-str? (:principal-id light-st))
                  (str/trim (:principal-id light-st)))
         ls-alg (let [a (:sig-alg light-st)]
                  (cond
                    (keyword? a) (name a)
                    (schema/non-blank-str? a) (str/trim a)
                    :else nil))
         eff-pk (or pubkey-hex
                    (:pubkey light-st)
                    (when-let [pk (get-in node [:keypair :public-key])]
                      (try (str/lower-case (basalt/bytes->hex pk))
                           (catch #?(:clj Throwable :cljs :default) _ nil))))
         live (when (map? node) (:live-mldsa65 node))
         chk (when (map? live)
               (verify-live-mldsa65-principal-binding ls-pid live eff-pk))
         live-ok? (true? (:ok? chk))
         live-pid (when live-ok?
                    (or (when (schema/non-blank-str? (:principal-id chk)) (:principal-id chk))
                        (when (schema/non-blank-str? (:principal-id live)) (:principal-id live))
                        (when-let [pk (schema/kget live :mldsa65-pk-hex :public-key)]
                          (let [d (try (principal/derive-principal-id :mldsa65 pk)
                                       (catch #?(:clj Throwable :cljs :default) _ nil))]
                            (when (:ok? d) (:principal-id d))))))
         eff-pid (or ls-pid live-pid)
         eff-alg (or ls-alg (when live-pid "mldsa65"))]
     {:principal-id eff-pid
      :sig-alg eff-alg
      :hybrid-broadcast-pqc? live-ok?})))

(defn best-known-browser-epoch
  "Pure helper extracting the highest known non-negative consensus epoch from browser node/light-state.
   Returns 0 while `:epoch-sync-pending?` is true (`L-V2`)."
  [node-snap]
  (if (and (map? node-snap) (:epoch-sync-pending? node-snap))
    0
    (let [ls (when (map? (:light-state node-snap)) (:light-state node-snap))]
      (long (reduce max 0
                    (keep #(when (integer? %) (long %))
                          [(:epoch ls) (:finalized-epoch ls)
                           (get-in ls [:account :finalized-epoch])
                           (get-in ls [:latest-checkpoint :epoch])
                           (:epoch node-snap) (:finalized-epoch node-snap)]))))))

(defn merge-browser-storage-voucher-dacs
  "Pure helper merging newly provisioned `{dac-id dac}` into `:spend-dacs` while evicting
   any stale self-signed `vdac-browser-storage-*` entry whose `:holder` disagrees with `eff-holder`."
  [dacs entry eff-holder]
  (let [base (if (map? dacs) dacs {})
        kept (if (and (schema/non-blank-str? eff-holder) (seq entry))
               (into {}
                     (remove (fn [[k v]]
                               (and (str/starts-with? (str k) "vdac-browser-storage-")
                                    (not (contains? entry k))
                                    (map? v)
                                    (schema/non-blank-str? (:holder v))
                                    (not (principal/principal-equal? eff-holder (:holder v))))))
                     base)
               base)]
    (merge kept entry)))

(defn build-browser-storage-rpc-opts
  "Gate G-A (`Axiom 3262`): Enriches browser Storage-RPC `base-opts` with hydrated
   `:mldsa65-signer` + effective `:envelope-v2-*` policy and preserves Envelope v2
   policy/state keys on `:state-snapshot` so `:blob-get-chunk`, `:blob-put-chunk`,
   `:pointer-put`, and chunk manifest reassembly emit signed `:v 2` frames."
  [node base-opts]
  (let [base (if (map? base-opts) base-opts {})
        policy (resolve-browser-env2-policy node)
        env2-opts (build-browser-env2-opts node base)
        light-st (when (map? node) (:light-state node))
        env2-snap (when (map? light-st)
                    (select-keys light-st browser-storage-rpc-env2-snapshot-keys))
        existing-snap (:state-snapshot base)
        merged-snap (cond
                      (and (map? existing-snap) (seq env2-snap))
                      (merge env2-snap existing-snap)
                      (map? existing-snap) existing-snap
                      (seq env2-snap) env2-snap
                      :else nil)
        eff-signer0 (or (schema/kget base :mldsa65-signer :signer) (:mldsa65-signer env2-opts))
        eff-pk-sig (or (:mldsa65-pk-sig base)
                       (when (map? eff-signer0) (:mldsa65-pk-sig eff-signer0))
                       (when (map? node) (get-in node [:live-mldsa65 :mldsa65-pk-sig])))
        eff-signer (if (and (map? eff-signer0) (schema/non-blank-str? eff-pk-sig))
                     (assoc eff-signer0 :mldsa65-pk-sig (str/lower-case (str/trim eff-pk-sig)))
                     eff-signer0)]
    (cond-> (merge {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-enforce? true}
                   (into {} (keep #(when (contains? policy %) [% (boolean (get policy %))])
                                  [:envelope-v2-read? :envelope-v2-pin-enforce?]))
                   env2-opts
                   base)
      eff-signer (assoc :mldsa65-signer eff-signer)
      (some? merged-snap) (assoc :state-snapshot merged-snap))))

(defn assemble-browser-status
  "Pure canonical browser `getStatus()` status map assembler (extracted from `browser_main.cljs`)."
  [node {:keys [now-ms open-channels pubkey-hex keystore-security-tier hardware-locked?
                default-petnames cache-storage format-recent-events-fn format-peers-fn redact-fn]}]
  (let [conn (:conn node)
        diag (:diagnostics conn)
        mesh-conns (:mesh-conns node)
        has-mesh-peers? (pos? (count (:peers mesh-conns)))
        mesh-summary (when has-mesh-peers? (summarize-mesh-diagnostics mesh-conns))
        light-st (:light-state node)
        connected-nodes (if has-mesh-peers?
                          (if (seq open-channels)
                            (filterv (set (or (:open-peers mesh-summary) [])) open-channels)
                            (or (:open-peers mesh-summary) []))
                          (vec (or open-channels [])))
        user-disconnected? (true? (:user-disconnected? node))
        relay-fallback-active? (and (empty? connected-nodes)
                                    (not user-disconnected?)
                                    (boolean (or (:relay-fallback-active? node)
                                                 (some? (:relay-poll-timer node)))))
        core-diags (or (:diagnostics light-st) {})
        closed-nodes (or (:closed-peers mesh-summary) [])
        dialing-nodes (or (:dialing-peers mesh-summary) [])
        degraded? (and (not user-disconnected?) (boolean (:degraded? mesh-summary)))
        tr-str (select-effective-browser-transport
                {:open-peer-count (count connected-nodes)
                 :relay-fallback-active? relay-fallback-active?
                 :conn-transport (:transport conn)
                 :relay-url (:relay-url node)
                 :user-disconnected? user-disconnected?})
        src (if has-mesh-peers? mesh-summary diag)
        g0 #(or (get src %) 0)
        eff-gen (schema/long0 (if has-mesh-peers? (:generation mesh-summary) (:generation conn)))
        eff-last-err (:last-error src)
        eff-dropped (g0 :dropped)
        eff-stale (g0 :ignored-stale)
        eff-recent (if (fn? format-recent-events-fn) (format-recent-events-fn (:recent-events src)) [])
        eff-peers (if (and has-mesh-peers? (fn? format-peers-fn)) (format-peers-fn (:peers mesh-summary)) {})
        projected (project-light-state-liveness
                   light-st
                   {:mesh-open-peers (count connected-nodes)
                    :relay-fallback-active? relay-fallback-active?
                    :connection-error eff-last-err})
        env2-policy (resolve-browser-env2-policy node)
        env2-counters (build-browser-env2-counters light-st)
        principal-summary (resolve-browser-principal-summary node pubkey-hex)
        sec-flags-echo (flags/build-security-flags-echo
                        (merge (select-keys light-st [:trusted-dac-anchors :trusted-dac-anchors-provenance
                                                      :trusted-deploy-authorities :pin-version :auto-update-pointer])
                               (select-keys principal-summary [:principal-id :sig-alg])
                               {:subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                                :subnet-id-overridden? (boolean (:subnet-id-overridden? light-st false))
                                :keystore-security-tier keystore-security-tier
                                :envelope-v2-read? (boolean (get env2-policy :envelope-v2-read? true))
                                :envelope-v2-emit? true
                                :envelope-v2-pin-enforce? (boolean (get env2-policy :envelope-v2-pin-enforce? true))}))
        st-for-render (assoc (or light-st {})
                             :pubkey pubkey-hex
                             :subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                             :petnames (or (:petnames node) (:petnames light-st) default-petnames))
        runtime-ctx {:runtime :browser
                     :now-ms now-ms
                     :version config/version
                     :conn conn
                     :user-disconnected? user-disconnected?
                     :connected? (if user-disconnected? false (boolean (:connected? projected)))
                     :transport-healthy? (if user-disconnected? false (boolean (:transport-healthy? projected)))
                     :mesh-summary {:user-disconnected? user-disconnected?
                                    :phase (if has-mesh-peers? (:phase mesh-summary) (:phase conn))
                                    :generation eff-gen
                                    :last-error eff-last-err
                                    :dropped eff-dropped
                                    :ignored-stale eff-stale
                                    :open-peers connected-nodes
                                    :dialing-peers dialing-nodes
                                    :closed-peers closed-nodes
                                    :relay-fallback-active? (boolean (:relay-fallback-active? projected))
                                    :degraded? degraded?}
                     :sync-state (:auto-sync node)
                     :lock-state (:instance-lock node)
                     :security-flags sec-flags-echo
                     :storage (or cache-storage
                                  (merge (cache/cache-storage-summary @*browser-cache-index*)
                                         {:cache-budget-bytes cache/default-browser-max-cache-bytes}))}
        canonical (status-core/render-status st-for-render runtime-ctx)
        canon-diags (get canonical "diagnostics")
        merged-diags (merge
                      core-diags
                      canon-diags
                      env2-counters
                      {"lastError" eff-last-err
                       "ignoredStale" eff-stale
                       "unsupportedFormatDropped" (g0 :unsupported-format-dropped)
                       "backgroundThrottledEvents" (g0 :background-throttled-events)
                       "iceDisconnects" (g0 :ice-disconnects)
                       "iceReconnects" (g0 :ice-reconnects)
                       "closeCount" (g0 :close-count)
                       "dialFailures" (g0 :dial-failures)
                       "eventListenerErrors" (schema/long0 (:event-listener-errors diag))
                       "cidMismatch" (schema/long0 (:cid-mismatch diag))
                       "lastIceState" (:last-ice-state src)
                       "lastConnectionState" (:last-connection-state src)
                       "totalPeers" (schema/long0 (:total-peers mesh-summary))
                       "openPeers" connected-nodes
                       "dialingPeers" dialing-nodes
                       "closedPeers" closed-nodes
                       "degraded" degraded?
                       "peers" eff-peers
                       "recentEvents" eff-recent})
        redact (or redact-fn identity)
        canonical-with-diags (assoc canonical
                                    "diagnostics" merged-diags
                                    "sessions" (redact (or (:sessions light-st) {})))
        browser-extras {"peerId" (:peer-id node)
                        "address" (when pubkey-hex (bech32m/pubkey->bech32m pubkey-hex "ech"))
                        "principal_id" (:principal-id principal-summary)
                        "sig_alg" (or (:sig-alg principal-summary) "ed25519")
                        "hybrid_broadcast_pqc" (boolean (:hybrid-broadcast-pqc? principal-summary))
                        "envelope_v2" env2-counters
                        "hardwareLocked" (boolean hardware-locked?)
                        "transport" tr-str
                        "visibilityState" (or (:visibility-state mesh-summary) (:visibility-state conn) "visible")
                        "burnedEch" (or (:burned-ech node) 0)
                        "pendingOffers" (redact (or (:pending-offers light-st) {}))
                        "broadcastInbox" (redact (or (:broadcast-inbox light-st) []))
                        "chatHistory" (or (:chat-history node) [])}]
    (status-core/project-browser-status canonical-with-diags browser-extras)))

(defn format-http-fallback-error
  "Vector 2028: Formats a non-OK raw HTTP artifact fallback error preserving any parsed JSON
   `\"error\"` string alongside `\"http-<status>\"` instead of collapsing to bare `\"http-402\"`."
  [status body-text]
  (let [base (str "http-" status)
        err-tok (when (schema/non-blank-str? body-text)
                  (let [m (re-find #"\"error\"\s*:\s*\"([^\"\\]+)\"" body-text)]
                    (when (and (vector? m) (schema/non-blank-str? (second m)))
                      (str/trim (second m)))))]
    (if err-tok
      (str base ":" err-tok)
      base)))

;; =============================================================================
;; G-D2: Pure Inbound Wire Projection, Keybox Planning, Chain-State/Statusz,
;;       Chunked Artifact v1.1 & Backup Validation Helpers
;; =============================================================================

(defn resolve-petname-for-pubkey
  "CLJS-safe (`sorted-map`-safe) reverse petname lookup matching `sender-hex`."
  [petnames sender-hex]
  (when (and (map? petnames) (some? sender-hex))
    (some (fn [[k v]]
            (when (= v sender-hex)
              (if (keyword? k) (name k) (str k))))
          petnames)))

(defn resolve-keybox-artifact-base-url
  "Pure resolver for the artifact base URL used by browser `:http/fetch-keybox-bundle` effects."
  [snap loc-origin artifact-base-fn]
  (let [raw-rurl (some #(when (and (some? %) (not (str/blank? (str %)))) %)
                       [(:relay-url snap)
                        (get-in snap [:light-state :relay-url])
                        (first (:relay-urls snap))
                        (first (get-in snap [:light-state :relay-urls]))
                        loc-origin])]
    (artifact-base-fn raw-rurl)))

(defn verify-keybox-pointer-payload
  "Pure verifier for decoded keybox pointer response map."
  [parsed sub path]
  (let [raw-ptr (when (map? parsed) (or (:pointer parsed) parsed))
        v (when raw-ptr (core-infra/verify-fetched-artifact-pointer raw-ptr sub path))]
    (if (:ok? v)
      (let [cid (:pointer/target (:pointer v))]
        {:ok? true
         :cid cid
         :blob-path (str "/artifact/v1/blob/" cid)})
      {:ok? false :error :keybox-bundle-pointer-failed})))

(defn build-broadcast-received-event
  "Unified pure builder for `broadcast-received` browser events across keybox replay and live wire."
  [m fallback-sub now-ms]
  (let [fp (schema/kget m "from_petname" "from-petname" :from-petname :from_petname)
        mid (schema/kget m "msg_id" "msg-id" :msg-id :msg_id)
        bseq (schema/kget m "broadcast_seq" "broadcast-seq")
        ep (schema/kget m "epoch" :epoch)
        kep (schema/kget m "key_epoch" "key-epoch" :key-epoch :key_epoch)
        sid (schema/kget m "suite_id" "suite-id" :suite-id :suite_id)
        sess-id (schema/kget m :session-id :session_id)]
    (cond-> {:type "broadcast-received"
             :from (schema/kget m "from" :sender :from :peer-id)
             :seq (schema/kget m "seq" "broadcast_seq" :seq)
             :text (schema/kget m "text" :text :message)
             :subnet-id (or (schema/kget m "subnet_id" "subnet-id" :subnet-id :subnet_id :subnet) fallback-sub)
             :encrypted (true? (schema/kget m "encrypted" "encrypted?" :encrypted :encrypted?))
             :timestamp-ms (or (schema/kget m "timestamp_ms" :timestamp-ms :timestamp_ms) now-ms)}
      sess-id (assoc :session-id sess-id)
      fp (assoc :from-petname fp)
      mid (assoc :msg-id mid)
      bseq (assoc :broadcast-seq bseq)
      (some? ep) (assoc :epoch ep)
      kep (assoc :key-epoch kep)
      sid (assoc :suite-id sid))))

(defn project-keybox-commit-outcome
  "Pure projection of `hub-dispatch/commit-keybox-bundle-fetch-outcome` onto a browser node map,
   returning `{:node next-node :commit-result c :browser-events [...] :diagnose-event diag-or-nil}`."
  [curr eff outcome sub iso-ts now-ms default-petnames]
  (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome
           (:light-state curr) eff (assoc (or outcome {}) :now-ms (or (:now-ms outcome) now-ms)))
        replayed-bcasts (filterv #(= "broadcast-received" (get % "event")) (:stdout-events c))
        pnames (or (:petnames curr) (get-in curr [:light-state :petnames]) default-petnames)
        base-hist (vec (or (:chat-history curr) []))
        next-hist (if (seq replayed-bcasts)
                    (let [seen-msg-ids (into #{} (keep :msgId base-hist))]
                      (reduce
                       (fn [acc ev]
                         (let [sender-hex (get ev "from")
                               m-seq (schema/kget ev "seq" "broadcast_seq")
                               msg-id (schema/kget ev "msg_id" "msg-id")
                               ev-sub (or (schema/kget ev "subnet_id" "subnet-id") sub)
                               pname (resolve-petname-for-pubkey pnames sender-hex)
                               entry (cond-> {:timestamp iso-ts :direction :incoming
                                              :peer (or (schema/kget ev "from_petname" "from-petname") pname sender-hex "peer")
                                              :text (or (get ev "text") "") :status :received
                                              :encrypted (true? (get ev "encrypted"))}
                                       ev-sub (assoc :subnetId ev-sub)
                                       msg-id (assoc :msgId msg-id)
                                       (some? m-seq) (assoc :seq m-seq))]
                           (if (and msg-id (contains? seen-msg-ids msg-id)) acc (conj acc entry))))
                       base-hist replayed-bcasts))
                    base-hist)
        diag-event (when (or (false? (:ok? c)) (:error c) (false? (:ok? outcome)))
                     (let [err-k (or (:error c) (:error outcome) :keybox-bundle-fetch-failed)]
                       {:kind (if (keyword? err-k) err-k :keybox-bundle-fetch-failed)
                        :reason (if (keyword? err-k) (name err-k) (str err-k))
                        :subnet-id sub}))]
    {:node (-> curr (assoc :light-state (:state c) :chat-history next-hist))
     :commit-result c
     :browser-events (mapv #(build-broadcast-received-event % sub now-ms) replayed-bcasts)
     :diagnose-event diag-event}))

(defn record-inbound-wire-decode-failure
  "Pure reducer updating browser node env2 rejection counters after a bounded wire decode failure."
  [node decode-res]
  (let [n1 (bump-browser-env2-counter node :env2-rejected-count)
        detail-k (env2-rejection-detail-counter (:error decode-res))]
    (if detail-k
      (bump-browser-env2-counter n1 detail-k)
      n1)))

(defn project-inbound-wire-chat-history
  "Pure chat-history projection appending newly received direct and broadcast messages
   with `[sessionId seq]` deduplication and petname resolution."
  [hist new-msgs petnames iso-ts]
  (let [base-hist (vec (or hist []))
        seen-keys (into #{}
                        (keep #(when (and (= (:direction %) :incoming) (:sessionId %) (:seq %))
                                 [(:sessionId %) (:seq %)]))
                        base-hist)]
    (reduce
     (fn [acc m]
       (let [sid (schema/kget m :session-id :session_id)
             m-seq (:seq m)
             sender-hex (schema/kget m :sender :from :peer-id)
             pname (resolve-petname-for-pubkey petnames sender-hex)
             m-encrypted? (true? (schema/kget m :encrypted :encrypted? "encrypted" "encrypted?"))
             m-key-epoch (schema/kget m :key-epoch :key_epoch "key_epoch" "key-epoch")
             m-suite-id (schema/kget m :suite-id :suite_id "suite_id" "suite-id")
             entry (cond-> {:timestamp iso-ts :direction :incoming
                            :peer (or (schema/kget m :from_petname :from-petname) pname sender-hex "peer")
                            :text (or (schema/kget m :text :message) (str m)) :status :received}
                     sid (assoc :sessionId sid)
                     (some? m-seq) (assoc :seq m-seq)
                     m-encrypted? (assoc :encrypted true)
                     (some? m-key-epoch) (assoc :keyEpoch m-key-epoch)
                     m-suite-id (assoc :suiteId m-suite-id))]
         (if (and sid (some? m-seq) (contains? seen-keys [sid m-seq])) acc (conj acc entry))))
     base-hist new-msgs)))

(defn project-inbound-wire-events
  "Pure projector computing all browser UI/event-stream notifications, newly arrived
   pending offers, and inbound `sci-eval` peer-RPC requests from an inbound wire step."
  [{:keys [prev-st new-st events stdout-events now-ms]}]
  (let [ev-list (or events stdout-events)
        prev-offers (or (:pending-offers prev-st) {})
        curr-offers (or (:pending-offers new-st) {})
        prev-sessions (or (:sessions prev-st) {})
        curr-sessions (or (:sessions new-st) {})
        prev-inbox (vec (get-in prev-st [:inbox] []))
        curr-inbox (vec (get-in new-st [:inbox] []))
        prev-bcasts (vec (get-in prev-st [:broadcast-inbox] []))
        curr-bcasts (vec (get-in new-st [:broadcast-inbox] []))
        new-direct-msgs (subvec curr-inbox (min (count prev-inbox) (count curr-inbox)))
        new-bcast-msgs (subvec curr-bcasts (min (count prev-bcasts) (count curr-bcasts)))
        new-offers (vec (for [[sid offer] curr-offers :when (not (contains? prev-offers sid))] [sid offer]))
        offer-events (mapv (fn [[sid offer]]
                             {:type "offer-received" :session-id sid :from (:caller offer)
                              :price (or (:price offer) 10) :burn (or (:burn offer) 100)
                              :epoch (or (:epoch offer) 0) :timestamp-ms now-ms})
                           new-offers)
        session-events (vec (for [[sid sess] curr-sessions
                                  :when (not= (:state (get prev-sessions sid)) (:state sess))]
                              {:type "session-updated" :session-id sid :from (:peer sess)
                               :phase (:state sess) :text (str "session-" (or (:state sess) "updated"))
                               :timestamp-ms now-ms}))
        direct-events (mapv (fn [m]
                              {:type "message-received"
                               :session-id (schema/kget m :session-id :session_id)
                               :subnet-id (schema/kget m :subnet-id :subnet_id)
                               :from (schema/kget m :sender :from :peer-id)
                               :from-petname (schema/kget m :from-petname :from_petname)
                               :seq (:seq m)
                               :text (schema/kget m :text :message)
                               :timestamp-ms (or (schema/kget m :timestamp-ms :timestamp_ms) now-ms)})
                            new-direct-msgs)
        bcast-events (mapv #(build-broadcast-received-event % nil now-ms) new-bcast-msgs)
        stdout-ui-events (vec (keep #(normalize-wire-stdout-browser-event % now-ms) ev-list))
        sci-eval-reqs (filterv #(and (= "peer-rpc-exec-request" (get % "event"))
                                     (= "sci-eval" (get % "op")))
                               ev-list)]
    {:new-msgs (into new-direct-msgs new-bcast-msgs)
     :new-offers new-offers
     :pre-routing-events (into offer-events session-events)
     :post-routing-events (into (into direct-events bcast-events) stdout-ui-events)
     :sci-eval-requests sci-eval-reqs}))

(defn verify-and-apply-chain-state-response
  "Pure 2f+1 chain-state quorum verifier and light-state applier for `fetch-relay-chain-state!`."
  [{:keys [node pk nonce resp transport-kw default-bootstrap opts-map]}]
  (let [raw-snaps (or (:snapshots resp) [])
        signed-snaps (filterv #(or (:signature %) (:sig %)) raw-snaps)]
    (if (and (map? node) (seq signed-snaps))
      (let [light-st0 (or (:light-state node) {})
            bootstrap (or (:bootstrap light-st0) default-bootstrap)
            snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (:finalized_epoch %) 0)) signed-snaps))
            light-st (assoc light-st0 :bootstrap bootstrap)
            trusted (hub-sync/trusted-validators-for-epoch light-st snap-ep)
            verify-opts {:expected-pubkey pk
                         :expected-nonce nonce
                         :trusted-validators trusted
                         :min-network-generation (:network-generation light-st)
                         :min-finalized-epoch (schema/long0 (:min-finalized-epoch opts-map))}
            q-res (hub-sync/verify-chain-state-quorum signed-snaps verify-opts)]
        (if (:ok? q-res)
          (let [snap (:snapshot q-res)
                fin-ep (schema/long0 (:finalized-epoch snap))
                next-st (-> (hub-sync/apply-verified-chain-state-snapshot light-st0 snap)
                            (assoc :epoch fin-ep :epoch-initialized? true))]
            {:updated? true
             :light-state next-st
             :result (assoc resp :ok true :transport transport-kw :quorum-verified true :quorum-result q-res)})
          {:updated? false
           :result {:ok false :transport transport-kw :error (:error q-res)}}))
      {:updated? false
       :result (if (seq signed-snaps)
                 (assoc resp :transport transport-kw)
                 (if (map? node)
                   {:ok false :transport transport-kw :error "no-verified-relay-snapshots"}
                   (assoc resp :transport transport-kw)))})))

(defn resolve-statusz-base-url
  "Pure resolver mapping a relay URL or peer ID to its canonical HTTPS `/statusz` base URL."
  [relay-url-or-peer target-peer]
  (cond
    (and (string? relay-url-or-peer) (str/starts-with? relay-url-or-peer "http"))
    (relay/normalize-relay-base-url relay-url-or-peer)

    (some? target-peer)
    (str "https://" target-peer ".bitecho.org")

    :else "https://ns1.bitecho.org"))

(defn parse-chunked-artifact-opts
  "Pure parser & validator for `get-chunked-artifact-v11` manifest CID and options."
  [manifest-cid opts-clj default-mirrors]
  (let [raw-cid (str/lower-case (str/trim (str (or manifest-cid ""))))
        mirrors (vec (or (schema/kget opts-clj :relay-urls "relayUrls" "relay_urls" :mirrors "mirrors" :base-urls "baseUrls") default-mirrors))
        concurrency (long (or (schema/kget opts-clj :concurrency "concurrency") chunk-const/default-fetch-concurrency))
        max-bytes (schema/kget opts-clj :max-bytes "maxBytes")
        pre-manifest (schema/kget opts-clj :manifest "manifest")
        envelope (schema/kget opts-clj :envelope "envelope")]
    {:raw-cid raw-cid
     :valid-cid? (boolean (re-matches #"^[0-9a-f]{64}$" raw-cid))
     :mirrors mirrors
     :concurrency concurrency
     :max-bytes max-bytes
     :pre-manifest pre-manifest
     :envelope envelope}))

(defn validate-chunked-artifact-manifest
  "Pure validation & fetch-state initializer for `get-chunked-artifact-v11`:
   validates manifest schema/caps, CID equality, optional detached owner envelope,
   and initializes the `chunk-fetch` state machine."
  [{:keys [raw-cid manifest max-bytes envelope-clj mirrors concurrency has-fetch?]}]
  (let [val-res (chunk-const/validate-manifest manifest (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))
        env-res (when (and (:ok? val-res) (some? envelope-clj))
                  (chunk-const/verify-detached-owner-envelope (:manifest val-res) envelope-clj))]
    (cond
      (not (:ok? val-res))
      {:ok? false :error (name (:error val-res)) :diagnostics (vec (:effects val-res))}

      (not= raw-cid (:manifest-cid val-res))
      {:ok? false
       :error "manifest-cid-mismatch"
       :extra {"actualCid" (:manifest-cid val-res)}
       :diagnostics [{:fx/type :fx/diagnose
                      :kind :manifest-cid-mismatch
                      :expected raw-cid
                      :actual (:manifest-cid val-res)}]}

      (and (some? env-res) (not (:ok? env-res)))
      {:ok? false :error (name (:error env-res)) :diagnostics (vec (:effects env-res))}

      (not has-fetch?)
      {:ok? false :error "fetch-unavailable" :diagnostics []}

      :else
      (let [init-res (chunk-fetch/init-fetch-state {:manifest (:manifest val-res)
                                                    :mirrors mirrors
                                                    :concurrency concurrency
                                                    :max-bytes max-bytes})]
        (if-not (:ok? init-res)
          {:ok? false :error (name (:error init-res)) :diagnostics []}
          {:ok? true :init-res init-res :diagnostics []})))))

(defn format-chunked-artifact-emit-result
  "Pure formatter mapping `:chunked-artifact-complete` or `:chunked-artifact-failed`
   effects into their canonical browser result map."
  [eff st pool assembled-bytes]
  (case (:event eff)
    :chunked-artifact-complete
    {"ok" true
     "manifestCid" (:manifest-cid st)
     "totalSha256" (:total-sha256 st)
     "totalBytes" (:total-bytes st)
     "bytes" assembled-bytes
     "diagnostics" (:diagnostics st)
     "relayPoolDiagnostics" (:diagnostics pool)}

    :chunked-artifact-failed
    {"ok" false
     "error" (name (or (:reason eff) :chunked-artifact-failed))
     "manifestCid" (:manifest-cid st)
     "diagnostics" (:diagnostics st)
     "relayPoolDiagnostics" (:diagnostics pool)}

    nil))

(defn validate-backup-blob-sig
  "Pure validator for legacy browser backup blob-auth signature outcomes."
  [blob-sig]
  (if (or (nil? blob-sig)
          (and (map? blob-sig) (false? (:ok? blob-sig)))
          (not (fressian/bytes? blob-sig)))
    (let [err-kw (or (when (and (map? blob-sig) (keyword? (:error blob-sig))) (:error blob-sig))
                     :storage-publish-failed)]
      {:ok? false :error-kw err-kw})
    {:ok? true :sig blob-sig}))

(defn build-backup-blob-upload-headers
  "Pure builder for signed v2 backup `POST /artifact/v1/blob` HTTP headers."
  [blob own-pk blob-ep _blob-ts blob-sig]
  (let [auth-hdrs (if blob-ep
                    (core-infra/format-http-blob-auth-v2-headers own-pk blob-ep blob-sig)
                    {})]
    (merge {"Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian")
            "X-Bitecho-Blob-Cid" (:blob/cid blob)}
           auth-hdrs)))

(defn format-backup-put-payment-error
  "Pure formatter for fail-closed browser backup PUT Storage-RPC payment/enforce errors."
  [rpc-res status]
  (let [stage (or (:stage rpc-res) :storage-rpc)
        eff-rpc-err (schema/kget rpc-res :rpc-error :error)
        err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})]
    {:diag-detail {:stage stage :status status :error (when eff-rpc-err (name eff-rpc-err))}
     :wire (cond-> (errors/canonical-error->wire err)
             eff-rpc-err (assoc "rpc_error" (name eff-rpc-err)))}))

(defn plan-backup-restore-request
  "Pure planner for `browser-backup-restore-v1` deciding between `:inline`,
   `:hardware-unlock-required`, and `:remote` restore flows."
  [node opts own-pk]
  (let [blob (:blob opts)
        ptr (:pointer opts)]
    (cond
      (and (map? blob) (map? ptr))
      {:mode :inline :blob blob :pointer ptr}

      (str/blank? (str own-pk))
      {:mode :hardware-unlock-required
       :wire (errors/canonical-error->wire (errors/canonical-error :hardware-unlock-required {:stage "backup-restore"}))}

      :else
      (let [slot (or (:slot opts) backup/default-backup-slot)
            path (backup/backup-pointer-path own-pk slot)
            {:keys [sub-id relay-base]} (resolve-backup-endpoint opts node)]
        {:mode :remote
         :slot slot
         :path path
         :sub-id sub-id
         :relay-base relay-base}))))

(def trusted-artifact-origins
  "Canonical trusted Bitecho artifact origins permitted for browser remote read-through."
  #{"https://bitecho.org"
    "https://ns1.bitecho.org"
    "https://ns2.bitecho.org"
    "https://ns3.bitecho.org"})

(defn resolve-artifact-rpc-context
  "Pure resolver extracting Storage-RPC credentials, base URL, and preference flag for raw blob fetches."
  [node-snap opts-clj plan]
  (let [urls (:urls plan)
        expected-cid (:cid plan)
        id-map (or (schema/kget opts-clj :storage-rpc-identity) (:identity node-snap))
        rpc-pk (or (schema/kget id-map :pubkey-hex :pubkey) (get-in node-snap [:light-state :pubkey]) (when-let [pub-bytes (get-in node-snap [:keypair :public-key])]
                                                                                                        (try (fressian/bytes->hex pub-bytes) (catch #?(:clj Exception :cljs :default) _ nil))))
        rpc-sk (or (:privkey-bytes id-map) (get-in node-snap [:keypair :private-key]))
        rpc-base (or (schema/kget opts-clj :relay-url "relayUrl" :base-url "baseUrl")
                     (:relay-url node-snap)
                     (when-let [u (first urls)]
                       (second (re-matches #"^(https?://[^/]+).*$" (str u)))))
        safe-false? (fn [k] (false? (try (when (map? opts-clj) (get opts-clj k))
                                         (catch #?(:clj ClassCastException :cljs :default) _ nil))))]
    {:rpc-pk rpc-pk
     :rpc-sk rpc-sk
     :rpc-base rpc-base
     :prefer-rpc? (boolean (and (not (safe-false? :prefer-storage-rpc?))
                                (not (safe-false? "preferStorageRpc"))
                                (schema/non-blank-str? expected-cid)
                                (schema/non-blank-str? rpc-pk)
                                (some? rpc-sk)
                                (schema/non-blank-str? rpc-base)))}))

(defn plan-remote-artifact-fallback
  "Pure planner for browser `fetch-remote-artifact-fallback!`: validates explicit base URL,
   resolves candidate origins, and classifies `:conflict`, `:untrusted-base`, `:by-cid`,
   `:by-pointer`, or `:noop`."
  [node-snap cmd-map self-origin]
  (let [cid (some-> (schema/kget cmd-map "cid" :cid) str str/trim not-empty)
        raw-path (some-> (schema/kget cmd-map "path" :path) str str/trim not-empty)
        clean-path (when raw-path (str/replace raw-path #"^/+" ""))
        sub (str (or (schema/kget cmd-map "subnet_id" "subnet-id" :subnet-id)
                     (get-in node-snap [:light-state :subnet-id])
                     "bitecho.org/dev"))
        explicit-base (some-> (schema/kget cmd-map "base_url" "baseUrl") str str/trim not-empty)
        raw-base (or explicit-base (schema/kget cmd-map "relay_url") (:relay-url node-snap))
        primary-base (when (and raw-base (not (str/blank? (str raw-base))))
                       (-> (str raw-base) (str/replace #"/relay/v1/?$" "") (str/replace #"/+$" "")))
        origin-ok? #(mcp-bridge/allowed-artifact-base-url? % {:self-origin self-origin :allowed-origins trusted-artifact-origins})
        bases (vec (distinct (remove nil? [(when (and primary-base (origin-ok? primary-base)) primary-base)
                                           self-origin
                                           "https://bitecho.org" "https://ns1.bitecho.org"
                                           "https://ns2.bitecho.org" "https://ns3.bitecho.org"])))]
    (cond
      (and cid clean-path)
      {:action :conflict
       :response {"ok" false "error" "conflicting-artifact-targets" "subnet_id" sub
                  "path" clean-path "cid" (str/lower-case cid)
                  "hint" "Pass either --cid <cid> or --path <path>, not both."}}

      (and explicit-base (not (origin-ok? primary-base)))
      {:action :untrusted-base}

      (and cid (re-matches #"^[0-9a-fA-F]{64}$" cid))
      {:action :by-cid :cid (str/lower-case cid) :sub sub :clean-path clean-path :base (first bases)}

      (and clean-path (not (str/includes? clean-path "..")))
      {:action :by-pointer :sub sub :clean-path clean-path :bases bases}

      :else {:action :noop})))

(defn format-remote-artifact-fallback-response
  "Pure formatter for verified remote artifact fallback responses (derives `signature_verified`
   strictly from `data/verify-pointer`)."
  [{:keys [target-cid resolved-sub resolved-path ptr-meta blen txt b64 raw-ct
           res-cid chunked? manifest-cid total-sha256 transport]}]
  (let [mt (hub-storage/infer-artifact-media-type resolved-path raw-ct)
        sig-verified? (boolean (and (map? ptr-meta) (true? (:ok? (data/verify-pointer ptr-meta)))))
        eff-cid (str/lower-case (str (or res-cid target-cid "")))]
    {:sig-verified? sig-verified?
     :eff-cid eff-cid
     :response (cond-> {"ok" true "cid" (or res-cid target-cid) "subnet_id" resolved-sub
                        "bytes_length" blen "media_type" mt
                        "signature_verified" sig-verified? "remote" true}
                 resolved-path (assoc "path" resolved-path)
                 (some? txt) (assoc "text" txt)
                 (some? b64) (assoc "bytes_base64" b64)
                 (:pointer/authority ptr-meta) (assoc "authority" (:pointer/authority ptr-meta))
                 (some? (:pointer/seq ptr-meta)) (assoc "seq" (:pointer/seq ptr-meta))
                 (true? chunked?) (assoc "chunked" true)
                 (some? manifest-cid) (assoc "manifest_cid" manifest-cid)
                 (some? total-sha256) (assoc "total_sha256" total-sha256)
                 (some? transport) (assoc "transport" transport))}))

(defn classify-directory-post-response
  "Pure classifier for `POST /directory/v1/...` HTTP outcomes (`:commit` vs `:retry`)."
  [status body-text parsed]
  (cond
    (and status (<= 200 status 299))
    {:action :commit
     :outcome {:ok? true :status status
               :descriptor (when (map? parsed)
                             (or (schema/kget parsed "descriptor" :descriptor)
                                 (when (schema/kget parsed "directory_signature" "directory-signature") parsed)))}}

    (and status (<= 400 status 499) (not (contains? #{408 429} status)))
    {:action :commit
     :outcome {:ok? false :status status
               :error (or (schema/kget parsed "error") "directory-register-failed")
               :body body-text}}

    :else
    {:action :retry
     :outcome {:ok? false :status status
               :error (or (schema/kget parsed "error") "directory-register-failed")
               :body body-text}}))

(defn plan-hardware-faucet-claim
  "Pure planner for browser `claim-hardware-key-faucet!`."
  [opts-map light-state anchor-pubkey default-petnames]
  (let [local-pk (or (:pubkey light-state) anchor-pubkey)
        raw-claimant (or (schema/kget opts-map :claimant-pubkey :claimantPubkey :claimant_pubkey :pubkey) local-pk)
        claimant-pk (when (schema/non-blank-str? raw-claimant)
                      (let [trimmed (str/trim raw-claimant)
                            low (str/lower-case trimmed)]
                        (or (schema/kget (:petnames light-state) trimmed)
                            (schema/kget default-petnames low)
                            low)))
        cred-seed (or (schema/kget opts-map :credential-id-hash :credentialIdHash :credential_id_hash)
                      (when local-pk
                        (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str "webauthn-yubikey-" local-pk))))))
        net-uri (or (schema/kget opts-map :network-uri :networkUri) (:network-uri light-state) "devnet.bitecho.org")
        raw-base (or (schema/kget opts-map :faucet-url :faucetUrl :relay-url :relayUrl) "")
        base-url (if (str/blank? (str raw-base)) "" (str/replace (str/trim (str raw-base)) #"/+$" ""))]
    (if (or (str/blank? (str claimant-pk)) (str/blank? (str cred-seed)))
      {:ok? false :error "missing-claimant-or-credential"}
      {:ok? true :local-pk local-pk :claimant-pk claimant-pk
       :cred-seed cred-seed :net-uri net-uri :base-url base-url})))

(defn parse-tracker-live-fold-query
  "Pure query parser & length cap checker for browser `tracker-live-fold`."
  [cmd-map read-edn-fn]
  (let [raw-q (schema/kget cmd-map "query" :query)]
    (cond
      (vector? raw-q) (if (> (count (pr-str raw-q)) tracker-dashboard/max-tracker-query-chars) :invalid-query raw-q)
      (and (string? raw-q) (> (count raw-q) tracker-dashboard/max-tracker-query-chars)) :invalid-query
      (schema/non-blank-str? raw-q) (try (read-edn-fn raw-q) (catch #?(:clj Exception :cljs :default) _ :invalid-query))
      :else nil)))

(defn format-tracker-live-fold-response
  "Pure fold + freshness response formatter for browser `tracker-live-fold`."
  [entries {:keys [now-ms prev-seqs parsed-q]}]
  (let [required-actors (set (keep (fn [[actor-str _]]
                                     (let [kw (keyword actor-str)]
                                       (when-not (tracker/optional-actor-tolerated? kw now-ms (some? (get prev-seqs kw)))
                                         kw)))
                                   tracker/canonical-actor-paths))
        fold-res (tracker-dashboard/live-fold-pinned-actor-logs
                  entries (cond-> {:now-ms now-ms :prev-seqs prev-seqs} (some? parsed-q) (assoc :query parsed-q)))
        af (:actor-freshness fold-res)
        next-seqs (tracker-dashboard/advance-actor-high-water-seqs prev-seqs af)
        verified-cnt (count (filter :verified? (vals af)))
        verified-req (count (filter (fn [[a f]] (and (contains? required-actors a) (:verified? f))) af))
        freshness-out (into {}
                            (map (fn [[a f]]
                                   [(name a)
                                    (cond-> {"seq" (:seq f) "cid" (:cid f)
                                             "verified" (boolean (:verified? f)) "event_count" (:event-count f)}
                                      (:optional? f) (assoc "optional" true)
                                      (:missing? f) (assoc "missing" true)
                                      (:error f) (assoc "error" (name (:error f))))]))
                            af)]
    {:next-seqs next-seqs
     :changed? (not= next-seqs prev-seqs)
     :response (cond-> {"ok" (boolean (:ok? fold-res))
                        "partial" (< verified-req (count required-actors))
                        "verified_actors" verified-cnt
                        "actor_freshness" freshness-out
                        "diagnostics_count" (count (:diagnostics fold-res))}
                 (:snapshot fold-res) (assoc "text" (pr-str (:snapshot fold-res)))
                 (:query-rows fold-res) (assoc "query_rows" (:query-rows fold-res))
                 (:error fold-res) (assoc "error" (name (:error fold-res))))}))

(defn- mk-boot-node
  [nid ip host pk fp ufrag pwd]
  {:node-id nid :ip ip :port 5000 :agent-port 5010 :agent-tcp-port 5010
   :ingress-host host :ingress-port 443 :pubkey pk :fingerprint fp :ice-ufrag ufrag :ice-pwd pwd})

(def default-bootstrap-nodes
  "Default bootstrap devnet validator nodes for browser WebRTC connection."
  {:node1 (mk-boot-node "node1" "35.212.129.138" "node1.ingress.bitecho.org" "302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086" "80:60:37:04:F2:4E:17:9F:74:E4:51:B7:F2:6E:09:3E:87:B8:5E:A4:8E:CE:96:85:67:04:61:26:DC:45:B0:FE" "b4441963" "37034e63f401d5278ce54927")
   :node2 (mk-boot-node "node2" "35.206.120.143" "node2.ingress.bitecho.org" "302a300506032b6570032100592ab794dea07da278ef3853e8cc2d2f6ac5e3417eac80d93ab01e1fc61653ba" "23:17:EA:1D:5B:8B:C5:45:EE:3D:3D:F8:9F:19:76:2F:16:01:0D:21:6B:C5:2A:F4:04:F9:E5:0F:1E:82:CA:E8" "c48dae22" "93dafdeff26d5d03bfa4411b")
   :node3 (mk-boot-node "node3" "35.211.71.139" "node3.ingress.bitecho.org" "302a300506032b65700321007b7f58652a2c26b4180aeee45ff12f927a45d92e00fc3462c5d854f6203351f1" "31:E2:BC:50:07:B8:8E:E4:AD:D5:4A:10:0C:DB:9A:EE:B2:B6:FB:ED:63:AC:00:41:1D:74:B8:AE:89:37:3F:CA" "f124b906" "7335f53ad8ef472040cfb48b")
   :ns1 (mk-boot-node "ns1" "35.212.172.159" "ns1.bitecho.org" "302a300506032b6570032100cd5be4b2c2f08ac78178db2e8f7d57ea3e01b09373a18a15c17f64294033ce3a" "09:BA:52:D1:48:79:37:34:9D:AE:F8:61:06:9A:CF:5C:4A:16:BE:82:C1:A4:23:F3:06:01:36:7A:31:58:C0:07" "78bed216" "d436ccba8f39acf45fe9a137")
   :ns2 (mk-boot-node "ns2" "35.209.253.119" "ns2.bitecho.org" "302a300506032b6570032100e4e5921c1b4bd6444da44493d2e63fcb916b91dad7ad32f10e92d850c8ba501c" "8E:74:B7:A8:69:9C:E6:9A:B9:ED:44:FA:CB:13:5E:AA:15:34:79:46:93:52:F2:39:42:47:1D:F6:15:51:6C:86" "228a3488" "d2611c1b6e7c0ef108457a8c")
   :ns3 (mk-boot-node "ns3" "35.211.30.106" "ns3.bitecho.org" "302a300506032b6570032100c9cee982d272e9761035aea742378daebf06e20bf1edead46254c8c8b0c90013" "07:E8:5C:30:B1:20:B6:10:D2:78:7F:E5:7E:60:D5:47:74:B2:F3:AF:2A:FA:6E:B7:CD:3D:F1:CB:92:48:0A:5E" "155e0342" "b2f54d989597ec7a278a2a61")})

(defn make-default-bootstrap-descriptor
  "Returns the default devnet bootstrap descriptor pinned to `config/devnet-w4-pqc-deploy-authority-principal`
   with embedded 2-of-3 W4_MS ML-DSA-65 `:principal-proof` (`:issued-epoch 0`, Gen-2 seq 17)."
  []
  (let [auth config/devnet-w4-pqc-deploy-authority-principal
        stewards ["echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
                  "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
                  "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]]
    {:network :devnet
     :network-uri config/default-network-uri
     :domain "bitecho.org"
     :authority-pubkey auth
     :issued-epoch 0
     :expires-epoch 1000000000
     :treasury-pubkey auth
     :custody-pubkey auth
     :directory-pubkey auth
     :stewards stewards
     :steward-threshold 2
     :principal-proof {:principal-id "echp1wl86v6ealhun3cau97kh63duexkp2lcvtk76xf2frp89lqgk9u5sn6z5m0", :signer-alg :multisig-mldsa65, :multisig-descriptor {:version 1, :threshold 2, :members stewards}, :member-proofs [{:principal-id "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d", :signer-alg :mldsa65, :signer-pk "4e4f7bc02df1b9a47e8a15399c254ead5c50b071efc7e90efaffd5234cec6b60833e01e7c5c1c9ada36420096ed32e7ab7458d2590d519cb1eab3b0c2830e34ad1dce36c69f872399340aa8871478f23adc93a0443879eab3ce470d37519f10699e59ad9ed4d4d29c1c0ad8220c561e13210e8ef594fd2babc879f37d23a03d97c49ae428b80be0e994a7904aedf4da1b923ce1a17ced6409f43810e50c424c0695b64b86b1c8529f41384296ffed7917fc70ffc5cac7e103372f277e7f12bbefe5d9412c4612ac5ba5e3d130f946c6a64dac7859027b265cb84f5d739a5a152da20d1cc95b289a0ec4aab609a54157fbf56d9e4f5a6c3089f1db46e620e819d78cae909599f3d1d721884438ff5861cda4f53130447b3d3fb056a95ddc398024273ef9981a5eb522b6227f346c62f9ee18cd9fef0fdf9ab37a3dd39e1194bcecb078d616a6376a87677d662f333cf18a94761e69d96e8f21c69ecda2cae55b95a16fd5cc05742c2247096fb529c954170f30ba4eaaf4ed390dd053ab72bb21a8b6a8fd25362f8569bbf70e3c56aba0b983bbeb400d50a2dd9327f75be4c4866edbe7f9dfef4d058262dcc6926a55d468de96b7395c908acd30ea6708d342acfb85fa717b563c4a5a5f1b278d280d1983d585f9b8481c239434048054b11c4570499be4986ba7055fb0418d83c0e1c131d2a153cf9d1e5add58dc67e8e68320d07e3a62cf981886c92c48379dba4c787877e71b601869286e4902a236002a7934fb29ddca2672cb883b3f4f20995195efaf21479661d7bc2bfae53b636de2850425ff0f98462c13cdc4fece6723875c36188c872e095a0c220d5302b6b38a85adf020a8a708ed2f7deb0754f1687177f43858a328dc8df8a3d4e1727dbbc4014623a71527f223b3a1f07f9cd09008bed789fa0181f6688216f84ed5f8c7938e8b0f67cdd387ad4eb7ed795c066fbec148ff3c308d717292092f1571768517d11e795af4b6f8b3665de7d6024c70d4498909f7aec55de0bb2617ef0dbc3c438b5638aec2ffca38b57befa95c14e871436b7ff0a6c0830b8e1cb82a4c9d831e0724df97ee5308c1956d5d4b3cbd967e7a785cb30cbc9672eddbce4daab2665c92f25588ff85c9070cb45ff53b738e9783328fc1fc52e6558a55631132a324703a034c0ba42bbcb7c5dca25ee892267367b90c584bcad874d94a5e366c3f1997d7344dd8a7436d693668f5b98e39df496121fcbf4bf23793bac36b1f76b4caf8198ae2b379101c824c53ebaf1499b2e82bcee3cc79a6ba0b5f9acffede7ef18701d3a80a9909085b9ae7c92b4d2785bec014f4347fe1d91a88a6360371d36431ee7d68941b4ca194f200971e01f64fa421ef6590a3f7055d0662cddede986b323def5c436dfb0ff537dc7c40482bf345bd953d6a9809261129ed8f97d480b5edd100d2719e8670794454c9352df2e08e12b64adb94fdb985b59f5a10a7ff15d579458a833555d1235de56b9dc543e15e7d882a7d3109ede198e6b8dcb15be43b0023180e1ef21826389e8b4ad245eb6b0356153c2a4fc7d24135e6e87593d39071e0f1ea587fd910c7b6e777c005b7d28f05b6be1acec44d85747ddba5d6f64363c6c315665de791ac57283c21e11cadfee4e4a99e95444183719433e706c2950eb26cd7a4dcfea247c04c22825fbe8baa7a589278af813accd382b1fd717c78d344e8d47c84914a600843e4a92276a987d98fd74d1dfaa0e78a4f2d0a15dcaed136ead6962861e767ef097ba354f59702fdab192dfa9492cdb3839ef5e833fe9307b62c9bc2e1f44800e9b40b6c761d2bc62c7b087e37ebf5bdc936341fcb2f11134b0c367260671ff6aeab793b67139ac0fa041fbcb4a732ed5a3a4bccc489e9637af0ed94f7a1978bea829ecbda90329243640cc48b2931fa847fe9aede29ea9495cb590dd098d0c2a52f2e40f71816fe257a08503aed56c11d5569b8190ea10baec040c55e8318808d6206967cb26bdb87e7feec65af5033c9c8fc4fdb78d36c6eea49701c16e33520e8ae1d863e82a79c803d7066609ab9f50ad3fd557727f3f30aeae8ba5fdf71762b229a30dfe144fcbd58f30e801eee694a7012feb327cabb49fd6dff13a79ead9255888d552512f4a03b068d2b9f014cf23b68140ddc31c7dc1055a573ad52de247d17221d595598610d522fff292b88185b75065336471d38eddb7ce9ec0623b1208b95354644c0f460ca48cb00e89cc7a40237d0a40d2ba08e04273131786e9ceaf36be345133bbd851be502b615ddc402ba8ac7e5e7674387dbc8ad35727774dd39d28e9b4ef669f10e11074ca113a362cfe7884102967ac0227f654a049481f5c53b515d6235e8a50c6f2d002e89781f19cf2376944ba0461461e029a09a54a2a7ed274cdffe25ca141c758204895f3dcbeaf589a3ca9b1d3faaa406613a5b1a9f3d2a66f9e2c8b4e819780a0118464c21423505df53106146b7c4369c702144b4def501ada73b56481a8ec5900e980700b1c90d0b6a41f7596825cd1d89a1e5c3e91ae7d8b908a6c70d76c67ae96ad991f4f0d9ec3b14175a6a3abc91ef5d57f707949c603a5506260efb956cad8db4744548df36620c958b90d4d03ff4c1776009d78aa7ad3a1d5c6066d8aa50dcf621c7155622afeefdb72d108f97e6598e00e2764c8cc4db1045ec7d242f84afff5c93273984810b287a8bb37908ec3998ffd6beeb31f4d8314f841a1280445fcd4dd44d817", :sig "e504614c27472329bb75638e50190019f42761e1b302f31bb739419312865c54404cd588c289ac80a3ca1ee588c867a82aa1c1d7a7d5ce82edacdf4c498080a2f73e7648c706f211bb0e9dbe64be4d1eadbe5dc8279b6d0f7b72911bfa1c5befecdfab01e8b362542d544b63916ec4c237ffd0c9e7e2265ec7bfc94440ba39f857d91bb14f7b7dbb59c2145d6fc9512ee2bb4cbc9fbc1cca27f13e9209227baca31771ba5e76e0a92c4eae88fd0b160c3ffc932fcdb9223b1c90cbb627605d7fbf9ee3bb1c975cd892f5a4b0e2149a086a40e66335a5c6c4c604d0045a251d29df9c1a9a60c780edd7871a0a5b881d04541ea234b24e31852f075281558ad80c75828750ac4d160ea591b6ddf7d168d7b84768f9d842c1341a95849f2d0d18452ea78bb8f098069dc5e29c4e0344a5f83ab3710fb9ca8c516916e8bdece10d096756a5b763e8dae25968923c2be55d2637568fd59a2301d9b7866e238f884962eac76117d125ed8e2eccc64e1256990edaf02db0316486856fd763646a98e8f06f566ec05cc7a90c28365e8317b946186246505640bd4ebb8de757aa19d8371e5b1051e4daf92863c3a6dac9f874ea6ba331c7e20a4287bd41ebd4a86bd298624cfa1ff787aadca1ce366db014f6ebb6eb125ec117d70ff39d132b4d27766d5351847d9489c7b29b47724cbe8bcbc3de83c1f0fd437acb9befd9f20ad134d29fde0c4e003f6cf98df30e65f7c37b53a22e40be1de646b8d24b541e77b701b50ccdac3044d566142f56278f48104ab7d9471ce4d44579bcb677db967405d6bf96ac6e4e8b2627bacdbb5a335c0a3e295991034b6733af35b4b3a4ef0b462bb1a336cd6e461516909c425eebd62ba0556c516a370449a7e6c917a9837ef3f986081c7551dd3141c6123f58bc9cbd1892f7ad07fe6b8768c01e3dbd5fcac501ddd3d740bf49e56f3fa68fe394f949737ea6ea9a04c62c584ffe64fbf5fafaaacaadc7078e36e1073001c218d3082803d0bde1f4dd116601336457f7aa5067b30da884220b5ce337b320e9b04e9ec316c6e364def4cf3ef71c9121ad054b05637a95f448c3c0d55d4f674fe934e22f916cf585ca7b7cd090da54cb860291e263db7aa35155088dacd46d9d2d4a6b58ae2002c1bd655b847d71cffca26fe9610912a52c0a4fc732d242caa5d2ceb422c35a81e5806701f5b95a5ad6c0c824769c303b3e3b9822eefcc9f18107e4a10822579fcca09d3c75c3e3fbb99154c5dad4447865e90b0f5fbe035f98b7d68b64634c52ba04c437203bc5554a238a366bd6822c076a5f996050b95f7dd2a2de34643378d4f416864f01db9a6c607a1ffd2461103f60ccd006bde81a866b80c92c4a8f152e8082989bfb0f8ba559bcb1bfc8bd1c1cb43e9a4e8dd69588f461a01e50931e90fadaaaa3b681dd7b6a339a3787e33e1c843fb08f51f92ebc586abeac7643178f2422ac21622df12b427486f642a631a6ac8e59f0891cb39fd4b262f648c146e34eac9ec67b35b1e5a596d0340400d566cc41903ee93d45f0cb38ac0ee4c957634993a0a3a567d62c6af69cf4130e27fd156ba46ceadf8598b2d21640330345c7ac28d74bc92139e23dd8ae611ea0355bd9e924ca03f388d2fb824e9c2b6febcb7e638055620d8f05c255c3a488a7e74399af511871b4bccade3cbfd980969e3fad0e1bac9e630e5dbe7d798b2674f5943ef14f17d360137d713510e2cc0a91e518cea1e89e14708c958518ee1d29307fd7e13b2d3bed98ed228c6df4e4ddde73aa891023fc307fa333f237f1a70a69f9aa291af70898cc300189992dd071fed2745b36af841f2375f55a42ed7556eb3cc36afac816f52a0b7d2ef643d91d3d36d2938cf4730b5e9131212dd249d3d2cb08b58f9b6b1172827cf12ca1921d084aec600d0dff5f7bb771ca328d33b0d24afd6e1dd774c43989001433cef211e6574e970f4585f31994e1ebe81df7813e55304681d6c41afc78b1172d816898fd35bbf49270e5dd5ecdd1c737b43ab185f704f7019d920fea2172b349b441a1179567accfaf5c1a720f862cc7cdb9fb07c688f40d52e4c38b5142d2266ddbd0803202c521abc1e944a96dd4f471b27fb0bf715ec0a1f2c6b306f60cc57c5ead5a14a11f265d0431894f3a7ccd08659b309e303d8597072b31bea69a76e7fb11c1fca23d589d0ae0fa81d90db17ea67543c2ca63890d2edcfabe6ab927f417e7bf2f84b24e66d45cb07930a2c21c70af198d4ba52872840ee9e98aa5322cdc29a7e1c551c25f3d4a0d4b6c4be1b8692d11cb088e1d101f7277b4c41821cede28a522cbef101136e76ea0e307e6e8eb0fa0cdfe9b7ea16d434dd7f650647a3493bb1f91514c22f594c35f8357ffd3a5067f6be3048a65f750c709e5a1bff9cbc74fac1bb907787ed940e668ae65a8465320c83f50efe02e4dd7a34078b12d6aed65564ec5c971942c96a09c37258f945f599b3426b4c11c8b0efd459f4ec4b39dd53d7a117249d67bb72fc7bf3c2f45d4a1401f41578296b2765767c122001760b4b8372602cee087c1b1022a69b324cac421ce8613cf4913f2730b2038df2274bcb5b215b21db2806bcd3f9ad4bc0e04cf487737668bb6472bde4e90da2e29ebe235522980965524b87a539ded5f7f45ffbc509c8c95b30a4027855615a7f8c072c73278b370d9d13fbf4bb07ee675e30c106a089ae88c2ba299b8561b63b6391897d3ef2ebd77b2ad149e8782fda15b1c72e5cc8b6515e9b8199a0044e1e8077ce7e8dece65bc74e8cfa4b47fef1b3db0f5d02358441ee95362a2ef73467b3d2603fc5edb5858e36b6b828e7e7ed8ea0fa5242ce723b48fce5f5326c88ffb4aa7cfc1df87f4eaebc694e56caf9861d34fb390aa5b7bf17f6d27363ae9a5dff914a03c8096bcca63ef6768cec6712d62e3a634ae9928de9bbcfb220be24891a1ef7c5c7cfd6f5bbd473bed0473ac0e8986563f30d2ea8a4f1d3c599a9b4488ed5bd891590af5bd423ec6b5512cb23c51adaf45cc0dc9f52cc035ad676de35ec8e6ff40d701f97ef095efbe31c6dff9ec49696fe349a21e6cab38050f171140d3b64a0a7469d1e8f555f7f62822272642052409075cb7b5f47c8b055894ab0d67158275bb6291756c123475e4a079a2538c6fdb3874e6ce58acd337a422a58493fc60aba089e1768779ddb287f613cab1874cf40f04a5e8d4a5f43621a6286101ceffc53e170087d9fa0867c742de56c48ed9c69dd2a0eb78068f2f0bad8f5a1001559c639100dae7d0fe8f5d36e7e4bef13dca48922777de3d7fd391a55a733b7ca6fb2d8f9d587c25aede9c0b780bb270e5d912c31bd8b930246469bf4ca2af6ea7459558a7c7e9dcd5cc04f53d5905a9075f595ddc3da2b5a91df192c0c8c5afff40d2ef5684e7d8c35a6cabf6145d9e9368501f776f575786b39ce15f9440124fb17031ffdb752e3b4221754b2ca8af7a39fd76471aa93554ec97335066ef9d872e21e25a62f4ea656d2af3fd8e026637a390d33a0a7a3a89e42aca7b28d6f704e56da9582bc859de0ef1302f4dff4d410a7754c0d913860e8cbaf569f11dd5526c10550b81c13a4948d2c8f73a7b8bde17d0395274e33afa796b27b19a84f5b9a41e02be7721fa4c5477184468bca0e64daf8e541a5cb5d5811b0e4ab01218e6f11d7820931022589feef693d2d422aa4d9d8ed76bbf9d55c03418dab2f9e20641aff1dd2058379cf95fb9ad37ad47f29ccfc721e3d4cb584c2a4b2da532bc2c8788ac261a51d9e2d45d1d8c1b188f63fbc72cfd6f9e6daa874fcb58389f51224b01ee4132ccf201935e8f310273306a1c660811e297279727c8896186bd513fdb185069cb737c8c3a4288d1dc8caa0e2bcf12276fb453a81419f8c6af1d8321262f93a00bed16e5d886ce50666260e3e4f1cf34da3e9b5ca58ee13a3c98001ceec3d6b817fac81f296ee0e496626d69a9d81442bb5e60c707ad5e90a1ca35de1cb6227a875fdb36e64790c3288c38df808363341da5be78be37fbe45cbfde2a4a49a7a6fe9ea1d68cb2410bc97b2c67ca24dd74974e3ae411a213a75a455b4343ec4c16921b38a3a162422358a01e94e7e1b02548a34963cc50773a162b71d9b995922ab638713ef0662fea53ef7d66cc76417080a3bcb17cc10a1bfd2f81d3fc1034f48653525649a13212ae2ff201e3b95229dc36d8af9347f23b552ab8b1489d0f675c4d7e15f1e05de1564f8b28bf762943d13660220b4a9fab36deed6c043cab8bca5211234b7d2e456239222031eeaa155910bc6b0267d00e252a4ba55faef484da57533d3cac6f2339cc795875cea1d0b0edb24d2b1adf20673229253d02a87fa9dd12062ae8c16498bc00b8f7ee8d092f37a5a7f47f8981b267fa59e1cc4506ba6dddf621027f0b219b57d1f6086f54a7bc3c820a49359848d7109b40a0ff9dc291af33afe9e287661d9b2911e07f78cd37b90c1398c1e08e8c94e45a237b7e7f5cbfd5ffdd0610cb8f82cddf1ef7cd0a2a098c8a9243fb4c21a583834bcd81ccb1458e069ec0c4a45b4a9cb02b71a3c9c20198ff78b36e08b33214868ed8dcf0fb03cbea2b83c50709122d831543748ccb6386dc0000000000000000000000000000000000000000000000000000000000070a0d12171a", :context :pointer} {:principal-id "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj", :signer-alg :mldsa65, :signer-pk "91758c3b7cd51884ecf71594d976775e4462a60782b072f35dd165a33eacd50adec09b8598785078d7eea90bf1caa01834818cb29adc7b415878d2615cc4133ff602966d7ecac517929cfae3211999bf96037af6f06ce500d0717cac87cee88b79da182fdc388df341f9830a4154da2be2f0463bea4fe5603b2d86cdbd249e49fcb1eb34410e5fd53b07b6e4a7b5536959ae8756e695e2ade40ca611d23dffce84ac4ef9943791a634228aa58474f4f5104fd216336bcc34a51b0437150b6995ebb12d73a5528294eca737d59abc74be95c6da5a03496cb7bbb42b7006b6950dd03551980eda76839cac84a4bd3292c61da5c79387856a3cf4a3b145b6fa74b1e4e2e1e908d8e8578ac178de163919255ea7bf26087bd51ba0c7f27d232101e707eda3fe0b956774774ef28c86cb01636b17e53cbb2efca3d4afd4aa96d9c8636592fef66764f2eed344ca36a34ecde7e139197fa83b9882da75c5fb92555a6bc550008ee4207cdf93936e92546858aed2f742afb281632e7d1f18e4224c32fd38988d743b63ac08b899d96f9e437aa51ca4d19b167e090199b6e681e61ce8deb7fe40458e1ded7e93d90be00ebaf473741fe27f2971ad81df307b9c10cacc7b03eecc49e3cc167d4bb19539f1f4d7c020519ebe54f5a4ce412883e66a3fc365a25be43a647d9555ad722dd0ecd6d801bda2da69987406ee66342221c78bdc487134fa5a2baf93ac4f55629b10b8cb57d3aad2077c227f77b703e2d140fd81906e1a87452c4ea7e40958f90a2d5ac180a3d2ced4368d6eccb538394ce61ad8624508dd9616c6925b0e051d6b98150543190b3e7636a8efd0c7f7baf8506df9e34b1bfd4b9e4c006dda3944ecf43b697db825c6414d27b35d78cef495a0190b25fc7bb44c28537ab8fdacab225f332ed01469ddad4b7f6ee94b80fbe3231186d8c4ca9f661793d332475fe7c404982e0be489cd249890cf264038fdaaf5f24ad9db47b84d436b5dc39a6a5235fb4fc432146273f5511ed873f8be4bd87bc153114a0e3117a8b2a3b6af6d6bedadad55fbe15c28c262f41dc3723ceb3c0ecb56bc45823cbdfefbebcc47d3df1ebd3bcdbcd0cd745660c08240d8f281eecab943a6ea2832358ecb7e814905096f669da19195a6f375a0322f003e62c322e0b2c85153f147121951b74fd23eab69f4c4f676bc758b3fb918cac4711233c06bd9dc2e3b3a8aa3744c65a0c934e3528ff2ffe53964855141ae51a3194a7d634219b162d3b4cfff223b8ad4ec3767e39ccab0cc7573f0aac52a75ccf4709fd3889dfa885f41af8e35f83262d469e5c845750e6cc8bf5d1bfa5ec60a7944ffc006454f98873215d486131e37e6bb6a89eb507099b16c4431924788354709b6594385b1fe2f073f75f1eb1ffc03c5c4dc1946120181c4260f08e2a6b6e0a5d466c9c39490807aa8c970fcba46fb7eb49f95a551ca6eb904788e5e257be4a425bd4fd3cbfd80f2c930c3e6176c6400b8b3f4d27d2baa52732cb798db5baf23a05a3d23cc4896da63c4c1cf16b7e9c85fef1f923bc2714cd9373792e36696c2f5e3b4b8c27832cfdb67f731b29bdf46682b3a5d6d1ca4491776cb379058073c74d5840e241f8b4431bfa10e0447c7407e85636ecfd8f862e56c488ae35d1d71286f9e822ae6bfdcc1e3ebb744878a72dfb76001d10f9f2729e9cdf8dbe13d8b4471bf7d1facd67f08172e8e6200051c3a65cdbd9b95b9cfe5e02f20509988627057f665544416c6172a5851214220e23adacf24251a3ae871d3478870dfba37ea374a798906f5db93ba1f2cc4970d89812890180321f7b2b651833355c92380e335ec6486fcca953d8cde0c6169461afb80eba512034777d7e69c62d5829265a29661a0b021f0551c2646fb0d818cd38b4db74392c5d4747cfb337dd9a1026542a826f15798bcd59c63c635282aa309e190fde5f0ded00af1281247ed230b9fec467915082b193bf5f95660d58c408de27b2ee5093bd2bcbeaea475dc1b76cdd96b1eb7a55a88311140e866a427ba7d2544bb3c645947bcf31ef3c3fffe585a7c2a9fea251b94f6e183331d38fcd0df36691dc37f4d3de918a4fcfb00b5dca5f6f35bbb7bda7f351cb99adcb8d32cdd9d3f6ef507b9201decd13876d0e6de9e7b0a3fd8b0cb6eaba7b1f444d1331e9ce389d13b6674f3a6d832042246931b33143021ddf7265695050ea7c4fdb9a27811e41a897a4f5c6f79e182ec04f151726a41ba61b53de6d85b73a1d7d7cda51f707312d46b09a555b0d12e86dfcaa33120ec85474046b53019f38634b57297cf132777b89137a2eb706bd736c61f128f10dd0fc58a8fc1e8c6de33412d6a99f4972dba06c73e7337c5283771f5322d80d490ddd669fa03eb7ea49f132178f3617ad4a93ec51f89cdf0972d13454f150b236b68e2f2a8637cf539ee7b91293347f125c314fc9fe164dfddbb59e6554ab05feaf21dc5ae985987d0718c4137821f5756a89837db752c738eb0ebe5abde93ca6f1cf5343aa3e40c53045697cc20712c02949420298b6c2dfc032e8249ef80e27e77704638d50ef290dc80ec8c384025c198727c1dd9c2a39a8ff6cd97461d4fffff38d588ce637c9279d2c9c51639dc8c844716dc65efe264614046287de0d5171c08541373b856cfada3fd86fbf1e75afc7d03a366a2f68fb49ff63f577c5da50a11091c3b4238b64e3ab0519f72a9472e23f85963f9cdd5345dc470ac245cb9dd8df965", :sig "3275c017f77be7c6bc297231366778202cea41a514010fa9c213c62586c09855b0d51252ab2d3d6e70d91806ea69c904930b3182b1f230434e98e1ff4860927ff313ea322886ae85078a0c834671e5937abff41df06b7f08386932ab7433a055231862d4a7b62fd80682d21cb351f05ff47b78749ff771396f53611bf5fe3b7e754ad9496ac6d43f8cf0896e5d9684687284d09bb416ef4d008aaddc24d5ddd1433dcec488054f2a890d719298895ad2779ae71b72922b4aabb4aaa64f97a38cae4c04e6f465d304c996a76adbff3b32b5f7b94216f3a342a56dc82ebb67f518614f90d97d541d776deb91ce221288de776ad0d3e827edf99ee5063316c96935b62d975f6c78b2567b08a01d556e9f6a804af8d43f2470b3b25aa3e54070660b04b5fb2cdf8a57400ac21ac845118fd35c143c605252e697819795a0685e90aeac5b359c7a67042373222aafca62f02255968c21dc6546f32187748feec3a566f5f7661d450fd50f1c739730098e78b15365c504ff9fdbefdc78085f170a252eabcb83ea2b800f1fadb4633535144f7af69d773143decee677bb434b61230c872ce8cc49e24349efc0fd2b472eb52401ec8e5b0fb158f0429cabc64bf0b151da43b835601bd678cb6ddc68c773b4110ccd75050bc3ef6f8897473de6a41fe917cf3bf0b271277107c67d0881e85710890b07faacd8c3107051df2e06d2635b8d6866ab499b7ea6d2b97dd6f55aaf7d89a38ecaf4589ee00cde69bfb08e3a3bad0479ceb5e89ca2afaaa242cfb10df89926aab172101412d38980bf663d54c19136dc397a86ca0de1cdf266e3cee6ec55c6b81222a673f8b028f0ff1b26ab03f89630a6b4d258a609da825b79d158a7a553ce0794386aa25fef96de605c008a77126b6aaf551196f2ec57ee7afe40dd622de1b175e2c1a3efdad6e9cd53eeee3bb7644c976bee2ea4489119b484c9e414d51dea3cd9779ed3ccc85f0ad9ea489b431f0f4eb81beddb0bd9d90aec2b1350c6eb666c9b699c1e5737861d480646d2c927a5a6cac20b11a8a3d111749d069b58fe39dc88205dad776e36961521590ebe723f627c1346c4fd8dac33b90c732b92c56e7f0c5cf15865e404654a5007bbbce8b32c4ccaff7341090ad5809ce1b66830e8ff879d970f1d56baa84532643d23749c4edb8292313881e259a6e20a41b6af1b993702e2947f297dfa6a7d40891806e830641675e9bb9bdf42f36ee55163cafd280273890db872faab1a7900169862dd8e291d3b24ae4102c4e6c519d4c385097ef4ebbcf467e3bc5183b54a1fa87491c945a2ce8abf942f175ce6a973877b475d25d7314cf5ef1ce9fab5441c1ba8ba6e86107cf12106c5624fcca0e5a22d4f91b5d7d16b3fe16d9a5928a7b1e39a7eb972e26efbad9790e6218702e25f04d76d931c358427c15bb2809a36b7a2c6ed307ae072cf3763f4d07011b0ca5b2563ff84fee1b18dfb3d1201ad73b8f7745495f1affa7d57d4d8f8cd4436f915e8dc0968974bf5e5e48155f4258a68cbf06fee4dc67b4271dba7105239a343c7a8bf84c06db9e63ab762e3191508f183eeb6361f059f0d810b52ba96f756bc8489aaad6ee824adf740e19241b5b402a5f35dfb88b2aa24fae5d2f5e6c6846c8c7c98f04b26df60085091032595ba2af41d886f4d6a77f075fb397e1bd64366cff3df3f2c545888cbe5d5b7151d1182dd0c3cbbb47be748bb6be129a281678fe4871be9fe8a4a236d99711e65b906921a2b90d49675b318f26263f6e84e3f41e8145d93beb1824d15145438a84ec1680a04aa950a1518ce0f5da3be3387076dc4bfed8914820c0d9ece8e643563f590790ced30a591e105969387268110b54044413b1878993769d35a919f0889e248bd29147f2c76f2e8ee796bce8833b8c032acfa1e1fb6bde9d181e7de367e2ab3444abf2d975fc32d390e621c7c41e2e1bb89ba75d07cb73ee8ed98bf4027966b71147a4f3dc8f49b4aec76fe14e11dade8424d87095a603c1a325252df5e319c5c3db24e20b1a8a02395b0249d614cfbcc89d6fe7edcd739369c530d5362897b694807863c3d40b4d7727cbc8852426ac5c1887a55e9c838c49cb49416641c4dcb2d7724a8776ba3141b8c867ddfaf99c7e0eb6351dd9a30f92789b58f269f90ef0214dd27d7a89a14508a720e00a549ed15874fd0d10632d5038e9ebc81a1bbc46ddf5c227cdc66d8659a66a3ede4b85937bc57b68662f07db152678c3346e18f367483bb9248d4a6980fc976ef5ee7908d249a1d55a0d7971c8b22835ddf8cafb84051a8fe797065cba08b7464b1001efbc7bffe8f77eba1834c60dc804e0c19c78393427fcb87507924cffc0f136a72eb4be81fc1360f1f89bae412f44869ae695ad45ff2cdbb1016fc0823184ebd71b9ddd1377491ce8d18b5359be6640b1d5307675f467d90d89e7013f31318dea85f87063586c645a6f95b07371fe76c18e79461849dcc29a447b555120635a54465567b8b2e47cf5dab2a8f4679141dd43b7905c95953d0d6153288d810a34329c33cfe8f89048db7575d5c637bac66372eaa802f8231de3f60bdffadf115be54f12db4c19d6ae534ed75cf16c34b518409da638cbbd44a704d49f6613d911f53121bb0ad05ab683e928d37b05f854f9120cdca8d0bfa1ae13ed42b8ae33b0b21567c0386b2f7aaf4487e8b4c88a016954f7bfd1f2fe633e5445b11c489c9ca53359804b425c59a97672573801708e3000ed1faacb76133b044d5b6957b390bff3213d389966e058beb0df64dc9e7356683098323c2d71796f79418535b7e2b11bdb3473ac7bdfb2a680bd6621167b50774c54e35c6399a5da4bc650d6761dd62b6d42ef7bc39cd91d8a5c182c653ce40da21e28eaa1cd7dfb87282ed72fce9ac6afd09d64dcca00385a986a7012018a77b231703a351efbf04fe4468dbd8bd9f9c14e94b011048b31679acba918fff5073d51c4e7c5ab68d4aa9578886690e5bc369e3d5f6f46f119948b6dbccf005385457c489eefe4866e8c94d621f0743a6d236ad2fd0f0fc7a16e77bb6f5cdc87f79bcdca9cdbdbd8ad2344d1ec1344015eb8525627b21b451096e27342d6183dd15b6c97a2bf0aac3210e472d23554a306a5c26fefc2fbdc11fca3e372120c171e64ab5b1fcd7813c5762c9ef3cc199db08bd56b4a259e9eebd303c3d1ab7924dcb3526fc44b349e898aba27a5bb8d0f3a3e6e2ebfe8488155f7e5e369d1d10304df2a5c06b1b666eff99b0cd62303ec6d3d49ec5ee59615f669c5a4e2c9f198a79700e37bcdd3cb56b6d60377b3b6b7b32e3f5dec61c20c9c72df5a500bf22dc01942d711107dc0b856f187c7cb06149da926da662f649f7424675f366a8c4559432cf5b57b5545a03338a1cc92ab7cccbfb3f070406cd629f316726fccf96b62f85499f721261438b90bdd1dc52695d53754ab491a20489f5e554fb0e6e4463c81d44f81b6cb0aeed1c3142c90344f6568934c924ee9a85f86ea5f4d9187d53b39da194d81b72379c8d6d777ca2fb0fc77e89c2d674a95d07ba3fd8fd416fb1bbd13b104408ec332eb067fa2fb06597c2d5aaeb5008588d3ab26a0f34eb47a52449b6f77e580cd45e89398243803ff644e6619996bc946fb6dd7f2d8919b585d3557e9c0bfa26fe4508784e5dcebc8375f3a0bf2259cbb988575bd5c699973ab3796774f9e3c44c539eddcf232cc98a043caffa0887300211919131b4ba5b408d120b05d4eca82af758f58de292197d1b35d77f39e5266ef5dcfb8e4a29d05fa8258d211e2e5446e659c21a49b39fab289e18fcd3166dace5aca48c6cd7de6969c28e26f443d5c24db70eacd7ec12132a469449b3466b8e998e81e55edaef458008ed11e360ace5dfc412be433d497b806a7ddf4d049cfab18384e82d02fc6cdd5d111ed38a8a22b76a6f48f026e8363c0e32cd1699282650362cd2fdd4ec3b2c49f214e9216dd27fb33723c9fcbb49f2f6874bfad6c4e181cbbfa507ef1853cc14bbe97d2f314c896229589cb59015662452ec4ecf2de18079d5f67aaccac79331935718ad730a064225b5f54c1f14ac6e3d2515826c3840476676f45509411133e6b6dbe040fb29e426d0a900c283d5d4a07a293eb1f66d82259cbd9bbce17d42039f4b82061059ad4a78bb4481b4f0eea6a7b4e164e8c30a9c145bd410b40fcfc82e4b495186967c89bd2b6c7991c34b3625a2a1a68fbf23972b4914ac7c3300fc554a97d3768a1b3405483ecd19448ba0031503613022b8041a55e5a3e5b2722f33bfd5f95db5d7c12c236ea219cca6086cf3eb8d35a9e7804e07d1065e86e1a2dae109e2bc805db6d373cc21e77131f193a82583e2c4e2f413c0157e60d472bc6e0eeed965d00fceff1307b050c179ed53a54f2b98e60b32cd41e9663b220e8b6fee4356c052b59ffc15436bfd72f813aeec853db90b3444a905a9717a9db0280e460cd4da8b6db4eb14f56fa79505a33fbc252889e88fb7fc7131eadb41d31d5291c1728da2c2b228ad7f7de9451d04ede1a0efe34f2a3edd8cb4c0a33bed686d4ca111fbb8437fb4e0691c0e2b2c9dbae9202136d70257626ed7dadfe7757f8aeaf147909ea0ce094783bb0000000000000000000000000000000000000000000000060a12171c20", :context :pointer}], :context :pointer}
     :nodes default-bootstrap-nodes}))

(def default-petnames
  "Default well-known petnames for devnet authorities and key peers."
  {"axiom" "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
   "nexus" "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"})
