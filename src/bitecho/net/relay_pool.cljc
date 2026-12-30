(ns bitecho.net.relay-pool
  "Pure Sans-IO multi-relay pool health state machine and mechanical sync-stall classifier (BIP-018 Track 3).
   Conforms strictly to AGENTS.md Rules 1, 2, 4, and 5:
   - Single-authority generation-tagged map updated exclusively via `(transition pool event) -> [new-pool effects]`.
   - Never hardcodes `ns1` as sole primary; selects lowest-RTT healthy (or cooldown-expired) relay.
   - Exponential cooldown schedule: 5000ms -> 15000ms -> 60000ms.
   - Zero silent failures: every failover, stale-epoch demotion, recovery, or ignored stale-generation
     callback emits a counted `:diagnose` effect."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as tracker-dashboard]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.schema :as schema]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.storage.chunk-fetch :as chunk-fetch]
            [clojure.string :as str]))

(def default-cooldown-schedule-ms
  "Exponential cooldown schedule in milliseconds for consecutive relay failures or stale epochs."
  [5000 15000 60000])

(def default-max-epoch-lag
  "Maximum finalized-epoch lag behind max peer finalized epoch before demoting a relay."
  6)

(def default-ewma-alpha
  "EWMA smoothing factor for relay RTT tracking."
  0.3)

(def default-initial-rtt-ms
  "Initial EWMA RTT estimate (ms) before the first observed response."
  100.0)

(defn- normalize-url
  [u]
  (when (schema/non-blank-str? u)
    (str/replace (str/trim u) #"/+$" "")))

(defn- cooldown-for-failures
  [failures]
  (let [idx (max 0 (min (dec (count default-cooldown-schedule-ms))
                        (dec (long failures))))]
    (nth default-cooldown-schedule-ms idx)))

(defn init-relay-pool
  "Initializes a single-authority generation-tagged relay pool map from `relay-urls` and optional `opts`.
   Preserves caller-provided URL order without hardcoding `ns1` as sole primary."
  ([relay-urls]
   (init-relay-pool relay-urls nil))
  ([relay-urls opts]
   (let [norm-urls (->> (or relay-urls [])
                        (keep normalize-url)
                        distinct
                        vec)
         gen (long (or (:generation opts) 1))
         max-lag (long (or (:max-epoch-lag opts) default-max-epoch-lag))
         alpha (double (or (:ewma-alpha opts) default-ewma-alpha))
         quorum (long (or (:quorum opts) (max 1 (min 2 (count norm-urls)))))
         relays (into {}
                      (map (fn [u]
                             [u {:url u
                                 :status :healthy
                                 :ewma-rtt-ms default-initial-rtt-ms
                                 :rtt-samples 0
                                 :failures 0
                                 :cooldown-until-ms 0
                                 :finalized-epoch 0
                                 :last-error nil}]))
                      norm-urls)]
     {:generation gen
      :relays relays
      :order norm-urls
      :quorum quorum
      :max-epoch-lag max-lag
      :ewma-alpha alpha
      :diagnostics {:relay-failover 0
                    :relay-stale-epoch 0
                    :ignored-stale 0
                    :relay-recovered 0}})))

(defn- relay-eligible?
  [relay now-ms]
  (let [cd (long (or (:cooldown-until-ms relay) 0))
        st (:status relay)]
    (or (= :healthy st)
        (<= cd (long now-ms)))))

(defn select-healthy-relay
  "Selects the lowest-RTT healthy (or cooldown-expired) relay URL not in `exclude-set`.
   Uses `:order` index as deterministic tie-breaker. Returns URL string or `nil`."
  ([pool now-ms]
   (select-healthy-relay pool now-ms #{}))
  ([pool now-ms exclude-set]
   (let [excl (set (keep normalize-url (or exclude-set #{})))
         order-idx (into {} (map-indexed (fn [i u] [u i]) (:order pool)))
         candidates (->> (:order pool)
                         (remove excl)
                         (map #(get-in pool [:relays %]))
                         (filter #(and (some? %) (relay-eligible? % now-ms)))
                         (sort-by (fn [r]
                                    [(double (or (:ewma-rtt-ms r) default-initial-rtt-ms))
                                     (long (get order-idx (:url r) 0))])))]
     (:url (first candidates)))))

(defn- max-peer-finalized-epoch
  [relays]
  (reduce (fn [acc [_ r]]
            (max acc (long (or (:finalized-epoch r) 0))))
          0
          relays))

(defn transition
  "Pure generation-tagged reducer `(transition pool event) -> [new-pool effects]`.
   Handles:
   - Stale generations (`(< (:generation event) (:generation pool))`): counted `:ignored-stale`.
   - `:request-ok`: updates EWMA RTT, resets failures/cooldown, tracks recovery, and demotes relays
     whose `:finalized-epoch` lags more than `:max-epoch-lag` (default 6) behind max peer epoch.
   - `:request-failed`: increments failures, applies exponential cooldown (5s -> 15s -> 60s), selects
     next healthy relay, and emits counted `:relay-failover` diagnostic."
  [pool event]
  (let [curr-gen (long (:generation pool 1))
        ev-gen (:generation event)
        now-ms (long (or (:now-ms event) 0))]
    (if (and (some? ev-gen) (< (long ev-gen) curr-gen))
      (let [diag {:fx/type :fx/diagnose
                  :reason :ignored-stale
                  :generation (long ev-gen)
                  :current-generation curr-gen
                  :event-type (:type event)}
            next-pool (update-in pool [:diagnostics :ignored-stale] (fnil inc 0))]
        [next-pool [diag]])
      (case (:type event)
        :request-ok
        (let [url (normalize-url (:url event))
              prev (get-in pool [:relays url])]
          (if-not prev
            [pool []]
            (let [rtt (double (max 0.0 (double (or (:rtt-ms event) default-initial-rtt-ms))))
                  alpha (double (or (:ewma-alpha pool) default-ewma-alpha))
                  samples (long (or (:rtt-samples prev) 0))
                  new-ewma (if (zero? samples)
                             rtt
                             (+ (* alpha rtt) (* (- 1.0 alpha) (double (:ewma-rtt-ms prev default-initial-rtt-ms)))))
                  was-degraded? (or (not= :healthy (:status prev))
                                    (pos? (long (or (:failures prev) 0))))
                  fin-ep (if (some? (:finalized-epoch event))
                           (long (:finalized-epoch event))
                           (long (or (:finalized-epoch prev) 0)))
                  updated-relays (assoc (:relays pool)
                                        url
                                        (assoc prev
                                               :status :healthy
                                               :ewma-rtt-ms new-ewma
                                               :rtt-samples (inc samples)
                                               :failures 0
                                               :cooldown-until-ms 0
                                               :finalized-epoch fin-ep
                                               :last-error nil))
                  max-ep (max-peer-finalized-epoch updated-relays)
                  max-lag (long (or (:max-epoch-lag pool) default-max-epoch-lag))
                  stale-epoch? (and (some? (:finalized-epoch event))
                                    (> (- max-ep fin-ep) max-lag))]
              (if stale-epoch?
                (let [next-fails (inc (long (or (:failures prev) 0)))
                      cd-ms (cooldown-for-failures next-fails)
                      demoted-relay (assoc (get updated-relays url)
                                           :status :stale-epoch
                                           :failures next-fails
                                           :cooldown-until-ms (+ now-ms cd-ms)
                                           :last-error :relay-stale-epoch)
                      diag {:fx/type :fx/diagnose
                            :reason :relay-stale-epoch
                            :url url
                            :finalized-epoch fin-ep
                            :max-peer-epoch max-ep
                            :lag (- max-ep fin-ep)
                            :cooldown-ms cd-ms
                            :generation curr-gen}
                      next-pool (-> pool
                                    (assoc :relays (assoc updated-relays url demoted-relay))
                                    (update-in [:diagnostics :relay-stale-epoch] (fnil inc 0)))]
                  [next-pool [diag]])
                (if was-degraded?
                  (let [diag {:fx/type :fx/diagnose
                              :reason :relay-recovered
                              :url url
                              :ewma-rtt-ms new-ewma
                              :finalized-epoch fin-ep
                              :generation curr-gen}
                        next-pool (-> pool
                                      (assoc :relays updated-relays)
                                      (update-in [:diagnostics :relay-recovered] (fnil inc 0)))]
                    [next-pool [diag]])
                  [(assoc pool :relays updated-relays) []])))))

        :request-failed
        (let [url (normalize-url (:url event))
              prev (get-in pool [:relays url])]
          (if-not prev
            [pool []]
            (let [next-fails (inc (long (or (:failures prev) 0)))
                  cd-ms (cooldown-for-failures next-fails)
                  err-val (or (:error event) (:status event) :request-failed)
                  degraded-relay (assoc prev
                                        :status :degraded
                                        :failures next-fails
                                        :cooldown-until-ms (+ now-ms cd-ms)
                                        :last-error err-val)
                  pool1 (-> pool
                            (assoc-in [:relays url] degraded-relay)
                            (update-in [:diagnostics :relay-failover] (fnil inc 0)))
                  next-url (select-healthy-relay pool1 now-ms #{url})
                  diag {:fx/type :fx/diagnose
                        :reason :relay-failover
                        :from url
                        :to next-url
                        :chunk-idx (:chunk-idx event)
                        :status (:status event)
                        :error err-val
                        :failures next-fails
                        :cooldown-ms cd-ms
                        :generation curr-gen}]
              [pool1 [diag]])))

        [pool []]))))

(defn classify-sync-stall
  "Pure mechanical classifier separating:
   - `:healthy`: all relays healthy and quorum advancing beyond `local-epoch` within `max-lag`.
   - `:relay-degraded`: one or more relays down or lagging > `max-lag`, while healthy quorum relays
     advance beyond `local-epoch`.
   - `:chain-stalled`: healthy quorum relays are stalled at or below `local-epoch` (or no healthy quorum)."
  ([local-epoch relay-observations]
   (classify-sync-stall local-epoch relay-observations default-max-epoch-lag))
  ([local-epoch relay-observations max-lag]
   (let [loc (long (or local-epoch 0))
         lag-cap (long (or max-lag default-max-epoch-lag))
         obs (vec (or relay-observations []))
         total (count obs)
         quorum (if (>= total 2) (inc (quot total 2)) 1)
         healthy (filterv #(and (true? (:ok? %)) (some? (:finalized-epoch %))) obs)
         failed (filterv #(not (true? (:ok? %))) obs)
         max-healthy (when (seq healthy)
                       (reduce max (map #(long (:finalized-epoch %)) healthy)))
         stale (if (some? max-healthy)
                 (filterv #(> (- (long max-healthy) (long (:finalized-epoch %))) lag-cap) healthy)
                 [])
         quorum-healthy (filterv #(<= (- (long (or max-healthy 0)) (long (:finalized-epoch %))) lag-cap) healthy)
         quorum-met? (>= (count quorum-healthy) quorum)
         advancing? (and (some? max-healthy) (> (long max-healthy) loc))
         classification (cond
                          (not quorum-met?)
                          :chain-stalled

                          (not advancing?)
                          :chain-stalled

                          (or (seq failed) (seq stale))
                          :relay-degraded

                          :else
                          :healthy)]
     {:classification classification
      :local-epoch loc
      :max-healthy-epoch max-healthy
      :quorum quorum
      :quorum-met? quorum-met?
      :healthy-count (count quorum-healthy)
      :failed-urls (mapv :url failed)
      :stale-urls (mapv :url stale)})))

;; =============================================================================
;; Extracted from `bitecho.shell.browser` (BIP-069 Wave 2)

(defonce ^{:doc "Internal helper."} browser-storage-runtime-atom (atom {:idb-store {}
                                                                        :idb-blob-cache {}
                                                                        :cache-index (cache/init-cache-index)
                                                                        :cache-diagnostics {}}))

;; =============================================================================

(def inc0 "Internal helper." (fnil inc 0))

(def max-diagnostic-events
  "Maximum number of diagnostic lifecycle events retained in bounded ring buffers."
  64)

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

(defn storage-runtime-cursor
  "Zero-atom cursor lens into single-authority `browser-storage-runtime-atom`."
  [k]
  (rt-adapter/make-atom-cursor browser-storage-runtime-atom [k]))

(def ^{:doc "Pure Sans-IO local cache index cursor into `browser-storage-runtime-atom` (BIP-025 F1)."
       :dynamic true}
  *browser-cache-index*
  (storage-runtime-cursor :cache-index))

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

(def ^:private known-mesh-peer-ids
  #{"ns1" "ns2" "ns3" "node1" "node2" "node3"})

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
  [{:keys [prev-st new-st stdout-events now-ms]}]
  (let [prev-offers (or (:pending-offers prev-st) {})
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
        stdout-ui-events (vec (keep #(normalize-wire-stdout-browser-event % now-ms) stdout-events))
        sci-eval-reqs (filterv #(and (= "peer-rpc-exec-request" (get % "event"))
                                     (= "sci-eval" (get % "op")))
                               stdout-events)]
    {:new-msgs (into new-direct-msgs new-bcast-msgs)
     :new-offers new-offers
     :pre-routing-events (into offer-events session-events)
     :post-routing-events (-> [] (into direct-events) (into bcast-events) (into stdout-ui-events))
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
     :network-uri "devnet.bitecho.org"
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
