(ns bitecho.core.transport-disco
  "BIP-042 Stage 1: Pure Sans-IO Transport Discovery Sub-Reducer (composed directly
   inside `bitecho.light-node.conn`'s single generation-tagged connection map — Rule 4).
   Zero second atoms, bounded per-pk HWM table with deterministic LRU eviction,
   generation-tagged anti-rollback floor persistence (never liveness), cold-boot
   >= 2 agreeing bootstrap seed quorum, and browser transport filtering."
  (:require [bitecho.core.storage :as storage]
            [clojure.string :as str]))

(def default-skew-tolerance-ms
  "Default clock-skew tolerance for transport descriptor expiry (`120000 ms`)."
  120000)

(def browser-allowed-transports
  "Allowed transport kinds for browser runtimes (never `:tcp` or `:udp`)."
  #{:webrtc :http-relay})

(defn init-disco-state
  "Initializes the pure bounded transport discovery sub-state."
  ([] (init-disco-state {}))
  ([{:keys [seeds max-entries single-seed-lab-override?]
     :or {seeds #{} max-entries 256 single-seed-lab-override? false}}]
   {:floor-ready? false
    :cold-boot? false
    :single-seed-lab-override? (boolean single-seed-lab-override?)
    :floor-generation 0
    :max-entries (max 1 (long max-entries))
    :seeds (set seeds)
    :pending-cold {}
    :hwm {}
    :tick 0}))

(defn build-floor-snapshot
  "Builds a generation-tagged anti-rollback floor snapshot `{:generation :floors}`
   for shell persistence. NEVER persists runtime liveness (`:connected?` / `:connection-error`)."
  [disco generation]
  {:generation (long (or generation (:floor-generation disco) 0))
   :floors (into {}
                 (map (fn [[pk entry]]
                        [pk {:seq (long (:seq entry 0))
                             :cid (:cid entry)}]))
                 (:hwm disco))})

(defn- valid-floor-snapshot?
  [snap cur-gen]
  (and (map? snap)
       (integer? (:generation snap))
       (>= (long (:generation snap)) (long (or cur-gen 0)))
       (map? (:floors snap))
       (not (contains? snap :connected?))
       (not (contains? snap :connection-error))
       (every? (fn [[pk v]]
                 (and (string? pk)
                      (not (str/blank? pk))
                      (map? v)
                      (integer? (:seq v))
                      (>= (long (:seq v)) 0)
                      (string? (:cid v))))
               (:floors snap))))

(defn- evict-lru-if-needed
  [hwm seeds max-entries]
  (if (<= (count hwm) max-entries)
    hwm
    (let [evictable (->> hwm
                         (remove (fn [[pk _]] (contains? seeds pk)))
                         (sort-by (fn [[pk entry]] [(long (or (:last-used entry) 0)) (str pk)])))
          to-drop (max 0 (- (count hwm) max-entries))
          drop-keys (map first (take to-drop evictable))]
      (apply dissoc hwm drop-keys))))

(defn select-transports
  "Pure runtime-filtered transport selector. Browser runtimes (`:browser`) dial ONLY
   `#{:webrtc :http-relay}` (never `:tcp` or `:udp`); every skipped entry emits a
   counted `:diagnose` effect."
  [disco pk runtime]
  (let [entry (get-in disco [:hwm pk])
        raw-transports (vec (or (:transports entry) []))
        browser? (= :browser runtime)]
    (if (empty? raw-transports)
      {:transports []
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason :no-transports-available
                  :peer-pk pk
                  :runtime runtime}]}
      (let [allowed (if browser?
                      (filterv #(contains? browser-allowed-transports (:kind %)) raw-transports)
                      raw-transports)
            skipped (if browser?
                      (filterv #(not (contains? browser-allowed-transports (:kind %))) raw-transports)
                      [])
            skip-effs (mapv (fn [t]
                              {:effect :diagnose
                               :type :diagnose
                               :reason :transport-filtered-for-runtime
                               :peer-pk pk
                               :runtime runtime
                               :kind (:kind t)})
                            skipped)]
        {:transports allowed
         :effects skip-effs}))))

(defn transport->dial-candidate
  "Converts a `:network/transport` descriptor entry into a canonical dial candidate string,
   or returns `nil` if unparseable."
  [entry]
  (when (map? entry)
    (let [ep (or (:endpoint entry) (:url entry) (:addr entry))]
      (cond
        (and (string? ep) (not (str/blank? ep)))
        (str/trim ep)

        (and (string? (:host entry)) (:port entry))
        (let [scheme (case (:kind entry)
                       :http-relay "https"
                       :webrtc "webrtc"
                       :tcp "tcp"
                       :udp "udp"
                       (name (or (:kind entry) :https)))]
          (str scheme "://" (str/trim (:host entry)) ":" (:port entry)))

        :else nil))))

(defn- browser-disallowed-candidate?
  [cand-str]
  (let [s (str/lower-case (str/trim (str cand-str)))]
    (or (str/starts-with? s "tcp://")
        (str/starts-with? s "udp://"))))

(defn plan-dial-targets
  "Pure BIP-042 Stage 1 dial-path planner.
   Selects runtime-allowed `:network/transport` descriptors for `peer-pk` via
   `select-transports`, prepends them ahead of deduplicated `fallback-candidates`,
   and enforces `:browser` exclusion of raw `tcp://`/`udp://` fallbacks with counted
   `:diagnose` effects."
  [disco peer-pk runtime fallback-candidates]
  (let [{:keys [transports effects]} (select-transports disco peer-pk runtime)
        discovered (vec (keep transport->dial-candidate transports))
        browser? (= :browser runtime)
        raw-fallbacks (vec (keep (fn [c]
                                   (when (and (string? c) (not (str/blank? c)))
                                     (str/trim c)))
                                 (or fallback-candidates [])))
        [allowed-fb fb-effs]
        (if-not browser?
          [raw-fallbacks []]
          (reduce (fn [[acc effs] c]
                    (if (browser-disallowed-candidate? c)
                      [acc (conj effs {:effect :diagnose
                                       :type :diagnose
                                       :reason :transport-filtered-for-runtime
                                       :peer-pk peer-pk
                                       :runtime runtime
                                       :candidate c})]
                      [(conj acc c) effs]))
                  [[] []]
                  raw-fallbacks))
        targets (vec (distinct (concat discovered allowed-fb)))]
    {:targets targets
     :discovered-count (count discovered)
     :effects (vec (concat effects fb-effs))}))

(defn ingest-capability-pointer-response
  "Constructs the pure Rule-4 `conn.cljc` `:disco/descriptor-received` event from a
   fetched capability pointer + blob pair."
  [{:keys [peer-pk pointer blob now-ms seed-id skew-tolerance-ms expected-path]}]
  (cond-> {:type :disco/descriptor-received
           :peer-pk peer-pk
           :pointer pointer
           :blob blob
           :now-ms now-ms
           :seed-id seed-id}
    skew-tolerance-ms (assoc :skew-tolerance-ms skew-tolerance-ms)
    expected-path (assoc :expected-path expected-path)))

(defn transition-disco
  "Pure `(transition disco event) -> [disco' effects]` sub-reducer for BIP-042 Stage 1."
  [disco event]
  (let [disco (merge (init-disco-state) disco)
        ev-type (:type event)]
    (case ev-type
      :floor-loaded
      (let [gen (long (or (:generation event) (:floor-generation disco) 0))
            max-e (long (or (:max-entries event) (:max-entries disco) 256))
            seeds (if (contains? event :seeds) (set (:seeds event)) (:seeds disco))
            lab-override? (boolean (or (:single-seed-lab-override? event)
                                       (:single-seed-lab-override? disco)))]
        (cond
          (:cold? event)
          (let [d1 (assoc disco
                          :floor-ready? true
                          :cold-boot? true
                          :single-seed-lab-override? lab-override?
                          :floor-generation gen
                          :max-entries (max 1 max-e)
                          :seeds seeds)
                effs (if lab-override?
                       [{:effect :diagnose
                         :type :diagnose
                         :reason :single-seed-cold-boot
                         :generation gen}]
                       [])]
            [d1 effs])

          (valid-floor-snapshot? (:snapshot event) (:floor-generation disco))
          (let [snap (:snapshot event)
                floors (:floors snap)
                hwm (evict-lru-if-needed
                     (into {}
                           (map (fn [[pk {:keys [seq cid]}]]
                                  [pk {:seq (long seq) :cid cid :transports [] :last-used 0}]))
                           floors)
                     seeds
                     (max 1 max-e))]
            [(assoc disco
                    :floor-ready? true
                    :cold-boot? false
                    :floor-generation (long (:generation snap))
                    :max-entries (max 1 max-e)
                    :seeds seeds
                    :hwm hwm)
             []])

          :else
          [(assoc disco :floor-ready? false)
           [{:effect :diagnose
             :type :diagnose
             :reason :floor-snapshot-invalid
             :generation gen}]]))

      :descriptor-received
      (let [{:keys [peer-pk blob pointer current-epoch skew-epochs now-ms seed-id skew-tolerance-ms]} event
            expected-path (or (:expected-path event)
                              (str "capability/" peer-pk "/transport"))
            existing (get-in disco [:hwm peer-pk])
            min-seq (if existing (long (:seq existing 0)) 0)
            unpacked (storage/unpack-capability-descriptor
                      (cond-> {:blob blob
                               :pointer pointer
                               :min-expected-seq min-seq
                               :expected-path expected-path
                               :hwm-entry existing
                               :now-ms now-ms
                               :skew-tolerance-ms (or skew-tolerance-ms default-skew-tolerance-ms)}
                        (some? current-epoch) (assoc :current-epoch current-epoch)
                        (some? skew-epochs) (assoc :skew-epochs skew-epochs)))]
        (if-not (:ok? unpacked)
          [disco [(or (:diagnose unpacked)
                      {:effect :diagnose
                       :type :diagnose
                       :reason (or (:error unpacked) :invalid-capability-descriptor)
                       :peer-pk peer-pk})]]
          (let [cap (:capability unpacked)
                seq-num (long (:seq unpacked))
                cid (:cid unpacked)
                transports (vec (or (get-in cap [:capability/metadata :transports]) []))
                next-tick (inc (long (:tick disco 0)))
                need-quorum? (and (:cold-boot? disco)
                                  (nil? existing)
                                  (not (:single-seed-lab-override? disco)))
                commit-fn (fn [d]
                            (let [hwm' (-> (:hwm d)
                                           (assoc peer-pk {:seq seq-num
                                                           :cid cid
                                                           :transports transports
                                                           :last-used next-tick})
                                           (evict-lru-if-needed (:seeds d) (:max-entries d)))]
                              [(-> d
                                   (assoc :hwm hwm' :tick next-tick)
                                   (update :pending-cold dissoc peer-pk))
                               []]))]
            (if-not need-quorum?
              (commit-fn disco)
              (let [sid (or seed-id :unknown-seed)
                    key-pair [seq-num cid]
                    prev-votes (get-in disco [:pending-cold peer-pk key-pair] #{})
                    votes (conj prev-votes sid)]
                (if (>= (count votes) 2)
                  (commit-fn disco)
                  [(assoc-in disco [:pending-cold peer-pk key-pair] votes)
                   [{:effect :diagnose
                     :type :diagnose
                     :reason :cold-boot-awaiting-seed-quorum
                     :peer-pk peer-pk
                     :agreeing-seeds (count votes)}]]))))))

      [disco [{:effect :diagnose
               :type :diagnose
               :reason :unknown-disco-event
               :event-type ev-type}]])))
