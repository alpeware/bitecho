(ns bitecho.sync.core
  "Uniform Periodic Sync & F-EPOCH-1 Loud-Stall Contract (BIP-022 Stage B, Row 5; Rules 2, 4, 5).
   Single pure generation-tagged `.cljc` reducer shared identically across Browser, Node.js Light,
   and JVM Light shells."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.observability.core :as obs]
            [bitecho.primitive.blob :as chunk-const]
            [bitecho.primitive.envelope :as admit]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.registry :as registry]
            [clojure.string :as str]))

(def default-sync-interval-ms
  "Unified periodic sync cadence (15s) across Node.js, JVM, and Browser (:visible)."
  15000)

(def min-sync-interval-ms
  "Minimum allowed periodic sync interval (1s)."
  1000)

(def browser-hidden-sync-interval-ms
  "Throttled periodic sync cadence (180s) when Browser tab visibilityState is hidden."
  180000)

(def default-fetch-timeout-ms
  "Default per-tick quorum sync fetch timeout (10s)."
  10000)

(def default-stall-threshold-ms
  "Default BIP-019 S3 F-EPOCH-1 stall threshold (180s)."
  180000)

(defn init-sync-state
  "Initializes single-authority generation-tagged periodic sync + F-EPOCH-1 stall state.
   Options: {:generation 1 :enabled? true :interval-ms 15000 :hidden-interval-ms 180000
             :stall-threshold-ms 180000 :fetch-timeout-ms 10000 :visibility :visible :role :single}."
  ([] (init-sync-state nil))
  ([opts]
   {:generation (max 1 (schema/long0 (:generation opts) 1))
    :network-generation (max 1 (schema/long0 (:network-generation opts) 1))
    :enabled? (if (contains? opts :enabled?) (boolean (:enabled? opts)) true)
    :interval-ms (max min-sync-interval-ms (schema/long0 (:interval-ms opts) default-sync-interval-ms))
    :hidden-interval-ms (max min-sync-interval-ms (schema/long0 (:hidden-interval-ms opts) browser-hidden-sync-interval-ms))
    :stall-threshold-ms (max 1 (schema/long0 (:stall-threshold-ms opts) default-stall-threshold-ms))
    :fetch-timeout-ms (max 100 (schema/long0 (:fetch-timeout-ms opts) default-fetch-timeout-ms))
    :visibility (if (= :hidden (:visibility opts)) :hidden :visible)
    :role (or (:role opts) :single)
    :in-flight? false
    :active-fetch-gen nil
    :last-finalized-epoch nil
    :last-advanced-ms nil
    :stalled? false
    :stall-started-ms nil
    :stall-duration-ms 0
    :last-tick-ms nil
    :sleep-wake-gap-detected? false
    :last-sleep-wake-gap-ms nil
    :last-error nil
    :diagnostics {:stale-auto-sync-callback 0
                  :ignored-stale 0
                  :auto-sync-tick-skipped-in-flight 0
                  :auto-sync-stalled 0
                  :finalized-epoch-stalled 0
                  :auto-sync-failed 0
                  :auto-sync-timeout 0}}))

(defn effective-interval-ms
  "Returns active cadence (ms): `:hidden-interval-ms` when `:visibility` is `:hidden`, else `:interval-ms`."
  [sync-state]
  (let [st (or sync-state (init-sync-state))]
    (if (= :hidden (:visibility st))
      (schema/long0 (:hidden-interval-ms st) browser-hidden-sync-interval-ms)
      (schema/long0 (:interval-ms st) default-sync-interval-ms))))

(defn- build-auto-sync-event
  [{:keys [ok? synced? stalled? stall-duration-ms finalized-epoch balance spendable error]}]
  (cond-> {"event" "auto-sync"
           "ok" (boolean ok?)
           "synced" (boolean synced?)
           "stalled" (boolean stalled?)
           "stall_duration_ms" (schema/long0 stall-duration-ms)}
    (some? finalized-epoch) (assoc "finalized_epoch" (long finalized-epoch))
    (some? balance) (assoc "balance" (long balance))
    (some? spendable) (assoc "spendable" (long spendable))
    (schema/non-blank-str? error) (assoc "error" error)))

(defn- step-fetch-failure
  [st cur-gen now err reason extra-diag-k]
  (let [threshold-ms (schema/long0 (:stall-threshold-ms st) default-stall-threshold-ms)
        prev-adv-ms (:last-advanced-ms st)
        anchor-ms (long (or prev-adv-ms now))
        frozen-ms (max 0 (- now anchor-ms))
        stalled? (and (some? prev-adv-ms) (>= frozen-ms threshold-ms))
        stall-start (when stalled? (schema/long0 (:stall-started-ms st) anchor-ms))
        st' (cond-> (-> st
                        (assoc :in-flight? false :active-fetch-gen nil :last-advanced-ms anchor-ms
                               :stalled? stalled? :stall-started-ms stall-start
                               :stall-duration-ms frozen-ms :last-error err)
                        (schema/record-diag :auto-sync-failed))
              extra-diag-k (schema/record-diag extra-diag-k)
              stalled? (-> (schema/record-diag :auto-sync-stalled)
                           (schema/record-diag :finalized-epoch-stalled)))
        diag (cond-> {:fx/type :fx/diagnose :reason reason :generation cur-gen}
               (= reason :auto-sync-failed) (assoc :error err))
        stall-diag (when stalled?
                     {:fx/type :fx/diagnose :reason :auto-sync-stalled
                      :alias-reason :finalized-epoch-stalled :finalized-epoch (:last-finalized-epoch st')
                      :stall-duration-ms frozen-ms :threshold-ms threshold-ms :generation cur-gen})
        ev (build-auto-sync-event {:ok? false :synced? false :stalled? stalled?
                                   :stall-duration-ms frozen-ms
                                   :finalized-epoch (:last-finalized-epoch st') :error err})]
    [st' (cond-> [diag] stall-diag (conj stall-diag) true (conj {:fx/type :fx/emit :op :event :event ev}))]))

(defn- sync-timer-fx [st gen]
  {:fx/type :fx/timer :op :set :timer-id :auto-sync :interval-ms (effective-interval-ms st) :generation gen})

(defn- fetch-and-timer-fx [st gen reason]
  [{:fx/type :fx/send :op :envelope :call-op :fetch-quorum-sync :generation gen
    :timeout-ms (schema/long0 (:fetch-timeout-ms st) default-fetch-timeout-ms) :reason reason}
   (sync-timer-fx st gen)])

(defn step-auto-sync
  "Pure generation-tagged reducer `(step-auto-sync sync-state event) -> [new-sync-state effects]`.
   Replaces divergent Node, JVM, and Browser sync/stall loops (Rules 2, 4, 5)."
  [sync-state event]
  (let [st (or sync-state (init-sync-state))
        ev-type (:type event)
        cur-gen (schema/long0 (:generation st) 1)
        ev-gen (:generation event)
        stale? (and (not= ev-type :stop)
                    (some? ev-gen)
                    (< (long ev-gen) cur-gen))]
    (if stale?
      (let [st' (-> st
                    (schema/record-diag :stale-auto-sync-callback)
                    (schema/record-diag :ignored-stale))
            diag {:fx/type :fx/diagnose
                  :reason :stale-auto-sync-callback
                  :event-type ev-type
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}]
        [st' [diag]])
      (case ev-type
        :tick
        (let [vis (if (contains? event :visibility)
                    (if (= :hidden (:visibility event)) :hidden :visible)
                    (:visibility st))
              tick-now (when (and (some? (:now-ms event)) (pos? (long (:now-ms event))))
                         (long (:now-ms event)))
              gap (when tick-now
                    (obs/detect-sleep-wake-gap (:last-tick-ms st) tick-now))
              st-vis (cond-> (assoc st :visibility vis)
                       tick-now (assoc :last-tick-ms tick-now)
                       (:detected? gap) (assoc :sleep-wake-gap-detected? true
                                               :last-sleep-wake-gap-ms (:gap-ms gap)))
              active? (if (contains? event :active?) (boolean (:active? event)) true)]
          (cond
            (or (not (:enabled? st-vis)) (not active?))
            [st-vis (if (:enabled? st-vis) [(sync-timer-fx st-vis cur-gen)] [])]

            (= :secondary (:role st-vis))
            ;; Row 10 secondary-tab quiescence: never fire fetch-quorum-sync while non-leader
            [st-vis [(sync-timer-fx st-vis cur-gen)]]

            (:in-flight? st-vis)
            (let [st' (schema/record-diag st-vis :auto-sync-tick-skipped-in-flight)]
              [st' [{:fx/type :fx/diagnose :reason :auto-sync-tick-skipped-in-flight :generation cur-gen}
                    (sync-timer-fx st' cur-gen)]])

            :else
            (let [st' (assoc st-vis :in-flight? true :active-fetch-gen cur-gen)]
              [st' (fetch-and-timer-fx st' cur-gen :periodic-tick)])))

        :fetch-ok
        (let [fin (schema/long0 (:finalized-epoch event))
              now (max 0 (schema/long0 (:now-ms event)))
              head-ep (when (some? (:head-epoch event)) (long (:head-epoch event)))
              bal (:balance event)
              spend (:spendable event)
              threshold-ms (max 1 (schema/long0 (:stall-threshold-ms st) default-stall-threshold-ms))
              ev-net-gen (when (some? (:network-generation event)) (max 1 (long (:network-generation event))))
              prev-net-gen (schema/long0 (:network-generation st) 1)
              net-gen-advanced? (or (boolean (:network-generation-reset? event))
                                    (and (some? ev-net-gen) (> ev-net-gen prev-net-gen)))
              eff-net-gen (if (some? ev-net-gen) (max prev-net-gen ev-net-gen) prev-net-gen)
              prev-fin (:last-finalized-epoch st)
              prev-adv-ms (:last-advanced-ms st)
              advanced? (or net-gen-advanced?
                            (nil? prev-fin)
                            (zero? (long prev-fin))
                            (> fin (long prev-fin)))]
          (if advanced?
            (let [st' (assoc st
                             :network-generation eff-net-gen
                             :in-flight? false
                             :active-fetch-gen nil
                             :last-finalized-epoch fin
                             :last-advanced-ms now
                             :stalled? false
                             :stall-started-ms nil
                             :stall-duration-ms 0
                             :last-error nil)
                  ev (build-auto-sync-event {:ok? true
                                             :synced? true
                                             :stalled? false
                                             :stall-duration-ms 0
                                             :finalized-epoch fin
                                             :balance bal
                                             :spendable spend})]
              [st' [{:fx/type :fx/emit :op :event :event ev}]])
            (let [anchor-ms (long (or prev-adv-ms now))
                  frozen-ms (max 0 (- now anchor-ms))]
              (if (and (pos? fin) (>= frozen-ms threshold-ms))
                (let [stall-start (schema/long0 (:stall-started-ms st) anchor-ms)
                      obs-lag (when (some? head-ep) (max 0 (- head-ep fin)))
                      diag {:fx/type :fx/diagnose
                            :reason :auto-sync-stalled
                            :alias-reason :finalized-epoch-stalled
                            :finalized-epoch fin
                            :observed-lag obs-lag
                            :stall-duration-ms frozen-ms
                            :threshold-ms threshold-ms
                            :generation cur-gen}
                      st' (-> st
                              (assoc :network-generation eff-net-gen
                                     :in-flight? false
                                     :active-fetch-gen nil
                                     :last-finalized-epoch (long prev-fin)
                                     :last-advanced-ms anchor-ms
                                     :stalled? true
                                     :stall-started-ms stall-start
                                     :stall-duration-ms frozen-ms
                                     :last-error "auto-sync-stalled")
                              (schema/record-diag :auto-sync-stalled)
                              (schema/record-diag :finalized-epoch-stalled))
                      ev (build-auto-sync-event {:ok? false
                                                 :synced? false
                                                 :stalled? true
                                                 :stall-duration-ms frozen-ms
                                                 :finalized-epoch fin
                                                 :balance bal
                                                 :spendable spend
                                                 :error "auto-sync-stalled"})]
                  [st' [diag {:fx/type :fx/emit :op :event :event ev}]])
                (let [st' (assoc st
                                 :network-generation eff-net-gen
                                 :in-flight? false
                                 :active-fetch-gen nil
                                 :last-finalized-epoch (long prev-fin)
                                 :last-advanced-ms anchor-ms
                                 :stalled? false
                                 :stall-started-ms nil
                                 :stall-duration-ms frozen-ms
                                 :last-error nil)
                      ev (build-auto-sync-event {:ok? true
                                                 :synced? true
                                                 :stalled? false
                                                 :stall-duration-ms frozen-ms
                                                 :finalized-epoch fin
                                                 :balance bal
                                                 :spendable spend})]
                  [st' [{:fx/type :fx/emit :op :event :event ev}]])))))

        :fetch-error
        (step-fetch-failure st cur-gen (schema/long0 (:now-ms event))
                            (str (or (:error event) "auto-sync-failed"))
                            :auto-sync-failed nil)

        :timeout
        (step-fetch-failure st cur-gen (schema/long0 (:now-ms event))
                            "auto-sync-timeout" :auto-sync-timeout :auto-sync-timeout)

        :visibility-change
        (let [prev-vis (:visibility st)
              next-vis (if (= :hidden (:visibility event)) :hidden :visible)
              st-vis (assoc st :visibility next-vis)
              resume? (and (= :hidden prev-vis)
                           (= :visible next-vis)
                           (:enabled? st-vis)
                           (not= :secondary (:role st-vis))
                           (not (:in-flight? st-vis)))]
          (if resume?
            (let [st' (assoc st-vis :in-flight? true :active-fetch-gen cur-gen)]
              [st' (fetch-and-timer-fx st' cur-gen :visibility-resume)])
            [st-vis (if (:enabled? st-vis) [(sync-timer-fx st-vis cur-gen)] [])]))

        :online
        (if (and (:enabled? st) (not= :secondary (:role st)) (not (:in-flight? st)))
          (let [st' (assoc st :in-flight? true :active-fetch-gen cur-gen)]
            [st' (fetch-and-timer-fx st' cur-gen :online-resume)])
          [st []])

        :role-change
        (let [prev-role (:role st)
              next-role (or (:role event) :single)]
          (cond
            (and (= :secondary prev-role) (#{:leader :single} next-role))
            (let [next-gen (inc cur-gen)
                  st-base (assoc st :role next-role :generation next-gen :in-flight? false :active-fetch-gen nil)]
              (if (:enabled? st-base)
                (let [st' (assoc st-base :in-flight? true :active-fetch-gen next-gen)]
                  [st' (fetch-and-timer-fx st' next-gen :leader-promotion)])
                [st-base []]))

            (and (not= :secondary prev-role) (= :secondary next-role))
            (let [next-gen (inc cur-gen)
                  st' (assoc st
                             :role :secondary
                             :generation next-gen
                             :in-flight? false
                             :active-fetch-gen nil)]
              [st' [{:fx/type :fx/timer :op :cancel :timer-id :auto-sync :generation next-gen}]])

            :else
            [(assoc st :role next-role) []]))

        :stop
        (let [next-gen (inc cur-gen)
              st' (assoc st
                         :generation next-gen
                         :enabled? false
                         :in-flight? false
                         :active-fetch-gen nil)]
          [st' [{:fx/type :fx/timer :op :cancel :timer-id :auto-sync :generation next-gen}]])

        ;; Unknown event -> zero silent failures (Rule 5)
        (let [st' (schema/record-diag st :ignored-stale)
              diag {:fx/type :fx/diagnose
                    :reason :unknown-sync-event
                    :event-type ev-type
                    :generation cur-gen}]
          [st' [diag]])))))

;; =============================================================================
;; BIP-081 W6 (CC-3a): Pure Kernel Quorum Chain-State Reducer & Shadow-Trace Gate
;; =============================================================================

(defn- build-http-chain-state-url [relay-url pubkey nonce]
  (let [base (str (str/replace (str (or relay-url "https://ns1.bitecho.org")) #"/+$" "") "/relay/v1/chain-state")
        qs (str/join "&" (keep (fn [[k v]] (when (schema/non-blank-str? v) (str k "=" v))) [["pubkey" pubkey] ["nonce" nonce]]))]
    (if (seq qs) (str base "?" qs) base)))

(defn- check-quorum-stall [state now-ms stall-threshold-ms err-code]
  (let [{:keys [last-advanced-ms finalized-epoch]} (get-in state [:durable :quorum-sync])
        thresh (max 1 (long (or stall-threshold-ms default-stall-threshold-ms)))
        frozen (max 0 (- now-ms (long (or last-advanced-ms now-ms))))
        stalled? (and (some? last-advanced-ms) (>= frozen thresh))]
    [(update-in state [:ephemeral :quorum-sync] merge
                {:in-flight? false :stalled? stalled? :stall-duration-ms frozen :last-error (when err-code (name err-code))})
     (cond-> []
       err-code (conj (schema/diag-fx err-code {:finalized-epoch finalized-epoch :stall-duration-ms frozen}))
       stalled? (conj (schema/diag-fx :finalized-epoch-stalled {:finalized-epoch finalized-epoch :stall-duration-ms frozen :threshold-ms thresh})))]))

(defn step-quorum-chain-state
  "BIP-081 W6 (CC-3a): Pure Sans-IO kernel quorum chain-state reducer (`:sync/{tick,quorum-ok,failed}`)."
  [state {:keys [op] :as ev}]
  (let [dur (get-in state [:durable :quorum-sync])
        eph (get-in state [:ephemeral :quorum-sync])
        now-ms (schema/long0 (:now-ms ev))
        http-fb (fn [cause]
                  [(update-in state [:ephemeral :quorum-sync] merge {:in-flight? true :transport :http})
                   [(schema/diag-fx :chain-state-http-fallback {:cause cause})
                    {:fx/type :fx/http :op :request :pool :control :method :get
                     :url (build-http-chain-state-url (:relay-url ev) (:pubkey ev) (:nonce ev))}]])]
    (case op
      :sync/tick
      (let [peers (vec (or (:open-peers ev) []))
            relay-only? (boolean (:relay-only? ev))]
        (cond
          (:in-flight? eph) [state [(schema/diag-fx :sync-tick-skipped-in-flight {:transport (:transport eph)})]]
          (and (not relay-only?) (seq peers))
          [(update-in state [:ephemeral :quorum-sync] merge {:in-flight? true :transport :wire})
           [{:fx/type :fx/send :op :envelope :to (first peers)
             :payload {:type :rpc-req :op :chain-state :pubkey (:pubkey ev) :nonce (:nonce ev)}}]]
          :else (http-fb (if relay-only? :relay-only :no-open-peers))))

      :sync/quorum-ok
      (let [validators (or (:validators ev) #{})
            threshold (max 1 (schema/long0 (:threshold ev) 1))
            best (->> (group-by #(schema/long0 (:finalized-epoch %)) (or (:snapshots ev) []))
                      (filter (fn [[_ grp]]
                                (let [payload (:payload-bytes (first grp))
                                      sigs (into {} (keep #(when (and (:pubkey %) (:signature %)) [(:pubkey %) (:signature %)]) grp))]
                                  (and payload (seq sigs) (true? (:ok? (principal/verify-threshold validators payload sigs threshold {:skip-context-wrap? true})))))))
                      (sort-by (comp - key))
                      first)]
        (if-not best
          (check-quorum-stall state now-ms (:stall-threshold-ms ev) :quorum-verification-failed)
          (let [[fin-ep grp] best
                prev-fin (:finalized-epoch dur)]
            (if (or (nil? prev-fin) (> fin-ep (long prev-fin)))
              [(-> state
                   (update-in [:durable :quorum-sync] merge
                              {:finalized-epoch fin-ep :head-epoch (reduce max fin-ep (map #(schema/long0 (:head-epoch %)) grp)) :last-advanced-ms now-ms})
                   (update-in [:ephemeral :quorum-sync] merge {:in-flight? false :stalled? false :stall-duration-ms 0 :last-error nil}))
               [{:fx/type :fx/emit :op :event :topic :stdout
                 :event {:type :sync/quorum-updated :finalized-epoch fin-ep :transport (or (:transport ev) :http)}}]]
              (check-quorum-stall state now-ms (:stall-threshold-ms ev) nil)))))

      :sync/failed
      (if (and (= :wire (:transport ev)) (schema/non-blank-str? (:relay-url ev)))
        (http-fb (or (:error ev) :wire-failed))
        (check-quorum-stall state now-ms (:stall-threshold-ms ev) :quorum-sync-failed))

      [state [(schema/diag-fx :unknown-quorum-sync-op {:op op})]])))

(defn compare-shadow-trace
  "BIP-081 W6 (CC-3a) Shadow-Trace Recorder: compares `legacy-summary` vs `kernel-summary`
   for `scope`. Returns `[state []]` on parity (0 divergences) or increments
   `[:diagnostics :causes :shadow-divergence]` and emits a counted `:shadow-divergence`
   `:fx/diagnose` effect on any mismatch."
  [state scope legacy-summary kernel-summary]
  (if (= legacy-summary kernel-summary)
    [state []]
    (let [diag (schema/diag-fx :shadow-divergence {:scope scope :legacy legacy-summary :kernel kernel-summary})
          st' (-> state
                  (update-in [:diagnostics :dropped] schema/inc0)
                  (update-in [:diagnostics :causes :shadow-divergence] schema/inc0))]
      [st' [diag]])))

(def ^:private relay-wire-admit-stages
  [(fn [st {:keys [hex-frame]}]
     (if (and (string? hex-frame) (pos? (count hex-frame)) (even? (count hex-frame))
              (<= (count hex-frame) 524288) (re-matches #"[0-9a-f]+" hex-frame))
       [st {:verdict :admit :ok? true} []]
       [st {:verdict :deny :ok? false :error :relay-frame-malformed}
        [(schema/diag-fx :relay-frame-malformed {:frame-len (if (string? hex-frame) (count hex-frame) 0)})]]))
   (fn [st {:keys [frame-id now-ms]}]
     (let [cap (long (or (get-in st [:durable :relay-client :seen-window-cap]) 2048))
           raw (get-in st [:durable :relay-client :seen-window])
           reg (if (and (map? raw) (map? (:entries raw)))
                 raw
                 (registry/create-registry {:name :relay/seen-window :max-entries cap :policy :fifo}))]
       (if (registry/contains-key? reg frame-id)
         [st {:verdict :deny :ok? false :error :relay-frame-duplicate}
          [(schema/diag-fx :relay-frame-duplicate {:frame-id frame-id})]]
         (let [[reg' evict-fx] (registry/put reg frame-id true (schema/long0 now-ms))]
           [(assoc-in st [:durable :relay-client :seen-window] reg')
            {:verdict :admit :ok? true} evict-fx]))))])

(defn step-relay-client
  "BIP-081 W6 (CC-3a): Pure Sans-IO kernel relay-client reducer (`:relay/{tick,poll-ok,ack-ok,failed}`)."
  [state {:keys [op genesis-cid scope generation] :as ev}]
  (let [dur (get-in state [:durable :relay-client])
        eph (get-in state [:ephemeral :relay-client])
        since-mseq (schema/long0 (:since-mseq dur))
        since-bseq (schema/long0 (:since-bseq dur))
        active-idx (schema/long0 (:active-relay-idx eph))
        base-crypto {:fx/type :fx/crypto :op :sign :genesis-cid genesis-cid
                     :scope (or scope :relay) :generation (long (or generation 1))}
        seq-of (fn [m & ks] (when (map? m) (some #(let [v (get m %)] (when (integer? v) (long v))) ks)))]
    (case op
      :relay/tick
      (let [urls (vec (or (:relay-urls ev) ["https://ns1.bitecho.org"]))
            r-url (nth urls (mod active-idx (max 1 (count urls))))
            open? (and (= :open (:conn-phase ev)) (pos? (schema/long0 (:open-mesh-peers ev))))]
        (cond
          (= :secondary (:instance-role ev)) [state []]
          (and open? (not (:force-boot-catchup? ev))) [(assoc-in state [:ephemeral :relay-client :poll-gate] :webrtc) []]
          (:in-flight? eph) [state [(schema/diag-fx :relay-poll-skipped-in-flight {:relay-url r-url})]]
          :else
          (let [ep (schema/long0 (:poll-epoch ev))
                nonce (or (:nonce ev) (str "poll-" (schema/long0 (:now-ms ev))))
                pk (str (:pubkey ev))]
            [(update-in state [:ephemeral :relay-client] merge {:in-flight? true :poll-gate :http :active-relay-url r-url})
             (cond-> []
               (and (= :webrtc (:poll-gate eph)) (not open?)) (conj (schema/diag-fx :webrtc-to-http-fallback {:relay-url r-url}))
               true (conj (assoc base-crypto :req-id (str "relay-poll-" nonce)
                                 :payload (fressian/utf8->bytes (str "relay-poll-v2|" pk "|" since-mseq "|" since-bseq "|" ep "|" nonce))
                                 :intent {:relay-op :relay-poll :relay-url r-url :pubkey pk :since-seq since-mseq
                                          :since-broadcast-seq since-bseq :poll-epoch ep :nonce nonce :subnets (:subnets ev)})))])))

      :relay/poll-ok
      (let [msgs (vec (or (:messages ev) []))
            bcasts (vec (or (:broadcasts ev) []))
            [st-in admitted ingest-fx]
            (reduce (fn [[st adm afx] item]
                      (let [raw (when (map? item) (schema/kget item :envelope_hex :envelope "envelope_hex" "envelope"))
                            hx (when (schema/non-blank-str? raw) (schema/lower-trim raw))
                            fid (when (and hx (even? (count hx)) (re-matches #"[0-9a-f]+" hx))
                                  (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes hx))))
                            [st' v fx1] (admit/admit :wire st {:hex-frame hx :frame-id fid} {:stages relay-wire-admit-stages})]
                        [st' (if (:ok? v) (conj adm {:item item :hex hx :frame-id fid}) adm) (into afx fx1)]))
                    [state [] []] (into msgs bcasts))
            cm (reduce #(max %1 (or (seq-of %2 :relay_seq :relay-seq "relay_seq" "relay-seq") 0)) since-mseq msgs)
            cb (max (schema/long0 (:last-broadcast-seq ev))
                    (reduce #(max %1 (or (seq-of %2 :broadcast_seq :broadcast-seq "broadcast_seq" "broadcast-seq") 0)) since-bseq bcasts))
            peek? (boolean (:peek? ev))
            nm (if peek? since-mseq (max since-mseq cm))
            nb (if peek? since-bseq (max since-bseq cb))
            adv? (and (not peek?) (or (> nm since-mseq) (> nb since-bseq)))
            st1 (-> st-in
                    (update-in [:durable :relay-client] merge {:since-mseq nm :since-bseq nb})
                    (update-in [:ephemeral :relay-client] merge (cond-> {:in-flight? false :last-error nil} adv? (assoc :ack-in-flight? true))))
            nonce (or (:nonce ev) (str "ack-" (schema/long0 (:now-ms ev))))
            pk (str (:pubkey ev))
            ep (schema/long0 (:poll-epoch ev))]
        [st1 (cond-> ingest-fx
               (seq admitted) (conj {:fx/type :fx/emit :op :event :topic :stdout
                                     :event {:type :relay/ingested :count (count admitted) :since-mseq nm :since-bseq nb}})
               adv? (conj (assoc base-crypto :req-id (str "relay-ack-" nonce)
                                 :payload (fressian/utf8->bytes (str "relay-ack-v2|" pk "|" nm "|" nb "|" ep "|" nonce))
                                 :intent {:relay-op :relay-ack :relay-url (:relay-url ev) :pubkey pk
                                          :ack-seq nm :ack-broadcast-seq nb :poll-epoch ep :nonce nonce})))])

      :relay/ack-ok
      [(update-in state [:ephemeral :relay-client] merge
                  {:last-acked-seq (max (schema/long0 (:last-acked-seq eph)) (schema/long0 (:ack-seq ev)))
                   :last-acked-broadcast-seq (max (schema/long0 (:last-acked-broadcast-seq eph)) (schema/long0 (:ack-broadcast-seq ev)))
                   :ack-in-flight? false})
       []]

      :relay/failed
      (let [ph (or (:phase ev) :poll)]
        [(update-in state [:ephemeral :relay-client] merge
                    {:in-flight? false :ack-in-flight? false :active-relay-idx (inc active-idx)
                     :last-error (str (or (:error ev) "relay-failed"))})
         [(schema/diag-fx (if (= :ack ph) :relay-ack-failed :broadcast-poll-failed)
                          {:relay-url (:relay-url ev) :phase ph :status-code (:status-code ev) :error (:error ev)})]])

      [state []])))

(def ^:const max-hydration-depth
  "BIP-081 W7 (CC-3b): Hard ceiling on P5 Record delta-chain hydration walk depth."
  16)

(defn- hydration-fetch-fx
  [req-id cid relay-url peer]
  (let [cas-fx {:fx/type :fx/cas :op :get :tier :hot :cid cid :req-id req-id}
        net-fx (if (schema/non-blank-str? relay-url)
                 {:fx/type :fx/http :op :request :pool :bulk
                  :url (str (str/replace (str/trim relay-url) #"/+$" "") "/artifact/v1/blob/" cid)
                  :method :get :req-id req-id}
                 {:fx/type :fx/send :op :envelope :to (or peer :validators)
                  :envelope {:type :hydration-fetch :req-id req-id :cid cid}})]
    [cas-fx net-fx]))

(defn step-hydration
  "BIP-081 W7 (CC-3b): Pure Sans-IO kernel read-through hydration reducer
   (`:hydration/{start,chunk-ok,failed}`). Walks P5 Record delta chain (depth <= 16),
   validates `:bitecho/tree-v1` manifests via `chunk-constants/validate-tree-v1` +
   `chunk-constants/tree-v1-cid`, and emits `:fx/cas` + `:fx/send` / `:fx/http`."
  [state {:keys [op req-id tree cid depth relay-url peer now-ms] :as ev}]
  (let [d (schema/long0 depth)
        ts (schema/long0 now-ms)]
    (case op
      :hydration/start
      (cond
        (> d max-hydration-depth)
        [state [(schema/diag-fx :hydration-depth-exceeded {:req-id req-id :depth d :max-depth max-hydration-depth})]]

        (some? tree)
        (let [vres (chunk-const/validate-tree-v1 tree)]
          (if-not (:ok? vres)
            [state [(schema/diag-fx :hydration-invalid-tree-v1 {:req-id req-id :reason (or (:reason vres) :invalid-tree-v1)})]]
            (let [norm-tree (:tree vres)
                  tcid (chunk-const/tree-v1-cid norm-tree)
                  first-cid (or (:cid (first (:leaves norm-tree))) cid tcid)
                  st' (assoc-in state [:ephemeral :hydration :active req-id]
                                {:req-id req-id :tree-cid tcid :leaf-count (count (:leaves norm-tree))
                                 :depth d :relay-url relay-url :peer peer :started-ms ts})]
              [st' (hydration-fetch-fx req-id first-cid relay-url peer)])))

        (schema/non-blank-str? cid)
        [(assoc-in state [:ephemeral :hydration :active req-id]
                   {:req-id req-id :cid cid :depth d :relay-url relay-url :peer peer :started-ms ts})
         (hydration-fetch-fx req-id cid relay-url peer)]

        :else
        [state [(schema/diag-fx :hydration-invalid-tree-v1 {:req-id req-id :reason :missing-tree-or-cid})]])

      :hydration/chunk-ok
      (let [cur (get-in state [:ephemeral :hydration :active req-id])
            next-d (max d (inc (schema/long0 (:depth cur))))
            next-cid (:next-delta-cid ev)]
        (if (> next-d max-hydration-depth)
          [(update-in state [:ephemeral :hydration :active] dissoc req-id)
           [(schema/diag-fx :hydration-depth-exceeded {:req-id req-id :depth next-d :max-depth max-hydration-depth})]]
          (let [put-fx (cond-> {:fx/type :fx/cas :op :put :tier :hot :cid (or cid (:cid cur) "") :req-id req-id}
                         (some? (:bytes ev)) (assoc :bytes (:bytes ev)))
                eff-relay (or relay-url (:relay-url cur))
                eff-peer (or peer (:peer cur))]
            (if (schema/non-blank-str? next-cid)
              [(assoc-in state [:ephemeral :hydration :active req-id :depth] next-d)
               (into [put-fx] (hydration-fetch-fx req-id next-cid eff-relay eff-peer))]
              [(-> state
                   (update-in [:ephemeral :hydration :active] dissoc req-id)
                   (assoc-in [:ephemeral :hydration :last-completed-ms] ts))
               [put-fx {:fx/type :fx/emit :op :event :topic :stdout
                        :event {:type :hydration/completed :req-id req-id :cid cid :depth next-d}}]]))))

      :hydration/failed
      [(-> state
           (update-in [:ephemeral :hydration :active] dissoc req-id)
           (assoc-in [:ephemeral :hydration :last-error] (str (or (:error ev) "hydration-failed"))))
       [(schema/diag-fx :hydration-failed {:req-id req-id :cid cid :error (or (:error ev) "hydration-failed")})]]

      [state [(schema/diag-fx :unknown-hydration-op {:op op})]])))

(defn redial-backoff-ms
  "Pure monotonic exponential backoff `min(max-ms, base-ms * 2^(max(1, fails) - 1))`."
  [consecutive-failures base-ms max-ms]
  (let [b (long (max 100 (or base-ms 500)))
        cap (long (max b (or max-ms 30000)))
        shift (min 12 (max 0 (dec (long (max 1 consecutive-failures)))))]
    (long (min cap (* b (bit-shift-left 1 shift))))))

(defn step-conn-redial
  "BIP-081 W7 (CC-3b): Unified single-authority generation-tagged connection redial
   & exponential backoff kernel reducer (`:conn/{redial-tick,redial-ok,redial-failed}`)."
  [state {:keys [op generation peer base-backoff-ms max-backoff-ms now-ms] :as ev}]
  (let [conn (or (get-in state [:ephemeral :conn])
                 {:generation 0 :phase :down :consecutive-failures 0 :ignored-stale 0 :next-backoff-ms 0})
        cur-gen (schema/long0 (:generation conn))
        ev-gen (when (some? generation) (long generation))
        stale? (and (not= op :conn/redial-tick) (some? ev-gen) (< ev-gen cur-gen))]
    (if stale?
      [(update-in state [:ephemeral :conn :ignored-stale] schema/inc0)
       [(schema/diag-fx :ignore-stale {:scope :conn :op op :generation ev-gen :current-generation cur-gen})]]
      (case op
        :conn/redial-tick
        (let [next-gen (inc cur-gen)
              prev-peer (:peer conn)
              fx (cond-> []
                   (and (= :open (:phase conn)) (schema/non-blank-str? prev-peer))
                   (conj {:fx/type :fx/stream :op :close :peer prev-peer :generation cur-gen})
                   true (conj {:fx/type :fx/stream :op :open :peer (or peer "default") :generation next-gen}))]
          [(assoc-in state [:ephemeral :conn]
                     (assoc conn :generation next-gen :phase :dialing :peer (or peer prev-peer)
                            :last-tick-ms (schema/long0 now-ms)))
           fx])

        :conn/redial-ok
        [(assoc-in state [:ephemeral :conn]
                   (assoc conn :phase :open :peer (or peer (:peer conn))
                          :consecutive-failures 0 :next-backoff-ms 0 :last-error nil
                          :opened-ms (schema/long0 now-ms)))
         [{:fx/type :fx/timer :op :cancel :timer-id :conn/redial}]]

        :conn/redial-failed
        (let [fails (inc (schema/long0 (:consecutive-failures conn)))
              delay-ms (redial-backoff-ms fails base-backoff-ms max-backoff-ms)
              err (str (or (:error ev) "redial-failed"))]
          [(assoc-in state [:ephemeral :conn]
                     (assoc conn :phase :failed :consecutive-failures fails
                            :next-backoff-ms delay-ms :last-error err))
           [{:fx/type :fx/timer :op :set :timer-id :conn/redial :delay-ms delay-ms :generation cur-gen}
            (schema/diag-fx :redial-failed {:peer (or peer (:peer conn)) :attempt fails :delay-ms delay-ms :error err})]])

        [state [(schema/diag-fx :unknown-conn-redial-op {:op op})]]))))
