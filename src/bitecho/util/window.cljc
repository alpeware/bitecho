(ns bitecho.util.window
  "BIP-059 Phase A Wave S1 / BIP-081 CC-4.1: Pure Sans-IO shared `Window` utility.
   Consolidates monotonic per-stream HWM + gap-window sequence checking and
   bounded FIFO/TTL seen-set deduplication on top of `bitecho.util.registry`.
   - 0 atoms, 0 I/O, 0 wall-clock (caller passes `now-ms`), 0 unseeded rand (Rule 2).
   - Strictly bounded memory: `<= max-streams` and `<= max-seen`.
   - Zero silent drops: every rejection and eviction emits a counted `:fx/diagnose` (Rule 5)."
  (:require [bitecho.schema :as schema]
            [bitecho.util.registry :as reg]))

(def ^:const default-max-seen
  "Default FIFO ceiling on tracked seen IDs."
  1024)

(def ^:const default-gap-window
  "Default maximum forward sequence jump / out-of-order lookback window."
  64)

(def ^:const default-max-streams
  "Default FIFO ceiling on tracked stream keys."
  4096)

(defn init-window
  "Initializes a pure `Window` state map backed by `bitecho.util.registry`.
   Options:
   - `:gap-window` (default 64): maximum allowed forward jump `seq - hwm` (and lookback width
     when `:accept-out-of-order?` is true).
   - `:accept-out-of-order?` (default false): when false, enforces strictly monotonic `seq > hwm`;
     when true, also accepts unseen seqs within `(max 1 (- hwm gap-window)) .. hwm`.
   - `:max-streams` (default 4096): hard FIFO cap on tracked stream keys.
   - `:max-seen` (default 1024): hard FIFO cap on seen IDs.
   - `:ttl-ms` (default nil): optional TTL expiry window for seen IDs."
  ([] (init-window {}))
  ([{:keys [gap-window accept-out-of-order? max-streams max-seen ttl-ms]}]
   (let [ms (long (max 1 (long (or max-streams default-max-streams))))
         mse (long (max 1 (long (or max-seen default-max-seen))))
         ttl (when (some? ttl-ms) (long (max 0 (long ttl-ms))))]
     {:gap-window (long (max 1 (long (or gap-window default-gap-window))))
      :accept-out-of-order? (boolean accept-out-of-order?)
      :max-streams ms
      :max-seen mse
      :ttl-ms ttl
      :streams (reg/create-registry {:max-entries ms :policy :fifo :name :window/streams})
      :seen (reg/create-registry {:max-entries mse :ttl-ms ttl :policy :fifo :name :window/seen})})))

(defn- prune-seen-window
  [seen-set floor]
  (into #{} (filter #(> (long %) (long floor))) seen-set))

(defn check-and-record-seq
  "Checks and records integer `seq-n` for `stream-key` in `win`.
   Returns `{:ok? bool :window win' :hwm long :effects [...] :error kw?}`."
  [win stream-key seq-n]
  (let [gap (long (:gap-window win))
        ooo? (boolean (:accept-out-of-order? win))
        cur (reg/get-entry (:streams win) stream-key)
        prev-hwm (long (or (:hwm cur) 0))
        prev-seen (or (:seen cur) #{})]
    (cond
      (or (not (integer? seq-n)) (<= (long seq-n) 0))
      {:ok? false
       :window win
       :hwm prev-hwm
       :error :window-invalid-seq
       :effects [(schema/diag-fx :window-invalid-seq {:stream-key stream-key :seq seq-n})]}

      :else
      (let [sq (long seq-n)]
        (cond
          (> sq prev-hwm)
          (if (> (- sq prev-hwm) gap)
            {:ok? false
             :window win
             :hwm prev-hwm
             :error :window-gap-exceeded
             :effects [(schema/diag-fx :window-gap-exceeded {:stream-key stream-key
                                                             :seq sq
                                                             :hwm prev-hwm
                                                             :gap-window gap})]}
            (let [floor (- sq gap)
                  next-seen (if ooo?
                              (conj (prune-seen-window prev-seen floor) sq)
                              #{})
                  [streams' ev-fx] (reg/put (:streams win) stream-key {:hwm sq :seen next-seen} 0)]
              {:ok? true
               :window (assoc win :streams streams')
               :hwm sq
               :effects ev-fx}))

          (not ooo?)
          {:ok? false
           :window win
           :hwm prev-hwm
           :error :window-seq-replay
           :effects [(schema/diag-fx :window-seq-replay {:stream-key stream-key :seq sq :hwm prev-hwm})]}

          (<= sq (- prev-hwm gap))
          {:ok? false
           :window win
           :hwm prev-hwm
           :error :window-seq-too-old
           :effects [(schema/diag-fx :window-seq-too-old {:stream-key stream-key
                                                          :seq sq
                                                          :hwm prev-hwm
                                                          :gap-window gap})]}

          (contains? prev-seen sq)
          {:ok? false
           :window win
           :hwm prev-hwm
           :error :window-seq-replay
           :effects [(schema/diag-fx :window-seq-replay {:stream-key stream-key :seq sq :hwm prev-hwm})]}

          :else
          (let [[streams' ev-fx] (reg/put (:streams win) stream-key {:hwm prev-hwm :seen (conj prev-seen sq)} 0)]
            {:ok? true
             :window (assoc win :streams streams')
             :hwm prev-hwm
             :effects ev-fx}))))))

(defn check-and-record-id
  "Checks and records `id` at explicit `now-ms` in `win`'s bounded FIFO/TTL seen-set
   backed by `bitecho.util.registry`. Rejects duplicates with `:window-duplicate-id`."
  [win id now-ms]
  (let [t (long (or now-ms 0))
        [s1 ttl-fx] (reg/prune-expired (:seen win) t)]
    (if (reg/contains-key? s1 id)
      {:ok? false
       :window (assoc win :seen s1)
       :evicted-count (count ttl-fx)
       :error :window-duplicate-id
       :effects (conj ttl-fx (schema/diag-fx :window-duplicate-id {:id id}))}
      (let [[s2 put-fx] (reg/put s1 id t t)]
        {:ok? true
         :window (assoc win :seen s2)
         :evicted-count (+ (count ttl-fx) (count put-fx))
         :effects (into ttl-fx put-fx)}))))

;; =============================================================================
;; CAS Retry Sliding Window (Moved from deleted `bitecho.state.root` per BIP-081 CC-1.5)
;; =============================================================================

(def default-cas-retry-window-ms
  "BIP-028 Phase 3: Default sliding window (60s) for CAS-retry contention telemetry."
  60000)

(def default-cas-high-contention-threshold
  "BIP-028 Phase 3: Default 60s CAS retry count threshold emitting :cas-retry-high-contention."
  32)

(defn init-cas-retry-window
  "BIP-028 Phase 3: Initializes a pure 60s sliding-window CAS-retry tracker."
  ([] (init-cas-retry-window nil))
  ([opts]
   {:window-ms (max 1000 (long (or (:window-ms opts) default-cas-retry-window-ms)))
    :high-contention-threshold (max 1 (long (or (:high-contention-threshold opts)
                                                default-cas-high-contention-threshold)))
    :total-retries 0
    :max-attempts 0
    :events []}))

(defn- prune-cas-events
  [events now-ms window-ms]
  (let [cutoff (- (long now-ms) (long window-ms))]
    (filterv #(>= (long (:ts %)) cutoff) (or events []))))

(defn cas-retry-stats
  "BIP-028 Phase 3: Computes current 60s CAS-retry statistics from `window` at `now-ms`."
  [window now-ms]
  (let [w (or window (init-cas-retry-window))
        evts (prune-cas-events (:events w) now-ms (:window-ms w default-cas-retry-window-ms))
        retries-60s (reduce + 0 (map #(long (or (:retries %) 0)) evts))
        thresh (long (:high-contention-threshold w default-cas-high-contention-threshold))]
    {:retries-60s retries-60s
     :total-retries (long (or (:total-retries w) 0))
     :max-attempts (long (or (:max-attempts w) 0))
     :high-contention? (>= retries-60s thresh)}))

(defn record-cas-retry
  "BIP-028 Phase 3: Purely records a CAS swap completion (`attempts` >= 1, so `retries = max(0, attempts - 1)`).
   Prunes events older than `:window-ms` and emits a counted `:cas-retry-high-contention`
   `:diagnose` effect when `retries > 0` and the 60s sliding-window total reaches `:high-contention-threshold`.
   Returns `[new-window effects]`."
  [window now-ms attempts label]
  (let [w (or window (init-cas-retry-window))
        now (long (or now-ms 0))
        att (max 1 (long (or attempts 1)))
        retries (max 0 (dec att))
        win-ms (long (:window-ms w default-cas-retry-window-ms))
        thresh (long (:high-contention-threshold w default-cas-high-contention-threshold))
        pruned (prune-cas-events (:events w) now win-ms)
        evts' (if (pos? retries)
                (conj pruned {:ts now :retries retries :label label})
                pruned)
        retries-60s (reduce + 0 (map #(long (or (:retries %) 0)) evts'))
        w' (assoc w
                  :events evts'
                  :total-retries (+ (long (or (:total-retries w) 0)) retries)
                  :max-attempts (max (long (or (:max-attempts w) 0)) att))
        effs (if (and (pos? retries) (>= retries-60s thresh))
               [{:fx/type :fx/diagnose
                 :reason :cas-retry-high-contention
                 :label label
                 :retries-60s retries-60s
                 :attempts att
                 :threshold thresh}]
               [])]
    [w' effs]))

;; =============================================================================
;; BIP-066 Wave 2 (Lumen 1067): Windowed Drop Counter & Sleep-Wake Gap Detection
;; =============================================================================

(def default-drop-window-ms
  "Sliding window duration for recent kernel drop counts (5 minutes = 300,000 ms)."
  300000)

(def default-drop-window-max-entries
  "Strict O(1) memory cap on retained recent drop timestamps."
  256)

(def default-sleep-wake-gap-ms
  "Wall-clock gap threshold between consecutive sync ticks classifying a sleep-wake jump (60s)."
  60000)

(defn record-windowed-drop
  "Pure Sans-IO helper: appends `now-ms` to `timestamps`, evicts entries older than
   `window-ms` (default 300,000 ms), and enforces `max-entries` cap (default 256)."
  ([timestamps now-ms]
   (record-windowed-drop timestamps now-ms nil))
  ([timestamps now-ms opts]
   (let [ts (schema/long0 now-ms)
         win-ms (max 1 (schema/long0 (:window-ms opts) default-drop-window-ms))
         max-n (max 1 (schema/long0 (:max-entries opts) default-drop-window-max-entries))
         cutoff (- ts win-ms)
         kept (into [] (filter #(>= (long %) cutoff)) (or timestamps []))
         v (conj kept ts)
         c (count v)]
     (if (> c max-n) (subvec v (- c max-n) c) v))))

(defn count-recent-drops
  "Pure Sans-IO helper: counts timestamps within `[now-ms - window-ms, now-ms]`."
  ([timestamps now-ms]
   (count-recent-drops timestamps now-ms nil))
  ([timestamps now-ms opts]
   (if (or (empty? timestamps) (nil? now-ms) (not (pos? (long now-ms))))
     0
     (let [ts (long now-ms)
           win-ms (max 1 (schema/long0 (:window-ms opts) default-drop-window-ms))
           cutoff (- ts win-ms)]
       (reduce (fn [acc t]
                 (let [tl (long t)]
                   (if (and (>= tl cutoff) (<= tl ts))
                     (inc acc)
                     acc)))
               0
               timestamps)))))

(defn detect-sleep-wake-gap
  "Pure Sans-IO helper: detects wall-clock jumps `(- now-ms prev-tick-ms) > threshold-ms`
   (default 60,000 ms) between consecutive sync ticks. Returns `{:detected? bool :gap-ms (or long nil)}`."
  ([prev-tick-ms now-ms]
   (detect-sleep-wake-gap prev-tick-ms now-ms nil))
  ([prev-tick-ms now-ms opts]
   (let [thresh (max 1 (schema/long0 (:threshold-ms opts) default-sleep-wake-gap-ms))]
     (if (and (some? prev-tick-ms) (some? now-ms))
       (let [gap (- (long now-ms) (long prev-tick-ms))]
         (if (> gap thresh)
           {:detected? true :gap-ms gap}
           {:detected? false :gap-ms nil}))
       {:detected? false :gap-ms nil}))))
