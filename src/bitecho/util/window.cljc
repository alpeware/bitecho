(ns bitecho.util.window
  "BIP-059 Phase A Wave S1: Pure Sans-IO shared `Window` utility.
   Consolidates monotonic per-stream HWM + gap-window sequence checking and
   bounded FIFO/TTL seen-set deduplication into one deterministic data structure.
   - 0 atoms, 0 I/O, 0 wall-clock (caller passes `now-ms`), 0 unseeded rand (Rule 2).
   - Strictly bounded memory: `<= max-streams` and `<= max-seen`.
   - Zero silent drops: every rejection emits a counted `:fx/diagnose` (Rule 5).")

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
  "Initializes a pure `Window` state map.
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
   {:gap-window (long (max 1 (long (or gap-window default-gap-window))))
    :accept-out-of-order? (boolean accept-out-of-order?)
    :max-streams (long (max 1 (long (or max-streams default-max-streams))))
    :max-seen (long (max 1 (long (or max-seen default-max-seen))))
    :ttl-ms (when (some? ttl-ms) (long (max 0 (long ttl-ms))))
    :streams {}
    :stream-order []
    :seen-map {}
    :seen-order []}))

(defn- diag-fx
  [code detail]
  (merge {:fx/type :fx/diagnose
          :code code
          :severity :error}
         detail))

(defn- touch-stream-order
  "Appends `stream-key` if new and enforces `<= max-streams` via FIFO eviction."
  [win stream-key entry]
  (let [streams (:streams win)
        exists? (contains? streams stream-key)
        order (if exists?
                (:stream-order win)
                (conj (:stream-order win) stream-key))
        streams1 (assoc streams stream-key entry)
        max-s (long (:max-streams win))]
    (if (<= (count streams1) max-s)
      (assoc win :streams streams1 :stream-order order)
      (let [drop-n (- (count order) max-s)
            evict-ks (subvec order 0 drop-n)
            keep-order (subvec order drop-n)]
        (assoc win
               :streams (apply dissoc streams1 evict-ks)
               :stream-order keep-order)))))

(defn- prune-seen-window
  [seen-set floor]
  (into #{} (filter #(> (long %) (long floor))) seen-set))

(defn check-and-record-seq
  "Checks and records integer `seq-n` for `stream-key` in `win`.
   Returns `{:ok? bool :window win' :hwm long :effects [...] :error kw?}`."
  [win stream-key seq-n]
  (let [gap (long (:gap-window win))
        ooo? (boolean (:accept-out-of-order? win))
        cur (get-in win [:streams stream-key])
        prev-hwm (long (or (:hwm cur) 0))
        prev-seen (or (:seen cur) #{})]
    (cond
      (or (not (integer? seq-n)) (<= (long seq-n) 0))
      {:ok? false
       :window win
       :hwm prev-hwm
       :error :window-invalid-seq
       :effects [(diag-fx :window-invalid-seq {:stream-key stream-key :seq seq-n})]}

      :else
      (let [sq (long seq-n)]
        (cond
          (> sq prev-hwm)
          (if (> (- sq prev-hwm) gap)
            {:ok? false
             :window win
             :hwm prev-hwm
             :error :window-gap-exceeded
             :effects [(diag-fx :window-gap-exceeded {:stream-key stream-key
                                                      :seq sq
                                                      :hwm prev-hwm
                                                      :gap-window gap})]}
            (let [floor (- sq gap)
                  next-seen (if ooo?
                              (conj (prune-seen-window prev-seen floor) sq)
                              #{})
                  entry {:hwm sq :seen next-seen}
                  win' (touch-stream-order win stream-key entry)]
              {:ok? true
               :window win'
               :hwm sq
               :effects []}))

          (not ooo?)
          {:ok? false
           :window win
           :hwm prev-hwm
           :error :window-seq-replay
           :effects [(diag-fx :window-seq-replay {:stream-key stream-key :seq sq :hwm prev-hwm})]}

          ;; Out-of-order mode: sq <= prev-hwm
          (<= sq (- prev-hwm gap))
          {:ok? false
           :window win
           :hwm prev-hwm
           :error :window-seq-too-old
           :effects [(diag-fx :window-seq-too-old {:stream-key stream-key
                                                   :seq sq
                                                   :hwm prev-hwm
                                                   :gap-window gap})]}

          (contains? prev-seen sq)
          {:ok? false
           :window win
           :hwm prev-hwm
           :error :window-seq-replay
           :effects [(diag-fx :window-seq-replay {:stream-key stream-key :seq sq :hwm prev-hwm})]}

          :else
          (let [entry {:hwm prev-hwm :seen (conj prev-seen sq)}
                win' (touch-stream-order win stream-key entry)]
            {:ok? true
             :window win'
             :hwm prev-hwm
             :effects []}))))))

(defn- prune-expired-ids
  [win now-ms]
  (let [ttl (:ttl-ms win)]
    (if (nil? ttl)
      [win 0]
      (let [cutoff (- (long now-ms) (long ttl))
            smap (:seen-map win)
            sord (:seen-order win)
            kept-order (filterv (fn [id]
                                  (let [ts (get smap id)]
                                    (and (some? ts) (>= (long ts) cutoff))))
                                sord)
            evicted (- (count sord) (count kept-order))]
        (if (zero? evicted)
          [win 0]
          (let [kept-map (select-keys smap kept-order)]
            [(assoc win :seen-map kept-map :seen-order kept-order) evicted]))))))

(defn check-and-record-id
  "Checks and records `id` at explicit `now-ms` in `win`'s bounded FIFO/TTL seen-set.
   Never exceeds `(:max-seen win)`. Rejects duplicates with `:window-duplicate-id`."
  [win id now-ms]
  (let [t (long (or now-ms 0))
        [w1 ttl-evicted] (prune-expired-ids win t)
        smap (:seen-map w1)]
    (if (contains? smap id)
      {:ok? false
       :window w1
       :evicted-count ttl-evicted
       :error :window-duplicate-id
       :effects [(diag-fx :window-duplicate-id {:id id})]}
      (let [max-s (long (:max-seen w1))
            sord (:seen-order w1)
            need-evict (max 0 (- (inc (count sord)) max-s))
            evict-ids (if (pos? need-evict) (subvec sord 0 need-evict) [])
            base-order (if (pos? need-evict) (subvec sord need-evict) sord)
            base-map (if (seq evict-ids) (apply dissoc smap evict-ids) smap)
            w2 (assoc w1
                      :seen-map (assoc base-map id t)
                      :seen-order (conj base-order id))]
        {:ok? true
         :window w2
         :evicted-count (+ ttl-evicted need-evict)
         :effects []}))))
