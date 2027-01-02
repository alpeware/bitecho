(ns bitecho.util.registry
  "BIP-081 CC-4.1: Pure Sans-IO bounded LeaseMap registry (`util/registry`).
   Single eviction implementation for `:max-entries`, `:max-bytes`, `:ttl`/`:ttl-ms`,
   and `:lru`/`:fifo` policies.
   - 0 atoms, 0 I/O, 0 wall-clock (caller passes `now-ms`), 0 unseeded rand (Rule 2).
   - Every mutating op returns `[reg' fx]` and emits a counted `:fx/diagnose` on every
     eviction or cap rejection (Rule 5)."
  (:require [bitecho.schema :as schema]))

(def ^:const default-max-entries
  "Default ceiling on tracked entries."
  4096)

(defn create-registry
  "Initializes a pure bounded registry (LeaseMap).
   Options:
   - `:max-entries` (default 4096): hard cap on entry count (`>= 1`).
   - `:max-bytes` (default nil): optional hard cap on aggregate entry bytes (`>= 1`).
   - `:ttl-ms` / `:ttl` (default nil): optional TTL window in ms (`>= 0`).
   - `:policy` (default `:fifo`): `:fifo` or `:lru`.
   - `:on-full` (default `:evict`): `:evict` (drop oldest) or `:reject` (fail closed).
   - `:name` (default `:util/registry`): diagnostic identifier."
  ([] (create-registry {}))
  ([{:keys [max-entries max-bytes ttl-ms ttl policy on-full name]}]
   (let [ttl-v (if (some? ttl-ms) ttl-ms ttl)]
     {:name (or name :util/registry)
      :max-entries (long (max 1 (long (or max-entries default-max-entries))))
      :max-bytes (when (some? max-bytes) (long (max 1 (long max-bytes))))
      :ttl-ms (when (some? ttl-v) (long (max 0 (long ttl-v))))
      :policy (if (= :lru policy) :lru :fifo)
      :on-full (if (= :reject on-full) :reject :evict)
      :entries {}
      :order []
      :timestamps {}
      :sizes {}
      :total-bytes 0})))

(defn contains-key?
  "Returns true iff `k` is currently present in `reg`."
  [reg k]
  (contains? (:entries reg) k))

(defn get-entry
  "Returns the stored value for `k` in `reg`, or nil."
  [reg k]
  (get (:entries reg) k))

(defn entry-count
  "Returns the number of live entries in `reg`."
  [reg]
  (count (:entries reg)))

(defn- normalize-order
  [entries order]
  (let [live (filterv #(contains? entries %) (or order []))
        seen (set live)]
    (into live (remove seen (keys entries)))))

(defn- evict-diag
  [reg reason k v]
  (schema/diag-fx :registry-evicted
                  (cond-> {:registry (:name reg) :reason reason :key k :evicted-entry v
                           :cap (:max-entries reg)}
                    (:max-bytes reg) (assoc :max-bytes (:max-bytes reg)))))

(defn- remove-key-internal
  [reg k]
  (let [entries (:entries reg)]
    (if-not (contains? entries k)
      [reg nil]
      (let [old-v (get entries k)
            old-sz (long (or (get (:sizes reg) k) 0))]
        [(assoc reg
                :entries (dissoc entries k)
                :order (filterv #(not= % k) (:order reg))
                :timestamps (dissoc (:timestamps reg) k)
                :sizes (dissoc (:sizes reg) k)
                :total-bytes (max 0 (- (long (or (:total-bytes reg) 0)) old-sz)))
         old-v]))))

(defn remove-entry
  "Purely removes `k` from `reg`. Returns `[reg' removed-val]`."
  [reg k]
  (remove-key-internal reg k))

(defn prune-expired
  "Removes all entries whose timestamp is `< (- now-ms ttl-ms)`.
   Returns `[reg' fx]` with a counted `:fx/diagnose` per evicted entry."
  [reg now-ms]
  (let [ttl (:ttl-ms reg)]
    (if (nil? ttl)
      [reg []]
      (let [cutoff (- (long (or now-ms 0)) (long ttl))
            entries (:entries reg)
            ts-map (:timestamps reg)
            ord (normalize-order entries (:order reg))]
        (reduce
         (fn [[r fx] k]
           (let [ts (get ts-map k)]
             (if (and (some? ts) (< (long ts) cutoff))
               (let [[r' old-v] (remove-key-internal r k)]
                 [r' (conj fx (evict-diag r :ttl k old-v))])
               [r fx])))
         [(assoc reg :order ord) []]
         ord)))))

(defn touch
  "Prunes expired entries at `now-ms`, refreshes LRU recency for `k` when
   `(= :lru (:policy reg))`, and returns `[reg' val fx]`."
  [reg k now-ms]
  (let [[r1 fx] (prune-expired reg now-ms)
        present? (contains-key? r1 k)
        v (when present? (get-entry r1 k))]
    (if (and present? (= :lru (:policy r1)))
      [(assoc r1 :order (conj (filterv #(not= % k) (:order r1)) k)) v fx]
      [r1 v fx])))

(defn- evict-to-fit
  [reg protect-k]
  (let [max-e (long (:max-entries reg))
        max-b (:max-bytes reg)]
    (loop [r reg fx []]
      (let [over-e? (> (count (:entries r)) max-e)
            over-b? (and (some? max-b) (> (long (:total-bytes r)) (long max-b)))]
        (if-not (or over-e? over-b?)
          [r fx]
          (if-let [victim (first (remove #(= % protect-k) (:order r)))]
            (let [[r' old-v] (remove-key-internal r victim)
                  reason (if over-e? :max-entries :max-bytes)]
              (recur r' (conj fx (evict-diag r reason victim old-v))))
            [r fx]))))))

(defn put
  "Purely inserts or updates `k -> v` at `now-ms` enforcing `:ttl-ms`, `:max-entries`,
   `:max-bytes`, `:policy` (`:fifo`/`:lru`), and `:on-full` (`:evict`/`:reject`).
   Options:
   - `:bytes` / `:size-fn`: explicit byte size for `:max-bytes` accounting.
   - `:refresh-order-on-overwrite?`: move overwritten `k` to tail even under `:fifo`.
   - `:emit-overwrite-diag?`: emit `:registry-overwritten` diagnose with `:evicted-entry`.
   Returns `[reg' fx]`."
  ([reg k v now-ms]
   (put reg k v now-ms nil))
  ([reg k v now-ms opts]
   (let [t (long (or now-ms 0))
         [r1 ttl-fx] (prune-expired reg t)
         ord (normalize-order (:entries r1) (:order r1))
         r1 (assoc r1 :order ord)
         sz (long (max 0 (long (or (:bytes opts)
                                   (when-let [sf (:size-fn opts)] (sf v))
                                   0))))
         max-b (:max-bytes r1)
         exists? (contains-key? r1 k)
         old-v (when exists? (get-entry r1 k))
         old-sz (long (or (get (:sizes r1) k) 0))
         next-bytes (+ (- (long (or (:total-bytes r1) 0)) old-sz) sz)]
     (cond
       (and (some? max-b) (> sz (long max-b)))
       [r1 (conj ttl-fx (schema/diag-fx :registry-entry-too-large
                                        {:registry (:name r1) :key k :bytes sz :max-bytes max-b}))]

       (and (= :reject (:on-full r1))
            (or (and (not exists?) (>= (count (:entries r1)) (long (:max-entries r1))))
                (and (some? max-b) (> next-bytes (long max-b)))))
       [r1 (conj ttl-fx (schema/diag-fx :registry-cap-rejected
                                        (cond-> {:registry (:name r1) :key k :cap (:max-entries r1)}
                                          max-b (assoc :max-bytes max-b))))]

       :else
       (let [ord' (if exists?
                    (if (or (= :lru (:policy r1)) (:refresh-order-on-overwrite? opts))
                      (conj (filterv #(not= % k) ord) k)
                      ord)
                    (conj ord k))
             r2 (assoc r1
                       :entries (assoc (:entries r1) k v)
                       :order ord'
                       :timestamps (assoc (:timestamps r1) k t)
                       :sizes (if (or (some? max-b) (pos? sz))
                                (assoc (:sizes r1) k sz)
                                (dissoc (:sizes r1) k))
                       :total-bytes next-bytes)
             ov-fx (if (and exists? (:emit-overwrite-diag? opts))
                     [(schema/diag-fx :registry-overwritten
                                      {:registry (:name r1) :key k :evicted-entry old-v})]
                     [])
             [r3 ev-fx] (evict-to-fit r2 k)]
         [r3 (into (into ttl-fx ov-fx) ev-fx)])))))

(defn put-grouped
  "Purely inserts `item-k -> v` into grouped map `{group-k {item-k v}}`, enforcing
   both global `:max-entries` and `:max-per-group` caps fail-closed with counted
   `:fx/diagnose`. Returns `[grouped' admitted? fx]`."
  ([grouped group-k item-k v]
   (put-grouped grouped group-k item-k v nil))
  ([grouped group-k item-k v opts]
   (let [max-g (long (max 1 (long (or (:max-entries opts) (:max-waiters opts) 256))))
         max-p (long (max 1 (long (or (:max-per-group opts) (:max-per-pubkey opts) 4))))
         cur (or grouped {})
         gmap (get cur group-k {})
         tot (reduce + 0 (map count (vals cur)))]
     (cond
       (>= (count gmap) max-p)
       [cur false [(schema/diag-fx (or (:per-group-reason opts) :registry-per-group-cap-exceeded)
                                   {:group group-k :pubkey group-k :cap max-p})]]

       (>= tot max-g)
       [cur false [(schema/diag-fx (or (:global-reason opts) :registry-global-cap-exceeded)
                                   {:total tot :cap max-g})]]

       :else
       [(assoc-in cur [group-k item-k] v) true []]))))

(defn put-meta-entry
  "Purely inserts `k -> v` into a metadata-ordered map `cur-map` (storing FIFO order
   under `order-meta-k`) using `create-registry` + `put`. Returns `[map' fx]`."
  [cur-map order-meta-k k v opts]
  (let [m (or cur-map {})
        base (assoc (create-registry opts)
                    :entries m
                    :order (or (get (meta m) order-meta-k) (vec (keys m))))
        [reg' fx] (put base k v 0 {:refresh-order-on-overwrite? true :emit-overwrite-diag? true})]
    [(with-meta (:entries reg') {order-meta-k (:order reg')}) fx]))
