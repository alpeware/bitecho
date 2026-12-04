(ns bitecho.core.delta
  "BIP-035 Pure Sans-IO Structural EDN Diff/Patch Engine (`:edn-tree-v1`).
   - Deterministic canonical edit operations (`:assoc`, `:dissoc`, `:conj`, `:disj`, `:splice`)
     across maps, vectors (bounded Myers/DP LCS <= 256), sets, scalars, and explicit nils
   - Cross-runtime safe total-order key comparator (immune to JVM/CLJS mixed-key CompareError)
   - Fail-closed envelope construction & post-state canonical Fressian SHA-256 verification"
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Normative Constants (BIP-035 §2.1)
;; =============================================================================

(def ^:const max-delta-depth
  "Maximum consecutive `:delta` (`swap!`) hops permitted off a `:full` (`reset!`) anchor."
  16)

(def ^:const delta-size-ratio-cap
  "Maximum `delta-bytes / full-bytes` ratio allowed before `--mode auto` falls back to `reset!`."
  0.75)

(def ^:const max-chain-bytes-ratio
  "Maximum `(chain-bytes + next-delta-bytes) / base-bytes` ratio before `--mode auto` compacts."
  2.0)

(def ^:const bounded-lcs-threshold
  "Maximum vector length for DP LCS alignment before falling back to positional + tail splice."
  256)

(def supported-delta-kinds
  "Closed set of Phase-1 delta payload codecs."
  #{:edn-tree-v1})

;; =============================================================================
;; 2. Cross-Runtime Total-Order Comparator
;; =============================================================================

(defn- safe-cmp
  "Total-order comparator safe across heterogeneous JVM and CLJS keys/values."
  [a b]
  (if (= a b)
    0
    (fressian/canonical-compare a b)))

;; =============================================================================
;; 3. Structural Tree Diff (`diff-values`)
;; =============================================================================

(declare diff-into)

(defn- lcs-match-pairs
  "Computes longest common subsequence index pairs `[[i j] ...]` for vectors `a` and `b`."
  [a b]
  (let [n (count a)
        m (count b)
        cols (inc m)
        dp (int-array (* (inc n) cols))]
    (loop [i (dec n)]
      (when (>= i 0)
        (let [row-off (* i cols)
              next-row (* (inc i) cols)
              ai (nth a i)]
          (loop [j (dec m)]
            (when (>= j 0)
              (aset dp (+ row-off j)
                    (int (if (= ai (nth b j))
                           (inc (aget dp (+ next-row (inc j))))
                           (let [d1 (aget dp (+ next-row j))
                                 d2 (aget dp (+ row-off (inc j)))]
                             (if (>= d1 d2) d1 d2)))))
              (recur (dec j)))))
        (recur (dec i))))
    (loop [i 0 j 0 pairs (transient [])]
      (if (or (>= i n) (>= j m))
        (persistent! pairs)
        (if (= (nth a i) (nth b j))
          (recur (inc i) (inc j) (conj! pairs [i j]))
          (let [d1 (aget dp (+ (* (inc i) cols) j))
                d2 (aget dp (+ (* i cols) (inc j)))]
            (if (>= d1 d2)
              (recur (inc i) j pairs)
              (recur i (inc j) pairs))))))))

(defn- diff-vectors
  [a b path acc]
  (let [n (count a)
        m (count b)]
    (cond
      (= a b) acc

      (or (> n bounded-lcs-threshold) (> m bounded-lcs-threshold))
      (let [shared (min n m)
            acc1 (loop [i 0 cur acc]
                   (if (< i shared)
                     (recur (inc i) (diff-into (nth a i) (nth b i) (conj path i) cur))
                     cur))]
        (cond
          (> n shared) (conj acc1 [:splice path shared (- n shared) []])
          (> m shared) (conj acc1 [:splice path shared 0 (subvec b shared)])
          :else acc1))

      :else
      (let [matches (conj (lcs-match-pairs a b) [n m])]
        (loop [rem matches
               ia 0
               jb 0
               cur-idx 0
               out acc]
          (if (empty? rem)
            out
            (let [[next-i next-j] (first rem)
                  span-a (- next-i ia)
                  span-b (- next-j jb)
                  shared (min span-a span-b)
                  out1 (loop [t 0 c-out out]
                         (if (< t shared)
                           (recur (inc t)
                                  (diff-into (nth a (+ ia t))
                                             (nth b (+ jb t))
                                             (conj path (+ cur-idx t))
                                             c-out))
                           c-out))
                  del-cnt (- span-a shared)
                  ins-vec (if (< (+ jb shared) next-j)
                            (subvec b (+ jb shared) next-j)
                            [])
                  out2 (if (or (pos? del-cnt) (pos? (count ins-vec)))
                         (conj out1 [:splice path (+ cur-idx shared) del-cnt ins-vec])
                         out1)
                  cur-after-gap (+ cur-idx span-b)]
              (recur (rest rem)
                     (inc next-i)
                     (inc next-j)
                     (inc cur-after-gap)
                     out2))))))))

(defn- diff-into
  [a b path acc]
  (cond
    (= a b) acc

    (and (map? a) (map? b))
    (let [ma (if (sorted? a) (into {} a) a)
          mb (if (sorted? b) (into {} b) b)
          all-keys (vec (sort safe-cmp (into (set (keys ma)) (keys mb))))]
      (reduce (fn [cur k]
                (let [in-a? (contains? ma k)
                      in-b? (contains? mb k)
                      p (conj path k)]
                  (cond
                    (and in-a? (not in-b?)) (conj cur [:dissoc p])
                    (and (not in-a?) in-b?) (conj cur [:assoc p (get mb k)])
                    :else (diff-into (get ma k) (get mb k) p cur))))
              acc
              all-keys))

    (and (set? a) (set? b))
    (let [sa (if (sorted? a) (into #{} a) a)
          sb (if (sorted? b) (into #{} b) b)
          removed (vec (sort safe-cmp (remove #(contains? sb %) sa)))
          added (vec (sort safe-cmp (remove #(contains? sa %) sb)))
          acc1 (reduce (fn [c x] (conj c [:disj path x])) acc removed)]
      (reduce (fn [c x] (conj c [:conj path x])) acc1 added))

    (and (vector? a) (vector? b))
    (diff-vectors a b path acc)

    :else
    (conj acc [:assoc path b])))

(defn diff-values
  "Computes a deterministic sequence of canonical edit operations transforming `a` into `b`."
  [a b]
  (diff-into a b [] []))

;; =============================================================================
;; 4. Structural Tree Patch (`apply-ops`)
;; =============================================================================

(defn- splice-vector
  [v idx del-cnt ins-vec]
  (when-not (and (vector? v)
                 (integer? idx)
                 (integer? del-cnt)
                 (>= idx 0)
                 (>= del-cnt 0)
                 (<= (+ idx del-cnt) (count v))
                 (vector? ins-vec))
    (throw (ex-info "Invalid delta vector splice operation"
                    {:error :delta-patch-invalid
                     :idx idx
                     :del-cnt del-cnt
                     :vec-count (when (vector? v) (count v))})))
  (-> (subvec v 0 idx)
      (into ins-vec)
      (into (subvec v (+ idx del-cnt)))))

(defn- update-at-path
  [node path f]
  (if (empty? path)
    (f node)
    (let [k (first path)
          more (subvec path 1)]
      (cond
        (map? node)
        (let [m (if (sorted? node) (into {} node) node)
              cur (get m k)
              updated (update-at-path cur more f)]
          (assoc m k updated))

        (and (vector? node) (integer? k) (<= 0 k (dec (count node))))
        (let [cur (nth node k)
              updated (update-at-path cur more f)]
          (assoc node k updated))

        :else
        (throw (ex-info "Invalid delta path traversal"
                        {:error :delta-patch-invalid :path path :key k}))))))

(defn- apply-one-op
  [state op]
  (when-not (and (vector? op) (>= (count op) 2))
    (throw (ex-info "Malformed delta op" {:error :delta-patch-invalid :op op})))
  (let [tag (first op)
        raw-path (second op)
        path (if (vector? raw-path) raw-path (vec raw-path))]
    (case tag
      :assoc
      (do
        (when (< (count op) 3)
          (throw (ex-info "Malformed :assoc op" {:error :delta-patch-invalid :op op})))
        (let [val (nth op 2)]
          (if (empty? path)
            val
            (update-at-path state (pop path)
                            (fn [parent]
                              (let [k (peek path)]
                                (cond
                                  (map? parent) (assoc (if (sorted? parent) (into {} parent) parent) k val)
                                  (and (vector? parent) (integer? k) (<= 0 k (count parent))) (assoc parent k val)
                                  :else (throw (ex-info "Invalid :assoc parent" {:error :delta-patch-invalid :path path})))))))))

      :dissoc
      (if (empty? path)
        (throw (ex-info "Cannot :dissoc empty path" {:error :delta-patch-invalid :op op}))
        (update-at-path state (pop path)
                        (fn [parent]
                          (when-not (map? parent)
                            (throw (ex-info "Cannot :dissoc non-map" {:error :delta-patch-invalid :path path})))
                          (dissoc (if (sorted? parent) (into {} parent) parent) (peek path)))))

      :conj
      (do
        (when (< (count op) 3)
          (throw (ex-info "Malformed :conj op" {:error :delta-patch-invalid :op op})))
        (let [v (nth op 2)]
          (update-at-path state path
                          (fn [target]
                            (when-not (set? target)
                              (throw (ex-info "Invalid :conj target (expected set)" {:error :delta-patch-invalid :path path})))
                            (conj (if (sorted? target) (into #{} target) target) v)))))

      :disj
      (do
        (when (< (count op) 3)
          (throw (ex-info "Malformed :disj op" {:error :delta-patch-invalid :op op})))
        (let [v (nth op 2)]
          (update-at-path state path
                          (fn [target]
                            (when-not (set? target)
                              (throw (ex-info "Invalid :disj target (expected set)" {:error :delta-patch-invalid :path path})))
                            (disj (if (sorted? target) (into #{} target) target) v)))))

      :splice
      (do
        (when (< (count op) 5)
          (throw (ex-info "Malformed :splice op" {:error :delta-patch-invalid :op op})))
        (let [idx (long (nth op 2))
              del-cnt (long (nth op 3))
              ins-vec (vec (nth op 4))]
          (update-at-path state path (fn [target] (splice-vector target idx del-cnt ins-vec)))))

      (throw (ex-info "Unknown delta operation tag" {:error :delta-patch-invalid :op op})))))

(defn apply-ops
  "Applies a canonical sequence of delta ops to `state`."
  [state ops]
  (reduce apply-one-op state ops))

;; =============================================================================
;; 5. Canonical Hash, Envelope Framing & Auto-Compaction Policy
;; =============================================================================

(defn canonical-state-sha256
  "Computes lowercase 64-hex SHA-256 over `(fressian/encode-canonical state)`."
  [state]
  (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical state))))

(defn delta-envelope?
  "Returns true if `x` is a decoded BIP-035 delta envelope map."
  [x]
  (and (map? x) (contains? x :delta/kind)))

(defn build-delta-envelope
  "Constructs a canonical `:edn-tree-v1` delta envelope for storage encryption."
  [{:keys [anchor-cid prev-cid ops post-state post-sha256]}]
  {:delta/kind :edn-tree-v1
   :delta/anchor-cid (str anchor-cid)
   :delta/prev-cid (str prev-cid)
   :delta/ops (vec ops)
   :delta/post-sha256 (or post-sha256 (canonical-state-sha256 post-state))})

(defn apply-delta-envelope
  "Validates a delta envelope and applies `:delta/ops` to `parent-state`,
   verifying `:delta/kind` and `:delta/post-sha256` fail-closed.
   Returns `{:ok? true :state next-state}` or `{:ok? false :error <kw>}`."
  [parent-state env]
  (cond
    (not (map? env))
    {:ok? false :error :delta-patch-invalid}

    (not (contains? supported-delta-kinds (:delta/kind env)))
    {:ok? false :error :unsupported-delta-kind :kind (:delta/kind env)}

    (not (sequential? (:delta/ops env)))
    {:ok? false :error :delta-patch-invalid}

    :else
    (try
      (let [next-state (apply-ops parent-state (:delta/ops env))
            expected-hash (:delta/post-sha256 env)
            actual-hash (canonical-state-sha256 next-state)]
        (if (and (string? expected-hash) (= expected-hash actual-hash))
          {:ok? true :state next-state}
          {:ok? false
           :error :delta-post-hash-mismatch
           :expected expected-hash
           :actual actual-hash}))
      (catch #?(:clj Exception :cljs :default) e
        {:ok? false
         :error (or (:error (ex-data e)) :delta-patch-invalid)
         :detail #?(:clj (.getMessage e) :cljs (.-message e))}))))

(defn normalize-write-mode
  "Normalizes `--mode` (`reset`|`full` -> `:full`, `swap`|`delta` -> `:delta`, `auto` -> `:auto`)."
  [raw-mode]
  (when (some? raw-mode)
    (let [s (str/lower-case (cond
                              (keyword? raw-mode) (name raw-mode)
                              (string? raw-mode) raw-mode
                              :else (str raw-mode)))]
      (case s
        ("reset" "full") :full
        ("swap" "delta") :delta
        "auto" :auto
        nil))))

(defn select-write-mode
  "Pure writer compaction gate for `:auto` mode (BIP-035 §2.5).
   Compacts to `:full` (`reset!`) when no prior pointer exists, depth reaches `max-delta-depth`,
   `delta-bytes >= 0.75 * full-bytes`, or `chain-bytes + delta-bytes >= 2.0 * base-bytes`."
  [{:keys [requested-mode prev-pointer prev-depth full-bytes delta-bytes chain-bytes base-bytes]}]
  (let [mode (or requested-mode :full)
        cur-depth (long (or prev-depth (:pointer/chain-depth prev-pointer) 0))]
    (case mode
      :full {:ok? true :effective-mode :full :reason :explicit-full}
      :delta
      (cond
        (nil? prev-pointer)
        {:ok? false :error :missing-delta-base}
        (>= cur-depth max-delta-depth)
        {:ok? false :error :delta-depth-exceeded :chain-depth cur-depth}
        :else
        {:ok? true :effective-mode :delta :reason :explicit-delta})
      :auto
      (let [fb (long (or full-bytes 0))
            db (long (or delta-bytes 0))
            bb (long (or base-bytes fb))
            cb (long (or chain-bytes bb))]
        (cond
          (nil? prev-pointer)
          {:ok? true :effective-mode :full :reason :no-prior-pointer}

          (>= cur-depth max-delta-depth)
          {:ok? true :effective-mode :full :reason :depth-cap-compaction}

          (and (pos? fb) (>= db (* delta-size-ratio-cap (double fb))))
          {:ok? true :effective-mode :full :reason :size-ratio-compaction}

          (and (pos? bb) (>= (+ cb db) (* max-chain-bytes-ratio (double bb))))
          {:ok? true :effective-mode :full :reason :chain-bytes-compaction}

          :else
          {:ok? true :effective-mode :delta :reason :delta-smaller}))
      {:ok? false :error :invalid-storage-mode :mode mode})))
