(ns bitecho.economy.bundle
  "Pure functions for a Full Node to buffer and bundle micro-transfers."
  (:require [bitecho.primitive.envelope :as envelope]))

(defn add-to-buffer
  "Adds a transfer to the bundling buffer.
   If the buffer was empty, sets the bundle-start-time to current-time.
   Returns the updated state map."
  [state transfer current-time]
  (let [buffer (:buffer state [])]
    (if (empty? buffer)
      (assoc state
             :buffer [transfer]
             :bundle-start-time current-time)
      (assoc state
             :buffer (conj buffer transfer)))))

(defn try-bundle
  "Checks if the buffer has reached the max-size or if max-time has elapsed
   since the bundle-start-time.
   If conditions are met and buffer is not empty, returns a map with:
     :bundle -> the array of transfers
     :state -> updated state with empty buffer and nil start time
   Otherwise, returns:
     :bundle -> nil
     :state -> original state"
  [state current-time max-size max-time]
  (let [buffer (:buffer state [])
        start-time (:bundle-start-time state)]
    (if (and (not (empty? buffer))
             (or (>= (count buffer) max-size)
                 (and start-time (>= (- current-time start-time) max-time))))
      {:bundle buffer
       :state (assoc state :buffer [] :bundle-start-time nil)}
      {:bundle nil
       :state state})))

(defn compact-vouchers
  "Compacts vouchers:
   1-arity: compacts all vouchers across all epochs, retaining highest :seq per [callee home-node epoch].
   2-arity: compacts vouchers for current-epoch.
   3-arity: compacts vouchers across the [min-epoch, current-epoch] window, retaining only the highest
   :seq DeliveryAck per [callee home-node epoch] channel tuple. Sorts chronologically."
  ([vouchers]
   (if (empty? vouchers)
     []
     (let [normed (mapv (fn [v]
                          (if (contains? v :home-node)
                            (assoc v :home-node (envelope/normalize-home-node (:home-node v)))
                            v))
                        vouchers)]
       (->> normed
            (group-by (fn [v] [(:callee v) (envelope/normalize-home-node (:home-node v)) (:epoch v)]))
            vals
            (mapv (fn [grp] (apply max-key (comp long #(or (:seq %) 0)) grp)))
            (sort-by (juxt (comp long #(or (:epoch %) 0)) (comp str :callee) (comp str envelope/normalize-home-node :home-node) (comp long #(or (:seq %) 0))))
            vec))))
  ([vouchers current-epoch]
   (if (empty? vouchers)
     []
     (let [normed (mapv (fn [v]
                          (if (contains? v :home-node)
                            (assoc v :home-node (envelope/normalize-home-node (:home-node v)))
                            v))
                        vouchers)]
       (->> normed
            (filter #(= current-epoch (:epoch %)))
            (group-by (fn [v] [(:callee v) (envelope/normalize-home-node (:home-node v)) (:epoch v)]))
            vals
            (mapv (fn [grp] (apply max-key (comp long #(or (:seq %) 0)) grp)))
            (sort-by (juxt (comp str :callee) (comp str envelope/normalize-home-node :home-node) (comp long #(or (:seq %) 0))))
            vec))))
  ([vouchers current-epoch min-epoch]
   (if (empty? vouchers)
     []
     (let [normed (mapv (fn [v]
                          (if (contains? v :home-node)
                            (assoc v :home-node (envelope/normalize-home-node (:home-node v)))
                            v))
                        vouchers)]
       (->> normed
            (filter (fn [v]
                      (let [ep (:epoch v)]
                        (and (integer? ep) (<= min-epoch ep current-epoch)))))
            (group-by (fn [v] [(:callee v) (envelope/normalize-home-node (:home-node v)) (:epoch v)]))
            vals
            (mapv (fn [grp] (apply max-key (comp long #(or (:seq %) 0)) grp)))
            (sort-by (juxt (comp long #(or (:epoch %) 0)) (comp str :callee) (comp str envelope/normalize-home-node :home-node) (comp long #(or (:seq %) 0))))
            vec)))))
