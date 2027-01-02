(ns bitecho.shell
  "BIP-082 End-Architecture Boundary (`R2` + Vector #2):
   Single-atom host driver + `IShell` protocol.
   - Strict SC-4 Persist-Before-Send ordering (`0 [:fx/persist :barrier] -> 1 other -> 2 [:fx/net :fx/emit :fx/host]`).
   - Non-reentrant FIFO trampoline inside the single `node-atom` (`0` `volatile!`, `0` extra atoms).
   - Barrier abort & atomic `pre-state` rollback (`:persist-barrier-aborted`) when any priority-0
     barrier throws or returns `false` / `{:ok? false}`."
  (:require [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]))

(defprotocol IShell
  (exec-fx! [shell fx enqueue!]
    "Executes one host-mechanic effect map from `bitecho.schema/effect-catalog` and
     reports async completions strictly via `(enqueue! [event ...])`."))

(def ^:private empty-queue
  #?(:clj clojure.lang.PersistentQueue/EMPTY
     :cljs #queue []))

(defn fx-priority
  "SC-4 Persist-Before-Send ordering key (`sort-by` is stable within each priority tier):
   `0` durable barriers first, `1` local/async host mechanics, `2` external wire/egress/host last."
  [fx]
  (cond
    (and (= :fx/persist (:fx/type fx)) (= :barrier (:op fx))) 0
    (contains? #{:fx/net :fx/emit :fx/host} (:fx/type fx))    2
    :else                                                     1))

(defn- barrier-fx? [fx]
  (zero? (fx-priority fx)))

(defn- barrier-failed? [res]
  (or (false? res)
      (and (map? res) (false? (:ok? res)))))

(defn- run-barriers!
  [shell barriers enqueue!]
  (loop [bs barriers]
    (if (empty? bs)
      {:ok? true}
      (let [b   (first bs)
            res (try
                  (let [r (exec-fx! shell b enqueue!)]
                    (if (barrier-failed? r)
                      {:ok? false :reason (or (when (map? r) (:error r)) :barrier-returned-false)}
                      {:ok? true}))
                  (catch #?(:clj Throwable :cljs :default) t
                    {:ok? false :reason :barrier-exception :detail (schema/err-msg t)}))]
        (if (:ok? res)
          (recur (rest bs))
          res)))))

(defn- claim-or-queue
  [nv batch]
  (if (:draining? nv)
    (update nv :pending-queue conj batch)
    (assoc nv :draining? true)))

(defn- step-batch
  [nv batch]
  (let [[st' fx] (kernel/step (:state nv) batch)]
    (assoc nv :state st' :fx fx)))

(defn- rollback-aborted-batch
  [nv pre-state abort-detail]
  (let [[rolled _] (kernel/fold-diagnostics
                    pre-state
                    [(kernel/diag :persist-barrier-aborted abort-detail)])]
    (assoc nv :state rolled :fx [])))

(defn- record-exec-fx-failure
  [nv fx t]
  (let [[st' _] (kernel/fold-diagnostics
                 (:state nv)
                 [(kernel/diag :shell-exec-fx-failed
                               {:fx-type (:fx/type fx)
                                :op      (:op fx)
                                :detail  (schema/err-msg t)})])]
    (assoc nv :state st')))

(defn- pop-next-or-idle
  [nv]
  (let [q (:pending-queue nv)]
    (if (empty? q)
      (assoc nv :draining? false :fx [])
      (assoc nv :pending-queue (pop q) :fx []))))

(defn start-node!
  "Universal single-atom node driver used identically across JvmShell, NodeShell, BrowserShell, and SimShell."
  [shell boot-config]
  (let [node-atom (atom {:state         (kernel/init-kernel-state boot-config)
                         :fx            []
                         :draining?     false
                         :pending-queue empty-queue})]
    (letfn [(enqueue! [events]
              (when (seq events)
                (let [batch       (vec events)
                      [old-nv _]  (swap-vals! node-atom claim-or-queue batch)]
                  (when-not (:draining? old-nv)
                    (try
                      (loop [cur-batch batch]
                        (let [[pre-nv post-nv] (swap-vals! node-atom step-batch cur-batch)
                              pre-state        (:state pre-nv)
                              sorted-fx        (sort-by fx-priority (:fx post-nv))
                              barriers         (filter barrier-fx? sorted-fx)
                              rest-fx          (remove barrier-fx? sorted-fx)
                              b-res            (run-barriers! shell barriers enqueue!)]
                          (if-not (:ok? b-res)
                            (swap! node-atom rollback-aborted-batch pre-state (dissoc b-res :ok?))
                            (doseq [f rest-fx]
                              (try
                                (exec-fx! shell f enqueue!)
                                (catch #?(:clj Throwable :cljs :default) t
                                  (swap! node-atom record-exec-fx-failure f t)))))
                          (let [[pop-old _] (swap-vals! node-atom pop-next-or-idle)
                                q           (:pending-queue pop-old)]
                            (when (seq q)
                              (recur (peek q))))))
                      (catch #?(:clj Throwable :cljs :default) t
                        (swap! node-atom assoc :draining? false)
                        (throw t)))))))]
      {:node-atom node-atom :enqueue! enqueue!})))
