(ns bitecho.shell.kernel-exec
  "Slice P1-B: Single canonical, cross-platform (`.cljc`) effect executor &
   bounded re-entrant kernel-step driver (`AGENTS.md` Rules 2, 4, 5; `Lumen 925`,
   `Vector 2175`, `Axiom 3379`).
   - 0 atoms, 0 direct I/O, 0 wall-clock calls.
   - Normalizes effects via `bitecho.fx/normalize-effects` without lossy unwrapping (`R5`).
   - Zero silent drops: unhandled effects emit `:unknown-effect-type`; throwing
     handlers emit `:effect-handler-threw`; re-entrant drain cap emits
     `:kernel-exec-drain-cap-exceeded`; persist-barrier failure aborts outbound
     sends and emits `:persist-barrier-failed`."
  (:require [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [bitecho.state.root :as state-root]
            [clojure.string :as str]))

(def ^:const default-max-depth
  "Default bounded re-entrant follow-up event drain cap (`Lumen 925` Anchor 2)."
  32)

(def ^:private outbound-send-tags
  #{:fx/send :send :broadcast :net-envelope :net/send-envelopes
    :relay-send :http/replicate-pointer :http/replicate-blob :broadcast-heartbeat})

(defn- raw-tag-of [fx]
  (when (map? fx) (or (:fx/type fx) (:effect fx) (:type fx) (:kind fx))))

(defn- err-message [e]
  (or #?(:clj (.getMessage ^Throwable e) :cljs (.-message e)) (str e)))

(defn- diag-map [code extra]
  (assoc extra :fx/type :fx/diagnose :code code :reason code :severity :error))

(defn outbound-send-effect?
  "Returns true iff `[raw-eff norm-eff]` represents an outbound network/send effect
   that must be gated behind `:persist-barrier-fn` when provided."
  [raw-eff norm-eff]
  (let [rt (raw-tag-of raw-eff)
        nt (:fx/type norm-eff)]
    (boolean
     (or (outbound-send-tags rt)
         (outbound-send-tags nt)
         (and (keyword? rt) (str/starts-with? (name rt) "send-"))
         (and (= :fx/stream nt) (= :send (:op norm-eff)))))))

(defn- run-persist-barrier! [barrier-fn]
  (try
    (let [r (barrier-fn)]
      (cond
        (false? r) {:ok? false :error :persist-barrier-returned-false}
        (and (map? r) (false? (:ok? r))) {:ok? false :error (or (:error r) :persist-barrier-failed)}
        :else {:ok? true :result r}))
    (catch #?(:clj Throwable :cljs :default) e
      {:ok? false :error (err-message e)})))

(defn- resolve-handler [handlers raw-eff norm-eff raw-tag unknown-norm? default-h]
  (let [nt (:fx/type norm-eff)
        op (:op norm-eff)
        diag? (and (= :fx/diagnose nt) (not unknown-norm?))
        h-pair (when-not unknown-norm? (get handlers [nt op]))
        h-op (when (and (not unknown-norm?) (some? op)) (get handlers op))
        h-raw (get handlers raw-tag)
        h-norm (when-not unknown-norm? (get handlers nt))
        h-legacy-diag (when diag? (get handlers :diagnose))]
    (cond
      (fn? h-pair) [h-pair norm-eff]
      (fn? h-op) [h-op norm-eff]
      (fn? h-raw) [h-raw (if (and (fx/effect-families raw-tag) (not= :fx/diagnose raw-tag)) norm-eff raw-eff)]
      (fn? h-norm) [h-norm (if (= :fx/diagnose nt) raw-eff norm-eff)]
      (fn? h-legacy-diag) [h-legacy-diag raw-eff]
      (fn? default-h) [default-h raw-eff])))

(defn- emit-diag! [on-diag! diag]
  (if (fn? on-diag!)
    (try
      (on-diag! diag)
      [diag nil]
      (catch #?(:clj Throwable :cljs :default) e
        [diag (diag-map :on-diagnose-handler-threw
                        {:original-code (or (:code diag) (:reason diag))
                         :error (err-message e)})]))
    [diag nil]))

(defn- record-exec-diag [acc counter-k on-diag! diag]
  (let [[d err-d] (emit-diag! on-diag! diag)]
    (cond-> (-> acc
                (update counter-k inc)
                (update :diagnosed inc)
                (update :diagnostics conj d))
      err-d (-> (update :errors inc)
                (update :diag-callback-errors (fnil inc 0))
                (update :diagnostics conj err-d)))))

(defn exec-effects!
  "Canonical cross-platform effect executor (`AGENTS.md` Rules 2, 4, 5)."
  ([effects handlers] (exec-effects! effects handlers nil))
  ([effects handlers {:keys [on-diagnose! default-handler persist-barrier-fn on-barrier-rollback!]}]
   (let [raw-vec (vec effects)
         pairs (mapv vector raw-vec (fx/normalize-effects raw-vec))
         hmap (if (map? handlers) handlers {})
         init-barrier-st (if (and (fn? persist-barrier-fn)
                                  (some #(outbound-send-effect? (first %) (second %)) pairs))
                           :pending :ok)
         dispatch-one!
         (fn [acc raw-eff norm-eff raw-tag nt unknown-norm?]
           (if-let [[hfn payload] (resolve-handler hmap raw-eff norm-eff raw-tag unknown-norm? default-handler)]
             (try
               (let [res (hfn payload)
                     fevs (when (map? res) (or (:follow-up-events res) (:events res)))]
                 (cond-> (update acc :executed inc)
                   (sequential? fevs) (update :follow-up-events into fevs)))
               (catch #?(:clj Throwable :cljs :default) e
                 (record-exec-diag acc :errors on-diagnose!
                                   (diag-map :effect-handler-threw
                                             {:effect-type (or raw-tag nt) :effect-op (:op norm-eff)
                                              :error (err-message e) :raw raw-eff}))))
             (if (and (= :fx/diagnose nt) (not unknown-norm?) (fn? on-diagnose!))
               (record-exec-diag acc :executed on-diagnose! raw-eff)
               (record-exec-diag acc :unknown on-diagnose!
                                 (diag-map :unknown-effect-type
                                           {:effect-type (or raw-tag nt) :effect-op (:op norm-eff) :raw raw-eff})))))]
     (dissoc
      (reduce
       (fn [acc [raw-eff norm-eff]]
         (let [rt (raw-tag-of raw-eff)
               nt (:fx/type norm-eff)
               unk? (and (= :fx/diagnose nt) (= :unknown-effect-kind (:code norm-eff)))]
           (if (outbound-send-effect? raw-eff norm-eff)
             (let [acc1 (if (= :pending (:barrier-st acc))
                          (let [bres (run-persist-barrier! persist-barrier-fn)]
                            (if (:ok? bres)
                              (assoc acc :barrier-st :ok)
                              (let [aborted (count (filter #(outbound-send-effect? (first %) (second %)) pairs))]
                                (when (fn? on-barrier-rollback!)
                                  (try (on-barrier-rollback! bres) (catch #?(:clj Throwable :cljs :default) _ nil)))
                                (let [[d err-d] (emit-diag! on-diagnose!
                                                            (diag-map :persist-barrier-failed {:aborted-sends aborted :error (:error bres)}))]
                                  (cond-> (-> acc
                                              (assoc :barrier-st :failed :barrier-failed? true)
                                              (update :diagnosed inc)
                                              (update :diagnostics conj d))
                                    err-d (-> (update :errors inc)
                                              (update :diag-callback-errors (fnil inc 0))
                                              (update :diagnostics conj err-d)))))))
                          acc)]
               (if (= :ok (:barrier-st acc1))
                 (dispatch-one! acc1 raw-eff norm-eff rt nt unk?)
                 (update acc1 :aborted-sends inc)))
             (dispatch-one! acc raw-eff norm-eff rt nt unk?))))
       {:executed 0 :errors 0 :unknown 0 :diagnosed 0 :aborted-sends 0 :diag-callback-errors 0
        :barrier-failed? false :follow-up-events [] :diagnostics []
        :barrier-st init-barrier-st}
       pairs)
      :barrier-st))))

(defn swap-transition!
  "Single-authority reducer swap helper: applies pure `(step-fn st) -> [st' res]`
   to atom or cursor `a`, stores `st'`, and returns `res` (`0` extra atoms).
   Under JVM `swap!` retries, `step-fn` MUST be strictly pure and side-effect-free."
  [a step-fn]
  (let [out (volatile! nil)]
    (swap! a (fn [st]
               (let [[st' res] (step-fn st)]
                 (vreset! out res)
                 st')))
    @out))

(defn step-and-exec!
  "Atomically steps `root-atom` with native `(step-fn state event) -> [state' fx]`,
   executes emitted effects via `exec-effects!`, and drains follow-up events up to `:max-depth`."
  ([root-atom step-fn event handlers] (step-and-exec! root-atom step-fn event handlers nil))
  ([root-atom step-fn event handlers opts]
   (let [max-depth (long (or (:max-depth opts) default-max-depth))
         on-diag! (:on-diagnose! opts)
         sum-ks [:executed :errors :unknown :diagnosed :aborted-sends]]
     (loop [queue [event]
            depth 0
            all-diags []
            totals {:executed 0 :errors 0 :unknown 0 :diagnosed 0 :aborted-sends 0}]
       (cond
         (empty? queue)
         {:state @root-atom :steps depth :cap-exceeded? false
          :dropped-events 0 :diagnostics all-diags :summary totals}

         (>= depth max-depth)
         (let [[d err-d] (emit-diag! on-diag!
                                     (diag-map :kernel-exec-drain-cap-exceeded
                                               {:max-depth max-depth :depth depth :dropped-events (count queue)}))]
           {:state @root-atom :steps depth :cap-exceeded? true
            :dropped-events (count queue) :diagnostics (cond-> (conj all-diags d) err-d (conj err-d))
            :summary (cond-> (update totals :diagnosed inc)
                       err-d (-> (update :errors inc)
                                 (update :diag-callback-errors (fnil inc 0))))})

         :else
         (let [effs (swap-transition! root-atom
                                      #(fx/normalize-step-result % (step-fn % (first queue))))
               res (exec-effects! effs handlers opts)]
           (recur (into (subvec queue 1) (:follow-up-events res))
                  (inc depth)
                  (into all-diags (:diagnostics res))
                  (merge-with + totals (select-keys res sum-ks)))))))))

(defn exec-conn-effects!
  "Shared Rule 4/5 connection-transition effect runner (`:close-node`, `:diagnose`, `:ignore-stale`)."
  [effects {:keys [close-node! on-diagnose! diagnose-fn diagnostics-atom]}]
  (let [dfn (or on-diagnose! diagnose-fn)
        diag! #(do (when (fn? dfn) (dfn %))
                   (when (and diagnostics-atom
                              #?(:clj (instance? clojure.lang.IAtom diagnostics-atom)
                                 :cljs (satisfies? IAtom diagnostics-atom)))
                     (swap! diagnostics-atom (fn [c] (vec (take-last 64 (conj (vec c) %)))))))]
    (exec-effects!
     effects
     {:close-node #(when (and (:node %) close-node!) (close-node! (:node %)))
      :fx/diagnose diag!
      :diagnose diag!
      :ignore-stale diag!})))

(defn exec-writer-effects!
  "Shared snapshot-writer effect runner (`:write-snapshot`, `:prune-snapshots`, `:fx/diagnose`)."
  [effects {:keys [write-snapshot! prune-snapshots! on-diagnose!]}]
  (exec-effects!
   effects
   (cond-> {}
     (fn? write-snapshot!) (assoc :write-snapshot write-snapshot!)
     (fn? prune-snapshots!) (assoc :prune-snapshots prune-snapshots!)
     (fn? on-diagnose!) (assoc :fx/diagnose on-diagnose!
                               :diagnose on-diagnose!))))

(defn run-writer-step!
  "Drains bounded snapshot-writer follow-up transitions via `exec-writer-effects!`,
   returning `[final-writer-state ok-res wrote?]`."
  [transition-fn init-wst init-effs handlers]
  (loop [wst init-wst effs init-effs ok-res {:ok? true} wrote? false depth 0]
    (if (or (empty? effs) (>= depth 8))
      [wst ok-res wrote?]
      (let [{:keys [unknown follow-up-events]} (exec-writer-effects! effs handlers)
            fail-ev (first (filter #(false? (:ok? %)) follow-up-events))
            ok1 (cond (pos? (long (or unknown 0))) {:ok? false :error :no-snapshot-effect-executed}
                      fail-ev {:ok? false :error (or (:error fail-ev) :snapshot-write-failed)}
                      :else ok-res)
            [wst' next-effs] (reduce (fn [[w acc] ev]
                                       (let [[w' e'] (transition-fn w (dissoc ev :ok? :wrote?))]
                                         [w' (into acc e')]))
                                     [wst []] follow-up-events)]
        (recur wst' next-effs ok1 (or wrote? (boolean (some :wrote? follow-up-events))) (inc depth))))))

(defn exec-wal-effects!
  "Shared gateway WAL effect runner (`:append-wal`, `:fx/diagnose`) backed by `exec-effects!`."
  [effects {:keys [append-wal! on-diagnose!]}]
  (exec-effects!
   effects
   (cond-> {}
     (fn? append-wal!) (assoc :append-wal append-wal!
                              [:fx/persist :append-wal] append-wal!)
     (fn? on-diagnose!) (assoc :fx/diagnose on-diagnose!
                               :diagnose on-diagnose!))
   (when (fn? on-diagnose!) {:on-diagnose! on-diagnose!})))

(defn exec-mesh-conn-effects!
  "Shared validator mesh connection effect runner (`:close-node`, `:fx/diagnose`, `:ignore-stale`)
   backed by `exec-effects!`."
  [effects {:keys [close-node! on-diagnose!]}]
  (exec-effects!
   effects
   (cond-> {}
     (fn? close-node!) (assoc :close-node #(when (:node %) (close-node! (:node %)))
                              [:fx/stream :close-node] #(when (:node %) (close-node! (:node %))))
     (fn? on-diagnose!) (assoc :fx/diagnose on-diagnose!
                               :diagnose on-diagnose!
                               :ignore-stale on-diagnose!))
   (when (fn? on-diagnose!) {:on-diagnose! on-diagnose!})))

(defn dispatch-updater-effect!
  "Shared IO-injected effect dispatcher for `reduce-light-update-tick` across Node light-node,
   Node full-node, browser, and JVM updater shells, backed by `exec-effects!`."
  [eff io dispatch!]
  (let [opt (fn [k & args] (when-let [f (get io k)] (apply f args)))
        http! (:fetch-http! io)]
    (exec-effects!
     [eff]
     {:fetch-pointer
      (fn [{:keys [generation proxy-url]}]
        (let [p-url (:pointer-url io)]
          (http! p-url {:proxy-url proxy-url :timeout-ms 15000}
                 (fn [res]
                   (let [cls (state-root/classify-updater-pointer-response
                              {:res res :pointer-url p-url
                               :trusted-deploy-authorities (:trusted-deploy-authorities io)
                               :mesh-connected? (boolean (opt :mesh-connected?))
                               :epoch (opt :read-epoch) :generation generation})]
                     (if (:ok? cls)
                       (do (opt :on-pointer-ok! cls) (dispatch! (:event cls)))
                       (opt :on-pointer-error! cls)))))))
      :fetch-crl
      (fn [{:keys [crl-url proxy-url from-poll? generation]}]
        (when (schema/non-blank-str? crl-url)
          (http! crl-url {:proxy-url proxy-url :timeout-ms 15000}
                 (fn [res]
                   (let [cls (state-root/classify-updater-crl-response
                              {:res res :crl-url crl-url :from-poll? from-poll?
                               :epoch (opt :read-epoch) :generation generation})]
                     (when-not (:ok? cls) (opt :on-crl-error! cls))
                     (dispatch! (:event cls)))))))
      :persist-updater-policy #(when (map? (:policy %)) (opt :persist-policy! (:policy %)))
      :fetch-bundle-mesh-chunks #(opt :fetch-mesh-chunks! % dispatch!)
      :schedule-http-retry
      (fn [{:keys [generation delay-ms]}]
        (opt :schedule-retry! (max 100 (long (or delay-ms 1000)))
             #(dispatch! {:type :http-retry-timer-fired :generation generation})))
      :fetch-bundle-blob
      (fn [{:keys [generation cid range url proxy-url]}]
        (let [blob-url (or url (state-root/build-blob-fetch-url (:pointer-url io) cid))]
          (http! blob-url {:proxy-url proxy-url :timeout-ms (if range 15000 30000) :range range}
                 (fn [res]
                   (let [cls (state-root/classify-updater-blob-response
                              {:res res :cid cid :range-vec range :generation generation :url blob-url})]
                     (when (:stage-bytes? cls) (opt :set-staged-bytes! (:bytes cls)))
                     (when (:diagnose? cls) (opt :on-blob-error! (:diagnose-detail cls)))
                     (dispatch! (:event cls)))))))
      :stage-light-bundle #(opt :stage-bundle! %)
      :atomic-swap-and-restart-light-node #(opt :atomic-swap! % dispatch!)
      :restore-lkg-light-bundle #(opt :restore-lkg! %)
      :diagnose #(opt :on-diagnose! %)
      :obs-record #(opt :on-obs-record! %)})))

(defn make-shell-exec-handlers
  "BIP-061 Wave 4A/4B: Builds a canonical cross-platform `step-and-exec!` handler map
   delegating all 6 `:fx/*` families + `:fx/emit` to any `bitecho.fx/IShell` instance."
  [shell]
  (let [delegate! (fn [eff]
                    #?(:clj
                       (let [fevs (java.util.ArrayList.)]
                         (fx/exec-effects! shell [eff] #(doseq [ev %] (.add fevs ev)))
                         {:follow-up-events (vec fevs)})
                       :cljs
                       (let [fevs #js []]
                         (fx/exec-effects! shell [eff] #(doseq [ev %] (.push fevs ev)))
                         {:follow-up-events (vec (array-seq fevs))})))]
    {:fx/cas delegate!
     :fx/persist delegate!
     :fx/crypto delegate!
     :fx/timer delegate!
     :fx/stream delegate!
     :fx/emit delegate!
     :fx/diagnose delegate!}))
