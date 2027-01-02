(ns bitecho.shell-test
  "BIP-082 Wave 1 (Rule 1 Strict TDD): Generative invariants for `bitecho.schema`
   (`effect-catalog`, `entity-catalog`, `conform-event`, `:req-tag`), `bitecho.kernel/step`
   (`R1` `[op tag-ns]` completion dispatch, fail-closed `:unqualified-completion-tag`,
   deterministic `defobserver` fanout, portable FIFO queue with `fuel 256`, and strict
   `:dropped == sum(vals(:causes))` conservation), and `bitecho.shell/start-node!`
   (`R2` single-atom non-reentrant SC-4 Persist-Before-Send trampoline + Vector #2
   barrier abort/rollback)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.shell :as shell]
            [bitecho.shell.sim :as sim]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(def ^:private sample-cid-2
  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")

(defn- diag-conserved?
  [state]
  (let [{:keys [dropped causes]} (:diagnostics state)]
    (and (integer? dropped)
         (map? causes)
         (= (long dropped) (long (reduce + 0 (vals causes)))))))

;; Mount deterministic test handlers on real `schema/event-catalog` ops & `[op tag-ns]`
;; capability namespaces (`:shell-test-a`, `:shell-test-b`) so no production capability
;; namespace can ever collide with them.

(defmethod kernel/handle-event [:cas/loaded :shell-test-a]
  [state {:keys [req-id cid bytes]}]
  [(update-in state [:ephemeral :shell-test :cas-a] (fnil conj []) [req-id cid (when bytes (fressian/count-bytes bytes))])
   [{:fx/type :fx/emit :op :event :topic :stdout :payload {:cap :a :req-id req-id}}]])

(defmethod kernel/handle-event [:cas/loaded :shell-test-b]
  [state {:keys [req-id cid]}]
  [(update-in state [:ephemeral :shell-test :cas-b] (fnil conj []) [req-id cid])
   [{:fx/type :fx/persist :op :barrier :key :durable :payload {:cas-b cid}}
    {:fx/type :fx/net :op :send :to "peer-after-reentrant-cas" :cid cid}]])

(defmethod kernel/handle-event [:crypto/signed :shell-test-a]
  [state {:keys [req-id proof]}]
  [(assoc-in state [:ephemeral :shell-test :signed req-id] proof)
   [{:fx/type :fx/net :op :send :req-id req-id :proof proof}]])

(defmethod kernel/handle-event [:timer/fired :shell-test-a]
  [state {:keys [timer-id]}]
  [(update-in state [:ephemeral :shell-test :timers] (fnil conj []) timer-id)
   []])

(defmethod kernel/handle-event [:http/done :shell-test-a]
  [state {:keys [req-id status]}]
  [(update-in state [:ephemeral :shell-test :http] (fnil conj []) [req-id status])
   []])

(defmethod kernel/handle-event [:net/received :shell-test-a]
  [state {:keys [req-id from]}]
  [(update-in state [:ephemeral :shell-test :net] (fnil conj []) [req-id from])
   []])

(defmethod kernel/handle-event :pointer/put
  [state {:keys [subnet path seq target-cid term]}]
  (let [mode (:test-mode (:config state))]
    (cond
      ;; Fuel/chain test mode: `term` encodes remaining internal hops to chain via `:pointer/put`
      (and (= :chain-hops mode) (pos? (or term 0)))
      [(update-in state [:durable :hop-count] (fnil inc 0))
       (if (= 999999 seq)
         ;; Inject an unregistered outbound effect to verify `:invalid-outbound-effect` fold
         [{:fx/type :fx/unregistered-bogus :op :bad}]
         [{:fx/type :fx/emit :op :event :topic :stdout :seq seq}])
       [{:op :pointer/put :subnet subnet :path path :seq (inc seq) :term (dec term)}]]

      ;; SC-4 reentrant + barrier test mode:
      ;; Emits intentionally unsorted [net(2), cas-get(1, triggers sync reentrant enqueue!), barrier(0), host(2)]
      (= :sc4-trampoline mode)
      [(-> state
           (assoc-in [:durable :last-put] {:subnet subnet :path path :seq seq :target-cid target-cid})
           (update-in [:ephemeral :generations :shell-test] (fnil max 1)))
       [{:fx/type :fx/net :op :send :batch-seq seq :stage :outer-net}
        {:fx/type :fx/cas :op :get :cid (or target-cid sample-cid)
         :req-id [:shell-test-b/reentrant seq] :scope :shell-test :generation 1}
        {:fx/type :fx/persist :op :barrier :key :durable :batch-seq seq
         :payload {:subnet subnet :path path :seq seq}}
        {:fx/type :fx/host :op :activate-bundle :batch-seq seq :bundle-cid (or target-cid sample-cid)}]]

      ;; W2a non-barrier exec-fx! throw test mode:
      ;; Emits [barrier(0), http(1), emit(2), net(2)] in priority tiers 0 -> 1 -> 2.
      (= :non-barrier-throw mode)
      [(-> state
           (assoc-in [:durable :last-put] {:subnet subnet :path path :seq seq :target-cid target-cid})
           (update-in [:durable :put-seqs] (fnil conj []) seq))
       [{:fx/type :fx/persist :op :barrier :key :durable :batch-seq seq :payload {:seq seq}}
        {:fx/type :fx/http :op :request :pool :control :batch-seq seq}
        {:fx/type :fx/emit :op :event :topic :stdout :batch-seq seq}
        {:fx/type :fx/net :op :send :batch-seq seq :stage :tail-net}]]

      :else
      [(assoc-in state [:durable :last-put] {:subnet subnet :path path :seq seq :target-cid target-cid})
       [{:fx/type :fx/persist :op :barrier :key :durable :payload {:seq seq}}
        {:fx/type :fx/emit :op :event :topic :stdout :payload {:seq seq}}]])))

(kernel/defobserver :pointer/resolved :shell-test/obs-2-second
  (fn [state {:keys [seq]}]
    [(update-in state [:ephemeral :obs-order] (fnil conj []) [:obs-2 seq])
     [{:fx/type :fx/emit :op :event :topic :stdout :obs :obs-2}]]))

(kernel/defobserver :pointer/resolved :shell-test/obs-1-first
  (fn [state {:keys [seq]}]
    [(update-in state [:ephemeral :obs-order] (fnil conj []) [:obs-1 seq])
     [{:fx/type :fx/emit :op :event :topic :stdout :obs :obs-1}]
     [{:op :epoch/advanced :epoch seq}]]))

(kernel/defobserver :epoch/advanced :shell-test/obs-epoch
  (fn [state {:keys [epoch]}]
    [(update-in state [:ephemeral :obs-order] (fnil conj []) [:obs-epoch epoch])
     []]))

(defspec ^{:fast true
           :doc "BIP-082 W1: schema/effect-catalog (8 host families, <=5 ops/family, 0 :fx/diagnose), entity-catalog, :req-tag, conform-event, and derive-mcp-tools invariants."}
  prop-schema-conform-event-and-catalog-invariants 50
  (prop/for-all [seq-n (gen/choose 1 1000)
                 tuple-tag? gen/boolean
                 bad-tag (gen/elements [nil :unqualified "updater:manifest" 42 [] [:unqualified 1] ["str" 1]])
                 bad-path (gen/elements ["/leading" "a/../b" "a//b"])]
                (let [good-tag (if tuple-tag? [:shell-test-a/req seq-n] :shell-test-a/req)
                      ok-cli (schema/conform-event {:op :pointer/put :ingress :cli
                                                    :subnet "bitecho.org/dev" :path "docs/a" :seq seq-n})
                      wire-ex (schema/conform-event {:op :pointer/put :ingress :wire
                                                     :subnet "bitecho.org/dev" :path "docs/a" :seq seq-n
                                                     :future-wire-field true})
                      cli-ex (schema/conform-event {:op :pointer/put :ingress :cli
                                                    :subnet "bitecho.org/dev" :path "docs/a" :seq seq-n
                                                    :bogus-flag 1})
                      bad-p (schema/conform-event {:op :pointer/put :ingress :cli
                                                   :subnet "bitecho.org/dev" :path bad-path :seq seq-n})
                      forbid-ing (schema/conform-event {:op :cas/loaded :ingress :cli
                                                        :req-id good-tag :cid sample-cid :generation 1})
                      ok-shell (schema/conform-event {:op :cas/loaded :ingress :shell
                                                      :req-id good-tag :cid sample-cid :generation 1})
                      bad-shell (schema/conform-event {:op :cas/loaded :ingress :shell
                                                       :req-id bad-tag :cid sample-cid :generation 1})
                      tools (schema/derive-mcp-tools)]
                  (and (= 8 (count schema/effect-catalog))
                       (= #{:fx/net :fx/http :fx/cas :fx/persist :fx/crypto :fx/timer :fx/emit :fx/host}
                          (set (keys schema/effect-catalog)))
                       (not (contains? schema/effect-catalog :fx/diagnose))
                       (every? #(<= (count (:ops %)) 5) (vals schema/effect-catalog))
                       (every? #(contains? schema/entity-catalog %)
                               [:circle/v1 :bounty/v1 :release/v1 :service/v1 :petname/v1 :telemetry/v1])
                       (:ok? ok-cli)
                       (:ok? wire-ex)
                       (= :unknown-strict-fields (:code cli-ex))
                       (= :invalid-field-types (:code bad-p))
                       (= :forbidden-event-ingress (:code forbid-ing))
                       (:ok? ok-shell)
                       (false? (:ok? bad-shell))
                       (seq tools)
                       (every? #(contains? % :readOnlyHint) tools)))))

(defspec ^{:fast true
           :doc "BIP-082 W1 (R1): kernel/step drains portable internal event queue up to fuel 256, routes [op tag-ns] completions (unwrapping tuple tags), fails closed with :unqualified-completion-tag, fans out sorted topic observers, fences stale :shell generations, and conserves :dropped == sum(vals(:causes))."}
  prop-kernel-step-internal-queue-fuel-and-diag-conservation 50
  (prop/for-all [hops (gen/choose 1 12)
                 over-fuel? gen/boolean
                 tuple-tag? gen/boolean
                 bad-tag (gen/elements [nil :unqualified "bad:str" [:unqualified 7] [] 99])
                 comp-op (gen/elements [:cas/loaded :crypto/signed :timer/fired :http/done :net/received])
                 inject-bad-fx? gen/boolean]
                (let [st0 (-> (kernel/init-kernel-state {:test-mode :chain-hops})
                              (assoc-in [:ephemeral :generations :shell-test] 3))
                      eff-hops (if over-fuel? 260 hops)
                      start-seq (if inject-bad-fx? 999999 1)
                      tag-a (if tuple-tag? [:shell-test-a/op 42] :shell-test-a/op)
                      tag-b (if tuple-tag? [:shell-test-b/op 42] :shell-test-b/op)
                      bad-comp (cond-> {:op comp-op :ingress :shell :scope :shell-test :generation 3
                                        :cid sample-cid :proof {:ok true}}
                                 (some? bad-tag) (assoc (if (= :timer/fired comp-op) :timer-id :req-id) bad-tag))
                      stale-comp {:op :cas/loaded :ingress :shell :scope :shell-test :generation 2
                                  :req-id tag-a :cid sample-cid}
                      valid-cas-a {:op :cas/loaded :ingress :shell :scope :shell-test :generation 3
                                   :req-id tag-a :cid sample-cid :bytes (fressian/utf8->bytes "hi")}
                      valid-cas-b {:op :cas/loaded :ingress :shell :scope :shell-test :generation 3
                                   :req-id tag-b :cid sample-cid-2}
                      valid-timer {:op :timer/fired :ingress :shell :scope :shell-test :generation 3
                                   :timer-id tag-a}
                      bcast-ev {:op :pointer/resolved :ingress :wire
                                :subnet "bitecho.org/dev" :path "release/node-light" :seq 7 :pointer {:seq 7}}
                      chain-ev {:op :pointer/put :ingress :cli
                                :subnet "bitecho.org/dev" :path "docs/x" :seq start-seq :term eff-hops}
                      [st1 fx1] (kernel/step st0 [bad-comp stale-comp valid-cas-a valid-cas-b valid-timer bcast-ev])
                      [st2 fx2] (kernel/step st1 [chain-ev])]
                  (and (diag-conserved? st1)
                       (diag-conserved? st2)
                       (not-any? #(= :fx/diagnose (:fx/type %)) (concat fx1 fx2))
                       ;; Unqualified/missing tag failed closed without throwing or dispatching [op nil]
                       (= 1 (get-in st1 [:diagnostics :causes :unqualified-completion-tag]))
                       ;; Stale generation (< 3) fenced cleanly
                       (= 1 (get-in st1 [:diagnostics :causes :stale-generation-ignored]))
                       ;; Multi-capability [op tag-ns] routed to both :shell-test-a and :shell-test-b without collision
                       (= [[tag-a sample-cid 2]] (get-in st1 [:ephemeral :shell-test :cas-a]))
                       (= [[tag-b sample-cid-2]] (get-in st1 [:ephemeral :shell-test :cas-b]))
                       (= [tag-a] (get-in st1 [:ephemeral :shell-test :timers]))
                       ;; Deterministic sorted observer order: :obs-1-first -> :obs-2-second -> chained :obs-epoch!
                       (= [[:obs-1 7] [:obs-2 7] [:obs-epoch 7]]
                          (get-in st1 [:ephemeral :obs-order]))
                       ;; Internal queue draining & fuel=256 bound
                       (if over-fuel?
                         (and (= 256 (get-in st2 [:durable :hop-count]))
                              (= 1 (get-in st2 [:diagnostics :causes :internal-event-fuel-exhausted])))
                         (and (= hops (get-in st2 [:durable :hop-count]))
                              (nil? (get-in st2 [:diagnostics :causes :internal-event-fuel-exhausted]))))
                       ;; Invalid outbound effect stripped and counted
                       (if inject-bad-fx?
                         (= 1 (get-in st2 [:diagnostics :causes :invalid-outbound-effect]))
                         (nil? (get-in st2 [:diagnostics :causes :invalid-outbound-effect])))))))

(defn- batch-priorities-monotonic?
  "Checks that within a contiguous slice of executed host effects for a single batch,
   `shell/fx-priority` is monotonically non-decreasing (`0 -> 1 -> 2`)."
  [fxs]
  (let [ps (mapv shell/fx-priority fxs)]
    (= ps (vec (sort ps)))))

(defspec ^{:fast true
           :doc "BIP-082 W1 (R2): shell/start-node! drains synchronous re-entrant SimShell (enqueue! ...) callbacks non-reentrantly in strict SC-4 Persist-Before-Send order (0 barrier -> 1 cas -> 2 net/host before re-enqueued batch steps)."}
  prop-shell-start-node-non-reentrant-sc4-ordering 45
  (prop/for-all [seqs (gen/not-empty (gen/vector (gen/choose 1 500) 1 8))]
                (let [sh (sim/create-sim-shell {})
                      _ (swap! (:state-atom sh) assoc-in [:cas sample-cid] (fressian/utf8->bytes "manifest-blob"))
                      {:keys [node-atom enqueue!]} (shell/start-node! sh {:test-mode :sc4-trampoline})]
                  (doseq [s seqs]
                    (enqueue! [{:op :pointer/put :ingress :cli
                                :subnet "bitecho.org/dev" :path "release/jvm" :seq s :target-cid sample-cid}]))
                  (let [nv @node-atom
                        log (:exec-log @(:state-atom sh))
                        ;; Each outer `:pointer/put` emits 4 effects:
                        ;;   priority 0: [:fx/persist :barrier] (outer)
                        ;;   priority 1: [:fx/cas :get] (synchronously calls enqueue! [:cas/loaded :shell-test-b]!)
                        ;;   priority 2: [:fx/net :send] (:stage :outer-net) + [:fx/host :activate-bundle]
                        ;; Only AFTER all 4 outer effects finish may the re-enqueued `:cas/loaded` batch execute
                        ;; its 2 effects: [:fx/persist :barrier] -> [:fx/net :send] (:to "peer-after-reentrant-cas")!
                        chunks (partition 6 log)]
                    (and (false? (:draining? nv))
                         (empty? (:pending-queue nv))
                         (diag-conserved? (:state nv))
                         (= (* 6 (count seqs)) (count log))
                         (every? (fn [six-fx]
                                   (let [outer-4 (take 4 six-fx)
                                         inner-2 (drop 4 six-fx)]
                                     (and (batch-priorities-monotonic? outer-4)
                                          (batch-priorities-monotonic? inner-2)
                                          (= [:fx/persist :barrier] [(:fx/type (first outer-4)) (:op (first outer-4))])
                                          (= [:fx/cas :get] [(:fx/type (second outer-4)) (:op (second outer-4))])
                                          (= :outer-net (:stage (nth outer-4 2)))
                                          (= [:fx/host :activate-bundle] [(:fx/type (nth outer-4 3)) (:op (nth outer-4 3))])
                                          (= [:fx/persist :barrier] [(:fx/type (first inner-2)) (:op (first inner-2))])
                                          (= "peer-after-reentrant-cas" (:to (second inner-2))))))
                                 chunks))))))

(defspec ^{:fast true
           :doc "BIP-082 W1 (Vector #2 + Rule 1 Failure Injection): When any priority-0 [:fx/persist :barrier] fails (false, {:ok? false}, or exception), start-node! rolls :state back to pre-state, records :persist-barrier-aborted, and aborts all priority-1 and priority-2 (:fx/net, :fx/emit, :fx/host) effects for that batch."}
  prop-shell-start-node-sc4-barrier-abort-and-rollback 50
  (prop/for-all [cmds (gen/not-empty
                       (gen/vector
                        (gen/tuple (gen/elements [:ok :fail-map :fail-false :throw :stale-shell])
                                   (gen/choose 1 1000))
                        1 12))]
                (let [sh (sim/create-sim-shell {})
                      _ (swap! (:state-atom sh) assoc-in [:cas sample-cid] (fressian/utf8->bytes "blob"))
                      {:keys [node-atom enqueue!]} (shell/start-node! sh {:test-mode :sc4-trampoline})
                      model (reduce
                             (fn [{:keys [last-put aborts stales ok-batches]} [kind seq-n]]
                               (let [before-log-n (count (:exec-log @(:state-atom sh)))]
                                 (case kind
                                   :ok
                                   (do
                                     (enqueue! [{:op :pointer/put :ingress :cli
                                                 :subnet "s" :path "p" :seq seq-n :target-cid sample-cid}])
                                     {:last-put {:subnet "s" :path "p" :seq seq-n :target-cid sample-cid}
                                      :aborts aborts
                                      :stales stales
                                      :ok-batches (inc ok-batches)
                                      :step-ok? (= (+ before-log-n 6) (count (:exec-log @(:state-atom sh))))})

                                   (:fail-map :fail-false :throw)
                                   (do
                                     (swap! (:state-atom sh) assoc :barrier-fault kind)
                                     (enqueue! [{:op :pointer/put :ingress :cli
                                                 :subnet "s" :path "p" :seq seq-n :target-cid sample-cid}])
                                     ;; Zero priority-1 (:fx/cas) or priority-2 (:fx/net, :fx/host) effects may have executed!
                                     {:last-put last-put
                                      :aborts (inc aborts)
                                      :stales stales
                                      :ok-batches ok-batches
                                      :step-ok? (and (= before-log-n (count (:exec-log @(:state-atom sh))))
                                                     (= last-put (get-in @node-atom [:state :durable :last-put])))})

                                   :stale-shell
                                   (let [cur-g (get-in @node-atom [:state :ephemeral :generations :shell-test] 0)]
                                     (enqueue! [{:op :cas/loaded :ingress :shell :scope :shell-test :generation (dec cur-g)
                                                 :req-id :shell-test-a/stale :cid sample-cid}])
                                     {:last-put last-put
                                      :aborts aborts
                                      :stales (inc stales)
                                      :ok-batches ok-batches
                                      :step-ok? (= before-log-n (count (:exec-log @(:state-atom sh))))}))))
                             {:last-put nil :aborts 0 :stales 0 :ok-batches 0 :step-ok? true}
                             cmds)
                      nv @node-atom
                      st (:state nv)]
                  (and (:step-ok? model)
                       (false? (:draining? nv))
                       (empty? (:pending-queue nv))
                       (diag-conserved? st)
                       (= (:last-put model) (get-in st [:durable :last-put]))
                       (= (:aborts model) (get-in st [:diagnostics :causes :persist-barrier-aborted] 0))
                       (= (:stales model) (get-in st [:diagnostics :causes :stale-generation-ignored] 0))
                       (= (* 6 (:ok-batches model)) (count (:exec-log @(:state-atom sh))))))))

(defspec ^{:fast true
           :doc "BIP-082 W2a (Rule 1 + L1 Fix): When a non-barrier IShell effect (:fx/http or :fx/emit) throws while a follow-up batch is queued (previously or simultaneously) on :pending-queue, shell/start-node! catches the exception, records :shell-exec-fx-failed conserving :dropped == sum(vals(:causes)), executes remaining effects in the batch, drains all queued batches before setting :draining? false, and preserves barrier rollback semantics when [:fx/persist :barrier] throws."}
  prop-shell-non-barrier-exec-fx-throw-records-diag-and-continues-drain 50
  (prop/for-all [cmds (gen/not-empty
                       (gen/vector
                        (gen/tuple (gen/elements [:throw-http :throw-emit :throw-barrier :ok])
                                   (gen/elements [:queue-before :queue-during])
                                   (gen/choose 1 10000))
                        1 12))]
                (let [sh-atom (atom {:fault nil :queue-mode nil :executed [] :draining-flags []})
                      node-ref (atom nil)
                      test-shell
                      (reify shell/IShell
                        (exec-fx! [_ fx enqueue!]
                          (let [{:keys [fault queue-mode]} @sh-atom
                                bseq (:batch-seq fx)
                                fpair [(:fx/type fx) (:op fx)]
                                follow-ev {:op :timer/fired :ingress :shell :scope :shell-test :generation 0
                                           :timer-id [:shell-test-a/queued bseq]}]
                            (when-let [na @node-ref]
                              (swap! sh-atom update :draining-flags conj (boolean (:draining? @na))))
                            (cond
                              (= [:fx/persist :barrier] fpair)
                              (do
                                (when (or (and (= :queue-before queue-mode) (#{:throw-http :throw-emit :ok} fault))
                                          (and (= :queue-during queue-mode) (= :throw-barrier fault)))
                                  (enqueue! [follow-ev]))
                                (if (= :throw-barrier fault)
                                  (do (swap! sh-atom assoc :fault nil :queue-mode nil)
                                      (throw (ex-info "simulated-barrier-boom" {:seq bseq})))
                                  (do (swap! sh-atom update :executed conj [bseq fpair])
                                      {:ok? true})))

                              (= [:fx/http :request] fpair)
                              (if (= :throw-http fault)
                                (do (when (= :queue-during queue-mode)
                                      (enqueue! [follow-ev]))
                                    (swap! sh-atom assoc :fault nil :queue-mode nil)
                                    (throw (ex-info "simulated-http-boom" {:seq bseq})))
                                (do (when (and (= :ok fault) (= :queue-during queue-mode))
                                      (swap! sh-atom assoc :queue-mode nil)
                                      (enqueue! [follow-ev]))
                                    (swap! sh-atom update :executed conj [bseq fpair])))

                              (= [:fx/emit :event] fpair)
                              (if (= :throw-emit fault)
                                (do (when (= :queue-during queue-mode)
                                      (enqueue! [follow-ev]))
                                    (swap! sh-atom assoc :fault nil :queue-mode nil)
                                    (throw (ex-info "simulated-emit-boom" {:seq bseq})))
                                (swap! sh-atom update :executed conj [bseq fpair]))

                              :else
                              (swap! sh-atom update :executed conj [bseq fpair])))))
                      {:keys [node-atom enqueue!]} (shell/start-node! test-shell {:test-mode :non-barrier-throw})
                      _ (reset! node-ref node-atom)
                      model (reduce
                             (fn [acc [fault qmode seq-n]]
                               (swap! sh-atom assoc :fault fault :queue-mode qmode)
                               (enqueue! [{:op :pointer/put :ingress :cli
                                           :subnet "s" :path "p" :seq seq-n :target-cid sample-cid}])
                               (let [nv @node-atom
                                     queued-ran? (or (not= :throw-barrier fault) (= :queue-during qmode))
                                     next-timers (cond-> (:timers acc)
                                                   queued-ran? (conj [:shell-test-a/queued seq-n]))]
                                 (case fault
                                   :throw-barrier
                                   (assoc acc
                                          :barrier-aborts (inc (:barrier-aborts acc))
                                          :timers next-timers
                                          :step-ok? (and (:step-ok? acc)
                                                         (false? (:draining? nv))
                                                         (empty? (:pending-queue nv))
                                                         (= (:last-put acc) (get-in nv [:state :durable :last-put]))
                                                         (= (:put-seqs acc) (get-in nv [:state :durable :put-seqs] []))))

                                   (:throw-http :throw-emit)
                                   (let [put-entry {:subnet "s" :path "p" :seq seq-n :target-cid sample-cid}
                                         put-seqs' (conj (:put-seqs acc) seq-n)]
                                     (assoc acc
                                            :last-put put-entry
                                            :put-seqs put-seqs'
                                            :fx-fails (inc (:fx-fails acc))
                                            :expected-exec (into (:expected-exec acc)
                                                                 (if (= :throw-http fault)
                                                                   [[seq-n [:fx/persist :barrier]]
                                                                    [seq-n [:fx/emit :event]]
                                                                    [seq-n [:fx/net :send]]]
                                                                   [[seq-n [:fx/persist :barrier]]
                                                                    [seq-n [:fx/http :request]]
                                                                    [seq-n [:fx/net :send]]]))
                                            :timers next-timers
                                            :step-ok? (and (:step-ok? acc)
                                                           (false? (:draining? nv))
                                                           (empty? (:pending-queue nv))
                                                           (= put-entry (get-in nv [:state :durable :last-put]))
                                                           (= put-seqs' (get-in nv [:state :durable :put-seqs])))))

                                   :ok
                                   (let [put-entry {:subnet "s" :path "p" :seq seq-n :target-cid sample-cid}
                                         put-seqs' (conj (:put-seqs acc) seq-n)]
                                     (assoc acc
                                            :last-put put-entry
                                            :put-seqs put-seqs'
                                            :expected-exec (into (:expected-exec acc)
                                                                 [[seq-n [:fx/persist :barrier]]
                                                                  [seq-n [:fx/http :request]]
                                                                  [seq-n [:fx/emit :event]]
                                                                  [seq-n [:fx/net :send]]])
                                            :timers next-timers
                                            :step-ok? (and (:step-ok? acc)
                                                           (false? (:draining? nv))
                                                           (empty? (:pending-queue nv))))))))
                             {:last-put nil :put-seqs [] :barrier-aborts 0 :fx-fails 0
                              :expected-exec [] :timers [] :step-ok? true}
                             cmds)
                      nv @node-atom
                      st (:state nv)]
                  (and (:step-ok? model)
                       (false? (:draining? nv))
                       (empty? (:pending-queue nv))
                       (every? true? (:draining-flags @sh-atom))
                       (diag-conserved? st)
                       (= (:expected-exec model) (:executed @sh-atom))
                       (= (:timers model) (get-in st [:ephemeral :shell-test :timers] []))
                       (= (:last-put model) (get-in st [:durable :last-put]))
                       (= (:put-seqs model) (get-in st [:durable :put-seqs] []))
                       (= (:fx-fails model) (get-in st [:diagnostics :causes :shell-exec-fx-failed] 0))
                       (= (:barrier-aborts model) (get-in st [:diagnostics :causes :persist-barrier-aborted] 0))))))
