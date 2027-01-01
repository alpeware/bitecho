(ns bitecho.core.caretaker
  "Pure Sans-IO Caretaker / `(stop)` Self-Terminating Capability Wrapper (`BIP-037` Wave 4 §B #7).
   Models KokoroOS `apps/limiter.klang` attenuated handles:
   - Zero ambient authority: a caretaker permits ONLY explicitly granted `:allowed-verbs`,
     `:allowed-subnets`, and a finite `:quota-left` (and optional `:budget-left-ech` / `:expires-epoch`).
   - Self-terminating `(stop)`: when `:quota-left` hits `0` (or explicit `stop-caretaker` is called),
     status transitions permanently to `:stopped` while preserving the durable `:audit` log,
     and every subsequent call fails closed with `:caretaker-stopped` / `:caretaker-exhausted`."
  (:require [clojure.set :as set]))

(defn create-caretaker
  "Creates a finite-quota, attenuated caretaker handle."
  [{:keys [id target allowed-verbs allowed-subnets max-calls max-budget-ech expires-epoch]}]
  (let [quota (max 0 (long (or max-calls 0)))
        budget (when (some? max-budget-ech) (max 0 (long max-budget-ech)))]
    {:caretaker/id (str (or id "caretaker-default"))
     :caretaker/target target
     :caretaker/allowed-verbs (set (map str (or allowed-verbs #{})))
     :caretaker/allowed-subnets (when (some? allowed-subnets)
                                  (set (map str allowed-subnets)))
     :caretaker/quota-left quota
     :caretaker/budget-left-ech budget
     :caretaker/expires-epoch (when (some? expires-epoch) (long expires-epoch))
     :caretaker/status (if (pos? quota) :active :stopped)
     :caretaker/stopped-reason (when (not (pos? quota)) :caretaker-exhausted)
     :caretaker/calls-used 0
     :caretaker/budget-used-ech 0
     :caretaker/audit []}))

(defn caretaker-active?
  "Returns true iff caretaker has not stopped and still has positive call quota."
  [ct]
  (and (= :active (:caretaker/status ct))
       (pos? (long (or (:caretaker/quota-left ct) 0)))))

(defn stop-caretaker
  "Permanently transitions `ct` to `:stopped`, preserving durable `:caretaker/audit`."
  ([ct] (stop-caretaker ct :explicit-stop))
  ([ct reason]
   (if (= :stopped (:caretaker/status ct))
     {:ok? true
      :caretaker ct
      :effects []}
     (let [ct' (-> ct
                   (assoc :caretaker/status :stopped
                          :caretaker/stopped-reason reason)
                   (update :caretaker/audit conj {:event :stop :reason reason}))]
       {:ok? true
        :caretaker ct'
        :effects [{:fx/type :fx/host :op :kill :action :caretaker-stop
                   :caretaker-id (:caretaker/id ct)
                   :reason reason}]}))))

(defn attenuate-caretaker
  "Derives a strictly narrower child caretaker from `parent` (monotonic attenuation):
   verbs/subnets intersect with parent, quota/budget/expiry cannot exceed parent."
  [parent {:keys [id allowed-verbs allowed-subnets max-calls max-budget-ech expires-epoch]}]
  (let [p-verbs (:caretaker/allowed-verbs parent)
        c-verbs (if (some? allowed-verbs)
                  (set/intersection p-verbs (set (map str allowed-verbs)))
                  p-verbs)
        p-subs (:caretaker/allowed-subnets parent)
        c-subs (cond
                 (and (some? p-subs) (some? allowed-subnets))
                 (set/intersection p-subs (set (map str allowed-subnets)))
                 (some? p-subs) p-subs
                 (some? allowed-subnets) (set (map str allowed-subnets))
                 :else nil)
        p-quota (long (or (:caretaker/quota-left parent) 0))
        c-quota (if (some? max-calls) (min p-quota (max 0 (long max-calls))) p-quota)
        p-budget (:caretaker/budget-left-ech parent)
        c-budget (cond
                   (and (some? p-budget) (some? max-budget-ech))
                   (min (long p-budget) (max 0 (long max-budget-ech)))
                   (some? p-budget) (long p-budget)
                   (some? max-budget-ech) (max 0 (long max-budget-ech))
                   :else nil)
        p-exp (:caretaker/expires-epoch parent)
        c-exp (cond
                (and (some? p-exp) (some? expires-epoch)) (min (long p-exp) (long expires-epoch))
                (some? p-exp) (long p-exp)
                (some? expires-epoch) (long expires-epoch)
                :else nil)]
    (create-caretaker {:id (or id (str (:caretaker/id parent) "/child"))
                       :target (:caretaker/target parent)
                       :allowed-verbs c-verbs
                       :allowed-subnets c-subs
                       :max-calls (if (caretaker-active? parent) c-quota 0)
                       :max-budget-ech c-budget
                       :expires-epoch c-exp})))

(defn caretaker-authorize
  "Evaluates a single request `{:verb :subnet-id :cost-ech :epoch}` against `ct`.
   Fails closed with typed Rule-5 failure reasons (`:caretaker-stopped`, `:caretaker-expired`,
   `:capability-denied`, `:caretaker-budget-exceeded`). On last permitted call, automatically
   emits `{:fx/type :fx/host :op :caretaker/stop :reason :caretaker-exhausted}` and transitions to `:stopped`."
  [ct {:keys [verb subnet-id cost-ech epoch]}]
  (let [v (str (or verb ""))
        sub (when (some? subnet-id) (str subnet-id))
        cost (max 0 (long (or cost-ech 0)))
        ep (when (some? epoch) (long epoch))
        exp (:caretaker/expires-epoch ct)
        allowed-subs (:caretaker/allowed-subnets ct)
        budget-left (:caretaker/budget-left-ech ct)]
    (cond
      (not (caretaker-active? ct))
      {:ok? false
       :error (or (:caretaker/stopped-reason ct) :caretaker-stopped)
       :failure-type :capability-denied
       :caretaker ct
       :effects [{:fx/type :fx/diagnose
                  :reason :caretaker-stopped
                  :caretaker-id (:caretaker/id ct)
                  :verb v}]}

      (and (some? exp) (some? ep) (> ep exp))
      (let [{:keys [caretaker effects]} (stop-caretaker ct :caretaker-expired)]
        {:ok? false
         :error :caretaker-expired
         :failure-type :capability-denied
         :caretaker caretaker
         :effects (conj effects {:fx/type :fx/diagnose
                                 :reason :caretaker-expired
                                 :caretaker-id (:caretaker/id ct)
                                 :verb v})})

      (not (contains? (:caretaker/allowed-verbs ct) v))
      {:ok? false
       :error :verb-not-allowed
       :failure-type :capability-denied
       :caretaker (update ct :caretaker/audit conj {:event :denied :reason :verb-not-allowed :verb v})
       :effects [{:fx/type :fx/diagnose
                  :reason :capability-denied
                  :caretaker-id (:caretaker/id ct)
                  :verb v}]}

      (and (some? allowed-subs) (or (nil? sub) (not (contains? allowed-subs sub))))
      {:ok? false
       :error :subnet-not-allowed
       :failure-type :capability-denied
       :caretaker (update ct :caretaker/audit conj {:event :denied :reason :subnet-not-allowed :verb v :subnet-id sub})
       :effects [{:fx/type :fx/diagnose
                  :reason :capability-denied
                  :caretaker-id (:caretaker/id ct)
                  :verb v
                  :subnet-id sub}]}

      (and (some? budget-left) (> cost (long budget-left)))
      {:ok? false
       :error :caretaker-budget-exceeded
       :failure-type :capability-denied
       :caretaker (update ct :caretaker/audit conj {:event :denied :reason :caretaker-budget-exceeded :verb v :cost-ech cost})
       :effects [{:fx/type :fx/diagnose
                  :reason :caretaker-budget-exceeded
                  :caretaker-id (:caretaker/id ct)
                  :verb v
                  :cost-ech cost}]}

      :else
      (let [next-quota (dec (long (:caretaker/quota-left ct)))
            next-budget (when (some? budget-left) (- (long budget-left) cost))
            exhausted? (or (zero? next-quota)
                           (and (some? next-budget) (zero? (long next-budget))))
            base-ct (-> ct
                        (assoc :caretaker/quota-left next-quota
                               :caretaker/budget-left-ech next-budget)
                        (update :caretaker/calls-used (fnil inc 0))
                        (update :caretaker/budget-used-ech (fnil + 0) cost)
                        (update :caretaker/audit conj {:event :allow :verb v :subnet-id sub :cost-ech cost}))
            {:keys [caretaker effects]} (if exhausted?
                                          (stop-caretaker base-ct :caretaker-exhausted)
                                          {:caretaker base-ct :effects []})]
        {:ok? true
         :exhausted? exhausted?
         :caretaker caretaker
         :effects effects}))))
