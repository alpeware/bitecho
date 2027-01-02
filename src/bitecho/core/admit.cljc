(ns bitecho.core.admit
  "BIP-081 W5 (CC-4.2): Pure Sans-IO `admit` combinator folding pure stage vectors
   `(admit profile state req) -> [state' verdict fx]` for `:wire`, `:call`, `:record`,
   and domain stage additions (`:witness-pointer`, `:keybox-fetch`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 RNG (Rule 2).
   - Every denial emits a counted `:fx/diagnose` effect (Rule 5).
   - Profiles remain composable stage vectors — never merged into one monolith."
  (:require [bitecho.core.grant :as grant]
            [bitecho.core.record :as record]
            [bitecho.schema :as schema]))

(defn run-stages
  "Folds a vector of pure stage fns `(fn [state req] -> [state' verdict fx])`,
   short-circuiting on the first non-`:admit` verdict and accumulating `fx`."
  [stages state req]
  (loop [rem-stages stages
         st state
         cur-req req
         verdict {:verdict :admit :ok? true}
         acc-fx []]
    (if (empty? rem-stages)
      [st verdict acc-fx]
      (let [stage-fn (first rem-stages)
            [st' v' fx'] (stage-fn st cur-req)
            all-fx (if (seq fx') (into acc-fx fx') acc-fx)
            ok? (or (= :admit (:verdict v')) (true? (:ok? v')))]
        (if ok?
          (recur (rest rem-stages)
                 st'
                 (or (:req v') cur-req)
                 (merge verdict (dissoc v' :req) {:verdict :admit :ok? true})
                 all-fx)
          [st' (assoc v' :verdict :deny :ok? false) all-fx])))))

(defn- stage-record-acl
  [state req]
  (if-let [g (:grant req)]
    (let [res (grant/authorized? {:grant g
                                  :parent-chain (:parent-chain req)
                                  :request (or (:auth-request req)
                                               {:subnet (get-in req [:record :subnet])
                                                :path (get-in req [:record :path])
                                                :op (or (:op req) :pointer-put)
                                                :actor (:actor req)})
                                  :policy (or (:policy req) {})})]
      (if (:ok? res)
        [state {:verdict :admit :ok? true} (vec (:effects res))]
        [state {:verdict :deny :ok? false :error (:error res)} (vec (:effects res))]))
    [state {:verdict :admit :ok? true} []]))

(defn- stage-record-apply
  [state req]
  (let [rt0 (or (record/unified-record-table state) (record/mount-record-table))
        rec (:record req)
        opts (or (:opts req) {})
        res (record/apply-record rt0 rec opts)]
    (if-not (:ok? res)
      [state {:verdict :deny :ok? false :error (:error res) :result res} (vec (:effects res))]
      (let [st' (record/put-unified-record-table state (:table res))]
        [st' {:verdict :admit :ok? true :record (:record res) :result res} (vec (:effects res))]))))

(def record-stages
  "Canonical `:record` profile stages: path ACL (`grant/authorized?`), order + retention (`record/apply-record`)."
  [stage-record-acl stage-record-apply])

(def known-profiles
  "Registered admission profile identifiers."
  #{:wire :call :record :witness-pointer :keybox-fetch})

(defn admit
  "BIP-081 CC-4.2: Canonical pure admission combinator `(admit profile state req) -> [state' verdict fx]`.
   - `:record`: folds `record-stages` (plus any `:extra-stages` in `opts`/`req`).
   - `:wire`, `:call`, `:witness-pointer`, `:keybox-fetch`: folds profile `:stages` (or `:stage-fn`)
     supplied by the domain profile builder in `opts`/`req`.
   - Sequential `profile`: folds `profile` directly as a vector of stage fns.
   - Unknown profile: fails closed with counted `:admit-unknown-profile` diagnostic."
  ([profile state req] (admit profile state req {}))
  ([profile state req opts]
   (let [m-opts (when (map? opts) opts)
         extra (or (:extra-stages m-opts) (:extra-stages req))
         stages (cond
                  (sequential? profile) (vec profile)
                  (= :record profile) (if (seq extra) (into record-stages extra) record-stages)
                  (contains? known-profiles profile)
                  (let [s (or (when (sequential? opts) opts) (:stages m-opts) (:stages req))]
                    (cond
                      (sequential? s) (if (seq extra) (into (vec s) extra) (vec s))
                      (fn? (or (:stage-fn m-opts) (:stage-fn req))) [(or (:stage-fn m-opts) (:stage-fn req))]
                      :else nil))
                  :else nil)]
     (if (seq stages)
       (run-stages stages state req)
       (let [code (if (contains? known-profiles profile) :admit-missing-stages :admit-unknown-profile)]
         [state
          {:verdict :deny :ok? false :error code :profile profile}
          [(schema/diag-fx code {:profile profile})]])))))
