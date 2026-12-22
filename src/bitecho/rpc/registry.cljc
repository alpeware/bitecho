(ns bitecho.rpc.registry
  "BIP-059 Phase A Wave S4 (`S4a-1`): Pure Sans-IO Declarative RPC Service & Op Registry.
   - Single immutable EDN descriptor schema for pricing (`:free`/`:flat`/`:fuel-ceiling`/`:per-byte`),
     settlement (`:free`/`:burn`/`:escrow` with `>= 2500 bps` burn floor), tiered idempotency
     retention (`:none`/`:window-ttl`/`:durable-ring`/`:wal-pinned`), role gates (forbidding
     `:validator` on `core.datalog`), and executor IDs (`:exec/*` injected at shell boot).
   - Per-service generation fencing (`:service-generations {sid -> long}`): disabling or
     re-registering Service B NEVER bumps Service A's generation (closing `plugin_rpc` H2b).
   - Single canonical Fressian `canonical-payload-sha256` (`0` `pr-str` hashes).
   - `0` atoms, `0` wall-clock, `0` SCI/Edamame/puzzle requires, `0` direct `:diagnostics` updates."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def valid-pricing-models
  "Permitted declarative RPC pricing models."
  #{:free :flat :fuel-ceiling :per-byte})

(def valid-settlement-modes
  "Permitted declarative RPC settlement modes."
  #{:free :burn :escrow})

(def valid-retention-modes
  "Permitted declarative per-service idempotency retention tiers."
  #{:none :window-ttl :durable-ring :wal-pinned})

(def valid-roles
  "Permitted node roles for RPC service admission."
  #{:relay :node :light-node :validator})

(def ^:const min-escrow-burn-bps
  "Immutable protocol burn floor on paid `:escrow` settlements (`25%` = `2500 bps`)."
  2500)

(def ^:const default-reserve-ttl-ms
  "Default reserve lease TTL in milliseconds."
  30000)

(defn- diag-fx
  ([code detail] (diag-fx code :error detail))
  ([code severity detail]
   (merge {:fx/type :fx/diagnose
           :code code
           :severity severity}
          detail)))

(defn- norm-str
  [x]
  (when (and (string? x) (not (str/blank? x)))
    (str/trim x)))

(defn- norm-cid64
  [x]
  (when-let [s (norm-str x)]
    (let [lc (str/lower-case s)]
      (when (schema/valid-cid64? lc) lc))))

(defn- canonical-key-cmp
  [a b]
  (let [ta (cond (keyword? a) 0 (string? a) 1 (number? a) 2 (boolean? a) 3 :else 4)
        tb (cond (keyword? b) 0 (string? b) 1 (number? b) 2 (boolean? b) 3 :else 4)]
    (if (not= ta tb)
      (compare ta tb)
      (compare (str a) (str b)))))

(defn canonicalize-call-payload
  "Deterministic canonical payload normalizer shared across `:wire`, `:http`, and `BPR1:`
   preserving map key type distinction (e.g. `1` vs `\"1\"` never collide; Axiom 2852 L2)."
  [x]
  (cond
    (map? x)
    (into (sorted-map-by canonical-key-cmp)
          (map (fn [[k v]]
                 [k (canonicalize-call-payload v)]))
          x)

    (vector? x)
    (mapv canonicalize-call-payload x)

    (set? x)
    (vec (sort-by #(str (type %) ":" %) (map canonicalize-call-payload x)))

    (sequential? x)
    (mapv canonicalize-call-payload x)

    :else x))

(defn canonical-payload-sha256
  "Computes lowercase 64-hex SHA-256 over canonical Fressian bytes of `payload` (`0` `pr-str`)."
  [payload]
  (str/lower-case
   (basalt/bytes->hex
    (crypto/sha256 (fressian/encode-canonical (canonicalize-call-payload payload))))))

(defn init-registry
  "Initializes an empty pure Sans-IO service registry with node `:role`."
  ([] (init-registry {}))
  ([{:keys [role] :or {role :node}}]
   {:services {}
    :service-generations {}
    :role (if (contains? valid-roles role) role :node)}))

(defn service-generation
  "Returns the current per-service generation integer for `service-id` (default `0` if never registered)."
  [registry service-id]
  (long (get-in registry [:service-generations (norm-str service-id)] 0)))

(defn lookup-service
  "Returns the registered service descriptor for `service-id`, or `nil` if absent/disabled."
  [registry service-id]
  (when-let [sid (norm-str service-id)]
    (let [svc (get-in registry [:services sid])]
      (when (and (map? svc) (not (true? (:disabled? svc))))
        svc))))

(defn op-allowed-for-role?
  "Returns true iff `desc` permits execution on node `role` (always forbidding `:validator` on `core.datalog`)."
  [desc role]
  (boolean
   (and (map? desc)
        (contains? valid-roles role)
        (not (and (= "core.datalog" (:service-id desc)) (= :validator role)))
        (contains? (or (:allowed-roles desc) #{:relay :node :light-node}) role))))

(defn validate-service-descriptor
  "Validates and normalizes an immutable RPC service descriptor, enforcing pricing,
   settlement burn floor (`>= 2500 bps` on `:escrow`), retention tier, and canonical
   Fressian `:descriptor-hash`."
  [desc]
  (if-not (map? desc)
    {:ok? false :error :rpc-invalid-service-descriptor :effects [(diag-fx :rpc-invalid-service-descriptor {})]}
    (let [sid (norm-str (:service-id desc))
          raw-ops (:ops desc)
          ops (when (and (coll? raw-ops) (seq raw-ops))
                (into #{} (keep #(cond (keyword? %) % (string? %) (keyword %) :else nil)) raw-ops))
          pmodel (or (:pricing-model desc) :free)
          smode (or (:settlement-mode desc) (if (= :free pmodel) :free :burn))
          ret (or (:retention desc) (if (= :free smode) :none :wal-pinned))
          roles (set (or (:allowed-roles desc) #{:relay :node :light-node}))
          price (or (:price-ech desc) 0)
          ttl-ms (or (:reserve-ttl-ms desc) default-reserve-ttl-ms)
          recip (when (:recipient-principal desc)
                  (principal/canonical-principal-id (:recipient-principal desc) {:allow-v0? true}))
          mcid (when (:manifest-cid desc) (norm-cid64 (:manifest-cid desc)))
          sp (or (:split-policy desc) {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0})
          burn-bps (when (map? sp) (:burn-bps sp))
          op-bps (when (map? sp) (:operator-bps sp))
          sub-bps (when (map? sp) (:subnet-bps sp 0))
          req-grant? (if (contains? desc :require-grant?)
                       (boolean (:require-grant? desc))
                       (boolean (or (= :durable-ring ret)
                                    (and sid (str/starts-with? sid "devops")))))]
      (cond
        (nil? sid)
        {:ok? false :error :rpc-invalid-service-id :effects [(diag-fx :rpc-invalid-service-id {})]}

        (empty? ops)
        {:ok? false :error :rpc-empty-service-ops :effects [(diag-fx :rpc-empty-service-ops {:service-id sid})]}

        (not (contains? valid-pricing-models pmodel))
        {:ok? false :error :rpc-invalid-pricing-model :effects [(diag-fx :rpc-invalid-pricing-model {:service-id sid :pricing-model pmodel})]}

        (not (contains? valid-settlement-modes smode))
        {:ok? false :error :rpc-invalid-settlement-mode :effects [(diag-fx :rpc-invalid-settlement-mode {:service-id sid :settlement-mode smode})]}

        (and (= :free pmodel) (not= :free smode))
        {:ok? false :error :rpc-invalid-pricing-model :effects [(diag-fx :rpc-invalid-pricing-model {:service-id sid :pricing-model pmodel :settlement-mode smode})]}

        (not (contains? valid-retention-modes ret))
        {:ok? false :error :rpc-invalid-retention-mode :effects [(diag-fx :rpc-invalid-retention-mode {:service-id sid :retention ret})]}

        (and (= :free smode) (= :wal-pinned ret))
        {:ok? false :error :rpc-invalid-retention-mode
         :effects [(diag-fx :rpc-invalid-retention-mode {:service-id sid :settlement-mode smode :retention ret})]}

        (and (not= :free smode) (not= :wal-pinned ret))
        {:ok? false :error :rpc-invalid-retention-mode
         :effects [(diag-fx :rpc-invalid-retention-mode {:service-id sid :settlement-mode smode :retention ret})]}

        (or (empty? roles) (not (every? valid-roles roles)))
        {:ok? false :error :rpc-invalid-allowed-roles :effects [(diag-fx :rpc-invalid-allowed-roles {:service-id sid})]}

        (not (and (schema/nat-int-val? price) (schema/pos-int-val? ttl-ms)))
        {:ok? false :error :rpc-invalid-price :effects [(diag-fx :rpc-invalid-price {:service-id sid :price-ech price})]}

        (or (not (map? sp))
            (not (schema/nat-int-val? burn-bps))
            (not (schema/nat-int-val? op-bps))
            (not (schema/nat-int-val? sub-bps)))
        {:ok? false :error :rpc-invalid-split-policy :effects [(diag-fx :rpc-invalid-split-policy {:service-id sid :split-policy sp})]}

        (and (= :escrow smode)
             (or (< (long burn-bps) min-escrow-burn-bps)
                 (not= 10000 (+ (long burn-bps) (long op-bps) (long sub-bps)))))
        {:ok? false :error :rpc-burn-floor-violated :effects [(diag-fx :rpc-burn-floor-violated {:service-id sid :split-policy sp})]}

        (and (not= :free smode) (nil? recip))
        {:ok? false :error :rpc-missing-recipient-principal :effects [(diag-fx :rpc-missing-recipient-principal {:service-id sid})]}

        :else
        (let [base (cond-> {:service-id sid
                            :version (long (if (schema/pos-int-val? (:version desc)) (:version desc) 1))
                            :ops ops
                            :pricing-model pmodel
                            :settlement-mode smode
                            :price-ech (long price)
                            :retention ret
                            :require-grant? req-grant?
                            :allowed-roles (if (= "core.datalog" sid) (disj roles :validator) roles)
                            :executor-id (or (:executor-id desc) :exec/custom)
                            :reserve-ttl-ms (long ttl-ms)
                            :advertise? (boolean (:advertise? desc))
                            :split-policy {:burn-bps (long burn-bps)
                                           :operator-bps (long op-bps)
                                           :subnet-bps (long sub-bps)}}
                     recip (assoc :recipient-principal recip)
                     mcid (assoc :manifest-cid mcid)
                     (schema/pos-int-val? (:max-concurrency desc)) (assoc :max-concurrency (long (:max-concurrency desc)))
                     (schema/pos-int-val? (:rate-capacity desc)) (assoc :rate-capacity (long (:rate-capacity desc)))
                     (schema/nat-int-val? (:rate-refill-per-sec desc)) (assoc :rate-refill-per-sec (long (:rate-refill-per-sec desc))))
              dhash (canonical-payload-sha256 (dissoc base :disabled? :service-generation))]
          {:ok? true
           :service (assoc base :descriptor-hash dhash)})))))

(defn register-service
  "Registers or upgrades `desc`, bumping ONLY that service's generation (never global!).
   Returns `[registry' canonical-fx]`."
  [registry desc]
  (let [v (validate-service-descriptor desc)]
    (if-not (:ok? v)
      [registry (:effects v)]
      (let [svc (:service v)
            sid (:service-id svc)
            next-gen (inc (service-generation registry sid))
            stored (assoc svc :service-generation next-gen :disabled? false)]
        [(-> registry
             (assoc-in [:service-generations sid] next-gen)
             (assoc-in [:services sid] stored))
         [(diag-fx :rpc-service-registered :info
                   {:service-id sid
                    :service-generation next-gen
                    :descriptor-hash (:descriptor-hash stored)})]]))))

(defn disable-service
  "Disables `service-id` and bumps ONLY its per-service generation (isolating all sibling services)."
  [registry service-id]
  (if-let [sid (norm-str service-id)]
    (if (contains? (:services registry) sid)
      (let [next-gen (inc (service-generation registry sid))]
        [(-> registry
             (assoc-in [:service-generations sid] next-gen)
             (assoc-in [:services sid :disabled?] true)
             (assoc-in [:services sid :service-generation] next-gen))
         [(diag-fx :rpc-service-disabled :info {:service-id sid :service-generation next-gen})]])
      [registry [(diag-fx :rpc-unknown-service {:service-id sid})]])
    [registry [(diag-fx :rpc-invalid-service-id {:service-id service-id})]]))

(defn unregister-service
  "Removes `service-id` and bumps ONLY its per-service generation so any in-flight callbacks fail closed."
  [registry service-id]
  (if-let [sid (norm-str service-id)]
    (let [next-gen (inc (service-generation registry sid))]
      [(-> registry
           (assoc-in [:service-generations sid] next-gen)
           (update :services dissoc sid))
       [(diag-fx :rpc-service-unregistered :info {:service-id sid :service-generation next-gen})]])
    [registry [(diag-fx :rpc-invalid-service-id {:service-id service-id})]]))
