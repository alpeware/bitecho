(ns bitecho.rpc.pipeline
  "BIP-059 Phase A Wave S4 (`S4a-1`): Single-Authority Pure Sans-IO 8-Stage Call Pipeline
   & Two-Phase WAL Commit Barrier.
   - Integrates S1 (`bitecho.fx`, `bitecho.util.bucket`, `bitecho.util.window`),
     S2 (`bitecho.crypto.principal`, live `bitecho.core.grant/authorized?`), and
     S4 (`bitecho.rpc.registry`).
   - Enforces the strict 5-tag WAL freeze (`:reserve`, `:commit`, `:release`, `:escrow-settled`,
     `:compaction-meta`) for lossless canary rollback to `7ba412c`.
   - Enforces two-phase WAL atomicity (`H1`): RAM `:committed-receipts` / `:channel-hwm` and
     `:fx/send` NEVER fire until shell WAL fsync returns `{:ok? true}`.
   - Enforces per-service + per-lease generation fencing (`H2a`/`H2b`): stale callbacks NEVER
     release live leases; disabling Service B NEVER wedges Service A.
   - Enforces Axiom `2847` M1 (`:durable-ring` fail-closed `:devops-idempotency-ring-full`,
     `:wal-pinned` escrow auto-unpin strictly past BOTH `claim-deadline-epoch` AND
     `:replay-window-epochs`, plus `:max-pinned-escrows` cap) and L1 (cheap non-charging
     `:replay-hits-count` + `:rpc-idempotent-replay-hit` diagnose).
   - `0` atoms, `0` wall-clock, `0` private keys in state, `0` `pr-str`, `0` SCI/Edamame,
     `0` direct `:diagnostics` updates."
  (:require [bitecho.core.grant :as grant]
            [bitecho.crypto.principal :as principal]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.schema :as schema]
            [bitecho.util.bucket :as bucket]
            [bitecho.util.window :as window]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(def frozen-wal-kinds
  "Strict Phase-A 5-tag WAL freeze matching `7ba412c` `service_gateway/replay-wal-lines`."
  #{:reserve :commit :release :escrow-settled :compaction-meta})

(def ^:const default-active-reserve-cap
  "Default maximum concurrent active leases across all services."
  256)

(def ^:const default-committed-ring-cap
  "Default maximum non-pinned committed receipts retained in `:committed-receipts`."
  1024)

(def ^:const default-durable-ring-cap
  "Default bounded capacity of `:durable-ring` DevOps idempotency map (fail-closed when full)."
  1024)

(def ^:const default-max-pinned-escrows
  "Default maximum simultaneously pinned unclaimed `:escrow` receipts."
  512)

(def ^:const default-replay-window-epochs
  "Default replay-window buffer past `:claim-deadline-epoch` before auto-unpinning escrows."
  64)

(def ^:const max-hwm-reserves-per-channel
  "Maximum concurrent in-flight reserves per `:escrow` HWM channel (`1`)."
  1)

(def ^:const max-burn-reserves-per-caller
  "Maximum concurrent in-flight reserves per `[sender service-id]` for `:burn`."
  2)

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

(defn init-pipeline-state
  "Initializes the pure Sans-IO single-authority Call pipeline state (`0` private keys in state)."
  ([] (init-pipeline-state {}))
  ([{:keys [provider-principal signing-configured? role
            active-reserve-cap committed-ring-cap durable-ring-cap
            max-pinned-escrows replay-window-epochs
            bucket-opts window-opts]}]
   {:generation 1
    :lease-seq 0
    :paid-admission-halted? false
    :provider-principal (when provider-principal
                          (principal/canonical-principal-id provider-principal {:allow-v0? true}))
    :signing-configured? (boolean signing-configured?)
    :registry (registry/init-registry {:role (or role :node)})
    :buckets (bucket/init-buckets (merge {:capacity 120 :refill-per-sec 20 :max-keys 4096 :max-concurrency 32}
                                         bucket-opts))
    :window (window/init-window (merge {:max-seen 4096 :ttl-ms 300000} window-opts))
    :active-reserve-cap (long (max 1 (if (schema/pos-int-val? active-reserve-cap) active-reserve-cap default-active-reserve-cap)))
    :committed-ring-cap (long (max 1 (if (schema/pos-int-val? committed-ring-cap) committed-ring-cap default-committed-ring-cap)))
    :durable-ring-cap (long (max 1 (if (schema/pos-int-val? durable-ring-cap) durable-ring-cap default-durable-ring-cap)))
    :max-pinned-escrows (long (max 1 (if (schema/pos-int-val? max-pinned-escrows) max-pinned-escrows default-max-pinned-escrows)))
    :replay-window-epochs (long (max 0 (if (schema/nat-int-val? replay-window-epochs) replay-window-epochs default-replay-window-epochs)))
    :active-leases {}
    :active-by-idemp {}
    :committed-receipts {}
    :committed-order []
    :idempotency-ring {}
    :window-cache {}
    :window-cache-order []
    :channel-hwm {}
    :replay-hits-count 0
    :wal-record-count 0}))

(defn register-service
  "Registers a service descriptor into the pipeline's registry."
  [state desc]
  (let [[reg' fx] (registry/register-service (:registry state) desc)]
    [(assoc state :registry reg') fx]))

(defn- pinned-escrow-count
  [state]
  (reduce-kv (fn [n _ entry]
               (if (:pinned-unclaimed-escrow? entry) (inc n) n))
             0
             (:committed-receipts state)))

(defn- active-escrow-count
  [state]
  (reduce-kv (fn [n _ lease]
               (if (= :escrow (:settlement-mode lease)) (inc n) n))
             0
             (:active-leases state)))

(defn- active-count-for-retention
  [state retention]
  (reduce-kv (fn [n _ lease]
               (if (= retention (:retention lease)) (inc n) n))
             0
             (:active-leases state)))

(defn- merge-commit-hwm
  "Monotonically merges a `:commit` delta into `:channel-hwm` (closing Nexus H1 concurrent `:burn`
   race + Lumen H1 cold-gateway `core-spent` floor) while staying compatible with legacy WAL records."
  [cur-hwm {:keys [seq actual-charge-ech reserve-base-spent expiry-epoch hwm]}]
  (let [cur-seq (long (or (:seq cur-hwm) 0))
        cur-spent (long (or (:spent cur-hwm) 0))
        cur-exp (long (or (:expiry-epoch cur-hwm) 0))
        rec-seq (long (or seq (:seq hwm) 0))
        rec-exp (long (or expiry-epoch (:expiry-epoch hwm) 0))
        base-spent (if (schema/nat-int-val? reserve-base-spent) (long reserve-base-spent) 0)
        merged-spent (if (schema/nat-int-val? actual-charge-ech)
                       (+ (max cur-spent base-spent) (long actual-charge-ech))
                       (max cur-spent (long (or (:spent hwm) 0))))]
    {:seq (max cur-seq rec-seq)
     :spent merged-spent
     :expiry-epoch (max cur-exp rec-exp)}))

(defn- active-reserved-for-channel
  [state ch-id]
  (reduce-kv (fn [acc _ lease]
               (if (= ch-id (:channel-id lease))
                 (+ acc (long (or (:reserved-ech lease) 0)))
                 acc))
             0
             (:active-leases state)))

(defn- active-count-for-channel
  [state ch-id]
  (reduce-kv (fn [acc _ lease]
               (if (= ch-id (:channel-id lease)) (inc acc) acc))
             0
             (:active-leases state)))

(defn- active-count-for-caller-service
  [state sender sid]
  (reduce-kv (fn [acc _ lease]
               (if (and (= sender (:sender lease)) (= sid (:service-id lease))) (inc acc) acc))
             0
             (:active-leases state)))

(defn- active-seq-in-flight?
  [state ch-id vseq]
  (boolean
   (some (fn [[_ l]]
           (and (= ch-id (:channel-id l))
                (some? (:seq l))
                (= (long (:seq l)) (long vseq))))
         (:active-leases state))))

(defn- release-lease-and-bucket
  [state lease-id]
  (if-let [lease (get-in state [:active-leases lease-id])]
    (let [bkey (:bucket-key lease)
          b-res (if bkey
                  (bucket/release-lease (:buckets state) bkey lease-id)
                  {:buckets (:buckets state)})]
      (-> state
          (assoc :buckets (:buckets b-res))
          (update :active-leases dissoc lease-id)
          (update :active-by-idemp dissoc (:idemp-key lease))))
    state))

(defn- record-committed-receipt
  [state idemp-key entry]
  (let [cap (long (:committed-ring-cap state))
        order1 (conj (vec (:committed-order state)) idemp-key)
        rcpts1 (assoc (:committed-receipts state) idemp-key entry)]
    (if (<= (count order1) cap)
      (assoc state :committed-receipts rcpts1 :committed-order order1)
      (loop [ord order1
             rmap rcpts1
             kept []]
        (if (or (empty? ord) (<= (+ (count kept) (count ord)) cap))
          (assoc state :committed-receipts rmap :committed-order (into kept ord))
          (let [k (first ord)
                e (get rmap k)]
            (if (:pinned-unclaimed-escrow? e)
              (recur (subvec ord 1) rmap (conj kept k))
              (recur (subvec ord 1) (dissoc rmap k) kept))))))))

(defn- record-window-cache
  [state idemp-key entry]
  (let [cap (long (get-in state [:window :max-seen] 4096))
        prev (:window-cache state)
        ord0 (vec (:window-cache-order state))
        ord1 (if (contains? prev idemp-key) ord0 (conj ord0 idemp-key))
        m1 (assoc prev idemp-key entry)]
    (if (<= (count ord1) cap)
      (assoc state :window-cache m1 :window-cache-order ord1)
      (let [drop-n (- (count ord1) cap)
            evict-ks (subvec ord1 0 drop-n)
            keep-ord (subvec ord1 drop-n)]
        (assoc state
               :window-cache (apply dissoc m1 evict-ks)
               :window-cache-order keep-ord)))))

(defn- lookup-idempotency-hit
  [state retention idemp-key]
  (case retention
    :wal-pinned (get-in state [:committed-receipts idemp-key])
    :durable-ring (get-in state [:idempotency-ring idemp-key])
    :window-ttl (get-in state [:window-cache idemp-key])
    nil))

(defn- check-grant-authorization
  [req ctx sender svc op cur-ep payment]
  (let [grant-map (:grant req)
        require-grant? (or (true? (:require-grant? ctx))
                           (true? (:require-grant? svc)))]
    (cond
      (and (not require-grant?) (nil? grant-map))
      {:ok? true}

      (nil? grant-map)
      {:ok? false :error :rpc-unauthorized
       :effects [(diag-fx :rpc-unauthorized {:service-id (:service-id svc) :op op :detail :missing-grant})]}

      :else
      (let [raw-pol (merge {:current-epoch cur-ep} (:grant-policy ctx))
            eff-anchors (or (:trust-anchors raw-pol) (:trusted-dac-anchors ctx))
            pol (-> raw-pol
                    (dissoc :allow-self-signed-root?)
                    (assoc :trust-anchors eff-anchors))
            pol-ep (:current-epoch pol)
            budget-kind (get-in grant-map [:grant/budget :kind])
            budgeted-grant? (or (contains? #{:spend :vault-spend} (:grant/kind grant-map))
                                (contains? #{:cap-ech :bps} budget-kind))
            paid? (not= :free (:settlement-mode svc))
            pay-max (when (map? payment) (:max-price-ech payment))]
        (cond
          (not (seq eff-anchors))
          {:ok? false :error :rpc-unauthorized
           :effects [(diag-fx :rpc-unauthorized {:service-id (:service-id svc) :op op :detail :missing-trust-anchors})]}

          (not (schema/nat-int-val? pol-ep))
          {:ok? false :error :rpc-unauthorized
           :effects [(diag-fx :rpc-unauthorized {:service-id (:service-id svc) :op op :detail :invalid-current-epoch})]}

          (and budgeted-grant? paid? (= :fuel-ceiling (:pricing-model svc))
               (not (schema/pos-int-val? pay-max)))
          {:ok? false :error :rpc-invalid-price
           :effects [(diag-fx :rpc-invalid-price {:service-id (:service-id svc) :op op :max-price-ech pay-max})]}

          :else
          (let [auth-amt (when (and budgeted-grant? paid?)
                           (max (long (:price-ech svc))
                                (if (schema/nat-int-val? pay-max) (long pay-max) 0)))
                auth-req (cond-> {:subnet (or (:subnet ctx) (:subnet req) "global")
                                  :op op
                                  :path (:path req)
                                  :actor sender}
                           (some? auth-amt)
                           (assoc :amount auth-amt))
                res (grant/authorized? {:grant grant-map
                                        :parent-chain (:parent-chain req)
                                        :request auth-req
                                        :policy pol})]
            (if (:ok? res)
              {:ok? true}
              {:ok? false
               :error :rpc-unauthorized
               :effects (into [(diag-fx :rpc-unauthorized
                                        {:service-id (:service-id svc)
                                         :op op
                                         :grant-error (:error res)})]
                              (:effects res))})))))))

(defn admit-call
  "Runs the pure 8-stage Call admission fold `(admit-call state req ctx) -> [state' canonical-fx]`:
   1. `validate` -> 2. `authn` -> 3. `authorize` (live S2 `grant/authorized?`) ->
   4. `idempotency` (BEFORE window/bucket/reserve!) -> 5. `window` -> 6. `bucket` ->
   7. `price/reserve (+WAL)` -> 8. `dispatch` (immediate for `:free`, post-WAL-ack for paid)."
  ([state req] (admit-call state req {}))
  ([state req ctx]
   (let [sid (norm-str (:service-id req))
         op (let [o (:op req)] (if (keyword? o) o (when (string? o) (keyword o))))
         req-id (norm-str (or (:dedup-id req) (:req-id req)))
         raw-now-ms (:now-ms req)
         raw-cur-ep (:current-epoch req)
         now-ms-valid? (or (nil? raw-now-ms) (schema/safe-long-int? raw-now-ms))
         cur-ep-valid? (or (nil? raw-cur-ep) (schema/nat-int-val? raw-cur-ep))
         now-ms (if (schema/safe-long-int? raw-now-ms) (long raw-now-ms) 0)
         cur-ep (if (schema/nat-int-val? raw-cur-ep) (long raw-cur-ep) 0)
         svc (registry/lookup-service (:registry state) sid)
         role (get-in state [:registry :role])
         sender (principal/canonical-principal-id (:sender req) {:allow-v0? true})
         raw-outer (:outer-sender req)
         outer-sender (when (some? raw-outer)
                        (principal/canonical-principal-id raw-outer {:allow-v0? true}))
         payment (gw/normalize-wire-payment (:payment req))]
     ;; Stage 1: Validate
     (cond
       (or (nil? sid) (nil? op) (nil? req-id) (not now-ms-valid?) (not cur-ep-valid?))
       [state [(diag-fx :rpc-malformed-request {:service-id sid :op op :req-id req-id})]]

       (nil? svc)
       [state [(diag-fx :rpc-unknown-service {:service-id sid})]]

       (not (contains? (:ops svc) op))
       [state [(diag-fx :rpc-unsupported-op {:service-id sid :op op})]]

       (not (registry/op-allowed-for-role? svc role))
       [state [(diag-fx :rpc-role-forbidden {:service-id sid :role role})]]

       ;; Stage 2: Authn (canonical sender + inner==outer anti-spoof, fail-closed on malformed outer-sender)
       (nil? sender)
       [state [(diag-fx :rpc-unauthenticated-sender {:service-id sid})]]

       (and (some? raw-outer)
            (or (nil? outer-sender)
                (not (principal/principal-equal? sender outer-sender))))
       [state [(diag-fx :rpc-sender-spoof-rejected {:service-id sid :sender sender :outer-sender raw-outer})]]

       :else
       ;; Stage 3: Authorize (live S2 grant/authorized? + DevOps/durable-ring default require-grant?)
       (let [auth-res (check-grant-authorization req ctx sender svc op cur-ep payment)]
         (if-not (:ok? auth-res)
           [state (:effects auth-res)]
           (let [canon-payload (registry/canonicalize-call-payload (:payload req))
                 payload-sha (registry/canonical-payload-sha256 canon-payload)
                 idemp-key [sender sid op req-id]
                 retention (:retention svc)
                 committed-hit (lookup-idempotency-hit state retention idemp-key)]
             ;; Stage 4: Idempotency (BEFORE window/bucket/reserve!)
             (cond
               (some? committed-hit)
               (if (= (:payload-sha256 committed-hit) payload-sha)
                 [(update state :replay-hits-count (fnil inc 0))
                  [(diag-fx :rpc-idempotent-replay-hit :info
                            {:sender sender :service-id sid :op op :req-id req-id})
                   {:fx/type :fx/send
                    :idempotent-replay? true
                    :sender sender
                    :service-id sid
                    :op op
                    :req-id req-id
                    :result (:response committed-hit)
                    :settlement-receipt (:receipt committed-hit)}]]
                 [state [(diag-fx :rpc-idempotency-payload-mismatch
                                  {:sender sender :service-id sid :op op :req-id req-id})]])

               (contains? (:active-by-idemp state) idemp-key)
               [state [(diag-fx :rpc-request-in-flight
                                {:sender sender :service-id sid :op op :req-id req-id})]]

               (and (= :durable-ring retention)
                    (>= (+ (count (:idempotency-ring state))
                           (active-count-for-retention state :durable-ring))
                        (long (:durable-ring-cap state))))
               ;; Axiom 2847 M1 + Nexus M3: fail closed counting BOTH committed AND in-flight :durable-ring leases!
               [state [(diag-fx :devops-idempotency-ring-full
                                {:service-id sid :op op :req-id req-id
                                 :cap (:durable-ring-cap state)})]]

               (>= (count (:active-leases state)) (long (:active-reserve-cap state)))
               [state [(diag-fx :rpc-reserve-table-full {:service-id sid :cap (:active-reserve-cap state)})]]

               :else
               ;; Stage 5: Window (committed :window-cache + in-flight :active-by-idemp already checked in Stage 4;
               ;; window recording happens ONLY on successful commit so Stage 6/7 & transient failures never poison H4 retries!)
               ;; Stage 6: Bucket (rate limit + concurrency lease)
               (let [bkey [sender sid]
                     next-lseq (inc (long (:lease-seq state)))
                     svc-gen (registry/service-generation (:registry state) sid)
                     lease-id (str "lease-" (:generation state) "-" svc-gen "-" next-lseq)
                     tok-res (bucket/consume-token (:buckets state) bkey now-ms 1)]
                 (if-not (:ok? tok-res)
                   [(assoc state :buckets (:buckets tok-res))
                    (:effects tok-res)]
                   (let [acq-res (bucket/acquire-lease (:buckets tok-res) bkey lease-id)]
                     (if-not (:ok? acq-res)
                       [(assoc state :buckets (:buckets acq-res))
                        (:effects acq-res)]
                       ;; Stage 7: Price / Reserve (+WAL for paid)
                       (let [st-b (assoc state :buckets (:buckets acq-res))
                             fail-after-bucket (fn [code detail]
                                                 (let [rel (bucket/release-lease (:buckets st-b) bkey lease-id)]
                                                   [(assoc st-b :buckets (:buckets rel))
                                                    [(diag-fx code (merge {:service-id sid :op op :req-id req-id} detail))]]))
                             smode (:settlement-mode svc)
                             pmodel (:pricing-model svc)
                             ttl-ms (long (:reserve-ttl-ms svc))]
                         (if (= :free smode)
                           ;; Stage 8 (Free): immediate :executing lease + :fx/exec + :fx/timer
                           (let [lease {:lease-id lease-id
                                        :phase :executing
                                        :idemp-key idemp-key
                                        :bucket-key bkey
                                        :lease-generation (long (:generation st-b))
                                        :service-generation svc-gen
                                        :sender sender
                                        :service-id sid
                                        :op op
                                        :req-id req-id
                                        :payload-sha256 payload-sha
                                        :settlement-mode :free
                                        :pricing-model pmodel
                                        :retention retention
                                        :expires-at-ms (+ now-ms ttl-ms)}]
                             [(-> st-b
                                  (assoc :lease-seq next-lseq)
                                  (assoc-in [:active-leases lease-id] lease)
                                  (assoc-in [:active-by-idemp idemp-key] lease-id))
                              [{:fx/type :fx/exec
                                :executor-id (:executor-id svc)
                                :free? true
                                :lease-id lease-id
                                :lease-generation (:lease-generation lease)
                                :service-generation svc-gen
                                :sender sender
                                :service-id sid
                                :op op
                                :req-id req-id
                                :payload canon-payload
                                :payload-sha256 payload-sha}
                               {:fx/type :fx/timer
                                :timer-id [:rpc/lease-ttl lease-id]
                                :delay-ms ttl-ms
                                :deadline-ms (:expires-at-ms lease)}]])
                           ;; Paid path (:flat / :fuel-ceiling)
                           (let [eff-price (long (:price-ech svc))
                                 q (:quote-binding payment)
                                 max-p (:max-price-ech payment)
                                 caller-auth (:caller-auth payment)
                                 ev-ch-id (norm-str (:channel-id req))
                                 pay-dac-id (norm-str (:dac-id payment))
                                 ch-id (or ev-ch-id pay-dac-id)
                                 has-raw-cap? (schema/nat-int-val? (:channel-raw-cap req))
                                 raw-cap-bad? (and (some? (:channel-raw-cap req)) (not has-raw-cap?))
                                 ch-cap-valid? (if has-raw-cap? true (schema/nat-int-val? (:channel-cap req)))
                                 eff-cap (if has-raw-cap?
                                           (long (:channel-raw-cap req))
                                           (if (schema/nat-int-val? (:channel-cap req)) (long (:channel-cap req)) 0))
                                 ch-spent-bad? (and (some? (:channel-spent req))
                                                    (not (schema/nat-int-val? (:channel-spent req))))
                                 core-spent (if (and has-raw-cap? (schema/nat-int-val? (:channel-spent req)))
                                              (long (:channel-spent req))
                                              0)
                                 ch-exp (if (schema/nat-int-val? (:channel-expiry-epoch req))
                                          (long (:channel-expiry-epoch req))
                                          (+ cur-ep 1000))
                                 reserve-amt (if (= :flat pmodel)
                                               eff-price
                                               (if (schema/nat-int-val? max-p) (long max-p) 0))
                                 q-quoted-ep (when (map? q) (:quoted-epoch q))
                                 q-exp-ep (when (map? q) (:quote-expires-epoch q))
                                 q-max-p (when (map? q) (:max-price-ech q))]
                             (cond
                               (true? (:paid-admission-halted? st-b))
                               (fail-after-bucket :rpc-paid-admission-halted {})

                               (not (or (true? (:signing-configured? st-b))
                                        (fn? (:provider-sign-fn req))
                                        (some? (:provider-privkey req))))
                               (fail-after-bucket :rpc-missing-provider-key {})

                               (and (= :escrow smode)
                                    (>= (+ (pinned-escrow-count st-b) (active-escrow-count st-b))
                                        (long (:max-pinned-escrows st-b))))
                               (fail-after-bucket :rpc-escrow-pin-table-full {:max-pinned-escrows (:max-pinned-escrows st-b)})

                               (not (map? payment))
                               (fail-after-bucket :rpc-payment-required {:price-ech eff-price})

                               (and ev-ch-id pay-dac-id (not= ev-ch-id pay-dac-id))
                               (fail-after-bucket :rpc-channel-id-mismatch {:channel-id ev-ch-id :dac-id pay-dac-id})

                               (and (= :escrow smode) (true? (:faucet-dac? req)))
                               (fail-after-bucket :rpc-faucet-escrow-forbidden {:channel-id ch-id})

                               (or raw-cap-bad? ch-spent-bad?
                                   (not (and (schema/nat-int-val? max-p) ch-cap-valid?)))
                               (fail-after-bucket :rpc-invalid-price {:max-price-ech max-p})

                               (> eff-price (long max-p))
                               (fail-after-bucket :rpc-price-exceeded {:effective-price-ech eff-price :max-price-ech (long max-p)})

                               (not (and (map? q)
                                         (schema/nat-int-val? q-quoted-ep)
                                         (schema/nat-int-val? q-exp-ep)
                                         (schema/nat-int-val? q-max-p)
                                         (<= (long q-quoted-ep) (long q-exp-ep))
                                         (<= (long q-quoted-ep) cur-ep)))
                               (fail-after-bucket :rpc-quote-binding-mismatch {:detail :invalid-quote-bounds})

                               (> cur-ep (long q-exp-ep))
                               (fail-after-bucket :rpc-quote-expired {:current-epoch cur-ep :quote-expires-epoch (long q-exp-ep)})

                               (or (not= (str (:service-id q)) sid)
                                   (not= (:op q) op)
                                   (not= (norm-cid64 (:manifest-cid q)) (norm-cid64 (:manifest-cid svc)))
                                   (not= (norm-cid64 (:descriptor-hash q)) (norm-cid64 (:descriptor-hash svc)))
                                   (not= (:settlement-mode q) smode)
                                   (not= (principal/canonical-principal-id (:recipient-principal q) {:allow-v0? true})
                                         (:recipient-principal svc))
                                   (not= (:pricing-model q) pmodel)
                                   (not= (long q-max-p) (long max-p)))
                               (fail-after-bucket :rpc-quote-binding-mismatch {})

                               (nil? ch-id)
                               (fail-after-bucket :rpc-missing-channel-id {})

                               (and (= :escrow smode)
                                    (>= (active-count-for-channel st-b ch-id) max-hwm-reserves-per-channel))
                               (fail-after-bucket :rpc-hwm-channel-busy {:channel-id ch-id})

                               (and (= :burn smode)
                                    (>= (active-count-for-caller-service st-b sender sid) max-burn-reserves-per-caller))
                               (fail-after-bucket :rpc-caller-concurrency-limit {:sender sender})

                               :else
                               (let [q-hash (gw/compute-quote-hash q)
                                     ca-res (gw/verify-caller-auth
                                             caller-auth
                                             {:channel-id ch-id
                                              :holder sender
                                              :recipient-principal (:recipient-principal svc)
                                              :settlement-mode smode
                                              :max-price-ech (long max-p)
                                              :quote-hash q-hash
                                              :req-id req-id
                                              :payload-sha256 payload-sha})
                                     prior-hwm (long (get-in st-b [:channel-hwm ch-id :seq] 0))
                                     hwm-spent (long (get-in st-b [:channel-hwm ch-id :spent] 0))
                                     ;; H3 + Lumen H1: max(core-spent, hwm-spent) against raw-cap (NEVER double-subtract or erase core-spent!)
                                     eff-spent (max core-spent hwm-spent)
                                     in-flight-ech (active-reserved-for-channel st-b ch-id)
                                     rem-bal (if (> eff-spent eff-cap)
                                               0
                                               (- (- eff-cap eff-spent) in-flight-ech))]
                                 (cond
                                   (not (:ok? ca-res))
                                   (fail-after-bucket :rpc-caller-auth-invalid {:detail (:error ca-res)})

                                   (or (<= (long (:seq ca-res)) prior-hwm)
                                       (active-seq-in-flight? st-b ch-id (:seq ca-res)))
                                   (fail-after-bucket :rpc-voucher-replay {:channel-id ch-id :seq (:seq ca-res) :hwm prior-hwm})

                                   (< rem-bal reserve-amt)
                                   (fail-after-bucket :rpc-insufficient-balance {:required reserve-amt :remaining rem-bal})

                                   :else
                                   (let [lease {:lease-id lease-id
                                                :phase :wal-reserve-pending
                                                :idemp-key idemp-key
                                                :bucket-key bkey
                                                :lease-generation (long (:generation st-b))
                                                :service-generation svc-gen
                                                :channel-id ch-id
                                                :channel-expiry-epoch ch-exp
                                                :sender sender
                                                :service-id sid
                                                :op op
                                                :req-id req-id
                                                :payload canon-payload
                                                :payload-sha256 payload-sha
                                                :settlement-mode smode
                                                :pricing-model pmodel
                                                :retention retention
                                                :executor-id (:executor-id svc)
                                                :recipient-principal (:recipient-principal svc)
                                                :manifest-cid (:manifest-cid svc)
                                                :descriptor-hash (:descriptor-hash svc)
                                                :split-policy (:split-policy svc)
                                                :quoted-ceiling-ech (long max-p)
                                                :reserved-ech reserve-amt
                                                :reserve-base-spent eff-spent
                                                :seq (long (:seq ca-res))
                                                :quote-hash q-hash
                                                :caller-auth caller-auth
                                                :dac-id (str (or (:dac-id payment) ch-id))
                                                :voucher-nonce (str (or (:voucher-nonce payment) req-id))
                                                :ttl-ms ttl-ms
                                                :expires-at-ms (+ now-ms ttl-ms)}
                                         wal-rec {:kind :reserve
                                                  :lease (dissoc lease :payload :bucket-key :phase :executor-id :ttl-ms)
                                                  :now-ms now-ms}]
                                     [(-> st-b
                                          (assoc :lease-seq next-lseq)
                                          (assoc-in [:active-leases lease-id] lease)
                                          (assoc-in [:active-by-idemp idemp-key] lease-id))
                                      [{:fx/type :fx/persist
                                        :op :wal-append-fsync
                                        :lease-id lease-id
                                        :record wal-rec}]])))))))))))))))))))

(defn complete-wal-write
  "Two-phase WAL barrier completion (`H1`):
   - `:reserve` + `:ok? true` -> transitions lease `:wal-reserve-pending -> :executing` and emits `:fx/exec` + `:fx/timer`.
   - `:reserve` + `:ok? false` -> rolls back lease & bucket cleanly, emits `:wal-write-failed` + `:fx/send` error.
   - `:commit` + `:ok? true` -> commits RAM `:committed-receipts` & `:channel-hwm`, releases lease & bucket, emits `:fx/send` receipt.
   - `:commit` + `:ok? false` -> rolls back staged commit WITHOUT touching RAM `:committed-receipts` / `:channel-hwm`!"
  [state {:keys [lease-id kind ok? error]}]
  (let [lease (get-in state [:active-leases lease-id])]
    (cond
      (nil? lease)
      [state [(diag-fx :wal-ack-unknown-lease {:lease-id lease-id :kind kind})]]

      (= :reserve kind)
      (if (not= :wal-reserve-pending (:phase lease))
        [state [(diag-fx :wal-ack-phase-mismatch {:lease-id lease-id :kind kind :phase (:phase lease)})]]
        (if (true? ok?)
          (let [st' (-> state
                        (assoc-in [:active-leases lease-id :phase] :executing)
                        (update :wal-record-count (fnil inc 0)))]
            [st'
             [{:fx/type :fx/exec
               :executor-id (:executor-id lease)
               :free? false
               :lease-id lease-id
               :lease-generation (:lease-generation lease)
               :service-generation (:service-generation lease)
               :sender (:sender lease)
               :service-id (:service-id lease)
               :op (:op lease)
               :req-id (:req-id lease)
               :payload (:payload lease)
               :payload-sha256 (:payload-sha256 lease)}
              {:fx/type :fx/timer
               :timer-id [:rpc/lease-ttl lease-id]
               :delay-ms (long (or (:ttl-ms lease) registry/default-reserve-ttl-ms))
               :deadline-ms (:expires-at-ms lease)}]])
          (let [st' (release-lease-and-bucket state lease-id)]
            [st'
             [(diag-fx :wal-write-failed {:lease-id lease-id :kind :reserve :error error})
              {:fx/type :fx/send
               :sender (:sender lease)
               :service-id (:service-id lease)
               :op (:op lease)
               :req-id (:req-id lease)
               :ok? false
               :error :wal-write-failed}]])))

      (= :commit kind)
      (if (not= :wal-commit-pending (:phase lease))
        [state [(diag-fx :wal-ack-phase-mismatch {:lease-id lease-id :kind kind :phase (:phase lease)})]]
        (if (true? ok?)
          (let [{:keys [channel-id commit-entry result signed-rcpt] :as staged} (:staged-commit lease)
                st' (-> (release-lease-and-bucket state lease-id)
                        (update-in [:channel-hwm channel-id] merge-commit-hwm staged)
                        (record-committed-receipt (:idemp-key lease) commit-entry)
                        (update :wal-record-count (fnil inc 0)))]
            [st'
             [{:fx/type :fx/send
               :sender (:sender lease)
               :service-id (:service-id lease)
               :op (:op lease)
               :req-id (:req-id lease)
               :ok? true
               :result result
               :settlement-receipt signed-rcpt}]])
          ;; Commit WAL failure: RAM :committed-receipts & :channel-hwm stay 100% UNMUTATED!
          (let [st' (release-lease-and-bucket state lease-id)]
            [st'
             [(diag-fx :wal-write-failed {:lease-id lease-id :kind :commit :error error})
              {:fx/type :fx/send
               :sender (:sender lease)
               :service-id (:service-id lease)
               :op (:op lease)
               :req-id (:req-id lease)
               :ok? false
               :error :wal-write-failed}]])))

      :else
      [state [(diag-fx :wal-ack-unsupported-kind {:lease-id lease-id :kind kind})]])))

(defn complete-execution
  "Completes an `:executing` lease with per-service + per-lease generation fence (`H2a`/`H2b`):
   - Stale `:lease-generation` or `:service-generation` leaves live lease 100% UNTOUCHED!
   - Transient failures (`:ok? false`) release lease & NEVER cache into idempotency ring (`H4`).
   - Paid successes stage `:wal-commit-pending` and emit `:fx/persist {:kind :commit}` (two-phase barrier `H1`)."
  [state {:keys [lease-id lease-generation service-generation now-ms current-epoch
                 ok? result error actual-charge-ech fuel-used claim-deadline-epoch
                 provider-sign-fn provider-privkey]}]
  (let [t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
        lease (get-in state [:active-leases lease-id])
        cur-svc-gen (when lease (registry/service-generation (:registry state) (:service-id lease)))]
    (cond
      (or (nil? lease) (not= :executing (:phase lease)))
      [state [(diag-fx :rpc-late-commit-dropped {:lease-id lease-id :phase (:phase lease)})]]

      ;; H2a & H2b: stale or missing generation NEVER releases or mutates a live lease!
      (or (not (and (schema/safe-long-int? lease-generation)
                    (= (long lease-generation) (long (:lease-generation lease)))))
          (not (and (schema/safe-long-int? service-generation)
                    (= (long service-generation) (long (:service-generation lease)) (long cur-svc-gen)))))
      [state [(diag-fx :rpc-stale-generation-callback
                       {:lease-id lease-id
                        :service-id (:service-id lease)
                        :expected-lease-gen (:lease-generation lease)
                        :actual-lease-gen lease-generation
                        :expected-service-gen cur-svc-gen
                        :actual-service-gen service-generation})]]

      ;; Lease expired -> release cleanly (+ WAL :release if paid)
      (>= t (long (:expires-at-ms lease)))
      (let [st' (release-lease-and-bucket state lease-id)
            paid? (not= :free (:settlement-mode lease))
            fx (cond-> [(diag-fx :rpc-late-commit-dropped {:lease-id lease-id :reason :expired})]
                 paid? (conj {:fx/type :fx/persist
                              :op :wal-append-fsync
                              :lease-id lease-id
                              :record {:kind :release :lease-id lease-id :reason :expired :now-ms t}}))]
        [(if paid? (update st' :wal-record-count (fnil inc 0)) st') fx])

      ;; Transient failure -> NEVER cache in idempotency ring (`H4`)!
      (not (true? ok?))
      (let [st' (release-lease-and-bucket state lease-id)
            paid? (not= :free (:settlement-mode lease))
            err (or error :rpc-handler-failed)
            fx (cond-> [(diag-fx :rpc-reserve-released {:lease-id lease-id :error err})
                        {:fx/type :fx/send
                         :sender (:sender lease)
                         :service-id (:service-id lease)
                         :op (:op lease)
                         :req-id (:req-id lease)
                         :ok? false
                         :error err}]
                 paid? (conj {:fx/type :fx/persist
                              :op :wal-append-fsync
                              :lease-id lease-id
                              :record {:kind :release :lease-id lease-id :reason err :now-ms t}}))]
        [(if paid? (update st' :wal-record-count (fnil inc 0)) st') fx])

      ;; Free service success
      (= :free (:settlement-mode lease))
      (let [st0 (release-lease-and-bucket state lease-id)
            ret (:retention lease)
            entry {:response result :payload-sha256 (:payload-sha256 lease) :committed-ms t}
            st' (case ret
                  :durable-ring (assoc-in st0 [:idempotency-ring (:idemp-key lease)] entry)
                  :window-ttl (let [w-res (window/check-and-record-id (:window st0) (:idemp-key lease) t)]
                                (-> st0
                                    (assoc :window (:window w-res))
                                    (record-window-cache (:idemp-key lease) entry)))
                  st0)]
        [st'
         [{:fx/type :fx/send
           :sender (:sender lease)
           :service-id (:service-id lease)
           :op (:op lease)
           :req-id (:req-id lease)
           :ok? true
           :result result}]])

      ;; Paid service success -> two-phase WAL commit barrier (`H1`)
      :else
      (let [transient-signer (or provider-sign-fn provider-privkey)]
        (if (nil? transient-signer)
          (let [st' (-> (release-lease-and-bucket state lease-id)
                        (update :wal-record-count (fnil inc 0)))]
            [st'
             [{:fx/type :fx/persist
               :op :wal-append-fsync
               :lease-id lease-id
               :record {:kind :release :lease-id lease-id :reason :rpc-missing-provider-key :now-ms t}}
              (diag-fx :rpc-missing-provider-key {:lease-id lease-id :service-id (:service-id lease)})
              {:fx/type :fx/send
               :sender (:sender lease)
               :service-id (:service-id lease)
               :op (:op lease)
               :req-id (:req-id lease)
               :ok? false
               :error :rpc-missing-provider-key}]])
          (let [reserved (long (:reserved-ech lease))
                raw-actual (if (= :flat (:pricing-model lease))
                             reserved
                             (if (schema/nat-int-val? actual-charge-ech) (long actual-charge-ech) reserved))
                actual (min reserved (max 0 raw-actual))
                smode (:settlement-mode lease)
                [burn-ech credit-ech]
                (if (= :escrow smode)
                  (let [sp (receipt/split-rollup-charge actual (:split-policy lease))]
                    [(long (:burned sp)) (long (:operator-credit sp))])
                  [actual 0])
                result-sha (registry/canonical-payload-sha256 result)
                rcpt-id (gw/compute-receipt-id
                         {:provider-principal (:provider-principal state)
                          :sender (:sender lease)
                          :service-id (:service-id lease)
                          :op (:op lease)
                          :req-id (:req-id lease)
                          :dac-id (:dac-id lease)
                          :voucher-nonce (:voucher-nonce lease)})
                rcpt-body {:schema gw/settlement-receipt-schema
                           :receipt-id rcpt-id
                           :provider-principal (:provider-principal state)
                           :sender (:sender lease)
                           :recipient-principal (:recipient-principal lease)
                           :settlement-mode smode
                           :service-id (:service-id lease)
                           :op (:op lease)
                           :req-id (:req-id lease)
                           :payload-sha256 (:payload-sha256 lease)
                           :result-sha256 result-sha
                           :quote-hash (:quote-hash lease)
                           :descriptor-hash (:descriptor-hash lease)
                           :manifest-cid (:manifest-cid lease)
                           :pricing-model (:pricing-model lease)
                           :quoted-ceiling-ech (:quoted-ceiling-ech lease)
                           :actual-charge-ech actual
                           :burn-ech burn-ech
                           :provider-credit-ech credit-ech
                           :fuel-used (long (if (schema/nat-int-val? fuel-used) fuel-used 0))
                           :dac-id (:dac-id lease)
                           :voucher-nonce (:voucher-nonce lease)
                           :epoch cur-ep
                           :caller-auth (:caller-auth lease)}
                signed-rcpt (gw/sign-settlement-receipt transient-signer rcpt-body)
                ch-id (:channel-id lease)
                base-spent (long (or (:reserve-base-spent lease) 0))
                hwm-delta {:seq (long (:seq lease))
                           :actual-charge-ech actual
                           :reserve-base-spent base-spent
                           :expiry-epoch (long (:channel-expiry-epoch lease))}
                new-hwm (merge-commit-hwm (get-in state [:channel-hwm ch-id]) hwm-delta)
                claim-dl (long (if (schema/nat-int-val? claim-deadline-epoch) claim-deadline-epoch (+ cur-ep 100)))
                commit-entry {:receipt signed-rcpt
                              :response result
                              :payload-sha256 (:payload-sha256 lease)
                              :pinned-unclaimed-escrow? (= :escrow smode)
                              :claim-deadline-epoch claim-dl}
                wal-rec (merge hwm-delta
                               {:kind :commit
                                :lease-id lease-id
                                :idemp-key (:idemp-key lease)
                                :channel-id ch-id
                                :hwm new-hwm
                                :entry commit-entry
                                :now-ms t})
                staged (merge hwm-delta
                              {:channel-id ch-id
                               :hwm new-hwm
                               :commit-entry commit-entry
                               :result result
                               :signed-rcpt signed-rcpt})
                st' (-> state
                        (assoc-in [:active-leases lease-id :phase] :wal-commit-pending)
                        (assoc-in [:active-leases lease-id :staged-commit] staged))]
            [st'
             [{:fx/type :fx/persist
               :op :wal-append-fsync
               :lease-id lease-id
               :record wal-rec}]]))))))

(defn lifecycle-cancel-service
  "Atomically disables `service-id` (bumping ONLY its per-service generation), cancels ONLY
   its active leases (leaving sibling services untouched), releases S1 Bucket leases, and emits
   WAL `:release` records for paid leases."
  [state service-id reason now-ms]
  (let [[reg' reg-fx] (registry/disable-service (:registry state) service-id)
        sid (norm-str service-id)
        t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        matching (filter (fn [[_ l]]
                           (and (= sid (:service-id l))
                                (not= :wal-commit-pending (:phase l))))
                         (:active-leases state))]
    (reduce (fn [[st fx] [lid lease]]
              (let [paid? (not= :free (:settlement-mode lease))
                    st1 (release-lease-and-bucket st lid)
                    st2 (if paid? (update st1 :wal-record-count (fnil inc 0)) st1)
                    fx1 (cond-> (conj fx (diag-fx :rpc-reserve-released
                                                  {:lease-id lid :service-id sid :reason (or reason :service-disabled)}))
                          paid? (conj {:fx/type :fx/persist
                                       :op :wal-append-fsync
                                       :lease-id lid
                                       :record {:kind :release :lease-id lid
                                                :reason (or reason :service-disabled)
                                                :now-ms t}}))]
                [st2 fx1]))
            [(assoc state :registry reg') reg-fx]
            matching)))

(defn tick-and-prune
  "Sweeps expired active leases, auto-unpins `:wal-pinned` escrows strictly past BOTH
   `:claim-deadline-epoch` AND `:replay-window-epochs` (`Axiom 2847 M1`), and prunes expired
   `:channel-hwm` entries ONLY when unreferenced by any active lease or live pinned escrow (`H5`)."
  [state {:keys [now-ms current-epoch]}]
  (let [t (if (schema/safe-long-int? now-ms) (long now-ms) 0)
        cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
        rwin (long (:replay-window-epochs state))
        ;; 1. Sweep expired active leases (only :executing or :wal-reserve-pending)
        expired-leases (filter (fn [[_ l]]
                                 (and (not= :wal-commit-pending (:phase l))
                                      (>= t (long (:expires-at-ms l)))))
                               (:active-leases state))
        [st1 fx1]
        (reduce (fn [[st fx] [lid lease]]
                  (let [paid? (not= :free (:settlement-mode lease))
                        s' (release-lease-and-bucket st lid)]
                    [(if paid? (update s' :wal-record-count (fnil inc 0)) s')
                     (cond-> (conj fx (diag-fx :rpc-reserve-expired {:lease-id lid :service-id (:service-id lease)}))
                       paid? (conj {:fx/type :fx/persist
                                    :op :wal-append-fsync
                                    :lease-id lid
                                    :record {:kind :release :lease-id lid :reason :expired :now-ms t}}))]))
                [state []]
                expired-leases)
        ;; 2. Auto-unpin escrows strictly past BOTH claim-deadline-epoch AND replay-window-epochs!
        [st2 fx2]
        (reduce-kv (fn [[st fx] idemp-k entry]
                     (let [dl (long (or (:claim-deadline-epoch entry) gw/max-safe-integer))]
                       (if (and (:pinned-unclaimed-escrow? entry)
                                (> cur-ep dl)
                                (> cur-ep (+ dl rwin)))
                         [(-> st
                              (assoc-in [:committed-receipts idemp-k :pinned-unclaimed-escrow?] false)
                              (update :wal-record-count (fnil inc 0)))
                          (conj fx
                                {:fx/type :fx/persist
                                 :op :wal-append-fsync
                                 :record {:kind :escrow-settled :idemp-key idemp-k}}
                                (diag-fx :rpc-escrow-auto-unpinned :info
                                         {:idemp-key idemp-k :claim-deadline-epoch dl :current-epoch cur-ep}))]
                         [st fx])))
                   [st1 fx1]
                   (:committed-receipts st1))
        ;; 3. Prune expired :channel-hwm ONLY when NOT referenced by active lease or live pinned escrow!
        active-chs (into #{} (keep :channel-id) (vals (:active-leases st2)))
        pinned-chs (into #{}
                         (keep (fn [[_ e]]
                                 (when (:pinned-unclaimed-escrow? e)
                                   (get-in e [:receipt :dac-id]))))
                         (:committed-receipts st2))
        kept-hwm (into {}
                       (filter (fn [[ch-id v]]
                                 (or (contains? active-chs ch-id)
                                     (contains? pinned-chs ch-id)
                                     (>= (long (or (:expiry-epoch v) gw/max-safe-integer)) cur-ep))))
                       (:channel-hwm st2))
        ;; 4. Prune expired :window-cache entries past (:window :ttl-ms)
        win-ttl (get-in st2 [:window :ttl-ms])
        st3 (if (and (schema/pos-int-val? win-ttl) (seq (:window-cache st2)))
              (let [cutoff (- t (long win-ttl))
                    kept-ord (filterv (fn [k]
                                        (let [e (get-in st2 [:window-cache k])]
                                          (and (some? e) (>= (long (or (:committed-ms e) 0)) cutoff))))
                                      (:window-cache-order st2))]
                (assoc st2
                       :window-cache (select-keys (:window-cache st2) kept-ord)
                       :window-cache-order kept-ord))
              st2)]
    [(assoc st3 :channel-hwm kept-hwm) fx2]))

(defn replay-wal-lines
  "Pure boot recovery from EDN WAL lines honoring the strict 5-tag WAL freeze
   (`:reserve`, `:commit`, `:release`, `:escrow-settled`, `:compaction-meta`):
   - Torn final line -> trims with `:rpc-wal-torn-tail-trimmed`.
   - Any interior corruption or unknown `:kind` -> fail-closed `:paid-admission-halted? true`
     and `:rpc-receipts-load-failed`.
   - Boot-expires surviving `:active-leases` (`:rpc-reserve-boot-expired`)."
  [init-opts lines now-ms]
  (let [non-blank (vec (remove #(or (nil? %) (str/blank? (str %))) (or lines [])))
        total (count non-blank)]
    (loop [idx 0
           st (init-pipeline-state init-opts)
           diags []]
      (if (>= idx total)
        (let [surviving (keys (:active-leases st))]
          (if (empty? surviving)
            {:state st :diagnostics diags}
            (let [[st2 d2]
                  (reduce (fn [[acc-st acc-d] lid]
                            [(release-lease-and-bucket acc-st lid)
                             (conj acc-d (diag-fx :rpc-reserve-boot-expired {:lease-id lid :now-ms now-ms}))])
                          [st diags]
                          surviving)]
              {:state st2 :diagnostics d2})))
        (let [line (nth non-blank idx)
              last-line? (= idx (dec total))
              parsed (try {:ok? true :val (edn/read-string {:readers {}} line)}
                          (catch #?(:clj Throwable :cljs :default) e
                            {:ok? false :err (str e)}))]
          (if-not (:ok? parsed)
            (if last-line?
              (recur (inc idx) st (conj diags (diag-fx :rpc-wal-torn-tail-trimmed {:line-index idx})))
              {:state (assoc st :paid-admission-halted? true)
               :diagnostics (conj diags (diag-fx :rpc-receipts-load-failed {:line-index idx :detail (:err parsed)}))})
            (let [rec (:val parsed)
                  k (when (map? rec) (:kind rec))
                  valid? (and (contains? frozen-wal-kinds k)
                              (case k
                                :reserve (and (map? (:lease rec)) (string? (get-in rec [:lease :lease-id])))
                                :commit (and (string? (:lease-id rec)) (vector? (:idemp-key rec))
                                             (string? (:channel-id rec)) (map? (:hwm rec)) (map? (:entry rec)))
                                :release (string? (:lease-id rec))
                                :escrow-settled (vector? (:idemp-key rec))
                                :compaction-meta (and (schema/nat-int-val? (:generation rec))
                                                      (schema/nat-int-val? (:lease-seq rec)))
                                false))]
              (if-not valid?
                (if last-line?
                  (recur (inc idx) st (conj diags (diag-fx :rpc-wal-torn-tail-trimmed {:line-index idx :kind k})))
                  {:state (assoc st :paid-admission-halted? true)
                   :diagnostics (conj diags (diag-fx :rpc-receipts-load-failed {:line-index idx :kind k :detail :unknown-or-malformed-wal-record}))})
                (let [st' (case k
                            :reserve
                            (let [lease (assoc (:lease rec) :phase :executing)]
                              (-> st
                                  (update :lease-seq (fnil inc 0))
                                  (assoc-in [:active-leases (:lease-id lease)] lease)
                                  (assoc-in [:active-by-idemp (:idemp-key lease)] (:lease-id lease))
                                  (update :wal-record-count (fnil inc 0))))

                            :commit
                            (-> (release-lease-and-bucket st (:lease-id rec))
                                (update-in [:channel-hwm (:channel-id rec)] merge-commit-hwm rec)
                                (record-committed-receipt (:idemp-key rec) (:entry rec))
                                (update :wal-record-count (fnil inc 0)))

                            :release
                            (-> (release-lease-and-bucket st (:lease-id rec))
                                (update :wal-record-count (fnil inc 0)))

                            :escrow-settled
                            (let [ik (:idemp-key rec)]
                              (cond-> (update st :wal-record-count (fnil inc 0))
                                (contains? (:committed-receipts st) ik)
                                (assoc-in [:committed-receipts ik :pinned-unclaimed-escrow?] false)))

                            :compaction-meta
                            (-> st
                                (assoc :generation (max (long (:generation st)) (long (:generation rec))))
                                (assoc :lease-seq (max (long (:lease-seq st)) (long (:lease-seq rec))))
                                (update :wal-record-count (fnil inc 0))))]
                  (recur (inc idx) st' diags))))))))))
