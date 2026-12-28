(ns bitecho.rpc.server-ctx
  "BIP-059 Phase A Wave S4b: Unified Pure Sans-IO RPC Server Context & Cross-Stack
   Spend/Reserve Ledger shared identically by JVM (`shell/http.clj`) and Node.js
   (`full_node_main.cljs`).
   - Closes Bug #9a (cross-stack Spend-DAC double-spend between `voucher-atom` and `gw-atom`):
     exact algebraic conservation `st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved <= raw_cap`,
     plus cross-stack `:seq` HWM replay protection.
   - Closes Bug #9b (unbilled `:enforce` storage write race on `:blob-put`, `:blob-put-chunk`,
     `:pointer-put`): reserves exact metered `:charged-ech` BEFORE `submit-event-fn`, committing on
     success and releasing atomically on write failure (0 unbilled writes, 0 leaked ECH).
   - Preserves `:shadow` metering default and zero-cost public-web allowlisted chunk-ACL bypass (`6b83c0f`).
   - `0` atoms, `0` wall-clock, `0` `pr-str`, `0` SCI/Edamame, `0` direct `:diagnostics` updates."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.index.datalog :as read-index]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.schema :as schema]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.util.window :as window]
            [clojure.string :as str]
            [datalog.query :as dq]))

;; =============================================================================
;; 1. Pure Cross-Stack Spend/Reserve Ledger (`voucher-atom` <-> `gw-atom`)
;; =============================================================================

(defn- diag-fx
  [code detail]
  (merge {:fx/type :fx/diagnose :effect :diagnose :type :diagnose :reason code :code code :severity :error}
         detail))

(defn- sum-reserves
  [st map-k id-k amt-k dac-id]
  (if-not (and (map? st) (string? dac-id))
    0
    (reduce-kv (fn [acc _ e] (if (= dac-id (get e id-k)) (+ acc (long (or (get e amt-k) 0))) acc))
               0
               (get st map-k))))

(defn active-storage-reserved
  "Returns total ECH currently reserved in-flight by `:enforce` storage RPC writes on `dac-id`."
  [voucher-st dac-id]
  (sum-reserves voucher-st :active-storage-reserves :dac-id :charge-amount dac-id))

(defn active-gw-reserved
  "Returns total ECH currently reserved in-flight by `pipeline`/`service-gateway` on `dac-id`."
  [gw-st dac-id]
  (+ (sum-reserves gw-st :active-leases :channel-id :reserved-ech dac-id)
     (sum-reserves gw-st :active-reserves :channel-id :reserved-ech dac-id)))

(defn effective-cross-stack-used
  "Exact algebraic spend+reserve total across storage (`voucher-st`) and gateway (`gw-st`)
   for `dac-id` with on-chain `core-spent`:
   `st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved`."
  ([voucher-st gw-st dac-id]
   (effective-cross-stack-used voucher-st gw-st dac-id 0))
  ([voucher-st gw-st dac-id core-spent]
   (if-not (string? dac-id)
     0
     (+ (long (or (get-in voucher-st [:spent dac-id]) 0))
        (active-storage-reserved voucher-st dac-id)
        (max (if (schema/nat-int-val? core-spent) (long core-spent) 0)
             (long (or (get-in gw-st [:channel-hwm dac-id :spent]) 0)))
        (active-gw-reserved gw-st dac-id)))))

(defn- effective-cross-stack-seq-hwm
  [voucher-st gw-st dac-id]
  (max (long (or (get-in voucher-st [:seen-seq-hwm dac-id]) 0))
       (long (or (get-in gw-st [:channel-hwm dac-id :seq]) 0))))

(defn- reserve-in-flight?
  [m id-k dac-id pred]
  (boolean (some (fn [[_ e]] (and (= dac-id (get e id-k)) (pred e))) m)))

(defn- seq-in-flight?
  [m id-k dac-id vseq]
  (and (some? vseq)
       (reserve-in-flight? m id-k dac-id #(and (some? (:seq %)) (= (long (:seq %)) (long vseq))))))

(defn cross-stack-seq-fresh?
  "Returns true iff `vseq` is strictly above `voucher-st`'s `:seen-seq-hwm` and not held
   by any in-flight storage reserve for `dac-id`."
  [voucher-st dac-id vseq]
  (boolean
   (and (string? dac-id) (schema/pos-int-val? vseq)
        (> (long vseq) (long (or (get-in voucher-st [:seen-seq-hwm dac-id]) 0)))
        (not (seq-in-flight? (:active-storage-reserves voucher-st) :dac-id dac-id (long vseq))))))

(defn cross-stack-gateway-channel-meta
  "Adjusts `service-gateway/resolve-local-channel-meta` by deducting storage `st_spent + st_reserved`
   from `:channel-raw-cap` while keeping `:channel-spent = core_spent`, guaranteeing
   `gw_rem_bal == raw_cap - (st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved)`."
  [voucher-st ch-meta]
  (if-not (map? ch-meta)
    ch-meta
    (let [ch-id (:channel-id ch-meta)
          raw-cap (long (or (:channel-raw-cap ch-meta) (:channel-cap ch-meta) 0))
          core-spent (long (or (:channel-spent ch-meta) 0))
          st-used (if (string? ch-id)
                    (+ (long (or (get-in voucher-st [:spent ch-id]) 0))
                       (active-storage-reserved voucher-st ch-id))
                    0)
          adj-raw (max 0 (- raw-cap st-used))
          adj-eff (max 0 (- adj-raw core-spent))]
      (assoc ch-meta
             :channel-raw-cap adj-raw
             :channel-spent core-spent
             :channel-cap adj-eff))))

(defn- ensure-voucher-st
  [st]
  (or st (transport-rpc/init-voucher-ledger-state)))

(defn- extract-voucher-dac-id
  [voucher]
  (when (map? voucher)
    (let [sd (or (:spend-dac voucher) (get voucher "spend_dac") voucher)
          raw (when (map? sd) (or (:dac-id sd) (get sd "dac_id") (:id sd) (get sd "id")))]
      (when (some? raw)
        (not-empty (str/trim (str raw)))))))

(defn- extract-voucher-seq
  [voucher]
  (when (map? voucher)
    (let [raw (or (:seq voucher) (get voucher "seq"))]
      (when (schema/pos-int-val? raw)
        (long raw)))))

(defn verify-cross-stack-voucher-balance
  "Verifies a storage RPC `:spend-dac` voucher against BOTH `voucher-st` (spent + active reserves)
   AND `gw-st` (`:channel-hwm` + `:active-reserves`), plus cross-stack `:seen-seq-hwm`."
  [voucher voucher-st gw-st {:keys [core-spent] :as opts}]
  (let [dac-id (extract-voucher-dac-id voucher)
        eff-used (if dac-id (effective-cross-stack-used voucher-st gw-st dac-id (or core-spent 0)) 0)
        eff-hwm (if dac-id (effective-cross-stack-seq-hwm voucher-st gw-st dac-id) 0)
        v-view (cond-> (ensure-voucher-st voucher-st)
                 dac-id (assoc-in [:seen-seq-hwm dac-id] eff-hwm))
        vchk (transport-rpc/verify-storage-rpc-voucher-balance
              voucher
              (assoc opts
                     :ledger-spent eff-used
                     :voucher-ledger-state v-view))]
    (if-not (:ok? vchk)
      vchk
      (let [vseq (extract-voucher-seq voucher)
            nonce (str (or (when (map? voucher) (or (:nonce voucher) (get voucher "nonce")))
                           (:req-id opts) ""))]
        (if (or (seq-in-flight? (:active-storage-reserves voucher-st) :dac-id dac-id vseq)
                (seq-in-flight? (:active-leases gw-st) :channel-id dac-id vseq)
                (seq-in-flight? (:active-reserves gw-st) :channel-id dac-id vseq)
                (and (string? nonce) (not (str/blank? nonce))
                     (reserve-in-flight? (:active-storage-reserves voucher-st) :dac-id dac-id #(= nonce (:nonce %)))))
          {:ok? false :present? true :balance 0 :reason :voucher-replay :dac-id dac-id}
          vchk)))))

(defn reserve-storage-voucher
  "Atomically verifies and reserves `:charge-amount` ECH on `voucher-st` BEFORE an `:enforce`
   storage write mutates durable storage (`Bug #9b`), enforcing cross-stack spend conservation
   with `gw-st` (`Bug #9a`). Returns `[voucher-st' result]`."
  [voucher-st gw-st {:keys [op voucher req-id charge-amount core-spent verified-sender require-verified-sender?]} opts]
  (let [st (ensure-voucher-st voucher-st)
        amt (if (schema/nat-int-val? charge-amount) (long charge-amount) -1)
        fail (fn [code detail extra]
               [st (merge {:ok? false :error code :diagnose (diag-fx code detail)} extra)])]
    (if (neg? amt)
      (fail :invalid-charge-amount {:op op :charge-amount charge-amount} nil)
      (let [vchk (verify-cross-stack-voucher-balance
                  voucher st gw-st
                  (assoc opts :op op :req-id req-id :core-spent (or core-spent 0)
                         :verified-sender verified-sender :require-verified-sender? require-verified-sender?))]
        (cond
          (not (:ok? vchk))
          (let [c (or (:reason vchk) :invalid-voucher)]
            (fail c {:op op :dac-id (:dac-id vchk)} nil))

          (< (long (:balance vchk)) amt)
          (fail :storage-voucher-insufficient
                {:op op :dac-id (:dac-id vchk) :required amt :remaining (:balance vchk)}
                {:remaining (long (:balance vchk)) :required amt})

          :else
          (let [dac-id (:dac-id vchk)
                next-rseq (inc (long (or (:reserve-seq st) 0)))
                rid (str "st-res-" next-rseq)
                entry {:reserve-id rid :dac-id dac-id :op op :req-id req-id :voucher voucher
                       :charge-amount amt :seq (extract-voucher-seq voucher)
                       :nonce (str (or (when (map? voucher) (or (:nonce voucher) (get voucher "nonce"))) req-id ""))}]
            [(-> st (assoc :reserve-seq next-rseq) (assoc-in [:active-storage-reserves rid] entry))
             {:ok? true :reserve-id rid :dac-id dac-id :charge-amount amt
              :remaining (- (long (:balance vchk)) amt)}]))))))

(def ^:const default-nullifier-retention-epochs
  "Retention window in epochs for committed Spend-DAC voucher nullifiers."
  64)

(defn commit-storage-voucher
  "Converts an in-flight storage reservation into a permanent `voucher-st` spend & monotonic
   nullifier/HWM commit after the storage write succeeds. Safe under out-of-order concurrent
   commits because cryptographic verification, cap, and replay checks already passed atomically
   at `reserve-storage-voucher` time. Returns `[voucher-st' result]`."
  [voucher-st reserve-id {:keys [current-epoch]}]
  (let [st (ensure-voucher-st voucher-st)
        entry (get-in st [:active-storage-reserves reserve-id])]
    (if-not (map? entry)
      [st {:ok? false :error :unknown-storage-reserve
           :diagnose (diag-fx :unknown-storage-reserve {:reserve-id reserve-id})}]
      (let [dac-id (:dac-id entry)
            amt (long (or (:charge-amount entry) 0))
            vseq (:seq entry)
            nonce (str (or (:nonce entry) (:req-id entry) ""))
            cur-ep (if (schema/nat-int-val? current-epoch) (long current-epoch) 0)
            min-keep-ep (- cur-ep default-nullifier-retention-epochs)
            pruned (into {}
                         (filter (fn [[ep _]] (>= (long ep) min-keep-ep)))
                         (or (:seen-nullifiers-by-epoch st) {}))
            ep-seen (conj (set (or (get pruned cur-ep) #{})) [dac-id nonce])
            prior-spent (long (or (get-in st [:spent dac-id]) 0))
            next-spent (+ prior-spent amt)
            prior-hwm (long (or (get-in st [:seen-seq-hwm dac-id]) 0))
            next-hwm (if (schema/pos-int-val? vseq) (max prior-hwm (long vseq)) prior-hwm)
            st' (cond-> (-> st
                            (update :active-storage-reserves dissoc reserve-id)
                            (assoc :seen-nullifiers-by-epoch
                                   (if (str/blank? nonce) pruned (assoc pruned cur-ep ep-seen)))
                            (assoc-in [:spent dac-id] next-spent))
                  (pos? next-hwm) (assoc-in [:seen-seq-hwm dac-id] next-hwm))]
        [st' {:ok? true
              :dac-id dac-id
              :epoch cur-ep
              :charged-ech amt
              :spent next-spent}]))))

(defn release-storage-voucher
  "Releases an in-flight storage reservation cleanly when a storage write fails (0 leaked ECH,
   0 nullifier burned so caller can retry). Returns `[voucher-st' result]`."
  [voucher-st reserve-id]
  (let [st (ensure-voucher-st voucher-st)]
    (if (contains? (:active-storage-reserves st) reserve-id)
      [(update st :active-storage-reserves dissoc reserve-id)
       {:ok? true :released? true :reserve-id reserve-id}]
      [st {:ok? false :error :unknown-storage-reserve}])))

;; =============================================================================
;; 1b. Slice P7-A: Unified `[:payment-ledger]` Authority (`:voucher` + `:gateway` + `:seq-window`)
;; =============================================================================

(defn- fail-with-diag
  [res fallback]
  (cond-> {:ok? false :error (or (:error res) fallback)}
    (:diagnose res) (assoc :diagnose (:diagnose res))))

(def ^:const payment-seq-gap-window
  "Safe integer gap window for strictly monotonic cross-stack Spend-DAC `:seq` HWM."
  9007199254740991)

(defn- init-seq-window
  []
  (window/init-window {:gap-window payment-seq-gap-window :accept-out-of-order? false :max-streams 4096}))

(defn init-payment-ledger
  "Initializes the single-authority unified `[:payment-ledger]` state map combining
   storage voucher state (`:voucher`), native service gateway state (`:gateway`), and
   the shared strictly monotonic `:seq` HWM window (`:seq-window`)."
  ([] (init-payment-ledger nil nil))
  ([voucher-st gw-st]
   {:voucher (ensure-voucher-st voucher-st)
    :gateway gw-st
    :seq-window (init-seq-window)}))

(defn payment-ledger-used
  "Exact algebraic spend+reserve total on unified `ledger`:
   `st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved`."
  ([ledger dac-id]
   (payment-ledger-used ledger dac-id 0))
  ([ledger dac-id core-spent]
   (effective-cross-stack-used (:voucher ledger) (:gateway ledger) dac-id core-spent)))

(defn payment-ledger-seq-hwm
  "Returns the authoritative cross-stack `:seq` high-water mark for `dac-id`."
  [ledger dac-id]
  (max (long (or (get-in ledger [:seq-window :streams dac-id :hwm]) 0))
       (effective-cross-stack-seq-hwm (:voucher ledger) (:gateway ledger) dac-id)))

(defn- sync-seq-window
  [ledger dac-id]
  (let [win0 (or (:seq-window ledger) (init-seq-window))
        w-hwm (long (or (get-in win0 [:streams dac-id :hwm]) 0))
        eff-hwm (if (string? dac-id) (payment-ledger-seq-hwm ledger dac-id) w-hwm)]
    (if (and (string? dac-id) (> eff-hwm w-hwm))
      (assoc-in win0 [:streams dac-id] {:hwm eff-hwm :seen #{}})
      win0)))

(defn check-and-record-payment-seq
  "Checks and records strictly monotonic `vseq` for `dac-id` via `bitecho.util.window/check-and-record-seq`
   (`:accept-out-of-order? false`). Returns `[ledger' win-res]`."
  [ledger dac-id vseq]
  (let [l0 (if (map? ledger) ledger (init-payment-ledger))
        res (window/check-and-record-seq (sync-seq-window l0 dac-id) dac-id vseq)]
    [(if (:ok? res) (assoc l0 :seq-window (:window res)) l0) res]))

(defn- advance-seq-window-on-commit
  [ledger dac-id vseq]
  (if (and (string? dac-id) (schema/pos-int-val? vseq))
    (first (check-and-record-payment-seq ledger dac-id (long vseq)))
    ledger))

(defn- cfg-or-sub
  [config subnet-st k default]
  (or (get config k) (get subnet-st k) (get-in subnet-st [:data k]) default))

(defn- ensure-pipeline-gw
  [gst role]
  (let [r (or role :relay)]
    (if (map? (:registry gst))
      (assoc-in gst [:registry :role] r)
      (let [st0 (pipeline/init-pipeline-state {:provider-principal (:provider-principal gst)
                                               :signing-configured? (:signing-configured? gst) :role r})
            st1 (reduce-kv
                 (fn [acc sid svc]
                   (let [[s' _] (pipeline/register-service
                                 acc (assoc svc :service-id sid :ops (set (or (:ops svc) [:datalog-query]))
                                            :retention (if (= :free (:settlement-mode svc)) :none :wal-pinned)
                                            :executor-id (or (:executor-id svc) :exec/datalog)))]
                     (cond-> s' (and (:descriptor-hash svc) (get-in s' [:registry :services sid]))
                             (assoc-in [:registry :services sid :descriptor-hash] (:descriptor-hash svc)))))
                 st0 (:services gst))]
        (merge st1 (select-keys gst [:generation :lease-seq :paid-admission-halted? :channel-hwm
                                     :committed-receipts :committed-order :active-by-idemp])
               {:active-leases (into {} (map (fn [[k v]] [k (assoc v :phase :executing)]) (:active-reserves gst)))})))))

(defn- fx-by [fx pred] (first (filter pred fx)))
(defn- fx-type [fx t] (fx-by fx #(= t (:fx/type %))))
(defn- fx-wal [fx] (fx-by fx #(and (= :fx/persist (:fx/type %)) (= :wal-append-fsync (:op %)))))

(defn step-payment-ledger
  "Pure single-authority atomic reducer for unified `[:payment-ledger]` state:
   `(step-payment-ledger ledger event) -> [ledger' result]`."
  [ledger {:keys [op req opts reserve-id dac-id seq node-role
                  subnet-st cur-ep now-ms sender req-id payload norm-pm ch-id rot-reg config
                  grant parent-chain grant-policy trusted-dac-anchors require-grant? subnet]}]
  (let [l0 (if (map? ledger) ledger (init-payment-ledger))
        vst (ensure-voucher-st (:voucher l0))
        gst (:gateway l0)]
    (case op
      :reserve-storage
      (let [d-id (extract-voucher-dac-id (:voucher req))
            eff-hwm (if d-id (payment-ledger-seq-hwm l0 d-id) 0)
            v-in (cond-> vst (and d-id (pos? eff-hwm)) (assoc-in [:seen-seq-hwm d-id] eff-hwm))
            [vst' res] (reserve-storage-voucher v-in gst req opts)]
        [(assoc l0 :voucher vst') res])

      :commit-storage
      (let [entry (get-in vst [:active-storage-reserves reserve-id])
            [vst' res] (commit-storage-voucher vst reserve-id opts)
            l1 (assoc l0 :voucher vst')]
        [(if (:ok? res) (advance-seq-window-on-commit l1 (:dac-id entry) (:seq entry)) l1) res])

      :release-storage
      (let [[vst' res] (release-storage-voucher vst reserve-id)]
        [(assoc l0 :voucher vst') res])

      :reserve-and-commit-storage
      (let [[l1 r1] (step-payment-ledger l0 {:op :reserve-storage :req req :opts opts})]
        (if-not (:ok? r1) [l1 r1] (step-payment-ledger l1 {:op :commit-storage :reserve-id (:reserve-id r1) :opts opts})))

      :admit-gateway
      (let [pgw (ensure-pipeline-gw gst node-role)
            sid service-gw/native-datalog-service-id
            svc (registry/lookup-service (:registry pgw) sid)
            eff-req-id (or req-id (str "dl-" now-ms))
            raw-meta (service-gw/resolve-local-channel-meta
                      subnet-st ch-id cur-ep
                      (cond-> {:sender sender :settlement-mode (:settlement-mode svc) :require-explicit-holder? true}
                        (map? rot-reg) (assoc :rotation-registry rot-reg)))
            ch-meta (cross-stack-gateway-channel-meta vst raw-meta)
            pay-seq (get-in norm-pm [:caller-auth :seq])
            prior-gw (long (or (get-in pgw [:channel-hwm ch-id :spent]) 0))
            rem-bal (max 0 (- (- (long (or (:channel-raw-cap ch-meta) (:channel-cap ch-meta) 0))
                                 (max (long (or (:channel-spent ch-meta) 0)) prior-gw))
                              (active-gw-reserved pgw ch-id)))
            call-req (cond-> {:service-id sid :op :datalog-query :sender sender :req-id eff-req-id
                              :payload (dissoc payload :payment "payment" :grant "grant" :parent-chain "parent-chain")
                              :current-epoch cur-ep :now-ms now-ms :channel-id ch-id
                              :channel-cap (:channel-cap ch-meta) :channel-expiry-epoch (:channel-expiry-epoch ch-meta)
                              :faucet-dac? (:faucet-dac? ch-meta) :payment norm-pm
                              :require-pqc-identity? (boolean (:require-pqc-identity? config))}
                       (map? rot-reg) (assoc :rotation-registry rot-reg)
                       (some? grant) (assoc :grant grant)
                       (some? parent-chain) (assoc :parent-chain parent-chain)
                       (some? (:channel-raw-cap ch-meta)) (assoc :channel-raw-cap (:channel-raw-cap ch-meta)
                                                                 :channel-spent (long (or (:channel-spent ch-meta) 0))))
            call-ctx (cond-> {:subnet (or subnet (:subnet-id subnet-st) "global")}
                       (map? grant-policy) (assoc :grant-policy grant-policy)
                       (not-empty trusted-dac-anchors) (assoc :trusted-dac-anchors trusted-dac-anchors)
                       (true? require-grant?) (assoc :require-grant? true))
            [pgw' fx] (pipeline/admit-call pgw call-req call-ctx)
            send-fx (fx-type fx :fx/send)
            pers-fx (fx-wal fx)
            exec-fx (fx-type fx :fx/exec)
            dfx (fx-type fx :fx/diagnose)
            lid (or (:lease-id pers-fx) (:lease-id exec-fx))
            lease (when lid (get-in pgw' [:active-leases lid]))
            win-chk (when (and (or pers-fx exec-fx) (string? ch-id) (schema/pos-int-val? pay-seq))
                      (window/check-and-record-seq (sync-seq-window l0 ch-id) ch-id (long pay-seq)))]
        (cond
          (:idempotent-replay? send-fx)
          [(assoc l0 :gateway pgw')
           {:ok? true :cached? true :result (:result send-fx) :settlement-receipt (:settlement-receipt send-fx) :effects fx}]

          (and (or pers-fx exec-fx) (string? ch-id) (schema/pos-int-val? pay-seq)
               (or (and win-chk (not (:ok? win-chk))) (not (cross-stack-seq-fresh? vst ch-id pay-seq))))
          [l0 {:ok? false :error :rpc-voucher-replay :diagnose (diag-fx :rpc-voucher-replay {:channel-id ch-id :seq pay-seq})}]

          (or pers-fx exec-fx)
          [(assoc l0 :gateway pgw')
           {:ok? true :cached? false :free? (boolean (:free? exec-fx)) :wal-reserve-pending? (boolean pers-fx)
            :lease-id lid :generation (:lease-generation lease) :lease-generation (:lease-generation lease)
            :service-generation (:service-generation lease) :channel-meta ch-meta :remaining-balance rem-bal :effects fx}]

          :else
          [(if (map? (:registry gst)) (assoc l0 :gateway pgw') l0)
           {:ok? false :error (or (:code dfx) :rpc-payment-rejected)
            :diagnose (or dfx (diag-fx :rpc-payment-rejected {})) :effects fx}]))

      :complete-wal-write
      (let [lease (get-in gst [:active-leases (:lease-id req)])
            [pgw' fx] (pipeline/complete-wal-write gst req)
            send-fx (fx-type fx :fx/send)
            dfx (fx-type fx :fx/diagnose)
            ok? (boolean (or (fx-type fx :fx/exec) (:ok? send-fx)))
            l1 (assoc l0 :gateway pgw')]
        [(if (and ok? (= :commit (:kind req))) (advance-seq-window-on-commit l1 (:channel-id lease) (:seq lease)) l1)
         (cond-> {:ok? ok? :effects fx}
           send-fx (assoc :result (:result send-fx) :settlement-receipt (:settlement-receipt send-fx))
           (not ok?) (assoc :error (or (:error send-fx) (:code dfx) :wal-write-failed)
                            :diagnose (or dfx (diag-fx :wal-write-failed {:kind (:kind req)}))))])

      :complete-gateway
      (let [lid (:lease-id req)
            legacy? (and (nil? (:lease-generation req)) (some? (:generation req)))
            [gst0 _] (if (and legacy? (= :wal-reserve-pending (get-in gst [:active-leases lid :phase])))
                       (pipeline/complete-wal-write gst {:lease-id lid :kind :reserve :ok? true})
                       [gst []])
            lease (get-in gst0 [:active-leases lid])
            [pgw' fx] (pipeline/complete-execution
                       gst0 (if legacy?
                              (assoc req :lease-generation (:generation req)
                                     :service-generation (or (:service-generation req) (:service-generation lease)))
                              req))
            send-fx (fx-type fx :fx/send)
            dfx (fx-type fx :fx/diagnose)
            commit-pending? (= :commit (get-in (fx-wal fx) [:record :kind]))]
        (if (and legacy? commit-pending?)
          (step-payment-ledger (assoc l0 :gateway pgw') {:op :complete-wal-write :req {:lease-id lid :kind :commit :ok? true}})
          [(assoc l0 :gateway pgw')
           (cond-> {:ok? (boolean (or commit-pending? (:ok? send-fx))) :wal-commit-pending? commit-pending? :effects fx}
             send-fx (assoc :result (:result send-fx) :settlement-receipt (:settlement-receipt send-fx))
             (and (not commit-pending?) (not (:ok? send-fx)))
             (assoc :error (or (:error send-fx) (:code dfx) :datalog-query-failed) :diagnose (or dfx (diag-fx :datalog-query-failed {}))))]))

      :check-seq
      (check-and-record-payment-seq l0 dac-id seq)

      [l0 {:ok? false :error :unknown-payment-ledger-op :diagnose (diag-fx :unknown-payment-ledger-op {:op op})}])))

;; =============================================================================
;; 2. Shared Pure Helpers for Server Context Handlers
;; =============================================================================

(defn- utf8-bytes
  [^String s]
  #?(:clj (.getBytes s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- default-slice-bytes
  [bs start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int start) (int end))
     :cljs (if (< start end) (.subarray bs start end) (js/Uint8Array. 0))))

(defn- resolve-channel-pre-spent
  [subnet-st dac-id]
  (when (and (map? subnet-st) (string? dac-id))
    (let [entry (or (get (cfg-or-sub nil subnet-st :spend-dacs nil) dac-id)
                    (get (cfg-or-sub nil subnet-st :faucet-spend-dacs nil) dac-id)
                    (cell-shadow/resolve-voucher-channel subnet-st dac-id))]
      (long (or (:spent entry) 0)))))

(defn- run-storage-write-with-enforce-reserve
  "Executes `:blob-put`, `:blob-put-chunk`, or `:pointer-put` with Bug #9b atomic
   reserve-before-write in `:enforce` mode and Bug #9a cross-stack ledger accounting
   via single-authority `ledger-step-fn`. Guarantees reservation release if `write-fn` throws."
  [{:keys [op auth-ctx mev meter-policy meter-step-fn ledger-step-fn
           voucher-opts core-spent write-fn on-success-fn on-failure-fn]}]
  (let [mres (meter-step-fn #(transport-rpc/reduce-storage-rpc-metering % mev (assoc meter-policy :commit? false)))]
    (if-not (:ok? mres)
      (fail-with-diag mres :storage-voucher-insufficient)
      (let [enforce? (= :enforce (:metering-mode meter-policy))
            charged (long (or (:charged-ech mres) 0))
            need-reserve? (and enforce? (:voucher-verified? mres) (pos? charged) (map? (:voucher auth-ctx)))
            res-res (when need-reserve?
                      (ledger-step-fn
                       {:op :reserve-storage
                        :req {:op op
                              :voucher (:voucher auth-ctx)
                              :req-id (:req-id auth-ctx)
                              :charge-amount charged
                              :core-spent core-spent
                              :verified-sender (:sender auth-ctx)
                              :require-verified-sender? (:require-verified-sender? voucher-opts)}
                        :opts voucher-opts}))]
        (if (and need-reserve? (not (:ok? res-res)))
          (fail-with-diag res-res :storage-voucher-insufficient)
          (let [wres (try
                       (write-fn)
                       (catch #?(:clj Throwable :cljs :default) e
                         (when need-reserve?
                           (ledger-step-fn {:op :release-storage :reserve-id (:reserve-id res-res)}))
                         (throw e)))]
            (if (or (:ok? wres) (:applied? wres))
              (let [_ (meter-step-fn #(transport-rpc/reduce-storage-rpc-metering % mev (assoc meter-policy :commit? true)))
                    cres (when need-reserve?
                           (ledger-step-fn {:op :commit-storage :reserve-id (:reserve-id res-res) :opts voucher-opts}))]
                (if (and (map? cres) (false? (:ok? cres)))
                  (fail-with-diag cres :voucher-commit-failed)
                  (on-success-fn wres)))
              (do
                (when need-reserve?
                  (ledger-step-fn {:op :release-storage :reserve-id (:reserve-id res-res)}))
                (on-failure-fn wres)))))))))

;; =============================================================================
;; 3. Unified `build-server-rpc-ctx` (Shared by JVM `shell/http.clj` & Node `full_node_main.cljs`)
;; =============================================================================

(defn build-server-rpc-ctx
  "Builds the canonical server RPC handler context shared across JVM (`shell/http.clj`)
   and Node.js (`full_node_main.cljs`). Designed to be constructed per-request so `subnet-st`
   and `cur-ep` reflect fresh state (do not cache across epochs). Prefers single-authority
   `:payment-ledger-step-fn` / `:payment-ledger-read-fn` (Slice P7-A), with full backward
   compatibility for split `:voucher-step-fn` / `:gw-step-fn` test fixtures."
  [{:keys [runtime-name config subnet-read-fn rotation-registry-fn current-epoch-fn now-ms-fn
           meter-step-fn meter-read-fn
           payment-ledger-step-fn payment-ledger-read-fn
           voucher-step-fn voucher-read-fn
           gw-step-fn gw-read-fn gw-wal-fn gw-sign-fn cross-stack-lock-fn
           relay-step-fn chain-state-fn statusz-fn
           resolve-cid-blob-fn submit-event-fn hydrate-pointer-fn
           public-blob-cids-fn directory-lookup-fn directory-register-fn
           dl-run-fn dl-query-fn hmac-salt-fn
           node-role trusted-socket-addr-default
           blob-get-chunk-extra-fn pointer-get-fn pointer-list-fn
           blob-put-success-fn pointer-put-success-fn capability-invoke-fn
           extra-ctx]}]
  (let [with-lock (or cross-stack-lock-fn (fn [f] (f)))
        unified-pl? (and (fn? payment-ledger-step-fn) (fn? payment-ledger-read-fn))
        subnet-st (when (fn? subnet-read-fn) (subnet-read-fn))
        rot-reg (or (when (fn? rotation-registry-fn) (rotation-registry-fn))
                    (when (map? subnet-st) (:rotation-registry subnet-st)))
        cur-ep (long (or (when (fn? current-epoch-fn) (current-epoch-fn))
                         (:epoch subnet-st)
                         0))
        sid-default (or (get-in subnet-st [:policy :subnet/id]) (:subnet-id subnet-st) "global")
        trusted-anchors (transport-rpc/resolve-trusted-dac-anchors config subnet-st)
        revoked-dacs (into (set (cfg-or-sub config subnet-st :revoked-dacs []))
                           (concat (:revoked-dac-ids subnet-st)
                                   (get-in subnet-st [:grant-revocations :revoked-ids])
                                   (get-in config [:grant-revocations :revoked-ids])))
        paid-reads? (boolean (:paid-reads-enabled? config))
        meter-policy (transport-rpc/resolve-storage-metering-policy config)
        v-opts (cond-> {:current-epoch cur-ep
                        :trusted-dac-anchors trusted-anchors
                        :revoked-dacs revoked-dacs
                        :revoked-ids revoked-dacs
                        :require-verified-sender? paid-reads?}
                 (map? rot-reg) (assoc :rotation-registry rot-reg))
        read-v #(ensure-voucher-st (or (when unified-pl? (:voucher (payment-ledger-read-fn)))
                                       (when (fn? voucher-read-fn) (voucher-read-fn))))
        read-g #(if unified-pl? (:gateway (payment-ledger-read-fn)) (when (fn? gw-read-fn) (gw-read-fn)))
        read-m #(or (when (fn? meter-read-fn) (meter-read-fn)) (transport-rpc/init-storage-metering-state))
        step-ledger! (if unified-pl?
                       (fn [ev] (payment-ledger-step-fn #(step-payment-ledger % ev)))
                       (fn [{:keys [op] :as ev}]
                         (with-lock
                           #(let [gw? (#{:admit-gateway :complete-gateway :complete-wal-write} op)
                                  step-fn (if gw? gw-step-fn voucher-step-fn)
                                  other (if gw? (read-v) (read-g))
                                  k (if gw? :gateway :voucher)]
                              (when (fn? step-fn)
                                (step-fn (fn [x]
                                           (let [[l' r] (step-payment-ledger (if gw? {:voucher other :gateway x} {:voucher x :gateway other}) ev)]
                                             [(get l' k) r]))))))))
        now-fn (or now-ms-fn (fn [] 0))
        check-voucher (fn [op auth-ctx]
                        (let [v (:voucher auth-ctx)
                              dac-id (extract-voucher-dac-id v)
                              pl (when unified-pl? (payment-ledger-read-fn))
                              hwm (when (and pl dac-id) (payment-ledger-seq-hwm pl dac-id))
                              vst (cond-> (read-v) (and hwm (pos? hwm)) (assoc-in [:seen-seq-hwm dac-id] hwm))]
                          (verify-cross-stack-voucher-balance
                           v vst (read-g)
                           (assoc v-opts :op op :req-id (:req-id auth-ctx)
                                  :core-spent (or (resolve-channel-pre-spent subnet-st dac-id) 0)
                                  :verified-sender (:sender auth-ctx)))))
        commit-voucher-direct! (fn [op auth-ctx mres]
                                 (when (and (= :enforce (:metering-mode meter-policy))
                                            (:voucher-verified? mres)
                                            (pos? (long (or (:charged-ech mres) 0)))
                                            (map? (:voucher auth-ctx))
                                            (or unified-pl? (fn? voucher-step-fn)))
                                   (let [v (:voucher auth-ctx)
                                         r (step-ledger!
                                            {:op :reserve-and-commit-storage
                                             :req {:op op :voucher v :req-id (:req-id auth-ctx)
                                                   :charge-amount (long (:charged-ech mres))
                                                   :core-spent (or (resolve-channel-pre-spent subnet-st (extract-voucher-dac-id v)) 0)
                                                   :verified-sender (:sender auth-ctx) :require-verified-sender? paid-reads?}
                                             :opts v-opts})]
                                     (if (and (map? r) (not (:ok? r)))
                                       (assoc r :diagnose (or (:diagnose r) (diag-fx :voucher-commit-failed {:op op :error (:error r)})))
                                       r))))
        has-gw? (and (or unified-pl? (and (fn? gw-step-fn) (fn? gw-read-fn)))
                     (some? (read-g)))
        mk-mev (fn [op sender cid sz sub vchk extra]
                 (merge {:op op :sender sender :cid cid :bytes-count sz :subnet sub
                         :voucher-balance (:balance vchk) :voucher-present? (:present? vchk) :voucher-verified? (:ok? vchk)}
                        extra))
        run-blob-write (fn [op p auth-ctx verified-sender cid raw-bytes sz on-success-fn]
                         (let [mt (or (:media-type p) (:media_type p) "application/octet-stream")
                               vchk (check-voucher op auth-ctx)]
                           (run-storage-write-with-enforce-reserve
                            {:op op :auth-ctx auth-ctx :meter-policy meter-policy
                             :meter-step-fn meter-step-fn :ledger-step-fn step-ledger! :voucher-opts v-opts
                             :mev (mk-mev op verified-sender cid sz (or (:subnet p) sid-default) vchk nil)
                             :core-spent (or (resolve-channel-pre-spent subnet-st (:dac-id vchk)) 0)
                             :write-fn #(submit-event-fn
                                         (cond-> {:type :publish-blob :sender verified-sender
                                                  :blob {:blob/cid cid :blob/bytes raw-bytes :blob/media-type mt}
                                                  :now-ms (now-fn)}
                                           (map? rot-reg) (assoc :rotation-registry rot-reg)))
                             :on-success-fn on-success-fn
                             :on-failure-fn (fn [wres] {:ok? false :error (or (:error wres) :blob-put-failed)})})))
        handlers
        (merge
         (into {} (map (fn [op] [op (fn [p] (if (fn? relay-step-fn) (relay-step-fn op p (now-fn)) {:ok? false :error :relay-unavailable}))]))
               [:relay-send :relay-poll :relay-ack])
         {:chain-state
          (fn [p]
            (if (fn? chain-state-fn)
              (chain-state-fn p cur-ep)
              {:ok? true :data {:epoch cur-ep :snapshots [] :runtime (or runtime-name "bitecho")}}))

          :statusz
          (fn [_]
            (let [m-sum (transport-rpc/storage-metering-status-summary (read-m) meter-policy (read-v))
                  base-payload (if (fn? statusz-fn)
                                 (statusz-fn m-sum cur-ep)
                                 {:role (name (or node-role :relay))
                                  :epoch cur-ep
                                  :runtime (or runtime-name "bitecho")})
                  payload (if (and (map? base-payload)
                                   (not (contains? base-payload :storage_rpc_metering))
                                   (not (contains? base-payload "storage_rpc_metering")))
                            (assoc base-payload :storage_rpc_metering m-sum)
                            base-payload)]
              {:ok? true :data payload}))

          :blob-put
          (fn [p auth-ctx]
            (let [raw-bytes (cond
                              (fressian/bytes? (:bytes p)) (:bytes p)
                              (string? (or (:bytes-hex p) (:bytes_hex p))) (basalt/hex->bytes (or (:bytes-hex p) (:bytes_hex p)))
                              (string? (:text p)) (utf8-bytes (:text p)))
                  verified-sender (:sender auth-ctx)]
              (cond
                (not raw-bytes) {:ok? false :error :missing-blob-bytes}
                (not (fn? submit-event-fn)) {:ok? false :error :subnet-runtime-unavailable}
                (or (not (string? verified-sender)) (str/blank? verified-sender)) {:ok? false :error :rpc-unverified-sender}
                :else
                (let [cid (basalt/bytes->hex (crypto/sha256 raw-bytes))
                      sz (fressian/count-bytes raw-bytes)]
                  (run-blob-write :blob-put p auth-ctx verified-sender cid raw-bytes sz
                                  (fn [wres] (if (fn? blob-put-success-fn)
                                               (blob-put-success-fn cid sz wres)
                                               {:ok? true :data {:cid cid :size_bytes sz}})))))))

          :blob-put-chunk
          (fn [p auth-ctx]
            (let [raw-bytes (:bytes p)
                  cid (when (string? (:cid p)) (str/lower-case (:cid p)))
                  verified-sender (:sender auth-ctx)]
              (cond
                (not (and (fressian/bytes? raw-bytes) cid)) {:ok? false :error :invalid-chunk-bytes}
                (not (fn? submit-event-fn)) {:ok? false :error :subnet-runtime-unavailable}
                (or (not (string? verified-sender)) (str/blank? verified-sender)) {:ok? false :error :rpc-unverified-sender}
                :else
                (let [sz (fressian/count-bytes raw-bytes)]
                  (run-blob-write :blob-put-chunk p auth-ctx verified-sender cid raw-bytes sz
                                  (fn [_] {:ok? true :data {:cid cid :stored? true :bytes_received sz}}))))))

          :blob-get-chunk
          (fn [p auth-ctx]
            (let [raw-cid (or (:cid p) (get p "cid"))
                  cid (or (core-infra/normalize-cid raw-cid) (when raw-cid (str raw-cid)))
                  raw-off (:offset p)
                  raw-len (:length p)
                  off-valid? (or (nil? raw-off) (schema/nat-int-val? raw-off))
                  len-valid? (or (nil? raw-len) (schema/nat-int-val? raw-len))]
              (if-not (and off-valid? len-valid?)
                {:ok? false :error :invalid-chunk-range
                 :diagnose (diag-fx :invalid-chunk-range {:offset raw-off :length raw-len})}
                (let [offset (if (some? raw-off) (long raw-off) 0)
                      length (if (some? raw-len) (long raw-len) transport-rpc/max-blob-chunk-bytes)
                      resolved (when (and (fn? resolve-cid-blob-fn) cid) (resolve-cid-blob-fn cid))
                      blob (or (when (:ok? resolved) (:blob resolved))
                               (when (and (map? subnet-st) cid)
                                 (or (get-in subnet-st [:data :blobs :entries cid])
                                     (get-in subnet-st [:blobs cid]))))
                      raw-bytes (or (:blob/bytes blob) (:bytes blob) (:bytes resolved))]
                  (if-not (fressian/bytes? raw-bytes)
                    {:ok? false :error :not-found}
                    (let [total (fressian/count-bytes raw-bytes)
                          start (min total (max 0 offset))
                          end (min total (+ start (min (max 0 length) transport-rpc/max-blob-chunk-bytes)))
                          slice (default-slice-bytes raw-bytes start end)
                          slice-len (fressian/count-bytes slice)
                          pub-cids (or (when (fn? public-blob-cids-fn) (public-blob-cids-fn subnet-st meter-policy))
                                       (:public-blob-cids config)
                                       (:public-blob-cids meter-policy)
                                       #{})
                          vchk (check-voucher :blob-get-chunk auth-ctx)
                          mres (meter-step-fn
                                #(transport-rpc/reduce-storage-rpc-metering
                                  %
                                  (mk-mev :blob-get-chunk (or (:sender auth-ctx) "anon") cid slice-len (or (:subnet p) sid-default) vchk
                                          {:public-web-allowlisted? (contains? (set pub-cids) (str/lower-case (str cid)))})
                                  meter-policy))]
                      (if-not (:ok? mres)
                        (fail-with-diag mres :storage-voucher-insufficient)
                        (let [cres (commit-voucher-direct! :blob-get-chunk auth-ctx mres)]
                          (if (and (map? cres) (false? (:ok? cres)))
                            (fail-with-diag cres :voucher-commit-failed)
                            (let [mt (or (:media-type resolved)
                                         (transport-rpc/normalize-blob-media-type blob))
                                  base-data {:cid cid
                                             :offset start
                                             :length slice-len
                                             :total_bytes total
                                             :total-bytes total
                                             :media_type mt
                                             :media-type mt
                                             :bytes slice}]
                              {:ok? true
                               :data (if (fn? blob-get-chunk-extra-fn)
                                       (merge base-data (blob-get-chunk-extra-fn slice end total))
                                       base-data)}))))))))))

          :pointer-put
          (fn [p auth-ctx]
            (let [verified-sender (:sender auth-ctx)
                  raw-ptr (:pointer p)]
              (cond
                (not (map? raw-ptr))
                {:ok? false :error :invalid-pointer}

                (not (fn? submit-event-fn))
                {:ok? false :error :subnet-runtime-unavailable}

                (or (not (string? verified-sender)) (str/blank? verified-sender))
                {:ok? false :error :rpc-unverified-sender}

                :else
                (let [ptr (core-infra/normalize-artifact-pointer raw-ptr)
                      sid (or (:subnet-id p) (:subnet_id p) (:pointer/subnet ptr) sid-default)
                      signers-by-path (when (map? subnet-st) (subnet/resolve-circle-signers-map subnet-st))
                      quorum-signers (transport-rpc/extract-quorum-signers-for-pointer
                                      (:policy subnet-st) ptr {:signers-by-path signers-by-path})]
                  (if-not (transport-rpc/pointer-sender-authorized?
                           ptr verified-sender
                           (cond-> {:quorum-signers quorum-signers}
                             (map? rot-reg) (assoc :rotation-registry rot-reg)))
                    {:ok? false :error :unauthorized-pointer-sender}
                    (let [vchk (check-voucher :pointer-put auth-ctx)
                          dac-id (:dac-id vchk)
                          mev (mk-mev :pointer-put verified-sender
                                      (str (or (:pointer/subnet ptr) sid "") "/" (or (:path p) (:pointer/path ptr) "") "@" (or (:pointer/seq ptr) 0))
                                      0 (or (:pointer/subnet ptr) sid) vchk nil)]
                      (run-storage-write-with-enforce-reserve
                       {:op :pointer-put
                        :auth-ctx auth-ctx
                        :mev mev
                        :meter-policy meter-policy
                        :meter-step-fn meter-step-fn
                        :ledger-step-fn step-ledger!
                        :voucher-opts v-opts
                        :core-spent (or (resolve-channel-pre-spent subnet-st dac-id) 0)
                        :write-fn (fn []
                                    (let [now-ms (now-fn)]
                                      (when (and (fn? hydrate-pointer-fn)
                                                 (core-infra/pointer-requires-target-blob-hydration? ptr))
                                        (hydrate-pointer-fn ptr now-ms))
                                      (submit-event-fn (cond-> {:type :publish-pointer
                                                                :pointer ptr
                                                                :sender verified-sender
                                                                :now-ms now-ms}
                                                         (map? rot-reg) (assoc :rotation-registry rot-reg)))))
                        :on-success-fn (fn [wres]
                                         (if (fn? pointer-put-success-fn)
                                           (pointer-put-success-fn sid p ptr wres)
                                           {:ok? true :data {:pointer ptr}}))
                        :on-failure-fn (fn [wres]
                                         {:ok? false :error (or (:error wres) :pointer-put-failed)})})))))))

          :pointer-get
          (fn [p]
            (if (fn? pointer-get-fn)
              (pointer-get-fn p subnet-st sid-default)
              (let [path (or (:path p) (get p "path"))
                    sid (str (or (:subnet-id p) (:subnet_id p) (:subnet-id subnet-st) sid-default ""))
                    ptr (when (and (map? subnet-st) path)
                          (or (get-in subnet-st [:data :pointers [sid path]])
                              (get-in subnet-st [:pointers [sid path]])
                              (get-in subnet-st [:pointers path])))]
                (if ptr
                  {:ok? true :data {:pointer ptr}}
                  {:ok? false :error :not-found}))))

          :pointer-list
          (fn [p]
            (if (fn? pointer-list-fn)
              (pointer-list-fn p subnet-st sid-default)
              (let [prefix (str (or (:prefix p) ""))
                    req-sid (or (:subnet-id p) (:subnet_id p))
                    ptrs (or (get-in subnet-st [:data :pointers]) (:pointers subnet-st) {})
                    matched (->> ptrs
                                 (keep (fn [[k v]]
                                         (let [[ksid kpath] (if (vector? k)
                                                              [(str (first k)) (str (second k))]
                                                              [(str (or (:pointer/subnet v) (:subnet-id subnet-st) "")) (str k)])]
                                           (when (and (or (nil? req-sid) (= (str req-sid) ksid))
                                                      (str/starts-with? kpath prefix))
                                             (assoc v :path kpath :subnet ksid)))))
                                 vec)]
                {:ok? true :data {:pointers matched :count (count matched)}})))

          :directory-lookup
          (fn [p]
            (if (fn? directory-lookup-fn)
              (directory-lookup-fn p (now-fn))
              {:ok? false :error :not-found}))

          :directory-register
          (fn [p]
            (if (fn? directory-register-fn)
              (directory-register-fn p cur-ep (now-fn))
              {:ok? false :error :directory-register-not-configured}))

          :datalog-query
          (fn [p auth-ctx]
            (let [raw-q (or (:datalog p) (:query p) (get p "datalog") (get p "query")
                            (when (or (:where p) (:subnet-id p)) p))
                  parsed (cap-dl/parse-datalog-rpc-query raw-q)
                  eff-role (or node-role :relay)
                  now-ms (let [raw-t (:now-ms auth-ctx)]
                           (if (schema/safe-long-int? raw-t) (long raw-t) (long (now-fn))))
                  gw-payment (let [pm (or (:payment p) (get p "payment") (:payment auth-ctx))]
                               (when (map? pm) pm))
                  gw-grant (or (:grant p) (get p "grant") (:grant auth-ctx))
                  cur-ep-gw (max cur-ep (long (or (:epoch subnet-st) (:finalized-epoch subnet-st) 0)))
                  wal-barrier! (fn [lid kind effs]
                                 (let [wr (if (and (fn? gw-wal-fn) (seq effs))
                                            (let [r (gw-wal-fn effs)] (if (and (map? r) (false? (:ok? r))) {:ok? false :error (:error r)} {:ok? true}))
                                            {:ok? true})
                                       cwr (when kind (step-ledger! {:op :complete-wal-write :req {:lease-id lid :kind kind :ok? (:ok? wr) :error (:error wr)}}))]
                                   (if (and (:ok? wr) (or (nil? kind) (:ok? cwr)))
                                     (or cwr {:ok? true})
                                     {:ok? false :error :rpc-wal-write-failed
                                      :diagnose (or (:diagnose cwr) (diag-fx :rpc-wal-write-failed {:phase kind :lease-id lid :detail (:error wr)}))})))
                  gw-adm (when (and has-gw? (or gw-payment gw-grant))
                           (let [norm-pm (when gw-payment (service-gw/normalize-wire-payment gw-payment))
                                 ar (step-ledger!
                                     {:op :admit-gateway :node-role eff-role :subnet-st subnet-st :subnet sid-default
                                      :cur-ep cur-ep-gw :now-ms now-ms :sender (:sender auth-ctx) :req-id (:req-id auth-ctx)
                                      :payload p :norm-pm norm-pm :ch-id (or (:dac-id norm-pm) (:channel-id auth-ctx))
                                      :rot-reg rot-reg :config config :grant gw-grant
                                      :parent-chain (or (:parent-chain p) (get p "parent-chain") (:parent-chain auth-ctx))
                                      :grant-policy (or (:grant-policy config) (:grant-policy auth-ctx))
                                      :trusted-dac-anchors trusted-anchors
                                      :require-grant? (boolean (or (:require-grant? config) (:require-grant? auth-ctx)))})]
                             (if (and (:ok? ar) (:wal-reserve-pending? ar))
                               (let [br (wal-barrier! (:lease-id ar) :reserve (:effects ar))]
                                 (if (:ok? br) ar br))
                               ar)))
                  gw-paid? (boolean (and gw-adm (:ok? gw-adm) (not (:cached? gw-adm))))
                  vchk (if gw-adm
                         {:ok? gw-paid? :present? gw-paid? :balance (long (or (:remaining-balance gw-adm) 0))}
                         (check-voucher :datalog-query auth-ctx))
                  paid? (boolean (and (:ok? vchk) (:present? vchk) (pos? (long (or (:balance vchk) 0)))))
                  finish-gw! (fn [out-res]
                               (if-not (and gw-paid? (:lease-id gw-adm))
                                 out-res
                                 (let [comp-now-ms (let [rc (:complete-now-ms auth-ctx) rn (:now-ms auth-ctx)]
                                                     (cond (schema/safe-long-int? rc) (long rc)
                                                           (schema/safe-long-int? rn) (long rn)
                                                           :else (long (now-fn))))
                                       cr (step-ledger!
                                           {:op :complete-gateway
                                            :req (cond-> {:lease-id (:lease-id gw-adm)
                                                          :lease-generation (:lease-generation gw-adm)
                                                          :service-generation (:service-generation gw-adm)
                                                          :ok? (true? (:ok? out-res)) :result (:data out-res) :error (:error out-res)
                                                          :fuel-used (long (or (get-in out-res [:data :fuel-used]) 0))
                                                          :now-ms comp-now-ms :current-epoch cur-ep-gw
                                                          :claim-deadline-epoch (max cur-ep-gw (dec (long (or (get-in gw-adm [:channel-meta :channel-expiry-epoch]) (+ cur-ep-gw 100)))))}
                                                   (fn? gw-sign-fn) (assoc :provider-sign-fn gw-sign-fn))})
                                       br (wal-barrier! (:lease-id gw-adm) (when (and (:ok? out-res) (:wal-commit-pending? cr)) :commit) (:effects cr))]
                                   (if-not (:ok? out-res)
                                     out-res
                                     (cond
                                       (not (:ok? br)) br
                                       (:wal-commit-pending? cr) (assoc out-res :settlement-receipt (:settlement-receipt br))
                                       (:ok? cr) (cond-> out-res (:settlement-receipt cr) (assoc :settlement-receipt (:settlement-receipt cr)))
                                       :else (fail-with-diag cr :rpc-settlement-failed))))))
                  trusted-ip (or (:trusted-socket-addr auth-ctx) trusted-socket-addr-default)
                  hmac-salt (when (fn? hmac-salt-fn) (hmac-salt-fn))]
              (cond
                (and gw-adm (:cached? gw-adm))
                {:ok? true :data (:result gw-adm) :settlement-receipt (:settlement-receipt gw-adm)}

                (and gw-adm (not (:ok? gw-adm)))
                (fail-with-diag gw-adm :rpc-payment-rejected)

                (not (:ok? parsed))
                (finish-gw! {:ok? false :error (:error parsed)})

                :else
                (let [q (:q parsed)
                      map-q? (map? q)
                      ri-src (when-not map-q?
                               (let [base (or subnet-st {})]
                                 (if (and (empty? (:pointers base))
                                          (map? (get-in base [:data :pointers])))
                                   (assoc base :pointers (get-in base [:data :pointers]))
                                   base)))
                      ri (when-not map-q? (read-index/ensure-read-index ri-src))
                      datoms (if map-q?
                               (vec (cfg-or-sub config subnet-st :mode-b-datoms []))
                               (read-index/db->mode-b-datoms (:db ri) (when-not paid? 512)))
                      scan-q (if map-q? q {:where []})
                      proofs-by-cid (cfg-or-sub config subnet-st :mode-b-proofs-by-cid {})
                      qc (cfg-or-sub config subnet-st :chain-state-qc nil)
                      srv-sub (or (:subnet-id config) sid-default "global")
                      basis (assoc (or (:mode-b-basis config) (:mode-b-basis subnet-st) {:epoch cur-ep}) :subnet-id srv-sub)
                      dl-req {:node-role eff-role
                              :verified-sender (:sender auth-ctx)
                              :trusted-socket-addr trusted-ip
                              :query scan-q
                              :datoms datoms
                              :proofs-by-cid proofs-by-cid
                              :basis basis
                              :chain-state-qc qc
                              :paid? paid?
                              :voucher-balance (when paid? (long (or (:balance vchk) 0)))
                              :now-ms now-ms
                              :now-ms-fn now-fn
                              :hmac-salt hmac-salt
                              :limits (:datalog-limits config)
                              :ech-cost-opts (:datalog-ech-cost-opts config)
                              :require-paid? (boolean (:datalog-require-paid? config))}
                      run-res (if (fn? dl-run-fn)
                                (dl-run-fn dl-req config)
                                {:ok? false :error :datalog-runner-unavailable})]
                  (if-not (:ok? run-res)
                    (finish-gw! {:ok? false
                                 :error (or (:error run-res) :datalog-query-failed)
                                 :data (select-keys run-res [:fuel-used :scanned])})
                    (let [cres (when (and paid? (not gw-paid?) (pos? (long (or (:charged-ech run-res) 0))))
                                 (let [mev (mk-mev :datalog-query (or (:sender auth-ctx) "anon")
                                                   (str "datalog:" (or (:req-id auth-ctx) now-ms))
                                                   (long (or (:fuel-used run-res) 0)) (:subnet-id basis) vchk
                                                   {:charge-ech (:charged-ech run-res)})
                                       cm (meter-step-fn #(transport-rpc/reduce-storage-rpc-metering % mev (assoc meter-policy :commit? true)))]
                                   (commit-voucher-direct! :datalog-query auth-ctx (assoc cm :charged-ech (:charged-ech run-res)))))]
                      (if (and (map? cres) (false? (:ok? cres)))
                        (fail-with-diag cres :voucher-commit-failed)
                        (let [max-res (long (max 1 (or (:max-datalog-results config) (if paid? 4096 256))))
                              cap-rows (fn [rows]
                                         (let [trunc? (> (count rows) max-res)
                                               capped (if trunc? (subvec rows 0 max-res) rows)]
                                           {:rows capped :count (count capped) :total-count (count rows) :truncated? trunc?}))]
                          (if map-q?
                            (let [d0 (:data run-res)
                                  {:keys [rows] :as cr} (cap-rows (vec (or (:results d0) (:tuples d0) [])))
                                  d1 (cond-> (merge (assoc-in d0 [:basis :subnet-id] srv-sub)
                                                    (select-keys cr [:count :total-count :truncated?]))
                                       (contains? d0 :results) (assoc :results rows)
                                       (contains? d0 :tuples) (assoc :tuples rows))]
                              (finish-gw! {:ok? true :data d1}))
                            (let [qres (if (fn? dl-query-fn)
                                         (dl-query-fn (:db ri) q paid?)
                                         (try
                                           (dq/q (:db ri) q {:allow-partial? true
                                                             :allow-full-scan? paid?
                                                             :now-ms-fn now-fn
                                                             :timeout-ms (long (or (get-in config [:datalog-limits :max-eval-ms]) 5000))})
                                           (catch #?(:clj Exception :cljs :default) _
                                             {:ok? false :error :invalid-datalog-query})))]
                              (if (:ok? qres)
                                (let [{:keys [rows] :as cr} (cap-rows (vec (:results qres)))]
                                  (finish-gw! {:ok? true
                                               :data (merge (select-keys cr [:count :total-count :truncated?])
                                                            {:results rows
                                                             :basis (assoc (or (:basis qres) {}) :subnet-id srv-sub)
                                                             :fuel-used (:fuel-used run-res)
                                                             :scanned (:scanned run-res)})}))
                                (finish-gw! {:ok? false :error (or (:error qres) :datalog-query-failed)}))))))))))))

          :capability-invoke
          (fn [p]
            (if (fn? capability-invoke-fn)
              (capability-invoke-fn p subnet-st sid-default)
              {:ok? false :error :capability-invoke-not-configured}))})]
    (merge (cond-> {:paid-reads-enabled? paid-reads?
                    :require-verified-sender? paid-reads?
                    :defer-voucher-commit-ops #{:datalog-query :blob-get-chunk}
                    :gateway-paid-ops (when has-gw? #{:datalog-query})
                    :current-epoch cur-ep
                    :trusted-dac-anchors trusted-anchors
                    :revoked-dacs revoked-dacs
                    :revoked-ids revoked-dacs
                    :voucher-ledger-read-fn read-v
                    :voucher-charge-fn (or (when (fn? voucher-step-fn) voucher-step-fn)
                                           (when unified-pl?
                                             (fn [rf]
                                               (payment-ledger-step-fn
                                                (fn [l]
                                                  (let [l0 (or l (init-payment-ledger))
                                                        [v' r] (rf (ensure-voucher-st (:voucher l0)))]
                                                    [(assoc l0 :voucher v') r]))))))
                    :handlers handlers}
             (map? rot-reg) (assoc :rotation-registry rot-reg))
           extra-ctx)))
