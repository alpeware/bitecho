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
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.schema :as schema]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.string :as str]
            [datalog.query :as dq]))

;; =============================================================================
;; 1. Pure Cross-Stack Spend/Reserve Ledger (`voucher-atom` <-> `gw-atom`)
;; =============================================================================

(defn- diag-fx
  ([code detail] (diag-fx code :error detail))
  ([code severity detail]
   (merge {:fx/type :fx/diagnose
           :effect :diagnose
           :type :diagnose
           :reason code
           :code code
           :severity severity}
          detail)))

(defn active-storage-reserved
  "Returns total ECH currently reserved in-flight by `:enforce` storage RPC writes on `dac-id`."
  [voucher-st dac-id]
  (if-not (and (map? voucher-st) (string? dac-id))
    0
    (reduce-kv (fn [acc _ entry]
                 (if (= dac-id (:dac-id entry))
                   (+ acc (long (or (:charge-amount entry) 0)))
                   acc))
               0
               (:active-storage-reserves voucher-st))))

(defn active-gw-reserved
  "Returns total ECH currently reserved in-flight by `service-gateway` on `dac-id`."
  [gw-st dac-id]
  (if-not (and (map? gw-st) (string? dac-id))
    0
    (reduce-kv (fn [acc _ lease]
                 (if (= dac-id (:channel-id lease))
                   (+ acc (long (or (:reserved-ech lease) 0)))
                   acc))
               0
               (:active-reserves gw-st))))

(defn effective-cross-stack-used
  "Exact algebraic spend+reserve total across storage (`voucher-st`) and gateway (`gw-st`)
   for `dac-id` with on-chain `core-spent`:
   `st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved`."
  ([voucher-st gw-st dac-id]
   (effective-cross-stack-used voucher-st gw-st dac-id 0))
  ([voucher-st gw-st dac-id core-spent]
   (if-not (string? dac-id)
     0
     (let [st-spent (long (or (get-in voucher-st [:spent dac-id]) 0))
           st-res (active-storage-reserved voucher-st dac-id)
           gw-spent (long (or (get-in gw-st [:channel-hwm dac-id :spent]) 0))
           gw-res (active-gw-reserved gw-st dac-id)
           base-core (if (schema/nat-int-val? core-spent) (long core-spent) 0)]
       (+ st-spent st-res (max base-core gw-spent) gw-res)))))

(defn- effective-cross-stack-seq-hwm
  [voucher-st gw-st dac-id]
  (let [v-hwm (long (or (get-in voucher-st [:seen-seq-hwm dac-id]) 0))
        g-hwm (long (or (get-in gw-st [:channel-hwm dac-id :seq]) 0))]
    (max v-hwm g-hwm)))

(defn- storage-seq-in-flight?
  [voucher-st dac-id vseq]
  (boolean
   (and (some? vseq)
        (some (fn [[_ e]]
                (and (= dac-id (:dac-id e))
                     (some? (:seq e))
                     (= (long (:seq e)) (long vseq))))
              (:active-storage-reserves voucher-st)))))

(defn- gw-seq-in-flight?
  [gw-st dac-id vseq]
  (boolean
   (and (some? vseq)
        (some (fn [[_ l]]
                (and (= dac-id (:channel-id l))
                     (some? (:seq l))
                     (= (long (:seq l)) (long vseq))))
              (:active-reserves gw-st)))))

(defn- storage-nonce-in-flight?
  [voucher-st dac-id nonce]
  (boolean
   (and (string? nonce) (not (str/blank? nonce))
        (some (fn [[_ e]]
                (and (= dac-id (:dac-id e))
                     (= nonce (:nonce e))))
              (:active-storage-reserves voucher-st)))))

(defn cross-stack-seq-fresh?
  "Returns true iff `vseq` is strictly above `voucher-st`'s `:seen-seq-hwm` and not held
   by any in-flight storage reserve for `dac-id`."
  [voucher-st dac-id vseq]
  (if-not (and (string? dac-id) (schema/pos-int-val? vseq))
    false
    (let [s (long vseq)
          v-hwm (long (or (get-in voucher-st [:seen-seq-hwm dac-id]) 0))]
      (and (> s v-hwm)
           (not (storage-seq-in-flight? voucher-st dac-id s))))))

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

(defn- extract-voucher-dac-id
  [voucher]
  (when (map? voucher)
    (let [sd (or (:spend-dac voucher) (get voucher "spend_dac") voucher)
          raw (when (map? sd) (or (:dac-id sd) (get sd "dac_id") (:id sd) (get sd "id")))]
      (when (and (some? raw) (not (str/blank? (str raw))))
        (str/trim (str raw))))))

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
        v-view (cond-> (or voucher-st (transport-rpc/init-voucher-ledger-state))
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
        (if (or (storage-seq-in-flight? voucher-st dac-id vseq)
                (gw-seq-in-flight? gw-st dac-id vseq)
                (storage-nonce-in-flight? voucher-st dac-id nonce))
          {:ok? false :present? true :balance 0 :reason :voucher-replay :dac-id dac-id}
          vchk)))))

(defn reserve-storage-voucher
  "Atomically verifies and reserves `:charge-amount` ECH on `voucher-st` BEFORE an `:enforce`
   storage write mutates durable storage (`Bug #9b`), enforcing cross-stack spend conservation
   with `gw-st` (`Bug #9a`). Returns `[voucher-st' result]`."
  [voucher-st gw-st {:keys [op voucher req-id charge-amount core-spent verified-sender require-verified-sender?]} opts]
  (let [st (or voucher-st (transport-rpc/init-voucher-ledger-state))
        amt (if (schema/nat-int-val? charge-amount) (long charge-amount) -1)]
    (if (neg? amt)
      [st {:ok? false :error :invalid-charge-amount
           :diagnose (diag-fx :invalid-charge-amount {:op op :charge-amount charge-amount})}]
      (let [vchk (verify-cross-stack-voucher-balance
                  voucher st gw-st
                  (assoc opts
                         :op op
                         :req-id req-id
                         :core-spent (or core-spent 0)
                         :verified-sender verified-sender
                         :require-verified-sender? require-verified-sender?))]
        (cond
          (not (:ok? vchk))
          [st {:ok? false
               :error (or (:reason vchk) :invalid-voucher)
               :diagnose (diag-fx (or (:reason vchk) :invalid-voucher) {:op op :dac-id (:dac-id vchk)})}]

          (< (long (:balance vchk)) amt)
          [st {:ok? false
               :error :storage-voucher-insufficient
               :remaining (long (:balance vchk))
               :required amt
               :diagnose (diag-fx :storage-voucher-insufficient {:op op :dac-id (:dac-id vchk) :required amt :remaining (:balance vchk)})}]

          :else
          (let [dac-id (:dac-id vchk)
                vseq (extract-voucher-seq voucher)
                nonce (str (or (when (map? voucher) (or (:nonce voucher) (get voucher "nonce"))) req-id ""))
                next-rseq (inc (long (or (:reserve-seq st) 0)))
                rid (str "st-res-" next-rseq)
                entry {:reserve-id rid
                       :dac-id dac-id
                       :op op
                       :req-id req-id
                       :voucher voucher
                       :charge-amount amt
                       :seq vseq
                       :nonce nonce}
                st' (-> st
                        (assoc :reserve-seq next-rseq)
                        (assoc-in [:active-storage-reserves rid] entry))]
            [st' {:ok? true
                  :reserve-id rid
                  :dac-id dac-id
                  :charge-amount amt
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
  (let [st (or voucher-st (transport-rpc/init-voucher-ledger-state))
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
  (let [st (or voucher-st (transport-rpc/init-voucher-ledger-state))]
    (if (contains? (:active-storage-reserves st) reserve-id)
      [(update st :active-storage-reserves dissoc reserve-id)
       {:ok? true :released? true :reserve-id reserve-id}]
      [st {:ok? false :error :unknown-storage-reserve}])))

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

(defn- default-bytes-len
  [bs]
  (fressian/count-bytes bs))

(defn- resolve-channel-pre-spent
  [subnet-st dac-id]
  (when (and (map? subnet-st) (string? dac-id))
    (let [s-map (or (:spend-dacs subnet-st) (get-in subnet-st [:data :spend-dacs]))
          f-map (or (:faucet-spend-dacs subnet-st) (get-in subnet-st [:data :faucet-spend-dacs]))
          entry (or (when (map? s-map) (get s-map dac-id))
                    (when (map? f-map) (get f-map dac-id))
                    (cell-shadow/resolve-voucher-channel subnet-st dac-id))]
      (long (or (:spent entry) 0)))))

(defn- run-storage-write-with-enforce-reserve
  "Executes `:blob-put`, `:blob-put-chunk`, or `:pointer-put` with Bug #9b atomic
   reserve-before-write in `:enforce` mode and Bug #9a cross-stack ledger accounting.
   Uses `cross-stack-lock-fn` to eliminate multi-threaded JVM TOCTOU (`Prism M1`) and
   guarantees reservation release if `write-fn` throws (`Vector H2` / `Prism L2`)."
  [{:keys [op auth-ctx mev meter-policy meter-step-fn voucher-step-fn gw-read-fn
           cross-stack-lock-fn voucher-opts core-spent write-fn on-success-fn on-failure-fn]}]
  (let [with-lock (or cross-stack-lock-fn (fn [f] (f)))
        mres (meter-step-fn #(transport-rpc/reduce-storage-rpc-metering % mev (assoc meter-policy :commit? false)))]
    (if-not (:ok? mres)
      (cond-> {:ok? false :error (or (:error mres) :storage-voucher-insufficient)}
        (:diagnose mres) (assoc :diagnose (:diagnose mres)))
      (let [enforce? (= :enforce (:metering-mode meter-policy))
            charged (long (or (:charged-ech mres) 0))
            need-reserve? (and enforce? (:voucher-verified? mres) (pos? charged) (map? (:voucher auth-ctx)))
            res-res (when need-reserve?
                      (with-lock
                        #(voucher-step-fn
                          (fn [vst]
                            (reserve-storage-voucher
                             vst
                             (when (fn? gw-read-fn) (gw-read-fn))
                             {:op op
                              :voucher (:voucher auth-ctx)
                              :req-id (:req-id auth-ctx)
                              :charge-amount charged
                              :core-spent core-spent
                              :verified-sender (:sender auth-ctx)
                              :require-verified-sender? (:require-verified-sender? voucher-opts)}
                             voucher-opts)))))]
        (if (and need-reserve? (not (:ok? res-res)))
          (cond-> {:ok? false :error (or (:error res-res) :storage-voucher-insufficient)}
            (:diagnose res-res) (assoc :diagnose (:diagnose res-res)))
          (let [wres (try
                       (write-fn)
                       (catch #?(:clj Throwable :cljs :default) e
                         (when need-reserve?
                           (with-lock
                             #(voucher-step-fn (fn [vst] (release-storage-voucher vst (:reserve-id res-res))))))
                         (throw e)))]
            (if (or (:ok? wres) (:applied? wres))
              (let [_ (meter-step-fn #(transport-rpc/reduce-storage-rpc-metering % mev (assoc meter-policy :commit? true)))
                    cres (when need-reserve?
                           (with-lock
                             #(voucher-step-fn
                               (fn [vst]
                                 (commit-storage-voucher vst (:reserve-id res-res) voucher-opts)))))]
                (if (and (map? cres) (false? (:ok? cres)))
                  (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                    (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                  (on-success-fn wres)))
              (do
                (when need-reserve?
                  (with-lock
                    #(voucher-step-fn (fn [vst] (release-storage-voucher vst (:reserve-id res-res))))))
                (on-failure-fn wres)))))))))

;; =============================================================================
;; 3. Unified `build-server-rpc-ctx` (Shared by JVM `shell/http.clj` & Node `full_node_main.cljs`)
;; =============================================================================

(defn build-server-rpc-ctx
  "Builds the canonical server RPC handler context shared across JVM (`shell/http.clj`)
   and Node.js (`full_node_main.cljs`). Designed to be constructed per-request so `subnet-st`
   and `cur-ep` reflect fresh state (do not cache across epochs). All side effects are injected
   as thin shell adapters (`:subnet-read-fn`, `:submit-event-fn`, `:resolve-cid-blob-fn`,
   `:meter-step-fn`, `:voucher-step-fn`, `:gw-step-fn`, `:cross-stack-lock-fn`, `:relay-step-fn`,
   `:dl-run-fn`, etc.)."
  [{:keys [runtime-name config subnet-read-fn rotation-registry-fn current-epoch-fn now-ms-fn
           meter-step-fn meter-read-fn voucher-step-fn voucher-read-fn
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
        subnet-st (when (fn? subnet-read-fn) (subnet-read-fn))
        rot-reg (or (when (fn? rotation-registry-fn) (rotation-registry-fn))
                    (when (map? subnet-st) (:rotation-registry subnet-st)))
        cur-ep (long (or (when (fn? current-epoch-fn) (current-epoch-fn))
                         (:epoch subnet-st)
                         0))
        sid-default (or (get-in subnet-st [:policy :subnet/id]) (:subnet-id subnet-st) "global")
        trusted-anchors (transport-rpc/resolve-trusted-dac-anchors config subnet-st)
        revoked-dacs (set (or (:revoked-dacs config)
                              (get-in subnet-st [:data :revoked-dacs])
                              (:revoked-dacs subnet-st)
                              []))
        paid-reads? (boolean (:paid-reads-enabled? config))
        meter-policy (transport-rpc/resolve-storage-metering-policy config)
        v-opts (cond-> {:current-epoch cur-ep
                        :trusted-dac-anchors trusted-anchors
                        :revoked-dacs revoked-dacs
                        :require-verified-sender? paid-reads?}
                 (map? rot-reg) (assoc :rotation-registry rot-reg))
        read-v (fn [] (or (when (fn? voucher-read-fn) (voucher-read-fn))
                          (transport-rpc/init-voucher-ledger-state)))
        read-g (fn [] (when (fn? gw-read-fn) (gw-read-fn)))
        read-m (fn [] (or (when (fn? meter-read-fn) (meter-read-fn))
                          (transport-rpc/init-storage-metering-state)))
        now-fn (or now-ms-fn (fn [] 0))
        check-voucher (fn [op auth-ctx]
                        (let [v (:voucher auth-ctx)
                              dac-id (extract-voucher-dac-id v)
                              core-sp (or (resolve-channel-pre-spent subnet-st dac-id) 0)]
                          (verify-cross-stack-voucher-balance
                           v (read-v) (read-g)
                           (assoc v-opts
                                  :op op
                                  :req-id (:req-id auth-ctx)
                                  :core-spent core-sp
                                  :verified-sender (:sender auth-ctx)))))
        ;; Vector H1 / Prism L1: route read voucher charges atomically through reserve -> commit
        ;; under cross-stack lock so reads enforce exact cross-stack spend & seq conservation too!
        commit-voucher-direct! (fn [op auth-ctx mres]
                                 (when (and (= :enforce (:metering-mode meter-policy))
                                            (:voucher-verified? mres)
                                            (pos? (long (or (:charged-ech mres) 0)))
                                            (map? (:voucher auth-ctx))
                                            (fn? voucher-step-fn))
                                   (let [v (:voucher auth-ctx)
                                         dac-id (extract-voucher-dac-id v)
                                         core-sp (or (resolve-channel-pre-spent subnet-st dac-id) 0)
                                         charged (long (:charged-ech mres))
                                         r (with-lock
                                             #(voucher-step-fn
                                               (fn [vst]
                                                 (let [[vst1 res1]
                                                       (reserve-storage-voucher
                                                        vst (read-g)
                                                        {:op op
                                                         :voucher v
                                                         :req-id (:req-id auth-ctx)
                                                         :charge-amount charged
                                                         :core-spent core-sp
                                                         :verified-sender (:sender auth-ctx)
                                                         :require-verified-sender? paid-reads?}
                                                        v-opts)]
                                                   (if-not (:ok? res1)
                                                     [vst1 res1]
                                                     (commit-storage-voucher vst1 (:reserve-id res1) v-opts))))))]
                                     (if (and (map? r) (not (:ok? r)))
                                       (assoc r :diagnose (or (:diagnose r)
                                                              (diag-fx :voucher-commit-failed {:op op :error (:error r)})))
                                       r))))
        has-gw? (and (fn? gw-step-fn) (fn? gw-read-fn) (some? (read-g)))
        handlers
        {:relay-send
         (fn [p]
           (if-not (fn? relay-step-fn)
             {:ok? false :error :relay-unavailable}
             (relay-step-fn :relay-send p (now-fn))))

         :relay-poll
         (fn [p]
           (if-not (fn? relay-step-fn)
             {:ok? false :error :relay-unavailable}
             (relay-step-fn :relay-poll p (now-fn))))

         :relay-ack
         (fn [p]
           (if-not (fn? relay-step-fn)
             {:ok? false :error :relay-unavailable}
             (relay-step-fn :relay-ack p (now-fn))))

         :chain-state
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
                             (string? (or (:bytes-hex p) (:bytes_hex p)))
                             (basalt/hex->bytes (or (:bytes-hex p) (:bytes_hex p)))
                             (string? (:text p)) (utf8-bytes (:text p))
                             :else nil)
                 verified-sender (:sender auth-ctx)]
             (cond
               (not raw-bytes)
               {:ok? false :error :missing-blob-bytes}

               (not (fn? submit-event-fn))
               {:ok? false :error :subnet-runtime-unavailable}

               (or (not (string? verified-sender)) (str/blank? verified-sender))
               {:ok? false :error :rpc-unverified-sender}

               :else
               (let [cid (basalt/bytes->hex (crypto/sha256 raw-bytes))
                     sz (default-bytes-len raw-bytes)
                     mt (or (:media-type p) (:media_type p) "application/octet-stream")
                     vchk (check-voucher :blob-put auth-ctx)
                     dac-id (:dac-id vchk)
                     mev {:op :blob-put
                          :sender verified-sender
                          :cid cid
                          :bytes-count sz
                          :subnet (or (:subnet p) sid-default)
                          :voucher-balance (:balance vchk)
                          :voucher-present? (:present? vchk)
                          :voucher-verified? (:ok? vchk)}]
                 (run-storage-write-with-enforce-reserve
                  {:op :blob-put
                   :auth-ctx auth-ctx
                   :mev mev
                   :meter-policy meter-policy
                   :meter-step-fn meter-step-fn
                   :voucher-step-fn voucher-step-fn
                   :gw-read-fn gw-read-fn
                   :cross-stack-lock-fn with-lock
                   :voucher-opts v-opts
                   :core-spent (or (resolve-channel-pre-spent subnet-st dac-id) 0)
                   :write-fn #(submit-event-fn
                               (cond-> {:type :publish-blob
                                        :sender verified-sender
                                        :blob {:blob/cid cid :blob/bytes raw-bytes :blob/media-type mt}
                                        :now-ms (now-fn)}
                                 (map? rot-reg) (assoc :rotation-registry rot-reg)))
                   :on-success-fn (fn [wres]
                                    (if (fn? blob-put-success-fn)
                                      (blob-put-success-fn cid sz wres)
                                      {:ok? true :data {:cid cid :size_bytes sz}}))
                   :on-failure-fn (fn [wres]
                                    {:ok? false :error (or (:error wres) :blob-put-failed)})})))))

         :blob-put-chunk
         (fn [p auth-ctx]
           (let [raw-bytes (:bytes p)
                 cid (when (string? (:cid p)) (str/lower-case (:cid p)))
                 verified-sender (:sender auth-ctx)]
             (cond
               (not (and (fressian/bytes? raw-bytes) cid))
               {:ok? false :error :invalid-chunk-bytes}

               (not (fn? submit-event-fn))
               {:ok? false :error :subnet-runtime-unavailable}

               (or (not (string? verified-sender)) (str/blank? verified-sender))
               {:ok? false :error :rpc-unverified-sender}

               :else
               (let [sz (default-bytes-len raw-bytes)
                     mt (or (:media-type p) (:media_type p) "application/octet-stream")
                     vchk (check-voucher :blob-put-chunk auth-ctx)
                     dac-id (:dac-id vchk)
                     mev {:op :blob-put-chunk
                          :sender verified-sender
                          :cid cid
                          :bytes-count sz
                          :subnet (or (:subnet p) sid-default)
                          :voucher-balance (:balance vchk)
                          :voucher-present? (:present? vchk)
                          :voucher-verified? (:ok? vchk)}]
                 (run-storage-write-with-enforce-reserve
                  {:op :blob-put-chunk
                   :auth-ctx auth-ctx
                   :mev mev
                   :meter-policy meter-policy
                   :meter-step-fn meter-step-fn
                   :voucher-step-fn voucher-step-fn
                   :gw-read-fn gw-read-fn
                   :cross-stack-lock-fn with-lock
                   :voucher-opts v-opts
                   :core-spent (or (resolve-channel-pre-spent subnet-st dac-id) 0)
                   :write-fn #(submit-event-fn
                               (cond-> {:type :publish-blob
                                        :sender verified-sender
                                        :blob {:blob/cid cid :blob/bytes raw-bytes :blob/media-type mt}
                                        :now-ms (now-fn)}
                                 (map? rot-reg) (assoc :rotation-registry rot-reg)))
                   :on-success-fn (fn [_]
                                    {:ok? true :data {:cid cid :stored? true :bytes_received sz}})
                   :on-failure-fn (fn [wres]
                                    {:ok? false :error (or (:error wres) :blob-put-failed)})})))))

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
                   (let [total (default-bytes-len raw-bytes)
                         start (min total (max 0 offset))
                         end (min total (+ start (min (max 0 length) transport-rpc/max-blob-chunk-bytes)))
                         slice (default-slice-bytes raw-bytes start end)
                         slice-len (default-bytes-len slice)
                         pub-cids (or (when (fn? public-blob-cids-fn) (public-blob-cids-fn subnet-st meter-policy))
                                      (:public-blob-cids config)
                                      (:public-blob-cids meter-policy)
                                      #{})
                         vchk (check-voucher :blob-get-chunk auth-ctx)
                         mres (meter-step-fn
                               #(transport-rpc/reduce-storage-rpc-metering
                                 %
                                 {:op :blob-get-chunk
                                  :sender (or (:sender auth-ctx) "anon")
                                  :cid cid
                                  :bytes-count slice-len
                                  :subnet (or (:subnet p) sid-default)
                                  :public-web-allowlisted? (contains? (set pub-cids) (str/lower-case (str cid)))
                                  :voucher-balance (:balance vchk)
                                  :voucher-present? (:present? vchk)
                                  :voucher-verified? (:ok? vchk)}
                                 meter-policy))]
                     (if-not (:ok? mres)
                       (cond-> {:ok? false :error (or (:error mres) :storage-voucher-insufficient)}
                         (:diagnose mres) (assoc :diagnose (:diagnose mres)))
                       (let [cres (commit-voucher-direct! :blob-get-chunk auth-ctx mres)]
                         (if (and (map? cres) (false? (:ok? cres)))
                           (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                             (:diagnose cres) (assoc :diagnose (:diagnose cres)))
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
                         mev {:op :pointer-put
                              :sender verified-sender
                              :cid (str (or (:pointer/subnet ptr) sid "") "/" (or (:path p) (:pointer/path ptr) "") "@" (or (:pointer/seq ptr) 0))
                              :bytes-count 0
                              :subnet (or (:pointer/subnet ptr) sid)
                              :voucher-balance (:balance vchk)
                              :voucher-present? (:present? vchk)
                              :voucher-verified? (:ok? vchk)}]
                     (run-storage-write-with-enforce-reserve
                      {:op :pointer-put
                       :auth-ctx auth-ctx
                       :mev mev
                       :meter-policy meter-policy
                       :meter-step-fn meter-step-fn
                       :voucher-step-fn voucher-step-fn
                       :gw-read-fn gw-read-fn
                       :cross-stack-lock-fn with-lock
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
                 cur-ep-gw (max cur-ep (long (or (:epoch subnet-st) (:finalized-epoch subnet-st) 0)))
                 gw-adm (when (and gw-payment has-gw?)
                          (let [norm-pm (service-gw/normalize-wire-payment gw-payment)
                                ch-id (or (:dac-id norm-pm) (:channel-id auth-ctx))
                                ar (with-lock
                                     #(let [cur-gw (read-g)
                                            cur-v (read-v)
                                            svc-mode (get-in cur-gw [:services service-gw/native-datalog-service-id :settlement-mode])
                                            raw-meta (service-gw/resolve-local-channel-meta
                                                      subnet-st ch-id cur-ep-gw
                                                      (cond-> {:sender (:sender auth-ctx)
                                                               :settlement-mode svc-mode
                                                               :require-explicit-holder? true}
                                                        (map? rot-reg) (assoc :rotation-registry rot-reg)))
                                            ;; Bug #9a: adjust channel-raw-cap by storage spent+reserved + check cross-stack seq HWM!
                                            ch-meta (cross-stack-gateway-channel-meta cur-v raw-meta)
                                            pay-seq (get-in norm-pm [:caller-auth :seq])
                                            seq-replay? (and (string? ch-id)
                                                             (schema/pos-int-val? pay-seq)
                                                             (not (cross-stack-seq-fresh? cur-v ch-id pay-seq)))]
                                        (if seq-replay?
                                          {:ok? false
                                           :error :rpc-voucher-replay
                                           :diagnose (diag-fx :rpc-voucher-replay {:channel-id ch-id :seq pay-seq})}
                                          (let [prior-gw (long (or (get-in cur-gw [:channel-hwm ch-id :spent]) 0))
                                                gw-res (active-gw-reserved cur-gw ch-id)
                                                rem-bal (max 0 (- (- (long (or (:channel-raw-cap ch-meta) (:channel-cap ch-meta) 0))
                                                                     (max (long (or (:channel-spent ch-meta) 0)) prior-gw))
                                                                  gw-res))]
                                            (gw-step-fn
                                             (fn [g]
                                               (let [r (service-gw/admit-native-datalog-gateway-request
                                                        g (cond-> {:sender (:sender auth-ctx)
                                                                   :req-id (or (:req-id auth-ctx) (str "dl-" now-ms))
                                                                   :payload (dissoc p :payment "payment")
                                                                   :current-epoch cur-ep-gw
                                                                   :now-ms now-ms
                                                                   :channel-id ch-id
                                                                   :channel-cap (:channel-cap ch-meta)
                                                                   :channel-expiry-epoch (:channel-expiry-epoch ch-meta)
                                                                   :faucet-dac? (:faucet-dac? ch-meta)
                                                                   :payment norm-pm
                                                                   :require-pqc-identity? (boolean (:require-pqc-identity? config))}
                                                            (map? rot-reg) (assoc :rotation-registry rot-reg)
                                                            (some? (:channel-raw-cap ch-meta))
                                                            (assoc :channel-raw-cap (:channel-raw-cap ch-meta)
                                                                   :channel-spent (long (or (:channel-spent ch-meta) 0)))))]
                                                 [(:gateway r) (assoc r :channel-meta ch-meta :remaining-balance rem-bal)])))))))]
                            ;; Vector M2: fail closed & release reserve if reserve WAL persistence returns {:ok? false}!
                            (if (and (fn? gw-wal-fn) (seq (:effects ar)))
                              (let [wr (gw-wal-fn (:effects ar))]
                                (if (and (map? wr) (false? (:ok? wr)))
                                  (do
                                    (when (:lease-id ar)
                                      (with-lock
                                        #(gw-step-fn
                                          (fn [g]
                                            (let [rel (service-gw/complete-native-datalog-gateway-request
                                                       g {:lease-id (:lease-id ar)
                                                          :generation (:generation ar)
                                                          :ok? false
                                                          :error :rpc-wal-write-failed
                                                          :now-ms now-ms
                                                          :current-epoch cur-ep-gw})]
                                              [(:gateway rel) rel])))))
                                    {:ok? false
                                     :error :rpc-wal-write-failed
                                     :diagnose (diag-fx :rpc-wal-write-failed {:phase :reserve :lease-id (:lease-id ar) :detail (:error wr)})})
                                  ar))
                              ar)))
                 gw-paid? (boolean (and gw-adm (:ok? gw-adm) (not (:cached? gw-adm))))
                 vchk (if gw-adm
                        {:ok? gw-paid? :present? gw-paid? :balance (long (or (:remaining-balance gw-adm) 0))}
                        (check-voucher :datalog-query auth-ctx))
                 paid? (boolean (and (:ok? vchk) (:present? vchk) (pos? (long (or (:balance vchk) 0)))))
                 finish-gw! (fn [out-res]
                              (if-not (and gw-paid? (:lease-id gw-adm))
                                out-res
                                (let [comp-now-ms (let [rc (:complete-now-ms auth-ctx)
                                                        rn (:now-ms auth-ctx)]
                                                    (cond
                                                      (schema/safe-long-int? rc) (long rc)
                                                      (schema/safe-long-int? rn) (long rn)
                                                      :else (long (now-fn))))
                                      cr (with-lock
                                           #(gw-step-fn
                                             (fn [g]
                                               (let [r (service-gw/complete-native-datalog-gateway-request
                                                        g (cond-> {:lease-id (:lease-id gw-adm)
                                                                   :generation (:generation gw-adm)
                                                                   :ok? (true? (:ok? out-res))
                                                                   :result (:data out-res)
                                                                   :error (:error out-res)
                                                                   :fuel-used (long (or (get-in out-res [:data :fuel-used]) 0))
                                                                   :now-ms comp-now-ms
                                                                   :current-epoch cur-ep-gw
                                                                   :claim-deadline-epoch (max cur-ep-gw
                                                                                              (dec (long (or (get-in gw-adm [:channel-meta :channel-expiry-epoch])
                                                                                                             (+ cur-ep-gw 100)))))}
                                                            (fn? gw-sign-fn) (assoc :provider-sign-fn gw-sign-fn)))]
                                                 [(:gateway r) r]))))
                                      wal-res (when (and (fn? gw-wal-fn) (seq (:effects cr)))
                                                (gw-wal-fn (:effects cr)))
                                      wal-failed? (and (map? wal-res) (false? (:ok? wal-res)))]
                                  (if (:ok? out-res)
                                    (cond
                                      wal-failed?
                                      {:ok? false
                                       :error :rpc-wal-write-failed
                                       :diagnose (diag-fx :rpc-wal-write-failed {:phase :commit :lease-id (:lease-id gw-adm) :detail (:error wal-res)})}

                                      (:ok? cr)
                                      (assoc out-res :settlement-receipt (:settlement-receipt cr))

                                      :else
                                      (cond-> {:ok? false :error (or (:error cr) :rpc-settlement-failed)}
                                        (:diagnose cr) (assoc :diagnose (:diagnose cr))))
                                    out-res))))
                 trusted-ip (or (:trusted-socket-addr auth-ctx) trusted-socket-addr-default)
                 hmac-salt (when (fn? hmac-salt-fn) (hmac-salt-fn))]
             (cond
               (and gw-adm (:cached? gw-adm))
               {:ok? true :data (:result gw-adm) :settlement-receipt (:settlement-receipt gw-adm)}

               (and gw-adm (not (:ok? gw-adm)))
               (cond-> {:ok? false :error (or (:error gw-adm) :rpc-payment-rejected)}
                 (:diagnose gw-adm) (assoc :diagnose (:diagnose gw-adm)))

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
                              (vec (or (:mode-b-datoms config)
                                       (:mode-b-datoms subnet-st)
                                       (get-in subnet-st [:data :mode-b-datoms])
                                       []))
                              (read-index/db->mode-b-datoms (:db ri) (when-not paid? 512)))
                     scan-q (if map-q? q {:where []})
                     proofs-by-cid (or (:mode-b-proofs-by-cid config)
                                       (:mode-b-proofs-by-cid subnet-st)
                                       (get-in subnet-st [:data :mode-b-proofs-by-cid])
                                       {})
                     qc (or (:chain-state-qc config)
                            (:chain-state-qc subnet-st)
                            (get-in subnet-st [:data :chain-state-qc]))
                     srv-sub (or (:subnet-id config) sid-default "global")
                     basis (assoc (or (:mode-b-basis config)
                                      (:mode-b-basis subnet-st)
                                      {:epoch cur-ep})
                                  :subnet-id srv-sub)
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
                                (let [mev {:op :datalog-query
                                           :sender (or (:sender auth-ctx) "anon")
                                           :cid (str "datalog:" (or (:req-id auth-ctx) now-ms))
                                           :bytes-count (long (or (:fuel-used run-res) 0))
                                           :charge-ech (:charged-ech run-res)
                                           :subnet (:subnet-id basis)
                                           :voucher-balance (:balance vchk)
                                           :voucher-present? (:present? vchk)
                                           :voucher-verified? (:ok? vchk)}
                                      cm (meter-step-fn #(transport-rpc/reduce-storage-rpc-metering % mev (assoc meter-policy :commit? true)))]
                                  (commit-voucher-direct! :datalog-query auth-ctx (assoc cm :charged-ech (:charged-ech run-res)))))]
                     (if (and (map? cres) (false? (:ok? cres)))
                       (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                         (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                       (let [max-res (long (max 1 (or (:max-datalog-results config) (if paid? 4096 256))))]
                         (if map-q?
                           (let [d0 (:data run-res)
                                 rows (vec (or (:results d0) (:tuples d0) []))
                                 trunc? (> (count rows) max-res)
                                 capped (if trunc? (subvec rows 0 max-res) rows)
                                 d1 (cond-> (-> d0
                                                (assoc-in [:basis :subnet-id] srv-sub)
                                                (assoc :count (count capped)
                                                       :total-count (count rows)
                                                       :truncated? trunc?))
                                      (contains? d0 :results) (assoc :results capped)
                                      (contains? d0 :tuples) (assoc :tuples capped))]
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
                               (let [all-rows (vec (:results qres))
                                     trunc? (> (count all-rows) max-res)
                                     rows (if trunc? (subvec all-rows 0 max-res) all-rows)
                                     out-basis (assoc (or (:basis qres) {}) :subnet-id srv-sub)]
                                 (finish-gw! {:ok? true
                                              :data {:results rows
                                                     :count (count rows)
                                                     :total-count (count all-rows)
                                                     :truncated? trunc?
                                                     :basis out-basis
                                                     :fuel-used (:fuel-used run-res)
                                                     :scanned (:scanned run-res)}}))
                               (finish-gw! {:ok? false :error (or (:error qres) :datalog-query-failed)}))))))))))))

         :capability-invoke
         (fn [p]
           (if (fn? capability-invoke-fn)
             (capability-invoke-fn p subnet-st sid-default)
             {:ok? false :error :capability-invoke-not-configured}))}]
    (merge (cond-> {:paid-reads-enabled? paid-reads?
                    :require-verified-sender? paid-reads?
                    :defer-voucher-commit-ops #{:datalog-query :blob-get-chunk}
                    :gateway-paid-ops (when has-gw? #{:datalog-query})
                    :current-epoch cur-ep
                    :trusted-dac-anchors trusted-anchors
                    :revoked-dacs revoked-dacs
                    :voucher-ledger-read-fn read-v
                    :voucher-charge-fn (when (fn? voucher-step-fn) voucher-step-fn)
                    :handlers handlers}
             (map? rot-reg) (assoc :rotation-registry rot-reg))
           extra-ctx)))
