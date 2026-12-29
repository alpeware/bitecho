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
            [clojure.string :as str]
            [datalog.query :as dq]))

;; =============================================================================
;; 1. Unified Single-Authority Payment Ledger (`bitecho.rpc.pipeline` only)
;; =============================================================================

(defn- diag-fx
  [code detail]
  (merge {:fx/type :fx/diagnose :reason code :code code :severity :error}
         detail))

(defn- ensure-pipeline-st
  [st]
  (if (map? st) st (pipeline/init-pipeline-state)))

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

(defn init-payment-ledger
  "Initializes the single-authority unified payment/pipeline state via `rpc/pipeline`
   (sole owner of `:channel-hwm` and `:active-leases` across `:escrow`, `:burn`, and `:storage`)."
  ([] (pipeline/init-pipeline-state))
  ([_ gw-st] (ensure-pipeline-st gw-st)))

(defn payment-ledger-used
  "Exact algebraic spend+reserve total on unified `ledger`:
   `max(core_spent, hwm_spent) + active_reserved`."
  ([ledger dac-id]
   (pipeline/channel-used ledger dac-id 0))
  ([ledger dac-id core-spent]
   (pipeline/channel-used ledger dac-id core-spent)))

(defn payment-ledger-seq-hwm
  "Returns the single-authority strictly monotonic `:seq` high-water mark for `dac-id`."
  [ledger dac-id]
  (pipeline/channel-seq-hwm ledger dac-id))

(defn verify-cross-stack-voucher-balance
  "Verifies a storage RPC `:spend-dac` voucher against the single-authority `pipeline` state
   (`:channel-hwm` + `:active-leases` + `:seen-nullifiers-by-epoch`)."
  [voucher ledger-st {:keys [core-spent] :as opts}]
  (let [st (ensure-pipeline-st ledger-st)
        dac-id (extract-voucher-dac-id voucher)
        eff-used (if dac-id (pipeline/channel-used st dac-id (or core-spent 0)) 0)]
    (transport-rpc/verify-storage-rpc-voucher-balance
     voucher
     (assoc opts
            :ledger-spent eff-used
            :voucher-ledger-state st))))

(defn reserve-storage-voucher
  "Atomically verifies and reserves `:charge-amount` ECH in `pipeline`'s `:active-leases`
   BEFORE an `:enforce` storage write mutates durable storage (`Bug #9b`), sharing
   `:channel-hwm` and `:active-leases` with `:escrow`/`:burn` RPC calls (`Bug #9a`)."
  [ledger-st {:keys [op voucher req-id charge-amount core-spent verified-sender require-verified-sender? now-ms]} opts]
  (let [st (ensure-pipeline-st ledger-st)
        amt (if (schema/nat-int-val? charge-amount) (long charge-amount) -1)
        fail (fn [code detail extra]
               [st (merge {:ok? false :error code :diagnose (diag-fx code detail)} extra)])]
    (if (neg? amt)
      (fail :invalid-charge-amount {:op op :charge-amount charge-amount} nil)
      (let [vchk (verify-cross-stack-voucher-balance
                  voucher st
                  (assoc opts :op op :req-id req-id :core-spent (or core-spent 0)
                         :verified-sender verified-sender :require-verified-sender? require-verified-sender?))]
        (if-not (:ok? vchk)
          (let [c (or (:reason vchk) :invalid-voucher)]
            (fail c {:op op :dac-id (:dac-id vchk)} nil))
          (pipeline/reserve-storage-lease
           st {:channel-id (:dac-id vchk)
               :op op
               :req-id req-id
               :charge-amount amt
               :channel-cap (:cap vchk)
               :core-spent (or core-spent 0)
               :seq (extract-voucher-seq voucher)
               :nonce (str (or (when (map? voucher) (or (:nonce voucher) (get voucher "nonce"))) req-id ""))
               :expiry-epoch (:expiry-epoch vchk)
               :current-epoch (:current-epoch opts)
               :now-ms now-ms}))))))

(defn commit-storage-voucher
  "Commits an in-flight `:storage` lease into `pipeline`'s single-authority `:channel-hwm`."
  [ledger-st reserve-id opts]
  (pipeline/commit-storage-lease (ensure-pipeline-st ledger-st) reserve-id opts))

(defn release-storage-voucher
  "Releases an in-flight `:storage` lease cleanly when a storage write fails (0 leaked ECH,
   0 HWM advance, 0 nullifier burned so caller can retry)."
  [ledger-st reserve-id]
  (pipeline/release-storage-lease (ensure-pipeline-st ledger-st) reserve-id))

(defn reduce-rpc-voucher-charge
  "BIP-063 Wave 3 (P7): Pure Sans-IO Spend-DAC voucher charge delegating all `:channel-hwm`
   and nullifier writes exclusively to `bitecho.rpc.pipeline`.
   Returns `[new-ledger-state result]`."
  [ledger-state req opts]
  (let [st (ensure-pipeline-st ledger-state)
        chk (transport-rpc/evaluate-rpc-voucher-check st req (assoc opts :defer? false))]
    (if-not (:ok? chk)
      [(pipeline/record-voucher-stat st (:diag-key chk) (:pruned-buckets chk))
       (:result chk)]
      [(pipeline/record-direct-voucher-charge
        st {:channel-id (:dac-id chk)
            :charge-amount (:amt chk)
            :vseq (:vseq chk)
            :nonce (:nonce chk)
            :cur-ep (:cur-ep chk)
            :core-spent (:core-spent chk)
            :expiry-epoch (:expiry-epoch chk)
            :retention-epochs 16})
       {:ok? true :dac-id (:dac-id chk) :epoch (:cur-ep chk) :spent (:next-spent chk) :remaining (:remaining chk)}])))

(defn- fail-with-diag
  [res fallback]
  (cond-> {:ok? false :error (or (:error res) fallback)}
    (:diagnose res) (assoc :diagnose (:diagnose res))))

(defn- cfg-or-sub
  [config subnet-st k default]
  (or (get config k) (get subnet-st k) (get-in subnet-st [:data k]) default))

(defn- fx-by [fx pred] (first (filter pred fx)))
(defn- fx-type [fx t] (fx-by fx #(= t (:fx/type %))))
(defn- fx-wal [fx] (fx-by fx #(and (= :fx/persist (:fx/type %)) (= :wal-append-fsync (:op %)))))

(defn step-payment-ledger
  "Pure single-authority atomic reducer over unified `pipeline` payment state:
   `(step-payment-ledger ledger event) -> [ledger' result]`."
  [ledger {:keys [op req opts reserve-id node-role
                  subnet-st cur-ep now-ms sender req-id payload norm-pm ch-id rot-reg config
                  grant parent-chain grant-policy trusted-dac-anchors require-grant? subnet]}]
  (let [l0 (ensure-pipeline-st ledger)]
    (case op
      :reserve-storage
      (reserve-storage-voucher l0 req opts)

      :commit-storage
      (commit-storage-voucher l0 reserve-id opts)

      :release-storage
      (release-storage-voucher l0 reserve-id)

      :reserve-and-commit-storage
      (let [[l1 r1] (reserve-storage-voucher l0 req opts)]
        (if-not (:ok? r1) [l1 r1] (commit-storage-voucher l1 (:reserve-id r1) opts)))

      :admit-gateway
      (let [pgw (assoc-in l0 [:registry :role] (or node-role (get-in l0 [:registry :role]) :relay))
            sid service-gw/native-datalog-service-id
            svc (registry/lookup-service (:registry pgw) sid)
            eff-req-id (or req-id (str "dl-" now-ms))
            ch-meta (service-gw/resolve-local-channel-meta
                     subnet-st ch-id cur-ep
                     (cond-> {:sender sender :settlement-mode (:settlement-mode svc) :require-explicit-holder? true}
                       (map? rot-reg) (assoc :rotation-registry rot-reg)))
            rem-bal (max 0 (- (long (or (:channel-raw-cap ch-meta) (:channel-cap ch-meta) 0))
                              (pipeline/channel-used pgw ch-id (long (or (:channel-spent ch-meta) 0)))))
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
            lease (when lid (get-in pgw' [:active-leases lid]))]
        (cond
          (:idempotent-replay? send-fx)
          [pgw'
           {:ok? true :cached? true :result (:result send-fx) :settlement-receipt (:settlement-receipt send-fx) :effects fx}]

          (or pers-fx exec-fx)
          [pgw'
           {:ok? true :cached? false :free? (boolean (:free? exec-fx)) :wal-reserve-pending? (boolean pers-fx)
            :lease-id lid :generation (:lease-generation lease) :lease-generation (:lease-generation lease)
            :service-generation (:service-generation lease) :channel-meta ch-meta :remaining-balance rem-bal :effects fx}]

          :else
          [pgw'
           {:ok? false :error (or (:code dfx) :rpc-payment-rejected)
            :diagnose (or dfx (diag-fx :rpc-payment-rejected {})) :effects fx}]))

      :complete-wal-write
      (let [[pgw' fx] (pipeline/complete-wal-write l0 req)
            send-fx (fx-type fx :fx/send)
            dfx (fx-type fx :fx/diagnose)
            ok? (boolean (or (fx-type fx :fx/exec) (:ok? send-fx)))]
        [pgw'
         (cond-> {:ok? ok? :effects fx}
           send-fx (assoc :result (:result send-fx) :settlement-receipt (:settlement-receipt send-fx))
           (not ok?) (assoc :error (or (:error send-fx) (:code dfx) :wal-write-failed)
                            :diagnose (or dfx (diag-fx :wal-write-failed {:kind (:kind req)}))))])

      :complete-gateway
      (let [lid (:lease-id req)
            legacy? (and (nil? (:lease-generation req)) (some? (:generation req)))
            [gst0 _] (if (and legacy? (= :wal-reserve-pending (get-in l0 [:active-leases lid :phase])))
                       (pipeline/complete-wal-write l0 {:lease-id lid :kind :reserve :ok? true})
                       [l0 []])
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
          (step-payment-ledger pgw' {:op :complete-wal-write :req {:lease-id lid :kind :commit :ok? true}})
          [pgw'
           (cond-> {:ok? (boolean (or commit-pending? (:ok? send-fx))) :wal-commit-pending? commit-pending? :effects fx}
             send-fx (assoc :result (:result send-fx) :settlement-receipt (:settlement-receipt send-fx))
             (and (not commit-pending?) (not (:ok? send-fx)))
             (assoc :error (or (:error send-fx) (:code dfx) :datalog-query-failed) :diagnose (or dfx (diag-fx :datalog-query-failed {}))))]))

      [l0 {:ok? false :error :unknown-payment-ledger-op :diagnose (diag-fx :unknown-payment-ledger-op {:op op})}])))

;; =============================================================================
;; 2. Shared Pure Helpers for Server Context Handlers
;; =============================================================================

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
   and `cur-ep` reflect fresh state (do not cache across epochs). Uses the single-authority
   `:payment-ledger-step-fn` / `:payment-ledger-read-fn` backed exclusively by `rpc/pipeline`."
  [{:keys [runtime-name config subnet-read-fn rotation-registry-fn current-epoch-fn now-ms-fn
           meter-step-fn meter-read-fn
           payment-ledger-step-fn payment-ledger-read-fn
           gw-wal-fn gw-sign-fn
           relay-step-fn chain-state-fn statusz-fn
           resolve-cid-blob-fn submit-event-fn hydrate-pointer-fn
           public-blob-cids-fn directory-lookup-fn directory-register-fn
           dl-run-fn dl-query-fn hmac-salt-fn
           node-role trusted-socket-addr-default
           blob-get-chunk-extra-fn pointer-get-fn pointer-list-fn
           blob-put-success-fn pointer-put-success-fn capability-invoke-fn
           extra-ctx]}]
  (let [unified-pl? (and (fn? payment-ledger-step-fn) (fn? payment-ledger-read-fn))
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
        read-pl #(ensure-pipeline-st (when unified-pl? (payment-ledger-read-fn)))
        read-m #(or (when (fn? meter-read-fn) (meter-read-fn)) (transport-rpc/init-storage-metering-state))
        step-ledger! (fn [ev]
                       (when unified-pl?
                         (payment-ledger-step-fn #(step-payment-ledger % ev))))
        now-fn (or now-ms-fn (fn [] 0))
        check-voucher (fn [op auth-ctx]
                        (let [v (:voucher auth-ctx)
                              dac-id (extract-voucher-dac-id v)]
                          (verify-cross-stack-voucher-balance
                           v (read-pl)
                           (assoc v-opts :op op :req-id (:req-id auth-ctx)
                                  :core-spent (or (resolve-channel-pre-spent subnet-st dac-id) 0)
                                  :verified-sender (:sender auth-ctx)))))
        commit-voucher-direct! (fn [op auth-ctx mres]
                                 (when (and (= :enforce (:metering-mode meter-policy))
                                            (:voucher-verified? mres)
                                            (pos? (long (or (:charged-ech mres) 0)))
                                            (map? (:voucher auth-ctx))
                                            unified-pl?)
                                   (let [v (:voucher auth-ctx)
                                         r (step-ledger!
                                            {:op :reserve-and-commit-storage
                                             :req {:op op :voucher v :req-id (:req-id auth-ctx)
                                                   :charge-amount (long (:charged-ech mres))
                                                   :core-spent (or (resolve-channel-pre-spent subnet-st (extract-voucher-dac-id v)) 0)
                                                   :verified-sender (:sender auth-ctx) :require-verified-sender? paid-reads?
                                                   :now-ms (now-fn)}
                                             :opts v-opts})]
                                     (if (and (map? r) (not (:ok? r)))
                                       (assoc r :diagnose (or (:diagnose r) (diag-fx :voucher-commit-failed {:op op :error (:error r)})))
                                       r))))
        has-gw? (and unified-pl?
                     (some? (registry/lookup-service (:registry (read-pl)) service-gw/native-datalog-service-id)))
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
            (let [m-sum (transport-rpc/storage-metering-status-summary (read-m) meter-policy (read-pl))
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
                              (string? (:text p)) (fressian/utf8->bytes (:text p)))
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
                    :voucher-ledger-read-fn read-pl
                    :voucher-record-charge-fn pipeline/record-direct-voucher-charge
                    :voucher-record-stat-fn pipeline/record-voucher-stat
                    :voucher-charge-fn (when unified-pl?
                                         (fn [rf]
                                           (payment-ledger-step-fn
                                            (fn [l] (rf (ensure-pipeline-st l))))))
                    :handlers handlers}
             (map? rot-reg) (assoc :rotation-registry rot-reg))
           extra-ctx)))
