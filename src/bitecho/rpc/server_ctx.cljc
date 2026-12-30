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
            [bitecho.core.record :as record]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.index.datalog :as read-index]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.schema :as schema]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.string :as str]
            [datalog.query :as dq]
            #?@(:cljs [[bitecho.config :as config]
                       [bitecho.contagion.core :as contagion]
                       [bitecho.core.bip041 :as bip041]
                       [bitecho.core.data :as data]
                       [bitecho.core.mesh :as core-mesh]
                       [bitecho.core.protocol.acme :as acme-proto]
                       [bitecho.core.protocol.dns :as dns-proto]
                       [bitecho.core.protocol.relay :as relay]
                       [bitecho.core.protocol.smtp :as smtp-proto]
                       [bitecho.core.record-codec :as rc]
                       [bitecho.core.storage :as storage]
                       [bitecho.crypto.pqc :as pqc]
                       [bitecho.crypto.principal :as principal]
                       [bitecho.deploy.core :as deploy]
                       [bitecho.economy.cell-shadow :as cell-shadow]
                       [bitecho.economy.spend-dac :as spend-dac]
                       [bitecho.fx :as fx]
                       [bitecho.governance.core :as gov]
                       [bitecho.host.core :as host]
                       [bitecho.hub.common :as hub-common]
                       [bitecho.murmur.core :as murmur]
                       [bitecho.observability.core :as obs]
                       [bitecho.ops.incident :as incident]
                       [bitecho.rpc.envelope-v2 :as env2]
                       [bitecho.shell.kernel-exec :as kernel-exec]
                       [bitecho.shell.node :as node-shell]
                       [bitecho.shell.runtime-adapter :as id-shared]
                       [bitecho.shell.server-shared :as server-shared]
                       [bitecho.state-machine :as sm]
                       [bitecho.state.root :as state-root]
                       [bitecho.status.core :as status-core]
                       [cljs.reader :as edn]
                       [datachannel.api :as api]
                       [datachannel.dtls :as dtls]
                       [goog.object :as gobj]])))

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
            ch-meta (pipeline/resolve-local-channel-meta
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
                    (account/resolve-voucher-channel subnet-st dac-id))]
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
                          (or (record/state-resolve-pointer (:data subnet-st) sid path)
                              (record/state-resolve-pointer subnet-st sid path)))]
                (if ptr
                  {:ok? true :data {:pointer ptr}}
                  {:ok? false :error :not-found}))))

          :pointer-list
          (fn [p]
            (if (fn? pointer-list-fn)
              (pointer-list-fn p subnet-st sid-default)
              (let [prefix (str (or (:prefix p) ""))
                    req-sid (or (:subnet-id p) (:subnet_id p))
                    ptrs (let [dp (when (map? (:data subnet-st)) (record/state-all-pointers (:data subnet-st)))]
                           (if (seq dp) dp (record/state-all-pointers subnet-st)))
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
                           (let [norm-pm (when gw-payment (pipeline/normalize-wire-payment gw-payment))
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
                      ri (when-not map-q? (read-index/ensure-read-index (or subnet-st {})))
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

#?(:cljs
   (do
     (declare cold-blob-write-handlers)
     (defn record-node-env2-metric!
       "Records a Gate G-A (Wave 49b) Envelope v2 metric event into `host/runtime-metrics-atom` (0 new atoms).
        Returns `{:downgrade-rejected? bool :downgrade-diag map-or-nil}`."
       ([metric-event] (record-node-env2-metric! metric-event nil))
       ([metric-event _policy-ctx]
        (if-not (map? metric-event)
          {:downgrade-rejected? false :downgrade-diag nil}
          (let [det (kernel-exec/swap-transition!
                     host/runtime-metrics-atom
                     (fn [rtm]
                       (let [d (server-shared/record-server-env2-metric-detailed (:env2-metrics rtm) metric-event nil)]
                         [(assoc rtm :env2-metrics (:metrics d)) d])))]
            (when-let [d (:downgrade-diag det)]
              (host/log-diagnostic! d))
            {:downgrade-rejected? (boolean (:downgrade-rejected? det))
             :downgrade-diag (:downgrade-diag det)}))))

     (defn- sample-os-telemetry-async!
       "BIP-027 S4: Async telemetry-tick host OS sampler (zero hot-path sync I/O).
        Reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/stat`, `/proc/meminfo`, `/proc/self/fd`,
        and `statfsSync` for `state-dir`, updating `host/runtime-metrics-atom` and emitting counted
        loud threshold diagnostics (`close_wait_high`, `open_fds_high`, `disk_free_low`,
        `cpu_steal_high`, `swap_used_high`)."
       [state-dir shell-atom]
       (let [read-opt (fn [p]
                        (-> (.readFile host/node-fsp p "utf8")
                            (.catch (fn [_] nil))))
             read-fds (fn []
                        (-> (.readdir host/node-fsp "/proc/self/fd")
                            (.then (fn [arr] (alength arr)))
                            (.catch (fn [_] nil))))]
         (-> (js/Promise.all
              #js [(read-opt "/proc/net/tcp")
                   (read-opt "/proc/net/tcp6")
                   (read-opt "/proc/stat")
                   (read-opt "/proc/meminfo")
                   (read-fds)
                   (read-opt "/proc/self/limits")])
             (.then
              (fn [results]
                (try
                  (let [tcp4 (aget results 0)
                        tcp6 (aget results 1)
                        stat-txt (aget results 2)
                        mem-txt (aget results 3)
                        open-fds (aget results 4)
                        limits-txt (aget results 5)
                        fd-limit-soft (:soft (status-core/parse-proc-self-limits-nofile limits-txt))
                        fd-util (status-core/compute-fd-utilization-pct open-fds fd-limit-soft)
                        sockets (status-core/parse-proc-net-tcp tcp4 tcp6)
                        curr-cpu (status-core/parse-proc-stat-cpu stat-txt)
                        prev-cpu (:os-prev-cpu @host/runtime-metrics-atom)
                        cpu-pct (if (and prev-cpu curr-cpu)
                                  (status-core/compute-cpu-usage-pct prev-cpu curr-cpu)
                                  {:usage_pct 0.0 :steal_pct 0.0})
                        meminfo (status-core/parse-proc-meminfo mem-txt)
                        disk (try
                               (let [dir (or state-dir ".")
                                     stfs (.statfsSync host/node-fs dir)
                                     bsize (double (or (gobj/get stfs "bsize") 0))
                                     bavail (double (or (gobj/get stfs "bavail") 0))
                                     blocks (double (or (gobj/get stfs "blocks") 0))]
                                 {:free_bytes (long (* bavail bsize))
                                  :total_bytes (long (* blocks bsize))})
                               (catch :default _ {:free_bytes nil :total_bytes nil}))
                        os-sample {:sockets sockets
                                   :cpu cpu-pct
                                   :memory {:total_bytes (:total_bytes meminfo)
                                            :free_bytes (:free_bytes meminfo)
                                            :available_bytes (:available_bytes meminfo)}
                                   :swap {:total_bytes (:swap_total_bytes meminfo)
                                          :used_bytes (:swap_used_bytes meminfo)}
                                   :disk disk
                                   :open_fds open-fds
                                   :fd_limit_soft fd-limit-soft
                                   :fd_utilization_pct fd-util
                                   :close_wait (:close_wait sockets)
                                   :cpu_steal_pct (:steal_pct cpu-pct)
                                   :disk_free_bytes (:free_bytes disk)
                                   :swap_used_bytes (:swap_used_bytes meminfo)}
                        effs (kernel-exec/swap-transition!
                              host/runtime-metrics-atom
                              (fn [m]
                                (let [[t-st effs] (status-core/evaluate-os-thresholds
                                                   (:os-threshold-state m)
                                                   os-sample)]
                                  [(assoc m
                                          :os-prev-cpu (or curr-cpu (:os-prev-cpu m))
                                          :os-threshold-state t-st
                                          :os-telemetry (assoc os-sample :thresholds (:active t-st)))
                                   effs])))]
                    (when shell-atom
                      (doseq [eff effs]
                        (host/apply-shell-event! shell-atom (assoc eff :fx/type :fx/diagnose)))))
                  (catch :default _ nil))))
             (.catch (fn [_] nil)))))

     (defn start-offheap-gc-monitor!
       "BIP-025 §4.2 / BIP-027 S4: Hysteresis + exponential-backoff off-heap ArrayBuffer/external
        GC monitor + OS telemetry sampler on the existing 30s tick (no new timers). Gated by pure
        `core-infra/should-trigger-offheap-gc?` and `core-infra/record-offheap-gc-result`, emitting
        Rule 5 `:offheap-gc-triggered` and `:offheap-gc-ineffective-backoff` with measured `gc_pause_ms`."
       ([shell-atom]
        (start-offheap-gc-monitor! shell-atom nil))
       ([shell-atom state-dir]
        (let [gc-state-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems :offheap-gc] (core-infra/init-offheap-gc-state))
              read-mem (fn []
                         (let [raw-mem (.memoryUsage js/process)]
                           (core-infra/normalize-memory-telemetry
                            {:rss (.-rss raw-mem)
                             :heapUsed (.-heapUsed raw-mem)
                             :heapTotal (.-heapTotal raw-mem)
                             :external (.-external raw-mem)
                             :arrayBuffers (.-arrayBuffers raw-mem)})))
              _ (sample-os-telemetry-async! state-dir shell-atom)
              timer (js/setInterval
                     (fn []
                       (try
                         (sample-os-telemetry-async! state-dir shell-atom)
                         (let [gc-fn (aget js/globalThis "gc")
                               now-ms (.now js/Date)
                               pre-mem (read-mem)
                               gst @gc-state-atom]
                           (when (core-infra/should-trigger-offheap-gc?
                                  {:memory pre-mem
                                   :last-gc-ms (:last-gc-ms gst)
                                   :now-ms now-ms
                                   :gc-available? (fn? gc-fn)
                                   :cooldown-ms (:effective-cooldown-ms gst)
                                   :max-array-buffers-bytes (:max-array-buffers-bytes gst)
                                   :max-external-bytes (:max-external-bytes gst)})
                             (let [t0 (.now js/Date)
                                   _ (gc-fn)
                                   pause-ms (max 0 (- (.now js/Date) t0))
                                   post-mem (read-mem)
                                   [gst' effs] (core-infra/record-offheap-gc-result
                                                gst
                                                {:now-ms now-ms
                                                 :pre-memory pre-mem
                                                 :post-memory post-mem
                                                 :pause-ms pause-ms})]
                               (reset! gc-state-atom gst')
                               (swap! host/runtime-metrics-atom assoc :last-gc-pause-ms pause-ms)
                               (doseq [eff effs]
                                 (host/apply-shell-event! shell-atom
                                                          (assoc eff :fx/type :fx/diagnose))))))
                         (catch :default _ nil)))
                     30000)]
          (when (.-unref timer) (.unref timer))
          #(js/clearInterval timer))))

     (defn- run-cold-blob-write-io!
       [{:keys [ncid dest mdest buf meta-str shell-atom]}]
       (let [finished? (volatile! false)
             complete-queue!
             (fn [outcome]
               (when-not @finished?
                 (vreset! finished? true)
                 (let [{:keys [effects completed-waiters]}
                       (kernel-exec/swap-transition!
                        host/runtime-metrics-atom
                        (fn [rtm]
                          (let [r (core-infra/complete-cold-blob-write (:cold-blob-write-queue rtm) ncid)]
                            [(assoc rtm :cold-blob-write-queue (:queue r)) r])))]
                   (doseq [w completed-waiters]
                     (when (fn? w) (w outcome)))
                   (kernel-exec/exec-effects! effects cold-blob-write-handlers))))]
         (-> (.access host/node-fsp dest)
             (.catch (fn [_] (node-shell/atomic-write-file-async! dest buf nil)))
             (.then (fn [_]
                      (-> (.access host/node-fsp mdest)
                          (.catch (fn [_] (node-shell/atomic-write-file-async! mdest meta-str nil))))))
             (.then (fn [_]
                      (complete-queue! {:ok? true :cid ncid :path dest})))
             (.catch (fn [e]
                       (let [msg (schema/err-msg e)]
                         (host/apply-shell-event! shell-atom
                                                  {:fx/type :fx/diagnose
                                                   :reason :blob-fs-async-write-failed
                                                   :cid ncid
                                                   :detail msg})
                         (complete-queue! {:ok? false :error :blob-fs-async-write-failed :detail msg})))))))

     (def ^:private cold-blob-write-handlers
       {:write-cold-blob #(run-cold-blob-write-io! (:item %))
        :diagnose (fn [eff]
                    (when (= :cold-blob-write-queue-full (:reason eff))
                      (host/inc-diag! :cold-blob-write-queue-full))
                    (host/log-diagnostic! eff))})

     (defn write-disk-blob-async!
       "Zero-Sync-IO async CAS blob persistence (`fs.promises`) bounded by Wave 37
        `cold-blob-write-queue` (`max-in-flight: 2`, `max-pending: 64`, CID dedup + waiter
        coalescing, `0` new atoms). Concurrent waiters for an in-flight/pending CID resolve
        ONLY when the actual disk write completes with its true outcome (Lumen 692 M1 / Vector 1891 M1).
        When `(:verified-cid? opts)` is true (trusted in-process verified callers only), skips
        redundant SHA-256 recomputation on already-verified blobs."
       ([state-dir blob shell-atom]
        (write-disk-blob-async! state-dir blob shell-atom nil))
       ([state-dir blob shell-atom opts]
        (let [ncid (core-infra/normalize-cid (:blob/cid blob))
              bs (:blob/bytes blob)
              mt (str (or (:blob/media-type blob) "application/octet-stream"))]
          (if-not (and (core-infra/valid-cid? ncid) (fressian/bytes? bs))
            (do
              (host/apply-shell-event! shell-atom (fx/typed-diag-fx :blob-fs-malformed-write {:cid ncid}))
              (js/Promise.resolve {:ok? false :error :malformed-blob :detail "malformed-blob"}))
            (let [actual (if (:verified-cid? opts) ncid (data/compute-cid bs))]
              (if (not= ncid actual)
                (do
                  (host/apply-shell-event! shell-atom (fx/typed-diag-fx :blob-cid-mismatch {:expected ncid :actual actual}))
                  (js/Promise.resolve {:ok? false :error :blob-cid-mismatch :detail "blob-cid-mismatch"}))
                (let [dest (node-shell/blob-file-path state-dir ncid)
                      mdest (node-shell/blob-meta-path state-dir ncid)
                      buf (host/u8->buf bs)
                      meta-str (pr-str {:media-type mt :size (.-length buf)})]
                  (js/Promise.
                   (fn [resolve _reject]
                     (let [item {:ncid ncid :dest dest :mdest mdest :buf buf :meta-str meta-str
                                 :shell-atom shell-atom :waiter resolve}
                           r (kernel-exec/swap-transition!
                              host/runtime-metrics-atom
                              (fn [rtm]
                                (let [res (core-infra/enqueue-cold-blob-write (:cold-blob-write-queue rtm) ncid item)]
                                  [(assoc rtm :cold-blob-write-queue (:queue res)) res])))]
                       (kernel-exec/exec-effects! (:effects r) cold-blob-write-handlers)
                       (when-not (:accepted? r)
                         (resolve {:ok? false
                                   :error :cold-blob-write-queue-full
                                   :detail "cold-blob-write-queue-full"}))))))))))))

     (defn write-disk-blob!
       "Fire-and-forget wrapper over `write-disk-blob-async!` for trusted in-process gossip/subnet
        ingestion paths (`:cold-blob-write-queue-full` is a counted best-effort disk-spill skip
        leaving hot/in-memory state intact)."
       ([state-dir blob shell-atom]
        (write-disk-blob! state-dir blob shell-atom nil))
       ([state-dir blob shell-atom opts]
        (write-disk-blob-async! state-dir blob shell-atom opts)
        {:ok? true :cid (core-infra/normalize-cid (:blob/cid blob))}))

     (defn read-disk-blob-slice-async!
       "Bounded positional `fs.promises.open` + `fh.read` CAS chunk reader (`<= 192 KiB` default for
        mesh chunks, or configurable `:max-len` for HTTP `206 Range` slices) gated by a `max=2`
        concurrency semaphore (BIP-022 Stage D.1). Eliminates full-file reads and `arrayBuffers` spikes.
        Accepts a single `state-dir` string or a vector of candidate directories."
       ([state-dirs cid offset length shell-atom cb]
        (read-disk-blob-slice-async! state-dirs cid offset length shell-atom nil cb))
       ([state-dirs cid offset length shell-atom opts cb]
        (let [ncid (core-infra/normalize-cid cid)
              off (max 0 (schema/long0 offset))
              max-len (schema/long0 (:max-len opts) state-root/default-mesh-chunk-size-bytes)
              req-len (max 1 (min max-len (schema/long0 length state-root/default-mesh-chunk-size-bytes)))
              dirs (vec (distinct (remove str/blank? (if (sequential? state-dirs) state-dirs [state-dirs]))))
              paths (vec (keep #(node-shell/blob-file-path % ncid) dirs))]
          (cond
            (empty? paths)
            (host/cb-not-found! cb)

            (>= (schema/long0 (:mesh-chunk-read-active @host/runtime-metrics-atom)) host/max-concurrent-mesh-chunk-reads)
            (do
              (when shell-atom
                (host/apply-shell-event! shell-atom (fx/typed-diag-fx :mesh-chunk-read-throttled {:cid ncid})))
              (host/fail-cb! cb :busy))

            :else
            (do
              (swap! host/runtime-metrics-atom update :mesh-chunk-read-active host/inc0)
              (let [released? (volatile! false)
                    release! (fn []
                               (when-not @released?
                                 (vreset! released? true)
                                 (swap! host/runtime-metrics-atom update :mesh-chunk-read-active #(max 0 (dec (schema/long0 %))))))
                    try-path! (fn try-path! [idx]
                                (if (>= idx (count paths))
                                  (do
                                    (release!)
                                    (host/cb-not-found! cb))
                                  (let [fpath (nth paths idx)
                                        fh-box (volatile! nil)]
                                    (-> (.open host/node-fsp fpath "r")
                                        (.then (fn [^js fh]
                                                 (vreset! fh-box fh)
                                                 (.stat fh)))
                                        (.then (fn [^js st]
                                                 (let [total-len (long (gobj/get st "size"))]
                                                   (if (and (pos? total-len) (>= off total-len))
                                                     {:ok? false :error :offset-out-of-range :total-bytes total-len}
                                                     (let [actual-len (int (min req-len (max 0 (- total-len off))))
                                                           buf (.allocUnsafe js/Buffer actual-len)
                                                           ^js fh @fh-box]
                                                       (-> (.read fh buf 0 actual-len off)
                                                           (.then (fn [^js r]
                                                                    (let [nread (long (gobj/get r "bytesRead"))
                                                                          slice-buf (.subarray buf 0 nread)
                                                                          u8 (crypto/compact-u8 slice-buf)]
                                                                      {:ok? true
                                                                       :bytes u8
                                                                       :offset off
                                                                       :length nread
                                                                       :total-bytes total-len
                                                                       :eof? (>= (+ off nread) total-len)})))))))))
                                        (.then (fn [res]
                                                 (let [^js fh @fh-box
                                                       close-p (if fh (-> (.close fh) (.catch (fn [_] nil))) (js/Promise.resolve nil))]
                                                   (-> close-p
                                                       (.then (fn [_]
                                                                (release!)
                                                                (cb res)))))))
                                        (.catch (fn [^js e]
                                                  (let [^js fh @fh-box
                                                        code (host/gget e "code")
                                                        close-p (if fh (-> (.close fh) (.catch (fn [_] nil))) (js/Promise.resolve nil))]
                                                    (-> close-p
                                                        (.then (fn [_]
                                                                 (if (= "ENOENT" code)
                                                                   (try-path! (inc idx))
                                                                   (do
                                                                     (release!)
                                                                     (when shell-atom
                                                                       (host/apply-shell-event! shell-atom (fx/typed-diag-fx :blob-fs-io-error {:cid ncid :detail (or (host/gget e "message") (str e))})))
                                                                     (host/fail-cb! cb :io-error)))))))))))))]
                (try-path! 0)))))))

     (defn load-or-create-node-identity!
       "Internal helper."
       ([state-dir node-id]
        (load-or-create-node-identity! state-dir node-id nil))
       ([state-dir node-id shell-atom]
        (let [id-dir (.join host/node-path state-dir "identity")
              enc-file (.join host/node-path id-dir "keystore.enc.edn")
              id-file (.join host/node-path id-dir "node-identity.edn")
              legacy-file (.join host/node-path state-dir "cluster" "node-identity.edn")
              emit-diag! (fn [d]
                           (when shell-atom (host/apply-shell-event! shell-atom (assoc d :fx/type :fx/diagnose)))
                           (.write (.-stderr js/process)
                                   (str (js/JSON.stringify (clj->js (assoc d :event "diagnose" :reason (name (:reason d))))) "\n")))
              read-ed-map (fn [f]
                            (when (.existsSync host/node-fs f)
                              (try
                                (let [m (edn/read-string (.readFileSync host/node-fs f "utf8"))]
                                  (when (map? m) m))
                                (catch :default e
                                  (emit-diag! (fx/typed-diag-fx :identity-read-failed {:file f :detail (.-message e)}))
                                  nil))))
              {:keys [passphrase]} (host/resolve-full-node-keystore-passphrase! shell-atom)
              combined (merge (read-ed-map id-file) (read-ed-map legacy-file))
              res (id-shared/load-or-create-keystore-identity!
                   {:has-encrypted? (.existsSync host/node-fs enc-file)
                    :has-legacy-plaintext? (boolean (and (string? (:pubkey-hex combined)) (string? (:privkey-hex combined))))
                    :passphrase passphrase
                    :ephemeral-keystore? (host/resolve-full-node-ephemeral-keystore-from-argv)
                    :enc-file-path enc-file
                    :legacy-map combined
                    :preserve-legacy-meta-on-ephemeral? true
                    :now-ms (.now js/Date)}
                   {:read-encrypted-keystore! #(read-ed-map enc-file)
                    :write-encrypted-keystore! #(node-shell/atomic-write-file! enc-file (pr-str %) 0600)
                    :on-diag! emit-diag!
                    :normalize-fingerprint env2/normalize-fingerprint
                    :generate-cert! dtls/generate-cert
                    :generate-ice-creds! (fn [_] (crypto/generate-random-ice-creds))})]
          (merge {:node-id node-id
                  :key-provider (:key-provider res)
                  :keystore-security-tier (:tier res)
                  :raw-pubkey-hex (:raw-pubkey-hex res)
                  :pubkey-hex (:pubkey-hex res)
                  :privkey-hex (:privkey-hex res)
                  :pubkey-bytes (:pubkey-bytes res)
                  :privkey-bytes (:privkey-bytes res)
                  :keypair (:keypair res)
                  :mldsa65-keypair (:mldsa65-keypair res)
                  :principal-id (or (:principal-id res) (get-in res [:pqc-live :principal-id]))
                  :sig-alg (or (:sig-alg res) (get-in res [:pqc-live :sig-alg]) "ed25519")
                  :cert-pem (:cert-pem res)
                  :key-pem (:key-pem res)
                  :fingerprint (:fingerprint res)
                  :ice-creds (:ice-creds res)
                  :cert-data (:cert-data res)}
                 (select-keys (:pqc-live res) [:mldsa65-pk-hex :mldsa65-privkey-bytes])
                 (select-keys (:kem-live res) [:kem-keys :kem-member-keys])))))

     (defn load-tls-cert-key-from-disk-or-subnet!
       "Internal helper."
       [rt]
       (let [state-dir (:state-dir rt)
             tls-secret (:tls-secret rt)
             shell-atom (:shell-atom rt)
             ;; 1. Try subnet pointer "tls/current-cert" (Fressian + AES-256-GCM)
             from-subnet
             (when tls-secret
               (try
                 (let [res (host/resolve-path-blob! rt "tls/current-cert" (.now js/Date))]
                   (when (:ok? res)
                     (let [decoded (:value (fressian/decode-wire-bounded (get-in res [:blob :blob/bytes])))
                           cert-pem (:cert-pem decoded)
                           enc-key (:encrypted-key decoded)
                           key-pem (when enc-key (server-shared/decrypt-tls-key-pem tls-secret enc-key host/node-aes-gcm-decrypt))]
                       (when (and cert-pem key-pem)
                         {:cert-pem cert-pem :key-pem key-pem :source :subnet-fressian}))))
                 (catch :default e
                   (host/apply-shell-event! shell-atom (fx/typed-diag-fx :tls-subnet-decrypt-failed {:detail (.-message e)}))
                   nil)))
             ;; 2. Try <state-dir>/certs/bundle.edn
             bundle-edn (.join host/node-path state-dir "certs" "bundle.edn")
             from-bundle
             (when (and (nil? from-subnet) (.existsSync host/node-fs bundle-edn))
               (try
                 (let [m (edn/read-string (.readFileSync host/node-fs bundle-edn "utf8"))]
                   (when (and (:cert-pem m) (:key-pem m))
                     {:cert-pem (:cert-pem m) :key-pem (:key-pem m) :source :bundle-edn}))
                 (catch :default e
                   (host/apply-shell-event! shell-atom (fx/typed-diag-fx :tls-bundle-read-failed {:detail (.-message e)}))
                   nil)))
             ;; 3. Try <state-dir>/certs/fullchain.pem + privkey.pem
             fc-path (.join host/node-path state-dir "certs" "fullchain.pem")
             pk-path (.join host/node-path state-dir "certs" "privkey.pem")
             from-pem
             (when (and (nil? from-subnet) (nil? from-bundle)
                        (.existsSync host/node-fs fc-path) (.existsSync host/node-fs pk-path))
               (try
                 {:cert-pem (.readFileSync host/node-fs fc-path "utf8")
                  :key-pem (.readFileSync host/node-fs pk-path "utf8")
                  :source :pem-files}
                 (catch :default e
                   (host/apply-shell-event! shell-atom (fx/typed-diag-fx :tls-pem-read-failed {:detail (.-message e)}))
                   nil)))]
         (or from-subnet from-bundle from-pem)))

     (defn start-dns-server!
       "Internal helper."
       [config rt on-ready]
       (let [shell-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems :dns-shell] (core-infra/init-shell-state :dns-shell))
             _ (host/apply-shell-event! shell-atom {:type :start})
             gen (:generation @shell-atom)
             bind-ip (get-in config [:dns :bind-ip] "0.0.0.0")
             bind-port (long (get-in config [:dns :port] 53))
             limiter-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems :dns-limiter] (dns-proto/init-limiter {:capacity 40.0 :refill-per-sec 20.0}))
             sock (.createSocket host/node-dgram #js {:type "udp4" :reuseAddr true})]
         (.on sock "message"
              (fn [msg rinfo]
                (let [client-ip (or (.-address rinfo) "127.0.0.1")
                      client-port (.-port rinfo)
                      subnet-key (dns-proto/ip->subnet-key client-ip)
                      now-ms (.now js/Date)
                      allowed? (kernel-exec/swap-transition!
                                limiter-atom
                                (fn [st]
                                  (let [r (dns-proto/check-and-consume st subnet-key 1.0 now-ms)]
                                    [(:state r) (:allowed? r)])))]
                  (if-not allowed?
                    (host/apply-shell-event! shell-atom {:type :drop :reason :dns-rrl-rate-limited :detail subnet-key})
                    (try
                      (let [q-pkt (dns-proto/decode-packet (host/buf->u8 msg))
                            _ (host/hydrate-cold-dns-blobs! rt now-ms)
                            resp-pkt (dns-proto/resolve-query config (host/subnet-st rt) q-pkt now-ms)
                            resp-bytes (dns-proto/encode-packet resp-pkt {:max-bytes 512})]
                        (.send sock (host/u8->buf resp-bytes) client-port client-ip))
                      (catch :default e
                        (host/apply-shell-event! shell-atom {:type :drop :reason :dns-udp-formerr :detail (.-message e)})
                        (when-let [id (:id (ex-data e))]
                          (try
                            (let [err-resp (dns-proto/encode-packet {:id id :qr? true :opcode 0 :aa? false :tc? false :rd? false :ra? false :rcode :formerr :questions []})]
                              (.send sock (host/u8->buf err-resp) client-port client-ip))
                            (catch :default _ nil)))))))))
         (.on sock "error"
              (fn [err]
                (host/apply-shell-event! shell-atom (fx/typed-diag-fx :dns-socket-error {:detail (.-message err)}))))
         (.bind sock bind-port bind-ip
                (fn []
                  (let [bound-port (.-port (.address sock))]
                    (host/apply-shell-event! shell-atom {:type :started :generation gen :resources {:sock sock}})
                    (on-ready {:shell-atom shell-atom
                               :udp-port bound-port
                               :stop-fn (fn []
                                          (host/apply-shell-event! shell-atom {:type :stop}
                                                                   (fn [{:keys [sock]}]
                                                                     (when sock (host/safe-close! sock)))))}))))))

     (defn build-statusz-payload
       "Internal helper."
       [rt limiter-atom http-shell-atom dns-shell-atom smtp-shell-atom]
       (let [sub (host/subnet-st rt)
             fin-ep (host/current-finalized-epoch rt)
             egress (long (get-in @limiter-atom [:egress-by-month (host/current-month-key)] 0))
             read-mem (fn []
                        (host/try-nil #(let [m (.memoryUsage js/process)]
                                         {:rss-bytes (.-rss m)
                                          :heap-used-bytes (.-heapUsed m)
                                          :heap-total-bytes (.-heapTotal m)
                                          :external-bytes (.-external m)
                                          :array-buffers-bytes (.-arrayBuffers m)})))
             mem-raw (read-mem)
             max-old-space-mb (host/sample-v8-max-old-space-mb)
             rt-metrics @host/runtime-metrics-atom
             pt-reg (:passthrough-registry rt-metrics)
             blob-store (get-in sub [:data :blobs])
             vnode (:validator-node rt)
             missing-sources (id-shared/make-io-cell [])
             record-missing! (fn [src-kw]
                               (swap! missing-sources conj src-kw)
                               (when-let [sra (:state-root-atom rt)]
                                 (swap! sra
                                        (fn [r]
                                          (-> r
                                              (update-in [:shell/telemetry :diagnostics :telemetry-source-missing] host/inc0)
                                              (update-in [:shell/telemetry :diagnostics :missing-sources]
                                                         (fn [v]
                                                           (let [cur (vec (or v []))]
                                                             (if (some #{src-kw} cur) cur (conj cur src-kw)))))))))
                               nil)
             agent-conns-cnt (if (and vnode (:agent-conns vnode))
                               (count @(:agent-conns vnode))
                               (record-missing! :validator/agent-conns))
             live-agent-conns-cnt (if (and vnode (:agent-conns vnode))
                                    (core-mesh/live-agent-conns-count @(:agent-conns vnode))
                                    0)
             ice-pwds-cnt (if (and vnode (:peer-ice-pwds vnode))
                            (let [pwds @(:peer-ice-pwds vnode)]
                              (if (and (map? pwds) (contains? pwds :order))
                                (count (:order pwds))
                                (count pwds)))
                            (record-missing! :validator/peer-ice-pwds))
             relay-q-bytes (if-let [ra (:relay-atom rt)]
                             (long (relay/total-queued-bytes @ra))
                             (record-missing! :relay/queue-bytes))
             hot-blob-bytes (if (and (map? blob-store) (number? (:hot-bytes blob-store)))
                              (long (:hot-bytes blob-store))
                              (record-missing! :subnet/hot-blob-cache-bytes))
             dc-q-bytes (if vnode
                          (let [sum-attr (fn [obj]
                                           (if obj
                                             (schema/long0 (:total-bytes (try (api/memory-attribution obj) (catch :default _ nil))))
                                             0))
                                peer-sum (reduce + 0 (map (fn [c] (sum-attr (:node c)))
                                                          (status-core/active-conn-entries (when (:peer-conns vnode) @(:peer-conns vnode)))))
                                agent-sum (reduce + 0 (map (fn [c] (sum-attr (:node c)))
                                                           (status-core/active-conn-entries (when (:agent-conns vnode) @(:agent-conns vnode)))))
                                lst-sum (+ (sum-attr (:agent-listener vnode))
                                           (sum-attr (:agent-tcp-listener vnode)))]
                            (+ peer-sum agent-sum lst-sum))
                          (record-missing! :validator/datachannel-queue-bytes))
             ab-now-ms (.now js/Date)
             ab-cached (status-core/resolve-ab-dedup-cache
                        rt-metrics
                        ab-now-ms
                        {:ttl-ms host/full-node-ab-dedup-ttl-ms})
             scratch-ab-bytes (long (fressian/writer-capacity-bytes host/snapshot-scratch-writer))
             [st-ab-bytes dc-total-ab-bytes]
             (if (:hit? ab-cached)
               (do
                 (swap! host/runtime-metrics-atom
                        status-core/transition-full-node-runtime-metrics
                        {:type :ab-dedup-cache-hit})
                 [(:st-ab-bytes ab-cached) (:dc-total-ab-bytes ab-cached)])
               (let [seen-abs (js/Set.)
                     st-b (id-shared/measure-ab-bytes-dedup
                           seen-abs
                           [(when (and vnode (:state-atom vnode)) @(:state-atom vnode))
                            (when-let [sa (:subnet-atom rt)] @sa)]
                           host/full-node-ab-dedup-max-nodes)
                     dc-roots (when vnode
                                (let [extract-node (fn [n]
                                                     (when n
                                                       [(:state-atom n) (:deframer-atom n)]))
                                      extract-listener (fn [lst]
                                                         (when lst
                                                           (if-let [rt-atom (:routing-table lst)]
                                                             (mapcat extract-node (vals @rt-atom))
                                                             (extract-node lst))))
                                      live-agents (status-core/active-conn-entries
                                                   (when (:agent-conns vnode) @(:agent-conns vnode)))
                                      live-peers (status-core/active-conn-entries
                                                  (when (:peer-conns vnode) @(:peer-conns vnode)))]
                                  (concat
                                   (mapcat (fn [c] (extract-node (:node c))) live-agents)
                                   (mapcat (fn [c] (extract-node (:node c))) live-peers)
                                   (extract-listener (:agent-listener vnode))
                                   (extract-listener (:agent-tcp-listener vnode)))))
                     dc-b (id-shared/measure-ab-bytes-dedup seen-abs dc-roots host/full-node-ab-dedup-max-nodes)]
                 (swap! host/runtime-metrics-atom
                        status-core/transition-full-node-runtime-metrics
                        {:type :ab-dedup-cache-store
                         :st-ab-bytes st-b
                         :dc-total-ab-bytes dc-b
                         :now-ms ab-now-ms})
                 [st-b dc-b]))
             dc-sess-ab-bytes (max 0 (- dc-total-ab-bytes (schema/long0 dc-q-bytes)))
             tls-ab-bytes (schema/long0 (:tls-static-ab-bytes rt-metrics))
             app-buckets-sum (+ (schema/long0 hot-blob-bytes)
                                (schema/long0 relay-q-bytes)
                                (schema/long0 dc-q-bytes)
                                scratch-ab-bytes
                                st-ab-bytes
                                dc-sess-ab-bytes
                                tls-ab-bytes)
             ;; Sample process.memoryUsage AFTER measuring app buckets so attributed <= array_buffers_bytes (Axiom L3)
             mem-raw0 (or (read-mem) mem-raw)
             memory0 (core-infra/normalize-memory-telemetry mem-raw0)
             runtime-base-ab (host/sample-or-init-runtime-baseline-ab-bytes
                              (when mem-raw0 (:array-buffers-bytes memory0))
                              app-buckets-sum)
             runtime-base-ab-eff0 (if mem-raw0
                                    (min runtime-base-ab
                                         (max 0 (- (schema/long0 (:array-buffers-bytes memory0)) app-buckets-sum)))
                                    runtime-base-ab)
             live-attr-sum0 (+ app-buckets-sum runtime-base-ab-eff0)
             gc-anchor (host/maybe-refresh-post-gc-anchor! live-attr-sum0 (when mem-raw0 (:array-buffers-bytes memory0)))
             ;; Re-read arrayBuffers after anchor refresh in case periodic GC just ran
             mem-raw (or (read-mem) mem-raw0)
             memory (core-infra/normalize-memory-telemetry mem-raw)
             ;; During the first 90s post-boot, if a fresh post-GC anchor just ran, allow lazy Node I/O
             ;; allocPool/libuv recv slabs to warm up into the baseline (hard-capped at 384 KiB, then frozen forever).
             runtime-base-ab (host/sample-or-init-runtime-baseline-ab-bytes
                              (when mem-raw (:array-buffers-bytes memory))
                              app-buckets-sum
                              (true? (:just-ran-gc? gc-anchor)))
             runtime-base-ab-eff (if mem-raw
                                   (min runtime-base-ab
                                        (max 0 (- (schema/long0 (:array-buffers-bytes memory)) app-buckets-sum)))
                                   runtime-base-ab)
             live-attr-sum (+ app-buckets-sum runtime-base-ab-eff)
             pending-gc-ab (state-root/compute-v8-pending-gc-ab-bytes
                            (when mem-raw (:array-buffers-bytes memory))
                            live-attr-sum
                            gc-anchor)
             mem-acct (state-root/compute-memory-accounting
                       {:rss-bytes (when mem-raw (:rss-bytes memory))
                        :heap-total-bytes (when mem-raw (:heap-total-bytes memory))
                        :external-bytes (when mem-raw (:external-bytes memory))
                        :array-buffers-bytes (when mem-raw (:array-buffers-bytes memory))}
                       {:hot-blob-cache-bytes hot-blob-bytes
                        :relay-queue-bytes relay-q-bytes
                        :datachannel-queue-bytes dc-q-bytes
                        :snapshot-scratch-ab-bytes scratch-ab-bytes
                        :state-machine-ab-bytes st-ab-bytes
                        :datachannel-session-ab-bytes dc-sess-ab-bytes
                        :tls-http-static-ab-bytes tls-ab-bytes
                        :node-runtime-baseline-ab-bytes runtime-base-ab-eff
                        :v8-pending-gc-ab-bytes pending-gc-ab})
             hyst (state-root/evaluate-attribution-gap-hysteresis
                   (boolean (:attr-gap-hysteresis-high? @host/runtime-metrics-atom))
                   (:unattributed-ab-pct mem-acct))
             _ (swap! host/runtime-metrics-atom
                      status-core/transition-full-node-runtime-metrics
                      {:type :set-attr-gap-hysteresis :high? (:high? hyst)})
             _ (when (:emit-diag? hyst)
                 (doseq [eff (:effects mem-acct)]
                   (host/log-diagnostic! eff)))
             _ (doseq [ms (:missing-sources mem-acct)]
                 (record-missing! ms))
             all-missing (vec (distinct @missing-sources))
             telem-missing-cnt (schema/long0 (when-let [sra (:state-root-atom rt)]
                                               (host/a-get sra :shell/telemetry :diagnostics :telemetry-source-missing)) (count all-missing))
             cfg (:config rt)
             live-st (when-let [sa (or (when vnode (:state-atom vnode)) (:state-atom rt))] @sa)
             val-keys (or (:validator-keys cfg)
                          (get-in cfg [:validator :validator-keys])
                          (when-let [sa (get-in rt [:validator-node :state-atom])] (:validator-keys @sa)))]
         (server-shared/build-full-node-statusz-payload
          {:runtime "nodejs"
           :version config/version
           :node-id (:node-id rt)
           :sub sub
           :fin-ep fin-ep
           :egress egress
           :memory memory
           :has-mem-raw? (some? mem-raw)
           :max-old-space-mb max-old-space-mb
           :heap-spaces (host/sample-v8-heap-space-statistics)
           :rt-metrics rt-metrics
           :ab-dm (:diagnostics @host/runtime-metrics-atom)
           :pt-reg pt-reg
           :tcp-socket-wraps (host/count-tcp-socket-wraps)
           :open-fds (get-in rt-metrics [:os-telemetry :open_fds])
           :cfg cfg
           :rt rt
           :live-st live-st
           :validator-keys val-keys
           :kernel-diagnostics (or (when-let [ka (some-> vnode :kernel-atom)] (:diagnostics @ka))
                                   (get-in @(:shell-atom rt) [:diagnostics]))
           :shell-summaries {:runtime (core-infra/shell-status-summary @(:shell-atom rt))
                             :http (when http-shell-atom (core-infra/shell-status-summary @http-shell-atom))
                             :dns (when dns-shell-atom (core-infra/shell-status-summary @dns-shell-atom))
                             :smtp (when smtp-shell-atom (core-infra/shell-status-summary @smtp-shell-atom))}
           :telem-missing-cnt telem-missing-cnt
           :all-missing all-missing
           :agent-conns-cnt agent-conns-cnt
           :live-agent-conns-cnt live-agent-conns-cnt
           :ice-pwds-cnt ice-pwds-cnt
           :hot-blob-bytes hot-blob-bytes
           :relay-q-bytes relay-q-bytes
           :dc-q-bytes dc-q-bytes
           :scratch-ab-bytes scratch-ab-bytes
           :st-ab-bytes st-ab-bytes
           :dc-sess-ab-bytes dc-sess-ab-bytes
           :tls-ab-bytes tls-ab-bytes
           :mem-acct mem-acct
           :storage-metering-state (if-let [ma (:storage-metering-atom rt)] @ma (:default-storage-metering rt-metrics))
           :voucher-ledger-state (if-let [pa (or (:payment-ledger-atom rt) (:voucher-ledger-atom rt))] @pa (:payment-ledger rt-metrics))
           :now-ms (.now js/Date)})))

     (defn- resolve-web-blob-async!
       "Zero-Sync-IO async web blob resolver: checks subnet pointers first, then falls back to `resolve-safe-content-root-async!`."
       [config rt req-path now-ms cb]
       (if-let [subpath (core-infra/sanitize-web-subpath req-path)]
         (let [try-paths (core-infra/web-subpath-candidates subpath {:include-bare? true})
               ptr-res (loop [ps try-paths]
                         (if-let [p (first ps)]
                           (let [r (host/resolve-path-blob! rt p now-ms)]
                             (if (or (:ok? r) (:denied? r)) r (recur (rest ps))))
                           {:ok? false :error :not-found}))]
           (cond
             (:ok? ptr-res) (cb ptr-res)
             (:denied? ptr-res) (cb ptr-res)
             :else (host/resolve-safe-content-root-async!
                    (get-in config [:http :content-root])
                    req-path
                    (fn [disk-res]
                      (cb (if (:ok? disk-res) disk-res ptr-res))))))
         (host/fail-cb! cb :forbidden)))

     (defn handle-dist-request!
       "Internal helper."
       [req res config rt raw-path query-str method extra-headers limiter-atom]
       (if-let [parsed (server-shared/parse-dist-request
                        {:raw-path raw-path :query-str query-str :if-match (host/get-header req "if-match")})]
         (let [{:keys [rel-path sha-req? target-name dist-path base-dist-path base-file-name pinned-cid]} parsed
               now-ms (.now js/Date)
               dec (server-shared/decide-dist-response
                    {:parsed parsed
                     :direct-res (host/resolve-path-blob! rt dist-path now-ms)
                     :base-res (when sha-req? (host/resolve-path-blob! rt base-dist-path now-ms))
                     :pinned-res (when (and (not sha-req?) pinned-cid) (host/resolve-cid-blob! rt pinned-cid now-ms))})]
           (case (:action dec)
             :not-found (host/send-text! res 404 "Not Found\n" method)
             :serve-blob (host/send-resolved-blob! req res (:resolved dec) method extra-headers limiter-atom)
             :serve-sha256 (host/send-text! res 200 (:body dec) method)
             :disk-fallback
             (if-let [cr (get-in config [:http :content-root])]
               (let [serve-direct! #(host/resolve-safe-content-root-async!
                                     cr (str "/dist/" rel-path)
                                     (fn [d]
                                       (if (:ok? d)
                                         (host/send-resolved-blob! req res d method extra-headers limiter-atom)
                                         (host/send-text! res 404 "Not Found\n" method))))]
                 (if sha-req?
                   (host/resolve-safe-content-root-async!
                    cr (str "/dist/" target-name)
                    (fn [dt]
                      (if (:ok? dt)
                        (host/send-text! res 200 (str (get-in dt [:blob :blob/cid]) "  " base-file-name "\n") method)
                        (serve-direct!))))
                   (serve-direct!)))
               (host/send-text! res 404 "Not Found\n" method))))
         (host/send-text! res 404 "Not Found\n" method)))

     (def forward-relay-agent-effect!
       "Internal helper."
       (fn [rt eff]
         (when-let [acs (some-> rt :validator-node :agent-conns)]
           (let [relay-st (when (:relay-atom rt) @(:relay-atom rt))]
             (server-shared/dispatch-relay-agent-forward!
              acs eff
              {:plan? true
               :plan-opts {:subnet-policies (:subnet-policies relay-st)
                           :current-epoch (host/current-finalized-epoch rt)
                           :revoked-dac-ids (:revoked-dac-ids relay-st)
                           :rotation-registry (host/live-rotation-registry rt)}
               :on-read-denied! (when (:shell-atom rt) #(host/apply-shell-event! (:shell-atom rt) %))
               :channel-id-fn core-mesh/conn-channel-id
               :send-node! api/send!
               :record-sent! (fn [a pk _ mid] (host/apply-mesh-conn-event! a pk {:type :record-sent-msg :msg-id mid}))
               :on-send-failed! (fn [a pk err] (host/apply-mesh-conn-event! a pk {:type :send-failed :error err}))})))))

     (defn resolve-rpc-cid-blob-async!
       "BIP-066 Wave 2 (Vector 2357): Zero-Sync-IO async cold-blob resolver for `:blob-get-chunk` RPC.
        Hits hot memory synchronously, otherwise reads cold disk blobs + `.meta.edn` via `node-fsp.readFile`
        with SHA-256 verification and counted `:diagnose` on corrupt/IO failure (zero unhandled rejections)."
       [rt state-atom raw-cid cb]
       (let [req-cid (or (core-infra/normalize-cid raw-cid) (when raw-cid (str raw-cid)))
             sa (or (:subnet-atom rt) state-atom)
             inst (when sa @sa)
             hot-entry (when req-cid
                         (or (get-in inst [:data :blobs :entries req-cid])
                             (get-in inst [:data :blob-store :entries req-cid])))
             hot-bytes (or (:blob/bytes hot-entry) (:bytes hot-entry))
             hot-mt (transport-rpc/normalize-blob-media-type hot-entry)]
         (cond
           (not (schema/non-blank-str? req-cid))
           (cb {:ok? false :cid req-cid :error :not-found})

           (and (fressian/bytes? hot-bytes) (not= hot-mt "application/octet-stream"))
           (cb {:ok? true :cid req-cid :bytes hot-bytes :media-type hot-mt :blob hot-entry})

           :else
           (let [base-cfg (or (:config rt) {})
                 cands (vec (transport-rpc/disk-blob-candidate-paths
                             [(:state-dir rt) (:state-dir base-cfg) (:infra-state-dir base-cfg)]
                             req-cid))
                 norm-expected (core-infra/normalize-cid req-cid)
                 read-meta-then! (fn [dp u8]
                                   (-> (.readFile host/node-fsp (str dp ".meta.edn") "utf8")
                                       (.then (fn [s] (try (edn/read-string {:readers {}} s) (catch :default _ nil))))
                                       (.catch (fn [_] nil))
                                       (.then (fn [meta-map]
                                                (cb {:ok? true
                                                     :cid req-cid
                                                     :bytes u8
                                                     :media-type (transport-rpc/normalize-blob-media-type meta-map)
                                                     :blob hot-entry})))
                                       (.catch (fn [e]
                                                 (host/log-diag! :blob-fs-io-error :cid req-cid :detail (schema/err-msg e))
                                                 (cb {:ok? true :cid req-cid :bytes u8 :media-type "application/octet-stream" :blob hot-entry})))))]
             (if (fressian/bytes? hot-bytes)
               (letfn [(find-meta! [idx]
                         (if (>= idx (count cands))
                           (cb {:ok? true :cid req-cid :bytes hot-bytes :media-type hot-mt :blob hot-entry})
                           (let [p (.apply (.-join host/node-path) host/node-path (clj->js (nth cands idx)))]
                             (-> (.readFile host/node-fsp (str p ".meta.edn") "utf8")
                                 (.then (fn [s]
                                          (let [mm (try (edn/read-string {:readers {}} s) (catch :default _ nil))]
                                            (cb {:ok? true :cid req-cid :bytes hot-bytes
                                                 :media-type (transport-rpc/normalize-blob-media-type mm) :blob hot-entry}))))
                                 (.catch (fn [_] (find-meta! (inc idx))))))))]
                 (find-meta! 0))
               (letfn [(try-cand! [idx]
                         (if (>= idx (count cands))
                           (cb {:ok? false :cid req-cid :error :not-found})
                           (let [p (.apply (.-join host/node-path) host/node-path (clj->js (nth cands idx)))]
                             (-> (.readFile host/node-fsp p)
                                 (.then (fn [buf]
                                          (let [u8 (host/buf->u8 buf)
                                                actual (data/compute-cid u8)]
                                            (if (and norm-expected (not= norm-expected actual))
                                              (do
                                                (host/log-diag! :blob-fs-corrupt :expected norm-expected :actual actual :path p)
                                                (cb {:ok? false :cid req-cid :error :blob-cid-mismatch}))
                                              (read-meta-then! p u8)))))
                                 (.catch (fn [e]
                                           (if (= "ENOENT" (.-code e))
                                             (try-cand! (inc idx))
                                             (do
                                               (host/log-diag! :blob-fs-io-error :cid req-cid :path p :detail (schema/err-msg e))
                                               (cb {:ok? false :cid req-cid :error :blob-io-error})))))))))]
                 (try-cand! 0)))))))

     (defn serve-web-blob-async!
       "Internal helper."
       [req res config rt raw-path now-ms method extra-hdrs limiter-atom http-shell-atom pass-rt?]
       (resolve-web-blob-async!
        config rt raw-path now-ms
        (fn [resolved]
          (cond
            (= :forbidden (:error resolved))
            (do
              (host/apply-shell-event! http-shell-atom {:type :drop :reason :http-forbidden-path :detail raw-path})
              (host/send-text! res 403 "Forbidden\n" method))

            (:ok? resolved)
            (if pass-rt?
              (host/send-resolved-blob! req res resolved method extra-hdrs limiter-atom rt)
              (host/send-resolved-blob! req res resolved method extra-hdrs limiter-atom))

            :else
            (host/send-text! res 404 "Not Found\n" method)))))

     (defn- splice-sockets!
       "Bidirectionally splices `client-sock` and `backend-sock` under a single-authority
        generation-tagged `core-infra/transition-passthrough-pair` lifecycle reducer so that
        paused sockets with unread TLS `close_notify` buffers are always destroyed cleanly
        (fixing the live `TCPSocketWrap`/`ArrayBuffer` leak, BIP-018-SOAK-F1).
        All socket/stream/timer bindings are explicitly `^js`-hinted so Closure `:advanced`
        never mangles `.unpipe`, `.removeAllListeners`, `.writableFinished`, `.destroy`, or `.end`."
       [^js client-sock ^js backend-sock shell-atom]
       (let [pair-id (str "pt-" (get-in (swap! host/runtime-metrics-atom update-in [:passthrough-registry :next-id] host/inc0)
                                        [:passthrough-registry :next-id]))
             pair-atom (id-shared/make-io-cell {:pair (core-infra/init-passthrough-pair {:generation 1 :pair-id pair-id})
                                                :started-at nil :timer nil})
             diag-cleanup-err! (fn [op ^js e]
                                 (host/apply-shell-event! shell-atom
                                                          {:type :drop
                                                           :reason :passthrough-cleanup-error
                                                           :detail (str op ":" (or (when e (.-message e)) (str e)))}))
             clear-timer! (fn []
                            (let [prev (host/swap-prev! pair-atom assoc :timer nil)]
                              (when-let [t (:timer prev)]
                                (swap! host/runtime-metrics-atom update-in [:passthrough-registry :active-timers] #(max 0 (dec (schema/long0 %))))
                                (js/clearTimeout t))))
             cleanup-pair! (fn []
                             (clear-timer!)
                             (doseq [[label ^js s ^js peer] [["client" client-sock backend-sock]
                                                             ["backend" backend-sock client-sock]]
                                     :when s]
                               (try (.unpipe s peer) (catch :default e (diag-cleanup-err! (str "unpipe-" label) e)))
                               (try (.removeAllListeners s "drain") (catch :default e (diag-cleanup-err! (str "rm-drain-" label) e)))
                               (when (.-destroyed s)
                                 (try (.removeAllListeners s) (catch :default e (diag-cleanup-err! (str "rm-all-" label) e)))))
                             (swap! host/runtime-metrics-atom update :passthrough-registry
                                    (fn [reg]
                                      (-> reg
                                          (update :active-pairs dissoc pair-id)
                                          (update :draining-order #(vec (remove (fn [id] (= id pair-id)) %)))))))
             sock-for (fn ^js [side] (if (= side :client) client-sock backend-sock))
             force-destroy-both! (fn []
                                   (doseq [[label ^js s] [["client" client-sock] ["backend" backend-sock]]
                                           :when (and s (not (.-destroyed s)))]
                                     (try (.destroy s) (catch :default e (diag-cleanup-err! (str "destroy-" label) e))))
                                   (cleanup-pair!))
             step! (fn step! [ev]
                     (let [prev-phase (get-in @pair-atom [:pair :phase])
                           effs (id-shared/step-atom-in! pair-atom [:pair] #(core-infra/transition-passthrough-pair % ev))
                           next-phase (get-in @pair-atom [:pair :phase])]
                       (when (and (not= prev-phase :draining) (= next-phase :draining))
                         (swap! pair-atom assoc :started-at (.now js/Date))
                         (when-let [cap-res (id-shared/step-atom-in!
                                             host/runtime-metrics-atom [:passthrough-registry]
                                             (fn [reg]
                                               (let [r (core-infra/enforce-draining-pair-cap
                                                        (:draining-order reg) pair-id core-infra/default-max-draining-pairs)]
                                                 [(assoc reg :draining-order (:draining-order r)) r])))]
                           (kernel-exec/exec-effects!
                            (:effects cap-res)
                            {:diagnose #(host/apply-shell-event! shell-atom {:type :drop :reason (:reason %) :detail (str (:evicted-pair-id %))})
                             :force-destroy-pair #(when-let [f (get-in @host/runtime-metrics-atom [:passthrough-registry :active-pairs (:pair-id %)])] (f))})))
                       (when (= next-phase :closed) (cleanup-pair!))
                       (kernel-exec/exec-effects!
                        effs
                        {:clear-drain-timeout (fn [_] (clear-timer!))
                         :cancel-drain-timeout (fn [_] (clear-timer!))
                         :end-socket
                         #(let [^js s (sock-for (:side %))]
                            (when (and s (not (.-destroyed s)) (not (.-writableEnded s)))
                              (try (.end s) (catch :default e (diag-cleanup-err! "end-socket" e)))))
                         :destroy-socket
                         #(let [^js s (sock-for (:side %))]
                            (when (and s (not (.-destroyed s)))
                              (try (.removeAllListeners s "drain") (catch :default e (diag-cleanup-err! "rm-drain-destroy" e)))
                              (try (.destroy s) (catch :default e (diag-cleanup-err! "destroy-socket" e)))))
                         :schedule-drain-timeout
                         (fn [{:keys [side timeout-ms]}]
                           (clear-timer!)
                           (let [ms (schema/long0 timeout-ms core-infra/default-passthrough-drain-timeout-ms)
                                 ^js t (js/setTimeout
                                        (fn []
                                          (when (:timer (host/swap-prev! pair-atom assoc :timer nil))
                                            (swap! host/runtime-metrics-atom update-in [:passthrough-registry :active-timers] #(max 0 (dec (schema/long0 %)))))
                                          (step! {:type :drain-timeout :side side :generation 1}))
                                        ms)]
                             (when (.-unref t) (.unref t))
                             (swap! host/runtime-metrics-atom update-in [:passthrough-registry :active-timers] host/inc0)
                             (swap! pair-atom assoc :timer t)))
                         :diagnose
                         #(host/apply-shell-event! shell-atom
                                                   (cond-> {:type :drop :reason (:reason %)}
                                                     (:detail %) (assoc :detail (:detail %))
                                                     (:side %) (assoc :side (:side %))))})))]
         ;; Register in body (NEVER via `_ (swap! ...)` in let bindings, which causes V8's shared
         ;; Context to retain the entire prior `@host/runtime-metrics-atom` snapshot transitively!)
         (swap! host/runtime-metrics-atom assoc-in [:passthrough-registry :active-pairs pair-id] force-destroy-both!)
         (doseq [[side ^js s ^js peer] [[:client client-sock backend-sock] [:backend backend-sock client-sock]]]
           (.on s "drain"
                (fn []
                  (when (= :draining (get-in @pair-atom [:pair :phase]))
                    (step! {:type :drain-progress :side side
                            :elapsed-ms (- (.now js/Date) (schema/long0 (:started-at @pair-atom) (.now js/Date)))
                            :generation 1}))))
           (.on s "error" (fn [^js e] (step! {:type :socket-error :side side :detail (.-message e) :generation 1})))
           (.once s "finish" (fn [] (step! {:type :socket-finish :side side :generation 1})))
           (.once s "close"
                  (fn [had-err?]
                    (step! {:type :socket-close :side side :had-error? (boolean had-err?)
                            :peer-writable-finished? (boolean (or (.-writableFinished peer) (.-destroyed peer)))
                            :generation 1}))))
         (.pipe client-sock backend-sock)
         (.pipe backend-sock client-sock)))

     (defn handle-passthrough-socket!
       "Internal helper."
       [^js client-sock {:keys [domain sni-domain sni-routes internal-https-port ingress-target connect-targets connect-routes peek-timeout-ms shell-atom]}]
       (let [^js chunks #js []
             handled? (id-shared/make-io-cell false)
             on-pre-error (fn [_] (reset! handled? true))
             dispatch! (fn []
                         (when (compare-and-set! handled? false true)
                           (host/attach-idle-timeout! client-sock 120000)
                           (let [^js buf (.concat js/Buffer chunks)
                                 _ (set! (.-length chunks) 0)
                                 n (.-length buf)]
                             (if (or (not (pos? n)) (.-destroyed client-sock))
                               (when-not (.-destroyed client-sock) (.destroy client-sock))
                               (let [u8 (host/buf->u8 buf)
                                     conn-req (dns-proto/parse-http-connect-request u8 n)
                                     dial-and-splice!
                                     (fn [target dial-err-reason on-dial-err! on-connected!]
                                       (let [^js bsock (.createConnection host/node-net #js {:host (:host target) :port (long (:port target)) :allowHalfOpen true})
                                             on-early (fn []
                                                        (when-not (.-destroyed bsock) (.destroy bsock))
                                                        (when-not (.-destroyed client-sock) (.destroy client-sock)))
                                             on-err (fn [^js e]
                                                      (.removeListener client-sock "close" on-early)
                                                      (.removeListener client-sock "end" on-early)
                                                      (host/apply-shell-event! shell-atom {:type :drop :reason dial-err-reason :detail (.-message e)})
                                                      (on-dial-err!))]
                                         (.setNoDelay client-sock true)
                                         (.setNoDelay bsock true)
                                         (host/attach-idle-timeout! bsock 120000)
                                         (.once client-sock "close" on-early)
                                         (.once client-sock "end" on-early)
                                         (.once bsock "error" on-err)
                                         (.once bsock "connect"
                                                (fn []
                                                  (.removeListener client-sock "close" on-early)
                                                  (.removeListener client-sock "end" on-early)
                                                  (.removeListener client-sock "error" on-pre-error)
                                                  (.removeListener bsock "error" on-err)
                                                  (if (or (.-destroyed client-sock) (.-readableEnded client-sock))
                                                    (on-early)
                                                    (do (on-connected! bsock)
                                                        (splice-sockets! client-sock bsock shell-atom)))))))]
                                 (if conn-req
                                   ;; 1. Allowlisted HTTP CONNECT tunnel (fail-closed 403 otherwise)
                                   (let [target-key (str (:host conn-req) ":" (:port conn-req))
                                         backend (core-infra/resolve-connect-backend conn-req connect-targets connect-routes ingress-target)]
                                     (if-not backend
                                       (do
                                         (host/apply-shell-event! shell-atom {:type :drop :reason :http-connect-denied :detail target-key})
                                         (.end client-sock "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
                                       (let [hdr-end (or (incident/find-header-end-idx buf) n)]
                                         (dial-and-splice!
                                          backend :http-connect-dial-failed
                                          #(when-not (.-destroyed client-sock)
                                             (.end client-sock "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
                                          (fn [^js bsock]
                                            (.write client-sock "HTTP/1.1 200 Connection Established\r\n\r\n")
                                            (when (< hdr-end n)
                                              (.write bsock (.subarray buf hdr-end n))))))))
                                   ;; 2. Ingress stream (DTLS/STUN/SNI *.ingress.<sni-domain> + :sni-routes) vs internal HTTPS server
                                   (let [eff-sni-dom (or sni-domain domain)
                                         default-https {:host "127.0.0.1" :port internal-https-port}
                                         sni (dns-proto/extract-tls-sni u8 n)
                                         ingress? (and (some? ingress-target) (dns-proto/ingress-stream? u8 n eff-sni-dom))
                                         sni-target (bip041/dispatch-sni-route sni sni-routes eff-sni-dom ingress-target default-https)
                                         target (if (and (not= sni-target default-https) (some? sni-target))
                                                  sni-target
                                                  (if ingress? ingress-target default-https))]
                                     (dial-and-splice!
                                      target :passthrough-dial-failed
                                      #(when-not (.-destroyed client-sock) (.destroy client-sock))
                                      (fn [^js bsock]
                                        (when (= target default-https)
                                          (let [lp (.-localPort bsock)
                                                cip (.-remoteAddress client-sock)]
                                            (when (and lp cip)
                                              (swap! host/runtime-metrics-atom
                                                     (fn [rm]
                                                       (let [m (get-in rm [:subsystems :https-forwarded-ips] {})
                                                             m' (if (>= (count m) 4096) (dissoc m (first (keys m))) m)]
                                                         (assoc-in rm [:subsystems :https-forwarded-ips] (assoc m' lp cip)))))
                                              (let [cleaned? (id-shared/make-io-cell false)
                                                    drop-fwd! (fn []
                                                                (when (compare-and-set! cleaned? false true)
                                                                  (swap! host/runtime-metrics-atom update-in [:subsystems :https-forwarded-ips] dissoc lp)))]
                                                (.once bsock "close" drop-fwd!)
                                                (.once bsock "error" drop-fwd!)))))
                                        (.write bsock buf))))))))))]
         (.setTimeout client-sock (schema/long0 peek-timeout-ms 2000))
         (.once client-sock "timeout" (fn [] (when-not @handled? (.destroy client-sock))))
         (.once client-sock "end" (fn [] (when-not @handled? (.destroy client-sock))))
         (.on client-sock "error" on-pre-error)
         (.once client-sock "data"
                (fn [^js chunk]
                  (.pause client-sock)
                  (.push chunks chunk)
                  (dispatch!)))))

     (defn start-validator-http-server!
       "Starts embedded validator HTTP server (`127.0.0.1:8080`) serving `/healthz`, `/statusz`, `/connz`, `/burnsz`, `/accountz`."
       [http-cfg ctx total-peers fallback-state on-ready]
       (if-not (get http-cfg :enabled? true)
         (when on-ready (on-ready nil 0))
         (let [port (long (get http-cfg :port 8080))
               host (str (get http-cfg :host "127.0.0.1"))
               {:keys [state-atom peer-conns agent-conns identity]} ctx
               srv (.createServer
                    host/node-http
                    (fn [req res]
                      (let [raw-url (or (.-url req) "/")
                            [path query] (str/split raw-url #"\?" 2)
                            method (str/upper-case (or (.-method req) "GET"))
                            st (or (when state-atom @state-atom) fallback-state)]
                        (cond
                          (= path "/healthz")
                          (host/send-text! res 200 "ok\n" method)

                          (= path "/statusz")
                          (let [connected (count (filter (fn [[_ c]] (some? (core-mesh/conn-channel-id c)))
                                                         (when peer-conns @peer-conns)))
                                conn-diag (core-mesh/mesh-conn-diagnostics-summary
                                           (host/enrich-conns-with-dtls (when peer-conns @peer-conns))
                                           (host/enrich-conns-with-dtls (when agent-conns @agent-conns)))
                                base-sz (str/trim-newline (core-mesh/render-statusz st connected total-peers conn-diag))
                                env2-sfx (server-shared/format-validator-env2-statusz-suffix (:env2-metrics @host/runtime-metrics-atom))]
                            (host/send-text! res 200 (str base-sz env2-sfx "\n") method))

                          (= path "/connz")
                          (let [conn-diag (core-mesh/mesh-conn-diagnostics-summary
                                           (host/enrich-conns-with-dtls (when peer-conns @peer-conns))
                                           (host/enrich-conns-with-dtls (when agent-conns @agent-conns)))]
                            (host/send-text! res 200 (str (pr-str conn-diag) "\n") method))

                          (= path "/burnsz")
                          (host/send-text! res 200 (str (pr-str (contagion/extract-burn-window st)) "\n") method)

                          (= path "/accountz")
                          (let [qparams (core-infra/parse-query-params query)
                                pubkey (get qparams "pubkey")
                                nonce (get qparams "nonce")
                                include-escrows? (= "true" (get qparams "include-escrows"))
                                snap (when (and pubkey nonce identity (map? st))
                                       (try
                                         (core-mesh/build-validator-chain-state-snapshot st identity pubkey nonce)
                                         (catch :default _ nil)))
                                resp (cond
                                       pubkey
                                       (cond-> {:pubkey pubkey
                                                :account (when-let [a (get (:ledger st) pubkey)] (into (sorted-map) a))
                                                :spendable (murmur/spendable-balance st pubkey)
                                                :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))}
                                         snap (assoc :snapshot snap))

                                       include-escrows?
                                       {:accounts (into (sorted-map) (map (fn [[k v]] [k (into (sorted-map) v)]) (:ledger st)))
                                        :escrows (into (sorted-map) (map (fn [[k v]] [k (into (sorted-map) v)])
                                                                         (cell-shadow/all-escrows st)))
                                        :failed-receipts-count (schema/long0 (:failed-receipts-count st))
                                        :pending-receipts-count (long (count (or (:pending-receipts st) [])))
                                        :epoch (schema/long0 (:epoch st))
                                        :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))}

                                       :else
                                       {:accounts (into (sorted-map) (map (fn [[k v]] [k (into (sorted-map) v)]) (:ledger st)))
                                        :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))})]
                            (host/send-text! res 200 (str (pr-str resp) "\n") method))

                          :else
                          (host/send-text! res 404 "not found\n" method)))))]
           (host/apply-server-hardening! srv :validator-http http-cfg)
           (.listen srv port host
                    (fn []
                      (let [bound-port (.-port (.address srv))]
                        (when on-ready
                          (on-ready srv bound-port)))))
           srv)))

     (defn start-node-telemetry-loop!
       "Wave 26A unified telemetry loop shared by validator (`node1..node3`) and infra (`ns1..ns3`)
        nodes: 10s stall-transition sampling, 60s signed publication build, and clean shutdown marker."
       [{:keys [node-id state-dir pub-key ledger-key initial-pub-state initial-delay-ms
                read-epochs-fn auth-fn build-metrics-fn publish-fn on-error-fn]}]
       (host/start-event-loop-lag-sampler!)
       (let [started-ms (.now js/Date)
             nid (if (keyword? node-id) (name node-id) (str node-id))
             pub-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems pub-key] initial-pub-state)
             ledger-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems ledger-key]
                                            (host/load-telemetry-lifecycle-ledger! state-dir nid started-ms))
             sample-stall-10s!
             (fn []
               (try
                 (let [now-ms (.now js/Date)
                       {:keys [head-epoch finalized-epoch]} (read-epochs-fn)
                       changed? (id-shared/step-atom-pair!
                                 ledger-atom
                                 #(incident/record-telemetry-stall-step
                                   % {:node-id nid :now-ms now-ms :head-epoch head-epoch :finalized-epoch finalized-epoch}))]
                   (when changed?
                     (host/persist-telemetry-lifecycle-async! state-dir nid @ledger-atom)))
                 (catch :default _ nil)))
             publish-once!
             (fn []
               (let [{:keys [auth-pub auth-priv]} (auth-fn)]
                 (when (and auth-pub auth-priv)
                   (try
                     (let [now-ms (.now js/Date)
                           mem (.memoryUsage js/process)
                           heap-used (.-heapUsed mem)
                           heap-slope (host/record-heap-sample! now-ms heap-used)
                           rtm @host/runtime-metrics-atom
                           runtime-summary (server-shared/build-node-telemetry-runtime-summary
                                            {:rss-bytes (.-rss mem)
                                             :heap-used-bytes heap-used
                                             :heap-total-bytes (.-heapTotal mem)
                                             :heap-slope-bytes-per-min heap-slope
                                             :v8-heap-headroom-pct (host/sample-v8-heap-headroom-pct)
                                             :lag-samples (:loop-lag-samples rtm)
                                             :rtm rtm})
                           {:keys [head-epoch finalized-epoch rate-counters service-counters-fn defense-counters extra]}
                           (build-metrics-fn rtm)
                           {:keys [deltas next-rates]} (incident/compute-counter-rate-deltas (:prev-rates @pub-atom) rate-counters)
                           _ (swap! pub-atom assoc :prev-rates next-rates)
                           ledger (swap! ledger-atom obs/record-stall-sample
                                         {:node-id nid :now-ms now-ms :head-epoch head-epoch :finalized-epoch finalized-epoch
                                          :max-frozen-ms obs/default-max-frozen-ms})
                           _ (host/persist-telemetry-lifecycle-async! state-dir nid ledger)
                           pub (incident/prepare-node-telemetry-publication
                                {:node-id nid :version config/version :bundle-sha256 (host/running-bundle-sha256)
                                 :started-ms started-ms :now-ms now-ms :ledger ledger
                                 :head-epoch head-epoch :finalized-epoch finalized-epoch
                                 :runtime-summary runtime-summary
                                 :service-counters (service-counters-fn deltas)
                                 :defense-counters defense-counters})]
                       (publish-fn {:nid nid :now-ms now-ms :auth-pub auth-pub :auth-priv auth-priv
                                    :pub-atom pub-atom :pub pub :head-epoch head-epoch
                                    :finalized-epoch finalized-epoch :extra extra}))
                     (catch :default e (on-error-fn nid e))))))
             t0 (js/setTimeout publish-once! initial-delay-ms)
             iv-sample (js/setInterval sample-stall-10s! 10000)
             iv (js/setInterval publish-once! 60000)]
         (fn []
           (js/clearTimeout t0)
           (js/clearInterval iv-sample)
           (js/clearInterval iv)
           (host/persist-telemetry-shutdown-marker! state-dir nid ledger-atom))))

     (defn start-validator-telemetry-publisher!
       "P-OBS-4 / Wave 26A: Periodically publishes signed privacy-preserving `telemetry/<node-id>/digest.edn`
        blobs & pointers from standalone validator nodes (`node1..node3`) via signed Storage RPC."
       [node-id identity state-atom peer-conns state-dir config]
       (let [targets ["ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org"]]
         (start-node-telemetry-loop!
          {:node-id node-id
           :state-dir state-dir
           :pub-key :validator-telemetry-pub
           :ledger-key :validator-telemetry-ledger
           :initial-pub-state {:seq 0 :prev-rates nil :voucher-state {}}
           :initial-delay-ms 15000
           :read-epochs-fn (fn []
                             (let [st @state-atom]
                               {:head-epoch (schema/long0 (:epoch st))
                                :finalized-epoch (schema/long0 (:last-executed-finalized-epoch st))}))
           :auth-fn (fn [] {:auth-pub (:pubkey-hex identity) :auth-priv (:privkey-bytes identity)})
           :build-metrics-fn
           (fn [rtm]
             (let [st @state-atom
                   peers-up (count (filter (fn [[_ v]] (= :open (:phase v))) @peer-conns))
                   conn-diag (core-mesh/mesh-conn-diagnostics-summary @peer-conns nil)]
               (server-shared/build-validator-telemetry-metrics st rtm peers-up conn-diag)))
           :publish-fn
           (fn [{:keys [nid now-ms auth-pub auth-priv pub-atom pub head-epoch finalized-epoch]}]
             (let [next-seq (:seq (swap! pub-atom update :seq #(incident/next-monotonic-telemetry-seq % now-ms)))
                   signed (incident/sign-telemetry-artifact-blob-and-pointer
                           {:auth-pub auth-pub :auth-priv auth-priv
                            :subnet-id "bitecho.org/infra" :path (:path pub)
                            :edn-bytes (:edn-bytes pub) :seq next-seq})
                   blob (:blob signed)
                   mint-rpc-voucher!
                   (fn [op req-id]
                     (let [v-st (assoc (:voucher-state @pub-atom) :epoch head-epoch :finalized-epoch finalized-epoch)
                           res (transport-rpc/ensure-self-signed-storage-voucher
                                v-st
                                {:op op :pubkey-hex auth-pub :privkey-bytes auth-priv
                                 :current-epoch finalized-epoch :req-id req-id
                                 :dac-id-prefix (str "vdac-val-telemetry-" nid "-" (obs/epoch-ms->day-utc now-ms))})]
                       (when (:ok? res)
                         (when (:provisioned? res) (swap! pub-atom assoc :voucher-state (:state res)))
                         (:voucher res))))]
               (if-not (:ok? signed)
                 (host/log-diag! :telemetry-digest-publish-failed :error (:error signed) :node-id nid :path (:path pub))
                 (let [ptr (:pointer signed)
                       try-host!
                       (fn try-host! [idx]
                         (if (>= idx (count targets))
                           (host/log-diag! :telemetry-digest-publish-failed :node-id nid :path (:path pub))
                           (let [h (nth targets idx)
                                 b-id (str "val-tel-blob-" nid "-" next-seq "-" idx)
                                 p-id (str "val-tel-ptr-" nid "-" next-seq "-" idx)
                                 b-req (transport-rpc/make-rpc-req
                                        b-id :blob-put-chunk
                                        {:cid (:blob/cid blob) :bytes (:blob/bytes blob)
                                         :media-type "application/edn" :subnet "bitecho.org/infra"}
                                        (mint-rpc-voucher! :blob-put-chunk b-id))
                                 p-req (transport-rpc/make-rpc-req
                                        p-id :pointer-put
                                        {:pointer ptr :subnet-id "bitecho.org/infra" :path (:path pub)}
                                        (mint-rpc-voucher! :pointer-put p-id))
                                 env2-opts (server-shared/build-server-env2-wrap-opts
                                            {:rt config
                                             :live-state (when state-atom @state-atom)
                                             :cfg config
                                             :identity identity
                                             :peer-id h
                                             :env2-metrics (:env2-metrics @host/runtime-metrics-atom)
                                             :epoch finalized-epoch
                                             :skip-wire-bytes? true})
                                 b-res (server-shared/wrap-server-agent-event-and-track b-req auth-pub auth-priv nil env2-opts)
                                 _ (record-node-env2-metric! (:metric-event b-res))
                                 _ (when-let [d (:diagnose b-res)] (host/log-diagnostic! d))
                                 p-res (server-shared/wrap-server-agent-event-and-track p-req auth-pub auth-priv nil env2-opts)
                                 _ (record-node-env2-metric! (:metric-event p-res))
                                 _ (when-let [d (:diagnose p-res)] (host/log-diagnostic! d))]
                             (when (and (:envelope b-res) (:envelope p-res))
                               (let [b-wire (host/u8->buf (env2/encode-agent-envelope-wire (:envelope b-res)))
                                     p-wire (host/u8->buf (env2/encode-agent-envelope-wire (:envelope p-res)))]
                                 (host/post-https-artifact!
                                  h "/relay/v1/send" "application/octet-stream" b-wire nil
                                  (fn [ok1 _]
                                    (if-not ok1
                                      (try-host! (inc idx))
                                      (host/post-https-artifact!
                                       h "/relay/v1/send" "application/octet-stream" p-wire nil
                                       (fn [ok2 _] (when-not ok2 (try-host! (inc idx)))))))))))))]
                   (try-host! 0)))))
           :on-error-fn
           (fn [nid e]
             (host/log-diag! :telemetry-digest-build-failed :node-id nid :detail (.-message e)))})))

     (defn start-full-node-auto-updater!
       "P-UPD-1 / D40.1 / BIP-022 Stage D.1: Generation-tagged `state-root/reduce-light-update-tick`
        self-update loop for Node.js full & infra nodes (`:artifact-role :full-node`).
        Supports mesh-first chunked fetch (`:fetch-bundle-mesh-chunks`), hardened HTTP Range/retry/failover,
        pre-swap `node <tmp> --self-test` gate, atomic `.lkg` swap, and clean exit (`0`)."
       ([node-id config stop-fn!]
        (start-full-node-auto-updater! node-id config stop-fn! nil))
       ([node-id config stop-fn! mesh-ctx]
        (when-let [pointer-url (:auto-update-pointer config)]
          (let [nid (if (keyword? node-id) (name node-id) (str node-id))
                bundle-path (when (exists? js/__filename) js/__filename)
                poll-ms (max 5000 (schema/long0 (:auto-update-interval-ms config) 60000))
                trusted-auths (or (not-empty (:trusted-deploy-authorities config))
                                  config/default-trusted-deploy-authorities)
                state-dir (or (:state-dir config) (:data-dir config))
                policy-path (when (schema/non-blank-str? state-dir)
                              (.join host/node-path state-dir "updater-policy.edn"))
                persisted-pol (when (and policy-path (.existsSync host/node-fs policy-path))
                                (state-root/parse-persisted-updater-policy-str
                                 (try (.readFileSync host/node-fs policy-path "utf8") (catch :default _ "{:unclosed"))))
                state-atom (:state-atom mesh-ctx)
                read-cur-epoch (fn []
                                 (let [ep (when state-atom (:epoch @state-atom))]
                                   (when (and (integer? ep) (pos? ep)) ep)))
                init-cfg (state-root/build-updater-init-config-from-opts
                          config
                          {:node-id nid
                           :artifact-role :full-node
                           :current-version config/version
                           :current-cid (host/running-bundle-sha256)
                           :pointer-url pointer-url
                           :trusted-deploy-authorities trusted-auths
                           :poll-interval-ms poll-ms
                           :persisted-policy persisted-pol})
                updater-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems :auto-updater] (state-root/init-light-updater-state init-cfg))
                stage-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems :auto-updater-stage] {:bytes nil :path nil :write-promise nil :retry-timer nil})
                fsp (.-promises host/node-fs)
                peer-conns (:peer-conns mesh-ctx)
                rt (:rt mesh-ctx)
                updater-io
                {:pointer-url pointer-url
                 :trusted-deploy-authorities trusted-auths
                 :read-epoch read-cur-epoch
                 :mesh-connected? #(pos? (count (host/list-open-peer-conns peer-conns)))
                 :fetch-http! (fn [url {:keys [timeout-ms range]} cb]
                                (host/fetch-url-bytes-async! url timeout-ms {:range range :total-timeout-ms timeout-ms} cb))
                 :on-pointer-error! (fn [{:keys [reason error]}]
                                      (if (= :malformed-pointer-edn reason)
                                        (host/log-diag! :full-update-malformed-pointer :node-id nid)
                                        (host/log-diag! :full-update-fetch-pointer-failed :node-id nid :error error)))
                 :on-crl-error! (fn [{:keys [reason url error]}]
                                  (if (= :malformed-crl-edn reason)
                                    (host/log-diag! :full-update-malformed-crl :node-id nid :url url)
                                    (host/log-diag! :full-update-fetch-crl-failed :node-id nid :url url :error error)))
                 :persist-policy! (fn [pol]
                                    (when policy-path
                                      (try
                                        (node-shell/atomic-write-file! policy-path (pr-str pol) 0600)
                                        (catch :default e
                                          (host/log-diag! :full-update-persist-policy-failed :node-id nid :error (str e))))))
                 :fetch-mesh-chunks! (fn [eff dispatch!]
                                       (let [gen (:generation eff)
                                             cid (:cid eff)
                                             hot-bs (when state-atom (host/a-get state-atom :data :blob-store :entries cid :bytes))
                                             query-peers!
                                             (fn []
                                               (host/fetch-bundle-from-peer-mesh-async!
                                                peer-conns cid eff
                                                (fn [mres]
                                                  (if (and (:ok? mres) (fressian/bytes? (:bytes mres)))
                                                    (do
                                                      (swap! stage-atom assoc :bytes (:bytes mres))
                                                      (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes mres) :source :mesh :generation gen}))
                                                    (dispatch! {:type :mesh-fetch-failed :cid cid :reason (or (:reason mres) :not-found) :generation gen})))))]
                                         (cond
                                           (fressian/bytes? hot-bs)
                                           (do
                                             (swap! stage-atom assoc :bytes hot-bs)
                                             (dispatch! {:type :blob-fetched :cid cid :bytes hot-bs :source :local-cas :generation gen}))

                                           rt
                                           (host/resolve-cid-blob-async!
                                            rt cid (.now js/Date)
                                            (fn [r]
                                              (if (and (:ok? r) (fressian/bytes? (get-in r [:blob :blob/bytes])))
                                                (let [bs (get-in r [:blob :blob/bytes])]
                                                  (swap! stage-atom assoc :bytes bs)
                                                  (dispatch! {:type :blob-fetched :cid cid :bytes bs :source :local-cas :generation gen}))
                                                (query-peers!))))

                                           :else (query-peers!))))
                 :schedule-retry! (fn [delay-ms f]
                                    (when-let [prev (:retry-timer @stage-atom)] (js/clearTimeout prev))
                                    (swap! stage-atom assoc :retry-timer (js/setTimeout f delay-ms)))
                 :set-staged-bytes! #(swap! stage-atom assoc :bytes %)
                 :on-blob-error! (fn [{:keys [cid url status error]}]
                                   (host/log-diag! :full-update-fetch-blob-failed :node-id nid :cid cid :url url :status status :error error))
                 :stage-bundle! (fn [eff]
                                  (when-let [bs (and bundle-path (or (:bytes eff) (:bytes @stage-atom)))]
                                    (let [[tmp-p wp] (node-shell/stage-node-update-bundle!
                                                      bundle-path ".bitecho-full-update-" (:cid eff) bs
                                                      #(host/log-diag! :full-update-stage-failed :node-id nid :detail (.-message %)))]
                                      (swap! stage-atom assoc :bytes bs :path tmp-p :write-promise wp))))
                 :atomic-swap! (fn [{:keys [generation cid]} dispatch!]
                                 (let [{:keys [path write-promise]} @stage-atom]
                                   (node-shell/execute-node-update-swap!
                                    {:bundle-path bundle-path :tmp-p path :write-p write-promise
                                     :gen generation :cid cid
                                     :active-tr (or (:manifest (host/verify-full-node-boot-trusted-root! config)) state-root/bundled-trusted-root-manifest)
                                     :check-args ["--self-test"] :check-timeout-ms 15000
                                     :check-ok-fn (fn [err stdout _]
                                                    (and (nil? err) (try (true? (aget (js/JSON.parse (str stdout)) "ok")) (catch :default _ false))))
                                     :on-trust-fail! #(do (host/inc-diag! %) (host/log-diag! % :node-id nid :preserve_active true :preserve_lkg true))
                                     :on-applied! (fn [cid]
                                                    (host/log-diagnostic! {:fx/type :fx/emit :op :auto-update-applied :node-id nid :cid cid :restarting true})
                                                    (when stop-fn! (try (stop-fn!) (catch :default _ nil))))
                                     :on-swap-fail! #(host/log-diag! :full-update-swap-failed :node-id nid :detail (.-message %))
                                     :dispatch! dispatch!})))
                 :restore-lkg! (fn [eff]
                                 (when-let [tmp-p (:path @stage-atom)] (-> (.unlink fsp tmp-p) (.catch (fn [_] nil))))
                                 (host/log-diag! :full-update-rolled-back :node-id nid :lkg-version (:lkg-version eff)))
                 :on-diagnose! #(host/log-diagnostic! (assoc % :node-id nid))}
                dispatch! (fn dispatch! [ev]
                            (doseq [eff (kernel-exec/swap-transition! updater-atom #(state-root/reduce-light-update-tick % ev))]
                              (kernel-exec/dispatch-updater-effect! eff updater-io dispatch!)))
                t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 20000)
                iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
            (fn []
              (js/clearTimeout t0)
              (js/clearInterval iv)
              (let [prev (host/swap-prev! stage-atom assoc :retry-timer nil)]
                (when-let [rt-t (:retry-timer prev)]
                  (js/clearTimeout rt-t))))))))

     (defn run-self-test
       "Executes an end-to-end deterministic self-test on Node.js proving:
        1. `bitecho.state-machine` initializes, stages a `deploy/core` config pointer, and activates it at an epoch boundary.
        2. `bitecho.fressian` encodes and decodes `subnet-pointers.fressian` identically to JVM infra nodes.
        3. `bitecho.core.subnet`, `bitecho.core.protocol.{dns,smtp,relay}`, and `bitecho.core.infra` execute cleanly on Node.js.
        4. `bitecho.economy.spend-dac` issues and validates a holder-signed spend-DAC debit.
        5. `bitecho.deploy.core` verifies hash-chained `P-DEPLOY-5` audit records."
       []
       (let [auth-kp (crypto/generate-keypair "node-full-self-test-auth")
             holder-kp (crypto/generate-keypair "node-full-self-test-holder")
             auth-pk (host/kp->pk-hex auth-kp)
             auth-sk (host/kp->sk auth-kp)
             holder-pk (host/kp->pk-hex holder-kp)
             holder-sk (host/kp->sk holder-kp)
             pqc-prov (pqc/default-mldsa65-provider)
             pqc-kp (pqc/mldsa65-keygen-deterministic (js/Uint8Array. (into-array (range 1 33))))
             pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key pqc-kp)))
             sm0 (-> (sm/init-state [] auth-pk (config/devnet-6-config))
                     (assoc :epoch 10 :deploy-channel :canary :trusted-deploy-authorities #{pqc-pid}))
             ptr-draft {:network "devnet"
                        :seq 1
                        :activate-at-epoch 11
                        :code-target-cid (deploy/sha256-hex "dist/bitecho-full-node.cjs")
                        :domains {:economy {:min-signaling-burn 125}}
                        :policy-theta (assoc config/ratified-theta-star :min-signaling-burn 125)
                        :author-pubkey pqc-pid}
             ptr-base (assoc ptr-draft :config-hash
                             (deploy/sha256-hex (fressian/encode-canonical (state-root/canonical-config-pointer-map ptr-draft))))
             ptr-proof (:proof (principal/sign-principal-proof
                                {:signer-alg :mldsa65
                                 :signer-pk (:public-key pqc-kp)
                                 :signer-sk (:private-key pqc-kp)
                                 :context :pointer}
                                (fressian/encode-canonical (state-root/canonical-config-pointer-signing-payload ptr-base))
                                pqc-prov))
             ptr (assoc ptr-base :principal-proof ptr-proof)
             {staged :state staged-fx :effects} (deploy/stage-config-pointer sm0 ptr)
             {ticked :state tick-fx :effects} (sm/handle-event staged {:type :tick :rng (crypto/make-random 42)})
             audit-check (deploy/reconstruct-cluster-history-from-audit-trail (:audit-trail ticked) 11)
             policy (core-infra/default-infra-policy {:trust-anchors #{auth-pk} :threshold 1})
             sub-init (subnet/init-subnet-instance
                       policy
                       {:node-id :ns3
                        :all-nodes #{:ns1 :ns2 :ns3}
                        :max-hot-bytes data/default-infra-max-hot-bytes
                        :max-pinned-app-bytes data/default-pinned-app-max-bytes})
             blob (data/make-blob (pr-str ptr) "application/edn")
             c-ptr-res (rc/sign-record-pointer auth-sk {:pointer/authority auth-pk
                                                        :pointer/subnet "bitecho.org/infra"
                                                        :pointer/path "config/devnet/active.edn"
                                                        :pointer/seq 1
                                                        :pointer/target (:blob/cid blob)
                                                        :pointer/proof {:proof/type :self}})
             c-ptr (when (:ok? c-ptr-res) (:pointer c-ptr-res))
             {sub1 :state sub1-fx :effects} (subnet/reduce-subnet (:instance sub-init) {:type :put-blob :sender auth-pk :blob blob :now-ms 1000})
             {sub2 :state sub2-fx :effects} (subnet/reduce-subnet sub1 {:type :publish-pointer :sender auth-pk :pointer c-ptr :now-ms 1000})
             snap-bytes (fressian/encode-canonical {:subnet-id (:subnet-id sub2)
                                                    :pointers (record/state-all-pointers (:data sub2))})
             snap-decoded (:value (fressian/decode-wire-bounded snap-bytes))
             dac (spend-dac/issue-spend-dac auth-pk auth-sk {:dac-id "node-dac-1" :holder holder-pk :cap 1000000 :issued-epoch 10 :expiry-epoch 1000})
             intent (spend-dac/sign-spend-dac-intent holder-sk {:spend-dac-id "node-dac-1" :holder holder-pk :op :transfer :amount 50000 :burn-fee 100 :epoch 11 :nonce "n1"})
             spend-res (spend-dac/validate-and-apply-spend-dac-debit
                        {:epoch 11
                         :ledger {auth-pk (account/map->AccountState {:balance 25000000 :seq 0 :deps []})}
                         :spend-dacs {"node-dac-1" dac}}
                        intent)
             dns-pkt (dns-proto/decode-packet (dns-proto/encode-packet {:id 1 :qr? false :opcode 0 :rd? false
                                                                        :questions [{:qname "bitecho.org" :qtype :A :qclass :IN}]}))
             smtp-s (smtp-proto/greeting (smtp-proto/init-session {:domain "bitecho.org" :allowed-recipients #{"@bitecho.org"}}))
             relay-st (relay/init-relay-state)
             gov-st (gov/init-governance-state)
             sym-key (storage/derive-storage-key auth-sk "infra-test")
             host-manifest (host/build-system-merkle-manifest
                            {:arch "amd64"
                             :stage3-cid (deploy/sha256-hex "stage3-amd64-hardened-openrc")
                             :profile-cid (deploy/sha256-hex "default/linux/amd64/23.0/no-multilib/hardened")
                             :os-packages [{:atom "sys-apps/openrc" :version "0.55.1" :cid (deploy/sha256-hex "openrc-0.55.1")}]
                             :runtimes [{:name "nodejs" :version (.-version js/process) :cid (deploy/sha256-hex (.-version js/process))}]
                             :app-artifacts [{:artifact "bitecho-full-node.cjs" :version config/version :cid (deploy/sha256-hex config/version)}]})
             host-proof (host/generate-layer-proof host-manifest :os-subtree)
             host-proof-ok? (true? (:valid? (host/verify-layer-proof host-proof (:system-merkle-root host-manifest))))
             self-test-fx (concat staged-fx tick-fx sub1-fx sub2-fx)
             ok? (and (= 11 (:epoch ticked))
                      (every? map? self-test-fx)
                      (= 125 (get-in ticked [:config :min-signaling-burn]))
                      (true? (:chain-valid? audit-check))
                      (= (:blob/cid blob)
                         (get-in snap-decoded [:pointers ["bitecho.org/infra" "config/devnet/active.edn"] :pointer/target]))
                      (true? (:ok? spend-res))
                      (= 50100 (:spent spend-res))
                      (= 1 (:id dns-pkt))
                      (some #(str/starts-with? % "220") (:responses smtp-s))
                      (map? relay-st)
                      (map? gov-st)
                      (= 32 (fressian/count-bytes sym-key))
                      (true? (hub-common/valid-pubkey-hex? auth-pk))
                      host-proof-ok?
                      (some? acme-proto/base64url-encode))]
         {:ok ok?
          :runtime "nodejs"
          :node_version (.-version js/process)
          :version config/version
          :epoch (:epoch ticked)
          :active_config_hash (:active-config-hash ticked)
          :system_merkle_root (:system-merkle-root host-manifest)
          :audit_records (count (:audit-trail ticked))
          :self_test_fx_count (count self-test-fx)
          :fressian_roundtrip_ok (= "bitecho.org/infra" (:subnet-id snap-decoded))
          :spend_dac_ok (true? (:ok? spend-res))}))

     (defn cmd-print-identity!
       "Internal helper."
       [config-file]
       (let [cfg (host/read-config-file-or-exit! config-file)
             node-id (or (:node/id cfg) (:node-id cfg) :node-1)
             state-dir (or (:state-dir cfg) "data")
             id-data (load-or-create-node-identity! state-dir node-id)]
         (println (str "Node: " (name node-id)))
         (println (str "State directory: " state-dir))
         (println (str "Ed25519 Pubkey: " (:pubkey-hex id-data)))
         (when (:principal-id id-data)
           (println (str "Principal ID: " (:principal-id id-data))))
         (println (str "Sig Alg: " (or (:sig-alg id-data) "ed25519")))
         (when-let [dsa-pk (get-in id-data [:mldsa65-keypair :pk-hex])]
           (println (str "ML-DSA-65 Pubkey: " dsa-pk)))
         (println (str "Keystore tier: " (name (or (:keystore-security-tier id-data) :ephemeral-memory))))
         (println (str "SHA-256 Fingerprint: " (:fingerprint id-data)))
         (println (str "ICE ufrag: " (get-in id-data [:ice-creds :ufrag])))
         (println (str "ICE pwd: " (get-in id-data [:ice-creds :pwd])))))))
