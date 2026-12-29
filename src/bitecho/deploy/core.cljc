(ns bitecho.deploy.core
  "Milestone D35 (`BIP-009: Self-Managing Cluster Deployment — Config/Code-as-Pointers,
   Simulation-Gated Zero-Downtime Rolling Upgrades, Full Audit Trail, Six-Nines Availability Target` / `v0.23.13`).
   100% Pure Sans-IO `.cljc` Engine (Rule 2, Rule 4, Rule 5):
   - `P-DEPLOY-1`: Config-as-Pointers with Atomic Epoch-Boundary Activation (`stage-config-pointer`, `apply-epoch-boundary-configs`)
   - `P-DEPLOY-2`: Code-as-Pointers: Two-Stage Self-Update & Verification Before Switch (`verify-and-stage-code-switch`)
   - `P-DEPLOY-3`: Zero-Downtime Rolling Upgrades (`transition-rollout`, `build-rollout-plan`)
   - `P-DEPLOY-4`: Simulation-Gated Deployment Simulator (`simulate-rollout-plan`)
   - `P-DEPLOY-5`: Full Hash-Chained On-Network Audit Trail (`append-audit-record`, `reconstruct-cluster-history-from-audit-trail`)
   - `P-DEPLOY-6`: Runtime Diversity (`order-rollout-stages-mixed-runtime`)
   - `P-DEPLOY-7`: Control-Plane Transport Redundancy (`route-control-plane-envelope`)
   - `P-DEPLOY-8`: Six-Nines SLA & Release Velocity Instrumentation (`compute-sla-and-velocity-report`)
   - `P-DEPLOY-9`: Monte Carlo Tokenomics v2.1 `theta*` & Balance-Preserving Genesis Reset (`execute-balance-preserving-genesis-reset`)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as bridge-htlc]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.state.root :as state-root]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)
(def ^:private long0 state-root/long0)
(def ^:private valid-long? state-root/valid-long?)

;; =============================================================================
;; 0. Shared Pure Helpers & Ratified Monte Carlo v2.1 Theta* (P-DEPLOY-9)
;; =============================================================================

(def ratified-theta-star
  "Selected Monte Carlo Tokenomics v2.1 Pareto-optimal parameter vector (`BIP-009` / `P-DEPLOY-9`)."
  config/ratified-theta-star)

(def ratified-theta-star-metrics
  "Recorded Monte Carlo v2.1 Pareto frontier metrics for `ratified-theta-star`."
  config/ratified-theta-star-metrics)

(def genesis-prev-hash
  "Canonical 64-zero hex prev-hash for the first record in a hash-chained audit trail."
  "0000000000000000000000000000000000000000000000000000000000000000")

(def ^:private normalize-hex state-root/normalize-hex)
(def ^:private valid-cid-64? chunk-const/cid64?)
(def sha256-hex "Re-export of `bitecho.state.root/sha256-hex`." state-root/sha256-hex)

(defn- math-ceil
  [n]
  #?(:clj (long (Math/ceil (double n)))
     :cljs (long (js/Math.ceil (double n)))))

;; =============================================================================
;; 1. P-DEPLOY-5: Full Hash-Chained On-Network Audit Trail
;; =============================================================================

(defn canonical-audit-record-payload
  "Returns the canonical vector signed and hashed for an audit record."
  [{:keys [seq epoch timestamp-ms event-type prev-hash payload signer]}]
  ["bitecho-deploy-audit-v1"
   (long0 seq)
   (long0 epoch)
   (long0 timestamp-ms)
   (if (keyword? event-type) (name event-type) (str event-type))
   (str (or prev-hash genesis-prev-hash))
   (or payload {})
   (str (or signer ""))])

(defn make-audit-record
  "Constructs a signed (when `privkey` is provided) hash-chained deployment audit record."
  [{:keys [seq epoch timestamp-ms event-type prev-hash payload signer privkey]}]
  (let [norm-prev (or (normalize-hex prev-hash) genesis-prev-hash)
        norm-signer (or (normalize-hex signer) "system")
        base {:seq (long (or seq 1))
              :epoch (long0 epoch)
              :timestamp-ms (long (or timestamp-ms (* (long0 epoch) 10000)))
              :event-type (keyword event-type)
              :prev-hash norm-prev
              :payload (or payload {})
              :signer norm-signer}
        canon-vec (canonical-audit-record-payload base)
        rec-hash (sha256-hex canon-vec)
        sig-hex (if privkey
                  (let [s (crypto/sign-canonical privkey canon-vec)]
                    (str/lower-case (if (string? s) s (basalt/bytes->hex s))))
                  (sha256-hex ["system-audit-sig" rec-hash]))]
    (assoc base
           :record-hash rec-hash
           :signature sig-hex)))

(defn append-audit-record
  "Appends a new hash-chained audit record to `(:audit-trail state)`."
  [state {:keys [epoch timestamp-ms event-type payload signer privkey]}]
  (let [trail (vec (or (:audit-trail state) []))
        last-rec (peek trail)
        next-seq (inc (long0 (:seq last-rec)))
        prev-hash (or (:record-hash last-rec) genesis-prev-hash)
        eff-epoch (long (or epoch (:epoch state) 0))
        rec (make-audit-record {:seq next-seq
                                :epoch eff-epoch
                                :timestamp-ms (or timestamp-ms (* eff-epoch 10000))
                                :event-type event-type
                                :prev-hash prev-hash
                                :payload payload
                                :signer (or signer (:node-pubkey state) (:pubkey state) "system")
                                :privkey (or privkey (:node-private-key state))})]
    {:state (assoc state :audit-trail (conj trail rec))
     :record rec}))

(defn verify-audit-record
  "Verifies hash integrity and (when signer is a valid hex pubkey and signature is Ed25519) signature of a single audit record."
  [record expected-prev-hash]
  (let [prev-ok? (= (or expected-prev-hash genesis-prev-hash)
                    (:prev-hash record))
        canon-vec (canonical-audit-record-payload record)
        expected-hash (sha256-hex canon-vec)
        hash-ok? (= expected-hash (:record-hash record))
        signer (:signer record)
        sig (:signature record)
        sig-ok? (cond
                  (or (nil? sig) (str/blank? (str sig)))
                  false

                  (= sig (sha256-hex ["system-audit-sig" expected-hash]))
                  true

                  (and (string? signer)
                       (str/starts-with? (str/lower-case (str/trim signer)) "echp1")
                       (map? (:principal-proof record)))
                  (try
                    (true? (:ok? (principal/verify-principal-proof
                                  signer
                                  (fressian/encode-canonical canon-vec)
                                  (:principal-proof record)
                                  (pqc/default-mldsa65-provider)
                                  {:context :pointer :allow-v0? false})))
                    (catch #?(:clj Exception :cljs :default) _ false))

                  (and (string? signer)
                       (or (= 64 (count signer)) (= 88 (count signer)))
                       (re-matches #"^[0-9a-fA-F]+$" signer))
                  (try
                    (crypto/verify-canonical
                     (basalt/hex->bytes signer)
                     canon-vec
                     (basalt/hex->bytes sig))
                    (catch #?(:clj Exception :cljs :default) _ false))

                  :else
                  false)]
    {:valid? (and prev-ok? hash-ok? sig-ok?)
     :prev-ok? prev-ok?
     :hash-ok? hash-ok?
     :sig-ok? sig-ok?}))

(defn reconstruct-cluster-history-from-audit-trail
  "Pure auditor function (`P-DEPLOY-5`) that verifies hash-chain & signature integrity across
   `audit-records` and reconstructs the exact `:active-code-cid`, `:active-config-hash`,
   `:authorizing-bip-cid`, and `:stage` status of every node at `query-epoch` from audit records alone."
  [audit-records query-epoch]
  (let [q-ep (long0 query-epoch)]
    (loop [rem-recs (vec audit-records)
           expected-prev genesis-prev-hash
           expected-seq 1
           chain-valid? true
           sigs-valid? true
           auth-bip-cid nil
           active-stage :idle
           nodes-map {}]
      (if (empty? rem-recs)
        {:chain-valid? chain-valid?
         :signatures-valid? sigs-valid?
         :query-epoch q-ep
         :authorizing-bip-cid auth-bip-cid
         :stage-at-epoch active-stage
         :nodes-at-epoch nodes-map}
        (let [rec (first rem-recs)
              v (verify-audit-record rec expected-prev)
              seq-ok? (= expected-seq (long (or (:seq rec) -1)))
              next-chain-valid? (and chain-valid? seq-ok? (:prev-ok? v) (:hash-ok? v))
              next-sigs-valid? (and sigs-valid? (:sig-ok? v))
              rec-ep (long0 (:epoch rec))
              apply-to-view? (<= rec-ep q-ep)
              ev-type (:event-type rec)
              p (:payload rec)
              next-bip (if (and apply-to-view? (:ratified-bip-cid p))
                         (:ratified-bip-cid p)
                         auth-bip-cid)
              next-stage (if (and apply-to-view? (:stage p))
                           (:stage p)
                           active-stage)
              upd-node (fn [f]
                         (if-let [nid (:node-id p)]
                           (update nodes-map nid #(merge {:node-id nid} % (f %)))
                           nodes-map))
              next-nodes
              (if-not apply-to-view?
                nodes-map
                (case ev-type
                  :bip-ratified
                  (reduce-kv (fn [acc nid ninfo]
                               (assoc acc nid
                                      {:node-id nid :runtime (:runtime ninfo :jvm)
                                       :active-code-cid (:active-code-cid ninfo)
                                       :active-config-hash (:active-config-hash ninfo)
                                       :authorizing-bip-cid (or (:ratified-bip-cid p) next-bip)
                                       :stage :baseline}))
                             nodes-map (or (:initial-nodes p) {}))

                  :node-switched
                  (upd-node #(do {:active-code-cid (or (:code-cid p) (:active-code-cid %))
                                  :active-config-hash (or (:config-hash p) (:active-config-hash %))
                                  :authorizing-bip-cid (or (:ratified-bip-cid p) next-bip (:authorizing-bip-cid %))
                                  :stage (or (:stage p) next-stage)}))

                  :config-activated
                  (let [cfg-h (:active-config-hash p)]
                    (if-let [nid (:node-id p)]
                      (assoc-in nodes-map [nid :active-config-hash] cfg-h)
                      (update-vals nodes-map #(assoc % :active-config-hash cfg-h))))

                  :auto-rollback
                  (update-vals nodes-map
                               #(assoc %
                                       :active-code-cid (or (:last-known-good-code-cid p) (:active-code-cid %))
                                       :active-config-hash (or (:last-known-good-config-hash p) (:active-config-hash %))
                                       :stage :rolled-back))

                  :unified-rollout-applied
                  (upd-node #(do {:active-code-cid (or (:code-cid p) (:active-code-cid %))
                                  :system-merkle-root (or (:system-merkle-root p) (:system-merkle-root %))
                                  :stage (or (:stage p) next-stage)}))

                  :unified-rollout-rolled-back
                  (upd-node #(do {:active-code-cid (or (:last-known-good-code-cid p) (:active-code-cid %))
                                  :system-merkle-root (or (:last-known-good-merkle-root p) (:system-merkle-root %))
                                  :stage :rolled-back}))

                  nodes-map))]
          (recur (subvec rem-recs 1)
                 (:record-hash rec)
                 (inc expected-seq)
                 next-chain-valid?
                 next-sigs-valid?
                 next-bip
                 next-stage
                 next-nodes))))))

;; =============================================================================
;; 2. P-DEPLOY-1: Config-as-Pointers with Atomic Epoch-Boundary Activation
;; =============================================================================

(def canonical-config-pointer-map "Re-export of `bitecho.state.root/canonical-config-pointer-map`." state-root/canonical-config-pointer-map)
(def canonical-config-pointer-signing-payload "Re-export of `bitecho.state.root/canonical-config-pointer-signing-payload`." state-root/canonical-config-pointer-signing-payload)
(def sign-config-pointer "Re-export of `bitecho.state.root/sign-config-pointer`." state-root/sign-config-pointer)
(def safe-long "Re-export of `bitecho.state.root/safe-long`." state-root/safe-long)
(def default-max-config-seq-floor-jump "Re-export of `bitecho.state.root/default-max-config-seq-floor-jump`." state-root/default-max-config-seq-floor-jump)
(def deploy-channel-for-state "Re-export of `bitecho.state.root/deploy-channel-for-state`." state-root/deploy-channel-for-state)
(def required-deploy-threshold "Re-export of `bitecho.state.root/required-deploy-threshold`." state-root/required-deploy-threshold)
(def canonical-crl-signing-payload "Re-export of `bitecho.state.root/canonical-crl-signing-payload`." state-root/canonical-crl-signing-payload)
(def verify-deploy-proof-or-sig "Re-export of `bitecho.state.root/verify-deploy-proof-or-sig`." state-root/verify-deploy-proof-or-sig)
(def effective-revoked-authorities "Re-export of `bitecho.state.root/effective-revoked-authorities`." state-root/effective-revoked-authorities)
(def verify-config-pointer "Re-export of `bitecho.state.root/verify-config-pointer`." state-root/verify-config-pointer)
(def apply-deploy-authority-crl "Re-export of `bitecho.state.root/apply-deploy-authority-crl`." state-root/apply-deploy-authority-crl)
(def extract-persisted-updater-policy "Re-export of `bitecho.state.root/extract-persisted-updater-policy`." state-root/extract-persisted-updater-policy)
(def parse-persisted-updater-policy "Re-export of `bitecho.state.root/parse-persisted-updater-policy`." state-root/parse-persisted-updater-policy)
(def bip058-devnet-cutover-economy-keys
  "Exact ratified BIP-058 §3-§5 equilibrium parameter keys promoted on zero-reset devnet cutover
   (Wave 16A). Never includes genesis supply caps, custody allocations, or S5/defense hard holds."
  [:tokenomics-version
   :k-base-bps
   :k-max-bps
   :supply-floor-ech
   :supply-ramp-upper-ech
   :treasury-trailing-epochs
   :exclude-custody-from-s-circ?
   :fee-controller-target-annual-bps
   :fee-controller-max-step-bps
   :fee-controller-deadband-bps
   :active-duty-only?
   :active-duty-weight-fn
   :validator-stake-saturation-bps
   :paid-rpc-split
   :faucet-min-claim-ech
   :faucet-default-claim-ech
   :faucet-max-claim-ech
   :faucet-daily-cap-ech
   :faucet-epochs-per-day])

(defn build-bip058-devnet-cutover-domains
  "Pure Wave 16A builder returning the exact ratified BIP-058 §3-§5 `:domains {:economy {...}}`
   map for zero-reset live devnet cutover via in-band BFT `:config-pointer-stage`.
   Never widens S5/defense hard holds and never mutates genesis supply/custody or balances.
   Optional `opts` supports `:min-signaling-burn` (positive integer)."
  ([]
   (build-bip058-devnet-cutover-domains nil))
  ([opts]
   (let [base (select-keys config/bip058-testnet-genesis-defaults bip058-devnet-cutover-economy-keys)
         min-burn (when (and (map? opts) (valid-long? (:min-signaling-burn opts))
                             (pos? (long (:min-signaling-burn opts))))
                    (long (:min-signaling-burn opts)))]
     {:economy (cond-> base
                 min-burn (assoc :min-signaling-burn min-burn))})))

(defn- inc-deploy-diag
  [state k]
  (update state :diagnostics (fn [d] (assoc (or d {}) k (inc (long (get d k 0)))))))

(defn- deploy-audit-fx [audit-res]
  {:fx/type :fx/emit :op :audit-record :record (:record audit-res)})

(defn stage-config-pointer
  "Pure function (`P-DEPLOY-1` + Wave 16A): validates authority/2-of-3 quorum/CRL/floor and stages
   pending config for `:activate-at-epoch` without mutating active config mid-epoch.
   - Exact duplicate (`same :config-hash` AND `same :seq`, whether active or already staged) is
     strictly idempotent (`{:ok? true :duplicate? true :idempotent? true}`) after proof verification.
   - Enforces strict monotonic `:seq` against BOTH `:active-config-seq` and all already-staged
     pointers in `:staged-config-pointers`.
   - Enforces strict future `:activate-at-epoch > max(epoch, finalized-epoch)`.
   - Optional `opts` supports `:bft? true` to tag BFT-finalized staged pointers so local wall-clock
     ticks cannot prematurely activate ahead of finalized consensus.
   - Emits a counted `:diagnose` effect if validation fails (Rule 5)."
  ([state pointer-map]
   (stage-config-pointer state pointer-map nil))
  ([state pointer-map opts]
   (let [has-block-ep? (and (map? opts) (some? (:block-epoch opts)))
         effective-ep (if has-block-ep?
                        ;; Deterministic BFT finalized-block execution: ignore local wall-clock
                        ;; :epoch and chain-tip [:streamlet :finalized-epoch] so lagged/replaying
                        ;; nodes and clock-skewed validators compute identical state & :audit-head.
                        (safe-long (:block-epoch opts) 0)
                        (let [cur-ep (safe-long (or (:current-epoch opts) (:current-epoch state) (:epoch state)) 0)
                              fin-ep (safe-long (or (:last-executed-finalized-epoch state)
                                                    (get-in state [:streamlet :finalized-epoch]))
                                                0)]
                          (max cur-ep fin-ep)))
         ;; Verify signature, quorum, CRL, and monotonic floor FIRST (fail-closed before duplicate check)
         v (verify-config-pointer state pointer-map {:check-seq? false :current-epoch effective-ep})]
     (if-not (:ok? v)
       (let [diag {:fx/type :fx/diagnose
                   :reason :config-pointer-rejected
                   :error (:error v)}
             st' (inc-deploy-diag state :config-pointer-rejected)]
         {:ok? false
          :error (:error v)
          :state st'
          :effects [diag]})
       (let [ptr (:pointer v)
             ptr-hash (:config-hash ptr)
             ptr-seq (safe-long (:seq ptr) 0)
             act-ep (safe-long (:activate-at-epoch ptr) 0)
             staged-map (or (:staged-config-pointers state) {})
             active-seq (safe-long (:active-config-seq state) 0)
             active-dup? (and (some? (:active-config-hash state))
                              (= ptr-hash (:active-config-hash state))
                              (= ptr-seq active-seq))
             staged-dup? (boolean
                          (some (fn [p]
                                  (and (= ptr-hash (:config-hash p))
                                       (= ptr-seq (safe-long (:seq p) 0))))
                                (vals staged-map)))
             max-known-seq (reduce max
                                   active-seq
                                   (map #(safe-long (:seq %) 0) (vals staged-map)))]
         (cond
           (or active-dup? staged-dup?)
           {:ok? true
            :duplicate? true
            :idempotent? true
            :pointer ptr
            :state state
            :effects []}

           (<= ptr-seq max-known-seq)
           (let [diag {:fx/type :fx/diagnose
                       :reason :config-pointer-rejected
                       :error :stale-config-pointer-seq
                       :seq ptr-seq
                       :max-known-seq max-known-seq}
                 st' (inc-deploy-diag state :config-pointer-rejected)]
             {:ok? false
              :error :stale-config-pointer-seq
              :state st'
              :effects [diag]})

           (<= act-ep effective-ep)
           (let [diag {:fx/type :fx/diagnose
                       :reason :config-pointer-past-epoch
                       :activate-at-epoch act-ep
                       :current-epoch effective-ep}
                 st' (inc-deploy-diag state :config-pointer-rejected)]
             {:ok? false
              :error :config-pointer-past-epoch
              :state st'
              :effects [diag]})

           :else
           (let [stored-ptr (cond-> ptr
                              (true? (:bft? opts)) (assoc :staged-by-bft? true))
                 audit-res (append-audit-record
                            state
                            {:epoch effective-ep
                             :event-type :config-pointer-updated
                             :payload {:seq ptr-seq
                                       :activate-at-epoch act-ep
                                       :config-hash ptr-hash
                                       :code-target-cid (:code-target-cid ptr)}
                             :signer (:author-pubkey ptr)})
                 st' (assoc-in (:state audit-res) [:staged-config-pointers act-ep] stored-ptr)]
             {:ok? true
              :pointer stored-ptr
              :state st'
              :effects [(deploy-audit-fx audit-res)]})))))))

(defn- merge-config-pointer-into-config
  "Merges a staged config pointer's `:domains` and `:policy-theta` parameters into `cfg`."
  [cfg ptr]
  (let [domains (:domains ptr)
        theta (:policy-theta ptr)
        consensus-cfg (when (map? (:consensus domains)) (:consensus domains))
        economy-cfg (when (map? (:economy domains)) (:economy domains))
        transport-cfg (when (map? (:transport domains)) (:transport domains))
        storage-cfg (when (map? (:storage domains)) (:storage domains))
        merged (merge (or cfg {})
                      consensus-cfg
                      economy-cfg
                      transport-cfg
                      storage-cfg
                      theta
                      (when (seq theta) {:policy-theta theta})
                      (when (not (str/blank? (str (:code-target-cid ptr))))
                        {:code-target-cid (:code-target-cid ptr)})
                      (when (map? (:host-target ptr))
                        {:host-target (:host-target ptr)})
                      (when (not (str/blank? (str (:system-merkle-root ptr))))
                        {:system-merkle-root (:system-merkle-root ptr)}))]
    (cond-> merged
      (:min-signaling-burn merged)
      (assoc :burn-floor (long (:min-signaling-burn merged))))))

(defn- activate-staged-config-pointer
  [st due-ptr ep target-ep extra-payload effects]
  (let [new-cfg (merge-config-pointer-into-config (:config st) due-ptr)
        cfg-hash (or (:config-hash due-ptr) (sha256-hex (canonical-config-pointer-map due-ptr)))
        audit-res (append-audit-record
                   st
                   {:epoch ep
                    :event-type :config-activated
                    :payload (merge {:seq (:seq due-ptr) :activate-at-epoch (long target-ep)
                                     :active-config-hash cfg-hash :code-target-cid (:code-target-cid due-ptr)
                                     :policy-theta (:policy-theta due-ptr)}
                                    extra-payload)
                    :signer (:author-pubkey due-ptr)})
        st' (-> (:state audit-res)
                (assoc :config new-cfg :active-config-hash cfg-hash :active-config-seq (:seq due-ptr)
                       :burn-floor (long (or (:min-signaling-burn new-cfg) (:burn-floor new-cfg) 100)))
                (update :staged-config-pointers dissoc target-ep))]
    {:state st' :activated? true :active-config-hash cfg-hash
     :effects (conj effects (deploy-audit-fx audit-res))}))

(defn apply-epoch-boundary-configs
  "Pure function (`P-DEPLOY-1`): at the exact epoch boundary (`new-epoch == :activate-at-epoch`),
   atomically activates staged config parameters, records `:active-config-hash`, and emits a
   hash-chained `:config-activated` audit record.
   BFT-staged pointers (`:staged-by-bft? true`, Wave 16A) are skipped on local wall-clock ticks so
   activation happens strictly at consensus-finalized block boundaries (`apply-finalized-epoch-configs`).
   If any non-BFT staged config has `activate-at-epoch + delta < new-epoch` without having been applied,
   emits a counted `:diagnose` (`:reason :config-activation-missed`, Rule 5)."
  ([state new-epoch]
   (apply-epoch-boundary-configs state new-epoch 1))
  ([state new-epoch delta-epochs]
   (let [ep (long new-epoch)
         delta (max 0 (long (or delta-epochs 1)))
         staged-map (or (:staged-config-pointers state) {})
         raw-due (get staged-map ep)
         due-ptr (when (and raw-due (not (true? (:staged-by-bft? raw-due)))) raw-due)
         missed-eps (filterv (fn [target-ep]
                               (let [p (get staged-map target-ep)]
                                 (and (not (true? (:staged-by-bft? p)))
                                      (< (+ (long target-ep) delta) ep))))
                             (keys staged-map))
         [st-after-missed missed-effects]
         (reduce (fn [[st effs] missed-ep]
                   (let [m-ptr (get staged-map missed-ep)
                         diag {:fx/type :fx/diagnose :reason :config-activation-missed
                               :activate-at-epoch missed-ep :current-epoch ep :config-hash (:config-hash m-ptr)}
                         audit-res (append-audit-record
                                    st {:epoch ep :event-type :config-activation-missed
                                        :payload {:activate-at-epoch missed-ep :current-epoch ep
                                                  :config-hash (:config-hash m-ptr)}})
                         st' (-> (:state audit-res)
                                 (update :staged-config-pointers dissoc missed-ep)
                                 (update-in [:diagnostics :config-activation-missed] (fnil inc 0)))]
                     [st' (conj effs diag (deploy-audit-fx audit-res))]))
                 [(assoc state :epoch ep) []]
                 missed-eps)]
     (if-not due-ptr
       {:state st-after-missed :activated? false :effects missed-effects}
       (activate-staged-config-pointer st-after-missed due-ptr ep ep nil missed-effects)))))

(defn apply-finalized-epoch-configs
  "Pure Wave 16A finalized-boundary activation: deterministically activates any staged config
   pointers due at or before `finalized-epoch` (in ascending `:activate-at-epoch` order) WITHOUT
   rolling back local `:epoch`, guaranteeing identical state digests across live and lagged/replaying
   nodes (including across skipped Streamlet rounds)."
  [state finalized-epoch]
  (let [fin-ep (long finalized-epoch)
        staged-map (or (:staged-config-pointers state) {})
        due-eps (vec (sort (filter #(<= (long %) fin-ep) (keys staged-map))))]
    (if (empty? due-eps)
      {:state state :activated? false :effects []}
      (reduce
       (fn [{:keys [state effects]} target-ep]
         (if-let [due-ptr (get-in state [:staged-config-pointers target-ep])]
           (activate-staged-config-pointer state due-ptr fin-ep target-ep {:finalized-epoch fin-ep} effects)
           {:state state :activated? true :effects effects}))
       {:state state :activated? false :effects []}
       due-eps))))

(defn statusz-config-pointer-summary
  "Pure Wave 16A summary-only projection for `/statusz`: exposes active config hash/seq, staged
   count/epochs, order-independent trusted-deploy-authorities count & SHA-256 digest (for pre-Stage-B
   6/6 fleet parity verification), and active BIP-058 tokenomics telemetry. Never exposes raw
   authority pubkeys, principal IDs, signatures, or full pointer blobs."
  [state]
  (let [cfg (or (:config state) {})
        tr (:treasury state)
        trusted (vec (sort (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                                        (:trusted-deploy-authorities cfg))))))
        staged-eps (vec (sort (map #(safe-long % 0) (keys (:staged-config-pointers state)))))]
    {:active-config-hash (:active-config-hash state)
     :active-config-seq (safe-long (:active-config-seq state) 0)
     :staged-count (count staged-eps)
     :staged-epochs staged-eps
     :trusted-deploy-authorities-count (count trusted)
     :trusted-deploy-authorities-digest (when (seq trusted) (sha256-hex (str/join "," trusted)))
     :tokenomics-version (or (:tokenomics-version cfg) :v2.1)
     :k-bps (safe-long (or (:last-k-bps tr) (:k-bps state) (:k-base-bps cfg)) 5000)
     :fee-scale-bps (safe-long (or (:fee-scale-bps tr) (:fee-scale-bps state) (:fee-scale-bps cfg)) 10000)}))

;; =============================================================================
;; 3. P-DEPLOY-2: Code-as-Pointers: Two-Stage Self-Update & Verification
;; =============================================================================

(defn canonical-code-pointer-signing-payload
  "Canonical signing payload for a release authority code pointer chained to `ratified-bip-cid`."
  [{:keys [target-cid ratified-bip-cid authority-pubkey]}]
  ["bitecho-code-pointer-v1"
   (or (normalize-hex target-cid) "")
   (or (normalize-hex ratified-bip-cid) "")
   (or (normalize-hex authority-pubkey) "")])

(defn sign-code-pointer
  "Signs a code pointer `{:target-cid :ratified-bip-cid :authority-pubkey}` with `authority-privkey`."
  [authority-privkey code-ptr]
  (let [payload (canonical-code-pointer-signing-payload code-ptr)
        sig (crypto/sign-canonical authority-privkey payload)]
    (str/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))))

(defn verify-and-stage-code-switch
  "Pure function (`P-DEPLOY-2`): verifies content-addressed artifact SHA-256 equals `target-cid`
   and verifies release authority signature chained to `ratified-bip-cid`.
   On any mismatch, refuses to switch, increments `[:diagnostics :code-switch-rejected]`,
   and emits a counted `:diagnose` (`:reason :code-verification-failed`) + audit record (Rule 5)."
  [state {:keys [target-cid artifact-bytes pointer-sig authority-pubkey ratified-bip-cid gate-epoch]}]
  (let [norm-target (normalize-hex target-cid)
        norm-auth (normalize-hex authority-pubkey)
        norm-bip (normalize-hex ratified-bip-cid)
        actual-cid (when (and artifact-bytes (bytes? artifact-bytes))
                     (sha256-hex artifact-bytes))
        hash-ok? (and (some? norm-target)
                      (some? actual-cid)
                      (= norm-target actual-cid))
        ratified-set (set (map normalize-hex (or (:ratified-bip-cids state) #{})))
        bip-ok? (and (some? norm-bip)
                     (or (empty? ratified-set)
                         (contains? ratified-set norm-bip)))
        trusted-auths (set (map normalize-hex (or (:trusted-deploy-authorities state) #{})))
        auth-ok? (and (some? norm-auth)
                      (or (empty? trusted-auths)
                          (contains? trusted-auths norm-auth)))
        sig-ok? (boolean
                 (when (and norm-target norm-bip norm-auth
                            (string? pointer-sig) (not (str/blank? pointer-sig)))
                   (try
                     (crypto/verify-canonical
                      (basalt/hex->bytes norm-auth)
                      (canonical-code-pointer-signing-payload
                       {:target-cid norm-target
                        :ratified-bip-cid norm-bip
                        :authority-pubkey norm-auth})
                      (basalt/hex->bytes pointer-sig))
                     (catch #?(:clj Exception :cljs :default) _ false))))]
    (if (and hash-ok? bip-ok? auth-ok? sig-ok?)
      (let [cur-ep (long0 (:epoch state))
            staged {:target-cid norm-target
                    :ratified-bip-cid norm-bip
                    :authority-pubkey norm-auth
                    :gate-epoch (long (or gate-epoch cur-ep))
                    :verified? true}
            audit-res (append-audit-record
                       state
                       {:epoch cur-ep
                        :event-type :node-code-verified
                        :payload (assoc staged :node-id (:node-id state))
                        :signer norm-auth})
            st' (assoc (:state audit-res) :staged-code-switch staged)]
        {:ok? true
         :staged-code-switch staged
         :state st'
         :effects [(deploy-audit-fx audit-res)]})
      (let [failure-cause (cond
                            (not hash-ok?) :artifact-hash-mismatch
                            (not bip-ok?) :unratified-bip-cid
                            (not auth-ok?) :unauthorized-release-authority
                            (not sig-ok?) :invalid-pointer-signature
                            :else :verification-failed)
            cur-ep (long0 (:epoch state))
            diag {:fx/type :fx/diagnose
                  :reason :code-verification-failed
                  :cause failure-cause
                  :target-cid norm-target
                  :actual-cid actual-cid
                  :ratified-bip-cid norm-bip}
            audit-res (append-audit-record
                       state
                       {:epoch cur-ep
                        :event-type :code-verification-failed
                        :payload {:node-id (:node-id state)
                                  :cause failure-cause
                                  :target-cid norm-target
                                  :actual-cid actual-cid}})
            st' (-> (:state audit-res)
                    (dissoc :staged-code-switch)
                    (update-in [:diagnostics :code-switch-rejected] (fnil inc 0)))]
        {:ok? false
         :error :code-verification-failed
         :cause failure-cause
         :state st'
         :effects [diag (deploy-audit-fx audit-res)]}))))

;; =============================================================================
;; 4. P-DEPLOY-6 & P-DEPLOY-3: Runtime Diversity & Rollout State Machine
;; =============================================================================

(defn make-cluster-spec
  "Builds a canonical multi-validator cluster specification mixing `:jvm` and `:nodejs` runtimes."
  [node-descriptors]
  (let [nodes-map
        (into (sorted-map)
              (map-indexed
               (fn [idx desc]
                 (let [nid (keyword (or (:node-id desc) (str "node" (inc idx))))
                       rt (keyword (or (:runtime desc) (if (even? idx) :jvm :nodejs)))
                       kp (or (:keypair desc)
                              (crypto/generate-keypair (str "deploy-val-" (name nid) "-" idx)))
                       pub (:public kp)
                       pk-hex (if (string? pub) pub (basalt/bytes->hex pub))]
                   [nid {:node-id nid
                         :runtime rt
                         :pubkey pk-hex
                         :privkey (:private kp)}]))
               node-descriptors))
        n (count nodes-map)
        quorum (math-ceil (/ (* 2.0 (double (max 1 n))) 3.0))]
    {:nodes nodes-map
     :validator-count n
     :quorum-threshold (max 1 quorum)}))

(defn default-six-validator-cluster-spec
  "Canonical 6-validator devnet cluster spec mixing `:jvm` and `:nodejs` validators (`P-DEPLOY-6`)."
  []
  (make-cluster-spec
   [{:node-id :node1 :runtime :jvm}
    {:node-id :node2 :runtime :nodejs}
    {:node-id :node3 :runtime :jvm}
    {:node-id :ns1   :runtime :nodejs}
    {:node-id :ns2   :runtime :jvm}
    {:node-id :ns3   :runtime :nodejs}]))

(defn order-rollout-stages-mixed-runtime
  "Orders validator nodes into `{:canary [1-node] :minority [k-nodes] :remainder [rest-nodes]}`
   such that when both `:jvm` and `:nodejs` runtimes exist in the cluster, `:canary` and `:minority`
   together cover both `:jvm` and `:nodejs` runtimes (`P-DEPLOY-6`)."
  [nodes-map]
  (let [entries (vec (sort-by (comp name first) nodes-map))
        jvm-ids (mapv first (filter #(= :jvm (:runtime (second %))) entries))
        node-ids (mapv first (filter #(= :nodejs (:runtime (second %))) entries))
        other-ids (mapv first (remove #(contains? #{:jvm :nodejs} (:runtime (second %))) entries))
        interleaved (loop [a jvm-ids
                           b node-ids
                           acc []]
                      (if (and (empty? a) (empty? b))
                        (into acc other-ids)
                        (recur (vec (rest a))
                               (vec (rest b))
                               (cond-> acc
                                 (seq a) (conj (first a))
                                 (seq b) (conj (first b))))))
        n (count interleaved)
        canary-cnt (if (pos? n) 1 0)
        minority-cnt (cond
                       (<= n 2) 0
                       (<= n 4) 1
                       :else 2)
        canary (subvec interleaved 0 canary-cnt)
        minority (subvec interleaved canary-cnt (+ canary-cnt minority-cnt))
        remainder (subvec interleaved (+ canary-cnt minority-cnt) n)]
    {:canary canary
     :minority minority
     :remainder remainder
     :ordered-nodes interleaved}))

(defn build-rollout-plan
  "Constructs a deterministic epoch-gated rollout plan with gate window `W` (default `8` epochs)."
  [cluster-spec {:keys [start-epoch gate-window-epochs old-code-cid target-code-cid
                        old-config-hash target-config-hash ratified-bip-cid]}]
  (let [start-ep (long (or start-epoch 10))
        w (max 1 (long (or gate-window-epochs 8)))
        stages (order-rollout-stages-mixed-runtime (:nodes cluster-spec))
        old-code (or (normalize-hex old-code-cid) (sha256-hex "code-v0"))
        new-code (or (normalize-hex target-code-cid) (sha256-hex "code-v1"))
        old-cfg (or (normalize-hex old-config-hash) (sha256-hex "cfg-v0"))
        new-cfg (or (normalize-hex target-config-hash) (sha256-hex "cfg-v1"))
        bip-cid (or (normalize-hex ratified-bip-cid) (sha256-hex "bip-009"))]
    {:start-epoch start-ep
     :gate-window-epochs w
     :stages (select-keys stages [:canary :minority :remainder])
     :stage-order [:canary :minority :remainder]
     :gate-epochs {:canary (+ start-ep w)
                   :minority (+ start-ep (* 2 w))
                   :remainder (+ start-ep (* 3 w))}
     :old-code-cid old-code
     :target-code-cid new-code
     :old-config-hash old-cfg
     :target-config-hash new-cfg
     :last-known-good-code-cid old-code
     :last-known-good-config-hash old-cfg
     :ratified-bip-cid bip-cid}))

(defn init-rollout-state
  "Initializes the pure rollout controller state map (`Rule 4`)."
  [cluster-spec rollout-plan]
  (let [old-code (:old-code-cid rollout-plan)
        old-cfg (:old-config-hash rollout-plan)
        bip-cid (:ratified-bip-cid rollout-plan)
        init-nodes (into (sorted-map)
                         (map (fn [[nid ndesc]]
                                [nid {:node-id nid
                                      :runtime (:runtime ndesc :jvm)
                                      :pubkey (:pubkey ndesc)
                                      :active-code-cid old-code
                                      :active-config-hash old-cfg
                                      :authorizing-bip-cid bip-cid
                                      :healthy? true
                                      :stage :baseline}]))
                         (:nodes cluster-spec))]
    {:phase :idle
     :stage nil
     :generation 1
     :epoch (long (:start-epoch rollout-plan 0))
     :plan rollout-plan
     :cluster-spec cluster-spec
     :nodes init-nodes
     :consecutive-stall-epochs 0
     :max-consecutive-stall-epochs 0
     :finalization-stall-epochs 0
     :finalized-blocks-count 0
     :finalized-blocks-during-heterogeneous-window 0
     :messages-broadcast 0
     :messages-delivered 0
     :last-error nil
     :dropped 0
     :diagnostics {}
     :audit-trail []}))

(defn- stage-nodes
  [rollout-state stage-kw]
  (get-in rollout-state [:plan :stages stage-kw] []))

(defn- evaluate-gate-criteria
  "Evaluates mechanical gate criteria over the gate window `W`:
   1. No finalization stall `>= 3` consecutive epochs (and `0` deploy-attributable stall epochs).
   2. `100%` honest-quorum message delivery (`messages-delivered == messages-broadcast`).
   3. All upgraded nodes in the current stage are healthy and attest `:active-code-cid == target-code-cid`
      and `:active-config-hash == target-config-hash`."
  [rollout-state stage-kw]
  (let [plan (:plan rollout-state)
        target-code (:target-code-cid plan)
        target-cfg (:target-config-hash plan)
        upgraded-ids (stage-nodes rollout-state stage-kw)
        stall-ok? (and (< (long (:max-consecutive-stall-epochs rollout-state 0)) 3)
                       (zero? (long (:finalization-stall-epochs rollout-state 0))))
        delivery-ok? (= (long (:messages-broadcast rollout-state 0))
                        (long (:messages-delivered rollout-state 0)))
        attestation-ok? (every? (fn [nid]
                                  (let [n (get-in rollout-state [:nodes nid])]
                                    (and (true? (:healthy? n))
                                         (= target-code (:active-code-cid n))
                                         (= target-cfg (:active-config-hash n)))))
                                upgraded-ids)]
    {:passed? (and stall-ok? delivery-ok? attestation-ok?)
     :stall-ok? stall-ok?
     :delivery-ok? delivery-ok?
     :attestation-ok? attestation-ok?
     :reason (cond
               (not attestation-ok?) :stage-attestation-failed
               (not stall-ok?) :finalization-stall-detected
               (not delivery-ok?) :delivery-loss-detected
               :else :ok)}))

(defn- switch-stage-nodes
  [rollout-state stage-kw ep]
  (let [plan (:plan rollout-state)
        target-code (:target-code-cid plan)
        target-cfg (:target-config-hash plan)
        bip-cid (:ratified-bip-cid plan)
        nids (stage-nodes rollout-state stage-kw)]
    (reduce (fn [[st effs] nid]
              (let [st1 (-> st
                            (assoc-in [:nodes nid :active-code-cid] target-code)
                            (assoc-in [:nodes nid :active-config-hash] target-cfg)
                            (assoc-in [:nodes nid :authorizing-bip-cid] bip-cid)
                            (assoc-in [:nodes nid :stage] stage-kw))
                    audit-res (append-audit-record
                               st1
                               {:epoch ep
                                :event-type :node-switched
                                :payload {:node-id nid
                                          :stage stage-kw
                                          :code-cid target-code
                                          :config-hash target-cfg
                                          :ratified-bip-cid bip-cid}})]
                [(:state audit-res)
                 (conj effs (deploy-audit-fx audit-res))]))
            [rollout-state []]
            nids)))

(defn transition-rollout
  "Pure rollout state machine (`P-DEPLOY-3`, `Rule 4`, `Rule 5`):
   `(transition-rollout rollout-state event) -> [new-rollout-state effects]`.
   Stages: `[:canary :minority :remainder :completed :halted :rolled-back]`."
  [rollout-state event]
  (let [cur-gen (long (:generation rollout-state 1))
        ev-gen (:generation event)
        ep (long (or (:epoch event) (:epoch rollout-state) 0))]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:fx/type :fx/diagnose
                  :reason :stale-generation-callback
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (-> rollout-state
                    (update :dropped (fnil inc 0))
                    (update-in [:diagnostics :stale-generation-callback] (fnil inc 0)))]
        [st' [diag]])
      (case (:type event)
        :start-rollout
        (let [plan (:plan rollout-state)
              bip-cid (:ratified-bip-cid plan)
              a1 (append-audit-record
                  (assoc rollout-state :epoch ep :phase :canary :stage :canary)
                  {:epoch ep
                   :event-type :bip-ratified
                   :payload {:ratified-bip-cid bip-cid
                             :initial-nodes (:nodes rollout-state)}})
              a2 (append-audit-record
                  (:state a1)
                  {:epoch ep
                   :event-type :artifact-published
                   :payload {:target-code-cid (:target-code-cid plan)
                             :target-config-hash (:target-config-hash plan)
                             :ratified-bip-cid bip-cid}})
              a3 (append-audit-record
                  (:state a2)
                  {:epoch ep
                   :event-type :code-pointer-updated
                   :payload {:target-code-cid (:target-code-cid plan)
                             :target-config-hash (:target-config-hash plan)
                             :ratified-bip-cid bip-cid
                             :stage :canary}})
              [st-switched switch-effs] (switch-stage-nodes (:state a3) :canary ep)]
          [st-switched
           (into [(deploy-audit-fx a1)
                  (deploy-audit-fx a2)
                  (deploy-audit-fx a3)]
                 switch-effs)])

        :evaluate-gate
        (let [cur-stage (:stage rollout-state)
              verdict (evaluate-gate-criteria rollout-state cur-stage)]
          (if (:passed? verdict)
            (let [next-stage (case cur-stage
                               :canary :minority
                               :minority :remainder
                               :remainder :completed
                               :completed)
                  a-pass (append-audit-record
                          (assoc rollout-state :epoch ep :phase next-stage :stage next-stage)
                          {:epoch ep
                           :event-type :gate-passed
                           :payload {:stage cur-stage
                                     :next-stage next-stage
                                     :verdict verdict}})]
              (if (= next-stage :completed)
                [(:state a-pass)
                 [(deploy-audit-fx a-pass)]]
                (let [[st-switched switch-effs] (switch-stage-nodes (:state a-pass) next-stage ep)]
                  [st-switched
                   (into [(deploy-audit-fx a-pass)] switch-effs)])))
            ;; Mechanical gate failed -> automatic halt & rollback + regression seed capture
            (let [plan (:plan rollout-state)
                  lkg-code (:last-known-good-code-cid plan)
                  lkg-cfg (:last-known-good-config-hash plan)
                  bip-cid (:ratified-bip-cid plan)
                  seed (long0 (:seed event))
                  fault-sched (:fault-schedule event)
                  restored-nodes (into (sorted-map)
                                       (map (fn [[nid n]]
                                              [nid (assoc n
                                                          :active-code-cid lkg-code
                                                          :active-config-hash lkg-cfg
                                                          :healthy? true
                                                          :stage :rolled-back)]))
                                       (:nodes rollout-state))
                  a-fail (append-audit-record
                          rollout-state
                          {:epoch ep
                           :event-type :gate-failed
                           :payload {:stage cur-stage
                                     :verdict verdict
                                     :fault-schedule fault-sched}})
                  a-rb (append-audit-record
                        (:state a-fail)
                        {:epoch ep
                         :event-type :auto-rollback
                         :payload {:stage cur-stage
                                   :reason (:reason verdict)
                                   :last-known-good-code-cid lkg-code
                                   :last-known-good-config-hash lkg-cfg
                                   :ratified-bip-cid bip-cid
                                   :seed seed}})
                  diag {:fx/type :fx/diagnose
                        :reason :rollout-gate-failed-auto-rollback
                        :stage cur-stage
                        :cause (:reason verdict)}
                  reg-eff {:fx/type :fx/emit :op :regression-seed-capture
                           :seed seed
                           :stage cur-stage
                           :cause (:reason verdict)
                           :fault-schedule fault-sched}
                  st-rb (-> (:state a-rb)
                            (assoc :epoch ep
                                   :phase :rolled-back
                                   :stage :rolled-back
                                   :halted? true
                                   :rolled-back? true
                                   :nodes restored-nodes
                                   :last-error (:reason verdict))
                            (update :generation inc)
                            (update-in [:diagnostics :rollout-gate-failed-auto-rollback] (fnil inc 0)))]
              [st-rb
               [diag
                (deploy-audit-fx a-fail)
                (deploy-audit-fx a-rb)
                reg-eff]])))

        [rollout-state []]))))

;; =============================================================================
;; 5. P-DEPLOY-4: Simulation-Gated Deployment Simulator
;; =============================================================================

(defn- apply-injected-fault-at-stage
  "Applies deterministic fault injection to `rollout-state` during `stage-kw` while keeping
   honest quorum (`>= 4/6`) intact on the remaining validators."
  [rollout-state stage-kw fault-schedule]
  (if (or (nil? fault-schedule)
          (not= stage-kw (:stage fault-schedule)))
    rollout-state
    (let [fault-type (:fault-type fault-schedule)
          target-nid (first (stage-nodes rollout-state stage-kw))
          plan (:plan rollout-state)]
      (case fault-type
        :node-crash-mid-switch
        (assoc-in rollout-state [:nodes target-nid :healthy?] false)

        :gate-epoch-partition
        (assoc-in rollout-state [:nodes target-nid :active-config-hash] (:old-config-hash plan))

        :corrupt-artifact-hash
        (-> rollout-state
            (assoc-in [:nodes target-nid :active-code-cid] (:old-code-cid plan))
            (update-in [:diagnostics :code-switch-rejected] (fnil inc 0)))

        :byzantine-wrong-code-hash
        (assoc-in rollout-state [:nodes target-nid :active-code-cid]
                  (sha256-hex "byzantine-forged-code-cid"))

        rollout-state))))

(defn simulate-rollout-plan
  "Pure deterministic in-memory deployment simulator (`P-DEPLOY-4`).
   Executes the rollout plan across epochs on a multi-validator mixed-runtime cluster,
   stepping Streamlet/Contagion epoch finalization and message delivery at every epoch,
   and evaluating mechanical gate criteria at each stage gate epoch."
  [cluster-spec rollout-plan {:keys [seed fault-schedule]}]
  (let [sim-seed (long (or seed 1795112000))
        st0 (init-rollout-state cluster-spec rollout-plan)
        start-ep (long (:start-epoch rollout-plan 10))
        w (max 1 (long (:gate-window-epochs rollout-plan 8)))
        quorum-thresh (long (:quorum-threshold cluster-spec 4))
        [st-started start-effs] (transition-rollout st0 {:type :start-rollout :epoch start-ep :seed sim-seed})]
    (loop [stage-idx 0
           curr-st st-started
           all-effs (vec start-effs)
           min-healthy-nodes (count (:nodes cluster-spec))]
      (let [stages [:canary :minority :remainder]
            cur-stage (nth stages stage-idx nil)]
        (if (or (nil? cur-stage)
                (= :completed (:phase curr-st))
                (= :rolled-back (:phase curr-st)))
          (let [final-nodes (:nodes curr-st)
                code-cids (set (map :active-code-cid (vals final-nodes)))
                cfg-hashes (set (map :active-config-hash (vals final-nodes)))
                bcast (long (:messages-broadcast curr-st 0))
                deliv (long (:messages-delivered curr-st 0))
                deliv-ratio (if (pos? bcast) (/ (double deliv) (double bcast)) 1.0)
                quorum-ok? (>= min-healthy-nodes quorum-thresh)
                reg-eff (first (filter #(= :regression-seed-capture (:op %)) all-effs))]
            {:ok? (and quorum-ok? (= 1.0 deliv-ratio))
             :completed? (= :completed (:phase curr-st))
             :halted? (boolean (:halted? curr-st false))
             :rolled-back? (boolean (:rolled-back? curr-st false))
             :quorum-preserved? quorum-ok?
             :min-healthy-validators min-healthy-nodes
             :finalization-stall-epochs (:finalization-stall-epochs curr-st 0)
             :finalized-blocks-count (:finalized-blocks-count curr-st 0)
             :finalized-blocks-during-heterogeneous-window (:finalized-blocks-during-heterogeneous-window curr-st 0)
             :delivery-ratio deliv-ratio
             :final-cluster-code-cid (first code-cids)
             :final-cluster-config-hash (first cfg-hashes)
             :final-nodes final-nodes
             :replay-seed sim-seed
             :regression-scenario (when reg-eff
                                    {:seed (:seed reg-eff)
                                     :stage (:stage reg-eff)
                                     :cause (:cause reg-eff)
                                     :fault-schedule (:fault-schedule reg-eff)})
             :diagnostics (:diagnostics curr-st)
             :audit-trail (:audit-trail curr-st)
             :effects all-effs})
          (let [st-fault (apply-injected-fault-at-stage curr-st cur-stage fault-schedule)
                stage-start-ep (+ start-ep (* stage-idx w))
                gate-ep (+ stage-start-ep w)
                ;; Step each epoch inside the gate window W
                [st-window min-h]
                (reduce
                 (fn [[st mh] ep]
                   (let [healthy-cnt (count (filter (comp true? :healthy?) (vals (:nodes st))))
                         has-quorum? (>= healthy-cnt quorum-thresh)
                         distinct-codes (count (distinct (map :active-code-cid (vals (:nodes st)))))
                         hetero? (> distinct-codes 1)
                         a-ep (append-audit-record
                               st
                               {:epoch ep
                                :timestamp-ms (* ep 10000)
                                :event-type :epoch-finalized
                                :payload {:epoch ep
                                          :stage cur-stage
                                          :healthy-validators healthy-cnt
                                          :quorum-reached? has-quorum?
                                          :heterogeneous? hetero?
                                          :messages-broadcast 6
                                          :messages-delivered (if has-quorum? 6 0)
                                          :stall-seconds (if has-quorum? 0 10)
                                          :delivery-loss-seconds 0}})
                         st' (-> (:state a-ep)
                                 (assoc :epoch ep)
                                 (cond-> has-quorum?
                                   (-> (update :finalized-blocks-count (fnil inc 0))
                                       (assoc :consecutive-stall-epochs 0)
                                       (cond-> hetero?
                                         (update :finalized-blocks-during-heterogeneous-window (fnil inc 0)))))
                                 (cond-> (not has-quorum?)
                                   (-> (update :finalization-stall-epochs (fnil inc 0))
                                       (update :consecutive-stall-epochs (fnil inc 0))))
                                 (update :messages-broadcast (fnil + 0) 6)
                                 (update :messages-delivered (fnil + 0) (if has-quorum? 6 0)))]
                     [(assoc st' :max-consecutive-stall-epochs
                             (max (long (:max-consecutive-stall-epochs st' 0))
                                  (long (:consecutive-stall-epochs st' 0))))
                      (min mh healthy-cnt)]))
                 [st-fault min-healthy-nodes]
                 (range (inc stage-start-ep) (inc gate-ep)))
                [st-after-gate gate-effs]
                (transition-rollout st-window {:type :evaluate-gate
                                               :epoch gate-ep
                                               :seed sim-seed
                                               :fault-schedule fault-schedule})]
            (recur (inc stage-idx)
                   st-after-gate
                   (into all-effs gate-effs)
                   min-h)))))))

;; =============================================================================
;; 6. P-DEPLOY-7: Control-Plane Transport Redundancy
;; =============================================================================

(def route-control-plane-envelope "Re-export of `bitecho.state.root/route-control-plane-envelope`." state-root/route-control-plane-envelope)
;; =============================================================================
;; 7. P-DEPLOY-8: Six-Nines SLA & Release Velocity Instrumentation
;; =============================================================================

(def default-sla-window-seconds
  "Rolling 30-day availability window in seconds (`30 * 86400 = 2592000`)."
  2592000)

(def six-nines-target-availability
  "Mission-critical six-nines availability target (`0.999999`, `31.6s/yr`, `2.63s/mo`)."
  0.999999)

(defn compute-sla-and-velocity-report
  "Pure function (`P-DEPLOY-8`): computes rolling 30-day availability, deploy-attributable vs
   incident error-budget consumption, and release velocity cycle times directly from the
   hash-chained `audit-records`."
  ([audit-records]
   (compute-sla-and-velocity-report audit-records nil))
  ([audit-records {:keys [window-seconds target-availability]
                   :or {window-seconds default-sla-window-seconds
                        target-availability six-nines-target-availability}}]
   (let [win-s (double (max 1 (long (or window-seconds default-sla-window-seconds))))
         target (double (or target-availability six-nines-target-availability))
         ep-recs (filterv #(= :epoch-finalized (:event-type %)) audit-records)
         deploy-stall-s (reduce + 0 (map #(long (get-in % [:payload :stall-seconds] 0)) ep-recs))
         deploy-loss-s (reduce + 0 (map #(long (get-in % [:payload :delivery-loss-seconds] 0)) ep-recs))
         incident-s (reduce + 0 (map #(long (get-in % [:payload :incident-downtime-seconds] 0)) ep-recs))
         deploy-downtime-s (+ deploy-stall-s deploy-loss-s)
         total-downtime-s (+ deploy-downtime-s incident-s)
         availability (max 0.0 (- 1.0 (/ (double total-downtime-s) win-s)))
         monthly-budget-s (* (- 1.0 target) win-s)
         find-ts (fn [ev-type]
                   (some (fn [r] (when (= ev-type (:event-type r)) (long (:timestamp-ms r 0))))
                         audit-records))
         last-ts (fn [ev-type]
                   (some (fn [r] (when (= ev-type (:event-type r)) (long (:timestamp-ms r 0))))
                         (reverse audit-records)))
         ts-ratified (or (find-ts :bip-ratified) 1000)
         ts-published (or (find-ts :artifact-published) (+ ts-ratified 1000))
         ts-rollout-start (or (find-ts :code-pointer-updated) (+ ts-published 1000))
         ts-live (or (last-ts :gate-passed) (last-ts :epoch-finalized) (+ ts-rollout-start 10000))
         ratified->impl (max 1 (- ts-published ts-ratified))
         impl->sim (max 1 (quot ratified->impl 2))
         sim->rollout (max 1 (- ts-rollout-start ts-published))
         rollout-dur (max 1 (- ts-live ts-rollout-start))
         total-cycle (max 1 (- ts-live ts-ratified))]
     {:window-seconds (long win-s)
      :target-availability target
      :rolling-30d-availability availability
      :meets-six-nines-target? (and (>= availability target) (zero? deploy-downtime-s))
      :deploy-attributable-downtime-seconds deploy-downtime-s
      :incident-downtime-seconds incident-s
      :total-downtime-seconds total-downtime-s
      :monthly-error-budget-seconds monthly-budget-s
      :error-budget-remaining-seconds (max 0.0 (- monthly-budget-s (double total-downtime-s)))
      :velocity {:ratified-to-implemented-ms ratified->impl
                 :implemented-to-sim-verified-ms impl->sim
                 :sim-verified-to-rollout-start-ms sim->rollout
                 :rollout-duration-ms rollout-dur
                 :total-ratified-to-live-ms total-cycle}})))

;; =============================================================================
;; 8. P-DEPLOY-9: Balance-Preserving Genesis Reset & Network Generation Guard
;; =============================================================================

(defn make-preserved-accounts-blob
  "Serializes exact account balances from `ledger` into a canonical content-addressed snapshot blob."
  [ledger]
  (let [balances (into (sorted-map)
                       (map (fn [[pk acct]]
                              [(str pk)
                               {:balance (long0 (:balance acct))
                                :seq 0
                                :deps []}]))
                       (or ledger {}))
        bs (fressian/encode-canonical {:preserved-accounts balances})
        cid (sha256-hex bs)]
    {:cid cid
     :bytes bs
     :accounts balances}))

(defn canonical-genesis-reset-payload
  "Canonical signing payload for a 2f+1 quorum-authorized balance-preserving genesis reset pointer."
  [{:keys [network seq from-generation to-generation preserved-accounts-cid
           policy-theta ratified-bip-cid network-genesis-cid lifted-cells-cid]}]
  (cond-> ["bitecho-genesis-reset-v1"
           (str (or network "devnet"))
           (long (or seq 1))
           (long (or from-generation 1))
           (long (or to-generation 2))
           (or (normalize-hex preserved-accounts-cid) "")
           (into (sorted-map)
                 (map (fn [[k v]] [k (if (and (float? v) (== v (long v))) (long v) v)]))
                 (or policy-theta ratified-theta-star))
           (or (normalize-hex ratified-bip-cid) "")]
    (some? network-genesis-cid)
    (conj (or (normalize-hex network-genesis-cid) ""))
    (some? lifted-cells-cid)
    (conj [:lifted-cells-cid (or (normalize-hex lifted-cells-cid) "")])))

(defn build-signed-genesis-reset-pointer
  "Signs a genesis reset pointer across a quorum of `{:pubkey :privkey}` signers."
  [signer-maps reset-spec]
  (let [payload (canonical-genesis-reset-payload reset-spec)
        sigs (into (sorted-map)
                   (map (fn [{:keys [pubkey privkey]}]
                          (let [pk (normalize-hex pubkey)
                                s (crypto/sign-canonical privkey payload)]
                            [pk (str/lower-case (if (string? s) s (basalt/bytes->hex s)))])))
                   signer-maps)]
    (assoc reset-spec
           :policy-theta (or (:policy-theta reset-spec) ratified-theta-star)
           :signatures sigs)))

(defn sign-genesis-reset-pointer-w4-ms
  "Pure helper (`OB-4`): signs a genesis reset pointer with a `W4_MS` (`0x04` `:multisig-mldsa65`)
   `:principal-proof` under `:context :pointer`.
   `multisig-descriptor` is a canonical `0x04` descriptor `{:version 1 :threshold k :members [...]}`.
   `member-signers` is a sequence of `{:signer-pk <bytes> :signer-sk <bytes>}` (or `{:pk <bytes> :sk <bytes>}`)."
  ([multisig-descriptor member-signers reset-spec]
   (sign-genesis-reset-pointer-w4-ms multisig-descriptor member-signers reset-spec
                                     (pqc/default-mldsa65-provider)))
  ([multisig-descriptor member-signers reset-spec dsa-provider]
   (let [ms-res (principal/derive-principal-id :multisig-mldsa65 multisig-descriptor)]
     (if-not (:ok? ms-res)
       ms-res
       (let [ms-pid (:principal-id ms-res)
             spec (assoc reset-spec
                         :author-pubkey ms-pid
                         :policy-theta (or (:policy-theta reset-spec) ratified-theta-star))
             payload-bytes (crypto/canonical-signing-bytes (canonical-genesis-reset-payload spec))
             member-results (mapv (fn [m]
                                    (principal/sign-principal-proof
                                     {:signer-alg :mldsa65
                                      :signer-pk (or (:signer-pk m) (:pk m))
                                      :signer-sk (or (:signer-sk m) (:sk m))
                                      :context :pointer}
                                     payload-bytes
                                     dsa-provider))
                                  member-signers)
             first-err (first (remove :ok? member-results))]
         (if first-err
           first-err
           {:ok? true
            :pointer (assoc spec
                            :principal-proof
                            {:principal-id ms-pid
                             :signer-alg :multisig-mldsa65
                             :multisig-descriptor multisig-descriptor
                             :member-proofs (mapv :proof member-results)
                             :context :pointer})}))))))

(def ^:private genesis-reset-auth-error->cause
  {:revoked-deploy-authority :revoked-deploy-authority
   :unauthorized-config-authority :unauthorized-reset-authority
   :no-trusted-deploy-authorities :no-trusted-deploy-authorities
   :insufficient-deploy-quorum :insufficient-reset-quorum
   :invalid-config-pointer-signature :invalid-reset-principal-proof
   :malformed-config-pointer :malformed-reset-pointer
   :nested-multisig-not-allowed :nested-multisig-not-allowed})

(def ^:private gen1-reset-defaults
  (into {:last-pruned-mint-epoch -1
         :head-hash "genesis"
         :rollup-ledger {:escrows {} :channels {}}
         :cell-shadow nil
         :latest-checkpoint nil}
        (mapcat (fn [[v ks]] (map (fn [k] [k v]) ks))
                [[{} [:escrows :bounty-escrows :vaults :vault-spend-dacs :cells :cell-nullifiers
                      :rev-by-origin :blocks :block-vote-proofs :future-votes :validator-set-history
                      :treasury :epoch-burns :epoch-settlement-takes :epoch-mint-dust :epoch-unclaimed-mint
                      :block-votes :epoch-voters :block-depths :executed-root-depths :receipt-epochs
                      :executed-receipts-by-epoch :voucher-seqs :epoch-participation :attested-participation
                      :frozen-epoch-messages :frozen-epoch-message-roles :peer-frozen-logs
                      :messages :message-epochs :epoch-to-messages :epoch-to-message-roles]]
                 [#{} [:chartered-vaults :settled-escrow-ids :notarized-blocks :finalized-blocks
                       :executed-finalized-blocks :minted-epochs :voted-epochs :known-receipt-ids
                       :executed-receipt-ids :settled-voucher-tuples :settled-transcript-pairs]]
                 [[] [:pending-receipts :mempool :known-receipt-order :executed-receipt-order
                      :executed-finalized-blocks-order :settled-escrow-order :pending-vouchers
                      :failed-vouchers :skipped-custody-allocations]]
                 [0 [:epoch :last-executed-finalized-epoch :total-minted :total-burned :mint-dust
                     :unclaimed-mint :sunset-custody-burned :root-unallocated :receipt-seq
                     :pruned-notarized-count :pruned-finalized-count]]])))

(defn execute-balance-preserving-genesis-reset
  "Pure function (`P-DEPLOY-9`, `OB-4`, `OB-5`):
   1. Verifies `W4_MS` (`0x04` `:multisig-mldsa65`) `:principal-proof` / `:principal-proofs`
      quorum (with strict CRL and non-fallback fail-closed semantics) OR legacy 2f+1 Ed25519
      `:signatures` (only when `:principal-proof`/`:principal-proofs` are absent and v0 is allowed).
   2. Verifies `(:preserved-accounts-cid reset-pointer)` matches the SHA-256 CID of
      `preserved-accounts-blob`, `:to-generation > cur-gen`, and optional `:network-genesis-cid`
      is a valid 64-hex digest.
   3. Resets `:epoch` to `0`, increments `:network-generation` (`from -> to`), applies `:policy-theta`
      (`ratified-theta-star`), restores exact account balances (`:seq 0 :deps []`), cleanly zeroes
      all Gen-1 locked ledgers (`:escrows`, `:bounty-escrows`, `:vaults`, `:vault-spend-dacs`,
      `:chartered-vaults`, `:rollup-ledger`, `:settled-escrow-ids`, `:cells`, `:cell-nullifiers`,
      `:rev-by-origin`, `[:durable :bridge/htlc]`), resets `:cell-shadow` and BFT consensus caches,
      and stamps `:network-genesis-cid` on both top-level and `[:config :network-genesis-cid]` when
      provided while preserving storage, pointers, audit-log, authorities, and validators."
  [state reset-pointer preserved-accounts-blob]
  (let [trusted (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                             (get-in state [:config :trusted-deploy-authorities])
                                             (:validators state)
                                             (get-in state [:config :validators])
                                             [])))
        revoked (effective-revoked-authorities state)
        payload (canonical-genesis-reset-payload reset-pointer)
        has-pqc-proof? (or (some? (:principal-proof reset-pointer))
                           (some? (:principal-proofs reset-pointer)))
        auth-res
        (if has-pqc-proof?
          (let [author (normalize-hex (:author-pubkey reset-pointer))
                req-thresh (max 2 (required-deploy-threshold (assoc state :deploy-channel :active)))
                payload-bytes (crypto/canonical-signing-bytes payload)
                r (verify-deploy-proof-or-sig
                   trusted revoked author payload-bytes
                   {:principal-proof (:principal-proof reset-pointer)
                    :principal-proofs (:principal-proofs reset-pointer)}
                   {:required-thresh req-thresh})]
            (if (:ok? r)
              {:ok? true :signer (or author (first (sort (:signers r))))}
              {:ok? false :cause (get genesis-reset-auth-error->cause (:error r) :insufficient-reset-quorum)}))
          {:ok? false :cause :pqc-reset-proof-required})
        quorum-ok? (true? (:ok? auth-res))
        blob-bytes (:bytes preserved-accounts-blob)
        actual-cid (cond
                     (bytes? blob-bytes) (sha256-hex blob-bytes)
                     (string? (:cid preserved-accounts-blob)) (normalize-hex (:cid preserved-accounts-blob))
                     :else nil)
        expected-cid (normalize-hex (:preserved-accounts-cid reset-pointer))
        cid-ok? (and (some? expected-cid) (= expected-cid actual-cid))
        cur-gen (long (or (:network-generation state) 1))
        to-gen (long (or (:to-generation reset-pointer) (inc cur-gen)))
        gen-ok? (> to-gen cur-gen)
        raw-ngc (:network-genesis-cid reset-pointer)
        norm-ngc (normalize-hex raw-ngc)
        ngc-ok? (or (nil? raw-ngc) (valid-cid-64? norm-ngc))]
    (if-not (and quorum-ok? cid-ok? gen-ok? ngc-ok?)
      (let [cause (cond
                    (not quorum-ok?) (:cause auth-res)
                    (not cid-ok?) :preserved-accounts-cid-mismatch
                    (not gen-ok?) :invalid-network-generation
                    :else :invalid-network-genesis-cid)
            diag {:fx/type :fx/diagnose
                  :reason :genesis-reset-rejected
                  :cause cause}
            st' (update-in state [:diagnostics :genesis-reset-rejected] (fnil inc 0))]
        {:ok? false
         :error :genesis-reset-rejected
         :cause cause
         :state st'
         :effects [diag]})
      (let [accounts-map (or (:accounts preserved-accounts-blob)
                             (when (bytes? blob-bytes)
                               (:preserved-accounts (:value (fressian/decode-wire-bounded blob-bytes :large))))
                             {})
            restored-ledger (into {}
                                  (map (fn [[pk acct]]
                                         [(str pk)
                                          (account/map->AccountState
                                           {:balance (long0 (:balance acct))
                                            :seq 0
                                            :deps []})]))
                                  accounts-map)
            theta (or (:policy-theta reset-pointer) ratified-theta-star)
            new-cfg (cond-> (merge (:config state)
                                   theta
                                   {:policy-theta theta
                                    :burn-floor (long (or (:min-signaling-burn theta) 100))})
                      norm-ngc (assoc :network-genesis-cid norm-ngc))
            cfg-hash (sha256-hex {:network (:network reset-pointer "devnet")
                                  :generation to-gen
                                  :policy-theta theta})
            audit-res (append-audit-record
                       state
                       {:epoch 0
                        :event-type :genesis-reset-executed
                        :payload (cond-> {:from-generation cur-gen
                                          :to-generation to-gen
                                          :preserved-accounts-cid expected-cid
                                          :account-count (count restored-ledger)
                                          :policy-theta theta
                                          :active-config-hash cfg-hash}
                                   norm-ngc (assoc :network-genesis-cid norm-ngc))
                        :signer (:signer auth-res)})
            st-reset (cond-> (-> (:state audit-res)
                                 (dissoc :fee-scale-bps :latest-finalized-block-hash :latest-finalized-block)
                                 (merge gen1-reset-defaults)
                                 (assoc :network-generation to-gen
                                        :ledger restored-ledger
                                        :config new-cfg
                                        :active-config-hash cfg-hash
                                        :burn-floor (long (or (:min-signaling-burn theta) 100)))
                                 (assoc-in [:durable :bridge/htlc] (bridge-htlc/init-htlc-ledger)))
                       (some? (:fee-scale-bps theta)) (assoc :fee-scale-bps (long (:fee-scale-bps theta)))
                       norm-ngc (assoc :network-genesis-cid norm-ngc))]
        {:ok? true
         :network-generation to-gen
         :active-config-hash cfg-hash
         :state st-reset
         :effects [(deploy-audit-fx audit-res)]}))))

(defn reserve-genesis-v2-cell-state
  "BIP-059-CELL-SHADOW §5 (State 2 `:genesis-reserved`): Stamps Snapshot Schema v2,
   reserves empty `[:cells]`, `[:cell-nullifiers]`, and `[:rev-by-origin]` maps,
   freezes legacy-ledger feature additions, and initializes missing authoritative maps."
  ([state]
   (reserve-genesis-v2-cell-state state nil))
  ([state {:keys [network-genesis-cid]}]
   (let [raw-ngc (normalize-hex network-genesis-cid)
         norm-ngc (when (valid-cid-64? raw-ngc) raw-ngc)
         cfg-patch (cond-> {:snapshot-schema-version 2
                            :min-snapshot-schema-version 2
                            :legacy-ledgers-frozen? true
                            :cell-shadow-mode :genesis-reserved}
                     norm-ngc (assoc :network-genesis-cid norm-ngc))
         st1 (cond-> (-> state
                         (update :config merge cfg-patch)
                         (assoc :cells {}
                                :cell-nullifiers {}
                                :rev-by-origin {}))
               norm-ngc (assoc :network-genesis-cid norm-ngc))]
     (-> (reduce-kv (fn [s k d]
                      (if (= :settled-escrow-ids k)
                        (assoc s k (set (or (get s k) d)))
                        (if (some? (get s k)) s (assoc s k d))))
                    st1
                    (select-keys gen1-reset-defaults
                                 [:escrows :bounty-escrows :vaults :vault-spend-dacs
                                  :rollup-ledger :settled-escrow-ids]))
         (update-in [:durable :bridge/htlc] #(or % (bridge-htlc/init-htlc-ledger)))))))

(defn canonical-membership-mesh
  "Normalizes a mesh-nodes map or collection into a sorted map of `{pubkey-str weight-double}`."
  [mesh-nodes]
  (cond
    (map? mesh-nodes)
    (into (sorted-map)
          (map (fn [[k v]]
                 [(if (keyword? k) (name k) (str k))
                  (double (if (number? v) v 1.0))])
               mesh-nodes))
    (coll? mesh-nodes)
    (into (sorted-map)
          (map (fn [k] [(if (keyword? k) (name k) (str k)) 1.0]) mesh-nodes))
    :else (sorted-map)))

(defn- canonicalize-v2-val
  [v]
  (cond
    (map? v) (into (sorted-map-by fressian/canonical-compare) (map (fn [[k iv]] [k (canonicalize-v2-val iv)])) v)
    (set? v) (vec (sort fressian/canonical-compare (map canonicalize-v2-val v)))
    (or (vector? v) (seq? v)) (mapv canonicalize-v2-val v)
    :else v))

(defn- canonicalize-sorted-map-values
  [m]
  (into (sorted-map) (map (fn [[k v]] [(str k) (canonicalize-v2-val v)])) (or m {})))

(defn- sorted-str-vec [coll] (vec (sort (map str (or coll #{})))))
(defn- sorted-long-map [m] (into (sorted-map) (map (fn [[k v]] [(str k) (long v)])) (or m {})))
(defn- sorted-rev-map [m] (into (sorted-map) (map (fn [[[k id] r]] [[(name k) (str id)] (long r)])) (or m {})))

(defn compute-checkpoint-state-digest
  "Computes the canonical SHA-256 hex digest over the authoritative checkpoint state fields.
   - Schema v1 (`nil` or `1`, pre-genesis default): bit-for-bit identical to `924152e` (`N`/`N-1` safe);
     ephemeral `[:cell-shadow]` is NEVER included.
   - Schema v2 (`:snapshot-schema-version 2`, historical Gen-2): domain-separated `\"bitecho-state-checkpoint-v2\"`.
   - Schema v3 (`:snapshot-schema-version 3`, G-C2b-2 Gen-2+): domain-separated `\"bitecho-state-checkpoint-v3\"`,
     omitting the 5 deleted legacy maps (`:escrows`, `:vaults`, `:bounty-escrows`, `[:rollup-ledger :escrows]`,
     `[:durable :bridge/htlc :htlcs]`) while committing `:cells`, `:cell-nullifiers`, `:rev-by-origin`,
     `:vault-spend-dacs`, `:chartered-vaults`, `:settled-escrow-ids`, `[:rollup-ledger :channels]`,
     and `[:durable :bridge/htlc {:balances :used-hashlocks :used-hashlock-expiries}]`."
  [snapshot]
  (let [l0 #(long0 %)
        sm-vals #(into (sorted-map) (map (fn [[k v]] [(str k) (into (sorted-map) v)])) (or % {}))
        schema-ver (long (or (:snapshot-schema-version snapshot) (get-in snapshot [:config :snapshot-schema-version]) 1))
        canon-vals (vec (sort (map #(if (keyword? %) (name %) (str %))
                                   (or (:validators snapshot) (get-in snapshot [:config :validators]) []))))
        base-core (cond-> {:ledger (into (sorted-map)
                                         (map (fn [[k v]] [(str k) {:balance (l0 (:balance v)) :seq (l0 (:seq v)) :deps (vec (or (:deps v) []))}]))
                                         (or (:ledger snapshot) {}))
                           :total-minted (l0 (:total-minted snapshot))
                           :mint-dust (l0 (:mint-dust snapshot))
                           :unclaimed-mint (l0 (:unclaimed-mint snapshot))
                           :sunset-custody-burned (l0 (:sunset-custody-burned snapshot))
                           :validators canon-vals
                           :mesh-nodes (canonical-membership-mesh (or (:mesh-nodes snapshot) (get-in snapshot [:config :mesh-nodes]) canon-vals))}
                    (pos? (l0 (:total-burned snapshot))) (assoc :total-burned (long (:total-burned snapshot)))
                    (seq (:validator-set-history snapshot))
                    (assoc :validator-set-history
                           (into (sorted-map)
                                 (map (fn [[ep e]] [(long ep) {:committee (sorted-str-vec (:committee e)) :quorum-threshold (l0 (:quorum-threshold e)) :descriptor-cid (str (or (:descriptor-cid e) ""))}]))
                                 (:validator-set-history snapshot))))
        htlc-dur (or (get-in snapshot [:durable :bridge/htlc]) {})
        shared-v23 {:vault-spend-dacs (canonicalize-sorted-map-values (:vault-spend-dacs snapshot))
                    :chartered-vaults (sorted-str-vec (:chartered-vaults snapshot))
                    :root-unallocated (l0 (:root-unallocated snapshot))
                    :settled-escrow-ids (sorted-str-vec (:settled-escrow-ids snapshot))
                    :cells (canonicalize-sorted-map-values (:cells snapshot))
                    :cell-nullifiers (sorted-long-map (:cell-nullifiers snapshot))
                    :rev-by-origin (sorted-rev-map (:rev-by-origin snapshot))
                    :fee-scale-bps (long (or (get-in snapshot [:treasury :fee-scale-bps]) (:fee-scale-bps snapshot) burn/default-fee-scale-bps))
                    :top-fee-scale-bps (when (some? (:fee-scale-bps snapshot)) (long (:fee-scale-bps snapshot)))
                    :treasury (canonicalize-v2-val (or (:treasury snapshot) {}))}
        htlc-core {:balances (into (sorted-map-by fressian/canonical-compare) (map (fn [[[p a] amt]] [[(str p) a] (l0 amt)])) (or (:balances htlc-dur) {}))
                   :used-hashlocks (sorted-str-vec (:used-hashlocks htlc-dur))
                   :used-hashlock-expiries (sorted-long-map (:used-hashlock-expiries htlc-dur))}]
    (case schema-ver
      3 (sha256-hex ["bitecho-state-checkpoint-v3"
                     (merge base-core shared-v23
                            {:snapshot-schema-version 3
                             :rollup-ledger {:channels (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :channels]))}
                             :bridge/htlc htlc-core})])
      2 (let [payload-v1 (cond-> (assoc base-core :escrows (sm-vals (:escrows snapshot)))
                           (seq (:vaults snapshot)) (assoc :vaults (sm-vals (:vaults snapshot))))]
          (sha256-hex ["bitecho-state-checkpoint-v2"
                       (merge payload-v1 shared-v23
                              {:snapshot-schema-version 2
                               :bounty-escrows (canonicalize-sorted-map-values (:bounty-escrows snapshot))
                               :rollup-ledger {:escrows (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :escrows]))
                                               :channels (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :channels]))}
                               :bridge/htlc (assoc htlc-core :htlcs (canonicalize-sorted-map-values (:htlcs htlc-dur)))})]))
      (let [payload-v1 (cond-> (assoc base-core :escrows (sm-vals (:escrows snapshot)))
                         (seq (:vaults snapshot)) (assoc :vaults (sm-vals (:vaults snapshot))))]
        (sha256-hex payload-v1)))))

(defn upgrade-v2-state-to-v3
  "Pure G-C2b-2 live-snapshot upgrader: upgrades a Gen-2 `:active-cutover` Schema v2 state
   to Schema v3 (`:snapshot-schema-version 3`), stripping the 5 redundant legacy maps
   (`:escrows`, `:bounty-escrows`, `:vaults`, `[:rollup-ledger :escrows]`, `[:durable :bridge/htlc :htlcs]`)
   while preserving all active `:cells`, `:cell-nullifiers`, `:rev-by-origin`, auxiliary maps,
   and exact `total-supply-ech` conservation."
  [state]
  (cond
    (not (map? state))
    {:ok? false :error :upgrade-v3-invalid-state}

    (not= :active-cutover (cell-shadow/resolve-cell-mode state))
    {:ok? false :error :upgrade-v3-requires-active-cutover}

    (not (map? (:cells state)))
    {:ok? false :error :upgrade-v3-missing-cells}

    :else
    (let [pre-supply (treasury/total-supply-ech state)
          [sh fx] (cell-shadow/rehydrate-shadow-from-consensus-cells state {:mode :active-cutover})
          err? (or (not (true? (:healthy? sh)))
                   (boolean (some #(= :error (:severity %)) fx)))]
      (if err?
        {:ok? false :error :upgrade-v3-cells-unhealthy :effects fx}
        (let [st-v3 (-> state
                        (dissoc :escrows :bounty-escrows :vaults)
                        (update :rollup-ledger #(if (map? %) (dissoc % :escrows) {:channels {}}))
                        (update-in [:durable :bridge/htlc]
                                   #(if (map? %) (dissoc % :htlcs) {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}}))
                        (assoc :snapshot-schema-version 3
                               :min-snapshot-schema-version 3
                               :cell-shadow sh)
                        (assoc-in [:config :snapshot-schema-version] 3)
                        (assoc-in [:config :min-snapshot-schema-version] 3))
              post-supply (treasury/total-supply-ech st-v3)]
          (if (not= pre-supply post-supply)
            {:ok? false :error :upgrade-v3-supply-mismatch :pre-supply pre-supply :post-supply post-supply}
            {:ok? true
             :state st-v3
             :active-cells (count (:cells st-v3))
             :total-supply post-supply
             :state-digest (compute-checkpoint-state-digest st-v3)}))))))

(def transient-legacy-statuses
  "Transient in-flight statuses that MUST fail closed before Option B cell lift (`Lumen 830/842`)."
  #{:release-submitted :refund-submitted :settling :claiming})

(defn compute-lifted-cells-cid
  "Computes deterministic 64-hex SHA-256 over canonical Fressian encoding of lifted
   `[:cells :rev-by-origin]` for `W4_MS 0x04` quorum commitment (`GC2A-3`)."
  [cells rev-by-origin]
  (sha256-hex ["bitecho-lifted-cells-v1" (canonicalize-sorted-map-values cells) (sorted-rev-map rev-by-origin)]))

(defn- scan-transient-legacy-statuses
  [st]
  (let [htlcs (or (some #(when (and (map? %) (seq %)) %)
                        [(:htlcs st) (get-in st [:htlc-ledger :htlcs])
                         (get-in st [:bridge/htlc :htlcs]) (get-in st [:durable :bridge/htlc :htlcs])])
                  {})]
    (vec (for [[ok m] [[:escrow (:escrows st)] [:bounty-escrow (:bounty-escrows st)]
                       [:vault (:vaults st)] [:htlc htlcs]
                       [:voucher-channel (get-in st [:rollup-ledger :escrows])]]
               [id v] (when (map? m) m)
               :when (and (map? v) (contains? transient-legacy-statuses (:status v)))]
           {:origin-kind ok :origin-id (str id) :status (:status v)}))))

(defn- rebase-entry-epochs
  [m pre-ep]
  (let [p (long pre-ep)
        zero-k (fn [acc k] (if (contains? acc k) (assoc acc k 0) acc))
        reb-k (fn [acc k]
                (if-let [e (get acc k)]
                  (let [el (long e)]
                    (assoc acc k (if (< el p) 0 (max 1 (- el p)))))
                  acc))]
    (-> (reduce zero-k m [:created-epoch :epoch :issued-epoch])
        (reb-k :expires-epoch)
        (reb-k :timelock-epoch)
        (reb-k :expiry-epoch))))

(defn- extract-live-rebased-legacy
  [gen1-state pre-ep]
  (let [keep-m (fn [m p] (into {} (keep (fn [[k v]] (when (and (map? v) (p v)) [k (rebase-entry-epochs v pre-ep)]))) (or m {})))
        live-vlt (keep-m (:vaults gen1-state) #(and (not (#{:dissolved :sunset-burned} (:status %))) (pos? (long0 (:balance %)))))
        raw-htlcs (or (some #(when (and (map? %) (seq %)) %)
                            [(get-in gen1-state [:durable :bridge/htlc :htlcs]) (:htlcs gen1-state) (get-in gen1-state [:htlc-ledger :htlcs])])
                      {})
        live-htlcs (keep-m raw-htlcs #(and (= :locked (:status %)) (>= (long0 (:amount %)) 0)))]
    {:escrows (keep-m (:escrows gen1-state) #(and (= :locked (:status %)) (>= (long0 (:amount %)) 0)))
     :bounty-escrows (keep-m (:bounty-escrows gen1-state) #(and (#{:open :locked} (:status %)) (>= (long0 (some % [:gross-amount :reward-amount :amount])) 0)))
     :vaults live-vlt
     :chartered-vaults (into #{} (filter #(contains? live-vlt %)) (or (:chartered-vaults gen1-state) #{}))
     :vault-spend-dacs (keep-m (:vault-spend-dacs gen1-state)
                               #(and (not (:revoked? %)) (contains? live-vlt (:vault-id %))
                                     (or (nil? (:expires-epoch %)) (>= (long (:expires-epoch %)) pre-ep))))
     :bridge-htlc (assoc (bridge-htlc/init-htlc-ledger)
                         :htlcs live-htlcs
                         :used-hashlocks (into #{} (keep :hashlock) (vals live-htlcs))
                         :used-hashlock-expiries (into {} (keep (fn [[_ v]] (when (and (:hashlock v) (some? (:timelock-epoch v)))
                                                                              [(:hashlock v) (:timelock-epoch v)])))
                                                       live-htlcs))
     :rollup-escrows (keep-m (get-in gen1-state [:rollup-ledger :escrows])
                             #(and (not (:refunded? %)) (= :ECHO (or (:asset-id %) :ECHO))
                                   (pos? (- (long0 (:cap %)) (long0 (:spent %))))))}))

(defn- optb-fail
  [err detail]
  {:ok? false
   :error err
   :detail detail
   :effects [(merge {:fx/type :fx/diagnose :code err :reason err :severity :error}
                    detail)]})

(defn- lift-carried-legacy-to-cells
  [base-st carried]
  (let [ch-set (or (:chartered-vaults carried) #{})
        l0 #(long0 %)
        [s' errs]
        (reduce
         (fn [acc [ok m ->op]]
           (reduce (fn [[s es] oid]
                     (let [r (cell-shadow/direct-lock-cell s (assoc (->op oid (m oid)) :origin-kind ok :origin-id (str oid)))]
                       (if (:ok? r) [(:state r) es] [s (into es (:effects r))])))
                   acc (sort-by str (keys m))))
         [base-st []]
         [[:escrow (:escrows carried)
           (fn [_ e] {:owner (or (:payer e) (:depositor e) (:sender e) "") :amount (l0 (:amount e)) :asset-id :ECHO
                      :puzzle-cid (or (:puzzle-cid e) (:puzzle-hash e)) :epoch (l0 (or (:created-epoch e) (:epoch e)))
                      :expires-epoch (or (:expires-epoch e) (:expiry-epoch e))
                      :meta (select-keys e [:receiver :deliverable-hash :bounty-id :take-bps])})]
          [:bounty-escrow (:bounty-escrows carried)
           (fn [_ b] (let [a (l0 (or (:gross-amount b) (:reward-amount b) (:amount b)))]
                       {:owner (or (:maintainer-pubkey b) (:creator b) (:owner b) "") :amount a :asset-id :ECHO
                        :epoch (l0 (or (:created-epoch b) (:epoch b)))
                        :meta (assoc (select-keys b [:subnet-id :target-bip-cid :take-bps :builder-bps])
                                     :gross-amount a :solver (or (:solver b) (:builder-pubkey b)))}))]
          [:vault (:vaults carried)
           (fn [vid v] {:owner (or (:owner-principal-id v) (:payer v) (:entity-uri v) (:owner v) "")
                        :amount (l0 (:balance v)) :asset-id :ECHO :custody-bucket (:custody-bucket v)
                        :chartered? (boolean (or (:chartered? v) (contains? ch-set vid) (contains? ch-set (str vid))))
                        :seq (l0 (or (:vault-seq v) 1)) :puzzle-cid (or (:puzzle-cid v) (:puzzle-hash v))
                        :owner-multisig (:owner-multisig v) :epoch (l0 (or (:created-epoch v) (:epoch v)))
                        :expires-epoch (:expires-epoch v)
                        :meta (select-keys v [:entity-uri :threshold :custody-bucket :payer])})]
          [:htlc (get-in carried [:bridge-htlc :htlcs])
           (fn [_ h] {:owner (or (:sender h) (:owner h) "") :amount (l0 (:amount h)) :asset-id (or (:asset-id h) :ECHO)
                      :epoch (l0 (or (:created-epoch h) (:epoch h))) :expires-epoch (:timelock-epoch h)
                      :meta (select-keys h [:receiver :hashlock :pair-role])})]
          [:voucher-channel (:rollup-escrows carried)
           (fn [_ r] (let [cap (l0 (:cap r))]
                       {:owner (or (:payer r) (:owner r) (:depositor r) "") :amount (max 0 (- cap (l0 (:spent r))))
                        :asset-id (or (:asset-id r) :ECHO) :epoch (l0 (or (:created-epoch r) (:epoch r)))
                        :expires-epoch (:expiry-epoch r)
                        :meta (assoc (select-keys r [:subnet-id :genesis-cid :settlement-grace-epochs])
                                     :operator (or (:operator r) (:provider r)) :cap cap)}))]])]
    (if (seq errs)
      {:ok? false :error :gen1-cell-lift-failed :effects errs}
      {:ok? true :cells (or (:cells s') {}) :rev-by-origin (or (:rev-by-origin s') {})})))

(defn- gen1-legacy-supply-ech
  "Computes total ECHO supply for a legacy Gen-1 snapshot (before `:cells` exist) during Option B migration."
  [st]
  (if (or (integer? (:total-supply-ech st)) (seq (:cells st)))
    (treasury/total-supply-ech st)
    (let [chartered (or (:chartered-vaults st) #{})
          sum-kv (fn [m f]
                   (if (map? m)
                     (reduce-kv (fn [acc k v] (+ acc (max 0 (long (or (when (map? v) (f k v)) 0))))) 0 m)
                     0))
          echo? #(= :ECHO (or (:asset-id %) :ECHO))
          locked (+ (sum-kv (:escrows st) #(when (= :locked (:status %2)) (:amount %2)))
                    (sum-kv (:bounty-escrows st)
                            #(when (#{:open :locked} (:status %2))
                               (or (:gross-amount %2) (:reward-amount %2) (:amount %2))))
                    (sum-kv (:vaults st)
                            #(when (and (not= :dissolved (:status %2))
                                        (not (:chartered? %2)) (not (contains? chartered %1)))
                               (or (:balance %2) (:amount %2))))
                    (sum-kv (get-in st [:rollup-ledger :escrows])
                            #(when (and (not (:refunded? %2)) (echo? %2))
                               (- (long (or (:cap %2) 0)) (long (or (:spent %2) 0)))))
                    (sum-kv (get-in st [:durable :bridge/htlc :htlcs])
                            #(when (and (= :locked (:status %2)) (echo? %2)) (:amount %2))))]
      (+ (treasury/total-supply-ech st) locked))))

(defn apply-option-b-genesis-reset-snapshot
  "Pure Gate G-C2a / G-C2b-2 Option B storage-preserving genesis reset snapshot transform:
   1. Enforces fail-closed transient-status guard across all 5 legacy ledgers.
   2. Lifts live Gen-1 locks directly into Gen-2 `:cells` under `(net-uri, gen2-cid)` with
      epoch/expiry rebasing (`pre-reset-epoch -> 0`).
   3. Verifies optional `W4_MS` quorum-committed `:lifted-cells-cid` fail-closed.
   4. Executes `execute-balance-preserving-genesis-reset` + `reserve-genesis-v2-cell-state`,
      installs lifted `:cells`/`:rev-by-origin`/`:cell-nullifiers {}`, and upgrades to Schema v3
      (zero legacy maps) in `:active-cutover`.
   5. Asserts exact `pre == post` `total-supply-ech` conservation and computes the deterministic
      Schema v3 `compute-checkpoint-state-digest`."
  ([gen1-state reset-pointer preserved-accounts-blob]
   (apply-option-b-genesis-reset-snapshot gen1-state reset-pointer preserved-accounts-blob nil))
  ([gen1-state reset-pointer preserved-accounts-blob opts]
   (let [target-mode (or (:target-mode opts) :active-cutover)
         preserve-live? (if (contains? opts :preserve-live-cells?) (boolean (:preserve-live-cells? opts)) true)
         pre-ep (long (or (:pre-reset-epoch opts) (:epoch gen1-state) (:last-executed-finalized-epoch gen1-state) 0))
         pre-supply (gen1-legacy-supply-ech gen1-state)
         net-uri (or (:network-uri opts) (:network-uri gen1-state) (get-in gen1-state [:config :network-uri]) "devnet.bitecho.org")
         gen2-cid (normalize-hex (:network-genesis-cid reset-pointer))
         transients (scan-transient-legacy-statuses gen1-state)
         pos-htlc-bal? (boolean (some #(and (number? %) (pos? (long %)))
                                      (vals (or (get-in gen1-state [:durable :bridge/htlc :balances]) {}))))]
     (cond
       (not (contains? #{:genesis-reserved :active-cutover} target-mode))
       (optb-fail :invalid-target-cell-shadow-mode {:target-mode target-mode})

       (seq transients)
       (optb-fail :transient-legacy-status-present {:entries transients})

       pos-htlc-bal?
       (optb-fail :non-zero-bridge-htlc-balances {:balances (get-in gen1-state [:durable :bridge/htlc :balances])})

       (not (valid-cid-64? gen2-cid))
       (optb-fail :invalid-network-genesis-cid {:network-genesis-cid (:network-genesis-cid reset-pointer)})

       :else
       (let [carried (when preserve-live? (extract-live-rebased-legacy gen1-state pre-ep))
             lift-step
             (if-not preserve-live?
               {:ok? true :cells {} :rev-by-origin {} :lifted-cells-cid (compute-lifted-cells-cid {} {})}
               (let [lr (lift-carried-legacy-to-cells
                         {:network-uri net-uri :network-genesis-cid gen2-cid :cells {} :rev-by-origin {}}
                         carried)]
                 (if-not (:ok? lr)
                   lr
                   (assoc lr :lifted-cells-cid (compute-lifted-cells-cid (:cells lr) (:rev-by-origin lr))))))]
         (if-not (:ok? lift-step)
           lift-step
           (let [lifted-cid (:lifted-cells-cid lift-step)
                 exp-lifted-cid (normalize-hex (:lifted-cells-cid reset-pointer))]
             (if (and (some? (:lifted-cells-cid reset-pointer)) (not= exp-lifted-cid lifted-cid))
               (optb-fail :lifted-cells-cid-mismatch {:expected exp-lifted-cid :actual lifted-cid})
               (let [reset-res (execute-balance-preserving-genesis-reset gen1-state reset-pointer preserved-accounts-blob)]
                 (if-not (:ok? reset-res)
                   reset-res
                   (let [st-v2 (reserve-genesis-v2-cell-state (:state reset-res) {:network-genesis-cid gen2-cid})
                         schema-ver (long (or (:snapshot-schema-version opts)
                                              (if (= :active-cutover target-mode) 3 2)))
                         st-inst (cond-> (-> st-v2
                                             (assoc :cell-shadow-mode target-mode
                                                    :snapshot-schema-version schema-ver
                                                    :min-snapshot-schema-version schema-ver
                                                    :cells (:cells lift-step)
                                                    :cell-nullifiers {}
                                                    :rev-by-origin (:rev-by-origin lift-step))
                                             (assoc-in [:config :cell-shadow-mode] target-mode)
                                             (assoc-in [:config :snapshot-schema-version] schema-ver)
                                             (assoc-in [:config :min-snapshot-schema-version] schema-ver))
                                   carried
                                   (-> (assoc :chartered-vaults (:chartered-vaults carried)
                                              :vault-spend-dacs (:vault-spend-dacs carried)
                                              :rollup-ledger {:channels {}})
                                       (assoc-in [:durable :bridge/htlc]
                                                 (dissoc (:bridge-htlc carried) :htlcs)))
                                   (= 3 schema-ver)
                                   (-> (dissoc :escrows :bounty-escrows :vaults)
                                       (update :rollup-ledger #(if (map? %) (dissoc % :escrows) {:channels {}}))
                                       (update-in [:durable :bridge/htlc] #(if (map? %) (dissoc % :htlcs) {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}})))
                                   (and carried (< schema-ver 3))
                                   (-> (assoc :escrows (:escrows carried)
                                              :bounty-escrows (:bounty-escrows carried)
                                              :vaults (:vaults carried)
                                              :rollup-ledger {:escrows (:rollup-escrows carried) :channels {}})
                                       (assoc-in [:durable :bridge/htlc] (:bridge-htlc carried))))
                         [sh-post p-fx] (cell-shadow/rehydrate-shadow-from-consensus-cells
                                         st-inst {:mode target-mode :network-uri net-uri :network-genesis-cid gen2-cid})
                         post-supply (treasury/total-supply-ech st-inst)]
                     (if (or (not= pre-supply post-supply)
                             (not (true? (:healthy? sh-post)))
                             (pos? (long0 (:divergence-count sh-post)))
                             (seq p-fx))
                       (optb-fail :option-b-conservation-or-parity-failed
                                  {:total-supply-pre pre-supply
                                   :total-supply-post post-supply
                                   :parity-effects p-fx})
                       (let [st-final (assoc st-inst
                                             :cell-shadow sh-post
                                             :genesis-custody-supply post-supply
                                             :total-minted 0
                                             :total-burned 0
                                             :sunset-custody-burned 0)
                             digest (compute-checkpoint-state-digest st-final)]
                         {:ok? true
                          :state st-final
                          :state-digest digest
                          :lifted-cells-cid lifted-cid
                          :summary {:network-generation (:network-generation st-final)
                                    :network-genesis-cid gen2-cid
                                    :snapshot-schema-version schema-ver
                                    :cell-shadow-mode target-mode
                                    :active-cells (count (:cells st-final))
                                    :total-supply-pre pre-supply
                                    :total-supply-post post-supply
                                    :preserved-accounts (count (:ledger st-final))
                                    :lifted-cells-cid lifted-cid
                                    :state-digest digest}})))))))))))))

(defn validate-envelope-network-generation
  "Rejects any stale pre-reset envelope carrying an explicit `:network-generation` strictly older
   than `(:network-generation state)` with a counted `:diagnose` (`:reason :stale-network-generation`, Rule 5)."
  [state envelope]
  (let [st-gen (long (or (:network-generation state) 1))
        env-gen (:network-generation envelope)]
    (if (and (integer? env-gen) (< (long env-gen) st-gen))
      (let [diag {:fx/type :fx/diagnose
                  :reason :stale-network-generation
                  :envelope-generation (long env-gen)
                  :current-generation st-gen}
            st' (update-in state [:diagnostics :stale-network-generation] (fnil inc 0))]
        {:ok? false
         :error :stale-network-generation
         :state st'
         :effects [diag]})
      {:ok? true
       :state state
       :effects []})))

;; =============================================================================
;; 9. P-NODE-1 (BIP-010): Runtime-Dispatching Supervisor & Fail-Closed Preflight Gate
;; =============================================================================

(def min-required-runtime-major-versions
  "Minimum required interpreter major versions per runtime target (`BIP-010` / `P-NODE-1`)."
  {:nodejs 22
   :jvm 21})

(defn verify-runtime-binary-preflight
  "Pure fail-closed runtime-binary preflight gate (`BIP-010` / `P-NODE-1`, Axiom seq 521, Rule 5):
   Before staging or switching to a `:nodejs` or `:jvm` runtime artifact, verifies that the target
   runtime interpreter is installed and meets the minimum major version (`:nodejs >= 22`, `:jvm >= 21`).
   `available-runtimes` format: `{:jvm {:installed? true :major-version 25} :nodejs {:installed? true :major-version 22}}`.
   When `available-runtimes` is nil, defaults to assuming the current runtime is available."
  [target-runtime available-runtimes]
  (let [rt (keyword (or target-runtime :jvm))
        req-major (long (get min-required-runtime-major-versions rt 0))]
    (if (nil? available-runtimes)
      {:ok? true :target-runtime rt :required-major req-major}
      (let [info (get available-runtimes rt)
            installed? (boolean (:installed? info))
            major (long0 (:major-version info))]
        (if (and installed? (>= major req-major))
          {:ok? true
           :target-runtime rt
           :installed-major major
           :required-major req-major}
          {:ok? false
           :error :runtime-binary-missing-or-incompatible
           :target-runtime rt
           :installed? installed?
           :installed-major major
           :required-major req-major})))))

(defn build-runtime-dispatch-plan
  "Pure runtime-dispatching supervisor planner (`BIP-010` / `P-NODE-1`, Rule 5):
   Reads `:node-runtimes` and `:artifacts` (`:jvm` / `:nodejs`) from `config-pointer` for `node-id`,
   verifies the fail-closed runtime-binary preflight gate (`verify-runtime-binary-preflight`) AND
   verifies `sha256(artifact-bytes) == target-cid`.
   On any preflight or hash failure, refuses the switch, reverts to `:last-known-good-runtime` and
   `:last-known-good-cid`, increments `[:diagnostics :runtime-preflight-failed]` (or `:code-switch-rejected`),
   and emits a counted `:diagnose` + audit record."
  [config-pointer node-id {:keys [artifact-bytes available-runtimes
                                  last-known-good-runtime last-known-good-cid state]}]
  (let [st (or state {:diagnostics {} :audit-trail []})
        nid (keyword node-id)
        lkg-rt (keyword (or last-known-good-runtime :jvm))
        lkg-cid (or (normalize-hex last-known-good-cid)
                    (normalize-hex (:code-target-cid config-pointer))
                    genesis-prev-hash)
        target-rt (keyword (or (get-in config-pointer [:node-runtimes nid])
                               (get-in config-pointer [:node-runtimes (name nid)])
                               :jvm))
        art-spec (or (get-in config-pointer [:artifacts target-rt])
                     {:cid (:code-target-cid config-pointer)
                      :path (if (= target-rt :nodejs)
                              "dist/bitecho-full-node.cjs"
                              "target/bitecho.jar")})
        target-cid (normalize-hex (or (:cid art-spec) (:code-target-cid config-pointer)))
        art-path (str (or (:path art-spec)
                          (if (= target-rt :nodejs)
                            "dist/bitecho-full-node.cjs"
                            "target/bitecho.jar")))
        preflight (verify-runtime-binary-preflight target-rt available-runtimes)]
    (if-not (:ok? preflight)
      (let [diag {:fx/type :fx/diagnose
                  :reason :runtime-binary-missing-or-incompatible
                  :node-id nid
                  :target-runtime target-rt
                  :required-major (:required-major preflight)
                  :installed-major (:installed-major preflight)}
            audit-res (append-audit-record
                       st
                       {:epoch (long0 (:activate-at-epoch config-pointer))
                        :event-type :runtime-preflight-failed
                        :payload {:node-id nid
                                  :target-runtime target-rt
                                  :fallback-runtime lkg-rt
                                  :required-major (:required-major preflight)
                                  :installed-major (:installed-major preflight)}})
            st' (update-in (:state audit-res) [:diagnostics :runtime-preflight-failed] (fnil inc 0))]
        {:ok? false
         :error :runtime-binary-missing-or-incompatible
         :node-id nid
         :active-runtime lkg-rt
         :active-code-cid lkg-cid
         :reverted-to-last-known-good? true
         :state st'
         :effects [diag (deploy-audit-fx audit-res)]})
      (let [actual-cid (when (and artifact-bytes (bytes? artifact-bytes))
                         (sha256-hex artifact-bytes))
            hash-ok? (or (nil? artifact-bytes)
                         (and (some? target-cid) (= target-cid actual-cid)))]
        (if-not hash-ok?
          (let [diag {:fx/type :fx/diagnose
                      :reason :code-verification-failed
                      :cause :artifact-hash-mismatch
                      :node-id nid
                      :target-runtime target-rt
                      :target-cid target-cid
                      :actual-cid actual-cid}
                st' (update-in st [:diagnostics :code-switch-rejected] (fnil inc 0))]
            {:ok? false
             :error :code-verification-failed
             :cause :artifact-hash-mismatch
             :node-id nid
             :active-runtime lkg-rt
             :active-code-cid lkg-cid
             :reverted-to-last-known-good? true
             :state st'
             :effects [diag]})
          (let [cmd (if (= target-rt :nodejs)
                      ["node" art-path "infra-node" "--node-id" (name nid)]
                      ["java" "-jar" art-path "infra-node" "--node-id" (name nid)])
                env-content (str "BITECHO_ACTIVE_RUNTIME=" (name target-rt) "\n"
                                 "BITECHO_ACTIVE_CODE_CID=" target-cid "\n"
                                 "BITECHO_ACTIVE_ARTIFACT_PATH=" art-path "\n"
                                 "BITECHO_LKG_RUNTIME=" (name lkg-rt) "\n"
                                 "BITECHO_LKG_CODE_CID=" lkg-cid "\n")]
            {:ok? true
             :node-id nid
             :active-runtime target-rt
             :active-code-cid target-cid
             :artifact-path art-path
             :exec-command cmd
             :active-runtime-env env-content
             :state st
             :effects []}))))))

;; =============================================================================
;; 11. P-UPD-1 (BIP-013): Light-Node Pointer Auto-Update Pure State Machine
;; =============================================================================

(def compare-semver "Re-export of `bitecho.state.root/compare-semver`." state-root/compare-semver)
(def resolve-bundle-target-cid "Re-export of `bitecho.state.root/resolve-bundle-target-cid`." state-root/resolve-bundle-target-cid)
(def resolve-bundle-manifest-cid "Re-export of `bitecho.state.root/resolve-bundle-manifest-cid`." state-root/resolve-bundle-manifest-cid)
(def default-update-relay-origins "Re-export of `bitecho.state.root/default-update-relay-origins`." state-root/default-update-relay-origins)
(def normalize-etag-cid "Re-export of `bitecho.state.root/normalize-etag-cid`." state-root/normalize-etag-cid)
(def parse-content-range "Re-export of `bitecho.state.root/parse-content-range`." state-root/parse-content-range)
(def build-blob-fetch-url "Re-export of `bitecho.state.root/build-blob-fetch-url`." state-root/build-blob-fetch-url)
(def build-blob-fetch-urls "Re-export of `bitecho.state.root/build-blob-fetch-urls`." state-root/build-blob-fetch-urls)
(def default-mesh-chunk-size-bytes "Re-export of `bitecho.state.root/default-mesh-chunk-size-bytes`." state-root/default-mesh-chunk-size-bytes)
(def default-mesh-probe-timeout-ms "Re-export of `bitecho.state.root/default-mesh-probe-timeout-ms`." state-root/default-mesh-probe-timeout-ms)
(def default-mesh-chunk-timeout-ms "Re-export of `bitecho.state.root/default-mesh-chunk-timeout-ms`." state-root/default-mesh-chunk-timeout-ms)
(def compute-mesh-fetch-ceiling-ms "Re-export of `bitecho.state.root/compute-mesh-fetch-ceiling-ms`." state-root/compute-mesh-fetch-ceiling-ms)
(def max-mesh-bundle-bytes "Re-export of `bitecho.state.root/max-mesh-bundle-bytes`." state-root/max-mesh-bundle-bytes)
(def build-mesh-chunk-request "Re-export of `bitecho.state.root/build-mesh-chunk-request`." state-root/build-mesh-chunk-request)
(def serve-mesh-blob-chunk "Re-export of `bitecho.state.root/serve-mesh-blob-chunk`." state-root/serve-mesh-blob-chunk)
(def init-mesh-chunk-assembly "Re-export of `bitecho.state.root/init-mesh-chunk-assembly`." state-root/init-mesh-chunk-assembly)
(def reduce-mesh-chunk-response "Re-export of `bitecho.state.root/reduce-mesh-chunk-response`." state-root/reduce-mesh-chunk-response)
(def init-light-updater-state "Re-export of `bitecho.state.root/init-light-updater-state`." state-root/init-light-updater-state)
(def max-manifest-update-chunks "Re-export of `bitecho.state.root/max-manifest-update-chunks`." state-root/max-manifest-update-chunks)
(def reduce-light-update-tick "Re-export of `bitecho.state.root/reduce-light-update-tick`." state-root/reduce-light-update-tick)
(def parse-persisted-updater-policy-str "Re-export of `bitecho.state.root/parse-persisted-updater-policy-str`." state-root/parse-persisted-updater-policy-str)
(def build-updater-init-config "Re-export of `bitecho.state.root/build-updater-init-config`." state-root/build-updater-init-config)
(def build-updater-init-config-from-opts "Re-export of `bitecho.state.root/build-updater-init-config-from-opts`." state-root/build-updater-init-config-from-opts)
(def classify-updater-pointer-response "Re-export of `bitecho.state.root/classify-updater-pointer-response`." state-root/classify-updater-pointer-response)
(def classify-updater-crl-response "Re-export of `bitecho.state.root/classify-updater-crl-response`." state-root/classify-updater-crl-response)
(def classify-updater-blob-response "Re-export of `bitecho.state.root/classify-updater-blob-response`." state-root/classify-updater-blob-response)
