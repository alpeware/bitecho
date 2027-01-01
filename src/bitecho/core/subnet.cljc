(ns bitecho.core.subnet
  "Unified Sans-IO Subnet Policy, Relocated Bully `:leader-election` Engine,
   `reduce-subnet` Reducer, and Thin Pointer Adapters (UNIFICATION.md §§5-8):
   - Validates constrained policy axes (`:subnet/gate`, `:subnet/economy`, `:subnet/replication`)
     and explicit `:subnet/genesis-policy-cid` pinning fail-closed with counted `:diagnose` effects.
   - Relocates `web.cluster.protocol`'s pure Bully + `2s`/`6s` liveness reducer as the `:leader-election`
     replication engine with split-brain quorum (`>= 2`) and clock-free monotonic `:term`.
   - Enforces `subnet/policy` governance (Cold Root Key or `k-of-n` `:trust-anchors` quorum,
     blocking unilateral hot-leader mutations).
   - Provides thin Pointer/Blob adapters for Directory descriptors, Bootstrap descriptors, DACs,
     and Home-Set registrations over `bitecho.core.data`.
   100% pure `.cljc` portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.witness :as witness]
            [bitecho.config :as config]
            [bitecho.core.admit :as admit]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as subnet-broadcast]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]))

(defn- effective-revoked-ids
  [state]
  (get-in (grant/hydrate-revocations state) [:grants :ids]))

(defn normalize-principal-or-pubkey
  "Normalizes checksum-verified v1 `echp1...` Principal IDs (failing closed to nil on bad checksum),
   88-char X.509 SPKI-DER Ed25519 hex, and 64-char raw Ed25519 hex."
  [s]
  (when-let [c (principal/canonical-principal-id s {:allow-v0? true})]
    (if (str/starts-with? c "echp1")
      c
      (or (principal/canonical-raw32-hex c) c))))

(defn- sign-canonical-pointer
  [priv raw-ptr]
  (rc/sign-record-pointer priv raw-ptr))

;; =============================================================================
;; 1. Subnet Policy Hashing & Constrained-Axis Validation (Gaps G5 & G10)
;; =============================================================================

(defn policy-cid
  "Computes the deterministic lowercase SHA-256 hex CID of a Subnet policy map
   (excluding `:subnet/genesis-policy-cid` itself)."
  [policy]
  (let [clean (dissoc policy :subnet/genesis-policy-cid)
        encoded (fressian/encode-canonical clean)]
    (data/compute-cid encoded)))

(defn validate-subnet-policy
  "Validates a Subnet policy map against UNIFICATION.md §2.1 & §5 axis constraints:
   - `:streamlet-bft` and `:leader-election` require `:gate/mode :permissioned`
   - `:gate/admission :min-stake` requires `:economy/mode` in `#{:burn-only :full-settlement}`
   - `:economy/mode :full-settlement` requires a settlement anchor (`:subnet/parent-id` or root `global`/`validator-core`)
   - When `:subnet/genesis-policy-cid` is present, it must match `(policy-cid policy)`.
   Returns `{:ok? true :policy policy}` or `{:ok? false :error <kw> :effects [diagnose]}`."
  [policy]
  (if-not (and (map? policy)
               (string? (:subnet/id policy))
               (not (str/blank? (:subnet/id policy))))
    {:ok? false
     :error :malformed-subnet-policy
     :effects [{:fx/type :fx/diagnose :reason :malformed-subnet-policy}]}
    (let [sid (:subnet/id policy)
          parent-id (:subnet/parent-id policy)
          gate (:subnet/gate policy)
          gate-mode (:gate/mode gate)
          admission (:gate/admission gate)
          econ (:subnet/economy policy)
          econ-mode (:economy/mode econ)
          rep (:subnet/replication policy)
          ptr-rep (:replication/pointers rep)
          blob-rep (:replication/blobs rep)
          gen-cid (:subnet/genesis-policy-cid policy)]
      (cond
        (not (contains? #{:permissionless :permissioned} gate-mode))
        {:ok? false
         :error :invalid-gate-mode
         :effects [{:fx/type :fx/diagnose :reason :invalid-gate-mode :subnet sid}]}

        (not (contains? #{:open :allowlist :dac :mtls-cert :min-stake} admission))
        {:ok? false
         :error :invalid-gate-admission
         :effects [{:fx/type :fx/diagnose :reason :invalid-gate-admission :subnet sid}]}

        (and (= gate-mode :permissioned) (= admission :open))
        {:ok? false
         :error :permissioned-cannot-use-open-admission
         :effects [{:fx/type :fx/diagnose :reason :permissioned-cannot-use-open-admission :subnet sid}]}

        (not (contains? #{:none :burn-only :full-settlement} econ-mode))
        {:ok? false
         :error :invalid-economy-mode
         :effects [{:fx/type :fx/diagnose :reason :invalid-economy-mode :subnet sid}]}

        (not (contains? #{:gossip-crdt :streamlet-bft :leader-election} ptr-rep))
        {:ok? false
         :error :invalid-pointer-replication
         :effects [{:fx/type :fx/diagnose :reason :invalid-pointer-replication :subnet sid}]}

        (not (contains? #{:eager-push :pull-on-demand} blob-rep))
        {:ok? false
         :error :invalid-blob-replication
         :effects [{:fx/type :fx/diagnose :reason :invalid-blob-replication :subnet sid}]}

        (and (contains? #{:streamlet-bft :leader-election} ptr-rep)
             (not= gate-mode :permissioned))
        {:ok? false
         :error :consensus-requires-permissioned-gate
         :effects [{:fx/type :fx/diagnose :reason :consensus-requires-permissioned-gate :subnet sid}]}

        (and (= admission :min-stake)
             (not (contains? #{:burn-only :full-settlement} econ-mode)))
        {:ok? false
         :error :min-stake-requires-economy
         :effects [{:fx/type :fx/diagnose :reason :min-stake-requires-economy :subnet sid}]}

        (and (= econ-mode :full-settlement)
             (nil? parent-id)
             (not (config/root-subnet-id? sid)))
        {:ok? false
         :error :full-settlement-requires-anchor
         :effects [{:fx/type :fx/diagnose :reason :full-settlement-requires-anchor :subnet sid}]}

        (and (some? gen-cid)
             (not= (schema/normalize-hex gen-cid) (policy-cid policy)))
        {:ok? false
         :error :genesis-policy-cid-mismatch
         :effects [{:fx/type :fx/diagnose :reason :genesis-policy-cid-mismatch :subnet sid}]}

        :else
        (let [c-pol (:subnet/confidentiality policy)
              c-res (when (some? c-pol)
                      (subnet-broadcast/validate-confidentiality-policy
                       sid c-pol {:permissioned? (= gate-mode :permissioned)}))]
          (if (and (some? c-res) (not (:ok? c-res)))
            {:ok? false
             :error (:error c-res)
             :effects [(:diagnose c-res)]}
            {:ok? true :policy policy :effects []}))))))

;; =============================================================================
;; 2. Relocated Pure Bully `:leader-election` Engine (Decision D1 & Gap G8)
;; =============================================================================

(defn- node-sort-key
  [nid]
  (cond
    (keyword? nid) (name nid)
    (symbol? nid) (name nid)
    :else (str nid)))

(defn init-leader-election
  "Initializes pure Bully leader-election & peer liveness state (`2s` heartbeat / `6s` timeout defaults)."
  [opts]
  (let [node-id (:node-id opts)
        raw-all (or (:all-nodes opts) (when node-id #{node-id}) #{})
        all-nodes (set raw-all)
        peer-ids (disj all-nodes node-id)
        hb-interval (schema/long0 (:heartbeat-interval-ms opts) 2000)
        hb-timeout (schema/long0 (:heartbeat-timeout-ms opts) 6000)
        peers (into {} (map (fn [pid] [pid {:last-seen-ms nil :connected? false}]) peer-ids))
        healthy (if node-id #{node-id} #{})
        leader (when (and (= 1 (count all-nodes)) node-id) node-id)]
    {:node-id node-id
     :all-nodes all-nodes
     :heartbeat-interval-ms hb-interval
     :heartbeat-timeout-ms hb-timeout
     :peers peers
     :healthy-nodes healthy
     :leader-id leader
     :role (if (and leader (= leader node-id)) :leader :follower)
     :term (if leader 1 0)}))

(defn compute-healthy-nodes
  "Returns reachable nodes (local `:node-id` + peers seen within effective heartbeat timeout).
   When optional `effective-timeout-ms` is positive, widens timeout to `(max base-timeout effective-timeout-ms)`
   so adaptive pressure probe backoff (`Wave 37`) never falsely expires healthy peers."
  ([le-state now-ms] (compute-healthy-nodes le-state now-ms nil))
  ([le-state now-ms effective-timeout-ms]
   (let [node-id (:node-id le-state)
         base-timeout (long (:heartbeat-timeout-ms le-state 6000))
         hb-timeout (if (and (number? effective-timeout-ms) (pos? (long effective-timeout-ms)))
                      (max base-timeout (long effective-timeout-ms))
                      base-timeout)
         healthy-peers (keep (fn [[pid info]]
                               (let [seen (:last-seen-ms info)]
                                 (when (and seen (< (- (long now-ms) (long seen)) hb-timeout))
                                   pid)))
                             (:peers le-state))]
     (cond-> (set healthy-peers)
       node-id (conj node-id)))))

(defn elect-leader
  "Determines leader from `healthy-nodes` and `total-configured-nodes`.
   Enforces split-brain quorum (`>= 2` healthy nodes required when `total > 1`)."
  [healthy-nodes total-configured-nodes]
  (cond
    (empty? healthy-nodes) nil
    (<= (long total-configured-nodes) 1) (first healthy-nodes)
    (< (count healthy-nodes) 2) nil
    :else (first (sort-by node-sort-key healthy-nodes))))

(defn step-leader-election
  "Pure reducer advancing leader-election state on `:tick`, `:heartbeat`, `:peer-connected`, or `:peer-disconnected`.
   Maintains clock-free monotonic `:term` across leader elections and peer heartbeats, converging to the
   peer's `:term` when adopting an already-elected leader rather than leapfrogging terms."
  [le-state event now-ms]
  (let [t (schema/long0 now-ms)
        etype (:type event)
        local-term (long (:term le-state 0))
        remote-term (if (= etype :heartbeat) (schema/long0 (:term event)) 0)
        remote-leader (when (= etype :heartbeat) (:leader-id event))
        base-term (max local-term remote-term)
        st1 (case etype
              :heartbeat
              (let [from (:from event)]
                (cond-> (assoc le-state :term base-term)
                  from (update-in [:peers from]
                                  (fn [pinfo]
                                    (merge pinfo
                                           {:last-seen-ms t
                                            :connected? true
                                            :leader-id remote-leader
                                            :term remote-term})))))

              :peer-connected
              (let [pid (:peer-id event)]
                (cond-> le-state
                  pid (assoc-in [:peers pid] {:last-seen-ms t :connected? true})))

              :peer-disconnected
              (let [pid (:peer-id event)]
                (cond-> le-state
                  pid (-> (assoc-in [:peers pid :connected?] false)
                          (assoc-in [:peers pid :last-seen-ms] nil))))

              le-state)
        healthy (compute-healthy-nodes st1 t (:effective-timeout-ms event))
        prev-leader (:leader-id st1)
        all-nodes-set (set (:all-nodes st1))
        adopt-higher? (and (= etype :heartbeat)
                           (> remote-term local-term)
                           remote-leader
                           (contains? all-nodes-set remote-leader)
                           (contains? healthy remote-leader))
        has-quorum? (if (<= (count all-nodes-set) 1)
                      (seq healthy)
                      (>= (count healthy) 2))
        valid-node-id? (fn [id] (or (string? id) (keyword? id)))
        keep-incumbent? (and has-quorum?
                             (or adopt-higher?
                                 (and (= etype :heartbeat)
                                      (= remote-term local-term)
                                      (valid-node-id? remote-leader)
                                      (= remote-leader prev-leader)
                                      (contains? all-nodes-set remote-leader)
                                      (contains? healthy remote-leader))
                                 (and (:adopted-incumbent? st1)
                                      (valid-node-id? prev-leader)
                                      (contains? all-nodes-set prev-leader)
                                      (contains? healthy prev-leader)
                                      (< (count healthy) (count all-nodes-set)))))
        leader (cond
                 keep-incumbent? (if adopt-higher? remote-leader prev-leader)
                 has-quorum? (elect-leader healthy (count (:all-nodes st1)))
                 :else nil)
        leader-changed? (and (some? leader) (not= leader prev-leader))
        adopted-remote-term? (or adopt-higher?
                                 (and (= etype :heartbeat)
                                      (> remote-term local-term)
                                      (or (nil? remote-leader) (= remote-leader leader))))
        new-role (if (and leader (= leader (:node-id st1))) :leader :follower)
        new-term (if (and leader-changed? (not adopted-remote-term?))
                   (inc base-term)
                   base-term)
        adopted-incumbent? (cond
                             adopt-higher? true
                             (or (not (contains? healthy prev-leader))
                                 (= (count healthy) (count all-nodes-set))) false
                             :else (boolean (:adopted-incumbent? st1)))
        effects (cond-> []
                  leader-changed?
                  (conj {:fx/type :fx/emit :op :event :kind :leader-elected :leader-id leader :term new-term})
                  (= etype :tick)
                  (conj {:fx/type :fx/send :op :envelope :action :broadcast-heartbeat
                         :from (:node-id st1)
                         :term new-term
                         :leader-id leader}))]
    {:state (cond-> (assoc st1
                           :healthy-nodes healthy
                           :leader-id leader
                           :role new-role
                           :term new-term
                           :adopted-incumbent? adopted-incumbent?)
              adopt-higher? (-> (assoc :last-heartbeat-ms t)
                                (fx/record-diag :adopted-higher-term-leader)))
     :effects effects}))

;; =============================================================================
;; 3. Gate Admission & `reduce-subnet` Unified Reducer
;; =============================================================================

(defn- path-acl-signers
  [policy]
  (into #{}
        (comp (map :principal)
              (mapcat (fn [p]
                        (cond
                          (seq (:signers p)) (:signers p)
                          (:pubkey p) [(:pubkey p)]
                          :else nil)))
              (keep schema/normalize-hex))
        (:subnet/path-acl policy)))

(def ^:private default-self-owner-max-blob-bytes (* 512 1024))
(def ^:private default-self-owner-max-unreferenced-per-sender 8)
(def ^:private default-self-owner-blob-ttl-ms 300000)

(defn- policy-has-self-path-owner?
  [policy]
  (boolean (some #(= :self-path-owner (get-in % [:principal :type]))
                 (:subnet/path-acl policy))))

(defn- gc-expired-self-owner-blobs
  "Purely evicts stale unreferenced `:self-path-owner-blob` entries past TTL from `state`."
  [state policy now-ms]
  (let [ttl-ms (schema/long0 (get-in policy [:subnet/storage :self-owner-blob-ttl-ms]) default-self-owner-blob-ttl-ms)
        tracked (or (:self-owner-blobs state) {})
        now (schema/long0 now-ms)]
    (if (or (empty? tracked) (<= now 0))
      state
      (let [expired-cids (keep (fn [[cid {:keys [added-ms]}]]
                                 (when (and (> now 0)
                                            (>= (- now (schema/long0 added-ms)) ttl-ms)
                                            (not (data/blob-pinned? (get-in state [:data :blobs]) cid)))
                                   cid))
                               tracked)]
        (if (empty? expired-cids)
          state
          (reduce (fn [st cid]
                    (let [entry (get-in st [:data :blobs :entries cid])
                          sz (schema/long0 (:size entry))
                          hot? (some? (:bytes entry))]
                      (-> st
                          (update :self-owner-blobs dissoc cid)
                          (update-in [:data :blobs :entries] dissoc cid)
                          (update-in [:data :blobs :unpinned-bytes] #(max 0 (- (schema/long0 %) sz)))
                          (cond-> hot? (update-in [:data :blobs :hot-bytes] #(max 0 (- (schema/long0 %) sz))))
                          (fx/record-diag :self-path-owner-blob-gc-evicted))))
                  state
                  expired-cids))))))

(defn- principal-match?
  [a b rot-reg]
  (boolean (and a b (or (= a b) (principal/principal-equal? a b rot-reg)))))

(defn- check-self-path-owner-admission
  "Pure helper (BIP-022 Stage C §3.3 + F8 + Wave 45c Finding D): evaluates `:self-path-owner`
   admission for non-allowlisted senders on `:allowlist` subnets, correlating rotated `echp1...`
   principals via `rot-reg` + `principal/principal-equal?`."
  [policy state event sender]
  (let [rot-reg (:rotation-registry state)]
    (case (:type event)
      :publish-pointer
      (let [ptr (:pointer event)
            path (:pointer/path ptr)
            matched (some (fn [rule]
                            (when (= :self-path-owner (get-in rule [:principal :type]))
                              (let [m (data/match-path-pattern (:pattern rule) path)]
                                (when (:matched? m) m))))
                          (:subnet/path-acl policy))]
        (when matched
          (let [owner (normalize-principal-or-pubkey (:owner matched))
                ptr-auth (normalize-principal-or-pubkey (:pointer/authority ptr))
                norm-sender (normalize-principal-or-pubkey sender)]
            (if (and owner ptr-auth (principal-match? ptr-auth owner rot-reg)
                     (or (nil? norm-sender)
                         (principal-match? norm-sender owner rot-reg)
                         (data/pointer-inline-mldsa65-binding-valid? ptr sender rot-reg)))
              {:admitted? true :member ptr-auth :admission-via :self-path-owner}
              {:admitted? false :error :unauthorized-pointer-authority}))))

      :put-blob
      (when (policy-has-self-path-owner? policy)
        (let [blob (:blob event)
              media-type (:blob/media-type blob)
              self-storage-blob? (or (= "application/x-bitecho-e2ee-fressian" media-type)
                                     (= "application/x-bitecho-capability" media-type)
                                     (true? (:self-path-owner? event)))
              max-bytes (schema/long0 (get-in policy [:subnet/storage :max-chunk-bytes]) default-self-owner-max-blob-bytes)
              max-per-sender (schema/long0 (get-in policy [:subnet/storage :max-unreferenced-blobs-per-sender]) default-self-owner-max-unreferenced-per-sender)
              blob-len (if (and (map? blob) (:blob/bytes blob))
                         (fressian/count-bytes (:blob/bytes blob))
                         -1)
              norm-sender (or (normalize-principal-or-pubkey sender) :self-storage)
              now-ms (schema/long0 (:now-ms event))
              cleaned-st (gc-expired-self-owner-blobs state policy now-ms)
              unpinned-cur (schema/long0 (get-in cleaned-st [:data :blobs :unpinned-bytes]))
              unpinned-max (long (or (get-in cleaned-st [:data :blobs :max-unpinned-bytes])
                                     data/default-max-unpinned-bytes))
              sender-unpinned-cnt (count (filter (fn [[cid rec]]
                                                   (and (principal-match? (:sender rec) norm-sender rot-reg)
                                                        (not= cid (:blob/cid blob))
                                                        (not (data/blob-pinned? (get-in cleaned-st [:data :blobs]) cid))))
                                                 (:self-owner-blobs cleaned-st)))]
          (when self-storage-blob?
            (cond
              (not (data/verify-blob blob))
              {:admitted? false :error :invalid-blob-cid}

              (> blob-len max-bytes)
              {:admitted? false :error :payload-too-large}

              (>= sender-unpinned-cnt max-per-sender)
              {:admitted? false :error :self-path-owner-blob-rate-limited}

              (> (+ unpinned-cur blob-len) unpinned-max)
              {:admitted? false :error :chunk-store-quota-exceeded}

              :else
              {:admitted? true
               :member norm-sender
               :admission-via :self-path-owner-blob}))))

      nil)))

(defn- check-anchor-dac-admission
  "Lock 1 (#15): Admits a `:put-blob` or `:publish-pointer` event on an `:allowlist`
   subnet when `:subnet/path-acl` defines an `:anchor-authority-or-dac` rule and the
   sender presents a valid parent-issued DAC with `\"anchor\"` scope."
  [policy state event sender anchors]
  (let [etype (:type event)
        dac (or (:dac event) (get-in event [:pointer :pointer/proof :dac]))
        anchor-rules (filter #(= :anchor-authority-or-dac (get-in % [:principal :type]))
                             (:subnet/path-acl policy))
        has-anchor-rule? (boolean (seq anchor-rules))]
    (when (and has-anchor-rule?
               sender
               dac
               (contains? #{:put-blob :publish-pointer} etype))
      (let [matching-rules (if (= :publish-pointer etype)
                             (let [path (str (get-in event [:pointer :pointer/path]))]
                               (filter #(:matched? (data/match-path-pattern (:pattern %) path))
                                       anchor-rules))
                             anchor-rules)
            path-ok? (boolean (seq matching-rules))
            rule-signers (into #{}
                               (mapcat (fn [rule] (map schema/normalize-hex (get-in rule [:principal :signers] #{})))
                                       matching-rules))
            eff-anchors (into (set anchors) rule-signers)
            cur-ep (schema/kget event :epoch :current-epoch)
            revoked (effective-revoked-ids state)]
        (when (and path-ok?
                   (data/verify-anchor-dac dac sender eff-anchors cur-ep revoked))
          {:admitted? true :member sender})))))

(defn resolve-circle-signers-map
  "BIP-041 §2.1.2 (H1): Resolves pinned `:signers-path` circle pointers (e.g. `circles/inc/signers`)
   from `instance`'s verified pointer+blob store into `{signers-path {:signers #{...} :threshold n}}`."
  [instance]
  (let [policy (:policy instance)
        sid (or (:subnet-id instance) (:subnet/id policy))
        acls (or (:subnet/path-acl policy) [])
        pointers (record/state-all-pointers (:data instance))
        entries (get-in instance [:data :blobs :entries] {})
        paths (distinct (keep #(get-in % [:principal :signers-path]) acls))]
    (reduce
     (fn [acc spath]
       (let [ptr (or (get pointers [sid spath])
                     (get pointers [(str sid) spath]))
             target (:pointer/target ptr)
             entry (when target (get entries target))
             bs (when entry (schema/kget entry :blob/bytes :bytes))
             decoded (when (fressian/bytes? bs)
                       (:value (fressian/decode-wire-bounded bs)))]
         (if (and (map? decoded) (seq (:signers decoded)))
           (assoc acc spath {:signers (set (keep normalize-principal-or-pubkey (:signers decoded)))
                             :threshold (schema/long0 (:threshold decoded) 2)})
           acc)))
     {}
     paths)))

(defn check-gate-admission
  "Purely evaluates whether `event` satisfies `(:subnet/gate policy)`."
  [policy state event]
  (let [gate (:subnet/gate policy)
        mode (:gate/mode gate)
        admission (:gate/admission gate)
        anchors (set (map schema/normalize-hex (or (:gate/trust-anchors gate) #{})))
        acl-signers (path-acl-signers policy)
        gov (:gate/governance gate)
        cold-pk (schema/normalize-hex (:cold-pubkey gov))
        rot-reg (:rotation-registry state)
        raw-sender (schema/normalize-hex (or (:sender event)
                                             (get-in event [:pointer :pointer/authority])
                                             (:from event)))
        sender (if (and (= :publish-pointer (:type event))
                        raw-sender
                        (data/pointer-inline-mldsa65-binding-valid? (:pointer event) raw-sender rot-reg))
                 (schema/normalize-hex (get-in event [:pointer :pointer/authority]))
                 raw-sender)]
    (cond
      ;; Internal lifecycle events bypass gate admission
      (contains? #{:anchor-subnet :epoch-tick} (:type event))
      {:admitted? true :member (or sender :system)}

      ;; Cold governance key is always admitted for policy administration
      (principal-match? sender cold-pk rot-reg)
      {:admitted? true :member sender}

      (= mode :permissionless)
      (if (= admission :min-stake)
        (let [stake (long (get-in state [:stakes sender] (or (:stake event) 0)))
              min-s (schema/long0 (:gate/min-stake gate) 1)]
          (if (>= stake min-s)
            {:admitted? true :member sender}
            {:admitted? false :error :insufficient-stake}))
        {:admitted? true :member sender})

      :else
      (case admission
        :allowlist
        (let [circle-signers (into #{}
                                   (mapcat (fn [[_ v]]
                                             (concat (:signers v)
                                                     (keep schema/normalize-hex (:signers v)))))
                                   (resolve-circle-signers-map state))
              norm-sender (normalize-principal-or-pubkey sender)]
          (if (and sender (or (principal/principal-in-set? sender anchors rot-reg)
                              (principal/principal-in-set? sender acl-signers rot-reg)
                              (principal/principal-in-set? sender circle-signers rot-reg)
                              (and norm-sender (principal/principal-in-set? norm-sender circle-signers rot-reg))))
            {:admitted? true :member sender}
            (or (check-self-path-owner-admission policy state event sender)
                (check-anchor-dac-admission policy state event sender anchors)
                {:admitted? false :error :not-in-allowlist})))

        :dac
        (if (and sender (or (principal/principal-in-set? sender anchors rot-reg)
                            (and (integer? (:epoch event))
                                 (:ok? (data/verify-dac (:dac event) {:expected-agent-pubkey sender
                                                                      :trust-anchors anchors
                                                                      :current-epoch (:epoch event)
                                                                      :revocation-ids (effective-revoked-ids state)})))))
          {:admitted? true :member sender}
          {:admitted? false :error :invalid-or-missing-dac})

        :mtls-cert
        (let [cert-pub (schema/normalize-hex (or (:mtls-client-pubkey event) sender))]
          (if (and cert-pub (or (principal/principal-in-set? cert-pub anchors rot-reg)
                                (and (integer? (:epoch event))
                                     (:ok? (data/verify-dac (:dac event) {:expected-agent-pubkey cert-pub
                                                                          :trust-anchors anchors
                                                                          :current-epoch (:epoch event)
                                                                          :revocation-ids (effective-revoked-ids state)})))))
            {:admitted? true :member cert-pub}
            {:admitted? false :error :mtls-admission-denied}))

        :min-stake
        (let [stake (long (get-in state [:stakes sender] (or (:stake event) 0)))
              min-s (schema/long0 (:gate/min-stake gate) 1)]
          (if (and sender (>= stake min-s))
            {:admitted? true :member sender}
            {:admitted? false :error :insufficient-stake}))

        {:admitted? false :error :unsupported-admission-mode}))))

(defn init-subnet-instance
  "Validates `policy` and initializes a unified Subnet state map (`:bitecho.subnet/unified? true`)."
  ([policy]
   (init-subnet-instance policy nil))
  ([policy opts]
   (let [v-res (validate-subnet-policy policy)]
     (if-not (:ok? v-res)
       v-res
       (let [sid (:subnet/id policy)
             anchors (set (map schema/normalize-hex (get-in policy [:subnet/gate :gate/trust-anchors] #{})))
             ptr-rep (get-in policy [:subnet/replication :replication/pointers])
             all-nodes (or (:all-nodes opts) anchors)
             node-id (or (schema/normalize-hex (:node-id opts)) (:node-id opts))
             le-state (when (= ptr-rep :leader-election)
                        (init-leader-election (assoc opts :node-id node-id :all-nodes all-nodes)))]
         {:ok? true
          :effects []
          :instance {:bitecho.subnet/unified? true
                     :subnet-id sid
                     :policy policy
                     :data (data/init-data-state opts)
                     :admitted-members anchors
                     :revocations (grant/hydrate-revocations opts)
                     :leader-election le-state
                     :burned-ech 0
                     :physics-receipt-policy (receipt/init-physics-receipt-policy (or (:physics-receipt-policy opts) {}))
                     :rollup-ledger (or (:rollup-ledger opts)
                                        {:escrows {} :channels {} :operator-credits {} :subnet-credits {} :burned-by-asset {}})
                     :anchoring-creds (or (:anchoring-creds opts) (:subnet/anchoring policy))
                     :anchoring-state {:last-anchor-seq 0
                                       :last-child-epoch 0
                                       :last-anchor-cid nil
                                       :last-merkle-root nil}
                     :diagnostics {:gate-rejected 0
                                   :insufficient-burn 0
                                   :policy-rejected 0
                                   :anchor-rejected 0
                                   :legacy-receipt-shimmed 0
                                   :physics-receipt-admitted 0
                                   :missing-physics-receipt 0}}})))))

(defn pointer-verify-ctx
  "Builds a `bitecho.core.data/verify-pointer` context map from subnet `instance` state,
   populating ACL, trust anchors, admitted members, governance, leader info, Blobs,
   and optional inline/event DAC + epoch context (Lock 1 #15)."
  ([instance admitted-member now-ms]
   (pointer-verify-ctx instance admitted-member now-ms nil))
  ([instance admitted-member now-ms event]
   (let [policy (:policy instance)
         gate (:subnet/gate policy)
         le (:leader-election instance)
         anchors (set (map schema/normalize-hex (or (:gate/trust-anchors gate) #{})))
         dac (or (:dac event) (get-in event [:pointer :pointer/proof :dac]))
         cur-ep (schema/kget event :epoch :current-epoch)
         revoked (effective-revoked-ids instance)
         rot-reg (:rotation-registry instance)
         circle-signers (resolve-circle-signers-map instance)
         mldsa-pks (or (:trusted-mldsa65-pubkeys instance) (:gate/trusted-mldsa65-pubkeys gate))
         acme (:gate/acme-thumbprint gate)
         dac-caps (:gate/allowed-dac-capabilities gate)]
     (cond-> {:subnet (:subnet/id policy)
              :path-acl (or (:subnet/path-acl policy) [])
              :trust-anchors anchors
              :admitted-members (cond-> (set (:admitted-members instance anchors)) admitted-member (conj admitted-member))
              :governance (:gate/governance gate)
              :leader-pubkeys anchors
              :current-leader (:leader-id le)
              :min-leader-term (:term le)
              :blobs (get-in instance [:data :blobs])
              :now-ms now-ms}
       (map? rot-reg) (assoc :rotation-registry rot-reg)
       (seq circle-signers) (assoc :circle-signers circle-signers)
       acme (assoc :acme-thumbprint acme)
       dac-caps (assoc :allowed-dac-capabilities dac-caps)
       (seq (:subnet/hosted-subnets policy)) (assoc :hosted-subnets (into #{} (map str) (:subnet/hosted-subnets policy)))
       (seq mldsa-pks) (assoc :trusted-mldsa65-pubkeys mldsa-pks)
       (or (:require-pqc-identity? instance) (:gate/require-pqc-identity? gate)) (assoc :require-pqc-identity? true)
       dac (assoc :dac dac)
       (some? cur-ep) (assoc :current-epoch cur-ep)
       (seq revoked) (assoc :revocation-ids revoked)))))

;; =============================================================================
;; 3. Child State-Root Anchoring (Milestone 12 / UNIFICATION.md §§4-6)
;; =============================================================================

(defn build-subnet-anchor
  "Builds a child subnet's Merkle state-root `Blob` and signed parent `Pointer`
   at `\"anchor/<child-subnet-id>\"` (UNIFICATION.md §§4-6, DESIGN.md §T.3).
   Supports single-authority (`:authority-privkey` + `:authority-pubkey`) or
   k-of-n quorum (`:quorum-signers` vector of `{:pubkey :privkey}`).
   Returns `{:blob state-root-blob :pointer parent-pointer :state-root state-root-map :merkle-root root}`."
  [child-instance {:keys [authority-privkey authority-pubkey quorum-signers
                          parent-subnet child-epoch parent-epoch anchor-seq prev-anchor-cid now-ms dac]}]
  (let [child-instance (or (:instance child-instance) child-instance)
        child-sid (str (or (:subnet-id child-instance) (get-in child-instance [:policy :subnet/id])))
        p-sid (str (or parent-subnet (get-in child-instance [:policy :subnet/parent-id]) "global"))
        root (data/compute-merkle-root child-instance child-sid now-ms)
        last-anc (or (:anchoring-state child-instance) {})
        c-epoch (long (or child-epoch (when (pos? (schema/long0 (:last-child-epoch last-anc))) (:last-child-epoch last-anc)) 1))
        p-epoch (when parent-epoch (long parent-epoch))
        a-seq (long (or anchor-seq (inc (schema/long0 (:last-anchor-seq last-anc)))))
        prev-cid (when-let [p (or prev-anchor-cid (:last-anchor-cid last-anc))]
                   (schema/normalize-hex p))
        state-root-map (cond-> {:bitecho/type :subnet-state-root
                                :type :subnet-state-root
                                :child-subnet child-sid
                                :parent-subnet p-sid
                                :child-epoch c-epoch
                                :anchor-seq a-seq
                                :merkle-root root
                                :prev-anchor-cid prev-cid
                                :timestamp (schema/long0 now-ms)
                                :active-pointer-count (count (data/active-subnet-pointers child-instance child-sid now-ms))}
                         p-epoch (assoc :parent-epoch p-epoch))
        blob-bytes (fressian/encode-canonical state-root-map)
        blob (data/make-blob blob-bytes "application/fressian")
        target-cid (:blob/cid blob)
        anchor-path (str "anchor/" child-sid)]
    (if (seq quorum-signers)
      (let [q-proof (data/create-quorum-proof quorum-signers p-sid anchor-path a-seq target-cid)
            auth-priv (or authority-privkey (:privkey (first quorum-signers)))
            auth-pub (or authority-pubkey (:pubkey (first quorum-signers)))
            raw-ptr {:pointer/authority (schema/normalize-hex auth-pub)
                     :pointer/subnet p-sid
                     :pointer/path anchor-path
                     :pointer/seq a-seq
                     :pointer/target target-cid
                     :pointer/proof q-proof}
            ptr-res (sign-canonical-pointer auth-priv raw-ptr)]
        (if-not (:ok? ptr-res)
          ptr-res
          {:blob blob
           :pointer (:pointer ptr-res)
           :state-root state-root-map
           :merkle-root root}))
      (let [auth-pub (schema/normalize-hex (or authority-pubkey
                                               (when (map? authority-privkey)
                                                 (basalt/bytes->hex (:public authority-privkey)))))
            priv (if (map? authority-privkey) (:private authority-privkey) authority-privkey)
            proof (cond-> {:proof/type :anchor
                           :child-subnet child-sid
                           :merkle-root root
                           :child-epoch c-epoch
                           :prev-anchor-cid prev-cid}
                    dac (assoc :dac dac))
            raw-ptr {:pointer/authority auth-pub
                     :pointer/subnet p-sid
                     :pointer/path anchor-path
                     :pointer/seq a-seq
                     :pointer/target target-cid
                     :pointer/proof proof}
            ptr-res (sign-canonical-pointer priv raw-ptr)]
        (if-not (:ok? ptr-res)
          ptr-res
          {:blob blob
           :pointer (:pointer ptr-res)
           :state-root state-root-map
           :merkle-root root})))))

(defn verify-subnet-anchor
  "Non-circular parent-side verification of a child subnet's anchor `Blob` + `Pointer`:
   1. Verifies `blob` CID integrity (`compute-cid == (:blob/cid or :cid) == :pointer/target`).
   2. Verifies `pointer` signature, path `\"anchor/<child-subnet-id>\"`, and proof (`:anchor` or `:quorum`) against `parent-ctx`.
   3. Decodes `blob` and verifies `:child-epoch` freshness (`> prev-child-epoch` from parent's stored latest anchor)
      and `:prev-anchor-cid` hash-chain continuity."
  ([pointer blob parent-ctx]
   (verify-subnet-anchor pointer blob parent-ctx nil))
  ([pointer blob parent-ctx prev-anchor-entry]
   (let [target (schema/normalize-hex (:pointer/target pointer))
         blob-cid (when (map? blob) (schema/normalize-hex (schema/kget blob :blob/cid :cid)))
         blob-bs (when (map? blob) (schema/kget blob :bytes :blob/bytes))]
     (cond
       (or (nil? target) (nil? blob-cid) (not (fressian/bytes? blob-bs))
           (not= target blob-cid)
           (not= (data/compute-cid blob-bs) blob-cid))
       {:ok? false :error :invalid-blob-cid}

       :else
       (let [path (str (:pointer/path pointer))]
         (if-not (str/starts-with? path "anchor/")
           {:ok? false :error :invalid-anchor-path}
           (let [blob-entry (assoc blob :bytes blob-bs :cid target :media-type (or (:media-type blob) (:blob/media-type blob) "application/fressian"))
                 blobs-ctx (assoc-in (or (:blobs parent-ctx) {}) [:entries target] blob-entry)
                 ctx-with-blob (assoc parent-ctx :blobs blobs-ctx)
                 v-ptr (data/verify-pointer pointer ctx-with-blob)]
             (if-not (:ok? v-ptr)
               v-ptr
               (let [child-sid (subs path (count "anchor/"))
                     decoded (:value (fressian/decode-wire-bounded blob-bs))]
                 (if-not (and (map? decoded)
                              (= :subnet-state-root (:bitecho/type decoded))
                              (= child-sid (str (:child-subnet decoded)))
                              (= (str (:pointer/subnet pointer)) (str (:parent-subnet decoded))))
                   {:ok? false :error :invalid-state-root-blob}
                   (let [pb (:blob prev-anchor-entry)
                         prev-decoded (when prev-anchor-entry
                                        (cond
                                          (map? (:state-root prev-anchor-entry)) (:state-root prev-anchor-entry)
                                          (integer? (:child-epoch prev-anchor-entry)) prev-anchor-entry
                                          (integer? (:child-epoch pb)) pb
                                          :else (when-let [bs (or (:bytes pb) (:blob/bytes pb) (:bytes prev-anchor-entry) (:blob/bytes prev-anchor-entry))]
                                                  (when (fressian/bytes? bs)
                                                    (:value (fressian/decode-wire-bounded bs))))))
                         prev-epoch (when (and (map? prev-decoded) (integer? (:child-epoch prev-decoded)))
                                      (long (:child-epoch prev-decoded)))
                         prev-cid (when prev-anchor-entry
                                    (schema/normalize-hex (or (:blob/cid pb) (:cid pb) (:blob/cid prev-anchor-entry) (:cid prev-anchor-entry)
                                                              (get-in prev-anchor-entry [:pointer :pointer/target]) (:target prev-anchor-entry))))
                         curr-epoch (long (or (:child-epoch decoded) -1))
                         curr-prev-cid (when-let [p (:prev-anchor-cid decoded)] (schema/normalize-hex p))]
                     (cond
                       (and (some? prev-anchor-entry) (or (nil? prev-epoch) (nil? prev-cid)))
                       {:ok? false :error :invalid-prev-anchor-entry}

                       (and (some? prev-epoch) (<= curr-epoch prev-epoch))
                       {:ok? false :error :anchor-epoch-regression :current curr-epoch :previous prev-epoch}

                       (and (some? prev-cid) (not= curr-prev-cid prev-cid))
                       {:ok? false :error :anchor-predecessor-mismatch :expected prev-cid :actual curr-prev-cid}

                       (and (nil? prev-anchor-entry) (some? curr-prev-cid))
                       {:ok? false :error :anchor-predecessor-mismatch :expected nil :actual curr-prev-cid}

                       :else
                       {:ok? true
                        :child-subnet child-sid
                        :merkle-root (:merkle-root decoded)
                        :child-epoch curr-epoch
                        :anchor-seq (long (:anchor-seq decoded 0))
                        :state-root decoded}))))))))))))

(defn- apply-subnet-anchor
  [inst sid policy anc-cfg creds next-epoch now-ms]
  (let [parent-sid (or (:parent-subnet creds) (:anchoring/parent-subnet anc-cfg) (:subnet/parent-id policy) "global")
        anchor (build-subnet-anchor inst (assoc creds :parent-subnet parent-sid :child-epoch next-epoch :now-ms now-ms))
        sr (:state-root anchor)
        inst' (assoc inst :anchoring-state {:last-anchor-seq (long (:anchor-seq sr))
                                            :last-child-epoch (long (:child-epoch sr))
                                            :last-anchor-cid (get-in anchor [:blob :blob/cid])
                                            :last-merkle-root (:merkle-root sr)})
        eff {:fx/type :fx/send :op :envelope :call-op :anchor-to-parent :child-subnet sid :parent-subnet parent-sid
             :blob (:blob anchor) :pointer (:pointer anchor) :state-root sr}]
    {:state inst' :applied? true :anchor anchor :effects [eff]}))

(defn reduce-subnet
  "Pure Sans-IO unified Subnet reducer (`Gate -> Economy -> Replication`):
   Accepts an initialized `instance` (or `[policy state]`) and `event`, returning
   `{:state updated-instance :applied? boolean :effects [...]}`."
  [instance event]
  (let [instance (or (:instance instance) instance)
        now-ms (schema/long0 (:now-ms event))
        etype (:type event)
        policy (:policy instance)
        sid (:subnet/id policy)]
    (case etype
      (:leader-tick :leader-heartbeat :peer-connected :peer-disconnected)
      (if-let [le (:leader-election instance)]
        (let [le-ev (case etype
                      :leader-tick (cond-> {:type :tick}
                                     (:effective-timeout-ms event)
                                     (assoc :effective-timeout-ms (:effective-timeout-ms event)))
                      :leader-heartbeat (assoc event :type :heartbeat :from (or (schema/normalize-hex (:from event)) (:from event)))
                      event)
              le-res (step-leader-election le le-ev now-ms)]
          {:state (assoc instance :leader-election (:state le-res))
           :applied? true
           :effects (:effects le-res)})
        {:state instance :applied? false :effects []})

      :grant-revocation
      (let [norm-rev (grant/normalize-wire-grant-v1 (schema/kget event :revocation :grant-revocation))
            pinned (set (keep schema/normalize-hex (get-in policy [:subnet/gate :gate/trust-anchors] #{})))
            net-uri (or (:network-uri event) (:network-uri instance) (:subnet/network-uri policy))
            gen-cid (or (:genesis-cid event) (:network-genesis-cid instance))
            rot-reg (:rotation-registry instance)
            opts (cond-> {:finalized-epoch (or (:finalized-epoch event) (:epoch event) (:current-epoch event)
                                               (:current-epoch instance) (:epoch instance))
                          :pinned-anchors pinned :subnet sid
                          :require-pqc-identity? (boolean (or (:require-pqc-identity? event) (:require-pqc-identity? instance)
                                                              (get-in policy [:subnet/gate :gate/require-pqc-identity?])))}
                   (string? net-uri) (assoc :network-uri net-uri)
                   (schema/non-blank-str? gen-cid) (assoc :genesis-cid gen-cid)
                   (map? rot-reg) (assoc :rotation-registry rot-reg)
                   (map? (:target-grant event)) (assoc :target-grant (:target-grant event)))
            {:keys [ok? status error revocation effects]}
            (grant/apply-grant-revocation (let [gr (get-in instance [:revocations :grants])]
                                            {:by-grant-id (or (:records gr) {}) :ids (or (:ids gr) #{})})
                                          norm-rev opts)
            fxs (vec effects)
            inst-diag (reduce #(if (and (= :fx/diagnose (:fx/type %2)) (keyword? (:code %2)))
                                 (fx/record-diag %1 (:code %2)) %1)
                              instance fxs)]
        (if ok?
          (let [gid (or (:grant/id revocation) (:grant/id norm-rev))
                rev-store (grant/revoke-id (grant/hydrate-revocations inst-diag) :grants gid revocation)
                tomb-res (grant/record-revocation-tombstone
                          (or (get-in inst-diag [:data :record-table]) (:record-table inst-diag))
                          :grants gid {:issuer (:grant/issuer revocation) :subnet sid :record revocation})
                inst' (-> inst-diag
                          (assoc :revocations rev-store)
                          (cond-> (map? (:table tomb-res)) (update :data record/set-record-table (:table tomb-res))))]
            {:state inst'
             :applied? true :status status :grant-id gid :effects fxs})
          {:state inst-diag :applied? false :error error :effects fxs}))

      ;; Data / Pointer operations go through Gate -> Economy -> Replication
      (let [adm (check-gate-admission policy instance event)]
        (if-not (:admitted? adm)
          (let [err (:error adm)
                rate-limited? (= :self-path-owner-blob-rate-limited err)
                diag {:fx/type :fx/diagnose
                      :reason (if rate-limited? :self-path-owner-blob-rate-limited :subnet-gate-rejected)
                      :error err
                      :subnet sid}
                st' (cond-> (fx/record-diag instance :gate-rejected)
                      rate-limited? (fx/record-diag :self-path-owner-blob-rate-limited))]
            {:state st'
             :applied? false
             :error err
             :effects [diag]})
          (let [econ (:subnet/economy policy)
                econ-mode (:economy/mode econ :none)
                burn-floor (long (:economy/burn-floor econ 0))
                provided-burn (schema/long0 (:burn event))
                paid-op? (and (not= econ-mode :none)
                              (contains? #{:put-blob :publish-pointer} etype))
                pay-res (if paid-op?
                          (receipt/evaluate-subnet-payment-admission
                           (or (:physics-receipt-policy instance)
                               (receipt/init-physics-receipt-policy))
                           {:subnet-mode (or (:subnet/mode policy) :overlay)
                            :burn-floor burn-floor
                            :current-epoch (long (or (:current-epoch instance) (:epoch event) (:current-epoch event) 0))
                            :rollup-ledger (:rollup-ledger instance)
                            :split-policy (:economy/split-policy econ)
                            :event event})
                          {:ok? true :telemetry :zero-burn-admitted})]
            (if-not (:ok? pay-res)
              (let [raw-err (:error pay-res)
                    err (if (= :insufficient-burn-floor raw-err) :insufficient-burn raw-err)
                    diag-key (if (= :insufficient-burn err) :insufficient-burn err)
                    diag {:fx/type :fx/diagnose
                          :reason (if (= :insufficient-burn err) :insufficient-subnet-burn err)
                          :subnet sid
                          :required burn-floor
                          :provided provided-burn}]
                {:state (fx/record-diag instance diag-key)
                 :applied? false
                 :error err
                 :effects [diag]})
              (let [admitted-member (:member adm)
                    tel (:telemetry pay-res)
                    inst0 (if (= :self-path-owner-blob (:admission-via adm))
                            (gc-expired-self-owner-blobs instance policy now-ms)
                            instance)
                    inst1 (cond-> inst0
                            (and paid-op? (= :legacy-receipt-shimmed tel))
                            (fx/record-diag :legacy-receipt-shimmed)

                            (and paid-op? (= :physics-receipt-admitted tel))
                            (fx/record-diag :physics-receipt-admitted)

                            (and paid-op? (map? (:ledger pay-res)))
                            (assoc :rollup-ledger (:ledger pay-res))

                            (and paid-op? (= :legacy-receipt-shimmed tel) (pos? provided-burn))
                            (update :burned-ech (fnil + 0) provided-burn))]
                (case etype
                  :put-blob
                  (let [res (data/put-data-blob (:data inst1) (:blob event) now-ms)
                        eager? (= :eager-push (get-in policy [:subnet/replication :replication/blobs]))
                        rep-effs (if (and (:ok? res) eager?)
                                   [{:fx/type :fx/send :op :envelope :action :eager-push-blob
                                     :subnet sid
                                     :cid (:cid res)
                                     :blob (:blob event)}]
                                   [])
                        inst2 (cond-> (assoc inst1 :data (:state res))
                                (and (:ok? res) (= :self-path-owner-blob (:admission-via adm)))
                                (assoc-in [:self-owner-blobs (:cid res)]
                                          {:sender admitted-member :added-ms now-ms}))]
                    {:state inst2
                     :applied? (boolean (:ok? res))
                     :effects (into (vec (:effects res)) rep-effs)})

                  :get-blob
                  (let [res (data/get-blob (get-in inst1 [:data :blobs])
                                           (:cid event)
                                           {:subnet sid :now-ms now-ms})]
                    {:state (assoc-in inst1 [:data :blobs] (:store res))
                     :applied? (:hit? res)
                     :blob (:blob res)
                     :effects (:effects res)})

                  :publish-pointer
                  (let [ptr (:pointer event)
                        ptype (get-in ptr [:pointer/proof :proof/type])
                        target-cid (:pointer/target ptr)
                        path (str (:pointer/path ptr))
                        is-anchor-path? (str/starts-with? path "anchor/")
                        is-witness-path? (str/starts-with? path "witness/")
                        requires-target-blob? (and (some? target-cid)
                                                   (or is-anchor-path?
                                                       is-witness-path?
                                                       (= :anchor ptype)
                                                       (contains? #{:cert :acme-key-auth :dac} ptype)))
                        pre-blob-read (when requires-target-blob?
                                        (data/get-blob (get-in inst1 [:data :blobs])
                                                       target-cid
                                                       {:subnet sid :now-ms now-ms}))
                        norm-wsub (when is-witness-path?
                                    (witness/normalize-witness-subnet-id (:pointer/subnet ptr)))
                        witness-v (when (and is-witness-path? (or (not requires-target-blob?) (:hit? pre-blob-read)))
                                    (second
                                     (admit/admit
                                      :witness-pointer {}
                                      {:ptr ptr
                                       :opts {:blob (:blob pre-blob-read)
                                              :prev-desc (get-in inst1 [:witness-state norm-wsub :latest-committee])
                                              :committee-desc (or (:committee-desc event)
                                                                  (get-in inst1 [:witness-state norm-wsub :latest-committee]))
                                              :seen-witness-buckets (or (get-in inst1 [:witness-state norm-wsub :seen-buckets]) {})
                                              :validator-committee (or (:validator-committee inst1)
                                                                       (get-in policy [:subnet/gate :gate/trust-anchors]))
                                              :governance-signers (:governance-signers inst1)
                                              :eligible-pool (or (:eligible-pool event)
                                                                 (get-in inst1 [:witness-state norm-wsub :eligible-pool]))
                                              :final-qc (:final-qc event)
                                              :genesis-cid (or (:network-genesis-cid inst1) (:subnet/genesis-policy-cid policy))
                                              :network-uri (or (:network-uri inst1) "devnet.bitecho.org")
                                              :policy (or (:witness-election-params inst1) (:policy event))
                                              :require-pqc-identity? (:require-pqc-identity? inst1)}}
                                      witness/witness-pointer-stages)))]
                    (cond
                      (and requires-target-blob? (not (:hit? pre-blob-read)))
                      (let [diag (cond
                                   is-anchor-path?
                                   {:fx/type :fx/diagnose :reason :missing-anchor-blob :subnet sid :target target-cid}
                                   is-witness-path?
                                   {:fx/type :fx/diagnose :reason :forbidden-witness-descriptor-publish :subnet sid :target target-cid}
                                   :else
                                   {:fx/type :fx/diagnose :reason :missing-target-blob :subnet sid :target target-cid})]
                        {:state (cond-> (assoc-in inst1 [:data :blobs] (:store pre-blob-read))
                                  is-anchor-path? (fx/record-diag :anchor-rejected)
                                  is-witness-path? (fx/record-diag :forbidden-witness-descriptor-publish))
                         :applied? false
                         :error (if is-witness-path? :forbidden-witness-descriptor-publish :missing-target-blob)
                         :effects (conj (vec (:effects pre-blob-read)) diag)})

                      (and is-witness-path? (not (:ok? witness-v)))
                      (let [werr (or (:error witness-v) :forbidden-witness-descriptor-publish)]
                        {:state (fx/record-diag inst1 werr)
                         :applied? false
                         :error werr
                         :effects (vec (:effects witness-v))})

                      :else
                      (let [ctx0 (pointer-verify-ctx inst1 admitted-member now-ms event)
                            ctx (if is-witness-path?
                                  (assoc ctx0 :path-acl [{:pattern path
                                                          :principal {:type :pubkey
                                                                      :pubkey (:pointer/authority ptr)}}])
                                  ctx0)
                            anchor-v (when is-anchor-path?
                                       (let [prev-ptr (record/state-resolve-pointer (:data inst1) sid path)
                                             prev-target (:pointer/target prev-ptr)
                                             prev-blob (when prev-target (get-in inst1 [:data :blobs :entries prev-target]))
                                             prev-decoded (when (:bytes prev-blob)
                                                            (:value (fressian/decode-wire-bounded (:bytes prev-blob))))
                                             prev-entry (when (or prev-ptr prev-decoded)
                                                          {:pointer prev-ptr :state-root prev-decoded :target prev-target})]
                                         (verify-subnet-anchor ptr (:blob pre-blob-read) ctx prev-entry)))]
                        (if (and is-anchor-path? (not (:ok? anchor-v)))
                          (let [diag {:fx/type :fx/diagnose :reason :anchor-rejected :error (:error anchor-v) :subnet sid :pointer ptr}]
                            {:state (fx/record-diag inst1 :anchor-rejected)
                             :applied? false
                             :error (:error anchor-v)
                             :effects [diag]})
                          (let [res (data/apply-pointer (:data inst1) ptr ctx)]
                            (if-not (:applied? res)
                              {:state (assoc inst1 :data (:state res))
                               :applied? false
                               :error (:error res)
                               :effects (:effects res)}
                              (let [valid-ptr (:pointer res)
                                    is-policy-path? (= "subnet/policy" (:pointer/path valid-ptr))
                                    inst2 (cond-> (assoc inst1 :data (:state res))
                                            (:pointer/target valid-ptr)
                                            (update :self-owner-blobs dissoc (:pointer/target valid-ptr))
                                            (and is-witness-path? (= :committee (:kind witness-v)))
                                            (-> (assoc-in [:witness-state norm-wsub :latest-committee] (:descriptor witness-v))
                                                (assoc-in [:witness-state norm-wsub :committees (:epoch witness-v)] (:descriptor witness-v)))
                                            (and is-witness-path? (= :batch (:kind witness-v)))
                                            (assoc-in [:witness-state norm-wsub :seen-buckets] (:seen-witness-buckets witness-v)))]
                                (if-not is-policy-path?
                                  (let [ptr-rep (get-in policy [:subnet/replication :replication/pointers])
                                        rep-eff {:fx/type :fx/send :op :envelope :action :replicate-pointer
                                                 :engine ptr-rep
                                                 :subnet sid
                                                 :pointer valid-ptr}
                                        anc-cfg (get-in policy [:subnet/anchoring])
                                        anc-trigger (or (:trigger anc-cfg) (:anchoring/trigger anc-cfg) (:anchoring/cadence anc-cfg))
                                        creds (or (:anchoring-creds inst2) anc-cfg)
                                        anc-res (when (and (= anc-trigger :on-change)
                                                           (schema/kget creds :authority-privkey :quorum-signers)
                                                           (not= (data/compute-merkle-root inst2 sid now-ms)
                                                                 (get-in inst2 [:anchoring-state :last-merkle-root])))
                                                  (apply-subnet-anchor
                                                   inst2 sid policy anc-cfg creds
                                                   (inc (schema/long0 (get-in inst2 [:anchoring-state :last-child-epoch])))
                                                   now-ms))]
                                    {:state (or (:state anc-res) inst2)
                                     :applied? true
                                     :effects (into (conj (vec (:effects res)) rep-eff) (:effects anc-res))})
                                  ;; "subnet/policy" cannot be tombstoned and must have its target Blob present & valid BEFORE recording Pointer!
                                  (if (nil? (:pointer/target valid-ptr))
                                    (let [diag {:fx/type :fx/diagnose :reason :invalid-policy-update :subnet sid}]
                                      {:state (fx/record-diag inst1 :policy-rejected)
                                       :applied? false
                                       :error :invalid-policy-update
                                       :effects [diag]})
                                    (let [[new-floor floor-effs] (wave-c/apply-policy-update
                                                                  {:policy-seq-floor (:policy-seq-floor inst1)
                                                                   :policy-cid (:policy-cid inst1)}
                                                                  valid-ptr)]
                                      (if (seq floor-effs)
                                        {:state (fx/record-diag inst1 :policy-rejected)
                                         :applied? false
                                         :error (:last-error new-floor)
                                         :effects floor-effs}
                                        (let [blob-read (data/get-blob (get-in inst1 [:data :blobs])
                                                                       (:pointer/target valid-ptr)
                                                                       {:subnet sid :now-ms now-ms})]
                                          (if-not (:hit? blob-read)
                                            {:state (assoc-in inst1 [:data :blobs] (:store blob-read))
                                             :applied? false
                                             :error :missing-policy-blob
                                             :effects (:effects blob-read)}
                                            (let [decoded (:value (fressian/decode-wire-bounded
                                                                   (get-in blob-read [:blob :blob/bytes]) :cas-chunk))
                                                  merged-pol (when (map? decoded)
                                                               (cond-> decoded
                                                                 (:subnet/genesis-policy-cid policy)
                                                                 (dissoc :subnet/genesis-policy-cid)))
                                                  v-pol (validate-subnet-policy merged-pol)]
                                              (if-not (and (:ok? v-pol) (= sid (:subnet/id merged-pol)))
                                                (let [diag {:fx/type :fx/diagnose :reason :invalid-policy-update :subnet sid}]
                                                  {:state (fx/record-diag inst1 :policy-rejected)
                                                   :applied? false
                                                   :error :invalid-policy-update
                                                   :effects [diag]})
                                                (let [old-anchors (set (concat (map schema/normalize-hex (get-in policy [:subnet/gate :gate/trust-anchors] #{}))
                                                                               (map schema/normalize-hex (get-in inst2 [:config :subnet/trust-anchors] #{}))))
                                                      new-anchors (set (map schema/normalize-hex (get-in merged-pol [:subnet/gate :gate/trust-anchors] #{})))
                                                      removed-anchors (set/difference old-anchors new-anchors)
                                                      evicted-cnt (count removed-anchors)
                                                      final-pol (cond-> merged-pol
                                                                  (:subnet/genesis-policy-cid policy)
                                                                  (assoc :subnet/genesis-policy-cid (:subnet/genesis-policy-cid policy)))
                                                      updated-le (when-let [le (:leader-election inst2)]
                                                                   (let [cur-all (or (:all-nodes le) [])
                                                                         updated-all (vec (distinct (into (vec (remove #(contains? removed-anchors %) cur-all)) new-anchors)))
                                                                         updated-healthy (set/difference (set (:healthy-nodes le #{})) removed-anchors)
                                                                         cur-node-id (:node-id le)
                                                                         cur-peers (:peers le {})
                                                                         peers-without-removed (reduce dissoc cur-peers removed-anchors)
                                                                         new-peer-ids (remove #(= % cur-node-id) new-anchors)
                                                                         updated-peers (reduce (fn [p nid]
                                                                                                 (if (contains? p nid)
                                                                                                   p
                                                                                                   (assoc p nid {:last-seen-ms nil :connected? false})))
                                                                                               peers-without-removed
                                                                                               new-peer-ids)
                                                                         revoked-leader? (contains? removed-anchors (:leader-id le))]
                                                                     (cond-> le
                                                                       true (assoc :all-nodes updated-all
                                                                                   :healthy-nodes updated-healthy
                                                                                   :peers updated-peers)
                                                                       revoked-leader? (assoc :leader-id nil :role :follower))))]
                                                  {:state (cond-> (-> inst2
                                                                      (assoc :policy final-pol
                                                                             :policy-seq-floor (:policy-seq-floor new-floor)
                                                                             :policy-cid (:policy-cid new-floor))
                                                                      (update :admitted-members (fn [m]
                                                                                                  (-> (or m #{})
                                                                                                      (set/difference removed-anchors)
                                                                                                      (into new-anchors)))))
                                                            updated-le (assoc :leader-election updated-le)
                                                            (pos? evicted-cnt) (update-in [:diagnostics :revoked-trust-anchors-evicted] (fnil + 0) evicted-cnt))
                                                   :applied? true
                                                   :effects [{:fx/type :fx/emit :op :event :kind :policy-updated :subnet sid :seq (:pointer/seq valid-ptr)}]}))))))))))))))))

                  :anchor-subnet
                  (let [anc-cfg (get-in policy [:subnet/anchoring])
                        creds (merge anc-cfg (:anchoring-creds inst1) event)]
                    (if-not (schema/kget creds :authority-privkey :quorum-signers)
                      {:state inst1 :applied? false :error :missing-anchoring-credentials
                       :effects [{:fx/type :fx/diagnose :reason :missing-anchoring-credentials :subnet sid}]}
                      (apply-subnet-anchor
                       inst1 sid policy anc-cfg creds
                       (long (or (:child-epoch event)
                                 (inc (schema/long0 (get-in inst1 [:anchoring-state :last-child-epoch])))))
                       now-ms)))

                  :epoch-tick
                  (let [anc-cfg (get-in policy [:subnet/anchoring])
                        cadence (or (:cadence anc-cfg) (:anchoring/cadence anc-cfg) (:trigger anc-cfg))
                        creds (merge anc-cfg (:anchoring-creds inst1))
                        last-ep (schema/long0 (get-in inst1 [:anchoring-state :last-child-epoch]))
                        next-epoch (long (or (:epoch event) (inc last-ep)))
                        interval (if (= cadence :on-change)
                                   1
                                   (long (or (:interval-epochs event) (:interval-epochs anc-cfg) (:anchoring/interval-epochs anc-cfg) 1)))]
                    (if (and (contains? #{:epoch-tick :epoch :on-change} cadence)
                             (schema/kget creds :authority-privkey :quorum-signers)
                             (>= (- next-epoch last-ep) interval)
                             (not= (data/compute-merkle-root inst1 sid now-ms)
                                   (get-in inst1 [:anchoring-state :last-merkle-root])))
                      (apply-subnet-anchor inst1 sid policy anc-cfg creds next-epoch now-ms)
                      {:state inst1 :applied? false :effects []}))

                  (let [diag {:fx/type :fx/diagnose :reason :unknown-subnet-event :subnet sid :event-type etype}]
                    {:state inst1 :applied? false :error :unknown-subnet-event :effects [diag]}))))))))))

;; =============================================================================
;; 4. Thin Pointer Adapters (Directory, Bootstrap, DAC, Home-Set — UNIFICATION.md §4)
;; =============================================================================

(defn canonical-directory-pop-string
  "Single-source canonical signing string for `bitecho-directory-pop-v1` Proof-of-Possession."
  ([domain nick agent-pub sorted-hs ep prev-pub]
   (canonical-directory-pop-string domain nick agent-pub sorted-hs ep prev-pub nil nil))
  ([domain nick agent-pub sorted-hs ep prev-pub suites-str]
   (canonical-directory-pop-string domain nick agent-pub sorted-hs ep prev-pub suites-str nil))
  ([domain nick agent-pub sorted-hs ep prev-pub suites-str kem-str]
   (let [base (str "bitecho-directory-pop-v1|" domain "|" nick "|" agent-pub "|"
                   (str/join "," sorted-hs) "|" (schema/long0 ep) "|" (or prev-pub ""))
         with-suites (if (seq suites-str) (str base "|" suites-str) base)]
     (if (seq kem-str)
       (str with-suites "|kem=" kem-str)
       with-suites))))

(defn- verify-directory-pop-payload
  "Cryptographically verifies the agent Proof-of-Possession signature (or ML-DSA-65 `:principal-proof`
   under `:context :pointer`) and optional rotation signature (classical `:rotation-signature` or
   PQC `:rotation-principal-proof` under `:context :pointer`) on a directory descriptor/PoP map."
  ([pop-m]
   (verify-directory-pop-payload pop-m nil))
  ([pop-m opts]
   (platform/safe-try (fn [] (let [allow-v0? (not (boolean (:require-pqc-identity? opts)))
                                   lc-trim #(schema/lower-trim (str %))
                                   norm-pk (fn [raw]
                                             (let [v1 (when (and (string? raw) (str/starts-with? (lc-trim raw) "echp1"))
                                                        (let [r (principal/normalize-id raw {:allow-v0? false})]
                                                          (when (:ok? r) (:principal-id r))))]
                                               [(or v1 (schema/normalize-hex raw)) (some? v1)]))
                                   domain (lc-trim (or (:domain pop-m) "bitecho.org"))
                                   nick (lc-trim (:nickname pop-m))
                                   [agent-pub v1-pk?] (norm-pk (:pubkey pop-m))
                                   hs (vec (sort (distinct (keep rendezvous/normalize-home-node (:home-set pop-m)))))
                                   ep (schema/long0 (:epoch pop-m))
                                   raw-prev (:prev-pubkey pop-m)
                                   [prev-pub prev-v1?] (norm-pk raw-prev)
                                   rot-sig (:rotation-signature pop-m)
                                   rot-pproof (schema/kget pop-m :rotation-principal-proof "rotation_principal_proof")
                                   suites-str (when-let [s (seq (:crypto-suites pop-m))]
                                                (str/join "," (map #(if (keyword? %) (name %) (str %)) s)))
                                   canon-str (canonical-directory-pop-string domain nick agent-pub hs ep prev-pub suites-str)
                                   canon-payload (cond-> {:domain domain :nickname nick :pubkey agent-pub :home-set hs :epoch ep :prev-pubkey (or prev-pub "")}
                                                   (seq suites-str) (assoc :crypto-suites suites-str))
                                   verify-sig (fn [pub v1? pproof sig-hex]
                                                (boolean
                                                 (let [use-pproof? (and (string? pub) (map? pproof))
                                                       proof (if use-pproof? pproof (when (and allow-v0? (not v1?) pub (string? sig-hex)) sig-hex))]
                                                   (when proof
                                                     (let [ver (principal/verify-dual-wire
                                                                pub canon-str "bitecho-directory-pop-v1" canon-payload proof
                                                                (if use-pproof? {:context :pointer :allow-v0? allow-v0?} {}))]
                                                       (and (true? (:ok? ver))
                                                            (or (not use-pproof?) allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))))))
                                   pproof (schema/kget pop-m :principal-proof "principal_proof")]
                               (if-not (verify-sig agent-pub v1-pk? pproof (:pop-signature pop-m))
                                 false
                                 (if (or raw-prev rot-sig rot-pproof)
                                   (and (not= prev-pub agent-pub)
                                        (verify-sig prev-pub prev-v1? rot-pproof rot-sig))
                                   true)))) false)))

(defn- subnet-norm-spki-hex
  "Canonicalizes checksum-verified v1 `echp1...` Principal IDs, 64-char raw, or 88-char SPKI DER Ed25519 hex."
  [s]
  (when-let [h (schema/normalize-hex s)]
    (cond
      (str/starts-with? h "echp1") (normalize-principal-or-pubkey h)
      (and (= 88 (count h)) (str/starts-with? h principal/ed25519-spki-prefix-hex)) h
      (= 64 (count h)) (str principal/ed25519-spki-prefix-hex h)
      :else h)))

(defn sign-directory-pointer
  "Wraps a directory attestation into a Canonical Fressian `Blob` + signed `Pointer` after verifying PoP.
   Constructs a BIP-024/BIP-026 `:directory-entity` proof (`threshold = 1`, canonical 88-char SPKI)
   that passes both `data/verify-pointer` and `subnet/verify-directory-pointer` (P5.3, B7)."
  [directory-privkey directory-pubkey pop-map {:keys [subnet issued-epoch expires-epoch mailbox] seq-num :seq}]
  (when (verify-directory-pop-payload pop-map)
    (let [norm-dir (subnet-norm-spki-hex directory-pubkey)
          domain (str/lower-case (str/trim (or (:domain pop-map) "bitecho.org")))
          nick (str/lower-case (str/trim (str (:nickname pop-map))))
          agent-pub (schema/normalize-hex (:pubkey pop-map))
          hs (vec (sort (distinct (keep rendezvous/normalize-home-node (:home-set pop-map)))))
          ep (long (or (:epoch pop-map) issued-epoch 0))
          exp-ep (if (some? expires-epoch) (long expires-epoch) (+ ep 26280))
          desc (cond-> {:bitecho/type :directory-descriptor
                        :domain domain
                        :nickname nick
                        :uri (str domain "/" nick)
                        :pubkey agent-pub
                        :home-set hs
                        :epoch ep
                        :issued-epoch (schema/long0 issued-epoch)
                        :expires-epoch exp-ep
                        :pop-signature (:pop-signature pop-map)
                        :directory-pubkey norm-dir}
                 mailbox (assoc :mailbox mailbox)
                 (:principal-proof pop-map) (assoc :principal-proof (:principal-proof pop-map))
                 (seq (:crypto-suites pop-map)) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) (:crypto-suites pop-map))))
                 (:prev-pubkey pop-map) (assoc :prev-pubkey (schema/normalize-hex (:prev-pubkey pop-map)))
                 (:rotation-signature pop-map) (assoc :rotation-signature (:rotation-signature pop-map))
                 (:rotation-principal-proof pop-map) (assoc :rotation-principal-proof (:rotation-principal-proof pop-map)))
          blob (data/make-blob (fressian/encode-canonical desc) "application/fressian")
          sub-id (str (or subnet "global"))
          path (str "dir/" nick)
          seq-n (long (or seq-num 1))
          dir-proof (data/create-directory-entity-proof
                     [{:pubkey norm-dir :privkey directory-privkey}]
                     sub-id path seq-n (:blob/cid blob) 1 [norm-dir])
          ptr-res (sign-canonical-pointer directory-privkey
                                          {:pointer/authority norm-dir
                                           :pointer/subnet sub-id
                                           :pointer/path path
                                           :pointer/seq seq-n
                                           :pointer/target (:blob/cid blob)
                                           :pointer/expires-epoch exp-ep
                                           :pointer/proof dir-proof})]
      (if-not (:ok? ptr-res)
        ptr-res
        {:blob blob :pointer (:pointer ptr-res) :descriptor desc}))))

(defn verify-directory-pointer
  "Verifies a directory `Pointer` + target `Blob` (including agent PoP signature or ML-DSA-65
   `:principal-proof`) against `trusted-directory-pubkey` (`echp1...` or Ed25519 SPKI) and `current-epoch`."
  ([pointer blob trusted-directory-pubkey current-epoch]
   (verify-directory-pointer pointer blob trusted-directory-pubkey current-epoch nil))
  ([pointer blob trusted-directory-pubkey current-epoch opts]
   (let [norm-dir (cond
                    (and (string? trusted-directory-pubkey)
                         (str/starts-with? (schema/lower-trim trusted-directory-pubkey) "echp1"))
                    (let [r (principal/normalize-id trusted-directory-pubkey {:allow-v0? false})]
                      (when (:ok? r) (:principal-id r)))
                    :else (subnet-norm-spki-hex trusted-directory-pubkey))
         put-res (data/put-blob (data/init-blob-store) blob)
         ctx (cond-> {:subnet (:pointer/subnet pointer)
                      :path-acl [{:pattern "dir/*"
                                  :principal {:type :directory-entity
                                              :authority norm-dir
                                              :owner-multisig {:threshold 1 :pubkeys [norm-dir]}}}]}
               (integer? current-epoch) (assoc :current-epoch (long current-epoch))
               (some? (:require-pqc-identity? opts)) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts))))]
     (cond
       (not (:ok? put-res))
       {:ok? false :error :blob-cid-mismatch}

       (not= (:blob/cid blob) (:pointer/target pointer))
       {:ok? false :error :pointer-target-mismatch}

       :else
       (let [v-ptr (data/verify-pointer pointer ctx)]
         (if-not (:ok? v-ptr)
           v-ptr
           (let [desc (:value (fressian/decode-wire-bounded (:blob/bytes blob)))]
             (cond
               (not (map? desc))
               {:ok? false :error :malformed-descriptor}

               (not (verify-directory-pop-payload desc opts))
               {:ok? false :error :invalid-pop-signature}

               (and (integer? current-epoch)
                    (< (long (:expires-epoch desc 0)) (long current-epoch)))
               {:ok? false :error :descriptor-expired}

               :else
               {:ok? true :valid? true :descriptor desc :pointer (:pointer v-ptr)}))))))))

(defn sign-bootstrap-pointer
  "Wraps a bootstrap descriptor map into a Canonical Fressian `Blob` + signed `Pointer` at `\"bootstrap\"`."
  [authority-privkey descriptor {:keys [subnet] seq-num :seq}]
  (let [auth-pub (schema/normalize-hex (:authority-pubkey descriptor))
        blob (data/make-blob (fressian/encode-canonical descriptor) "application/fressian")
        sub-id (str (or subnet "global"))
        ptr-res (sign-canonical-pointer authority-privkey
                                        {:pointer/authority auth-pub
                                         :pointer/subnet sub-id
                                         :pointer/path "bootstrap"
                                         :pointer/seq (long (or seq-num 1))
                                         :pointer/target (:blob/cid blob)
                                         :pointer/proof {:proof/type :self}})]
    (if-not (:ok? ptr-res)
      ptr-res
      {:blob blob :pointer (:pointer ptr-res) :descriptor descriptor})))

(defn verify-bootstrap-pointer
  "Verifies a `\"bootstrap\"` `Pointer` + `Blob` against `expected-authority-pubkey` and `current-epoch`."
  [pointer blob expected-authority-pubkey current-epoch]
  (let [norm-auth (schema/normalize-hex expected-authority-pubkey)
        put-res (data/put-blob (data/init-blob-store) blob)
        ctx {:subnet (:pointer/subnet pointer)
             :path-acl [{:pattern "bootstrap" :principal {:type :pubkey :pubkey norm-auth}}]}]
    (cond
      (not (:ok? put-res))
      {:ok? false :error :blob-cid-mismatch}

      (not= (:blob/cid blob) (:pointer/target pointer))
      {:ok? false :error :pointer-target-mismatch}

      :else
      (let [v-ptr (data/verify-pointer pointer ctx)]
        (if-not (:ok? v-ptr)
          v-ptr
          (let [desc (:value (fressian/decode-wire-bounded (:blob/bytes blob)))]
            (cond
              (not (map? desc))
              {:ok? false :error :malformed-descriptor}

              (and (integer? current-epoch)
                   (integer? (:expires-epoch desc))
                   (> (long current-epoch) (long (:expires-epoch desc))))
              {:ok? false :error :descriptor-expired}

              :else
              {:ok? true :valid? true :descriptor desc :pointer (:pointer v-ptr)})))))))

(defn sign-dac-pointer
  "Wraps a Cold-Anchor-signed DAC into a Canonical Fressian `Blob` + `:dac`-proven `Pointer` at `\"dac/<agent-pubkey>\"`."
  [anchor-privkey anchor-pubkey agent-pubkey capabilities {:keys [subnet issued-epoch expires-epoch max-spend-per-epoch] seq-num :seq}]
  (let [norm-anchor (schema/normalize-hex anchor-pubkey)
        norm-agent (schema/normalize-hex agent-pubkey)
        caps (vec (sort (distinct (map #(str/lower-case (name %)) capabilities))))
        iss-ep (schema/long0 issued-epoch)
        exp-ep (schema/long0 expires-epoch)
        max-spend (schema/long0 max-spend-per-epoch)
        canonical-str (grant/format-dac-v1-signing-str norm-anchor norm-agent iss-ep exp-ep max-spend caps)
        dac-sig (:sig (principal/prove-wire anchor-privkey "bitecho-dac-v1"
                                            {:anchor-pubkey norm-anchor :agent-pubkey norm-agent
                                             :issued-epoch iss-ep :expires-epoch exp-ep
                                             :max-spend-per-epoch max-spend :scopes caps}))
        dac-map {:bitecho/type :dac
                 :dac-id (data/compute-cid (fressian/utf8->bytes canonical-str))
                 :anchor-pubkey norm-anchor
                 :agent-pubkey norm-agent
                 :issued-epoch iss-ep
                 :expires-epoch exp-ep
                 :max-spend-per-epoch max-spend
                 :capabilities caps
                 :scopes caps
                 :signature (str/lower-case dac-sig)}
        blob (data/make-blob (fressian/encode-canonical dac-map) "application/fressian")
        sub-id (str (or subnet "global"))
        ptr-res (sign-canonical-pointer anchor-privkey
                                        {:pointer/authority norm-anchor
                                         :pointer/subnet sub-id
                                         :pointer/path (str "dac/" norm-agent)
                                         :pointer/seq (long (or seq-num 1))
                                         :pointer/target (:blob/cid blob)
                                         :pointer/proof {:proof/type :dac
                                                         :agent-pubkey norm-agent
                                                         :capabilities caps}})]
    (if-not (:ok? ptr-res)
      ptr-res
      {:blob blob :pointer (:pointer ptr-res) :dac dac-map})))

(defn issue-subnet-grant
  "Pure BIP-070 Wave 1 subnet capability grant issuer delegating directly to `bitecho.core.grant/issue-grant`."
  ([issuer-signer spec]
   (grant/issue-grant issuer-signer spec))
  ([issuer-signer spec dsa-provider]
   (grant/issue-grant issuer-signer spec dsa-provider)))

(defn verify-dac-pointer
  "Verifies a `\"dac/<agent>\"` `Pointer` + `Blob` against `expected-anchor-pubkey` and `current-epoch`."
  ([pointer blob expected-anchor-pubkey current-epoch]
   (verify-dac-pointer pointer blob expected-anchor-pubkey current-epoch nil))
  ([pointer blob expected-anchor-pubkey current-epoch revoked-dac-ids]
   (let [norm-anchor (schema/normalize-hex expected-anchor-pubkey)
         put-res (data/put-blob (data/init-blob-store) blob)
         ctx {:subnet (:pointer/subnet pointer)
              :blobs (:store put-res)
              :current-epoch current-epoch
              :revocation-ids revoked-dac-ids
              :path-acl [{:pattern "dac/*" :principal {:type :pubkey :pubkey norm-anchor}}]}]
     (cond
       (not (:ok? put-res))
       {:ok? false :error :blob-cid-mismatch}

       (not= (:blob/cid blob) (:pointer/target pointer))
       {:ok? false :error :pointer-target-mismatch}

       :else
       (let [v-ptr (data/verify-pointer pointer ctx)]
         (if-not (:ok? v-ptr)
           v-ptr
           (let [dac (:value (fressian/decode-wire-bounded (:blob/bytes blob)))]
             (if (and (map? dac)
                      (integer? current-epoch)
                      (:ok? (data/verify-dac dac {:expected-agent-pubkey (:agent-pubkey dac)
                                                  :trust-anchors #{norm-anchor}
                                                  :current-epoch current-epoch
                                                  :revocation-ids revoked-dac-ids})))
               {:ok? true :valid? true :dac dac :pointer (:pointer v-ptr)}
               {:ok? false :error :invalid-dac}))))))))

(defn sign-home-set-pointer
  "Wraps an agent's Home-Set registration into a Canonical Fressian `Blob` + `:home-set`-proven `Pointer`
   at `\"homeset/<agent-pubkey>\"`."
  [agent-privkey agent-pubkey candidates {:keys [subnet price epoch ice-ufrag ice-pwd] seq-num :seq}]
  (let [norm-agent (schema/normalize-hex agent-pubkey)
        norm-cands (mapv (fn [c]
                           (if (map? c)
                             (update c :node-id rendezvous/normalize-home-node)
                             {:node-id (rendezvous/normalize-home-node c)
                              :price (long (or price 10))}))
                         candidates)
        hs-map (cond-> {:bitecho/type :home-set
                        :callee norm-agent
                        :candidates norm-cands
                        :price (long (or price 10))
                        :epoch (schema/long0 epoch)}
                 ice-ufrag (assoc :ice-ufrag ice-ufrag)
                 ice-pwd (assoc :ice-pwd ice-pwd))
        blob (data/make-blob (fressian/encode-canonical hs-map) "application/fressian")
        sub-id (str (or subnet "global"))
        ptr-res (sign-canonical-pointer agent-privkey
                                        {:pointer/authority norm-agent
                                         :pointer/subnet sub-id
                                         :pointer/path (str "homeset/" norm-agent)
                                         :pointer/seq (long (or seq-num 1))
                                         :pointer/target (:blob/cid blob)
                                         :pointer/proof {:proof/type :home-set
                                                         :candidates norm-cands}})]
    (if-not (:ok? ptr-res)
      ptr-res
      {:blob blob :pointer (:pointer ptr-res) :home-set hs-map})))

(defn verify-home-set-pointer
  "Verifies a `\"homeset/<agent>\"` `Pointer` + `Blob` under `:self-path-owner` ACL."
  [pointer blob]
  (let [put-res (data/put-blob (data/init-blob-store) blob)
        ctx {:subnet (:pointer/subnet pointer)
             :path-acl [{:pattern "homeset/<pubkey>" :principal {:type :self-path-owner}}]}]
    (cond
      (not (:ok? put-res))
      {:ok? false :error :blob-cid-mismatch}

      (not= (:blob/cid blob) (:pointer/target pointer))
      {:ok? false :error :pointer-target-mismatch}

      :else
      (let [v-ptr (data/verify-pointer pointer ctx)]
        (if-not (:ok? v-ptr)
          v-ptr
          (let [hs (:value (fressian/decode-wire-bounded (:blob/bytes blob)))]
            (if (and (map? hs) (= (:callee hs) (:pointer/authority (:pointer v-ptr))))
              {:ok? true :valid? true :home-set hs :pointer (:pointer v-ptr)}
              {:ok? false :error :invalid-home-set})))))))
