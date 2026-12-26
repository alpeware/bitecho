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
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.witness :as witness]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.subnet-broadcast :as subnet-broadcast]
            [bitecho.economy.rollup :as rollup]
            [bitecho.fressian :as fressian]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rendezvous.core :as rendezvous]
            [clojure.set :as set]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)
(def ^:private inc0 (fnil inc 0))

(defn- normalize-hex
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn normalize-principal-or-pubkey
  "Normalizes checksum-verified v1 `echp1...` Principal IDs (failing closed to nil on bad checksum),
   88-char X.509 SPKI-DER Ed25519 hex, and 64-char raw Ed25519 hex."
  [s]
  (when-let [c (principal/canonical-principal-id s {:allow-v0? true})]
    (if (str/starts-with? c "echp1")
      c
      (or (principal/canonical-raw32-hex c) c))))

(defn- normalize-pubkey-hex
  [s]
  (normalize-principal-or-pubkey s))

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
     :effects [{:effect :diagnose :reason :malformed-subnet-policy}]}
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
         :effects [{:effect :diagnose :reason :invalid-gate-mode :subnet sid}]}

        (not (contains? #{:open :allowlist :dac :mtls-cert :min-stake} admission))
        {:ok? false
         :error :invalid-gate-admission
         :effects [{:effect :diagnose :reason :invalid-gate-admission :subnet sid}]}

        (and (= gate-mode :permissioned) (= admission :open))
        {:ok? false
         :error :permissioned-cannot-use-open-admission
         :effects [{:effect :diagnose :reason :permissioned-cannot-use-open-admission :subnet sid}]}

        (not (contains? #{:none :burn-only :full-settlement} econ-mode))
        {:ok? false
         :error :invalid-economy-mode
         :effects [{:effect :diagnose :reason :invalid-economy-mode :subnet sid}]}

        (not (contains? #{:gossip-crdt :streamlet-bft :leader-election} ptr-rep))
        {:ok? false
         :error :invalid-pointer-replication
         :effects [{:effect :diagnose :reason :invalid-pointer-replication :subnet sid}]}

        (not (contains? #{:eager-push :pull-on-demand} blob-rep))
        {:ok? false
         :error :invalid-blob-replication
         :effects [{:effect :diagnose :reason :invalid-blob-replication :subnet sid}]}

        (and (contains? #{:streamlet-bft :leader-election} ptr-rep)
             (not= gate-mode :permissioned))
        {:ok? false
         :error :consensus-requires-permissioned-gate
         :effects [{:effect :diagnose :reason :consensus-requires-permissioned-gate :subnet sid}]}

        (and (= admission :min-stake)
             (not (contains? #{:burn-only :full-settlement} econ-mode)))
        {:ok? false
         :error :min-stake-requires-economy
         :effects [{:effect :diagnose :reason :min-stake-requires-economy :subnet sid}]}

        (and (= econ-mode :full-settlement)
             (nil? parent-id)
             (not (config/root-subnet-id? sid)))
        {:ok? false
         :error :full-settlement-requires-anchor
         :effects [{:effect :diagnose :reason :full-settlement-requires-anchor :subnet sid}]}

        (and (some? gen-cid)
             (not= (normalize-hex gen-cid) (policy-cid policy)))
        {:ok? false
         :error :genesis-policy-cid-mismatch
         :effects [{:effect :diagnose :reason :genesis-policy-cid-mismatch :subnet sid}]}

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
        hb-interval (long (or (:heartbeat-interval-ms opts) 2000))
        hb-timeout (long (or (:heartbeat-timeout-ms opts) 6000))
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
  (let [t (long (or now-ms 0))
        etype (:type event)
        local-term (long (:term le-state 0))
        remote-term (if (= etype :heartbeat) (long (or (:term event) 0)) 0)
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
                  (conj {:effect :leader-elected :leader-id leader :term new-term})
                  (= etype :tick)
                  (conj {:effect :broadcast-heartbeat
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
                                (update-in [:diagnostics :adopted-higher-term-leader] inc0)))
     :effects effects}))

;; =============================================================================
;; 3. Gate Admission & `reduce-subnet` Unified Reducer
;; =============================================================================

(defn- verify-dac-credential
  "Verifies a DAC map against `:gate/trust-anchors` and expected `sender-pubkey`.
   Delegates directly to the single canonical `bitecho.core.data/verify-dac` (BIP-040 Wave A1)."
  ([dac sender-pubkey trust-anchors current-epoch]
   (verify-dac-credential dac sender-pubkey trust-anchors current-epoch nil))
  ([dac sender-pubkey trust-anchors current-epoch revoked-dac-ids]
   (boolean
    (and (integer? current-epoch)
         (:ok? (data/verify-dac dac {:expected-agent-pubkey sender-pubkey
                                     :trust-anchors trust-anchors
                                     :current-epoch current-epoch
                                     :revoked-dac-ids revoked-dac-ids}))))))

(defn- path-acl-signers
  [policy]
  (into #{}
        (comp (map :principal)
              (mapcat (fn [p]
                        (cond
                          (seq (:signers p)) (:signers p)
                          (:pubkey p) [(:pubkey p)]
                          :else nil)))
              (keep normalize-hex))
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
  (let [ttl-ms (long (or (get-in policy [:subnet/storage :self-owner-blob-ttl-ms])
                         default-self-owner-blob-ttl-ms))
        tracked (or (:self-owner-blobs state) {})
        now (long (or now-ms 0))]
    (if (or (empty? tracked) (<= now 0))
      state
      (let [expired-cids (keep (fn [[cid {:keys [added-ms]}]]
                                 (when (and (> now 0)
                                            (>= (- now (long (or added-ms 0))) ttl-ms)
                                            (not (data/blob-pinned? (get-in state [:data :blobs]) cid)))
                                   cid))
                               tracked)]
        (if (empty? expired-cids)
          state
          (reduce (fn [st cid]
                    (let [entry (get-in st [:data :blobs :entries cid])
                          sz (long (or (:size entry) 0))
                          hot? (some? (:bytes entry))]
                      (-> st
                          (update :self-owner-blobs dissoc cid)
                          (update-in [:data :blobs :entries] dissoc cid)
                          (update-in [:data :blobs :unpinned-bytes] #(max 0 (- (long (or % 0)) sz)))
                          (cond-> hot? (update-in [:data :blobs :hot-bytes] #(max 0 (- (long (or % 0)) sz))))
                          (update-in [:diagnostics :self-path-owner-blob-gc-evicted] inc0))))
                  state
                  expired-cids))))))

(defn- principal-match?
  [a b rot-reg]
  (boolean (and a b (or (= a b) (principal/principal-equal? a b rot-reg)))))

(defn- principal-in-set?
  [id id-set rot-reg]
  (boolean (and id (seq id-set)
                (or (contains? id-set id)
                    (some #(principal/principal-equal? id % rot-reg) id-set)))))

(defn- check-self-path-owner-admission
  "Pure helper (BIP-022 Stage C §3.3 + F8 + Wave 45c Finding D): evaluates `:self-path-owner`
   admission for non-allowlisted senders on `:allowlist` subnets, correlating rotated `echp1...`
   principals via `rot-reg` + `principal/principal-equal?`."
  [policy state event sender]
  (let [rot-reg (or (:rotation-registry state) (:rotation-registry event))]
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
          (let [owner (normalize-pubkey-hex (:owner matched))
                ptr-auth (normalize-pubkey-hex (:pointer/authority ptr))
                norm-sender (normalize-pubkey-hex sender)]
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
              max-bytes (long (or (get-in policy [:subnet/storage :max-chunk-bytes])
                                  default-self-owner-max-blob-bytes))
              max-per-sender (long (or (get-in policy [:subnet/storage :max-unreferenced-blobs-per-sender])
                                       default-self-owner-max-unreferenced-per-sender))
              blob-len (if (and (map? blob) (:blob/bytes blob))
                         (fressian/count-bytes (:blob/bytes blob))
                         -1)
              norm-sender (or (normalize-pubkey-hex sender) :self-storage)
              now-ms (long (or (:now-ms event) 0))
              cleaned-st (gc-expired-self-owner-blobs state policy now-ms)
              unpinned-cur (long (or (get-in cleaned-st [:data :blobs :unpinned-bytes]) 0))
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
                               (mapcat (fn [rule] (map normalize-hex (get-in rule [:principal :signers] #{})))
                                       matching-rules))
            eff-anchors (into (set anchors) rule-signers)
            cur-ep (or (:epoch event) (:current-epoch event))
            revoked (:revoked-dac-ids state)]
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
        pointers (get-in instance [:data :pointers] {})
        entries (get-in instance [:data :blobs :entries] {})
        paths (distinct (keep #(get-in % [:principal :signers-path]) acls))]
    (reduce
     (fn [acc spath]
       (let [ptr (or (get pointers [sid spath])
                     (get pointers [(str sid) spath]))
             target (:pointer/target ptr)
             entry (when target (get entries target))
             bs (when entry (or (:blob/bytes entry) (:bytes entry)))
             decoded (when (bytes? bs)
                       (try (fressian/decode-wire bs)
                            (catch #?(:clj Exception :cljs :default) _ nil)))]
         (if (and (map? decoded) (seq (:signers decoded)))
           (assoc acc spath {:signers (set (keep normalize-pubkey-hex (:signers decoded)))
                             :threshold (long (or (:threshold decoded) 2))})
           acc)))
     {}
     paths)))

(defn check-gate-admission
  "Purely evaluates whether `event` satisfies `(:subnet/gate policy)`."
  [policy state event]
  (let [gate (:subnet/gate policy)
        mode (:gate/mode gate)
        admission (:gate/admission gate)
        anchors (set (map normalize-hex (or (:gate/trust-anchors gate) #{})))
        acl-signers (path-acl-signers policy)
        gov (:gate/governance gate)
        cold-pk (normalize-hex (:cold-pubkey gov))
        rot-reg (or (:rotation-registry state) (:rotation-registry event))
        raw-sender (normalize-hex (or (:sender event)
                                      (get-in event [:pointer :pointer/authority])
                                      (:from event)))
        sender (if (and (= :publish-pointer (:type event))
                        raw-sender
                        (data/pointer-inline-mldsa65-binding-valid? (:pointer event) raw-sender rot-reg))
                 (normalize-hex (get-in event [:pointer :pointer/authority]))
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
              min-s (long (or (:gate/min-stake gate) 1))]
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
                                                     (keep normalize-hex (:signers v)))))
                                   (resolve-circle-signers-map state))
              norm-sender (normalize-pubkey-hex sender)]
          (if (and sender (or (principal-in-set? sender anchors rot-reg)
                              (principal-in-set? sender acl-signers rot-reg)
                              (principal-in-set? sender circle-signers rot-reg)
                              (and norm-sender (principal-in-set? norm-sender circle-signers rot-reg))))
            {:admitted? true :member sender}
            (or (check-self-path-owner-admission policy state event sender)
                (check-anchor-dac-admission policy state event sender anchors)
                {:admitted? false :error :not-in-allowlist})))

        :dac
        (if (and sender (or (principal-in-set? sender anchors rot-reg)
                            (verify-dac-credential (:dac event) sender anchors (:epoch event) (:revoked-dac-ids state))))
          {:admitted? true :member sender}
          {:admitted? false :error :invalid-or-missing-dac})

        :mtls-cert
        (let [cert-pub (normalize-hex (or (:mtls-client-pubkey event) sender))]
          (if (and cert-pub (or (principal-in-set? cert-pub anchors rot-reg)
                                (verify-dac-credential (:dac event) cert-pub anchors (:epoch event) (:revoked-dac-ids state))))
            {:admitted? true :member cert-pub}
            {:admitted? false :error :mtls-admission-denied}))

        :min-stake
        (let [stake (long (get-in state [:stakes sender] (or (:stake event) 0)))
              min-s (long (or (:gate/min-stake gate) 1))]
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
             anchors (set (map normalize-hex (get-in policy [:subnet/gate :gate/trust-anchors] #{})))
             ptr-rep (get-in policy [:subnet/replication :replication/pointers])
             all-nodes (or (:all-nodes opts) anchors)
             node-id (or (normalize-hex (:node-id opts)) (:node-id opts))
             le-state (when (= ptr-rep :leader-election)
                        (init-leader-election (assoc opts :node-id node-id :all-nodes all-nodes)))]
         {:ok? true
          :effects []
          :instance {:bitecho.subnet/unified? true
                     :subnet-id sid
                     :policy policy
                     :data (data/init-data-state opts)
                     :admitted-members anchors
                     :leader-election le-state
                     :burned-ech 0
                     :physics-receipt-policy (receipt/init-physics-receipt-policy (or (:physics-receipt-policy opts) {}))
                     :rollup-ledger (or (:rollup-ledger opts) (rollup/init-rollup-ledger))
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
         le (:leader-election instance)
         anchors (set (map normalize-hex (get-in policy [:subnet/gate :gate/trust-anchors] #{})))
         event-admitted (cond-> (set (:admitted-members instance anchors))
                          admitted-member (conj admitted-member))
         dac (or (:dac event) (get-in event [:pointer :pointer/proof :dac]))
         cur-ep (or (:epoch event) (:current-epoch event))
         revoked (:revoked-dac-ids instance)
         rot-reg (or (:rotation-registry instance) (:rotation-registry event))
         circle-signers (resolve-circle-signers-map instance)]
     (cond-> {:subnet (:subnet/id policy)
              :path-acl (or (:subnet/path-acl policy) [])
              :trust-anchors anchors
              :admitted-members event-admitted
              :governance (get-in policy [:subnet/gate :gate/governance])
              :leader-pubkeys anchors
              :current-leader (when le (:leader-id le))
              :min-leader-term (when le (:term le))
              :blobs (get-in instance [:data :blobs])
              :now-ms now-ms}
       (map? rot-reg) (assoc :rotation-registry rot-reg)
       (seq circle-signers)
       (assoc :circle-signers circle-signers)
       (get-in policy [:subnet/gate :gate/acme-thumbprint])
       (assoc :acme-thumbprint (get-in policy [:subnet/gate :gate/acme-thumbprint]))
       (get-in policy [:subnet/gate :gate/allowed-dac-capabilities])
       (assoc :allowed-dac-capabilities (get-in policy [:subnet/gate :gate/allowed-dac-capabilities]))
       (seq (:subnet/hosted-subnets policy))
       (assoc :hosted-subnets (into #{} (map str) (:subnet/hosted-subnets policy)))
       (seq (or (:trusted-mldsa65-pubkeys instance)
                (get-in policy [:subnet/gate :gate/trusted-mldsa65-pubkeys])))
       (assoc :trusted-mldsa65-pubkeys
              (or (:trusted-mldsa65-pubkeys instance)
                  (get-in policy [:subnet/gate :gate/trusted-mldsa65-pubkeys])))
       (boolean (or (:require-pqc-identity? instance)
                    (get-in policy [:subnet/gate :gate/require-pqc-identity?])))
       (assoc :require-pqc-identity? true)
       dac (assoc :dac dac)
       (some? cur-ep) (assoc :current-epoch cur-ep)
       (set? revoked) (assoc :revoked-dac-ids revoked)))))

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
        c-epoch (long (or child-epoch (when (pos? (long (or (:last-child-epoch last-anc) 0))) (:last-child-epoch last-anc)) 1))
        p-epoch (when parent-epoch (long parent-epoch))
        a-seq (long (or anchor-seq (inc (long (or (:last-anchor-seq last-anc) 0)))))
        prev-cid (when-let [p (or prev-anchor-cid (:last-anchor-cid last-anc))]
                   (normalize-hex p))
        state-root-map (cond-> {:bitecho/type :subnet-state-root
                                :type :subnet-state-root
                                :child-subnet child-sid
                                :parent-subnet p-sid
                                :child-epoch c-epoch
                                :anchor-seq a-seq
                                :merkle-root root
                                :prev-anchor-cid prev-cid
                                :timestamp (long (or now-ms 0))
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
            raw-ptr {:pointer/authority (normalize-hex auth-pub)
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
      (let [auth-pub (normalize-hex (or authority-pubkey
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
   (let [target (normalize-hex (:pointer/target pointer))
         blob-cid (when (map? blob) (normalize-hex (or (:blob/cid blob) (:cid blob))))
         blob-bs (when (map? blob) (or (:bytes blob) (:blob/bytes blob)))]
     (cond
       (or (nil? target) (nil? blob-cid) (not (bytes? blob-bs))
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
                     decoded (try (fressian/decode-wire blob-bs) (catch #?(:clj Exception :cljs :default) _ nil))]
                 (if-not (and (map? decoded)
                              (= :subnet-state-root (:bitecho/type decoded))
                              (= child-sid (str (:child-subnet decoded)))
                              (= (str (:pointer/subnet pointer)) (str (:parent-subnet decoded))))
                   {:ok? false :error :invalid-state-root-blob}
                   (let [prev-decoded (when prev-anchor-entry
                                        (cond
                                          (map? (:state-root prev-anchor-entry)) (:state-root prev-anchor-entry)
                                          (integer? (:child-epoch prev-anchor-entry)) prev-anchor-entry
                                          (integer? (get-in prev-anchor-entry [:blob :child-epoch])) (:blob prev-anchor-entry)
                                          :else (let [bs (or (get-in prev-anchor-entry [:blob :bytes])
                                                             (get-in prev-anchor-entry [:blob :blob/bytes])
                                                             (:bytes prev-anchor-entry)
                                                             (:blob/bytes prev-anchor-entry))]
                                                  (when (bytes? bs)
                                                    (try (fressian/decode-wire bs) (catch #?(:clj Exception :cljs :default) _ nil))))))
                         prev-epoch (when (and (map? prev-decoded) (integer? (:child-epoch prev-decoded)))
                                      (long (:child-epoch prev-decoded)))
                         prev-cid (when prev-anchor-entry
                                    (normalize-hex (or (get-in prev-anchor-entry [:blob :blob/cid])
                                                       (get-in prev-anchor-entry [:blob :cid])
                                                       (:blob/cid prev-anchor-entry)
                                                       (:cid prev-anchor-entry)
                                                       (get-in prev-anchor-entry [:pointer :pointer/target])
                                                       (:target prev-anchor-entry))))
                         curr-epoch (long (or (:child-epoch decoded) -1))
                         curr-prev-cid (when-let [p (:prev-anchor-cid decoded)] (normalize-hex p))]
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

(defn reduce-subnet
  "Pure Sans-IO unified Subnet reducer (`Gate -> Economy -> Replication`):
   Accepts an initialized `instance` (or `[policy state]`) and `event`, returning
   `{:state updated-instance :applied? boolean :effects [...]}`."
  [instance event]
  (let [instance (or (:instance instance) instance)
        now-ms (long (or (:now-ms event) 0))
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
                      :leader-heartbeat (assoc event :type :heartbeat :from (or (normalize-hex (:from event)) (:from event)))
                      event)
              le-res (step-leader-election le le-ev now-ms)]
          {:state (assoc instance :leader-election (:state le-res))
           :applied? true
           :effects (:effects le-res)})
        {:state instance :applied? false :effects []})

      ;; Data / Pointer operations go through Gate -> Economy -> Replication
      (let [adm (check-gate-admission policy instance event)]
        (if-not (:admitted? adm)
          (let [err (:error adm)
                rate-limited? (= :self-path-owner-blob-rate-limited err)
                diag {:effect :diagnose
                      :reason (if rate-limited? :self-path-owner-blob-rate-limited :subnet-gate-rejected)
                      :error err
                      :subnet sid}
                st' (cond-> (update-in instance [:diagnostics :gate-rejected] inc0)
                      rate-limited? (update-in [:diagnostics :self-path-owner-blob-rate-limited] inc0))]
            {:state st'
             :applied? false
             :error err
             :effects [diag]})
          (let [econ (:subnet/economy policy)
                econ-mode (:economy/mode econ :none)
                burn-floor (long (:economy/burn-floor econ 0))
                provided-burn (long (or (:burn event) 0))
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
                    diag {:effect :diagnose
                          :reason (if (= :insufficient-burn err) :insufficient-subnet-burn err)
                          :subnet sid
                          :required burn-floor
                          :provided provided-burn}]
                {:state (update-in instance [:diagnostics diag-key] inc0)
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
                            (update-in [:diagnostics :legacy-receipt-shimmed] inc0)

                            (and paid-op? (= :physics-receipt-admitted tel))
                            (update-in [:diagnostics :physics-receipt-admitted] inc0)

                            (and paid-op? (map? (:ledger pay-res)))
                            (assoc :rollup-ledger (:ledger pay-res))

                            (and paid-op? (= :legacy-receipt-shimmed tel) (pos? provided-burn))
                            (update :burned-ech (fnil + 0) provided-burn))]
                (case etype
                  :put-blob
                  (let [res (data/put-data-blob (:data inst1) (:blob event) now-ms)
                        eager? (= :eager-push (get-in policy [:subnet/replication :replication/blobs]))
                        rep-effs (if (and (:ok? res) eager?)
                                   [{:effect :eager-push-blob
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
                                    (witness/admit-witness-pointer
                                     ptr
                                     {:blob (:blob pre-blob-read)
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
                                      :require-pqc-identity? (:require-pqc-identity? inst1)}))]
                    (cond
                      (and requires-target-blob? (not (:hit? pre-blob-read)))
                      (let [diag (cond
                                   is-anchor-path?
                                   {:effect :diagnose :reason :missing-anchor-blob :subnet sid :target target-cid}
                                   is-witness-path?
                                   {:effect :diagnose :reason :forbidden-witness-descriptor-publish :subnet sid :target target-cid}
                                   :else
                                   {:effect :diagnose :reason :missing-target-blob :subnet sid :target target-cid})]
                        {:state (cond-> (assoc-in inst1 [:data :blobs] (:store pre-blob-read))
                                  is-anchor-path? (update-in [:diagnostics :anchor-rejected] inc0)
                                  is-witness-path? (update-in [:diagnostics :forbidden-witness-descriptor-publish] inc0))
                         :applied? false
                         :error (if is-witness-path? :forbidden-witness-descriptor-publish :missing-target-blob)
                         :effects (conj (vec (:effects pre-blob-read)) diag)})

                      (and is-witness-path? (not (:ok? witness-v)))
                      (let [werr (or (:error witness-v) :forbidden-witness-descriptor-publish)]
                        {:state (update-in inst1 [:diagnostics werr] inc0)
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
                                       (let [prev-ptr (get-in inst1 [:data :pointers [sid path]])
                                             prev-target (:pointer/target prev-ptr)
                                             prev-blob (when prev-target (get-in inst1 [:data :blobs :entries prev-target]))
                                             prev-decoded (when (:bytes prev-blob)
                                                            (try (fressian/decode-wire (:bytes prev-blob))
                                                                 (catch #?(:clj Exception :cljs :default) _ nil)))
                                             prev-entry (when (or prev-ptr prev-decoded)
                                                          {:pointer prev-ptr :state-root prev-decoded :target prev-target})]
                                         (verify-subnet-anchor ptr (:blob pre-blob-read) ctx prev-entry)))]
                        (if (and is-anchor-path? (not (:ok? anchor-v)))
                          (let [diag {:effect :diagnose :reason :anchor-rejected :error (:error anchor-v) :subnet sid :pointer ptr}]
                            {:state (update-in inst1 [:diagnostics :anchor-rejected] inc0)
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
                                        rep-eff {:effect :replicate-pointer
                                                 :engine ptr-rep
                                                 :subnet sid
                                                 :pointer valid-ptr}
                                        anc-cfg (get-in policy [:subnet/anchoring])
                                        anc-trigger (or (:trigger anc-cfg) (:anchoring/trigger anc-cfg) (:anchoring/cadence anc-cfg))
                                        creds (or (:anchoring-creds inst2) anc-cfg)
                                        anchor-effs (if (and (= anc-trigger :on-change)
                                                             (or (:authority-privkey creds) (:quorum-signers creds)))
                                                      (let [curr-root (data/compute-merkle-root inst2 sid now-ms)
                                                            prev-root (get-in inst2 [:anchoring-state :last-merkle-root])]
                                                        (if (= curr-root prev-root)
                                                          []
                                                          (let [parent-sid (or (:parent-subnet creds)
                                                                               (:anchoring/parent-subnet anc-cfg)
                                                                               (:subnet/parent-id policy)
                                                                               "global")
                                                                next-epoch (inc (long (or (get-in inst2 [:anchoring-state :last-child-epoch]) 0)))
                                                                anchor (build-subnet-anchor inst2 (merge creds
                                                                                                         {:parent-subnet parent-sid
                                                                                                          :child-epoch next-epoch
                                                                                                          :now-ms now-ms}))]
                                                            [{:effect :anchor-to-parent
                                                              :child-subnet sid
                                                              :parent-subnet parent-sid
                                                              :blob (:blob anchor)
                                                              :pointer (:pointer anchor)
                                                              :state-root (:state-root anchor)}])))
                                                      [])
                                        inst3 (if (seq anchor-effs)
                                                (let [a-eff (first anchor-effs)
                                                      sr (:state-root a-eff)]
                                                  (-> inst2
                                                      (assoc-in [:anchoring-state :last-anchor-seq] (long (:anchor-seq sr)))
                                                      (assoc-in [:anchoring-state :last-child-epoch] (long (:child-epoch sr)))
                                                      (assoc-in [:anchoring-state :last-anchor-cid] (get-in a-eff [:blob :blob/cid]))
                                                      (assoc-in [:anchoring-state :last-merkle-root] (:merkle-root sr))))
                                                inst2)]
                                    {:state inst3
                                     :applied? true
                                     :effects (into (conj (vec (:effects res)) rep-eff) anchor-effs)})
                                  ;; "subnet/policy" cannot be tombstoned and must have its target Blob present & valid BEFORE recording Pointer!
                                  (if (nil? (:pointer/target valid-ptr))
                                    (let [diag {:effect :diagnose :reason :invalid-policy-update :subnet sid}]
                                      {:state (update-in inst1 [:diagnostics :policy-rejected] inc0)
                                       :applied? false
                                       :error :invalid-policy-update
                                       :effects [diag]})
                                    (let [[new-floor floor-effs] (wave-c/apply-policy-update
                                                                  {:policy-seq-floor (:policy-seq-floor inst1)
                                                                   :policy-cid (:policy-cid inst1)}
                                                                  valid-ptr)]
                                      (if (seq floor-effs)
                                        {:state (update-in inst1 [:diagnostics :policy-rejected] inc0)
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
                                            (let [decoded (try (fressian/decode-wire (get-in blob-read [:blob :blob/bytes]))
                                                               (catch #?(:clj Exception :cljs :default) _ nil))
                                                  merged-pol (when (map? decoded)
                                                               (cond-> decoded
                                                                 (:subnet/genesis-policy-cid policy)
                                                                 (dissoc :subnet/genesis-policy-cid)))
                                                  v-pol (validate-subnet-policy merged-pol)]
                                              (if-not (and (:ok? v-pol) (= sid (:subnet/id merged-pol)))
                                                (let [diag {:effect :diagnose :reason :invalid-policy-update :subnet sid}]
                                                  {:state (update-in inst1 [:diagnostics :policy-rejected] inc0)
                                                   :applied? false
                                                   :error :invalid-policy-update
                                                   :effects [diag]})
                                                (let [old-anchors (set (concat (map normalize-hex (get-in policy [:subnet/gate :gate/trust-anchors] #{}))
                                                                               (map normalize-hex (get-in inst2 [:config :subnet/trust-anchors] #{}))))
                                                      new-anchors (set (map normalize-hex (get-in merged-pol [:subnet/gate :gate/trust-anchors] #{})))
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
                                                   :effects [{:effect :policy-updated :subnet sid :seq (:pointer/seq valid-ptr)}]}))))))))))))))))

                  :anchor-subnet
                  (let [anc-cfg (get-in policy [:subnet/anchoring])
                        creds (merge anc-cfg (:anchoring-creds inst1) event)
                        parent-sid (or (:parent-subnet creds)
                                       (:anchoring/parent-subnet anc-cfg)
                                       (:subnet/parent-id policy)
                                       "global")]
                    (if-not (or (:authority-privkey creds) (:quorum-signers creds))
                      (let [diag {:effect :diagnose :reason :missing-anchoring-credentials :subnet sid}]
                        {:state inst1 :applied? false :error :missing-anchoring-credentials :effects [diag]})
                      (let [next-epoch (long (or (:child-epoch event)
                                                 (inc (long (or (get-in inst1 [:anchoring-state :last-child-epoch]) 0)))))
                            anchor (build-subnet-anchor inst1 (merge creds
                                                                     {:parent-subnet parent-sid
                                                                      :child-epoch next-epoch
                                                                      :now-ms now-ms}))
                            sr (:state-root anchor)
                            inst2 (-> inst1
                                      (assoc-in [:anchoring-state :last-anchor-seq] (long (:anchor-seq sr)))
                                      (assoc-in [:anchoring-state :last-child-epoch] (long (:child-epoch sr)))
                                      (assoc-in [:anchoring-state :last-anchor-cid] (:blob/cid (:blob anchor)))
                                      (assoc-in [:anchoring-state :last-merkle-root] (:merkle-root sr)))
                            eff {:effect :anchor-to-parent
                                 :child-subnet sid
                                 :parent-subnet parent-sid
                                 :blob (:blob anchor)
                                 :pointer (:pointer anchor)
                                 :state-root sr}]
                        {:state inst2 :applied? true :anchor anchor :effects [eff]})))

                  :epoch-tick
                  (let [anc-cfg (get-in policy [:subnet/anchoring])
                        cadence (or (:cadence anc-cfg) (:anchoring/cadence anc-cfg) (:trigger anc-cfg))
                        creds (merge anc-cfg (:anchoring-creds inst1))]
                    (if (and (contains? #{:epoch-tick :epoch :on-change} cadence)
                             (or (:authority-privkey creds) (:quorum-signers creds)))
                      (let [interval (if (= cadence :on-change)
                                       1
                                       (long (or (:interval-epochs event) (:interval-epochs anc-cfg) (:anchoring/interval-epochs anc-cfg) 1)))
                            curr-root (data/compute-merkle-root inst1 sid now-ms)
                            prev-root (get-in inst1 [:anchoring-state :last-merkle-root])
                            last-ep (long (or (get-in inst1 [:anchoring-state :last-child-epoch]) 0))
                            next-epoch (long (or (:epoch event) (inc last-ep)))]
                        (if (and (>= (- next-epoch last-ep) interval)
                                 (not= curr-root prev-root))
                          (let [parent-sid (or (:parent-subnet creds)
                                               (:anchoring/parent-subnet anc-cfg)
                                               (:subnet/parent-id policy)
                                               "global")
                                anchor (build-subnet-anchor inst1 (merge creds
                                                                         {:parent-subnet parent-sid
                                                                          :child-epoch next-epoch
                                                                          :now-ms now-ms}))
                                sr (:state-root anchor)
                                inst2 (-> inst1
                                          (assoc-in [:anchoring-state :last-anchor-seq] (long (:anchor-seq sr)))
                                          (assoc-in [:anchoring-state :last-child-epoch] (long (:child-epoch sr)))
                                          (assoc-in [:anchoring-state :last-anchor-cid] (:blob/cid (:blob anchor)))
                                          (assoc-in [:anchoring-state :last-merkle-root] (:merkle-root sr)))
                                eff {:effect :anchor-to-parent
                                     :child-subnet sid
                                     :parent-subnet parent-sid
                                     :blob (:blob anchor)
                                     :pointer (:pointer anchor)
                                     :state-root sr}]
                            {:state inst2 :applied? true :anchor anchor :effects [eff]})
                          {:state inst1 :applied? false :effects []}))
                      {:state inst1 :applied? false :effects []}))

                  (let [diag {:effect :diagnose :reason :unknown-subnet-event :subnet sid :event-type etype}]
                    {:state inst1 :applied? false :error :unknown-subnet-event :effects [diag]}))))))))))

;; =============================================================================
;; 4. Thin Pointer Adapters (Directory, Bootstrap, DAC, Home-Set — UNIFICATION.md §4)
;; =============================================================================

(defn- verify-directory-pop-payload
  "Cryptographically verifies the agent Proof-of-Possession signature (or ML-DSA-65 `:principal-proof`
   under `:context :pointer`) and optional rotation signature (classical `:rotation-signature` or
   PQC `:rotation-principal-proof` under `:context :pointer`) on a directory descriptor/PoP map."
  ([pop-m]
   (verify-directory-pop-payload pop-m nil))
  ([pop-m opts]
   (try
     (let [allow-v0? (not (boolean (:require-pqc-identity? opts)))
           domain (str/lower-case (str/trim (str (or (:domain pop-m) "bitecho.org"))))
           nick (str/lower-case (str/trim (str (:nickname pop-m))))
           raw-pk (:pubkey pop-m)
           v1-pk (when (and (string? raw-pk) (str/starts-with? (str/lower-case (str/trim raw-pk)) "echp1"))
                   (let [r (principal/normalize-id raw-pk {:allow-v0? false})]
                     (when (:ok? r) (:principal-id r))))
           agent-pub (or v1-pk (normalize-hex raw-pk))
           hs (vec (sort (distinct (keep rendezvous/normalize-home-node (:home-set pop-m)))))
           ep (long (or (:epoch pop-m) 0))
           raw-prev (:prev-pubkey pop-m)
           prev-v1 (when (and (string? raw-prev) (str/starts-with? (str/lower-case (str/trim raw-prev)) "echp1"))
                     (let [r (principal/normalize-id raw-prev {:allow-v0? false})]
                       (when (:ok? r) (:principal-id r))))
           prev-pub (or prev-v1 (normalize-hex raw-prev))
           rot-sig (:rotation-signature pop-m)
           rot-pproof (or (:rotation-principal-proof pop-m) (get pop-m "rotation_principal_proof"))
           suites (:crypto-suites pop-m)
           suites-str (when (seq suites)
                        (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
           base-canonical (str "bitecho-directory-pop-v1|" domain "|" nick "|" agent-pub "|"
                               (str/join "," hs) "|" ep "|" (or prev-pub ""))
           canonical-str (if (seq suites-str)
                           (str base-canonical "|" suites-str)
                           base-canonical)
           canon-bytes (fressian/utf8->bytes canonical-str)
           pproof (or (:principal-proof pop-m) (get pop-m "principal_proof"))
           pop-ok? (cond
                     (and (string? agent-pub) (map? pproof))
                     (let [ver (principal/verify-principal-proof
                                agent-pub canon-bytes pproof
                                (pqc/default-mldsa65-provider)
                                {:context :pointer :allow-v0? allow-v0?})]
                       (and (true? (:ok? ver))
                            (or allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))

                     (and allow-v0? (nil? v1-pk) agent-pub (string? (:pop-signature pop-m)))
                     (let [pub-bytes (basalt/hex->bytes agent-pub)
                           sig-bytes (basalt/hex->bytes (:pop-signature pop-m))]
                       (boolean (and pub-bytes sig-bytes
                                     (crypto/verify pub-bytes canon-bytes sig-bytes))))

                     :else false)]
       (if-not pop-ok?
         false
         (if (or raw-prev rot-sig rot-pproof)
           (cond
             (and (string? prev-pub) (map? rot-pproof) (not= prev-pub agent-pub))
             (let [ver (principal/verify-principal-proof
                        prev-pub canon-bytes rot-pproof
                        (pqc/default-mldsa65-provider)
                        {:context :pointer :allow-v0? allow-v0?})]
               (and (true? (:ok? ver))
                    (or allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))

             (and allow-v0? (nil? prev-v1) prev-pub (string? rot-sig) (not= prev-pub agent-pub))
             (let [prev-bytes (basalt/hex->bytes prev-pub)
                   rot-bytes (basalt/hex->bytes rot-sig)]
               (boolean (and prev-bytes rot-bytes
                             (crypto/verify prev-bytes canon-bytes rot-bytes))))

             :else false)
           true)))
     (catch #?(:clj Exception :cljs :default) _ false))))

(defn- normalize-spki-hex
  "Canonicalizes checksum-verified v1 `echp1...` Principal IDs, 64-char raw, or 88-char SPKI DER Ed25519 hex."
  [s]
  (when-let [h (normalize-hex s)]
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
    (let [norm-dir (normalize-spki-hex directory-pubkey)
          domain (str/lower-case (str/trim (or (:domain pop-map) "bitecho.org")))
          nick (str/lower-case (str/trim (str (:nickname pop-map))))
          agent-pub (normalize-hex (:pubkey pop-map))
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
                        :issued-epoch (long (or issued-epoch 0))
                        :expires-epoch exp-ep
                        :pop-signature (:pop-signature pop-map)
                        :directory-pubkey norm-dir}
                 mailbox (assoc :mailbox mailbox)
                 (:principal-proof pop-map) (assoc :principal-proof (:principal-proof pop-map))
                 (seq (:crypto-suites pop-map)) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) (:crypto-suites pop-map))))
                 (:prev-pubkey pop-map) (assoc :prev-pubkey (normalize-hex (:prev-pubkey pop-map)))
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
                         (str/starts-with? (str/lower-case (str/trim trusted-directory-pubkey)) "echp1"))
                    (let [r (principal/normalize-id trusted-directory-pubkey {:allow-v0? false})]
                      (when (:ok? r) (:principal-id r)))
                    :else (normalize-spki-hex trusted-directory-pubkey))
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
           (let [desc (try (fressian/decode-wire (:blob/bytes blob))
                           (catch #?(:clj Exception :cljs :default) _ nil))]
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
  (let [auth-pub (normalize-hex (:authority-pubkey descriptor))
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
  (let [norm-auth (normalize-hex expected-authority-pubkey)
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
          (let [desc (try (fressian/decode-wire (:blob/bytes blob))
                          (catch #?(:clj Exception :cljs :default) _ nil))]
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
  (let [norm-anchor (normalize-hex anchor-pubkey)
        norm-agent (normalize-hex agent-pubkey)
        caps (vec (sort (distinct (map #(str/lower-case (name %)) capabilities))))
        iss-ep (long (or issued-epoch 0))
        exp-ep (long (or expires-epoch 0))
        max-spend (long (or max-spend-per-epoch 0))
        canonical-str (str "bitecho-dac-v1|" norm-anchor "|" norm-agent "|" iss-ep "|" exp-ep "|" max-spend "|" (str/join "," caps))
        dac-sig (basalt/bytes->hex (crypto/sign anchor-privkey (fressian/utf8->bytes canonical-str)))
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

(defn verify-dac-pointer
  "Verifies a `\"dac/<agent>\"` `Pointer` + `Blob` against `expected-anchor-pubkey` and `current-epoch`."
  ([pointer blob expected-anchor-pubkey current-epoch]
   (verify-dac-pointer pointer blob expected-anchor-pubkey current-epoch nil))
  ([pointer blob expected-anchor-pubkey current-epoch revoked-dac-ids]
   (let [norm-anchor (normalize-hex expected-anchor-pubkey)
         put-res (data/put-blob (data/init-blob-store) blob)
         ctx {:subnet (:pointer/subnet pointer)
              :blobs (:store put-res)
              :current-epoch current-epoch
              :revoked-dac-ids revoked-dac-ids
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
           (let [dac (try (fressian/decode-wire (:blob/bytes blob))
                          (catch #?(:clj Exception :cljs :default) _ nil))]
             (if (and (map? dac)
                      (verify-dac-credential dac (:agent-pubkey dac) #{norm-anchor} current-epoch revoked-dac-ids))
               {:ok? true :valid? true :dac dac :pointer (:pointer v-ptr)}
               {:ok? false :error :invalid-dac}))))))))

(defn sign-home-set-pointer
  "Wraps an agent's Home-Set registration into a Canonical Fressian `Blob` + `:home-set`-proven `Pointer`
   at `\"homeset/<agent-pubkey>\"`."
  [agent-privkey agent-pubkey candidates {:keys [subnet price epoch ice-ufrag ice-pwd] seq-num :seq}]
  (let [norm-agent (normalize-hex agent-pubkey)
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
                        :epoch (long (or epoch 0))}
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
          (let [hs (try (fressian/decode-wire (:blob/bytes blob))
                        (catch #?(:clj Exception :cljs :default) _ nil))]
            (if (and (map? hs) (= (:callee hs) (:pointer/authority (:pointer v-ptr))))
              {:ok? true :valid? true :home-set hs :pointer (:pointer v-ptr)}
              {:ok? false :error :invalid-home-set})))))))
