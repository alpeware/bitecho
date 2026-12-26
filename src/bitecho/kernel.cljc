(ns bitecho.kernel
  "BIP-048 Wave 1: Pure Sans-IO `.cljc` kernel stepper, central generation fence,
   canonical diagnostic conservation fold, and `SC-4b` pure persist reducer.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (`SC-1`).
   - Root state split `{:durable ... :ephemeral ...}` (`SC-4a`).
   - `:dropped == (reduce + 0 (vals :causes))` holds after every `step-one` / `step` (`SC-3`)."
  (:require [bitecho.bridge.fx :as bridge-fx]
            [bitecho.bridge.htlc :as bridge-htlc]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.fx :as fx]
            [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.physics.storage :as phys-storage]
            [bitecho.physics.stream :as phys-stream]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def async-completion-ops
  "Async shell completion ops that MUST carry an explicit `:generation` (`SC-3`)."
  #{:crypto/done :crypto/failed :persist/saved :persist/failed :stream/frame-rx})

(defn init-kernel-state
  "Returns a clean `{:durable ... :ephemeral ... :diagnostics ...}` kernel root state."
  ([]
   (init-kernel-state {}))
  ([durable-init]
   {:durable (if (map? durable-init) durable-init {})
    :ephemeral {:kernel/generations {}
                :pending-sends []
                :crypto-results {}}
    :diagnostics {:dropped 0
                  :causes {}
                  :info {}}}))

(defn fold-diagnostics
  "Folds `:fx/diagnose` effects into `[:diagnostics]` preserving strict conservation:
   `:dropped == (reduce + 0 (vals :causes))`. Info-severity diagnostics (`:severity :info`)
   increment `[:diagnostics :info code]` without incrementing `:dropped`."
  [state effects]
  (let [next-state
        (reduce
         (fn [st fx]
           (if (= :fx/diagnose (:fx/type fx))
             (let [code (or (:code fx) :unknown-diagnostic)]
               (if (= :info (:severity fx))
                 (update-in st [:diagnostics :info code] (fnil inc 0))
                 (-> st
                     (update-in [:diagnostics :dropped] (fnil inc 0))
                     (update-in [:diagnostics :causes code] (fnil inc 0)))))
             st))
         state
         effects)]
    [next-state (vec effects)]))

(defmulti apply-verb
  "Pure transition: `(apply-verb state conformed-event) -> [state' effects]`."
  (fn [_state event] (:op event)))

(defmethod apply-verb :default
  [state event]
  [state [{:fx/type :fx/diagnose
           :code :unknown-protocol-verb
           :op (:op event)}]])

(defmethod apply-verb :node/status
  [state _event]
  [state [{:fx/type :fx/telemetry
           :op :rpc-reply
           :payload {:durable-keys (vec (sort (keys (:durable state))))
                     :diagnostics (:diagnostics state)}}]])

(defn- normalize-physics-effects
  [effects]
  (fx/normalize-effects effects))

(defmethod apply-verb :storage/get
  [state event]
  (let [ps (get-in state [:durable :physics/storage])
        sub (:subnet-uri event)
        path (:path event)
        cid (:cid event)
        ptr (when (and ps sub path) (get-in ps [:pointers [sub path]]))
        cid-matches-ptr? (or (nil? cid) (nil? ptr) (= cid (:cid ptr)))
        lookup-cid (when cid-matches-ptr? (or cid (:cid ptr)))
        blob (when (and ps lookup-cid) (get-in ps [:blobs lookup-cid]))]
    (if (and blob cid-matches-ptr?)
      [state [{:fx/type :fx/telemetry
               :op :rpc-reply
               :payload {:cid (:cid blob)
                         :pointer ptr
                         :size-bytes (:size-bytes blob)}}]]
      [state [{:fx/type :fx/cas
               :op :get-chunk
               :cid (or cid (:cid ptr))
               :subnet-uri sub
               :path path}]])))

(defn seed-subnet-policies
  "Pure helper (`BIP-059 S3-D4`) seeding verified durable subnet policies into `[:durable :subnet-policies]`."
  [state policies-map]
  (if (map? policies-map)
    (update-in state [:durable :subnet-policies] (fnil merge {}) policies-map)
    state))

(defn- privileged-system-path?
  [path]
  (let [p (str path)]
    (boolean
     (or (= p "subnet/policy")
         (= p "web/app/release")
         (str/starts-with? p "dir/")
         (str/starts-with? p "config/")
         (str/starts-with? p "root/")))))

(defmethod apply-verb :storage/put
  [state event]
  (if (and (:subnet-uri event) (:path event) (:bytes event))
    (let [sub (:subnet-uri event)
          path (:path event)
          bs (:bytes event)
          ptr (:pointer event)
          actual-cid (crypto/sha256-hex bs)
          ;; BIP-059 S0 (Axiom M1) + S3-D4: policy, retention, epoch, and PQC enforcement MUST come
          ;; strictly from durable kernel state, NEVER from the untrusted event map.
          policy (get-in state [:durable :subnet-policies sub])
          allow-pin-only? (true? (get-in state [:durable :allow-replication-pin-only?]))
          cur-ep (or (get-in state [:durable :current-epoch])
                     (get-in state [:durable :consensus :finalized-epoch]))
          req-pqc? (get-in state [:durable :require-pqc-identity?])
          fail-put (fn [code extra]
                     [state [(merge {:fx/type :fx/diagnose
                                     :code code
                                     :op :storage/put
                                     :subnet-uri sub
                                     :path path}
                                    extra)]])]
      (cond
        (not (map? ptr))
        (fail-put :storage-put-unsigned {})

        (and (not (map? policy))
             (or (not allow-pin-only?)
                 (privileged-system-path? path)))
        (fail-put :missing-subnet-policy {})

        (or (and (some? (:seq event)) (not (schema/safe-long-int? (:seq event))))
            (and (some? (:leader-term event)) (not (schema/safe-long-int? (:leader-term event))))
            (not (schema/safe-long-int? (:pointer/seq ptr)))
            (and (some? (:pointer/leader-term ptr))
                 (not (schema/safe-long-int? (:pointer/leader-term ptr)))))
        (fail-put :malformed-pointer {})

        (or (not= (:pointer/subnet ptr) sub)
            (not= (:pointer/path ptr) path)
            (not= (:pointer/target ptr) actual-cid)
            (and (some? (:cid event)) (not= (:cid event) actual-cid))
            (and (some? (:seq event)) (not= (long (:seq event)) (long (:pointer/seq ptr))))
            (and (some? (:leader-term event))
                 (not= (long (:leader-term event)) (long (or (:pointer/leader-term ptr) 0))))
            ;; Vector S3 M1: outer event :mode / :prev-cid MUST NOT disagree with signed pointer
            (let [ptr-mode (or (:pointer/mode ptr) :full)
                  ev-mode (:mode event)]
              (or (and (= :delta ptr-mode) (some? ev-mode) (not= :delta ev-mode))
                  (and (not= :delta ptr-mode) (= :delta ev-mode))
                  (and (= :delta ptr-mode) (some? (:prev-cid event))
                       (not= (:prev-cid event) (:pointer/prev-cid ptr))))))
        (fail-put :storage-put-pointer-mismatch {:expected-cid actual-cid
                                                 :pointer-target (:pointer/target ptr)})

        :else
        (let [v-ctx (cond-> (if (map? policy)
                              (assoc policy :subnet sub)
                              {:subnet sub :replication-pin-only? true})
                      (some? cur-ep) (assoc :current-epoch cur-ep)
                      (some? req-pqc?) (assoc :require-pqc-identity? req-pqc?))
              vres (data/verify-pointer ptr v-ctx)]
          (if-not (:ok? vres)
            (fail-put (or (:error vres) :storage-put-invalid-signature)
                      {:verify-error (:error vres)})
            (let [durable-ret (or (:retention-policy policy)
                                  (get-in state [:durable :physics/storage :retention-policy])
                                  :retention/latest)
                  ps (or (get-in state [:durable :physics/storage])
                         (phys-storage/init-storage-state {:retention-policy durable-ret}))
                  ext-pins (get-in state [:durable :external-pinned-cids])
                  signed-ptr (:pointer vres)
                  eff-mode (if (= :delta (:pointer/mode signed-ptr))
                             :delta
                             (or (:mode event) :full))
                  eff-prev-cid (if (= :delta eff-mode)
                                 (:pointer/prev-cid signed-ptr)
                                 (:prev-cid event))
                  res (phys-storage/apply-put
                       ps
                       (cond-> {:subnet sub
                                :path path
                                :cid actual-cid
                                :bytes bs
                                :seq (:pointer/seq signed-ptr)
                                :leader-term (long (or (:pointer/leader-term signed-ptr) 0))
                                :authority (:pointer/authority signed-ptr)
                                :principal-type (:principal-type vres)
                                :mode eff-mode
                                :retention-policy durable-ret}
                         (some? eff-prev-cid) (assoc :prev-cid eff-prev-cid)
                         (:pointer/anchor-cid signed-ptr) (assoc :anchor-cid (:pointer/anchor-cid signed-ptr))
                         (:pointer/chain-depth signed-ptr) (assoc :chain-depth (:pointer/chain-depth signed-ptr))
                         (some? cur-ep) (assoc :current-epoch cur-ep)
                         (seq ext-pins) (assoc :external-pinned-cids ext-pins)))]
              [(assoc-in state [:durable :physics/storage] (:state res))
               (normalize-physics-effects (:effects res))])))))
    ;; Chunk-only fallback validates bounds & SHA-256 == :cid fail-closed (`S3-D4`)
    (let [chk (phys-storage/validate-chunk (:cid event) (:bytes event))]
      (if (:ok? chk)
        [state [{:fx/type :fx/cas
                 :op :put-chunk
                 :cid (:cid chk)
                 :bytes (:bytes event)}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error chk)
                 :op :storage/put
                 :cid (:cid event)}]]))))

(defmethod apply-verb :storage/list
  [state event]
  (let [ps (get-in state [:durable :physics/storage])
        sub (:subnet-uri event)
        prefix (:prefix event)
        ptrs (->> (:pointers ps)
                  (filter (fn [[[s p] _]]
                            (and (or (nil? sub) (= s sub))
                                 (or (nil? prefix) (str/starts-with? (str p) (str prefix))))))
                  (mapv (fn [[[s p] entry]] (assoc entry :subnet s :path p))))]
    [state [{:fx/type :fx/telemetry
             :op :rpc-reply
             :payload {:pointers ptrs
                       :pinned-count (count (:pinned-cids ps))}}]]))

(defmethod apply-verb :stream/open
  [state event]
  (let [ss (or (get-in state [:ephemeral :physics/streams])
               (phys-stream/init-stream-state))
        res (phys-stream/transition-stream
             ss
             {:type :open
              :genesis-cid (:genesis-cid event)
              :stream-id (:stream-id event)
              :transport (:transport event)})]
    [(assoc-in state [:ephemeral :physics/streams] (:state res))
     (normalize-physics-effects (:effects res))]))

(defmethod apply-verb :stream/send
  [state event]
  (let [ss (get-in state [:ephemeral :physics/streams])
        sid (:stream-id event)
        gcid (:genesis-cid event)
        payload (:payload event)]
    (if (and ss sid (contains? (:streams ss) [gcid sid]) (schema/byte-buffer-like? payload))
      (let [res (phys-stream/transition-stream
                 ss
                 {:type :send
                  :genesis-cid gcid
                  :stream-id sid
                  :generation (or (:generation event)
                                  (get-in ss [:streams [gcid sid] :generation]))
                  :plaintext-bytes payload})]
        [(assoc-in state [:ephemeral :physics/streams] (:state res))
         (normalize-physics-effects (:effects res))])
      [state [{:fx/type :fx/stream
               :op :send
               :stream-id sid
               :topic (:topic event)
               :payload payload}]])))

(defmethod apply-verb :stream/close
  [state event]
  (let [ss (or (get-in state [:ephemeral :physics/streams])
               (phys-stream/init-stream-state))
        sid (:stream-id event)
        gcid (:genesis-cid event)
        res (phys-stream/transition-stream
             ss
             {:type :close
              :genesis-cid gcid
              :stream-id sid
              :generation (or (:generation event)
                              (get-in ss [:streams [gcid sid] :generation]))})]
    [(assoc-in state [:ephemeral :physics/streams] (:state res))
     (normalize-physics-effects (:effects res))]))

(defmethod apply-verb :cap/invoke
  [state event]
  [state [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type :cap/invoked
                   :cap-id (:cap-id event)
                   :target (:target event)}}]])

(defmethod apply-verb :persist/save
  [state event]
  (let [payload (:payload event)
        bad-keys (schema/find-forbidden-persist-keys payload)]
    (if (seq bad-keys)
      [state [{:fx/type :fx/diagnose
               :code :secret-persist-rejected
               :forbidden-keys bad-keys}]]
      (let [durable-data (if (contains? payload :durable) (:durable payload) payload)]
        [(assoc state :durable durable-data)
         [{:fx/type :fx/persist
           :op :save-root
           :seq (or (:seq event) 0)
           :durable durable-data}]]))))

(defmethod apply-verb :crypto/done
  [state event]
  [(assoc-in state [:ephemeral :crypto-results (:req-id event)] (:result event))
   [{:fx/type :fx/telemetry
     :op :emit-event
     :event {:type :crypto/done
             :req-id (:req-id event)}}]])

(defmethod apply-verb :crypto/failed
  [state event]
  [state [{:fx/type :fx/diagnose
           :code :crypto-failed
           :req-id (:req-id event)
           :error (:error event)}]])

(defn- bridge-principal-authorized?
  "Enforces authenticated principal binding (`Axiom M1`) whenever `:authenticated-principal`
   is stamped on the event or `[:durable :bridge/config :require-authenticated-principal?]` is true."
  [state event expected-principal]
  (let [cfg (get-in state [:durable :bridge/config])
        require-auth? (boolean (:require-authenticated-principal? cfg))
        auth-pk (:authenticated-principal event)]
    (cond
      (some? auth-pk)
      (or (principal/principal-equal? auth-pk expected-principal)
          (= (some-> auth-pk str/trim str/lower-case)
             (some-> expected-principal str/trim str/lower-case)))
      require-auth? false
      :else true)))

(defmethod apply-verb :bridge/escrow-lock
  [state event]
  (if-not (bridge-principal-authorized? state event (:maker event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op :bridge/escrow-lock}]]
    (let [fx-ledger (or (get-in state [:durable :bridge/fx]) (bridge-fx/init-fx-ledger))
          res (bridge-fx/lock-maker-escrow fx-ledger event)]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/fx] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type :bridge/escrow-locked
                   :maker (:maker event)
                   :asset-id (:asset-id event)
                   :amount (:amount event)}}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod apply-verb :bridge/escrow-unlock
  [state event]
  (if-not (bridge-principal-authorized? state event (:maker event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op :bridge/escrow-unlock}]]
    (let [fx-ledger (or (get-in state [:durable :bridge/fx]) (bridge-fx/init-fx-ledger))
          res (bridge-fx/unlock-maker-escrow fx-ledger event)]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/fx] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type :bridge/escrow-unlocked
                   :maker (:maker event)
                   :asset-id (:asset-id event)
                   :amount (:amount event)}}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod apply-verb :bridge/swap
  [state event]
  (if-not (bridge-principal-authorized? state event (:taker event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op :bridge/swap}]]
    (let [cfg (get-in state [:durable :bridge/config])
          fx-ledger (or (get-in state [:durable :bridge/fx]) (bridge-fx/init-fx-ledger))
          ;; Authoritative state/config fields override event-supplied trust fields (Axiom M1)
          eff-epoch (if (integer? (:current-epoch cfg)) (:current-epoch cfg) (:current-epoch event))
          eff-net (or (:network-uri cfg) (:network-uri event))
          eff-sub (or (:subnet-id cfg) (:subnet-id event))
          eff-policy (or (:split-policy cfg) (:split-policy event))
          eff-op (or (:operator cfg) (:operator event))
          eff-tr (or (:subnet-treasury cfg) (:subnet-treasury event))
          eff-ttl (if (integer? (:max-quote-ttl-epochs cfg))
                    (min (long (:max-quote-ttl-epochs cfg)) bridge-fx/default-max-quote-ttl-epochs)
                    bridge-fx/default-max-quote-ttl-epochs)
          res (bridge-fx/execute-atomic-swap
               fx-ledger
               (:quote event)
               {:taker (:taker event)
                :in-amt (:in-amt event)
                :min-out-amt (or (:min-out-amt event) 1)
                :operator eff-op
                :subnet-treasury eff-tr}
               {:network-uri eff-net
                :subnet-id eff-sub
                :current-epoch eff-epoch
                :generation (or (:generation event) 1)
                :split-policy eff-policy
                :max-quote-ttl-epochs eff-ttl})]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/fx] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type :bridge/swapped
                   :quote-id (:quote-id res)
                   :in-amt (:in-amt res)
                   :out-gross (:out-gross res)
                   :out-net (:out-net res)}}]]
        [state (if (seq (:effects res))
                 (:effects res)
                 [{:fx/type :fx/diagnose
                   :code (:error res)
                   :detail (dissoc res :ok? :error)}])]))))

(defmethod apply-verb :bridge/htlc-lock
  [state event]
  (if-not (bridge-principal-authorized? state event (:sender event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op :bridge/htlc-lock}]]
    (let [cfg (get-in state [:durable :bridge/config])
          eff-epoch (if (integer? (:current-epoch cfg)) (:current-epoch cfg) (:current-epoch event))
          htlc-ledger (or (get-in state [:durable :bridge/htlc]) (bridge-htlc/init-htlc-ledger))
          res (bridge-htlc/lock-htlc htlc-ledger (assoc event :current-epoch eff-epoch))]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/htlc] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type :bridge/htlc-locked
                   :htlc-id (:htlc-id event)
                   :amount (:amount event)}}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod apply-verb :bridge/htlc-claim
  [state event]
  (if-not (bridge-principal-authorized? state event (:caller event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op :bridge/htlc-claim}]]
    (let [cfg (get-in state [:durable :bridge/config])
          eff-epoch (if (integer? (:current-epoch cfg)) (:current-epoch cfg) (:current-epoch event))
          htlc-ledger (or (get-in state [:durable :bridge/htlc]) (bridge-htlc/init-htlc-ledger))
          res (bridge-htlc/claim-htlc htlc-ledger (assoc event :current-epoch eff-epoch))]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/htlc] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type :bridge/htlc-claimed
                   :htlc-id (:htlc-id res)
                   :amount (:amount res)}}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod apply-verb :bridge/htlc-refund
  [state event]
  (let [cfg (get-in state [:durable :bridge/config])
        eff-epoch (if (integer? (:current-epoch cfg)) (:current-epoch cfg) (:current-epoch event))
        htlc-ledger (or (get-in state [:durable :bridge/htlc]) (bridge-htlc/init-htlc-ledger))
        res (bridge-htlc/refund-htlc htlc-ledger (assoc event :current-epoch eff-epoch))]
    (if (:ok? res)
      [(assoc-in state [:durable :bridge/htlc] (:ledger res))
       [{:fx/type :fx/telemetry
         :op :emit-event
         :event {:type :bridge/htlc-refunded
                 :htlc-id (:htlc-id res)
                 :amount (:amount res)}}]]
      [state [{:fx/type :fx/diagnose
               :code (:error res)
               :detail (dissoc res :ok? :error)}]])))

(defmethod apply-verb :hub.storage/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-storage-untrusted-ingress
             :op :hub.storage/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-storage/mount-storage-hub state event)))

(defmethod apply-verb :hub.economy/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-economy-untrusted-ingress
             :op :hub.economy/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-econ/mount-economy-hub state event)))

(defmethod apply-verb :hub.msg/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-msg-untrusted-ingress
             :op :hub.msg/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-msg/mount-messaging-hub state event)))

(defmethod apply-verb :hub.sync/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-sync-untrusted-ingress
             :op :hub.sync/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-sync/mount-sync-hub state event)))

(defmethod apply-verb :hub.identity/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-identity-untrusted-ingress
             :op :hub.identity/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-identity/mount-identity-hub state event)))

(defmethod apply-verb :hub.airgap/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-airgap-untrusted-ingress
             :op :hub.airgap/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-airgap/mount-airgap-hub state event)))

(defmethod apply-verb :hub.session/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-session-untrusted-ingress
             :op :hub.session/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-session/mount-session-hub state event)))

(defmethod apply-verb :hub.ops/exec
  [state event]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :hub-ops-untrusted-ingress
             :op :hub.ops/exec
             :action (:action event)
             :ingress (:ingress event)}]]
    (hub-ops/mount-ops-hub state event)))

(defmethod apply-verb :hub.storage/seed-policies
  [state event]
  (if (not= :boot (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code :unauthorized-policy-seed
             :op :hub.storage/seed-policies
             :ingress (:ingress event)}]]
    (let [from-src (when (map? (:source-state event))
                     (hub-storage/seed-kernel-policies-from-state (:source-state event)))
          merged (merge (or from-src {}) (when (map? (:policies event)) (:policies event)))]
      (if (seq merged)
        [(seed-subnet-policies state merged)
         [{:fx/type :fx/emit
           :channel :reply
           :op :response
           :payload {:ok? true :seeded-subnets (vec (sort (keys merged)))}}]]
        [state [{:fx/type :fx/diagnose
                 :code :empty-subnet-policies-seed
                 :op :hub.storage/seed-policies}]]))))

(def ^:private light-command-hub-routes
  "BIP-059-S6-5a / S6-5d / S6-7 (Wave 8C): Direct hub routes owned natively by `bitecho.kernel`
   without calling `:dispatch-fn` or introducing any cycle back to light-node core."
  {"storage-put"           [:storage :hub.storage/exec-storage-put]
   "storage-get"           [:storage :hub.storage/exec-storage-get]
   "storage-list"          [:storage :hub.storage/exec-storage-list]
   "artifact-put"          [:storage :hub.storage/exec-artifact-put]
   "artifact-get"          [:storage :hub.storage/exec-artifact-get]
   "artifact-list"         [:storage :hub.storage/exec-artifact-list]
   "artifact-revoke"       [:storage :hub.storage/exec-artifact-revoke]
   "capability-publish"    [:storage :hub.storage/exec-capability-publish]
   "capability-resolve"    [:storage :hub.storage/exec-capability-resolve]
   "capability-list"       [:storage :hub.storage/exec-capability-list]
   "p2p-channel-state"     [:messaging :hub.msg/exec-p2p-channel-state]
   "p2p_channel_state"     [:messaging :hub.msg/exec-p2p-channel-state]
   "broadcast"             [:messaging :hub.msg/exec-broadcast]
   "bip-submit"            [:sync :hub.sync/exec-bip-submit]
   "bip-consent"           [:sync :hub.sync/exec-bip-consent]
   "bip-object"            [:sync :hub.sync/exec-bip-object]
   "bip-status"            [:sync :hub.sync/exec-bip-status]
   "bounties"              [:sync :hub.sync/exec-bounties]
   "bounty-list"           [:sync :hub.sync/exec-bounties]
   ;; Economy hub (BIP-059-S6-5b -> S6-5d direct routing)
   "transfer"              [:economy :hub.economy/exec-transfer]
   "settle-intent"         [:economy :hub.economy/exec-settle-intent]
   "lock-intent"           [:economy :hub.economy/exec-lock-intent]
   "release-intent"        [:economy :hub.economy/exec-release-intent]
   "refund-intent"         [:economy :hub.economy/exec-refund-intent]
   "escrows"               [:economy :hub.economy/exec-escrows]
   "submit-vouchers"       [:economy :hub.economy/exec-submit-vouchers]
   "vault-status"          [:economy :hub.economy/exec-vault-status]
   "vault-create"          [:economy :hub.economy/exec-vault-create]
   "htlc-lock"             [:economy :hub.economy/exec-htlc-lock]
   "htlc-claim"            [:economy :hub.economy/exec-htlc-claim]
   "htlc-refund"           [:economy :hub.economy/exec-htlc-refund]
   "spend-dac-issue"       [:economy :hub.economy/exec-spend-dac-issue]
   "spend-dac-list"        [:economy :hub.economy/exec-spend-dac-list]
   "spend-dac-spend"       [:economy :hub.economy/exec-spend-dac-spend]
   "spend-dac-revoke"      [:economy :hub.economy/exec-spend-dac-revoke]
   "dac-attach"            [:economy :hub.economy/exec-dac-attach]
   "dac-revoke"            [:economy :hub.economy/exec-dac-revoke]
   ;; Identity hub (BIP-059-S6-5c -> S6-5d direct routing)
   "identity"              [:identity :hub.identity/exec-identity]
   "petname-set"           [:identity :hub.identity/exec-petname-set]
   "petname-list"          [:identity :hub.identity/exec-petname-list]
   "petname-remove"        [:identity :hub.identity/exec-petname-remove]
   "petname-resolve"       [:identity :hub.identity/exec-petname-resolve]
   "directory-verify"      [:identity :hub.identity/exec-directory-verify]
   "directory-register"    [:identity :hub.identity/exec-directory-register]
   "directory-lookup"      [:identity :hub.identity/exec-directory-lookup]
   "subscribe-subnets"     [:identity :hub.identity/exec-subscribe-subnets]
   "unsubscribe-subnets"   [:identity :hub.identity/exec-unsubscribe-subnets]
   "rolodex-put"           [:identity :hub.identity/exec-rolodex-put]
   "rolodex-status"        [:identity :hub.identity/exec-rolodex-status]
   "rolodex-restore"       [:identity :hub.identity/exec-rolodex-restore]
   "backup-status"         [:identity :hub.identity/exec-backup-status]
   "export-state"          [:identity :hub.identity/exec-export-state]
   "import-state"          [:identity :hub.identity/exec-import-state]
   ;; Ops hub (BIP-059-S6-5d direct routing)
   "status"                [:ops :hub.ops/exec-status]
   "wait"                  [:ops :hub.ops/exec-wait]
   "protocols"             [:ops :hub.ops/exec-protocols]
   "puzzle-hash"           [:ops :hub.ops/exec-puzzle-hash]
   "puzzle-eval"           [:ops :hub.ops/exec-puzzle-eval]
   "datalog-query"         [:ops :hub.ops/exec-datalog-query]
   "telemetry-reconstruct" [:ops :hub.ops/exec-telemetry-reconstruct]
   "vcs"                   [:ops :hub.ops/exec-vcs]
   "rpc"                   [:ops :hub.ops/exec-peer-rpc-send]
   "repl"                  [:ops :hub.ops/exec-peer-rpc-send]
   "rpc-responses"         [:ops :hub.ops/exec-peer-rpc-responses]
   "rpc-policy"            [:ops :hub.ops/exec-peer-rpc-policy]
   "rpc-respond"           [:ops :hub.ops/exec-peer-rpc-respond]
   "statusz"               [:ops :hub.ops/exec-statusz]
   ;; Session hub (BIP-059-S6-7 / Wave 8C direct routing)
   "register-home-set"     [:session :hub.session/exec-register-home-set]
   "offer"                 [:session :hub.session/exec-offer]
   "accept"                [:session :hub.session/exec-accept]
   "p2p-offer"             [:session :hub.session/exec-p2p-offer]
   "p2p-answer"            [:session :hub.session/exec-p2p-answer]
   "rendezvous-policy"     [:session :hub.session/exec-rendezvous-policy]
   "rendezvous-offer"      [:session :hub.session/exec-rendezvous-offer]
   "rendezvous-accept"     [:session :hub.session/exec-rendezvous-accept]
   "send"                  [:session :hub.session/exec-send]
   "inbox"                 [:session :hub.session/exec-inbox]
   "close"                 [:session :hub.session/exec-close]
   "retransmit-outbox"     [:session :hub.session/exec-retransmit-outbox]
   ;; Airgap & Anchor hub (BIP-059-S6-7 / Wave 8C direct routing)
   "export-poll"           [:airgap :hub.airgap/exec-export-poll]
   "import-poll"           [:airgap :hub.airgap/exec-import-poll]
   "import"                [:airgap :hub.airgap/exec-import]
   "import-envelope"       [:airgap :hub.airgap/exec-import]
   "export-offer"          [:airgap :hub.airgap/exec-export-offer]
   "export-reveal"         [:airgap :hub.airgap/exec-export-reveal]
   "export-p2p-offer"      [:airgap :hub.airgap/exec-export-p2p-offer]
   "export-p2p-answer"     [:airgap :hub.airgap/exec-export-p2p-answer]
   "export-send"           [:airgap :hub.airgap/exec-export-send]
   "ack"                   [:airgap :hub.airgap/exec-ack]
   "export-ack"            [:airgap :hub.airgap/exec-export-ack]
   "anchor-subnet"         [:airgap :hub.airgap/exec-anchor-subnet]
   "epoch-tick"            [:airgap :hub.airgap/exec-epoch-tick]
   "verify-subnet-anchor"  [:airgap :hub.airgap/exec-verify-subnet-anchor]})

(defn- exec-direct-hub-light-command
  [hub-kind action light-st cmd-map privkey-bytes sub-id opts now-ms]
  (let [cmd-with-ts (if (and (integer? now-ms)
                             (map? cmd-map)
                             (nil? (get cmd-map "now_ms"))
                             (nil? (:now-ms cmd-map)))
                      (assoc cmd-map :now-ms (long now-ms))
                      cmd-map)
        eff-opts (cond-> (if (map? opts) opts {})
                   (integer? now-ms) (assoc :now-ms (long now-ms)))
        sub (or sub-id (:subnet-id light-st))]
    (case hub-kind
      :storage
      (case action
        :hub.storage/exec-storage-put (hub-storage/exec-storage-put light-st cmd-with-ts privkey-bytes sub)
        :hub.storage/exec-storage-get (hub-storage/exec-storage-get light-st cmd-with-ts privkey-bytes sub)
        :hub.storage/exec-storage-list (hub-storage/exec-storage-list light-st cmd-with-ts)
        :hub.storage/exec-artifact-put (hub-storage/exec-artifact-put light-st cmd-with-ts privkey-bytes sub)
        :hub.storage/exec-artifact-get (hub-storage/exec-artifact-get light-st cmd-with-ts sub)
        :hub.storage/exec-artifact-list (hub-storage/exec-artifact-list light-st cmd-with-ts)
        :hub.storage/exec-artifact-revoke (hub-storage/exec-artifact-revoke light-st cmd-with-ts privkey-bytes sub)
        :hub.storage/exec-capability-publish (hub-storage/exec-capability-publish light-st cmd-with-ts privkey-bytes sub)
        :hub.storage/exec-capability-resolve (hub-storage/exec-capability-resolve light-st cmd-with-ts privkey-bytes sub)
        :hub.storage/exec-capability-list (hub-storage/exec-capability-list light-st cmd-map))

      :messaging
      (case action
        :hub.msg/exec-p2p-channel-state
        (hub-msg/exec-p2p-channel-state light-st cmd-with-ts privkey-bytes (:retransmit-fn opts))

        :hub.msg/exec-broadcast
        (let [prep (hub-msg/prepare-broadcast light-st cmd-map privkey-bytes opts)]
          (if-not (:ok? prep)
            (dissoc prep :ok?)
            (assoc (dissoc prep :ok?)
                   :response (assoc (:response prep) "ok" true "pending_delivery" true)))))

      :sync
      (case action
        :hub.sync/exec-bip-submit (hub-sync/exec-bip-submit light-st cmd-with-ts privkey-bytes sub)
        :hub.sync/exec-bip-consent (hub-sync/exec-bip-consent light-st cmd-with-ts privkey-bytes sub)
        :hub.sync/exec-bip-object (hub-sync/exec-bip-object light-st cmd-with-ts privkey-bytes sub)
        :hub.sync/exec-bip-status (hub-sync/exec-bip-status light-st cmd-with-ts sub)
        :hub.sync/exec-bounties (hub-sync/exec-bounties light-st cmd-with-ts))

      :economy
      (case action
        :hub.economy/exec-transfer (hub-econ/exec-transfer light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-settle-intent (hub-econ/exec-settle-intent light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-lock-intent (hub-econ/exec-lock-intent light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-release-intent (hub-econ/exec-release-intent light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-refund-intent (hub-econ/exec-refund-intent light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-escrows (hub-econ/exec-escrows light-st cmd-with-ts opts)
        :hub.economy/exec-submit-vouchers (hub-econ/exec-submit-vouchers light-st cmd-with-ts privkey-bytes)
        :hub.economy/exec-vault-status (hub-econ/exec-vault-status light-st cmd-with-ts)
        :hub.economy/exec-vault-create (hub-econ/exec-vault-create light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-htlc-lock (hub-econ/exec-htlc-lock light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-htlc-claim (hub-econ/exec-htlc-claim light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-htlc-refund (hub-econ/exec-htlc-refund light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-spend-dac-issue (hub-econ/exec-spend-dac-issue light-st cmd-with-ts privkey-bytes)
        :hub.economy/exec-spend-dac-list (hub-econ/exec-spend-dac-list light-st cmd-with-ts)
        :hub.economy/exec-spend-dac-spend (hub-econ/exec-spend-dac-spend light-st cmd-with-ts privkey-bytes opts)
        :hub.economy/exec-spend-dac-revoke (hub-econ/exec-spend-dac-revoke light-st cmd-with-ts privkey-bytes)
        :hub.economy/exec-dac-attach (hub-econ/exec-dac-attach light-st cmd-with-ts)
        :hub.economy/exec-dac-revoke (hub-econ/exec-dac-revoke light-st cmd-with-ts))

      :identity
      (case action
        :hub.identity/exec-identity (hub-identity/exec-identity light-st)
        :hub.identity/exec-petname-set (hub-identity/exec-petname-set light-st cmd-with-ts)
        :hub.identity/exec-petname-list (hub-identity/exec-petname-list light-st)
        :hub.identity/exec-petname-remove (hub-identity/exec-petname-remove light-st cmd-with-ts)
        :hub.identity/exec-petname-resolve (hub-identity/exec-petname-resolve light-st cmd-with-ts)
        :hub.identity/exec-directory-verify (hub-identity/exec-directory-verify light-st cmd-with-ts)
        :hub.identity/exec-directory-register (hub-identity/exec-directory-register light-st cmd-with-ts privkey-bytes)
        :hub.identity/exec-directory-lookup (hub-identity/exec-directory-lookup light-st cmd-with-ts)
        :hub.identity/exec-subscribe-subnets (hub-identity/exec-subscribe-subnets light-st cmd-with-ts)
        :hub.identity/exec-unsubscribe-subnets (hub-identity/exec-unsubscribe-subnets light-st cmd-with-ts)
        :hub.identity/exec-rolodex-put (hub-identity/exec-rolodex-put light-st cmd-with-ts)
        :hub.identity/exec-rolodex-status (hub-identity/exec-rolodex-status light-st)
        :hub.identity/exec-rolodex-restore (hub-identity/exec-rolodex-restore light-st cmd-with-ts)
        :hub.identity/exec-backup-status (hub-identity/exec-backup-status light-st)
        :hub.identity/exec-export-state (hub-identity/exec-export-state light-st opts)
        :hub.identity/exec-import-state (hub-identity/exec-import-state light-st cmd-with-ts opts))

      :ops
      (case action
        :hub.ops/exec-status (hub-ops/exec-status light-st now-ms (:runtime-ctx eff-opts))
        :hub.ops/exec-wait (hub-ops/exec-wait light-st cmd-with-ts)
        :hub.ops/exec-protocols (hub-ops/exec-protocols light-st cmd-with-ts)
        :hub.ops/exec-puzzle-hash (hub-ops/exec-puzzle-hash light-st cmd-with-ts)
        :hub.ops/exec-puzzle-eval (hub-ops/exec-puzzle-eval light-st cmd-with-ts)
        :hub.ops/exec-datalog-query (hub-ops/exec-datalog-query light-st cmd-with-ts)
        :hub.ops/exec-telemetry-reconstruct (hub-ops/exec-telemetry-reconstruct light-st cmd-with-ts)
        :hub.ops/exec-vcs (hub-ops/exec-vcs light-st cmd-with-ts privkey-bytes sub)
        :hub.ops/exec-peer-rpc-send (hub-ops/exec-peer-rpc-send light-st cmd-with-ts privkey-bytes eff-opts)
        :hub.ops/exec-peer-rpc-responses (hub-ops/exec-peer-rpc-responses light-st cmd-with-ts)
        :hub.ops/exec-peer-rpc-policy (hub-ops/exec-peer-rpc-policy light-st cmd-with-ts eff-opts)
        :hub.ops/exec-peer-rpc-respond (hub-ops/exec-peer-rpc-respond light-st cmd-with-ts privkey-bytes eff-opts)
        :hub.ops/exec-statusz {:state light-st
                               :response {"ok" true
                                          "cmd" "statusz"
                                          "prepared" true
                                          "http_url" (:http-url (hub-ops/prepare-statusz-query light-st cmd-with-ts {}))}
                               :net-envelopes []
                               :stdout-events []})

      :session
      (case action
        :hub.session/exec-register-home-set
        (hub-session/exec-register-home-set light-st cmd-map privkey-bytes)

        :hub.session/exec-offer
        (let [raw-act (or (get cmd-map "action") (:action cmd-map))
              offer-action (when (some? raw-act)
                             (str/lower-case (str/trim (str raw-act))))]
          (cond
            (or (nil? offer-action) (contains? #{"" "offer" "create"} offer-action))
            (hub-session/exec-offer light-st cmd-map privkey-bytes opts)

            (= "accept" offer-action)
            (hub-session/exec-accept light-st cmd-map privkey-bytes)

            :else
            {:state (hub-common/bump-diag light-st :invalid-offer-action)
             :response {"ok" false
                        "error" "invalid-offer-action"
                        "action" offer-action}
             :net-envelopes []
             :stdout-events []}))

        :hub.session/exec-accept
        (hub-session/exec-accept light-st cmd-map privkey-bytes)

        :hub.session/exec-p2p-offer
        (hub-session/exec-p2p-offer light-st cmd-map privkey-bytes)

        :hub.session/exec-p2p-answer
        (hub-session/exec-p2p-answer light-st cmd-map privkey-bytes)

        :hub.session/exec-rendezvous-policy
        (hub-session/exec-rendezvous-policy light-st cmd-map)

        :hub.session/exec-rendezvous-offer
        (hub-session/exec-rendezvous-offer light-st cmd-map privkey-bytes)

        :hub.session/exec-rendezvous-accept
        (hub-session/exec-rendezvous-accept light-st cmd-map privkey-bytes)

        :hub.session/exec-send
        (hub-session/exec-send light-st cmd-map privkey-bytes)

        :hub.session/exec-inbox
        (hub-session/exec-inbox light-st cmd-map)

        :hub.session/exec-close
        (hub-session/exec-close
         light-st cmd-map privkey-bytes
         (cond-> {}
           (:bump-peer-rpc-generation-fn opts)
           (assoc :bump-peer-rpc-generation-fn (:bump-peer-rpc-generation-fn opts))))

        :hub.session/exec-retransmit-outbox
        (hub-session/exec-retransmit-outbox
         light-st cmd-map privkey-bytes
         (cond-> {}
           (:enqueue-actionable-events-fn opts)
           (assoc :enqueue-actionable-events-fn (:enqueue-actionable-events-fn opts)))))

      :airgap
      (case action
        :hub.airgap/exec-export-poll
        (hub-airgap/exec-export-poll
         light-st cmd-map privkey-bytes
         (cond-> {}
           (:effective-subscribed-subnets opts)
           (assoc :effective-subscribed-subnets (:effective-subscribed-subnets opts))))

        :hub.airgap/exec-import-poll
        (hub-airgap/exec-import-poll
         light-st cmd-map privkey-bytes
         (cond-> {}
           (:handle-wire-payload opts)
           (assoc :handle-wire-payload (:handle-wire-payload opts))))

        :hub.airgap/exec-import
        (hub-airgap/exec-import
         light-st cmd-map privkey-bytes
         (cond-> {}
           (:handle-wire-payload opts)
           (assoc :handle-wire-payload (:handle-wire-payload opts))))

        :hub.airgap/exec-export-offer
        (hub-airgap/exec-export-offer light-st cmd-map privkey-bytes
                                      {:exec-offer hub-session/exec-offer})

        :hub.airgap/exec-export-reveal
        (hub-airgap/exec-export-reveal light-st cmd-map privkey-bytes
                                       {:exec-rendezvous-accept hub-session/exec-rendezvous-accept})

        :hub.airgap/exec-export-p2p-offer
        (hub-airgap/exec-export-p2p-offer light-st cmd-map privkey-bytes
                                          {:exec-p2p-offer hub-session/exec-p2p-offer})

        :hub.airgap/exec-export-p2p-answer
        (hub-airgap/exec-export-p2p-answer light-st cmd-map privkey-bytes
                                           {:exec-p2p-answer hub-session/exec-p2p-answer})

        :hub.airgap/exec-export-send
        (hub-airgap/exec-export-send light-st cmd-map privkey-bytes
                                     {:exec-send hub-session/exec-send})

        :hub.airgap/exec-ack
        (hub-airgap/exec-ack light-st cmd-map privkey-bytes
                             {:resolve-session-id hub-msg/resolve-session-id
                              :build-session-ack-envelope hub-msg/build-session-ack-envelope})

        :hub.airgap/exec-export-ack
        (hub-airgap/exec-export-ack light-st cmd-map privkey-bytes
                                    {:resolve-session-id hub-msg/resolve-session-id
                                     :build-session-ack-envelope hub-msg/build-session-ack-envelope})

        :hub.airgap/exec-anchor-subnet
        (hub-airgap/exec-anchor-subnet
         light-st cmd-map privkey-bytes (or sub "global")
         (cond-> {}
           (:dispatch-multiplexed-command opts)
           (assoc :dispatch-multiplexed-command (:dispatch-multiplexed-command opts))))

        :hub.airgap/exec-epoch-tick
        (hub-airgap/exec-epoch-tick
         light-st cmd-map privkey-bytes (or sub "global")
         (cond-> {}
           (:dispatch-multiplexed-command opts)
           (assoc :dispatch-multiplexed-command (:dispatch-multiplexed-command opts))))

        :hub.airgap/exec-verify-subnet-anchor
        (hub-airgap/exec-verify-subnet-anchor light-st cmd-map (or sub "global"))))))

(defmethod apply-verb :light/command
  [state event]
  (let [cmd-map (or (:cmd-map event) {})
        cmd-name (or (get cmd-map "cmd") (:cmd cmd-map))
        privkey-bytes (:privkey-bytes event)]
    (if (contains? #{:wire :rpc :mcp} (:ingress event))
      [state [{:fx/type :fx/diagnose
               :code :light-command-untrusted-ingress
               :op :light/command
               :cmd cmd-name
               :ingress (:ingress event)}]]
      (let [light-st (or (:light-state event) {})
            sub-id (:subnet-id event)
            opts (:opts event)
            now-ms (:now-ms event)
            dispatch-fn (:dispatch-fn event)
            route (get light-command-hub-routes cmd-name)
            raw-res (cond
                      (some? route)
                      (exec-direct-hub-light-command
                       (first route) (second route) light-st cmd-map privkey-bytes sub-id opts now-ms)

                      (fn? dispatch-fn)
                      (dispatch-fn light-st cmd-map privkey-bytes opts)

                      :else
                      {:state light-st
                       :response {"ok" false
                                  "error" "unknown-command"
                                  "cmd" cmd-name}
                       :net-envelopes []
                       :stdout-events []
                       :effects [{:fx/type :fx/diagnose
                                  :code :unknown-light-command
                                  :cmd cmd-name}]})
            new-light-st (or (:state raw-res) light-st)
            safe-resp (hub-common/strip-secret-keys (:response raw-res) privkey-bytes)
            safe-envs (hub-common/strip-secret-keys (vec (or (:net-envelopes raw-res) [])) privkey-bytes)
            safe-stdout (hub-common/strip-secret-keys (vec (or (:stdout-events raw-res) [])) privkey-bytes)
            safe-raw-fx (hub-common/strip-secret-keys (vec (or (:effects raw-res) [])) privkey-bytes)
            safe-extras (when (map? raw-res)
                          (hub-common/strip-secret-keys
                           (dissoc raw-res :state :response :net-envelopes :stdout-events :effects)
                           privkey-bytes))
            [_ lifted-fx] (fx/lift-result
                           new-light-st
                           {:state new-light-st
                            :net-envelopes safe-envs
                            :stdout-events safe-stdout
                            :effects safe-raw-fx})
            safe-lifted-fx (hub-common/strip-secret-keys (vec lifted-fx) privkey-bytes)
            reply-fx {:fx/type :fx/emit
                      :channel :reply
                      :op :light/command-result
                      :payload (cond-> {:response safe-resp
                                        :net-envelopes safe-envs
                                        :stdout-events safe-stdout
                                        :effects safe-raw-fx}
                                 (seq safe-extras)
                                 (assoc :extra safe-extras))}
            out-fx (into [reply-fx] safe-lifted-fx)]
        [(assoc-in state [:ephemeral :light/last-state] new-light-st)
         out-fx]))))

(defn- strict-ingress?
  "SC-2: `:cli`, `:rpc`, `:mcp`, or missing `:ingress` MUST fail closed on `:excess`.
   Only `:wire` with a positive integer `:schema-version` is open-world."
  [raw-event]
  (let [ing (:ingress raw-event)
        sv (:schema-version raw-event)]
    (not (and (= :wire ing) (integer? sv) (pos? (long sv))))))

(defn step-one
  "Pure single-event transition enforcing central generation fencing (`SC-3`),
   declarative schema conformance (`SC-2`), and diagnostic conservation (`SC-3`).
   Returns `[state' effects]`."
  [state raw-event]
  (let [op (:op raw-event)
        scope [(:genesis-cid raw-event) (:scope raw-event)]
        ev-gen (:generation raw-event)
        cur-gen (long (or (get-in state [:ephemeral :kernel/generations scope]) 0))]
    (cond
      (and (contains? async-completion-ops op) (not (integer? ev-gen)))
      (fold-diagnostics state [{:fx/type :fx/diagnose
                                :code :missing-generation
                                :op op
                                :scope scope}])

      (and (integer? ev-gen) (< (long ev-gen) cur-gen))
      (fold-diagnostics state [{:fx/type :fx/diagnose
                                :code :stale-generation-ignored
                                :scope scope
                                :ev-gen (long ev-gen)
                                :cur-gen cur-gen}])

      :else
      (let [{:keys [ok? unknown-op? value missing invalid excess valid-flags]} (schema/conform raw-event)]
        (cond
          unknown-op?
          (fold-diagnostics state [{:fx/type :fx/diagnose
                                    :code :unknown-protocol-verb
                                    :op op}])

          (not ok?)
          (fold-diagnostics state [{:fx/type :fx/diagnose
                                    :code :invalid-verb-schema
                                    :op op
                                    :missing missing
                                    :invalid invalid}])

          (and (strict-ingress? raw-event) (seq excess))
          (fold-diagnostics state [{:fx/type :fx/diagnose
                                    :code :unknown-cli-flag
                                    :op (:op value)
                                    :flags (vec (sort (keys excess)))
                                    :valid-flags valid-flags}])

          :else
          (let [[state1 fx] (apply-verb state value)
                fx' (cond-> (vec fx)
                      (seq excess)
                      (conj {:fx/type :fx/diagnose
                             :severity :info
                             :code :unknown-wire-keys
                             :op (:op value)
                             :keys (vec (sort (keys excess)))}))]
            (fold-diagnostics state1 fx')))))))

(defn step
  "Batch Sans-IO transition: `(step state events) -> {:state state' :effects effects'}`."
  [state events]
  (let [[state' raw-fx]
        (reduce (fn [[st acc] ev]
                  (let [[st' fx] (step-one st ev)]
                    [st' (into acc fx)]))
                [state []]
                events)]
    {:state state'
     :effects raw-fx}))

;; ---------------------------------------------------------------------------
;; SC-4b Pure Generation-Tagged Persist Reducer
;; ---------------------------------------------------------------------------

(defn init-persist-conn
  "Initializes the single-authority `SC-4b` persist reducer state map."
  [initial-durable]
  (let [d (if (map? initial-durable) initial-durable {})]
    {:gen 1
     :seq 0
     :committed-seq 0
     :durable d
     :committed d
     :in-flight nil
     :queued nil
     :pending-sends []
     :diagnostics {:dropped 0 :causes {} :info {}}}))

(defn- persist-diag
  [pconn code detail]
  (let [fx {:fx/type :fx/diagnose :code code :detail detail}
        pconn' (-> pconn
                   (update-in [:diagnostics :dropped] (fnil inc 0))
                   (update-in [:diagnostics :causes code] (fnil inc 0)))]
    [pconn' [fx]]))

(defn transition-persist
  "Pure `SC-4b` persist reducer `(transition-persist pconn event) -> [pconn' effects]`:
   - `<= 1` persist in flight at any time; concurrent `:persist/request` coalesces into `:queued`.
   - `:persist/saved` matching `(:gen pconn)` and `(:seq (:in-flight pconn))` commits `:durable`,
     releases `:pending-sends` with `<= seq`, and flushes `:queued` if present.
   - `:persist/failed` rolls `:durable` back to `:committed`, drops dependent `:pending-sends`,
     increments `:gen` (fencing late callbacks), and emits a counted `:persist-failed` diagnostic.
   - Stale `:generation < (:gen pconn)` and unmatched `:seq` callbacks fail visibly and are counted."
  [pconn event]
  (let [op (:op event)
        cur-gen (long (:gen pconn))]
    (case op
      :persist/request
      (let [bad-keys (schema/find-forbidden-persist-keys (:durable event))]
        (if (seq bad-keys)
          (persist-diag pconn :secret-persist-rejected {:forbidden-keys bad-keys})
          (let [next-seq (inc (long (:seq pconn)))
                next-durable (:durable event)
                next-sends (cond-> (vec (:pending-sends pconn))
                             (some? (:pending-send event))
                             (conj {:seq next-seq :send (:pending-send event)}))]
            (if (nil? (:in-flight pconn))
              [(assoc pconn
                      :seq next-seq
                      :durable next-durable
                      :in-flight {:seq next-seq :gen cur-gen :durable next-durable}
                      :pending-sends next-sends)
               [{:fx/type :fx/persist
                 :op :save-root
                 :gen cur-gen
                 :seq next-seq
                 :durable next-durable}]]
              [(assoc pconn
                      :seq next-seq
                      :durable next-durable
                      :queued {:seq next-seq :durable next-durable}
                      :pending-sends next-sends)
               []]))))

      :persist/saved
      (let [ev-gen (:generation event)
            ev-seq (:seq event)
            inflight (:in-flight pconn)]
        (cond
          (not (integer? ev-gen))
          (persist-diag pconn :missing-generation {:op op})

          (< (long ev-gen) cur-gen)
          (persist-diag pconn :stale-generation-ignored {:ev-gen (long ev-gen) :cur-gen cur-gen})

          (or (not (integer? ev-seq)) (nil? inflight) (not= (long ev-seq) (long (:seq inflight))))
          (persist-diag pconn :unmatched-persist-seq {:ev-seq ev-seq :expected-seq (:seq inflight)})

          :else
          (let [c-seq (long (:seq inflight))
                released (filterv #(<= (long (:seq %)) c-seq) (:pending-sends pconn))
                remaining (filterv #(> (long (:seq %)) c-seq) (:pending-sends pconn))
                q (:queued pconn)
                base (-> pconn
                         (assoc :committed (:durable inflight)
                                :committed-seq c-seq
                                :in-flight (when q {:seq (:seq q) :gen cur-gen :durable (:durable q)})
                                :queued nil
                                :pending-sends remaining))
                fx (cond-> []
                     (seq released)
                     (conj {:fx/type :fx/release-sends
                            :committed-seq c-seq
                            :sends released})
                     q
                     (conj {:fx/type :fx/persist
                            :op :save-root
                            :gen cur-gen
                            :seq (:seq q)
                            :durable (:durable q)}))]
            [base fx])))

      :persist/failed
      (let [ev-gen (:generation event)
            ev-seq (:seq event)
            inflight (:in-flight pconn)]
        (cond
          (not (integer? ev-gen))
          (persist-diag pconn :missing-generation {:op op})

          (< (long ev-gen) cur-gen)
          (persist-diag pconn :stale-generation-ignored {:ev-gen (long ev-gen) :cur-gen cur-gen})

          (or (not (integer? ev-seq)) (nil? inflight) (not= (long ev-seq) (long (:seq inflight))))
          (persist-diag pconn :unmatched-persist-seq {:ev-seq ev-seq :expected-seq (:seq inflight)})

          :else
          (let [next-gen (inc cur-gen)
                rolled (-> pconn
                           (assoc :gen next-gen
                                  :durable (:committed pconn)
                                  :in-flight nil
                                  :queued nil
                                  :pending-sends []))]
            (persist-diag rolled :persist-failed {:failed-seq ev-seq :error (:error event)}))))

      (persist-diag pconn :unknown-persist-event {:op op}))))
