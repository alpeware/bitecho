(ns bitecho.kernel
  "BIP-048 Wave 1: Pure Sans-IO `.cljc` kernel stepper, central generation fence,
   canonical diagnostic conservation fold, and `SC-4b` pure persist reducer.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand (`SC-1`).
   - Root state split `{:durable ... :ephemeral ...}` (`SC-4a`).
   - `:dropped == (reduce + 0 (vals :causes))` holds after every `step-one` / `step` (`SC-3`)."
  (:require [bitecho.bridge.fx :as bridge-fx]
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
                :conns {}
                :pending-sends []
                :crypto-pending {}
                :crypto-results {}}
    :diagnostics {:dropped 0
                  :causes {}
                  :info {}}}))

(defn kernel-root?
  "Returns true iff `x` is a canonical `{:durable ... :ephemeral ...}` kernel root map."
  [x]
  (boolean (and (map? x) (map? (:durable x)) (map? (:ephemeral x)))))

(defn light-state
  "Projects the light-node durable slice `[:durable :light]` from a kernel root,
   or returns a legacy flat light-state map with any nested `:kernel` stripped."
  [x]
  (cond
    (kernel-root? x) (or (get-in x [:durable :light]) {})
    (map? x) (dissoc x :kernel)
    :else {}))

(defn with-light-state
  "Mounts `light-st` cleanly at `[:durable :light]` of `root` without any nested `:kernel` key."
  [root light-st]
  (let [r0 (if (kernel-root? root) root (init-kernel-state))
        l0 (if (map? light-st) (dissoc light-st :kernel) {})]
    (assoc-in r0 [:durable :light] l0)))

(defn chain-state
  "Projects the validator durable slice `[:durable :chain]` from a kernel root,
   or returns a legacy flat chain-state map unchanged (backward-compatible snapshot load)."
  [x]
  (if (and (kernel-root? x) (contains? (:durable x) :chain))
    (get-in x [:durable :chain])
    x))

(defn with-chain-state
  "Mounts `chain-st` cleanly at `[:durable :chain]` of `root`."
  [root chain-st]
  (let [r0 (if (kernel-root? root) root (init-kernel-state))]
    (assoc-in r0 [:durable :chain] chain-st)))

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
        ptr (when (and ps sub path) (get-in ps [:record-table :records [sub path]]))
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
        ptrs (->> (get-in ps [:record-table :records])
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

(def ^:private supported-crypto-sign-ops
  #{:sign-envelope-v2 :sign-ed25519 :sign-mldsa65})

(defmethod apply-verb :crypto/sign
  [state event]
  (let [req-id (:req-id event)
        crypto-op (:crypto-op event)
        scope (or (:scope event) :crypto)
        cur-gen (long (or (get-in state [:ephemeral :kernel/generations [(:genesis-cid event) scope]]) 0))
        eff-gen (if (integer? (:generation event)) (long (:generation event)) (max 1 cur-gen))]
    (cond
      (contains? #{:wire :rpc :mcp} (:ingress event))
      [state [{:fx/type :fx/diagnose
               :code :crypto-sign-untrusted-ingress
               :op :crypto/sign
               :ingress (:ingress event)}]]

      (not (contains? supported-crypto-sign-ops crypto-op))
      [state [{:fx/type :fx/diagnose
               :code :crypto-unsupported-op
               :req-id req-id
               :crypto-op crypto-op}]]

      (contains? (get-in state [:ephemeral :crypto-pending]) req-id)
      [state [{:fx/type :fx/diagnose
               :code :crypto-duplicate-req-id
               :req-id req-id}]]

      :else
      (let [entry (cond-> {:req-id req-id
                           :generation eff-gen
                           :scope scope
                           :crypto-op crypto-op}
                    (:alg event) (assoc :alg (:alg event))
                    (:envelope event) (assoc :envelope (:envelope event))
                    (:event event) (assoc :event (:event event))
                    (:on-done event) (assoc :on-done (:on-done event)))
            fx-item (cond-> {:fx/type :fx/crypto
                             :op crypto-op
                             :req-id req-id
                             :genesis-cid (:genesis-cid event)
                             :scope scope
                             :generation eff-gen}
                      (:envelope event) (assoc :envelope (:envelope event))
                      (:event event) (assoc :event (:event event))
                      (:payload event) (assoc :payload (:payload event))
                      (:alg event) (assoc :alg (:alg event))
                      (:opts event) (assoc :opts (:opts event)))]
        [(assoc-in state [:ephemeral :crypto-pending req-id] entry)
         [fx-item]]))))

(defmethod apply-verb :crypto/done
  [state event]
  (let [req-id (:req-id event)
        pending (get-in state [:ephemeral :crypto-pending req-id])
        ev-gen (long (:generation event))]
    (cond
      (nil? pending)
      [state [{:fx/type :fx/diagnose
               :code :crypto-unknown-req-id
               :req-id req-id}]]

      (< ev-gen (long (:generation pending 0)))
      [state [{:fx/type :fx/diagnose
               :code :stale-generation-ignored
               :req-id req-id
               :ev-gen ev-gen
               :cur-gen (long (:generation pending 0))}]]

      :else
      (let [res-map (cond-> (if (map? (:result event)) (:result event) {})
                      (:signed-envelope event) (assoc :signed-envelope (:signed-envelope event))
                      (:signature event) (assoc :signature (:signature event)))
            signed-env (:signed-envelope res-map)
            next-st (-> state
                        (update-in [:ephemeral :crypto-pending] dissoc req-id)
                        (assoc-in [:ephemeral :crypto-results req-id] res-map))
            fx (cond-> []
                 (map? signed-env)
                 (conj {:fx/type :fx/send
                        :op :net-envelope
                        :req-id req-id
                        :envelope signed-env})
                 true
                 (conj {:fx/type :fx/telemetry
                        :op :emit-event
                        :event {:type :crypto/done
                                :req-id req-id}}))]
        [next-st fx]))))

(defmethod apply-verb :crypto/failed
  [state event]
  (let [req-id (:req-id event)
        pending (get-in state [:ephemeral :crypto-pending req-id])
        ev-gen (long (:generation event))
        reason (or (:reason event) (:error event) :crypto-sign-failed)]
    (cond
      (nil? pending)
      [state [{:fx/type :fx/diagnose
               :code :crypto-unknown-req-id
               :req-id req-id}]]

      (< ev-gen (long (:generation pending 0)))
      [state [{:fx/type :fx/diagnose
               :code :stale-generation-ignored
               :req-id req-id
               :ev-gen ev-gen
               :cur-gen (long (:generation pending 0))}]]

      :else
      [(update-in state [:ephemeral :crypto-pending] dissoc req-id)
       [(cond-> {:fx/type :fx/diagnose
                 :code :crypto-sign-failed
                 :reason reason
                 :req-id req-id
                 :error reason}
          (some? (:detail event)) (assoc :detail (:detail event)))]])))

(defn bridge-principal-authorized?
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

(defn- apply-bridge-escrow
  [state event op-fn ok-ev-type]
  (if-not (bridge-principal-authorized? state event (:maker event))
    [state [{:fx/type :fx/diagnose
             :code :bridge-unauthorized-principal
             :op (:op event)}]]
    (let [fx-ledger (or (get-in state [:durable :bridge/fx]) (bridge-fx/init-fx-ledger))
          res (op-fn fx-ledger event)]
      (if (:ok? res)
        [(assoc-in state [:durable :bridge/fx] (:ledger res))
         [{:fx/type :fx/telemetry
           :op :emit-event
           :event {:type ok-ev-type
                   :maker (:maker event)
                   :asset-id (:asset-id event)
                   :amount (:amount event)}}]]
        [state [{:fx/type :fx/diagnose
                 :code (:error res)
                 :detail (dissoc res :ok? :error)}]]))))

(defmethod apply-verb :bridge/escrow-lock
  [state event]
  (apply-bridge-escrow state event bridge-fx/lock-maker-escrow :bridge/escrow-locked))

(defmethod apply-verb :bridge/escrow-unlock
  [state event]
  (apply-bridge-escrow state event bridge-fx/unlock-maker-escrow :bridge/escrow-unlocked))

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

(defn- apply-hub-exec
  [state event mount-fn diag-code]
  (if (contains? #{:wire :rpc :mcp} (:ingress event))
    [state [{:fx/type :fx/diagnose
             :code diag-code
             :op (:op event)
             :action (:action event)
             :ingress (:ingress event)}]]
    (mount-fn state event)))

(defmethod apply-verb :hub.storage/exec
  [state event]
  (apply-hub-exec state event hub-storage/mount-storage-hub :hub-storage-untrusted-ingress))

(defmethod apply-verb :hub.economy/exec
  [state event]
  (apply-hub-exec state event hub-econ/mount-economy-hub :hub-economy-untrusted-ingress))

(defmethod apply-verb :hub.msg/exec
  [state event]
  (apply-hub-exec state event hub-msg/mount-messaging-hub :hub-msg-untrusted-ingress))

(defmethod apply-verb :hub.sync/exec
  [state event]
  (apply-hub-exec state event hub-sync/mount-sync-hub :hub-sync-untrusted-ingress))

(defmethod apply-verb :hub.identity/exec
  [state event]
  (apply-hub-exec state event hub-identity/mount-identity-hub :hub-identity-untrusted-ingress))

(defmethod apply-verb :hub.airgap/exec
  [state event]
  (apply-hub-exec state event hub-airgap/mount-airgap-hub :hub-airgap-untrusted-ingress))

(defmethod apply-verb :hub.session/exec
  [state event]
  (apply-hub-exec state event hub-session/mount-session-hub :hub-session-untrusted-ingress))

(defmethod apply-verb :hub.ops/exec
  [state event]
  (apply-hub-exec state event hub-ops/mount-ops-hub :hub-ops-untrusted-ingress))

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
  "BIP-060 Wave 4B: Single-source direct hub routes derived from `schema/cli-verb-catalog`."
  (into {} (keep (fn [[v e]] (when-let [r (:hub-route e)] [v r])) schema/cli-verb-catalog)))

(def ^:const zero-genesis-cid
  "Fallback 64-hex genesis CID when a state map has not yet bound `:genesis-anchor-cid`."
  "0000000000000000000000000000000000000000000000000000000000000000")

(defn chain-fx->command
  "Reconstructs a `state-machine` command map from a normalized `:chain/event` `:fx/*` effect."
  [f]
  (let [ft (:fx/type f)]
    (cond
      (= :fx/send ft) (assoc (dissoc f :fx/type :op) :type (:op f))
      (and (= :fx/emit ft) (= :app-event (:op f))) (assoc (dissoc f :fx/type :op :channel) :type :app-event)
      (and (= :fx/exec ft) (= :submit-transcript (:op f))) (assoc (dissoc f :fx/type :op) :type :submit-transcript)
      (= :fx/diagnose ft) (assoc (dissoc f :fx/type) :type :diagnose :reason (or (:reason f) (:code f)))
      :else f)))

(def ^:private hub-ns->mount
  "Slice P1-A: Direct mapping from hub action namespace to the 8 mounted native `[s fx]` hub reducers."
  {"hub.storage"  [:hub/storage   hub-storage/mount-storage-hub]
   "hub.economy"  [:hub/economy   hub-econ/mount-economy-hub]
   "hub.msg"      [:hub/messaging hub-msg/mount-messaging-hub]
   "hub.sync"     [:hub/sync      hub-sync/mount-sync-hub]
   "hub.identity" [:hub/identity  hub-identity/mount-identity-hub]
   "hub.ops"      [:hub/ops       hub-ops/mount-ops-hub]
   "hub.session"  [:hub/session   hub-session/mount-session-hub]
   "hub.airgap"   [:hub/airgap    hub-airgap/mount-airgap-hub]})

(defn- unwrap-mounted-effect
  [f]
  (let [ft (:fx/type f)]
    (cond
      (and (= :fx/diagnose ft) (= :unknown-effect-kind (:code f)) (map? (:raw f)))
      (:raw f)

      (= :fx/diagnose ft)
      (assoc f :reason (or (:reason f) (:code f)))

      :else f)))

(defn- mounted-fx->raw-res
  [next-st hub-fx]
  (reduce
   (fn [acc f]
     (let [ft (:fx/type f)
           op (:op f)
           ch (:channel f)]
       (cond
         (and (= :fx/emit ft) (= :reply ch)) (assoc acc :response (:payload f))
         (and (= :fx/send ft) (= :net-envelope op)) (update acc :net-envelopes conj (:envelope f))
         (and (= :fx/emit ft) (= :stdout ch) (= :stdout-event op)) (update acc :stdout-events conj (:event f))
         :else (update acc :effects conj (unwrap-mounted-effect f)))))
   {:state next-st :net-envelopes [] :stdout-events [] :effects []}
   hub-fx))

(defn- dispatch-mounted-hub-light-command
  "Routes `:light/command` through the 8 mounted native `[s fx]` hub reducers (Slice P1-A),
   preserving non-lifted extra keys (`:fanout-intent`, `:p2p-dial`, `:p2p-dials`, `:p2p-close-peer`, `:cache-effects`)."
  [action light-st cmd-map privkey-bytes sub-id opts now-ms]
  (let [hub-ns (namespace action)
        cmd-with-ts (if (and (integer? now-ms) (map? cmd-map)
                             (nil? (get cmd-map "now_ms")) (nil? (:now-ms cmd-map)))
                      (assoc cmd-map :now-ms (long now-ms))
                      cmd-map)
        eff-opts (cond-> (if (map? opts) opts {})
                   (integer? now-ms) (assoc :now-ms (long now-ms)))
        sub (or sub-id (:subnet-id light-st))
        run-mounted (fn [eff-action]
                      (let [[slice-k mount-fn] (get hub-ns->mount hub-ns)
                            hub-action (if (#{"hub.economy" "hub.session"} hub-ns) (keyword (name eff-action)) eff-action)
                            hub-opts (if (= "hub.airgap" hub-ns)
                                       (merge {:exec-offer hub-session/exec-offer
                                               :exec-rendezvous-accept hub-session/exec-rendezvous-accept
                                               :exec-p2p-offer hub-session/exec-p2p-offer
                                               :exec-p2p-answer hub-session/exec-p2p-answer
                                               :exec-send hub-session/exec-send
                                               :resolve-session-id hub-msg/resolve-session-id
                                               :build-session-ack-envelope hub-msg/build-session-ack-envelope}
                                              eff-opts)
                                       eff-opts)
                            hub-sub (if (= "hub.airgap" hub-ns) (or sub "global") sub)
                            omit-ts? (or (#{"hub.session" "hub.airgap"} hub-ns)
                                         (= :hub.storage/exec-capability-list eff-action))
                            hub-ev (cond-> {:action hub-action
                                            :cmd (if omit-ts? cmd-map cmd-with-ts)
                                            :privkey-bytes privkey-bytes
                                            :opts hub-opts}
                                     (some? hub-sub) (assoc :subnet-id hub-sub)
                                     (and (not omit-ts?) (integer? now-ms)) (assoc :now-ms (long now-ms)))
                            [mounted-st hub-fx] (mount-fn {:durable {slice-k light-st}} hub-ev)]
                        (mounted-fx->raw-res (get-in mounted-st [:durable slice-k]) hub-fx)))]
    (case action
      :hub.storage/exec-storage-put (hub-storage/exec-storage-put light-st cmd-with-ts privkey-bytes sub)
      :hub.storage/exec-artifact-put (hub-storage/exec-artifact-put light-st cmd-with-ts privkey-bytes sub)
      :hub.msg/exec-p2p-channel-state (hub-msg/exec-p2p-channel-state light-st cmd-with-ts privkey-bytes hub-session/retransmit-unacked-outbox)
      :hub.msg/exec-broadcast
      (let [prep (hub-msg/prepare-broadcast light-st cmd-map privkey-bytes opts)]
        (if-not (:ok? prep)
          (dissoc prep :ok?)
          (assoc (dissoc prep :ok?)
                 :response (assoc (:response prep) "ok" true "pending_delivery" true))))

      :hub.sync/exec-faucet-claim
      (dissoc (hub-sync/prepare-faucet-claim light-st cmd-with-ts) :ok?)

      :hub.ops/exec-statusz
      {:state light-st
       :response {"ok" true "cmd" "statusz" "prepared" true
                  "http_url" (:http-url (hub-ops/prepare-statusz-query light-st cmd-with-ts {}))}
       :net-envelopes [] :stdout-events []}

      :hub.session/exec-offer
      (let [raw-act (or (get cmd-map "action") (:action cmd-map))
            offer-action (when (some? raw-act) (str/lower-case (str/trim (str raw-act))))]
        (cond
          (or (nil? offer-action) (#{"" "offer" "create"} offer-action)) (run-mounted :hub.session/exec-offer)
          (= "accept" offer-action) (run-mounted :hub.session/exec-accept)
          :else {:state (hub-common/bump-diag light-st :invalid-offer-action)
                 :response {"ok" false "error" "invalid-offer-action" "action" offer-action}
                 :net-envelopes [] :stdout-events []}))

      :hub.session/exec-send (hub-session/exec-send light-st cmd-map privkey-bytes)
      :hub.session/exec-p2p-answer (hub-session/exec-p2p-answer light-st cmd-map privkey-bytes)
      :hub.airgap/exec-import-poll (hub-airgap/exec-import-poll light-st cmd-map privkey-bytes (select-keys eff-opts [:handle-wire-payload]))
      :hub.airgap/exec-import (hub-airgap/exec-import light-st cmd-map privkey-bytes (select-keys eff-opts [:handle-wire-payload]))
      (run-mounted action))))

(defmethod apply-verb :light/command
  [state event]
  (let [cmd-map (or (:cmd-map event) {})
        cmd-name (or (get cmd-map "cmd") (:cmd cmd-map))
        privkey-bytes (or (:privkey-bytes event)
                          (when (true? (get-in event [:opts :defer-crypto?])) :defer-crypto))]
    (if (contains? #{:wire :rpc :mcp} (:ingress event))
      [state [{:fx/type :fx/diagnose
               :code :light-command-untrusted-ingress
               :op :light/command
               :cmd cmd-name
               :ingress (:ingress event)}]]
      (let [light-st (or (get-in state [:durable :light]) (:light-state event) {})
            route (get light-command-hub-routes cmd-name)
            eff-opts (let [o (if (map? (:opts event)) (:opts event) {})]
                       (assoc o :runtime-ctx (assoc (if (map? (:runtime-ctx o)) (:runtime-ctx o) {})
                                                    :kernel-diagnostics (:diagnostics state))))
            raw-res (if (some? route)
                      (dispatch-mounted-hub-light-command
                       route light-st cmd-map privkey-bytes
                       (:subnet-id event) eff-opts (:now-ms event))
                      {:state (hub-common/bump-diag light-st :protocol-mismatch)
                       :response {"ok" false "error" "unknown-command" "failure_type" "protocol-mismatch" "cmd" cmd-name}
                       :net-envelopes [] :stdout-events []
                       :effects [{:fx/type :fx/diagnose :type :diagnose :code :protocol-mismatch :reason :protocol-mismatch :cmd cmd-name}]})
            new-light-st (dissoc (or (:state raw-res) light-st) :kernel)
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
                            :net-envelopes (if (true? (get-in event [:opts :defer-crypto?])) [] safe-envs)
                            :stdout-events safe-stdout
                            :effects safe-raw-fx})
            safe-lifted-fx (hub-common/strip-secret-keys (vec lifted-fx) privkey-bytes)
            defer-crypto? (true? (get-in event [:opts :defer-crypto?]))
            eff-gen (long (or (:generation event) 1))
            [state-with-pending deferred-crypto-fx]
            (if-not defer-crypto?
              [state []]
              (reduce-kv
               (fn [[st acc-fx] idx env]
                 (if (and (map? env) (map? (:event env)) (or (map? (:crypto-effect env)) (not= 2 (:v env))))
                   (let [rid (str "crypto-" eff-gen "-" idx "-" (name (or (:type (:event env)) :env)))
                         entry {:req-id rid
                                :generation eff-gen
                                :scope :crypto
                                :crypto-op :sign-envelope-v2
                                :event (:event env)
                                :on-done {:action :send}}
                         cfx {:fx/type :fx/crypto
                              :op :sign-envelope-v2
                              :req-id rid
                              :genesis-cid (:genesis-cid event)
                              :scope :crypto
                              :generation eff-gen
                              :event (:event env)
                              :opts (select-keys eff-opts [:net :network-uri :subnet-id :allow-v0?])}]
                     [(assoc-in st [:ephemeral :crypto-pending rid] entry)
                      (conj acc-fx cfx)])
                   [st acc-fx]))
               [state []]
               safe-envs))
            reply-fx {:fx/type :fx/emit
                      :channel :reply
                      :op :light/command-result
                      :payload (cond-> {:response safe-resp
                                        :net-envelopes safe-envs
                                        :stdout-events safe-stdout
                                        :effects safe-raw-fx}
                                 (seq safe-extras)
                                 (assoc :extra safe-extras))}]
        [(assoc-in state-with-pending [:durable :light] new-light-st)
         (into [reply-fx] (concat safe-lifted-fx deferred-crypto-fx))]))))

;; ---------------------------------------------------------------------------
;; BIP-061 Wave 1: Unified Single-Authority `:conn/*` Kernel Verbs
;; ---------------------------------------------------------------------------

(defn- init-conn-entry
  []
  {:phase :idle
   :generation 0
   :transport nil
   :target nil
   :last-error nil
   :shutdown? false
   :ignored-stale 0
   :dial-failures 0
   :close-count 0
   :dropped 0})

(defn- conn-stale-or-missing-gen
  [state peer-id entry event]
  (let [cur-gen (long (:generation entry 0))
        ev-gen (:generation event)
        op (:op event)]
    (cond
      (not (integer? ev-gen))
      [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped (fnil inc 0)))
       [{:fx/type :fx/diagnose
         :code :conn-missing-generation
         :op op
         :peer-id peer-id
         :cur-gen cur-gen}]]

      (or (zero? cur-gen) (not= (long ev-gen) cur-gen))
      [(assoc-in state [:ephemeral :conns peer-id]
                 (-> entry
                     (update :ignored-stale (fnil inc 0))
                     (update :dropped (fnil inc 0))))
       [{:fx/type :fx/diagnose
         :code :conn-stale-generation-ignored
         :op op
         :peer-id peer-id
         :ev-gen (long ev-gen)
         :cur-gen cur-gen}]]

      :else nil)))

(defn- apply-conn-dial
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))
        cur-gen (long (:generation entry 0))]
    (if (:shutdown? entry)
      [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped (fnil inc 0)))
       [{:fx/type :fx/diagnose
         :code :conn-dial-after-shutdown
         :op (:op event)
         :peer-id peer-id
         :cur-gen cur-gen}]]
      (let [next-gen (max (inc cur-gen) (long (or (:generation event) 0)))
            transport (or (:transport event) (:transport entry))
            target (or (:target event) (:target entry))
            next-entry (assoc entry
                              :phase :dialing
                              :generation next-gen
                              :transport transport
                              :target target
                              :last-error nil)
            fx (cond-> []
                 (#{:dialing :open} (:phase entry))
                 (conj {:fx/type :fx/stream
                        :op :close
                        :stream-id peer-id
                        :generation cur-gen
                        :reason :superseded})
                 true
                 (conj {:fx/type :fx/stream
                        :op :open
                        :stream-id peer-id
                        :generation next-gen
                        :transport transport
                        :target target}))]
        [(assoc-in state [:ephemeral :conns peer-id] next-entry) fx]))))

(defmethod apply-verb :conn/dial
  [state event]
  (apply-conn-dial state event))

(defmethod apply-verb :conn/reconnect
  [state event]
  (apply-conn-dial state event))

(defmethod apply-verb :conn/open
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))]
    (or (conn-stale-or-missing-gen state peer-id entry event)
        (if (= :dialing (:phase entry))
          (let [next-entry (assoc entry
                                  :phase :open
                                  :transport (or (:transport event) (:transport entry))
                                  :target (or (:target event) (:target entry))
                                  :last-error nil)]
            [(assoc-in state [:ephemeral :conns peer-id] next-entry)
             [{:fx/type :fx/telemetry
               :op :emit-event
               :event {:type :conn/opened
                       :peer-id peer-id
                       :generation (:generation entry)}}]])
          [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped (fnil inc 0)))
           [{:fx/type :fx/diagnose
             :code :conn-open-unexpected-phase
             :peer-id peer-id
             :phase (:phase entry)
             :generation (:generation entry)}]]))))

(defmethod apply-verb :conn/fail
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))]
    (or (conn-stale-or-missing-gen state peer-id entry event)
        (if (and (not (:shutdown? entry)) (#{:dialing :open} (:phase entry)))
          (let [err (or (:error event) (:code event) :dial-failed)
                next-entry (-> entry
                               (assoc :phase :degraded :last-error err)
                               (update :dial-failures (fnil inc 0)))]
            [(assoc-in state [:ephemeral :conns peer-id] next-entry)
             [{:fx/type :fx/diagnose
               :code (or (:code event) :conn-dial-failed)
               :peer-id peer-id
               :generation (:generation entry)
               :error err}]])
          [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped (fnil inc 0)))
           [{:fx/type :fx/diagnose
             :code :conn-fail-unexpected-phase
             :peer-id peer-id
             :phase (:phase entry)
             :generation (:generation entry)}]]))))

(defmethod apply-verb :conn/close
  [state event]
  (let [peer-id (:peer-id event)
        entry (merge (init-conn-entry) (get-in state [:ephemeral :conns peer-id]))]
    (or (conn-stale-or-missing-gen state peer-id entry event)
        (if (= :idle (:phase entry))
          [(assoc-in state [:ephemeral :conns peer-id] (update entry :dropped (fnil inc 0)))
           [{:fx/type :fx/diagnose
             :code :conn-close-while-idle
             :peer-id peer-id
             :generation (:generation entry)}]]
          (let [next-entry (-> entry
                               (assoc :phase :closed)
                               (update :close-count (fnil inc 0)))]
            [(assoc-in state [:ephemeral :conns peer-id] next-entry)
             [{:fx/type :fx/stream
               :op :close
               :stream-id peer-id
               :generation (:generation entry)
               :reason (or (:reason event) :closed)}]])))))

(defmethod apply-verb :conn/shutdown
  [state event]
  (let [target-peers (if-let [pid (:peer-id event)]
                       [pid]
                       (vec (sort (keys (get-in state [:ephemeral :conns])))))
        reason (or (:reason event) :shutdown)]
    (reduce
     (fn [[st fx] pid]
       (let [entry (merge (init-conn-entry) (get-in st [:ephemeral :conns pid]))
             cur-gen (long (:generation entry 0))
             next-gen (inc cur-gen)
             next-entry (-> entry
                            (assoc :phase :closed :generation next-gen :shutdown? true)
                            (update :close-count (fnil inc 0)))
             fx' (if (#{:dialing :open} (:phase entry))
                   (conj fx {:fx/type :fx/stream
                             :op :close
                             :stream-id pid
                             :generation cur-gen
                             :reason reason})
                   fx)]
         [(assoc-in st [:ephemeral :conns pid] next-entry) fx']))
     [state []]
     target-peers)))

(defn- strict-ingress?
  "SC-2: `:cli`, `:rpc`, `:mcp`, or missing `:ingress` MUST fail closed on `:excess`.
   Only `:wire` with a positive integer `:schema-version` is open-world."
  [raw-event]
  (let [ing (:ingress raw-event)
        sv (:schema-version raw-event)]
    (not (and (= :wire ing) (integer? sv) (pos? (long sv))))))

(defn contains-fn?
  "Pure recursive predicate returning true iff `x` is or contains any `fn?` value
   inside nested maps, vectors, sets, or lists (CLJS `sorted-map`-safe)."
  [x]
  (cond
    (fn? x) true
    (map? x) (boolean (some (fn [[k v]] (or (contains-fn? k) (contains-fn? v))) x))
    (or (vector? x) (set? x) (sequential? x)) (boolean (some contains-fn? x))
    :else false))

(def secret-event-key-names
  "Closed set of secret key names forbidden anywhere inside non-legacy `kernel/step-one` events (BIP-061 Wave 2B)."
  (into hub-common/secret-key-names
        #{:seed-bytes :seed_bytes "seed-bytes" "seed_bytes"
          :mldsa65-signer :mldsa65_signer "mldsa65-signer" "mldsa65_signer"
          :signer-sk :signer_sk "signer-sk" "signer_sk"
          :mldsa65-sk :mldsa65_sk "mldsa65-sk" "mldsa65_sk"
          :cold-privkey :cold_privkey "cold-privkey" "cold_privkey"}))

(def ^:private legacy-sync-privkey-ops
  "Wave 3 migration target ops still permitted to carry `:privkey-bytes` synchronously."
  #{:hub.storage/exec :hub.economy/exec :hub.msg/exec :hub.sync/exec
    :hub.identity/exec :hub.ops/exec :hub.airgap/exec :hub.session/exec})

(defn contains-secret-key?
  "Pure recursive predicate returning true iff `x` contains any key in `secret-event-key-names`
   inside nested maps, vectors, sets, or lists (CLJS `sorted-map`-safe)."
  [x]
  (cond
    (map? x)
    (boolean (some (fn [[k v]]
                     (or (contains? secret-event-key-names k)
                         (contains-secret-key? k)
                         (contains-secret-key? v)))
                   x))

    (or (vector? x) (set? x) (sequential? x))
    (boolean (some contains-secret-key? x))

    :else false))

(defn- reject-secret-keys-for-event?
  [raw-event op]
  (and (not (contains? legacy-sync-privkey-ops op))
       (or (not= :light/command op)
           (true? (get-in raw-event [:opts :defer-crypto?])))
       (contains-secret-key? raw-event)))

(defn step-one
  "Pure single-event transition enforcing pure-data event hygiene (0 `fn?`, 0 secret keys on
   non-legacy / deferred-crypto events), central generation fencing (`SC-3`), declarative
   schema conformance (`SC-2`), and diagnostic conservation (`SC-3`). Returns `[state' effects]`."
  [state raw-event]
  (let [op (when (map? raw-event) (:op raw-event))]
    (cond
      (contains-fn? raw-event)
      (fold-diagnostics state [{:fx/type :fx/diagnose
                                :code :impure-event-fn-rejected
                                :op op}])

      (reject-secret-keys-for-event? raw-event op)
      (fold-diagnostics state [{:fx/type :fx/diagnose
                                :code :secret-event-rejected
                                :op op}])

      :else
      (let [scope [(:genesis-cid raw-event) (:scope raw-event)]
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
                    untrusted? (boolean (some #(and (= :fx/diagnose (:fx/type %))
                                                    (keyword? (:code %))
                                                    (str/ends-with? (name (:code %)) "-untrusted-ingress"))
                                              fx))
                    state2 (if (and (not untrusted?) (integer? ev-gen) (> (long ev-gen) cur-gen))
                             (assoc-in state1 [:ephemeral :kernel/generations scope] (long ev-gen))
                             state1)
                    fx' (cond-> (vec fx)
                          (seq excess)
                          (conj {:fx/type :fx/diagnose
                                 :severity :info
                                 :code :unknown-wire-keys
                                 :op (:op value)
                                 :keys (vec (sort (keys excess)))}))]
                (fold-diagnostics state2 fx')))))))))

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

(defn resolve-kernel-root
  "Reuses persistent `raw-k` if valid, else initializes `{:genesis-cid gcid}`, and computes
   `[k0 gcid eff-scope eff-gen]`. Never auto-increments `cur-gen` on ANY scope when `gen-opt` is `nil`."
  [raw-k raw-gcid scope gen-opt]
  (let [gcid (if (and (string? raw-gcid) (= 64 (count raw-gcid))) raw-gcid zero-genesis-cid)
        k0 (if (and (map? raw-k) (map? (:ephemeral raw-k))) raw-k (init-kernel-state {:genesis-cid gcid}))
        eff-scope (or scope :light/command)
        cur-gen (long (or (get-in k0 [:ephemeral :kernel/generations [gcid eff-scope]]) 0))]
    [k0 gcid eff-scope (if (integer? gen-opt)
                         (long gen-opt)
                         (max 1 cur-gen))]))

(defn dispatch-light-command-deferred
  "BIP-061 Wave 2B: Dispatches a `:light/command` through `step-one` with `:defer-crypto? true`
   and ZERO secret key bytes in the event, recording any outbound signing intents in
   `[:ephemeral :crypto-pending]` and emitting `{:fx/type :fx/crypto :op :sign-envelope-v2 ...}`
   for `IShell` `KeyProvider` execution."
  ([root cmd-map]
   (dispatch-light-command-deferred root cmd-map {}))
  ([root cmd-map opts]
   (let [o (if (map? opts) opts {})
         light-st (light-state root)
         [k0 gcid eff-scope eff-gen] (resolve-kernel-root
                                      root
                                      (or (:genesis-cid o) (:genesis-anchor-cid light-st))
                                      (or (:scope o) :light/command)
                                      (:generation o))
         clean-opts (-> (apply dissoc o secret-event-key-names)
                        (assoc :defer-crypto? true))]
     (step-one
      k0
      (cond-> {:op :light/command
               :ingress (or (:ingress o) :cli)
               :scope eff-scope
               :generation eff-gen
               :genesis-cid gcid
               :cmd-map cmd-map
               :opts clean-opts}
        (integer? (:now-ms o)) (assoc :now-ms (long (:now-ms o)))
        (string? (:subnet-id o)) (assoc :subnet-id (:subnet-id o)))))))

(defn step-chain-event
  "Slice P1-C: Steps a live validator `state-machine` event through `kernel/step-one` (`:chain/event`)."
  [kernel-state sm-event {:keys [genesis-cid ingress scope generation schema-version]}]
  (let [chain-st (get-in kernel-state [:durable :chain])
        [k0 gcid eff-scope eff-gen] (resolve-kernel-root kernel-state (or genesis-cid (get-in chain-st [:config :network-genesis-cid])) (or scope :chain) generation)
        eff-ingress (or ingress :internal)
        [k1 kfx] (step-one (assoc-in k0 [:durable :chain] chain-st)
                           (cond-> {:op :chain/event :genesis-cid gcid :ingress eff-ingress
                                    :scope eff-scope :generation eff-gen :event sm-event}
                             (= :wire eff-ingress) (assoc :schema-version (long (or schema-version 1)))))]
    {:kernel k1 :state (get-in k1 [:durable :chain]) :effects kfx :commands (mapv chain-fx->command kfx)}))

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

(defn- persist-callback-error
  [pconn event cur-gen]
  (let [ev-gen (:generation event)
        ev-seq (:seq event)
        inflight (:in-flight pconn)]
    (cond
      (not (integer? ev-gen))
      (persist-diag pconn :missing-generation {:op (:op event)})

      (< (long ev-gen) cur-gen)
      (persist-diag pconn :stale-generation-ignored {:ev-gen (long ev-gen) :cur-gen cur-gen})

      (or (not (integer? ev-seq)) (nil? inflight) (not= (long ev-seq) (long (:seq inflight))))
      (persist-diag pconn :unmatched-persist-seq {:ev-seq ev-seq :expected-seq (:seq inflight)}))))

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
      (or (persist-callback-error pconn event cur-gen)
          (let [inflight (:in-flight pconn)
                c-seq (long (:seq inflight))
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
            [base fx]))

      :persist/failed
      (or (persist-callback-error pconn event cur-gen)
          (let [next-gen (inc cur-gen)
                rolled (-> pconn
                           (assoc :gen next-gen
                                  :durable (:committed pconn)
                                  :in-flight nil
                                  :queued nil
                                  :pending-sends []))]
            (persist-diag rolled :persist-failed {:failed-seq (:seq event) :error (:error event)})))

      (persist-diag pconn :unknown-persist-event {:op op}))))
