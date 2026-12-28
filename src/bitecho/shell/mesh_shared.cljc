(ns bitecho.shell.mesh-shared
  "Shared cross-platform (.cljc) DataChannel mesh boundary helpers used by both
   JVM (`bitecho.shell.mesh`) and Node.js (`bitecho.full-node-main`).
   Zero top-level atoms; all platform I/O and diagnostics flow through explicit `io` maps
   (BIP-037 Wave 7)."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state.root :as state-root]
            [datachannel.api :as api]))

(defn apply-mesh-conn-event!
  "Atomically transitions `k` in `conns-atom` via `core-mesh/transition-mesh-conn`,
   prunes closed tombstones, executes resulting effects via `execute-effects!`,
   and returns the updated connection entry."
  ([conns-atom k event execute-effects!]
   (apply-mesh-conn-event! conns-atom k event execute-effects! nil))
  ([conns-atom k event execute-effects! opts]
   (let [effects-ref (volatile! [])
         max-tomb (long (or (:max-tombstones opts) 64))]
     (swap! conns-atom
            (fn [conns]
              (let [conn (get conns k)
                    [new-conn effects] (core-mesh/transition-mesh-conn conn event)
                    updated (assoc conns k new-conn)]
                (vreset! effects-ref effects)
                (core-mesh/prune-closed-conn-tombstones updated max-tomb))))
     (when execute-effects!
       (execute-effects! @effects-ref opts))
     (get @conns-atom k))))

(defn apply-agent-sender-rebind!
  "Atomically moves an agent connection from `anon-key` to `sender-hex` via
   `core-mesh/rebind-agent-conn-sender`, executing resulting effects outside `swap!`."
  ([agent-conns anon-key sender-hex cid now-ms execute-effects!]
   (apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms execute-effects! nil))
  ([agent-conns anon-key sender-hex cid now-ms execute-effects! opts]
   (let [effects-ref (volatile! [])
         max-tomb (long (or (:max-tombstones opts) 64))]
     (swap! agent-conns
            (fn [conns]
              (let [[new-conns effects] (core-mesh/rebind-agent-conn-sender conns anon-key sender-hex cid now-ms)]
                (vreset! effects-ref effects)
                (core-mesh/prune-closed-conn-tombstones new-conns max-tomb))))
     (when execute-effects!
       (execute-effects! @effects-ref opts))
     (get @agent-conns sender-hex))))

(defn- derefable-ref?
  [x]
  #?(:clj (instance? clojure.lang.IDeref x)
     :cljs (satisfies? IDeref x)))

(defn reap-idle-anon-agent-conns!
  "Reaps idle unauthenticated anonymous and stale authenticated agent connections via
   `core-infra/plan-idle-agent-reap`, forwarding counted `:agent-conn-idle-reaped` effects
   to `:on-diagnostics!` (Rule 5) and bounding closed tombstones when `:max-tombstones` is set."
  [agent-conns anon-max-age-ms auth-max-age-ms now-ms {:keys [apply-event! on-diagnostics! max-tombstones]}]
  (when agent-conns
    (let [conns-map (if (derefable-ref? agent-conns) @agent-conns agent-conns)
          {:keys [reap-keys effects diagnostics]}
          (core-infra/plan-idle-agent-reap
           conns-map now-ms
           {:anon-idle-ms (long (or anon-max-age-ms core-infra/default-anon-agent-idle-ms))
            :auth-idle-ms (long (or auth-max-age-ms core-infra/default-auth-agent-idle-ms))})
          reap-diags (or (seq effects) (seq diagnostics))]
      (doseq [k reap-keys]
        (apply-event! agent-conns k {:type :reap :now-ms now-ms}))
      (when (and (derefable-ref? agent-conns) (integer? max-tombstones))
        (let [cap (max 1 (long max-tombstones))
              cur @agent-conns
              closed-cnt (count (filter (fn [[_ c]] (#{:down :failed} (:phase c))) cur))]
          (when (> closed-cnt cap)
            (swap! agent-conns core-mesh/prune-closed-conn-tombstones cap))))
      (when (and on-diagnostics! reap-diags)
        (on-diagnostics! (vec reap-diags)))
      (count reap-keys))))

(defn- ex-msg-or
  [e fallback]
  (or #?(:clj (.getMessage ^Throwable e) :cljs (.-message e)) fallback))

(defn- mark-sent-msg!
  [conn agent-conns conn-key msg-id apply-event!]
  (when msg-id
    (if (derefable-ref? (:sent-msg-ids conn))
      (swap! (:sent-msg-ids conn) conj msg-id)
      (apply-event! agent-conns conn-key {:type :record-sent-msg :msg-id msg-id}))))

(defn forward-gossip-to-agents!
  "Forwards a frozen gossip event across authenticated active agent DataChannels,
   deduplicating by `:sent-msg-ids`, enforcing BIP A Wave 2 (U3) `:subscribed-subnets`
   + `:read-policy` read isolation, and failing loudly on malformed bytes."
  [agent-conns frozen-evt exclude-sender {:keys [apply-event! require-established? subnet-policies current-epoch revoked-dac-ids rotation-registry]}]
  (when agent-conns
    (if-let [wire-bytes (core-mesh/ensure-fressian-wire-bytes frozen-evt)]
      (let [conf-res (relay/check-gossip-wire-confidentiality subnet-policies wire-bytes)]
        (if-not (:ok? conf-res)
          (let [reason (or (:error conf-res) :cleartext-rejected-on-encrypted-subnet)
                subnet-id (core-mesh/extract-gossip-subnet-id wire-bytes)]
            (when (fn? apply-event!)
              (apply-event! agent-conns (or exclude-sender :confidentiality-gate)
                            {:type :diagnose
                             :reason reason
                             :subnet subnet-id})))
          (let [msg-id (core-mesh/extract-gossip-msg-id wire-bytes)
                subnet-id (core-mesh/extract-gossip-subnet-id wire-bytes)
                acl-opts {:subnet-policies subnet-policies
                          :current-epoch current-epoch
                          :revoked-dac-ids revoked-dac-ids
                          :rotation-registry rotation-registry}]
            (doseq [[pk conn] @agent-conns
                    :when (and (not= pk exclude-sender)
                               (not (core-mesh/anon-conn-key? pk))
                               (not (#{:down :failed} (:phase conn))))]
              (let [adm (core-mesh/agent-conn-admitted-for-broadcast? pk conn subnet-id acl-opts)]
                (if-not (:admitted? adm)
                  (when (= :subnet-read-denied (:reason adm))
                    (apply-event! agent-conns pk
                                  {:type :diagnose
                                   :reason :subnet-read-denied
                                   :subnet (:subnet adm)}))
                  (let [sent-ids (core-mesh/conn-sent-msg-ids conn)]
                    (when-not (and msg-id (contains? sent-ids msg-id))
                      (when-let [cid (or (core-mesh/conn-channel-id conn) 0)]
                        (if-let [on-msg (:on-message conn)]
                          (try
                            (on-msg wire-bytes)
                            (mark-sent-msg! conn agent-conns pk msg-id apply-event!)
                            (catch #?(:clj Exception :cljs :default) e
                              (apply-event! agent-conns pk
                                            {:type :send-failed :error (ex-msg-or e "send-failed")})
                              nil))
                          (when-let [node (:node conn)]
                            (let [dc-st (when require-established?
                                          (try (api/get-state node) (catch #?(:clj Exception :cljs :default) _ nil)))]
                              (if (or (not require-established?) (= :established dc-st))
                                (try
                                  (api/send! node wire-bytes cid)
                                  (mark-sent-msg! conn agent-conns pk msg-id apply-event!)
                                  (catch #?(:clj Exception :cljs :default) e
                                    (apply-event! agent-conns pk
                                                  {:type :send-failed :error (ex-msg-or e "send-failed")})
                                    nil))
                                (apply-event! agent-conns pk
                                              {:type :send-failed
                                               :reason :agent-gossip-send-not-established
                                               :error (str "not-established:" (or dc-st "nil"))}))))))))))))))
      (doseq [[pk _] @agent-conns
              :when (not= pk exclude-sender)]
        (apply-event! agent-conns pk
                      {:type :invalid-frame :error "garbage-wire-bytes-dropped"})))))

(defn replay-cached-gossip-to-agent!
  "Replays cached epoch gossip messages from state map `st` to an agent DataChannel,
   enforcing BIP A Wave 2 (U3) `:subscribed-subnets` + `:read-policy` read isolation."
  [st agent-conns conn-key {:keys [apply-event! subnet-policies current-epoch revoked-dac-ids rotation-registry]}]
  (when st
    (let [messages-map (or (:messages st) {})
          epochs-map (or (:message-epochs st) {})
          sorted-msgs (sort-by (fn [[mid _]] [(long (get epochs-map mid 0)) (str mid)]) messages-map)
          acl-opts {:subnet-policies subnet-policies
                    :current-epoch (or current-epoch (:epoch st) 0)
                    :revoked-dac-ids revoked-dac-ids
                    :rotation-registry (or rotation-registry (:rotation-registry st))}]
      (doseq [[mid message] sorted-msgs]
        (let [conn (when agent-conns (get @agent-conns conn-key))
              subnet-id (core-mesh/extract-gossip-subnet-id message)
              conf-res (relay/check-gossip-wire-confidentiality subnet-policies message)
              adm (when (:ok? conf-res)
                    (core-mesh/agent-conn-admitted-for-broadcast? conn-key conn subnet-id acl-opts))]
          (when (:admitted? adm)
            (when-let [node (:node conn)]
              (let [sent-ids (core-mesh/conn-sent-msg-ids conn)]
                (when-not (contains? sent-ids mid)
                  (let [cid (or (core-mesh/conn-channel-id conn) 0)
                        frozen (fressian/encode-wire {:type :receive-gossip :message message})]
                    (try
                      (api/send! node frozen cid)
                      (mark-sent-msg! conn agent-conns conn-key mid apply-event!)
                      (catch #?(:clj Exception :cljs :default) e
                        (when agent-conns
                          (apply-event! agent-conns conn-key
                                        {:type :send-failed :error (ex-msg-or e "send-failed")}))
                        nil))))))))))))

(defn send-peer-keepalives!
  "Sends a `:keepalive` frame to each connected peer DataChannel."
  [peer-conns {:keys [apply-event! on-send-error!]}]
  (when peer-conns
    (let [keepalive-bytes (fressian/encode-wire {:type :keepalive})]
      (doseq [[peer-hex conn] @peer-conns
              :let [cid (core-mesh/conn-channel-id conn)]
              :when (some? cid)]
        (try
          (when-let [node (:node conn)]
            (api/send! node keepalive-bytes cid))
          (catch #?(:clj Exception :cljs :default) e
            (apply-event! peer-conns peer-hex
                          {:type :send-failed :peer peer-hex :error (ex-msg-or e "send-failed")})
            (when on-send-error!
              (on-send-error! peer-hex e))))))))

(defn check-and-reconnect-peers!
  "Checks peer DataChannel health and reconnects closed, stalled-unconnected, or timed-out peers."
  [ctx active-peers-map timeout-ms now-ms {:keys [apply-event! init-peer! on-reconnect-error!]}]
  (let [{:keys [nodes-cfg node-id peer-conns]} ctx
        enforce-active? (boolean (seq active-peers-map))]
    (when (and enforce-active? peer-conns)
      (doseq [[peer-hex conn] @peer-conns
              :when (and (not (contains? active-peers-map peer-hex))
                         (not= :down (:phase conn)))]
        (apply-event! peer-conns peer-hex {:type :shutdown})))
    (doseq [[pid pcfg] nodes-cfg
            :when (not= pid node-id)
            :let [peer-hex (:pubkey pcfg)]
            :when (or (not enforce-active?) (contains? active-peers-map peer-hex))
            :let [conn (get @peer-conns peer-hex)
                  node (:node conn)
                  st (when node (try (api/get-state node) (catch #?(:clj Exception :cljs :default) _ :closed)))
                  cid (when conn (core-mesh/conn-channel-id conn))
                  created-at (long (get conn :created-at 0))
                  last-rx (long (or (when conn (core-mesh/conn-last-rx-at conn)) now-ms))
                  stalled-unconnected? (and (nil? cid) (> (- (long now-ms) created-at) 12000))
                  timed-out-connected? (and (some? cid) (> (- (long now-ms) last-rx) (long timeout-ms)))]]
      (when (or (nil? conn)
                (= st :closed)
                stalled-unconnected?
                timed-out-connected?)
        (try
          (init-peer! ctx pid pcfg)
          (catch #?(:clj Exception :cljs :default) e
            (when on-reconnect-error!
              (on-reconnect-error! pid e))))))))

(defn decode-peer-mesh-frame
  "Decodes an inbound DTLS peer-mesh frame: canonical `:v 2` first (`:enforce-dtls-attestation? true`),
   with N-1 rolling-upgrade fallback to strict bounded Fressian ONLY when `dtls-attestation` is a
   genuine `ShellDtlsAttestation` (authenticated DTLS peer link, never relay/agent ingress)."
  [payload {:keys [envelope-v2-read? net-uri dtls-attestation]}]
  (let [dec-res (env2/decode-inbound-wire-v1-or-v2
                 payload
                 {:envelope-v2-read? (if (some? envelope-v2-read?) envelope-v2-read? true)
                  :net-uri (or net-uri env2/default-net-uri)
                  :enforce-dtls-attestation? true
                  :dtls-attestation dtls-attestation})
        v2? (and (:ok? dec-res) (= 2 (:wire-version dec-res)))
        msg (if v2?
              (:envelope dec-res)
              (when (and (env2/dtls-attestation? dtls-attestation)
                         (#{:env2-v1-wire-retired :wire-size-exceeded :env2-forbidden-wire-backref} (:error dec-res)))
                (let [v (:value (fressian/decode-wire-bounded
                                 payload
                                 (assoc fressian/default-bounded-decode-opts
                                        :class :cas-chunk
                                        :max-raw-bytes fressian/max-wire-decompressed-bytes
                                        :max-decompressed-bytes fressian/max-wire-decompressed-bytes
                                        :allow-backrefs? true)))]
                  (when (and (map? v) (not (env2/envelope-v2-candidate-map? v)))
                    (env2/strip-forged-dtls-attestation v)))))]
    {:v2? v2? :msg msg :dec-res dec-res}))

(defn deliver-net-out-targets!
  "Delivers an outbound network event across DataChannel `peer-conns` (wrapped in canonical
   `:v 2 :t :chain/consensus` with 0 extra PQC CPU) and `agent-conns` (raw Fressian)."
  [{:keys [peer-conns agent-conns config]} targets evt frozen apply-event!]
  (let [net-uri (get config :network-uri env2/default-net-uri)
        peer-frozen (delay (env2/encode-dtls-consensus-v2 evt {:net-uri net-uri}))]
    (doseq [target targets]
      (let [pconn (when peer-conns (get @peer-conns target))
            conn (or pconn (when agent-conns (get @agent-conns target)))]
        (when-let [cid (when conn (core-mesh/conn-channel-id conn))]
          (try
            (when-let [node (:node conn)]
              (api/send! node (if pconn @peer-frozen frozen) cid))
            (catch #?(:clj Exception :cljs :default) e
              (let [tconns (if pconn peer-conns agent-conns)]
                (when tconns
                  (apply-event! tconns target
                                {:type :send-failed :peer target :error (ex-msg-or e "send-failed")}))))))))))

(defn init-datachannel-peer!
  "Shared DataChannel peer dialer using single-authority lifecycle transitions and platform `io` hooks."
  [ctx pid peer-cfg
   {:keys [apply-event! create-peer-node! get-state-map on-dial-invalid! on-init-error!
           on-ledger-sync-response! handle-chunk-req! on-chunk-res!
           dispatch-peer-event! forward-gossip!]}]
  (try
    (let [peer-hex (:pubkey peer-cfg)
          raw-fp (:fingerprint peer-cfg)
          peer-fp (when (core-mesh/verify-peer-fingerprint? raw-fp raw-fp)
                    (core-mesh/normalize-fingerprint raw-fp))
          {:keys [node-id identity node-idx nodes-cfg peer-conns agent-conns]} ctx
          local-fp (:fingerprint identity)
          local-ice (or (:ice-creds identity)
                        (when (and (:ice-ufrag identity) (:ice-pwd identity))
                          {:ufrag (:ice-ufrag identity) :pwd (:ice-pwd identity)}))
          remote-ice (or (:ice-creds peer-cfg)
                         (when (and (:ice-ufrag peer-cfg) (:ice-pwd peer-cfg))
                           {:ufrag (:ice-ufrag peer-cfg) :pwd (:ice-pwd peer-cfg)}))]
      (cond
        (not peer-fp)
        (do
          (when peer-hex
            (apply-event! peer-conns peer-hex
                          {:type :dial-failed :peer pid :error "invalid-peer-fingerprint"}))
          (when on-dial-invalid!
            (on-dial-invalid! :invalid-peer-fingerprint pid raw-fp)))

        (or (nil? (:ufrag local-ice)) (nil? (:pwd local-ice))
            (nil? (:ufrag remote-ice)) (nil? (:pwd remote-ice)))
        (do
          (when peer-hex
            (apply-event! peer-conns peer-hex
                          {:type :dial-failed :peer pid :error "missing-ice-credentials"}))
          (when on-dial-invalid!
            (on-dial-invalid! :missing-ice-credentials pid {:local-ice local-ice :remote-ice remote-ice})))

        :else
        (let [next-gen (inc (long (get-in @peer-conns [peer-hex :generation] 0)))
              peer-ip (or (:ip peer-cfg) (:ip4 peer-cfg) "127.0.0.1")
              base-peer-port (int (or (:port peer-cfg) 5000))
              peer-port (+ base-peer-port (int (get node-idx node-id 0)))
              base-local-port (int (or (get-in nodes-cfg [node-id :port]) 5000))
              local-port (+ base-local-port (int (get node-idx pid 0)))
              setup (if (neg? (compare (name node-id) (name pid))) "active" "passive")
              turn-cfg (or (:turn-config peer-cfg) (get-in ctx [:config :cluster :turn-config]))
              node (create-peer-node! local-port setup (:cert-data identity) local-ice local-fp turn-cfg)
              _ (apply-event! peer-conns peer-hex
                              {:type :dial-started :generation next-gen :node node :peer pid})
              remote-sdp {:ip peer-ip
                          :port peer-port
                          :fingerprint peer-fp
                          :remote-ice-ufrag (:ufrag remote-ice)
                          :remote-ice-pwd (:pwd remote-ice)}
              callbacks
              {:on-open
               (fn [evt]
                 (let [curr-conn (get @peer-conns peer-hex)]
                   (if (or (< next-gen (long (:generation curr-conn 0)))
                           (not= node (:node curr-conn)))
                     (apply-event! peer-conns peer-hex
                                   {:type :on-open :generation next-gen :node node :peer pid})
                     (let [cid (or (:channel-id evt)
                                   (try (api/create-data-channel! node "bitecho" {:ordered true})
                                        (catch #?(:clj Exception :cljs :default) _ 0)))]
                       (apply-event! peer-conns peer-hex
                                     {:type :on-open :generation next-gen :node node :channel-id cid :peer pid})))))
               :on-message
               (fn [evt]
                 (let [updated (apply-event!
                                peer-conns peer-hex
                                (cond-> {:type :on-message :generation next-gen :node node :peer pid}
                                  (:channel-id evt) (assoc :channel-id (:channel-id evt))))]
                   (when (= node (:node updated))
                     (let [dtls-att (env2/make-dtls-attestation
                                     {:peer-fp peer-fp :peer-pubkey peer-hex :generation next-gen
                                      :term (get-in (get-state-map) [:consensus :view] 0)})
                           {:keys [v2? msg dec-res]}
                           (decode-peer-mesh-frame
                            (:payload evt)
                            {:envelope-v2-read? (get-in ctx [:config :envelope-v2-read?] true)
                             :net-uri (get-in ctx [:config :network-uri] env2/default-net-uri)
                             :dtls-attestation dtls-att})]
                       (cond
                         (not (map? msg))
                         (apply-event! peer-conns peer-hex
                                       {:type :invalid-frame :generation next-gen :node node :peer pid
                                        :error (name (or (:error dec-res) :malformed-peer-frame))})

                         v2?
                         (let [body (:body msg)]
                           (case (:t msg)
                             :cas/chunk (when on-chunk-res!
                                          (on-chunk-res! (assoc body :type :artifact-blob-chunk-res :envelope-version 2)))
                             :gossip/msg (let [ev (if (= :receive-gossip (:kind body))
                                                    {:type :receive-gossip :subnet-id (or (:subnet body) (:subnet msg))
                                                     :message (:body body) :envelope-version 2}
                                                    {:type :broadcast :subnet-id (or (:subnet body) (:subnet msg))
                                                     :body (:body body) :msg-id (:msg-id body) :seq (:seq body) :envelope-version 2})]
                                           (dispatch-peer-event! peer-hex ev)
                                           (when (= :receive-gossip (:type ev))
                                             (forward-gossip! agent-conns (fressian/encode-wire ev) nil)))
                             :chain/consensus (let [ev (if (map? (:payload body))
                                                         (assoc (:payload body) :envelope-version 2)
                                                         (assoc body :type (:kind body) :envelope-version 2))]
                                                (dispatch-peer-event!
                                                 peer-hex
                                                 (cond-> ev
                                                   (env2/dtls-attestation? (:dtls-attestation msg))
                                                   (assoc :dtls-attestation (:dtls-attestation msg))))
                                                (when (= :receive-gossip (:type ev))
                                                  (forward-gossip! agent-conns (fressian/encode-wire ev) nil)))
                             :rpc/call (dispatch-peer-event!
                                        peer-hex
                                        (if (= :bitecho.env2/agent-event (:op body))
                                          (assoc (get-in body [:payload :event]) :envelope-version 2)
                                          (assoc (env2/internal-call->v1-req (assoc body :t :rpc/call)) :envelope-version 2)))
                             (dispatch-peer-event! peer-hex msg)))

                         :else
                         (case (:type msg)
                           :keepalive nil

                           :peer-chain-state-query
                           (try
                             (let [st (get-state-map)
                                   tpk (:target-pubkey msg)
                                   n (:nonce msg)
                                   snap (when (and (map? st) (seq st) tpk)
                                          (core-mesh/build-validator-chain-state-snapshot st identity tpk n))
                                   cid (or (:channel-id evt) (core-mesh/conn-channel-id updated) 0)]
                               (when (and (map? snap) (string? (:signature snap)))
                                 (api/send! node
                                            (fressian/encode-wire {:type :peer-chain-state-response
                                                                   :target-pubkey tpk
                                                                   :nonce (or n "")
                                                                   :snapshot snap})
                                            cid)))
                             (catch #?(:clj Exception :cljs :default) _ nil))

                           :peer-chain-state-response
                           (try
                             (when-let [w-atom (:peer-snapshot-waiters ctx)]
                               (let [k [(:target-pubkey msg) (or (:nonce msg) "")]
                                     snap (:snapshot msg)]
                                 (when-let [waiter (and (map? snap) (get @w-atom k))]
                                   (let [snaps (swap! (:snapshots-atom waiter) conj snap)]
                                     (when (>= (count snaps) (long (or (:target-count waiter) 5)))
                                       (when-let [done-fn (:done-fn waiter)]
                                         (done-fn))
                                       #?(:clj (when-let [p (:done-promise waiter)]
                                                 (deliver p true))))))))
                             (catch #?(:clj Exception :cljs :default) _ nil))

                           :peer-ledger-sync-request
                           (try
                             (let [st (get-state-map)
                                   n (or (:nonce msg) "")
                                   resp (when (and (map? st) (seq st))
                                          (core-mesh/build-signed-ledger-sync-response st identity n))
                                   cid (or (:channel-id evt) (core-mesh/conn-channel-id updated) 0)]
                               (when (and (map? resp) (string? (:signature resp)))
                                 (api/send! node (fressian/encode-wire resp) cid)))
                             (catch #?(:clj Exception :cljs :default) _ nil))

                           :peer-ledger-sync-response
                           (try
                             (when-let [ls-atom (:ledger-sync-atom ctx)]
                               (on-ledger-sync-response! ls-atom msg))
                             (catch #?(:clj Exception :cljs :default) _ nil))

                           :artifact-blob-chunk-req
                           (let [ch-id (or (:channel-id evt) (core-mesh/conn-channel-id updated) 0)
                                 st (get-state-map)
                                 hot-bytes (get-in st [:data :blob-store :entries (str (:cid msg)) :bytes])]
                             (if (fressian/bytes? hot-bytes)
                               (try
                                 (api/send! node (fressian/encode-wire (deploy/serve-mesh-blob-chunk hot-bytes msg)) ch-id)
                                 (catch #?(:clj Exception :cljs :default) e
                                   (when on-init-error!
                                     (on-init-error! :peer-mesh-chunk-send-failed pid e))))
                               (handle-chunk-req! node ch-id msg)))

                           :artifact-blob-chunk-res
                           (when on-chunk-res!
                             (on-chunk-res! msg))

                           (do
                             (dispatch-peer-event! peer-hex msg)
                             (when (= :receive-gossip (:type msg))
                               (forward-gossip! agent-conns (fressian/encode-wire msg) nil)))))))))
               :on-close
               (fn [_]
                 (apply-event! peer-conns peer-hex
                               {:type :on-close :generation next-gen :node node :peer pid}))}]
          (try
            (api/start! node remote-sdp callbacks)
            (api/set-max-message-size! node)
            (catch #?(:clj Exception :cljs :default) e
              (apply-event! peer-conns peer-hex
                            {:type :dial-failed :generation next-gen :node node :peer pid :error (ex-msg-or e "start-failed")})
              (throw e))))))
    (catch #?(:clj Exception :cljs :default) e
      (when on-init-error!
        (on-init-error! :peer-init-failed pid e))
      nil)))

(defn make-shared-agent-connection-handler
  "Cross-platform incoming agent DataChannel connection handler unifying JVM `shell/mesh.clj`
   and Node.js `full_node_main.cljs` with single-authority lifecycle transitions and zero extra atoms."
  [{:keys [agent-conns peer-ice-pwds max-agent-conns max-pwds
           prepare-agent-node! admit-connect! on-cap-exceeded! safe-close-dc!
           alloc-anon-key! on-anon-source-hash! apply-event! rebind-sender!
           replay-gossip! admit-frame! unwrap-event! on-invalid-frame!
           on-ice-evict-diag! support-rpc-req? on-ephemeral-anon! on-auth-rebound!
           on-ignored-stale-rpc! handle-rpc-req! handle-chunk-req! handle-query-chain-state!
           subnet-policies-fn on-gossip-rejected! on-gossip-admitted! on-other-event!
           channel-id-fn on-close-extra! now-ms-fn]}]
  (let [cap (long (or max-agent-conns state-root/default-max-agent-conns))
        now! (or now-ms-fn (fn [] #?(:clj (System/currentTimeMillis) :cljs (.now js/Date))))]
    (fn [agent-node]
      (when prepare-agent-node! (prepare-agent-node! agent-node))
      (let [remote-ip (defense/extract-transport-ip
                       (or (when-let [ra (:remote-addr agent-node)]
                             (if (derefable-ref? ra) @ra ra))
                           (:routing-key agent-node)))
            active-cnt (if agent-conns (core-mesh/live-agent-conns-count @agent-conns) 0)
            adm (if admit-connect!
                  (admit-connect! agent-node remote-ip active-cnt (now!))
                  {:admitted? true})]
        (cond
          (not (:admitted? adm))
          (safe-close-dc! agent-node)

          (>= active-cnt cap)
          (do
            (when on-cap-exceeded! (on-cap-exceeded! active-cnt cap))
            (safe-close-dc! agent-node))

          :else
          (let [init-key (alloc-anon-key! agent-node)
                init-gen (server-shared/next-agent-conn-generation (when agent-conns @agent-conns))
                find-entry (fn []
                             (when agent-conns
                               (some (fn [[k v]]
                                       (when (and (map? v) (= (:node v) agent-node))
                                         [k v]))
                                     @agent-conns)))
                fallback-cell (server-shared/make-io-cell
                               {:conn-key init-key :node-gen init-gen :first-frame-seen? false})
                read-key #(or (first (find-entry)) (:conn-key @fallback-cell))
                read-gen #(long (or (:generation (second (find-entry))) (:node-gen @fallback-cell)))
                conn-key #?(:clj (reify clojure.lang.IDeref (deref [_] (read-key)))
                            :cljs (reify IDeref (-deref [_] (read-key))))
                node-gen #?(:clj (reify clojure.lang.IDeref (deref [_] (read-gen)))
                            :cljs (reify IDeref (-deref [_] (read-gen))))]
            (when (and on-anon-source-hash! (:source-hash adm))
              (on-anon-source-hash! init-key (:source-hash adm)))
            (try (api/set-max-message-size! agent-node) (catch #?(:clj Exception :cljs :default) _ nil))
            (when agent-conns
              (apply-event! agent-conns init-key
                            {:type :accept-started :generation init-gen :node agent-node :channel-id 0}))
            (api/set-callbacks!
             agent-node
             (assoc (server-shared/make-agent-open-callbacks
                     {:agent-conns agent-conns
                      :conn-key-fn read-key
                      :node-gen-fn read-gen
                      :agent-node agent-node
                      :apply-event! apply-event!
                      :replay-gossip! replay-gossip!})
                    :on-message
                    (fn [evt]
                      (let [cid (server-shared/extract-dc-channel-id evt)
                            entry (find-entry)
                            cur-key (or (first entry) (:conn-key @fallback-cell))
                            active? (or (nil? agent-conns) (some? entry))]
                        (if-not active?
                          (when (and agent-conns (contains? @agent-conns cur-key))
                            (apply-event! agent-conns cur-key
                                          {:type :on-message :generation (read-gen) :node agent-node :channel-id cid}))
                          (let [payload (:payload evt)
                                auth? (not (core-mesh/anon-conn-key? cur-key))
                                seen? (if agent-conns
                                        (boolean (:first-frame-seen? (second entry)))
                                        (boolean (:first-frame-seen? @fallback-cell)))
                                first-unauth? (and (not auth?) (not seen?))
                                _ (when-not seen?
                                    (if agent-conns
                                      (swap! agent-conns update cur-key
                                             #(if (and (map? %) (= (:node %) agent-node))
                                                (assoc % :first-frame-seen? true)
                                                %))
                                      (swap! fallback-cell assoc :first-frame-seen? true)))
                                frame-ok? (if admit-frame!
                                            (admit-frame! agent-node remote-ip payload auth? first-unauth?)
                                            true)]
                            (when frame-ok?
                              (let [unwrapped (unwrap-event! payload)]
                                (if-not unwrapped
                                  (do
                                    (when on-invalid-frame! (on-invalid-frame! agent-node remote-ip auth?))
                                    (when agent-conns
                                      (apply-event! agent-conns @conn-key
                                                    {:type :invalid-frame :generation @node-gen :node agent-node :error "invalid-agent-envelope"})))
                                  (do
                                    (server-shared/apply-register-home-set-ice!
                                     agent-node unwrapped peer-ice-pwds
                                     {:max-pwds (or max-pwds 512)
                                      :set-remote-ice! api/set-remote-ice-credentials!
                                      :on-evict-diag! on-ice-evict-diag!})
                                    (let [sender (:sender unwrapped)
                                          evt-type (:type unwrapped)
                                          query-only? (= evt-type :query-chain-state)
                                          chunk-req? (= evt-type :artifact-blob-chunk-req)
                                          rpc-req? (and support-rpc-req? (= evt-type :rpc-req))
                                          ephemeral-rpc? (or query-only? chunk-req? rpc-req?)]
                                      (when (and on-ephemeral-anon! ephemeral-rpc? (or sender query-only?) (core-mesh/anon-conn-key? @conn-key))
                                        (on-ephemeral-anon! @conn-key))
                                      (when (and sender (not ephemeral-rpc?) (core-mesh/anon-conn-key? @conn-key) (not= sender @conn-key))
                                        (let [old-key @conn-key]
                                          (if agent-conns
                                            (let [rebound (rebind-sender! agent-conns old-key sender cid (now!))]
                                              (when (= agent-node (:node rebound))
                                                (swap! fallback-cell assoc :conn-key sender)
                                                (when on-auth-rebound! (on-auth-rebound! old-key))
                                                (when replay-gossip! (replay-gossip! sender))))
                                            (do
                                              (when on-auth-rebound! (on-auth-rebound! old-key))
                                              (swap! fallback-cell assoc :conn-key sender)))))
                                      (let [updated (when (and agent-conns
                                                               (core-mesh/should-touch-agent-conn-on-message? @conn-key evt-type))
                                                      (apply-event! agent-conns @conn-key
                                                                    {:type :on-message :generation @node-gen :node agent-node :channel-id cid}))
                                            live-conn (or updated (when agent-conns (get @agent-conns @conn-key)))]
                                        (if-not (core-mesh/should-serve-agent-rpc? (boolean agent-conns) @conn-key evt-type live-conn agent-node)
                                          (when on-ignored-stale-rpc! (on-ignored-stale-rpc! @conn-key evt-type @node-gen))
                                          (cond
                                            rpc-req?
                                            (handle-rpc-req! agent-node unwrapped sender cid conn-key node-gen)

                                            chunk-req?
                                            (handle-chunk-req! agent-node unwrapped cid conn-key node-gen)

                                            query-only?
                                            (handle-query-chain-state! agent-node unwrapped cid conn-key node-gen)

                                            :else
                                            (let [conf-ok? (if (= evt-type :receive-gossip)
                                                             (let [cr (relay/check-gossip-wire-confidentiality
                                                                       (when subnet-policies-fn (subnet-policies-fn))
                                                                       payload)]
                                                               (when (and (not (:ok? cr)) on-gossip-rejected!)
                                                                 (on-gossip-rejected! cr))
                                                               (boolean (:ok? cr)))
                                                             true)]
                                              (when conf-ok?
                                                (on-gossip-admitted! unwrapped payload))
                                              (when (not= evt-type :receive-gossip)
                                                (if on-other-event!
                                                  (on-other-event! unwrapped payload)
                                                  (server-shared/forward-agent-dm-and-bridges!
                                                   agent-conns (:recipient unwrapped) payload
                                                   {:send-node! api/send!
                                                    :apply-event! apply-event!
                                                    :channel-id-fn channel-id-fn}))))))))))))))))
                    :on-close (fn [_]
                                (let [ck @conn-key
                                      ng @node-gen]
                                  (when on-close-extra! (on-close-extra! ck))
                                  (when (and agent-conns (contains? @agent-conns ck))
                                    (apply-event! agent-conns ck
                                                  {:type :on-close :generation ng :node agent-node}))))))))))))
