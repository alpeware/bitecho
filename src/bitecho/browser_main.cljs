(ns bitecho.browser-main
  "Bitecho Browser Node static bundle entry point.
   Exposes high-level browser API on js/globalThis.BitechoBrowser and unified CLI parity API
   on js/globalThis.BitechoLightNode conforming to Rules 1-6."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.transport-disco :as disco]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.kernel :as kernel]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.net.relay-pool :as relay-pool]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.browser-shell :as browser-shell]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.sync.core :as sync-core]
            [bitecho.webauthn :as webauthn]
            [clojure.string :as str]
            [goog.object :as gobj]))

(declare   start-browser-auto-sync! start-browser-tab-lock! release-browser-tab-lock!)
(declare start-browser-relay-poll!)
(declare handle-peer-rpc-sci-request!)

(declare   set-p2p-channel-state dial-browser-p2p-peer! handle-inbound-wire-envelope! route-browser-envelope!     apply-p2p-liveness-event!)

(defn- apply-hardware-identity!
  "Applies a recovered hardware identity map to anchor-state-atom and active-node-atom,
   normalizing to canonical 88-char SPKI :public-hex and 44-byte SPKI :public-key (BIP-010 P-WEB-1),
   and persists the sanitized public state to IndexedDB for refresh continuity (H-5, A-5)."
  [raw-recovered]
  (let [recovered (webauthn/normalize-recovered-identity raw-recovered)]
    (when (and (map? recovered) (:public-hex recovered))
      (when @browser-cli/anchor-state-atom
        (swap! browser-cli/anchor-state-atom
               (fn [st]
                 (cond-> (-> st
                             (assoc-in [:identity :anchor-pubkey] (:public-hex recovered))
                             (assoc-in [:identity :address] (:address recovered))
                             (assoc :anchor-pubkey (:public-hex recovered))
                             (assoc :anchor-address (:address recovered))
                             (assoc :hot-pubkey (:public-hex recovered))
                             (assoc :key-mode :yubikey-discoverable))
                   (:private-key recovered)
                   (assoc :privkey-bytes (:private-key recovered))))))
      (when (and @browser-cli/active-node-atom (:public-key recovered))
        (let [na @browser-cli/active-node-atom
              prev-pub (webauthn/normalize-spki-pubkey-hex (browser-cli/ls-get na :pubkey))
              new-pub (:public-hex recovered)
              pub-changed? (and (some? prev-pub) (not= prev-pub new-pub))
              existing-priv (get-in @na [:keypair :private-key])
              eff-priv (or (:private-key recovered)
                           (when (not pub-changed?) existing-priv))]
          (when eff-priv
            (swap! na
                   (fn [node]
                     (cond-> (-> node
                                 (assoc :keypair {:public-key (:public-key recovered)
                                                  :private-key eff-priv})
                                 (assoc-in [:light-state :pubkey] new-pub)
                                 (update :webauthn merge {:hardware-unlocked? true
                                                          :recovery-source (or (:recovery-source raw-recovered) :yubikey)}))
                       pub-changed?
                       (-> (dissoc :kem-member-keys)
                           (update :light-state dissoc :kem-keys :spend-dacs)
                           (assoc-in [:light-state :chain-state-snapshots] {})
                           (assoc-in [:light-state :account] {:balance 0 :spendable 0 :seq 0 :deps []}))
                       true
                       (assoc :force-boot-catchup? true))))
            ;; If already connected to mesh DataChannels, re-register home-set and query chain state for unlocked identity
            (let [channels (:active-channels @na)
                  open-dcs (keep (fn [[_id dc]] (when (and dc (= (.-readyState dc) "open")) dc)) channels)]
              (when (seq open-dcs)
                (let [reg-res (browser-cli/handle-cmd (browser-cli/ls-of na) browser-cli/default-home-set-cmd eff-priv)]
                  (swap! na assoc :light-state (:state reg-res))
                  (doseq [env (:net-envelopes reg-res)]
                    (browser-shell/send-to-all-channels! na env)))
                (doseq [dc open-dcs]
                  (browser-shell/send-chain-state-query! na dc))))
            (browser-cli/hydrate-browser-kem-member-keys! na)
            (browser-cli/hydrate-browser-live-mldsa65! na)
            (when (map? (:kem-member-keys @na))
              (let [plan (kernel-exec/swap-transition!
                          na
                          (fn [curr]
                            (let [p (hub-msg/plan-keybox-boot-hydration (:light-state curr)
                                                                        {:now-ms (.now js/Date)
                                                                         :bypass-rate-limit? true})]
                              [(assoc curr :light-state (:state p)) p])))]
                (when (seq (:effects plan))
                  (browser-shell/execute-browser-wire-keybox-effects! na (:effects plan)))))
            (browser-cli/persist-na! na))))
      (browser-shell/notify-ui-listeners!)
      recovered)))

(defn apply-restored-state!
  "Applies sanitized persisted state loaded from IndexedDB to node-atom and anchor-state-atom.
   Preserves public identity (pubkey + ech1 address) across browser refresh without generating
   a conflicting random keypair (avoiding Frankenstein state). Private key remains nil until
   unlocked via hardware recovery (H-5, A-5).
   Returns enriched restored state map with top-level :pubkey, :address, and :hardwareLocked."
  [node-atom loaded]
  (when (and node-atom (map? loaded))
    (let [saved-pub (or (get-in loaded [:light-state :pubkey])
                        (:pubkey loaded))]
      (if (schema/non-blank-str? saved-pub)
        (let [saved-addr (bech32m/pubkey->bech32m saved-pub "ech")
              pub-bytes (basalt/hex->bytes saved-pub)
              obs-gen-cid (or (get-in @node-atom [:light-state :bootstrap :network-genesis-cid])
                              (:network-genesis-cid browser-cli/default-bootstrap-descriptor))
              clean-loaded (-> loaded
                               (dissoc :conn :mesh-conns :keypair :x25519 :active-channels)
                               (update :sessions browser/prune-ghost-sessions)
                               (update :chat-history #(vec (or % [])))
                               (update :light-state
                                       #(-> %
                                            (update :sessions browser/prune-ghost-sessions)
                                            (update :inbox (fn [v] (vec (or v []))))
                                            (assoc :bootstrap browser-cli/default-bootstrap-descriptor
                                                   :max-epoch-skew (or (:max-epoch-skew %) (:wire/default-max-epoch-skew crypto/protocol-skew-policy)))
                                            (browser/normalize-restored-light-state
                                             #{"bitecho.org/dev" "bitecho.org/team" "bitecho.org/infra"
                                               "devnet.bitecho.org"}
                                             obs-gen-cid))))]
          (let [gen-changed? (boolean (and obs-gen-cid
                                           (not= (get-in loaded [:light-state :network-genesis-cid])
                                                 (get-in clean-loaded [:light-state :network-genesis-cid]))))
                reconciled?
                (kernel-exec/swap-transition!
                 node-atom
                 (fn [curr]
                   (let [curr-kp (:keypair curr)
                         same-pub? (= (some-> curr-kp :public-key fressian/bytes->hex) saved-pub)
                         explicit-sub (:explicit-subnet-id curr)
                         reset-net? (boolean (:reset-network-state? curr))
                         base-light (assoc (relay-pool/preserve-restored-env2-light-state
                                            curr (:light-state clean-loaded))
                                           :pubkey saved-pub
                                           :ephemeral-node? true)
                         rec (hub-dispatch/reconcile-startup-subnet-id
                              base-light explicit-sub nil {:reset-network-state? reset-net?})
                         final-light (:state rec)
                         final-sub (or (:subnet-id final-light) (:subnet-id curr) config/default-network-uri)
                         kept-env2-keys (:explicit-env2-keys curr)]
                     [(cond-> (-> curr
                                  (merge clean-loaded)
                                  (dissoc :session-synced-epoch)
                                  (assoc :subnet-id final-sub
                                         :epoch-sync-pending? true
                                         :light-state final-light
                                         :keypair (if same-pub?
                                                    curr-kp
                                                    {:public-key pub-bytes
                                                     :private-key nil})
                                         :x25519 (when same-pub? (:x25519 curr)))
                                  (assoc-in [:conn :subnet-id] final-sub))
                        (seq kept-env2-keys) (assoc :explicit-env2-keys kept-env2-keys))
                      (or gen-changed? (boolean (:reconciled? rec)))])))]
            (when reconciled?
              (browser-cli/persist-node-state! @node-atom)))
          (if @browser-cli/anchor-state-atom
            (swap! browser-cli/anchor-state-atom
                   (fn [st]
                     (-> st
                         (assoc-in [:identity :anchor-pubkey] saved-pub)
                         (assoc-in [:identity :address] saved-addr)
                         (assoc :anchor-pubkey saved-pub)
                         (assoc :anchor-address saved-addr)
                         (assoc :hot-pubkey saved-pub)
                         (dissoc :privkey-bytes))))
            (reset! browser-cli/anchor-state-atom
                    (hub-dispatch/init-anchor-state {:pubkey saved-pub} {})))
          (let [cur-node @node-atom
                cur-lock-id (get-in cur-node [:instance-lock :lock-id])
                target-sub (or (get-in cur-node [:light-state :subnet-id]) (:subnet-id cur-node) config/default-network-uri)
                target-pub (or (get-in cur-node [:light-state :pubkey]) saved-pub "anon")
                target-lock-id (str "bitecho-node-" target-sub "-" target-pub)]
            (when (not= cur-lock-id target-lock-id)
              (start-browser-tab-lock! node-atom)))
          (browser-shell/notify-ui-listeners!)
          (let [hw-locked? (nil? (get-in @node-atom [:keypair :private-key]))]
            (-> clean-loaded
                (assoc :pubkey saved-pub
                       :address saved-addr
                       :hardwareLocked hw-locked?))))
        loaded))))

(defn recover-from-yubikey
  "Recovers identity from WebAuthn assertion/userHandle without generating silent random identity.
   Recognizes both top-level {:public-hex ...} and nested {:identity {:public-hex ...}} redacted shapes,
   normalizes to canonical 88-char SPKI :public-hex, and never overwrites an already-unlocked
   active-node-atom :private-key with nil (BIP-010 P-WEB-1).
   Fails closed with {:ok false :error 'recovery-failed'} if recovery input is missing or invalid."
  [seed-or-opts]
  (let [raw-bytes? (or (instance? js/Uint8Array seed-or-opts)
                       (and (exists? js/ArrayBuffer)
                            (or (instance? js/ArrayBuffer seed-or-opts)
                                (.isView js/ArrayBuffer seed-or-opts))))
        js-obj? (and (some? seed-or-opts) (= "object" (js* "typeof ~{}" seed-or-opts)) (not (map? seed-or-opts)))
        gget-any (fn [o & ks] (when o (some #(gobj/get o %) ks)))
        prf-first (fn [o] (when o (or (gobj/get o "first") (some-> (gobj/get o "results") (gobj/get "first")))))
        opts-map (cond raw-bytes? {:user-handle seed-or-opts}
                       (map? seed-or-opts) seed-or-opts
                       (some? seed-or-opts) (js->clj seed-or-opts :keywordize-keys true))
        existing-ident (when (map? opts-map)
                         (or (when (map? (:identity opts-map)) (:identity opts-map))
                             (when (:public-hex opts-map) opts-map)))
        prf-out (or (when js-obj?
                      (or (gget-any seed-or-opts "prfOutput" "prf_output" "prf-output")
                          (when-let [cer (or (gget-any seed-or-opts "clientExtensionResults" "client_extension_results" "extensions")
                                             (when-let [f (gobj/get seed-or-opts "getClientExtensionResults")]
                                               (when (fn? f) (.call f seed-or-opts))))]
                            (prf-first (or (gobj/get cer "prf") cer)))
                          (prf-first (gobj/get seed-or-opts "prf"))
                          (some-> (gobj/get seed-or-opts "results") (gobj/get "first"))))
                    (when (map? opts-map)
                      (or (schema/kget opts-map :prf-output :prfOutput :prf_output)
                          (some #(get-in opts-map %)
                                [[:results :first] [:prf :results :first] [:extensions :prf :results :first]
                                 [:clientExtensionResults :prf :results :first] [:client-extension-results :prf :results :first]]))))
        user-handle (or (when raw-bytes? seed-or-opts)
                        (when js-obj?
                          (or (gget-any seed-or-opts "userHandle" "user_handle")
                              (gget-any (gobj/get seed-or-opts "response") "userHandle" "user_handle")))
                        (when existing-ident (schema/kget existing-ident :user-handle :seed))
                        (when (map? opts-map)
                          (or (schema/kget opts-map :user-handle :userHandle :user_handle :seed-bytes :seedBytes :seed_bytes)
                              (some #(get-in opts-map [:response %]) [:userHandle :user-handle :user_handle])))
                        (when (or (string? seed-or-opts) (sequential? seed-or-opts)) seed-or-opts))
        stage1-diag (when (map? opts-map) (:diagnostics opts-map))
        stage1-failed? (and (map? opts-map) (false? (:ok opts-map)))
        input-shape (cond
                      (nil? seed-or-opts) "nil"
                      stage1-failed? "stage1-failed-result"
                      raw-bytes? "raw-bytes"
                      (some? user-handle) "assertion-or-user-handle"
                      (some? prf-out) "prf-output"
                      (and existing-ident (:public-hex existing-ident)) "redacted-identity-double-recovery"
                      (map? opts-map) (str "map-keys:" (str/join "," (sort (map name (keys opts-map)))))
                      :else "other")
        raw-recovered (cond
                        stage1-failed? nil

                        (some? user-handle)
                        (webauthn/recover-seed-from-assertion
                         (if (map? opts-map)
                           (assoc opts-map :user-handle user-handle)
                           {:user-handle user-handle}))

                        (some? prf-out)
                        (webauthn/derive-identity-from-prf prf-out)

                        (and existing-ident (:public-hex existing-ident))
                        existing-ident

                        :else nil)
        recovered (when raw-recovered
                    (webauthn/normalize-recovered-identity raw-recovered))
        rec-pk (when (map? recovered) (:public-hex recovered))
        rec-pk-len (if (string? rec-pk) (count rec-pk) 0)
        rec-pk-fmt (cond (= rec-pk-len 88) "88-char-spki-hex"
                         (= rec-pk-len 64) "64-char-raw-hex"
                         :else "none")
        merged-diag (merge (or stage1-diag (webauthn/inspect-assertion-diagnostics seed-or-opts))
                           {:second-call-ran true
                            :second-call-input-shape input-shape
                            :recovered-key-length rec-pk-len
                            :recovered-key-format rec-pk-fmt})]
    (if-not recovered
      (let [fail-stage (or (when stage1-failed? (:failure-stage opts-map))
                           (if raw-recovered "normalize-recovered-identity" "recover-from-yubikey"))
            fail-reason (or (when stage1-failed? (:failure-reason opts-map))
                            (cond
                              (nil? seed-or-opts) "nil-input-to-recover-from-yubikey"
                              (and (nil? user-handle) (nil? prf-out) (nil? existing-ident))
                              (str "no-user-handle-prf-or-public-hex-in-input (" input-shape ")")
                              (nil? raw-recovered) (str "seed-derivation-returned-nil (" input-shape ")")
                              :else (str "normalize-recovered-identity-returned-nil (raw-public-hex-len="
                                         (count (str (:public-hex raw-recovered))) ")")))]
        (clj->js {:ok false
                  :error "recovery-failed"
                  :failure-stage fail-stage
                  :failure-reason fail-reason
                  :diagnostics (assoc merged-diag
                                      :failure-stage fail-stage
                                      :failure-reason fail-reason)}))
      (let [applied (or (apply-hardware-identity! recovered) recovered)]
        (clj->js (assoc (browser-cli/redact-for-js applied)
                        :ok true
                        :diagnostics merged-diag))))))

(declare accept-channel-offer)

(defn approve-offer-cmd
  "Approves a pending offer in the Human Anchor queue and accepts any matching live channel offer."
  [offer-id & [opts]]
  (let [id (str offer-id)
        opts-map (when opts (js->clj opts :keywordize-keys true))
        na @browser-cli/active-node-atom
        live-offer? (and na (some? (browser-cli/ls-get na :pending-offers id)))]
    (if (and live-offer? (nil? (get-in @na [:keypair :private-key])))
      (clj->js {:ok false
                :error "hardware-unlock-required"
                :dashboard (browser-cli/redact-for-js (hub-fed/anchor-dashboard-view (browser-cli/current-anchor-state)))})
      (let [[new-state effects] (hub-fed/approve-offer (browser-cli/current-anchor-state) id opts-map)]
        (when live-offer?
          (accept-channel-offer na id))
        (browser-cli/commit-anchor-res! new-state {:effects effects})))))

(defn init-node
  "Initializes a new browser light-node state atom and records it in active-node-atom."
  ([] (init-node nil))
  ([opts]
   (let [opts-map (browser-cli/js-opts->map opts)
         opt (fn [& ks] (apply schema/kget opts-map ks))
         node-id (or (opt :peer-id :peerId) (str "browser-" (fressian/bytes->hex (crypto/random-bytes 4))))
         explicit-subnet-id (opt :explicit-subnet-id :explicitSubnetId)
         default-subnet-id (or (opt :default-subnet-id :defaultSubnetId :subnet-id :subnetId) config/default-network-uri)
         raw-subnet-id (or explicit-subnet-id default-subnet-id)
         reset-network-state? (boolean (opt :reset-network-state? :resetNetworkState))
         relay-url (or (opt :relay-url :relayUrl)
                       (when (and (exists? js/window) (exists? js/URLSearchParams) (some? (.-location js/window)))
                         (try
                           (let [params (js/URLSearchParams. (.-search (.-location js/window)))]
                             (or (.get params "relay-url") (.get params "relayUrl")))
                           (catch :default _ nil))))
         sync-interval-ms (opt :sync-interval-ms :syncIntervalMs)
         stall-threshold-ms (opt :stall-threshold-ms :stallThresholdMs)
         custom-bootstrap (let [b (:bootstrap opts-map)
                                vals-opt (:validators opts-map)]
                            (cond
                              (map? b) (if vals-opt (assoc b :validators vals-opt) b)
                              (some? vals-opt) (assoc browser-cli/default-bootstrap-descriptor :validators vals-opt)
                              :else browser-cli/default-bootstrap-descriptor))
         active-net (or (config/resolve-network-uri opts-map)
                        (config/resolve-network-uri custom-bootstrap)
                        config/default-network-uri)
         keypair (crypto/generate-keypair)
         x25519 (sealed/generate-x25519-keypair)
         pubkey-hex (fressian/bytes->hex (:public-key keypair))
         subscribe-subnets (opt :subscribe-subnets :subscribeSubnets :subscribed-subnets :subscribedSubnets)
         require-pqc? (boolean (opt :require-pqc? :requirePqc))
         require-pqc-id? (boolean (opt :require-pqc-identity? :requirePqcIdentity))
         principal-id (opt :principal-id :principalId)
         sig-alg (opt :sig-alg :sigAlg)
         trusted-auths (opt :trusted-authority-pubkeys :trustedAuthorityPubkeys)
         init-light (hub-pers/init-light-state {:pubkey-hex pubkey-hex}
                                               (cond-> {:subnet-id raw-subnet-id
                                                        :network-uri active-net
                                                        :bootstrap custom-bootstrap
                                                        :economy-enabled? true
                                                        :burn-floor 100
                                                        :autonomous? false}
                                                 (some? subscribe-subnets) (assoc :subscribe-subnets subscribe-subnets)
                                                 require-pqc? (assoc :require-pqc? true)
                                                 require-pqc-id? (assoc :require-pqc-identity? true)
                                                 principal-id (assoc :principal-id principal-id)
                                                 sig-alg (assoc :sig-alg sig-alg)))
         subnet-id (:subnet-id init-light)
         tr-boot (browser-cli/verify-browser-boot-trusted-root opts-map)
         _ (when-not (:ok? tr-boot)
             (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
               (swap! browser-cli/browser-runtime-atom
                      (fn [rt]
                        (-> rt
                            (assoc-in [:updater :last-error] err-k)
                            (update-in [:updater :diagnostics :dropped] browser-cli/inc0)
                            (update-in [:updater :diagnostics :causes err-k] browser-cli/inc0))))
               (throw (ex-info (str "Trusted-root boot verification failed: " (name err-k))
                               {:error err-k :effects (:effects tr-boot)}))))
         light-st (cond-> (assoc init-light
                                 :trusted-root {:digest (:digest tr-boot)
                                                :release-generation (:release-generation tr-boot)
                                                :app-release-cid (:app-release-cid tr-boot)}
                                 :petnames relay-pool/default-petnames
                                 :petname-meta {}
                                 :ephemeral-node? true
                                 :max-epoch-skew (:wire/default-max-epoch-skew crypto/protocol-skew-policy))
                    relay-url (assoc :relay-url relay-url)
                    (coll? trusted-auths) (assoc :trusted-authority-pubkeys (vec trusted-auths)))
         conn-state (browser/initial-conn-state {:peer-id node-id :subnet-id subnet-id})
         mesh-conns (relay-pool/initial-mesh-conns-state)
         node-slot (:node-seq (swap! browser-cli/browser-runtime-atom update :node-seq browser-cli/inc0))
         node-atom (browser-cli/runtime-cursor-path [:nodes node-slot])
         bsh (browser-shell/create-browser-shell
              {:principal-id (or principal-id pubkey-hex)
               :allow-memory-only? true
               :key-provider (browser-cli/active-browser-key-provider {:keypair keypair :light-state light-st})
               :on-cas (fn [{:keys [op cid bytes meta cb]}]
                         (case op
                           :put-chunk (browser/persist-blob-cache-entry! cid bytes meta cb)
                           :delete-chunk (browser/delete-blob-cache-entry! cid cb)
                           nil))
               :on-telemetry (fn [t-fx]
                               (when-let [c (or (:cause t-fx) (get-in t-fx [:diagnostic :code]) (:op t-fx))]
                                 (browser/record-browser-cache-diagnostic! c node-atom (:detail t-fx))))})
         rt (runtime/create-runtime light-st bsh)
         bsh-handlers (kernel-exec/make-shell-exec-handlers bsh)
         step-runtime! #(kernel-exec/step-and-exec!
                         (:state-atom rt) kernel/step-one % bsh-handlers
                         {:on-diagnose! (fn [d]
                                          (browser/record-browser-cache-diagnostic!
                                           (or (:code d) :diagnose) node-atom d))})
         init-node-state (relay-pool/apply-browser-env2-opts
                          (cond-> {:peer-id node-id
                                   :subnet-id subnet-id
                                   :explicit-subnet-id explicit-subnet-id
                                   :default-subnet-id default-subnet-id
                                   :reset-network-state? reset-network-state?
                                   :relay-url relay-url
                                   :sync-interval-ms sync-interval-ms
                                   :stall-threshold-ms stall-threshold-ms
                                   :keypair keypair
                                   :x25519 x25519
                                   :conn conn-state
                                   :mesh-conns mesh-conns
                                   :node-slot node-slot
                                   :browser-shell bsh
                                   :runtime rt
                                   :step-runtime! step-runtime!
                                   :shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id node-id})
                                   :auto-sync (sync-core/init-sync-state
                                               (cond-> {:generation 1}
                                                 sync-interval-ms (assoc :interval-ms sync-interval-ms)
                                                 stall-threshold-ms (assoc :stall-threshold-ms stall-threshold-ms)))
                                   :instance-lock (lock-core/init-lock-state
                                                   {:mode :web-lock
                                                    :lock-id (str "bitecho-node-"
                                                                  (or (:subnet-id light-st) (:subnet-id opts-map) config/default-network-uri)
                                                                  "-"
                                                                  (or (:pubkey light-st) "anon"))
                                                    :self-id (str "tab-" (.now js/Date))
                                                    :runtime "browser"
                                                    :generation 1})
                                   :light-state light-st
                                   :petnames relay-pool/default-petnames
                                   :petname-meta {}
                                   :chat-history []
                                   :active-channels {}
                                   :p2p-channels {}
                                   :state-root
                                   (reduce (fn [r spec]
                                             (first (state-root/register-resource-registry r spec)))
                                           (state-root/register-persistence-sanitizer
                                            (state-root/init-state-root {:node-id (or (:pubkey light-st) "browser") :runtime :browser})
                                            browser/sanitize-state-for-persistence)
                                           [{:registry/name :shell/p2p-channels
                                             :registry/bound {:max-entries state-root/default-max-p2p-peers :max-bytes nil :eviction :oldest}
                                             :registry/reaper {:on-close true :on-overwrite true}
                                             :registry/destroy! (fn [entry]
                                                                  (relay-pool/close-p2p-channel-and-transport! entry))}
                                            {:registry/name :shell/active-channels
                                             :registry/bound {:max-entries 32 :max-bytes nil :eviction :reconnect-reset}
                                             :registry/reaper {:on-reconnect true}
                                             :registry/destroy! (fn [^js ch]
                                                                  (when ch (try (.close ch) (catch :default _ nil))))}])
                                   :sessions {}
                                   :inbox []
                                   :outbox []
                                   :burned-ech 0
                                   :autonomous? false}
                            require-pqc? (assoc :require-pqc? true)
                            require-pqc-id? (assoc :require-pqc-identity? true)
                            (coll? trusted-auths) (assoc :trusted-authority-pubkeys (vec trusted-auths)))
                          opts-map)
         _ (reset! node-atom init-node-state)]
     (reset! browser-cli/active-node-atom node-atom)
     (when (some? (get-in @node-atom [:keypair :private-key]))
       (browser-cli/hydrate-browser-live-mldsa65! node-atom))
     ;; BIP-025 (V-RT5): Trigger v1->v2 IDB blob migration before any persist-state overwrite can occur.
     (when-not (false? (:restore-persisted? opts-map))
       (try
         (browser/load-persisted-state
          (fn [err _loaded]
            (when err
              (browser/record-browser-cache-diagnostic! :browser-cache-persist-failed (str err)))))
         (catch :default e
           (browser/record-browser-cache-diagnostic! :browser-cache-persist-failed (str e)))))
     (start-browser-tab-lock! node-atom)
     (let [defer-conn? (boolean (schema/kget opts-map :defer-connect? :deferConnect))]
       (when (and (not defer-conn?) (not (false? (:auto-sync? opts-map))))
         (start-browser-auto-sync! node-atom))
       (when (:persist? opts-map)
         (browser-cli/save-state-to-indexed-db node-atom))
       (when (and (not defer-conn?)
                  (not (false? (:relay-poll? opts-map))))
         (start-browser-relay-poll! node-atom)))
     (browser-shell/notify-ui-listeners!)
     node-atom)))

(defn start-browser-relay-poll!
  "Idempotently starts HTTP relay chain-state fetch and 1s gated `/relay/v1/poll` loop
   (honoring `browser/should-poll-http-relay?` so WebRTC open suppresses redundant HTTP polls).
   Called from `init-node` when not deferred and from `connect-mesh` on connect/reconnect."
  [node-atom]
  (when (and node-atom @node-atom (nil? (:relay-poll-timer @node-atom)) (exists? js/fetch))
    (let [relay-url (:relay-url @node-atom)
          relay-urls (browser/select-browser-relay-urls relay-url)]
      (when relay-url
        (browser-shell/fetch-relay-chain-state! relay-url {:node-atom node-atom}))
      (let [saved-mseq (or (get-in @node-atom [:light-state :relay-since-seq])
                           (some-> (browser-cli/safe-local-storage-get "relay-since-seq") js/parseInt)
                           0)
            saved-bseq (or (get-in @node-atom [:light-state :relay-since-broadcast-seq])
                           (some-> (browser-cli/safe-local-storage-get "relay-since-broadcast-seq") js/parseInt)
                           0)
            _ (swap! node-atom assoc :relay-poll
                     {:active-relay-idx 0
                      :since-mseq (long (if (and saved-mseq (not (js/isNaN saved-mseq))) saved-mseq 0))
                      :since-bseq (long (if (and saved-bseq (not (js/isNaN saved-bseq))) saved-bseq 0))
                      :polling? false
                      :poll-gate nil})
            poll-get #(get-in @node-atom [:relay-poll %])
            current-relay-url (fn [] (nth relay-urls (mod (or (poll-get :active-relay-idx) 0) (count relay-urls))))
            record-poll-failure!
            (fn [r-url emsg]
              (when (browser-cli/deref-safe node-atom)
                (swap! node-atom
                       (fn [curr]
                         (-> curr
                             (update-in [:relay-poll :active-relay-idx] browser-cli/inc0)
                             (update :light-state fx/record-diag :broadcast-poll-failed)
                             (assoc-in [:light-state :diagnostics :last-error] (str "broadcast-poll-failed:" emsg)))))
                (browser-cli/emit-diagnose-event! node-atom
                                                  {:fx/type :fx/diagnose
                                                   :kind :broadcast-poll-failed
                                                   :reason :broadcast-poll-failed
                                                   :relay-url r-url
                                                   :error (str emsg)})))
            poll-tick!
            (fn poll-tick! []
              (when-let [cur-node @node-atom]
                (let [mesh-diag (relay-pool/summarize-mesh-diagnostics (:mesh-conns cur-node))
                      gate-input (when-not (:force-boot-catchup? cur-node) (poll-get :poll-gate))
                      gate-res (browser/should-poll-http-relay?
                                gate-input
                                {:conn-phase (get-in cur-node [:conn :phase])
                                 :open-mesh-peers (count (:open-peers mesh-diag))
                                 :instance-role (get-in cur-node [:instance-lock :role])})]
                     ;; Commit poll-gate whenever no poll is needed (e.g. WebRTC recovery updates
                     ;; :last-webrtc-open?) OR privkey is unlocked; only withhold when poll needed & locked.
                  (let [cur-priv (get-in cur-node [:keypair :private-key])]
                    (when (or (not (:poll? gate-res)) (some? cur-priv))
                      (swap! node-atom
                             (fn [n]
                               (cond-> (assoc-in n [:relay-poll :poll-gate] (:next-state gate-res))
                                 (:force-boot-catchup? cur-node) (dissoc :force-boot-catchup?))))))
                  (when-let [diag (:diagnose gate-res)]
                    (browser-cli/inc-ls-diag! node-atom :webrtc-to-http-fallback)
                    (browser-cli/emit-diagnose-event! node-atom (assoc diag :fx/type :fx/diagnose :kind :webrtc-to-http-fallback)))
                  (when (:poll? gate-res)
                    (let [prev (kernel-exec/swap-transition!
                                node-atom
                                (fn [st] [(assoc-in st [:relay-poll :polling?] true) (:relay-poll st)]))]
                      (when-not (:polling? prev)
                        (let [st (:light-state cur-node)
                              pk-hex (or (:pubkey st)
                                         (when-let [pb (get-in cur-node [:keypair :public-key])]
                                           (fressian/bytes->hex pb)))
                              privkey (:private-key (:keypair cur-node))
                              r-url (current-relay-url)]
                          (if-not privkey
                            (swap! node-atom assoc-in [:relay-poll :polling?] false)
                            (-> (browser-shell/poll-relay-envelopes!
                                 r-url pk-hex privkey
                                 (cond-> {:since-seq (poll-get :since-mseq)
                                          :since-broadcast-seq (poll-get :since-bseq)
                                          :subnets (vec (sort (hub-common/effective-subscribed-subnets st)))
                                          :timeout-ms 2000
                                          :node-atom node-atom}
                                   (browser-cli/browser-synced-epoch node-atom) (assoc :poll-epoch (browser-cli/browser-synced-epoch node-atom))))
                                (.then (fn [poll-res]
                                         (try
                                           (if (false? (:ok poll-res))
                                             (record-poll-failure! r-url (or (:error poll-res) "relay-poll-failed"))
                                             (let [msgs (or (:messages poll-res) [])
                                                   bcasts (or (:broadcasts poll-res) [])
                                                   all-items (concat msgs bcasts)
                                                   new-mseq (when (seq msgs)
                                                              (let [last-m (last msgs)]
                                                                (some-> (schema/kget last-m :relay_seq :relay-seq) long)))
                                                   new-bseq (when (seq bcasts)
                                                              (let [last-b (last bcasts)]
                                                                (some-> (schema/kget last-b :broadcast_seq :broadcast-seq) long)))
                                                   cur-poll (:relay-poll
                                                             (swap! node-atom
                                                                    (fn [n]
                                                                      (let [p (cond-> (or (:relay-poll n) {})
                                                                                new-mseq (assoc :since-mseq new-mseq)
                                                                                new-bseq (assoc :since-bseq new-bseq))]
                                                                        (-> n
                                                                            (assoc :relay-poll p)
                                                                            (assoc-in [:light-state :relay-since-seq] (:since-mseq p))
                                                                            (assoc-in [:light-state :relay-since-broadcast-seq] (:since-bseq p)))))))
                                                   mseq-val (:since-mseq cur-poll)
                                                   bseq-val (:since-bseq cur-poll)]
                                               (when (or (seq msgs) (seq bcasts))
                                                 (browser-cli/persist-node-state! @node-atom)
                                                 (browser-cli/safe-local-storage-set! "relay-since-seq" (str mseq-val))
                                                 (browser-cli/safe-local-storage-set! "relay-since-broadcast-seq" (str bseq-val)))
                                               (doseq [item all-items]
                                                 (let [env-raw (schema/kget item :envelope_hex :envelope)
                                                       wire-bytes (when env-raw
                                                                    (try (basalt/hex->bytes (str env-raw)) (catch :default _ nil)))]
                                                   (when wire-bytes
                                                     (handle-inbound-wire-envelope! node-atom wire-bytes))))
                                               (when (or (seq msgs) (seq bcasts))
                                                 (browser-shell/ack-relay-envelopes!
                                                  r-url pk-hex privkey mseq-val
                                                  (cond-> {:ack-broadcast-seq bseq-val :node-atom node-atom}
                                                    (browser-cli/browser-synced-epoch node-atom) (assoc :poll-epoch (browser-cli/browser-synced-epoch node-atom)))))))
                                           (finally
                                             (swap! node-atom assoc-in [:relay-poll :polling?] false)))))
                                (.catch (fn [err]
                                          (record-poll-failure! r-url (or (when err (.-message err)) err "poll-exception"))
                                          (swap! node-atom assoc-in [:relay-poll :polling?] false))))))))))))]
        (poll-tick!)
        (let [t (js/setInterval poll-tick! 1000)]
          (when (and t (fn? (aget t "unref")))
            (.call (aget t "unref") t))
          (swap! node-atom assoc :relay-poll-timer t))))))

(defn route-browser-envelope!
  "Routes an outgoing envelope with unconditional dual-fanout for broadcasts (BIP-020 Catch 2)
   and zero silent `.send` catch blocks (Rule 5).
   Returns `{:mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error}`."
  [node-atom env]
  (let [record-p2p-send-failed!
        (fn [reason peer-id]
          (browser-cli/inc-ls-diag! node-atom :p2p-send-failed)
          (browser-cli/emit-diagnose-event! node-atom (cond-> {:fx/type :fx/diagnose :kind :p2p-send-failed :reason reason}
                                                        peer-id (assoc :peer-id peer-id))))
        mesh-fallback! #(assoc (browser-shell/send-to-all-channels! node-atom env) :p2p-direct? false :p2p-peers-targeted 0)]
    (cond
      (hub-dispatch/env-routing-hint env :p2p-broadcast?)
      (let [open-chans (into [] (keep (fn [e] (when-let [dc (:channel e)] (when (= (.-readyState dc) "open") dc)))
                                      (vals (or (:p2p-channels @node-atom) {}))))
            wire-bytes (browser-shell/encode-browser-wire-envelope! node-atom env nil)
            p2p-sent (reduce (fn [acc dc]
                               (try (.send dc wire-bytes) (inc acc)
                                    (catch :default err
                                      (record-p2p-send-failed! (str "p2p-broadcast-send-failed:" err) nil)
                                      acc)))
                             0 open-chans)
            ;; BIP-020 Catch 2: ALWAYS fan out unconditionally to validator mesh/relay as well
            mesh-res (browser-shell/send-to-all-channels! node-atom env)]
        {:mesh-submitted? (boolean (:mesh-submitted? mesh-res))
         :p2p-direct? (pos? p2p-sent)
         :mesh-peers-targeted (schema/long0 (:mesh-peers-targeted mesh-res))
         :p2p-peers-targeted p2p-sent
         :error (when-not (or (:mesh-submitted? mesh-res) (pos? p2p-sent))
                  (or (:error mesh-res) "broadcast-fanout-failed"))})

      (hub-dispatch/env-routing-hint env :p2p-direct?)
      (let [peer-pk (hub-common/normalize-pubkey-hex (hub-dispatch/env-routing-hint env :p2p-peer))
            p2p-sid (hub-dispatch/env-routing-hint env :p2p-session-id)
            entry (get-in @node-atom [:p2p-channels peer-pk])
            dc (:channel entry)]
        (if (and dc (= (.-readyState dc) "open"))
          (let [wire-bytes (browser-shell/encode-browser-wire-envelope! node-atom env peer-pk)
                p2p-ok? (try (.send dc wire-bytes) true
                             (catch :default err
                               (record-p2p-send-failed! (str "p2p-direct-send-failed:" err) peer-pk)
                               false))]
            (if p2p-ok?
              (do
                (apply-p2p-liveness-event! node-atom {:type :p2p-tx :peer-pk peer-pk
                                                      :session-id (or p2p-sid (:session-id entry))
                                                      :generation (schema/long0 (:generation entry) 1)
                                                      :expects-ack? (relay-pool/p2p-tx-expects-ack? env)
                                                      :now-ms (.now js/Date)})
                {:mesh-submitted? false :p2p-direct? true :mesh-peers-targeted 0 :p2p-peers-targeted 1 :error nil})
              (mesh-fallback!)))
          (do
            (when p2p-sid
              (set-p2p-channel-state node-atom p2p-sid false {:error "no-direct-route"}))
            (mesh-fallback!))))

      :else (mesh-fallback!))))

(defn- apply-p2p-liveness-event!
  "BUG-WEBRTC-ASYMMETRIC-P2P-FAILOVER: Drives pure single-authority `relay-pool/transition-p2p-liveness`
   on `node-atom` and executes resulting `:close-p2p-peer`, `:downgrade-to-mesh`, and `:diagnose` effects."
  [node-atom event]
  (when (browser-cli/deref-safe node-atom)
    (let [[next-st effs] (relay-pool/transition-p2p-liveness (:p2p-liveness @node-atom) event)]
      (swap! node-atom assoc :p2p-liveness next-st)
      (kernel-exec/exec-effects!
       effs
       {:close-p2p-peer #(browser-cli/close-browser-p2p-peer! node-atom %)
        :downgrade-to-mesh
        #(when-let [sid (:session-id %)]
           (set-p2p-channel-state node-atom sid false
                                  (cond-> {:error (or (:reason %) "p2p-failover")}
                                    (some? (:generation %)) (assoc :generation (:generation %)))))
        :diagnose
        #(let [reason (or (:reason %) :p2p-liveness-diagnose)]
           (browser-cli/inc-ls-diag! node-atom reason)
           (browser-cli/emit-browser-event! node-atom {:type "diagnose" :kind reason :peer-id (:peer-pk %)
                                                       :session-id (:session-id %) :reason (name reason)
                                                       :timestamp-ms (.now js/Date)}))}))))

(defn dial-browser-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel in the browser per Rule 4."
  [node-atom dial-info]
  (when (and node-atom dial-info)
    (let [peer-pk (hub-common/normalize-pubkey-hex (:peer dial-info))
          sid (:session-id dial-info)
          existing-entry (get-in @node-atom [:p2p-channels peer-pk])
          existing-dc (:channel existing-entry)]
      (if (and existing-dc (= (.-readyState existing-dc) "open"))
        (set-p2p-channel-state node-atom sid true nil)
        (let [raw-candidates (or (:remote-candidates dial-info) [])
              disco-st (get-in @node-atom [:conn :disco])
              disco-plan (when disco-st
                           (disco/plan-dial-targets disco-st peer-pk :browser raw-candidates))
              _ (when (seq (:effects disco-plan))
                  (swap! node-atom
                         (fn [st]
                           (reduce (fn [acc eff]
                                     (fx/record-diag acc (or (:reason eff) :disco-diagnose)))
                                   st
                                   (:effects disco-plan)))))
              candidates (if (and disco-plan (seq (:targets disco-plan)))
                           (:targets disco-plan)
                           raw-candidates)
              parsed-candidates (keep #(hub-msg/parse-p2p-candidate % nil) candidates)
              udp-candidates (vec (filter #(= :udp (or (:transport %) :udp)) parsed-candidates))
              cand (first udp-candidates)]
          (if-not cand
            (set-p2p-channel-state node-atom sid false {:error "no-valid-candidates"})
            (let [p2p-conn-atom (rt-adapter/make-atom-cursor node-atom [:p2p-dial-conns peer-pk])
                  tr-name (name (or (:transport cand) :udp))
                  target-url (str tr-name "://" (:host cand) ":" (:port cand))
                  answer-sdp (browser/format-p2p-sdp-answer dial-info udp-candidates)
                  res (browser/connect-webrtc!
                       p2p-conn-atom
                       {:peer-id peer-pk
                        :target-url target-url
                        :answer-sdp answer-sdp
                        :channel-label "bitecho-p2p"
                        :dispatch! (fn [ev eff-fn]
                                     (browser/dispatch-p2p-dial-conn-event!
                                      node-atom
                                      peer-pk
                                      ev
                                      eff-fn
                                      {:subnet-id (:subnet-id @node-atom)
                                       :max-conns state-root/default-max-p2p-peers}))
                        :on-diagnose (fn [eff]
                                       (when (and (= :ignored-stale (:kind eff))
                                                  (not (:counted? eff)))
                                         (swap! node-atom update :light-state hub-common/bump-diag :ignored-stale)))
                        :on-close (fn [{:keys [generation]}]
                                    (browser/cleanup-p2p-dial-conn! node-atom peer-pk generation))
                        :on-open
                        (fn [{:keys [channel transport generation]}]
                          (let [st-snap @node-atom
                                my-gen (relay-pool/next-p2p-peer-generation
                                        (:p2p-channels st-snap)
                                        (:p2p-liveness st-snap)
                                        peer-pk)
                                new-entry {:channel channel
                                           :transport transport
                                           :conn-atom p2p-conn-atom
                                           :dial-gen generation
                                           :dial-peer-key peer-pk
                                           :session-id sid
                                           :generation my-gen}
                                effs (kernel-exec/swap-transition!
                                      node-atom
                                      (fn [st]
                                        (let [cur (or (:p2p-channels st) {})
                                              order (or (::p2p-order (meta cur)) (vec (keys cur)))
                                              [reg' fx] (state-root/admit-bounded-peer
                                                         {:entries cur :order order}
                                                         peer-pk
                                                         new-entry
                                                         {:max-peers state-root/default-max-p2p-peers
                                                          :registry-name :shell/p2p-channels})]
                                          [(assoc st :p2p-channels (with-meta (:entries reg') {::p2p-order (:order reg')}))
                                           fx])))]
                            (kernel-exec/exec-effects!
                             effs
                             {:close-peer #(when (:error (relay-pool/close-p2p-channel-and-transport! (:entry %)))
                                             (swap! node-atom update :light-state hub-common/bump-diag :p2p-transport-close-failed))
                              :diagnose #(swap! node-atom update :light-state hub-common/bump-diag (:reason %))})
                            (try
                              (.addEventListener channel "close"
                                                 (fn [_]
                                                   (let [cur-gen (schema/long0 (get-in @node-atom [:p2p-channels peer-pk :generation]))]
                                                     (if (and (pos? cur-gen) (< my-gen cur-gen))
                                                       (swap! node-atom update :light-state hub-common/bump-diag :ignored-stale)
                                                       (do
                                                         (browser-cli/close-browser-p2p-peer! node-atom {:peer-pk peer-pk :session-id sid :generation my-gen})
                                                         (set-p2p-channel-state node-atom sid false {:error "channel-closed" :generation my-gen}))))))
                              (catch :default _ nil))
                            (let [local-pub (browser-cli/ls-get node-atom :pubkey)
                                  local-priv (get-in @node-atom [:keypair :private-key])
                                  bind-env (hub-msg/build-p2p-link-bind-envelope local-pub local-priv sid)
                                  wire-bytes (browser-shell/encode-browser-wire-envelope! node-atom bind-env peer-pk)]
                              (try (.send channel wire-bytes) (catch :default _ nil)))
                            (apply-p2p-liveness-event! node-atom {:type :p2p-open
                                                                  :peer-pk peer-pk
                                                                  :session-id sid
                                                                  :generation my-gen
                                                                  :now-ms (.now js/Date)})
                            (set-p2p-channel-state node-atom sid true {:transport tr-name :generation my-gen})))
                        :on-deliver-message
                        (fn [env]
                          (apply-p2p-liveness-event! node-atom {:type :p2p-rx
                                                                :peer-pk peer-pk
                                                                :session-id sid
                                                                :generation (schema/long0 (get-in @node-atom [:p2p-channels peer-pk :generation]) 1)
                                                                :now-ms (.now js/Date)})
                          (handle-inbound-wire-envelope! node-atom env))})]
              (when-not (:ok? res)
                (set-p2p-channel-state node-atom sid false {:error (or (:error res) "p2p-dial-failed")}))
              res)))))))

(defn handle-inbound-wire-envelope!
  "Processes an incoming wire envelope, updates light state, handles decrypted messages,
   and replies over the WebRTC mesh DataChannel."
  [node-atom env]
  (when (and node-atom env)
    (let [decode-res (if (and (not (map? env)) (fressian/bytes? env))
                       (relay-pool/decode-browser-wire-bounded env)
                       {:ok? true
                        :value env
                        :env2-kind (relay-pool/classify-inbound-env2-event env)})
          env-val (:value decode-res)]
      (if-not (true? (:ok? decode-res))
        (do
          (swap! node-atom relay-pool/record-inbound-wire-decode-failure decode-res)
          (browser-cli/emit-browser-event! node-atom (assoc (:diagnose decode-res) :timestamp-ms (.now js/Date)))
          nil)
        (let [env env-val
              env2-kind (:env2-kind decode-res)
              bind-info (hub-dispatch/unwrap-p2p-link-bind-frame env)]
          (cond
            (and (map? env) (= :rpc-res (schema/kget env :type :bitecho/type)))
            (do
              (swap! node-atom relay-pool/record-browser-inbound-env2-event
                     env env2-kind nil
                     {:authenticated? false})
              (browser-cli/resolve-wire-rpc! node-atom env))

            bind-info
            (let [{:keys [v2? valid-v2?] bind-ev :event} bind-info
                  sender-pk (when (map? bind-ev) (hub-common/normalize-pubkey-hex (:sender bind-ev)))
                  alias-reg (browser-cli/ls-get node-atom :rotation-registry)
                  from-ok? (relay-pool/p2p-link-bind-outer-from-matches? v2? (:from env) sender-pk alias-reg)
                  sid (:session-id bind-ev)
                  sess (when sid (browser-cli/ls-get node-atom :sessions sid))
                  verified? (boolean (and valid-v2? (map? bind-ev) (hub-msg/verify-p2p-link-bind bind-ev)))]
              (if-not (and v2? valid-v2? from-ok?)
                (let [reason (if-not v2? :env2-v1-wire-retired :p2p-signaling-rejected)]
                  (swap! node-atom #(cond-> (relay-pool/bump-browser-env2-counter % :env2-rejected-count)
                                      (not v2?) (relay-pool/bump-browser-env2-counter :env2-v1-wire-retired)))
                  (browser-cli/inc-ls-diag! node-atom :p2p-signaling-rejected)
                  (browser-cli/emit-browser-event! node-atom {:fx/type :fx/diagnose
                                                              :reason reason
                                                              :peer sender-pk :session-id sid :timestamp-ms (.now js/Date)}))
                (let [pin-env (assoc bind-ev :from (or sender-pk (:from env)))
                      updated (swap! node-atom relay-pool/record-browser-inbound-env2-event
                                     pin-env env2-kind nil {:authenticated? verified?})]
                  (cond
                    (:last-env2-downgrade-rejected? updated)
                    (browser-cli/emit-browser-event! node-atom {:fx/type :fx/diagnose
                                                                :reason (or (:last-env2-downgrade-reason updated) :env2-v1-wire-retired)
                                                                :peer sender-pk :session-id sid :timestamp-ms (.now js/Date)})
                    (relay-pool/p2p-link-bind-admissible? sess sender-pk verified?)
                    (do (apply-p2p-liveness-event! node-atom {:type :p2p-open :session-id sid :peer sender-pk :now-ms (.now js/Date)})
                        (set-p2p-channel-state node-atom sid true nil))
                    :else (browser-cli/inc-ls-diag! node-atom :p2p-signaling-rejected)))))

            :else
            (let [node @node-atom
                  privkey (browser-cli/node-privkey node)
                  st (:light-state node)
                  now-ms (.now js/Date)
                  iso-ts (.toISOString (js/Date.))
                  locked? (= :webauthn-locked (kp/security-tier (browser-cli/active-browser-key-provider node)))
                  res (hub-dispatch/handle-wire-payload st env privkey
                                                        {:now-ms now-ms
                                                         :skip-keybox-fetch? (and locked? (not (map? (:kem-member-keys node))))})
                  _ (browser-shell/exec-browser-cache! (:cache-effects res) node-atom)
                  new-st (:state res)
                  proj (relay-pool/project-inbound-wire-events
                        {:prev-st st :new-st new-st :stdout-events (:stdout-events res) :now-ms now-ms})]
              (swap! node-atom (fn [curr]
                                 (let [pnames (or (:petnames curr) (:petnames new-st) relay-pool/default-petnames)]
                                   (-> curr
                                       (assoc :light-state (update new-st :inbox #(vec (or % []))))
                                       (assoc :sessions (:sessions new-st))
                                       (update :chat-history relay-pool/project-inbound-wire-chat-history
                                               (:new-msgs proj) pnames iso-ts)))))
              (doseq [[sid offer] (:new-offers proj)]
                (when-not @browser-cli/anchor-state-atom
                  (browser-cli/init-anchor nil))
                (swap! browser-cli/anchor-state-atom hub-fed/queue-incoming-offer
                       (browser-cli/pending-offer-entry sid offer)))
              (doseq [ev (:pre-routing-events proj)]
                (browser-cli/emit-browser-event! node-atom ev))
              (doseq [reply-env (:net-envelopes res)]
                (route-browser-envelope! node-atom reply-env))
              (when-let [dial-info (:p2p-dial res)]
                (dial-browser-p2p-peer! node-atom dial-info))
              (when (seq (:effects res))
                (browser-shell/execute-browser-wire-keybox-effects! node-atom (:effects res)))
              (doseq [ev (:post-routing-events proj)]
                (browser-cli/emit-browser-event! node-atom ev))
              (doseq [ev (:sci-eval-requests proj)]
                (handle-peer-rpc-sci-request! ev))
              (browser/persist-state!
               (-> (browser/sanitize-state-for-persistence @node-atom)
                   (dissoc :peer-rpc-state :peer-rpc-pending :peer-rpc-responses :peer-rpc-correlate)))
              (browser-shell/notify-ui-listeners!))))))))

(defn- teardown-all-mesh-and-p2p!
  "Wave 13A unified teardown for `disconnect-mesh`, `stop-node`, `connect-mesh`, and
   `reconnect-browser-node!`: clears all timers, tears down all P2P RTCPeerConnections,
   closes all mesh RTCPeerConnections + RTCDataChannels, and cancels redials."
  [na cause]
  (browser-cli/stop-browser-auto-sync! na)
  (browser-cli/clear-mesh-timers!)
  (when (browser-cli/deref-safe na)
    (let [now-ms (.now js/Date)]
      (browser-cli/clear-interval! (:relay-poll-timer @na))
      (when (:redial-state @na)
        (swap! na update :redial-state
               #(first (browser/transition-redial % {:type :disconnect-all :now-ms now-ms}))))
      (apply-p2p-liveness-event! na {:type :reconnect-teardown :now-ms now-ms})
      (browser-shell/close-all-mesh-peer-transports! na cause))))

(defn- on-validator-channel-open!
  "Handles validator DataChannel open: records channel, registers home set, queries chain state, and starts keepalive."
  [node-atom nid dc gen]
  (swap! node-atom assoc-in [:active-channels nid] dc)
  ;; Register home set with devnet nodes when signing key is unlocked
  (if-let [privkey (:private-key (:keypair @node-atom))]
    (let [reg-res (browser-cli/handle-cmd (browser-cli/ls-of node-atom) browser-cli/default-home-set-cmd privkey)
          envs (:net-envelopes reg-res)]
      (swap! node-atom assoc :light-state (:state reg-res))
      (if (seq envs)
        (doseq [env envs]
          (try
            (.send dc (browser-shell/encode-browser-wire-envelope! node-atom env nid))
            (catch :default e
              (browser-cli/emit-diagnose-event! node-atom {:fx/type :fx/diagnose
                                                           :kind :register-home-set-send-failed
                                                           :peer-id nid
                                                           :reason (schema/err-msg e)}))))
        (browser-cli/emit-diagnose-event! node-atom {:fx/type :fx/diagnose
                                                     :kind :register-home-set-empty
                                                     :peer-id nid
                                                     :reason "no-net-envelopes"})))
    (browser-cli/emit-diagnose-event! node-atom {:fx/type :fx/diagnose
                                                 :kind :register-home-set-skipped
                                                 :peer-id nid
                                                 :reason "missing-private-key"}))
  ;; Fast-path 4-of-6 HTTPS/wire chain-state quorum sync (BIP-007 / FOLLOWUP-BROWSER-WEBRTC-RPC-TIMEOUT-FALLBACK):
  ;; Trigger on infra aggregator open (ns1..ns3) rather than standalone validator node1 so wire :chain-state
  ;; hits a peer hosting snapshot aggregation (while send-chain-state-query! below still queries every peer).
  (when (contains? #{"ns1" "ns2" "ns3"} nid)
    (try
      (browser-shell/fetch-relay-chain-state! (browser-cli/default-relay-origin) {:node-atom node-atom})
      (catch :default _ nil)))
  ;; Query chain state from validator so 4-of-6 BFT quorum syncs epoch and account
  (browser-shell/send-chain-state-query! node-atom dc)
  ;; Keepalive + epoch/balance sync every 5s (clear any previous interval for nid first)
  (browser-cli/clear-interval! (get-in @browser-cli/browser-runtime-atom [:keepalive-timers nid]))
  (let [timer-id (js/setInterval (fn []
                                   (if (and dc (= (.-readyState dc) "open"))
                                     (browser-shell/send-chain-state-query! node-atom dc)
                                     (do
                                       (when-let [tid (get-in @browser-cli/browser-runtime-atom [:keepalive-timers nid])]
                                         (browser-cli/clear-interval! tid)
                                         (swap! browser-cli/browser-runtime-atom update :keepalive-timers dissoc nid))
                                       ;; Rule 5: If browser DC closed without onclose transitioning peer, record it loudly
                                       (let [peer-st (get-in @node-atom [:mesh-conns :peers nid])]
                                         (when (and peer-st (= :open (:phase peer-st)))
                                           (browser-shell/dispatch-mesh-peer-event!
                                            node-atom
                                            nid
                                            {:type :close
                                             :generation (long (or gen (:generation peer-st) 0))
                                             :cause "keepalive-detected-closed"
                                             :timestamp-ms (.now js/Date)}
                                            nil)))
                                       (browser-shell/notify-ui-listeners!))))
                                 5000)]
    (swap! browser-cli/browser-runtime-atom assoc-in [:keepalive-timers nid] timer-id))
  (browser-shell/notify-ui-listeners!))

(defn connect-mesh
  "Connects live browser light-node to Bitecho devnet mesh via WebRTC DataChannels.
   Routes all 6 validator connections through single-authority `[:mesh-conns]` inside `node-atom`
   so every ICE disconnect, failure, error, or close is tracked with zero silent losses (Rules 4 & 5)."
  ([] (connect-mesh nil))
  ([opts]
   (let [opts-map (browser-cli/js-opts->map opts)
         cur-node (when-let [na @browser-cli/active-node-atom] @na)
         ls (:light-state cur-node)
         cur-epoch (long (or (schema/kget opts-map :currentEpoch :current-epoch :epoch) (:finalized-epoch ls) (:current-epoch ls) 0))
         tr-boot (browser-cli/verify-browser-boot-trusted-root opts-map)
         boot-sel (browser/resolve-connect-mesh-bootstrap
                   cur-node opts-map browser-cli/default-bootstrap-descriptor
                   config/default-devnet-bootstrap-authorities cur-epoch
                   hub-fed/verify-bootstrap-descriptor)
         v-res (:v-res boot-sel)]
     (cond
       (not (:ok? tr-boot))
       (browser-shell/fail-connect-mesh! :trusted-root-manifest-unavailable (:error tr-boot))

       (not (:ok? v-res))
       (browser-shell/fail-connect-mesh! :untrusted-bootstrap-descriptor (or (:error v-res) "unknown"))

       :else
       (let [node-atom (or @browser-cli/active-node-atom (init-node nil))
             peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
             vis-str (if (and (exists? js/document) (= (.-visibilityState js/document) "hidden")) "hidden" "visible")
             _ (browser-cli/clear-mesh-timers!)
             _ (browser-shell/close-all-mesh-peer-transports! node-atom "connect-mesh-reset")
             st (swap! node-atom
                       #(cond-> (-> %
                                    (relay-pool/apply-browser-env2-opts opts-map)
                                    (assoc :active-channels {}
                                           :user-disconnected? false
                                           :redial-state (browser/initial-redial-state
                                                          {:peers peers
                                                           :timer-generation (inc (schema/long0 (get-in % [:redial-state :timer-generation])))
                                                           :visibility-state vis-str
                                                           :dial-timeout-ms browser/default-redial-dial-timeout-ms
                                                           :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                                           :max-concurrent 2
                                                           :max-attempts 6}))
                                    (assoc-in [:conn :phase] :dialing))
                          (:stale-replaced? boot-sel)
                          (-> (dissoc :trusted-directory-pubkey :trusted-authority-pubkeys)
                              (update :light-state dissoc :trusted-directory-pubkey :trusted-authority-pubkeys)
                              (assoc-in [:light-state :bootstrap] (:descriptor boot-sel))
                              (update :light-state fx/record-diag :stale-persisted-bootstrap-replaced))))
             redial-timer-gen (get-in st [:redial-state :timer-generation])
             _ (start-browser-auto-sync! node-atom)
             _ (when-not (:relay-poll-timer st)
                 (start-browser-relay-poll! node-atom))
             node1 (get relay-pool/default-bootstrap-nodes :node1)
             dial-validator!
             (fn dial-validator! [nid-str ncfg]
               (if (browser-shell/browser-hardware-locked? @node-atom)
                 (browser-cli/inc-ls-diag! node-atom :dtls-dial-deferred-hardware-locked)
                 (let [sdp (browser/format-validator-sdp-answer ncfg)
                       target-url (str "rtc://" (:ip ncfg) ":" (:agent-port ncfg))
                       dial-redial! (fn [ev]
                                      (browser-shell/dispatch-redial-event! node-atom (assoc ev :peer-id nid-str :now-ms (.now js/Date)) dial-validator!))]
                   (browser/connect-webrtc!
                    nil
                    {:peer-id nid-str :target-url target-url :answer-sdp sdp :channel-label "bitecho"
                     :dispatch! #(browser-shell/dispatch-mesh-peer-event! node-atom nid-str %1 %2)
                     :on-open (fn [open-info]
                                (dial-redial! {:type :peer-open :generation (:generation open-info)})
                                (on-validator-channel-open! node-atom nid-str (:channel open-info) (:generation open-info)))
                     :on-close (fn [close-info]
                                 (when-let [tid (get-in @browser-cli/browser-runtime-atom [:keepalive-timers nid-str])]
                                   (try (js/clearInterval tid) (catch :default _ nil))
                                   (swap! browser-cli/browser-runtime-atom update :keepalive-timers dissoc nid-str))
                                 (dial-redial! (cond-> {:type :peer-down} (some? (:generation close-info)) (assoc :generation (:generation close-info))))
                                 (browser-shell/notify-ui-listeners!))
                     :on-diagnose (fn [diag-eff]
                                    (when (contains? #{:ice-disconnected :ice-failed :ice-closed :connection-failed :connection-closed :dial-failed} (:kind diag-eff))
                                      (dial-redial! {:type (if (contains? #{:dial-failed :ice-failed :connection-failed} (:kind diag-eff)) :dial-failed :peer-down)
                                                     :generation (:generation diag-eff)}))
                                    (browser-shell/notify-ui-listeners!))
                     :on-deliver-message #(handle-inbound-wire-envelope! node-atom %)}))))
             relay-origin (browser-cli/default-relay-origin)]
       ;; Dial all 6 validators (node1..ns3) through single-authority redial & mesh-conns
       ;; so single-in-flight dial cap applies to initial dials as well as redials (Wave 13A)
         (let [eff-nodes (or (:nodes (:descriptor boot-sel)) relay-pool/default-bootstrap-nodes)
               now-ms (.now js/Date)]
           (doseq [pid peers :when (get eff-nodes (keyword pid))]
             (browser-shell/dispatch-redial-event!
              node-atom
              {:type :dial-started :peer-id pid :now-ms now-ms}
              #(when-let [ncfg (or (get eff-nodes (keyword %1)) %2)]
                 (dial-validator! %1 ncfg)))))
       ;; Bounded auto-redial tick + HTTPS relay fallback when 0/6 mesh peers are open (BIP-020 Catch 2 & 3)
         (swap! browser-cli/browser-runtime-atom assoc :redial-timer
                (js/setInterval
                 (fn []
                   (when-let [st (browser-cli/deref-safe node-atom)]
                     (when-not (:user-disconnected? st)
                       (let [now-ms (.now js/Date)
                             mesh-summary (relay-pool/summarize-mesh-diagnostics (:mesh-conns st))
                             zero-open? (empty? (:open-peers mesh-summary))]
                         (browser-shell/dispatch-redial-event! node-atom {:type :tick :timer-gen redial-timer-gen :now-ms now-ms} dial-validator!)
                         (swap! node-atom assoc :relay-fallback-active? zero-open?)
                         (when zero-open?
                           (try
                             (browser-shell/fetch-relay-chain-state! relay-origin {:node-atom node-atom})
                             (catch :default err
                               (browser-cli/inc-ls-diag! node-atom :relay-fallback-error)
                               (browser-cli/emit-diagnose-event! node-atom {:fx/type :fx/diagnose :kind :relay-fallback-error :reason (str err)} now-ms))))))))
                 2000))
         (browser-shell/notify-ui-listeners!)
         (clj->js {:ok true
                   :connected false
                   :dialing true
                   :status "connecting"
                   :targetNode "node1"
                   :targetNodes peers
                   :ip (:ip node1)
                   :port (:agent-port node1)}))))))

(defn- commit-hub-cmd-res!
  "Commits a `hub-dispatch/handle-command` result onto `na`: updates `:light-state` &
   `:sessions` (plus optional `update-state-fn`), routes `:net-envelopes`, triggers
   `:p2p-dial` / `:p2p-close-peer`, emits `:stdout-events`, persists, and notifies UI.
   Returns `{:ok? bool :resp resp :out-envs envs}`."
  ([na cmd-res] (commit-hub-cmd-res! na cmd-res nil))
  ([na cmd-res {:keys [route-fn update-state-fn]}]
   (let [new-st (:state cmd-res)
         out-envs (:net-envelopes cmd-res)
         resp (:response cmd-res)
         cmd-ok? (boolean (get resp "ok" true))
         dispatch-fn (or route-fn route-browser-envelope!)]
     (swap! na (fn [curr]
                 (let [base (cond-> (-> curr
                                        (assoc :light-state new-st)
                                        (assoc :sessions (:sessions new-st)))
                              (map? (:kernel cmd-res)) (assoc :kernel (:kernel cmd-res)))]
                   (if update-state-fn (update-state-fn base cmd-ok?) base))))
     (doseq [env out-envs]
       (dispatch-fn na env))
     (when-let [dial-info (:p2p-dial cmd-res)]
       (dial-browser-p2p-peer! na dial-info))
     (when-let [close-info (:p2p-close-peer cmd-res)]
       (browser-cli/close-browser-p2p-peer! na close-info))
     (when-let [evs (seq (:stdout-events cmd-res))]
       (let [now-ms (.now js/Date)]
         (doseq [ev evs]
           (when-let [ui-ev (relay-pool/normalize-wire-stdout-browser-event ev now-ms)]
             (browser-cli/emit-browser-event! na ui-ev)))))
     (browser-cli/persist-na! na)
     (browser-shell/notify-ui-listeners!)
     {:ok? cmd-ok? :resp resp :out-envs out-envs})))

(defn open-channel
  "Initiates a cryptographically signed channel offer to callee over the live mesh DataChannel.
   Returns {:ok false :error 'not-connected'} if no channels are open and phase is not :open."
  ([callee] (open-channel @browser-cli/active-node-atom callee 10 500))
  ([arg1 arg2]
   (if (browser-cli/deref-ref? arg1)
     (open-channel arg1 arg2 10 500)
     (open-channel @browser-cli/active-node-atom arg1 arg2 500)))
  ([arg1 arg2 arg3]
   (if (browser-cli/deref-ref? arg1)
     (open-channel arg1 arg2 arg3 500)
     (open-channel @browser-cli/active-node-atom arg1 arg2 arg3)))
  ([node-atom callee price burn]
   (let [na (browser-cli/active-na node-atom)
         emit-err! (fn [code detail]
                     (let [err (errors/canonical-error code detail)]
                       (when na
                         (swap! na update :light-state errors/record-error-diagnostic err))
                       (clj->js (errors/canonical-error->wire err))))]
     (if-not na
       (emit-err! :transport-disconnected {:reason "no-active-node"})
       (let [node @na
             channels (or (:active-channels node) {})
             phase (get-in node [:conn :phase])]
         (if (and (empty? channels) (not= phase :open))
           (emit-err! :transport-disconnected {:phase (when phase (name phase))})
           (if-not (browser-cli/node-privkey node)
             (emit-err! :hardware-unlock-required {:action "open-channel"})
             (let [target-pub (browser-cli/resolve-peer-target node callee)
                   privkey (browser-cli/node-privkey node)
                   existing-sid (browser/find-reusable-open-session (get-in node [:light-state :sessions]) target-pub)]
               (if existing-sid
                 (clj->js {:ok true
                           :reused true
                           :callee callee
                           :sessionId existing-sid
                           :envelopesSent 0
                           :response {"ok" true "session_id" existing-sid "state" "open" "reused" true}})
                 (let [cmd-res (browser-cli/handle-cmd (:light-state node)
                                                       {"cmd" "offer"
                                                        "callee" target-pub
                                                        "price" (or price 10)
                                                        "burn" (or burn 500)}
                                                       privkey)
                       {:keys [ok? resp out-envs]} (commit-hub-cmd-res! na cmd-res {:route-fn browser-shell/send-to-all-channels!})
                       cmd-ok? ok?]
                   (clj->js (cond-> {:ok cmd-ok?
                                     :reused false
                                     :callee callee
                                     :sessionId (get resp "session_id")
                                     :envelopesSent (count out-envs)
                                     :response resp}
                              (not cmd-ok?) (assoc :error (get resp "error"))))))))))))))

(defn accept-channel-offer
  "Accepts a pending session offer by session-id over the live mesh DataChannel."
  ([session-id] (accept-channel-offer @browser-cli/active-node-atom session-id))
  ([node-atom session-id]
   (let [na (browser-cli/active-na node-atom)
         node @na
         privkey (browser-cli/node-privkey node)]
     (if-not privkey
       (browser-cli/simple-js-error "hardware-unlock-required")
       (let [cmd-res (browser-cli/handle-cmd (:light-state node)
                                             {"cmd" "accept" "session_id" session-id}
                                             privkey)
             {:keys [ok? resp]} (commit-hub-cmd-res! na cmd-res)
             cmd-ok? ok?]
         (clj->js (cond-> {:ok cmd-ok?
                           :sessionId session-id
                           :response resp}
                    (not cmd-ok?) (assoc :error (get resp "error")))))))))

(defn send-message
  "Sends a cryptographically sealed message to a peer or explicit session-id over the live mesh DataChannel."
  ([peer-id text] (send-message @browser-cli/active-node-atom peer-id text nil))
  ([arg1 arg2 arg3]
   (if (browser-cli/deref-ref? arg1)
     (send-message arg1 arg2 arg3 nil)
     (send-message @browser-cli/active-node-atom arg1 arg2 arg3)))
  ([node-atom peer-id text explicit-session-id]
   (let [na (browser-cli/active-na node-atom)
         node @na
         sessions (or (get-in node [:light-state :sessions]) {})
         direct-sess (get sessions peer-id)
         target-pub (if direct-sess
                      (:peer direct-sess)
                      (or (get (:petnames node) peer-id)
                          (get relay-pool/default-petnames peer-id)
                          peer-id))
         resolved-sid (browser-cli/resolve-best-open-session-id sessions target-pub (or explicit-session-id (when direct-sess peer-id)))
         resolved-sess (when resolved-sid (get sessions resolved-sid))
         actual-peer-pub (or (:peer resolved-sess) target-pub)
         pnames (or (:petnames node) (get-in node [:light-state :petnames]) relay-pool/default-petnames)
         resolved-peer-label (or (some (fn [[k v]]
                                         (when (= v actual-peer-pub)
                                           (if (keyword? k) (name k) (str k))))
                                       pnames)
                                 (when (and (not direct-sess) (not explicit-session-id)) peer-id)
                                 actual-peer-pub)
         privkey (browser-cli/node-privkey node)]
     (if-not privkey
       (browser-cli/simple-js-error "hardware-unlock-required")
       (let [cmd-map (cond-> {"cmd" "send"
                              "peer" actual-peer-pub
                              "text" (str text)
                              "message" (str text)}
                       resolved-sid (assoc "session_id" resolved-sid))
             cmd-res (browser-cli/handle-cmd (:light-state node)
                                             cmd-map
                                             privkey)
             new-st (:state cmd-res)
             out-envs (:net-envelopes cmd-res)
             resp (:response cmd-res)
             cmd-ok? (and (boolean (get resp "ok" true))
                          (pos? (count out-envs)))]
         (swap! na (fn [curr]
                     (cond-> (-> curr
                                 (assoc :light-state new-st)
                                 (assoc :sessions (:sessions new-st)))
                       cmd-ok?
                       (update :chat-history
                               (fn [h]
                                 (conj (vec (or h []))
                                       {:timestamp (.toISOString (js/Date.))
                                        :direction :outgoing
                                        :peer resolved-peer-label
                                        :sessionId resolved-sid
                                        :text text
                                        :status :sent}))))))
         (doseq [env out-envs]
           (route-browser-envelope! na env))
         (browser-cli/persist-na! na)
         (browser-shell/notify-ui-listeners!)
         (clj->js (cond-> {:ok cmd-ok?
                           :peer resolved-peer-label
                           :sessionId resolved-sid
                           :text text
                           :envelopesSent (count out-envs)
                           :response resp}
                    (not cmd-ok?) (assoc :error (or (get resp "error") "no-open-session-for-peer")))))))))

(declare browser-auto-sync-handlers)

(defn- step-browser-auto-sync!
  "Steps `sync-core/step-auto-sync` on `node-atom`, commits `:auto-sync` (optionally
   projecting stall-tracker fields via `apply-browser-sync-state!`), and executes effects."
  ([node-atom event] (step-browser-auto-sync! node-atom event false))
  ([node-atom event apply-sync-state?]
   (when (browser-cli/deref-safe node-atom)
     (let [[st' effs] (sync-core/step-auto-sync (:auto-sync @node-atom) event)]
       (if apply-sync-state?
         (browser-cli/apply-browser-sync-state! node-atom st')
         (swap! node-atom assoc :auto-sync st'))
       (kernel-exec/exec-effects! effs (browser-auto-sync-handlers node-atom))))))

(defn- browser-auto-sync-handlers
  [node-atom]
  {:diagnose
   (fn [eff]
     (when (browser-cli/deref-safe node-atom)
       (let [reason (or (:reason eff) :auto-sync-diagnostic)
             alias-reason (:alias-reason eff)]
         (swap! node-atom
                (fn [n]
                  (cond-> (update n :light-state fx/record-diag reason)
                    alias-reason (update :light-state fx/record-diag alias-reason)))))))

   :emit-event
   (fn [_] (when (browser-cli/deref-safe node-atom) (browser-shell/notify-ui-listeners!)))

   :cancel-timer
   (fn [_]
     (browser-cli/clear-interval! (get-in @browser-cli/browser-runtime-atom [:auto-sync :timer]))
     (swap! browser-cli/browser-runtime-atom assoc-in [:auto-sync :timer] nil))

   :reschedule-timer
   (fn [eff]
     (when-let [interval-ms (:interval-ms eff)]
       (browser-cli/clear-interval! (get-in @browser-cli/browser-runtime-atom [:auto-sync :timer]))
       (let [new-timer (js/setInterval
                        (fn []
                          (when (browser-cli/deref-safe node-atom)
                            (let [node @node-atom
                                  now-ms (.now js/Date)
                                  active? (boolean (or (seq (:active-channels node)) (schema/kget node :relay-url :relay-fallback-active?)))]
                              (step-browser-auto-sync!
                               node-atom
                               {:type :tick :generation (get-in node [:auto-sync :generation] 1)
                                :now-ms now-ms :visibility (browser-cli/current-doc-visibility) :active? active?})
                              (apply-p2p-liveness-event! node-atom {:type :tick :now-ms now-ms}))))
                        interval-ms)]
         (when (and new-timer (fn? (aget new-timer "unref")))
           (.call (aget new-timer "unref") new-timer))
         (swap! browser-cli/browser-runtime-atom assoc-in [:auto-sync :timer] new-timer))))

   :fetch-quorum-sync
   (fn [eff]
     (when (browser-cli/deref-safe node-atom)
       (let [gen (:generation eff)
             timeout-ms (or (:timeout-ms eff) sync-core/default-fetch-timeout-ms)
             node @node-atom
             explicit-relay (:relay-url node)
             relay-urls (if (schema/non-blank-str? explicit-relay)
                          [explicit-relay]
                          ["https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org"])
             ctrl (when (exists? js/AbortController) (js/AbortController.))
             _ (swap! browser-cli/browser-runtime-atom assoc-in [:auto-sync :abort-ctrl] ctrl)
             timed-out? (volatile! false)
             to-id (js/setTimeout
                    (fn []
                      (vreset! timed-out? true)
                      (when ctrl
                        (try (when-let [abort-fn (aget ctrl "abort")] (.call abort-fn ctrl)) (catch :default _ nil)))
                      (step-browser-auto-sync! node-atom {:type :timeout :generation gen :now-ms (.now js/Date)} true))
                    timeout-ms)
             try-relay!
             (fn try-relay! [idx]
               (if (>= idx (count relay-urls))
                 (do
                   (js/clearTimeout to-id)
                   (when-not @timed-out?
                     (step-browser-auto-sync! node-atom {:type :fetch-error :generation gen
                                                         :now-ms (.now js/Date) :error "all-relays-failed"} true)))
                 (let [next-relay! #(when-not @timed-out? (try-relay! (inc idx)))]
                   (-> (browser-shell/fetch-relay-chain-state! (nth relay-urls idx) {:node-atom node-atom})
                       (.then (fn [res]
                                (if (and res (not (:error res)))
                                  (do
                                    (js/clearTimeout to-id)
                                    (when (and (not @timed-out?) (browser-cli/deref-safe node-atom))
                                      (let [ls (browser-cli/ls-of node-atom)
                                            fin-ep (long (or (get-in ls [:account :finalized-epoch]) (:epoch ls) 0))
                                            bal (schema/long0 (get-in ls [:account :balance]))]
                                        (swap! node-atom #(cond-> (assoc % :relay-fallback-healthy? true)
                                                            (pos? fin-ep) (assoc :session-synced-epoch fin-ep :epoch-sync-pending? false)))
                                        (step-browser-auto-sync! node-atom
                                                                 {:type :fetch-ok :generation gen :now-ms (.now js/Date)
                                                                  :network-generation (schema/long0 (:network-generation ls) 1)
                                                                  :finalized-epoch fin-ep :balance bal
                                                                  :spendable (long (or (get-in ls [:account :spendable]) bal 0))}
                                                                 true))))
                                  (next-relay!))))
                       (.catch (fn [_] (next-relay!)))))))]
         (try-relay! 0))))})

(defn- start-browser-auto-sync!
  "Starts unified 15s (visible) / 180s (hidden) generation-tagged browser auto-sync loop
   driven by `bitecho.sync.core/step-auto-sync` (BIP-022 Stage B Row 5)."
  [node-atom]
  (browser-cli/stop-browser-auto-sync! node-atom)
  (when (browser-cli/deref-safe node-atom)
    (let [node @node-atom
          vis (browser-cli/current-doc-visibility)
          gen (inc (long (get-in node [:auto-sync :generation] 0)))
          lock-role (or (get-in node [:instance-lock :role]) :single)
          sync-role (if (= :secondary lock-role) :secondary :leader)
          sync-interval-ms (:sync-interval-ms node)
          stall-threshold-ms (:stall-threshold-ms node)
          st0 (sync-core/init-sync-state
               (cond-> {:generation gen
                        :visibility vis
                        :role sync-role}
                 sync-interval-ms (assoc :interval-ms sync-interval-ms)
                 stall-threshold-ms (assoc :stall-threshold-ms stall-threshold-ms)))
          _ (swap! node-atom assoc :auto-sync st0)
          vis-fn (fn []
                   (when (and node-atom @node-atom (exists? js/document))
                     (step-browser-auto-sync!
                      node-atom
                      {:type :visibility-change :generation (get-in @node-atom [:auto-sync :generation] gen)
                       :now-ms (.now js/Date) :visibility (browser-cli/current-doc-visibility)})))
          online-fn (fn []
                      (when (browser-cli/deref-safe node-atom)
                        (step-browser-auto-sync!
                         node-atom
                         {:type :online :generation (get-in @node-atom [:auto-sync :generation] gen)
                          :now-ms (.now js/Date)})))]
      (when (exists? js/document)
        (when-let [add-fn (aget js/document "addEventListener")]
          (.call add-fn js/document "visibilitychange" vis-fn)))
      (when (exists? js/window)
        (when-let [add-fn (aget js/window "addEventListener")]
          (.call add-fn js/window "online" online-fn)))
      (swap! browser-cli/browser-runtime-atom update :auto-sync assoc :vis-fn vis-fn :online-fn online-fn)
      (kernel-exec/exec-effects!
       [{:fx/type :fx/timer :op :reschedule-timer
         :interval-ms (sync-core/effective-interval-ms st0)
         :generation gen}]
       (browser-auto-sync-handlers node-atom)))))

(defn- browser-tab-lock-handlers
  [node-atom]
  (let [role! (fn [eff]
                (when (browser-cli/deref-safe node-atom)
                  (step-browser-auto-sync!
                   node-atom
                   {:type :role-change
                    :generation (get-in @node-atom [:auto-sync :generation] 1)
                    :role (if (= :activate-leader (:op eff)) :leader :secondary)})
                  (browser-shell/notify-ui-listeners!)))]
    {:diagnose #(when (browser-cli/deref-safe node-atom) (browser-cli/inc-ls-diag! node-atom (or (:reason %) :tab-lock-diagnostic)))
     :broadcast-channel #(when-let [ch (get-in @browser-cli/browser-runtime-atom [:tab-lock :channel])]
                           (when-let [post-fn (aget ch "postMessage")]
                             (.call post-fn ch (clj->js (:message %)))))
     :activate-leader role!
     :enter-secondary role!}))

(defn- transition-tab-lock!
  "Applies a `lock-core/transition-lock` event onto `node-atom` and executes effects."
  [node-atom event]
  (when (browser-cli/deref-safe node-atom)
    (let [[l-st' l-effs] (lock-core/transition-lock
                          (:instance-lock @node-atom)
                          (assoc event
                                 :generation (get-in @node-atom [:instance-lock :generation] 1)
                                 :now-ms (.now js/Date)))]
      (swap! node-atom assoc :instance-lock l-st')
      (kernel-exec/exec-effects! l-effs (browser-tab-lock-handlers node-atom)))))

(defn- release-browser-tab-lock!
  [node-atom]
  (let [{:keys [release-fn channel]} (:tab-lock @browser-cli/browser-runtime-atom)]
    (when (and node-atom @node-atom (:instance-lock @node-atom))
      (transition-tab-lock! node-atom {:type :release-requested}))
    (when (fn? release-fn)
      (try (release-fn) (catch :default _ nil)))
    (when channel
      (when-let [close-fn (aget channel "close")]
        (try (.call close-fn channel) (catch :default _ nil))))
    (swap! browser-cli/browser-runtime-atom assoc :tab-lock {:release-fn nil :channel nil :tab-id nil})))

(defn- start-browser-tab-lock!
  "Two-phase `navigator.locks` + `BroadcastChannel` multi-tab leader election & automatic handoff
   driven by `bitecho.lifecycle.lock-core/transition-lock` (BIP-022 Stage B Row 10).
   Uses unmangled `aget`/`aset`/`.call` + string-keyed `#js` options for Closure `:advanced` safety."
  [node-atom]
  (release-browser-tab-lock! node-atom)
  (when (browser-cli/deref-safe node-atom)
    (let [node @node-atom
          light-st (:light-state node)
          subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
          pubkey (or (:pubkey light-st) "anon")
          lock-name (str "bitecho-node-" subnet-id "-" pubkey)
          tab-id (str "tab-" (.now js/Date) "-" (.toString (.floor js/Math (* (.random js/Math) 1000000)) 16))
          init-st (lock-core/init-lock-state {:mode :web-lock
                                              :lock-id lock-name
                                              :self-id tab-id
                                              :runtime "browser"
                                              :generation 1})
          [st0 _] (lock-core/transition-lock init-st {:type :acquire-requested :now-ms (.now js/Date)})
          _ (swap! node-atom assoc :instance-lock st0)
          bc (when-let [bc-ctor (when (exists? js/globalThis) (aget js/globalThis "BroadcastChannel"))]
               (when (fn? bc-ctor)
                 (try
                   (let [ch (js/Reflect.construct bc-ctor #js [lock-name])]
                     (aset ch "onmessage"
                           (fn [ev]
                             (when (and node-atom @node-atom ev)
                               (when-let [raw-data (aget ev "data")]
                                 (let [msg (js->clj raw-data :keywordize-keys true)]
                                   (when (and (= "leader-elected" (:type msg))
                                              (not= tab-id (:tab-id msg)))
                                     (transition-tab-lock! node-atom {:type :broadcast-leader-heartbeat
                                                                      :leader-tab-id (:tab-id msg)})))))))
                     ch)
                   (catch :default _ nil))))
          _ (swap! browser-cli/browser-runtime-atom update :tab-lock assoc :channel bc :tab-id tab-id)
          locks-api (when (exists? js/navigator) (aget js/navigator "locks"))
          req-fn (when locks-api (aget locks-api "request"))]
      (if (fn? req-fn)
        (.call req-fn
               locks-api
               lock-name
               #js {"mode" "exclusive" "ifAvailable" true}
               (fn [lock]
                 (if lock
                   (js/Promise.
                    (fn [resolve-hold _]
                      (swap! browser-cli/browser-runtime-atom assoc-in [:tab-lock :release-fn] resolve-hold)
                      (transition-tab-lock! node-atom {:type :web-lock-probe :available? true})))
                   (do
                     (transition-tab-lock! node-atom {:type :web-lock-probe :available? false :holder-tab-id nil})
                     (.call req-fn locks-api lock-name #js {"mode" "exclusive"}
                            (fn [_handoff-lock]
                              (js/Promise.
                               (fn [resolve-hold _]
                                 (swap! browser-cli/browser-runtime-atom assoc-in [:tab-lock :release-fn] resolve-hold)
                                 (transition-tab-lock! node-atom {:type :web-lock-acquired :handoff? true})))))))))
        ;; navigator.locks unavailable -> :single with counted :web-locks-unavailable diagnostic
        (transition-tab-lock! node-atom {:type :web-lock-unavailable})))))

(defn handle-visibility-change!
  "Dispatches visibility change ('visible' | 'hidden') into active node's connection state,
   mesh-conns, auto-sync, and single-authority `:redial-state` (Wave 15A)."
  ([vis-state] (handle-visibility-change! @browser-cli/active-node-atom vis-state))
  ([node-atom vis-state]
   (when node-atom
     (let [state-str (if (= (str vis-state) "hidden") "hidden" "visible")
           vis-kw (if (= state-str "hidden") :hidden :visible)
           now-ms (.now js/Date)
           [new-conn effects] (browser/transition-conn (:conn @node-atom)
                                                       {:type :visibility-change :state state-str})
           [new-mesh _mesh-effs] (browser/transition-mesh-visibility (:mesh-conns @node-atom) state-str)
           [new-as as-effs] (sync-core/step-auto-sync (:auto-sync @node-atom)
                                                      {:type :visibility-change
                                                       :generation (get-in @node-atom [:auto-sync :generation] 1)
                                                       :now-ms now-ms
                                                       :visibility vis-kw})]
       (swap! node-atom assoc :conn new-conn :mesh-conns new-mesh :auto-sync new-as)
       (when (:redial-state @node-atom)
         (browser-shell/dispatch-redial-event! node-atom {:type :visibility-change :state state-str :now-ms now-ms} nil))
       (kernel-exec/exec-effects! as-effs (browser-auto-sync-handlers node-atom))
       (clj->js {:visibilityState (:visibility-state new-conn)
                 :effects effects})))))

(defn restore-from-indexed-db!
  "Loads persisted sanitized state from IndexedDB and applies it to node-atom and anchor-state-atom.
   Also attempts automatic WebCrypto CryptoKey restoration from IndexedDB (`bitecho-keystore`) when
   the restored node has no active signing key provider (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP`).
   Invokes optional callback (cb [err restored-map])."
  ([] (restore-from-indexed-db! @browser-cli/active-node-atom nil))
  ([node-atom] (restore-from-indexed-db! node-atom nil))
  ([node-atom cb]
   (let [na (browser-cli/active-na node-atom)]
     (browser/load-persisted-state
      (fn [err loaded]
        (let [restored (if (and (nil? err) na (map? loaded))
                         (apply-restored-state! na loaded)
                         loaded)
              idb (when (exists? js/globalThis) (gobj/get js/globalThis "indexedDB"))
              needs-webcrypto? (and (nil? err) na (nil? (:key-provider @na))
                                    (some? idb) (fn? (gobj/get idb "open")))]
          (if needs-webcrypto?
            (-> (browser-shell/restore-webcrypto-key-provider-from-idb! na)
                (.then (fn [_] (when cb (cb err restored))))
                (.catch (fn [_] (when cb (cb err restored)))))
            (when cb
              (cb err restored)))))))))

(defn load-state-from-indexed-db
  "Loads persisted sanitized state from IndexedDB and restores public identity continuity. Returns a Promise."
  ([] (load-state-from-indexed-db @browser-cli/active-node-atom))
  ([node-atom]
   (js/Promise.
    (fn [resolve reject]
      (restore-from-indexed-db!
       node-atom
       (fn [err restored]
         (if err
           (reject (js/Error. (str err)))
           (browser-cli/res-js resolve (browser-cli/redact-for-js (or restored {}))))))))))

(defn connect
  "Initiates dialing transition on the node's connection state and executes effects.
   When called with 0 arguments or an options object (without node-atom), delegates to connect-mesh."
  ([] (connect-mesh nil))
  ([arg1]
   (if (browser-cli/deref-ref? arg1)
     (connect arg1 nil)
     (connect-mesh arg1)))
  ([node-atom opts]
   (let [na (browser-cli/active-na node-atom)
         opts-map (browser-cli/js-opts->map opts)
         target-url (or (schema/kget opts-map :target-url :targetUrl) "rtc://default")
         rec! #(light-rt/record-conn-diagnostic! na (or (:code %) (:reason %) :conn-diagnose) %)
         [new-conn effects] (browser/transition-conn (:conn @na)
                                                     {:type :dial :target-url target-url})]
     (swap! na assoc :conn new-conn)
     (rt-adapter/dial-shell-lifecycle! na rec!)
     (kernel-exec/exec-effects!
      effects
      {:diagnose rec!
       :close-transport #(when-let [t (:transport %)] (.close t))}
      {:on-diagnose! rec!})
     (clj->js {:conn (browser-shell/get-status na)
               :effects effects}))))

(defn accept-offer
  "Explicitly accepts an incoming offer after validating its cryptographic signature."
  ([offer] (accept-offer @browser-cli/active-node-atom offer))
  ([node-atom offer]
   (if (nil? offer)
     (clj->js {:ok false :accepted false :error "invalid-offer"})
     (let [na (browser-cli/resolve-direct-node-atom node-atom)]
       (if (nil? na)
         (clj->js {:ok false :accepted false :error "no-active-node"})
         (let [offer-clj (cond
                           (string? offer) offer
                           (map? offer) offer
                           :else (js->clj offer :keywordize-keys true))
               pending-offers (or (browser-cli/ls-get na :pending-offers) {})
               classified (browser/classify-accept-offer-target offer-clj pending-offers)]
           (case (:mode classified)
             :mesh-channel
             (let [sid (:session-id classified)]
               (when @browser-cli/anchor-state-atom
                 (let [[new-anchor _] (hub-fed/approve-offer @browser-cli/anchor-state-atom sid nil)]
                   (reset! browser-cli/anchor-state-atom new-anchor)))
               (accept-channel-offer na sid))

             :invalid
             (clj->js (cond-> {:ok false
                               :accepted false
                               :error (or (:error classified) "invalid-offer")}
                        (:session-id classified) (assoc :sessionId (:session-id classified))))

             :p2p-direct
             (let [offer-map (:offer classified)
                   caller-pub (schema/kget offer-map :caller-pubkey :caller)
                   caller-x25519 (when-let [x (:caller-x25519 classified)]
                                   (fressian/hex->bytes x))
                   offer-hash (schema/kget offer-map :offer-hash :offerHash)
                   sig-hex (:signature offer-map)
                   sig-valid? (and (string? caller-pub) (string? offer-hash) (string? sig-hex)
                                   (crypto/verify (basalt/hex->bytes caller-pub)
                                                  (fressian/utf8->bytes offer-hash)
                                                  (basalt/hex->bytes sig-hex)))
                   my-x25519 (:x25519 @na)]
               (cond
                 (not sig-valid?)
                 (clj->js {:ok false :accepted false :error "invalid-offer-signature"})

                 (or (nil? caller-x25519) (nil? (:private-key my-x25519)))
                 (clj->js {:ok false :accepted false :error "missing-x25519-key"})

                 :else
                 (let [shared-secret (sealed/x25519-shared-secret (:private-key my-x25519) caller-x25519)
                       session-keys (sealed/derive-channel-keys shared-secret "bitecho-browser-session-salt" :responder)
                       burn (schema/long0 (schema/kget offer-map :burn :burn-amount) 50)]
                   (swap! na (fn [st]
                               (-> st
                                   (assoc-in [:sessions caller-pub] {:session-keys session-keys
                                                                     :suite "suite-v1-aes256gcm"
                                                                     :seq 0})
                                   (update :burned-ech (fnil + 0) burn))))
                   (clj->js {:ok true
                             :accepted true
                             :peerId caller-pub
                             :suite "suite-v1-aes256gcm"})))))))))))

(defn send-sealed-message
  "Seals and sends a message to an active peer session."
  ([peer-id]
   (send-sealed-message nil peer-id nil))
  ([peer-id text] (send-sealed-message @browser-cli/active-node-atom peer-id text))
  ([node-atom peer-id text]
   (cond
     (or (nil? peer-id) (and (string? peer-id) (str/blank? peer-id)))
     (clj->js {:ok false :sent false :error "invalid-peer"})

     (nil? text)
     (clj->js {:ok false :sent false :error "invalid-message"})

     :else
     (let [na (browser-cli/resolve-direct-node-atom node-atom)]
       (if-not na
         (clj->js {:ok false :sent false :error "no-active-node"})
         (let [node @na
               resolved-peer (browser-cli/resolve-peer-target node peer-id)
               session (or (get-in node [:sessions resolved-peer])
                           (get-in node [:sessions peer-id]))
               eff-peer (if (get-in node [:sessions resolved-peer]) resolved-peer peer-id)
               session-keys (:session-keys session)]
           (if-not session-keys
             (clj->js {:ok false :sent false :error "no-open-session"})
             (let [seq-num (inc (or (:seq session) 0))
                   plaintext (fressian/utf8->bytes (str text))
                   require-pqc? (browser/resolve-browser-require-pqc? node)
                   suite (or (:suite session) sealed/suite-v2-x25519-mlkem768-aes256gcm)]
               (if (and require-pqc? (not (sealed/hybrid-suite? suite)))
                 (do
                   (swap! na fx/record-diag :pqc-suite-required-rejected)
                   (clj->js {:ok false :sent false :error "pqc-suite-required" :suite suite}))
                 (let [sealed-frame (sealed/seal-message session-keys seq-num plaintext nil suite {:require-pqc? require-pqc?})
                       env {:type :sealed-message
                            :protocol-version 1
                            :wire-format "fressian-v1"
                            :sender (fressian/bytes->hex (:public-key (:keypair node)))
                            :recipient eff-peer
                            :sealed-frame sealed-frame}
                       route-res (route-browser-envelope! na env)
                       delivered? (boolean (schema/kget route-res :mesh-submitted? :p2p-direct?))]
                   (swap! na (fn [st]
                               (-> st
                                   (assoc-in [:sessions eff-peer :seq] seq-num)
                                   (update :outbox conj env))))
                   (clj->js {:ok (and (some? sealed-frame) delivered?)
                             :sent (and (some? sealed-frame) delivered?)
                             :meshSubmitted (boolean (:mesh-submitted? route-res))
                             :p2pDirect (boolean (:p2p-direct? route-res))
                             :error (when-not delivered? (:error route-res))
                             :seq seq-num})))))))))))

(defn- run-p2p-signal-cmd!
  "Shared implementation for `p2p-offer` and `p2p-answer` sealed ICE + mDNS signaling commands."
  [cmd node-atom session-id opts]
  (let [na (browser-cli/active-na node-atom)]
    (if-not na
      (browser-cli/simple-js-error "no-active-node")
      (let [node @na
            privkey (browser-cli/node-privkey node)
            opts-map (browser-cli/js-opts->map opts)
            candidates (or (:candidates opts-map) [])]
        (if-not privkey
          (browser-cli/simple-js-error "hardware-unlock-required")
          (let [cmd-res (browser-cli/handle-cmd (:light-state node)
                                                (cond-> {"cmd" cmd
                                                         "session_id" (str session-id)}
                                                  (seq candidates) (assoc "candidates" candidates))
                                                privkey)
                {:keys [ok? resp out-envs]} (commit-hub-cmd-res! na cmd-res)]
            (clj->js (cond-> {:ok ok?
                              :sessionId (str session-id)
                              :envelopesSent (count out-envs)
                              :response resp}
                       (not ok?) (assoc :error (get resp "error"))))))))))

(defn p2p-offer
  "Offers a direct P2P ICE + mDNS upgrade over an existing sealed session."
  ([session-id] (p2p-offer @browser-cli/active-node-atom session-id nil))
  ([arg1 arg2]
   (if (browser-cli/deref-ref? arg1)
     (p2p-offer arg1 arg2 nil)
     (p2p-offer @browser-cli/active-node-atom arg1 arg2)))
  ([node-atom session-id opts]
   (run-p2p-signal-cmd! "p2p-offer" node-atom session-id opts)))

(defn p2p-answer
  "Answers a pending direct P2P ICE + mDNS offer over an existing sealed session."
  ([session-id] (p2p-answer @browser-cli/active-node-atom session-id nil))
  ([arg1 arg2]
   (if (browser-cli/deref-ref? arg1)
     (p2p-answer arg1 arg2 nil)
     (p2p-answer @browser-cli/active-node-atom arg1 arg2)))
  ([node-atom session-id opts]
   (run-p2p-signal-cmd! "p2p-answer" node-atom session-id opts)))

(defn set-p2p-channel-state
  "Sets the direct P2P transport connectivity status for a session per Rule 4."
  ([session-id connected?]
   (set-p2p-channel-state @browser-cli/active-node-atom session-id connected? nil))
  ([arg1 arg2 arg3]
   (if (browser-cli/deref-ref? arg1)
     (set-p2p-channel-state arg1 arg2 arg3 nil)
     (set-p2p-channel-state @browser-cli/active-node-atom arg1 arg2 arg3)))
  ([node-atom session-id connected? opts]
   (let [na (browser-cli/resolve-direct-node-atom node-atom)]
     (if-not na
       (browser-cli/simple-js-error "no-active-node")
       (let [node @na
             privkey (browser-cli/node-privkey node)
             opts-map (browser-cli/js-opts->map opts)
             transport (:transport opts-map)
             err-val (schema/kget opts-map :error :reason)
             gen-val (:generation opts-map)
             cmd-map (cond-> {"cmd" "p2p-channel-state"
                              "session_id" (str session-id)
                              "connected" (boolean connected?)}
                       transport (assoc "transport" (str transport))
                       err-val (assoc "error" (str err-val))
                       (some? gen-val) (assoc "generation" (long gen-val)))
             cmd-res (browser-cli/handle-cmd (:light-state node) cmd-map privkey)
             {:keys [ok? resp]} (commit-hub-cmd-res! na cmd-res)
             cmd-ok? ok?]
         (clj->js (cond-> {:ok cmd-ok?
                           :sessionId (str session-id)
                           :connected (boolean connected?)
                           :response resp}
                    (not cmd-ok?) (assoc :error (get resp "error")))))))))

(defn broadcast-message
  "Broadcasts a zero-burn message across a mesh subnet (default node's subnet or `devnet.bitecho.org`)."
  ([text] (broadcast-message @browser-cli/active-node-atom text nil))
  ([arg1 arg2]
   (if (browser-cli/deref-ref? arg1)
     (broadcast-message arg1 arg2 nil)
     (broadcast-message @browser-cli/active-node-atom arg1 arg2)))
  ([node-atom text subnet-id]
   (let [na (browser-cli/active-na node-atom)]
     (if-not na
       (browser-cli/simple-js-error "no-active-node")
       (let [node @na
             privkey (browser-cli/node-privkey node)
             eff-subnet (or (when (schema/non-blank-str? subnet-id) subnet-id)
                            (:subnet-id node)
                            (get-in node [:light-state :subnet-id])
                            "devnet.bitecho.org")
             {:keys [pqc-opts pqc-fail]} (browser-shell/pqc-broadcast-ctx na privkey)]
         (cond
           (not privkey)
           (browser-cli/simple-js-error "hardware-unlock-required")

           pqc-fail
           (clj->js {:ok false
                     :subnetId eff-subnet
                     :text (str text)
                     :envelopesSent 0
                     :error (:error pqc-fail)})

           :else
           (let [cmd-res (browser-cli/handle-cmd (browser-cli/ls-of na)
                                                 {"cmd" "broadcast"
                                                  "text" (str text)
                                                  "message" (str text)
                                                  "subnet_id" (str eff-subnet)}
                                                 privkey
                                                 (assoc pqc-opts :now-ms (.now js/Date)))
                 {:keys [ok? resp out-envs]}
                 (commit-hub-cmd-res!
                  na cmd-res
                  {:update-state-fn
                   (fn [base ok?]
                     (cond-> base
                       ok? (update :chat-history
                                   (fn [h]
                                     (conj (vec (or h []))
                                           {:timestamp (.toISOString (js/Date.))
                                            :direction :outgoing
                                            :peer eff-subnet
                                            :sessionId eff-subnet
                                            :text (str text)
                                            :status :sent})))))})
                 cmd-ok? ok?]
             (clj->js (cond-> {:ok cmd-ok?
                               :subnetId eff-subnet
                               :text (str text)
                               :envelopesSent (count out-envs)
                               :response resp}
                        (not cmd-ok?) (assoc :error (get resp "error")))))))))))

(defn- apply-and-format-webauthn-result!
  "Applies a hardware identity result and returns JS-safe fields while preserving
   privacy-safe Stage 1 diagnostics outside the IndexedDB allowlist (BIP-010 P-WEB-1, Rule 5)."
  [res]
  (apply-hardware-identity! res)
  (let [safe (browser-cli/redact-for-js res)]
    (clj->js (cond-> safe
               (:error res) (assoc :error (:error res))
               (:failure-stage res) (assoc :failure-stage (:failure-stage res))
               (:failure-reason res) (assoc :failure-reason (:failure-reason res))
               (:diagnostics res) (assoc :diagnostics (:diagnostics res))))))

(defn create-discoverable-credential
  "Invokes WebAuthn navigator.credentials.create with discoverable resident key
   and PRF extension for hardware seed generation. Returns a Promise."
  ([] (create-discoverable-credential nil))
  ([opts]
   (let [rp-id (or (when opts (aget opts "rpId"))
                   (browser-cli/current-hostname))
         user-name (or (when opts (aget opts "userName")) "human-anchor@bitecho.org")]
     (js/Promise.
      (fn [resolve reject]
        (webauthn/create-discoverable-credential!
         {:rp-id rp-id :user-name user-name}
         (fn [err res]
           (if err
             (reject (js/Error. (or (:error err) "credential-creation-failed")))
             (resolve (apply-and-format-webauthn-result! res))))))))))

(defn get-discoverable-credential
  "Invokes WebAuthn navigator.credentials.get to recover discoverable credential seed. Returns a Promise."
  ([] (get-discoverable-credential nil))
  ([opts]
   (let [rp-id (or (when opts (aget opts "rpId"))
                   (browser-cli/current-hostname))]
     (js/Promise.
      (fn [resolve reject]
        (webauthn/get-discoverable-credential!
         {:rp-id rp-id}
         (fn [err res]
           (if err
             (reject (js/Error. (or (:error err) "credential-get-failed")))
             (resolve (apply-and-format-webauthn-result! res))))))))))

;; =============================================================================
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; =============================================================================

(defn disconnect-mesh
  "Disconnects active WebRTC DataChannels, RTCPeerConnections, P2P channels, redial/keepalive
   timers, auto-sync, and relay polling WITHOUT clearing the unlocked identity or persisted
   light-state so the user can cleanly toggle Disconnect Node <-> Connect Node (Wave 13A)."
  [& [node-atom]]
  (let [na (browser-cli/active-na node-atom)
        mark-disconnected! #(when (browser-cli/deref-safe na)
                              (swap! na (fn [curr]
                                          (-> (merge curr %)
                                              (assoc :user-disconnected? true :relay-fallback-active? false)
                                              (assoc-in [:conn :phase] :closed)
                                              (update-in [:light-state :sessions] browser/disconnect-sessions-p2p)
                                              (update :sessions browser/disconnect-sessions-p2p)))))]
    (mark-disconnected! nil)
    (teardown-all-mesh-and-p2p! na "user-disconnect")
    (when (mark-disconnected! {:active-channels {} :relay-poll-timer nil})
      (browser-shell/notify-ui-listeners!)
      #js {:ok true :disconnected true})))

(defn stop-node
  "Stops active browser node, closing ALL WebRTC DataChannels and RTCPeerConnections (mesh + P2P),
   cancelling all timers, releasing tab lock, and clearing state (Wave 13A)."
  [& [node-atom]]
  (let [na (browser-cli/active-na node-atom)]
    (teardown-all-mesh-and-p2p! na "stop-node")
    (release-browser-tab-lock! na)
    (when-let [cur (browser-cli/deref-safe na)]
      (when-let [step! (:step-runtime! cur)]
        (try
          (step! {:op :conn/closed :ingress :shell
                  :genesis-cid (or (get-in cur [:light-state :genesis-anchor-cid]) "browser")
                  :scope :conn
                  :generation (inc (kernel/current-generation (if-let [ra (get-in cur [:runtime :state-atom])] @ra (:light-state cur))))
                  :peer-id (or (:peer-id cur) "browser")})
          (catch :default _ nil)))
      (if-let [slot (:node-slot cur)]
        (swap! browser-cli/browser-runtime-atom update :nodes dissoc slot)
        (reset! na nil))
      (when (= na @browser-cli/active-node-atom)
        (reset! browser-cli/active-node-atom nil))
      (browser-shell/notify-ui-listeners!)
      #js {:ok true :stopped true})))

(defn- commit-exec-cli-state!
  "Commits an exec/dispatch CLI result state onto `node-atom`, executes optional cache
   effects, routes `:net-envelopes`, dials `:p2p-dial`, persists, and notifies UI."
  ([node-atom exec-res] (commit-exec-cli-state! node-atom exec-res false))
  ([node-atom exec-res hydrated-from-cache?]
   (when (:state exec-res)
     (let [next-node (if hydrated-from-cache?
                       (update (:state exec-res) :light-state #(cache/prune-inline-hot-blobs % 0))
                       (:state exec-res))]
       (reset! node-atom next-node)
       (browser-shell/exec-browser-cache! (:cache-effects exec-res) node-atom)
       (when (seq (:net-envelopes exec-res))
         (doseq [env (:net-envelopes exec-res)]
           (route-browser-envelope! node-atom env)))
       (when-let [dial-info (:p2p-dial exec-res)]
         (dial-browser-p2p-peer! node-atom dial-info))
       (browser-cli/persist-node-state! @node-atom)
       (browser-shell/notify-ui-listeners!)))))

(defn ctl
  "Executes a CLI command string, token vector, or map against the browser node.
   Returns a Promise resolving to the JSON response map (Priority 4)."
  [cmd-or-args & [opts]]
  (js/Promise.
   (fn [resolve _reject]
     (let [opts-clj (if (map? opts) opts (if opts (js->clj opts :keywordize-keys true) {}))
           node-atom (or (:node-atom opts-clj) @browser-cli/active-node-atom)]
       (if-not (browser-cli/deref-safe node-atom)
         (resolve #js {:ok false :error "node-not-initialized"})
         (let [priv (or (get-in @node-atom [:keypair :private-key])
                        (:privkey-bytes @browser-cli/anchor-state-atom))
               input-clj (cond
                           (string? cmd-or-args) cmd-or-args
                           (vector? cmd-or-args) cmd-or-args
                           (sequential? cmd-or-args) (vec cmd-or-args)
                           (map? cmd-or-args) cmd-or-args
                           :else (js->clj cmd-or-args))
               status-cmd? (or (= input-clj "status")
                               (= (get input-clj "cmd") "status")
                               (= (:cmd input-clj) "status")
                               (let [p (cli/parse-cli-command input-clj)]
                                 (and (:ok? p) (= "status" (:verb p)))))
               statusz-cmd? (or (= input-clj "statusz")
                                (= (get input-clj "cmd") "statusz")
                                (= (:cmd input-clj) "statusz")
                                (let [p (cli/parse-cli-command input-clj)]
                                  (and (:ok? p) (= "statusz" (:verb p)))))
               live-fold-cmd? (or (= input-clj "tracker-live-fold")
                                  (= (get input-clj "cmd") "tracker-live-fold")
                                  (= (:cmd input-clj) "tracker-live-fold"))]
           (cond
             status-cmd?
             (resolve (browser-shell/get-status node-atom))

             statusz-cmd?
             (browser-shell/execute-ctl-statusz! input-clj resolve)

             live-fold-cmd?
             (browser-shell/execute-tracker-live-fold! node-atom input-clj resolve)

             :else
             (let [parsed-cli (cli/parse-cli-command input-clj)
                   eff-verb (when (:ok? parsed-cli) (:verb parsed-cli))
                   cmd-map (when (:ok? parsed-cli) (:cmd-map parsed-cli))
                   read-blob-cmd? (contains? #{"storage-get" "artifact-get"} eff-verb)
                   finish-exec!
                   (fn [node-snap hydrated-from-cache?]
                     (let [exec-res (browser/exec-browser-cli node-snap input-clj priv)
                           resp (browser/annotate-browser-keystore-error
                                 (:response exec-res)
                                 (browser-cli/detect-browser-keystore-tier node-snap))]
                       (commit-exec-cli-state! node-atom exec-res hydrated-from-cache?)
                       (browser-shell/handle-cli-http-result!
                        node-atom exec-res resp cmd-map eff-verb resolve
                        {:local-only? (or (schema/kget cmd-map "local_only" "local-only") (:local-only (:opts parsed-cli)) (get-in parsed-cli [:opts "local-only"]) (get-in parsed-cli [:opts "local_only"]))
                         :check-conflicting? true :record-ptr? true})))
                   dispatch-after-sci!
                   (fn []
                     ;; BIP-025 F7: Read-through hydration from IDB "bitecho-blob-cache" on storage-get / artifact-get hot miss.
                     (if-let [target-cid (and read-blob-cmd?
                                              (cache/resolve-read-target-cid (browser-cli/ls-of node-atom) eff-verb cmd-map))]
                       (browser/hydrate-browser-cache-blob!
                        target-cid
                        node-atom
                        (fn [hyd]
                          (let [base-snap @node-atom
                                snap-for-read (if (:ok? hyd)
                                                (update base-snap :light-state #(cache/inject-hydrated-blob % target-cid (:blob hyd)))
                                                base-snap)]
                            (finish-exec! snap-for-read (true? (:ok? hyd))))))
                       (finish-exec! @node-atom false)))]
               (if (and (puzzle-ops/command-requires-sci? eff-verb cmd-map)
                        (not (puzzle-ops/sci-loaded?)))
                 (-> (browser-cli/ensure-sci-loaded!)
                     (.then (fn [lr]
                              (if (true? (gobj/get lr "ok"))
                                (dispatch-after-sci!)
                                (resolve lr)))))
                 (dispatch-after-sci!))))))))))

(defn- run-browser-governance-cmd!
  [cmd-map]
  (let [na @browser-cli/active-node-atom]
    (if-not (browser-cli/deref-safe na)
      (browser-cli/simple-js-error "no-active-node")
      (let [node @na
            privkey (browser-cli/active-privkey node)]
        (if-not privkey
          (browser-cli/simple-js-error "hardware-unlock-required")
          (let [cmd-res (browser-cli/handle-cmd (:light-state node) cmd-map privkey)
                new-st (:state cmd-res)
                out-envs (:net-envelopes cmd-res)
                resp (:response cmd-res)]
            (swap! na assoc :light-state new-st)
            (browser-shell/exec-browser-cache! (:cache-effects cmd-res) na)
            (doseq [env out-envs]
              (route-browser-envelope! na env))
            (browser-cli/persist-na! na)
            (browser-shell/notify-ui-listeners!)
            (clj->js resp)))))))

(defn submit-bip-cmd
  "Submits a Sociocratic BIP proposal from the browser light-node (BIP-006 Part 2)."
  ([bip-id title]
   (submit-bip-cmd bip-id title nil nil))
  ([bip-id title spec-edn]
   (submit-bip-cmd bip-id title spec-edn nil))
  ([bip-id title spec-edn subnet-id]
   (let [default-spec (pr-str
                       {:human-anchor-sunset "2027-06-30"
                        :jurisdiction-map {:machine-enforced [:invariant-diff-4-fields :oracle-receipts-4-gates :tri-circle-quorum :counterexample-veto :scheduled-epoch-activation]
                                           :review-loop-enforced [:architectural-simplicity :sans-io-boundary-discipline :cross-network-reset-hygiene :outsider-circle-admission]
                                           :foundation-legal-seat "Zug, Switzerland"
                                           :dispute-resolution "Sociocratic Circle Double-Linked Consent"}
                        :invariant-diff {:defspec-vars ["prop-mcp-jsonrpc-framing-and-9-tool-dispatch"]
                                         :seed 1794853200
                                         :sans-io-pure? true
                                         :diagnose-coverage? true
                                         :co-committed-spec-and-flags? true}
                        :oracle-receipts {:four-way-golden-oracle {:passed? true :seed 1794853200 :tests 700 :assertions 6500 :executed-at 1794853200000}
                                          :vopr-jepsen-non-vacuity {:passed? true :seed 1794853200 :scenarios-passed 29 :executed-at 1794853200000}
                                          :deterministic-bundle-sha256 "2c8d97181c6c98edae9defc47a64ede4b9ee6a2212913aca6cff7edad7bba62c"
                                          :bwrap-civilization-regression {:passed? true
                                                                          :browser-bundle-sha256 "99005965d85d07d3e125405ce93fc6c25c64cae0b908d58c5288a421c50e13b0"
                                                                          :executed-at 1794853200000}}})
         eff-spec (if (schema/non-blank-str? spec-edn)
                    spec-edn
                    default-spec)]
     (run-browser-governance-cmd!
      {"cmd" "bip-submit"
       "bip_id" (str (or bip-id "BIP-006"))
       "title" (str (or title bip-id "BIP-006"))
       "spec_edn" eff-spec
       "subnet_id" (relay-pool/effective-dev-subnet subnet-id)}))))

(defn consent-bip-cmd
  "Signs and broadcasts a Tri-Circle Sociocratic consent response for a BIP from the browser light-node (BIP-006 Part 2)."
  ([bip-id]
   (consent-bip-cmd bip-id "anchor-agent-users" nil nil))
  ([bip-id circle]
   (consent-bip-cmd bip-id circle nil nil))
  ([bip-id circle subnet-id]
   (consent-bip-cmd bip-id circle subnet-id nil))
  ([bip-id circle subnet-id comment]
   (run-browser-governance-cmd!
    (cond-> {"cmd" "bip-consent"
             "bip_id" (str (or bip-id "BIP-006"))
             "circle" (str (or circle "anchor-agent-users"))
             "subnet_id" (relay-pool/effective-dev-subnet subnet-id)}
      (schema/non-blank-str? comment)
      (assoc "comment" comment)))))

(defn object-bip-cmd
  "Signs and broadcasts a reproducible counterexample objection for a BIP from the browser light-node (BIP-006 Part 2)."
  ([bip-id circle counterexample-edn]
   (object-bip-cmd bip-id circle counterexample-edn nil))
  ([bip-id circle counterexample-edn subnet-id]
   (run-browser-governance-cmd!
    {"cmd" "bip-object"
     "bip_id" (str (or bip-id "BIP-006"))
     "circle" (str (or circle "anchor-agent-users"))
     "counterexample_edn" (str (or counterexample-edn "{:type :vopr-seed :seed 1 :failing-invariant :INV-1}"))
     "subnet_id" (relay-pool/effective-dev-subnet subnet-id)})))

(defn exec-command
  "JS-friendly alias for ctl (Priority 4)."
  [cmd-or-args & [opts]]
  (ctl cmd-or-args opts))

(defn grant-peer-rpc
  "Grants an ephemeral in-memory BIP-053 peer-RPC policy for `peer` (auto-revoked on reload,
   TTL clamped to <= 3600000 ms, tier clamped to `readonly` or `browser-diag`)."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)
        raw-tier (str/lower-case (str (or (schema/kget m :tier :sciTier) "readonly")))
        safe-tier (if (= raw-tier "browser-diag") "browser-diag" "readonly")
        raw-ttl (schema/kget m :ttlMs :ttl_ms)
        parsed-ttl (cond
                     (number? raw-ttl) (long raw-ttl)
                     (schema/non-blank-str? raw-ttl)
                     (let [n (js/parseInt (str/trim raw-ttl) 10)]
                       (if (js/isNaN n) 900000 (long n)))
                     :else 900000)
        ttl-ms (max 1000 (min 3600000 parsed-ttl))
        allow (or (:allow m) "status,peers,diagnostics,epoch,subnets,sci-eval")
        allow-str (if (sequential? allow) (str/join "," (map name allow)) (str allow))]
    (exec-command #js {"cmd" "rpc-policy"
                       "peer" (str (or (:peer m) ""))
                       "allow" allow-str
                       "tier" safe-tier
                       "ttl_ms" ttl-ms
                       "now_ms" (.now js/Date)})))

(defn revoke-peer-rpc
  "Revokes an ephemeral in-memory BIP-053 peer-RPC grant for `peer`."
  [peer]
  (exec-command #js {"cmd" "rpc-policy"
                     "peer" (str (or peer ""))
                     "revoke" true}))

(defn list-peer-rpc-grants
  "Returns the current ephemeral in-memory BIP-053 peer-RPC policy and diagnostics."
  []
  (exec-command #js {"cmd" "rpc-policy"}))

(defn send-peer-rpc
  "Sends an authenticated E2EE BIP-053 `:peer-rpc-req` over an open session."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)]
    (exec-command (clj->js (cond-> (browser-cli/build-peer-rpc-cmd-map {"cmd" "rpc"} m)
                             (:op m) (assoc "op" (name (:op m)))
                             (:expr m) (assoc "expr" (:expr m))
                             (some? (:payload m)) (assoc "payload" (:payload m)))))))

(defn eval-peer-repl
  "Sends an authenticated E2EE BIP-053 `:sci-eval` request over an open session."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)]
    (exec-command (clj->js (browser-cli/build-peer-rpc-cmd-map {"cmd" "repl" "expr" (str (or (:expr m) ""))} m)))))

(defn handle-peer-rpc-sci-request!
  "Lazy-loads `/app/bitecho-sci.js` under CSP+SRI ONLY when an authorized browser `:sci-eval`
   request arrives, evaluates it against a sanitized snapshot, and sends `:peer-rpc-res`."
  [req-evt]
  (let [m (if (map? req-evt) req-evt (js->clj req-evt))
        sid (get m "session_id")
        req-id (get m "req_id")
        expr (get m "expr")
        tier-str (str/lower-case (str (or (get m "tier") "readonly")))
        tier (if (= tier-str "browser-diag") :browser-diag :readonly)
        bounds (get m "bounds")]
    (-> (browser-cli/ensure-sci-loaded!)
        (.then (fn [load-res]
                 (let [loaded? (and load-res (true? (gobj/get load-res "ok")))
                       na @browser-cli/active-node-atom
                       node (when na (if (map? na) na @na))
                       ls (or (:light-state node) node {})
                       snap (hub-ops/build-peer-rpc-snapshot ls)
                       eval-res (if loaded?
                                  (puzzle-ops/eval-repl {:expr expr
                                                         :tier tier
                                                         :snapshot snap
                                                         :bounds bounds})
                                  {:ok? false :error :sci-runtime-not-loaded})]
                   (exec-command (clj->js (cond-> {"cmd" "rpc-respond"
                                                   "session_id" sid
                                                   "req_id" req-id
                                                   "op" "sci-eval"
                                                   "ok" (boolean (:ok? eval-res))
                                                   "now_ms" (.now js/Date)}
                                            (:ok? eval-res) (assoc "result" (:result eval-res))
                                            (not (:ok? eval-res)) (assoc "error" (when (:error eval-res) (name (:error eval-res))))
                                            (some? (:truncated? eval-res)) (assoc "truncated" (boolean (:truncated? eval-res)))
                                            (integer? (:duration-ms eval-res)) (assoc "duration_ms" (:duration-ms eval-res)))))))))))

(def api
  "Global BitechoBrowser API object with Closure :advanced-safe string property exports (Priority 4 & BIP-006 Part 2)."
  (browser-cli/set-js-pairs!
   #js {}
   ["initNode" init-node "ctl" ctl "execCommand" exec-command
    "grantPeerRpc" grant-peer-rpc "revokePeerRpc" revoke-peer-rpc
    "listPeerRpcGrants" list-peer-rpc-grants "sendPeerRpc" send-peer-rpc
    "evalPeerRepl" eval-peer-repl "handlePeerRpcSciRequest" handle-peer-rpc-sci-request!
    "getSupportedVerbs" browser-cli/get-supported-verbs "getState" browser-cli/get-state "getStatus" browser-shell/get-status
    "stopNode" stop-node "connect" connect "connectMesh" connect-mesh
    "disconnectMesh" disconnect-mesh "openChannel" open-channel
    "acceptChannelOffer" accept-channel-offer "p2pOffer" p2p-offer "p2pAnswer" p2p-answer
    "setP2pChannelState" set-p2p-channel-state "broadcastMessage" broadcast-message
    "sendMessage" send-message "closeSession" browser-shell/close-session "getChatHistory" browser-cli/get-chat-history
    "getSessions" browser-cli/get-sessions "resolvePeer" browser-cli/resolve-peer "onStateChange" browser-shell/on-state-change
    "handleVisibilityChange" handle-visibility-change!
    "saveStateToIndexedDB" browser-cli/save-state-to-indexed-db
    "loadStateFromIndexedDB" load-state-from-indexed-db
    "loadStateFromIndexedDb" load-state-from-indexed-db
    "restoreFromIndexedDB" restore-from-indexed-db!
    "restoreFromIndexedDb" restore-from-indexed-db!
    "createOffer" browser-cli/create-offer "acceptOffer" accept-offer
    "sendSealedMessage" send-sealed-message "runSubnetDemo" browser-cli/run-subnet-demo
    "initAnchor" browser-cli/init-anchor "getAnchorDashboard" browser-shell/get-anchor-dashboard
    "registerYubiKey" browser-cli/register-yubikey "recoverFromYubiKey" recover-from-yubikey
    "recoverFromWebCrypto" browser-shell/recover-from-webcrypto
    "createDiscoverableCredential" create-discoverable-credential
    "getDiscoverableCredential" get-discoverable-credential
    "derivePrfMldsa65Seat" browser-cli/derive-prf-mldsa65-seat "signPrfMldsa65Proof" browser-cli/sign-prf-mldsa65-proof
    "rotatePrincipal" browser-shell/rotate-principal! "provisionKemKeys" browser-shell/provision-kem-keys!
    "rotateKemKeys" browser-shell/rotate-kem-keys! "queueOffer" browser-cli/queue-offer
    "generateNonExtractableKey" browser-cli/generate-non-extractable-key
    "approveOffer" approve-offer-cmd "denyOffer" browser-cli/deny-offer-cmd
    "superviseAgent" browser-cli/supervise-agent-cmd "revokeAgentDac" browser-cli/revoke-agent-dac-cmd
    "encodeBech32m" browser-cli/encode-bech32m-cmd "decodeBech32m" browser-cli/decode-bech32m-cmd
    "runAnchorEndToEndDemo" browser-cli/run-anchor-end-to-end-demo
    "submitBip" submit-bip-cmd "consentBip" consent-bip-cmd
    "objectBip" object-bip-cmd "getBipStatus" browser-cli/get-bip-status-cmd
    "claimHardwareKeyFaucet" browser-shell/claim-hardware-key-faucet!
    "submitRelayEnvelope" browser-cli/submit-relay-envelope! "pollRelayEnvelopes" browser-shell/poll-relay-envelopes!
    "ackRelayEnvelopes" browser-shell/ack-relay-envelopes! "fetchRelayChainState" browser-shell/fetch-relay-chain-state!
    "queryStatusz" browser-shell/query-statusz!
    "checkBundleFreshness" (fn [remote-ver]
                             (let [na @browser-cli/active-node-atom
                                   st (if na @na {:diagnostics {}})
                                   res (browser/check-browser-bundle-freshness st config/version remote-ver)]
                               (when (and na (not (:fresh? res)))
                                 (swap! na update :conn fx/record-diag :stale-browser-bundle))
                               (clj->js res)))
    "startAutoUpdater" browser-cli/start-browser-auto-updater!
    "getAutoUpdaterStatus" (fn [] (clj->js (or (:updater @browser-cli/browser-runtime-atom) {})))
    "version" config/version]))

(defn exec-light-node-verb
  "Executes a single CLI verb (kebab-case or camelCase) with optional JS/CLJ params object
   against the active browser light node. Always returns a JS Promise resolving to a clean
   plain JS object matching Node/JVM light-node JSON output semantics (Rules 2, 5, 6)."
  ([verb] (exec-light-node-verb verb nil nil))
  ([verb params] (exec-light-node-verb verb params nil))
  ([verb params opts]
   (js/Promise.
    (fn [resolve _reject]
      (let [norm-verb (browser-cli/js-method-name->verb (str (or verb "")))
            params-clj (browser-cli/js-params->clj-map params)
            opts-clj (cond
                       (nil? opts) {}
                       (map? opts) opts
                       :else (let [c (js->clj opts :keywordize-keys true)]
                               (if (map? c) c {})))
            node-atom (or (:node-atom opts-clj) @browser-cli/active-node-atom)]
        (cond
          (= norm-verb "help")
          (let [topic (or (when (string? params) params) (schema/kget params-clj "verb" :verb "topic" :topic))]
            (browser-cli/res-js resolve (browser-cli/build-browser-help topic)))

          (cli/help-requested? params-clj)
          (browser-cli/res-js resolve (browser-cli/build-browser-help norm-verb))

          (contains? browser-cli/browser-unsupported-verbs norm-verb)
          (let [norm (browser-cli/normalize-cli-invocation norm-verb params-clj)]
            (when (browser-cli/deref-safe node-atom)
              (browser-shell/dispatch-mesh-peer-event!
               node-atom
               "cli"
               {:type :unknown-event
                :error "unsupported-in-browser"
                :verb norm-verb
                :timestamp-ms (.now js/Date)}
               nil))
            (browser-cli/res-js resolve (:response norm)))

          (not (browser-cli/deref-safe node-atom))
          (resolve #js {:ok false :error "node-not-initialized" :verb norm-verb})

          (= norm-verb "status")
          (resolve (browser-shell/get-status node-atom))

          (= norm-verb "statusz")
          (browser-shell/execute-ctl-statusz! params-clj resolve)

          (= norm-verb "tracker-live-fold")
          (browser-shell/execute-tracker-live-fold! node-atom params-clj resolve)

          (= norm-verb "provision-kem-keys")
          (.then (browser-shell/provision-kem-keys! (assoc params-clj :node-atom node-atom)) resolve)

          (= norm-verb "rotate-kem-keys")
          (.then (browser-shell/rotate-kem-keys! (assoc params-clj :node-atom node-atom)) resolve)

          :else
          (let [run-verb!
                (fn []
                  (let [node-snap @node-atom
                        priv (or (get-in node-snap [:keypair :private-key])
                                 (:privkey-bytes @browser-cli/anchor-state-atom))
                        exec-res (browser-cli/dispatch-browser-cli node-snap norm-verb params-clj priv)
                        resp (browser/annotate-browser-keystore-error
                              (:response exec-res)
                              (browser-cli/detect-browser-keystore-tier node-snap))]
                    (commit-exec-cli-state! node-atom exec-res)
                    (browser-shell/handle-cli-http-result!
                     node-atom exec-res resp params-clj norm-verb resolve
                     {:local-only? (schema/kget params-clj "local_only" "local-only" "localOnly")})))]
            (if (and (puzzle-ops/command-requires-sci? norm-verb params-clj)
                     (not (puzzle-ops/sci-loaded?)))
              (-> (browser-cli/ensure-sci-loaded!)
                  (.then (fn [lr]
                           (if (true? (gobj/get lr "ok"))
                             (run-verb!)
                             (resolve lr)))))
              (run-verb!)))))))))

(defn exec-light-node-cli
  "Executes a CLI string (e.g. \"p2p-channel-state --session-id s1 --connected true\")
   or argv array against the active browser light node, returning a JS Promise."
  ([argv-or-str] (exec-light-node-cli argv-or-str nil))
  ([argv-or-str opts]
   (let [input-clj (cond
                     (string? argv-or-str) argv-or-str
                     (vector? argv-or-str) argv-or-str
                     (sequential? argv-or-str) (vec argv-or-str)
                     (map? argv-or-str) argv-or-str
                     (nil? argv-or-str) "status"
                     :else (js->clj argv-or-str))
         parsed (cli/parse-cli-command input-clj)]
     (cond
       (and (:ok? parsed) (contains? browser-cli/browser-unsupported-verbs (:verb parsed)))
       (exec-light-node-verb (:verb parsed) (:opts parsed) opts)

       (and (:ok? parsed) (= "help" (:verb parsed)))
       (exec-light-node-verb "help" (first (:args parsed)) opts)

       (and (:ok? parsed)
            (or (cli/help-requested? (:opts parsed))
                (cli/help-requested? (:cmd-map parsed))))
       (exec-light-node-verb (:verb parsed) {"help" true} opts)

       :else
       (ctl input-clj opts)))))

(defn- route-and-commit-delivery!
  "Routes `out-envs`, commits delivery outcome via `hub-dispatch/commit-delivery-outcome`,
   updates `:light-state`/`:sessions`/`:chat-history`, emits diagnostics, persists, and notifies UI."
  [na prep-res out-envs make-history-entry]
  (let [route-outcomes (mapv #(route-browser-envelope! na %) out-envs)
        mesh-ok? (boolean (some :mesh-submitted? route-outcomes))
        p2p-ok? (boolean (some :p2p-direct? route-outcomes))
        mesh-peers (reduce + 0 (map #(schema/long0 (:mesh-peers-targeted %)) route-outcomes))
        p2p-peers (reduce + 0 (map #(schema/long0 (:p2p-peers-targeted %)) route-outcomes))
        first-err (some :error route-outcomes)
        committed (hub-dispatch/commit-delivery-outcome
                   (:state prep-res)
                   (hub-common/fx-fanout-intent (:effects prep-res))
                   {:mesh-submitted? mesh-ok?
                    :p2p-direct? p2p-ok?
                    :mesh-peers-targeted mesh-peers
                    :p2p-peers-targeted p2p-peers
                    :error first-err
                    :now-ms (.now js/Date)})
        new-st (:state committed)
        resp (:response committed)
        cmd-ok? (boolean (:ok? committed))]
    (swap! na (fn [curr]
                (-> curr
                    (assoc :light-state new-st)
                    (assoc :sessions (:sessions new-st))
                    (update :chat-history
                            (fn [h] (conj (vec (or h [])) (make-history-entry curr cmd-ok? resp)))))))
    (doseq [diag-ev (:stdout-events committed)]
      (browser-cli/emit-diagnose-event! na diag-ev))
    (browser-cli/persist-na! na)
    (browser-shell/notify-ui-listeners!)
    {:ok? cmd-ok?
     :resp resp
     :mesh-ok? mesh-ok?
     :p2p-ok? p2p-ok?
     :peers-targeted (+ mesh-peers p2p-peers)}))

(defn send-message-v1
  "D40.4 v1.0.0: Multi-line UTF-8 safe sealed message sender accepting either
   `(sessionId, text)` positional or `({sessionId, text})` object.
   Returns a Promise resolving to `{ ok, sessionId, seq, burn, error }`."
  ([arg1] (send-message-v1 arg1 nil nil))
  ([arg1 arg2] (send-message-v1 arg1 arg2 nil))
  ([arg1 arg2 opts]
   (let [opts-clj (browser-cli/js-params->clj-map opts)
         na (browser-cli/resolve-node-atom opts-clj)
         parsed (browser-cli/normalize-send-message-args (browser-cli/normalize-js-arg1 arg1) arg2)]
     (cond
       (not (:ok? parsed))
       (browser-cli/send-error-promise "sessionId" nil (name (:error parsed)))

       (not (browser-cli/deref-safe na))
       (browser-cli/send-error-promise "sessionId" (:session-id parsed) "node-not-initialized")

       :else
       (let [node @na
             privkey (browser-cli/active-privkey node)
             sid (:session-id parsed)
             text (:text parsed)]
         (if-not privkey
           (browser-cli/send-error-promise "sessionId" sid "hardware-unlock-required")
           (let [sessions (or (get-in node [:light-state :sessions]) {})
                 direct-sess (get sessions sid)
                 target-pub (if direct-sess
                              (:peer direct-sess)
                              (browser-cli/resolve-peer-target node sid))
                 resolved-sid (browser-cli/resolve-best-open-session-id sessions target-pub (when direct-sess sid))
                 resolved-sess (when resolved-sid (get sessions resolved-sid))
                 actual-peer-pub (or (:peer resolved-sess) target-pub)
                 now-ms (.now js/Date)
                 cmd-map (cond-> {"cmd" "send"
                                  "peer" actual-peer-pub
                                  "text" text
                                  "message" text
                                  "now_ms" now-ms}
                           resolved-sid (assoc "session_id" resolved-sid))
                 prep-res (hub-dispatch/prepare-send-compat (:light-state node) cmd-map privkey)
                 out-envs (:net-envelopes prep-res)]
             (if-not (and (:ok? prep-res) (seq out-envs))
               (do
                 (swap! na assoc :light-state (:state prep-res))
                 (browser-shell/notify-ui-listeners!)
                 (browser-cli/send-error-promise "sessionId" (or resolved-sid sid) (or (get-in prep-res [:response "error"]) "no-open-session-for-peer") true))
               (let [{:keys [ok? resp mesh-ok? p2p-ok? peers-targeted]}
                     (route-and-commit-delivery!
                      na prep-res out-envs
                      (fn [curr cmd-ok? r]
                        {:timestamp (.toISOString (js/Date.))
                         :direction :outgoing
                         :peer (or (:petname (browser-cli/resolve-petname-entry curr actual-peer-pub))
                                   actual-peer-pub)
                         :sessionId (or (get r "session_id") resolved-sid sid)
                         :seq (get r "seq")
                         :text text
                         :status (if cmd-ok? :sent :failed)
                         :error (when-not cmd-ok? (get r "error"))}))]
                 (js/Promise.resolve #js {"ok" ok?
                                          "sessionId" (or (get resp "session_id") resolved-sid sid)
                                          "seq" (get resp "seq")
                                          "burn" (schema/long0 (get resp "burn"))
                                          "meshSubmitted" mesh-ok?
                                          "p2pDirect" p2p-ok?
                                          "peersTargeted" peers-targeted
                                          "error" (when-not ok?
                                                    (or (get resp "error") "mesh-submit-failed"))}))))))))))

(defn send-broadcast-v1
  "D40.4 v1.0.0: Multi-line UTF-8 safe subnet broadcast sender accepting either
   `(subnetId, text)` positional or `({subnetId, text})` object.
   Returns a Promise resolving to `{ ok, subnetId, seq, burn, error }`."
  ([arg1] (send-broadcast-v1 arg1 nil nil))
  ([arg1 arg2] (send-broadcast-v1 arg1 arg2 nil))
  ([arg1 arg2 opts]
   (let [opts-clj (browser-cli/js-params->clj-map opts)
         na (browser-cli/resolve-node-atom opts-clj)
         parsed (browser-cli/normalize-send-broadcast-args (browser-cli/normalize-js-arg1 arg1) arg2)]
     (cond
       (not (:ok? parsed))
       (browser-cli/send-error-promise "subnetId" nil (name (:error parsed)))

       (not (browser-cli/deref-safe na))
       (browser-cli/send-error-promise "subnetId" (:subnet-id parsed) "node-not-initialized")

       :else
       (let [node @na
             privkey (browser-cli/active-privkey node)
             sub-id (:subnet-id parsed)
             text (:text parsed)
             {:keys [pqc-opts pqc-fail]} (browser-shell/pqc-broadcast-ctx na privkey)]
         (cond
           (not privkey)
           (browser-cli/send-error-promise "subnetId" sub-id "hardware-unlock-required")

           pqc-fail
           (browser-cli/send-error-promise "subnetId" sub-id (:error pqc-fail) true)

           :else
           (let [now-ms (.now js/Date)
                 prep-res (hub-dispatch/prepare-broadcast-compat (browser-cli/ls-of na)
                                                                 {"subnet_id" sub-id
                                                                  "text" text
                                                                  "message" text
                                                                  "now_ms" now-ms}
                                                                 privkey
                                                                 pqc-opts)
                 out-envs (:net-envelopes prep-res)]
             (if-not (and (:ok? prep-res) (seq out-envs))
               (do
                 (swap! na assoc :light-state (:state prep-res)) (browser-cli/persist-na! na) (browser-shell/notify-ui-listeners!)
                 (browser-cli/send-error-promise "subnetId" sub-id (or (get-in prep-res [:response "error"]) "broadcast-prepare-failed") true))
               (let [{:keys [ok? resp mesh-ok? p2p-ok? peers-targeted]}
                     (route-and-commit-delivery!
                      na prep-res out-envs
                      (fn [_ cmd-ok? r]
                        (let [out-sub (or (get r "subnet_id") sub-id)
                              out-msg-id (get r "msg_id")
                              out-encrypted? (true? (get r "encrypted"))
                              out-key-epoch (get r "key_epoch")
                              out-suite-id (get r "suite_id")]
                          (cond-> {:timestamp (.toISOString (js/Date.))
                                   :direction :outgoing
                                   :peer out-sub
                                   :sessionId out-sub
                                   :seq (get r "seq")
                                   :text text
                                   :status (if cmd-ok? :sent :failed)
                                   :error (when-not cmd-ok? (get r "error"))}
                            out-msg-id (assoc :msgId out-msg-id)
                            out-encrypted? (assoc :encrypted true)
                            (some? out-key-epoch) (assoc :keyEpoch out-key-epoch)
                            out-suite-id (assoc :suiteId out-suite-id)))))]
                 (js/Promise.resolve #js {"ok" ok?
                                          "subnetId" (or (get resp "subnet_id") sub-id)
                                          "seq" (get resp "seq")
                                          "msgId" (get resp "msg_id")
                                          "burn" (schema/long0 (get resp "burn"))
                                          "encrypted" (true? (get resp "encrypted"))
                                          "keyEpoch" (get resp "key_epoch")
                                          "suiteId" (get resp "suite_id")
                                          "meshSubmitted" mesh-ok?
                                          "p2pDirect" p2p-ok?
                                          "peersTargeted" peers-targeted
                                          "error" (when-not ok? (get resp "error"))}))))))))))

(defn open-channel-v11
  "BIP-017a v1.1.0: Opens a payment/messaging channel to `callee` and returns a Promise."
  ([callee] (open-channel-v11 callee nil))
  ([callee opts]
   (browser-cli/with-opts-node opts
     (fn [na opts-clj]
       (js/Promise.resolve (open-channel na callee
                                         (schema/long0 (schema/kget opts-clj :price "price") 10)
                                         (schema/long0 (schema/kget opts-clj :deposit "deposit") 500)))))))

(defn open-session-v11
  "BIP-017a v1.1.0: Opens an encrypted session/channel with `peer` and returns a Promise."
  ([peer] (open-session-v11 peer nil))
  ([peer opts]
   (open-channel-v11 peer opts)))

(defn accept-offer-v11
  "BIP-017a v1.1.0: Accepts an inbound channel offer and returns a Promise."
  ([offer] (accept-offer-v11 offer nil))
  ([offer opts]
   (browser-cli/with-opts-node opts (fn [na _] (js/Promise.resolve (accept-offer na offer))))))

(defn approve-offer-v11
  "BIP-017a v1.1.0: Approves a pending offer by `offerId` and returns a Promise."
  ([offer-id] (approve-offer-v11 offer-id nil))
  ([offer-id opts]
   (js/Promise.resolve (approve-offer-cmd offer-id opts))))

(defn recover-yubikey-v11
  "BIP-017a v1.1.0: Recovers identity from a WebAuthn / YubiKey hardware anchor and returns a Promise."
  ([] (recover-yubikey-v11 nil))
  ([opts]
   (js/Promise.resolve (recover-from-yubikey opts))))

(defn- reconnect-browser-node!
  "Wave 13A: Tears down ALL active direct P2P and mesh RTCPeerConnections + RTCDataChannels
   + timers cleanly (bumping generations) before re-dialing the mesh."
  [opts]
  (when-let [na @browser-cli/active-node-atom]
    (teardown-all-mesh-and-p2p! na "reconnect-teardown")
    (swap! na assoc :active-channels {} :relay-poll-timer nil))
  (js/Promise.resolve (connect-mesh opts)))

(defn build-light-node-api
  "Constructs the unified `BitechoLightNode` browser console CLI & v1.1.0 Headless API object
   exposing EVERY Node/JVM CLI verb from `browser-cli/browser-cli-verb-inventory` as a camelCase
   Promise-returning method, plus the additive D40.4 v1.0.0 contract (`apiVersion`, `getStatus`,
   `onEvent`, `listPetnames`, `setPetname`, `listSessions`, `listSubnets`, `sendMessage`,
   `sendBroadcast`, `getArtifact`), BIP-017a v1.1.0 additive facade (`openChannel`, `openSession`,
   `acceptOffer`, `approveOffer`, `denyOffer`, `listPendingOffers`, `registerYubiKey`,
   `recoverYubiKey`, `saveIdentity`, `getChunkedArtifact`), `exec`, `cli`, `help`, `verbs`,
   `peers`, `reconnect`, and `autoUpdaterStatus`."
  []
  (let [obj (browser-cli/set-js-pairs!
             #js {}
             ["apiVersion" browser-cli/api-version
              "exec" exec-light-node-verb "cli" exec-light-node-cli
              "verbs" (fn [] (browser-cli/p-js browser-cli/browser-cli-verb-inventory))
              "peers" (fn [] (browser-cli/get-peers-status @browser-cli/active-node-atom))
              "reconnect" (fn [& [opts]] (reconnect-browser-node! opts))
              "disconnect" (fn [] (js/Promise.resolve (disconnect-mesh @browser-cli/active-node-atom)))
              "autoUpdaterStatus" (fn [] (browser-cli/p-js (or (:updater @browser-cli/browser-runtime-atom) {:status "not-started"})))
              "initNode" init-node "stopNode" stop-node "getState" browser-cli/get-state
              "getStatus" browser-shell/get-light-node-status "onEvent" browser-cli/on-event
              "listPetnames" browser-cli/list-petnames-v1 "setPetname" browser-shell/set-petname-v1
              "listSessions" browser-cli/list-sessions-v1 "listSubnets" browser-cli/list-subnets-v1
              "sendMessage" send-message-v1 "sendBroadcast" send-broadcast-v1
              "getArtifact" browser-shell/get-artifact-v1 "version" config/version])]
    ;; Attach every recognized CLI verb as a Closure :advanced-safe camelCase JS method
    (doseq [[verb {:keys [js-method]}] browser-cli/browser-cli-verb-inventory]
      (gobj/set obj js-method
                (fn [& [params opts]]
                  (exec-light-node-verb verb params opts))))
    ;; Attach additive BIP-017a v1.1.0 + backup + PQC top-level camelCase facade methods
    (let [with-node! (fn [f] (if-let [na @browser-cli/active-node-atom] (f na) (browser-cli/node-not-initialized-promise)))]
      (browser-cli/set-js-pairs!
       obj
       ["subscribeSubnets" browser-shell/subscribe-subnets-v1 "openChannel" open-channel-v11
        "openSession" open-session-v11 "acceptOffer" accept-offer-v11
        "approveOffer" approve-offer-v11 "denyOffer" browser-cli/deny-offer-v11
        "listPendingOffers" browser-cli/list-pending-offers-v11 "registerYubiKey" browser-cli/register-yubikey-v11
        "recoverYubiKey" recover-yubikey-v11 "recoverFromWebCrypto" browser-shell/recover-from-webcrypto
        "rotatePrincipal" browser-shell/rotate-principal! "saveIdentity" browser-cli/save-identity-v11
        "getChunkedArtifact" browser-shell/get-chunked-artifact-v11 "queryStatusz" browser-shell/query-statusz!
        "backupPut" browser-shell/browser-backup-put-v1 "backupRestore" browser-shell/browser-backup-restore-v1
        "backupStatus" browser-cli/browser-backup-status-v1 "provisionKemKeys" browser-shell/provision-kem-keys!
        "rotateKemKeys" browser-shell/rotate-kem-keys!
        "keyProviderStatus"
        (fn []
          (with-node!
            (fn [na]
              (let [provider (browser-cli/active-browser-key-provider @na)
                    tier (kp/security-tier provider)]
                (browser-cli/p-js {"ok" true
                                   "pubkey" (kp/public-key provider)
                                   "keystore_security_tier" (name tier)
                                   "non_extractable" (contains? #{:webcrypto-non-extractable :webauthn-prf-non-extractable} tier)
                                   "webcrypto_available" (browser-cli/browser-webcrypto-available?)
                                   "webauthn_available" (browser-cli/browser-webauthn-available?)
                                   "async_sign_supported" (satisfies? kp/IAsyncKeyProvider provider)})))))
        "initWebCryptoKeyProvider"
        (fn []
          (with-node!
            (fn [na]
              (-> (browser-shell/create-browser-webcrypto-key-provider! na)
                  (.then (fn [res]
                           (clj->js {"ok" (boolean (:ok? res))
                                     "pubkey" (:pubkey res)
                                     "keystore_security_tier" (name (or (:tier res) :ephemeral-memory))
                                     "persisted_idb" (boolean (:persisted-idb? res))
                                     "error" (when (:error res) (name (:error res)))})))))))
        "signAsync"
        (fn [msg]
          (with-node!
            (fn [na]
              (let [provider (browser-cli/active-browser-key-provider @na)
                    msg-u8 (cond
                             (instance? js/Uint8Array msg) msg
                             (string? msg) (fressian/utf8->bytes msg)
                             :else (fressian/utf8->bytes (str (or msg ""))))]
                (-> (kp/sign-async provider msg-u8)
                    (.then #(browser-cli/format-sign-async-result-js provider %)))))))
        "signQuorumPointer"
        (fn [req]
          (with-node!
            (fn [na]
              (let [m (browser-cli/opts-obj->clj req)
                    subnet (str (or (schema/kget m :subnet :subnet-id) ""))
                    path (str (or (:path m) ""))
                    seq-num (schema/long0 (:seq m))
                    target-cid (schema/kget m :targetCid :target-cid :target_cid)
                    provider (browser-cli/active-browser-key-provider @na)
                    msg-u8 (wave-c/build-quorum-signing-bytes subnet path seq-num target-cid)]
                (if (or (str/blank? subnet) (str/blank? path) (not (pos? seq-num)))
                  (js/Promise.resolve (browser-cli/js-err "invalid-quorum-pointer-params"))
                  (-> (kp/sign-async provider msg-u8)
                      (.then #(browser-cli/format-sign-async-result-js
                               provider %
                               {"subnet" subnet "path" path "seq" seq-num
                                "target_cid" (or target-cid "tombstone")
                                "signing_bytes_hex" (fressian/bytes->hex msg-u8)}))))))))]))
    obj))

(def light-node-api
  "Global BitechoLightNode console CLI parity API object (Rule 6)."
  (build-light-node-api))

(defn build-browser-mcp-adapter
  "Builds Browser MCP JSON-RPC 2.0 adapter delegating to `mcp/handle-jsonrpc-request-async`
   and routing `tools/call` through `exec-light-node-verb` (fail-closed on unsupported verbs).
   Attaches `.tools`, `.request`, and `.requestJson` onto `base-fn` so `BitechoLightNode.mcp`
   preserves callable CLI verb `fn?` parity alongside MCP JSON-RPC dispatch."
  ([] (build-browser-mcp-adapter exec-light-node-verb nil))
  ([exec-verb-fn] (build-browser-mcp-adapter exec-verb-fn nil))
  ([exec-verb-fn base-fn]
   (let [parse-req (fn [req-or-json]
                     (cond
                       (string? req-or-json)
                       (let [trimmed (str/trim req-or-json)]
                         (if (str/blank? trimmed)
                           ::blank
                           (try
                             (let [v (js->clj (.parse js/JSON trimmed) :keywordize-keys false)]
                               (if (map? v) v ::parse-error))
                             (catch :default _ ::parse-error))))

                       (map? req-or-json)
                       req-or-json

                       (some? req-or-json)
                       (let [v (js->clj req-or-json :keywordize-keys false)]
                         (if (map? v) v ::parse-error))

                       :else ::parse-error))
         stringify (fn [m] (.stringify js/JSON (clj->js m)))
         exec-cmd-async! (fn [cmd-map on-done]
                           (try
                             (let [p (exec-verb-fn (get cmd-map "cmd") cmd-map nil)]
                               (.then p
                                      (fn [resp]
                                        (on-done (if (map? resp) resp (js->clj resp :keywordize-keys false))))
                                      (fn [err]
                                        (on-done {"ok" false
                                                  "error" (str (or (when err (.-message err)) err "browser-mcp-exec-failed"))}))))
                             (catch :default e
                               (on-done {"ok" false "error" (str (or (.-message e) e "browser-mcp-exec-failed"))}))))
         dispatch-clj (fn [req-or-json as-json?]
                        (js/Promise.
                         (fn [resolve _reject]
                           (let [parsed (parse-req req-or-json)]
                             (cond
                               (= parsed ::blank)
                               (resolve nil)

                               (= parsed ::parse-error)
                               (let [err-resp {"jsonrpc" "2.0"
                                               "id" nil
                                               "error" {"code" -32700 "message" "Parse error"}}]
                                 (resolve (if as-json? (stringify err-resp) (clj->js err-resp))))

                               :else
                               (mcp/handle-jsonrpc-request-async
                                parsed exec-cmd-async! stringify
                                (fn [rpc-resp]
                                  (resolve (when rpc-resp
                                             (if as-json? (stringify rpc-resp) (clj->js rpc-resp)))))))))))
         target (or base-fn
                    (fn [& args]
                      (let [p (first args)
                            opts (second args)]
                        (exec-verb-fn "mcp" p opts))))]
     (gobj/set target "tools" (fn [] (browser-cli/p-js mcp/curated-mcp-tools)))
     (gobj/set target "request" (fn [req-or-json] (dispatch-clj req-or-json false)))
     (gobj/set target "requestJson" (fn [req-or-json] (dispatch-clj req-or-json true)))
     target)))

(def light-node-mcp-api
  "Browser MCP JSON-RPC 2.0 adapter instance shared by BitechoLightNode.mcp and BitechoBrowser.mcp."
  (build-browser-mcp-adapter exec-light-node-verb (gobj/get light-node-api "mcp")))

(defn build-browser-mcp-app-bridge
  "Builds Browser narrow capability-gated MCP App Bridge for sandboxed iframes (`postMessage`)
   and same-origin tabs (`BroadcastChannel(\"bitecho-mcp-v1\")`). Defaults to strict `:read-only`
   policy; mutating tools require explicit `mutationPolicy: \"allow-with-confirm\"` + `confirmFn`;
   private keys/keystores/passphrases are never exposed and recursively redacted."
  ([] (build-browser-mcp-app-bridge light-node-mcp-api))
  ([mcp-adapter]
   (let [opts->clj #(or (browser-cli/js-opts->map %) {})
         opt-get (fn [opts k jk] (when opts (or (get opts k) (gobj/get opts jk))))
         err-js #(clj->js {"ok" false "error" (if (keyword? %) (name %) (str %))})
         parse-json-fn #(js->clj (.parse js/JSON %) :keywordize-keys false)
         write-json-fn #(.stringify js/JSON (clj->js %))
         mounted-out (fn [mounted extra]
                       (clj->js (merge extra {"ok" true
                                              "unmount" (gobj/get mounted "unmount")
                                              "stats" (gobj/get mounted "stats")
                                              "diagnostics" (gobj/get mounted "diagnostics")})))
         reply-rpc-error! (fn [reply! req-id code msg]
                            (reply! (mcp-bridge/wrap-bridge-envelope
                                     (mcp-bridge/jsonrpc-error-response req-id code msg))))
         deny-rpc! (fn [stats-k reply! req-id code msg]
                     (swap! browser-cli/browser-runtime-atom update-in [:mcp-bridge-stats stats-k :denied] browser-cli/inc0)
                     (reply-rpc-error! reply! req-id code msg))
         resolve-or-create-iframe!
         (fn [container-or-iframe]
           (if (= "IFRAME" (str/upper-case (str (or (gobj/get container-or-iframe "tagName") ""))))
             container-or-iframe
             (let [el (.createElement js/document "iframe")]
               (.appendChild container-or-iframe el)
               el)))
         parse-policy #(relay-pool/parse-mcp-bridge-policy (opts->clj %))
         current-self-origin #(or (opt-get % :selfOrigin "selfOrigin") (browser-cli/browser-self-origin))
         record-diags! #(swap! browser-cli/browser-runtime-atom update-in [:mcp-bridge-stats %1] mcp-bridge/record-bridge-decision-stats %2)
         reply-rpc-result!
         (fn [reply! resp-js]
           (reply! (mcp-bridge/wrap-bridge-envelope
                    (mcp-bridge/sanitize-mcp-bridge-payload
                     (js->clj resp-js :keywordize-keys false) parse-json-fn write-json-fn))))
         execute-decision!
         (fn [stats-k decision confirm-fn reply!]
           (let [plan (mcp-bridge/plan-bridge-decision-action decision (fn? confirm-fn) parse-json-fn write-json-fn)]
             (case (:plan plan)
               :ignore nil
               :reply (reply! (:envelope plan))
               :deny (deny-rpc! stats-k reply! (:req-id plan) (:code plan) (:message plan))
               :execute-rpc
               (-> (.request mcp-adapter (clj->js (:rpc-req plan)))
                   (.then #(reply-rpc-result! reply! %))
                   (.catch #(reply-rpc-error! reply! (:req-id plan) -32603 (or (schema/err-msg %) "bridge-exec-failed"))))
               :confirm-and-execute
               (-> (js/Promise.resolve (confirm-fn (clj->js (:confirm-payload plan))))
                   (.then (fn [approved?]
                            (if-not (boolean approved?)
                              (deny-rpc! stats-k reply! (:req-id plan) -32002 "User denied mutating MCP tool execution")
                              (-> (.request mcp-adapter (clj->js (:rpc-req plan)))
                                  (.then #(reply-rpc-result! reply! %))))))
                   (.catch #(deny-rpc! stats-k reply! (:req-id plan) -32002 (or (schema/err-msg %) "confirmation-error")))))))
         mount-iframe!
         (fn [iframe-el & [opts]]
           (let [pol (parse-policy opts)
                 self-origin (current-self-origin opts)
                 win-target (or (opt-get opts :window "window") (when (exists? js/window) js/window))
                 iframe-win (when iframe-el (gobj/get iframe-el "contentWindow"))
                 sandbox-attr (when (and iframe-el (fn? (gobj/get iframe-el "getAttribute")))
                                (.getAttribute iframe-el "sandbox"))
                 sb-check (mcp-bridge/validate-sandbox-flags sandbox-attr pol)
                 confirm-fn (opt-get opts :confirmFn "confirmFn")
                 stats-k :post-message
                 _ (swap! browser-cli/browser-runtime-atom assoc-in [:mcp-bridge-stats stats-k]
                          {:requests 0 :allowed 0 :denied 0 :diagnostics []})]
             (cond
               (nil? iframe-win) (err-js :missing-iframe-content-window)
               (not (:ok? sb-check)) (err-js (:error sb-check))
               (nil? win-target) (err-js :missing-host-window)
               :else
               (let [on-msg
                     (fn [ev]
                       (when (= (gobj/get ev "source") iframe-win)
                         (let [src-origin (gobj/get ev "origin")
                               raw-data (gobj/get ev "data")
                               env-clj (when raw-data (js->clj raw-data :keywordize-keys false))
                               decision (mcp-bridge/evaluate-bridge-request
                                         {:transport :post-message :source-origin src-origin :self-origin self-origin
                                          :source-matched? true :envelope env-clj :policy pol
                                          :sandboxed-null-origin? (or (:allow-sandboxed-null-origin? pol) (= "null" src-origin))})
                               reply-origin (mcp-bridge/resolve-reply-target-origin src-origin self-origin)
                               reply! #(.postMessage iframe-win (clj->js %) reply-origin)]
                           (when (or (:ok? decision)
                                     (and (map? env-clj) (= mcp-bridge/mcp-bridge-channel (get env-clj "channel"))))
                             (record-diags! stats-k decision)
                             (execute-decision! stats-k decision confirm-fn reply!)))))]
                 (.addEventListener win-target "message" on-msg)
                 (clj->js {"ok" true
                           "unmount" #(.removeEventListener win-target "message" on-msg)
                           "stats" #(clj->js (get-in @browser-cli/browser-runtime-atom [:mcp-bridge-stats stats-k]))
                           "diagnostics" #(clj->js (get-in @browser-cli/browser-runtime-atom [:mcp-bridge-stats stats-k :diagnostics]))})))))
         verify-attributed-app-in-host!
         (fn [app-origin app-cid]
           (let [norm-cid (when (string? app-cid) (str/lower-case (str/trim app-cid)))]
             (mcp-bridge/verify-attributed-app-pointer
              app-origin app-cid
              (get-in @browser-cli/browser-runtime-atom [:verified-app-pointers [app-origin norm-cid]])
              (when @browser-cli/active-node-atom (:light-state @@browser-cli/active-node-atom))
              relay-pool/match-attributed-app-pointer
              data/verify-pointer)))
         prompt-app-grant-modal!
         (fn [{:keys [scope] :as modal-opts}]
           (if-not (and (exists? js/document) (.-body js/document))
             (js/Promise.resolve false)
             (js/Promise.
              (fn [resolve _]
                (let [spec (mcp-bridge/grant-modal-spec scope (relay-pool/format-app-grant-modal-body modal-opts))
                      mk (fn [tag css text]
                           (let [el (.createElement js/document tag)]
                             (set! (.-cssText (.-style el)) css)
                             (when text (set! (.-textContent el) text))
                             el))
                      overlay (mk "div" (:overlay-css spec) nil)
                      card (mk "div" (:card-css spec) nil)
                      btn-row (mk "div" (:btn-row-css spec) nil)
                      deny-btn (mk "button" (:deny-css spec) "Deny")
                      allow-btn (mk "button" (:allow-css spec) (:allow-text spec))
                      finish! (fn [ok?]
                                (when (.-parentNode overlay) (.removeChild (.-parentNode overlay) overlay))
                                (resolve (boolean ok?)))]
                  (.addEventListener deny-btn "click" (fn [_] (finish! false)))
                  (.addEventListener allow-btn "click" (fn [_] (finish! true)))
                  (doseq [c [deny-btn allow-btn]] (.appendChild btn-row c))
                  (doseq [c [(mk "h3" (:title-css spec) (:title-text spec))
                             (mk "div" (:body-css spec) (:body-text spec))
                             btn-row]]
                    (.appendChild card c))
                  (.appendChild overlay card)
                  (.appendChild (.-body js/document) overlay))))))
         enqueue-app-grant-check!
         (fn [{:keys [app-origin cid scope] :as modal-opts}]
           (let [prev (or (:grant-modal-tail @browser-cli/browser-runtime-atom) (js/Promise.resolve nil))
                 next-p (.then prev
                               (fn [_]
                                 (if (:granted? (artifact-browser/check-app-grant (browser-cli/app-grants-state) app-origin cid scope (.now js/Date)))
                                   true
                                   (-> (prompt-app-grant-modal! modal-opts)
                                       (.then (fn [approved?]
                                                (let [[st' _] (artifact-browser/transition-app-grants
                                                               (browser-cli/app-grants-state)
                                                               {:type (if approved? :grant :deny) :app-origin app-origin
                                                                :cid cid :scope scope :now-ms (.now js/Date)})]
                                                  (swap! browser-cli/browser-runtime-atom assoc :app-grants st')
                                                  (boolean approved?))))))))]
             (swap! browser-cli/browser-runtime-atom assoc :grant-modal-tail (.catch next-p (fn [_] nil)))
             next-p))
         handle-attributed-app-bc!
         (fn [stats-k env-clj reply!]
           (let [plan (mcp-bridge/plan-attributed-bc-request
                       {:env-clj env-clj
                        :verify-app-fn verify-attributed-app-in-host!
                        :allowed-paid-plugin-ops (:allowed-paid-plugin-ops @browser-cli/browser-runtime-atom)
                        :prepare-rpc-fn relay-pool/prepare-attributed-app-rpc})
                 run-rpc! (fn [req-id eff-req]
                            (-> (.request mcp-adapter (clj->js eff-req))
                                (.then (fn [resp-js]
                                         (swap! browser-cli/browser-runtime-atom update-in [:mcp-bridge-stats stats-k :allowed] browser-cli/inc0)
                                         (reply-rpc-result! reply! resp-js)))
                                (.catch #(reply-rpc-error! reply! req-id -32603 (or (schema/err-msg %) "bridge-exec-failed")))))]
             (case (:plan plan)
               :ignore nil
               :deny (deny-rpc! stats-k reply! (:req-id plan) (:code plan) (:message plan))
               :execute (run-rpc! (:req-id plan) (:eff-req plan))
               :prompt-and-execute
               (-> (enqueue-app-grant-check! (:modal-opts plan))
                   (.then (fn [approved?]
                            (if approved?
                              (run-rpc! (:req-id plan) (:eff-req plan))
                              (deny-rpc! stats-k reply! (:req-id plan) -32002
                                         (str "User denied artifact app " (name (:scope plan)) " grant")))))))))
         start-bc!
         (fn [& [opts]]
           (let [pol (parse-policy opts)
                 self-origin (current-self-origin opts)
                 bc-factory (or (opt-get opts :broadcastChannelFactory "broadcastChannelFactory")
                                (when (exists? js/BroadcastChannel) #(js/BroadcastChannel. %)))
                 confirm-fn (opt-get opts :confirmFn "confirmFn")
                 ignore-active? (boolean (opt-get opts :ignoreActiveNodeCheck "ignoreActiveNodeCheck"))
                 stats-k :broadcast-channel
                 _ (swap! browser-cli/browser-runtime-atom assoc-in [:mcp-bridge-stats stats-k]
                          {:requests 0 :allowed 0 :denied 0 :diagnostics []})]
             (if-not (fn? bc-factory)
               (browser-cli/js-err "broadcast-channel-unavailable")
               (let [bc (bc-factory mcp-bridge/mcp-bridge-channel)
                     make-bc-reply! (fn [ch cid]
                                      (fn [msg-map]
                                        (let [scoped-js (clj->js (mcp-bridge/build-bc-scoped-reply msg-map ch cid))]
                                          (if ch
                                            (let [rbc (bc-factory ch)]
                                              (try (.postMessage rbc scoped-js)
                                                   (finally
                                                     (when-let [close-fn (gobj/get rbc "close")]
                                                       (.call close-fn rbc)))))
                                            (.postMessage bc scoped-js)))))
                     on-bc-msg (fn [ev]
                                 (when (or ignore-active? (some? @browser-cli/active-node-atom))
                                   (let [raw-data (gobj/get ev "data")
                                         src-origin (or (gobj/get ev "origin") self-origin)
                                         env-clj (when raw-data (js->clj raw-data :keywordize-keys false))]
                                     (if (mcp-bridge/attributed-bc-envelope? env-clj src-origin self-origin)
                                       (let [reply! (make-bc-reply! (get env-clj "reply_channel") (get env-clj "client_id"))]
                                         (swap! browser-cli/browser-runtime-atom update-in [:mcp-bridge-stats stats-k :requests] browser-cli/inc0)
                                         (handle-attributed-app-bc! stats-k env-clj reply!))
                                       (let [decision (mcp-bridge/evaluate-bridge-request
                                                       {:transport :broadcast-channel :source-origin src-origin
                                                        :self-origin self-origin :source-matched? true
                                                        :envelope env-clj :policy pol})
                                             reply! (make-bc-reply! (:reply-channel decision) (:client-id decision))]
                                         (when-not (contains? #{:ignore-notification :ignore-response} (:action decision))
                                           (record-diags! stats-k decision))
                                         (execute-decision! stats-k decision confirm-fn reply!))))))]
                 (gobj/set bc "onmessage" on-bc-msg)
                 (clj->js {"ok" true
                           "channel" mcp-bridge/mcp-bridge-channel
                           "close" #(.close bc)
                           "stats" #(clj->js (get-in @browser-cli/browser-runtime-atom [:mcp-bridge-stats stats-k]))
                           "diagnostics" #(clj->js (get-in @browser-cli/browser-runtime-atom [:mcp-bridge-stats stats-k :diagnostics]))})))))
         launch-app!
         (fn [container-or-iframe opts]
           (let [m (opts->clj opts)
                 self-origin (current-self-origin opts)
                 pol (parse-policy opts)
                 url-chk (mcp-bridge/validate-app-url (str (or (:url m) ""))
                                                      {:self-origin self-origin :allowed-origins (:allowed-origins pol)})
                 sandbox-str (str (or (:sandbox m) "allow-scripts"))
                 sb-chk (mcp-bridge/validate-sandbox-flags sandbox-str pol)]
             (cond
               (not (:ok? url-chk)) (err-js (:error url-chk))
               (not (:ok? sb-chk)) (err-js (:error sb-chk))
               (nil? container-or-iframe) (err-js :missing-app-container)
               :else
               (let [iframe (resolve-or-create-iframe! container-or-iframe)]
                 (.setAttribute iframe "sandbox" sandbox-str)
                 (let [mounted (mount-iframe! iframe opts)]
                   (if-not (boolean (gobj/get mounted "ok"))
                     mounted
                     (do
                       (.setAttribute iframe "src" (:url url-chk))
                       (mounted-out mounted {"url" (:url url-chk) "sandbox" sandbox-str "iframe" iframe}))))))))
         launch-artifact-app!
         (fn [container-or-iframe opts]
           (let [m (opts->clj opts)
                 html-str (str (or (:html m) ""))
                 computed-cid (when-not (str/blank? html-str)
                                (crypto/sha256-hex (.encode (js/TextEncoder.) html-str)))
                 launch-chk (mcp-bridge/validate-artifact-app-launch {:opts m :computed-cid computed-cid})]
             (cond
               (not (:ok? launch-chk)) (err-js (:error launch-chk))
               (nil? container-or-iframe) (err-js :missing-app-container)
               (not (and (exists? js/crypto) (.-getRandomValues js/crypto))) (err-js :csprng-unavailable)
               :else
               (let [nonce-bytes (js/Uint8Array. 16)
                     _ (.getRandomValues js/crypto nonce-bytes)
                     mount-nonce (apply str (map #(-> (.toString % 16) (.padStart 2 "0")) (array-seq nonce-bytes)))
                     iframe (resolve-or-create-iframe! container-or-iframe)
                     _ (.setAttribute iframe "sandbox" "allow-scripts")
                     _ (.setAttribute iframe "referrerpolicy" "no-referrer")
                     {:keys [mount-opts init-message result-extras]}
                     (mcp-bridge/build-artifact-app-mount-spec m (:art-chk launch-chk) mount-nonce)
                     mounted (mount-iframe! iframe mount-opts)]
                 (if-not (boolean (gobj/get mounted "ok"))
                   mounted
                   (do
                     (.addEventListener iframe "load"
                                        (fn []
                                          (when-let [cw (gobj/get iframe "contentWindow")]
                                            (.postMessage cw (clj->js init-message) "*"))))
                     (.setAttribute iframe "srcdoc" (:wrapped-html launch-chk))
                     (mounted-out mounted (assoc result-extras "iframe" iframe))))))))]
     #js {"channel" mcp-bridge/mcp-bridge-channel
          "mountIframe" mount-iframe!
          "startBroadcastChannel" start-bc!
          "launchApp" launch-app!
          "launchArtifactApp" launch-artifact-app!
          "validateAppUrl" (fn [u & [opts]]
                             (let [pol (parse-policy opts)
                                   r (mcp-bridge/validate-app-url u {:self-origin (current-self-origin opts)
                                                                     :allowed-origins (:allowed-origins pol)})]
                               (clj->js {"ok" (boolean (:ok? r))
                                         "url" (:url r)
                                         "error" (when (:error r) (name (:error r)))})))
          "allowedTools" (fn [& [opts]]
                           (clj->js (mcp-bridge/filter-manifest-tools (parse-policy opts))))})))

(def browser-mcp-bridge-api
  "Browser MCP App Bridge instance shared by BitechoLightNode.mcpBridge and BitechoBrowser.mcpBridge."
  (build-browser-mcp-app-bridge light-node-mcp-api))

(defn ensure-default-broadcast-channel-bridge!
  "Starts singleton read-only `BroadcastChannel(\"bitecho-mcp-v1\")` bridge when running in a Browser context."
  []
  (when (and (exists? js/BroadcastChannel) (nil? (:broadcast-channel-bridge @browser-cli/browser-runtime-atom)))
    (let [ctrl ((gobj/get browser-mcp-bridge-api "startBroadcastChannel") #js {"mutationPolicy" "deny"})]
      (when (boolean (gobj/get ctrl "ok"))
        (swap! browser-cli/browser-runtime-atom assoc :broadcast-channel-bridge ctrl)
        ctrl))))

(let [sci-loaded (fn [] (puzzle-ops/sci-loaded?))]
  (doseq [[k v] {"mcp" light-node-mcp-api
                 "mcpBridge" browser-mcp-bridge-api
                 "isSciLoaded" sci-loaded
                 "loadSciRuntime" browser-cli/ensure-sci-loaded!}]
    (gobj/set light-node-api k v)
    (gobj/set api k v)))
(gobj/set api "lightNode" light-node-api)
(doseq [k ["exec" "cli" "verbs" "peers" "reconnect"
           "backupPut" "backupRestore" "backupStatus"
           "provisionKemKeys" "rotateKemKeys"
           "keyProviderStatus" "initWebCryptoKeyProvider"
           "signAsync" "signQuorumPointer"]]
  (gobj/set api k (gobj/get light-node-api k)))
(doseq [[k v]
        {"appGrants"
         (fn []
           (let [st (browser-cli/app-grants-state)]
             (clj->js {"grants" (vec (vals (:grants st))) "counters" (:counters st)})))
         "revokeAppGrants"
         (fn [& [app-origin cid]]
           (let [cur-st (browser-cli/app-grants-state)
                 ev (if (schema/non-blank-str? app-origin)
                      {:type :revoke :app-origin app-origin :cid cid}
                      {:type :revoke-all})
                 [st' effs] (artifact-browser/transition-app-grants cur-st ev)]
             (swap! browser-cli/browser-runtime-atom assoc :app-grants st')
             (clj->js {"ok" true "effects" effs "remaining" (count (:grants st'))})))
         "selectBrowserTransports"
         (fn [peer-pk]
           (let [na @browser-cli/active-node-atom
                 {:keys [transports effects]} (disco/select-transports (when na (get-in @na [:conn :disco])) (str peer-pk) :browser)]
             (clj->js {:transports transports :diagnostics effects})))
         "planBrowserDialTargets"
         (fn [peer-pk & [fallback-cands]]
           (let [na @browser-cli/active-node-atom
                 {:keys [targets discovered-count effects]}
                 (disco/plan-dial-targets (when na (get-in @na [:conn :disco])) (str peer-pk) :browser (if fallback-cands (js->clj fallback-cands) []))]
             (clj->js {:targets targets :discoveredCount discovered-count :diagnostics effects})))}]
  (gobj/set api k v))

(when (exists? js/goog)
  (.exportSymbol js/goog "BitechoBrowser" api)
  (.exportSymbol js/goog "BitechoLightNode" light-node-api))
(when (exists? js/globalThis)
  (gobj/set js/globalThis "BitechoBrowser" api)
  (gobj/set js/globalThis "BitechoLightNode" light-node-api))
(when (exists? js/window)
  (gobj/set js/window "BitechoBrowser" api)
  (gobj/set js/window "BitechoLightNode" light-node-api))

;; Wire default BroadcastChannel bridge & document visibilitychange listener
(when (and (exists? js/window) (exists? js/BroadcastChannel))
  (ensure-default-broadcast-channel-bridge!))

(when (and (exists? js/document) (some? (.-addEventListener js/document)))
  (.addEventListener js/document "visibilitychange"
                     (fn [_]
                       (when-let [na @browser-cli/active-node-atom]
                         (let [state (if (= (.-visibilityState js/document) "hidden") "hidden" "visible")]
                           (handle-visibility-change! na state))))))
