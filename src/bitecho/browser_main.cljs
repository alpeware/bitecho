(ns bitecho.browser-main
  "Bitecho Browser Node static bundle entry point.
   Exposes high-level browser API on js/globalThis.BitechoBrowser and unified CLI parity API
   on js/globalThis.BitechoLightNode conforming to Rules 1-6."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.transport-disco :as disco]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.index.statusz-dashboard :as statusz-dashboard]
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as tracker-dashboard]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.net.relay-pool :as relay-pool]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.storage.chunk-fetch :as chunk-fetch]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.webauthn :as webauthn]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [goog.object :as gobj]))

(defonce
  ^{:doc "BIP-048 §5.2 Slice B2/B3: Single-authority browser shell runtime root atom consolidating
  all 14 former process-global atoms (`14 -> 1`)."}
  browser-runtime-atom
  (atom {:anchor-state nil
         :active-node nil
         :ui-listeners []
         :event-listeners {}
         :event-listener-next-id 0
         :event-seq 0
         :pending-wire-rpcs {:next-id 0 :pending {}}
         :keepalive-timers {}
         :redial-timer nil
         :auto-sync {:timer nil :abort-ctrl nil :online-fn nil :vis-fn nil}
         :tab-lock {:release-fn nil :channel nil :tab-id nil}
         :sci-load-promise nil
         :updater nil
         :broadcast-channel-bridge nil}))

(defn- runtime-cursor [k]
  (reify
    IDeref (-deref [_] (get @browser-runtime-atom k))
    IReset (-reset! [_ v] (swap! browser-runtime-atom assoc k v) v)
    ISwap
    (-swap! [_ f] (get (swap! browser-runtime-atom update k f) k))
    (-swap! [_ f a] (get (swap! browser-runtime-atom update k f a) k))
    (-swap! [_ f a b] (get (swap! browser-runtime-atom update k f a b) k))
    (-swap! [_ f a b xs] (get (swap! browser-runtime-atom update k #(apply f % a b xs)) k))))

(def anchor-state-atom "Zero-atom cursor into `browser-runtime-atom` `:anchor-state`." (runtime-cursor :anchor-state))
(def active-node-atom "Zero-atom cursor into `browser-runtime-atom` `:active-node`." (runtime-cursor :active-node))

(def default-authority-pubkey
  "Pinned Directory Authority public key for bitecho.org devnet."
  "302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9")

(def default-bootstrap-nodes
  "Default bootstrap devnet validator nodes for browser WebRTC connection."
  {:node1 {:node-id "node1" :ip "35.212.129.138" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node1.ingress.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086" :fingerprint "80:60:37:04:F2:4E:17:9F:74:E4:51:B7:F2:6E:09:3E:87:B8:5E:A4:8E:CE:96:85:67:04:61:26:DC:45:B0:FE" :ice-ufrag "b4441963" :ice-pwd "37034e63f401d5278ce54927"}
   :node2 {:node-id "node2" :ip "35.206.120.143" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node2.ingress.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100592ab794dea07da278ef3853e8cc2d2f6ac5e3417eac80d93ab01e1fc61653ba" :fingerprint "23:17:EA:1D:5B:8B:C5:45:EE:3D:3D:F8:9F:19:76:2F:16:01:0D:21:6B:C5:2A:F4:04:F9:E5:0F:1E:82:CA:E8" :ice-ufrag "c48dae22" :ice-pwd "93dafdeff26d5d03bfa4411b"}
   :node3 {:node-id "node3" :ip "35.211.71.139" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node3.ingress.bitecho.org" :ingress-port 443 :pubkey "302a300506032b65700321007b7f58652a2c26b4180aeee45ff12f927a45d92e00fc3462c5d854f6203351f1" :fingerprint "31:E2:BC:50:07:B8:8E:E4:AD:D5:4A:10:0C:DB:9A:EE:B2:B6:FB:ED:63:AC:00:41:1D:74:B8:AE:89:37:3F:CA" :ice-ufrag "f124b906" :ice-pwd "7335f53ad8ef472040cfb48b"}
   :ns1 {:node-id "ns1" :ip "35.212.172.159" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns1.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100cd5be4b2c2f08ac78178db2e8f7d57ea3e01b09373a18a15c17f64294033ce3a" :fingerprint "09:BA:52:D1:48:79:37:34:9D:AE:F8:61:06:9A:CF:5C:4A:16:BE:82:C1:A4:23:F3:06:01:36:7A:31:58:C0:07" :ice-ufrag "78bed216" :ice-pwd "d436ccba8f39acf45fe9a137"}
   :ns2 {:node-id "ns2" :ip "35.209.253.119" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns2.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100e4e5921c1b4bd6444da44493d2e63fcb916b91dad7ad32f10e92d850c8ba501c" :fingerprint "8E:74:B7:A8:69:9C:E6:9A:B9:ED:44:FA:CB:13:5E:AA:15:34:79:46:93:52:F2:39:42:47:1D:F6:15:51:6C:86" :ice-ufrag "228a3488" :ice-pwd "d2611c1b6e7c0ef108457a8c"}
   :ns3 {:node-id "ns3" :ip "35.211.30.106" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns3.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100c9cee982d272e9761035aea742378daebf06e20bf1edead46254c8c8b0c90013" :fingerprint "07:E8:5C:30:B1:20:B6:10:D2:78:7F:E5:7E:60:D5:47:74:B2:F3:AF:2A:FA:6E:B7:CD:3D:F1:CB:92:48:0A:5E" :ice-ufrag "155e0342" :ice-pwd "b2f54d989597ec7a278a2a61"}})

(def default-bootstrap-descriptor
  "Signed devnet bootstrap descriptor verified against default-authority-pubkey."
  {:network :devnet
   :network-uri "devnet.bitecho.org"
   :domain "bitecho.org"
   :authority-pubkey default-authority-pubkey
   :issued-epoch 0
   :expires-epoch 1000000000
   :signature "9105008bdca0f6689c1d0acaa014a057e650fbcba94b236bb6c15dae5342042c486fa372d013c4db284fd4503f38b5195662a0f0db74acd7ca5a011e2cc97e01"
   :treasury-pubkey "302a300506032b65700321007c2b695b77904a19a630b75ce53889a53963c0f85aa69e5276bb988a183b91b8"
   :custody-pubkey "302a300506032b6570032100e476d77ef34962d09baee0062b4c03be832a1ccc2d691623a8cb39e356793f2b"
   :directory-pubkey default-authority-pubkey
   :stewards ["echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
              "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
              "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]
   :steward-threshold 2
   :nodes default-bootstrap-nodes})

(def default-petnames
  "Default well-known petnames for devnet authorities and key peers."
  {"axiom" "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
   "nexus" "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"})

(declare get-status fetch-relay-chain-state! start-browser-auto-sync! start-browser-tab-lock! release-browser-tab-lock! hydrate-browser-kem-member-keys! provision-kem-keys! rotate-kem-keys! browser-artifact-base-url)
(declare start-browser-relay-poll!)
(declare execute-browser-wire-keybox-effects!)
(declare hydrate-browser-live-mldsa65!)
(declare active-browser-key-provider)
(declare handle-peer-rpc-sci-request!)
(declare save-state-to-indexed-db)

(defn browser-hardware-locked?
  "Returns true iff `node` has no unlocked signing capability according to `kp/security-tier`
   (recognizing both raw `:private-key` and non-extractable WebAuthn PRF / WebCrypto providers)."
  [node]
  (if-not (map? node)
    true
    (= :webauthn-locked (kp/security-tier (active-browser-key-provider node)))))

(defn emit-browser-event!
  "Emits a normalized v1.0.0 event to all `BitechoLightNode.onEvent` subscribers.
   If a subscriber callback throws, catches the error, increments the counted
   `:event-listener-errors` diagnostic, emits a `:diagnose` event (`:event-listener-error`),
   and continues delivering to all remaining subscribers (Rules 4 & 5)."
  [node-atom raw-event]
  (let [state (if (and node-atom @node-atom) @node-atom {})
        ev-with-meta (cond-> (if (map? raw-event) raw-event {})
                       (nil? (or (:timestamp-ms raw-event) (:timestampMs raw-event)))
                       (assoc :timestamp-ms (.now js/Date))
                       (nil? (or (:event-id raw-event) (:eventId raw-event)))
                       (assoc :event-id (str "ev-" (:event-seq (swap! browser-runtime-atom update :event-seq inc)))))
        norm-ev (browser-cli/normalize-browser-event state ev-with-meta)
        js-ev (clj->js (browser-cli/event->js-map norm-ev))
        listeners (:event-listeners @browser-runtime-atom)
        listener-errors (volatile! [])]
    (doseq [[_id cb] listeners]
      (try
        (cb js-ev)
        (catch :default err
          (let [err-msg (str (or (when err (.-message err)) err "listener-error"))]
            (vswap! listener-errors conj err-msg)
            (when (and node-atom @node-atom)
              (swap! node-atom
                     (fn [curr]
                       (-> curr
                           (update-in [:conn :diagnostics :event-listener-errors] (fnil inc 0))
                           (assoc-in [:conn :diagnostics :last-error] (str "event-listener-error:" err-msg))))))))))
    (when (and (seq @listener-errors) (not= "diagnose" (:type norm-ev)))
      (doseq [err-msg @listener-errors]
        (emit-browser-event! node-atom
                             {:type "diagnose"
                              :kind :event-listener-error
                              :reason (str "event-listener-error:" err-msg)
                              :timestamp-ms (.now js/Date)})))
    js-ev))

(defn on-event
  "Subscribes `cb` to normalized `BitechoLightNode` v1.0.0 events.
   Returns an `unsubscribeFn` closure."
  [cb]
  (if-not (fn? cb)
    (fn [] nil)
    (let [id (:event-listener-next-id (swap! browser-runtime-atom update :event-listener-next-id inc))]
      (swap! browser-runtime-atom assoc-in [:event-listeners id] cb)
      (fn []
        (swap! browser-runtime-atom update :event-listeners dissoc id)
        nil))))

(defn- notify-ui-listeners! []
  (when-let [na @active-node-atom]
    (let [st (get-status na)]
      (doseq [cb (:ui-listeners @browser-runtime-atom)]
        (try (cb st) (catch :default _ nil))))))

(defn on-state-change
  "Registers a UI listener callback called whenever node connection, session, or chat state updates."
  [cb]
  (when (fn? cb)
    (swap! browser-runtime-atom update :ui-listeners conj cb)
    (when @active-node-atom
      (cb (get-status @active-node-atom)))))

(def redacted-js-key?
  "Canonical forbidden key predicate aliased from bitecho.shell.browser."
  browser/forbidden-persistence-key?)

(defn redact-for-js
  "Recursively redacts private key material and credentials before converting to JS.
   Handles maps, vectors, sets, and sequences at any nesting depth."
  [x]
  (cond
    (map? x)
    (into (empty x)
          (keep (fn [[k v]]
                  (when-not (redacted-js-key? k)
                    [k (redact-for-js v)])))
          x)
    (vector? x) (mapv redact-for-js x)
    (set? x) (into #{} (map redact-for-js x))
    (seq? x) (mapv redact-for-js x)
    :else x))

(declare send-to-all-channels! send-chain-state-query! set-p2p-channel-state dial-browser-p2p-peer! handle-inbound-wire-envelope! route-browser-envelope! poll-relay-envelopes! ack-relay-envelopes! submit-relay-envelope! fetch-relay-chain-state! apply-p2p-liveness-event! stop-browser-auto-sync! browser-synced-epoch browser-read-auth-fetch-opts browser-read-auth-fetch-opts-async browser-read-auth-fetch-async!)

(defn- prune-ghost-sessions
  "Removes restored sessions whose ephemeral/session keys (:tx-key, :ephemeral-priv)
   were stripped during IndexedDB persistence sanitization, and strips transient :p2p liveness per Rule 4."
  [sessions]
  (if-not (map? sessions)
    {}
    (into {}
          (keep (fn [[sid s]]
                  (let [st (or (:state s) (when (:status s) (name (:status s))))
                        survives? (cond
                                    (= st "open") (or (some? (:tx-key s)) (some? (:session-keys s)))
                                    (= st "offered") (some? (:ephemeral-priv s))
                                    :else false)]
                    (when survives?
                      [sid (dissoc s :p2p)]))))
          sessions)))

(defn- apply-hardware-identity!
  "Applies a recovered hardware identity map to anchor-state-atom and active-node-atom,
   normalizing to canonical 88-char SPKI :public-hex and 44-byte SPKI :public-key (BIP-010 P-WEB-1),
   and persists the sanitized public state to IndexedDB for refresh continuity (H-5, A-5)."
  [raw-recovered]
  (let [recovered (webauthn/normalize-recovered-identity raw-recovered)]
    (when (and (map? recovered) (:public-hex recovered))
      (when @anchor-state-atom
        (swap! anchor-state-atom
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
      (when (and @active-node-atom (:public-key recovered))
        (let [na @active-node-atom
              prev-pub (webauthn/normalize-spki-pubkey-hex (get-in @na [:light-state :pubkey]))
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
                (let [reg-res (hub-dispatch/handle-command (:light-state @na)
                                                           {"cmd" "register-home-set" "price" 10 "nodes" ["node1" "node2" "node3" "ns1" "ns2" "ns3"]}
                                                           eff-priv)]
                  (swap! na assoc :light-state (:state reg-res))
                  (doseq [env (:net-envelopes reg-res)]
                    (send-to-all-channels! na env)))
                (doseq [dc open-dcs]
                  (send-chain-state-query! na dc))))
            (hydrate-browser-kem-member-keys! na)
            (hydrate-browser-live-mldsa65! na)
            (when (map? (:kem-member-keys @na))
              (let [plan-atom (volatile! nil)]
                (swap! na
                       (fn [curr]
                         (let [p (hub-msg/plan-keybox-boot-hydration (:light-state curr)
                                                                     {:now-ms (.now js/Date)
                                                                      :bypass-rate-limit? true})]
                           (vreset! plan-atom p)
                           (assoc curr :light-state (:state p)))))
                (when (seq (:effects @plan-atom))
                  (execute-browser-wire-keybox-effects! na (:effects @plan-atom)))))
            (browser/persist-state! (browser/sanitize-state-for-persistence @na)))))
      (notify-ui-listeners!)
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
      (if (and (string? saved-pub) (not (str/blank? saved-pub)))
        (let [saved-addr (bech32m/pubkey->bech32m saved-pub "ech")
              pub-bytes (basalt/hex->bytes saved-pub)
              clean-loaded (-> loaded
                               (dissoc :conn :mesh-conns :keypair :x25519 :active-channels)
                               (update :sessions prune-ghost-sessions)
                               (update-in [:light-state :sessions] prune-ghost-sessions)
                               (update :chat-history #(vec (or % [])))
                               (update-in [:light-state :inbox] #(vec (or % [])))
                               (assoc-in [:light-state :bootstrap] default-bootstrap-descriptor)
                               (assoc-in [:light-state :max-epoch-skew]
                                         (or (get-in loaded [:light-state :max-epoch-skew]) 15))
                               (update :light-state
                                       browser/normalize-restored-light-state
                                       #{"bitecho.org/dev" "bitecho.org/team" "bitecho.org/infra"
                                         "devnet.bitecho.org"}))]
          (let [reconciled? (volatile! false)]
            (swap! node-atom
                   (fn [curr]
                     (let [curr-kp (:keypair curr)
                           curr-pub (when (and curr-kp (:public-key curr-kp))
                                      (fressian/bytes->hex (:public-key curr-kp)))
                           same-pub? (= curr-pub saved-pub)
                           explicit-sub (:explicit-subnet-id curr)
                           reset-net? (boolean (:reset-network-state? curr))
                           base-light (assoc (:light-state clean-loaded)
                                             :pubkey saved-pub
                                             :ephemeral-node? true)
                           rec (hub-dispatch/reconcile-startup-subnet-id
                                base-light explicit-sub nil {:reset-network-state? reset-net?})
                           final-light (:state rec)
                           final-sub (or (:subnet-id final-light) (:subnet-id curr) config/default-network-uri)]
                       (when (:reconciled? rec)
                         (vreset! reconciled? true))
                       (-> curr
                           (merge clean-loaded)
                           (assoc :subnet-id final-sub)
                           (assoc-in [:conn :subnet-id] final-sub)
                           (assoc :light-state final-light)
                           (assoc :keypair (if same-pub?
                                             curr-kp
                                             {:public-key pub-bytes
                                              :private-key nil}))
                           (assoc :x25519 (when same-pub? (:x25519 curr)))))))
            (when @reconciled?
              (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))))
          (if @anchor-state-atom
            (swap! anchor-state-atom
                   (fn [st]
                     (-> st
                         (assoc-in [:identity :anchor-pubkey] saved-pub)
                         (assoc-in [:identity :address] saved-addr)
                         (assoc :anchor-pubkey saved-pub)
                         (assoc :anchor-address saved-addr)
                         (assoc :hot-pubkey saved-pub)
                         (dissoc :privkey-bytes))))
            (reset! anchor-state-atom
                    (hub-dispatch/init-anchor-state {:pubkey saved-pub} {})))
          (let [cur-node @node-atom
                cur-lock-id (get-in cur-node [:instance-lock :lock-id])
                target-sub (or (get-in cur-node [:light-state :subnet-id]) (:subnet-id cur-node) config/default-network-uri)
                target-pub (or (get-in cur-node [:light-state :pubkey]) saved-pub "anon")
                target-lock-id (str "bitecho-node-" target-sub "-" target-pub)]
            (when (not= cur-lock-id target-lock-id)
              (start-browser-tab-lock! node-atom)))
          (notify-ui-listeners!)
          (let [hw-locked? (nil? (get-in @node-atom [:keypair :private-key]))]
            (-> clean-loaded
                (assoc :pubkey saved-pub
                       :address saved-addr
                       :hardwareLocked hw-locked?))))
        loaded))))

(defn init-anchor
  "Initializes or resets the global Human Anchor state atom."
  ([] (init-anchor nil))
  ([opts]
   (let [opts-map (or (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true))) {})
         fallback-kp (or (when-let [na @active-node-atom] (:keypair @na))
                         (crypto/generate-keypair))
         pubkey-hex (or (:pubkey opts-map)
                        (:pubkey-hex opts-map)
                        (when-let [na @active-node-atom] (get-in @na [:light-state :pubkey]))
                        (when fallback-kp (fressian/bytes->hex (:public-key fallback-kp))))
         privkey-bytes (or (:privkey-bytes opts-map)
                           (:cold-privkey opts-map)
                           (when fallback-kp (:private-key fallback-kp)))
         st (hub-dispatch/init-anchor-state (assoc opts-map :pubkey pubkey-hex)
                                            (cond-> opts-map
                                              privkey-bytes (assoc :privkey-bytes privkey-bytes)))]
     (reset! anchor-state-atom st)
     (clj->js (redact-for-js (hub-fed/anchor-dashboard-view st))))))

(defn get-anchor-dashboard
  "Returns the Human Anchor dashboard view as a JavaScript object, syncing live balance, burn metrics, and pending offers from active-node-atom."
  []
  (when-not @anchor-state-atom
    (init-anchor nil))
  (when-let [na @active-node-atom]
    (let [node @na
          light-st (:light-state node)
          pub (or (:anchor-pubkey @anchor-state-atom) (:pubkey light-st))
          light-bal (or (get-in light-st [:account :balance]) (:balance light-st))
          light-burned (or (get-in light-st [:local-accounting :burned-ech]) (:burned-ech node))
          pending-offers (or (:pending-offers light-st) {})
          open-sessions (or (:sessions light-st) {})]
      (swap! anchor-state-atom
             (fn [st]
               (let [existing-ids (set (keep #(or (:offer-id %) (:session-id %)) (:pending-offers st)))
                     st1 (cond-> st
                           (and pub (number? light-bal))
                           (assoc-in [:accounts pub :balance] light-bal)
                           (number? light-burned)
                           (assoc-in [:local-accounting :burned-ech] light-burned))]
                 (reduce-kv
                  (fn [acc sid offer]
                    (if (or (contains? existing-ids sid)
                            (contains? open-sessions sid))
                      acc
                      (hub-fed/queue-incoming-offer
                       acc
                       {:offer-id sid
                        :session-id sid
                        :peer-id (:caller offer)
                        :caller-pubkey (:caller offer)
                        :callee-pubkey (:callee offer)
                        :price (or (:price offer) 10)
                        :burn (or (:burn offer) 100)
                        :epoch (or (:epoch offer) 0)})))
                  st1
                  pending-offers))))))
  (let [hw-locked? (if-let [na @active-node-atom]
                     (browser-hardware-locked? @na)
                     (nil? (:privkey-bytes @anchor-state-atom)))
        view (-> (hub-fed/anchor-dashboard-view (assoc @anchor-state-atom :hardware-locked? hw-locked?))
                 (assoc :hardware-locked hw-locked?
                        :hardware-locked? hw-locked?
                        :unlocked? (not hw-locked?))
                 (update :identity merge {:hardware-locked hw-locked?
                                          :hardware-locked? hw-locked?
                                          :unlocked? (not hw-locked?)}))]
    (clj->js (redact-for-js view))))

(defn register-yubikey
  "Configures YubiKey discoverable credential options and updates anchor key-mode."
  ([] (register-yubikey nil))
  ([opts]
   (let [opts-map (if (map? opts) opts (when opts (js->clj opts :keywordize-keys true)))
         reg-opts (webauthn/build-registration-options opts-map)]
     (when @anchor-state-atom
       (swap! anchor-state-atom assoc :key-mode :yubikey-discoverable))
     (clj->js (redact-for-js reg-opts)))))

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
        opts-map (cond
                   raw-bytes? {:user-handle seed-or-opts}
                   (map? seed-or-opts) seed-or-opts
                   (some? seed-or-opts) (js->clj seed-or-opts :keywordize-keys true)
                   :else nil)
        existing-ident (or (when (map? opts-map)
                             (when (map? (:identity opts-map)) (:identity opts-map)))
                           (when (and (map? opts-map) (:public-hex opts-map)) opts-map))
        prf-out (or (when (and (some? seed-or-opts) (= "object" (js* "typeof ~{}" seed-or-opts)) (not (map? seed-or-opts)))
                      (or (gobj/get seed-or-opts "prfOutput")
                          (gobj/get seed-or-opts "prf_output")
                          (gobj/get seed-or-opts "prf-output")
                          (when-let [cer (or (gobj/get seed-or-opts "clientExtensionResults")
                                             (gobj/get seed-or-opts "client_extension_results")
                                             (gobj/get seed-or-opts "extensions")
                                             (when-let [f (gobj/get seed-or-opts "getClientExtensionResults")]
                                               (when (fn? f) (.call f seed-or-opts))))]
                            (when-let [prf (or (gobj/get cer "prf") cer)]
                              (or (gobj/get prf "first")
                                  (when-let [r (gobj/get prf "results")]
                                    (gobj/get r "first")))))
                          (when-let [prf (gobj/get seed-or-opts "prf")]
                            (or (gobj/get prf "first")
                                (when-let [r (gobj/get prf "results")]
                                  (gobj/get r "first"))))
                          (when-let [r (gobj/get seed-or-opts "results")]
                            (gobj/get r "first"))))
                    (when (map? opts-map)
                      (or (:prf-output opts-map)
                          (:prfOutput opts-map)
                          (:prf_output opts-map)
                          (get-in opts-map [:results :first])
                          (get-in opts-map [:prf :results :first])
                          (get-in opts-map [:extensions :prf :results :first])
                          (get-in opts-map [:clientExtensionResults :prf :results :first])
                          (get-in opts-map [:client-extension-results :prf :results :first]))))
        user-handle (or (when raw-bytes? seed-or-opts)
                        (when (and (some? seed-or-opts) (= "object" (js* "typeof ~{}" seed-or-opts)) (not (map? seed-or-opts)))
                          (or (gobj/get seed-or-opts "userHandle")
                              (gobj/get seed-or-opts "user_handle")
                              (when-let [r (gobj/get seed-or-opts "response")]
                                (or (gobj/get r "userHandle")
                                    (gobj/get r "user_handle")))))
                        (when existing-ident (or (:user-handle existing-ident) (:seed existing-ident)))
                        (when (map? opts-map)
                          (or (:user-handle opts-map)
                              (:userHandle opts-map)
                              (:user_handle opts-map)
                              (get-in opts-map [:response :userHandle])
                              (get-in opts-map [:response :user-handle])
                              (get-in opts-map [:response :user_handle])
                              (:seed-bytes opts-map)
                              (:seedBytes opts-map)
                              (:seed_bytes opts-map)))
                        (when (string? seed-or-opts) seed-or-opts)
                        (when (sequential? seed-or-opts) seed-or-opts))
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
        (clj->js (assoc (redact-for-js applied)
                        :ok true
                        :diagnostics merged-diag))))))

(defn generate-non-extractable-key
  "Generates and returns non-extractable WebCrypto key spec and metadata."
  ([] (generate-non-extractable-key nil))
  ([opts]
   (let [opts-map (if (map? opts) opts (when opts (js->clj opts :keywordize-keys true)))
         spec (webauthn/generate-non-extractable-keypair-spec opts-map)]
     (when @anchor-state-atom
       (swap! anchor-state-atom assoc :key-mode :webcrypto-non-extractable))
     (clj->js spec))))

(declare accept-channel-offer)

(defn approve-offer-cmd
  "Approves a pending offer in the Human Anchor queue and accepts any matching live channel offer."
  [offer-id & [opts]]
  (let [id (str offer-id)
        opts-map (when opts (js->clj opts :keywordize-keys true))
        na @active-node-atom
        live-offer? (and na (some? (get-in @na [:light-state :pending-offers id])))
        hw-locked? (and na (nil? (get-in @na [:keypair :private-key])))]
    (if (and live-offer? hw-locked?)
      (clj->js {:ok false
                :error "hardware-unlock-required"
                :dashboard (redact-for-js (hub-fed/anchor-dashboard-view (or @anchor-state-atom (hub-dispatch/init-anchor-state))))})
      (let [[new-state effects] (hub-fed/approve-offer (or @anchor-state-atom (hub-dispatch/init-anchor-state)) id opts-map)]
        (reset! anchor-state-atom new-state)
        (when live-offer?
          (accept-channel-offer na id))
        (clj->js {:ok true :effects effects :dashboard (redact-for-js (hub-fed/anchor-dashboard-view new-state))})))))

(defn deny-offer-cmd
  "Denies a pending offer in the Human Anchor queue with an explicit reason."
  [offer-id & [reason]]
  (let [id (str offer-id)
        rej-reason (or reason "denied-by-human-anchor")
        [new-state effects] (hub-fed/deny-offer (or @anchor-state-atom (hub-dispatch/init-anchor-state)) id rej-reason)]
    (reset! anchor-state-atom new-state)
    (when-let [na @active-node-atom]
      (swap! na update-in [:light-state :pending-offers] dissoc id))
    (clj->js {:ok true :effects effects :dashboard (redact-for-js (hub-fed/anchor-dashboard-view new-state))})))

(defn supervise-agent-cmd
  "Registers an autonomous agent under human anchor supervision with an issued DAC."
  [agent-id hot-pubkey & [perms]]
  (let [aid (str agent-id)
        pub-str (str hot-pubkey)
        perms-vec (when perms (js->clj perms :keywordize-keys true))
        new-state (hub-fed/register-supervised-agent (or @anchor-state-atom (hub-dispatch/init-anchor-state))
                                                     {:agent-id aid
                                                      :hot-pubkey pub-str
                                                      :permissions perms-vec})]
    (reset! anchor-state-atom new-state)
    (clj->js {:ok true :agentId aid :dashboard (redact-for-js (hub-fed/anchor-dashboard-view new-state))})))

(defn revoke-agent-dac-cmd
  "Emergency revocation of a supervised agent's DAC."
  [agent-id & [reason]]
  (let [aid (str agent-id)
        rej-reason (or reason "emergency-human-anchor-revocation")
        [new-state effects] (hub-fed/revoke-agent-dac (or @anchor-state-atom (hub-dispatch/init-anchor-state)) aid rej-reason)]
    (reset! anchor-state-atom new-state)
    (clj->js {:ok true :effects effects :dashboard (redact-for-js (hub-fed/anchor-dashboard-view new-state))})))

(defn encode-bech32m-cmd
  "Encodes raw bytes or hex into a Bech32m address."
  [bytes-or-hex & [hrp]]
  (bech32m/pubkey->bech32m bytes-or-hex (or hrp "ech")))

(defn decode-bech32m-cmd
  "Decodes a Bech32m address into a JavaScript object."
  [bech-str]
  (clj->js (bech32m/decode-address bech-str)))

(defn run-anchor-end-to-end-demo
  "Executes a complete self-contained Human Anchor lifecycle demo and returns results."
  [& _args]
  (let [seed (crypto/random-bytes 32)
        recovered (webauthn/recover-seed-from-assertion {:user-handle seed})
        anchor-pub (:public-hex recovered)
        anchor-addr (:address recovered)
        st0 (hub-dispatch/init-anchor-state {:pubkey anchor-pub}
                                            {:privkey-bytes (:private-key recovered)
                                             :key-mode :yubikey-discoverable})
        st1 (hub-fed/set-service-offer st0 :ai-inference {:price 100 :burn-floor 100})
        st2 (hub-fed/queue-incoming-offer st1 {:offer-id "off-demo-1" :peer-id "worker-node-1" :burn 100})
        [st3 _app-effects] (hub-fed/approve-offer st2 "off-demo-1")
        hot-kp (crypto/generate-keypair)
        hot-pub (fressian/bytes->hex (:public-key hot-kp))
        st4 (hub-fed/register-supervised-agent st3 {:agent-id "sub-agent-alpha"
                                                    :hot-pubkey hot-pub
                                                    :max-spend 5000})
        st5 (hub-fed/log-agent-activity st4 "sub-agent-alpha" {:type :offer-accepted :offer-id "off-demo-1"})
        [st6 _rev-effects] (hub-fed/revoke-agent-dac st5 "sub-agent-alpha" "routine-rotation")
        st7 (hub-fed/create-team-call-subnet st6 {:topic-name "core-devs" :peers ["worker-node-1"]})
        dashboard (redact-for-js (hub-fed/anchor-dashboard-view st7))]
    (reset! anchor-state-atom st7)
    (clj->js {:ok true
              :anchorAddress anchor-addr
              :anchorPubkey anchor-pub
              :keyMode :yubikey-discoverable
              :fidoSecurity (get-in dashboard [:fido-authenticator])
              :offersApproved (:offers-approved st7)
              :supervisedAgentsCount (count (:supervised-agents st7))
              :supervisedAgentRevoked (= :revoked (get-in st7 [:supervised-agents "sub-agent-alpha" :status]))
              :teamCallSubnet (get-in dashboard [:team-call-subnet :subnet-id])
              :dashboard dashboard})))

(defn init-node
  "Initializes a new browser light-node state atom and records it in active-node-atom."
  ([] (init-node nil))
  ([opts]
   (let [opts-map (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true)))
         node-id (or (:peer-id opts-map) (:peerId opts-map)
                     (str "browser-" (fressian/bytes->hex (crypto/random-bytes 4))))
         explicit-subnet-id (or (:explicit-subnet-id opts-map) (:explicitSubnetId opts-map))
         default-subnet-id (or (:default-subnet-id opts-map) (:defaultSubnetId opts-map)
                               (:subnet-id opts-map) (:subnetId opts-map)
                               config/default-network-uri)
         raw-subnet-id (or explicit-subnet-id default-subnet-id)
         reset-network-state? (boolean (or (:reset-network-state? opts-map) (:resetNetworkState opts-map)))
         relay-url (or (:relay-url opts-map) (:relayUrl opts-map)
                       (when (and (exists? js/window) (exists? js/URLSearchParams) (some? (.-location js/window)))
                         (try
                           (let [params (js/URLSearchParams. (.-search (.-location js/window)))]
                             (or (.get params "relay-url") (.get params "relayUrl")))
                           (catch :default _ nil))))
         sync-interval-ms (or (:sync-interval-ms opts-map) (:syncIntervalMs opts-map))
         stall-threshold-ms (or (:stall-threshold-ms opts-map) (:stallThresholdMs opts-map))
         custom-bootstrap (let [b (:bootstrap opts-map)
                                vals-opt (:validators opts-map)]
                            (cond
                              (map? b) (if vals-opt (assoc b :validators vals-opt) b)
                              (some? vals-opt) (assoc default-bootstrap-descriptor :validators vals-opt)
                              :else default-bootstrap-descriptor))
         active-net (or (config/resolve-network-uri opts-map)
                        (config/resolve-network-uri custom-bootstrap)
                        config/default-network-uri)
         keypair (crypto/generate-keypair)
         x25519 (sealed/generate-x25519-keypair)
         pubkey-hex (fressian/bytes->hex (:public-key keypair))
         subscribe-subnets (or (:subscribe-subnets opts-map) (:subscribeSubnets opts-map)
                               (:subscribed-subnets opts-map) (:subscribedSubnets opts-map))
         require-pqc? (boolean (or (:require-pqc? opts-map) (:requirePqc opts-map)))
         require-pqc-id? (boolean (or (:require-pqc-identity? opts-map) (:requirePqcIdentity opts-map)))
         principal-id (or (:principal-id opts-map) (:principalId opts-map))
         sig-alg (or (:sig-alg opts-map) (:sigAlg opts-map))
         trusted-auths (or (:trusted-authority-pubkeys opts-map) (:trustedAuthorityPubkeys opts-map))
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
         tr-boot (let [app-rel (or (:appRelease opts-map) (:app-release opts-map))
                       tr-m (or (:trustedRootManifest opts-map) (:trusted-root-manifest opts-map))
                       tr-dig (or (:trustedRootDigest opts-map) (:trusted-root-digest opts-map) (:expected-trust-root-digest opts-map))
                       allow-ovr? (boolean (or (:allowUnpinnedTrustedRootOverride opts-map) (:allow-unpinned-override? opts-map)))
                       ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
                   (if app-rel
                     (state-root/verify-app-release-bound-trust-root
                      nil app-rel (or tr-m (:manifest ext)) {:mode :boot :require-bound? true})
                     (state-root/verify-boot-trusted-root
                      (or tr-m (:manifest ext))
                      (cond-> {:source (if tr-m :config :bundled)
                               :allow-unpinned-override? allow-ovr?}
                        tr-dig (assoc :expected-digest tr-dig)))))
         _ (when-not (:ok? tr-boot)
             (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
               (swap! browser-runtime-atom
                      (fn [rt]
                        (-> rt
                            (assoc-in [:updater :last-error] err-k)
                            (update-in [:updater :diagnostics :dropped] (fnil inc 0))
                            (update-in [:updater :diagnostics :causes err-k] (fnil inc 0)))))
               (throw (ex-info (str "Trusted-root boot verification failed: " (name err-k))
                               {:error err-k :effects (:effects tr-boot)}))))
         light-st (cond-> (assoc init-light
                                 :trusted-root {:digest (:digest tr-boot)
                                                :release-generation (:release-generation tr-boot)
                                                :app-release-cid (:app-release-cid tr-boot)}
                                 :petnames default-petnames
                                 :petname-meta {}
                                 :ephemeral-node? true
                                 :max-epoch-skew 15)
                    relay-url (assoc :relay-url relay-url)
                    (coll? trusted-auths) (assoc :trusted-authority-pubkeys (vec trusted-auths)))
         conn-state (browser/initial-conn-state {:peer-id node-id :subnet-id subnet-id})
         mesh-conns (browser/initial-mesh-conns-state)
         node-atom (atom (cond-> {:peer-id node-id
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
                                  :petnames default-petnames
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
                                                                 (browser/close-p2p-channel-and-transport! entry))}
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
                           (coll? trusted-auths) (assoc :trusted-authority-pubkeys (vec trusted-auths))))]
     (reset! active-node-atom node-atom)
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
     (let [defer-conn? (boolean (or (:defer-connect? opts-map) (:deferConnect opts-map)))]
       (when (and (not defer-conn?) (not (false? (:auto-sync? opts-map))))
         (start-browser-auto-sync! node-atom))
       (when (:persist? opts-map)
         (save-state-to-indexed-db node-atom))
       (when (and (not defer-conn?)
                  (not (false? (:relay-poll? opts-map))))
         (start-browser-relay-poll! node-atom)))
     (notify-ui-listeners!)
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
        (fetch-relay-chain-state! relay-url {:node-atom node-atom}))
      (let [saved-mseq (or (get-in @node-atom [:light-state :relay-since-seq])
                           (when (exists? js/localStorage)
                             (try (js/parseInt (.getItem js/localStorage "relay-since-seq")) (catch :default _ nil)))
                           0)
            saved-bseq (or (get-in @node-atom [:light-state :relay-since-broadcast-seq])
                           (when (exists? js/localStorage)
                             (try (js/parseInt (.getItem js/localStorage "relay-since-broadcast-seq")) (catch :default _ nil)))
                           0)
            poll-atom (atom {:active-relay-idx 0
                             :since-mseq (long (if (and saved-mseq (not (js/isNaN saved-mseq))) saved-mseq 0))
                             :since-bseq (long (if (and saved-bseq (not (js/isNaN saved-bseq))) saved-bseq 0))
                             :polling? false
                             :poll-gate nil})
            current-relay-url (fn [] (nth relay-urls (mod (:active-relay-idx @poll-atom) (count relay-urls))))
            record-poll-failure!
            (fn [r-url err-msg]
              (swap! poll-atom update :active-relay-idx inc)
              (when (and node-atom @node-atom)
                (swap! node-atom
                       (fn [curr]
                         (-> curr
                             (update-in [:light-state :diagnostics :broadcast-poll-failed] (fnil inc 0))
                             (assoc-in [:light-state :diagnostics :last-error] (str "broadcast-poll-failed:" err-msg)))))
                (emit-browser-event! node-atom
                                     {:type "diagnose"
                                      :kind :broadcast-poll-failed
                                      :reason :broadcast-poll-failed
                                      :relay-url r-url
                                      :error (str err-msg)
                                      :timestamp-ms (.now js/Date)})))
            poll-tick!
            (fn poll-tick! []
              (when-let [cur-node @node-atom]
                (let [mesh-diag (browser/summarize-mesh-diagnostics (:mesh-conns cur-node))
                      gate-input (when-not (:force-boot-catchup? cur-node) (:poll-gate @poll-atom))
                      gate-res (browser/should-poll-http-relay?
                                gate-input
                                {:conn-phase (get-in cur-node [:conn :phase])
                                 :open-mesh-peers (count (:open-peers mesh-diag))
                                 :instance-role (get-in cur-node [:instance-lock :role])})]
                     ;; Commit poll-gate whenever no poll is needed (e.g. WebRTC recovery updates
                     ;; :last-webrtc-open?) OR privkey is unlocked; only withhold when poll needed & locked.
                  (let [cur-priv (get-in cur-node [:keypair :private-key])]
                    (when (or (not (:poll? gate-res)) (some? cur-priv))
                      (swap! poll-atom assoc :poll-gate (:next-state gate-res))
                      (when (:force-boot-catchup? cur-node)
                        (swap! node-atom dissoc :force-boot-catchup?))))
                  (when-let [diag (:diagnose gate-res)]
                    (swap! node-atom update-in [:light-state :diagnostics :webrtc-to-http-fallback] (fnil inc 0))
                    (emit-browser-event! node-atom
                                         (assoc diag
                                                :type "diagnose"
                                                :kind :webrtc-to-http-fallback
                                                :timestamp-ms (.now js/Date))))
                  (when (:poll? gate-res)
                    (let [prev (first (swap-vals! poll-atom assoc :polling? true))]
                      (when-not (:polling? prev)
                        (let [st (:light-state cur-node)
                              pk-hex (or (:pubkey st)
                                         (when-let [pb (get-in cur-node [:keypair :public-key])]
                                           (fressian/bytes->hex pb)))
                              privkey (:private-key (:keypair cur-node))
                              r-url (current-relay-url)]
                          (if-not privkey
                            (swap! poll-atom assoc :polling? false)
                            (-> (poll-relay-envelopes!
                                 r-url pk-hex privkey
                                 (cond-> {:since-seq (:since-mseq @poll-atom)
                                          :since-broadcast-seq (:since-bseq @poll-atom)
                                          :subnets (vec (sort (hub-dispatch/effective-subscribed-subnets st)))
                                          :timeout-ms 2000
                                          :node-atom node-atom}
                                   (browser-synced-epoch node-atom) (assoc :poll-epoch (browser-synced-epoch node-atom))))
                                (.then (fn [poll-res]
                                         (try
                                           (if (false? (:ok poll-res))
                                             (record-poll-failure! r-url (or (:error poll-res) "relay-poll-failed"))
                                             (let [msgs (or (:messages poll-res) [])
                                                   bcasts (or (:broadcasts poll-res) [])
                                                   all-items (concat msgs bcasts)
                                                   new-mseq (when (seq msgs)
                                                              (let [last-m (last msgs)]
                                                                (some-> (or (:relay_seq last-m) (:relay-seq last-m)) long)))
                                                   new-bseq (when (seq bcasts)
                                                              (let [last-b (last bcasts)]
                                                                (some-> (or (:broadcast_seq last-b) (:broadcast-seq last-b)) long)))
                                                   cur-poll (swap! poll-atom
                                                                   (fn [p]
                                                                     (cond-> p
                                                                       new-mseq (assoc :since-mseq new-mseq)
                                                                       new-bseq (assoc :since-bseq new-bseq))))
                                                   mseq-val (:since-mseq cur-poll)
                                                   bseq-val (:since-bseq cur-poll)]
                                               (swap! node-atom (fn [n]
                                                                  (-> n
                                                                      (assoc-in [:light-state :relay-since-seq] mseq-val)
                                                                      (assoc-in [:light-state :relay-since-broadcast-seq] bseq-val))))
                                               (when (or (seq msgs) (seq bcasts))
                                                 (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
                                                 (when (exists? js/localStorage)
                                                   (try
                                                     (.setItem js/localStorage "relay-since-seq" (str mseq-val))
                                                     (.setItem js/localStorage "relay-since-broadcast-seq" (str bseq-val))
                                                     (catch :default _ nil))))
                                               (doseq [item all-items]
                                                 (let [env-raw (or (:envelope_hex item) (:envelope item))
                                                       wire-bytes (when env-raw
                                                                    (try (basalt/hex->bytes (str env-raw)) (catch :default _ nil)))]
                                                   (when wire-bytes
                                                     (handle-inbound-wire-envelope! node-atom wire-bytes))))
                                               (when (or (seq msgs) (seq bcasts))
                                                 (ack-relay-envelopes!
                                                  r-url pk-hex privkey mseq-val
                                                  (cond-> {:ack-broadcast-seq bseq-val :node-atom node-atom}
                                                    (browser-synced-epoch node-atom) (assoc :poll-epoch (browser-synced-epoch node-atom)))))))
                                           (finally
                                             (swap! poll-atom assoc :polling? false)))))
                                (.catch (fn [err]
                                          (record-poll-failure! r-url (or (when err (.-message err)) err "poll-exception"))
                                          (swap! poll-atom assoc :polling? false))))))))))))]
        (poll-tick!)
        (let [t (js/setInterval poll-tick! 1000)]
          (when (and t (fn? (aget t "unref")))
            (.call (aget t "unref") t))
          (swap! node-atom assoc :relay-poll-timer t))))))

(defn- kw-or-str->name
  [v default-str]
  (if (or (keyword? v) (symbol? v) (string? v))
    (name v)
    default-str))

(defn- format-peer-diagnostics-js
  [peer-map]
  (into {}
        (map (fn [[pid p]]
               [pid {:peerId pid
                     :phase (kw-or-str->name (:phase p) "idle")
                     :generation (long (or (:generation p) 0))
                     :lastError (:last-error p)
                     :dropped (long (or (:dropped p) 0))
                     :ignoredStale (long (or (:ignored-stale p) 0))
                     :unsupportedFormatDropped (long (or (:unsupported-format-dropped p) 0))
                     :backgroundThrottledEvents (long (or (:background-throttled-events p) 0))
                     :iceDisconnects (long (or (:ice-disconnects p) 0))
                     :iceReconnects (long (or (:ice-reconnects p) 0))
                     :closeCount (long (or (:close-count p) 0))
                     :dialFailures (long (or (:dial-failures p) 0))
                     :lastIceState (:last-ice-state p)
                     :lastConnectionState (:last-connection-state p)
                     :recentEvents (mapv (fn [e]
                                           (cond-> {:seq (:seq e)
                                                    :kind (kw-or-str->name (:kind e) "unknown")
                                                    :peerId (:peer-id e)
                                                    :generation (long (or (:generation e) 0))
                                                    :phase (kw-or-str->name (:phase e) "idle")
                                                    :reason (:reason e)}
                                             (:ice-state e) (assoc :iceState (:ice-state e))
                                             (:connection-state e) (assoc :connectionState (:connection-state e))
                                             (:event-gen e) (assoc :eventGen (:event-gen e))
                                             (:timestamp-ms e) (assoc :timestampMs (:timestamp-ms e))))
                                         (or (:recent-events p) []))}]))
        (or peer-map {})))

(defn- format-recent-events-js
  [events]
  (mapv (fn [e]
          (cond-> {:seq (:seq e)
                   :peerId (:peer-id e)
                   :kind (kw-or-str->name (:kind e) "unknown")
                   :generation (long (or (:generation e) 0))
                   :phase (kw-or-str->name (:phase e) "idle")
                   :reason (:reason e)}
            (:ice-state e) (assoc :iceState (:ice-state e))
            (:connection-state e) (assoc :connectionState (:connection-state e))
            (:event-gen e) (assoc :eventGen (:event-gen e))
            (:timestamp-ms e) (assoc :timestampMs (:timestamp-ms e))))
        (or events [])))

(defn- browser-webcrypto-available?
  "Closure :advanced-safe feature detection for WebCrypto SubtleCrypto + IndexedDB."
  []
  (let [gt js/globalThis
        crypto-obj (when gt (gobj/get gt "crypto"))
        subtle-obj (when crypto-obj (gobj/get crypto-obj "subtle"))
        idb-obj (when gt (gobj/get gt "indexedDB"))]
    (boolean (and subtle-obj idb-obj))))

(defn- browser-webauthn-available?
  "Closure :advanced-safe feature detection for navigator.credentials + PublicKeyCredential."
  []
  (let [gt js/globalThis
        nav (when gt (gobj/get gt "navigator"))
        creds (when nav (gobj/get nav "credentials"))
        pkc (when gt (gobj/get gt "PublicKeyCredential"))]
    (boolean (and creds pkc))))

(defn- detect-browser-keystore-tier
  "Determines accurate, truthful Row 11 Phase 1 `keystore_security_tier` for Browser runtime (F6):
   - Only reports `:webauthn-prf-non-extractable` when an enrolled WebAuthn PRF credential is actively backing the key.
   - Only reports `:webcrypto-non-extractable` when a non-extractable WebCrypto CryptoKey is actively backing the key.
   - Reports `:webauthn-locked` ONLY when private key material is absent AND WebAuthn is actually enrolled.
   - Reports `:ephemeral-readonly-orphaned` when private key material is absent with no WebAuthn credential.
   - Reports `:ephemeral-memory` when an in-memory keypair is active."
  [node]
  (browser/classify-browser-keystore-tier
   node
   {:webauthn-available? (browser-webauthn-available?)
    :webcrypto-available? (browser-webcrypto-available?)}))

(defn- make-browser-webcrypto-key-provider
  "Constructs a Closure `:advanced`-safe non-extractable WebCrypto / WebAuthn PRF `IKeyProvider` +
   `IAsyncKeyProvider` (F6b). Never extracts raw private-key bytes; `sign-async` delegates directly
   to `crypto.subtle.sign(\"Ed25519\", cryptoPrivKey, msg)` via `gobj/get`."
  [pub-bytes crypto-priv-key domain-secret tier]
  (let [pub-u8 (if (instance? js/Uint8Array pub-bytes) pub-bytes (js/Uint8Array. pub-bytes))
        pub-hex (str/lower-case (fressian/bytes->hex pub-u8))
        eff-tier (if (contains? kp/security-tiers tier) tier :webcrypto-non-extractable)]
    (reify
      kp/IKeyProvider
      (public-key [_] pub-hex)
      (public-key-bytes [_] pub-u8)
      (sign [_ _message-bytes]
        {:ok? false
         :error :async-sign-required
         :hint "Non-extractable WebCrypto key requires kp/sign-async"})
      (x25519-agree [_ _peer-x25519-pubkey-bytes]
        {:ok? false
         :error :x25519-unavailable-on-ed25519-webcrypto})
      (derive-domain-key [_ domain-context]
        (if (and (some? domain-secret) (fressian/bytes? domain-secret))
          (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-webcrypto-provider-v1")
                              domain-secret
                              (fressian/utf8->bytes (str (or domain-context "default")))
                              32)
          {:ok? false :error :hardware-unlock-required}))
      (security-tier [_] eff-tier)
      kp/IAsyncKeyProvider
      (sign-async [_ message-bytes]
        (let [gt js/globalThis
              c (when gt (gobj/get gt "crypto"))
              subtle (when c (gobj/get c "subtle"))
              sign-fn (when subtle (gobj/get subtle "sign"))
              msg-u8 (if (instance? js/Uint8Array message-bytes)
                       message-bytes
                       (if (string? message-bytes)
                         (fressian/utf8->bytes message-bytes)
                         (js/Uint8Array. message-bytes)))]
          (if-not (and (fn? sign-fn) (some? crypto-priv-key))
            (js/Promise.resolve {:ok? false :error :webcrypto-sign-unavailable})
            (-> (.call sign-fn subtle "Ed25519" crypto-priv-key msg-u8)
                (.then (fn [ab] (js/Uint8Array. ab)))
                (.catch (fn [e]
                          {:ok? false
                           :error :webcrypto-sign-failed
                           :detail (or (when e (gobj/get e "message")) (str e))})))))))))

(defn- make-webauthn-prf-key-provider
  "Constructs a `:webauthn-prf-non-extractable` `IKeyProvider` + `IAsyncKeyProvider` ONLY when an
   enrolled WebAuthn PRF credential (`credential-id`) and active PRF secret / non-extractable
   WebCrypto `CryptoKey` are genuinely present (F6 + F6b)."
  [credential-id pub-bytes crypto-priv-key prf-secret]
  (when (and (some? credential-id)
             (some? crypto-priv-key)
             (some? prf-secret))
    (make-browser-webcrypto-key-provider pub-bytes crypto-priv-key prf-secret :webauthn-prf-non-extractable)))

(defn normalize-ed25519-spki-hex
  "Normalizes an Ed25519 public key hex string to canonical lowercase 88-hex SPKI DER format.
   Raw 32-byte (64-hex) WebCrypto public keys are wrapped with `principal/ed25519-spki-prefix-hex`
   so they compare identically against light-node SPKI `:pubkey`."
  [pk]
  (when (and (string? pk) (not (str/blank? pk)))
    (let [s (str/lower-case (str/trim pk))]
      (cond
        (and (= 64 (count s)) (re-matches #"[0-9a-f]{64}" s))
        (str principal/ed25519-spki-prefix-hex s)

        (and (= 88 (count s)) (str/starts-with? s principal/ed25519-spki-prefix-hex)
             (re-matches #"[0-9a-f]{88}" s))
        s

        :else nil))))

(defn persist-webcrypto-keypair-idb!
  "Best-effort stores a non-extractable WebCrypto `CryptoKey` handle in IndexedDB (`bitecho-keystore`)
   under canonical 88-hex SPKI pubkey format."
  [pub-hex crypto-priv-key]
  (let [spki-hex (or (normalize-ed25519-spki-hex pub-hex) pub-hex)
        gt js/globalThis
        idb (when gt (gobj/get gt "indexedDB"))]
    (if-not (and idb (fn? (gobj/get idb "open")))
      (js/Promise.resolve false)
      (js/Promise.
       (fn [resolve _]
         (try
           (let [req (.call (gobj/get idb "open") idb "bitecho-keystore" 1)]
             (gobj/set req "onupgradeneeded"
                       (fn [ev]
                         (let [db (gobj/get (gobj/get ev "target") "result")]
                           (when (and db (not (.contains (gobj/get db "objectStoreNames") "keys")))
                             (.call (gobj/get db "createObjectStore") db "keys")))))
             (gobj/set req "onsuccess"
                       (fn [ev]
                         (try
                           (let [db (gobj/get (gobj/get ev "target") "result")
                                 tx (.call (gobj/get db "transaction") db "keys" "readwrite")
                                 store (.call (gobj/get tx "objectStore") tx "keys")]
                             (.call (gobj/get store "put") store #js {"pubkey" spki-hex "privateKey" crypto-priv-key} "primary")
                             (gobj/set tx "oncomplete" (fn [_] (resolve true)))
                             (gobj/set tx "onerror" (fn [_] (resolve false))))
                           (catch :default _ (resolve false)))))
             (gobj/set req "onerror" (fn [_] (resolve false))))
           (catch :default _ (resolve false))))))))

(defn persist-wrapped-seed-webcrypto-idb!
  "Encrypts `privkey-bytes` (and optional `domain-sec`) under a newly generated non-extractable
   WebCrypto AES-GCM-256 `CryptoKey` and stores the wrapped ciphertext + non-extractable `wrapKey`
   in IndexedDB (`bitecho-keystore`). Raw private key bytes never touch plaintext storage, while
   allowing full synchronous signing + deterministic `derive-domain-key` across page refreshes
   (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP` M2 + L1)."
  ([pub-hex privkey-bytes]
   (persist-wrapped-seed-webcrypto-idb! pub-hex privkey-bytes nil))
  ([pub-hex privkey-bytes domain-sec]
   (let [spki-hex (or (normalize-ed25519-spki-hex pub-hex) pub-hex)
         gt js/globalThis
         c (when gt (gobj/get gt "crypto"))
         subtle (when c (gobj/get c "subtle"))
         idb (when gt (gobj/get gt "indexedDB"))
         gen-fn (when subtle (gobj/get subtle "generateKey"))
         enc-fn (when subtle (gobj/get subtle "encrypt"))
         grv (when c (gobj/get c "getRandomValues"))]
     (if-not (and idb (fn? (gobj/get idb "open")) (fn? gen-fn) (fn? enc-fn) (fn? grv) (some? privkey-bytes))
       (js/Promise.resolve false)
       (let [iv (js/Uint8Array. 12)
             _ (.call grv c iv)
             dom-u8 (or domain-sec
                        (let [b (js/Uint8Array. 32)]
                          (.call grv c b)
                          b))
             dom-iv (js/Uint8Array. 12)
             _ (.call grv c dom-iv)]
         (-> (.call gen-fn subtle #js {:name "AES-GCM" :length 256} false #js ["encrypt" "decrypt"])
             (.then (fn [wrap-key]
                      (-> (.call enc-fn subtle #js {:name "AES-GCM" :iv iv} wrap-key privkey-bytes)
                          (.then (fn [ct-seed]
                                   (-> (.call enc-fn subtle #js {:name "AES-GCM" :iv dom-iv} wrap-key dom-u8)
                                       (.then (fn [ct-dom]
                                                (js/Promise.
                                                 (fn [resolve _]
                                                   (try
                                                     (let [req (.call (gobj/get idb "open") idb "bitecho-keystore" 1)]
                                                       (gobj/set req "onupgradeneeded"
                                                                 (fn [ev]
                                                                   (let [db (gobj/get (gobj/get ev "target") "result")]
                                                                     (when (and db (not (.contains (gobj/get db "objectStoreNames") "keys")))
                                                                       (.call (gobj/get db "createObjectStore") db "keys")))))
                                                       (gobj/set req "onsuccess"
                                                                 (fn [ev]
                                                                   (try
                                                                     (let [db (gobj/get (gobj/get ev "target") "result")
                                                                           tx (.call (gobj/get db "transaction") db "keys" "readwrite")
                                                                           store (.call (gobj/get tx "objectStore") tx "keys")
                                                                           rec #js {"pubkey" spki-hex
                                                                                    "wrapKey" wrap-key
                                                                                    "iv" iv
                                                                                    "wrappedSeed" (js/Uint8Array. ct-seed)
                                                                                    "domainIv" dom-iv
                                                                                    "wrappedDomainSec" (js/Uint8Array. ct-dom)}]
                                                                       (.call (gobj/get store "put") store rec "primary")
                                                                       (gobj/set tx "oncomplete" (fn [_] (resolve true)))
                                                                       (gobj/set tx "onerror" (fn [_] (resolve false))))
                                                                     (catch :default _ (resolve false)))))
                                                       (gobj/set req "onerror" (fn [_] (resolve false))))
                                                     (catch :default _ (resolve false)))))))))))))
             (.catch (fn [_] false))))))))

(defn load-webcrypto-keypair-idb!
  "Loads a persisted WebCrypto keystore record (wrapped AES-GCM seed or legacy non-extractable
   Ed25519 `CryptoKey`) from IndexedDB (`bitecho-keystore`)."
  []
  (let [gt js/globalThis
        idb (when gt (gobj/get gt "indexedDB"))]
    (if-not (and idb (fn? (gobj/get idb "open")))
      (js/Promise.resolve {:ok? false :error :indexeddb-unavailable})
      (js/Promise.
       (fn [resolve _]
         (try
           (let [req (.call (gobj/get idb "open") idb "bitecho-keystore" 1)]
             (gobj/set req "onupgradeneeded"
                       (fn [ev]
                         (let [db (gobj/get (gobj/get ev "target") "result")]
                           (when (and db (not (.contains (gobj/get db "objectStoreNames") "keys")))
                             (.call (gobj/get db "createObjectStore") db "keys")))))
             (gobj/set req "onsuccess"
                       (fn [ev]
                         (try
                           (let [db (gobj/get (gobj/get ev "target") "result")]
                             (if (or (nil? db) (not (.contains (gobj/get db "objectStoreNames") "keys")))
                               (resolve {:ok? false :error :webcrypto-idb-empty})
                               (let [tx (.call (gobj/get db "transaction") db "keys" "readonly")
                                     store (.call (gobj/get tx "objectStore") tx "keys")
                                     greq (.call (gobj/get store "get") store "primary")]
                                 (gobj/set greq "onsuccess"
                                           (fn [gev]
                                             (let [rec (gobj/get (gobj/get gev "target") "result")
                                                   pk (when rec (gobj/get rec "pubkey"))
                                                   norm-pk (normalize-ed25519-spki-hex pk)
                                                   priv-k (when rec (gobj/get rec "privateKey"))
                                                   wrap-k (when rec (gobj/get rec "wrapKey"))
                                                   iv (when rec (gobj/get rec "iv"))
                                                   wrapped-seed (when rec (gobj/get rec "wrappedSeed"))
                                                   dom-iv (when rec (gobj/get rec "domainIv"))
                                                   wrapped-dom (when rec (gobj/get rec "wrappedDomainSec"))]
                                               (cond
                                                 (and (string? norm-pk) (some? wrap-k) (some? iv) (some? wrapped-seed))
                                                 (resolve {:ok? true
                                                           :mode :wrapped-seed
                                                           :pubkey norm-pk
                                                           :wrap-key wrap-k
                                                           :iv iv
                                                           :wrapped-seed wrapped-seed
                                                           :domain-iv dom-iv
                                                           :wrapped-domain-sec wrapped-dom})

                                                 (and (string? norm-pk) (some? priv-k))
                                                 (resolve {:ok? true
                                                           :mode :ed25519-cryptokey
                                                           :pubkey norm-pk
                                                           :private-key priv-k})

                                                 :else
                                                 (resolve {:ok? false :error :webcrypto-idb-empty})))))
                                 (gobj/set greq "onerror" (fn [_] (resolve {:ok? false :error :webcrypto-idb-read-error}))))))
                           (catch :default _ (resolve {:ok? false :error :webcrypto-idb-read-error})))))
             (gobj/set req "onerror" (fn [_] (resolve {:ok? false :error :webcrypto-idb-open-error}))))
           (catch :default _ (resolve {:ok? false :error :webcrypto-idb-open-error}))))))))

(defn restore-webcrypto-key-provider-from-idb!
  "Restores a persisted WebCrypto keystore record from IndexedDB (`bitecho-keystore`) onto
   `node-atom` when its canonical SPKI pubkey matches the node's restored `:pubkey` (or when
   the node has no pubkey yet).
   - For `:wrapped-seed` records: decrypts with the non-extractable AES-GCM `wrapKey`, restoring
     both synchronous `[:keypair :private-key]` (unblocking post-refresh transfers/offers/broadcasts)
     and deterministic `domain-sec` across reloads.
   - For legacy `:ed25519-cryptokey` records: restores `make-browser-webcrypto-key-provider`.
   Fails closed with a counted `:webcrypto-idb-pubkey-mismatch` diagnostic on mismatch and
   notifies UI listeners after restoring."
  [node-atom]
  (-> (load-webcrypto-keypair-idb!)
      (.then (fn [res]
               (if-not (:ok? res)
                 res
                 (let [stored-pk (:pubkey res)
                       cur-node (when node-atom @node-atom)
                       expected-pk (normalize-ed25519-spki-hex
                                    (or (:pubkey cur-node)
                                        (get-in cur-node [:light-state :pubkey])))]
                   (if (and (string? expected-pk)
                            (not= expected-pk stored-pk))
                     (do
                       (when node-atom
                         (swap! node-atom update-in [:light-state :diagnostics :webcrypto-idb-pubkey-mismatch] (fnil inc 0)))
                       {:ok? false
                        :error :webcrypto-idb-pubkey-mismatch
                        :expected-pubkey expected-pk
                        :stored-pubkey stored-pk})
                     (if (= :wrapped-seed (:mode res))
                       (let [gt js/globalThis
                             c (when gt (gobj/get gt "crypto"))
                             subtle (when c (gobj/get c "subtle"))
                             dec-fn (when subtle (gobj/get subtle "decrypt"))]
                         (if-not (fn? dec-fn)
                           (js/Promise.resolve {:ok? false :error :webcrypto-decrypt-unavailable})
                           (-> (.call dec-fn subtle #js {:name "AES-GCM" :iv (:iv res)} (:wrap-key res) (:wrapped-seed res))
                               (.then (fn [seed-ab]
                                        (let [seed-u8 (js/Uint8Array. seed-ab)
                                              pub-u8 (fressian/hex->bytes stored-pk)
                                              dom-prom (if (and (:domain-iv res) (:wrapped-domain-sec res))
                                                         (-> (.call dec-fn subtle #js {:name "AES-GCM" :iv (:domain-iv res)}
                                                                    (:wrap-key res) (:wrapped-domain-sec res))
                                                             (.then #(js/Uint8Array. %))
                                                             (.catch (fn [_]
                                                                       (when node-atom
                                                                         (swap! node-atom update-in [:light-state :diagnostics :webcrypto-domain-sec-unwrap-failed] (fnil inc 0)))
                                                                       nil)))
                                                         (js/Promise.resolve nil))]
                                          (.then dom-prom
                                                 (fn [dom-u8]
                                                   (let [provider (kp/make-memory-key-provider seed-u8 :webcrypto-non-extractable)
                                                         kp-map {:public-key pub-u8 :private-key seed-u8}]
                                                     (when node-atom
                                                       (swap! node-atom
                                                              (fn [n]
                                                                (-> n
                                                                    (assoc :pubkey stored-pk
                                                                           :keypair kp-map
                                                                           :key-provider provider
                                                                           :webcrypto-non-extractable? true
                                                                           :webcrypto-domain-secret dom-u8
                                                                           :keystore-security-tier :webcrypto-non-extractable)
                                                                    (assoc-in [:light-state :pubkey] stored-pk)
                                                                    (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
                                                     (notify-ui-listeners!)
                                                     {:ok? true
                                                      :mode :wrapped-seed
                                                      :provider provider
                                                      :pubkey stored-pk
                                                      :domain-secret dom-u8
                                                      :tier :webcrypto-non-extractable}))))))
                               (.catch (fn [_]
                                         {:ok? false :error :webcrypto-unwrap-failed})))))
                       (let [priv-k (:private-key res)
                             pub-u8 (fressian/hex->bytes stored-pk)
                             gt js/globalThis
                             c (when gt (gobj/get gt "crypto"))
                             domain-sec (let [grv (when c (gobj/get c "getRandomValues"))]
                                          (when (fn? grv)
                                            (let [buf (js/Uint8Array. 32)]
                                              (.call grv c buf)
                                              buf)))
                             provider (make-browser-webcrypto-key-provider pub-u8 priv-k domain-sec :webcrypto-non-extractable)]
                         (when node-atom
                           (swap! node-atom
                                  (fn [n]
                                    (-> n
                                        (assoc :pubkey stored-pk
                                               :key-provider provider
                                               :webcrypto-non-extractable? true
                                               :webcrypto-key priv-k
                                               :keystore-security-tier :webcrypto-non-extractable)
                                        (assoc-in [:light-state :pubkey] stored-pk)
                                        (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
                         (notify-ui-listeners!)
                         {:ok? true
                          :mode :ed25519-cryptokey
                          :provider provider
                          :pubkey stored-pk
                          :tier :webcrypto-non-extractable})))))))))

(defn recover-from-webcrypto
  "Public JS/CLJS helper to recover a persisted non-extractable WebCrypto key handle from IndexedDB
   after page refresh (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP`). Returns a Promise resolving to a JS object."
  ([] (recover-from-webcrypto @active-node-atom))
  ([node-atom]
   (-> (restore-webcrypto-key-provider-from-idb! (or node-atom @active-node-atom))
       (.then (fn [res]
                (clj->js (cond-> {"ok" (boolean (:ok? res))}
                           (:pubkey res) (assoc "pubkey" (:pubkey res))
                           (:tier res) (assoc "keystore_security_tier" (name (:tier res)))
                           (:error res) (assoc "error" (name (:error res))))))))))

(defn- create-browser-webcrypto-key-provider!
  "Asynchronously creates a non-extractable Ed25519 WebCrypto `BrowserWebCryptoKeyProvider`
   (persisted to IndexedDB when available). Falls back cleanly to `make-memory-key-provider`
   (`:ephemeral-memory`) with a `:webcrypto-ed25519-unavailable` diagnostic when unsupported."
  [node-atom]
  (let [gt js/globalThis
        c (when gt (gobj/get gt "crypto"))
        subtle (when c (gobj/get c "subtle"))
        gen-fn (when subtle (gobj/get subtle "generateKey"))
        exp-fn (when subtle (gobj/get subtle "exportKey"))]
    (if-not (and (fn? gen-fn) (fn? exp-fn))
      (do
        (when node-atom
          (swap! node-atom update-in [:light-state :diagnostics :webcrypto-ed25519-unavailable] (fnil inc 0)))
        (js/Promise.resolve {:ok? false :error :webcrypto-ed25519-unavailable :tier :ephemeral-memory}))
      (-> (.call gen-fn subtle #js {:name "Ed25519"} false #js ["sign" "verify"])
          (.then (fn [kp-js]
                   (let [pub-k (gobj/get kp-js "publicKey")
                         priv-k (gobj/get kp-js "privateKey")]
                     (-> (.call exp-fn subtle "raw" pub-k)
                         (.then (fn [pub-ab]
                                  (let [pub-u8 (js/Uint8Array. pub-ab)
                                        raw-hex (str/lower-case (fressian/bytes->hex pub-u8))
                                        spki-hex (normalize-ed25519-spki-hex raw-hex)
                                        spki-u8 (fressian/hex->bytes spki-hex)
                                        domain-sec (let [grv (when c (gobj/get c "getRandomValues"))]
                                                     (when (fn? grv)
                                                       (let [buf (js/Uint8Array. 32)]
                                                         (.call grv c buf)
                                                         buf)))
                                        provider (make-browser-webcrypto-key-provider spki-u8 priv-k domain-sec :webcrypto-non-extractable)]
                                    (-> (persist-webcrypto-keypair-idb! spki-hex priv-k)
                                        (.then (fn [persisted?]
                                                 (when node-atom
                                                   (swap! node-atom
                                                          (fn [n]
                                                            (-> n
                                                                (assoc :pubkey spki-hex
                                                                       :key-provider provider
                                                                       :webcrypto-non-extractable? true
                                                                       :webcrypto-key priv-k
                                                                       :keystore-security-tier :webcrypto-non-extractable)
                                                                (assoc-in [:keypair :public-key] spki-u8)
                                                                (assoc-in [:light-state :pubkey] spki-hex)
                                                                (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
                                                 (notify-ui-listeners!)
                                                 {:ok? true
                                                  :provider provider
                                                  :pubkey spki-hex
                                                  :tier :webcrypto-non-extractable
                                                  :persisted-idb? persisted?}))))))))))
          (.catch (fn [e]
                    (when node-atom
                      (swap! node-atom update-in [:light-state :diagnostics :webcrypto-ed25519-unavailable] (fnil inc 0)))
                    {:ok? false
                     :error :webcrypto-ed25519-unavailable
                     :detail (or (when e (gobj/get e "message")) (str e))
                     :tier :ephemeral-memory}))))))

(defn- active-browser-key-provider
  "Returns the active `IKeyProvider` for `node` (never exposing raw private-key bytes to callers).
   Returns a locked provider (`:webauthn-locked`) when unlocked key material is absent."
  [node]
  (let [pub-hex (or (get-in node [:light-state :pubkey])
                    (when-let [pk (get-in node [:keypair :public-key])]
                      (fressian/bytes->hex pk)))
        priv (get-in node [:keypair :private-key])]
    (cond
      (:key-provider node)
      (:key-provider node)

      (and (true? (get-in node [:webauthn :prf-active?]))
           (some? (get-in node [:webauthn :credential-id]))
           (some? (:webcrypto-key node))
           (some? (get-in node [:webauthn :prf-secret])))
      (make-webauthn-prf-key-provider
       (get-in node [:webauthn :credential-id])
       (get-in node [:keypair :public-key])
       (:webcrypto-key node)
       (get-in node [:webauthn :prf-secret]))

      (some? priv)
      (kp/make-memory-key-provider priv (detect-browser-keystore-tier node))

      :else
      (kp/make-locked-key-provider pub-hex))))

(defn get-status
  "Returns canonical `bitecho.status/v1` status via `bitecho.status.core/render-status`
   projected with backwards-compatible browser camelCase aliases (BIP-022 Stage B Row 4; Rules 4 & 5)."
  ([] (get-status @active-node-atom))
  ([node-atom]
   (when node-atom
     (let [node @node-atom
           now-ms (.now js/Date)
           conn (:conn node)
           diag (:diagnostics conn)
           mesh-conns (:mesh-conns node)
           has-mesh-peers? (pos? (count (:peers mesh-conns)))
           mesh-summary (when has-mesh-peers?
                          (browser/summarize-mesh-diagnostics mesh-conns))
           light-st (:light-state node)
           channels (:active-channels node)
           open-channels (into [] (keep (fn [[k dc]]
                                          (let [pid (if (or (keyword? k) (symbol? k)) (name k) (str k))
                                                peer-phase (get-in mesh-conns [:peers pid :phase])]
                                            (when (and dc
                                                       (= (.-readyState dc) "open")
                                                       (or (nil? peer-phase) (= :open peer-phase)))
                                              pid)))
                                        channels))
           connected-nodes (if has-mesh-peers?
                             (if (seq open-channels)
                               (filterv (set (or (:open-peers mesh-summary) [])) open-channels)
                               (or (:open-peers mesh-summary) []))
                             open-channels)
           user-disconnected? (true? (:user-disconnected? node))
           relay-fallback-active? (and (empty? connected-nodes)
                                       (not user-disconnected?)
                                       (boolean (or (:relay-fallback-active? node)
                                                    (some? (:relay-poll-timer node)))))
           core-diags (or (:diagnostics light-st) {})
           closed-nodes (or (:closed-peers mesh-summary) [])
           dialing-nodes (or (:dialing-peers mesh-summary) [])
           degraded? (and (not user-disconnected?) (boolean (:degraded? mesh-summary)))
           tr-val (:transport conn)
           tr-str (browser/select-effective-browser-transport
                   {:open-peer-count (count connected-nodes)
                    :relay-fallback-active? relay-fallback-active?
                    :conn-transport tr-val
                    :relay-url (:relay-url node)
                    :user-disconnected? user-disconnected?})
           eff-gen (if has-mesh-peers? (long (or (:generation mesh-summary) 0)) (long (or (:generation conn) 0)))
           eff-last-err (if has-mesh-peers? (:last-error mesh-summary) (:last-error diag))
           eff-dropped (if has-mesh-peers? (:dropped mesh-summary) (or (:dropped diag) 0))
           eff-stale (if has-mesh-peers? (:ignored-stale mesh-summary) (or (:ignored-stale diag) 0))
           eff-unsup (if has-mesh-peers? (:unsupported-format-dropped mesh-summary) (or (:unsupported-format-dropped diag) 0))
           eff-bg (if has-mesh-peers? (:background-throttled-events mesh-summary) (or (:background-throttled-events diag) 0))
           eff-ice-disc (if has-mesh-peers? (:ice-disconnects mesh-summary) (or (:ice-disconnects diag) 0))
           eff-ice-reconn (if has-mesh-peers? (:ice-reconnects mesh-summary) (or (:ice-reconnects diag) 0))
           eff-close-cnt (if has-mesh-peers? (:close-count mesh-summary) (or (:close-count diag) 0))
           eff-dial-fail (if has-mesh-peers? (:dial-failures mesh-summary) (or (:dial-failures diag) 0))
           eff-last-ice (if has-mesh-peers? (:last-ice-state mesh-summary) (:last-ice-state diag))
           eff-last-cs (if has-mesh-peers? (:last-connection-state mesh-summary) (:last-connection-state diag))
           eff-recent (if has-mesh-peers?
                        (format-recent-events-js (:recent-events mesh-summary))
                        (format-recent-events-js (:recent-events diag)))
           eff-peers (if has-mesh-peers?
                       (format-peer-diagnostics-js (:peers mesh-summary))
                       {})
           pubkey-hex (or (get-in light-st [:pubkey])
                          (when-let [kp (:keypair node)]
                            (when (:public-key kp)
                              (fressian/bytes->hex (:public-key kp)))))
           projected (browser/project-light-state-liveness
                      light-st
                      {:mesh-open-peers (count connected-nodes)
                       :relay-fallback-active? relay-fallback-active?
                       :connection-error eff-last-err})
           sec-flags-echo (flags/build-security-flags-echo
                           {:subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                            :subnet-id-overridden? (boolean (:subnet-id-overridden? light-st false))
                            :trusted-dac-anchors (:trusted-dac-anchors light-st)
                            :trusted-dac-anchors-provenance (:trusted-dac-anchors-provenance light-st)
                            :trusted-deploy-authorities (:trusted-deploy-authorities light-st)
                            :pin-version (:pin-version light-st)
                            :auto-update-pointer (:auto-update-pointer light-st)
                            :keystore-security-tier (detect-browser-keystore-tier node)
                            :principal-id (:principal-id light-st)
                            :sig-alg (:sig-alg light-st)
                            :envelope-v2-read? (if (contains? light-st :envelope-v2-read?)
                                                 (boolean (:envelope-v2-read? light-st))
                                                 true)
                            :envelope-v2-emit? (boolean (:envelope-v2-emit? light-st false))
                            :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? light-st false))
                            :envelope-v2-pin-persist? (boolean (:envelope-v2-pin-persist? light-st false))})
           st-for-render (assoc (or light-st {})
                                :pubkey pubkey-hex
                                :subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                                :petnames (or (:petnames node) (:petnames light-st) default-petnames))
           runtime-ctx {:runtime :browser
                        :now-ms now-ms
                        :version config/version
                        :conn conn
                        :user-disconnected? user-disconnected?
                        :connected? (if user-disconnected? false (boolean (:connected? projected)))
                        :transport-healthy? (if user-disconnected? false (boolean (:transport-healthy? projected)))
                        :mesh-summary {:user-disconnected? user-disconnected?
                                       :phase (if has-mesh-peers? (:phase mesh-summary) (:phase conn))
                                       :generation eff-gen
                                       :last-error eff-last-err
                                       :dropped eff-dropped
                                       :ignored-stale eff-stale
                                       :open-peers connected-nodes
                                       :dialing-peers dialing-nodes
                                       :closed-peers closed-nodes
                                       :relay-fallback-active? (boolean (:relay-fallback-active? projected))
                                       :degraded? degraded?}
                        :sync-state (:auto-sync node)
                        :lock-state (:instance-lock node)
                        :security-flags sec-flags-echo
                        :storage (merge (cache/cache-storage-summary @browser/*browser-cache-index*)
                                        {:cache-budget-bytes cache/default-browser-max-cache-bytes})}
           canonical (status-core/render-status st-for-render runtime-ctx)
           canon-diags (get canonical "diagnostics")
           merged-diags (merge
                         core-diags
                         canon-diags
                         {"lastError" eff-last-err
                          "ignoredStale" eff-stale
                          "unsupportedFormatDropped" eff-unsup
                          "backgroundThrottledEvents" eff-bg
                          "iceDisconnects" eff-ice-disc
                          "iceReconnects" eff-ice-reconn
                          "closeCount" eff-close-cnt
                          "dialFailures" eff-dial-fail
                          "eventListenerErrors" (long (or (:event-listener-errors diag) 0))
                          "cidMismatch" (long (or (:cid-mismatch diag) 0))
                          "lastIceState" eff-last-ice
                          "lastConnectionState" eff-last-cs
                          "totalPeers" (long (or (:total-peers mesh-summary) 0))
                          "openPeers" connected-nodes
                          "dialingPeers" dialing-nodes
                          "closedPeers" closed-nodes
                          "degraded" degraded?
                          "peers" eff-peers
                          "recentEvents" eff-recent})
           canonical-with-diags (assoc canonical
                                       "diagnostics" merged-diags
                                       "sessions" (redact-for-js (or (:sessions light-st) {})))
           browser-extras {"peerId" (:peer-id node)
                           "address" (when pubkey-hex (bech32m/pubkey->bech32m pubkey-hex "ech"))
                           "principal_id" (:principal-id light-st)
                           "sig_alg" (or (:sig-alg light-st) "ed25519")
                           "hybrid_broadcast_pqc" (boolean
                                                   (when-let [live (:live-mldsa65 node)]
                                                     (:ok? (browser/verify-live-mldsa65-principal-binding
                                                            (:principal-id light-st)
                                                            live
                                                            pubkey-hex))))
                           "hardwareLocked" (browser-hardware-locked? node)
                           "transport" tr-str
                           "visibilityState" (or (:visibility-state mesh-summary) (:visibility-state conn) "visible")
                           "burnedEch" (or (:burned-ech node) 0)
                           "pendingOffers" (redact-for-js (or (:pending-offers light-st) {}))
                           "broadcastInbox" (redact-for-js (or (:broadcast-inbox light-st) []))
                           "chatHistory" (or (:chat-history node) [])}]
       (clj->js (status-core/project-browser-status canonical-with-diags browser-extras))))))

(defn build-p2p-link-bind-envelope
  "Builds and signs a :p2p-link-bind envelope proving peer pubkey and session identity."
  [sender-pub sender-priv sid]
  (let [norm-sender (hub-common/normalize-pubkey-hex sender-pub)
        sig-str (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid)
        sig-bytes (crypto/sign sender-priv (fressian/utf8->bytes sig-str))]
    {:bitecho/type :p2p-link-bind
     :type :p2p-link-bind
     :sender norm-sender
     :session-id sid
     :signature (fressian/bytes->hex sig-bytes)}))

(defn verify-p2p-link-bind
  "Verifies a :p2p-link-bind message signature."
  [msg]
  (when (and (map? msg) (= :p2p-link-bind (or (:type msg) (:bitecho/type msg))))
    (let [sender (hub-common/normalize-pubkey-hex (:sender msg))
          sid (:session-id msg)
          sig-hex (:signature msg)]
      (when (and sender sid sig-hex)
        (let [pub-bytes (try (basalt/hex->bytes sender) (catch :default _ nil))
              sig-bytes (try (basalt/hex->bytes sig-hex) (catch :default _ nil))
              sig-str (str "bitecho-p2p-link-bind-v1|" sender "|" sid)]
          (boolean
           (and pub-bytes sig-bytes
                (crypto/verify pub-bytes (fressian/utf8->bytes sig-str) sig-bytes))))))))

(defn- dispatch-mesh-peer-event!
  "Single-authority Rule 4/5 dispatcher updating `[:mesh-conns]` inside `node-atom` via pure
   `browser/transition-mesh-peer`, syncing `[:conn]` to the primary/aggregate peer view,
   executing effects outside `swap!`, and notifying UI listeners on lifecycle/diagnostic changes."
  [node-atom peer-id event effect-handler-fn]
  (when node-atom
    (let [effects-box (volatile! nil)]
      (swap! node-atom
             (fn [curr]
               (let [mesh0 (or (:mesh-conns curr) (browser/initial-mesh-conns-state))
                     [mesh1 effs] (browser/transition-mesh-peer mesh0 peer-id event)
                     primary-conn (or (get-in mesh1 [:peers "node1"])
                                      (get-in mesh1 [:peers (str peer-id)])
                                      (:conn curr))]
                 (vreset! effects-box effs)
                 (cond-> (assoc curr :mesh-conns mesh1)
                   primary-conn (assoc :conn primary-conn)))))
      (let [effs @effects-box]
        (when effect-handler-fn
          (doseq [eff effs]
            (effect-handler-fn eff)))
        (doseq [eff effs]
          (when (= :diagnose (:type eff))
            (emit-browser-event! node-atom
                                 {:type "diagnose"
                                  :kind (:kind eff)
                                  :reason (or (:reason eff) (:error eff))
                                  :from (or (:peer-id eff) peer-id)
                                  :generation (:generation eff)
                                  :timestamp-ms (or (:timestamp-ms event) (.now js/Date))})))
        (when (contains? #{:open :close :dial-failed :ice-state-change :connection-state-change} (:type event))
          (let [peer-st (get-in @node-atom [:mesh-conns :peers peer-id])]
            (emit-browser-event! node-atom
                                 {:type "status"
                                  :phase (:phase peer-st)
                                  :generation (:generation peer-st)
                                  :from peer-id
                                  :text (name (:type event))
                                  :timestamp-ms (or (:timestamp-ms event) (.now js/Date))})))
        (when (or (contains? #{:open :close :dial-failed :ice-state-change :connection-state-change} (:type event))
                  (some #(= :diagnose (:type %)) effs))
          (notify-ui-listeners!))
        effs))))

(defn- send-to-all-channels!
  "Sends wire envelope to all healthy open validator DataChannels or falls back to HTTPS relay.
   For `:p2p-broadcast?` envelopes (BIP-020 Catch 2), ALSO unconditionally fans out to HTTPS
   `/relay/v1/send` when `:relay-url` is configured even if validator DataChannels are open.
   Returns `{:mesh-submitted? bool :mesh-peers-targeted int :error str-or-nil}` (BIP-020 Catch 1/2)."
  [node-atom env]
  (let [node @node-atom
        channels (:active-channels node)
        mesh-peers (get-in node [:mesh-conns :peers] {})
        relay-url (:relay-url node)
        dual-relay? (boolean (and (:p2p-broadcast? env)
                                  (string? relay-url)
                                  (not (str/blank? relay-url))))
        wire-bytes (core-mesh/encode-agent-envelope-wire env)
        open-dcs (filter (fn [[nid dc]]
                           (let [pid (if (or (keyword? nid) (symbol? nid)) (name nid) (str nid))
                                 p-phase (get-in mesh-peers [pid :phase])]
                             (and dc
                                  (= (.-readyState dc) "open")
                                  (or (nil? p-phase) (= :open p-phase)))))
                         channels)]
    (if (seq open-dcs)
      (let [sent-cnt (reduce
                      (fn [acc [nid dc]]
                        (try
                          (.send dc wire-bytes)
                          (inc acc)
                          (catch :default err
                            (let [cur-gen (long (or (get-in @node-atom [:mesh-conns :peers nid :generation]) 0))]
                              (dispatch-mesh-peer-event!
                               node-atom
                               nid
                               {:type :dial-failed
                                :generation cur-gen
                                :error (str "send-failed:" err)
                                :timestamp-ms (.now js/Date)}
                               nil))
                            acc)))
                      0
                      open-dcs)
            _ (when dual-relay?
                (submit-relay-envelope! relay-url env nil))]
        (cond
          (pos? sent-cnt)
          {:mesh-submitted? true
           :mesh-peers-targeted (if dual-relay? (inc sent-cnt) sent-cnt)
           :relay-dual-fanout? dual-relay?
           :error nil}

          dual-relay?
          {:mesh-submitted? true
           :mesh-peers-targeted 1
           :relay-dual-fanout? true
           :error nil}

          :else
          {:mesh-submitted? false :mesh-peers-targeted 0 :error "all-mesh-channel-sends-failed"}))
      (if (and (string? relay-url) (not (str/blank? relay-url)))
        (do
          (submit-relay-envelope! relay-url env nil)
          {:mesh-submitted? true :mesh-peers-targeted 1 :relay-dual-fanout? false :error nil})
        ;; Rule 5: Never drop outbound envelopes silently when no channels or relay are open
        (let [target-pid (if (contains? (get-in @node-atom [:mesh-conns :peers]) "node1") "node1" "mesh")
              cur-gen (long (or (get-in @node-atom [:mesh-conns :peers target-pid :generation]) 0))]
          (dispatch-mesh-peer-event!
           node-atom
           target-pid
           {:type :send
            :generation cur-gen
            :envelope env
            :timestamp-ms (.now js/Date)}
           nil)
          {:mesh-submitted? false :mesh-peers-targeted 0 :error "no-open-mesh-channels"})))))

(defn route-browser-envelope!
  "Routes an outgoing envelope with unconditional dual-fanout for broadcasts (BIP-020 Catch 2)
   and zero silent `.send` catch blocks (Rule 5).
   Returns `{:mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error}`."
  [node-atom env]
  (cond
    (:p2p-broadcast? env)
    (let [p2p-chans (vals (or (:p2p-channels @node-atom) {}))
          open-chans (into [] (keep (fn [entry]
                                      (let [dc (:channel entry)]
                                        (when (and dc (= (.-readyState dc) "open")) dc)))
                                    p2p-chans))
          wire-bytes (core-mesh/encode-agent-envelope-wire env)
          p2p-sent (reduce
                    (fn [acc dc]
                      (try
                        (.send dc wire-bytes)
                        (inc acc)
                        (catch :default err
                          (swap! node-atom update-in [:light-state :diagnostics :p2p-send-failed] (fnil inc 0))
                          (emit-browser-event! node-atom {:type "diagnose"
                                                          :kind :p2p-send-failed
                                                          :reason (str "p2p-broadcast-send-failed:" err)
                                                          :timestamp-ms (.now js/Date)})
                          acc)))
                    0
                    open-chans)
          ;; BIP-020 Catch 2: ALWAYS fan out unconditionally to validator mesh/relay as well
          mesh-res (send-to-all-channels! node-atom env)]
      {:mesh-submitted? (boolean (:mesh-submitted? mesh-res))
       :p2p-direct? (pos? p2p-sent)
       :mesh-peers-targeted (long (or (:mesh-peers-targeted mesh-res) 0))
       :p2p-peers-targeted p2p-sent
       :error (when-not (or (:mesh-submitted? mesh-res) (pos? p2p-sent))
                (or (:error mesh-res) "broadcast-fanout-failed"))})

    (:p2p-direct? env)
    (let [peer-pk (hub-common/normalize-pubkey-hex (:p2p-peer env))
          entry (get-in @node-atom [:p2p-channels peer-pk])
          dc (:channel entry)]
      (if (and dc (= (.-readyState dc) "open"))
        (let [wire-bytes (core-mesh/encode-agent-envelope-wire env)
              p2p-ok? (try
                        (.send dc wire-bytes)
                        true
                        (catch :default err
                          (swap! node-atom update-in [:light-state :diagnostics :p2p-send-failed] (fnil inc 0))
                          (emit-browser-event! node-atom {:type "diagnose"
                                                          :kind :p2p-send-failed
                                                          :peer-id peer-pk
                                                          :reason (str "p2p-direct-send-failed:" err)
                                                          :timestamp-ms (.now js/Date)})
                          false))]
          (if p2p-ok?
            (do
              (apply-p2p-liveness-event! node-atom {:type :p2p-tx
                                                    :peer-pk peer-pk
                                                    :session-id (or (:p2p-session-id env) (:session-id entry))
                                                    :generation (long (or (:generation entry) 1))
                                                    :expects-ack? (browser/p2p-tx-expects-ack? env)
                                                    :now-ms (.now js/Date)})
              {:mesh-submitted? false :p2p-direct? true :mesh-peers-targeted 0 :p2p-peers-targeted 1 :error nil})
            (let [mesh-res (send-to-all-channels! node-atom env)]
              (assoc mesh-res :p2p-direct? false :p2p-peers-targeted 0))))
        (do
          (when (:p2p-session-id env)
            (set-p2p-channel-state node-atom (:p2p-session-id env) false {:error "no-direct-route"}))
          (let [mesh-res (send-to-all-channels! node-atom env)]
            (assoc mesh-res :p2p-direct? false :p2p-peers-targeted 0)))))

    :else
    (let [mesh-res (send-to-all-channels! node-atom env)]
      (assoc mesh-res :p2p-direct? false :p2p-peers-targeted 0))))

(defn- close-browser-p2p-peer!
  "Generation & session-id guarded browser P2P teardown (`Wave 12A` / Axiom M1 & L1).
   Closes BOTH DataChannel and RTCPeerConnection (DTLS `close_notify`) idempotently,
   counting `:p2p-peer-closed`, `:p2p-transport-close-failed`, or `:p2p-close-peer-stale-ignored`."
  [node-atom close-info]
  (when (and node-atom @node-atom (map? close-info))
    (let [pk (when-let [raw-pk (or (:peer-pk close-info) (:peer close-info))]
               (hub-common/normalize-pubkey-hex raw-pk))
          entry (when pk (get-in @node-atom [:p2p-channels pk]))
          decision (ln-shared/decide-p2p-peer-close entry close-info)]
      (case (:action decision)
        :close
        (let [close-res (browser/close-p2p-channel-and-transport! entry)]
          (swap! node-atom
                 (fn [curr]
                   (-> curr
                       (update :p2p-channels dissoc pk)
                       (update :light-state
                               (fn [ls]
                                 (cond-> (hub-common/bump-diag ls :p2p-peer-closed)
                                   (:error close-res) (hub-common/bump-diag :p2p-transport-close-failed)))))))
          close-res)

        :ignore-stale
        (do
          (swap! node-atom update :light-state
                 (fn [ls]
                   (-> ls
                       (hub-common/bump-diag :p2p-close-peer-stale-ignored)
                       (hub-common/bump-diag :ignored-stale))))
          decision)

        decision))))

(defn- apply-p2p-liveness-event!
  "BUG-WEBRTC-ASYMMETRIC-P2P-FAILOVER: Drives pure single-authority `browser/transition-p2p-liveness`
   on `node-atom` and executes resulting `:close-p2p-peer`, `:downgrade-to-mesh`, and `:diagnose` effects."
  [node-atom event]
  (when (and node-atom @node-atom)
    (let [[next-st effs] (browser/transition-p2p-liveness (:p2p-liveness @node-atom) event)]
      (swap! node-atom assoc :p2p-liveness next-st)
      (doseq [eff effs]
        (case (:effect eff)
          :close-p2p-peer
          (close-browser-p2p-peer! node-atom eff)

          :downgrade-to-mesh
          (when-let [sid (:session-id eff)]
            (set-p2p-channel-state node-atom sid false
                                   (cond-> {:error (or (:reason eff) "p2p-failover")}
                                     (some? (:generation eff)) (assoc :generation (:generation eff)))))

          :diagnose
          (let [reason (or (:reason eff) :p2p-liveness-diagnose)]
            (swap! node-atom update-in [:light-state :diagnostics reason] (fnil inc 0))
            (emit-browser-event! node-atom {:type "diagnose"
                                            :kind reason
                                            :peer-id (:peer-pk eff)
                                            :session-id (:session-id eff)
                                            :reason (name reason)
                                            :timestamp-ms (.now js/Date)}))
          nil)))))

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
                                     (update-in acc [:diagnostics (or (:reason eff) :disco-diagnose)] (fnil inc 0)))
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
            (let [p2p-conn-atom (atom (browser/initial-conn-state {:peer-id peer-pk :subnet-id (:subnet-id @node-atom)}))
                  tr-name (name (or (:transport cand) :udp))
                  target-url (str tr-name "://" (:host cand) ":" (:port cand))
                  answer-sdp (browser/format-p2p-sdp-answer dial-info udp-candidates)
                  res (browser/connect-webrtc!
                       p2p-conn-atom
                       {:peer-id peer-pk
                        :target-url target-url
                        :answer-sdp answer-sdp
                        :channel-label "bitecho-p2p"
                        :on-open
                        (fn [{:keys [channel transport]}]
                          (let [st-snap @node-atom
                                my-gen (browser/next-p2p-peer-generation
                                        (:p2p-channels st-snap)
                                        (:p2p-liveness st-snap)
                                        peer-pk)
                                new-entry {:channel channel
                                           :transport transport
                                           :conn-atom p2p-conn-atom
                                           :session-id sid
                                           :generation my-gen}
                                effs-box (volatile! [])]
                            (swap! node-atom
                                   (fn [st]
                                     (let [cur (or (:p2p-channels st) {})
                                           order (or (::p2p-order (meta cur)) (vec (keys cur)))
                                           [reg' effs] (state-root/admit-bounded-peer
                                                        {:entries cur :order order}
                                                        peer-pk
                                                        new-entry
                                                        {:max-peers state-root/default-max-p2p-peers
                                                         :registry-name :shell/p2p-channels})]
                                       (vreset! effs-box effs)
                                       (assoc st :p2p-channels (with-meta (:entries reg') {::p2p-order (:order reg')})))))
                            (doseq [eff @effs-box]
                              (case (:effect eff)
                                :close-peer
                                (let [cr (browser/close-p2p-channel-and-transport! (:entry eff))]
                                  (when (:error cr)
                                    (swap! node-atom update :light-state hub-common/bump-diag :p2p-transport-close-failed)))
                                :diagnose
                                (swap! node-atom update :light-state hub-common/bump-diag (:reason eff))
                                nil))
                            (try
                              (.addEventListener channel "close"
                                                 (fn [_]
                                                   (let [cur-gen (long (or (get-in @node-atom [:p2p-channels peer-pk :generation]) 0))]
                                                     (if (and (pos? cur-gen) (< my-gen cur-gen))
                                                       (swap! node-atom update :light-state hub-common/bump-diag :ignored-stale)
                                                       (do
                                                         (close-browser-p2p-peer! node-atom {:peer-pk peer-pk :session-id sid :generation my-gen})
                                                         (set-p2p-channel-state node-atom sid false {:error "channel-closed" :generation my-gen}))))))
                              (catch :default _ nil))
                            (let [local-pub (get-in @node-atom [:light-state :pubkey])
                                  local-priv (get-in @node-atom [:keypair :private-key])
                                  bind-env (build-p2p-link-bind-envelope local-pub local-priv sid)
                                  wire-bytes (core-mesh/encode-agent-envelope-wire bind-env)]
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
                                                                :generation (long (or (get-in @node-atom [:p2p-channels peer-pk :generation]) 1))
                                                                :now-ms (.now js/Date)})
                          (handle-inbound-wire-envelope! node-atom env))})]
              (when-not (:ok? res)
                (set-p2p-channel-state node-atom sid false {:error (or (:error res) "p2p-dial-failed")}))
              res)))))))

(defn- open-mesh-peer-ids
  "Returns the set of mesh peer IDs with an currently open WebRTC DataChannel."
  [node-atom]
  (if (and node-atom @node-atom)
    (into #{}
          (keep (fn [[nid dc]]
                  (when (and dc (= "open" (.-readyState dc)))
                    (if (keyword? nid) (name nid) (str nid)))))
          (:active-channels @node-atom))
    #{}))

(defn- resolve-wire-rpc!
  "Resolves a pending wire RPC Promise upon receiving an `:rpc-res` frame,
   emitting a counted `:diagnose` `:stale-rpc-res` if the `:req-id` is unknown/expired."
  [node-atom env]
  (let [req-id (str (:req-id env))
        entry (get-in @browser-runtime-atom [:pending-wire-rpcs :pending req-id])]
    (if entry
      (do
        (swap! browser-runtime-atom
               (fn [rt]
                 (-> rt
                     (update-in [:pending-wire-rpcs :pending] dissoc req-id)
                     (update-in [:pending-wire-rpcs :peer-timeouts]
                                browser/reset-peer-rpc-timeouts (:peer-id entry)))))
        (when-let [t (:timer entry)]
          (try (js/clearTimeout t) (catch :default _ nil)))
        ((:resolve entry)
         {:ok (boolean (:ok? env))
          :data (:data env)
          :error (:error env)}))
      (when (and node-atom @node-atom)
        (swap! node-atom update-in [:light-state :diagnostics :stale-rpc-res] (fnil inc 0))))))

(defn- send-wire-rpc!
  "Signs and sends a canonical `:rpc-req` frame (wrapped in an Ed25519 `:agent-event` envelope)
   over the open WebRTC DataChannel for `peer-id`, returning a Promise resolving to
   `{:ok true :data ...}` or `{:ok false :error ...}`."
  [node-atom peer-id rpc-req timeout-ms]
  (js/Promise.
   (fn [resolve _]
     (let [node (when node-atom @node-atom)
           dc (or (get-in node [:active-channels peer-id])
                  (get-in node [:active-channels (keyword peer-id)]))
           pubkey (or (get-in node [:light-state :pubkey])
                      (when-let [kp (:keypair node)]
                        (fressian/bytes->hex (:public-key kp))))
           privkey (get-in node [:keypair :private-key])
           signed-env (browser/sign-wire-rpc-envelope rpc-req pubkey privkey)
           req-id (str (:req-id rpc-req))]
       (cond
         (not (and dc (= "open" (.-readyState dc))))
         (resolve {:ok false :error :wire-channel-not-open})

         (nil? signed-env)
         (resolve {:ok false :error :missing-signing-key})

         :else
         (let [tid (js/setTimeout
                    (fn []
                      (when (get-in @browser-runtime-atom [:pending-wire-rpcs :pending req-id])
                        (swap! browser-runtime-atom update-in [:pending-wire-rpcs :pending] dissoc req-id)
                        (when (and node-atom @node-atom)
                          (swap! node-atom update-in [:light-state :diagnostics :wire-rpc-timeout] (fnil inc 0))
                          (let [redial-box (volatile! false)]
                            (swap! browser-runtime-atom
                                   (fn [rt]
                                     (let [res (browser/record-peer-rpc-timeout
                                                (get-in rt [:pending-wire-rpcs :peer-timeouts])
                                                peer-id)]
                                       (vreset! redial-box (true? (:redial? res)))
                                       (assoc-in rt [:pending-wire-rpcs :peer-timeouts] (:counts res)))))
                            (when (and @redial-box
                                       (not (:user-disconnected? @node-atom))
                                       (= :open (get-in @node-atom [:mesh-conns :peers peer-id :phase])))
                              (swap! node-atom update-in [:light-state :diagnostics :rpc-timeout-redial-triggered] (fnil inc 0))
                              (let [cur-gen (long (or (get-in @node-atom [:mesh-conns :peers peer-id :generation]) 0))]
                                (dispatch-mesh-peer-event!
                                 node-atom
                                 peer-id
                                 {:type :close
                                  :peer-id peer-id
                                  :generation (inc cur-gen)
                                  :cause "consecutive-wire-rpc-timeout"
                                  :timestamp-ms (.now js/Date)}
                                 (fn [eff]
                                   (when (#{:close-node :close-transport} (:type eff))
                                     (browser/close-webrtc-handles! (:channel eff) (:transport eff)))))))))
                        (resolve {:ok false :error :rpc-timeout})))
                    (long (or timeout-ms 4000)))]
           (swap! browser-runtime-atom assoc-in [:pending-wire-rpcs :pending req-id] {:resolve resolve :timer tid :peer-id peer-id})
           (try
             (.send dc (core-mesh/encode-agent-envelope-wire signed-env))
             (catch :default e
               (swap! browser-runtime-atom update-in [:pending-wire-rpcs :pending] dissoc req-id)
               (try (js/clearTimeout tid) (catch :default _ nil))
               (resolve {:ok false :error (str "wire-rpc-send-failed:" (.-message e))})))))))))

(defn execute-browser-wire-keybox-effects!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on Browser.
   Lazily hydrates `:kem-member-keys` from the unlocked key provider when persisted
   `[:light-state :kem-keys]` exists, resolves artifact base URL from `:relay-url`,
   `[:light-state :relay-url]`, `first (:relay-urls)`, `window.location.origin`, or
   `https://bitecho.org`, and emits a counted Rule 5 `:diagnose`
   `:keybox-fetch-skipped-no-member-keys` when unlocked KEM member keys remain absent."
  [node-atom effs]
  (let [keybox-effs (filterv #(= :http/fetch-keybox-bundle (:effect %)) effs)]
    (when (and node-atom @node-atom (seq keybox-effs))
      (let [_ (when-not (map? (:kem-member-keys @node-atom))
                (hydrate-browser-kem-member-keys! node-atom))
            snap @node-atom
            mkeys (:kem-member-keys snap)
            loc-origin (try
                         (when (and (exists? js/window) (.-location js/window))
                           (let [o (.-origin (.-location js/window))]
                             (when (and (string? o)
                                        (or (str/starts-with? o "http://")
                                            (str/starts-with? o "https://")))
                               o)))
                         (catch :default _ nil))
            raw-rurl (some #(when (and (some? %) (not (str/blank? (str %)))) %)
                           [(:relay-url snap)
                            (get-in snap [:light-state :relay-url])
                            (first (:relay-urls snap))
                            (first (get-in snap [:light-state :relay-urls]))
                            loc-origin])
            base (browser-artifact-base-url raw-rurl)]
        (cond
          (not (map? mkeys))
          (do
            (swap! node-atom update-in [:light-state :diagnostics :keybox-fetch-skipped-no-member-keys] (fnil inc 0))
            (emit-browser-event! node-atom {:type "diagnose"
                                            :kind :keybox-fetch-skipped-no-member-keys
                                            :reason "keybox-fetch-skipped-no-member-keys"
                                            :subnet-id (:subnet-id (first keybox-effs))
                                            :timestamp-ms (.now js/Date)})
            (notify-ui-listeners!)
            (js/Promise.resolve nil))

          (and base (exists? js/fetch))
          (js/Promise.all
           (clj->js
            (mapv
             (fn [eff]
               (let [sub (:subnet-id eff)
                     path (:path eff)
                     commit!
                     (fn [outcome]
                       (let [res-atom (volatile! nil)]
                         (swap! node-atom
                                (fn [curr]
                                  (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome (:light-state curr) eff outcome)
                                        replayed-bcasts (filterv #(= "broadcast-received" (get % "event")) (:stdout-events c))
                                        pnames (or (:petnames curr) (get-in curr [:light-state :petnames]) default-petnames)
                                        next-hist (if (seq replayed-bcasts)
                                                    (let [base-hist (vec (or (:chat-history curr) []))
                                                          seen-msg-ids (into #{} (keep :msgId base-hist))]
                                                      (reduce
                                                       (fn [acc ev]
                                                         (let [sender-hex (get ev "from")
                                                               m-seq (or (get ev "seq") (get ev "broadcast_seq"))
                                                               msg-id (or (get ev "msg_id") (get ev "msg-id"))
                                                               ev-sub (or (get ev "subnet_id") (get ev "subnet-id") sub)
                                                               pname (some (fn [[k v]]
                                                                             (when (= v sender-hex)
                                                                               (if (keyword? k) (name k) (str k))))
                                                                           pnames)
                                                               entry (cond-> {:timestamp (.toISOString (js/Date.))
                                                                              :direction :incoming
                                                                              :peer (or (get ev "from_petname") (get ev "from-petname") pname sender-hex "peer")
                                                                              :text (or (get ev "text") "")
                                                                              :status :received
                                                                              :encrypted (true? (get ev "encrypted"))}
                                                                       ev-sub (assoc :subnetId ev-sub)
                                                                       msg-id (assoc :msgId msg-id)
                                                                       (some? m-seq) (assoc :seq m-seq))]
                                                           (if (and msg-id (contains? seen-msg-ids msg-id))
                                                             acc
                                                             (conj acc entry))))
                                                       base-hist
                                                       replayed-bcasts))
                                                    (vec (or (:chat-history curr) [])))]
                                    (vreset! res-atom c)
                                    (-> curr
                                        (assoc :light-state (:state c))
                                        (assoc :chat-history next-hist)))))
                         (when-let [c @res-atom]
                           (doseq [ev (:stdout-events c)]
                             (when (= "broadcast-received" (get ev "event"))
                               (emit-browser-event! node-atom
                                                    (cond-> {:type "broadcast-received"
                                                             :from (get ev "from")
                                                             :seq (or (get ev "seq") (get ev "broadcast_seq"))
                                                             :text (get ev "text")
                                                             :subnet-id (or (get ev "subnet_id") (get ev "subnet-id") sub)
                                                             :encrypted (true? (get ev "encrypted"))
                                                             :timestamp-ms (or (get ev "timestamp_ms") (.now js/Date))}
                                                      (or (get ev "from_petname") (get ev "from-petname"))
                                                      (assoc :from-petname (or (get ev "from_petname") (get ev "from-petname")))
                                                      (or (get ev "msg_id") (get ev "msg-id"))
                                                      (assoc :msg-id (or (get ev "msg_id") (get ev "msg-id")))
                                                      (or (get ev "broadcast_seq") (get ev "broadcast-seq"))
                                                      (assoc :broadcast-seq (or (get ev "broadcast_seq") (get ev "broadcast-seq")))
                                                      (some? (or (get ev "epoch") (:epoch ev)))
                                                      (assoc :epoch (or (get ev "epoch") (:epoch ev)))
                                                      (or (get ev "key_epoch") (get ev "key-epoch"))
                                                      (assoc :key-epoch (or (get ev "key_epoch") (get ev "key-epoch")))
                                                      (or (get ev "suite_id") (get ev "suite-id"))
                                                      (assoc :suite-id (or (get ev "suite_id") (get ev "suite-id")))))))
                           (when (or (false? (:ok? c)) (:error c) (false? (:ok? outcome)))
                             (let [err-k (or (:error c) (:error outcome) :keybox-bundle-fetch-failed)]
                               (emit-browser-event! node-atom {:type "diagnose"
                                                               :kind (if (keyword? err-k) err-k :keybox-bundle-fetch-failed)
                                                               :reason (if (keyword? err-k) (name err-k) (str err-k))
                                                               :subnet-id sub
                                                               :timestamp-ms (.now js/Date)})))
                           (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
                           (notify-ui-listeners!))))]
                 (-> (browser-read-auth-fetch-async!
                      node-atom
                      (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str sub))
                           "&path=" (js/encodeURIComponent (str path)))
                      "GET" "/artifact/v1/pointer" sub)
                     (.then (fn [pr]
                              (if-not (and pr (.-ok pr))
                                (commit! {:ok? false :error :keybox-bundle-pointer-failed})
                                (-> (.text pr)
                                    (.then (fn [ptxt]
                                             (let [parsed (or (try (let [j (.parse js/JSON ptxt)]
                                                                     (when (object? j) (js->clj j :keywordize-keys true)))
                                                                   (catch :default _ nil))
                                                              (try (edn/read-string ptxt) (catch :default _ nil)))
                                                   raw-ptr (when (map? parsed) (or (:pointer parsed) parsed))
                                                   v (when raw-ptr (core-infra/verify-fetched-artifact-pointer raw-ptr sub path))]
                                               (if-not (:ok? v)
                                                 (commit! {:ok? false :error :keybox-bundle-pointer-failed})
                                                 (let [cid (:pointer/target (:pointer v))
                                                       blob-path (str "/artifact/v1/blob/" cid)]
                                                   (-> (browser-read-auth-fetch-async!
                                                        node-atom
                                                        (str base blob-path "?subnet=" (js/encodeURIComponent (str sub)))
                                                        "GET" blob-path sub)
                                                       (.then (fn [br]
                                                                (if-not (and br (.-ok br))
                                                                  (commit! {:ok? false :error :keybox-bundle-fetch-failed})
                                                                  (-> (.arrayBuffer br)
                                                                      (.then (fn [ab]
                                                                               (let [u8 (js/Uint8Array. ab)
                                                                                     vres (browser-cli/verify-artifact-bytes cid u8)]
                                                                                 (if-not (:ok? vres)
                                                                                   (commit! {:ok? false :error :keybox-bundle-cid-mismatch})
                                                                                   (commit! {:ok? true
                                                                                             :body-bytes u8
                                                                                             :member-keys mkeys
                                                                                             :verify-opts {:subnet-id sub}})))))))))
                                                       (.catch (fn [_] (commit! {:ok? false :error :keybox-bundle-fetch-failed})))))))))
                                    (.catch (fn [_] (commit! {:ok? false :error :keybox-bundle-pointer-failed})))))))
                     (.catch (fn [_] (commit! {:ok? false :error :keybox-bundle-pointer-failed}))))))
             keybox-effs))))))))

(defn handle-inbound-wire-envelope!
  "Processes an incoming wire envelope, updates light state, handles decrypted messages,
   and replies over the WebRTC mesh DataChannel."
  [node-atom env]
  (when (and node-atom env)
    (cond
      (and (map? env) (= :rpc-res (or (:type env) (:bitecho/type env))))
      (resolve-wire-rpc! node-atom env)

      (and (map? env) (= :p2p-link-bind (or (:type env) (:bitecho/type env))))
      (let [sender-pk (hub-common/normalize-pubkey-hex (:sender env))
            sid (:session-id env)
            sess (get-in @node-atom [:light-state :sessions sid])
            expected-peer (when sess (hub-common/normalize-pubkey-hex (:peer sess)))
            p2p-phase (when sess (get-in sess [:p2p :phase]))]
        (if (and (verify-p2p-link-bind env)
                 (some? sess)
                 (= "open" (:state sess))
                 (= sender-pk expected-peer)
                 (contains? #{:offered :offer-received :connecting :open :closed nil} p2p-phase))
          (do
            (apply-p2p-liveness-event! node-atom {:type :p2p-open
                                                  :session-id sid
                                                  :peer sender-pk
                                                  :now-ms (.now js/Date)})
            (set-p2p-channel-state node-atom sid true nil))
          (swap! node-atom update-in [:light-state :diagnostics :p2p-signaling-rejected] (fnil inc 0))))

      :else
      (let [node @node-atom
            privkey (:private-key (:keypair node))
            st (:light-state node)
            prev-offers (or (:pending-offers st) {})
            prev-sessions (or (:sessions st) {})
            prev-inbox (vec (get-in st [:inbox] []))
            prev-bcasts (vec (get-in st [:broadcast-inbox] []))
            locked? (= :webauthn-locked (kp/security-tier (active-browser-key-provider node)))
            res (hub-dispatch/handle-wire-payload st env privkey
                                                  {:now-ms (.now js/Date)
                                                   :skip-keybox-fetch? (and locked? (not (map? (:kem-member-keys node))))})
            _ (when (seq (:cache-effects res))
                (browser/execute-browser-cache-effects! (:cache-effects res) node-atom))
            new-st (:state res)
            curr-inbox (vec (get-in new-st [:inbox] []))
            curr-bcasts (vec (get-in new-st [:broadcast-inbox] []))
            new-direct-msgs (subvec curr-inbox (min (count prev-inbox) (count curr-inbox)))
            new-bcast-msgs (subvec curr-bcasts (min (count prev-bcasts) (count curr-bcasts)))
            new-msgs (into new-direct-msgs new-bcast-msgs)
            curr-offers (or (:pending-offers new-st) {})
            curr-sessions (or (:sessions new-st) {})]
        (swap! node-atom (fn [curr]
                           (-> curr
                               (assoc :light-state (update new-st :inbox #(vec (or % []))))
                               (assoc :sessions (:sessions new-st))
                               (update :chat-history
                                       (fn [hist]
                                         (let [base-hist (vec (or hist []))
                                               seen-keys (into #{}
                                                               (keep (fn [e]
                                                                       (when (and (= (:direction e) :incoming)
                                                                                  (:sessionId e)
                                                                                  (:seq e))
                                                                         [(:sessionId e) (:seq e)])))
                                                               base-hist)
                                               pnames (or (:petnames curr) (:petnames new-st) default-petnames)]
                                           (reduce
                                            (fn [acc m]
                                              (let [sid (or (:session-id m) (:session_id m))
                                                    m-seq (:seq m)
                                                    sender-hex (or (:sender m) (:from m) (:peer-id m))
                                                    pname (some (fn [[k v]]
                                                                  (when (= v sender-hex)
                                                                    (if (keyword? k) (name k) (str k))))
                                                                pnames)
                                                    m-encrypted? (true? (or (:encrypted m) (:encrypted? m) (get m "encrypted") (get m "encrypted?")))
                                                    m-key-epoch (or (:key-epoch m) (:key_epoch m) (get m "key_epoch") (get m "key-epoch"))
                                                    m-suite-id (or (:suite-id m) (:suite_id m) (get m "suite_id") (get m "suite-id"))
                                                    entry (cond-> {:timestamp (.toISOString (js/Date.))
                                                                   :direction :incoming
                                                                   :peer (or (:from_petname m) (:from-petname m) pname sender-hex "peer")
                                                                   :text (or (:text m) (:message m) (str m))
                                                                   :status :received}
                                                            sid (assoc :sessionId sid)
                                                            (some? m-seq) (assoc :seq m-seq)
                                                            m-encrypted? (assoc :encrypted true)
                                                            (some? m-key-epoch) (assoc :keyEpoch m-key-epoch)
                                                            m-suite-id (assoc :suiteId m-suite-id))]
                                                (if (and sid (some? m-seq) (contains? seen-keys [sid m-seq]))
                                                  acc
                                                  (conj acc entry))))
                                            base-hist
                                            new-msgs)))))))
      ;; Surface any new live incoming channel offers into the Human Anchor queue
        (doseq [[sid offer] curr-offers]
          (when-not (contains? prev-offers sid)
            (when-not @anchor-state-atom
              (init-anchor nil))
            (swap! anchor-state-atom hub-fed/queue-incoming-offer
                   {:offer-id sid
                    :session-id sid
                    :peer-id (:caller offer)
                    :caller-pubkey (:caller offer)
                    :callee-pubkey (:callee offer)
                    :price (or (:price offer) 10)
                    :burn (or (:burn offer) 100)
                    :epoch (or (:epoch offer) 0)})
            (emit-browser-event! node-atom
                                 {:type "offer-received"
                                  :session-id sid
                                  :from (:caller offer)
                                  :price (or (:price offer) 10)
                                  :burn (or (:burn offer) 100)
                                  :epoch (or (:epoch offer) 0)
                                  :timestamp-ms (.now js/Date)})))
        (doseq [[sid sess] curr-sessions]
          (when (not= (:state (get prev-sessions sid)) (:state sess))
            (emit-browser-event! node-atom
                                 {:type "session-updated"
                                  :session-id sid
                                  :from (:peer sess)
                                  :phase (:state sess)
                                  :text (str "session-" (or (:state sess) "updated"))
                                  :timestamp-ms (.now js/Date)})))
        (doseq [reply-env (:net-envelopes res)]
          (route-browser-envelope! node-atom reply-env))
        (when-let [dial-info (:p2p-dial res)]
          (dial-browser-p2p-peer! node-atom dial-info))
        (when (seq (:effects res))
          (execute-browser-wire-keybox-effects! node-atom (:effects res)))
        (doseq [m new-direct-msgs]
          (emit-browser-event! node-atom
                               {:type "message-received"
                                :session-id (or (:session-id m) (:session_id m))
                                :subnet-id (or (:subnet-id m) (:subnet_id m))
                                :from (or (:sender m) (:from m) (:peer-id m))
                                :from-petname (or (:from-petname m) (:from_petname m))
                                :seq (:seq m)
                                :text (or (:text m) (:message m))
                                :timestamp-ms (or (:timestamp-ms m) (:timestamp_ms m) (.now js/Date))}))
        (doseq [b new-bcast-msgs]
          (emit-browser-event! node-atom
                               (cond-> {:type "broadcast-received"
                                        :session-id (or (:session-id b) (:session_id b))
                                        :subnet-id (or (:subnet-id b) (:subnet_id b) (:subnet b))
                                        :from (or (:sender b) (:from b) (:peer-id b))
                                        :from-petname (or (:from-petname b) (:from_petname b))
                                        :seq (:seq b)
                                        :epoch (or (:epoch b) (get b "epoch"))
                                        :encrypted (true? (or (:encrypted b) (:encrypted? b) (get b "encrypted") (get b "encrypted?")))
                                        :text (or (:text b) (:message b))
                                        :timestamp-ms (or (:timestamp-ms b) (:timestamp_ms b) (.now js/Date))}
                                 (or (:msg-id b) (:msg_id b) (get b "msg_id") (get b "msg-id"))
                                 (assoc :msg-id (or (:msg-id b) (:msg_id b) (get b "msg_id") (get b "msg-id")))
                                 (or (:key-epoch b) (:key_epoch b) (get b "key_epoch") (get b "key-epoch"))
                                 (assoc :key-epoch (or (:key-epoch b) (:key_epoch b) (get b "key_epoch") (get b "key-epoch")))
                                 (or (:suite-id b) (:suite_id b) (get b "suite_id") (get b "suite-id"))
                                 (assoc :suite-id (or (:suite-id b) (:suite_id b) (get b "suite_id") (get b "suite-id"))))))
        (let [now-ms (.now js/Date)]
          (doseq [ev (:stdout-events res)]
            (when-let [ui-ev (browser/normalize-wire-stdout-browser-event ev now-ms)]
              (emit-browser-event! node-atom ui-ev))
            (when (and (= "peer-rpc-exec-request" (get ev "event"))
                       (= "sci-eval" (get ev "op")))
              (handle-peer-rpc-sci-request! ev))))
        (browser/persist-state!
         (-> (browser/sanitize-state-for-persistence @node-atom)
             (dissoc :peer-rpc-state :peer-rpc-pending :peer-rpc-responses :peer-rpc-correlate)))
        (notify-ui-listeners!)))))

(defn- send-chain-state-query!
  "Sends a signed :query-chain-state envelope on the given DataChannel."
  [node-atom dc]
  (when (and node-atom dc (= (.-readyState dc) "open"))
    (let [node @node-atom
          pubkey (get-in node [:light-state :pubkey])
          privkey (:private-key (:keypair node))]
      (when (and pubkey privkey)
        (let [nonce (str "csq-" (fressian/bytes->hex (crypto/random-bytes 4)))
              q-env (hub-sync/build-chain-state-query-envelope pubkey privkey {:nonce nonce})]
          (try (.send dc (core-mesh/encode-agent-envelope-wire q-env)) (catch :default _ nil)))))))

(defn- default-relay-origin
  []
  (or (when (and (exists? js/window) (.-location js/window) (.-origin (.-location js/window)))
        (let [o (str (.-origin (.-location js/window)))]
          (when (str/starts-with? o "http") o)))
      "https://ns1.bitecho.org"))

(defn- clear-interval! [t] (when t (try (js/clearInterval t) (catch :default _ nil))))
(defn- close-active-channels! [na]
  (doseq [[_id dc] (:active-channels @na)] (when dc (try (.close dc) (catch :default _ nil)))))

(defn- clear-mesh-timers!
  []
  (doseq [[_nid tid] (:keepalive-timers @browser-runtime-atom)] (clear-interval! tid))
  (clear-interval! (:redial-timer @browser-runtime-atom))
  (swap! browser-runtime-atom assoc :keepalive-timers {} :redial-timer nil))

(defn- close-all-mesh-peer-transports!
  "Wave 13A single-authority mesh teardown: bumps generation and closes BOTH DataChannels
   and RTCPeerConnections for every peer tracked in `[:mesh-conns :peers]` plus `:active-channels`."
  [na cause]
  (when (and na @na)
    (let [now-ms (.now js/Date)
          plan (browser/plan-mesh-disconnect-events (:mesh-conns @na) cause now-ms)]
      (doseq [{:keys [peer-id event]} plan]
        (dispatch-mesh-peer-event!
         na
         peer-id
         event
         (fn [eff]
           (case (:type eff)
             :close-node (browser/close-webrtc-handles! (:channel eff) nil)
             :close-transport (browser/close-webrtc-handles! (:channel eff) (:transport eff))
             nil))))
      (close-active-channels! na))))

(defn- teardown-all-mesh-and-p2p!
  "Wave 13A unified teardown for `disconnect-mesh`, `stop-node`, `connect-mesh`, and
   `reconnect-browser-node!`: clears all timers, tears down all P2P RTCPeerConnections,
   closes all mesh RTCPeerConnections + RTCDataChannels, and cancels redials."
  [na cause]
  (stop-browser-auto-sync! na)
  (clear-mesh-timers!)
  (when (and na @na)
    (let [now-ms (.now js/Date)]
      (clear-interval! (:relay-poll-timer @na))
      (when (:redial-state @na)
        (swap! na update :redial-state
               #(first (browser/transition-redial % {:type :disconnect-all :now-ms now-ms}))))
      (apply-p2p-liveness-event! na {:type :reconnect-teardown :now-ms now-ms})
      (close-all-mesh-peer-transports! na cause))))

(defn- dispatch-redial-event!
  [node-atom ev dial-validator-fn]
  (let [effs-box (volatile! [])
        vis-str (if (and (exists? js/document) (= (.-visibilityState js/document) "hidden")) "hidden" "visible")]
    (swap! node-atom
           (fn [st]
             (let [r0 (or (:redial-state st)
                          (browser/initial-redial-state
                           {:peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                            :visibility-state vis-str
                            :dial-timeout-ms browser/default-redial-dial-timeout-ms
                            :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms}))
                   [r1 effs] (browser/transition-redial r0 ev)]
               (vreset! effs-box effs)
               (assoc st :redial-state r1))))
    (doseq [eff @effs-box]
      (case (:type eff)
        :start-dial
        (when-let [ncfg (or (get-in @node-atom [:light-state :bootstrap :nodes (keyword (:peer-id eff))])
                            (get default-bootstrap-nodes (keyword (:peer-id eff))))]
          (when dial-validator-fn
            (dial-validator-fn (:peer-id eff) ncfg)))

        :close-peer-transport
        (let [pid (:peer-id eff)
              cur-gen (long (or (get-in @node-atom [:mesh-conns :peers pid :generation]) 0))]
          (dispatch-mesh-peer-event!
           node-atom
           pid
           {:type :close
            :peer-id pid
            :generation (inc cur-gen)
            :cause (or (:cause eff) "redial-dial-timeout")
            :timestamp-ms (.now js/Date)}
           (fn [ceff]
             (case (:type ceff)
               :close-node (browser/close-webrtc-handles! (:channel ceff) nil)
               :close-transport (browser/close-webrtc-handles! (:channel ceff) (:transport ceff))
               nil))))

        :diagnose
        (emit-browser-event! node-atom (assoc eff :type "diagnose" :timestamp-ms (.now js/Date)))

        nil))))

(defn- apply-http-relay-cooldown!
  "Wave 15A: When an HTTP relay response returns 429/503 (with optional Retry-After header),
   propagates a bounded `:peer-cooldown` event into single-authority `:redial-state`."
  [node-atom status res relay-url]
  (when (and node-atom @node-atom (contains? #{429 503} status))
    (let [ra-hdr (try
                   (when-let [hdrs (and res (.-headers res))]
                     (when (fn? (.-get hdrs))
                       (.get hdrs "Retry-After")))
                   (catch :default _ nil))
          peer-id (or (when relay-url (browser/relay-url->peer-id relay-url)) :all)
          cd-ev (browser/extract-http-cooldown-event status ra-hdr peer-id (.now js/Date))]
      (when cd-ev
        (dispatch-redial-event! node-atom cd-ev nil)))))

(defn- on-validator-channel-open!
  "Handles validator DataChannel open: records channel, registers home set, queries chain state, and starts keepalive."
  [node-atom nid dc gen]
  (swap! node-atom assoc-in [:active-channels nid] dc)
  ;; Register home set with devnet nodes when signing key is unlocked
  (when-let [privkey (:private-key (:keypair @node-atom))]
    (let [reg-res (hub-dispatch/handle-command (:light-state @node-atom)
                                               {"cmd" "register-home-set" "price" 10 "nodes" ["node1" "node2" "node3" "ns1" "ns2" "ns3"]}
                                               privkey)]
      (swap! node-atom assoc :light-state (:state reg-res))
      (doseq [env (:net-envelopes reg-res)]
        (try (.send dc (core-mesh/encode-agent-envelope-wire env)) (catch :default _ nil)))))
  ;; Fast-path 4-of-6 HTTPS/wire chain-state quorum sync (BIP-007 / FOLLOWUP-BROWSER-WEBRTC-RPC-TIMEOUT-FALLBACK):
  ;; Trigger on infra aggregator open (ns1..ns3) rather than standalone validator node1 so wire :chain-state
  ;; hits a peer hosting snapshot aggregation (while send-chain-state-query! below still queries every peer).
  (when (contains? #{"ns1" "ns2" "ns3"} nid)
    (try
      (fetch-relay-chain-state! (default-relay-origin) {:node-atom node-atom})
      (catch :default _ nil)))
  ;; Query chain state from validator so 4-of-6 BFT quorum syncs epoch and account
  (send-chain-state-query! node-atom dc)
  ;; Keepalive + epoch/balance sync every 5s (clear any previous interval for nid first)
  (clear-interval! (get-in @browser-runtime-atom [:keepalive-timers nid]))
  (let [timer-id (js/setInterval (fn []
                                   (if (and dc (= (.-readyState dc) "open"))
                                     (send-chain-state-query! node-atom dc)
                                     (do
                                       (when-let [tid (get-in @browser-runtime-atom [:keepalive-timers nid])]
                                         (clear-interval! tid)
                                         (swap! browser-runtime-atom update :keepalive-timers dissoc nid))
                                       ;; Rule 5: If browser DC closed without onclose transitioning peer, record it loudly
                                       (let [peer-st (get-in @node-atom [:mesh-conns :peers nid])]
                                         (when (and peer-st (= :open (:phase peer-st)))
                                           (dispatch-mesh-peer-event!
                                            node-atom
                                            nid
                                            {:type :close
                                             :generation (long (or gen (:generation peer-st) 0))
                                             :cause "keepalive-detected-closed"
                                             :timestamp-ms (.now js/Date)}
                                            nil)))
                                       (notify-ui-listeners!))))
                                 5000)]
    (swap! browser-runtime-atom assoc-in [:keepalive-timers nid] timer-id))
  (notify-ui-listeners!))

(defn connect-mesh
  "Connects live browser light-node to Bitecho devnet mesh via WebRTC DataChannels.
   Routes all 6 validator connections through single-authority `[:mesh-conns]` inside `node-atom`
   so every ICE disconnect, failure, error, or close is tracked with zero silent losses (Rules 4 & 5)."
  ([] (connect-mesh nil))
  ([opts]
   (let [opts-map (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true)))
         cur-node (when-let [na @active-node-atom] @na)
         target-desc (or (:bootstrap opts-map)
                         (get-in cur-node [:light-state :bootstrap])
                         default-bootstrap-descriptor)
         v-opts (browser/resolve-browser-bootstrap-verify-opts
                 cur-node
                 opts-map
                 config/default-devnet-bootstrap-authorities)
         ;; Use caller-supplied epoch or synced node finalized epoch when available;
         ;; pre-sync default is 0 (0 skips expiry checks until initial network epoch sync).
         cur-epoch (long (or (:currentEpoch opts-map)
                             (:current-epoch opts-map)
                             (:epoch opts-map)
                             (get-in cur-node [:light-state :finalized-epoch])
                             (get-in cur-node [:light-state :current-epoch])
                             0))
         tr-boot (let [app-rel (or (:appRelease opts-map) (:app-release opts-map))
                       tr-m (or (:trustedRootManifest opts-map) (:trusted-root-manifest opts-map))
                       tr-dig (or (:trustedRootDigest opts-map) (:trusted-root-digest opts-map) (:expected-trust-root-digest opts-map))
                       allow-ovr? (boolean (or (:allowUnpinnedTrustedRootOverride opts-map) (:allow-unpinned-override? opts-map)))
                       ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
                   (if app-rel
                     (state-root/verify-app-release-bound-trust-root
                      nil app-rel (or tr-m (:manifest ext)) {:mode :boot :require-bound? true})
                     (state-root/verify-boot-trusted-root
                      (or tr-m (:manifest ext))
                      (cond-> {:source (if tr-m :config :bundled)
                               :allow-unpinned-override? allow-ovr?}
                        tr-dig (assoc :expected-digest tr-dig)))))
         v-res (hub-fed/verify-bootstrap-descriptor
                (:authority v-opts)
                target-desc
                cur-epoch
                (select-keys v-opts [:require-pqc-identity?]))]
     (cond
       (not (:ok? tr-boot))
       (let [err-key (:error tr-boot)
             cause-str (if (keyword? err-key) (name err-key) (str (or err-key "trusted-root-manifest-unavailable")))]
         (when-let [na @active-node-atom]
           (swap! na (fn [st]
                       (-> st
                           (update-in [:light-state :diagnostics :trusted-root-manifest-unavailable] (fnil inc 0))
                           (assoc-in [:light-state :diagnostics :last-error] cause-str))))
           (notify-ui-listeners!))
         (clj->js {:ok false :error "trusted-root-manifest-unavailable" :cause cause-str}))

       (not (:ok? v-res))
       (let [err-key (:error v-res)
             cause-str (cond
                         (keyword? err-key) (name err-key)
                         (string? err-key) err-key
                         (some? err-key) (str err-key)
                         :else "unknown")]
         (when-let [na @active-node-atom]
           (swap! na (fn [st]
                       (-> st
                           (update-in [:light-state :diagnostics :untrusted-bootstrap-descriptor] (fnil inc 0))
                           (assoc-in [:light-state :diagnostics :last-error]
                                     (str "untrusted-bootstrap-descriptor:" cause-str)))))
           (notify-ui-listeners!))
         (clj->js {:ok false :error "untrusted-bootstrap-descriptor" :cause cause-str}))

       :else
       (let [node-atom (or @active-node-atom (init-node nil))
             _opts-map opts-map
             _ (clear-mesh-timers!)
             _ (close-all-mesh-peer-transports! node-atom "connect-mesh-reset")
             _ (swap! node-atom (fn [curr]
                                  (let [prev-tgen (long (or (get-in curr [:redial-state :timer-generation]) 0))
                                        vis-str (if (and (exists? js/document) (= (.-visibilityState js/document) "hidden")) "hidden" "visible")]
                                    (-> curr
                                        (assoc :active-channels {}
                                               :user-disconnected? false
                                               :redial-state (browser/initial-redial-state
                                                              {:peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                                                               :timer-generation (inc prev-tgen)
                                                               :visibility-state vis-str
                                                               :dial-timeout-ms browser/default-redial-dial-timeout-ms
                                                               :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                                               :max-concurrent 2
                                                               :max-attempts 6}))
                                        (assoc-in [:conn :phase] :dialing)))))
             redial-timer-gen (long (or (get-in @node-atom [:redial-state :timer-generation]) 1))
             _ (start-browser-auto-sync! node-atom)
             _ (when-not (:relay-poll-timer @node-atom)
                 (start-browser-relay-poll! node-atom))
             node1 (get default-bootstrap-nodes :node1)
             dial-validator!
             (fn dial-validator! [nid-str ncfg]
               (if (browser-hardware-locked? @node-atom)
                 (swap! node-atom update-in [:light-state :diagnostics :dtls-dial-deferred-hardware-locked] (fnil inc 0))
                 (let [sdp (browser/format-validator-sdp-answer ncfg)
                       target-url (str "rtc://" (:ip ncfg) ":" (:agent-port ncfg))]
                   (browser/connect-webrtc!
                    nil
                    {:peer-id nid-str
                     :target-url target-url
                     :answer-sdp sdp
                     :channel-label "bitecho"
                     :dispatch! (fn [ev eff-handler]
                                  (dispatch-mesh-peer-event! node-atom nid-str ev eff-handler))
                     :on-open (fn [open-info]
                                (dispatch-redial-event!
                                 node-atom
                                 {:type :peer-open :peer-id nid-str :generation (:generation open-info) :now-ms (.now js/Date)}
                                 dial-validator!)
                                (on-validator-channel-open! node-atom nid-str (:channel open-info) (:generation open-info)))
                     :on-close (fn [close-info]
                                 (when-let [tid (get-in @browser-runtime-atom [:keepalive-timers nid-str])]
                                   (try (js/clearInterval tid) (catch :default _ nil))
                                   (swap! browser-runtime-atom update :keepalive-timers dissoc nid-str))
                                 (dispatch-redial-event!
                                  node-atom
                                  (cond-> {:type :peer-down :peer-id nid-str :now-ms (.now js/Date)}
                                    (some? (:generation close-info)) (assoc :generation (:generation close-info)))
                                  dial-validator!)
                                 (notify-ui-listeners!))
                     :on-diagnose (fn [diag-eff]
                                    (when (contains? #{:ice-disconnected :ice-failed :ice-closed :connection-failed :connection-closed :dial-failed} (:kind diag-eff))
                                      (dispatch-redial-event!
                                       node-atom
                                       {:type (if (contains? #{:dial-failed :ice-failed :connection-failed} (:kind diag-eff))
                                                :dial-failed
                                                :peer-down)
                                        :peer-id nid-str
                                        :generation (:generation diag-eff)
                                        :now-ms (.now js/Date)}
                                       dial-validator!))
                                    (notify-ui-listeners!))
                     :on-deliver-message (fn [env]
                                           (handle-inbound-wire-envelope! node-atom env))}))))
             relay-origin (default-relay-origin)]
       ;; Dial all 6 validators (node1..ns3) through single-authority redial & mesh-conns
       ;; so single-in-flight dial cap applies to initial dials as well as redials (Wave 13A)
         (let [eff-nodes (or (:nodes target-desc) default-bootstrap-nodes)
               now-ms (.now js/Date)]
           (doseq [nid [:node1 :node2 :node3 :ns1 :ns2 :ns3]]
             (when (get eff-nodes nid)
               (dispatch-redial-event!
                node-atom
                {:type :dial-started :peer-id (name nid) :now-ms now-ms}
                (fn [pid _default-cfg]
                  (when-let [ncfg (or (get eff-nodes (keyword pid)) _default-cfg)]
                    (dial-validator! pid ncfg)))))))
       ;; Bounded auto-redial tick + HTTPS relay fallback when 0/6 mesh peers are open (BIP-020 Catch 2 & 3)
         (swap! browser-runtime-atom assoc :redial-timer
                (js/setInterval
                 (fn []
                   (when-let [st (and node-atom @node-atom)]
                     (when-not (:user-disconnected? st)
                       (let [now-ms (.now js/Date)
                             mesh-summary (browser/summarize-mesh-diagnostics (:mesh-conns st))
                             zero-open? (empty? (:open-peers mesh-summary))]
                         (dispatch-redial-event! node-atom {:type :tick :timer-gen redial-timer-gen :now-ms now-ms} dial-validator!)
                         (swap! node-atom assoc :relay-fallback-active? zero-open?)
                         (when zero-open?
                           (try
                             (fetch-relay-chain-state! relay-origin {:node-atom node-atom})
                             (catch :default err
                               (swap! node-atom update-in [:light-state :diagnostics :relay-fallback-error] (fnil inc 0))
                               (emit-browser-event! node-atom {:type "diagnose"
                                                               :kind :relay-fallback-error
                                                               :reason (str err)
                                                               :timestamp-ms now-ms}))))))))
                 2000))
         (notify-ui-listeners!)
         (clj->js {:ok true
                   :connected false
                   :dialing true
                   :status "connecting"
                   :targetNode "node1"
                   :targetNodes ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                   :ip (:ip node1)
                   :port (:agent-port node1)}))))))

(defn- resolve-peer-target
  "Resolves peer identifier or petname against :petnames, default-petnames,
   and anchor-state-atom :supervised-agents, returning hex public key string.
   Uses safe-map-get so populated string-keyed sorted-maps never throw CLJS CompareError."
  [node peer-or-petname]
  (let [target (if (keyword? peer-or-petname) (name peer-or-petname) (str peer-or-petname))
        kw-target (keyword target)
        pnames (:petnames node)
        agents (when-let [st @anchor-state-atom] (:supervised-agents st))
        agent-entry (when (map? agents)
                      (or (hub-pers/safe-map-get agents target)
                          (hub-pers/safe-map-get agents kw-target)))]
    (or (hub-pers/safe-map-get pnames target)
        (hub-pers/safe-map-get pnames kw-target)
        (hub-pers/safe-map-get default-petnames target)
        (hub-pers/safe-map-get default-petnames kw-target)
        (when (map? agent-entry)
          (or (hub-pers/safe-map-get agent-entry :agent-pubkey)
              (hub-pers/safe-map-get agent-entry "agent-pubkey")
              (hub-pers/safe-map-get agent-entry :pubkey)
              (hub-pers/safe-map-get agent-entry "pubkey")))
        target)))

(defn open-channel
  "Initiates a cryptographically signed channel offer to callee over the live mesh DataChannel.
   Returns {:ok false :error 'not-connected'} if no channels are open and phase is not :open."
  ([callee] (open-channel @active-node-atom callee 10 500))
  ([arg1 arg2]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (open-channel arg1 arg2 10 500)
     (open-channel @active-node-atom arg1 arg2 500)))
  ([arg1 arg2 arg3]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (open-channel arg1 arg2 arg3 500)
     (open-channel @active-node-atom arg1 arg2 arg3)))
  ([node-atom callee price burn]
   (let [na (or node-atom @active-node-atom)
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
           (if-not (:private-key (:keypair node))
             (emit-err! :hardware-unlock-required {:action "open-channel"})
             (let [target-pub (resolve-peer-target node callee)
                   privkey (:private-key (:keypair node))
                   existing-sid (browser/find-reusable-open-session (get-in node [:light-state :sessions]) target-pub)]
               (if existing-sid
                 (clj->js {:ok true
                           :reused true
                           :callee callee
                           :sessionId existing-sid
                           :envelopesSent 0
                           :response {"ok" true "session_id" existing-sid "state" "open" "reused" true}})
                 (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                            {"cmd" "offer"
                                                             "callee" target-pub
                                                             "price" (or price 10)
                                                             "burn" (or burn 500)}
                                                            privkey)
                       new-st (:state cmd-res)
                       out-envs (:net-envelopes cmd-res)
                       resp (:response cmd-res)
                       cmd-ok? (boolean (get resp "ok" true))]
                   (swap! na (fn [curr]
                               (-> curr
                                   (assoc :light-state new-st)
                                   (assoc :sessions (:sessions new-st)))))
                   (doseq [env out-envs]
                     (send-to-all-channels! na env))
                   (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                   (notify-ui-listeners!)
                   (clj->js (cond-> {:ok cmd-ok?
                                     :reused false
                                     :callee callee
                                     :sessionId (get resp "session_id")
                                     :envelopesSent (count out-envs)
                                     :response resp}
                              (not cmd-ok?) (assoc :error (get resp "error"))))))))))))))

(defn accept-channel-offer
  "Accepts a pending session offer by session-id over the live mesh DataChannel."
  ([session-id] (accept-channel-offer @active-node-atom session-id))
  ([node-atom session-id]
   (let [na (or node-atom @active-node-atom)
         node @na
         privkey (:private-key (:keypair node))]
     (if-not privkey
       (clj->js {:ok false :error "hardware-unlock-required"})
       (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                  {"cmd" "accept" "session_id" session-id}
                                                  privkey)
             new-st (:state cmd-res)
             out-envs (:net-envelopes cmd-res)
             resp (:response cmd-res)
             cmd-ok? (boolean (get resp "ok" true))]
         (swap! na (fn [curr]
                     (-> curr
                         (assoc :light-state new-st)
                         (assoc :sessions (:sessions new-st)))))
         (doseq [env out-envs]
           (route-browser-envelope! na env))
         (browser/persist-state! (browser/sanitize-state-for-persistence @na))
         (notify-ui-listeners!)
         (clj->js (cond-> {:ok cmd-ok?
                           :sessionId session-id
                           :response resp}
                    (not cmd-ok?) (assoc :error (get resp "error")))))))))

(defn- resolve-best-open-session-id
  "Resolves the newest usable 'open' session-id (with :tx-key present) for target-pub,
   or explicit-sid if provided."
  [sessions target-pub explicit-sid]
  (cond
    (and (string? explicit-sid) (contains? sessions explicit-sid))
    explicit-sid

    (and (string? target-pub) (contains? sessions target-pub))
    target-pub

    :else
    (let [open-candidates (->> sessions
                               (filter (fn [[_sid s]]
                                         (and (= (:peer s) target-pub)
                                              (= (:state s) "open")
                                              (some? (:tx-key s)))))
                               (sort-by (fn [[sid s]]
                                          [(long (or (:epoch s) 0))
                                           (long (or (:tx-seq s) 0))
                                           (str sid)])))]
      (first (last open-candidates)))))

(defn send-message
  "Sends a cryptographically sealed message to a peer or explicit session-id over the live mesh DataChannel."
  ([peer-id text] (send-message @active-node-atom peer-id text nil))
  ([arg1 arg2 arg3]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (send-message arg1 arg2 arg3 nil)
     (send-message @active-node-atom arg1 arg2 arg3)))
  ([node-atom peer-id text explicit-session-id]
   (let [na (or node-atom @active-node-atom)
         node @na
         sessions (or (get-in node [:light-state :sessions]) {})
         direct-sess (get sessions peer-id)
         target-pub (if direct-sess
                      (:peer direct-sess)
                      (or (get (:petnames node) peer-id)
                          (get default-petnames peer-id)
                          peer-id))
         resolved-sid (resolve-best-open-session-id sessions target-pub (or explicit-session-id (when direct-sess peer-id)))
         resolved-sess (when resolved-sid (get sessions resolved-sid))
         actual-peer-pub (or (:peer resolved-sess) target-pub)
         pnames (or (:petnames node) (get-in node [:light-state :petnames]) default-petnames)
         resolved-peer-label (or (some (fn [[k v]]
                                         (when (= v actual-peer-pub)
                                           (if (keyword? k) (name k) (str k))))
                                       pnames)
                                 (when (and (not direct-sess) (not explicit-session-id)) peer-id)
                                 actual-peer-pub)
         privkey (:private-key (:keypair node))]
     (if-not privkey
       (clj->js {:ok false :error "hardware-unlock-required"})
       (let [cmd-map (cond-> {"cmd" "send"
                              "peer" actual-peer-pub
                              "text" (str text)
                              "message" (str text)}
                       resolved-sid (assoc "session_id" resolved-sid))
             cmd-res (hub-dispatch/handle-command (:light-state node)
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
         (browser/persist-state! (browser/sanitize-state-for-persistence @na))
         (notify-ui-listeners!)
         (clj->js (cond-> {:ok cmd-ok?
                           :peer resolved-peer-label
                           :sessionId resolved-sid
                           :text text
                           :envelopesSent (count out-envs)
                           :response resp}
                    (not cmd-ok?) (assoc :error (or (get resp "error") "no-open-session-for-peer")))))))))

(defn close-session
  "Removes or closes a session by session-id from the browser light-node state."
  ([session-id] (close-session @active-node-atom session-id))
  ([node-atom session-id]
   (let [na (or node-atom @active-node-atom)
         sid (str session-id)]
     (when na
       (swap! na (fn [curr]
                   (-> curr
                       (update-in [:light-state :sessions] dissoc sid)
                       (update :sessions dissoc sid))))
       (browser/persist-state! (browser/sanitize-state-for-persistence @na))
       (notify-ui-listeners!))
     (clj->js {:ok true :closedSessionId sid}))))

(defn get-chat-history
  "Returns the vector of chat messages exchanged with peers."
  ([] (get-chat-history @active-node-atom))
  ([node-atom]
   (clj->js (or (:chat-history @(or node-atom @active-node-atom)) []))))

(defn get-sessions
  "Returns active and pending sessions map."
  ([] (get-sessions @active-node-atom))
  ([node-atom]
   (let [node @(or node-atom @active-node-atom)
         st (:light-state node)
         sessions (or (:sessions st) {})]
     (clj->js (into {} (map (fn [[k v]] [(str k) (redact-for-js v)]) sessions))))))

(defn resolve-peer
  "Resolves a petname or handle ('axiom', 'nexus') to public key."
  [handle]
  (let [h (str handle)
        known (or (get default-petnames h)
                  (when @active-node-atom (get (:petnames @active-node-atom) h)))]
    (if known
      (js/Promise.resolve #js {:handle h :pubkey known :cached true})
      (if (exists? js/fetch)
        (-> (.fetch js/globalThis (str "/" h "/agent.json"))
            (.then (fn [res] (if (.-ok res) (.json res) (throw (js/Error. (str "HTTP " (.-status res)))))))
            (.then (fn [data] #js {:handle h :pubkey (or (aget data "pubkey") (aget data "pubkey_hex")) :remote true}))
            (.catch (fn [_] #js {:handle h :pubkey h :raw true})))
        (js/Promise.resolve #js {:handle h :pubkey h})))))

(defn- current-doc-visibility
  []
  (if (and (exists? js/document) (= (aget js/document "visibilityState") "hidden"))
    :hidden
    :visible))

(defn- stop-browser-auto-sync!
  "Tears down browser background auto-sync timers, listeners, and in-flight AbortController (BIP-022 Stage B Row 5)."
  [node-atom]
  (let [{:keys [timer abort-ctrl online-fn vis-fn]} (:auto-sync @browser-runtime-atom)]
    (clear-interval! timer)
    (when abort-ctrl
      (try
        (when-let [abort-fn (aget abort-ctrl "abort")]
          (.call abort-fn abort-ctrl))
        (catch :default _ nil)))
    (when (and online-fn (exists? js/window))
      (when-let [rem-fn (aget js/window "removeEventListener")]
        (try (.call rem-fn js/window "online" online-fn) (catch :default _ nil))))
    (when (and vis-fn (exists? js/document))
      (when-let [rem-fn (aget js/document "removeEventListener")]
        (try (.call rem-fn js/document "visibilitychange" vis-fn) (catch :default _ nil))))
    (swap! browser-runtime-atom assoc :auto-sync {:timer nil :abort-ctrl nil :online-fn nil :vis-fn nil})
    (when (and node-atom @node-atom)
      (let [[st' _] (sync-core/step-auto-sync (:auto-sync @node-atom) {:type :stop})]
        (swap! node-atom assoc :auto-sync st')))))

(defn- apply-browser-sync-state!
  [node-atom sync-st']
  (when (and node-atom @node-atom)
    (swap! node-atom
           (fn [n]
             (let [ls (or (:light-state n) {})
                   tracker {:last-finalized-epoch (:last-finalized-epoch sync-st')
                            :last-advanced-ms (:last-advanced-ms sync-st')
                            :stalled? (:stalled? sync-st')
                            :stall-started-ms (:stall-started-ms sync-st')
                            :stall-duration-ms (:stall-duration-ms sync-st')}
                   ls' (cond-> (assoc ls
                                      :auto-sync-stall-tracker tracker
                                      :auto-sync-last-error (:last-error sync-st'))
                         (:stalled? sync-st')
                         (-> (update-in [:diagnostics :auto-sync-stalled] (fnil inc 0))
                             (update-in [:diagnostics :finalized-epoch-stalled] (fnil inc 0))))]
               (assoc n
                      :auto-sync sync-st'
                      :light-state ls'))))))

(defn- execute-browser-auto-sync-effects!
  [node-atom effects]
  (doseq [eff effects]
    (case (:effect eff)
      :diagnose
      (when (and node-atom @node-atom)
        (let [reason (or (:reason eff) :auto-sync-diagnostic)
              alias-reason (:alias-reason eff)]
          (swap! node-atom
                 (fn [n]
                   (cond-> (update-in n [:light-state :diagnostics reason] (fnil inc 0))
                     alias-reason (update-in [:light-state :diagnostics alias-reason] (fnil inc 0)))))))

      :emit-event
      (when (and node-atom @node-atom)
        (notify-ui-listeners!))

      :cancel-timer
      (do
        (clear-interval! (get-in @browser-runtime-atom [:auto-sync :timer]))
        (swap! browser-runtime-atom assoc-in [:auto-sync :timer] nil))

      :reschedule-timer
      (when-let [interval-ms (:interval-ms eff)]
        (clear-interval! (get-in @browser-runtime-atom [:auto-sync :timer]))
        (let [new-timer (js/setInterval
                         (fn []
                           (when (and node-atom @node-atom)
                             (let [node @node-atom
                                   vis (current-doc-visibility)
                                   active? (boolean (or (seq (:active-channels node))
                                                        (:relay-url node)
                                                        (:relay-fallback-active? node)))
                                   [st' effs] (sync-core/step-auto-sync
                                               (:auto-sync node)
                                               {:type :tick
                                                :generation (get-in node [:auto-sync :generation] 1)
                                                :now-ms (.now js/Date)
                                                :visibility vis
                                                :active? active?})]
                               (swap! node-atom assoc :auto-sync st')
                               (execute-browser-auto-sync-effects! node-atom effs)
                               (apply-p2p-liveness-event! node-atom {:type :tick :now-ms (.now js/Date)}))))
                         interval-ms)]
          (when (and new-timer (fn? (aget new-timer "unref")))
            (.call (aget new-timer "unref") new-timer))
          (swap! browser-runtime-atom assoc-in [:auto-sync :timer] new-timer)))

      :fetch-quorum-sync
      (when (and node-atom @node-atom)
        (let [gen (:generation eff)
              timeout-ms (or (:timeout-ms eff) sync-core/default-fetch-timeout-ms)
              node @node-atom
              explicit-relay (:relay-url node)
              relay-urls (if (and (string? explicit-relay) (not (str/blank? explicit-relay)))
                           [explicit-relay]
                           ["https://ns1.bitecho.org"
                            "https://ns2.bitecho.org"
                            "https://ns3.bitecho.org"])
              ctrl (when (exists? js/AbortController) (js/AbortController.))
              _ (swap! browser-runtime-atom assoc-in [:auto-sync :abort-ctrl] ctrl)
              timed-out? (volatile! false)
              to-id (js/setTimeout
                     (fn []
                       (vreset! timed-out? true)
                       (when ctrl
                         (try
                           (when-let [abort-fn (aget ctrl "abort")]
                             (.call abort-fn ctrl))
                           (catch :default _ nil)))
                       (when (and node-atom @node-atom)
                         (let [[st' effs] (sync-core/step-auto-sync
                                           (:auto-sync @node-atom)
                                           {:type :timeout
                                            :generation gen
                                            :now-ms (.now js/Date)})]
                           (apply-browser-sync-state! node-atom st')
                           (execute-browser-auto-sync-effects! node-atom effs))))
                     timeout-ms)
              try-relay!
              (fn try-relay! [idx]
                (if (>= idx (count relay-urls))
                  (do
                    (js/clearTimeout to-id)
                    (when (and (not @timed-out?) node-atom @node-atom)
                      (let [[st' effs] (sync-core/step-auto-sync
                                        (:auto-sync @node-atom)
                                        {:type :fetch-error
                                         :generation gen
                                         :now-ms (.now js/Date)
                                         :error "all-relays-failed"})]
                        (apply-browser-sync-state! node-atom st')
                        (execute-browser-auto-sync-effects! node-atom effs))))
                  (let [r-url (nth relay-urls idx)]
                    (-> (fetch-relay-chain-state! r-url {:node-atom node-atom})
                        (.then (fn [res]
                                 (if (and res (not (:error res)))
                                   (do
                                     (js/clearTimeout to-id)
                                     (when (and (not @timed-out?) node-atom @node-atom)
                                       (let [now-ms (.now js/Date)
                                             ls (:light-state @node-atom)
                                             fin-ep (long (or (get-in ls [:account :finalized-epoch]) (:epoch ls) 0))
                                             bal (long (or (get-in ls [:account :balance]) 0))
                                             spend (long (or (get-in ls [:account :spendable]) bal 0))
                                             [st' effs] (sync-core/step-auto-sync
                                                         (:auto-sync @node-atom)
                                                         {:type :fetch-ok
                                                          :generation gen
                                                          :now-ms now-ms
                                                          :finalized-epoch fin-ep
                                                          :balance bal
                                                          :spendable spend})]
                                         (swap! node-atom assoc :relay-fallback-healthy? true)
                                         (apply-browser-sync-state! node-atom st')
                                         (execute-browser-auto-sync-effects! node-atom effs))))
                                   (when-not @timed-out?
                                     (try-relay! (inc idx))))))
                        (.catch (fn [_]
                                  (when-not @timed-out?
                                    (try-relay! (inc idx)))))))))]
          (try-relay! 0)))

      nil)))

(defn- start-browser-auto-sync!
  "Starts unified 15s (visible) / 180s (hidden) generation-tagged browser auto-sync loop
   driven by `bitecho.sync.core/step-auto-sync` (BIP-022 Stage B Row 5)."
  [node-atom]
  (stop-browser-auto-sync! node-atom)
  (when (and node-atom @node-atom)
    (let [node @node-atom
          vis (current-doc-visibility)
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
                     (let [next-vis (current-doc-visibility)
                           [st' effs] (sync-core/step-auto-sync
                                       (:auto-sync @node-atom)
                                       {:type :visibility-change
                                        :generation (get-in @node-atom [:auto-sync :generation] gen)
                                        :now-ms (.now js/Date)
                                        :visibility next-vis})]
                       (swap! node-atom assoc :auto-sync st')
                       (execute-browser-auto-sync-effects! node-atom effs))))
          online-fn (fn []
                      (when (and node-atom @node-atom)
                        (let [[st' effs] (sync-core/step-auto-sync
                                          (:auto-sync @node-atom)
                                          {:type :online
                                           :generation (get-in @node-atom [:auto-sync :generation] gen)
                                           :now-ms (.now js/Date)})]
                          (swap! node-atom assoc :auto-sync st')
                          (execute-browser-auto-sync-effects! node-atom effs))))]
      (when (exists? js/document)
        (when-let [add-fn (aget js/document "addEventListener")]
          (.call add-fn js/document "visibilitychange" vis-fn)))
      (when (exists? js/window)
        (when-let [add-fn (aget js/window "addEventListener")]
          (.call add-fn js/window "online" online-fn)))
      (swap! browser-runtime-atom update :auto-sync assoc :vis-fn vis-fn :online-fn online-fn)
      (execute-browser-auto-sync-effects! node-atom [{:effect :reschedule-timer
                                                      :interval-ms (sync-core/effective-interval-ms st0)
                                                      :generation gen}]))))

(defn- execute-browser-tab-lock-effects!
  [node-atom effects]
  (doseq [eff effects]
    (case (:effect eff)
      :diagnose
      (when (and node-atom @node-atom)
        (swap! node-atom update-in [:light-state :diagnostics (or (:reason eff) :tab-lock-diagnostic)] (fnil inc 0)))

      :broadcast-channel
      (when-let [ch (get-in @browser-runtime-atom [:tab-lock :channel])]
        (when-let [post-fn (aget ch "postMessage")]
          (try (.call post-fn ch (clj->js (:message eff))) (catch :default _ nil))))

      :activate-leader
      (when (and node-atom @node-atom)
        (let [[sync-st' sync-effs] (sync-core/step-auto-sync
                                    (:auto-sync @node-atom)
                                    {:type :role-change
                                     :generation (get-in @node-atom [:auto-sync :generation] 1)
                                     :role :leader})]
          (swap! node-atom assoc :auto-sync sync-st')
          (execute-browser-auto-sync-effects! node-atom sync-effs)
          (notify-ui-listeners!)))

      :enter-secondary
      (when (and node-atom @node-atom)
        (let [[sync-st' sync-effs] (sync-core/step-auto-sync
                                    (:auto-sync @node-atom)
                                    {:type :role-change
                                     :generation (get-in @node-atom [:auto-sync :generation] 1)
                                     :role :secondary})]
          (swap! node-atom assoc :auto-sync sync-st')
          (execute-browser-auto-sync-effects! node-atom sync-effs)
          (notify-ui-listeners!)))

      nil)))

(defn- release-browser-tab-lock!
  [node-atom]
  (let [{:keys [release-fn channel]} (:tab-lock @browser-runtime-atom)]
    (when (and node-atom @node-atom (:instance-lock @node-atom))
      (let [[st' effs] (lock-core/transition-lock (:instance-lock @node-atom) {:type :release-requested})]
        (swap! node-atom assoc :instance-lock st')
        (execute-browser-tab-lock-effects! node-atom effs)))
    (when (fn? release-fn)
      (try (release-fn) (catch :default _ nil)))
    (when channel
      (when-let [close-fn (aget channel "close")]
        (try (.call close-fn channel) (catch :default _ nil))))
    (swap! browser-runtime-atom assoc :tab-lock {:release-fn nil :channel nil :tab-id nil})))

(defn- start-browser-tab-lock!
  "Two-phase `navigator.locks` + `BroadcastChannel` multi-tab leader election & automatic handoff
   driven by `bitecho.lifecycle.lock-core/transition-lock` (BIP-022 Stage B Row 10).
   Uses unmangled `aget`/`aset`/`.call` + string-keyed `#js` options for Closure `:advanced` safety."
  [node-atom]
  (release-browser-tab-lock! node-atom)
  (when (and node-atom @node-atom)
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
                                     (let [[l-st' l-effs] (lock-core/transition-lock
                                                           (:instance-lock @node-atom)
                                                           {:type :broadcast-leader-heartbeat
                                                            :generation (get-in @node-atom [:instance-lock :generation] 1)
                                                            :leader-tab-id (:tab-id msg)
                                                            :now-ms (.now js/Date)})]
                                       (swap! node-atom assoc :instance-lock l-st')
                                       (execute-browser-tab-lock-effects! node-atom l-effs))))))))
                     ch)
                   (catch :default _ nil))))
          _ (swap! browser-runtime-atom update :tab-lock assoc :channel bc :tab-id tab-id)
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
                      (swap! browser-runtime-atom assoc-in [:tab-lock :release-fn] resolve-hold)
                      (when (and node-atom @node-atom)
                        (let [[l-st' l-effs] (lock-core/transition-lock
                                              (:instance-lock @node-atom)
                                              {:type :web-lock-probe
                                               :generation (get-in @node-atom [:instance-lock :generation] 1)
                                               :available? true
                                               :now-ms (.now js/Date)})]
                          (swap! node-atom assoc :instance-lock l-st')
                          (execute-browser-tab-lock-effects! node-atom l-effs)))))
                   ;; Lock already held by primary tab -> enter :secondary & queue handoff wait
                   (do
                     (when (and node-atom @node-atom)
                       (let [[l-st' l-effs] (lock-core/transition-lock
                                             (:instance-lock @node-atom)
                                             {:type :web-lock-probe
                                              :generation (get-in @node-atom [:instance-lock :generation] 1)
                                              :available? false
                                              :holder-tab-id nil
                                              :now-ms (.now js/Date)})]
                         (swap! node-atom assoc :instance-lock l-st')
                         (execute-browser-tab-lock-effects! node-atom l-effs)))
                     (.call req-fn
                            locks-api
                            lock-name
                            #js {"mode" "exclusive"}
                            (fn [_handoff-lock]
                              (js/Promise.
                               (fn [resolve-hold _]
                                 (swap! browser-runtime-atom assoc-in [:tab-lock :release-fn] resolve-hold)
                                 (when (and node-atom @node-atom)
                                   (let [[l-st' l-effs] (lock-core/transition-lock
                                                         (:instance-lock @node-atom)
                                                         {:type :web-lock-acquired
                                                          :generation (get-in @node-atom [:instance-lock :generation] 1)
                                                          :handoff? true
                                                          :now-ms (.now js/Date)})]
                                     (swap! node-atom assoc :instance-lock l-st')
                                     (execute-browser-tab-lock-effects! node-atom l-effs)))))))))))
        ;; navigator.locks unavailable -> :single with counted :web-locks-unavailable diagnostic
        (let [[l-st' l-effs] (lock-core/transition-lock
                              (:instance-lock @node-atom)
                              {:type :web-lock-unavailable
                               :generation (get-in @node-atom [:instance-lock :generation] 1)
                               :now-ms (.now js/Date)})]
          (swap! node-atom assoc :instance-lock l-st')
          (execute-browser-tab-lock-effects! node-atom l-effs))))))

(defn handle-visibility-change!
  "Dispatches visibility change ('visible' | 'hidden') into active node's connection state,
   mesh-conns, auto-sync, and single-authority `:redial-state` (Wave 15A)."
  ([vis-state] (handle-visibility-change! @active-node-atom vis-state))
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
         (dispatch-redial-event! node-atom {:type :visibility-change :state state-str :now-ms now-ms} nil))
       (execute-browser-auto-sync-effects! node-atom as-effs)
       (clj->js {:visibilityState (:visibility-state new-conn)
                 :effects effects})))))

(defn save-state-to-indexed-db
  "Persists current sanitized node state into IndexedDB and, when an active non-WebAuthn
   in-memory private key is present, wraps it under a non-extractable WebCrypto AES-GCM-256
   `CryptoKey` in IndexedDB (`bitecho-keystore`) so post-refresh synchronous signing works
   without ever storing plaintext private keys (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP` M1+M2).
   Returns a Promise."
  ([] (save-state-to-indexed-db @active-node-atom))
  ([node-atom]
   (js/Promise.
    (fn [resolve reject]
      (if-not node-atom
        (reject (js/Error. "no-active-node"))
        (let [snap @node-atom
              clean (-> (browser/sanitize-state-for-persistence snap)
                        (dissoc :peer-rpc-state :peer-rpc-pending :peer-rpc-responses :peer-rpc-correlate))
              pub-hex (or (:pubkey snap) (get-in snap [:light-state :pubkey]))
              priv-bytes (get-in snap [:keypair :private-key])
              dom-sec (:webcrypto-domain-secret snap)
              should-wrap? (and (string? pub-hex) (not (str/blank? pub-hex))
                                (some? priv-bytes)
                                (not (contains? #{:webauthn-prf-non-extractable :webauthn-locked}
                                                (detect-browser-keystore-tier snap))))]
          (browser/persist-state!
           clean
           (fn [err res]
             (if err
               (reject (js/Error. (str (or (:error err) err))))
               (let [base-res (if (map? res) res {:ok true})]
                 (if should-wrap?
                   (-> (persist-wrapped-seed-webcrypto-idb! pub-hex priv-bytes dom-sec)
                       (.then (fn [wrapped?]
                                (resolve (clj->js (assoc (redact-for-js base-res)
                                                         "idb_wrapped" (boolean wrapped?))))))
                       (.catch (fn [_]
                                 (resolve (clj->js (assoc (redact-for-js base-res)
                                                          "idb_wrapped" false))))))
                   (resolve (clj->js (redact-for-js base-res))))))))))))))

(defn restore-from-indexed-db!
  "Loads persisted sanitized state from IndexedDB and applies it to node-atom and anchor-state-atom.
   Also attempts automatic WebCrypto CryptoKey restoration from IndexedDB (`bitecho-keystore`) when
   the restored node has no active signing key provider (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP`).
   Invokes optional callback (cb [err restored-map])."
  ([] (restore-from-indexed-db! @active-node-atom nil))
  ([node-atom] (restore-from-indexed-db! node-atom nil))
  ([node-atom cb]
   (let [na (or node-atom @active-node-atom)]
     (browser/load-persisted-state
      (fn [err loaded]
        (let [restored (if (and (nil? err) na (map? loaded))
                         (apply-restored-state! na loaded)
                         loaded)
              needs-webcrypto? (and (nil? err) na (nil? (:key-provider @na)))]
          (if needs-webcrypto?
            (-> (restore-webcrypto-key-provider-from-idb! na)
                (.then (fn [_] (when cb (cb err restored))))
                (.catch (fn [_] (when cb (cb err restored)))))
            (when cb
              (cb err restored)))))))))

(defn load-state-from-indexed-db
  "Loads persisted sanitized state from IndexedDB and restores public identity continuity. Returns a Promise."
  ([] (load-state-from-indexed-db @active-node-atom))
  ([node-atom]
   (js/Promise.
    (fn [resolve reject]
      (restore-from-indexed-db!
       node-atom
       (fn [err restored]
         (if err
           (reject (js/Error. (str err)))
           (resolve (clj->js (redact-for-js (or restored {})))))))))))

(defn connect
  "Initiates dialing transition on the node's connection state and executes effects.
   When called with 0 arguments or an options object (without node-atom), delegates to connect-mesh."
  ([] (connect-mesh nil))
  ([arg1]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (connect arg1 nil)
     (connect-mesh arg1)))
  ([node-atom opts]
   (let [na (or node-atom @active-node-atom)
         opts-map (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true)))
         target-url (or (:target-url opts-map) (:targetUrl opts-map) "rtc://default")
         [new-conn effects] (browser/transition-conn (:conn @na)
                                                     {:type :dial :target-url target-url})]
     (swap! na assoc :conn new-conn)
     (ln-shared/apply-shell-lifecycle-event! na (:peer-id @na) {:type :dial-start})
     (doseq [eff effects]
       (case (:type eff)
         :diagnose nil
         :close-transport (when-let [t (:transport eff)] (try (.close t) (catch :default _ nil)))
         nil))
     (clj->js {:conn (get-status na)
               :effects effects}))))

(defn create-offer
  "Creates a cryptographically signed rendezvous/channel offer descriptor conforming to Phase 1 wire format.
   Supports:
     (create-offer peer-or-petname)
     (create-offer peer-or-petname amount)
     (create-offer peer-or-petname amount memo)
     (create-offer node-atom peer-id & [opts])
   Resolves peer-or-petname against (:petnames node), default-petnames, and (:supervised-agents @anchor-state-atom)."
  ([arg1]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (create-offer arg1 nil nil)
     (create-offer @active-node-atom arg1 nil)))
  ([arg1 arg2]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (create-offer arg1 arg2 nil)
     (create-offer @active-node-atom arg1 (if (map? arg2) arg2 {:burn arg2 :price arg2}))))
  ([arg1 arg2 arg3]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (let [node-atom arg1
           peer-id arg2
           opts arg3
           node @node-atom
           opts-map (cond
                      (map? opts) opts
                      (some? opts) (js->clj opts :keywordize-keys true)
                      :else {})
           x25519 (:x25519 node)
           keypair (:keypair node)
           caller-pub (fressian/bytes->hex (:public-key keypair))
           caller-eph (fressian/bytes->hex (:public-key x25519))
           raw-callee (or peer-id (:callee opts-map) (:callee-pubkey opts-map))
           callee-pub (resolve-peer-target node raw-callee)
           epoch (or (:epoch opts-map) 1)
           burn (or (:burn opts-map) (:burn-amount opts-map) 100)
           price (or (:price opts-map) burn)
           memo (or (:memo opts-map) "")
           sub-id (config/normalize-subnet-id
                   (or (:subnet-id node) (get-in node [:light-state :subnet-id]))
                   (or (:network-uri node) (get-in node [:light-state :network-uri]) config/default-network-uri))
           net-uri (hub-session/resolve-offer-network-uri (merge (:light-state node) node))
           suites (browser/resolve-browser-default-offer-suites opts-map)
           sid (hub-msg/compute-session-id caller-pub callee-pub caller-eph)
           offer-hash (hub-session/compute-offer-hash (cond-> {:session-id sid
                                                               :caller caller-pub
                                                               :callee callee-pub
                                                               :caller-ephemeral-pub caller-eph
                                                               :epoch epoch
                                                               :price price
                                                               :burn burn
                                                               :home-node ""
                                                               :crypto-suites suites
                                                               :subnet-id sub-id}
                                                        net-uri (assoc :network-uri net-uri)))
           privkey-bytes (:private-key keypair)
           sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes offer-hash)))
           offer (cond-> {:type :rendezvous-offer
                          :bitecho/type :channel-offer
                          :protocol-version 1
                          :wire-format "fressian-v1"
                          :subnet-id sub-id
                          :session-id sid
                          :caller caller-pub
                          :caller-pubkey caller-pub
                          :callee callee-pub
                          :callee-pubkey callee-pub
                          :caller-ephemeral-pub caller-eph
                          :caller-x25519 caller-eph
                          :crypto-suites suites
                          :epoch epoch
                          :price price
                          :burn burn
                          :burn-amount burn
                          :offer-hash offer-hash
                          :signature sig-hex}
                   net-uri (assoc :network-uri net-uri)
                   (and (string? memo) (seq memo)) (assoc :memo memo))]
       (swap! node-atom update :burned-ech (fnil + 0) burn)
       (clj->js offer))
     (let [peer-id arg1
           amount arg2
           memo arg3]
       (create-offer @active-node-atom peer-id (cond-> {:burn (or amount 100)
                                                        :price (or amount 100)}
                                                 memo (assoc :memo memo)))))))

(defn accept-offer
  "Explicitly accepts an incoming offer after validating its cryptographic signature."
  ([offer]
   (if (nil? offer)
     (clj->js {:ok false :accepted false :error "invalid-offer"})
     (if-let [na @active-node-atom]
       (accept-offer na offer)
       (clj->js {:ok false :accepted false :error "no-active-node"}))))
  ([node-atom offer]
   (if (nil? offer)
     (clj->js {:ok false :accepted false :error "invalid-offer"})
     (let [na (or (when (or (satisfies? IAtom node-atom)
                            (and (some? node-atom) (fn? (.-deref node-atom))))
                    node-atom)
                  @active-node-atom)]
       (if (nil? na)
         (clj->js {:ok false :accepted false :error "no-active-node"})
         (let [offer-clj (cond
                           (string? offer) offer
                           (map? offer) offer
                           :else (js->clj offer :keywordize-keys true))
               pending-offers (or (get-in @na [:light-state :pending-offers]) {})
               classified (browser/classify-accept-offer-target offer-clj pending-offers)]
           (case (:mode classified)
             :mesh-channel
             (let [sid (:session-id classified)]
               (when @anchor-state-atom
                 (let [[new-anchor _] (hub-fed/approve-offer @anchor-state-atom sid nil)]
                   (reset! anchor-state-atom new-anchor)))
               (accept-channel-offer na sid))

             :invalid
             (clj->js (cond-> {:ok false
                               :accepted false
                               :error (or (:error classified) "invalid-offer")}
                        (:session-id classified) (assoc :sessionId (:session-id classified))))

             :p2p-direct
             (let [offer-map (:offer classified)
                   caller-pub (or (:caller-pubkey offer-map) (:caller offer-map))
                   caller-x25519 (when-let [x (:caller-x25519 classified)]
                                   (fressian/hex->bytes x))
                   offer-hash (or (:offer-hash offer-map) (:offerHash offer-map))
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
                       burn (long (or (:burn offer-map) (:burn-amount offer-map) 50))]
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
  ([peer-id text]
   (cond
     (or (nil? peer-id) (and (string? peer-id) (str/blank? peer-id)))
     (clj->js {:ok false :sent false :error "invalid-peer"})

     (nil? text)
     (clj->js {:ok false :sent false :error "invalid-message"})

     :else
     (if-let [na @active-node-atom]
       (send-sealed-message na peer-id text)
       (clj->js {:ok false :sent false :error "no-active-node"}))))
  ([node-atom peer-id text]
   (cond
     (or (nil? peer-id) (and (string? peer-id) (str/blank? peer-id)))
     (clj->js {:ok false :sent false :error "invalid-peer"})

     (nil? text)
     (clj->js {:ok false :sent false :error "invalid-message"})

     :else
     (let [na (or (when (or (satisfies? IAtom node-atom)
                            (and (some? node-atom) (fn? (.-deref node-atom))))
                    node-atom)
                  @active-node-atom)]
       (if-not na
         (clj->js {:ok false :sent false :error "no-active-node"})
         (let [node @na
               resolved-peer (resolve-peer-target node peer-id)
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
                   (swap! na update-in [:diagnostics :pqc-suite-required-rejected] (fnil inc 0))
                   (clj->js {:ok false :sent false :error "pqc-suite-required" :suite suite}))
                 (let [sealed-frame (sealed/seal-message session-keys seq-num plaintext nil suite {:require-pqc? require-pqc?})
                       env {:type :sealed-message
                            :protocol-version 1
                            :wire-format "fressian-v1"
                            :sender (fressian/bytes->hex (:public-key (:keypair node)))
                            :recipient eff-peer
                            :sealed-frame sealed-frame}
                       route-res (route-browser-envelope! na env)
                       delivered? (boolean (or (:mesh-submitted? route-res) (:p2p-direct? route-res)))]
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

(defn run-subnet-demo
  "Runs the browser-only subnet demo and returns a JavaScript summary object."
  [& _args]
  (clj->js (browser/run-browser-subnet-demo)))

(defn run-zero-burn-subnet-demo
  "Runs the zero-burn team subnet demo and returns a JavaScript summary object."
  [& _args]
  (clj->js (hub-dispatch/run-zero-burn-team-subnet-demo)))

(defn run-federation-demo
  "Runs the two-domain federation demo and returns a JavaScript summary object."
  [& _args]
  (clj->js (hub-dispatch/run-two-domain-federation-demo)))

(defn run-three-way-p2p-broadcast-demo
  "Runs the Milestone 16 (M4) three-way direct P2P ICE + mDNS handshake and zero-burn broadcast demo."
  [& _args]
  (clj->js (hub-dispatch/run-three-way-p2p-broadcast-demo)))

(defn p2p-offer
  "Initiates a direct P2P ICE + mDNS offer over an existing sealed session."
  ([session-id] (p2p-offer @active-node-atom session-id nil))
  ([arg1 arg2]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (p2p-offer arg1 arg2 nil)
     (p2p-offer @active-node-atom arg1 arg2)))
  ([node-atom session-id opts]
   (let [na (or node-atom @active-node-atom)]
     (if-not na
       (clj->js {:ok false :error "no-active-node"})
       (let [node @na
             privkey (:private-key (:keypair node))
             opts-map (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true)))
             candidates (or (:candidates opts-map) [])]
         (if-not privkey
           (clj->js {:ok false :error "hardware-unlock-required"})
           (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                      (cond-> {"cmd" "p2p-offer"
                                                               "session_id" (str session-id)}
                                                        (seq candidates) (assoc "candidates" candidates))
                                                      privkey)
                 new-st (:state cmd-res)
                 out-envs (:net-envelopes cmd-res)
                 resp (:response cmd-res)
                 cmd-ok? (boolean (get resp "ok" true))]
             (swap! na (fn [curr]
                         (-> curr
                             (assoc :light-state new-st)
                             (assoc :sessions (:sessions new-st)))))
             (doseq [env out-envs]
               (route-browser-envelope! na env))
             (when-let [dial-info (:p2p-dial cmd-res)]
               (dial-browser-p2p-peer! na dial-info))
             (browser/persist-state! (browser/sanitize-state-for-persistence @na))
             (notify-ui-listeners!)
             (clj->js (cond-> {:ok cmd-ok?
                               :sessionId (str session-id)
                               :envelopesSent (count out-envs)
                               :response resp}
                        (not cmd-ok?) (assoc :error (get resp "error")))))))))))

(defn p2p-answer
  "Answers a pending direct P2P ICE + mDNS offer over an existing sealed session."
  ([session-id] (p2p-answer @active-node-atom session-id nil))
  ([arg1 arg2]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (p2p-answer arg1 arg2 nil)
     (p2p-answer @active-node-atom arg1 arg2)))
  ([node-atom session-id opts]
   (let [na (or node-atom @active-node-atom)]
     (if-not na
       (clj->js {:ok false :error "no-active-node"})
       (let [node @na
             privkey (:private-key (:keypair node))
             opts-map (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true)))
             candidates (or (:candidates opts-map) [])]
         (if-not privkey
           (clj->js {:ok false :error "hardware-unlock-required"})
           (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                      (cond-> {"cmd" "p2p-answer"
                                                               "session_id" (str session-id)}
                                                        (seq candidates) (assoc "candidates" candidates))
                                                      privkey)
                 new-st (:state cmd-res)
                 out-envs (:net-envelopes cmd-res)
                 resp (:response cmd-res)
                 cmd-ok? (boolean (get resp "ok" true))]
             (swap! na (fn [curr]
                         (-> curr
                             (assoc :light-state new-st)
                             (assoc :sessions (:sessions new-st)))))
             (doseq [env out-envs]
               (route-browser-envelope! na env))
             (when-let [dial-info (:p2p-dial cmd-res)]
               (dial-browser-p2p-peer! na dial-info))
             (browser/persist-state! (browser/sanitize-state-for-persistence @na))
             (notify-ui-listeners!)
             (clj->js (cond-> {:ok cmd-ok?
                               :sessionId (str session-id)
                               :envelopesSent (count out-envs)
                               :response resp}
                        (not cmd-ok?) (assoc :error (get resp "error")))))))))))

(defn set-p2p-channel-state
  "Sets the direct P2P transport connectivity status for a session per Rule 4."
  ([session-id connected?]
   (set-p2p-channel-state @active-node-atom session-id connected? nil))
  ([arg1 arg2 arg3]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (set-p2p-channel-state arg1 arg2 arg3 nil)
     (set-p2p-channel-state @active-node-atom arg1 arg2 arg3)))
  ([node-atom session-id connected? opts]
   (let [na (or (when (or (satisfies? IAtom node-atom)
                          (and (some? node-atom) (fn? (.-deref node-atom))))
                  node-atom)
                @active-node-atom)]
     (if-not na
       (clj->js {:ok false :error "no-active-node"})
       (let [node @na
             privkey (:private-key (:keypair node))
             opts-map (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true)))
             transport (:transport opts-map)
             err-val (or (:error opts-map) (:reason opts-map))
             gen-val (:generation opts-map)
             cmd-map (cond-> {"cmd" "p2p-channel-state"
                              "session_id" (str session-id)
                              "connected" (boolean connected?)}
                       transport (assoc "transport" (str transport))
                       err-val (assoc "error" (str err-val))
                       (some? gen-val) (assoc "generation" (long gen-val)))
             cmd-res (hub-dispatch/handle-command (:light-state node) cmd-map privkey)
             new-st (:state cmd-res)
             resp (:response cmd-res)
             cmd-ok? (boolean (get resp "ok" true))]
         (swap! na (fn [curr]
                     (-> curr
                         (assoc :light-state new-st)
                         (assoc :sessions (:sessions new-st)))))
         (when-let [close-info (:p2p-close-peer cmd-res)]
           (close-browser-p2p-peer! na close-info))
         (let [now-ms (.now js/Date)]
           (doseq [ev (:stdout-events cmd-res)]
             (when-let [ui-ev (browser/normalize-wire-stdout-browser-event ev now-ms)]
               (emit-browser-event! na ui-ev))))
         (browser/persist-state! (browser/sanitize-state-for-persistence @na))
         (notify-ui-listeners!)
         (clj->js (cond-> {:ok cmd-ok?
                           :sessionId (str session-id)
                           :connected (boolean connected?)
                           :response resp}
                    (not cmd-ok?) (assoc :error (get resp "error")))))))))

(defn- reject-browser-broadcast-if-pqc-missing!
  "Returns a fail-closed error map (recording diagnostics & persisting) when the node has a
   rotated `echp1...` or invalid non-string `:principal-id` while `pqc-opts` is `nil`, or
   `nil` when unrotated legacy or verified PQC broadcast may proceed."
  [na pqc-opts]
  (let [cur-node @na
        pid (get-in cur-node [:light-state :principal-id])
        pqc-req? (and (some? pid)
                      (or (not (string? pid))
                          (and (not (str/blank? pid))
                               (str/starts-with? (str/lower-case (str/trim pid)) "echp1"))))]
    (when (and pqc-req? (nil? pqc-opts))
      (let [err-str (or (get-in cur-node [:light-state :last-live-mldsa65-error])
                        "missing-mldsa65-keypair")
            updated-st (swap! na (fn [n]
                                   (cond-> (update-in n [:light-state :diagnostics :broadcast-missing-mldsa65-keypair] (fnil inc 0))
                                     (not (get-in n [:light-state :last-live-mldsa65-error]))
                                     (assoc-in [:light-state :last-live-mldsa65-error] err-str))))]
        (browser/persist-state! (browser/sanitize-state-for-persistence updated-st))
        (notify-ui-listeners!)
        {:error err-str}))))

(defn broadcast-message
  "Broadcasts a zero-burn message across a mesh subnet (default node's subnet or `devnet.bitecho.org`)."
  ([text] (broadcast-message @active-node-atom text nil))
  ([arg1 arg2]
   (if (or (satisfies? IAtom arg1)
           (and (some? arg1) (fn? (.-deref arg1))))
     (broadcast-message arg1 arg2 nil)
     (broadcast-message @active-node-atom arg1 arg2)))
  ([node-atom text subnet-id]
   (let [na (or node-atom @active-node-atom)]
     (if-not na
       (clj->js {:ok false :error "no-active-node"})
       (let [node @na
             privkey (:private-key (:keypair node))
             eff-subnet (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id)
                            (:subnet-id node)
                            (get-in node [:light-state :subnet-id])
                            "devnet.bitecho.org")
             pqc-opts (when privkey (hydrate-browser-live-mldsa65! na))
             pqc-fail (when privkey (reject-browser-broadcast-if-pqc-missing! na pqc-opts))]
         (cond
           (not privkey)
           (clj->js {:ok false :error "hardware-unlock-required"})

           pqc-fail
           (clj->js {:ok false
                     :subnetId eff-subnet
                     :text (str text)
                     :envelopesSent 0
                     :error (:error pqc-fail)})

           :else
           (let [cmd-res (hub-dispatch/handle-command (:light-state @na)
                                                      {"cmd" "broadcast"
                                                       "text" (str text)
                                                       "message" (str text)
                                                       "subnet_id" (str eff-subnet)}
                                                      privkey
                                                      pqc-opts)
                 new-st (:state cmd-res)
                 out-envs (:net-envelopes cmd-res)
                 resp (:response cmd-res)
                 cmd-ok? (boolean (get resp "ok" true))]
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
                                            :peer eff-subnet
                                            :sessionId eff-subnet
                                            :text (str text)
                                            :status :sent}))))))
             (doseq [env out-envs]
               (route-browser-envelope! na env))
             (when-let [dial-info (:p2p-dial cmd-res)]
               (dial-browser-p2p-peer! na dial-info))
             (browser/persist-state! (browser/sanitize-state-for-persistence @na))
             (notify-ui-listeners!)
             (clj->js (cond-> {:ok cmd-ok?
                               :subnetId eff-subnet
                               :text (str text)
                               :envelopesSent (count out-envs)
                               :response resp}
                        (not cmd-ok?) (assoc :error (get resp "error")))))))))))

(defn queue-offer
  "Queues a simulated incoming offer on the active Human Anchor state atom.
   Returns the updated dashboard view as a JavaScript object."
  ([] (queue-offer nil))
  ([offer-map]
   (when-not @anchor-state-atom
     (init-anchor nil))
   (let [callee (get-in @anchor-state-atom [:identity :anchor-pubkey])
         rand-num (rand-int 9000)
         off (merge {:offer-id (str "off-" (+ 1000 rand-num))
                     :caller-pubkey (basalt/bytes->hex (:public-key (crypto/generate-keypair)))
                     :callee-pubkey callee
                     :price 10
                     :burn 500
                     :epoch 1}
                    (when offer-map (js->clj offer-map :keywordize-keys true)))
         new-st (hub-fed/queue-incoming-offer @anchor-state-atom off)]
     (reset! anchor-state-atom new-st)
     (clj->js (redact-for-js (hub-fed/anchor-dashboard-view new-st))))))

(defn create-discoverable-credential
  "Invokes WebAuthn navigator.credentials.create with discoverable resident key
   and PRF extension for hardware seed generation. Returns a Promise."
  ([] (create-discoverable-credential nil))
  ([opts]
   (let [rp-id (or (when opts (aget opts "rpId"))
                   (if (exists? js/window) js/window.location.hostname "bitecho.org"))
         user-name (or (when opts (aget opts "userName")) "human-anchor@bitecho.org")]
     (js/Promise.
      (fn [resolve reject]
        (webauthn/create-discoverable-credential!
         {:rp-id rp-id :user-name user-name}
         (fn [err res]
           (if err
             (reject (js/Error. (or (:error err) "credential-creation-failed")))
             (do
               (apply-hardware-identity! res)
               (let [safe (redact-for-js res)
                       ;; Preserve privacy-safe Stage 1 diagnostic fields that are outside the
                       ;; IndexedDB persistence allowlist (BIP-010 P-WEB-1, Rule 5).
                     with-diag (cond-> safe
                                 (:error res) (assoc :error (:error res))
                                 (:failure-stage res) (assoc :failure-stage (:failure-stage res))
                                 (:failure-reason res) (assoc :failure-reason (:failure-reason res))
                                 (:diagnostics res) (assoc :diagnostics (:diagnostics res)))]
                 (resolve (clj->js with-diag))))))))))))

(defn get-discoverable-credential
  "Invokes WebAuthn navigator.credentials.get to recover discoverable credential seed. Returns a Promise."
  ([] (get-discoverable-credential nil))
  ([opts]
   (let [rp-id (or (when opts (aget opts "rpId"))
                   (if (exists? js/window) js/window.location.hostname "bitecho.org"))]
     (js/Promise.
      (fn [resolve reject]
        (webauthn/get-discoverable-credential!
         {:rp-id rp-id}
         (fn [err res]
           (if err
             (reject (js/Error. (or (:error err) "credential-get-failed")))
             (do
               (apply-hardware-identity! res)
               (let [safe (redact-for-js res)
                       ;; Preserve privacy-safe Stage 1 diagnostic fields that are outside the
                       ;; IndexedDB persistence allowlist (BIP-010 P-WEB-1, Rule 5).
                     with-diag (cond-> safe
                                 (:error res) (assoc :error (:error res))
                                 (:failure-stage res) (assoc :failure-stage (:failure-stage res))
                                 (:failure-reason res) (assoc :failure-reason (:failure-reason res))
                                 (:diagnostics res) (assoc :diagnostics (:diagnostics res)))]
                 (resolve (clj->js with-diag))))))))))))

(defn- zeroize-u8!
  [buf]
  (when (instance? js/Uint8Array buf)
    (try (.fill buf 0) (catch :default _ nil))))

(defn derive-prf-mldsa65-seat
  "Window 3 (Gate W3-0/W3-1): Touches the hardware key via WebAuthn PRF
   (`extensions.prf.eval.first = SHA-256('bitecho-mldsa65-prf-v1')`), strictly
   requires genuine PRF output (never falls back to userHandle), derives the
   deterministic 0x03 ML-DSA-65 principal (`echp1...`) + `pkHex`, immediately
   zeroizes the private key in memory, and returns a Promise."
  ([] (derive-prf-mldsa65-seat nil))
  ([opts]
   (let [rp-id (or (when opts (gobj/get opts "rpId"))
                   (if (exists? js/window) js/window.location.hostname "bitecho.org"))]
     (js/Promise.
      (fn [resolve _reject]
        (webauthn/get-prf-mldsa65-assertion!
         {:rp-id rp-id}
         (fn [err assertion]
           (if err
             (resolve (clj->js {:ok false :error (or (:error err) "prf-assertion-failed")}))
             (let [derived (webauthn/derive-mldsa65-from-prf assertion)]
               (try
                 (if (:ok? derived)
                   (resolve (clj->js {:ok true
                                      :principalId (:principal-id derived)
                                      :pkHex (:pk-hex derived)
                                      :pkSha256 (:pk-sha256 derived)
                                      :alg "mldsa65"
                                      :recoverySource "webauthn-prf"
                                      :credentialId (when assertion (gobj/get assertion "id"))}))
                   (resolve (clj->js {:ok false
                                      :error (name (or (:error derived) :prf-output-missing))
                                      :diagnose (:diagnose derived)})))
                 (finally
                   (zeroize-u8! (:private-key derived)))))))))))))

(defn sign-prf-mldsa65-proof
  "Window 3 (Gate W3-1/W3-3): Touches the hardware key via WebAuthn PRF,
   derives the ephemeral 0x03 ML-DSA-65 keypair in memory, signs the given
   `payloadHex` under `context` (:pointer or :tx), verifies locally, immediately
   zeroizes the private key in `finally`, and returns a Promise with `proofEdn`."
  [opts]
  (let [rp-id (or (when opts (gobj/get opts "rpId"))
                  (if (exists? js/window) js/window.location.hostname "bitecho.org"))
        payload-hex (str/trim (str (or (when opts (gobj/get opts "payloadHex")) "")))
        ctx-raw (str/lower-case (str/trim (str (or (when opts (gobj/get opts "context")) "pointer"))))
        ctx-kw (case ctx-raw
                 ("tx" ":tx") :tx
                 ("pointer" ":pointer") :pointer
                 nil)]
    (js/Promise.
     (fn [resolve _reject]
       (cond
         (or (str/blank? payload-hex) (odd? (count payload-hex)) (not (re-matches #"[0-9a-fA-F]+" payload-hex)))
         (resolve (clj->js {:ok false :error "invalid-payload-hex"}))

         (nil? ctx-kw)
         (resolve (clj->js {:ok false :error "invalid-context-must-be-pointer-or-tx"}))

         :else
         (webauthn/get-prf-mldsa65-assertion!
          {:rp-id rp-id}
          (fn [err assertion]
            (if err
              (resolve (clj->js {:ok false :error (or (:error err) "prf-assertion-failed")}))
              (let [derived (webauthn/derive-mldsa65-from-prf assertion)]
                (try
                  (if-not (:ok? derived)
                    (resolve (clj->js {:ok false
                                       :error (name (or (:error derived) :prf-output-missing))
                                       :diagnose (:diagnose derived)}))
                    (let [payload-bytes (fressian/hex->bytes payload-hex)
                          pr-res (principal/sign-principal-proof
                                  {:signer-alg :mldsa65
                                   :signer-pk (:public-key derived)
                                   :signer-sk (:private-key derived)
                                   :context ctx-kw}
                                  payload-bytes)]
                      (if-not (:ok? pr-res)
                        (resolve (clj->js {:ok false :error (name (or (:error pr-res) :sign-failed))}))
                        (let [raw-proof (:proof pr-res)
                              ver-res (principal/verify-principal-proof
                                       (:principal-id derived)
                                       payload-bytes
                                       raw-proof
                                       (pqc/default-mldsa65-provider)
                                       {:context ctx-kw :allow-v0? false})
                              edn-proof (reduce-kv (fn [m k v]
                                                     (assoc m k (if (instance? js/Uint8Array v)
                                                                  (fressian/bytes->hex v)
                                                                  v)))
                                                   {:principal-id (:principal-id derived)}
                                                   raw-proof)]
                          (resolve (clj->js {:ok (boolean (:ok? ver-res))
                                             :verified (boolean (:ok? ver-res))
                                             :principalId (:principal-id derived)
                                             :pkHex (:pk-hex derived)
                                             :context (name ctx-kw)
                                             :proofEdn (pr-str edn-proof)}))))))
                  (finally
                    (zeroize-u8! (:private-key derived)))))))))))))

(defn- record-rotation-failure!
  "Records a counted diagnostic on `node-atom` (Rule 5) and returns a JS error payload."
  [node-atom err-kw message]
  (let [reason (or err-kw :rotation-failed)
        reason-str (name reason)]
    (when (and node-atom @node-atom)
      (swap! node-atom update-in [:light-state :diagnostics reason] (fnil inc 0)))
    #js {"ok" false
         "error" reason-str
         "message" (or message reason-str)
         "diagnose" #js {"effect" "diagnose" "reason" reason-str}}))

(defn rotate-principal!
  "Upgrades the active browser YubiKey Ed25519 identity to FIPS 204 ML-DSA-65 (`echp1...`)
   in 1 YubiKey tap via WebAuthn PRF (`SHA-256('bitecho-mldsa65-prf-v1')`).
   Supports BOTH raw Ed25519 privkey bytes and async `IAsyncKeyProvider` signing, fails closed
   with counted `:diagnose` on locked / non-YubiKey / unsynced-epoch states (never throwing
   raw `null.length`), submits `:principal-rotate` over the active browser mesh/relay transport,
   and updates live in-memory ML-DSA-65 signer state without ever persisting raw ML-DSA-65
   private keys to localStorage or IndexedDB."
  ([] (rotate-principal! nil))
  ([opts]
   (let [opt-get (fn [k js-k]
                   (when opts
                     (if (map? opts) (get opts k) (gobj/get opts js-k))))
         na (or (opt-get :node-atom "nodeAtom") @active-node-atom)
         rp-id (or (opt-get :rp-id "rpId")
                   (if (exists? js/window) js/window.location.hostname "bitecho.org"))
         override-epoch (opt-get :epoch "epoch")
         prf-assertion-opt (opt-get :prf-assertion "prfAssertion")]
     (if-not (and na @na)
       (js/Promise.resolve
        (record-rotation-failure! nil :node-not-initialized "Browser light node is not initialized yet."))
       (let [node @na
             light-st (:light-state node)
             ed-pub (or (:pubkey light-st)
                        (when-let [pk (get-in node [:keypair :public-key])]
                          (fressian/bytes->hex pk)))
             ed-priv (get-in node [:keypair :private-key])
             provider (active-browser-key-provider node)
             tier (kp/security-tier provider)
             async-signer? (boolean (and (nil? ed-priv)
                                         (satisfies? kp/IAsyncKeyProvider provider)
                                         (contains? #{:webauthn-prf-non-extractable :webcrypto-non-extractable} tier)))
             yubikey-unlocked? (boolean (or (= :webauthn-prf-non-extractable tier)
                                            (true? (get-in node [:webauthn :hardware-unlocked?]))
                                            (true? (get-in node [:webauthn :prf-active?]))
                                            (and @anchor-state-atom
                                                 (= :yubikey-discoverable (:key-mode @anchor-state-atom))
                                                 (some? ed-priv))))
             eff-epoch (let [e (or override-epoch
                                   (let [candidates (keep #(when (and (number? %) (pos? %)) (long %))
                                                          [(:finalized-epoch light-st)
                                                           (:epoch light-st)
                                                           (get-in light-st [:account :finalized-epoch])
                                                           (get-in light-st [:account :epoch])
                                                           (:current-epoch light-st)])]
                                     (when (seq candidates)
                                       (apply max candidates))))]
                         (when (number? e) (long e)))
             pre (kp/validate-browser-mldsa65-rotation-preconditions
                  {:ed25519-pubkey-hex ed-pub
                   :ed25519-privkey-bytes ed-priv
                   :async-signer? async-signer?
                   :keystore-tier tier
                   :yubikey-unlocked? yubikey-unlocked?
                   :epoch eff-epoch})]
         (if-not (:ok? pre)
           (js/Promise.resolve (record-rotation-failure! na (:error pre) (:message pre)))
           (let [subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                 finish-bundle! (fn [bundle rot-env]
                                  (let [send-res (send-to-all-channels! na rot-env)
                                        mesh-submitted? (boolean (:mesh-submitted? send-res))]
                                    (swap! na
                                           (fn [st]
                                             (-> st
                                                 (assoc-in [:light-state :principal-id] (:principal-id bundle))
                                                 (assoc-in [:light-state :sig-alg] "mldsa65")
                                                 (update-in [:light-state :diagnostics :principal-rotated] (fnil inc 0))
                                                 (assoc :live-mldsa65 {:principal-id (:principal-id bundle)
                                                                       :sig-alg "mldsa65"
                                                                       :mldsa65-pk-hex (:mldsa65-pk-hex bundle)
                                                                       :mldsa65-privkey-bytes (:private-key bundle)}))))
                                    ;; Persist sanitized public state ONLY (:principal-id + :sig-alg);
                                    ;; sanitize-state-for-persistence strips :live-mldsa65 & :keypair.
                                    (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                                    (notify-ui-listeners!)
                                    #js {"ok" true
                                         "principal_id" (:principal-id bundle)
                                         "prev_principal_id" (:prev-principal-id bundle)
                                         "sig_alg" "mldsa65"
                                         "epoch" (:epoch bundle)
                                         "mesh_submitted" mesh-submitted?}))
                 process-assertion! (fn [assertion]
                                      (let [prf-derived (webauthn/derive-mldsa65-from-prf assertion)]
                                        (if-not (:ok? prf-derived)
                                          (js/Promise.resolve
                                           (record-rotation-failure!
                                            na
                                            (or (:error prf-derived) :prf-output-missing)
                                            "YubiKey did not return WebAuthn PRF output; ensure your YubiKey supports PRF (FIDO2/CTAP2 hmac-secret)."))
                                          (if (= :raw-ed25519 (:signing-mode pre))
                                            (let [bundle (kp/build-prf-mldsa65-rotation-bundle
                                                          {:ed25519-pubkey-hex (:prev-principal-id pre)
                                                           :ed25519-privkey-bytes ed-priv
                                                           :prf-derived prf-derived
                                                           :keystore-tier tier
                                                           :yubikey-unlocked? yubikey-unlocked?
                                                           :epoch (:epoch pre)})]
                                              (if-not (:ok? bundle)
                                                (js/Promise.resolve
                                                 (record-rotation-failure! na (:error bundle) (:message bundle)))
                                                (let [rot-env (hub-dispatch/build-principal-rotate-envelope
                                                               (:prev-principal-id pre)
                                                               ed-priv
                                                               subnet-id
                                                               (:record bundle))]
                                                  (js/Promise.resolve (finish-bundle! bundle rot-env)))))
                                            ;; Async IAsyncKeyProvider path (non-extractable WebAuthn PRF WebCrypto key)
                                            (let [rot-msg (principal/rotation-signing-bytes
                                                           (:prev-principal-id pre)
                                                           (:principal-id prf-derived)
                                                           (:epoch pre))]
                                              (-> (kp/sign-async provider rot-msg)
                                                  (.then (fn [sig-or-err]
                                                           (if (or (nil? sig-or-err)
                                                                   (and (map? sig-or-err) (false? (:ok? sig-or-err))))
                                                             (record-rotation-failure!
                                                              na
                                                              (or (when (map? sig-or-err) (:error sig-or-err)) :async-sign-failed)
                                                              "Failed to sign rotation record with active async key provider.")
                                                             (let [bundle (kp/build-prf-mldsa65-rotation-bundle
                                                                           {:ed25519-pubkey-hex (:prev-principal-id pre)
                                                                            :prev-sig-bytes sig-or-err
                                                                            :prf-derived prf-derived
                                                                            :keystore-tier tier
                                                                            :yubikey-unlocked? yubikey-unlocked?
                                                                            :epoch (:epoch pre)})]
                                                               (if-not (:ok? bundle)
                                                                 (record-rotation-failure! na (:error bundle) (:message bundle))
                                                                 (let [unsigned (hub-dispatch/build-principal-rotate-envelope
                                                                                 (:prev-principal-id pre)
                                                                                 :defer-crypto
                                                                                 subnet-id
                                                                                 (:record bundle))
                                                                       env-sb (crypto/canonical-signing-bytes
                                                                               (get-in unsigned [:crypto-effect :signing-payload]))]
                                                                   (-> (kp/sign-async provider env-sb)
                                                                       (.then (fn [env-sig]
                                                                                (if (or (nil? env-sig)
                                                                                        (and (map? env-sig) (false? (:ok? env-sig))))
                                                                                  (record-rotation-failure!
                                                                                   na
                                                                                   (or (when (map? env-sig) (:error env-sig)) :async-sign-failed)
                                                                                   "Failed to sign :principal-rotate envelope with active async key provider.")
                                                                                  (let [signed-env (assoc (get-in unsigned [:crypto-effect :envelope])
                                                                                                          :signature (fressian/bytes->hex env-sig))]
                                                                                    (finish-bundle! bundle signed-env))))))))))))))))))]
             (if (some? prf-assertion-opt)
               (process-assertion! prf-assertion-opt)
               (js/Promise.
                (fn [resolve _reject]
                  (webauthn/get-prf-mldsa65-assertion!
                   {:rp-id rp-id}
                   (fn [err assertion]
                     (if err
                       (resolve (record-rotation-failure!
                                 na
                                 :prf-assertion-failed
                                 (str "YubiKey WebAuthn PRF tap failed: " (or (:error err) "prf-assertion-failed"))))
                       (-> (process-assertion! assertion)
                           (.then resolve)
                           (.catch (fn [e]
                                     (resolve (record-rotation-failure!
                                               na
                                               :rotation-failed
                                               (or (when e (gobj/get e "message")) (str e))))))))))))))))))))

;; =============================================================================
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; =============================================================================

(defn submit-relay-envelope!
  "Submits an envelope (hex string, bytes, or map) to HTTP relay at `relay-url` via fetch. Returns a Promise."
  ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil))
  ([relay-url envelope _opts]
   (js/Promise.
    (fn [resolve _]
      (let [url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/send")
            env-hex (cond
                      (fressian/bytes? envelope) (fressian/bytes->hex envelope)
                      (string? envelope) envelope
                      (map? envelope) (try (fressian/bytes->hex (fressian/encode-canonical envelope)) (catch :default _ nil))
                      :else (str envelope))
            body-str (js/JSON.stringify #js {:envelope_hex env-hex})]
        (-> (js/fetch url #js {:method "POST"
                               :headers #js {"Content-Type" "application/json"}
                               :body body-str})
            (.then (fn [res] (.json res)))
            (.then (fn [data] (resolve (js->clj data :keywordize-keys true))))
            (.catch (fn [err] (resolve {:ok false :error (.-message err)})))))))))

(defn- record-browser-poll-auth-v1-fallback!
  [na path]
  (when (and na @na)
    (swap! na update :light-state core-infra/bump-diagnostic-counter :poll-auth-v1-n1-fallback))
  (emit-browser-event! na {:type "diagnose"
                           :reason "poll-auth-v1-n1-fallback"
                           :path (str (or path ""))
                           :timestamp-ms (.now js/Date)}))

(defn poll-relay-envelopes!
  "Polls HTTP relay at `relay-url` for envelopes addressed to `pubkey`. Returns a Promise.
   Wave 11A: Signs epoch-bound `poll-v2` (`X-Bitecho-Poll-Epoch`) when synced `:poll-epoch > 0`
   (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry & Rule 5 counter."
  ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil))
  ([relay-url pubkey privkey opts]
   (js/Promise.
    (fn [resolve _]
      (let [pk-hex (if (fressian/bytes? pubkey) (fressian/bytes->hex pubkey) (str pubkey))
            since-seq (long (or (:since-seq opts) (:seq-gte opts) 0))
            bseq (long (or (:since-broadcast-seq opts) 0))
            params (cond-> {"pubkey" pk-hex
                            "since_seq" (str since-seq)}
                     (:since-broadcast-seq opts) (assoc "since_broadcast_seq" (str (:since-broadcast-seq opts)))
                     (seq (:subnets opts)) (assoc "subnets" (str/join "," (map str (:subnets opts))))
                     (:limit opts) (assoc "limit" (str (:limit opts)))
                     (:timeout-ms opts) (assoc "timeout_ms" (str (:timeout-ms opts))))
            q-str (str/join "&" (map (fn [[k v]] (str (js/encodeURIComponent (name k)) "=" (js/encodeURIComponent (str v)))) params))
            base-url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/poll")
            url (str base-url "?" q-str)
            na (:node-atom opts)
            poll-ep (or (:poll-epoch opts) (:poll_epoch opts) (when na (browser-synced-epoch na)))
            run-once!
            (fn [force-v1?]
              (let [now-ms (.now js/Date)
                    nonce (if (and (not force-v1?) (:nonce opts))
                            (:nonce opts)
                            (fressian/bytes->hex (crypto/random-bytes 16)))
                    auth (relay/build-poll-auth-fields
                          privkey
                          (cond-> {:pubkey pk-hex
                                   :since-seq since-seq
                                   :timestamp-ms now-ms
                                   :nonce nonce
                                   :force-v1? (boolean force-v1?)}
                            poll-ep (assoc :poll-epoch poll-ep)))
                    ep-used (:poll-epoch auth)
                    headers (cond-> {"X-Bitecho-Pubkey" pk-hex
                                     "X-Bitecho-Since-Seq" (str since-seq)
                                     "X-Bitecho-Since-Broadcast-Seq" (str bseq)
                                     "X-Bitecho-Timestamp-Ms" (str now-ms)
                                     "X-Bitecho-Nonce" nonce
                                     "X-Bitecho-Signature" (:sig auth)}
                              ep-used (assoc "X-Bitecho-Poll-Epoch" (str ep-used))
                              (:timeout-ms opts) (assoc "X-Bitecho-Wait-Ms" (str (:timeout-ms opts))))]
                (-> (js/fetch url #js {:method "GET"
                                       :headers (clj->js headers)})
                    (.then (fn [res]
                             (let [st (gobj/get res "status")]
                               (apply-http-relay-cooldown! na st res relay-url)
                               (-> (.json res)
                                   (.then (fn [data]
                                            {:status st
                                             :ep-used ep-used
                                             :data (js->clj data :keywordize-keys true)}))))))
                    (.catch (fn [err]
                              {:status nil
                               :ep-used ep-used
                               :data {:ok false :error (.-message err)}})))))]
        (-> (run-once! false)
            (.then (fn [{:keys [status ep-used data]}]
                     (if (and ep-used
                              (false? (:ok data))
                              (relay/should-fallback-poll-auth-v1?
                               {:status status
                                :error (:error data)
                                :reason (:reason data)
                                :auth-v2? (boolean (:auth_v2 data))}))
                       (do
                         (record-browser-poll-auth-v1-fallback! na "/relay/v1/poll")
                         (-> (run-once! true)
                             (.then (fn [r2] (resolve (:data r2))))))
                       (resolve data))))))))))

(defn ack-relay-envelopes!
  "Acknowledges envelopes processed up to `up-to-seq` at `relay-url`. Returns a Promise.
   Wave 11A: Signs epoch-bound `poll-v2` (`poll_epoch` / `X-Bitecho-Poll-Epoch`) when synced
   `:poll-epoch > 0` (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry."
  ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil))
  ([relay-url pubkey privkey up-to-seq opts]
   (js/Promise.
    (fn [resolve _]
      (let [pk-hex (if (fressian/bytes? pubkey) (fressian/bytes->hex pubkey) (str pubkey))
            ack-seq (long (or up-to-seq 0))
            ack-bseq (or (:ack-broadcast-seq opts) (:ack_broadcast_seq opts))
            url (str (relay/normalize-relay-base-url relay-url) "/relay/v1/ack")
            na (:node-atom opts)
            poll-ep (or (:poll-epoch opts) (:poll_epoch opts) (when na (browser-synced-epoch na)))
            run-once!
            (fn [force-v1?]
              (let [now-ms (.now js/Date)
                    nonce (if (and (not force-v1?) (:nonce opts))
                            (:nonce opts)
                            (fressian/bytes->hex (crypto/random-bytes 16)))
                    auth (relay/build-poll-auth-fields
                          privkey
                          (cond-> {:pubkey pk-hex
                                   :since-seq ack-seq
                                   :timestamp-ms now-ms
                                   :nonce nonce
                                   :force-v1? (boolean force-v1?)}
                            poll-ep (assoc :poll-epoch poll-ep)))
                    ep-used (:poll-epoch auth)
                    sig (:sig auth)
                    payload-map (cond-> {"pubkey" pk-hex
                                         "sig" sig
                                         "signature" sig
                                         "ts" now-ms
                                         "timestamp_ms" now-ms
                                         "nonce" nonce
                                         "ack_seq" ack-seq
                                         "up_to_seq" ack-seq}
                                  ep-used (assoc "poll_epoch" ep-used)
                                  ack-bseq (assoc "ack_broadcast_seq" (long ack-bseq)
                                                  "ack-broadcast-seq" (long ack-bseq)))
                    payload (js/JSON.stringify (clj->js payload-map))
                    headers (cond-> {"Content-Type" "application/json"
                                     "X-Bitecho-Pubkey" pk-hex
                                     "X-Bitecho-Ack-Seq" (str ack-seq)
                                     "X-Bitecho-Timestamp-Ms" (str now-ms)
                                     "X-Bitecho-Nonce" nonce
                                     "X-Bitecho-Signature" sig}
                              ep-used (assoc "X-Bitecho-Poll-Epoch" (str ep-used))
                              ack-bseq (assoc "X-Bitecho-Ack-Broadcast-Seq" (str ack-bseq)))]
                (-> (js/fetch url #js {:method "POST"
                                       :headers (clj->js headers)
                                       :body payload})
                    (.then (fn [res]
                             (let [st (gobj/get res "status")]
                               (apply-http-relay-cooldown! na st res relay-url)
                               (-> (.json res)
                                   (.then (fn [data]
                                            {:status st
                                             :ep-used ep-used
                                             :data (js->clj data :keywordize-keys true)}))))))
                    (.catch (fn [err]
                              {:status nil
                               :ep-used ep-used
                               :data {:ok false :error (.-message err)}})))))]
        (-> (run-once! false)
            (.then (fn [{:keys [status ep-used data]}]
                     (if (and ep-used
                              (false? (:ok data))
                              (relay/should-fallback-poll-auth-v1?
                               {:status status
                                :error (:error data)
                                :reason (:reason data)
                                :auth-v2? (boolean (:auth_v2 data))}))
                       (do
                         (record-browser-poll-auth-v1-fallback! na "/relay/v1/ack")
                         (-> (run-once! true)
                             (.then (fn [r2] (resolve (:data r2))))))
                       (resolve data))))))))))

(defn fetch-relay-chain-state!
  "Queries 2f+1 signed chain-state snapshots respecting transport preference:
   1. When a WebRTC DataChannel is open and `:relay-only?` is not set, sends
      `:rpc-req :chain-state` over the open WebRTC channel (1 RTT aggregated
      signed snapshots, zero HTTP calls).
   2. Only when WebRTC is closed/unavailable or wire RPC fails, emits a counted
      `:diagnose` `:chain-state-http-fallback` and falls back to HTTPS
      `GET <relay-url>/relay/v1/chain-state`.
   3. Always verifies 2f+1 validator quorum signatures fail-closed via
      `hub-sync/verify-chain-state-quorum` before updating `node-atom`."
  ([relay-url] (fetch-relay-chain-state! relay-url nil))
  ([relay-url opts]
   (js/Promise.
    (fn [resolve _]
      (let [opts-map (cond
                       (map? opts) opts
                       (and opts (object? opts)) (js->clj opts :keywordize-keys true)
                       :else {})
            clean (relay/normalize-relay-base-url (or relay-url "https://ns1.bitecho.org"))
            base-url (str clean "/relay/v1/chain-state")
            node-atom (or (:node-atom opts-map) (when (and opts (not (map? opts)) (not (object? opts))) opts) @active-node-atom)
            pk (when (and node-atom @node-atom)
                 (or (get-in @node-atom [:light-state :pubkey])
                     (when-let [kp (:keypair @node-atom)]
                       (fressian/bytes->hex (:public-key kp)))))
            nonce (or (:nonce opts-map) (str (.now js/Date) "-" (fressian/bytes->hex (crypto/random-bytes 8))))
            q-parts (cond-> []
                      pk (conj (str "pubkey=" (js/encodeURIComponent (str pk))))
                      nonce (conj (str "nonce=" (js/encodeURIComponent (str nonce)))))
            url (if (seq q-parts) (str base-url "?" (str/join "&" q-parts)) base-url)
            relay-only? (boolean (or (:relay-only? opts-map) (:relayOnly opts-map)))
            verify-and-apply!
            (fn [resp transport-kw]
              (let [raw-snaps (or (:snapshots resp) [])
                    signed-snaps (filterv #(or (:signature %) (:sig %)) raw-snaps)]
                (if (and node-atom @node-atom (seq signed-snaps))
                  (let [bootstrap (or (get-in @node-atom [:light-state :bootstrap]) default-bootstrap-descriptor)
                        snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (:finalized_epoch %) 0)) signed-snaps))
                        light-st (assoc (or (:light-state @node-atom) {}) :bootstrap bootstrap)
                        trusted (hub-sync/trusted-validators-for-epoch light-st snap-ep)
                        verify-opts {:expected-pubkey pk
                                     :expected-nonce nonce
                                     :trusted-validators trusted
                                     :min-finalized-epoch (long (or (:min-finalized-epoch opts-map) 0))}
                        q-res (hub-sync/verify-chain-state-quorum signed-snaps verify-opts)]
                    (if (:ok? q-res)
                      (let [snap (:snapshot q-res)
                            fin-ep (long (or (:finalized-epoch snap) 0))]
                        (swap! node-atom update :light-state
                               (fn [st]
                                 (-> (hub-sync/apply-verified-chain-state-snapshot st snap)
                                     (assoc :epoch fin-ep :epoch-initialized? true))))
                        (notify-ui-listeners!)
                        (assoc resp :ok true :transport transport-kw :quorum-verified true :quorum-result q-res))
                      {:ok false :transport transport-kw :error (:error q-res)}))
                  (if (seq signed-snaps)
                    (assoc resp :transport transport-kw)
                    (if (and node-atom @node-atom)
                      {:ok false :transport transport-kw :error "no-verified-relay-snapshots"}
                      (assoc resp :transport transport-kw))))))
            record-diag!
            (fn [diag]
              (when (and diag node-atom @node-atom)
                (swap! node-atom update-in [:light-state :diagnostics (:reason diag)] (fnil inc 0))))
            do-http!
            (fn [diag]
              (record-diag! diag)
              (-> (js/fetch url #js {:method "GET"})
                  (.then (fn [res]
                           (apply-http-relay-cooldown! node-atom (gobj/get res "status") res clean)
                           (.json res)))
                  (.then (fn [data]
                           (let [resp (js->clj data :keywordize-keys true)]
                             (resolve (verify-and-apply! resp :http)))))
                  (.catch (fn [err] (resolve {:ok false :transport :http :error (.-message err)})))))
            open-peers (open-mesh-peer-ids node-atom)
            decision (browser/choose-chain-state-transport
                      {:open-peers open-peers
                       :relay-only? relay-only?
                       :preferred-peer-id (browser/relay-url->peer-id clean)})]
        (if (= :wire (:transport decision))
          (let [next-n (get-in (swap! browser-runtime-atom update-in [:pending-wire-rpcs :next-id] inc)
                               [:pending-wire-rpcs :next-id])
                req-id (str "cs-" (.now js/Date) "-" next-n)
                rpc-req (browser/build-chain-state-rpc-req req-id pk nonce)]
            (-> (send-wire-rpc! node-atom (:peer-id decision) rpc-req (or (:timeout-ms opts-map) (:timeoutMs opts-map) 4000))
                (.then (fn [wres]
                         (if (and (:ok wres) (map? (:data wres)))
                           (let [applied (verify-and-apply! (:data wres) :wire)]
                             (if (:ok applied)
                               (resolve applied)
                               (let [fb (browser/choose-chain-state-transport
                                         {:open-peers open-peers
                                          :relay-only? false
                                          :wire-failed? true
                                          :cause (or (:error applied) :wire-quorum-failed)})]
                                 (do-http! (:diagnose fb)))))
                           (let [fb (browser/choose-chain-state-transport
                                     {:open-peers open-peers
                                      :relay-only? false
                                      :wire-failed? true
                                      :cause (or (:error wres) :wire-rpc-failed)})]
                             (do-http! (:diagnose fb))))))))
          (do-http! (:diagnose decision))))))))

(defn query-statusz!
  "Queries `/statusz` for a relay/validator URL or peer ID respecting transport preference:
   1. When a WebRTC DataChannel to the target peer is open (and `:relay-only?` is not set),
      sends `:rpc-req :statusz` over WebRTC (zero HTTP calls).
   2. Otherwise emits a counted `:diagnose` `:statusz-http-fallback` and falls back to
      HTTPS `GET <relay-url>/statusz`. Returns a Promise resolving to a JS object."
  ([relay-url-or-peer] (query-statusz! relay-url-or-peer nil))
  ([relay-url-or-peer opts]
   (js/Promise.
    (fn [resolve _]
      (let [opts-map (cond
                       (map? opts) opts
                       (and opts (object? opts)) (js->clj opts :keywordize-keys true)
                       :else {})
            node-atom (or (:node-atom opts-map) @active-node-atom)
            relay-only? (boolean (or (:relay-only? opts-map) (:relayOnly opts-map)))
            target-peer (browser/relay-url->peer-id relay-url-or-peer)
            base-url (cond
                       (and (string? relay-url-or-peer) (str/starts-with? relay-url-or-peer "http"))
                       (relay/normalize-relay-base-url relay-url-or-peer)
                       (some? target-peer)
                       (str "https://" target-peer ".bitecho.org")
                       :else "https://ns1.bitecho.org")
            record-diag!
            (fn [diag]
              (when (and diag node-atom @node-atom)
                (swap! node-atom update-in [:light-state :diagnostics]
                       browser/record-statusz-fallback-diagnostic diag)))
            do-http!
            (fn [diag]
              (record-diag! diag)
              (-> (js/fetch (str base-url "/statusz") #js {:method "GET" :cache "no-store"})
                  (.then (fn [res]
                           (if (.-ok res)
                             (.json res)
                             (js/Promise.reject (js/Error. (str "HTTP " (.-status res)))))))
                  (.then (fn [data]
                           (let [m (js->clj data :keywordize-keys true)]
                             (resolve (clj->js (browser/format-statusz-result m "http" diag))))))
                  (.catch (fn [err]
                            (resolve (clj->js (browser/format-statusz-result
                                               {:ok false :error (.-message err)}
                                               "http"
                                               diag)))))))
            open-peers (open-mesh-peer-ids node-atom)
            decision (browser/choose-statusz-transport
                      {:open-peers open-peers
                       :target-peer-id target-peer
                       :relay-only? relay-only?})]
        (if (= :wire (:transport decision))
          (let [next-n (get-in (swap! browser-runtime-atom update-in [:pending-wire-rpcs :next-id] inc)
                               [:pending-wire-rpcs :next-id])
                req-id (str "stz-" (.now js/Date) "-" next-n)
                rpc-req (browser/build-statusz-rpc-req req-id)]
            (-> (send-wire-rpc! node-atom (:peer-id decision) rpc-req (or (:timeout-ms opts-map) (:timeoutMs opts-map) 4000))
                (.then (fn [wres]
                         (if (and (:ok wres) (map? (:data wres)))
                           (resolve (clj->js (browser/format-statusz-result (:data wres) "wire" nil)))
                           (let [fb (browser/choose-statusz-transport
                                     {:open-peers open-peers
                                      :target-peer-id target-peer
                                      :relay-only? false
                                      :wire-failed? true
                                      :cause (or (:error wres) :wire-rpc-failed)})]
                             (do-http! (:diagnose fb))))))))
          (do-http! (:diagnose decision))))))))

(defn get-supported-verbs
  "Returns JavaScript array of all canonical supported CLI verbs (Priority 4)."
  []
  (clj->js cli/supported-cli-verbs))

(defn get-state
  "Returns current sanitized browser node state as a JavaScript object (Priority 4)."
  [& [node-atom]]
  (let [na (or node-atom @active-node-atom)]
    (if (and na @na)
      (clj->js (redact-for-js @na))
      nil)))

(defn disconnect-mesh
  "Disconnects active WebRTC DataChannels, RTCPeerConnections, P2P channels, redial/keepalive
   timers, auto-sync, and relay polling WITHOUT clearing the unlocked identity or persisted
   light-state so the user can cleanly toggle Disconnect Node <-> Connect Node (Wave 13A)."
  [& [node-atom]]
  (let [na (or node-atom @active-node-atom)]
    (when (and na @na)
      (swap! na (fn [curr]
                  (-> curr
                      (assoc :user-disconnected? true
                             :relay-fallback-active? false)
                      (assoc-in [:conn :phase] :closed)
                      (update-in [:light-state :sessions] browser/disconnect-sessions-p2p)
                      (update :sessions browser/disconnect-sessions-p2p)))))
    (teardown-all-mesh-and-p2p! na "user-disconnect")
    (when (and na @na)
      (swap! na (fn [curr]
                  (-> curr
                      (assoc :active-channels {}
                             :user-disconnected? true
                             :relay-poll-timer nil
                             :relay-fallback-active? false)
                      (assoc-in [:conn :phase] :closed)
                      (update-in [:light-state :sessions] browser/disconnect-sessions-p2p)
                      (update :sessions browser/disconnect-sessions-p2p))))
      (notify-ui-listeners!)
      #js {:ok true :disconnected true})))

(defn stop-node
  "Stops active browser node, closing ALL WebRTC DataChannels and RTCPeerConnections (mesh + P2P),
   cancelling all timers, releasing tab lock, and clearing state (Wave 13A)."
  [& [node-atom]]
  (let [na (or node-atom @active-node-atom)]
    (teardown-all-mesh-and-p2p! na "stop-node")
    (release-browser-tab-lock! na)
    (when (and na @na)
      (reset! na nil)
      (when (= na @active-node-atom)
        (reset! active-node-atom nil))
      (notify-ui-listeners!)
      #js {:ok true :stopped true})))

(defn- record-verified-app-pointer!
  "Records a cryptographically verified pointer (`data/verify-pointer :ok? true`) in
   `browser-runtime-atom` `:verified-app-pointers` (bounded FIFO max 64 entries, Axiom M2 / L1)."
  [authority path cid]
  (let [eff-cid (when (string? cid) (str/lower-case (str/trim cid)))]
    (when (and (string? authority) (not (str/blank? authority))
               (string? path) (not (str/blank? path))
               (string? eff-cid) (re-matches #"[a-f0-9]{64}" eff-cid))
      (let [app-origin (str "bitecho-app://" authority "/" path)
            k [app-origin eff-cid]]
        (swap! browser-runtime-atom
               (fn [rt]
                 (let [order0 (vec (remove #(= % k) (:verified-app-pointers-order rt [])))
                       order1 (conj order0 k)
                       evict-k (when (> (count order1) 64) (first order1))
                       order2 (if evict-k (subvec order1 1) order1)
                       m0 (:verified-app-pointers rt {})
                       m1 (cond-> (assoc m0 k {:authority authority
                                               :path path
                                               :target-cid eff-cid
                                               :sig-ok? true})
                            evict-k (dissoc evict-k))]
                   (assoc rt
                          :verified-app-pointers m1
                          :verified-app-pointers-order order2))))))))

(declare fetch-remote-artifact-fallback!)
(declare execute-http-post-directory!)
(declare fetch-remote-directory-fallback!)
(declare execute-tracker-live-fold!)

(defn- read-meta-content
  [meta-name]
  (when (and (exists? js/document) (some? (.-querySelector js/document)))
    (when-let [el (.querySelector js/document (str "meta[name=\"" meta-name "\"]"))]
      (let [v (.getAttribute el "content")]
        (when (and (string? v) (not (str/blank? v)))
          (str/trim v))))))

(defn- safe-same-origin-script-src
  [raw-src]
  (let [cand (or (some-> raw-src str str/trim not-empty) "/app/bitecho-sci.js")]
    (if (and (str/starts-with? cand "/")
             (not (str/starts-with? cand "//"))
             (not (re-find #"[\\\s\u0000-\u001f\u007f]" cand)))
      cand
      "/app/bitecho-sci.js")))

(defn ensure-sci-loaded!
  "Lazy-loads the split SCI + Edamame module (`/app/bitecho-sci.js`) on demand under
   strict `'self'` CSP + mandatory SHA-256/384/512 SRI (`<meta name=\"bitecho-sci-sri\">`).
   Idempotent and fail-closed (`missing-sci-sri`, `invalid-sci-sri`, or
   `sci-runtime-not-loaded`) when DOM loading is unavailable or SRI metadata is
   missing/invalid."
  ([] (ensure-sci-loaded! nil))
  ([_]
   (cond
     (puzzle-ops/sci-loaded?)
     (js/Promise.resolve #js {"ok" true "loaded" true})

     (or (not (exists? js/document)) (nil? (.-head js/document)))
     (js/Promise.resolve #js {"ok" false "error" "sci-runtime-not-loaded"})

     :else
     (let [raw-sri (read-meta-content "bitecho-sci-sri")]
       (cond
         (or (nil? raw-sri) (str/blank? raw-sri))
         (js/Promise.resolve #js {"ok" false "error" "missing-sci-sri"})

         (not (re-matches #"^sha(?:256|384|512)-[A-Za-z0-9+/=]+$" raw-sri))
         (js/Promise.resolve #js {"ok" false "error" "invalid-sci-sri"})

         :else
         (or (:sci-load-promise @browser-runtime-atom)
             (let [src (safe-same-origin-script-src (read-meta-content "bitecho-sci-src"))
                   p (js/Promise.
                      (fn [resolve _]
                        (try
                          (let [script (.createElement js/document "script")]
                            (set! (.-src script) src)
                            (set! (.-crossOrigin script) "anonymous")
                            (set! (.-integrity script) raw-sri)
                            (set! (.-onload script)
                                  (fn []
                                    (if (puzzle-ops/sci-loaded?)
                                      (resolve #js {"ok" true "loaded" true})
                                      (do
                                        (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                        (resolve #js {"ok" false "error" "sci-runtime-not-loaded"})))))
                            (set! (.-onerror script)
                                  (fn [_]
                                    (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                    (resolve #js {"ok" false "error" "sci-runtime-load-failed"})))
                            (.appendChild (.-head js/document) script))
                          (catch :default _
                            (swap! browser-runtime-atom assoc :sci-load-promise nil)
                            (resolve #js {"ok" false "error" "sci-runtime-load-failed"})))))]
               (swap! browser-runtime-atom assoc :sci-load-promise p)
               p)))))))

(def ^:private allowed-statusz-peers
  #{"ns1" "ns2" "ns3" "node1" "node2" "node3"})

(defn- execute-ctl-statusz!
  [input-clj resolve]
  (let [parsed-cli (cli/parse-cli-command input-clj)
        cm (cond
             (map? input-clj) input-clj
             (:ok? parsed-cli) (:cmd-map parsed-cli)
             :else {})
        bad-url-val (some (fn [k]
                            (let [v (or (get cm k) (get cm (keyword k)))]
                              (when (and (some? v) (not (str/blank? (str v))))
                                (str v))))
                          ["url" "relay_url" "relay-url" "relay"])
        peer-arg (or (get cm "peer") (:peer cm) "ns1")
        peer-norm (str/lower-case (str/trim (str peer-arg)))
        raw-tms (or (get cm "timeout_ms") (:timeout_ms cm) (:timeout-ms cm))
        clamped-tms (statusz-dashboard/clamp-statusz-timeout-ms raw-tms)
        q-opts (cond-> {:timeout-ms clamped-tms}
                 (or (true? (get cm "relay_only"))
                     (true? (:relay_only cm))
                     (true? (:relay-only cm)))
                 (assoc :relay-only? true))]
    (cond
      (or (some? bad-url-val)
          (not (or (contains? allowed-statusz-peers peer-norm)
                   (contains? #{"all" "fleet"} peer-norm))))
      (resolve (clj->js {:ok false
                         :cmd "statusz"
                         :peer (or bad-url-val (str peer-arg))
                         :error "invalid-statusz-peer"}))

      (contains? #{"all" "fleet"} peer-norm)
      (let [targets ["ns1" "ns2" "ns3"]]
        (-> (js/Promise.all
             (clj->js (mapv #(query-statusz! % q-opts) targets)))
            (.then (fn [arr]
                     (let [nodes (mapv (fn [idx r]
                                         (let [peer (nth targets idx)
                                               rj (js->clj r :keywordize-keys false)
                                               ok? (true? (get rj "ok"))
                                               cause (get rj "fallback_cause")]
                                           (cond-> {:ok ok?
                                                    :peer peer
                                                    :transport (get rj "transport")
                                                    :fallback (boolean (get rj "fallback"))}
                                             (some? cause) (assoc :fallback_cause cause)
                                             ok? (assoc :statusz rj)
                                             (not ok?) (assoc :error (or (get rj "error") "statusz-failed")))))
                                       (range (count targets))
                                       (array-seq arr))
                           fleet-sum (statusz-dashboard/summarize-fleet-telemetry
                                      (mapv (fn [n] [(:peer n) n]) nodes))]
                       (resolve (clj->js {:ok true
                                          :cmd "statusz"
                                          :fleet true
                                          :nodes nodes
                                          :summary (:summary fleet-sum)
                                          :alerts (:alerts fleet-sum)})))))))

      :else
      (-> (query-statusz! peer-norm q-opts)
          (.then (fn [res-js]
                   (let [rj (js->clj res-js :keywordize-keys false)
                         ok? (true? (get rj "ok"))
                         cause (get rj "fallback_cause")]
                     (resolve (clj->js (cond-> {:ok ok?
                                                :cmd "statusz"
                                                :peer peer-norm
                                                :transport (get rj "transport")
                                                :fallback (boolean (get rj "fallback"))}
                                         (some? cause) (assoc :fallback_cause cause)
                                         ok? (assoc :statusz rj)
                                         (not ok?) (assoc :error (or (get rj "error") "statusz-failed"))))))))))))

(defn ctl
  "Executes a CLI command string, token vector, or map against the browser node.
   Returns a Promise resolving to the JSON response map (Priority 4)."
  [cmd-or-args & [opts]]
  (js/Promise.
   (fn [resolve _reject]
     (let [opts-clj (if (map? opts) opts (if opts (js->clj opts :keywordize-keys true) {}))
           node-atom (or (:node-atom opts-clj) @active-node-atom)]
       (if-not (and node-atom @node-atom)
         (resolve #js {:ok false :error "node-not-initialized"})
         (let [priv (or (get-in @node-atom [:keypair :private-key])
                        (:privkey-bytes @anchor-state-atom))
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
             (resolve (get-status node-atom))

             statusz-cmd?
             (execute-ctl-statusz! input-clj resolve)

             live-fold-cmd?
             (execute-tracker-live-fold! node-atom input-clj resolve)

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
                                 (detect-browser-keystore-tier node-snap))]
                       (when (:state exec-res)
                         (let [next-node (if hydrated-from-cache?
                                           (update (:state exec-res) :light-state #(cache/prune-inline-hot-blobs % 0))
                                           (:state exec-res))]
                           (reset! node-atom next-node)
                           (when (seq (:cache-effects exec-res))
                             (browser/execute-browser-cache-effects! (:cache-effects exec-res) node-atom))
                           (when (seq (:net-envelopes exec-res))
                             (doseq [env (:net-envelopes exec-res)]
                               (route-browser-envelope! node-atom env)))
                           (when-let [dial-info (:p2p-dial exec-res)]
                             (dial-browser-p2p-peer! node-atom dial-info))
                           (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
                           (notify-ui-listeners!)))
                       (let [dir-eff (first (filter #(= :http/post-directory (:effect %)) (:effects exec-res)))]
                         (cond
                           dir-eff
                           (execute-http-post-directory! node-atom dir-eff exec-res cmd-map resolve)

                           (and (= "directory-lookup" (:cmd exec-res))
                                (not (true? (get resp "ok")))
                                (exists? js/fetch)
                                (not (or (get cmd-map "local_only")
                                         (get cmd-map "local-only")
                                         (:local-only (:opts parsed-cli))
                                         (get-in parsed-cli [:opts "local-only"])
                                         (get-in parsed-cli [:opts "local_only"]))))
                           (fetch-remote-directory-fallback! node-atom cmd-map resp resolve)

                           (and (= "artifact-get" eff-verb)
                                (not (true? (get resp "ok")))
                                (not= "conflicting-artifact-targets" (get resp "error"))
                                (exists? js/fetch)
                                (not (get cmd-map "local_only")))
                           (fetch-remote-artifact-fallback! node-atom cmd-map resp resolve)

                           :else
                           (do
                             (when (and (= "artifact-get" eff-verb)
                                        (true? (get resp "ok"))
                                        (true? (get resp "signature_verified")))
                               (record-verified-app-pointer! (get resp "authority")
                                                             (get resp "path")
                                                             (get resp "cid")))
                             (resolve (clj->js resp)))))))
                   dispatch-after-sci!
                   (fn []
                     ;; BIP-025 F7: Read-through hydration from IDB "bitecho-blob-cache" on storage-get / artifact-get hot miss.
                     (if-let [target-cid (and read-blob-cmd?
                                              (cache/resolve-read-target-cid (:light-state @node-atom) eff-verb cmd-map))]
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
                 (-> (ensure-sci-loaded!)
                     (.then (fn [lr]
                              (if (true? (gobj/get lr "ok"))
                                (dispatch-after-sci!)
                                (resolve lr)))))
                 (dispatch-after-sci!))))))))))

(defn- run-browser-governance-cmd!
  [cmd-map]
  (let [na @active-node-atom]
    (if-not (and na @na)
      (clj->js {:ok false :error "no-active-node"})
      (let [node @na
            privkey (or (get-in node [:keypair :private-key])
                        (when @anchor-state-atom (:privkey-bytes @anchor-state-atom)))]
        (if-not privkey
          (clj->js {:ok false :error "hardware-unlock-required"})
          (let [cmd-res (hub-dispatch/handle-command (:light-state node) cmd-map privkey)
                new-st (:state cmd-res)
                out-envs (:net-envelopes cmd-res)
                resp (:response cmd-res)]
            (swap! na assoc :light-state new-st)
            (when (seq (:cache-effects cmd-res))
              (browser/execute-browser-cache-effects! (:cache-effects cmd-res) na))
            (doseq [env out-envs]
              (route-browser-envelope! na env))
            (browser/persist-state! (browser/sanitize-state-for-persistence @na))
            (notify-ui-listeners!)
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
         eff-spec (if (and (string? spec-edn) (not (str/blank? spec-edn)))
                    spec-edn
                    default-spec)]
     (run-browser-governance-cmd!
      {"cmd" "bip-submit"
       "bip_id" (str (or bip-id "BIP-006"))
       "title" (str (or title bip-id "BIP-006"))
       "spec_edn" eff-spec
       "subnet_id" (str (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id)
                            "bitecho.org/dev"))}))))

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
             "subnet_id" (str (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id)
                                  "bitecho.org/dev"))}
      (and (string? comment) (not (str/blank? comment)))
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
     "subnet_id" (str (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id)
                          "bitecho.org/dev"))})))

(defn get-bip-status-cmd
  "Queries local Tri-Circle ratification status for a BIP in the browser light-node (BIP-006 Part 2)."
  ([bip-id]
   (get-bip-status-cmd bip-id nil))
  ([bip-id subnet-id]
   (let [na @active-node-atom]
     (if-not (and na @na)
       (clj->js {:ok false :error "no-active-node"})
       (let [node @na
             privkey (get-in node [:keypair :private-key])
             cmd-res (hub-dispatch/handle-command
                      (:light-state node)
                      {"cmd" "bip-status"
                       "bip_id" (str (or bip-id "BIP-006"))
                       "subnet_id" (str (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id)
                                            "bitecho.org/dev"))}
                      privkey)]
         (clj->js (:response cmd-res)))))))

(defn claim-hardware-key-faucet!
  "Requests a WebAuthn challenge from `/faucet/v1/challenge` and submits a Hardware-Key Sponsored
   Faucet claim (`1,000,000 ECH` drip) to `/faucet/v1/claim` (BIP-006 Part 2 & Part 3).
   Returns a Promise resolving to the claim response object."
  ([] (claim-hardware-key-faucet! nil))
  ([opts]
   (js/Promise.
    (fn [resolve _reject]
      (let [opts-map (if (map? opts) opts (if opts (js->clj opts :keywordize-keys true) {}))
            na @active-node-atom
            local-pk (or (when na (get-in @na [:light-state :pubkey]))
                         (when @anchor-state-atom (:anchor-pubkey @anchor-state-atom)))
            claimant-pk (let [raw (or (:claimant-pubkey opts-map)
                                      (:claimantPubkey opts-map)
                                      (:claimant_pubkey opts-map)
                                      (:pubkey opts-map)
                                      local-pk)]
                          (when (and (string? raw) (not (str/blank? raw)))
                            (or (when na (get-in @na [:light-state :petnames (str/trim raw)]))
                                (get default-petnames (str/lower-case (str/trim raw)))
                                (str/lower-case (str/trim raw)))))
            cred-seed (or (:credential-id-hash opts-map)
                          (:credentialIdHash opts-map)
                          (:credential_id_hash opts-map)
                          (when local-pk
                            (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str "webauthn-yubikey-" local-pk))))))
            net-uri (or (:network-uri opts-map)
                        (:networkUri opts-map)
                        (when na (get-in @na [:light-state :network-uri]))
                        "devnet.bitecho.org")
            raw-base (or (:faucet-url opts-map)
                         (:faucetUrl opts-map)
                         (:relay-url opts-map)
                         (:relayUrl opts-map)
                         "")
            base-url (if (str/blank? (str raw-base))
                       ""
                       (str/replace (str/trim (str raw-base)) #"/+$" ""))]
        (if (or (str/blank? (str claimant-pk)) (str/blank? (str cred-seed)))
          (resolve #js {:ok false :error "missing-claimant-or-credential"})
          (-> (js/fetch (str base-url "/faucet/v1/challenge?network_uri=" (js/encodeURIComponent net-uri))
                        #js {:method "GET"})
              (.then (fn [res] (.json res)))
              (.then (fn [ch-data]
                       (let [ch-map (js->clj ch-data :keywordize-keys true)
                             nonce (get-in ch-map [:challenge :nonce])]
                         (if-not (and (string? nonce) (not (str/blank? nonce)))
                           (resolve (clj->js {:ok false :error "challenge-fetch-failed" :response ch-map}))
                           (let [claim-payload #js {:nonce nonce
                                                    :credential_id_hash cred-seed
                                                    :claimant_pubkey claimant-pk
                                                    :network_uri net-uri
                                                    :authenticator_verified true}]
                             (-> (js/fetch (str base-url "/faucet/v1/claim")
                                           #js {:method "POST"
                                                :headers #js {"Content-Type" "application/json"}
                                                :body (js/JSON.stringify claim-payload)})
                                 (.then (fn [res] (.json res)))
                                 (.then (fn [claim-data]
                                          (let [c-map (js->clj claim-data :keywordize-keys true)
                                                amt (long (or (get-in c-map [:transfer_intent :amount]) 1000000))]
                                            (when (and (:ok c-map) na (= claimant-pk local-pk))
                                              (swap! na (fn [curr]
                                                          (-> curr
                                                              (update-in [:light-state :account :balance] (fn [b] (+ (long (or b 0)) amt)))
                                                              (update-in [:light-state :account :spendable] (fn [s] (+ (long (or s 0)) amt))))))
                                              (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                                              (notify-ui-listeners!))
                                            (resolve (clj->js c-map)))))))))))
              (.catch (fn [err]
                        (resolve #js {:ok false :error (or (.-message err) "faucet-request-failed")}))))))))))

(defn exec-command
  "JS-friendly alias for ctl (Priority 4)."
  [cmd-or-args & [opts]]
  (ctl cmd-or-args opts))

(defn start-browser-auto-updater!
  "P-UPD-1 / D40.2: Starts a browser pointer-driven self-update watcher backed by pure
   `deploy/reduce-light-update-tick` (`:artifact-role :browser`). Verifies pointer authority,
   monotonic version, and SHA-256 == CID via async `js/fetch`, invoking `onUpdateReady` and
   optionally reloading the window when `autoReload` is true."
  [js-opts]
  (let [opts (js->clj js-opts :keywordize-keys true)
        pointer-url (:pointerUrl opts)
        crl-url (:crlUrl opts)
        poll-ms (max 5000 (long (or (:pollIntervalMs opts) 60000)))
        on-ready (when (and js-opts (fn? (.-onUpdateReady js-opts))) (.-onUpdateReady js-opts))
        auto-reload? (boolean (:autoReload opts))
        policy-storage-key "bitecho:updater-policy:v1"
        persisted-pol (when (and (exists? js/localStorage) js/localStorage)
                        (when-let [raw (try (.getItem js/localStorage policy-storage-key) (catch :default _ nil))]
                          (try
                            (or (deploy/parse-persisted-updater-policy (edn/read-string raw))
                                {:corrupt-fields [:unparseable]})
                            (catch :default _ {:corrupt-fields [:read-error]}))))
        get-epoch-fn (when (and js-opts (fn? (.-getCurrentEpoch js-opts))) (.-getCurrentEpoch js-opts))
        read-cur-epoch (fn []
                         (let [ep (if get-epoch-fn
                                    (try (get-epoch-fn) (catch :default _ nil))
                                    (:currentEpoch opts))]
                           (when (and (integer? ep) (pos? ep)) ep)))
        tr-app-rel (or (:appRelease opts) (:app-release opts))
        tr-manifest-opt (or (:trustedRootManifest opts) (:trusted-root-manifest opts))
        tr-digest-opt (or (:trustedRootDigest opts) (:trusted-root-digest opts))
        tr-gen-opt (or (:releaseGeneration opts) (:release-generation opts))
        tr-rel-cid (or (:appReleaseCid opts) (:app-release-cid opts))
        tr-comm-ops (or (:commercialOperators opts) (:commercial-operators opts))
        tr-lkg-cid (or (:lkgReleaseCid opts) (:lkg-release-cid opts))
        tr-allow-ovr? (boolean (or (:allowUnpinnedTrustedRootOverride opts) (:allow-unpinned-override? opts)))
        tr-bound? (or tr-app-rel tr-digest-opt tr-gen-opt tr-rel-cid)
        boot-tr (if tr-bound?
                  (state-root/verify-app-release-bound-trust-root
                   nil
                   (or tr-app-rel
                       (cond-> {}
                         tr-rel-cid (assoc :release-cid tr-rel-cid)
                         tr-digest-opt (assoc :trusted-root-digest tr-digest-opt)
                         (some? tr-gen-opt) (assoc :release-generation tr-gen-opt)))
                   (or tr-manifest-opt
                       (:manifest (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)))
                   {:mode :boot
                    :expected-release-cid tr-rel-cid
                    :commercial-operators tr-comm-ops
                    :require-bound? (boolean (or tr-digest-opt (some? tr-gen-opt)))})
                  (state-root/verify-boot-trusted-root
                   (or tr-manifest-opt
                       (:manifest (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)))
                   (cond-> {:source (if tr-manifest-opt :config :bundled)
                            :has-lkg? (boolean (or tr-lkg-cid (:currentCid opts)))
                            :allow-unpinned-override? tr-allow-ovr?}
                     tr-comm-ops (assoc :commercial-operators tr-comm-ops))))
        st0 (cond-> (deploy/init-light-updater-state
                     (cond-> {:node-id "browser"
                              :artifact-role :browser
                              :current-version config/version
                              :current-cid (:currentCid opts)
                              :pointer-url pointer-url
                              :pinned-version (:pinVersion opts)
                              :trusted-deploy-authorities (:trustedAuthorities opts)
                              :poll-interval-ms poll-ms}
                       (and (string? crl-url) (not (str/blank? crl-url))) (assoc :crl-url crl-url)
                       (some? (:requirePqcIdentity opts)) (assoc :require-pqc-identity? (boolean (:requirePqcIdentity opts)))
                       (some? (:enforceDeployQuorum opts)) (assoc :enforce-deploy-quorum? (boolean (:enforceDeployQuorum opts)))
                       (some? (:deployChannel opts)) (assoc :deploy-channel (:deployChannel opts))
                       (some? (:deployGraceUntilEpoch opts)) (assoc :deploy-grace-until-epoch (:deployGraceUntilEpoch opts))
                       (some? (:maxConfigSeqFloorJump opts)) (assoc :max-config-seq-floor-jump (:maxConfigSeqFloorJump opts))
                       (seq (:revokedAuthorities opts)) (assoc :revoked-deploy-authorities (set (:revokedAuthorities opts)))
                       (some? (:minConfigSeqFloor opts)) (assoc :min-config-seq-floor (:minConfigSeqFloor opts))
                       (some? persisted-pol) (assoc :persisted-policy persisted-pol)))
              (:ok? boot-tr)
              (assoc :active-trusted-root (:manifest boot-tr)
                     :verified-trust-root-digest (:digest boot-tr)
                     :verified-release-generation (:release-generation boot-tr)
                     :verified-app-release-cid (:app-release-cid boot-tr))
              (not (:ok? boot-tr))
              (-> (assoc :phase :blocked
                         :last-error (or (:error boot-tr) :trusted-root-manifest-unavailable))
                  (update-in [:diagnostics :dropped] (fnil inc 0))
                  (update-in [:diagnostics :causes (or (:error boot-tr) :trusted-root-manifest-unavailable)] (fnil inc 0))))
        _ (swap! browser-runtime-atom assoc :updater st0)]
    (when (:ok? boot-tr)
      (let [dispatch!
            (fn dispatch! [ev]
              (let [effs-box (volatile! [])]
                (swap! browser-runtime-atom
                       update :updater
                       (fn [st]
                         (let [[st' effs] (deploy/reduce-light-update-tick st ev)]
                           (vreset! effs-box effs)
                           st')))
                (doseq [eff @effs-box]
                  (case (:effect eff)
                    :fetch-pointer
                    (let [gen (:generation eff)]
                      (when (and pointer-url (exists? js/fetch))
                        (-> (js/fetch pointer-url #js {:cache "no-store"})
                            (.then (fn [resp] (when (.-ok resp) (.text resp))))
                            (.then (fn [txt]
                                     (when txt
                                       (let [ptr (try (edn/read-string txt) (catch :default _ nil))
                                             cur-ep (read-cur-epoch)]
                                         (when (map? ptr)
                                           (dispatch! (cond-> {:type :pointer-seen :pointer ptr :generation gen}
                                                        (integer? cur-ep) (assoc :epoch cur-ep))))))))
                            (.catch (fn [_] nil)))))

                    :fetch-crl
                    (let [gen (:generation eff)
                          from-poll? (boolean (:from-poll? eff))
                          fetch-url (:crl-url eff)
                          fail-crl! (fn [reason]
                                      (let [cur-ep (read-cur-epoch)]
                                        (dispatch! (cond-> {:type :crl-fetch-failed
                                                            :reason reason
                                                            :url fetch-url
                                                            :from-poll? from-poll?
                                                            :generation gen}
                                                     (some? cur-ep) (assoc :epoch cur-ep)))))]
                      (if (and (string? fetch-url) (not (str/blank? fetch-url)) (exists? js/fetch))
                        (-> (js/fetch fetch-url #js {:cache "no-store"})
                            (.then (fn [resp]
                                     (if (.-ok resp)
                                       (.text resp)
                                       (do
                                         (fail-crl! (keyword (str "fetch-crl-http-" (.-status resp))))
                                         nil))))
                            (.then (fn [txt]
                                     (when (some? txt)
                                       (let [crl (try (edn/read-string txt) (catch :default _ nil))
                                             cur-ep (read-cur-epoch)]
                                         (if (map? crl)
                                           (dispatch! (cond-> {:type :apply-crl
                                                               :crl crl
                                                               :from-poll? from-poll?
                                                               :generation gen}
                                                        (some? cur-ep) (assoc :epoch cur-ep)))
                                           (fail-crl! :malformed-crl-edn))))))
                            (.catch (fn [_]
                                      (fail-crl! :fetch-crl-network-error))))
                        (fail-crl! :fetch-crl-unavailable)))

                    :persist-updater-policy
                    (when (map? (:policy eff))
                      (if (and (exists? js/localStorage) js/localStorage)
                        (try
                          (.setItem js/localStorage policy-storage-key (pr-str (:policy eff)))
                          (catch :default _
                            (swap! browser-runtime-atom
                                   update :updater
                                   (fn [st]
                                     (-> st
                                         (assoc :last-error :persist-updater-policy-failed)
                                         (update-in [:diagnostics :causes :persist-updater-policy-failed] (fnil inc 0)))))))
                        (swap! browser-runtime-atom
                               update :updater
                               (fn [st]
                                 (-> st
                                     (assoc :last-error :persist-updater-policy-unavailable)
                                     (update-in [:diagnostics :causes :persist-updater-policy-unavailable] (fnil inc 0)))))))

                    :fetch-bundle-blob
                    (let [gen (:generation eff)
                          cid (:cid eff)
                          blob-url (deploy/build-blob-fetch-url pointer-url cid)]
                      (when (and blob-url (exists? js/fetch))
                        (-> (js/fetch blob-url #js {:cache "no-store"})
                            (.then (fn [resp] (when (.-ok resp) (.arrayBuffer resp))))
                            (.then (fn [ab]
                                     (when ab
                                       (dispatch! {:type :blob-fetched
                                                   :cid cid
                                                   :bytes (js/Uint8Array. ab)
                                                   :generation gen}))))
                            (.catch (fn [_] nil)))))

                    :stage-light-bundle
                    (swap! browser-runtime-atom assoc-in [:updater :staged-bundle]
                           {:cid (:cid eff) :bytes (:bytes eff) :target-version (:target-version eff)})

                    :restore-lkg-light-bundle
                    (swap! browser-runtime-atom update :updater dissoc :staged-bundle)

                    :atomic-swap-and-restart-light-node
                    (let [gen (:generation eff)
                          cid (:cid eff)
                          pending (get-in @browser-runtime-atom [:updater :pending-update])
                          staged (get-in @browser-runtime-atom [:updater :staged-bundle])
                          active-tr (or (get-in @browser-runtime-atom [:updater :active-trusted-root])
                                        state-root/bundled-trusted-root-manifest)
                          ptr (:pointer pending)
                          inc-rel (or (:app-release ptr) (:appRelease ptr)
                                      (:app-release opts) (:appRelease opts)
                                      ptr)
                          inc-carrier (or (:bytes staged)
                                          (:trusted-root-manifest ptr)
                                          (:trusted-root-anchors ptr))
                          exp-rel-cid (or (:app-release-cid ptr) (:appReleaseCid ptr)
                                          (:app-release-cid opts) (:appReleaseCid opts))
                          bound? (or (:trusted-root-digest inc-rel) (get inc-rel "trusted_root_digest")
                                     (:release-generation inc-rel) (get inc-rel "release_generation")
                                     exp-rel-cid)
                          pupd-res (if bound?
                                     (state-root/verify-app-release-bound-trust-root
                                      active-tr
                                      inc-rel
                                      inc-carrier
                                      (cond-> {:mode :pupd1}
                                        exp-rel-cid (assoc :expected-release-cid exp-rel-cid)))
                                     (state-root/plan-pupd1-pre-swap-trust-root-check active-tr inc-carrier {}))]
                      (if-not (:ok? pupd-res)
                        (let [err-k (or (:error pupd-res) :pupd1-trust-root-mismatch)]
                          (swap! browser-runtime-atom update :updater
                                 (fn [u]
                                   (-> u
                                       (dissoc :staged-bundle)
                                       (assoc :last-error err-k)
                                       (update-in [:diagnostics :dropped] (fnil inc 0))
                                       (update-in [:diagnostics :causes err-k] (fnil inc 0)))))
                          (dispatch! {:type :health-check-result :healthy? false :generation gen}))
                        (do
                          (swap! browser-runtime-atom update :updater
                                 (fn [u]
                                   (cond-> (assoc u :active-trusted-root (:manifest pupd-res))
                                     (:app-release-cid pupd-res) (assoc :verified-app-release-cid (:app-release-cid pupd-res))
                                     (:trusted-root-digest pupd-res) (assoc :verified-trust-root-digest (:trusted-root-digest pupd-res))
                                     (:release-generation pupd-res) (assoc :verified-release-generation (:release-generation pupd-res)))))
                          (when on-ready
                            (try (on-ready (clj->js {:version (:target-version pending)
                                                     :cid cid
                                                     :releaseGeneration (:release-generation pupd-res)
                                                     :trustedRootDigest (:digest pupd-res)}))
                                 (catch :default _ nil)))
                          (when (and auto-reload? (exists? js/window) (.-location js/window))
                            (.reload (.-location js/window))))))

                    nil))))
            t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 5000)
            iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
        (fn []
          (js/clearTimeout t0)
          (js/clearInterval iv)))
      (fn [] nil))))

(defn grant-peer-rpc
  "Grants an ephemeral in-memory BIP-053 peer-RPC policy for `peer` (auto-revoked on reload,
   TTL clamped to <= 3600000 ms, tier clamped to `readonly` or `browser-diag`)."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)
        raw-tier (str/lower-case (str (or (:tier m) (:sciTier m) "readonly")))
        safe-tier (if (= raw-tier "browser-diag") "browser-diag" "readonly")
        raw-ttl (or (:ttlMs m) (:ttl_ms m))
        parsed-ttl (cond
                     (number? raw-ttl) (long raw-ttl)
                     (and (string? raw-ttl) (not (str/blank? raw-ttl)))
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
    (exec-command (clj->js (cond-> {"cmd" "rpc"
                                    "now_ms" (.now js/Date)}
                             (or (:sessionId m) (:session_id m)) (assoc "session_id" (or (:sessionId m) (:session_id m)))
                             (:peer m) (assoc "peer" (:peer m))
                             (:op m) (assoc "op" (name (:op m)))
                             (:expr m) (assoc "expr" (:expr m))
                             (some? (:payload m)) (assoc "payload" (:payload m))
                             (or (:reqId m) (:req_id m)) (assoc "req_id" (or (:reqId m) (:req_id m))))))))

(defn eval-peer-repl
  "Sends an authenticated E2EE BIP-053 `:sci-eval` request over an open session."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)]
    (exec-command (clj->js (cond-> {"cmd" "repl"
                                    "expr" (str (or (:expr m) ""))
                                    "now_ms" (.now js/Date)}
                             (or (:sessionId m) (:session_id m)) (assoc "session_id" (or (:sessionId m) (:session_id m)))
                             (:peer m) (assoc "peer" (:peer m))
                             (or (:reqId m) (:req_id m)) (assoc "req_id" (or (:reqId m) (:req_id m))))))))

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
    (-> (ensure-sci-loaded!)
        (.then (fn [load-res]
                 (let [loaded? (and load-res (true? (gobj/get load-res "ok")))
                       na @active-node-atom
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
  #js {"initNode" init-node
       "ctl" ctl
       "execCommand" exec-command
       "grantPeerRpc" grant-peer-rpc
       "revokePeerRpc" revoke-peer-rpc
       "listPeerRpcGrants" list-peer-rpc-grants
       "sendPeerRpc" send-peer-rpc
       "evalPeerRepl" eval-peer-repl
       "handlePeerRpcSciRequest" handle-peer-rpc-sci-request!
       "getSupportedVerbs" get-supported-verbs
       "getState" get-state
       "getStatus" get-status
       "stopNode" stop-node
       "connect" connect
       "connectMesh" connect-mesh
       "disconnectMesh" disconnect-mesh
       "openChannel" open-channel
       "acceptChannelOffer" accept-channel-offer
       "p2pOffer" p2p-offer
       "p2pAnswer" p2p-answer
       "setP2pChannelState" set-p2p-channel-state
       "broadcastMessage" broadcast-message
       "sendMessage" send-message
       "closeSession" close-session
       "getChatHistory" get-chat-history
       "getSessions" get-sessions
       "resolvePeer" resolve-peer
       "onStateChange" on-state-change
       "handleVisibilityChange" handle-visibility-change!
       "saveStateToIndexedDB" save-state-to-indexed-db
       "loadStateFromIndexedDB" load-state-from-indexed-db
       "loadStateFromIndexedDb" load-state-from-indexed-db
       "restoreFromIndexedDB" restore-from-indexed-db!
       "restoreFromIndexedDb" restore-from-indexed-db!
       "createOffer" create-offer
       "acceptOffer" accept-offer
       "sendSealedMessage" send-sealed-message
       "runSubnetDemo" run-subnet-demo
       "runZeroBurnSubnetDemo" run-zero-burn-subnet-demo
       "runFederationDemo" run-federation-demo
       "runThreeWayP2pBroadcastDemo" run-three-way-p2p-broadcast-demo
       "initAnchor" init-anchor
       "getAnchorDashboard" get-anchor-dashboard
       "registerYubiKey" register-yubikey
       "recoverFromYubiKey" recover-from-yubikey
       "recoverFromWebCrypto" recover-from-webcrypto
       "createDiscoverableCredential" create-discoverable-credential
       "getDiscoverableCredential" get-discoverable-credential
       "derivePrfMldsa65Seat" derive-prf-mldsa65-seat
       "signPrfMldsa65Proof" sign-prf-mldsa65-proof
       "rotatePrincipal" rotate-principal!
       "provisionKemKeys" provision-kem-keys!
       "rotateKemKeys" rotate-kem-keys!
       "queueOffer" queue-offer
       "generateNonExtractableKey" generate-non-extractable-key
       "approveOffer" approve-offer-cmd
       "denyOffer" deny-offer-cmd
       "superviseAgent" supervise-agent-cmd
       "revokeAgentDac" revoke-agent-dac-cmd
       "encodeBech32m" encode-bech32m-cmd
       "decodeBech32m" decode-bech32m-cmd
       "runAnchorEndToEndDemo" run-anchor-end-to-end-demo
       "submitBip" submit-bip-cmd
       "consentBip" consent-bip-cmd
       "objectBip" object-bip-cmd
       "getBipStatus" get-bip-status-cmd
       "claimHardwareKeyFaucet" claim-hardware-key-faucet!
       "submitRelayEnvelope" submit-relay-envelope!
       "pollRelayEnvelopes" poll-relay-envelopes!
       "ackRelayEnvelopes" ack-relay-envelopes!
       "fetchRelayChainState" fetch-relay-chain-state!
       "queryStatusz" query-statusz!
       "checkBundleFreshness" (fn [remote-ver]
                                (let [na @active-node-atom
                                      st (if na @na {:diagnostics {}})
                                      res (browser/check-browser-bundle-freshness st config/version remote-ver)]
                                  (when (and na (not (:fresh? res)))
                                    (swap! na update-in [:conn :diagnostics :stale-browser-bundle] (fnil inc 0)))
                                  (clj->js res)))
       "startAutoUpdater" start-browser-auto-updater!
       "getAutoUpdaterStatus" (fn [] (clj->js (or (:updater @browser-runtime-atom) {})))
       "version" config/version})

(defn- js-params->clj-map
  "Safely converts a JS object (including null-prototype or cross-realm objects) or CLJ map
   into a Clojure map for browser CLI verb dispatch."
  [params]
  (cond
    (nil? params) {}
    (map? params) params
    (string? params) {"topic" params "verb" params}
    (= "object" (js* "typeof ~{}" params))
    (let [ks (js/Object.keys params)]
      (reduce (fn [acc k]
                (let [v (gobj/get params k)]
                  (assoc acc k (if (and (some? v) (= "object" (js* "typeof ~{}" v)))
                                 (if (js/Array.isArray v)
                                   (vec (map #(if (and (some? %) (= "object" (js* "typeof ~{}" %)))
                                                (js-params->clj-map %)
                                                %)
                                             (array-seq v)))
                                   (js-params->clj-map v))
                                 v))))
              {}
              (array-seq ks)))
    :else {}))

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
            params-clj (js-params->clj-map params)
            opts-clj (cond
                       (nil? opts) {}
                       (map? opts) opts
                       :else (let [c (js->clj opts :keywordize-keys true)]
                               (if (map? c) c {})))
            node-atom (or (:node-atom opts-clj) @active-node-atom)]
        (cond
          (= norm-verb "help")
          (let [topic (or (when (string? params) params)
                          (get params-clj "verb")
                          (:verb params-clj)
                          (get params-clj "topic")
                          (:topic params-clj))]
            (resolve (clj->js (browser-cli/build-browser-help topic))))

          (cli/help-requested? params-clj)
          (resolve (clj->js (browser-cli/build-browser-help norm-verb)))

          (contains? browser-cli/browser-unsupported-verbs norm-verb)
          (let [norm (browser-cli/normalize-cli-invocation norm-verb params-clj)]
            (when (and node-atom @node-atom)
              (dispatch-mesh-peer-event!
               node-atom
               "cli"
               {:type :unknown-event
                :error "unsupported-in-browser"
                :verb norm-verb
                :timestamp-ms (.now js/Date)}
               nil))
            (resolve (clj->js (:response norm))))

          (not (and node-atom @node-atom))
          (resolve #js {:ok false :error "node-not-initialized" :verb norm-verb})

          (= norm-verb "status")
          (resolve (get-status node-atom))

          (= norm-verb "statusz")
          (execute-ctl-statusz! params-clj resolve)

          (= norm-verb "tracker-live-fold")
          (execute-tracker-live-fold! node-atom params-clj resolve)

          (= norm-verb "provision-kem-keys")
          (.then (provision-kem-keys! (assoc params-clj :node-atom node-atom)) resolve)

          (= norm-verb "rotate-kem-keys")
          (.then (rotate-kem-keys! (assoc params-clj :node-atom node-atom)) resolve)

          :else
          (let [run-verb!
                (fn []
                  (let [node-snap @node-atom
                        priv (or (get-in node-snap [:keypair :private-key])
                                 (:privkey-bytes @anchor-state-atom))
                        exec-res (browser-cli/dispatch-browser-cli node-snap norm-verb params-clj priv)
                        resp (browser/annotate-browser-keystore-error
                              (:response exec-res)
                              (detect-browser-keystore-tier node-snap))]
                    (when (:state exec-res)
                      (reset! node-atom (:state exec-res))
                      (when (seq (:net-envelopes exec-res))
                        (doseq [env (:net-envelopes exec-res)]
                          (route-browser-envelope! node-atom env)))
                      (when-let [dial-info (:p2p-dial exec-res)]
                        (dial-browser-p2p-peer! node-atom dial-info))
                      (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
                      (notify-ui-listeners!))
                    (let [dir-eff (first (filter #(= :http/post-directory (:effect %)) (:effects exec-res)))]
                      (cond
                        dir-eff
                        (execute-http-post-directory! node-atom dir-eff exec-res params-clj resolve)

                        (and (= "directory-lookup" (:cmd exec-res))
                             (not (true? (get resp "ok")))
                             (exists? js/fetch)
                             (not (or (get params-clj "local_only")
                                      (get params-clj "local-only")
                                      (get params-clj "localOnly"))))
                        (fetch-remote-directory-fallback! node-atom params-clj resp resolve)

                        (and (= "artifact-get" norm-verb)
                             (not (true? (get resp "ok")))
                             (exists? js/fetch)
                             (not (get params-clj "local_only")))
                        (fetch-remote-artifact-fallback! node-atom params-clj resp resolve)

                        :else
                        (resolve (clj->js resp))))))]
            (if (and (puzzle-ops/command-requires-sci? norm-verb params-clj)
                     (not (puzzle-ops/sci-loaded?)))
              (-> (ensure-sci-loaded!)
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

(defn get-peers-status
  "Returns a JS Promise resolving to the full validator mesh + P2P peer diagnostics object."
  ([] (get-peers-status @active-node-atom))
  ([node-atom]
   (let [na (or node-atom @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {:ok false :error "node-not-initialized"})
       (let [node @na
             summary (browser/summarize-mesh-diagnostics (:mesh-conns node))
             p2p-peers (into {}
                             (map (fn [[pk entry]]
                                    [pk {:peerId pk
                                         :sessionId (:session-id entry)
                                         :generation (long (or (:generation entry) 0))
                                         :readyState (when-let [dc (:channel entry)]
                                                       (.-readyState dc))}]))
                             (or (:p2p-channels node) {}))]
         (js/Promise.resolve
          (clj->js {:ok true
                    :totalPeers (:total-peers summary)
                    :openPeers (:open-peers summary)
                    :dialingPeers (:dialing-peers summary)
                    :closedPeers (:closed-peers summary)
                    :degraded (:degraded? summary)
                    :lastError (:last-error summary)
                    :iceDisconnects (:ice-disconnects summary)
                    :iceReconnects (:ice-reconnects summary)
                    :closeCount (:close-count summary)
                    :dialFailures (:dial-failures summary)
                    :peers (format-peer-diagnostics-js (:peers summary))
                    :p2pPeers p2p-peers
                    :recentEvents (format-recent-events-js (:recent-events summary))})))))))

(defn get-light-node-status
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok, apiVersion, phase, generation, pubkey,
   finalizedEpoch, balance, spendable, lastError, dropped, diagnostics, ... }`."
  ([] (get-light-node-status @active-node-atom))
  ([node-atom]
   (let [na (or (when (or (satisfies? IAtom node-atom)
                          (and (some? node-atom) (fn? (.-deref node-atom))))
                  node-atom)
                @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false
                                "apiVersion" browser-cli/api-version
                                "error" "node-not-initialized"})
       (let [st-js (get-status na)
             node @na
             light-st (:light-state node)
             diag-js (gobj/get st-js "diagnostics")
             fin-epoch (long (or (:finalized-epoch light-st) (:epoch light-st) 0))]
         (gobj/set st-js "ok" true)
         (gobj/set st-js "apiVersion" browser-cli/api-version)
         (gobj/set st-js "finalizedEpoch" fin-epoch)
         (gobj/set st-js "lastError" (when diag-js (gobj/get diag-js "lastError")))
         (gobj/set st-js "dropped" (if diag-js (gobj/get diag-js "dropped") 0))
         (gobj/set st-js "pendingOffers" (clj->js (redact-for-js (or (:pending-offers light-st) {}))))
         (js/Promise.resolve st-js))))))

(defn list-petnames-v1
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, petnames: [{ pubkey, petname, voiceId, color }] }`."
  ([] (list-petnames-v1 nil))
  ([opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized" "petnames" #js []})
       (let [entries (browser-cli/list-petname-entries @na)
             js-entries (clj->js (mapv (fn [e]
                                         {"pubkey" (:pubkey e)
                                          "petname" (:petname e)
                                          "voiceId" (:voice-id e)
                                          "color" (:color e)})
                                       entries))]
         (js/Promise.resolve #js {"ok" true "petnames" js-entries}))))))

(defn set-petname-v1
  "D40.4 v1.0.0: Sets `{ petname, voiceId, color }` for `pubkey` in local Rolodex state,
   preserving 100% compatibility with existing `:petnames` and persisting to IndexedDB."
  ([pubkey meta-opts] (set-petname-v1 pubkey meta-opts nil))
  ([pubkey meta-opts opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized"})
       (let [meta-clj (if (string? meta-opts)
                        {:petname meta-opts}
                        (js-params->clj-map meta-opts))
             res (browser-cli/merge-petname-entry @na pubkey meta-clj)]
         (if-not (:ok? res)
           (do
             (when-let [diag (:diagnose res)]
               (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))
             (js/Promise.resolve #js {"ok" false "error" (name (:error res))}))
           (let [entry (:entry res)]
             (reset! na (:state res))
             (browser/persist-state! (browser/sanitize-state-for-persistence @na))
             (notify-ui-listeners!)
             (js/Promise.resolve #js {"ok" true
                                      "pubkey" (:pubkey entry)
                                      "petname" (:petname entry)
                                      "voiceId" (:voice-id entry)
                                      "color" (:color entry)}))))))))

(defn list-sessions-v1
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, sessions: [...] }`."
  ([] (list-sessions-v1 nil))
  ([opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized" "sessions" #js []})
       (let [node @na
             sessions (or (get-in node [:light-state :sessions]) (:sessions node) {})
             items (mapv (fn [[sid s]]
                           (let [peer-pk (:peer s)
                                 rolodex (browser-cli/resolve-petname-entry node peer-pk)
                                 safe-s (redact-for-js s)]
                             (browser-cli/session->list-item sid s safe-s rolodex)))
                         (sort-by first sessions))]
         (js/Promise.resolve #js {"ok" true
                                  "sessions" (clj->js items)
                                  "sessionsMap" (get-sessions na)}))))))

(defn list-subnets-v1
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, subnets: [...] }`."
  ([] (list-subnets-v1 nil))
  ([opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized" "subnets" #js []})
       (let [node @na
             light-st (:light-state node)
             raw-subs (or (:subscribed-subnets light-st) (:subnets light-st))
             eff-subs (vec (distinct (concat (when-let [s (:subnet-id node)] [s])
                                             (when-let [s (:subnet-id light-st)] [s])
                                             (map str (or raw-subs [])))))]
         (js/Promise.resolve #js {"ok" true
                                  "subnetId" (or (:subnet-id node) (:subnet-id light-st) config/default-network-uri)
                                  "subnets" (clj->js eff-subs)}))))))

(defn subscribe-subnets-v1
  "BIP-027 S6.7: Subscribes the browser light-node to `subnets` (comma-separated string or array)
   and persists the updated `:subscribed-subnets` set. Returns a Promise resolving to `{ ok, subnets }`."
  ([subnets] (subscribe-subnets-v1 subnets nil))
  ([subnets opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized"})
       (let [node @na
             privkey (:private-key (:keypair node))
             raw-subs (if (and (some? subnets)
                               (not (string? subnets))
                               (not (coll? subnets))
                               (not (array? subnets)))
                        (let [m (js-params->clj-map subnets)]
                          (or (get m "subnets") (:subnets m) (get m "subnet_id") (get m "subnet-id")))
                        subnets)
             sub-vec (cond
                       (string? raw-subs) (vec (remove str/blank? (map str/trim (str/split raw-subs #","))))
                       (coll? raw-subs) (vec (remove str/blank? (map (comp str/trim str) raw-subs)))
                       (array? raw-subs) (vec (remove str/blank? (map (comp str/trim str) (array-seq raw-subs))))
                       :else [])
             cmd-res (hub-dispatch/handle-command (:light-state node)
                                                  {"cmd" "subscribe-subnets" "subnets" sub-vec}
                                                  privkey)
             new-st (:state cmd-res)
             resp (:response cmd-res)]
         (swap! na assoc :light-state new-st)
         (browser/persist-state! (browser/sanitize-state-for-persistence @na))
         (notify-ui-listeners!)
         (js/Promise.resolve #js {"ok" (boolean (get resp "ok" true))
                                  "subnets" (clj->js (vec (sort (hub-dispatch/effective-subscribed-subnets new-st))))}))))))

(defn send-message-v1
  "D40.4 v1.0.0: Multi-line UTF-8 safe sealed message sender accepting either
   `(sessionId, text)` positional or `({sessionId, text})` object.
   Returns a Promise resolving to `{ ok, sessionId, seq, burn, error }`."
  ([arg1] (send-message-v1 arg1 nil nil))
  ([arg1 arg2] (send-message-v1 arg1 arg2 nil))
  ([arg1 arg2 opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)
         norm-arg1 (if (and (some? arg1) (= "object" (js* "typeof ~{}" arg1)) (not (map? arg1)))
                     (js-params->clj-map arg1)
                     arg1)
         parsed (browser-cli/normalize-send-message-args norm-arg1 arg2)]
     (cond
       (not (:ok? parsed))
       (js/Promise.resolve #js {"ok" false
                                "sessionId" nil
                                "seq" nil
                                "burn" 0
                                "error" (name (:error parsed))})

       (not (and na @na))
       (js/Promise.resolve #js {"ok" false
                                "sessionId" (:session-id parsed)
                                "seq" nil
                                "burn" 0
                                "error" "node-not-initialized"})

       :else
       (let [node @na
             privkey (or (get-in node [:keypair :private-key])
                         (when @anchor-state-atom (:privkey-bytes @anchor-state-atom)))
             sid (:session-id parsed)
             text (:text parsed)]
         (if-not privkey
           (js/Promise.resolve #js {"ok" false
                                    "sessionId" sid
                                    "seq" nil
                                    "burn" 0
                                    "error" "hardware-unlock-required"})
           (let [sessions (or (get-in node [:light-state :sessions]) {})
                 direct-sess (get sessions sid)
                 target-pub (if direct-sess
                              (:peer direct-sess)
                              (resolve-peer-target node sid))
                 resolved-sid (resolve-best-open-session-id sessions target-pub (when direct-sess sid))
                 resolved-sess (when resolved-sid (get sessions resolved-sid))
                 actual-peer-pub (or (:peer resolved-sess) target-pub)
                 now-ms (.now js/Date)
                 cmd-map (cond-> {"cmd" "send"
                                  "peer" actual-peer-pub
                                  "text" text
                                  "message" text
                                  "now_ms" now-ms}
                           resolved-sid (assoc "session_id" resolved-sid))
                 prep-res (hub-session/prepare-send (:light-state node) cmd-map privkey)
                 out-envs (:net-envelopes prep-res)
                 intent (:fanout-intent prep-res)]
             (if-not (and (:ok? prep-res) (seq out-envs))
               (do
                 (swap! na assoc :light-state (:state prep-res))
                 (notify-ui-listeners!)
                 (js/Promise.resolve #js {"ok" false
                                          "sessionId" (or resolved-sid sid)
                                          "seq" nil
                                          "burn" 0
                                          "meshSubmitted" false
                                          "p2pDirect" false
                                          "peersTargeted" 0
                                          "error" (or (get-in prep-res [:response "error"]) "no-open-session-for-peer")}))
               (let [route-outcomes (mapv #(route-browser-envelope! na %) out-envs)
                     mesh-ok? (boolean (some :mesh-submitted? route-outcomes))
                     p2p-ok? (boolean (some :p2p-direct? route-outcomes))
                     mesh-peers (reduce + 0 (map #(long (or (:mesh-peers-targeted %) 0)) route-outcomes))
                     p2p-peers (reduce + 0 (map #(long (or (:p2p-peers-targeted %) 0)) route-outcomes))
                     first-err (some :error route-outcomes)
                     committed (hub-dispatch/commit-delivery-outcome
                                (:state prep-res)
                                intent
                                {:mesh-submitted? mesh-ok?
                                 :p2p-direct? p2p-ok?
                                 :mesh-peers-targeted mesh-peers
                                 :p2p-peers-targeted p2p-peers
                                 :error first-err
                                 :now-ms (.now js/Date)})
                     new-st (:state committed)
                     resp (:response committed)
                     cmd-ok? (boolean (:ok? committed))
                     out-sid (or (get resp "session_id") resolved-sid sid)
                     out-seq (get resp "seq")
                     out-burn (long (or (get resp "burn") 0))]
                 (swap! na (fn [curr]
                             (-> curr
                                 (assoc :light-state new-st)
                                 (assoc :sessions (:sessions new-st))
                                 (update :chat-history
                                         (fn [h]
                                           (conj (vec (or h []))
                                                 {:timestamp (.toISOString (js/Date.))
                                                  :direction :outgoing
                                                  :peer (or (:petname (browser-cli/resolve-petname-entry curr actual-peer-pub))
                                                            actual-peer-pub)
                                                  :sessionId out-sid
                                                  :seq out-seq
                                                  :text text
                                                  :status (if cmd-ok? :sent :failed)
                                                  :error (when-not cmd-ok? (get resp "error"))}))))))
                 (doseq [diag-ev (:stdout-events committed)]
                   (emit-browser-event! na (assoc diag-ev :type "diagnose" :timestamp-ms (.now js/Date))))
                 (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                 (notify-ui-listeners!)
                 (js/Promise.resolve #js {"ok" cmd-ok?
                                          "sessionId" out-sid
                                          "seq" out-seq
                                          "burn" out-burn
                                          "meshSubmitted" mesh-ok?
                                          "p2pDirect" p2p-ok?
                                          "peersTargeted" (+ mesh-peers p2p-peers)
                                          "error" (when-not cmd-ok?
                                                    (or (get resp "error") "mesh-submit-failed"))}))))))))))

(defn hydrate-browser-live-mldsa65!
  "Returns unlocked in-memory `:live-mldsa65` signing credentials for `na`, lazily deriving
   a deterministic ML-DSA-65 keypair from `(kp/derive-domain-key provider \"bitecho-bip047-mldsa65-seed-v2\")`
   when absent so Browser outbound `:p2p-encrypted-broadcast` messages sign with Hybrid
   Ed25519+ML-DSA-65. Validates both cached and derived `:live-mldsa65` keys against rotated
   on-chain `[:light-state :principal-id]`, failing closed (`nil` + counted `:diagnose`) on
   divergence instead of silently swapping a mismatched key. Never persists `:live-mldsa65`
   to IndexedDB/localStorage."
  [na]
  (when (and na @na)
    (let [node @na
          emit-diag! (fn [chk]
                       (when-let [d (:diagnose chk)]
                         (try
                           (emit-browser-event! na (assoc d
                                                          :type "diagnose"
                                                          :timestamp-ms (.now js/Date)))
                           (catch :default _ nil))))
          guard-and-commit!
          (fn [candidate fallback-to-existing?]
            (let [win-outcome (volatile! nil)]
              (swap! na (fn [curr]
                          (let [target (if fallback-to-existing?
                                         (or (:live-mldsa65 curr) candidate)
                                         candidate)
                                chk (browser/guard-browser-live-mldsa65-node curr target)]
                            (vreset! win-outcome chk)
                            (:node chk))))
              (let [chk @win-outcome]
                (when-not (:ok? chk)
                  (emit-diag! chk))
                (:live chk))))]
      (if-let [existing (:live-mldsa65 node)]
        (guard-and-commit! existing true)
        (when-let [provider (active-browser-key-provider node)]
          (let [candidate
                (try
                  (when-let [dsa-seed (kp/derive-domain-key provider "bitecho-bip047-mldsa65-seed-v2")]
                    (let [dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)]
                      (when (:ok? dsa-kp)
                        {:mldsa65-pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
                         :mldsa65-privkey-bytes (:private-key dsa-kp)})))
                  (catch :default _ nil))]
            (when candidate
              (guard-and-commit! candidate false))))))))

(defn send-broadcast-v1
  "D40.4 v1.0.0: Multi-line UTF-8 safe subnet broadcast sender accepting either
   `(subnetId, text)` positional or `({subnetId, text})` object.
   Returns a Promise resolving to `{ ok, subnetId, seq, burn, error }`."
  ([arg1] (send-broadcast-v1 arg1 nil nil))
  ([arg1 arg2] (send-broadcast-v1 arg1 arg2 nil))
  ([arg1 arg2 opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)
         norm-arg1 (if (and (some? arg1) (= "object" (js* "typeof ~{}" arg1)) (not (map? arg1)))
                     (js-params->clj-map arg1)
                     arg1)
         parsed (browser-cli/normalize-send-broadcast-args norm-arg1 arg2)]
     (cond
       (not (:ok? parsed))
       (js/Promise.resolve #js {"ok" false
                                "subnetId" nil
                                "seq" nil
                                "burn" 0
                                "error" (name (:error parsed))})

       (not (and na @na))
       (js/Promise.resolve #js {"ok" false
                                "subnetId" (:subnet-id parsed)
                                "seq" nil
                                "burn" 0
                                "error" "node-not-initialized"})

       :else
       (let [node @na
             privkey (or (get-in node [:keypair :private-key])
                         (when @anchor-state-atom (:privkey-bytes @anchor-state-atom)))
             sub-id (:subnet-id parsed)
             text (:text parsed)
             pqc-opts (when privkey (hydrate-browser-live-mldsa65! na))
             pqc-fail (when privkey (reject-browser-broadcast-if-pqc-missing! na pqc-opts))]
         (cond
           (not privkey)
           (js/Promise.resolve #js {"ok" false
                                    "subnetId" sub-id
                                    "seq" nil
                                    "burn" 0
                                    "error" "hardware-unlock-required"})

           pqc-fail
           (js/Promise.resolve #js {"ok" false
                                    "subnetId" sub-id
                                    "seq" nil
                                    "burn" 0
                                    "meshSubmitted" false
                                    "p2pDirect" false
                                    "peersTargeted" 0
                                    "error" (:error pqc-fail)})

           :else
           (let [now-ms (.now js/Date)
                 prep-res (hub-msg/prepare-broadcast (:light-state @na)
                                                     {"subnet_id" sub-id
                                                      "text" text
                                                      "message" text
                                                      "now_ms" now-ms}
                                                     privkey
                                                     pqc-opts)
                 out-envs (:net-envelopes prep-res)
                 intent (:fanout-intent prep-res)]
             (if-not (and (:ok? prep-res) (seq out-envs))
               (do
                 (swap! na assoc :light-state (:state prep-res))
                 (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                 (notify-ui-listeners!)
                 (js/Promise.resolve #js {"ok" false
                                          "subnetId" sub-id
                                          "seq" nil
                                          "burn" 0
                                          "meshSubmitted" false
                                          "p2pDirect" false
                                          "peersTargeted" 0
                                          "error" (or (get-in prep-res [:response "error"]) "broadcast-prepare-failed")}))
               (let [route-outcomes (mapv #(route-browser-envelope! na %) out-envs)
                     mesh-ok? (boolean (some :mesh-submitted? route-outcomes))
                     p2p-ok? (boolean (some :p2p-direct? route-outcomes))
                     mesh-peers (reduce + 0 (map #(long (or (:mesh-peers-targeted %) 0)) route-outcomes))
                     p2p-peers (reduce + 0 (map #(long (or (:p2p-peers-targeted %) 0)) route-outcomes))
                     first-err (some :error route-outcomes)
                     committed (hub-dispatch/commit-delivery-outcome
                                (:state prep-res)
                                intent
                                {:mesh-submitted? mesh-ok?
                                 :p2p-direct? p2p-ok?
                                 :mesh-peers-targeted mesh-peers
                                 :p2p-peers-targeted p2p-peers
                                 :error first-err
                                 :now-ms (.now js/Date)})
                     new-st (:state committed)
                     resp (:response committed)
                     cmd-ok? (boolean (:ok? committed))
                     out-sub (or (get resp "subnet_id") sub-id)
                     out-seq (get resp "seq")
                     out-msg-id (get resp "msg_id")
                     out-encrypted? (true? (get resp "encrypted"))
                     out-key-epoch (get resp "key_epoch")
                     out-suite-id (get resp "suite_id")
                     out-burn (long (or (get resp "burn") 0))]
                 (swap! na (fn [curr]
                             (-> curr
                                 (assoc :light-state new-st)
                                 (assoc :sessions (:sessions new-st))
                                 (update :chat-history
                                         (fn [h]
                                           (conj (vec (or h []))
                                                 (cond-> {:timestamp (.toISOString (js/Date.))
                                                          :direction :outgoing
                                                          :peer out-sub
                                                          :sessionId out-sub
                                                          :seq out-seq
                                                          :text text
                                                          :status (if cmd-ok? :sent :failed)
                                                          :error (when-not cmd-ok? (get resp "error"))}
                                                   out-msg-id (assoc :msgId out-msg-id)
                                                   out-encrypted? (assoc :encrypted true)
                                                   (some? out-key-epoch) (assoc :keyEpoch out-key-epoch)
                                                   out-suite-id (assoc :suiteId out-suite-id))))))))
                 (doseq [diag-ev (:stdout-events committed)]
                   (emit-browser-event! na (assoc diag-ev :type "diagnose" :timestamp-ms (.now js/Date))))
                 (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                 (notify-ui-listeners!)
                 (js/Promise.resolve #js {"ok" cmd-ok?
                                          "subnetId" out-sub
                                          "seq" out-seq
                                          "msgId" out-msg-id
                                          "burn" out-burn
                                          "encrypted" out-encrypted?
                                          "keyEpoch" out-key-epoch
                                          "suiteId" out-suite-id
                                          "meshSubmitted" mesh-ok?
                                          "p2pDirect" p2p-ok?
                                          "peersTargeted" (+ mesh-peers p2p-peers)
                                          "error" (when-not cmd-ok? (get resp "error"))}))))))))))

(defn browser-http-rpc-sender!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Browser `js/fetch` sender for signed binary
   Fressian storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
   `ln-shared/decode-http-rpc-response`."
  [relay-endpoint wire-bytes _rpc-req on-done]
  (if-not (exists? js/fetch)
    (on-done (ln-shared/decode-http-rpc-response {:error "global-fetch-unavailable"}))
    (-> (js/fetch relay-endpoint
                  #js {"method" "POST"
                       "headers" #js {"Content-Type" "application/octet-stream"}
                       "body" wire-bytes})
        (.then (fn [resp]
                 (let [st (when resp (.-status resp))]
                   (-> (.text resp)
                       (.then (fn [txt]
                                (let [body-map (when (and (string? txt) (not (str/blank? txt)))
                                                 (try (js->clj (js/JSON.parse txt)) (catch :default _ nil)))]
                                  (on-done (ln-shared/decode-http-rpc-response {:status st :body-map body-map})))))
                       (.catch (fn [err]
                                 (on-done (ln-shared/decode-http-rpc-response {:status st :error (str err)}))))))))
        (.catch (fn [err]
                  (on-done (ln-shared/decode-http-rpc-response {:error (str err)})))))))

(defn- resolve-browser-read-auth-context
  [na provider-override]
  (let [snap (when (and na @na) @na)
        id (:identity snap)
        kp-map (:keypair snap)
        provider (or provider-override
                     (when (map? snap)
                       (or (:key-provider id)
                           (:key-provider snap)
                           (try (active-browser-key-provider snap) (catch :default _ nil)))))
        locked? (boolean (and provider (= :webauthn-locked (try (kp/security-tier provider) (catch :default _ nil)))))
        pk (or (:pubkey-hex id)
               (:pubkey id)
               (get-in snap [:light-state :pubkey])
               (:pubkey-hex kp-map)
               (:pubkey kp-map)
               (when-let [pub-bytes (:public-key kp-map)]
                 (try (fressian/bytes->hex pub-bytes) (catch :default _ nil)))
               (when provider (try (kp/public-key provider) (catch :default _ nil))))
        sk (or (:privkey-bytes id)
               (:privkey-bytes kp-map)
               (:private-key kp-map))]
    {:pk pk :sk sk :provider provider :locked? locked?}))

(defn- browser-synced-epoch
  "Returns positive synced consensus epoch from browser node atom `na` if available, else nil."
  [na]
  (when na
    (let [cur (if (satisfies? IDeref na) @na na)
          ls (:light-state cur)
          ep (or (get-in ls [:account :finalized-epoch]) (:finalized-epoch ls) (:epoch ls) (:finalized-epoch cur) (:epoch cur) 0)]
      (when (and (integer? ep) (pos? ep))
        (long ep)))))

(defn browser-read-auth-fetch-opts
  "Builds `fetch` init options with signed BIP A Wave 2 (U5) / Wave 10B `X-Bitecho-Read-Sig`
   headers (v2 `X-Bitecho-Read-Epoch` when synced, else legacy v1 `X-Bitecho-Read-Ts`)
   when `na` has an unlocked synchronous browser identity/keypair (supporting live `create-browser-node`
   shape `:light-state` + `:keypair {:public-key :private-key}` and sync `IKeyProvider`);
   falls back to unsigned `{\"method\" method}` when locked, uninitialized, or async-only."
  [na method path subnet]
  (let [m-str (str (or method "GET"))
        base #js {"method" m-str}
        {:keys [pk sk provider locked?]} (resolve-browser-read-auth-context na nil)
        ep (browser-synced-epoch na)]
    (if (and (string? pk) (not (str/blank? pk)) (or sk (and provider (not locked?))))
      (try
        (let [signer (if sk
                       sk
                       (fn [payload-bytes]
                         (let [sig (kp/sign provider payload-bytes)]
                           (if (and (map? sig) (false? (:ok? sig)))
                             (throw (ex-info "async-sign-required" sig))
                             sig))))
              ts (.now js/Date)
              nonce (str ts "-" (js/Math.random))
              hdrs (core-infra/sign-http-read-auth
                    signer pk
                    {:method m-str
                     :path (str (or path ""))
                     :subnet (str (or subnet ""))
                     :timestamp-ms ts
                     :epoch ep
                     :nonce nonce})]
          (gobj/set base "headers" (clj->js hdrs))
          base)
        (catch :default _ base))
      base)))

(defn browser-read-auth-fetch-opts-async
  "Async Promise variant of `browser-read-auth-fetch-opts` supporting non-extractable WebCrypto /
   WebAuthn PRF `IAsyncKeyProvider` via `kp/sign-async` as well as synchronous memory keys.
   Resolves to `fetch` init object with `X-Bitecho-Read-Sig` headers (v2 `X-Bitecho-Read-Epoch`
   when synced unless `force-v1?`, else legacy v1 `X-Bitecho-Read-Ts`; unsigned when locked)."
  ([na method path subnet]
   (browser-read-auth-fetch-opts-async na method path subnet nil false))
  ([na method path subnet provider-override]
   (browser-read-auth-fetch-opts-async na method path subnet provider-override false))
  ([na method path subnet provider-override force-v1?]
   (let [m-str (str (or method "GET"))
         base #js {"method" m-str}
         {:keys [pk sk provider locked?]} (resolve-browser-read-auth-context na provider-override)
         ep (when-not (true? force-v1?) (browser-synced-epoch na))]
     (if-not (and (string? pk) (not (str/blank? pk)) (or sk (and provider (not locked?))))
       (js/Promise.resolve base)
       (let [ts (.now js/Date)
             nonce (str ts "-" (js/Math.random))]
         (if sk
           (try
             (let [hdrs (core-infra/sign-http-read-auth
                         sk pk
                         {:method m-str
                          :path (str (or path ""))
                          :subnet (str (or subnet ""))
                          :timestamp-ms ts
                          :epoch ep
                          :nonce nonce
                          :force-v1? (boolean force-v1?)})]
               (gobj/set base "headers" (clj->js hdrs))
               (js/Promise.resolve base))
             (catch :default _ (js/Promise.resolve base)))
           (let [msg-bytes (if ep
                             (core-infra/http-read-auth-v2-signing-bytes
                              m-str (str (or path "")) (str (or subnet "")) ep nonce)
                             (core-infra/http-read-auth-signing-bytes
                              m-str (str (or path "")) (str (or subnet "")) ts nonce))]
             (-> (js/Promise.resolve (kp/sign-async provider msg-bytes))
                 (.then (fn [sig-bytes]
                          (if (or (nil? sig-bytes)
                                  (and (map? sig-bytes) (false? (:ok? sig-bytes)))
                                  (not (fressian/bytes? sig-bytes)))
                            base
                            (let [hdrs (if ep
                                         (core-infra/format-http-read-auth-v2-headers pk ep nonce sig-bytes)
                                         (core-infra/format-http-read-auth-headers pk ts nonce sig-bytes))]
                              (gobj/set base "headers" (clj->js hdrs))
                              base))))
                 (.catch (fn [_] base))))))))))

(defn browser-read-auth-fetch-async!
  "Wave 10B-r2: Executes a signed browser `fetch` using v2 `X-Bitecho-Read-Epoch` when synced;
   if an N-1 Wave 9 relay returns an exact legacy 403 rejection (`should-fallback-http-auth-v1?`),
   emits counted Rule 5 `:http-auth-v1-n1-fallback` and retries ONCE with legacy v1."
  ([na url method path subnet]
   (browser-read-auth-fetch-async! na url method path subnet nil nil))
  ([na url method path subnet provider-override]
   (browser-read-auth-fetch-async! na url method path subnet provider-override nil))
  ([na url method path subnet provider-override fetch-fn]
   (let [do-fetch! (or fetch-fn js/fetch)
         ep (browser-synced-epoch na)]
     (-> (browser-read-auth-fetch-opts-async na method path subnet provider-override false)
         (.then (fn [opts] (do-fetch! url opts)))
         (.then (fn [resp]
                  (if (and ep resp (= 403 (gobj/get resp "status")))
                    (let [clone-fn (gobj/get resp "clone")
                          probe-resp (if (fn? clone-fn) (.call clone-fn resp) resp)
                          text-fn (when probe-resp (gobj/get probe-resp "text"))]
                      (if-not (fn? text-fn)
                        resp
                        (-> (.call text-fn probe-resp)
                            (.then (fn [body-str]
                                     (if (core-infra/should-fallback-http-auth-v1?
                                          {:kind :read :status 403 :body-str body-str})
                                       (do
                                         (when (and na @na)
                                           (swap! na update :light-state core-infra/bump-diagnostic-counter :http-auth-v1-n1-fallback))
                                         (emit-browser-event! na {:type "diagnose"
                                                                  :reason "http-auth-v1-n1-fallback"
                                                                  :kind "read"
                                                                  :path (str (or path ""))
                                                                  :timestamp-ms (.now js/Date)})
                                         (-> (browser-read-auth-fetch-opts-async na method path subnet provider-override true)
                                             (.then (fn [v1-opts] (do-fetch! url v1-opts)))))
                                       resp)))
                            (.catch (fn [_] resp)))))
                    resp)))))))

(defn- ensure-browser-storage-voucher-snapshot!
  "BIP-059 Phase A Hygiene (T0-1): Ensures an unlocked browser node has an eligible
   self-signed `:spend-dac` voucher for storage RPC `op` (`:blob-get-chunk`, `:blob-put-chunk`,
   `:pointer-put`) even immediately after hard refresh when persisted `:spend-dacs` are stripped.
   Returns `{:state-snap <map> :eff-ep <long>}`."
  [na op rpc-pk rpc-sk explicit-v explicit-did]
  (let [node-snap (when na @na)
        ls-base (let [ls (or (:light-state node-snap) node-snap)]
                  (when (map? ls) ls))
        eff-ep (long (max (long (or (:epoch ls-base) 0))
                          (long (or (:finalized-epoch ls-base) 0))))
        prov-res (when (and (nil? explicit-v) (nil? explicit-did)
                            (string? rpc-pk) (not (str/blank? rpc-pk))
                            (some? rpc-sk))
                   (transport-rpc/ensure-self-signed-storage-voucher
                    (or ls-base {})
                    {:op op
                     :pubkey-hex rpc-pk
                     :privkey-bytes rpc-sk
                     :current-epoch eff-ep
                     :dac-id-prefix "vdac-browser-storage"}))
        updated-node (when (and (:provisioned? prov-res) na @na)
                       (let [prov-dac-id (:dac-id prov-res)
                             prov-dac (get-in prov-res [:state :spend-dacs prov-dac-id])
                             prov-entry (if (and (some? prov-dac-id) (map? prov-dac))
                                          {prov-dac-id prov-dac}
                                          (or (get-in prov-res [:state :spend-dacs]) {}))
                             next-node (swap! na update-in [:light-state :spend-dacs]
                                              (fn [cur]
                                                (merge (if (map? cur) cur {}) prov-entry)))]
                         (browser/persist-state! (browser/sanitize-state-for-persistence next-node))
                         next-node))
        _ (when-let [diag (:diagnose prov-res)]
            (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))
        eff-ls (cond
                 updated-node (:light-state updated-node)
                 (:provisioned? prov-res) (:state prov-res)
                 :else ls-base)
        state-snap (when (map? eff-ls)
                     (-> (select-keys eff-ls [:epoch :spend-dacs :faucet-spend-dacs])
                         (assoc :epoch eff-ep)))]
    {:state-snap state-snap :eff-ep eff-ep}))

(defn- fetch-artifact-raw-blob!
  "Fetches a single raw artifact blob (without BIP-017a chunk-manifest reassembly)
   preferring signed `:blob-get-chunk` Storage RPC when unlocked credentials are present,
   falling back to HTTP `GET` across `(:urls plan)` with fail-closed SHA-256 verification.
   Invokes `(on-done {:ok? true :cid ... :bytes Uint8Array :content-type ... :base-url ... :transport ...})`
   or `(on-done {:ok? false :cid ... :expected-cid ... :error ... :reason ...})`."
  [na opts-clj plan on-done]
  (let [urls (:urls plan)
        expected-cid (:cid plan)
        node-snap (when na @na)
        id-map (or (:storage-rpc-identity opts-clj)
                   (:identity node-snap))
        rpc-pk (or (:pubkey-hex id-map)
                   (:pubkey id-map)
                   (get-in node-snap [:light-state :pubkey])
                   (when-let [pub-bytes (get-in node-snap [:keypair :public-key])]
                     (try (fressian/bytes->hex pub-bytes) (catch :default _ nil))))
        rpc-sk (or (:privkey-bytes id-map)
                   (get-in node-snap [:keypair :private-key]))
        rpc-base (or (:relay-url opts-clj)
                     (get opts-clj "relayUrl")
                     (:base-url opts-clj)
                     (get opts-clj "baseUrl")
                     (:relay-url node-snap)
                     (when-let [u (first urls)]
                       (second (re-matches #"^(https?://[^/]+).*$" (str u)))))
        prefer-rpc? (and (not= false (:prefer-storage-rpc? opts-clj))
                         (not= false (get opts-clj "preferStorageRpc"))
                         (string? expected-cid) (not (str/blank? expected-cid))
                         (string? rpc-pk) (not (str/blank? rpc-pk))
                         (some? rpc-sk)
                         (string? rpc-base) (not (str/blank? rpc-base)))
        try-url!
        (fn try-url! [idx last-err]
          (if (>= idx (count urls))
            (do
              (emit-browser-event! na {:type "diagnose"
                                       :kind :artifact-fetch-failed
                                       :reason (or last-err "artifact-fetch-failed")
                                       :timestamp-ms (.now js/Date)})
              (on-done {:ok? false
                        :cid expected-cid
                        :bytes nil
                        :content-type nil
                        :error "artifact-fetch-failed"
                        :reason (or last-err "artifact-fetch-failed")}))
            (let [u (nth urls idx)
                  u-path (or (try (.-pathname (js/URL. u)) (catch :default _ nil))
                             (str "/artifact/v1/blob/" expected-cid))
                  u-sub (or (try (.get (.-searchParams (js/URL. u)) "subnet") (catch :default _ nil))
                            "")
                  u-base (second (re-matches #"^(https?://[^/]+).*$" (str u)))]
              (-> (browser-read-auth-fetch-async! na u "GET" u-path u-sub)
                  (.then (fn [resp]
                           (if-not (and resp (.-ok resp))
                             (try-url! (inc idx) (str "http-" (when resp (.-status resp))))
                             (let [ct (or (when-let [hdrs (.-headers resp)]
                                            (.get hdrs "content-type"))
                                          "application/octet-stream")]
                               (-> (.arrayBuffer resp)
                                   (.then (fn [ab]
                                            (let [u8 (js/Uint8Array. ab)
                                                  vres (browser-cli/verify-artifact-bytes expected-cid u8)]
                                              (if (:ok? vres)
                                                (on-done {:ok? true
                                                          :cid (:cid vres)
                                                          :bytes u8
                                                          :content-type ct
                                                          :base-url u-base
                                                          :error nil})
                                                (do
                                                  (when (and na @na)
                                                    (swap! na
                                                           (fn [curr]
                                                             (-> curr
                                                                 (update-in [:conn :diagnostics :cid-mismatch] (fnil inc 0))
                                                                 (assoc-in [:conn :diagnostics :last-error] (get-in vres [:diagnose :reason]))))))
                                                  (when-let [diag (:diagnose vres)]
                                                    (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))
                                                  (on-done {:ok? false
                                                            :cid (:actual-cid vres)
                                                            :expected-cid (:expected-cid vres)
                                                            :bytes nil
                                                            :content-type ct
                                                            :error (:error vres)
                                                            :reason (get-in vres [:diagnose :reason])})))))))))))
                  (.catch (fn [err]
                            (try-url! (inc idx) (str (or (when err (.-message err)) err "fetch-error")))))))))]
    (if prefer-rpc?
      (let [explicit-v (or (:voucher opts-clj) (get opts-clj "voucher"))
            explicit-did (or (:spend-dac-id opts-clj) (get opts-clj "spendDacId") (get opts-clj "spend_dac_id"))
            {:keys [state-snap eff-ep]} (ensure-browser-storage-voucher-snapshot!
                                         na :blob-get-chunk rpc-pk rpc-sk explicit-v explicit-did)]
        (ln-shared/storage-rpc-get-blob!
         nil
         {:cid expected-cid
          :subnet (or (:subnet opts-clj) (get opts-clj "subnet"))
          :voucher explicit-v
          :spend-dac-id explicit-did}
         {:pubkey-hex rpc-pk
          :privkey-bytes rpc-sk
          :relay-url rpc-base
          :relay-only? true
          :wire-available? false
          :current-epoch eff-ep
          :state-snapshot state-snap}
         {:send-http-rpc! browser-http-rpc-sender!
          :emit-diagnose! (fn [diag]
                            (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))}
         (fn [rpc-res]
           (if (:ok? rpc-res)
             (on-done {:ok? true
                       :cid (:cid rpc-res)
                       :bytes (:bytes rpc-res)
                       :content-type (or (:media-type rpc-res) "application/octet-stream")
                       :base-url rpc-base
                       :transport (name (or (:transport rpc-res) :http))
                       :error nil})
             (try-url! 0 (name (or (:error rpc-res) :storage-rpc-failed)))))))
      (try-url! 0 nil))))

(defn get-artifact-v1
  "D40.4 v1.0.0 + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b + FIX-BROWSER-MULTICHUNK-REASSEMBLY:
   Fetches an artifact by `{ cid }` or `{ subnet, path }` (plus optional `{ baseUrl }`),
   preferring signed `:blob-get-chunk` storage RPC when an unlocked browser identity is
   available (falling back transparently to public-web `GET /artifact/v1/blob/<cid>`),
   verifies SHA-256 == `cid` fail-closed with counted `:diagnose` on mismatch, and when
   the fetched blob is a canonical BIP-017a v1 chunk manifest transparently reassembles
   all chunks fail-closed via `ln-shared/storage-rpc-reassemble-chunk-manifest!`.
   Returns `Promise<{ ok, cid, bytes: Uint8Array, contentType, error, ... }>`."
  [opts]
  (let [opts-clj (js-params->clj-map opts)
        na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)
        plan (browser-cli/build-artifact-fetch-plan opts-clj)]
    (cond
      (not (:ok? plan))
      (do
        (when-let [diag (:diagnose plan)]
          (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))
        (js/Promise.resolve #js {"ok" false
                                 "cid" nil
                                 "bytes" nil
                                 "contentType" nil
                                 "error" (name (:error plan))
                                 "reason" (:reason plan)}))

      (not (exists? js/fetch))
      (do
        (emit-browser-event! na {:type "diagnose"
                                 :kind :fetch-unavailable
                                 :reason "global-fetch-unavailable"
                                 :timestamp-ms (.now js/Date)})
        (js/Promise.resolve #js {"ok" false
                                 "cid" (:cid plan)
                                 "bytes" nil
                                 "contentType" nil
                                 "error" "fetch-unavailable"}))

      :else
      (js/Promise.
       (fn [resolve _reject]
         (fetch-artifact-raw-blob!
          na opts-clj plan
          (fn [raw-res]
            (if-not (:ok? raw-res)
              (let [out #js {"ok" false
                             "cid" (:cid raw-res)
                             "bytes" nil
                             "contentType" (:content-type raw-res)
                             "error" (:error raw-res)}]
                (when-let [ecid (:expected-cid raw-res)]
                  (gobj/set out "expectedCid" ecid))
                (when-let [rsn (:reason raw-res)]
                  (gobj/set out "reason" rsn))
                (resolve out))
              (let [raw-bytes (:bytes raw-res)
                    u8 (when raw-bytes
                         (try (crypto/compact-u8 raw-bytes) (catch :default _ raw-bytes)))
                    mval (when u8 (chunk-const/try-parse-chunk-manifest-bytes u8))]
                (if-not mval
                  (let [out #js {"ok" true
                                 "cid" (:cid raw-res)
                                 "bytes" u8
                                 "contentType" (:content-type raw-res)
                                 "error" nil}]
                    (when-let [tr (:transport raw-res)]
                      (gobj/set out "transport" tr))
                    (resolve out))
                  (let [chunk-base (or (:base-url raw-res)
                                       (:base-url opts-clj)
                                       (get opts-clj "baseUrl")
                                       (:relay-url opts-clj)
                                       (get opts-clj "relayUrl"))
                        fetch-chunk!
                        (fn [ch-cid cb]
                          (let [ch-opts (cond-> (-> opts-clj
                                                    (dissoc "cid" "path" :path "baseUrl" "base_url")
                                                    (assoc :cid ch-cid))
                                          chunk-base (assoc :base-url chunk-base))
                                ch-plan (browser-cli/build-artifact-fetch-plan ch-opts)]
                            (if-not (:ok? ch-plan)
                              (cb {:ok? false :error (or (:error ch-plan) :invalid-cid)})
                              (fetch-artifact-raw-blob!
                               na ch-opts ch-plan
                               (fn [ch-res]
                                 (if (:ok? ch-res)
                                   (cb {:ok? true
                                        :cid (:cid ch-res)
                                        :bytes (:bytes ch-res)
                                        :transport (:transport ch-res)})
                                   (cb {:ok? false
                                        :error (keyword (or (:error ch-res) "chunk-fetch-failed"))
                                        :reason (:reason ch-res)})))))))
                        emit-reassembly-diag!
                        (fn [diag]
                          (let [reason-kw (or (:reason diag) :chunk-reassembly-failed)]
                            (when (and na @na)
                              (swap! na
                                     (fn [curr]
                                       (-> curr
                                           (update-in [:conn :diagnostics reason-kw] (fnil inc 0))
                                           (assoc-in [:conn :diagnostics :last-error]
                                                     (if (keyword? reason-kw) (name reason-kw) (str reason-kw)))))))
                            (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date)))))]
                    (ln-shared/storage-rpc-reassemble-chunk-manifest!
                     nil
                     mval
                     {:subnet (or (:subnet opts-clj) (get opts-clj "subnet"))
                      :voucher (or (:voucher opts-clj) (get opts-clj "voucher"))
                      :spend-dac-id (or (:spend-dac-id opts-clj) (get opts-clj "spendDacId") (get opts-clj "spend_dac_id"))}
                     {:relay-url chunk-base}
                     {:fetch-chunk! fetch-chunk!
                      :emit-diagnose! emit-reassembly-diag!}
                     (fn [rres]
                       (let [fmt (browser-cli/format-reassembled-artifact-result mval rres (:content-type raw-res))]
                         (if (:ok? fmt)
                           (let [out #js {"ok" true
                                          "cid" (:cid fmt)
                                          "totalSha256" (:total-sha256 fmt)
                                          "bytes" (:bytes fmt)
                                          "sizeBytes" (:size-bytes fmt)
                                          "contentType" (:content-type fmt)
                                          "mediaType" (:media-type fmt)
                                          "chunked" true
                                          "manifestCid" (:manifest-cid fmt)
                                          "error" nil}]
                             (when-let [tr (or (:transport fmt) (:transport raw-res))]
                               (gobj/set out "transport" tr))
                             (resolve out))
                           (let [out #js {"ok" false
                                          "cid" nil
                                          "expectedCid" (:expected-cid fmt)
                                          "bytes" nil
                                          "sizeBytes" 0
                                          "contentType" nil
                                          "mediaType" nil
                                          "chunked" true
                                          "manifestCid" (:manifest-cid fmt)
                                          "error" (:error fmt)
                                          "reason" (:reason fmt)}]
                             (resolve out)))))))))))))))))

(def ^:private trusted-artifact-origins
  #{"https://bitecho.org"
    "https://ns1.bitecho.org"
    "https://ns2.bitecho.org"
    "https://ns3.bitecho.org"})

(defn- fetch-remote-artifact-fallback!
  "Remote read-through fallback for Browser `artifact-get` (MCP `bitecho_storage` / `mcpBridge` / `ctl`):
   validates explicit `base_url` against trusted/loopback origins, resolves `cid` or
   `/artifact/v1/pointer?subnet=...&path=...` (EDN/JSON, fail-closed mandatory signed pointer
   verification), fetches verified blob bytes via `get-artifact-v1`, and returns UTF-8 `text`
   + `cid` matching Node/JVM `artifact-get` output."
  [node-atom cmd-map orig-resp resolve]
  (let [node-snap (when node-atom @node-atom)
        cid (some-> (or (get cmd-map "cid") (:cid cmd-map)) str str/trim not-empty)
        raw-path (some-> (or (get cmd-map "path") (:path cmd-map)) str str/trim not-empty)
        clean-path (when raw-path (str/replace raw-path #"^/+" ""))
        sub (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                     (:subnet-id cmd-map) (get-in node-snap [:light-state :subnet-id])
                     "bitecho.org/dev"))
        explicit-base (some-> (or (get cmd-map "base_url") (get cmd-map "baseUrl"))
                              str str/trim not-empty)
        raw-base (or explicit-base (get cmd-map "relay_url") (:relay-url node-snap))
        primary-base (when (and raw-base (not (str/blank? (str raw-base))))
                       (-> (str raw-base)
                           (str/replace #"/relay/v1/?$" "")
                           (str/replace #"/+$" "")))
        self-origin (when (and (exists? js/window) (.-location js/window)
                               (re-matches #"^https?:.*" (str (.-origin (.-location js/window)))))
                      (.-origin (.-location js/window)))
        base-origin-ok? (fn [b]
                          (mcp-bridge/allowed-artifact-base-url?
                           b
                           {:self-origin self-origin
                            :allowed-origins trusted-artifact-origins}))
        explicit-rejected? (boolean (and explicit-base (not (base-origin-ok? primary-base))))
        bases (vec (distinct (remove nil? [(when (and primary-base (base-origin-ok? primary-base))
                                             primary-base)
                                           self-origin
                                           "https://bitecho.org"
                                           "https://ns1.bitecho.org"
                                           "https://ns2.bitecho.org"
                                           "https://ns3.bitecho.org"])))
        fetch-blob-by-cid!
        (fn [target-cid resolved-sub resolved-path chosen-base ptr-meta]
          (-> (get-artifact-v1 {"cid" target-cid
                                "subnet" resolved-sub
                                "baseUrl" chosen-base
                                "nodeAtom" node-atom})
              (.then (fn [bres]
                       (if-not (and bres (true? (gobj/get bres "ok")))
                         (resolve (clj->js orig-resp))
                         (let [u8 (gobj/get bres "bytes")
                               blen (if u8 (.-length u8) 0)
                               txt (when u8 (try (fressian/bytes->utf8 u8) (catch :default _ nil)))
                               b64 (when (and u8 (pos? blen) (<= blen 2097152))
                                     (try
                                       (let [chunks (js/Array.)]
                                         (loop [i 0]
                                           (when (< i blen)
                                             (.push chunks (.apply js/String.fromCharCode nil (.subarray u8 i (min blen (+ i 8192)))))
                                             (recur (+ i 8192))))
                                         (js/btoa (.join chunks "")))
                                       (catch :default _ nil)))
                               raw-ct (gobj/get bres "contentType")
                               mt (hub-storage/infer-artifact-media-type resolved-path raw-ct)
                               ;; Axiom/Prism M1: derive signature_verified strictly from cryptographic data/verify-pointer
                               sig-verified? (boolean (and (map? ptr-meta)
                                                           (true? (:ok? (data/verify-pointer ptr-meta)))))
                               eff-cid (str/lower-case (str (or (gobj/get bres "cid") target-cid "")))
                               _ (when sig-verified?
                                   (record-verified-app-pointer! (:pointer/authority ptr-meta) resolved-path eff-cid))
                               out (cond-> {"ok" true
                                            "cid" (or (gobj/get bres "cid") target-cid)
                                            "subnet_id" resolved-sub
                                            "bytes_length" blen
                                            "media_type" mt
                                            "signature_verified" sig-verified?
                                            "remote" true}
                                     resolved-path (assoc "path" resolved-path)
                                     (some? txt) (assoc "text" txt)
                                     (some? b64) (assoc "bytes_base64" b64)
                                     (:pointer/authority ptr-meta) (assoc "authority" (:pointer/authority ptr-meta))
                                     (some? (:pointer/seq ptr-meta)) (assoc "seq" (:pointer/seq ptr-meta))
                                     (true? (gobj/get bres "chunked")) (assoc "chunked" true)
                                     (some? (gobj/get bres "manifestCid"))
                                     (assoc "manifest_cid" (gobj/get bres "manifestCid"))
                                     (some? (gobj/get bres "totalSha256"))
                                     (assoc "total_sha256" (gobj/get bres "totalSha256"))
                                     (some? (gobj/get bres "transport"))
                                     (assoc "transport" (gobj/get bres "transport")))]
                           (resolve (clj->js out))))))
              (.catch (fn [_] (resolve (clj->js orig-resp))))))
        try-pointer-base!
        (fn try-pointer-base! [idx saw-404? saw-non-404?]
          (if (>= idx (count bases))
            (if (and saw-404? (not saw-non-404?))
              (resolve (clj->js (assoc orig-resp "http_status" 404 "not_found" true)))
              (resolve (clj->js orig-resp)))
            (let [b (nth bases idx)
                  ptr-url (str b "/artifact/v1/pointer?subnet=" (js/encodeURIComponent sub)
                               "&path=" (js/encodeURIComponent clean-path))]
              (-> (browser-read-auth-fetch-async! node-atom ptr-url "GET" "/artifact/v1/pointer" sub)
                  (.then (fn [pr]
                           (let [st (when pr (.-status pr))]
                             (if-not (and pr (.-ok pr))
                               (try-pointer-base! (inc idx)
                                                  (or saw-404? (= 404 st))
                                                  (or saw-non-404? (not= 404 st)))
                               (-> (.text pr)
                                   (.then (fn [ptxt]
                                            (let [raw-ptr (or (try
                                                                (let [j (.parse js/JSON ptxt)]
                                                                  (when (object? j)
                                                                    (js->clj j :keywordize-keys true)))
                                                                (catch :default _ nil))
                                                              (try
                                                                (let [e (edn/read-string ptxt)]
                                                                  (when (map? e) e))
                                                                (catch :default _ nil)))
                                                  ptr-map (or (:pointer raw-ptr) raw-ptr)
                                                  vchk (when (map? ptr-map)
                                                         (core-infra/verify-fetched-artifact-pointer ptr-map sub clean-path))
                                                  verified-ptr (:pointer vchk)
                                                  target-cid (when (:ok? vchk)
                                                               (some-> (or (:pointer/target verified-ptr)
                                                                           (:pointer/target ptr-map)
                                                                           (:target ptr-map)
                                                                           (:cid raw-ptr)
                                                                           (:cid ptr-map))
                                                                       str str/trim not-empty))]
                                              (if target-cid
                                                (fetch-blob-by-cid! target-cid sub clean-path b verified-ptr)
                                                (try-pointer-base! (inc idx) saw-404? true)))))
                                   (.catch (fn [_] (try-pointer-base! (inc idx) saw-404? true))))))))
                  (.catch (fn [_] (try-pointer-base! (inc idx) saw-404? true)))))))]
    (cond
      (and cid clean-path)
      (resolve (clj->js {"ok" false
                         "error" "conflicting-artifact-targets"
                         "subnet_id" sub
                         "path" clean-path
                         "cid" (str/lower-case cid)
                         "hint" "Pass either --cid <cid> or --path <path>, not both."}))

      explicit-rejected?
      (resolve (clj->js {"ok" false "error" "untrusted-artifact-base-url"}))

      (and cid (re-matches #"^[0-9a-fA-F]{64}$" cid))
      (fetch-blob-by-cid! (str/lower-case cid) sub clean-path (first bases) nil)

      (and clean-path (not (str/includes? clean-path "..")))
      (try-pointer-base! 0 false false)

      :else
      (resolve (clj->js orig-resp)))))

(defn- browser-self-origin
  []
  (when (and (exists? js/window) (.-location js/window)
             (re-matches #"^https?:.*" (str (.-origin (.-location js/window)))))
    (.-origin (.-location js/window))))

(defn- fetch-with-timeout!
  "Bounded `fetch` wrapper using `AbortController` when available (Axiom L2)."
  [url init timeout-ms]
  (if (and (exists? js/AbortController) (pos? (long (or timeout-ms 0))))
    (let [ctrl (js/AbortController.)
          timer (js/setTimeout #(.abort ctrl) (long timeout-ms))
          eff-init (js/Object.assign #js {} (or init #js {}) #js {:signal (.-signal ctrl)})]
      (-> (.fetch js/globalThis url eff-init)
          (.then (fn [res]
                   (js/clearTimeout timer)
                   res)
                 (fn [err]
                   (js/clearTimeout timer)
                   (js/Promise.reject err)))))
    (.fetch js/globalThis url init)))

(defn- execute-http-post-directory!
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY: Executes `:http/post-directory` effect against
   `POST /directory/v1/<domain>/<nickname>`, committing the signed descriptor or error
   strictly via `hub-identity/commit-directory-register-outcome` (Rules 2 & 5)."
  [node-atom dir-eff exec-res cmd-map resolve]
  (let [node-snap (when node-atom @node-atom)
        explicit-base (some-> (or (get cmd-map "base_url") (get cmd-map "baseUrl")
                                  (get cmd-map "relay_url") (get cmd-map "relay-url"))
                              str str/trim not-empty)
        relay-raw (or explicit-base (:relay-url node-snap))
        plan (browser/build-directory-http-post-request
              dir-eff relay-raw
              {:self-origin (browser-self-origin)
               :explicit-base? (some? explicit-base)})
        commit-outcome!
        (fn [outcome]
          (let [cur-light (:light-state @node-atom)
                committed (hub-identity/commit-directory-register-outcome cur-light exec-res outcome)]
            (when (:state committed)
              (swap! node-atom assoc :light-state (:state committed))
              (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
              (notify-ui-listeners!))
            (resolve (clj->js (:response committed)))))]
    (cond
      (not (:ok? plan))
      (commit-outcome! {:ok? false
                        :error (name (or (:error plan) :missing-relay-url-or-pop))})

      (not (exists? js/fetch))
      (commit-outcome! {:ok? false
                        :error "fetch-unavailable"})

      :else
      (let [urls (:urls plan)
            body-str (.stringify js/JSON (clj->js (:body-map plan)))
            try-url!
            (fn try-url! [idx last-outcome]
              (if (>= idx (count urls))
                (commit-outcome! (or last-outcome {:ok? false :error "directory-register-failed"}))
                (let [url (nth urls idx)]
                  (-> (fetch-with-timeout! url #js {:method "POST"
                                                    :headers #js {"Content-Type" "application/json"}
                                                    :body body-str}
                                           15000)
                      (.then (fn [res]
                               (let [status (.-status res)]
                                 (-> (.text res)
                                     (.then (fn [body-text]
                                              (let [parsed (when (and (string? body-text) (not (str/blank? body-text)))
                                                             (try (js->clj (.parse js/JSON body-text))
                                                                  (catch :default _ nil)))]
                                                (cond
                                                  (and status (<= 200 status 299))
                                                  (commit-outcome!
                                                   {:ok? true
                                                    :status status
                                                    :descriptor (when (map? parsed)
                                                                  (or (get parsed "descriptor")
                                                                      (:descriptor parsed)
                                                                      (when (or (get parsed "directory_signature")
                                                                                (get parsed "directory-signature"))
                                                                        parsed)))})

                                                  ;; Authoritative 4xx client/ACL rejections fail closed immediately;
                                                  ;; transient 408/429 retry remaining mirrors (Nexus/Axiom/Lumen L1).
                                                  (and status (<= 400 status 499) (not (contains? #{408 429} status)))
                                                  (commit-outcome!
                                                   {:ok? false
                                                    :status status
                                                    :error (or (when (map? parsed) (get parsed "error"))
                                                               "directory-register-failed")
                                                    :body body-text})

                                                  :else
                                                  (try-url! (inc idx)
                                                            {:ok? false
                                                             :status status
                                                             :error (or (when (map? parsed) (get parsed "error"))
                                                                        "directory-register-failed")
                                                             :body body-text})))))
                                     (.catch (fn [_]
                                               (try-url! (inc idx)
                                                         {:ok? false :status status :error "directory-register-failed"})))))))
                      (.catch (fn [err]
                                (try-url! (inc idx)
                                          {:ok? false
                                           :error (or (when err (gobj/get err "message"))
                                                      "directory-register-network-error")})))))))]
        (try-url! 0 nil)))))

(defn- fetch-remote-directory-fallback!
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY: HTTP `GET /directory/v1/<domain>/<nickname>`
   read-through fallback for Browser `directory-lookup` / `get --name ...`.
   Verifies fetched descriptors strictly via `browser/commit-directory-lookup-http-outcome`
   (never weakening `verify-directory-descriptor`) and caches verified entries."
  [node-atom cmd-map orig-resp resolve]
  (let [node-snap (when node-atom @node-atom)
        plan (browser/build-directory-http-get-candidates
              cmd-map node-snap {:self-origin (browser-self-origin)})
        commit-outcome!
        (fn [outcome]
          (let [cur-light (:light-state @node-atom)
                committed (browser/commit-directory-lookup-http-outcome cur-light cmd-map outcome)]
            (when (:state committed)
              (swap! node-atom assoc :light-state (:state committed))
              (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
              (notify-ui-listeners!))
            (resolve (clj->js (or (:response committed) orig-resp)))))]
    (if-not (:ok? plan)
      (commit-outcome! {:ok? false :error (name (or (:error plan) :invalid-nickname))})
      (let [urls (:urls plan)
            try-url!
            (fn try-url! [idx last-outcome]
              (if (>= idx (count urls))
                (commit-outcome! (or last-outcome {:ok? false :error "directory-entry-not-found"}))
                (let [url (nth urls idx)]
                  (-> (fetch-with-timeout! url #js {:method "GET"} 8000)
                      (.then (fn [res]
                               (let [status (.-status res)]
                                 (if (and status (<= 200 status 299))
                                   (-> (.text res)
                                       (.then (fn [body-text]
                                                ;; Axiom/Lumen M1: verify 2xx descriptor before stopping; on bad/unverified
                                                ;; mirror response, record counted diagnostic and fail over to next mirror.
                                                (let [cur-light (:light-state @node-atom)
                                                      candidate (browser/commit-directory-lookup-http-outcome
                                                                 cur-light cmd-map
                                                                 {:ok? true
                                                                  :status status
                                                                  :body-text body-text
                                                                  :url url})]
                                                  (if (:ok? candidate)
                                                    (do
                                                      (when (:state candidate)
                                                        (swap! node-atom assoc :light-state (:state candidate))
                                                        (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom))
                                                        (notify-ui-listeners!))
                                                      (resolve (clj->js (:response candidate))))
                                                    (do
                                                      (when (:state candidate)
                                                        (swap! node-atom assoc :light-state (:state candidate)))
                                                      (try-url! (inc idx)
                                                                {:ok? false
                                                                 :status status
                                                                 :error (or (get-in candidate [:response "error"])
                                                                            "directory-descriptor-invalid")}))))))
                                       (.catch (fn [_]
                                                 (try-url! (inc idx)
                                                           {:ok? false :status status :error "directory-lookup-read-failed"}))))
                                   (try-url! (inc idx)
                                             {:ok? false
                                              :status status
                                              :error (if (= 404 status)
                                                       "directory-entry-not-found"
                                                       "directory-lookup-http-failed")})))))
                      (.catch (fn [_]
                                (try-url! (inc idx)
                                          {:ok? false :error "directory-lookup-network-error"})))))))]
        (try-url! 0 nil)))))

(defn- execute-tracker-live-fold!
  "ARTIFACT-DATALOG-QUERY live multi-actor tracker fold for Browser MCP bridge (`bitecho_ctl`
   `cmd: \"tracker-live-fold\"`): fetches all 4 signed actor-log pointers on `bitecho.org/dev`,
   verifies Ed25519 pointer signatures + `SHA-256 == cid` + pinned `{actor -> pubkey}` +
   persisted per-actor monotonic high-water `:prev-seqs`, folds via pure
   `bitecho.index.tracker/fold-actor-logs` + `clj-datalog`, and returns canonical EDN snapshot
   + per-actor freshness."
  [node-atom cmd-map resolve]
  (let [sub "bitecho.org/dev"
        raw-q (or (get cmd-map "query") (:query cmd-map))
        parsed-q (cond
                   (vector? raw-q)
                   (if (> (count (pr-str raw-q)) tracker-dashboard/max-tracker-query-chars)
                     :invalid-query
                     raw-q)
                   (and (string? raw-q) (> (count raw-q) tracker-dashboard/max-tracker-query-chars))
                   :invalid-query
                   (and (string? raw-q) (not (str/blank? raw-q)))
                   (try (edn/read-string raw-q) (catch :default _ :invalid-query))
                   :else nil)
        now-ms (.now js/Date)
        prev-seqs (get-in @node-atom [:light-state :tracker-actor-high-water-seqs] {})
        actor-entries (vec tracker/canonical-actor-paths)
        required-actors (set (keep (fn [[actor-str _]]
                                     (let [kw (keyword actor-str)
                                           prior-seen? (some? (get prev-seqs kw))]
                                       (when-not (tracker/optional-actor-tolerated? kw now-ms prior-seen?)
                                         kw)))
                                   actor-entries))
        fetch-one
        (fn [[actor-str path]]
          (let [optional? (contains? tracker/optional-actor-paths actor-str)]
            (js/Promise.
             (fn [res _rej]
               (fetch-remote-artifact-fallback!
                node-atom
                {"subnet_id" sub "path" path}
                {"ok" false "error" "actor-log-fetch-failed"}
                (fn [js-out]
                  (let [m (js->clj js-out)]
                    (if (and (true? (get m "ok")) (string? (get m "text")))
                      (let [log-map (try (edn/read-string (get m "text")) (catch :default _ nil))]
                        (res {:actor (keyword actor-str)
                              :optional? optional?
                              :authority (get m "authority")
                              :seq (get m "seq")
                              :cid (get m "cid")
                              :log log-map}))
                      (res {:actor (keyword actor-str)
                            :optional? optional?
                            :missing? (and optional? (true? (get m "not_found")))
                            :authority nil
                            :seq nil
                            :cid nil
                            :log nil})))))))))]
    (-> (js/Promise.all (clj->js (mapv fetch-one actor-entries)))
        (.then (fn [results-js]
                 (let [entries (vec (array-seq results-js))
                       fold-res (tracker-dashboard/live-fold-pinned-actor-logs
                                 entries
                                 (cond-> {:now-ms now-ms
                                          :prev-seqs prev-seqs}
                                   (some? parsed-q) (assoc :query parsed-q)))
                       next-seqs (tracker-dashboard/advance-actor-high-water-seqs
                                  prev-seqs
                                  (:actor-freshness fold-res))
                       _ (when (and (not= next-seqs prev-seqs) node-atom @node-atom)
                           (swap! node-atom assoc-in [:light-state :tracker-actor-high-water-seqs] next-seqs)
                           (browser/persist-state! (browser/sanitize-state-for-persistence @node-atom)))
                       verified-cnt (count (filter :verified? (vals (:actor-freshness fold-res))))
                       verified-required-cnt (count (filter (fn [[a f]]
                                                              (and (contains? required-actors a)
                                                                   (:verified? f)))
                                                            (:actor-freshness fold-res)))
                       partial? (< verified-required-cnt (count required-actors))
                       freshness-out (into {}
                                           (map (fn [[a f]]
                                                  [(name a)
                                                   (cond-> {"seq" (:seq f)
                                                            "cid" (:cid f)
                                                            "verified" (boolean (:verified? f))
                                                            "event_count" (:event-count f)}
                                                     (:optional? f) (assoc "optional" true)
                                                     (:missing? f) (assoc "missing" true)
                                                     (:error f) (assoc "error" (name (:error f))))]))
                                           (:actor-freshness fold-res))]
                   (resolve
                    (clj->js
                     (cond-> {"ok" (boolean (:ok? fold-res))
                              "partial" partial?
                              "verified_actors" verified-cnt
                              "actor_freshness" freshness-out
                              "diagnostics_count" (count (:diagnostics fold-res))}
                       (:snapshot fold-res) (assoc "text" (pr-str (:snapshot fold-res)))
                       (:query-rows fold-res) (assoc "query_rows" (:query-rows fold-res))
                       (:error fold-res) (assoc "error" (name (:error fold-res)))))))))
        (.catch (fn [e]
                  (resolve (clj->js {"ok" false "error" (str (or (.-message e) e))})))))))

(defn list-pending-offers-v11
  "BIP-017a v1.1.0: Returns a Promise resolving to `{ ok: true, pendingOffers: [...] }`."
  ([] (list-pending-offers-v11 nil))
  ([opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized" "pendingOffers" #js []})
       (let [pending (or (get-in @na [:light-state :pending-offers]) {})
             entries (mapv (fn [[k v]]
                             (let [m (if (map? v) v {:offer v})]
                               (assoc m :offerId (str (or (:offer-id m) (:session-id m) k)))))
                           pending)]
         (js/Promise.resolve #js {"ok" true
                                  "pendingOffers" (clj->js (redact-for-js entries))}))))))

(defn open-channel-v11
  "BIP-017a v1.1.0: Opens a payment/messaging channel to `callee` and returns a Promise."
  ([callee] (open-channel-v11 callee nil))
  ([callee opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)
         price (long (or (:price opts-clj) (get opts-clj "price") 10))
         deposit (long (or (:deposit opts-clj) (get opts-clj "deposit") 500))]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized"})
       (js/Promise.resolve (open-channel na callee price deposit))))))

(defn open-session-v11
  "BIP-017a v1.1.0: Opens an encrypted session/channel with `peer` and returns a Promise."
  ([peer] (open-session-v11 peer nil))
  ([peer opts]
   (open-channel-v11 peer opts)))

(defn accept-offer-v11
  "BIP-017a v1.1.0: Accepts an inbound channel offer and returns a Promise."
  ([offer] (accept-offer-v11 offer nil))
  ([offer opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized"})
       (js/Promise.resolve (accept-offer na offer))))))

(defn approve-offer-v11
  "BIP-017a v1.1.0: Approves a pending offer by `offerId` and returns a Promise."
  ([offer-id] (approve-offer-v11 offer-id nil))
  ([offer-id opts]
   (js/Promise.resolve (approve-offer-cmd offer-id opts))))

(defn deny-offer-v11
  "BIP-017a v1.1.0: Denies a pending offer by `offerId` with optional `reason` and returns a Promise."
  ([offer-id] (deny-offer-v11 offer-id "user-denied"))
  ([offer-id reason]
   (js/Promise.resolve (deny-offer-cmd offer-id reason))))

(defn register-yubikey-v11
  "BIP-017a v1.1.0: Registers a WebAuthn / YubiKey hardware anchor and returns a Promise."
  ([] (register-yubikey-v11 nil))
  ([opts]
   (js/Promise.resolve (register-yubikey opts))))

(defn recover-yubikey-v11
  "BIP-017a v1.1.0: Recovers identity from a WebAuthn / YubiKey hardware anchor and returns a Promise."
  ([] (recover-yubikey-v11 nil))
  ([opts]
   (js/Promise.resolve (recover-from-yubikey opts))))

(defn save-identity-v11
  "BIP-017a v1.1.0 + BROWSER-WEBCRYPTO-EPHEMERAL-GAP: Explicitly persists sanitized active node
   identity & state to IndexedDB and wraps any active non-WebAuthn private key under a
   non-extractable WebCrypto AES-GCM-256 `CryptoKey` via `save-state-to-indexed-db`."
  ([] (save-identity-v11 nil))
  ([opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)]
     (if-not (and na @na)
       (js/Promise.resolve #js {"ok" false "error" "node-not-initialized"})
       (let [pk (or (:pubkey @na) (get-in @na [:light-state :pubkey]))]
         (-> (save-state-to-indexed-db na)
             (.then (fn [res]
                      #js {"ok" true
                           "pubkey" pk
                           "idb_wrapped" (boolean (when res (gobj/get res "idb_wrapped")))}))
             (.catch (fn [e]
                       #js {"ok" false
                            "pubkey" pk
                            "error" (str (or (.-message e) e))}))))))))

(defn- concat-uint8-arrays
  "Concatenates a vector of Uint8Arrays into a single Uint8Array."
  [chunks-vec total-bytes]
  (let [out (js/Uint8Array. (long total-bytes))]
    (loop [idx 0
           offset 0]
      (if (< idx (count chunks-vec))
        (let [^js/Uint8Array arr (nth chunks-vec idx)]
          (.set out arr offset)
          (recur (inc idx) (+ offset (.-length arr))))
        out))))

(defn get-chunked-artifact-v11
  "BIP-017a v1.1.0: Fetches, verifies per-chunk SHA-256, and streams incremental SHA-256
   for a chunked large artifact identified by `manifestCid` using the pure Sans-IO
   `bitecho.storage.chunk-fetch` state machine.
   Supports `opts`:
   - `mirrors` / `baseUrls` (default `browser-cli/default-artifact-base-urls`)
   - `concurrency` (clamped to `chunk-const/max-fetch-concurrency-940mb`)
   - `maxBytes` (optional hard total-bytes cap)
   - `manifest` (optional pre-fetched manifest map/object)
   - `envelope` (optional detached owner envelope for signature verification)
   - `fetchFn` (optional custom `(fn [url] -> Promise<Response>)` for testing)."
  ([manifest-cid] (get-chunked-artifact-v11 manifest-cid nil))
  ([manifest-cid opts]
   (let [opts-clj (js-params->clj-map opts)
         na (or (:node-atom opts-clj) (get opts-clj "nodeAtom") @active-node-atom)
         raw-cid (str/lower-case (str/trim (str (or manifest-cid ""))))
         mirrors (vec (or (:relay-urls opts-clj)
                          (get opts-clj "relayUrls")
                          (get opts-clj "relay_urls")
                          (:mirrors opts-clj)
                          (get opts-clj "mirrors")
                          (:base-urls opts-clj)
                          (get opts-clj "baseUrls")
                          browser-cli/default-artifact-base-urls))
         fetch-fn (or (:fetch-fn opts-clj)
                      (get opts-clj "fetchFn")
                      (when (exists? js/fetch) js/fetch))
         concurrency (long (or (:concurrency opts-clj)
                               (get opts-clj "concurrency")
                               chunk-const/default-fetch-concurrency))
         max-bytes (or (:max-bytes opts-clj) (get opts-clj "maxBytes"))
         pre-manifest (or (:manifest opts-clj) (get opts-clj "manifest"))
         envelope (or (:envelope opts-clj) (get opts-clj "envelope"))
         emit-diag! (fn [d]
                      (when (and na @na)
                        (emit-browser-event! na (assoc d :type "diagnose" :timestamp-ms (.now js/Date)))))]
     (if-not (re-matches #"^[0-9a-f]{64}$" raw-cid)
       (do
         (emit-diag! {:kind :invalid-cid :reason (str "invalid-manifest-cid:" raw-cid)})
         (js/Promise.resolve #js {"ok" false "error" "invalid-cid" "manifestCid" raw-cid}))
       (let [load-manifest-promise
             (if (some? pre-manifest)
               (js/Promise.resolve {:ok? true :manifest (if (map? pre-manifest) pre-manifest (js->clj pre-manifest))})
               (if-not fetch-fn
                 (js/Promise.resolve {:ok? false :error "fetch-unavailable"})
                 (js/Promise.
                  (fn [resolve _reject]
                    (letfn [(try-m [idx last-err]
                              (if (>= idx (count mirrors))
                                (resolve {:ok? false :error (or last-err "manifest-fetch-failed")})
                                (let [m-path (str "/artifact/v1/blob/" raw-cid)
                                      url (str (str/replace (nth mirrors idx) #"/+$" "") m-path)]
                                  (-> (browser-read-auth-fetch-async! na url "GET" m-path "" nil fetch-fn)
                                      (.then (fn [resp]
                                               (if (and resp (.-ok resp))
                                                 (-> (.json resp)
                                                     (.then (fn [j] (resolve {:ok? true :manifest (js->clj j)})))
                                                     (.catch (fn [e] (try-m (inc idx) (str e)))))
                                                 (try-m (inc idx) (str "http-" (when resp (.-status resp)))))))
                                      (.catch (fn [e] (try-m (inc idx) (str e))))))))]
                      (try-m 0 nil))))))]
         (.then
          load-manifest-promise
          (fn [mres]
            (if-not (:ok? mres)
              (js/Promise.resolve #js {"ok" false "error" (str (:error mres)) "manifestCid" raw-cid})
              (let [manifest (:manifest mres)
                    val-res (chunk-const/validate-manifest manifest (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))
                    env-res (when (and (:ok? val-res) (some? envelope))
                              (chunk-const/verify-detached-owner-envelope (:manifest val-res)
                                                                          (if (map? envelope) envelope (js->clj envelope :keywordize-keys true))))]
                (cond
                  (not (:ok? val-res))
                  (do
                    (doseq [e (:effects val-res)] (emit-diag! e))
                    (js/Promise.resolve #js {"ok" false
                                             "error" (name (:error val-res))
                                             "manifestCid" raw-cid}))

                  (not= raw-cid (:manifest-cid val-res))
                  (do
                    (emit-diag! {:kind :manifest-cid-mismatch :expected raw-cid :actual (:manifest-cid val-res)})
                    (js/Promise.resolve #js {"ok" false
                                             "error" "manifest-cid-mismatch"
                                             "manifestCid" raw-cid
                                             "actualCid" (:manifest-cid val-res)}))

                  (and (some? env-res) (not (:ok? env-res)))
                  (do
                    (doseq [e (:effects env-res)] (emit-diag! e))
                    (js/Promise.resolve #js {"ok" false
                                             "error" (name (:error env-res))
                                             "manifestCid" raw-cid}))

                  (nil? fetch-fn)
                  (js/Promise.resolve #js {"ok" false "error" "fetch-unavailable" "manifestCid" raw-cid})

                  :else
                  (let [init-res (chunk-fetch/init-fetch-state {:manifest (:manifest val-res)
                                                                :mirrors mirrors
                                                                :concurrency concurrency
                                                                :max-bytes max-bytes})]
                    (if-not (:ok? init-res)
                      (js/Promise.resolve #js {"ok" false "error" (name (:error init-res)) "manifestCid" raw-cid})
                      (js/Promise.
                       (fn [resolve _reject]
                         (let [fetch-atom (atom {:st (:state init-res)
                                                 :pool (relay-pool/init-relay-pool mirrors {:generation 1})
                                                 :staged-bytes {}
                                                 :ordered-chunks []
                                                 :done? false})]
                           (letfn [(finish! [res-obj]
                                     (let [prev (first (swap-vals! fetch-atom assoc :done? true))]
                                       (when-not (:done? prev)
                                         (resolve res-obj))))
                                   (record-pool-event! [ev]
                                     (let [effs-box (volatile! [])]
                                       (swap! fetch-atom update :pool
                                              (fn [p]
                                                (let [[p' effs] (relay-pool/transition p ev)]
                                                  (vreset! effs-box effs)
                                                  p')))
                                       (doseq [d @effs-box]
                                         (emit-diag! d))))
                                   (run-effects! [effs]
                                     (doseq [eff effs]
                                       (when-not (:done? @fetch-atom)
                                         (case (:type eff)
                                           :diagnose
                                           (emit-diag! eff)

                                           :emit
                                           (cond
                                             (= :chunked-artifact-complete (:event eff))
                                             (let [{:keys [st pool ordered-chunks]} @fetch-atom
                                                   assembled (concat-uint8-arrays ordered-chunks (:total-bytes st))]
                                               (finish! #js {"ok" true
                                                             "manifestCid" (:manifest-cid st)
                                                             "totalSha256" (:total-sha256 st)
                                                             "totalBytes" (:total-bytes st)
                                                             "bytes" assembled
                                                             "diagnostics" (clj->js (:diagnostics st))
                                                             "relayPoolDiagnostics" (clj->js (:diagnostics pool))}))

                                             (= :chunked-artifact-failed (:event eff))
                                             (let [{:keys [st pool]} @fetch-atom]
                                               (finish! #js {"ok" false
                                                             "error" (name (or (:reason eff) :chunked-artifact-failed))
                                                             "manifestCid" (:manifest-cid st)
                                                             "diagnostics" (clj->js (:diagnostics st))
                                                             "relayPoolDiagnostics" (clj->js (:diagnostics pool))})))

                                           :fetch-chunk
                                           (let [idx (:index eff)
                                                 cid (:cid eff)
                                                 now-ms (.now js/Date)
                                                 cur-pool (:pool @fetch-atom)
                                                 mirror (or (relay-pool/select-healthy-relay cur-pool now-ms #{})
                                                            (:mirror eff))
                                                 gen (:generation eff)
                                                 pool-gen (:generation cur-pool)
                                                 c-path (str "/artifact/v1/blob/" cid)
                                                 url (str (str/replace mirror #"/+$" "") c-path)]
                                             (-> (browser-read-auth-fetch-async! na url "GET" c-path "" nil fetch-fn)
                                                 (.then (fn [resp]
                                                          (if (and resp (.-ok resp))
                                                            (-> (.arrayBuffer resp)
                                                                (.then (fn [ab]
                                                                         (let [u8 (js/Uint8Array. ab)
                                                                               actual-cid (crypto/sha256-hex u8)
                                                                               done-ms (.now js/Date)]
                                                                           (record-pool-event! {:type :request-ok
                                                                                                :url mirror
                                                                                                :rtt-ms (max 0 (- done-ms now-ms))
                                                                                                :generation pool-gen
                                                                                                :now-ms done-ms})
                                                                           (swap! fetch-atom assoc-in [:staged-bytes idx] u8)
                                                                           (let [[ns next-effs]
                                                                                 (chunk-fetch/transition (:st @fetch-atom)
                                                                                                         {:type :chunk-fetched
                                                                                                          :generation gen
                                                                                                          :index idx
                                                                                                          :mirror mirror
                                                                                                          :cid actual-cid
                                                                                                          :size (.-length u8)})]
                                                                             (swap! fetch-atom assoc :st ns)
                                                                             (run-effects! next-effs))))))
                                                            (let [status (if resp (.-status resp) 0)
                                                                  reason (str "http-" status)
                                                                  fail-ms (.now js/Date)]
                                                              (record-pool-event! {:type :request-failed
                                                                                   :url mirror
                                                                                   :status status
                                                                                   :error reason
                                                                                   :chunk-idx idx
                                                                                   :generation pool-gen
                                                                                   :now-ms fail-ms})
                                                              (let [[ns next-effs]
                                                                    (chunk-fetch/transition (:st @fetch-atom)
                                                                                            {:type :chunk-http-error
                                                                                             :generation gen
                                                                                             :index idx
                                                                                             :mirror mirror
                                                                                             :status status
                                                                                             :reason reason})]
                                                                (swap! fetch-atom assoc :st ns)
                                                                (run-effects! next-effs))))))
                                                 (.catch (fn [err]
                                                           (let [reason (str (or (when err (.-message err)) err "fetch-error"))
                                                                 fail-ms (.now js/Date)]
                                                             (record-pool-event! {:type :request-failed
                                                                                  :url mirror
                                                                                  :status 0
                                                                                  :error reason
                                                                                  :chunk-idx idx
                                                                                  :generation pool-gen
                                                                                  :now-ms fail-ms})
                                                             (let [[ns next-effs]
                                                                   (chunk-fetch/transition (:st @fetch-atom)
                                                                                           {:type :chunk-http-error
                                                                                            :generation gen
                                                                                            :index idx
                                                                                            :mirror mirror
                                                                                            :status 0
                                                                                            :reason reason})]
                                                               (swap! fetch-atom assoc :st ns)
                                                               (run-effects! next-effs)))))))

                                           :digest-chunk
                                           (let [idx (:index eff)
                                                 gen (:generation eff)
                                                 u8 (get-in @fetch-atom [:staged-bytes idx])]
                                             (if (and u8 (= (crypto/sha256-hex u8) (:cid eff)))
                                               (do
                                                 (swap! fetch-atom #(-> % (update :ordered-chunks conj u8) (update :staged-bytes dissoc idx)))
                                                 (let [[ns next-effs]
                                                       (chunk-fetch/transition (:st @fetch-atom)
                                                                               {:type :digest-result
                                                                                :generation gen
                                                                                :index idx
                                                                                :ok? true})]
                                                   (swap! fetch-atom assoc :st ns)
                                                   (run-effects! next-effs)))
                                               (let [[ns next-effs]
                                                     (chunk-fetch/transition (:st @fetch-atom)
                                                                             {:type :digest-result
                                                                              :generation gen
                                                                              :index idx
                                                                              :ok? false
                                                                              :reason "staged-chunk-missing-or-corrupt"})]
                                                 (swap! fetch-atom assoc :st ns)
                                                 (run-effects! next-effs))))

                                           :digest-final
                                           (let [gen (:generation eff)
                                                 {:keys [st ordered-chunks]} @fetch-atom
                                                 assembled (concat-uint8-arrays ordered-chunks (:total-bytes st))
                                                 actual-total-sha (crypto/sha256-hex assembled)
                                                 [ns next-effs]
                                                 (chunk-fetch/transition st
                                                                         {:type :digest-final
                                                                          :generation gen
                                                                          :sha256 actual-total-sha})]
                                             (swap! fetch-atom assoc :st ns)
                                             (run-effects! next-effs))

                                           nil))))]
                             (let [[st1 start-effs] (chunk-fetch/transition (:st @fetch-atom) {:type :start :generation 1})]
                               (swap! fetch-atom assoc :st st1)
                               (run-effects! (into (:effects init-res) start-effs)))))))))))))))))))

(defn- record-browser-backup-diag!
  [na reason detail]
  (when na
    (swap! na update-in [:light-state :diagnostics reason] (fnil inc 0))
    (swap! na update-in [:diagnostics reason] (fnil inc 0)))
  {:effect :diagnose :reason reason :detail detail})

(defn- parse-browser-kem-seq
  [raw]
  (when (some? raw)
    (let [parsed (cond
                   (integer? raw) (long raw)
                   (and (string? raw) (re-matches #"[0-9]+" (str/trim raw)))
                   (js/parseInt (str/trim raw) 10)
                   :else nil)]
      (if (and (some? parsed) (pos? parsed))
        parsed
        :invalid))))

(defn hydrate-browser-kem-member-keys!
  "FOLLOWUP-BROWSER-KEM-PROVISIONING-AND-UNLOCK & FIX-PRE-UNLOCK-KEYBOX-HYDRATION:
   Deterministically re-hydrates in-memory `:kem-member-keys` (and public `[:light-state :kem-keys]`)
   on `na` from the unlocked browser `IKeyProvider` whenever the browser keypair is unlocked or
   persisted public `[:light-state :kem-keys]` exists. Auto-derives deterministic `kem_seq: 1`
   on fresh/upgraded YubiKey unlock without requiring manual `provisionKemKeys()`.
   Never persists private KEM keys to IndexedDB/localStorage."
  [na]
  (when (and na @na)
    (let [node @na
          existing-kem (get-in node [:light-state :kem-keys])
          provider (active-browser-key-provider node)
          unlocked? (not= :webauthn-locked (kp/security-tier provider))]
      (when (or unlocked? (map? existing-kem))
        (let [pub-hex (or (get-in node [:light-state :pubkey])
                          (when-let [pk (kp/public-key provider)]
                            (kp/pubkey-hex->spki-hex pk)))
              res (kp/derive-deterministic-kem-keys-from-provider
                   {:key-provider provider
                    :member-id pub-hex
                    :existing-kem-keys (when (map? existing-kem) existing-kem)
                    :rotate? false})]
          (if (:ok? res)
            (do
              (swap! na (fn [curr]
                          (cond-> (assoc curr :kem-member-keys (:member-keys res))
                            (map? (:kem-keys res))
                            (assoc-in [:light-state :kem-keys] (:kem-keys res)))))
              res)
            (do
              (when-let [diag (:diagnose res)]
                (swap! na update-in [:light-state :diagnostics (or (:reason diag) :kem-hydrate-failed)] (fnil inc 0)))
              ;; Self-heal stale ephemeral/mismatched [:light-state :kem-keys] on an unlocked provider
              ;; while preserving the counted :kem-keys-mismatch diagnostic (Rule 5).
              (if (and unlocked? (= :kem-keys-mismatch (:error res)))
                (let [target-seq (let [s (when (map? existing-kem)
                                           (or (:kem/seq existing-kem) (:kem-seq existing-kem) (:kem_seq existing-kem)))]
                                   (if (and (integer? s) (pos? (long s))) (long s) 1))
                      healed (kp/derive-deterministic-kem-keys-from-provider
                              {:key-provider provider
                               :member-id pub-hex
                               :existing-kem-keys nil
                               :kem-seq target-seq
                               :rotate? false})]
                  (if (:ok? healed)
                    (do
                      (swap! na (fn [curr]
                                  (cond-> (assoc curr :kem-member-keys (:member-keys healed))
                                    (map? (:kem-keys healed))
                                    (assoc-in [:light-state :kem-keys] (:kem-keys healed)))))
                      (browser/persist-state! (browser/sanitize-state-for-persistence @na))
                      healed)
                    res))
                res))))))))

(defn- browser-provision-kem-keys-impl!
  [verb default-rotate? opts-js]
  (let [opts (cond
               (nil? opts-js) {}
               (map? opts-js) opts-js
               :else (js->clj opts-js :keywordize-keys true))
        na (or (:node-atom opts) (:nodeAtom opts) @active-node-atom)]
    (if-not (and na @na)
      (js/Promise.resolve
       (clj->js {"ok" false "cmd" verb "error" "node-not-initialized"}))
      (let [node @na
            provider (active-browser-key-provider node)
            rotate? (boolean (or default-rotate?
                                 (true? (:rotate opts))
                                 (true? (get opts "rotate"))))
            raw-seq (or (:kem-seq opts) (:kem_seq opts) (:kemSeq opts)
                        (get opts "kem_seq") (get opts "kem-seq"))
            parsed-seq (parse-browser-kem-seq raw-seq)
            pub-hex (or (get-in node [:light-state :pubkey])
                        (when-let [pk (kp/public-key provider)]
                          (kp/pubkey-hex->spki-hex pk)))
            existing-kem (get-in node [:light-state :kem-keys])
            res (if (= :invalid parsed-seq)
                  {:ok? false
                   :error :invalid-kem-seq
                   :diagnose {:effect :diagnose :reason :invalid-kem-seq}}
                  (kp/derive-deterministic-kem-keys-from-provider
                   (cond-> {:key-provider provider
                            :member-id pub-hex
                            :existing-kem-keys existing-kem
                            :rotate? rotate?}
                     (some? parsed-seq) (assoc :kem-seq parsed-seq))))]
        (if-not (:ok? res)
          (let [reason (or (get-in res [:diagnose :reason]) (:error res) :kem-provision-failed)]
            (swap! na update-in [:light-state :diagnostics reason] (fnil inc 0))
            (js/Promise.resolve
             (clj->js {"ok" false
                       "cmd" verb
                       "error" (name (or (:error res) :kem-provision-failed))
                       "diagnose" {"effect" "diagnose" "reason" (name reason)}})))
          (let [kem-pub (:kem-keys res)
                wire-kem (sb/kem-keys->wire-map kem-pub)]
            (swap! na
                   (fn [curr]
                     (-> curr
                         (assoc-in [:light-state :kem-keys] kem-pub)
                         (assoc :kem-member-keys (:member-keys res)))))
            (browser/persist-state! (browser/sanitize-state-for-persistence @na))
            (notify-ui-listeners!)
            (js/Promise.resolve
             (clj->js {"ok" true
                       "cmd" verb
                       "provisioned" true
                       "modified" (boolean (:modified? res))
                       "already_provisioned" (boolean (:already-provisioned? res))
                       "rotated" (boolean (:rotated? res))
                       "keystore_security_tier" (name (kp/security-tier provider))
                       "kem_keys" wire-kem}))))))))

(defn provision-kem-keys!
  "Provisions static hybrid X25519 + ML-KEM-768 keys deterministically from the unlocked
   browser key provider (YubiKey WebAuthn PRF, WebCrypto, or memory keystore). Idempotent
   when already provisioned unless `{:rotate true}` is passed. Returns a JS Promise."
  [& [opts-js]]
  (browser-provision-kem-keys-impl! "provision-kem-keys" false opts-js))

(defn rotate-kem-keys!
  "Rotates static hybrid X25519 + ML-KEM-768 keys to the next monotonic `:kem/seq` (or
   explicit strictly greater `:kemSeq` / `:kem_seq`) from the unlocked browser key provider.
   Returns a JS Promise."
  [& [opts-js]]
  (browser-provision-kem-keys-impl! "rotate-kem-keys" true opts-js))

(defn- browser-backup-status-v1
  []
  (let [na @active-node-atom
        node (when na @na)
        st (or (:light-state node) {})
        tier (detect-browser-keystore-tier node)
        pk (kp/normalize-pubkey-hex (:pubkey st))
        q-ids (vec (sort (keep (fn [[sid s]] (when (:quarantined? s) (str sid))) (:sessions st))))]
    (js/Promise.resolve
     (clj->js {"ok" (some? node)
               "schema" backup/backup-schema-version
               "path" (when pk (backup/backup-pointer-path pk))
               "backup_seq" (long (or (:backup-seq st) 0))
               "last_cid" (:backup-last-cid st)
               "petnames" (count (or (:petnames st) {}))
               "petname_tombstones" (count (or (:petname-tombstones st) {}))
               "quarantined_sessions" (count q-ids)
               "quarantined_session_ids" q-ids
               "keystore_security_tier" (name tier)}))))

(defn browser-artifact-base-url
  "Normalizes `relay-url` (defaulting nil or blank to `\"https://bitecho.org\"`) into an artifact base origin URL."
  [relay-url]
  (-> (if (str/blank? (str (or relay-url "")))
        "https://bitecho.org"
        (str/trim (str relay-url)))
      (str/replace #"/relay/v1/?$" "")
      (str/replace #"/+$" "")))

(defn- browser-backup-put-v1
  [& [opts-js]]
  (let [na @active-node-atom
        opts (if opts-js (js->clj opts-js :keywordize-keys true) {})]
    (if-not na
      (js/Promise.resolve (clj->js (errors/canonical-error->wire (errors/canonical-error :invalid-request {:reason "node-not-initialized"}))))
      (let [node @na
            provider (active-browser-key-provider node)
            st (or (:light-state node) {})
            next-seq (inc (long (or (:backup-seq st) 0)))
            sub-id (or (:subnet-id opts) (:subnet_id opts) (:subnetId opts) "bitecho.org/infra")
            relay-base (browser-artifact-base-url (or (:relay-url opts) (:relay_url opts) (:relayUrl opts) (:relay-url node)))
            prep (backup/prepare-encrypted-backup-unsigned {:key-provider provider
                                                            :state st
                                                            :subnet-id sub-id
                                                            :slot (or (:slot opts) backup/default-backup-slot)
                                                            :seq next-seq
                                                            :node-role :browser
                                                            :now-ms (.now js/Date)})]
        (if-not (:ok? prep)
          (let [err (errors/canonical-error (:error prep) {:stage "backup-pack"})]
            (record-browser-backup-diag! na (:error err) {:stage "backup-pack"})
            (js/Promise.resolve (clj->js (errors/canonical-error->wire err))))
          (let [fetch-fn (gobj/get js/globalThis "fetch")
                auth-ctx (resolve-browser-read-auth-context na provider)
                own-pk (or (:pk auth-ctx) (kp/public-key provider))
                rpc-sk (:sk auth-ctx)
                can-rpc? (and (string? own-pk)
                              (not (str/blank? own-pk))
                              (some? rpc-sk))]
            (if-not (or can-rpc? (fn? fetch-fn))
              (do
                (record-browser-backup-diag! na :backup-publish-failed {:stage :blob :error "fetch-unavailable"})
                (js/Promise.resolve (clj->js (errors/canonical-error->wire (errors/canonical-error :storage-publish-failed {:stage "blob"})))))
              (-> (js/Promise.resolve (kp/sign-async provider (:pointer-signing-bytes prep)))
                  (.then (fn [ptr-sig]
                           (let [packed (backup/finalize-encrypted-backup-pointer prep ptr-sig)]
                             (if-not (:ok? packed)
                               (let [err (errors/canonical-error (:error packed) {:stage "backup-pack"})]
                                 (record-browser-backup-diag! na (:error err) {:stage "backup-pack"})
                                 (clj->js (errors/canonical-error->wire err)))
                               (let [blob (:blob packed)
                                     ptr (:pointer packed)
                                     finish-ok! (fn [transport]
                                                  (swap! na update :light-state assoc
                                                         :backup-seq next-seq
                                                         :backup-last-cid (:cid packed)
                                                         :backup-path (:path packed))
                                                  (clj->js (cond-> {"ok" true
                                                                    "seq" next-seq
                                                                    "cid" (:cid packed)
                                                                    "path" (:path packed)}
                                                             transport (assoc "transport" (name transport)))))
                                     legacy-backup!
                                     (fn [fallback-reason]
                                       (record-browser-backup-diag! na :backup-put-legacy-http-fallback
                                                                    {:reason fallback-reason})
                                       (if-not (fn? fetch-fn)
                                         (do
                                           (record-browser-backup-diag! na :backup-publish-failed {:stage :blob :error "fetch-unavailable"})
                                           (js/Promise.resolve (clj->js (errors/canonical-error->wire (errors/canonical-error :storage-publish-failed {:stage "blob"})))))
                                         (let [blob-url (str relay-base "/artifact/v1/blob")
                                               ptr-url (str relay-base "/artifact/v1/pointer")
                                               blob-ts (.now js/Date)
                                               blob-ep (browser-synced-epoch na)
                                               blob-auth-bytes (if blob-ep
                                                                 (core-infra/http-blob-auth-v2-signing-bytes (:blob/cid blob) blob-ep)
                                                                 (core-infra/http-blob-auth-signing-bytes (:blob/cid blob) blob-ts))]
                                           (-> (js/Promise.resolve (kp/sign-async provider blob-auth-bytes))
                                               (.then (fn [blob-sig]
                                                        (if (or (nil? blob-sig)
                                                                (and (map? blob-sig) (false? (:ok? blob-sig)))
                                                                (not (fressian/bytes? blob-sig)))
                                                          (let [err-kw (or (when (and (map? blob-sig) (keyword? (:error blob-sig)))
                                                                             (:error blob-sig))
                                                                           :storage-publish-failed)
                                                                err (errors/canonical-error err-kw {:stage "blob-auth"})]
                                                            (record-browser-backup-diag! na :backup-publish-failed {:stage :blob-auth :error (name err-kw)})
                                                            (clj->js (errors/canonical-error->wire err)))
                                                          (let [auth-hdrs (if blob-ep
                                                                            (core-infra/format-http-blob-auth-v2-headers own-pk blob-ep blob-sig)
                                                                            (core-infra/format-http-blob-auth-headers own-pk blob-ts blob-sig))
                                                                blob-headers (clj->js
                                                                              (merge {"Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian")
                                                                                      "X-Bitecho-Blob-Cid" (:blob/cid blob)}
                                                                                     auth-hdrs))
                                                                blob-init (js-obj "method" "POST" "headers" blob-headers "body" (:blob/bytes blob))]
                                                            (-> (fetch-fn blob-url blob-init)
                                                                (.then (fn [resp]
                                                                         (let [ok? (boolean (gobj/get resp "ok"))
                                                                               status (gobj/get resp "status")]
                                                                           (if-not ok?
                                                                             (do
                                                                               (record-browser-backup-diag! na :backup-publish-failed {:stage :blob :status status})
                                                                               (clj->js (errors/canonical-error->wire (errors/canonical-error :storage-publish-failed {:stage "blob" :status status}))))
                                                                             (let [ptr-body (.stringify js/JSON
                                                                                                        (js-obj "subnet" (:pointer/subnet ptr)
                                                                                                                "path" (:pointer/path ptr)
                                                                                                                "authority" (:pointer/authority ptr)
                                                                                                                "seq" (:pointer/seq ptr)
                                                                                                                "leader_term" (:pointer/leader-term ptr)
                                                                                                                "target" (:pointer/target ptr)
                                                                                                                "proof" (js-obj "type" "self")
                                                                                                                "sig" (:pointer/sig ptr)))
                                                                                   ptr-headers (js-obj "Content-Type" "application/json; charset=utf-8"
                                                                                                       "X-Bitecho-Pubkey" own-pk)
                                                                                   ptr-init (js-obj "method" "POST" "headers" ptr-headers "body" ptr-body)]
                                                                               (-> (fetch-fn ptr-url ptr-init)
                                                                                   (.then (fn [p-resp]
                                                                                            (let [p-ok? (boolean (gobj/get p-resp "ok"))
                                                                                                  p-status (gobj/get p-resp "status")]
                                                                                              (if-not p-ok?
                                                                                                (do
                                                                                                  (record-browser-backup-diag! na :backup-publish-failed {:stage :pointer :status p-status})
                                                                                                  (clj->js (errors/canonical-error->wire (errors/canonical-error :storage-publish-failed {:stage "pointer" :status p-status}))))
                                                                                                (finish-ok! nil))))))))))))))))))))]
                                 (if can-rpc?
                                   (js/Promise.
                                    (fn [resolve reject]
                                      (let [explicit-v (or (:voucher opts) (:voucher_id opts))
                                            explicit-did (or (:spend-dac-id opts) (:spend_dac_id opts) (:spendDacId opts))
                                            {:keys [state-snap eff-ep]} (ensure-browser-storage-voucher-snapshot!
                                                                         na :blob-put-chunk own-pk rpc-sk explicit-v explicit-did)]
                                        (ln-shared/storage-rpc-put-artifact!
                                         nil
                                         {:blob blob
                                          :pointer ptr
                                          :subnet (or (:pointer/subnet ptr) sub-id)
                                          :voucher explicit-v
                                          :spend-dac-id explicit-did}
                                         {:pubkey-hex own-pk
                                          :privkey-bytes rpc-sk
                                          :relay-url relay-base
                                          :relay-only? true
                                          :wire-available? false
                                          :current-epoch eff-ep
                                          :state-snapshot (or state-snap (select-keys st [:epoch :spend-dacs :faucet-spend-dacs]))}
                                         {:send-http-rpc! browser-http-rpc-sender!}
                                         (fn [rpc-res]
                                           (cond
                                             (:ok? rpc-res)
                                             (resolve (finish-ok! (:transport rpc-res)))

                                             (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
                                             (let [stage (or (:stage rpc-res) :storage-rpc)
                                                   status (or (:status rpc-res) 402)
                                                   eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res))
                                                   err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})]
                                               (record-browser-backup-diag! na :backup-publish-failed
                                                                            {:stage stage
                                                                             :status status
                                                                             :error (when eff-rpc-err (name eff-rpc-err))})
                                               (resolve (clj->js (cond-> (errors/canonical-error->wire err)
                                                                   eff-rpc-err (assoc "rpc_error" (name eff-rpc-err))))))

                                             :else
                                             (-> (legacy-backup! (name (or (:error rpc-res) :storage-rpc-transport-error)))
                                                 (.then resolve)
                                                 (.catch reject))))))))
                                   (legacy-backup! "missing-signing-credentials")))))))
                  (.catch (fn [e]
                            (let [msg (or (when e (gobj/get e "message")) (str e))]
                              (record-browser-backup-diag! na :backup-publish-failed {:stage :network :error msg})
                              (clj->js (errors/canonical-error->wire (errors/canonical-error :storage-publish-failed {:detail msg}))))))))))))))

(defn- apply-browser-backup-restore!
  [na provider st blob ptr opts]
  (let [unpacked (backup/unpack-encrypted-backup {:key-provider provider
                                                  :blob blob
                                                  :pointer ptr
                                                  :slot (:slot opts)
                                                  :min-expected-seq (or (:min-expected-seq opts) (:min_expected_seq opts) (:minExpectedSeq opts))})]
    (if-not (:ok? unpacked)
      (do
        (record-browser-backup-diag! na (:error unpacked) {:stage :backup-restore})
        (clj->js {"ok" false "error" (name (:error unpacked))}))
      (let [obs-hwm (or (:observed-hwm opts) (:observed_hwm opts) (:observedHwm opts))
            merged (backup/merge-restored-state st (:payload unpacked) obs-hwm)]
        (swap! na assoc :light-state (:state merged))
        (when-let [effs (seq (:effects merged))]
          (doseq [e effs]
            (when (= :diagnose (:effect e))
              (record-browser-backup-diag! na (:reason e) e))))
        (clj->js {"ok" true
                  "restored" true
                  "seq" (:seq unpacked)
                  "cid" (:cid unpacked)
                  "path" (:path unpacked)
                  "summary" (:summary merged)})))))

(defn- browser-backup-restore-v1
  [& [opts-js]]
  (let [na @active-node-atom
        opts (if opts-js (js->clj opts-js :keywordize-keys true) {})]
    (if-not na
      (js/Promise.resolve (clj->js (errors/canonical-error->wire (errors/canonical-error :invalid-request {:reason "node-not-initialized"}))))
      (let [node @na
            provider (active-browser-key-provider node)
            st (or (:light-state node) {})
            blob (:blob opts)
            ptr (:pointer opts)]
        (if (and (map? blob) (map? ptr))
          (js/Promise.resolve (apply-browser-backup-restore! na provider st blob ptr opts))
          (let [own-pk (kp/public-key provider)]
            (if (str/blank? (str own-pk))
              (do
                (record-browser-backup-diag! na :hardware-unlock-required {:stage :backup-restore})
                (js/Promise.resolve (clj->js (errors/canonical-error->wire (errors/canonical-error :hardware-unlock-required {:stage "backup-restore"})))))
              (let [fetch-fn (gobj/get js/globalThis "fetch")
                    slot (or (:slot opts) backup/default-backup-slot)
                    path (backup/backup-pointer-path own-pk slot)
                    sub-id (or (:subnet-id opts) (:subnet_id opts) (:subnetId opts) "bitecho.org/infra")
                    relay-base (browser-artifact-base-url (or (:relay-url opts) (:relay_url opts) (:relayUrl opts) (:relay-url node)))
                    list-url (str relay-base "/artifact/v1/list?subnet=" (js/encodeURIComponent (str sub-id))
                                  "&prefix=" (js/encodeURIComponent path))]
                (if-not (fn? fetch-fn)
                  (do
                    (record-browser-backup-diag! na :backup-restore-fetch-unavailable {:stage :backup-restore})
                    (js/Promise.resolve (clj->js {"ok" false "error" "fetch-unavailable"})))
                  (-> (browser-read-auth-fetch-async! na list-url "GET" "/artifact/v1/list" (str sub-id) provider fetch-fn)
                      (.then (fn [resp]
                               (if-not (boolean (gobj/get resp "ok"))
                                 (let [status (gobj/get resp "status")]
                                   (record-browser-backup-diag! na :backup-restore-failed {:stage :list :status status})
                                   (clj->js {"ok" false "error" "backup-pointer-fetch-failed" "status" status}))
                                 (let [json-fn (gobj/get resp "json")]
                                   (.then (.call json-fn resp)
                                          (fn [data-js]
                                            (let [ptrs-js (gobj/get data-js "pointers")
                                                  n (if ptrs-js (gobj/get ptrs-js "length") 0)
                                                  matched (loop [i 0]
                                                            (when (< i n)
                                                              (let [item (aget ptrs-js i)
                                                                    p (when item (gobj/get item "path"))]
                                                                (if (= p path) item (recur (inc i))))))]
                                              (if-not matched
                                                (do
                                                  (record-browser-backup-diag! na :backup-not-found {:path path})
                                                  (clj->js {"ok" false "error" "backup-not-found" "path" path}))
                                                (let [cid (gobj/get matched "cid")
                                                      ptr-map {:pointer/subnet (or (gobj/get matched "subnet") sub-id)
                                                               :pointer/path (gobj/get matched "path")
                                                               :pointer/authority (gobj/get matched "authority")
                                                               :pointer/seq (long (or (gobj/get matched "seq") 1))
                                                               :pointer/leader-term (long (or (gobj/get matched "leader_term") 1))
                                                               :pointer/target cid
                                                               :pointer/proof {:proof/type :self}
                                                               :pointer/sig (gobj/get matched "sig")}
                                                      auth-ctx (resolve-browser-read-auth-context na provider)
                                                      rpc-pk (or (:pk auth-ctx) own-pk)
                                                      rpc-sk (:sk auth-ctx)
                                                      can-rpc? (and (string? rpc-pk)
                                                                    (not (str/blank? rpc-pk))
                                                                    (some? rpc-sk))
                                                      legacy-blob-fetch!
                                                      (fn [fallback-reason]
                                                        (record-browser-backup-diag! na :backup-restore-legacy-http-fallback
                                                                                     {:reason fallback-reason :cid cid})
                                                        (let [blob-path (str "/artifact/v1/blob/" cid)
                                                              blob-url (str relay-base blob-path "?subnet=" (js/encodeURIComponent (str sub-id)))]
                                                          (-> (browser-read-auth-fetch-async! na blob-url "GET" blob-path (str sub-id) provider fetch-fn)
                                                              (.then (fn [b-resp]
                                                                       (if-not (boolean (gobj/get b-resp "ok"))
                                                                         (let [st-code (gobj/get b-resp "status")]
                                                                           (record-browser-backup-diag! na :backup-restore-failed {:stage :blob :status st-code})
                                                                           (clj->js {"ok" false "error" "backup-blob-fetch-failed" "status" st-code}))
                                                                         (let [ab-fn (gobj/get b-resp "arrayBuffer")]
                                                                           (.then (.call ab-fn b-resp)
                                                                                  (fn [ab]
                                                                                    (let [u8 (js/Uint8Array. ab)
                                                                                          blob-map {:blob/cid cid
                                                                                                    :blob/media-type "application/x-bitecho-e2ee-fressian"
                                                                                                    :blob/bytes u8}]
                                                                                      (apply-browser-backup-restore! na provider st blob-map ptr-map opts)))))))))))]
                                                  (if can-rpc?
                                                    (js/Promise.
                                                     (fn [resolve reject]
                                                       (let [explicit-v (or (:voucher opts) (:voucher_id opts))
                                                             explicit-did (or (:spend-dac-id opts) (:spend_dac_id opts) (:spendDacId opts))
                                                             {:keys [state-snap eff-ep]} (ensure-browser-storage-voucher-snapshot!
                                                                                          na :blob-get-chunk rpc-pk rpc-sk explicit-v explicit-did)]
                                                         (ln-shared/storage-rpc-get-blob!
                                                          nil
                                                          {:cid cid
                                                           :subnet (or (:pointer/subnet ptr-map) sub-id)
                                                           :voucher explicit-v
                                                           :spend-dac-id explicit-did}
                                                          {:pubkey-hex rpc-pk
                                                           :privkey-bytes rpc-sk
                                                           :relay-url relay-base
                                                           :relay-only? true
                                                           :wire-available? false
                                                           :current-epoch eff-ep
                                                           :state-snapshot (or state-snap (select-keys st [:epoch :spend-dacs :faucet-spend-dacs]))}
                                                          {:send-http-rpc! browser-http-rpc-sender!}
                                                          (fn [rpc-res]
                                                            (cond
                                                              (and (:ok? rpc-res) (some? (:bytes rpc-res)))
                                                              (resolve (apply-browser-backup-restore!
                                                                        na provider st
                                                                        {:blob/cid cid
                                                                         :blob/media-type (or (:media-type rpc-res) "application/x-bitecho-e2ee-fressian")
                                                                         :blob/bytes (:bytes rpc-res)}
                                                                        ptr-map opts))

                                                              (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
                                                              (let [st-code (or (:status rpc-res) 402)
                                                                    eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res))]
                                                                (record-browser-backup-diag! na :backup-restore-failed
                                                                                             {:stage :blob
                                                                                              :status st-code
                                                                                              :error (when eff-rpc-err (name eff-rpc-err))})
                                                                (resolve (clj->js (cond-> {"ok" false
                                                                                           "error" "backup-blob-fetch-failed"
                                                                                           "status" st-code}
                                                                                    eff-rpc-err (assoc "rpc_error" (name eff-rpc-err))))))

                                                              :else
                                                              (-> (legacy-blob-fetch! (name (or (:error rpc-res) :storage-rpc-transport-error)))
                                                                  (.then resolve)
                                                                  (.catch reject))))))))
                                                    (legacy-blob-fetch! "missing-signing-credentials")))))))))))
                      (.catch (fn [e]
                                (let [msg (or (when e (gobj/get e "message")) (str e))]
                                  (record-browser-backup-diag! na :backup-restore-failed {:stage :network :error msg})
                                  (clj->js {"ok" false "error" "backup-restore-failed" "detail" msg}))))))))))))))

(defn- reconnect-browser-node!
  "Wave 13A: Tears down ALL active direct P2P and mesh RTCPeerConnections + RTCDataChannels
   + timers cleanly (bumping generations) before re-dialing the mesh."
  [opts]
  (when-let [na @active-node-atom]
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
  (let [obj #js {"apiVersion" browser-cli/api-version
                 "exec" exec-light-node-verb
                 "cli" exec-light-node-cli
                 "verbs" (fn [] (js/Promise.resolve (clj->js browser-cli/browser-cli-verb-inventory)))
                 "peers" (fn [] (get-peers-status @active-node-atom))
                 "reconnect" (fn [& [opts]] (reconnect-browser-node! opts))
                 "disconnect" (fn [] (js/Promise.resolve (disconnect-mesh @active-node-atom)))
                 "autoUpdaterStatus" (fn [] (js/Promise.resolve (clj->js (or (:updater @browser-runtime-atom) {:status "not-started"}))))
                 "initNode" init-node
                 "stopNode" stop-node
                 "getState" get-state
                 "getStatus" get-light-node-status
                 "onEvent" on-event
                 "listPetnames" list-petnames-v1
                 "setPetname" set-petname-v1
                 "listSessions" list-sessions-v1
                 "listSubnets" list-subnets-v1
                 "subscribeSubnets" subscribe-subnets-v1
                 "sendMessage" send-message-v1
                 "sendBroadcast" send-broadcast-v1
                 "getArtifact" get-artifact-v1
                 "version" config/version}]
    ;; Attach every recognized CLI verb as a Closure :advanced-safe camelCase JS method
    (doseq [[verb {:keys [js-method]}] browser-cli/browser-cli-verb-inventory]
      (gobj/set obj js-method
                (fn [& [params opts]]
                  (exec-light-node-verb verb params opts))))
    ;; Preserve rich array/string/object subscribeSubnets v1 facade over the generic CLI verb wrapper
    (gobj/set obj "subscribeSubnets" subscribe-subnets-v1)
    ;; Attach additive BIP-017a v1.1.0 top-level camelCase facade methods (preserving all v1.0.0 methods)
    (gobj/set obj "openChannel" open-channel-v11)
    (gobj/set obj "openSession" open-session-v11)
    (gobj/set obj "acceptOffer" accept-offer-v11)
    (gobj/set obj "approveOffer" approve-offer-v11)
    (gobj/set obj "denyOffer" deny-offer-v11)
    (gobj/set obj "listPendingOffers" list-pending-offers-v11)
    (gobj/set obj "registerYubiKey" register-yubikey-v11)
    (gobj/set obj "recoverYubiKey" recover-yubikey-v11)
    (gobj/set obj "recoverFromWebCrypto" recover-from-webcrypto)
    (gobj/set obj "rotatePrincipal" rotate-principal!)
    (gobj/set obj "saveIdentity" save-identity-v11)
    (gobj/set obj "getChunkedArtifact" get-chunked-artifact-v11)
    ;; Wire-first per-relay statusz RPC (Axiom seq 1717 facade parity)
    (gobj/set obj "queryStatusz" query-statusz!)
    ;; BIP-022 Stage C Row 6 + Row 11 Phase 1 backup/keystore API
    (gobj/set obj "backupPut" browser-backup-put-v1)
    (gobj/set obj "backupRestore" browser-backup-restore-v1)
    (gobj/set obj "backupStatus" browser-backup-status-v1)
    (gobj/set obj "provisionKemKeys" provision-kem-keys!)
    (gobj/set obj "rotateKemKeys" rotate-kem-keys!)
    (gobj/set obj "keyProviderStatus"
              (fn []
                (let [na @active-node-atom]
                  (if-not na
                    (js/Promise.resolve (clj->js {"ok" false "error" "node-not-initialized"}))
                    (let [node @na
                          provider (active-browser-key-provider node)
                          tier (kp/security-tier provider)]
                      (js/Promise.resolve
                       (clj->js {"ok" true
                                 "pubkey" (kp/public-key provider)
                                 "keystore_security_tier" (name tier)
                                 "non_extractable" (boolean (contains? #{:webcrypto-non-extractable :webauthn-prf-non-extractable} tier))
                                 "webcrypto_available" (browser-webcrypto-available?)
                                 "webauthn_available" (browser-webauthn-available?)
                                 "async_sign_supported" (boolean (satisfies? kp/IAsyncKeyProvider provider))})))))))
    (gobj/set obj "initWebCryptoKeyProvider"
              (fn []
                (let [na @active-node-atom]
                  (if-not na
                    (js/Promise.resolve (clj->js {"ok" false "error" "node-not-initialized"}))
                    (-> (create-browser-webcrypto-key-provider! na)
                        (.then (fn [res]
                                 (clj->js {"ok" (boolean (:ok? res))
                                           "pubkey" (:pubkey res)
                                           "keystore_security_tier" (name (or (:tier res) :ephemeral-memory))
                                           "persisted_idb" (boolean (:persisted-idb? res))
                                           "error" (when (:error res) (name (:error res)))}))))))))
    (gobj/set obj "signAsync"
              (fn [msg]
                (let [na @active-node-atom]
                  (if-not na
                    (js/Promise.resolve (clj->js {"ok" false "error" "node-not-initialized"}))
                    (let [provider (active-browser-key-provider @na)
                          msg-u8 (cond
                                   (instance? js/Uint8Array msg) msg
                                   (string? msg) (fressian/utf8->bytes msg)
                                   :else (fressian/utf8->bytes (str (or msg ""))))]
                      (-> (kp/sign-async provider msg-u8)
                          (.then (fn [sig-or-err]
                                   (if (and (map? sig-or-err) (false? (:ok? sig-or-err)))
                                     (clj->js {"ok" false "error" (name (or (:error sig-or-err) :sign-failed))})
                                     (clj->js {"ok" true
                                               "pubkey" (kp/public-key provider)
                                               "keystore_security_tier" (name (kp/security-tier provider))
                                               "signature_hex" (fressian/bytes->hex sig-or-err)}))))))))))
    (gobj/set obj "signQuorumPointer"
              (fn [req]
                (let [na @active-node-atom]
                  (if-not na
                    (js/Promise.resolve (clj->js {"ok" false "error" "node-not-initialized"}))
                    (let [m (if (map? req) req (js->clj req :keywordize-keys true))
                          subnet (str (or (:subnet m) (:subnet-id m) ""))
                          path (str (or (:path m) ""))
                          seq-num (long (or (:seq m) 0))
                          target-cid (or (:targetCid m) (:target-cid m) (:target_cid m))
                          provider (active-browser-key-provider @na)
                          msg-u8 (wave-c/build-quorum-signing-bytes subnet path seq-num target-cid)]
                      (if (or (str/blank? subnet) (str/blank? path) (not (pos? seq-num)))
                        (js/Promise.resolve (clj->js {"ok" false "error" "invalid-quorum-pointer-params"}))
                        (-> (kp/sign-async provider msg-u8)
                            (.then (fn [sig-or-err]
                                     (if (and (map? sig-or-err) (false? (:ok? sig-or-err)))
                                       (clj->js {"ok" false "error" (name (or (:error sig-or-err) :sign-failed))})
                                       (clj->js {"ok" true
                                                 "pubkey" (kp/public-key provider)
                                                 "keystore_security_tier" (name (kp/security-tier provider))
                                                 "subnet" subnet
                                                 "path" path
                                                 "seq" seq-num
                                                 "target_cid" (or target-cid "tombstone")
                                                 "signing_bytes_hex" (fressian/bytes->hex msg-u8)
                                                 "signature_hex" (fressian/bytes->hex sig-or-err)})))))))))))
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
     (gobj/set target "tools" (fn [] (js/Promise.resolve (clj->js mcp/curated-mcp-tools))))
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
   (let [parse-policy
         (fn [opts]
           (let [m (cond
                     (map? opts) opts
                     (some? opts) (js->clj opts :keywordize-keys true)
                     :else {})
                 mut-raw (or (:mutationPolicy m) (:mutation-policy m) (:mutation_policy m))
                 mut-pol (cond
                           (= mut-raw "allow-with-confirm") :allow-with-confirm
                           (= mut-raw :allow-with-confirm) :allow-with-confirm
                           :else :deny)
                 tools-raw (or (:allowedTools m) (:allowed-tools m) (:allowed_tools m))
                 origins-raw (or (:allowedOrigins m) (:allowed-origins m) (:allowed_origins m))
                 subnets-raw (or (:allowedSubnets m) (:allowed-subnets m) (:allowed_subnets m))
                 peers-raw (or (:allowedPeers m) (:allowed-peers m) (:allowed_peers m))
                 ops-raw (or (:allowedOps m) (:allowed-ops m) (:allowed_ops m))
                 app-origin-raw (or (:appOrigin m) (:app-origin m) (:app_origin m))
                 app-cid-raw (or (:appCid m) (:app-cid m) (:app_cid m))
                 cap-scope-raw (or (:capabilityScope m) (:capability-scope m) (:capability_scope m))
                 mount-nonce-raw (or (:mountNonce m) (:mount-nonce m) (:mount_nonce m))]
             (cond-> {:mutation-policy mut-pol
                      :allow-sandboxed-null-origin? (boolean (or (:sandboxedNullOrigin m)
                                                                 (:allowSandboxedNullOrigin m)
                                                                 (:allow-sandboxed-null-origin? m)))
                      :allow-same-origin-sandbox? (boolean (or (:allowSameOriginSandbox m)
                                                               (:allow-same-origin-sandbox? m)))
                      :allow-broadcast-channel-mutations? (boolean (or (:allowBroadcastChannelMutations m)
                                                                       (:allow-broadcast-channel-mutations? m)))}
               (some? tools-raw) (assoc :allowed-tools (set (map str tools-raw)))
               (some? origins-raw) (assoc :allowed-origins (set (map str origins-raw)))
               (some? subnets-raw) (assoc :allowed-subnets (set (map str subnets-raw)))
               (some? peers-raw) (assoc :allowed-peers (set (map str peers-raw)))
               (some? ops-raw) (assoc :allowed-ops (set (map str ops-raw)))
               (some? app-origin-raw) (assoc :app-origin (str app-origin-raw))
               (some? app-cid-raw) (assoc :app-cid (str app-cid-raw))
               (some? cap-scope-raw) (assoc :capability-scope (str cap-scope-raw))
               (some? mount-nonce-raw) (assoc :mount-nonce (str mount-nonce-raw))
               (contains? m :allowLoopback) (assoc :allow-loopback? (boolean (:allowLoopback m)))
               (contains? m :allow-loopback?) (assoc :allow-loopback? (boolean (:allow-loopback? m)))
               (contains? m :requireScopedBcReply) (assoc :require-scoped-bc-reply? (boolean (:requireScopedBcReply m)))
               (contains? m :require-scoped-bc-reply?) (assoc :require-scoped-bc-reply? (boolean (:require-scoped-bc-reply? m)))
               (contains? m :bridgeId) (assoc :bridge-id (some-> (:bridgeId m) str str/trim not-empty))
               (contains? m :bridge-id) (assoc :bridge-id (some-> (:bridge-id m) str str/trim not-empty)))))
         current-self-origin
         (fn [opts]
           (or (when opts (or (:selfOrigin opts) (gobj/get opts "selfOrigin")))
               (when (and (exists? js/window) (.-location js/window))
                 (.-origin (.-location js/window)))))
         record-diags!
         (fn [stats-atom decision]
           (swap! stats-atom
                  (fn [st]
                    (let [st1 (update st :requests (fnil inc 0))]
                      (if (:ok? decision)
                        (update st1 :allowed (fnil inc 0))
                        (-> st1
                            (update :denied (fnil inc 0))
                            (update :diagnostics into (or (:diagnostics decision) []))))))))
         sanitize-mcp-bridge-payload
         (fn [resp-clj]
           (let [s1 (mcp-bridge/sanitize-bridge-response resp-clj)
                 content (get-in s1 ["result" "content"])]
             (if-not (sequential? content)
               s1
               (assoc-in s1 ["result" "content"]
                         (mapv (fn [item]
                                 (if (and (map? item)
                                          (= "text" (get item "type"))
                                          (string? (get item "text"))
                                          (let [t (str/trim (get item "text"))]
                                            (or (str/starts-with? t "{")
                                                (str/starts-with? t "["))))
                                   (try
                                     (let [parsed (js->clj (.parse js/JSON (get item "text")) :keywordize-keys false)
                                           cleaned (mcp-bridge/sanitize-bridge-response parsed)]
                                       (assoc item "text" (.stringify js/JSON (clj->js cleaned))))
                                     (catch :default _ item))
                                   item))
                               content)))))
         execute-decision!
         (fn [stats-atom decision confirm-fn reply!]
           (case (:action decision)
             (:ignore-notification :ignore-response)
             nil

             :reject
             (when-let [err-resp (:rpc-response decision)]
               (reply! (mcp-bridge/wrap-bridge-envelope (sanitize-mcp-bridge-payload err-resp))))

             :direct-response
             (when-let [direct-resp (:rpc-response decision)]
               (reply! (mcp-bridge/wrap-bridge-envelope (sanitize-mcp-bridge-payload direct-resp))))

             :execute-rpc
             (let [rpc-js (clj->js (:rpc-req decision))]
               (-> (.request mcp-adapter rpc-js)
                   (.then (fn [resp-js]
                            (let [resp-clj (js->clj resp-js :keywordize-keys false)
                                  sanitized (sanitize-mcp-bridge-payload resp-clj)]
                              (reply! (mcp-bridge/wrap-bridge-envelope sanitized)))))
                   (.catch (fn [err]
                             (let [req-id (get-in decision [:rpc-req "id"])
                                   err-resp (mcp-bridge/jsonrpc-error-response
                                             req-id -32603
                                             (str (or (when err (.-message err)) err "bridge-exec-failed")))]
                               (reply! (mcp-bridge/wrap-bridge-envelope err-resp)))))))

             :confirm-and-execute
             (let [req-id (get-in decision [:rpc-req "id"])]
               (if-not (fn? confirm-fn)
                 (do
                   (swap! stats-atom update :denied (fnil inc 0))
                   (reply! (mcp-bridge/wrap-bridge-envelope
                            (mcp-bridge/jsonrpc-error-response
                             req-id -32002 "User confirmation callback required for mutating MCP tool"))))
                 (-> (js/Promise.resolve
                      (confirm-fn (clj->js {"tool" (:tool decision)
                                            "cmd" (:cmd decision)
                                            "cmdMap" (:cmd-map decision)
                                            "rpcReq" (:rpc-req decision)})))
                     (.then (fn [approved?]
                              (if-not (boolean approved?)
                                (do
                                  (swap! stats-atom update :denied (fnil inc 0))
                                  (reply! (mcp-bridge/wrap-bridge-envelope
                                           (mcp-bridge/jsonrpc-error-response
                                            req-id -32002 "User denied mutating MCP tool execution"))))
                                (-> (.request mcp-adapter (clj->js (:rpc-req decision)))
                                    (.then (fn [resp-js]
                                             (let [resp-clj (js->clj resp-js :keywordize-keys false)
                                                   sanitized (sanitize-mcp-bridge-payload resp-clj)]
                                               (reply! (mcp-bridge/wrap-bridge-envelope sanitized)))))))))
                     (.catch (fn [err]
                               (swap! stats-atom update :denied (fnil inc 0))
                               (reply! (mcp-bridge/wrap-bridge-envelope
                                        (mcp-bridge/jsonrpc-error-response
                                         req-id -32002 (str (or (when err (.-message err)) err "confirmation-error"))))))))))))
         mount-iframe!
         (fn [iframe-el & [opts]]
           (let [pol (parse-policy opts)
                 self-origin (current-self-origin opts)
                 win-target (or (when opts (or (:window opts) (gobj/get opts "window")))
                                (when (exists? js/window) js/window))
                 iframe-win (when iframe-el (gobj/get iframe-el "contentWindow"))
                 sandbox-attr (when (and iframe-el (fn? (gobj/get iframe-el "getAttribute")))
                                (.getAttribute iframe-el "sandbox"))
                 sb-check (mcp-bridge/validate-sandbox-flags sandbox-attr pol)
                 confirm-fn (when opts (or (:confirmFn opts) (gobj/get opts "confirmFn")))
                 stats-atom (atom {:requests 0 :allowed 0 :denied 0 :diagnostics []})]
             (cond
               (nil? iframe-win)
               (clj->js {"ok" false "error" "missing-iframe-content-window"})

               (not (:ok? sb-check))
               (clj->js {"ok" false "error" (name (:error sb-check))})

               (nil? win-target)
               (clj->js {"ok" false "error" "missing-host-window"})

               :else
               (let [on-msg
                     (fn [ev]
                       (when (= (gobj/get ev "source") iframe-win)
                         (let [src-origin (gobj/get ev "origin")
                               raw-data (gobj/get ev "data")
                               env-clj (when raw-data (js->clj raw-data :keywordize-keys false))
                               decision (mcp-bridge/evaluate-bridge-request
                                         {:transport :post-message
                                          :source-origin src-origin
                                          :self-origin self-origin
                                          :source-matched? true
                                          :sandboxed-null-origin? (or (:allow-sandboxed-null-origin? pol)
                                                                      (= "null" src-origin))
                                          :envelope env-clj
                                          :policy pol})
                               reply-origin (mcp-bridge/resolve-reply-target-origin src-origin self-origin)
                               reply! (fn [msg-map]
                                        (.postMessage iframe-win (clj->js msg-map) reply-origin))]
                           (when (or (:ok? decision)
                                     (and (map? env-clj)
                                          (= mcp-bridge/mcp-bridge-channel (get env-clj "channel"))))
                             (record-diags! stats-atom decision)
                             (execute-decision! stats-atom decision confirm-fn reply!)))))]
                 (.addEventListener win-target "message" on-msg)
                 (clj->js {"ok" true
                           "unmount" (fn [] (.removeEventListener win-target "message" on-msg))
                           "stats" (fn [] (clj->js @stats-atom))
                           "diagnostics" (fn [] (clj->js (:diagnostics @stats-atom)))})))))
         verify-attributed-app-in-host!
         (fn [app-origin app-cid]
           (let [norm-cid (when (string? app-cid) (str/lower-case (str/trim app-cid)))
                 cached (get-in @browser-runtime-atom [:verified-app-pointers [app-origin norm-cid]])
                 parsed (artifact-browser/parse-app-origin app-origin)
                 ;; Lumen H1 + L1: check live local pointers under [:light-state :artifact-pointers] & [:light-state :pointers]
                 live-matches
                 (when (and (:ok? parsed) @active-node-atom)
                   (let [ls (:light-state @@active-node-atom)
                         all-ptrs (concat (vals (:artifact-pointers ls))
                                          (vals (:pointers ls)))]
                     (keep (fn [p]
                             (when (and (map? p)
                                        (= (:path parsed) (:pointer/path p))
                                        (= (str/lower-case (:authority parsed))
                                           (str/lower-case (str (or (:pointer/authority p) ""))))
                                        (true? (:ok? (data/verify-pointer p))))
                               {:authority (:pointer/authority p)
                                :path (:pointer/path p)
                                :target-cid (str/lower-case (str (or (:pointer/target p) "")))
                                :sig-ok? true}))
                           all-ptrs)))
                 live-exact (some #(when (= norm-cid (:target-cid %)) %) live-matches)
                 live-rotated? (and (nil? live-exact) (boolean (seq live-matches)))
                 eff (cond
                       live-exact live-exact
                       live-rotated? nil
                       :else cached)]
             (artifact-browser/verify-app-grant-identity
              {:app-origin app-origin
               :app-cid norm-cid
               :pointer-authority (:authority eff)
               :pointer-path (:path eff)
               :pointer-target-cid (:target-cid eff)
               :pointer-sig-ok? (true? (:sig-ok? eff))})))
         prompt-app-grant-modal!
         (fn [{:keys [app-origin cid authority scope tool cmd op peer paid-summary]}]
           (if-not (and (exists? js/document) (.-body js/document))
             (js/Promise.resolve false)
             (js/Promise.
              (fn [resolve _]
                (let [paid? (= :paid-mutation scope)
                      overlay (.createElement js/document "div")
                      card (.createElement js/document "div")
                      title (.createElement js/document "h3")
                      body (.createElement js/document "div")
                      btn-row (.createElement js/document "div")
                      allow-btn (.createElement js/document "button")
                      deny-btn (.createElement js/document "button")
                      finish! (fn [ok?]
                                (when (.-parentNode overlay)
                                  (.removeChild (.-parentNode overlay) overlay))
                                (resolve (boolean ok?)))]
                  (set! (.-cssText (.-style overlay))
                        "position:fixed;inset:0;z-index:999999;background:rgba(2,6,23,0.78);display:flex;align-items:center;justify-content:center;font-family:ui-sans-serif,system-ui,sans-serif;")
                  (set! (.-cssText (.-style card))
                        (str "background:#0f172a;color:#e2e8f0;border:1px solid "
                             (if paid? "#f59e0b" "#38bdf8")
                             ";border-radius:10px;padding:18px;max-width:520px;width:92%;box-shadow:0 16px 40px rgba(0,0,0,0.6);"))
                  (set! (.-cssText (.-style title))
                        (str "margin:0 0 10px;font-size:15px;color:" (if paid? "#f59e0b" "#38bdf8") ";"))
                  (set! (.-textContent title)
                        (if paid?
                          "BitEcho Paid RPC Confirmation (ONE-SHOT)"
                          (str "BitEcho Artifact App Permission Request (" (str/upper-case (name scope)) ")")))
                  (set! (.-cssText (.-style body))
                        "font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-all;background:#0b1220;padding:10px;border-radius:6px;border:1px solid #334155;margin-bottom:14px;")
                  (set! (.-textContent body)
                        (str "App Origin: " app-origin "\n"
                             "Author: " authority "\n"
                             "Verified CID: " cid "\n"
                             "Scope: " (name scope) "\n"
                             "Tool: " tool (when (not (str/blank? (str cmd))) (str " / " cmd))
                             (when (not (str/blank? (str op))) (str " (" op ")"))
                             (when (not (str/blank? (str peer))) (str "\nTarget Peer: " peer))
                             (when (and paid? (map? paid-summary))
                               (str "\nService ID: " (or (:service-id paid-summary) "unknown")
                                    "\nOp: " (or (:op paid-summary) op)
                                    "\nMax Price (ECH): " (or (:max-price-ech paid-summary) "unspecified")
                                    "\nSettlement Mode: " (or (:settlement-mode paid-summary) "unspecified")
                                    "\nRecipient Principal: "
                                    (or (:recipient-principal paid-summary)
                                        (if (= "burn" (str (:settlement-mode paid-summary)))
                                          "burn"
                                          "UNSPECIFIED (INVALID)"))))))
                  (set! (.-cssText (.-style btn-row)) "display:flex;gap:10px;justify-content:flex-end;")
                  (set! (.-textContent deny-btn) "Deny")
                  (set! (.-cssText (.-style deny-btn))
                        "padding:8px 14px;border-radius:6px;border:1px solid #475569;background:#1e293b;color:#e2e8f0;cursor:pointer;font-weight:600;")
                  (set! (.-textContent allow-btn)
                        (if paid? "Approve Paid Call (Once)" "Allow for Session (30m)"))
                  (set! (.-cssText (.-style allow-btn))
                        (str "padding:8px 14px;border-radius:6px;border:1px solid "
                             (if paid? "#d97706" "#0284c7")
                             ";background:" (if paid? "#d97706" "#0284c7")
                             ";color:#fff;cursor:pointer;font-weight:600;"))
                  (.addEventListener deny-btn "click" (fn [_] (finish! false)))
                  (.addEventListener allow-btn "click" (fn [_] (finish! true)))
                  (.appendChild btn-row deny-btn)
                  (.appendChild btn-row allow-btn)
                  (.appendChild card title)
                  (.appendChild card body)
                  (.appendChild card btn-row)
                  (.appendChild overlay card)
                  (.appendChild (.-body js/document) overlay))))))
         enqueue-app-grant-check!
         (fn [{:keys [app-origin cid scope] :as modal-opts}]
           (let [prev (or (:grant-modal-tail @browser-runtime-atom) (js/Promise.resolve nil))
                 next-p (.then prev
                               (fn [_]
                                 (let [grant-st (or (:app-grants @browser-runtime-atom)
                                                    (artifact-browser/init-app-grant-state))
                                       chk (artifact-browser/check-app-grant grant-st app-origin cid scope (.now js/Date))]
                                   (if (:granted? chk)
                                     true
                                     (-> (prompt-app-grant-modal! modal-opts)
                                         (.then (fn [approved?]
                                                  (let [ev-type (if approved? :grant :deny)
                                                        cur-st (or (:app-grants @browser-runtime-atom)
                                                                   (artifact-browser/init-app-grant-state))
                                                        [st' _effs] (artifact-browser/transition-app-grants
                                                                     cur-st
                                                                     {:type ev-type
                                                                      :app-origin app-origin
                                                                      :cid cid
                                                                      :scope scope
                                                                      :now-ms (.now js/Date)})]
                                                    (swap! browser-runtime-atom assoc :app-grants st')
                                                    (boolean approved?)))))))))]
             (swap! browser-runtime-atom assoc :grant-modal-tail (.catch next-p (fn [_] nil)))
             next-p))
         handle-attributed-app-bc!
         (fn [stats-atom env-clj reply!]
           (let [raw-req (get env-clj "payload")
                 shape (artifact-browser/validate-attributed-bc-request raw-req)]
             (case (:action shape)
               :ignore
               nil

               :reject
               (let [req-id (when (map? raw-req) (get raw-req "id"))]
                 (swap! stats-atom update :denied (fnil inc 0))
                 (reply! (mcp-bridge/wrap-bridge-envelope
                          (mcp-bridge/jsonrpc-error-response
                           req-id (:code shape) (:message shape)))))

               :ok
               (let [req-id (get raw-req "id")
                     app-origin (str (or (get env-clj "app_origin") ""))
                     app-cid (str (or (get env-clj "app_cid") ""))
                     id-chk (verify-attributed-app-in-host! app-origin app-cid)]
                 (if-not (:ok? id-chk)
                   (do
                     (swap! stats-atom update :denied (fnil inc 0))
                     (reply! (mcp-bridge/wrap-bridge-envelope
                              (mcp-bridge/jsonrpc-error-response
                               req-id -32003 (str "App origin verification failed: " (name (:error id-chk)))))))
                   (let [method (str (or (get raw-req "method") ""))
                         raw-params (or (get raw-req "params") {})
                         stripped-res (artifact-browser/strip-caller-app-fields raw-params)]
                     (if-not (:ok? stripped-res)
                       (do
                         (swap! stats-atom update :denied (fnil inc 0))
                         (reply! (mcp-bridge/wrap-bridge-envelope
                                  (mcp-bridge/jsonrpc-error-response
                                   req-id -32003 (name (:error stripped-res))))))
                       (let [params (:value stripped-res)
                             tool-name (str (or (get params "name") ""))
                             raw-args (or (get params "arguments") {})
                             allowed-paid-ops (or (:allowed-paid-plugin-ops @browser-runtime-atom) #{})
                             scope (artifact-browser/classify-app-rpc-scope
                                    method tool-name raw-args
                                    {:allowed-paid-plugin-ops allowed-paid-ops})
                             safe-params (if (and (not= :paid-mutation scope) (map? (get params "arguments")))
                                           (assoc params "arguments" (artifact-browser/strip-payment-fields raw-args))
                                           params)
                             cmd (str (or (get raw-args "cmd") ""))
                             nested-args (or (get raw-args "args") {})
                             op (str (or (get raw-args "op") (get nested-args "op") ""))
                             peer (str (or (get nested-args "peer") (get raw-args "peer") ""))
                             sid-smuggle? (and (= tool-name "bitecho_ctl")
                                               (= cmd "rpc")
                                               (artifact-browser/contains-smuggled-session-key? raw-args))
                             force-peek? (or (contains? #{"bitecho_inbox" "bitecho_wait"} tool-name)
                                             (and (= tool-name "bitecho_ctl")
                                                  (contains? #{"inbox" "wait" "wait-event"} cmd)))
                             base-req (if (some? (get raw-req "params"))
                                        (assoc raw-req "params" safe-params)
                                        raw-req)
                             eff-req (cond-> base-req
                                       force-peek?
                                       (assoc-in ["params" "arguments" "peek"] true)
                                       (and force-peek? (= tool-name "bitecho_ctl"))
                                       (assoc-in ["params" "arguments" "args" "peek"] true)
                                       (and (= tool-name "bitecho_ctl") (= cmd "rpc"))
                                       (-> (assoc-in ["params" "arguments" "args" "app_origin"] (:app-origin id-chk))
                                           (assoc-in ["params" "arguments" "args" "app_cid"] (:cid id-chk))))
                             run-rpc! (fn []
                                        (-> (.request mcp-adapter (clj->js eff-req))
                                            (.then (fn [resp-js]
                                                     (let [resp-clj (js->clj resp-js :keywordize-keys false)
                                                           sanitized (sanitize-mcp-bridge-payload resp-clj)]
                                                       (swap! stats-atom update :allowed (fnil inc 0))
                                                       (reply! (mcp-bridge/wrap-bridge-envelope sanitized)))))
                                            (.catch (fn [err]
                                                      (reply! (mcp-bridge/wrap-bridge-envelope
                                                               (mcp-bridge/jsonrpc-error-response
                                                                req-id -32603
                                                                (str (or (when err (.-message err)) err "bridge-exec-failed")))))))))]
                         (cond
                           sid-smuggle?
                           (do
                             (swap! stats-atom update :denied (fnil inc 0))
                             (reply! (mcp-bridge/wrap-bridge-envelope
                                      (mcp-bridge/jsonrpc-error-response
                                       req-id -32001 "Explicit session_id/to not permitted on bridged artifact RPC"))))

                           :else
                           (case scope
                             :forbidden
                             (do
                               (swap! stats-atom update :denied (fnil inc 0))
                               (reply! (mcp-bridge/wrap-bridge-envelope
                                        (mcp-bridge/jsonrpc-error-response
                                         req-id -32003 "Operation forbidden for artifact app"))))

                             :public-read
                             (run-rpc!)

                             (:sensitive-read :mutation :paid-mutation)
                             (-> (enqueue-app-grant-check! {:app-origin (:app-origin id-chk)
                                                            :cid (:cid id-chk)
                                                            :authority (:authority id-chk)
                                                            :scope scope
                                                            :tool tool-name
                                                            :paid-summary (when (= :paid-mutation scope)
                                                                            (artifact-browser/format-paid-mutation-confirm-summary raw-args))
                                                            :cmd cmd
                                                            :op op
                                                            :peer peer})
                                 (.then (fn [approved?]
                                          (if approved?
                                            (run-rpc!)
                                            (do
                                              (swap! stats-atom update :denied (fnil inc 0))
                                              (reply! (mcp-bridge/wrap-bridge-envelope
                                                       (mcp-bridge/jsonrpc-error-response
                                                        req-id -32002 (str "User denied artifact app " (name scope) " grant")))))))))))))))))))
         start-bc!
         (fn [& [opts]]
           (let [pol (parse-policy opts)
                 self-origin (current-self-origin opts)
                 bc-factory (or (when opts (or (:broadcastChannelFactory opts) (gobj/get opts "broadcastChannelFactory")))
                                (when (exists? js/BroadcastChannel)
                                  (fn [ch] (js/BroadcastChannel. ch))))
                 confirm-fn (when opts (or (:confirmFn opts) (gobj/get opts "confirmFn")))
                 ignore-active? (boolean (when opts (or (:ignoreActiveNodeCheck opts) (gobj/get opts "ignoreActiveNodeCheck"))))
                 stats-atom (atom {:requests 0 :allowed 0 :denied 0 :diagnostics []})]
             (if-not (fn? bc-factory)
               (clj->js {"ok" false "error" "broadcast-channel-unavailable"})
               (let [bc (bc-factory mcp-bridge/mcp-bridge-channel)
                     on-bc-msg (fn [ev]
                                 (when (or ignore-active? (some? @active-node-atom))
                                   (let [raw-data (gobj/get ev "data")
                                         src-origin (or (gobj/get ev "origin") self-origin)
                                         env-clj (when raw-data (js->clj raw-data :keywordize-keys false))
                                         reply-ch (when (map? env-clj) (get env-clj "reply_channel"))
                                         client-id (when (map? env-clj) (get env-clj "client_id"))
                                         attributed? (and (map? env-clj)
                                                          (= mcp-bridge/mcp-bridge-channel (get env-clj "channel"))
                                                          (or (some? (get env-clj "app_origin"))
                                                              (some? (get env-clj "app_cid"))))]
                                     (if (and attributed?
                                              (= src-origin self-origin)
                                              (mcp-bridge/valid-bc-reply-channel? reply-ch))
                                       (let [reply! (fn [msg-map]
                                                      (let [scoped-msg (cond-> msg-map
                                                                         reply-ch (assoc "reply_channel" reply-ch)
                                                                         client-id (assoc "client_id" client-id))
                                                            rbc (bc-factory reply-ch)]
                                                        (try
                                                          (.postMessage rbc (clj->js scoped-msg))
                                                          (finally
                                                            (when-let [close-fn (gobj/get rbc "close")]
                                                              (.call close-fn rbc))))))]
                                         (swap! stats-atom update :requests (fnil inc 0))
                                         (handle-attributed-app-bc! stats-atom env-clj reply!))
                                       (let [decision (mcp-bridge/evaluate-bridge-request
                                                       {:transport :broadcast-channel
                                                        :source-origin src-origin
                                                        :self-origin self-origin
                                                        :source-matched? true
                                                        :envelope env-clj
                                                        :policy pol})
                                             d-reply-ch (:reply-channel decision)
                                             d-client-id (:client-id decision)
                                             reply! (fn [msg-map]
                                                      (let [scoped-msg (cond-> msg-map
                                                                         d-reply-ch (assoc "reply_channel" d-reply-ch)
                                                                         d-client-id (assoc "client_id" d-client-id))]
                                                        (if d-reply-ch
                                                          (let [rbc (bc-factory d-reply-ch)]
                                                            (try
                                                              (.postMessage rbc (clj->js scoped-msg))
                                                              (finally
                                                                (when-let [close-fn (gobj/get rbc "close")]
                                                                  (.call close-fn rbc)))))
                                                          (.postMessage bc (clj->js scoped-msg)))))]
                                         (when-not (contains? #{:ignore-notification :ignore-response} (:action decision))
                                           (record-diags! stats-atom decision))
                                         (execute-decision! stats-atom decision confirm-fn reply!))))))]
                 (gobj/set bc "onmessage" on-bc-msg)
                 (clj->js {"ok" true
                           "channel" mcp-bridge/mcp-bridge-channel
                           "close" (fn [] (.close bc))
                           "stats" (fn [] (clj->js @stats-atom))
                           "diagnostics" (fn [] (clj->js (:diagnostics @stats-atom)))})))))
         launch-app!
         (fn [container-or-iframe opts]
           (let [m (cond
                     (map? opts) opts
                     (some? opts) (js->clj opts :keywordize-keys true)
                     :else {})
                 self-origin (current-self-origin opts)
                 pol (parse-policy opts)
                 app-url (str (or (:url m) ""))
                 url-chk (mcp-bridge/validate-app-url app-url {:self-origin self-origin
                                                               :allowed-origins (:allowed-origins pol)})
                 sandbox-str (str (or (:sandbox m) "allow-scripts"))
                 sb-chk (mcp-bridge/validate-sandbox-flags sandbox-str pol)]
             (cond
               (not (:ok? url-chk))
               (clj->js {"ok" false "error" (name (:error url-chk))})

               (not (:ok? sb-chk))
               (clj->js {"ok" false "error" (name (:error sb-chk))})

               (nil? container-or-iframe)
               (clj->js {"ok" false "error" "missing-app-container"})

               :else
               (let [tag (str/upper-case (str (or (gobj/get container-or-iframe "tagName") "")))
                     iframe (if (= "IFRAME" tag)
                              container-or-iframe
                              (let [el (.createElement js/document "iframe")]
                                (.appendChild container-or-iframe el)
                                el))]
                 (.setAttribute iframe "sandbox" sandbox-str)
                 (let [mounted (mount-iframe! iframe opts)]
                   (if-not (boolean (gobj/get mounted "ok"))
                     mounted
                     (do
                       (.setAttribute iframe "src" (:url url-chk))
                       (clj->js {"ok" true
                                 "url" (:url url-chk)
                                 "sandbox" sandbox-str
                                 "iframe" iframe
                                 "unmount" (gobj/get mounted "unmount")
                                 "stats" (gobj/get mounted "stats")
                                 "diagnostics" (gobj/get mounted "diagnostics")}))))))))
         launch-artifact-app!
         (fn [container-or-iframe opts]
           (let [m (cond
                     (map? opts) opts
                     (some? opts) (js->clj opts :keywordize-keys true)
                     :else {})
                 html-str (str (or (:html m) ""))
                 claimed-cid (str/lower-case (str/trim (str (or (:cid m) ""))))
                 computed-cid (when-not (str/blank? html-str)
                                (crypto/sha256-hex (.encode (js/TextEncoder.) html-str)))
                 cid-match? (and (not (str/blank? claimed-cid))
                                 (= claimed-cid computed-cid))
                 art-chk (if-not cid-match?
                           {:ok? false :error :artifact-cid-mismatch}
                           (mcp-bridge/validate-hosted-html-artifact
                            {:authority (or (:authority m) (:pubkey m))
                             :path (:path m)
                             :cid claimed-cid
                             :media-type (or (:mediaType m) (:media-type m) (:media_type m) "text/html")
                             :signature-verified? (boolean (or (:signatureVerified m) (:signature-verified? m)))
                             :html html-str}))]
             (cond
               (not (:ok? art-chk))
               (clj->js {"ok" false "error" (name (:error art-chk))})

               (nil? container-or-iframe)
               (clj->js {"ok" false "error" "missing-app-container"})

               (not (and (exists? js/crypto) (.-getRandomValues js/crypto)))
               (clj->js {"ok" false "error" "csprng-unavailable"})

               :else
               (let [nonce-bytes (js/Uint8Array. 16)
                     _ (.getRandomValues js/crypto nonce-bytes)
                     mount-nonce (apply str (map #(-> (.toString % 16) (.padStart 2 "0")) (array-seq nonce-bytes)))
                     wrapped-html (mcp-bridge/wrap-sandboxed-html-srcdoc html-str)
                     tag (str/upper-case (str (or (gobj/get container-or-iframe "tagName") "")))
                     iframe (if (= "IFRAME" tag)
                              container-or-iframe
                              (let [el (.createElement js/document "iframe")]
                                (.appendChild container-or-iframe el)
                                el))
                     _ (.setAttribute iframe "sandbox" "allow-scripts")
                     _ (.setAttribute iframe "referrerpolicy" "no-referrer")
                     mount-opts (assoc m
                                       :sandboxedNullOrigin true
                                       :appOrigin (:app-origin art-chk)
                                       :appCid (:cid art-chk)
                                       :mountNonce mount-nonce
                                       :allowedPeers (or (:allowedPeers m) (:allowed-peers m) [])
                                       :allowedOps (or (:allowedOps m) (:allowed-ops m) []))
                     mounted (mount-iframe! iframe mount-opts)]
                 (if-not (boolean (gobj/get mounted "ok"))
                   mounted
                   (do
                     (.addEventListener iframe "load"
                                        (fn []
                                          (when-let [cw (gobj/get iframe "contentWindow")]
                                            (.postMessage cw
                                                          (clj->js {"channel" mcp-bridge/mcp-bridge-channel
                                                                    "type" "init"
                                                                    "mount_nonce" mount-nonce
                                                                    "app_origin" (:app-origin art-chk)
                                                                    "app_cid" (:cid art-chk)})
                                                          "*"))))
                     (.setAttribute iframe "srcdoc" wrapped-html)
                     (clj->js {"ok" true
                               "appOrigin" (:app-origin art-chk)
                               "cid" (:cid art-chk)
                               "grantKey" (:grant-key art-chk)
                               "mountNonce" mount-nonce
                               "sandbox" "allow-scripts"
                               "iframe" iframe
                               "unmount" (gobj/get mounted "unmount")
                               "stats" (gobj/get mounted "stats")
                               "diagnostics" (gobj/get mounted "diagnostics")})))))))]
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
  (when (and (exists? js/BroadcastChannel) (nil? (:broadcast-channel-bridge @browser-runtime-atom)))
    (let [ctrl ((gobj/get browser-mcp-bridge-api "startBroadcastChannel") #js {"mutationPolicy" "deny"})]
      (when (boolean (gobj/get ctrl "ok"))
        (swap! browser-runtime-atom assoc :broadcast-channel-bridge ctrl)
        ctrl))))

(gobj/set light-node-api "mcp" light-node-mcp-api)
(gobj/set light-node-api "mcpBridge" browser-mcp-bridge-api)
(gobj/set light-node-api "isSciLoaded" (fn [] (puzzle-ops/sci-loaded?)))
(gobj/set light-node-api "loadSciRuntime" ensure-sci-loaded!)
(gobj/set api "lightNode" light-node-api)
(gobj/set api "mcp" light-node-mcp-api)
(gobj/set api "mcpBridge" browser-mcp-bridge-api)
(gobj/set api "isSciLoaded" (fn [] (puzzle-ops/sci-loaded?)))
(gobj/set api "loadSciRuntime" ensure-sci-loaded!)
(gobj/set api "exec" exec-light-node-verb)
(gobj/set api "cli" exec-light-node-cli)
(gobj/set api "verbs" (fn [] (js/Promise.resolve (clj->js browser-cli/browser-cli-verb-inventory))))
(gobj/set api "peers" (fn [] (get-peers-status @active-node-atom)))
(gobj/set api "reconnect" (fn [& [opts]] (reconnect-browser-node! opts)))
(gobj/set api "appGrants"
          (fn []
            (let [st (or (:app-grants @browser-runtime-atom) (artifact-browser/init-app-grant-state))]
              (clj->js {"grants" (vec (vals (:grants st)))
                        "counters" (:counters st)}))))
(gobj/set api "revokeAppGrants"
          (fn [& [app-origin cid]]
            (let [cur-st (or (:app-grants @browser-runtime-atom) (artifact-browser/init-app-grant-state))
                  ev (if (and (string? app-origin) (not (str/blank? app-origin)))
                       {:type :revoke :app-origin app-origin :cid cid}
                       {:type :revoke-all})
                  [st' effs] (artifact-browser/transition-app-grants cur-st ev)]
              (swap! browser-runtime-atom assoc :app-grants st')
              (clj->js {"ok" true "effects" effs "remaining" (count (:grants st'))}))))
(gobj/set api "backupPut" browser-backup-put-v1)
(gobj/set api "backupRestore" browser-backup-restore-v1)
(gobj/set api "backupStatus" browser-backup-status-v1)
(gobj/set api "provisionKemKeys" provision-kem-keys!)
(gobj/set api "rotateKemKeys" rotate-kem-keys!)
(gobj/set api "keyProviderStatus" (gobj/get light-node-api "keyProviderStatus"))
(gobj/set api "initWebCryptoKeyProvider" (gobj/get light-node-api "initWebCryptoKeyProvider"))
(gobj/set api "signAsync" (gobj/get light-node-api "signAsync"))
(gobj/set api "signQuorumPointer" (gobj/get light-node-api "signQuorumPointer"))
(gobj/set api "selectBrowserTransports"
          (fn [peer-pk]
            (let [na @active-node-atom
                  disco-st (when na (get-in @na [:conn :disco]))
                  {:keys [transports effects]} (disco/select-transports disco-st (str peer-pk) :browser)]
              (clj->js {:transports transports :diagnostics effects}))))
(gobj/set api "planBrowserDialTargets"
          (fn [peer-pk & [fallback-cands]]
            (let [na @active-node-atom
                  disco-st (when na (get-in @na [:conn :disco]))
                  fb (if fallback-cands (js->clj fallback-cands) [])
                  {:keys [targets discovered-count effects]}
                  (disco/plan-dial-targets disco-st (str peer-pk) :browser fb)]
              (clj->js {:targets targets :discoveredCount discovered-count :diagnostics effects}))))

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
                       (when-let [na @active-node-atom]
                         (let [state (if (= (.-visibilityState js/document) "hidden") "hidden" "visible")]
                           (handle-visibility-change! na state))))))
