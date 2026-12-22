(ns bitecho.light-node.core
  "Pure Sans-IO protocol state reducer for the Bitecho light node.
   Handles command processing, sealed channel establishment, anti-replay,
   epoch skew tolerance, and Wire/JSONL conversions without side effects.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.burn :as burn]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.correlate :as rpc-correlate]
            [bitecho.rpc.service-gateway :as service-gw]
            [clojure.string :as str]
            #?(:cljs [bitecho.sieve.core :as sieve])
            #?(:clj [bitecho.shell.agent-sim :as agent-sim])
            #?(:clj [bitecho.shell.mesh :as mesh])))

(def ^:private bytes? fressian/bytes?)

(defn- math-abs [n]
  #?(:clj (Math/abs (long n))
     :cljs (js/Math.abs n)))

(defn- now-utc-ms []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

;; -----------------------------------------------------------------------------
;; BIP-059-S6-7b (Wave 8B): Delegated Shims -> `bitecho.hub.persistence`
;; -----------------------------------------------------------------------------

(def freeze-payload
  "Delegates to `hub-pers/freeze-payload`."
  hub-pers/freeze-payload)

(def thaw-payload
  "Delegates to `hub-pers/thaw-payload`."
  hub-pers/thaw-payload)

(def invalidate-stale-p2p-sessions
  "Delegated to `bitecho.hub.messaging/invalidate-stale-p2p-sessions`."
  hub-pers/invalidate-stale-p2p-sessions)

(def inline-blob-state-keys
  "Delegates to `hub-pers/inline-blob-state-keys`."
  hub-pers/inline-blob-state-keys)

(def sanitize-core-state-for-persistence
  "Delegates to `hub-pers/sanitize-core-state-for-persistence`."
  hub-pers/sanitize-core-state-for-persistence)

(def strip-sensitive-keys
  "Delegates to `hub-pers/strip-sensitive-keys`."
  hub-pers/strip-sensitive-keys)

(def extract-legacy-inline-blobs
  "Delegates to `hub-pers/extract-legacy-inline-blobs`."
  hub-pers/extract-legacy-inline-blobs)

(def dedup-light-state-for-persistence
  "Delegates to `hub-pers/dedup-light-state-for-persistence`."
  hub-pers/dedup-light-state-for-persistence)

(def hydrate-light-state-after-decode
  "Delegates to `hub-pers/hydrate-light-state-after-decode`."
  hub-pers/hydrate-light-state-after-decode)

(def should-attempt-inband-chain-state-fallback?
  "Delegates to `hub-pers/should-attempt-inband-chain-state-fallback?`."
  hub-pers/should-attempt-inband-chain-state-fallback?)

(def bootstrap-relay-urls
  "Delegates to `hub-pers/bootstrap-relay-urls`."
  hub-pers/bootstrap-relay-urls)

(def encode-light-state
  "Delegates to `hub-pers/encode-light-state`."
  hub-pers/encode-light-state)

(def legacy-v0238-state?
  "Delegates to `hub-pers/legacy-v0238-state?`."
  hub-pers/legacy-v0238-state?)

(def migrate-light-state
  "Delegates to `hub-pers/migrate-light-state`."
  hub-pers/migrate-light-state)

(def decode-light-state
  "Delegates to `hub-pers/decode-light-state`."
  hub-pers/decode-light-state)

(def current-wire-version
  "Delegates to `hub-pers/current-wire-version`."
  hub-pers/current-wire-version)

(def min-supported-wire-version
  "Delegates to `hub-pers/min-supported-wire-version`."
  hub-pers/min-supported-wire-version)

(def max-supported-wire-version
  "Delegates to `hub-pers/max-supported-wire-version`."
  hub-pers/max-supported-wire-version)

(def current-wire-format
  "Delegates to `hub-pers/current-wire-format`."
  hub-pers/current-wire-format)

(def supported-wire-formats
  "Delegates to `hub-pers/supported-wire-formats`."
  hub-pers/supported-wire-formats)

(def reserved-wire-formats
  "Delegates to `hub-pers/reserved-wire-formats`."
  hub-pers/reserved-wire-formats)

(def rolling-upgrade-compatible?
  "Delegates to `hub-pers/rolling-upgrade-compatible?`."
  hub-pers/rolling-upgrade-compatible?)

(def check-wire-format-compatibility
  "Delegates to `hub-pers/check-wire-format-compatibility`."
  hub-pers/check-wire-format-compatibility)

(declare handle-wire-payload enqueue-actionable-events build-session-ack-envelope)

(defn- wrap-agent-event
  ([event pubkey privkey]
   (wrap-agent-event event pubkey privkey nil))
  ([event pubkey privkey dac]
   (let [sub-id (str (or (:subnet-id event) "global"))]
     (if (or (nil? privkey) (= :defer-crypto privkey))
       (let [clean (dissoc event :sender :sender-pubkey-bytes :rng)
             effective-dac (or dac (:dac event))
             base (cond-> {:protocol-version current-wire-version
                           :wire-format current-wire-format
                           :subnet-id sub-id
                           :agent-pubkey pubkey
                           :event clean}
                    effective-dac (assoc :dac effective-dac))]
         (assoc base :crypto-effect {:effect :sign-and-emit
                                     :sender pubkey
                                     :signing-payload [(or pubkey "") (crypto/canonicalize-agent-event clean)]
                                     :signature-field :signature
                                     :envelope base}))
       #?(:clj (mesh/wrap-agent-event event pubkey privkey dac)
          :cljs (let [clean (dissoc event :sender :sender-pubkey-bytes :rng)
                      sb (crypto/canonical-signing-bytes [(or pubkey "") (crypto/canonicalize-agent-event clean)])
                      sig (crypto/sign privkey sb)
                      sig-hex (if (string? sig) sig (basalt/bytes->hex sig))
                      effective-dac (or dac (:dac event))]
                  (cond-> {:protocol-version current-wire-version
                           :wire-format current-wire-format
                           :subnet-id sub-id
                           :agent-pubkey pubkey
                           :event clean
                           :signature sig-hex}
                    effective-dac (assoc :dac effective-dac))))))))

(defn build-gossip-envelope
  "Builds and signs a `:receive-gossip` agent envelope across JVM and ClojureScript."
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount]
   (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount "global"))
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id]
   #?(:clj (agent-sim/build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id)
      :cljs (let [pub-bytes (if (fressian/bytes? sender-pub-hex) sender-pub-hex (basalt/hex->bytes sender-pub-hex))
                  pub-hex (if (string? sender-pub-hex) sender-pub-hex (basalt/bytes->hex sender-pub-hex))
                  sieve-msg (sieve/wrap-message payload-bytes sender-priv-bytes pub-bytes burn-amount)
                  message-id (basalt/bytes->hex (crypto/sha256 payload-bytes))
                  agent-event {:type :receive-gossip
                               :subnet-id (str (or subnet-id "global"))
                               :message (assoc sieve-msg :message-id message-id)}]
              (wrap-agent-event agent-event pub-hex sender-priv-bytes)))))

(defn build-principal-rotate-envelope
  "Builds and signs a `:principal-rotate` agent envelope carrying a §2.4 dual-PoP rotation record."
  [sender-pub-hex sender-priv-bytes subnet-id record]
  (wrap-agent-event {:type :principal-rotate
                     :subnet-id (str (or subnet-id "devnet.bitecho.org"))
                     :record record}
                    sender-pub-hex
                    sender-priv-bytes))

(defn build-home-set-envelope
  "Builds a signed `:register-home-set` agent envelope across JVM and ClojureScript."
  ([agent-pub-hex agent-priv-bytes candidates price epoch]
   (build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch nil nil))
  ([agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd]
   #?(:clj (agent-sim/build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd)
      :cljs (let [candidate-maps (mapv (fn [c] (if (map? c) (assoc c :price (or (:price c) price)) {:node-id c :price price})) candidates)
                  event (cond-> {:type :register-home-set
                                 :callee agent-pub-hex
                                 :candidates candidate-maps
                                 :price price
                                 :price-max price
                                 :epoch epoch}
                          (and ice-ufrag ice-pwd) (assoc :ice-ufrag ice-ufrag :ice-pwd ice-pwd))]
              (wrap-agent-event event agent-pub-hex agent-priv-bytes)))))

(def check-wire-version-compatibility
  "Delegates to `hub-pers/check-wire-version-compatibility`."
  hub-pers/check-wire-version-compatibility)

(def safe-map-get
  "Delegates to `hub-pers/safe-map-get`."
  hub-pers/safe-map-get)

(def delivery-ring-max-entries
  "Delegates to `hub-pers/delivery-ring-max-entries`."
  hub-pers/delivery-ring-max-entries)

(def delivery-ring-max-entry-bytes
  "Delegates to `hub-pers/delivery-ring-max-entry-bytes`."
  hub-pers/delivery-ring-max-entry-bytes)

(def broadcast-seen-max-entries
  "Delegates to `hub-pers/broadcast-seen-max-entries`."
  hub-pers/broadcast-seen-max-entries)

(def inbox-max-entries
  "Delegates to `hub-pers/inbox-max-entries`."
  hub-pers/inbox-max-entries)

(def default-unacked-age-threshold-ms
  "Delegates to `hub-pers/default-unacked-age-threshold-ms`."
  hub-pers/default-unacked-age-threshold-ms)

(def eviction-reasons
  "Delegates to `hub-pers/eviction-reasons`."
  hub-pers/eviction-reasons)

(def suppression-reasons
  "Delegates to `hub-pers/suppression-reasons`."
  hub-pers/suppression-reasons)

(def initial-delivery-telemetry
  "Delegates to `hub-pers/initial-delivery-telemetry`."
  hub-pers/initial-delivery-telemetry)

(def default-subscribed-subnets
  "Delegates to `hub-pers/default-subscribed-subnets`."
  hub-pers/default-subscribed-subnets)

(def default-max-offer-epoch-skew
  "Delegates to `hub-pers/default-max-offer-epoch-skew`."
  hub-pers/default-max-offer-epoch-skew)

(def effective-wire-epoch-skew-limit
  "Delegates to `hub-pers/effective-wire-epoch-skew-limit`."
  hub-pers/effective-wire-epoch-skew-limit)

(def init-light-state
  "Delegates to `hub-pers/init-light-state`."
  hub-pers/init-light-state)

(defn effective-subscribed-subnets
  "Returns the set of subnets a light node accepts broadcasts for."
  [state]
  (let [expected-subnet (str (or (:subnet-id state) "global"))
        active-net-uri (or (:network-uri state)
                           (config/resolve-network-uri (:bootstrap state))
                           "devnet.bitecho.org")
        explicit (into #{} (map str (or (:subscribed-subnets state) #{})))]
    (cond-> explicit
      expected-subnet (conj expected-subnet)
      (config/equivalent-subnet-id? "global" expected-subnet active-net-uri) (conj "global"))))

(def ^:private canonical-network-uri-set
  (set (vals config/network-uris)))

(defn- canonical-network-uri-for-subnet
  "Resolves canonical network URI strictly against `(vals config/network-uris)` (BIP-021 §2.1).
   Returns nil if `subnet-id` does not explicitly name a canonical network URI."
  [subnet-id]
  (when (and (string? subnet-id) (not (str/blank? subnet-id)))
    (let [s (str/trim subnet-id)]
      (cond
        (contains? canonical-network-uri-set s) s
        :else (some (fn [net-uri]
                      (when (str/starts-with? s (str net-uri "/"))
                        net-uri))
                    canonical-network-uri-set)))))

(declare enqueue-actionable-events)

(defn reconcile-startup-subnet-id
  "Pure Sans-IO startup `subnet_id` reconciler (BIP-021 §2.1).
   - Preserves persisted `:subnet-id` with 0 spurious diagnostics when `explicit-subnet-id` is nil/blank or equal.
   - Refuses silent cross-network-URI switches (`devnet` <-> `testnet` <-> `mainnet`) with counted
     `[:diagnostics :cross-network-subnet-switch-blocked]` unless `:reset-network-state?` is true.
   - Within the same canonical network (or with `:reset-network-state? true`), updates `:subnet-id`,
     merges `explicit-subscribe-subnets` and the new `:subnet-id` into `:subscribed-subnets`,
     increments `[:diagnostics :subnet-id-reconciled]`, and emits a `subnet-id-reconciled` event."
  ([state explicit-subnet-id]
   (reconcile-startup-subnet-id state explicit-subnet-id nil nil))
  ([state explicit-subnet-id explicit-subscribe-subnets]
   (reconcile-startup-subnet-id state explicit-subnet-id explicit-subscribe-subnets nil))
  ([state explicit-subnet-id explicit-subscribe-subnets opts]
   (let [active-net (or (config/resolve-network-uri (:network-uri state))
                        (config/resolve-network-uri (:bootstrap state))
                        config/default-network-uri)
         persisted-sub (config/normalize-subnet-id (:subnet-id state) active-net)
         raw-explicit (when (and (some? explicit-subnet-id)
                                 (not (str/blank? (str explicit-subnet-id))))
                        (str/trim (str explicit-subnet-id)))
         persisted-global? (= persisted-sub "global")
         explicit-global? (= raw-explicit "global")]
     (if (or persisted-global? explicit-global?)
       (let [diag {:effect :diagnose
                   :type :diagnose
                   :reason :legacy-global-subnet-rejected
                   :legacy-value "global"
                   :source (if explicit-global? :explicit-flag :persisted-state)}
             st' (hub-common/bump-diag state :legacy-global-subnet-rejected)]
         {:ok? false
          :reconciled? false
          :blocked? true
          :error :legacy-global-subnet-retired
          :state st'
          :effects [diag]
          :stdout-events []})
       (let [trimmed-explicit raw-explicit
             base-state (assoc state :subnet-id persisted-sub)
             extra-subs (->> (cond
                               (coll? explicit-subscribe-subnets) explicit-subscribe-subnets
                               (string? explicit-subscribe-subnets) (str/split explicit-subscribe-subnets #",")
                               :else [])
                             (map (comp str/trim str))
                             (remove str/blank?)
                             set)
             invalid-sub-flag? (and (some? explicit-subscribe-subnets) (empty? extra-subs))
             sub-diag (when invalid-sub-flag?
                        {:effect :diagnose
                         :type :diagnose
                         :reason :subscribe-subnets-invalid
                         :raw (str explicit-subscribe-subnets)})
             sub-ev (when invalid-sub-flag?
                      {"event" "subscribe-subnets-invalid"
                       "raw" (str explicit-subscribe-subnets)})
             merged-subs (into (into #{} (map str (or (:subscribed-subnets base-state) #{}))) extra-subs)]
         (if (or (nil? trimmed-explicit) (= trimmed-explicit persisted-sub))
           {:ok? true
            :reconciled? false
            :blocked? false
            :state (cond-> (assoc base-state
                                  :subscribed-subnets merged-subs
                                  :subnet-id-overridden? (boolean (:subnet-id-overridden? base-state false)))
                     invalid-sub-flag? (update-in [:diagnostics :subscribe-subnets-invalid] (fnil inc 0)))
            :effects (vec (remove nil? [sub-diag]))
            :stdout-events (if sub-ev [sub-ev] [])}
           (let [old-net (or (canonical-network-uri-for-subnet (:network-uri state))
                             (canonical-network-uri-for-subnet persisted-sub)
                             "devnet.bitecho.org")
                 new-net (or (canonical-network-uri-for-subnet trimmed-explicit)
                             old-net)
                 cross-net? (not= old-net new-net)
                 reset? (boolean (:reset-network-state? opts))]
             (if (and cross-net? (not reset?))
               (let [diag {:effect :diagnose
                           :type :diagnose
                           :reason :cross-network-subnet-switch-blocked
                           :from old-net
                           :to new-net
                           :from-subnet persisted-sub
                           :to-subnet trimmed-explicit}
                     st' (hub-common/bump-diag state :cross-network-subnet-switch-blocked)]
                 {:ok? false
                  :reconciled? false
                  :blocked? true
                  :error :cross-network-subnet-switch-blocked
                  :state st'
                  :effects [diag]
                  :stdout-events []})
               (let [evt (cond-> {"event" "subnet-id-reconciled"
                                  "from" persisted-sub
                                  "to" trimmed-explicit}
                           reset? (assoc "reset_network_state" true))
                     diag {:effect :diagnose
                           :type :diagnose
                           :reason :subnet-id-reconciled
                           :from persisted-sub
                           :to trimmed-explicit}
                     st0 (-> base-state
                             (assoc :subnet-id trimmed-explicit
                                    :subnet-id-overridden? true
                                    :subscribed-subnets (conj merged-subs trimmed-explicit))
                             (cond-> cross-net?
                               (assoc :network-uri new-net))
                             (cond-> (and cross-net? reset?)
                               (assoc :account nil
                                      :chain-state-snapshots {}
                                      :sessions {}
                                      :pending-offers {}
                                      :relay-since-broadcast-seq 0
                                      :relay-cursors {}))
                             (update-in [:diagnostics :subnet-id-reconciled] (fnil inc 0)))
                     st1 (enqueue-actionable-events st0 [evt])]
                 {:ok? true
                  :reconciled? true
                  :blocked? false
                  :state st1
                  :effects (vec (remove nil? [sub-diag diag]))
                  :stdout-events (vec (remove nil? [sub-ev evt]))})))))))))

(defn effective-signaling-burn-floor
  "Computes the effective signaling burn floor for P2P signaling envelopes.
   Delegates directly to `burn/effective-signaling-burn-floor`."
  [state]
  (burn/effective-signaling-burn-floor state))

(defn effective-broadcast-burn-floor
  "Returns the effective minimum burn floor (in ECH) for broadcasting to `subnet-id`.
   Returns 0 when economy is disabled, `has-valid-dac?` is true, or `subnet-id` is a
   designated zero-burn subnet; otherwise returns `(effective-signaling-burn-floor state)`."
  [state subnet-id has-valid-dac?]
  (let [base-floor (long (or (effective-signaling-burn-floor state) 0))]
    (if (or (<= base-floor 0)
            has-valid-dac?
            (config/zero-burn-subnet? subnet-id (:zero-burn-subnets state)))
      0
      base-floor)))

;; -----------------------------------------------------------------------------
;; Petnames Address Book & Counterparty Resolution (Pure Helpers)
;; -----------------------------------------------------------------------------

(def ^:private pubkey-88-pattern #"(?i)^302a300506032b6570032100[0-9a-f]{64}$")
(def ^:private pubkey-64-pattern #"(?i)^[0-9a-f]{64}$")

(defn valid-pubkey-hex?
  "Returns true iff s is a string whose trimmed form is a checksum-verified v1 `echp1...` Principal ID,
   an 88-char DER SPKI hex string, or a 64-char raw Ed25519 hex string."
  [s]
  (boolean
   (when (and (string? s) (not (str/blank? s)))
     (let [t (str/trim s)
           tl (str/lower-case t)]
       (cond
         (str/starts-with? tl "echp1")
         (true? (:ok? (bech32m/bech32m->principal tl)))

         (re-matches pubkey-88-pattern t)
         (try
           (let [b (basalt/hex->bytes t)]
             (and (some? b) (= 44 (fressian/count-bytes b))))
           (catch #?(:clj Exception :cljs :default) _ false))

         (re-matches pubkey-64-pattern t)
         (try
           (let [b (basalt/hex->bytes t)]
             (and (some? b) (= 32 (fressian/count-bytes b))))
           (catch #?(:clj Exception :cljs :default) _ false))

         :else false)))))

(defn normalize-pubkey-hex
  "Returns canonical lowercase v1 `echp1...` Principal ID or lower-case 88-char DER SPKI pubkey hex string
   when valid-pubkey-hex?, normalizing 64-char raw hex keys via `principal/ed25519-spki-prefix-hex`, else nil."
  [s]
  (when (valid-pubkey-hex? s)
    (let [t (str/lower-case (str/trim s))]
      (cond
        (str/starts-with? t "echp1") t
        (= (count t) 64) (str principal/ed25519-spki-prefix-hex t)
        :else t))))

;; =============================================================================
;; BIP-059-S6-5c: Petname & Directory PoP/Descriptor Hub Shims
;; Extracted to `src/bitecho/hub/identity.cljc` (0 atoms, 0 wall-clock, fx/mount).
;; =============================================================================

(def valid-petname?
  "Delegates to `bitecho.hub.common/valid-petname?`."
  hub-common/valid-petname?)

(def normalize-petname
  "Delegates to `bitecho.hub.common/normalize-petname`."
  hub-common/normalize-petname)

(def pubkey->petname
  "Delegates to `bitecho.hub.common/pubkey->petname`."
  hub-common/pubkey->petname)

(def petname->pubkey
  "Delegates to `bitecho.hub.common/petname->pubkey`."
  hub-common/petname->pubkey)

(def resolve-counterparty
  "Delegates to `bitecho.hub.common/resolve-counterparty`."
  hub-common/resolve-counterparty)

(def valid-directory-path?
  "Delegates to `bitecho.hub.identity/valid-directory-path?`."
  hub-identity/valid-directory-path?)

(def normalize-directory-path
  "Delegates to `bitecho.hub.identity/normalize-directory-path`."
  hub-identity/normalize-directory-path)

(def create-directory-pop
  "Delegates to `bitecho.hub.identity/create-directory-pop`."
  hub-identity/create-directory-pop)

(def verify-directory-pop
  "Delegates to `bitecho.hub.identity/verify-directory-pop`."
  hub-identity/verify-directory-pop)

(def validate-directory-register-request
  "Delegates to `bitecho.hub.identity/validate-directory-register-request`."
  hub-identity/validate-directory-register-request)

(def sign-directory-descriptor
  "Delegates to `bitecho.hub.identity/sign-directory-descriptor`."
  hub-identity/sign-directory-descriptor)

(def directory-descriptor->wire-map
  "Delegates to `bitecho.hub.identity/directory-descriptor->wire-map`."
  hub-identity/directory-descriptor->wire-map)

(def default-directory-descriptor-ttl-epochs
  "Delegates to `bitecho.hub.identity/default-directory-descriptor-ttl-epochs`."
  hub-identity/default-directory-descriptor-ttl-epochs)

(def countersign-directory-pop
  "Delegates to `bitecho.hub.identity/countersign-directory-pop`."
  hub-identity/countersign-directory-pop)

(def verify-directory-descriptor
  "Delegates to `bitecho.hub.identity/verify-directory-descriptor`."
  hub-identity/verify-directory-descriptor)

(def check-directory-suite-compatibility
  "Delegates to `bitecho.hub.identity/check-directory-suite-compatibility`."
  hub-identity/check-directory-suite-compatibility)

(def parse-directory-descriptor-text
  "Delegates to `bitecho.hub.identity/parse-directory-descriptor-text`."
  hub-identity/parse-directory-descriptor-text)

;; -----------------------------------------------------------------------------
;; Delegated Agent Certificates (DACs: Anchor Key -> Hot Agent Key)
;; -----------------------------------------------------------------------------

(def create-dac
  "Delegates to `hub-econ/create-dac`."
  hub-econ/create-dac)
(def create-dac-revocation
  "Delegates to `hub-econ/create-dac-revocation`."
  hub-econ/create-dac-revocation)
(def verify-dac-revocation
  "Delegates to `hub-econ/verify-dac-revocation`."
  hub-econ/verify-dac-revocation)
(def verify-dac
  "Delegates to `hub-econ/verify-dac`."
  hub-econ/verify-dac)
;; -----------------------------------------------------------------------------
;; Milestone 5 (Pillar B): In-Band Authenticated Chain State Snapshot Protocol
;; -----------------------------------------------------------------------------

(defn- parse-long-safe
  "Parses a number or string into a long safely. Returns default-val (default nil) on failure or nil."
  ([v] (parse-long-safe v nil))
  ([v default-val]
   (cond
     (integer? v) (long v)
     (number? v) #?(:clj (if (Double/isFinite (double v)) (long v) default-val)
                    :cljs (if (js/Number.isFinite v) (js/Math.trunc v) default-val))
     (string? v) (try
                   #?(:clj (Long/parseLong (str/trim v))
                      :cljs (let [s (str/trim v)]
                              (if (re-matches #"^[+-]?\d+$" s)
                                (let [n (js/parseInt s 10)]
                                  (if (js/Number.isSafeInteger n) n default-val))
                                default-val)))
                   (catch #?(:clj Exception :cljs :default) _ default-val))
     :else default-val)))

;; =============================================================================
;; BIP-059-S6-3: Chain-State Quorum & Auto-Sync Stall Hub Shims
;; Extracted to `src/bitecho/hub/sync.cljc` (0 atoms, 0 wall-clock, fx/mount).
;; =============================================================================

(def canonical-vault-spend-dac-entry-str
  "Delegates to `hub-sync/canonical-vault-spend-dac-entry-str`."
  hub-sync/canonical-vault-spend-dac-entry-str)
(def canonical-chain-state-snapshot-str
  "Delegates to `hub-sync/canonical-chain-state-snapshot-str`."
  hub-sync/canonical-chain-state-snapshot-str)
(def sign-chain-state-snapshot
  "Delegates to `hub-sync/sign-chain-state-snapshot`."
  hub-sync/sign-chain-state-snapshot)
(def trusted-validators-for-epoch
  "Delegates to `hub-sync/trusted-validators-for-epoch`."
  hub-sync/trusted-validators-for-epoch)
(def verify-chain-state-snapshot
  "Delegates to `hub-sync/verify-chain-state-snapshot`."
  hub-sync/verify-chain-state-snapshot)
(def verify-chain-state-quorum
  "Delegates to `hub-sync/verify-chain-state-quorum`."
  hub-sync/verify-chain-state-quorum)
(def evaluate-auto-sync-stall
  "Delegates to `hub-sync/evaluate-auto-sync-stall`."
  hub-sync/evaluate-auto-sync-stall)
(def apply-verified-chain-state-snapshot
  "Delegates to `hub-sync/apply-verified-chain-state-snapshot`."
  hub-sync/apply-verified-chain-state-snapshot)
(def build-chain-state-query-envelope
  "Delegates to `hub-sync/build-chain-state-query-envelope`."
  hub-sync/build-chain-state-query-envelope)

(def resolve-session-id "Delegated to `bitecho.hub.messaging/resolve-session-id`." hub-msg/resolve-session-id)

;; -----------------------------------------------------------------------------
;; Command Handlers (Pure Helpers)
;; -----------------------------------------------------------------------------

(defn- exec-discover [state]
  (let [bs (:bootstrap state)
        nodes (for [[k v] (or (:nodes bs) {})]
                (cond-> {"node_id" (name k)
                         "ip" (:ip v)
                         "port" (:port v)
                         "agent_port" (:agent-port v)
                         "fingerprint" (:fingerprint v)}
                  (:agent-tcp-port v) (assoc "agent_tcp_port" (:agent-tcp-port v))
                  (:pubkey v) (assoc "pubkey" (:pubkey v))
                  (:ingress-host v) (assoc "ingress_host" (:ingress-host v))
                  (:ingress-port v) (assoc "ingress_port" (:ingress-port v))))]
    {:state state
     :response {"ok" true
                "network" (name (or (:network bs) :devnet))
                "treasury_pubkey" (:treasury-pubkey bs)
                "custody_pubkey" (:custody-pubkey bs)
                "validators" (vec nodes)}
     :net-envelopes []
     :stdout-events []}))

(def ^:private exec-register-home-set hub-session/exec-register-home-set)

(def compute-session-id "Delegated to `bitecho.hub.messaging/compute-session-id`." hub-msg/compute-session-id)
(def resolve-offer-network-uri "Delegated to `bitecho.hub.session/resolve-offer-network-uri`." hub-session/resolve-offer-network-uri)

(def compute-offer-hash "Delegated to `bitecho.hub.session/compute-offer-hash`." hub-session/compute-offer-hash)

(def matching-offer-hash? "Delegated to `bitecho.hub.session/matching-offer-hash?`." hub-session/matching-offer-hash?)

(def canonical-rendezvous-header-str "Delegated to `bitecho.hub.session/canonical-rendezvous-header-str`." hub-session/canonical-rendezvous-header-str)

(def canonical-rendezvous-ack-str "Delegated to `bitecho.hub.session/canonical-rendezvous-ack-str`." hub-session/canonical-rendezvous-ack-str)

(def canonical-rendezvous-reveal-str "Delegated to `bitecho.hub.session/canonical-rendezvous-reveal-str`." hub-session/canonical-rendezvous-reveal-str)

(def ^:private exec-rendezvous-policy hub-session/exec-rendezvous-policy)

(def ^:private exec-rendezvous-offer hub-session/exec-rendezvous-offer)

(def ^:private exec-rendezvous-accept hub-session/exec-rendezvous-accept)

(def gross-up-vault-dac-draw
  "Delegates to `hub-econ/gross-up-vault-dac-draw`."
  hub-econ/gross-up-vault-dac-draw)
(def ^:private exec-offer hub-session/exec-offer)

(def ^:private exec-accept hub-session/exec-accept)

(def parse-p2p-candidate "Delegated to `bitecho.hub.messaging/parse-p2p-candidate`." hub-msg/parse-p2p-candidate)

(def canonical-p2p-signal-str "Delegated to `bitecho.hub.messaging/canonical-p2p-signal-str`." hub-msg/canonical-p2p-signal-str)
(def compute-broadcast-msg-id "Delegated to `bitecho.hub.messaging/compute-broadcast-msg-id`." hub-msg/compute-broadcast-msg-id)
(def canonical-broadcast-str "Delegated to `bitecho.hub.messaging/canonical-broadcast-str`." hub-msg/canonical-broadcast-str)
(def build-p2p-hub-relay-envelope "Delegated to `bitecho.hub.messaging/build-p2p-hub-relay-envelope`." hub-msg/build-p2p-hub-relay-envelope)
(def resolve-effective-p2p-transport "Delegated to `bitecho.hub.messaging/resolve-effective-p2p-transport`." hub-msg/resolve-effective-p2p-transport)
(def refresh-host-p2p-candidates "Delegated to `bitecho.hub.messaging/refresh-host-p2p-candidates`." hub-msg/refresh-host-p2p-candidates)
(def ^:private exec-p2p-offer hub-session/exec-p2p-offer)

(def private-or-mdns-candidate? "Delegated to `bitecho.hub.messaging/private-or-mdns-candidate?`." hub-msg/private-or-mdns-candidate?)
(def ^:private exec-p2p-answer hub-session/exec-p2p-answer)

(defn- math-pow-2 [n]
  #?(:clj (long (Math/pow 2.0 (double n)))
     :cljs (long (js/Math.pow 2 n))))

(defn calculate-reconnect-backoff-ms
  "Calculates exponential backoff in milliseconds: min(30000, 1000 * 2^attempts)."
  [attempts]
  (min 30000 (long (* 1000 (math-pow-2 (min (long (or attempts 0)) 15))))))

(defn should-auto-reoffer?
  "Returns true if session `sess-or-sid` in `state` is eligible for an automatic P2P re-offer.
   Enforces:
   1. Single-owner re-dial: only session :initiator or higher-pubkey peer initiates.
   2. Hard cap at max-unanswered-p2p-offers = 3, latching :p2p-reoffer-exhausted.
   3. Mode gate: never re-offers in :shuttle mode.
   4. Exponential backoff: now-ms >= :next-reconnect-ms."
  ([state sess-or-sid]
   (should-auto-reoffer? state sess-or-sid (:epoch state 0) (:autonomous? state false)))
  ([state sess-or-sid now-ms]
   (should-auto-reoffer? state sess-or-sid now-ms (:autonomous? state false)))
  ([state sess-or-sid now-ms daemon-autonomous?]
   (let [sess (if (map? sess-or-sid) sess-or-sid (get-in state [:sessions sess-or-sid]))]
     (boolean
      (when sess
        (let [role (or (:role (get sess :p2p-meta {})) (:role (get sess :p2p {})) (:role sess))
              initiator? (= role :initiator)
              my-pk (str/lower-case (str (or (:pubkey state) "")))
              peer-pk (str/lower-case (str (or (:peer sess) "")))
              responder? (= role :responder)
              tie-breaker? (and (seq my-pk) (seq peer-pk) (neg? (compare my-pk peer-pk)))
              single-owner? (cond
                              initiator? true
                              responder? false
                              :else tie-breaker?)
              attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
              exhausted? (boolean (or (:p2p-reoffer-exhausted sess) (get-in sess [:p2p-meta :p2p-reoffer-exhausted])))
              cap-ok? (and (not exhausted?) (< attempts 3))]
          (when (and single-owner? cap-ok?)
            (let [p2p (get sess :p2p {})
                  p2p-meta (get sess :p2p-meta {})
                  sess-st (or (:state sess) (:phase sess))
                  has-p2p? (or (contains? sess :p2p) (contains? sess :p2p-meta))]
              (if-not has-p2p?
                true
                (let [reconnect-needed? (true? (:reconnect-needed? p2p-meta))
                      mode (or (:mode p2p-meta) (:mode p2p))
                      shuttle? (or (= mode :shuttle) (= mode "shuttle"))
                      autonomous-allowed? (and (not shuttle?)
                                               (or (= mode :autonomous)
                                                   (= mode "autonomous")
                                                   (true? daemon-autonomous?)
                                                   (true? (:autonomous? state))))
                      connected? (true? (:connected? p2p))
                      has-cands? (boolean (or (seq (:local-candidates p2p-meta))
                                              (seq (:preferred-candidates p2p-meta))
                                              (seq (:local-candidates p2p))
                                              (seq (:default-p2p-candidates state))))
                      now (long (or now-ms 0))
                      next-reconn (long (or (:next-reconnect-ms p2p-meta) 0))
                      backoff-ok? (>= now next-reconn)]
                  (and (or (= sess-st "open") (= sess-st :open))
                       reconnect-needed?
                       autonomous-allowed?
                       (not connected?)
                       has-cands?
                       backoff-ok?)))))))))))

(defn record-reoffer-attempt
  "Updates session `sid` in `state` after an autonomous re-offer attempt,
   incrementing :reconnect-attempts (and :reoffer-attempts), scheduling :next-reconnect-ms
   with exponential backoff, and latching :p2p-reoffer-exhausted after 3 attempts."
  ([state sess-or-sid]
   (record-reoffer-attempt state sess-or-sid (:epoch state 0)))
  ([state sess-or-sid now-ms]
   (let [sid (if (map? sess-or-sid) (or (:session-id sess-or-sid) (:session_id sess-or-sid)) sess-or-sid)
         sess (if (map? sess-or-sid)
                (merge (get-in state [:sessions sid]) sess-or-sid)
                (get-in state [:sessions sid]))
         now (long (or now-ms 0))
         attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
         new-attempts (inc attempts)
         exhausted? (>= new-attempts 3)
         backoff (calculate-reconnect-backoff-ms attempts)
         next-reconn (+ now backoff)
         updated-sess (-> sess
                          (assoc :session-id sid
                                 :reoffer-attempts new-attempts
                                 :p2p-reoffer-exhausted exhausted?)
                          (assoc-in [:p2p-meta :reconnect-attempts] new-attempts)
                          (assoc-in [:p2p-meta :p2p-reoffer-exhausted] exhausted?)
                          (assoc-in [:p2p-meta :next-reconnect-ms] next-reconn))]
     (cond-> (assoc-in state [:sessions sid] updated-sess)
       exhausted? (update-in [:diagnostics :p2p-reoffer-exhausted] (fnil inc 0))))))

(defn reset-reoffer-attempts
  "Resets reoffer attempts and exhausted state for session `sid`, updating :last-peer-activity-ms."
  ([state sid]
   (reset-reoffer-attempts state sid (:epoch state 0)))
  ([state sid now-ms]
   (let [now (long (or now-ms 0))]
     (update-in state [:sessions sid]
                (fn [sess]
                  (when sess
                    (-> sess
                        (assoc :reoffer-attempts 0
                               :p2p-reoffer-exhausted false
                               :last-peer-activity-ms now)
                        (assoc-in [:p2p-meta :reconnect-attempts] 0)
                        (assoc-in [:p2p-meta :p2p-reoffer-exhausted] false))))))))

(defn check-peer-silence-alerts
  "Emits a counted :peer-silence-alert diagnostic event when an open session has > 60 min of inactivity."
  ([state]
   (check-peer-silence-alerts state (:epoch state 0)))
  ([state now-ms]
   (let [now (long (or now-ms 0))
         silence-thresh (* 60 60 1000)]
     (reduce
      (fn [st [sid sess]]
        (let [phase (or (:state sess) (:phase sess))
              open? (or (= phase "open") (= phase :open))
              last-act (long (or (:last-peer-activity-ms sess) now))
              silent? (> (- now last-act) silence-thresh)
              alerted? (true? (:peer-silence-alerted? sess))]
          (if (and open? silent? (not alerted?))
            (-> st
                (assoc-in [:sessions sid :peer-silence-alerted?] true)
                (update-in [:diagnostics :peer-silence-alert] (fnil inc 0)))
            st)))
      state
      (:sessions state)))))

;; =============================================================================
;; BIP-020 Shared-Core Delivery Telemetry (Pillars 1-4, Pure Sans-IO)
;; =============================================================================

(defn- truncate-utf8-str
  [s max-chars]
  (let [sv (str s)]
    (if (> (count sv) max-chars)
      (subs sv 0 max-chars)
      sv)))

(defn- cap-ring-entry
  "Ensures a Pillar 1 ring-buffer entry serializes to <= 1024 UTF-8 bytes."
  [entry]
  (let [base (reduce-kv
              (fn [m k v]
                (assoc m k (if (string? v) (truncate-utf8-str v 200) v)))
              {}
              (select-keys (or entry {}) [:msg-id :kind :state :route :reason :session-id
                                          :subnet-id :seq :peers-targeted :error :ts-ms]))]
    (if (<= (fressian/count-bytes (fressian/utf8->bytes (pr-str base))) delivery-ring-max-entry-bytes)
      base
      (let [trimmed (cond-> (dissoc base :error)
                      (:msg-id base) (assoc :msg-id (truncate-utf8-str (:msg-id base) 64))
                      (:session-id base) (assoc :session-id (truncate-utf8-str (:session-id base) 64))
                      (:subnet-id base) (assoc :subnet-id (truncate-utf8-str (:subnet-id base) 64)))]
        (if (<= (fressian/count-bytes (fressian/utf8->bytes (pr-str trimmed))) delivery-ring-max-entry-bytes)
          trimmed
          {:msg-id (truncate-utf8-str (or (:msg-id base) "") 64)
           :kind (or (:kind base) :unknown)
           :state (or (:state base) :submitted)
           :ts-ms (long (or (:ts-ms base) 0))})))))

(defn append-delivery-ring-entry
  "Pure helper (Pillar 1): appends a bounded <= 1 KiB sender lifecycle entry into
   `[:delivery-telemetry :ring-buffer]`, FIFO-capped at 256 entries."
  [state entry]
  (let [capped (cap-ring-entry entry)
        prev (vec (or (get-in state [:delivery-telemetry :ring-buffer]) []))
        next-ring (let [r (conj prev capped)]
                    (if (> (count r) delivery-ring-max-entries)
                      (subvec r (- (count r) delivery-ring-max-entries))
                      r))]
    (assoc-in state [:delivery-telemetry :ring-buffer] next-ring)))

(def record-eviction "Delegated to `bitecho.hub.session/record-eviction`." hub-session/record-eviction)

(def record-suppression "Delegated to `bitecho.hub.messaging/record-suppression`." hub-msg/record-suppression)
(def record-broadcast-seen "Delegated to `bitecho.hub.messaging/record-broadcast-seen`." hub-msg/record-broadcast-seen)
(def append-bounded-inbox "Delegated to `bitecho.hub.messaging/append-bounded-inbox`." hub-msg/append-bounded-inbox)
(def compute-unacked-aged-count
  "Delegates to `bitecho.hub.ops/compute-unacked-aged-count`."
  hub-ops/compute-unacked-aged-count)

(defn detect-relay-broadcast-gap
  "Delegated to `bitecho.hub.messaging/detect-relay-broadcast-gap`."
  [state relay-info]
  (hub-msg/detect-relay-broadcast-gap state relay-info enqueue-actionable-events))

(def waitable-event-types
  "Delegates to `bitecho.hub.ops/waitable-event-types`."
  hub-ops/waitable-event-types)

(def classify-wait-filter-drop-reason
  "Delegates to `bitecho.hub.ops/classify-wait-filter-drop-reason`."
  hub-ops/classify-wait-filter-drop-reason)

(def event-matches-wait-filter?
  "Delegates to `bitecho.hub.ops/event-matches-wait-filter?`."
  hub-ops/event-matches-wait-filter?)

(declare enqueue-actionable-events)

(defn retransmit-unacked-outbox
  "Delegated to `bitecho.hub.session/retransmit-unacked-outbox`."
  ([state sid]
   (hub-session/retransmit-unacked-outbox state sid 0 0 nil {:enqueue-actionable-events-fn enqueue-actionable-events}))
  ([state sid now-ms rto-ms]
   (hub-session/retransmit-unacked-outbox state sid now-ms rto-ms nil {:enqueue-actionable-events-fn enqueue-actionable-events}))
  ([state sid now-ms rto-ms privkey-bytes]
   (hub-session/retransmit-unacked-outbox state sid now-ms rto-ms privkey-bytes {:enqueue-actionable-events-fn enqueue-actionable-events})))

(defn- exec-retransmit-outbox
  ([state cmd-map]
   (hub-session/exec-retransmit-outbox state cmd-map nil {:enqueue-actionable-events-fn enqueue-actionable-events}))
  ([state cmd-map privkey-bytes]
   (hub-session/exec-retransmit-outbox state cmd-map privkey-bytes {:enqueue-actionable-events-fn enqueue-actionable-events})))

(def handle-p2p-connection-failure "Delegated to `bitecho.hub.messaging/handle-p2p-connection-failure`." hub-msg/handle-p2p-connection-failure)

(def subnet-encrypted-members? "Delegated to `bitecho.hub.messaging/subnet-encrypted-members?`." hub-msg/subnet-encrypted-members?)
(def subnet-reject-cleartext? "Delegated to `bitecho.hub.messaging/subnet-reject-cleartext?`." hub-msg/subnet-reject-cleartext?)
(def resolve-outbound-broadcast-epoch-key "Delegated to `bitecho.hub.messaging/resolve-outbound-broadcast-epoch-key`." hub-msg/resolve-outbound-broadcast-epoch-key)
(def plan-keybox-boot-hydration "Delegated to `bitecho.hub.messaging/plan-keybox-boot-hydration`." hub-msg/plan-keybox-boot-hydration)
(def prepare-broadcast "Delegated to `bitecho.hub.messaging/prepare-broadcast`." hub-msg/prepare-broadcast)
(def prepare-send "Delegated to `bitecho.hub.session/prepare-send`." hub-session/prepare-send)

(defn commit-delivery-outcome
  "Delegated to `bitecho.hub.session/commit-delivery-outcome`."
  [state intent outcome]
  (hub-session/commit-delivery-outcome state intent outcome {:enqueue-actionable-events-fn enqueue-actionable-events}))

(defn- exec-broadcast
  ([state cmd-map privkey-bytes]
   (exec-broadcast state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [prep (prepare-broadcast state cmd-map privkey-bytes opts)]
     (if-not (:ok? prep)
       (dissoc prep :ok?)
       ;; Synchronous handle-command compatibility: preserves "ok" true for pure unit callers,
       ;; while keeping "mesh_submitted" false and "peers_targeted" 0 until shell commits outcome.
       (assoc (dissoc prep :ok?)
              :response (assoc (:response prep) "ok" true "pending_delivery" true))))))

(def ^:private exec-send hub-session/exec-send)

(def ^:private exec-inbox hub-session/exec-inbox)

(defn- ensure-peer-rpc-correlate
  "Hydrates the single-authority `bitecho.rpc.correlate` client table from `:peer-rpc-correlate`
   (or seamlessly from legacy `:peer-rpc-pending`/`:peer-rpc-generation`/`:peer-rpc-session-generation`)."
  [state]
  (if (map? (:peer-rpc-correlate state))
    (:peer-rpc-correlate state)
    (let [g (long (or (:peer-rpc-generation state) 1))
          pgs (into {}
                    (map (fn [[k v]] [k (long (or v 1))]))
                    (or (:peer-rpc-session-generation state) {}))
          pend (reduce-kv
                (fn [acc req-id entry]
                  (let [sid (or (:session-id entry) "default")
                        sg (long (or (:session-generation entry) (get pgs sid 1)))
                        eg (long (or (:generation entry) g))
                        dl (or (:deadline-ms entry)
                               (when (integer? (:ts-ms entry))
                                 (+ (long (:ts-ms entry))
                                    (long (or (:timeout-ms entry) 30000))))
                               0)]
                    (assoc acc [sid req-id]
                           {:peer-key sid
                            :req-id req-id
                            :op (:op entry)
                            :gen-tuple [eg sg]
                            :sent-ms (long (or (:ts-ms entry) 0))
                            :deadline-ms (long dl)
                            :meta {:session-id sid
                                   :peer (:peer entry)
                                   :ts-ms (long (or (:ts-ms entry) 0))
                                   :timeout-ms (long (or (:timeout-ms entry) 30000))}})))
                {}
                (or (:peer-rpc-pending state) {}))]
      (assoc (rpc-correlate/init-correlate-state {:max-pending 256 :default-timeout-ms 30000})
             :generation g
             :peer-generations pgs
             :peer-gen-order (vec (keys pgs))
             :pending pend))))

(defn- sync-peer-rpc-correlate-view
  "Projects `bitecho.rpc.correlate` state back onto `:peer-rpc-correlate` and the legacy view keys."
  [state corr]
  (let [legacy-pend (reduce-kv
                     (fn [acc [sid req-id] entry]
                       (let [[eg sg] (:gen-tuple entry)
                             m (:meta entry)]
                         (assoc acc req-id
                                {:session-id (or (:session-id m) sid)
                                 :peer (:peer m)
                                 :op (:op entry)
                                 :ts-ms (or (:ts-ms m) (:sent-ms entry))
                                 :timeout-ms (or (:timeout-ms m) 30000)
                                 :deadline-ms (:deadline-ms entry)
                                 :generation eg
                                 :session-generation sg})))
                     {}
                     (:pending corr))]
    (assoc state
           :peer-rpc-correlate corr
           :peer-rpc-generation (:generation corr)
           :peer-rpc-session-generation (or (:peer-generations corr) {})
           :peer-rpc-pending legacy-pend)))

(def ^:private peer-rpc-correlate-ops
  {:ensure-fn ensure-peer-rpc-correlate
   :sync-fn sync-peer-rpc-correlate-view
   :transition-fn rpc-correlate/transition
   :peer-gen-fn rpc-correlate/peer-generation})

(defn bump-peer-rpc-generation
  "BIP-059 S0/S4a-2 (Rule 4 / Axiom L1): Advances the peer-RPC client correlation generation fence
   via `bitecho.rpc.correlate/bump-generation`.
   - 1-arity `[state]`: bumps global `:peer-rpc-generation` (used on reconnect/reset), fencing
     all prior pending RPCs across all sessions.
   - 2-arity `[state session-id]`: bumps per-session `[:peer-rpc-session-generation session-id]`
     and evicts pending RPCs belonging to `session-id` with counted `:peer-rpc-session-closed`
     diagnostics without disturbing other open sessions."
  ([state]
   (let [corr (ensure-peer-rpc-correlate state)
         [corr' _] (rpc-correlate/bump-generation corr)]
     (sync-peer-rpc-correlate-view state corr')))
  ([state session-id]
   (let [corr (ensure-peer-rpc-correlate state)
         [corr' fx] (rpc-correlate/bump-generation corr session-id)
         aborted-n (count (filter #(= :rpc-pending-aborted-by-reset (:code %)) fx))
         st1 (sync-peer-rpc-correlate-view state corr')]
     (if (pos? aborted-n)
       (update-in st1 [:diagnostics :peer-rpc-session-closed] (fnil + 0) aborted-n)
       st1))))

(defn- exec-close
  [state cmd-map privkey-bytes]
  (hub-session/exec-close state cmd-map privkey-bytes {:bump-peer-rpc-generation-fn bump-peer-rpc-generation}))

(defn- exec-sync-account [state cmd-map]
  (let [raw-snapshots (or (get cmd-map "snapshots") (:snapshots cmd-map)
                          (when-let [s (or (get cmd-map "snapshot") (:snapshot cmd-map))]
                            [s]))]
    (if raw-snapshots
      (let [snap-ep (reduce max 0 (map (fn [s]
                                         (long (or (:finalized-epoch s)
                                                   (get s "finalized-epoch")
                                                   (get s "finalized_epoch")
                                                   0)))
                                       (if (map? raw-snapshots) [raw-snapshots] raw-snapshots)))
            trusted-validators (trusted-validators-for-epoch state snap-ep)
            q-opts {:expected-pubkey (:pubkey state)
                    :trusted-validators trusted-validators
                    :min-finalized-epoch (get-in state [:account :finalized-epoch] 0)}
            q-res (verify-chain-state-quorum raw-snapshots q-opts)]
        (if (:ok? q-res)
          (let [snap (:snapshot q-res)
                st-applied (apply-verified-chain-state-snapshot state snap)
                new-state (assoc-in st-applied [:chain-state-snapshots (:validator-pubkey snap)] snap)]
            {:state new-state
             :response {"ok" true
                        "synced" true
                        "pubkey" (:pubkey state)
                        "balance" (:balance snap)
                        "spendable" (:spendable snap)
                        "seq" (:seq snap)
                        "deps" (vec (:deps snap))
                        "finalized_epoch" (:finalized-epoch snap)
                        "escrows_count" (count (:escrows snap))
                        "quorum_count" (:quorum-count q-res)
                        "validators" (:validators q-res)}
             :net-envelopes []
             :stdout-events []})
          {:state state
           :response {"ok" false "error" (:error q-res)}
           :net-envelopes []
           :stdout-events []}))
      (if (or (contains? cmd-map "balance")
              (contains? cmd-map :balance)
              (contains? cmd-map "seq")
              (contains? cmd-map :seq)
              (contains? cmd-map "spendable")
              (contains? cmd-map :spendable)
              (map? (get cmd-map "account"))
              (map? (get cmd-map :account)))
        (let [acct (or (when (map? (get cmd-map "account")) (get cmd-map "account"))
                       (when (map? (get cmd-map :account)) (get cmd-map :account))
                       cmd-map)
              bal (long (or (get acct "balance")
                            (:balance acct)
                            (get-in state [:account :balance])
                            0))
              spendable (long (or (get cmd-map "spendable")
                                  (:spendable cmd-map)
                                  (get acct "spendable")
                                  (:spendable acct)
                                  bal))
              seq-num (long (or (get acct "seq")
                                (:seq acct)
                                (:transfer-seq state)
                                0))
              deps (vec (map str (or (get acct "deps")
                                     (:deps acct)
                                     (when-let [h (:last-transfer-hash state)] [h])
                                     [])))
              fin-ep (long (or (get cmd-map "finalized_epoch")
                               (:finalized-epoch cmd-map)
                               (get acct "finalized_epoch")
                               (:epoch state)
                               0))
              new-state (cond-> (-> state
                                    (assoc :account {:balance bal
                                                     :spendable spendable
                                                     :seq seq-num
                                                     :deps deps
                                                     :finalized-epoch fin-ep}
                                           :transfer-seq seq-num
                                           :last-transfer-hash (last deps)
                                           :epoch (max (long (or (:epoch state) 0)) fin-ep))
                                    (update :credited-tx-ids (fn [c] (into (or c #{}) (map str deps)))))
                          (pos? fin-ep) (assoc :epoch-initialized? true))]
          {:state new-state
           :response {"ok" true
                      "pubkey" (:pubkey state)
                      "balance" bal
                      "spendable" spendable
                      "seq" seq-num
                      "deps" deps
                      "finalized_epoch" fin-ep
                      "synced" true}
           :net-envelopes []
           :stdout-events []})
        (let [acct (:account state)
              bal (long (or (:balance acct) 0))
              spendable (long (or (:spendable acct) bal))
              seq-num (long (or (:seq acct) (:transfer-seq state 0)))
              deps (vec (or (:deps acct) (when-let [h (:last-transfer-hash state)] [h]) []))
              fin-ep (long (or (:finalized-epoch acct) (:epoch state 0)))]
          {:state state
           :response {"ok" true
                      "pubkey" (:pubkey state)
                      "balance" bal
                      "spendable" spendable
                      "seq" seq-num
                      "deps" deps
                      "finalized_epoch" fin-ep
                      "synced" (some? acct)}
           :net-envelopes []
           :stdout-events []})))))

(def ^:private keystore-locked-result hub-econ/keystore-locked-result)
(def attach-event-principal-proof
  "Delegates to `hub-econ/attach-event-principal-proof`."
  hub-econ/attach-event-principal-proof)

;; BIP-059-S6-5c: Directory Shims
(def split-qualified-directory-name
  "Delegates to `bitecho.hub.identity/split-qualified-directory-name`."
  hub-identity/split-qualified-directory-name)

(def resolve-trusted-directory-pubkeys
  "Delegates to `bitecho.hub.identity/resolve-trusted-directory-pubkeys`."
  hub-identity/resolve-trusted-directory-pubkeys)

;; BIP-059-S6-5d: Status, Actionable Event Queue & Wait Shims (`src/bitecho/hub/ops.cljc`)
(def exec-status
  "Delegates to `bitecho.hub.ops/exec-status`."
  hub-ops/exec-status)

(def actionable-event-types
  "Delegates to `bitecho.hub.ops/actionable-event-types`."
  hub-ops/actionable-event-types)

(defn enqueue-actionable-events
  "Delegates to `bitecho.hub.ops/enqueue-actionable-events`, injecting `(now-utc-ms)` when `ts-ms` is omitted."
  ([state events]
   (hub-ops/enqueue-actionable-events state events (now-utc-ms)))
  ([state events ts-ms]
   (hub-ops/enqueue-actionable-events state events (or ts-ms (now-utc-ms)))))

(def exec-wait
  "Delegates to `bitecho.hub.ops/exec-wait`."
  hub-ops/exec-wait)

(def verify-and-strip-chunk-prefixes
  "Delegates to `bitecho.hub.airgap/verify-and-strip-chunk-prefixes`."
  hub-airgap/verify-and-strip-chunk-prefixes)

(def strip-chunk-prefixes
  "Delegates to `bitecho.hub.airgap/strip-chunk-prefixes`."
  hub-airgap/strip-chunk-prefixes)

(def parse-poll-payloads
  "Delegates to `bitecho.hub.airgap/parse-poll-payloads`."
  hub-airgap/parse-poll-payloads)

(def build-ack-request-map
  "Delegates to `bitecho.hub.airgap/build-ack-request-map`."
  hub-airgap/build-ack-request-map)

(defn- exec-import-poll
  "Thin delegation shim to `bitecho.hub.airgap/exec-import-poll`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-import-poll state cmd-map privkey-bytes
                               {:handle-wire-payload handle-wire-payload}))

(defn- exec-import
  "Thin delegation shim to `bitecho.hub.airgap/exec-import`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-import state cmd-map privkey-bytes
                          {:handle-wire-payload handle-wire-payload}))

(defn- exec-export-poll
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-poll`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-poll state cmd-map privkey-bytes
                               {:effective-subscribed-subnets effective-subscribed-subnets}))

(defn- exec-ack
  "Thin delegation shim to `bitecho.hub.airgap/exec-ack`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-ack state cmd-map privkey-bytes
                       {:resolve-session-id resolve-session-id
                        :build-session-ack-envelope build-session-ack-envelope}))

(defn- exec-export-ack
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-ack`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-ack state cmd-map privkey-bytes
                              {:resolve-session-id resolve-session-id
                               :build-session-ack-envelope build-session-ack-envelope}))

(defn- exec-export-offer
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-offer`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-offer state cmd-map privkey-bytes
                                {:exec-offer exec-offer}))

(defn- exec-export-send
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-send`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-send state cmd-map privkey-bytes
                               {:exec-send exec-send}))

(defn- exec-export-reveal
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-reveal`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-reveal state cmd-map privkey-bytes
                                 {:exec-rendezvous-accept exec-rendezvous-accept}))

(defn- exec-export-p2p-offer
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-p2p-offer`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-p2p-offer state cmd-map privkey-bytes
                                    {:exec-p2p-offer exec-p2p-offer}))

(defn- exec-export-p2p-answer
  "Thin delegation shim to `bitecho.hub.airgap/exec-export-p2p-answer`."
  [state cmd-map privkey-bytes]
  (hub-airgap/exec-export-p2p-answer state cmd-map privkey-bytes
                                     {:exec-p2p-answer exec-p2p-answer}))

(declare dispatch-multiplexed-command)

(defn- exec-anchor-subnet
  "Thin delegation shim to `bitecho.hub.airgap/exec-anchor-subnet`."
  [state effective-map privkey-bytes sub-id]
  (hub-airgap/exec-anchor-subnet state effective-map privkey-bytes sub-id
                                 {:dispatch-multiplexed-command dispatch-multiplexed-command}))

(defn- exec-epoch-tick
  "Thin delegation shim to `bitecho.hub.airgap/exec-epoch-tick`."
  [state effective-map privkey-bytes sub-id]
  (hub-airgap/exec-epoch-tick state effective-map privkey-bytes sub-id
                              {:dispatch-multiplexed-command dispatch-multiplexed-command}))

(def ^:private exec-verify-subnet-anchor
  "Delegates to `bitecho.hub.airgap/exec-verify-subnet-anchor`."
  hub-airgap/exec-verify-subnet-anchor)

;; =============================================================================
;; BIP-059-S6-1: Storage, Artifact, Capability & Readthrough Hub Shims
;; Extracted to `src/bitecho/hub/storage.cljc` (0 atoms, 0 wall-clock, fx/mount).
;; =============================================================================

(defn- with-default-now-ms
  [m]
  (if (and (map? m)
           (nil? (:now-ms m))
           (nil? (get m "now_ms"))
           (nil? (:timestamp m))
           (nil? (get m "timestamp")))
    (assoc m :now-ms (now-utc-ms))
    m))

(defn prepare-storage-put
  "Delegates to `bitecho.hub.storage/prepare-storage-put` (injecting wall-clock `:now-ms` when omitted)."
  [state cmd-map privkey-bytes default-subnet]
  (hub-storage/prepare-storage-put state (with-default-now-ms cmd-map) privkey-bytes default-subnet))

(def commit-storage-put-outcome
  "Delegates to `bitecho.hub.storage/commit-storage-put-outcome`."
  hub-storage/commit-storage-put-outcome)

(def infer-artifact-media-type
  "Delegates to `bitecho.hub.storage/infer-artifact-media-type`."
  hub-storage/infer-artifact-media-type)

(defn prepare-artifact-put
  "Delegates to `bitecho.hub.storage/prepare-artifact-put` (injecting wall-clock `:now-ms` when omitted)."
  [state cmd-map privkey-bytes default-subnet]
  (hub-storage/prepare-artifact-put state (with-default-now-ms cmd-map) privkey-bytes default-subnet))

(def commit-artifact-put-outcome
  "Delegates to `bitecho.hub.storage/commit-artifact-put-outcome`."
  hub-storage/commit-artifact-put-outcome)

(defn exec-artifact-revoke
  "Delegates to `bitecho.hub.storage/exec-artifact-revoke` (injecting wall-clock `:now-ms` when omitted)."
  [state effective-map privkey-bytes sub-id]
  (hub-storage/exec-artifact-revoke state (with-default-now-ms effective-map) privkey-bytes sub-id))

(def plan-artifact-get-pointer-sync
  "Delegates to `bitecho.hub.storage/plan-artifact-get-pointer-sync`."
  hub-storage/plan-artifact-get-pointer-sync)

(def extract-verified-remote-pointer-seq
  "Delegates to `bitecho.hub.storage/extract-verified-remote-pointer-seq`."
  hub-storage/extract-verified-remote-pointer-seq)

(def merge-artifact-put-remote-seq
  "Delegates to `bitecho.hub.storage/merge-artifact-put-remote-seq`."
  hub-storage/merge-artifact-put-remote-seq)

(def plan-pointer-readthrough
  "Delegates to `bitecho.hub.storage/plan-pointer-readthrough`."
  hub-storage/plan-pointer-readthrough)

(def matching-capability-entry?
  "Delegates to `bitecho.hub.storage/matching-capability-entry?`."
  hub-storage/matching-capability-entry?)

(def hydrate-fetched-pointer-and-blob
  "Delegates to `bitecho.hub.storage/hydrate-fetched-pointer-and-blob`."
  hub-storage/hydrate-fetched-pointer-and-blob)

(def hydrate-fetched-artifact-pointer
  "Delegates to `bitecho.hub.storage/hydrate-fetched-artifact-pointer`."
  hub-storage/hydrate-fetched-artifact-pointer)

(def hydrate-fetched-storage-pointer
  "Delegates to `bitecho.hub.storage/hydrate-fetched-storage-pointer`."
  hub-storage/hydrate-fetched-storage-pointer)

(def max-artifact-list-readthrough-entries
  "Delegates to `bitecho.hub.storage/max-artifact-list-readthrough-entries`."
  hub-storage/max-artifact-list-readthrough-entries)

(def hydrate-fetched-artifact-list
  "Delegates to `bitecho.hub.storage/hydrate-fetched-artifact-list`."
  hub-storage/hydrate-fetched-artifact-list)

(def hydrate-fetched-storage-list
  "Delegates to `bitecho.hub.storage/hydrate-fetched-storage-list`."
  hub-storage/hydrate-fetched-storage-list)

(def max-capability-list-readthrough-entries
  "Delegates to `bitecho.hub.storage/max-capability-list-readthrough-entries`."
  hub-storage/max-capability-list-readthrough-entries)

(def plan-capability-list-readthrough-entries
  "Delegates to `bitecho.hub.storage/plan-capability-list-readthrough-entries`."
  hub-storage/plan-capability-list-readthrough-entries)

(def permanent-relay-send-error?
  "Delegates to `bitecho.hub.storage/permanent-relay-send-error?`."
  hub-storage/permanent-relay-send-error?)

(def classify-relay-send-result
  "Delegates to `bitecho.hub.storage/classify-relay-send-result`."
  hub-storage/classify-relay-send-result)

(def hydrate-fetched-artifact-blob
  "Delegates to `bitecho.hub.storage/hydrate-fetched-artifact-blob`."
  hub-storage/hydrate-fetched-artifact-blob)

(def extract-publishable-pointer-artifact
  "Delegates to `bitecho.hub.storage/extract-publishable-pointer-artifact`."
  hub-storage/extract-publishable-pointer-artifact)

(def commit-pointer-replication-outcome
  "Delegates to `bitecho.hub.storage/commit-pointer-replication-outcome`."
  hub-storage/commit-pointer-replication-outcome)

;; BIP-059-S6-5c: Directory Outcome Commit Shim
(def commit-directory-register-outcome
  "Delegates to `bitecho.hub.identity/commit-directory-register-outcome`."
  hub-identity/commit-directory-register-outcome)

;; =============================================================================
;; BIP-059-S6-3: Faucet Claim Hub Shims
;; =============================================================================

(def prepare-faucet-claim
  "Delegates to `hub-sync/prepare-faucet-claim`."
  hub-sync/prepare-faucet-claim)
(def commit-faucet-claim-outcome
  "Delegates to `hub-sync/commit-faucet-claim-outcome`."
  hub-sync/commit-faucet-claim-outcome)

;; BIP-059-S6-5d: Statusz, Effect Planner, State Schema & Protocols Shims
(def prepare-statusz-query
  "Delegates to `bitecho.hub.ops/prepare-statusz-query`."
  hub-ops/prepare-statusz-query)

(def resolve-statusz-target-node
  "Delegates to `bitecho.hub.ops/resolve-statusz-target-node`."
  hub-ops/resolve-statusz-target-node)

(def format-statusz-response
  "Delegates to `bitecho.hub.ops/format-statusz-response`."
  hub-ops/format-statusz-response)

(def plan-command-effects
  "Delegates to `bitecho.hub.ops/plan-command-effects`."
  hub-ops/plan-command-effects)

(def current-state-schema-version
  "Delegates to `bitecho.hub.ops/current-state-schema-version`."
  hub-ops/current-state-schema-version)

(def migrate-light-state-schema
  "Delegates to `bitecho.hub.ops/migrate-light-state-schema`."
  hub-ops/migrate-light-state-schema)

(def record-events-cursor
  "Delegates to `bitecho.hub.ops/record-events-cursor`."
  hub-ops/record-events-cursor)

;; =============================================================================
;; BIP-059-S6-3: Governance BIP & Bounty Hub Shims
;; Extracted to `src/bitecho/hub/sync.cljc` (0 atoms, 0 wall-clock, fx/mount).
;; =============================================================================

(defn- exec-bounty-create
  ([state effective-map privkey-bytes sub-id]
   (hub-sync/exec-bounty-create state (with-default-now-ms effective-map) privkey-bytes sub-id))
  ([state effective-map privkey-bytes sub-id opts]
   (hub-sync/exec-bounty-create state (with-default-now-ms effective-map) privkey-bytes sub-id opts)))

(defn- exec-bounty-settle
  ([state effective-map privkey-bytes sub-id]
   (hub-sync/exec-bounty-settle state (with-default-now-ms effective-map) privkey-bytes sub-id))
  ([state effective-map privkey-bytes sub-id opts]
   (hub-sync/exec-bounty-settle state (with-default-now-ms effective-map) privkey-bytes sub-id opts)))

(def ^:private generalized-bounty-create-cmd? hub-sync/generalized-bounty-create-cmd?)
(def ^:private generalized-bounty-settle-cmd? hub-sync/generalized-bounty-settle-cmd?)

(defn- exec-generalized-bounty-create
  [state effective-map privkey-bytes sub-id opts]
  (hub-sync/exec-generalized-bounty-create state (with-default-now-ms effective-map) privkey-bytes sub-id opts))

(defn- exec-generalized-bounty-settle
  [state effective-map privkey-bytes sub-id opts]
  (hub-sync/exec-generalized-bounty-settle state (with-default-now-ms effective-map) privkey-bytes sub-id opts))

(def exec-bounties
  "Delegates to `hub-sync/exec-bounties`."
  hub-sync/exec-bounties)

;; BIP-059-S6-5d: Datalog, Telemetry, VCS & Peer-RPC Shims (`src/bitecho/hub/ops.cljc`)
(def apply-mode-b-query-result
  "Delegates to `bitecho.hub.ops/apply-mode-b-query-result`."
  hub-ops/apply-mode-b-query-result)

(def vcs-blob-bytes
  "Delegates to `bitecho.hub.ops/vcs-blob-bytes`."
  hub-ops/vcs-blob-bytes)

(def vcs-cmd-tokens
  "Delegates to `bitecho.hub.ops/vcs-cmd-tokens`."
  hub-ops/vcs-cmd-tokens)

(def vcs-fail-response
  "Delegates to `bitecho.hub.ops/vcs-fail-response`."
  hub-ops/vcs-fail-response)

(defn prepare-vcs-write
  "Delegates to `bitecho.hub.ops/prepare-vcs-write`, injecting `(now-utc-ms)` when `:now-ms` is omitted."
  [state req privkey-bytes default-sub]
  (hub-ops/prepare-vcs-write
   state
   (if (contains? req :now-ms) req (assoc req :now-ms (now-utc-ms)))
   privkey-bytes
   default-sub))

(def commit-vcs-write-outcome
  "Delegates to `bitecho.hub.ops/commit-vcs-write-outcome`."
  hub-ops/commit-vcs-write-outcome)

(def build-peer-rpc-snapshot
  "Delegates to `bitecho.hub.ops/build-peer-rpc-snapshot`."
  hub-ops/build-peer-rpc-snapshot)

(def default-peer-rpc-timeout-ms
  "Delegates to `bitecho.hub.ops/default-peer-rpc-timeout-ms`."
  hub-ops/default-peer-rpc-timeout-ms)

(defn sweep-expired-peer-rpc-pending
  "Delegates to `bitecho.hub.ops/sweep-expired-peer-rpc-pending`, injecting `peer-rpc-correlate-ops`."
  [state now-ms]
  (hub-ops/sweep-expired-peer-rpc-pending state now-ms peer-rpc-correlate-ops))

(def verified-member-subnets-for-peer
  "Delegates to `bitecho.hub.ops/verified-member-subnets-for-peer`."
  hub-ops/verified-member-subnets-for-peer)

(def seed-mealy-rpc-policy
  "Delegates to `bitecho.hub.ops/seed-mealy-rpc-policy`."
  hub-ops/seed-mealy-rpc-policy)

(def enable-peer-devops-admin-policy
  "Delegates to `bitecho.hub.ops/enable-peer-devops-admin-policy`."
  hub-ops/enable-peer-devops-admin-policy)

(def enable-plugin-rpc-policy
  "Delegates to `bitecho.hub.ops/enable-plugin-rpc-policy`."
  hub-ops/enable-plugin-rpc-policy)

(defn- handle-peer-rpc-frame-in-session
  [state session-id sender msg-seq frame ack-env privkey-bytes transport-opts]
  (hub-ops/handle-peer-rpc-frame-in-session
   state session-id sender msg-seq frame ack-env privkey-bytes transport-opts
   {:send-fn exec-send
    :correlate-ops peer-rpc-correlate-ops
    :now-ms (now-utc-ms)}))

(def ^:private signing-command-verbs
  "Set of protocol command verbs that require signing private key bytes.
   Invoking any of these with `nil` `privkey-bytes` fails closed with `keystore-locked`
   and a counted `:keystore-locked-write-rejected` `:diagnose` effect (Rule 5)."
  #{"register-home-set" "offer" "accept" "p2p-offer" "p2p-answer"
    "broadcast" "rendezvous-offer" "rendezvous-accept" "send" "close"
    "rpc" "repl" "rpc-respond"
    "transfer" "settle-intent" "lock-intent" "release-intent" "refund-intent"
    "query-chain-state" "submit-vouchers" "dac-attach" "dac-revoke"
    "vault-create" "spend-dac-issue" "spend-dac-spend" "spend-dac-revoke"
    "directory-register" "anchor-subnet" "epoch-tick"
    "export-poll" "export-offer" "export-reveal" "export-p2p-offer"
    "export-p2p-answer" "export-send" "ack" "export-ack" "faucet-claim"
    "storage-put" "artifact-put" "artifact-revoke" "capability-publish"
    "bip-submit" "bip-consent" "bip-object" "bounty-create" "bounty-settle"})

(defn handle-command
  "Dispatches a parsed JSON command map to its corresponding protocol verb reducer.
   Supports both flat command maps and nested {\"cmd\": ..., \"args\": {...}} maps,
   plus automatic 13-canonical-verb desugaring (`BIP-005` / `BIP-039 Wave B`).
   Tags outgoing envelopes with :subnet-id from state or command."
  ([state cmd-map privkey-bytes]
   (handle-command state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [nested-args (or (get cmd-map "args") (:args cmd-map))
         raw-effective (if (map? nested-args)
                         (merge nested-args (dissoc cmd-map "args" :args))
                         cmd-map)
         raw-cmd (or (get raw-effective "cmd") (:cmd raw-effective))
         help-requested? (or (cli/help-requested? cmd-map)
                             (cli/help-requested? raw-effective))]
     (if help-requested?
       {:state state
        :response (let [v (when (and (string? raw-cmd) (not= raw-cmd "help")) raw-cmd)]
                    (assoc (cli/public-help-payload v) "verb" (str (or raw-cmd "help"))))
        :net-envelopes []
        :stdout-events []}
       (let [effective-map (if (contains? #{"put" "get" "list" "lock" "spend" "connect" "query" "wait-event"} (str raw-cmd))
                             (cli/desugar-cli-cmd-map raw-effective)
                             raw-effective)
             legacy-verb (or (get effective-map "legacy_verb")
                             (when (and (nil? (get raw-effective "canonical_cmd"))
                                        (string? raw-cmd)
                                        (contains? cli/legacy-verb-desugar-table raw-cmd)
                                        (not (contains? cli/canonical-cli-verbs-set raw-cmd)))
                               raw-cmd))
             legacy-diag (when legacy-verb
                           {:effect :diagnose
                            :type :diagnose
                            :reason :legacy-verb-used
                            :legacy-verb legacy-verb
                            :canonical-verb (or (get effective-map "canonical_cmd")
                                                (get-in cli/legacy-verb-desugar-table [legacy-verb :canonical]))})
             state (if legacy-verb
                     (hub-common/bump-diag state :legacy-verb-used)
                     state)
             cmd-name (or (get effective-map "cmd") (:cmd effective-map))
             raw-min-balance (or (get effective-map "min_balance") (get effective-map "min-balance")
                                 (:min-balance effective-map) (:min_balance effective-map))
             min-balance (when (some? raw-min-balance) (parse-long-safe raw-min-balance nil))
             offer-action (when (= cmd-name "offer")
                            (let [raw-act (or (get effective-map "action") (:action effective-map))]
                              (when (some? raw-act)
                                (str/lower-case (str/trim (str raw-act))))))
             burn-bearing? (and (contains? #{"send" "broadcast" "offer" "rendezvous-offer" "transfer"} cmd-name)
                                (not (and (= cmd-name "offer")
                                          (some? offer-action)
                                          (not (contains? #{"" "offer" "create"} offer-action)))))
             sub-id-raw (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            (:subnet-id state))
             sub-id-str (when sub-id-raw (str sub-id-raw))
             spendable (long (or (get-in state [:account :spendable]) (get-in state [:account :balance]) 0))
             required-burn (long (cond
                                   (= cmd-name "transfer")
                                   (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) nil) 500)
                                   (= cmd-name "broadcast")
                                   (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) nil)
                                       (effective-broadcast-burn-floor state (or sub-id-str "global") false))
                                   :else
                                   (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)
                                                            (get effective-map "price") (:price effective-map)) nil)
                                       (effective-signaling-burn-floor state))))]
         (if (and burn-bearing? min-balance (< (- spendable required-burn) (long min-balance)))
           (let [ev {"event" "budget-floor-reached"
                     "spendable" spendable
                     "required_burn" required-burn
                     "min_balance" (long min-balance)}
                 st' (hub-common/bump-diag state :below-min-balance-rejected)]
             {:state (enqueue-actionable-events st' [ev])
              :response {"ok" false
                         "error" "below-min-balance"
                         "spendable" spendable
                         "required_burn" required-burn
                         "min_balance" (long min-balance)}
              :net-envelopes []
              :stdout-events [ev]})
           (let [fallback-dispatch
                 (fn [state effective-map privkey-bytes opts]
                   (case (or (get effective-map "cmd") (:cmd effective-map))
                     "discover" (exec-discover state)
                     "register-home-set" (exec-register-home-set state effective-map privkey-bytes)
                     "offer" (cond
                               (or (nil? offer-action) (contains? #{"" "offer" "create"} offer-action))
                               (exec-offer state effective-map privkey-bytes opts)

                               (= "accept" offer-action)
                               (exec-accept state effective-map privkey-bytes)

                               :else
                               {:state (hub-common/bump-diag state :invalid-offer-action)
                                :response {"ok" false
                                           "error" "invalid-offer-action"
                                           "action" offer-action}
                                :net-envelopes []
                                :stdout-events []})
                     "accept" (exec-accept state effective-map privkey-bytes)
                     "p2p-offer" (exec-p2p-offer state effective-map privkey-bytes)
                     "p2p-answer" (exec-p2p-answer state effective-map privkey-bytes)
                     "broadcast" (exec-broadcast state effective-map privkey-bytes opts)
                     "rendezvous-policy" (exec-rendezvous-policy state effective-map)
                     "rendezvous-offer" (exec-rendezvous-offer state effective-map privkey-bytes)
                     "rendezvous-accept" (exec-rendezvous-accept state effective-map privkey-bytes)
                     "send" (exec-send state effective-map privkey-bytes)
                     "inbox" (exec-inbox state effective-map)
                     "close" (exec-close state effective-map privkey-bytes)
                     "account" (exec-sync-account state effective-map)
                     "sync-account" (exec-sync-account state effective-map)
                     "query-chain-state" (let [env (build-chain-state-query-envelope (:pubkey state) privkey-bytes effective-map)]
                                           {:state state
                                            :response {"ok" true "query_sent" true}
                                            :net-envelopes [env]
                                            :stdout-events []})
                     "anchor-subnet" (exec-anchor-subnet state effective-map privkey-bytes (or sub-id-str "global"))
                     "epoch-tick" (exec-epoch-tick state effective-map privkey-bytes (or sub-id-str "global"))
                     "verify-subnet-anchor" (exec-verify-subnet-anchor state effective-map (or sub-id-str "global"))
                     "retransmit-outbox" (exec-retransmit-outbox state effective-map privkey-bytes)
                     "export-poll" (exec-export-poll state effective-map privkey-bytes)
                     "import-poll" (exec-import-poll state effective-map privkey-bytes)
                     "import" (exec-import state effective-map privkey-bytes)
                     "import-envelope" (exec-import state effective-map privkey-bytes)
                     "export-offer" (exec-export-offer state effective-map privkey-bytes)
                     "export-reveal" (exec-export-reveal state effective-map privkey-bytes)
                     "export-p2p-offer" (exec-export-p2p-offer state effective-map privkey-bytes)
                     "export-p2p-answer" (exec-export-p2p-answer state effective-map privkey-bytes)
                     "export-send" (exec-export-send state effective-map privkey-bytes)
                     "ack" (exec-ack state effective-map privkey-bytes)
                     "export-ack" (exec-export-ack state effective-map privkey-bytes)
                     "service"
                     (let [sub (str/lower-case (str (or (get effective-map "subcommand") (:subcommand effective-map) "list")))
                           peer (or (get effective-map "peer") (:peer effective-map))
                           sid (or (get effective-map "service_id") (get effective-map "service") (:service-id effective-map))
                           op (or (get effective-map "op") (:op effective-map))
                           sub-filter (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
                           cur-ep (long (or (:finalized-epoch state) (:epoch state) 0))]
                       (case sub
                         "list"
                         (let [svcs (service-gw/resolve-remote-rpc-services
                                     state {:peer peer :subnet-id sub-filter})]
                           {:state state
                            :response {"ok" true
                                       "count" (count svcs)
                                       "services" (mapv (fn [s]
                                                          {"service_id" (:service-id s)
                                                           "provider" (:provider s)
                                                           "subnet_id" (:subnet-id s)
                                                           "version" (:version s)
                                                           "manifest_cid" (:manifest-cid s)
                                                           "ops" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) (:ops s))
                                                           "pricing_model" (name (or (:pricing-model s) :flat))
                                                           "price_ech" (:price-ech s)
                                                           "settlement_mode" (name (or (:settlement-mode s) :burn))
                                                           "recipient_principal" (:recipient-principal s)
                                                           "descriptor_hash" (:descriptor-hash s)
                                                           "advertise" true})
                                                        svcs)}
                            :net-envelopes []
                            :stdout-events []})

                         "quote"
                         (let [q-res (service-gw/dry-run-quote-remote-service
                                      state {:peer peer
                                             :service-id sid
                                             :op op
                                             :subnet-id sub-filter
                                             :current-epoch cur-ep
                                             :ttl-epochs service-gw/max-quote-ttl-epochs})]
                           {:state state
                            :response (if (:ok? q-res)
                                        (let [q (:quote q-res)]
                                          {"ok" true
                                           "peer" (:peer q-res)
                                           "subnet_id" (:subnet-id q-res)
                                           "quote_hash" (:quote-hash q-res)
                                           "quote" {"schema" (subs (str (:schema q)) 1)
                                                    "service_id" (:service-id q)
                                                    "op" (if (keyword? (:op q)) (subs (str (:op q)) 1) (str (:op q)))
                                                    "manifest_cid" (:manifest-cid q)
                                                    "descriptor_hash" (:descriptor-hash q)
                                                    "pricing_model" (name (:pricing-model q))
                                                    "max_price_ech" (:max-price-ech q)
                                                    "settlement_mode" (name (:settlement-mode q))
                                                    "recipient_principal" (:recipient-principal q)
                                                    "quoted_epoch" (:quoted-epoch q)
                                                    "quote_expires_epoch" (:quote-expires-epoch q)}})
                                        {"ok" false
                                         "error" (name (or (:error q-res) :rpc-quote-failed))
                                         "service_id" sid})
                            :net-envelopes []
                            :stdout-events []})

                         {:state state
                          :response {"ok" false "error" "unknown-service-subcommand" "subcommand" sub}
                          :net-envelopes []
                          :stdout-events []}))
                     ("bounty-create" "bounty-publish")
                     (if (generalized-bounty-create-cmd? effective-map)
                       (exec-generalized-bounty-create state effective-map privkey-bytes sub-id-str opts)
                       (exec-bounty-create state effective-map privkey-bytes sub-id-str opts))
                     "bounty-settle" (if (generalized-bounty-settle-cmd? state effective-map sub-id-str)
                                       (exec-generalized-bounty-settle state effective-map privkey-bytes sub-id-str opts)
                                       (exec-bounty-settle state effective-map privkey-bytes sub-id-str opts))
                     "unsupported-cli-flag"
                     {:state (hub-common/bump-diag state :unsupported-cli-flag)
                      :response {"ok" false
                                 "error" "unsupported-cli-flag"
                                 "verb" (or (get effective-map "canonical_cmd") "get")
                                 "flag" (or (get effective-map "unsupported_flag") "--domain")
                                 "hint" (or (get effective-map "hint")
                                            "Directory lookup uses 'get --name <domain/nickname>'; '--domain' is only for 'put'.")}
                      :effects [{:effect :diagnose
                                 :reason :unsupported-cli-flag
                                 :verb (or (get effective-map "canonical_cmd") "get")
                                 :flag (or (get effective-map "unsupported_flag") "--domain")}]
                      :net-envelopes []
                      :stdout-events []}
                     "help" {:state state
                             :response (cli/public-help-payload)
                             :net-envelopes []
                             :stdout-events []}
                     "faucet-claim" (dissoc (prepare-faucet-claim state effective-map) :ok?)
                     {:state (hub-common/bump-diag state :protocol-mismatch)
                      :response {"ok" false
                                 "error" "unknown-command"
                                 "failure_type" "protocol-mismatch"}
                      :effects [{:effect :diagnose
                                 :type :diagnose
                                 :reason :protocol-mismatch
                                 :cmd (or (get effective-map "cmd") (:cmd effective-map))}]
                      :net-envelopes []
                      :stdout-events []}))
                 res (if (and (nil? privkey-bytes) (contains? signing-command-verbs cmd-name))
                       (keystore-locked-result state cmd-name)
                       (let [gcid (let [g (:genesis-anchor-cid state)]
                                    (if (and (string? g) (= 64 (count g)))
                                      g
                                      "0000000000000000000000000000000000000000000000000000000000000000"))
                             k0 (kernel/init-kernel-state {:genesis-cid gcid})
                             eff-now (long (or (parse-long-safe (or (get effective-map "now_ms") (:now-ms effective-map)) nil)
                                               (now-utc-ms)))
                             [k1 kfx] (kernel/step-one
                                       k0
                                       {:op :light/command
                                        :genesis-cid gcid
                                        :light-state state
                                        :cmd-map effective-map
                                        :privkey-bytes privkey-bytes
                                        :subnet-id sub-id-str
                                        :opts (assoc (if (map? opts) opts {})
                                                     :retransmit-fn retransmit-unacked-outbox
                                                     :sync-account-fn exec-sync-account
                                                     :encode-fn encode-light-state
                                                     :decode-fn decode-light-state
                                                     :send-fn exec-send
                                                     :correlate-ops peer-rpc-correlate-ops)
                                        :now-ms eff-now
                                        :dispatch-fn fallback-dispatch})
                             reply-payload (some #(when (and (= :fx/emit (:fx/type %))
                                                             (= :light/command-result (:op %)))
                                                    (:payload %))
                                                 kfx)]
                         (merge
                          (when (map? (:extra reply-payload)) (:extra reply-payload))
                          (cond-> {:state (or (get-in k1 [:ephemeral :light/last-state]) state)
                                   :response (:response reply-payload)
                                   :net-envelopes (vec (or (:net-envelopes reply-payload) []))
                                   :stdout-events (vec (or (:stdout-events reply-payload) []))}
                            (seq (:effects reply-payload))
                            (assoc :effects (:effects reply-payload))))))
                 res' (cond-> (if (seq (:net-envelopes res))
                                (update res :net-envelopes (fn [envs]
                                                             (mapv (fn [e]
                                                                     (if (or (nil? (:subnet-id e)) (= (:subnet-id e) "global"))
                                                                       (assoc e :subnet-id (or sub-id-str (:subnet-id e) "global"))
                                                                       e))
                                                                   envs)))
                                res)
                        legacy-diag (update :effects (fnil conj []) legacy-diag))]
             (if (seq (:stdout-events res'))
               (update res' :state enqueue-actionable-events (:stdout-events res'))
               res'))))))))

;; -----------------------------------------------------------------------------
;; Inbound Wire Payload Handlers (Pure Helpers)
;; -----------------------------------------------------------------------------

(def unwrap-wire-message
  "Delegated to `bitecho.hub.wire-ingress/unwrap-wire-message`."
  hub-wire/unwrap-wire-message)

(def handle-wire-offer "Delegated to `bitecho.hub.session/handle-wire-offer`." hub-session/handle-wire-offer)

(def handle-wire-accept "Delegated to `bitecho.hub.session/handle-wire-accept`." hub-session/handle-wire-accept)

(def build-session-ack-envelope "Delegated to `bitecho.hub.messaging/build-session-ack-envelope`." hub-msg/build-session-ack-envelope)

(def build-unacked-replay-envelopes "Delegated to `bitecho.hub.session/build-unacked-replay-envelopes`." hub-session/build-unacked-replay-envelopes)

(def handle-wire-p2p-offer "Delegated to `bitecho.hub.messaging/handle-wire-p2p-offer`." hub-msg/handle-wire-p2p-offer)

(defn handle-wire-p2p-hub-relay-guarded
  "Delegated to `bitecho.hub.messaging/handle-wire-p2p-hub-relay-guarded`."
  ([state msg privkey-bytes] (hub-msg/handle-wire-p2p-hub-relay-guarded state msg privkey-bytes {:dispatch-wire-payload-fn handle-wire-payload}))
  ([state msg privkey-bytes opts] (hub-msg/handle-wire-p2p-hub-relay-guarded state msg privkey-bytes (assoc (or opts {}) :dispatch-wire-payload-fn handle-wire-payload))))

(defn handle-wire-p2p-link-bind
  "Delegated to `bitecho.hub.messaging/handle-wire-p2p-link-bind`."
  ([state msg] (hub-msg/handle-wire-p2p-link-bind state msg nil {:retransmit-fn retransmit-unacked-outbox}))
  ([state msg privkey-bytes] (hub-msg/handle-wire-p2p-link-bind state msg privkey-bytes {:retransmit-fn retransmit-unacked-outbox}))
  ([state msg privkey-bytes opts] (hub-msg/handle-wire-p2p-link-bind state msg privkey-bytes (assoc (or opts {}) :retransmit-fn retransmit-unacked-outbox))))

(def handle-wire-broadcast "Delegated to `bitecho.hub.messaging/handle-wire-broadcast`." hub-msg/handle-wire-broadcast)
(def handle-wire-encrypted-broadcast "Delegated to `bitecho.hub.messaging/handle-wire-encrypted-broadcast`." hub-msg/handle-wire-encrypted-broadcast)
(def resolve-keybox-trusted-stewards "Delegated to `bitecho.hub.messaging/resolve-keybox-trusted-stewards`." hub-msg/resolve-keybox-trusted-stewards)

(defn commit-keybox-bundle-fetch-outcome
  "Delegated to `bitecho.hub.messaging/commit-keybox-bundle-fetch-outcome`."
  [state eff outcome]
  (hub-msg/commit-keybox-bundle-fetch-outcome state eff outcome {:enqueue-events-fn enqueue-actionable-events}))

(def handle-wire-chain-state-snapshot
  "Delegated to `bitecho.hub.wire-ingress/handle-wire-chain-state-snapshot`."
  hub-wire/handle-wire-chain-state-snapshot)

(def replication-pointer-verify-ctx
  "Delegated to `bitecho.hub.wire-ingress/replication-pointer-verify-ctx`."
  hub-wire/replication-pointer-verify-ctx)

(defn handle-wire-payload
  "Delegated to `bitecho.hub.wire-ingress/handle-wire-payload` with shell callback hooks."
  ([state raw-payload-or-event privkey-bytes]
   (handle-wire-payload state raw-payload-or-event privkey-bytes nil))
  ([state raw-payload-or-event privkey-bytes transport-opts]
   (hub-wire/handle-wire-payload
    state raw-payload-or-event privkey-bytes transport-opts
    {:check-wire-version-fn check-wire-version-compatibility
     :check-wire-format-fn check-wire-format-compatibility
     :effective-subscribed-subnets-fn effective-subscribed-subnets
     :effective-skew-limit-fn effective-wire-epoch-skew-limit
     :enqueue-events-fn enqueue-actionable-events
     :handle-peer-rpc-frame-fn handle-peer-rpc-frame-in-session
     :bump-peer-rpc-generation-fn bump-peer-rpc-generation
     :retransmit-fn retransmit-unacked-outbox
     :dispatch-wire-payload-fn handle-wire-payload})))

;; -----------------------------------------------------------------------------
;; JSONL Line Processor
;; -----------------------------------------------------------------------------

(defn process-jsonl-line
  "Delegated to `bitecho.hub.wire-ingress/process-jsonl-line`."
  [state line-str privkey-bytes]
  (hub-wire/process-jsonl-line state line-str privkey-bytes {:handle-command-fn handle-command}))

;; -----------------------------------------------------------------------------
;; BIP-059-S6-6c: Delegated Shims -> `bitecho.hub.federation`
;; -----------------------------------------------------------------------------

(def init-multi-subnet-multiplexer
  "Delegates to `hub-fed/init-multi-subnet-multiplexer`."
  hub-fed/init-multi-subnet-multiplexer)

(def register-subnet-instance
  "Delegates to `hub-fed/register-subnet-instance`."
  hub-fed/register-subnet-instance)

(def remove-subnet-instance
  "Delegates to `hub-fed/remove-subnet-instance`."
  hub-fed/remove-subnet-instance)

(defn route-multiplexed-envelope
  "Delegates to `hub-fed/route-multiplexed-envelope` with non-circular wire callback."
  ([mux envelope privkey-bytes]
   (hub-fed/route-multiplexed-envelope mux envelope privkey-bytes
                                       {:handle-wire-payload handle-wire-payload}))
  ([mux envelope privkey-bytes opts]
   (hub-fed/route-multiplexed-envelope mux envelope privkey-bytes
                                       (merge {:handle-wire-payload handle-wire-payload} opts))))

(defn dispatch-multiplexed-command
  "Delegates to `hub-fed/dispatch-multiplexed-command` with non-circular command callback."
  ([mux subnet-id cmd-map privkey-bytes]
   (hub-fed/dispatch-multiplexed-command mux subnet-id cmd-map privkey-bytes
                                         {:handle-command handle-command}))
  ([mux subnet-id cmd-map privkey-bytes opts]
   (hub-fed/dispatch-multiplexed-command mux subnet-id cmd-map privkey-bytes
                                         (merge {:handle-command handle-command} opts))))

(def normalize-nodes-for-bootstrap
  "Delegates to `hub-fed/normalize-nodes-for-bootstrap`."
  hub-fed/normalize-nodes-for-bootstrap)

(def canonical-bootstrap-payload
  "Delegates to `hub-fed/canonical-bootstrap-payload`."
  hub-fed/canonical-bootstrap-payload)

(def sign-bootstrap-descriptor
  "Delegates to `hub-fed/sign-bootstrap-descriptor`."
  hub-fed/sign-bootstrap-descriptor)

(def verify-bootstrap-descriptor
  "Delegates to `hub-fed/verify-bootstrap-descriptor`."
  hub-fed/verify-bootstrap-descriptor)

(def format-bootstrap-txt-pure
  "Delegates to `hub-fed/format-bootstrap-txt-pure`."
  hub-fed/format-bootstrap-txt-pure)

(def parse-bootstrap-descriptor-pure
  "Delegates to `hub-fed/parse-bootstrap-descriptor-pure`."
  hub-fed/parse-bootstrap-descriptor-pure)

(def verify-federated-domain-bootstrap
  "Delegates to `hub-fed/verify-federated-domain-bootstrap`."
  hub-fed/verify-federated-domain-bootstrap)

(def build-subnet-advertisement
  "Delegates to `hub-fed/build-subnet-advertisement`."
  hub-fed/build-subnet-advertisement)

(def parse-subnet-advertisement
  "Delegates to `hub-fed/parse-subnet-advertisement`."
  hub-fed/parse-subnet-advertisement)

(defn run-zero-burn-team-subnet-demo
  "Delegates to `hub-fed/run-zero-burn-team-subnet-demo`."
  []
  (hub-fed/run-zero-burn-team-subnet-demo
   {:init-light-state init-light-state
    :handle-command handle-command
    :handle-wire-payload handle-wire-payload}))

(defn run-two-domain-federation-demo
  "Delegates to `hub-fed/run-two-domain-federation-demo`."
  []
  (hub-fed/run-two-domain-federation-demo
   {:init-light-state init-light-state
    :handle-wire-payload handle-wire-payload}))

(defn run-three-way-p2p-broadcast-demo
  "Delegates to `hub-fed/run-three-way-p2p-broadcast-demo`."
  ([] (run-three-way-p2p-broadcast-demo config/default-network-uri))
  ([subnet-id]
   (hub-fed/run-three-way-p2p-broadcast-demo
    subnet-id
    {:init-light-state init-light-state
     :handle-command handle-command
     :handle-wire-payload handle-wire-payload})))

(defn init-anchor-state
  "Delegates to `hub-fed/init-anchor-state`."
  ([] (init-anchor-state {} {}))
  ([identity-pub-map] (init-anchor-state identity-pub-map {}))
  ([identity-pub-map opts]
   (hub-fed/init-anchor-state identity-pub-map
                              (assoc (or opts {}) :init-light-state-fn init-light-state))))

(def set-service-offer
  "Delegates to `hub-fed/set-service-offer`."
  hub-fed/set-service-offer)

(def queue-incoming-offer
  "Delegates to `hub-fed/queue-incoming-offer`."
  hub-fed/queue-incoming-offer)

(def approve-offer
  "Delegates to `hub-fed/approve-offer`."
  hub-fed/approve-offer)

(def deny-offer
  "Delegates to `hub-fed/deny-offer`."
  hub-fed/deny-offer)

(def register-supervised-agent
  "Delegates to `hub-fed/register-supervised-agent`."
  hub-fed/register-supervised-agent)

(def log-agent-activity
  "Delegates to `hub-fed/log-agent-activity`."
  hub-fed/log-agent-activity)

(def pause-agent
  "Delegates to `hub-fed/pause-agent`."
  hub-fed/pause-agent)

(def resume-agent
  "Delegates to `hub-fed/resume-agent`."
  hub-fed/resume-agent)

(def revoke-agent-dac
  "Delegates to `hub-fed/revoke-agent-dac`."
  hub-fed/revoke-agent-dac)

(def sanitize-anchor-state-for-persistence
  "Delegates to `hub-fed/sanitize-anchor-state-for-persistence`."
  hub-fed/sanitize-anchor-state-for-persistence)

(def create-team-call-subnet
  "Delegates to `hub-fed/create-team-call-subnet`."
  hub-fed/create-team-call-subnet)

(def anchor-dashboard-view
  "Delegates to `hub-fed/anchor-dashboard-view`."
  hub-fed/anchor-dashboard-view)
