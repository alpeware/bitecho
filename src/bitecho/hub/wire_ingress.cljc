(ns bitecho.hub.wire-ingress
  "BIP-059-S6-7 (Wave 8A): Pure Sans-IO Wire Ingress, Replication, Quorum Sync & JSONL Hub.
   - Pure Sans-IO extraction: 0 atoms, 0 I/O, 0 wall-clock calls, 0 circular requires.
   - All diagnostic counters flow exclusively through `bitecho.hub.common/bump-diag`."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [clojure.string :as str]))

(def ^:private bytes? hub-common/bytes?)

(def ^:private supported-wire-formats
  #{"fressian-v1" :fressian-v1})

(def ^:private default-max-offer-epoch-skew
  120)

(defn- math-abs
  [n]
  #?(:clj (Math/abs (long n))
     :cljs (js/Math.abs n)))

(defn- rolling-upgrade-compatible?
  [local-version remote-version]
  (and (integer? local-version)
       (integer? remote-version)
       (<= hub-common/min-supported-wire-version (long local-version) hub-common/max-supported-wire-version)
       (<= hub-common/min-supported-wire-version (long remote-version) hub-common/max-supported-wire-version)
       (<= (math-abs (- (long local-version) (long remote-version))) 1)))

(defn- default-check-wire-version-compatibility
  [msg]
  (if-not (map? msg)
    {:ok? false
     :error "unsupported-wire-version"
     :version nil
     :min-supported hub-common/min-supported-wire-version
     :max-supported hub-common/max-supported-wire-version}
    (let [has-v? (or (contains? msg :protocol-version)
                     (contains? msg "protocol_version")
                     (contains? msg :wire-version))
          raw-v (if (contains? msg :protocol-version)
                  (:protocol-version msg)
                  (if (contains? msg "protocol_version")
                    (get msg "protocol_version")
                    (:wire-version msg)))]
      (cond
        (or (not has-v?) (nil? raw-v))
        {:ok? true :version hub-common/current-wire-version :legacy-unversioned? true}

        (and (integer? raw-v)
             (<= hub-common/min-supported-wire-version (long raw-v) hub-common/max-supported-wire-version)
             (rolling-upgrade-compatible? hub-common/current-wire-version (long raw-v)))
        {:ok? true :version (long raw-v) :legacy-unversioned? false}

        :else
        {:ok? false
         :error "unsupported-wire-version"
         :version raw-v
         :min-supported hub-common/min-supported-wire-version
         :max-supported hub-common/max-supported-wire-version}))))

(defn- default-check-wire-format-compatibility
  [msg]
  (if-not (map? msg)
    {:ok? false :error "unsupported-wire-format" :wire-format nil :supported-formats ["fressian-v1"]}
    (let [has-fmt? (or (contains? msg :wire-format)
                       (contains? msg "wire_format")
                       (contains? msg "wire-format"))
          raw-fmt (cond
                    (contains? msg :wire-format) (:wire-format msg)
                    (contains? msg "wire_format") (get msg "wire_format")
                    (contains? msg "wire-format") (get msg "wire-format")
                    :else nil)]
      (cond
        (or (not has-fmt?) (nil? raw-fmt))
        {:ok? true :wire-format hub-common/current-wire-format :legacy-unversioned? true}

        (contains? supported-wire-formats raw-fmt)
        (let [norm-str (if (keyword? raw-fmt) (name raw-fmt) (str raw-fmt))]
          {:ok? true :wire-format norm-str :legacy-unversioned? false})

        :else
        {:ok? false
         :error "unsupported-wire-format"
         :wire-format raw-fmt
         :supported-formats ["fressian-v1"]}))))

(defn- default-effective-subscribed-subnets
  [state]
  (let [expected-subnet (str (or (:subnet-id state) "global"))
        active-net-uri (or (:network-uri state)
                           (config/resolve-network-uri (:bootstrap state))
                           "devnet.bitecho.org")
        explicit (into #{} (map str (or (:subscribed-subnets state) #{})))]
    (cond-> explicit
      expected-subnet (conj expected-subnet)
      (config/equivalent-subnet-id? "global" expected-subnet active-net-uri) (conj "global"))))

(defn- default-effective-wire-epoch-skew-limit
  [state msg-type target-sid]
  (let [base-skew (max 1 (long (or (:max-epoch-skew state) 15)))
        closed-sess? (and (some? target-sid)
                          (= "closed" (get-in state [:sessions target-sid :state])))]
    (if (and (not closed-sess?)
             (contains? #{:channel-offer :rendezvous-offer-header :p2p-offer :sealed-message} msg-type))
      (max 1 (long (or (:max-offer-epoch-skew state)
                       (max default-max-offer-epoch-skew base-skew))))
      base-skew)))

;; -----------------------------------------------------------------------------
;; Inbound Wire Unwrapping
;; -----------------------------------------------------------------------------

(defn unwrap-wire-message
  "Pure helper recursively unpacking and canonicalizing wire envelopes, thawed payloads, and inner events."
  [raw-payload-or-event]
  (cond
    (bytes? raw-payload-or-event)
    (if-let [thawed (try (hub-common/thaw-payload raw-payload-or-event)
                         (catch #?(:clj Exception :cljs :default) _ nil))]
      (recur thawed)
      nil)

    (and (map? raw-payload-or-event) (map? (:event raw-payload-or-event)))
    (let [ver (or (:protocol-version raw-payload-or-event) (get raw-payload-or-event "protocol_version"))
          sub (or (:subnet-id raw-payload-or-event) (get raw-payload-or-event "subnet_id") (get raw-payload-or-event "subnet-id"))
          unwrapped (unwrap-wire-message (:event raw-payload-or-event))]
      (cond-> unwrapped
        (and (map? unwrapped) ver (not (contains? unwrapped :protocol-version)) (not (contains? unwrapped "protocol_version")))
        (assoc :protocol-version ver)
        (and (map? unwrapped) sub (not (contains? unwrapped :subnet-id)) (not (contains? unwrapped "subnet_id")) (not (contains? unwrapped "subnet-id")))
        (assoc :subnet-id (str sub))))

    (and (map? raw-payload-or-event) (map? (:message raw-payload-or-event)))
    (let [ver (or (:protocol-version raw-payload-or-event) (get raw-payload-or-event "protocol_version"))
          sub (or (:subnet-id raw-payload-or-event) (get raw-payload-or-event "subnet_id") (get raw-payload-or-event "subnet-id"))
          p (:payload (:message raw-payload-or-event))
          unwrapped (if (bytes? p)
                      (unwrap-wire-message (try (hub-common/thaw-payload p)
                                                (catch #?(:clj Exception :cljs :default) _ nil)))
                      (if (map? p) (unwrap-wire-message p) nil))]
      (cond-> unwrapped
        (and (map? unwrapped) ver (not (contains? unwrapped :protocol-version)) (not (contains? unwrapped "protocol_version")))
        (assoc :protocol-version ver)
        (and (map? unwrapped) sub (not (contains? unwrapped :subnet-id)) (not (contains? unwrapped "subnet_id")) (not (contains? unwrapped "subnet-id")))
        (assoc :subnet-id (str sub))))

    (and (map? raw-payload-or-event)
         (or (= :receive-gossip (:type raw-payload-or-event))
             (= :receive-gossip (:bitecho/type raw-payload-or-event))
             (= "receive-gossip" (:type raw-payload-or-event))
             (= "receive-gossip" (get raw-payload-or-event "type"))))
    (let [inner (or (:envelope raw-payload-or-event)
                    (:message raw-payload-or-event)
                    (:payload raw-payload-or-event)
                    (get raw-payload-or-event "envelope")
                    (get raw-payload-or-event "message")
                    (get raw-payload-or-event "payload"))]
      (if (bytes? inner)
        (unwrap-wire-message (try (hub-common/thaw-payload inner)
                                  (catch #?(:clj Exception :cljs :default) _ nil)))
        (unwrap-wire-message inner)))

    (and (map? raw-payload-or-event)
         (or (contains? raw-payload-or-event :bitecho/type)
             (contains? raw-payload-or-event :type)
             (contains? raw-payload-or-event "type")
             (contains? raw-payload-or-event "cmd")
             (contains? raw-payload-or-event :transfer)
             (contains? raw-payload-or-event "transfer")
             (contains? raw-payload-or-event :validator-pubkey)
             (contains? raw-payload-or-event "validator-pubkey")
             (contains? raw-payload-or-event "validator_pubkey")))
    (fressian/strip-untrusted-crypto-tags raw-payload-or-event)

    (and (map? raw-payload-or-event)
         (or (contains? raw-payload-or-event :protocol-version)
             (contains? raw-payload-or-event "protocol_version")))
    (fressian/strip-untrusted-crypto-tags raw-payload-or-event)

    :else nil))

(defn- wire-bounds-error?
  [err-kw]
  (let [nm (when (keyword? err-kw) (name err-kw))]
    (boolean
     (or (contains? #{:wire-size-exceeded :wire-bounds-exceeded :wire-depth-exceeded
                      :wire-nodes-exceeded :wire-collection-len-exceeded} err-kw)
         (and nm (str/starts-with? nm "wire-max-"))))))

(defn- env2-candidate-map?
  [m]
  (boolean (and (map? m)
                (= 2 (:v m))
                (or (contains? m :proof) (contains? m :sig) (contains? m :body)))))

(defn unwrap-wire-message-detailed
  "Wave 31B (Risks 5a & 10): Bounded v1/v2 wire unwrapper returning
   `{:ok? true :msg m :wire-version (:v1|:v2) :peer-id <str-or-nil>}` or
   `{:ok? false :error err-kw :wire-version (:v1|:v2) :diagnose {...}}`.
   Eliminates silent drops on light-node and browser ingress."
  ([raw-payload-or-event] (unwrap-wire-message-detailed raw-payload-or-event nil))
  ([raw-payload-or-event unwrap-opts]
   (let [eff-opts (merge {:envelope-v2-read? true} (when (map? unwrap-opts) unwrap-opts))
         verify-v2 (fn [candidate raw-orig]
                     (let [u (try (core-mesh/unwrap-authenticated-agent-event (or raw-orig candidate) eff-opts)
                                  (catch #?(:clj Exception :cljs :default) _ nil))]
                       (if (and (map? u) (= 2 (:envelope-version u)))
                         (let [unwrapped (unwrap-wire-message (fressian/strip-untrusted-crypto-tags u))]
                           (if (map? unwrapped)
                             {:ok? true
                              :msg unwrapped
                              :wire-version :v2
                              :peer-id (:sender u)}
                             {:ok? false
                              :error :wire-ingress-decode-dropped
                              :wire-version :v2
                              :diagnose {:effect :diagnose :type :diagnose :reason :wire-ingress-decode-dropped}}))
                         {:ok? false
                          :error :env2-invalid-signed-envelope
                          :wire-version :v2
                          :diagnose {:effect :diagnose :type :diagnose :reason :env2-invalid-signed-envelope}})))
         verify-v1-sender (fn [candidate]
                            (when (and (map? candidate)
                                       (some? (or (:signature candidate) (:sig candidate) (:principal-proof candidate)))
                                       (some? (or (:agent-pubkey candidate) (:sender candidate) (:event candidate))))
                              (let [u (try (core-mesh/unwrap-authenticated-agent-event candidate {:envelope-v2-read? false})
                                           (catch #?(:clj Exception :cljs :default) _ nil))
                                    s (when (map? u)
                                        (or (:sender u) (:agent-pubkey u)))]
                                (when (and (string? s) (not (str/blank? s)))
                                  (str/lower-case (str/trim s))))))]
     (cond
       (bytes? raw-payload-or-event)
       (let [thawed (hub-common/thaw-payload-detailed raw-payload-or-event)]
         (if-not (:ok? thawed)
           {:ok? false
            :error (:error thawed)
            :wire-version :v1
            :diagnose (:diagnose thawed)}
           (let [v (:value thawed)]
             (if (env2-candidate-map? v)
               (verify-v2 v raw-payload-or-event)
               (let [m (unwrap-wire-message v)
                     auth-s (when (map? m) (verify-v1-sender v))]
                 (if (map? m)
                   (cond-> {:ok? true :msg m :wire-version :v1}
                     auth-s (assoc :authenticated-sender auth-s))
                   {:ok? false
                    :error :wire-ingress-decode-dropped
                    :wire-version :v1
                    :diagnose {:effect :diagnose :type :diagnose :reason :wire-ingress-decode-dropped}}))))))

       (env2-candidate-map? raw-payload-or-event)
       (verify-v2 raw-payload-or-event nil)

       :else
       (let [m (unwrap-wire-message raw-payload-or-event)
             auth-s (when (map? m) (verify-v1-sender raw-payload-or-event))]
         (if (map? m)
           (cond-> {:ok? true :msg m :wire-version :v1}
             auth-s (assoc :authenticated-sender auth-s))
           {:ok? false
            :error :wire-ingress-decode-dropped
            :wire-version :v1
            :diagnose {:effect :diagnose :type :diagnose :reason :wire-ingress-decode-dropped}}))))))

;; -----------------------------------------------------------------------------
;; Chain-State Quorum Sync Handler
;; -----------------------------------------------------------------------------

(defn handle-wire-chain-state-snapshot
  "Handles incoming validator :chain-state-snapshot over wire.
   Verifies against epoch-indexed trusted validators (`hub-sync/trusted-validators-for-epoch`, BIP-026 P2.3)
   and min finalized epoch. Buffers snapshot in :chain-state-snapshots, prunes stale snapshots, and applies
   ONLY when verified BFT quorum is reached across trusted validators."
  [state msg]
  (let [snap-ep (long (or (:finalized-epoch msg)
                          (get msg "finalized-epoch")
                          (get msg "finalized_epoch")
                          (get-in state [:account :finalized-epoch])
                          0))
        trusted (hub-sync/trusted-validators-for-epoch state snap-ep)
        curr-gen (long (or (:network-generation state) 1))
        min-fin-ep (long (or (get-in state [:account :finalized-epoch]) 0))
        opts {:expected-pubkey (:pubkey state)
              :trusted-validators trusted
              :min-network-generation curr-gen
              :min-finalized-epoch min-fin-ep}
        v-res (hub-sync/verify-chain-state-snapshot msg opts)]
    (if-not (:ok? v-res)
      {:state state :net-envelopes [] :stdout-events []}
      (let [snap (:snapshot v-res)
            val-pk (:validator-pubkey snap)
            snap-gen (long (or (:network-generation snap) curr-gen))
            fin-ep (long (or (:finalized-epoch snap) 0))
            existing-snaps (:chain-state-snapshots state {})
            fresh-snaps (into {} (filter (fn [[_ s]]
                                           (let [s-gen (long (or (:network-generation s) curr-gen))]
                                             (if (> snap-gen s-gen)
                                               false
                                               (>= (long (or (:finalized-epoch s) 0)) (- fin-ep 2)))))
                                         existing-snaps))
            buffered-snaps (assoc fresh-snaps val-pk snap)
            buffered-state (assoc state :chain-state-snapshots buffered-snaps)
            q-res (hub-sync/verify-chain-state-quorum (vals buffered-snaps) opts)]
        (if (:ok? q-res)
          (let [agreed-snap (:snapshot q-res)
                agreed-gen (long (or (:network-generation agreed-snap) curr-gen))
                gen-resynced? (> agreed-gen curr-gen)
                st-applied (hub-sync/apply-verified-chain-state-snapshot buffered-state agreed-snap)
                stdout-evt {"event" "chain-state-synced"
                            "pubkey" (:pubkey state)
                            "balance" (:balance agreed-snap)
                            "spendable" (:spendable agreed-snap)
                            "seq" (:seq agreed-snap)
                            "finalized_epoch" (:finalized-epoch agreed-snap)
                            "quorum_count" (:quorum-count q-res)
                            "validator" (:validator-pubkey agreed-snap)}
                gen-evt (when gen-resynced?
                          {"event" "network-generation-resynced"
                           "pubkey" (:pubkey state)
                           "from_generation" curr-gen
                           "to_generation" agreed-gen
                           "finalized_epoch" (:finalized-epoch agreed-snap)
                           "balance" (:balance agreed-snap)
                           "seq" (:seq agreed-snap)})]
            {:state st-applied
             :net-envelopes []
             :stdout-events (cond-> [stdout-evt]
                              gen-evt (conj gen-evt))})
          {:state buffered-state
           :net-envelopes []
           :stdout-events []})))))

;; -----------------------------------------------------------------------------
;; Pointer / Blob / Governance Replication Handlers
;; -----------------------------------------------------------------------------

(defn- normalize-wire-blob
  [b]
  (when (map? b)
    (let [cid (str (or (:blob/cid b) (get b "blob/cid") (:cid b) (get b "cid")))
          media (str (or (:blob/media-type b) (get b "blob/media-type") (:media-type b) (get b "media_type") "application/octet-stream"))
          raw-bytes (or (:blob/bytes b) (get b "blob/bytes") (:bytes b) (get b "bytes"))
          bs (cond
               (fressian/bytes? raw-bytes) raw-bytes
               (and (string? raw-bytes) (re-matches #"[0-9a-fA-F]+" raw-bytes) (even? (count raw-bytes)))
               (fressian/hex->bytes raw-bytes)
               (string? raw-bytes) (fressian/utf8->bytes raw-bytes)
               :else raw-bytes)]
      {:blob/cid cid
       :blob/media-type media
       :blob/bytes bs})))

(defn- normalize-wire-pointer
  [p]
  (when (map? p)
    (let [sub (str (or (:pointer/subnet p) (get p "pointer/subnet") (:subnet p) (get p "subnet")))
          path (str (or (:pointer/path p) (get p "pointer/path") (:path p) (get p "path")))
          auth (str (or (:pointer/authority p) (get p "pointer/authority") (:authority p) (get p "authority")))
          seq-num (long (or (:pointer/seq p) (get p "pointer/seq") (:seq p) (get p "seq") 0))
          raw-term (or (:pointer/leader-term p) (get p "pointer/leader-term") (:leader-term p) (get p "leader_term"))
          raw-target (or (:pointer/target p) (get p "pointer/target") (:target p) (get p "target") (:cid p) (get p "cid"))
          target (when (and (some? raw-target) (not (str/blank? (str raw-target))))
                   (str raw-target))
          sig (str (or (:pointer/sig p) (get p "pointer/sig") (:sig p) (get p "sig")))
          raw-proof (or (:pointer/proof p) (get p "pointer/proof") (:proof p) (get p "proof"))
          proof (if (map? raw-proof)
                  (let [pt (or (:proof/type raw-proof) (get raw-proof "proof/type") (:type raw-proof) (get raw-proof "type") :self)]
                    (-> raw-proof
                        (dissoc "proof/type" "type" :type)
                        (assoc :proof/type (if (keyword? pt) pt (keyword (str/replace (str pt) #"^:+" ""))))))
                  {:proof/type :self})
          mode-raw (or (:pointer/mode p) (get p "pointer/mode") (:mode p) (get p "mode"))
          mode (when (some? mode-raw)
                 (keyword (str/lower-case (str/trim (if (keyword? mode-raw) (name mode-raw) (str mode-raw))))))
          prev-cid (or (:pointer/prev-cid p) (get p "pointer/prev-cid") (:prev-cid p) (get p "prev-cid"))
          anchor-cid (or (:pointer/anchor-cid p) (get p "pointer/anchor-cid") (:anchor-cid p) (get p "anchor-cid"))
          depth-raw (or (:pointer/chain-depth p) (get p "pointer/chain-depth") (:chain-depth p) (get p "chain-depth"))
          sig-alg-raw (or (:pointer/sig-alg p) (get p "pointer/sig-alg") (:sig-alg p) (get p "sig_alg") (get p "sig-alg"))
          sig-alg (when (some? sig-alg-raw)
                    (let [s (str/lower-case (str/trim (if (keyword? sig-alg-raw)
                                                        (name sig-alg-raw)
                                                        (str/replace (str sig-alg-raw) #"^:+" ""))))]
                      (when-not (str/blank? s) (keyword s))))
          dsa-pk (or (:pointer/mldsa65-pk p) (get p "pointer/mldsa65-pk") (:mldsa65-pk p) (get p "mldsa65_pk") (get p "mldsa65-pk"))
          dsa-sig (or (:pointer/mldsa65-sig p) (get p "pointer/mldsa65-sig") (:mldsa65-sig p) (get p "mldsa65_sig") (get p "mldsa65-sig"))
          dsa-pk-sig (or (:pointer/mldsa65-pk-sig p) (get p "pointer/mldsa65-pk-sig") (:mldsa65-pk-sig p) (get p "mldsa65_pk_sig") (get p "mldsa65-pk-sig"))]
      (cond-> {:pointer/subnet sub
               :pointer/path path
               :pointer/authority auth
               :pointer/seq seq-num
               :pointer/target target
               :pointer/sig sig
               :pointer/proof proof}
        (some? raw-term) (assoc :pointer/leader-term (long raw-term))
        (some? mode) (assoc :pointer/mode mode)
        (and (some? prev-cid) (not (str/blank? (str prev-cid)))) (assoc :pointer/prev-cid (str/lower-case (str/trim (str prev-cid))))
        (and (some? anchor-cid) (not (str/blank? (str anchor-cid)))) (assoc :pointer/anchor-cid (str/lower-case (str/trim (str anchor-cid))))
        (some? depth-raw) (assoc :pointer/chain-depth (or (hub-common/parse-long-safe depth-raw nil) depth-raw))
        (some? sig-alg) (assoc :pointer/sig-alg sig-alg)
        (and (some? dsa-pk) (not (str/blank? (str dsa-pk)))) (assoc :pointer/mldsa65-pk (str/lower-case (str/trim (str dsa-pk))))
        (and (some? dsa-sig) (not (str/blank? (str dsa-sig)))) (assoc :pointer/mldsa65-sig (str/lower-case (str/trim (str dsa-sig))))
        (and (some? dsa-pk-sig) (not (str/blank? (str dsa-pk-sig)))) (assoc :pointer/mldsa65-pk-sig (str/lower-case (str/trim (str dsa-pk-sig))))))))

(def ^:private pqc-pin-pointer-errors
  #{:pqc-mldsa65-pk-mismatch
    :pqc-downgrade-rejected
    :pqc-identity-required
    :invalid-pointer-pqc-signature})

(defn- norm-replication-subnet
  [s]
  (when (some? s)
    (let [t (str/lower-case (str/trim (str s)))]
      (when-not (str/blank? t) t))))

(defn- replication-pointer-subnet-mismatch?
  "Returns true when both outer `subnet` and inner `(:pointer/subnet ptr)` are non-blank
   and differ after trim+lowercase normalization (preventing cross-subnet pin bypass)."
  [subnet ptr]
  (let [outer-n (norm-replication-subnet subnet)
        inner-n (when (map? ptr) (norm-replication-subnet (:pointer/subnet ptr)))]
    (boolean (and outer-n inner-n (not= outer-n inner-n)))))

(defn- lookup-subnet-entries-ci
  "Returns all matching values in `m` whose key matches any normalized subnet in `target-set`
   case-insensitively (handling mixed-case or whitespace-padded keys)."
  [m target-set]
  (when (and (map? m) (seq target-set))
    (keep (fn [[k v]]
            (when (contains? target-set (norm-replication-subnet k))
              v))
          m)))

(defn replication-pointer-verify-ctx
  "FOLLOWUP-2D-REPLICATION-PINNING: Builds a pure pin/PQC verification context for light-node
   mesh replication ingest (`:storage-replicate`, `:artifact-replicate`, `:capability-replicate`,
   `:governance-replicate`) by extracting `:trusted-mldsa65-pubkeys` and `:require-pqc-identity?`
   case-insensitively across BOTH outer `subnet` and inner `(:pointer/subnet ptr)` in
   `[:subnets ...]` / `[:subnet-policies ...]` plus top-level light-node state.
   Returns `nil` when neither pins nor PQC-identity enforcement are configured."
  ([state subnet]
   (replication-pointer-verify-ctx state subnet nil))
  ([state subnet ptr]
   (let [targets (into #{} (keep norm-replication-subnet [subnet (when (map? ptr) (:pointer/subnet ptr))]))
         subnet-insts (vec (lookup-subnet-entries-ci (:subnets state) targets))
         standalone-policies (vec (lookup-subnet-entries-ci (:subnet-policies state) targets))
         all-policies (into standalone-policies (keep :policy subnet-insts))
         pins (reduce (fn [acc m]
                        (if (map? m) (merge acc m) acc))
                      {}
                      (concat
                       [(:trusted-mldsa65-pubkeys state)]
                       (map :trusted-mldsa65-pubkeys all-policies)
                       (map #(get-in % [:subnet/gate :gate/trusted-mldsa65-pubkeys]) all-policies)
                       (map :trusted-mldsa65-pubkeys subnet-insts)))
         req-pqc? (boolean (or (:require-pqc-identity? state)
                               (some :require-pqc-identity? subnet-insts)
                               (some #(get-in % [:subnet/gate :gate/require-pqc-identity?]) all-policies)))]
     (when (or (seq pins) req-pqc?)
       (cond-> {:replication-pin-only? true}
         (seq pins) (assoc :trusted-mldsa65-pubkeys pins)
         req-pqc? (assoc :require-pqc-identity? true))))))

(defn handle-wire-storage-replicate
  "Pure handler for incoming `:storage-replicate` messages with PQC-pin and subnet-mismatch enforcement."
  [state msg]
  (let [blob (normalize-wire-blob (or (:blob msg) (get msg "blob")))
        ptr (normalize-wire-pointer (or (:pointer msg) (get msg "pointer")))
        subnet (str (or (:subnet-id msg) (get msg "subnet_id") (when ptr (:pointer/subnet ptr)) "global"))
        path (str (or (:path msg) (get msg "path") (when ptr (:pointer/path ptr))))
        existing-ptr (or (get-in state [:storage-pointers [subnet path]])
                         (get-in state [:pointers [subnet path]]))
        current-seq (long (or (get-in state [:storage-min-seqs [subnet path]])
                              (when existing-ptr (:pointer/seq existing-ptr))
                              0))
        subnet-mismatch? (replication-pointer-subnet-mismatch? subnet ptr)
        ptr-ctx (replication-pointer-verify-ctx state subnet ptr)
        ptr-ver (when (and (map? ptr) (not subnet-mismatch?)) (data/verify-pointer ptr ptr-ctx))
        valid-blob? (boolean (and (map? blob) (data/verify-blob blob)))
        valid-ptr? (boolean (and (not subnet-mismatch?) (:ok? ptr-ver)))
        target-match? (boolean (and valid-blob? valid-ptr? (= (:pointer/target ptr) (:blob/cid blob))))
        seq-valid? (boolean (and valid-ptr? (> (long (:pointer/seq ptr)) current-seq)))
        valid? (and valid-blob? valid-ptr? target-match? seq-valid?)]
    (if-not valid?
      (let [ptr-err (:error ptr-ver)
            pin-err? (or subnet-mismatch? (contains? pqc-pin-pointer-errors ptr-err))
            reason (cond
                     subnet-mismatch? "pointer-subnet-mismatch"
                     (not valid-blob?) "invalid-blob"
                     (and (not valid-ptr?) pin-err?) (name ptr-err)
                     (not valid-ptr?) "invalid-pointer"
                     (not target-match?) "target-mismatch"
                     (not seq-valid?) "stale-sequence"
                     :else "invalid-replicate")
            diag-event {"event" "diagnostic"
                        "reason" "storage-replication-rejected"
                        "cause" reason
                        "subnet_id" subnet
                        "path" path}]
        {:state (cond-> (hub-common/bump-diag state :replication-rejected)
                  pin-err? (hub-common/bump-diag :replication-pin-rejected))
         :net-envelopes []
         :stdout-events [diag-event]})
      (let [cid (:blob/cid blob)
            sz (fressian/count-bytes (:blob/bytes blob))
            prev-chain (get-in state [:storage-chains [subnet path]])
            prev-cids (vec (or (:chain-cids prev-chain)
                               (when existing-ptr [(:pointer/target existing-ptr)])
                               []))
            delta-mode? (= :delta (:pointer/mode ptr))
            obsolete-cids (if delta-mode? [] (vec (remove #{cid} prev-cids)))
            next-chain (if delta-mode?
                         {:anchor-cid (or (:pointer/anchor-cid ptr) (:anchor-cid prev-chain))
                          :chain-cids (conj prev-cids cid)
                          :chain-bytes (+ (long (or (:chain-bytes prev-chain) (:base-bytes prev-chain) 0)) sz)
                          :base-bytes (long (or (:base-bytes prev-chain) sz))}
                         {:anchor-cid cid
                          :chain-cids [cid]
                          :chain-bytes sz
                          :base-bytes sz})
            evt {"event" "storage-replicated"
                 "subnet_id" subnet
                 "path" path
                 "cid" cid
                 "seq" (:pointer/seq ptr)
                 "authority" (:pointer/authority ptr)}]
        {:state (-> state
                    (assoc :blobs (assoc (reduce dissoc (or (:blobs state) {}) obsolete-cids) cid blob))
                    (assoc :storage-blobs (assoc (reduce dissoc (or (:storage-blobs state) {}) obsolete-cids) cid blob))
                    (assoc-in [:pointers [subnet path]] ptr)
                    (assoc-in [:storage-pointers [subnet path]] ptr)
                    (assoc-in [:storage-min-seqs [subnet path]] (:pointer/seq ptr))
                    (assoc-in [:storage-chains [subnet path]] next-chain)
                    (hub-common/sync-read-index-pointer state subnet path :storage ptr))
         :cache-effects [{:effect :cache-put
                          :cid cid
                          :blob blob
                          :size-bytes sz
                          :media-type (:blob/media-type blob)
                          :tier :active-pointer}]
         :net-envelopes []
         :stdout-events [evt]}))))

(defn handle-wire-artifact-replicate
  "Pure handler for incoming `:artifact-replicate` / `:replicate-pointer` messages."
  [state msg]
  (let [blob (normalize-wire-blob (or (:blob msg) (get msg "blob")))
        ptr (normalize-wire-pointer (or (:pointer msg) (get msg "pointer") msg))
        subnet (str (or (:subnet-id msg) (get msg "subnet_id") (when ptr (:pointer/subnet ptr)) "global"))
        path (str/replace (str/trim (str (or (:path msg) (get msg "path") (when ptr (:pointer/path ptr)) ""))) #"^/+" "")
        existing-ptr (or (get-in state [:artifact-pointers [subnet path]])
                         (get-in state [:artifact-tombstones [subnet path]])
                         (get-in state [:pointers [subnet path]]))
        current-seq (long (or (get-in state [:artifact-min-seqs [subnet path]])
                              (when existing-ptr (:pointer/seq existing-ptr))
                              0))
        subnet-mismatch? (replication-pointer-subnet-mismatch? subnet ptr)
        ptr-ctx (replication-pointer-verify-ctx state subnet ptr)
        ptr-ver (when (and (map? ptr) (not (str/blank? path)) (not subnet-mismatch?))
                  (data/verify-pointer ptr ptr-ctx))
        valid-ptr? (boolean (and (not subnet-mismatch?) (:ok? ptr-ver)))
        tombstone? (boolean (and valid-ptr? (nil? (:pointer/target ptr))))
        valid-blob? (boolean (and (map? blob) (data/verify-blob blob)))
        target-match? (if tombstone?
                        true
                        (if (some? blob)
                          (and valid-blob? (= (:pointer/target ptr) (:blob/cid blob)))
                          (or (some? (get-in state [:artifact-blobs (:pointer/target ptr)]))
                              (some? (get-in state [:blobs (:pointer/target ptr)])))))
        duplicate-ptr? (boolean (and valid-ptr?
                                     target-match?
                                     existing-ptr
                                     (= (:pointer/authority ptr) (:pointer/authority existing-ptr))
                                     (= (long (:pointer/seq ptr)) (long (:pointer/seq existing-ptr)))
                                     (= (:pointer/target ptr) (:pointer/target existing-ptr))))
        seq-valid? (boolean (and valid-ptr?
                                 (if existing-ptr
                                   (pos? (compare (data/pointer-order-tuple ptr)
                                                  (data/pointer-order-tuple existing-ptr)))
                                   (> (long (:pointer/seq ptr)) current-seq))))
        valid? (and valid-ptr? target-match? seq-valid?)]
    (if duplicate-ptr?
      {:state (cond-> state
                valid-blob? (assoc-in [:blobs (:blob/cid blob)] blob))
       :cache-effects (if valid-blob?
                        [{:effect :cache-put
                          :cid (:blob/cid blob)
                          :blob blob
                          :size-bytes (fressian/count-bytes (:blob/bytes blob))
                          :media-type (:blob/media-type blob)
                          :tier :active-pointer}]
                        [])
       :net-envelopes []
       :stdout-events []}
      (if-not valid?
        (let [ptr-err (:error ptr-ver)
              pin-err? (or subnet-mismatch? (contains? pqc-pin-pointer-errors ptr-err))
              reason (cond
                       subnet-mismatch? "pointer-subnet-mismatch"
                       (and (not valid-ptr?) pin-err?) (name ptr-err)
                       (not valid-ptr?) "invalid-pointer"
                       (not target-match?) "target-mismatch"
                       (not seq-valid?) "stale-sequence"
                       :else "invalid-replicate")
              diag-event {"event" "diagnostic"
                          "reason" "artifact-replication-rejected"
                          "cause" reason
                          "subnet_id" subnet
                          "path" path}]
          {:state (cond-> (hub-common/bump-diag state :replication-rejected)
                    pin-err? (hub-common/bump-diag :replication-pin-rejected))
           :net-envelopes []
           :stdout-events [diag-event]})
        (if tombstone?
          (let [evt {"event" "artifact-revoked"
                     "subnet_id" subnet
                     "path" path
                     "cid" nil
                     "tombstoned" true
                     "seq" (:pointer/seq ptr)
                     "authority" (:pointer/authority ptr)}]
            {:state (-> state
                        (assoc-in [:pointers [subnet path]] ptr)
                        (assoc :artifact-pointers (dissoc (or (:artifact-pointers state) {}) [subnet path]))
                        (assoc :artifact-tombstones (assoc (or (:artifact-tombstones state) {}) [subnet path] ptr))
                        (assoc-in [:artifact-min-seqs [subnet path]] (:pointer/seq ptr))
                        (hub-common/sync-read-index-tombstone state subnet path :artifact ptr))
             :net-envelopes []
             :stdout-events [evt]})
          (let [evt {"event" "artifact-replicated"
                     "subnet_id" subnet
                     "path" path
                     "cid" (:pointer/target ptr)
                     "seq" (:pointer/seq ptr)
                     "authority" (:pointer/authority ptr)}]
            {:state (-> state
                        (cond-> valid-blob? (assoc-in [:blobs (:blob/cid blob)] blob))
                        (assoc-in [:pointers [subnet path]] ptr)
                        (assoc :artifact-pointers (assoc (or (:artifact-pointers state) {}) [subnet path] ptr))
                        (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [subnet path]))
                        (assoc-in [:artifact-min-seqs [subnet path]] (:pointer/seq ptr))
                        (hub-common/sync-read-index-pointer state subnet path :artifact ptr))
             :cache-effects (if valid-blob?
                              [{:effect :cache-put
                                :cid (:blob/cid blob)
                                :blob blob
                                :size-bytes (fressian/count-bytes (:blob/bytes blob))
                                :media-type (:blob/media-type blob)
                                :tier :active-pointer}]
                              [])
             :net-envelopes []
             :stdout-events [evt]}))))))

(defn handle-wire-capability-replicate
  "Pure handler for incoming `:capability-replicate` messages."
  [state msg]
  (let [blob (normalize-wire-blob (or (:blob msg) (get msg "blob")))
        ptr (normalize-wire-pointer (or (:pointer msg) (get msg "pointer")))
        subnet (str (or (:subnet-id msg) (get msg "subnet_id") (when ptr (:pointer/subnet ptr)) "global"))
        path (str (or (:path msg) (get msg "path") (when ptr (:pointer/path ptr))))
        existing-ptr (get-in state [:capabilities [subnet path]])
        current-seq (long (or (when existing-ptr (:pointer/seq existing-ptr)) 0))
        subnet-mismatch? (replication-pointer-subnet-mismatch? subnet ptr)
        ptr-ctx (replication-pointer-verify-ctx state subnet ptr)
        ptr-ver (when (and (map? ptr) (not subnet-mismatch?)) (data/verify-pointer ptr ptr-ctx))
        valid-blob? (boolean (and (map? blob) (data/verify-blob blob)))
        valid-ptr? (boolean (and (not subnet-mismatch?) (:ok? ptr-ver)))
        target-match? (boolean (and valid-blob? valid-ptr? (= (:pointer/target ptr) (:blob/cid blob))))
        duplicate-ptr? (boolean (and valid-ptr?
                                     target-match?
                                     existing-ptr
                                     (= (:pointer/authority ptr) (:pointer/authority existing-ptr))
                                     (= (long (:pointer/seq ptr)) (long (:pointer/seq existing-ptr)))
                                     (= (:pointer/target ptr) (:pointer/target existing-ptr))))
        seq-valid? (boolean (and valid-ptr? (> (long (:pointer/seq ptr)) current-seq)))
        valid? (and valid-blob? valid-ptr? target-match? seq-valid?)]
    (if duplicate-ptr?
      {:state state :net-envelopes [] :stdout-events []}
      (if-not valid?
        (let [ptr-err (:error ptr-ver)
              pin-err? (or subnet-mismatch? (contains? pqc-pin-pointer-errors ptr-err))
              reason (cond
                       subnet-mismatch? "pointer-subnet-mismatch"
                       (not valid-blob?) "invalid-blob"
                       (and (not valid-ptr?) pin-err?) (name ptr-err)
                       (not valid-ptr?) "invalid-pointer"
                       (not target-match?) "target-mismatch"
                       (not seq-valid?) "stale-sequence"
                       :else "invalid-replicate")
              diag-event {"event" "diagnostic"
                          "reason" "capability-replication-rejected"
                          "cause" reason
                          "subnet_id" subnet
                          "path" path}]
          {:state (cond-> (hub-common/bump-diag state :replication-rejected)
                    pin-err? (hub-common/bump-diag :replication-pin-rejected))
           :net-envelopes []
           :stdout-events [diag-event]})
        (let [evt {"event" "capability-published"
                   "subnet_id" subnet
                   "path" path
                   "cid" (:blob/cid blob)
                   "seq" (:pointer/seq ptr)
                   "authority" (:pointer/authority ptr)}]
          {:state (-> state
                      (assoc-in [:blobs (:blob/cid blob)] blob)
                      (assoc-in [:pointers [subnet path]] ptr)
                      (assoc-in [:capability-blobs (:blob/cid blob)] blob)
                      (assoc-in [:capabilities [subnet path]] ptr)
                      (hub-common/sync-read-index-capability state subnet path ptr blob))
           :net-envelopes []
           :stdout-events [evt]})))))

(defn handle-wire-governance-replicate
  "Pure handler for incoming `:governance-replicate` messages (`:bip-submit`, `:bip-response`,
   `:bounty-create`, `:bounty-settle`)."
  [state msg]
  (let [subnet (str (or (:subnet-id msg) (get msg "subnet_id") gov/dev-subnet-id))
        op (keyword (or (:op msg) (get msg "op")))
        sender (hub-common/normalize-pubkey-hex (str (or (:sender msg) (get msg "sender") "")))
        ep (long (or (:epoch msg) (get msg "epoch") 0))
        body (or (:body msg) (get msg "body") {})
        sig-hex (str (or (:signature msg) (get msg "signature") ""))
        valid-sig? (boolean
                    (when (and (hub-common/valid-pubkey-hex? sender)
                               (not (str/blank? sig-hex))
                               (contains? #{:bip-submit :bip-response :bounty-create :bounty-settle} op))
                      (try
                        (let [sender-bytes (basalt/hex->bytes sender)
                              sig-bytes (basalt/hex->bytes sig-hex)
                              cand-bodies (distinct
                                           (cond-> [body]
                                             (and (map? body) (number? (:weight body)))
                                             (conj (assoc body :weight (long (:weight body)))
                                                   (assoc body :weight (double (:weight body))))))]
                          (and sender-bytes sig-bytes
                               (some (fn [b]
                                       (crypto/verify-canonical
                                        sender-bytes
                                        (hub-sync/canonical-governance-replicate-payload subnet op sender ep b)
                                        sig-bytes))
                                     cand-bodies)))
                        (catch #?(:clj Exception :cljs :default) _ false))))]
    (if-not valid-sig?
      (let [diag-event {"event" "diagnostic"
                        "reason" "governance-replication-rejected"
                        "subnet_id" subnet
                        "op" (if op (name op) "unknown")}]
        {:state (hub-common/bump-diag state :governance-replication-rejected)
         :net-envelopes []
         :stdout-events [diag-event]})
      (let [gov-st0 (or (:governance state) (gov/init-governance-state))
            evt {"event" "governance-replicated"
                 "subnet_id" subnet
                 "op" (name op)
                 "sender" sender}]
        (case op
          :bip-submit
          (let [bip (:bip body)
                bip-id (str (or (:bip-id body) (:bip-id bip) ""))
                blob (normalize-wire-blob (:blob body))
                ptr (normalize-wire-pointer (:pointer body))
                subnet-mismatch? (replication-pointer-subnet-mismatch? subnet ptr)
                ptr-ctx (replication-pointer-verify-ctx state subnet ptr)
                ptr-ver (when (and ptr (not subnet-mismatch?)) (data/verify-pointer ptr ptr-ctx))]
            (if (and ptr (or subnet-mismatch? (not (:ok? ptr-ver))))
              (let [ptr-err (:error ptr-ver)
                    pin-err? (or subnet-mismatch? (contains? pqc-pin-pointer-errors ptr-err))
                    cause (cond
                            subnet-mismatch? "pointer-subnet-mismatch"
                            pin-err? (name ptr-err)
                            ptr-err (name ptr-err)
                            :else "invalid-pointer")
                    diag-event {"event" "diagnostic"
                                "reason" "governance-replication-rejected"
                                "cause" cause
                                "subnet_id" subnet
                                "op" "bip-submit"}]
                {:state (cond-> (hub-common/bump-diag state :governance-replication-rejected)
                          pin-err? (hub-common/bump-diag :replication-pin-rejected))
                 :net-envelopes []
                 :stdout-events [diag-event]})
              (let [cid (or (:cid body) (:blob/cid blob))
                    path (str "bip/" bip-id)
                    gov-st' (-> gov-st0
                                (cond-> (and cid blob) (assoc-in [:blobs cid] blob))
                                (cond-> ptr (assoc-in [:pointers [subnet path]] ptr))
                                (assoc-in [:bips [subnet bip-id]] bip)
                                (assoc-in [:bips bip-id] bip))]
                {:state (assoc state :governance gov-st')
                 :net-envelopes []
                 :stdout-events [evt]})))

          :bip-response
          (let [bip-id (str (or (:bip-id body) ""))
                circle-kw (hub-sync/normalize-circle-kw (:circle body))
                member-pub (hub-common/normalize-pubkey-hex (str (or (:member-pubkey body) sender)))
                weight (double (or (:weight body) 100.0))
                response (:response body)
                gov-st1 (hub-sync/ensure-default-circle-member gov-st0 subnet circle-kw member-pub weight)
                resp-res (gov/submit-circle-response gov-st1 subnet bip-id circle-kw member-pub response)
                eval-res (gov/evaluate-tri-circle-consent (:state resp-res) subnet bip-id)]
            {:state (assoc state :governance (:state eval-res))
             :net-envelopes []
             :stdout-events [evt]})

          :bounty-create
          (let [bounty (:bounty body)
                bounty-id (str (or (:bounty-id body) (:bounty-id bounty) ""))
                cap-cid (:capability-cid body)
                cap-blob (normalize-wire-blob (:capability-blob body))
                cap-ptr (normalize-wire-pointer (:capability-pointer body))
                subnet-mismatch? (replication-pointer-subnet-mismatch? subnet cap-ptr)
                ptr-ctx (replication-pointer-verify-ctx state subnet cap-ptr)
                ptr-ver (when (and cap-ptr (not subnet-mismatch?)) (data/verify-pointer cap-ptr ptr-ctx))]
            (if (and cap-ptr (or subnet-mismatch? (not (:ok? ptr-ver))))
              (let [ptr-err (:error ptr-ver)
                    pin-err? (or subnet-mismatch? (contains? pqc-pin-pointer-errors ptr-err))
                    cause (cond
                            subnet-mismatch? "pointer-subnet-mismatch"
                            pin-err? (name ptr-err)
                            ptr-err (name ptr-err)
                            :else "invalid-pointer")
                    diag-event {"event" "diagnostic"
                                "reason" "governance-replication-rejected"
                                "cause" cause
                                "subnet_id" subnet
                                "op" "bounty-create"}]
                {:state (cond-> (hub-common/bump-diag state :governance-replication-rejected)
                          pin-err? (hub-common/bump-diag :replication-pin-rejected))
                 :net-envelopes []
                 :stdout-events [diag-event]})
              (let [cap-path (str "bounty/" bounty-id)
                    gov-st' (-> gov-st0
                                (cond-> (and cap-cid cap-blob) (assoc-in [:blobs cap-cid] cap-blob))
                                (cond-> cap-ptr (assoc-in [:pointers [subnet cap-path]] cap-ptr))
                                (assoc-in [:bounties [subnet bounty-id]] bounty)
                                (assoc-in [:bounties bounty-id] bounty))]
                {:state (-> state
                            (assoc :governance gov-st')
                            (cond-> cap-ptr (assoc-in [:capabilities [subnet cap-path]] cap-ptr))
                            (cond-> (and cap-cid cap-blob) (assoc-in [:capability-blobs cap-cid] cap-blob)))
                 :net-envelopes []
                 :stdout-events [evt]})))

          :bounty-settle
          (let [bounty-id (str (or (:bounty-id body) ""))
                claim (:claim body)
                settle-res (gov/settle-bounty-escrow gov-st0 subnet bounty-id claim)
                my-pub (hub-common/normalize-pubkey-hex (str (or (:pubkey state) "")))
                my-payout (when (:ok? settle-res)
                            (long (or (get (:payouts settle-res) my-pub) 0)))]
            {:state (cond-> (assoc state :governance (:state settle-res))
                      (and my-payout (pos? my-payout))
                      (-> (update-in [:account :balance] (fn [b] (+ (long (or b 0)) my-payout)))
                          (update-in [:account :spendable] (fn [s] (+ (long (or s 0)) my-payout)))))
             :net-envelopes []
             :stdout-events [evt]}))))))

(defn handle-wire-sync-pointer
  "Unified `:sync-pointer` wire handler (`BIP-005` / `F-U4`).
   Dispatches by path/op to governance, storage, capability, or artifact pointer replication,
   keeping both unified `:pointers` / `:blobs` and domain views in sync."
  [state msg]
  (let [op (keyword (or (:op msg) (get msg "op")))
        ptr (or (:pointer msg) (get msg "pointer") msg)
        path (str (or (:path msg) (get msg "path") (when (map? ptr) (:pointer/path ptr)) ""))]
    (cond
      (contains? #{:bip-submit :bip-response :bounty-create :bounty-settle} op)
      (handle-wire-governance-replicate state msg)

      (str/starts-with? path "storage/")
      (handle-wire-storage-replicate state msg)

      (or (str/starts-with? path "capability/")
          (str/includes? path "/capability/"))
      (handle-wire-capability-replicate state msg)

      :else
      (handle-wire-artifact-replicate state msg))))

;; -----------------------------------------------------------------------------
;; Main Inbound Wire Payload Dispatcher
;; -----------------------------------------------------------------------------

(defn handle-wire-payload
  "Processes an incoming network event or raw payload. Enforces wire protocol version compatibility,
   wire format compatibility, subnet admission, foreign-unicast filtering, and epoch-skew anti-replay
   before dispatching to domain hub reducers.
   Optional 4th arg `transport-opts` carries shell transport metadata (`:transport-ip`, `:raw-bytes-len`,
   `:now-ms`, `:authenticated?`, `:traffic-class`) for BIP-030 F1 defense.
   Optional 5th arg `opts` injects caller callbacks (`:handle-peer-rpc-frame-fn`,
   `:bump-peer-rpc-generation-fn`, `:retransmit-fn`, `:enqueue-events-fn`, `:dispatch-wire-payload-fn`,
   `:check-wire-version-fn`, `:check-wire-format-fn`, `:effective-subscribed-subnets-fn`,
   `:effective-skew-limit-fn`)."
  ([state raw-payload-or-event privkey-bytes]
   (handle-wire-payload state raw-payload-or-event privkey-bytes nil nil))
  ([state raw-payload-or-event privkey-bytes transport-opts]
   (handle-wire-payload state raw-payload-or-event privkey-bytes transport-opts nil))
  ([state raw-payload-or-event privkey-bytes transport-opts opts]
   (let [check-ver-fn (or (:check-wire-version-fn opts) default-check-wire-version-compatibility)
         check-fmt-fn (or (:check-wire-format-fn opts) default-check-wire-format-compatibility)
         eff-subs-fn (or (:effective-subscribed-subnets-fn opts) default-effective-subscribed-subnets)
         eff-skew-fn (or (:effective-skew-limit-fn opts) default-effective-wire-epoch-skew-limit)
         enq-fn (or (:enqueue-events-fn opts)
                    (fn [st evts]
                      (hub-ops/enqueue-actionable-events st evts (long (or (:now-ms transport-opts) (:now-ms opts) 0)))))
         peer-rpc-fn (:handle-peer-rpc-frame-fn opts)
         bump-gen-fn (:bump-peer-rpc-generation-fn opts)
         retransmit-fn (:retransmit-fn opts)
         dispatch-fn (or (:dispatch-wire-payload-fn opts)
                         (fn
                           ([st raw pk] (handle-wire-payload st raw pk nil opts))
                           ([st raw pk topts] (handle-wire-payload st raw pk topts opts))))
         raw-len (long (or (:raw-bytes-len transport-opts)
                           (when (fressian/bytes? raw-payload-or-event)
                             #?(:clj (alength ^bytes raw-payload-or-event)
                                :cljs (.-length raw-payload-or-event)))
                           (when (string? raw-payload-or-event) (count raw-payload-or-event))
                           0))
         eff-transport-opts (when (or (map? transport-opts) (pos? raw-len))
                              (cond-> (or transport-opts {})
                                (and (pos? raw-len) (nil? (:raw-bytes-len transport-opts)))
                                (assoc :raw-bytes-len raw-len)))
         unwrap-res (unwrap-wire-message-detailed
                     raw-payload-or-event
                     {:envelope-v2-read? (if (contains? state :envelope-v2-read?)
                                           (boolean (:envelope-v2-read? state))
                                           true)})
         msg (when (:ok? unwrap-res) (:msg unwrap-res))
         eff-pin-persist? (let [explicit (set (or (:envelope-v2-explicit-cli-keys state) #{}))
                                ptr-ov (:config-pointer-env2-override state)]
                            (if (and (map? ptr-ov)
                                     (contains? ptr-ov :envelope-v2-pin-persist?)
                                     (not (contains? explicit :envelope-v2-pin-persist?)))
                              (boolean (:envelope-v2-pin-persist? ptr-ov))
                              (boolean (:envelope-v2-pin-persist? state))))
         eff-unpin-epoch (let [explicit (set (or (:envelope-v2-explicit-cli-keys state) #{}))
                               ptr-ov (:config-pointer-env2-override state)]
                           (if (and (map? ptr-ov)
                                    (contains? ptr-ov :envelope-v2-unpin-epoch)
                                    (not (contains? explicit :envelope-v2-unpin-epoch)))
                             (:envelope-v2-unpin-epoch ptr-ov)
                             (:envelope-v2-unpin-epoch state)))
         state (if (and (:ok? unwrap-res) (= :v2 (:wire-version unwrap-res)))
                 (let [pid (:peer-id unwrap-res)
                       norm-pid (when (and (string? pid) (not (str/blank? pid)))
                                  (str/lower-case (str/trim pid)))
                       st1 (cond-> (hub-common/bump-diag state :env2-rx-count)
                             norm-pid (assoc-in [:env2-state :peer-caps norm-pid] {:min-v 1 :max-v 2}))]
                   (if (and eff-pin-persist? norm-pid)
                     (let [[next-env2 _fx] (core-mesh/record-shadow-pin-observation
                                            (:env2-state st1)
                                            {:peer-id norm-pid
                                             :wire-version :v2
                                             :authenticated? true
                                             :epoch (or (:epoch st1) (:finalized-epoch st1) 0)
                                             :alias-registry (:rotation-registry st1)
                                             :pin-persist? true
                                             :unpin-epoch eff-unpin-epoch
                                             :transport-tag (or (:transport transport-opts) :wire)})]
                       (assoc st1 :env2-state next-env2))
                     st1))
                 (if (and (:ok? unwrap-res)
                          (= :v1 (:wire-version unwrap-res))
                          (string? (:authenticated-sender unwrap-res))
                          (not (str/blank? (:authenticated-sender unwrap-res))))
                   (if eff-pin-persist?
                     (let [mixed-gossip? (core-mesh/v1-mixed-subnet-gossip-frame? msg)
                           sub-id (when mixed-gossip? (core-mesh/extract-v1-mixed-gossip-subnet-id msg))
                           sub-min-v (when (string? sub-id)
                                       (get-in state [:subnet-policies sub-id :min-wire-version]))
                           [next-env2 fx] (core-mesh/record-shadow-pin-observation
                                           (:env2-state state)
                                           (cond-> {:peer-id (:authenticated-sender unwrap-res)
                                                    :wire-version :v1
                                                    :authenticated? true
                                                    :epoch (or (:epoch state) (:finalized-epoch state) 0)
                                                    :alias-registry (:rotation-registry state)
                                                    :pin-persist? true
                                                    :unpin-epoch eff-unpin-epoch
                                                    :v1-mixed-subnet-gossip? mixed-gossip?
                                                    :transport-tag (or (:transport transport-opts) :wire)}
                                             (some? sub-min-v) (assoc :subnet-min-version sub-min-v)))
                           downgrade? (some #(= :env2-would-reject-downgrade (:code %)) fx)
                           mixed-allowed? (some #(= :env2-mixed-subnet-v1-gossip-allowed (:code %)) fx)]
                       (-> (assoc state :env2-state next-env2)
                           (hub-common/bump-diag (cond
                                                   downgrade? :env2-would-reject-downgrade-count
                                                   mixed-allowed? :env2-mixed-subnet-v1-gossip-allowed
                                                   :else :env2-unpinned-v1-rx-count))))
                     (hub-common/bump-diag state :env2-unpinned-v1-rx-count))
                   state))]
     (if-not (map? msg)
       (let [err (or (:error unwrap-res) :wire-ingress-decode-dropped)
             wv (or (:wire-version unwrap-res) :v1)
             new-state (cond-> state
                         (= :v2 wv) (hub-common/bump-diag :env2-rejected-count)
                         (= err :env2-forbidden-wire-backref) (hub-common/bump-diag :env2-forbidden-wire-backref)
                         (wire-bounds-error? err) (hub-common/bump-diag :wire-bounds-exceeded)
                         (and (not= :v2 wv) (not (wire-bounds-error? err)))
                         (hub-common/bump-diag :wire-ingress-decode-dropped))
             diag-event {"event" "wire-ingress-dropped"
                         "reason" (name err)
                         "wire_version" (name wv)}]
         {:state new-state
          :net-envelopes []
          :stdout-events [diag-event]})
       (let [v-chk (check-ver-fn msg)]
         (if-not (:ok? v-chk)
           (let [unsupported-ver (:version v-chk)
                 err-msg (:error v-chk)
                 new-state (-> state
                               (update-in [:wire-version-diagnostics :unsupported-dropped] (fnil inc 0))
                               (assoc-in [:wire-version-diagnostics :last-unsupported-version] unsupported-ver)
                               (assoc-in [:wire-version-diagnostics :last-error] err-msg))
                 diag-event {"event" "wire-version-rejected"
                             "error" err-msg
                             "version" unsupported-ver
                             "min_supported" hub-common/min-supported-wire-version
                             "max_supported" hub-common/max-supported-wire-version}]
             {:state new-state
              :response {"ok" false "error" err-msg "version" unsupported-ver}
              :net-envelopes []
              :stdout-events [diag-event]})
           (let [f-chk (check-fmt-fn msg)]
             (if-not (:ok? f-chk)
               (let [unsupported-fmt (:wire-format f-chk)
                     err-msg (:error f-chk)
                     new-state (-> state
                                   (update-in [:wire-version-diagnostics :unsupported-format-dropped] (fnil inc 0))
                                   (assoc-in [:wire-version-diagnostics :last-unsupported-format] unsupported-fmt)
                                   (assoc-in [:wire-version-diagnostics :last-error] err-msg))
                     diag-event {"event" "wire-format-rejected"
                                 "error" err-msg
                                 "wire_format" unsupported-fmt
                                 "supported_formats" ["fressian-v1"]}]
                 {:state new-state
                  :response {"ok" false "error" err-msg "wire_format" unsupported-fmt}
                  :net-envelopes []
                  :stdout-events [diag-event]})
               (let [expected-subnet (str (or (:subnet-id state) "global"))
                     active-net-uri (or (:network-uri state)
                                        (config/resolve-network-uri (:bootstrap state))
                                        (when (contains? (set (vals config/network-uris)) expected-subnet)
                                          expected-subnet)
                                        "devnet.bitecho.org")
                     outer-subnet (when-let [s (when (map? raw-payload-or-event)
                                                 (or (:subnet-id raw-payload-or-event)
                                                     (get raw-payload-or-event "subnet-id")
                                                     (get raw-payload-or-event "subnet_id")))]
                                    (str s))
                     inner-subnet (when (map? msg)
                                    (when-let [s (or (:subnet-id msg)
                                                     (get msg "subnet-id")
                                                     (get msg "subnet_id"))]
                                      (str s)))
                     msg-type (keyword (or (:bitecho/type msg)
                                           (:type msg)
                                           (when (or (:transfer msg) (get msg "transfer")) :transfer)
                                           (when (or (:validator-pubkey msg) (get msg "validator_pubkey")) :chain-state-snapshot)))
                     storage-or-cap? (or (= msg-type :sync-pointer)
                                         (= msg-type :storage-replicate)
                                         (= msg-type :artifact-replicate)
                                         (= msg-type :replicate-pointer)
                                         (= msg-type :capability-replicate)
                                         (= msg-type :governance-replicate)
                                         (= msg-type :transfer)
                                         (= msg-type :p2p-link-bind)
                                         (= msg-type :chain-state-snapshot))
                     eff-inner (or inner-subnet outer-subnet "global")
                     sub-set (eff-subs-fn state)
                     sub-wildcard? (contains? sub-set "*")
                     admitted-subnet? (fn [s]
                                        (or sub-wildcard?
                                            (contains? sub-set s)
                                            (boolean (some #(config/equivalent-subnet-id? s % active-net-uri) sub-set))))
                     bcast-type? (contains? #{:p2p-broadcast :p2p-encrypted-broadcast} msg-type)
                     sub-bcast? (when bcast-type?
                                  (admitted-subnet? eff-inner))
                     unsolicited-direct? (contains? #{:channel-offer :rendezvous-offer-header} msg-type)
                     eff-direct-sub (or inner-subnet (when (not= outer-subnet "*") outer-subnet))
                     spoofed-direct? (and (not storage-or-cap?)
                                          (not bcast-type?)
                                          (not sub-wildcard?)
                                          (or (= inner-subnet "*")
                                              (and (nil? inner-subnet) (= outer-subnet "*"))
                                              (and unsolicited-direct?
                                                   (nil? outer-subnet)
                                                   (nil? inner-subnet)
                                                   (not= expected-subnet "global"))))
                     subnet-mismatch? (or (and outer-subnet inner-subnet (not= outer-subnet "*") (not= inner-subnet "*")
                                               (not (config/equivalent-subnet-id? outer-subnet inner-subnet active-net-uri)))
                                          spoofed-direct?
                                          (if bcast-type?
                                            (not sub-bcast?)
                                            (and (not storage-or-cap?)
                                                 (some? eff-direct-sub)
                                                 (not (admitted-subnet? eff-direct-sub)))))]
                 (if subnet-mismatch?
                   (let [eff-subnet (or outer-subnet inner-subnet "unknown")
                         new-state (-> state
                                       (update :subnet-mismatch-dropped (fnil inc 0))
                                       (hub-common/bump-diag :subnet-mismatch-dropped)
                                       (update-in [:wire-version-diagnostics :subnet-mismatch-dropped] (fnil inc 0))
                                       (hub-msg/record-suppression :subnet-mismatch))
                         diag-event {"event" "subnet-mismatch-dropped"
                                     "error" "subnet-mismatch"
                                     "outer_subnet" outer-subnet
                                     "inner_subnet" inner-subnet
                                     "event_subnet" eff-subnet
                                     "node_subnet" expected-subnet}]
                     {:state new-state
                      :response {"ok" false "error" "subnet-mismatch" "subnet" eff-subnet}
                      :net-envelopes []
                      :stdout-events [diag-event]})
                   (let [msg-epoch (when (integer? (:epoch msg)) (long (:epoch msg)))
                         target-sid (or (:session-id msg) (get msg "session_id"))
                         sess-epoch (when target-sid
                                      (let [ep (get-in state [:sessions target-sid :epoch])]
                                        (when (integer? ep)
                                          (long ep))))
                         open-session? (and (contains? #{:sealed-message :session-ack :p2p-offer :p2p-answer :p2p-link-bind} msg-type)
                                            (some? target-sid)
                                            (= "open" (get-in state [:sessions target-sid :state])))
                         pending-offer-reply? (or (and (= msg-type :rendezvous-ack-voucher)
                                                       (some? (:offer-hash msg))
                                                       (contains? (:outbound-rendezvous state) (:offer-hash msg)))
                                                  (and (= msg-type :rendezvous-reveal)
                                                       (some? (:offer-hash msg))
                                                       (contains? (:pending-rendezvous-accepts state) (:offer-hash msg)))
                                                  (and (= msg-type :channel-accept)
                                                       (some? target-sid)
                                                       (= "offered" (get-in state [:sessions target-sid :state]))))
                         unicast-types #{:channel-offer :rendezvous-offer-header :channel-accept
                                         :rendezvous-ack-voucher :rendezvous-reveal :sealed-message
                                         :session-ack :p2p-offer :p2p-answer}
                         target-recip (when (contains? unicast-types msg-type)
                                        (case msg-type
                                          (:channel-offer :rendezvous-offer-header :rendezvous-reveal)
                                          (or (:callee msg) (get msg "callee"))
                                          (:channel-accept :rendezvous-ack-voucher)
                                          (or (:caller msg) (get msg "caller"))
                                          (:sealed-message :session-ack :p2p-answer)
                                          (or (:recipient msg) (get msg "recipient"))
                                          :p2p-offer
                                          (or (:recipient msg) (get msg "recipient") (:callee msg) (get msg "callee"))
                                          nil))
                         foreign-unicast? (and target-recip
                                               (:pubkey state)
                                               (not= (hub-common/normalize-pubkey-hex target-recip)
                                                     (hub-common/normalize-pubkey-hex (:pubkey state))))
                         ref-epoch (if (or (:epoch-initialized? state)
                                           (and (integer? (:epoch state)) (pos? (long (:epoch state)))))
                                     (:epoch state)
                                     (or sess-epoch msg-epoch))
                         max-skew (eff-skew-fn state msg-type target-sid)
                         skew-exceeded? (and (not open-session?)
                                             (not pending-offer-reply?)
                                             (not (contains? #{:chain-state-snapshot
                                                               :query-chain-state
                                                               :register-home-set
                                                               :p2p-link-bind
                                                               :p2p-hub-relay
                                                               :p2p-broadcast
                                                               :p2p-encrypted-broadcast
                                                               :sync-pointer
                                                               :storage-replicate
                                                               :artifact-replicate
                                                               :replicate-pointer
                                                               :capability-replicate
                                                               :governance-replicate}
                                                             msg-type))
                                             msg-epoch ref-epoch
                                             (> (math-abs (- msg-epoch (long ref-epoch))) max-skew))]
                     (if foreign-unicast?
                       {:state (-> state
                                   (hub-common/bump-diag :foreign-unicast-dropped)
                                   (hub-msg/record-suppression :foreign-unicast))
                        :net-envelopes []
                        :stdout-events []}
                       (if skew-exceeded?
                         (let [p2p-sig? (contains? #{:p2p-offer :p2p-answer} msg-type)
                               sid (or target-sid (:offer-hash msg) (get msg "offer_hash"))
                               caller-pub (or (:caller msg) (:sender msg) (get msg "caller") (get msg "sender"))
                               diag-event (cond-> {"event" "diagnostic"
                                                   "reason" "epoch-skew-dropped"
                                                   "msg_type" (name (or msg-type :unknown))
                                                   "offer_epoch" (or msg-epoch 0)
                                                   "local_epoch" (long (or ref-epoch 0))}
                                            sid (assoc "session_id" (str sid))
                                            caller-pub (assoc "from" (str caller-pub)))
                               p2p-event (when p2p-sig?
                                           {"event" "p2p-signaling-rejected" "reason" "epoch-skew-exceeded"})
                               evts (cond-> [diag-event]
                                      p2p-event (conj p2p-event))
                               new-state (cond-> (-> state
                                                     (hub-common/bump-diag :epoch-skew-dropped)
                                                     (hub-msg/record-suppression :admission-drop))
                                           p2p-sig? (hub-common/bump-diag :p2p-signaling-rejected))
                               st-enq (enq-fn new-state evts)]
                           {:state st-enq
                            :net-envelopes []
                            :stdout-events evts})
                         (let [res (case msg-type
                                     :channel-offer (hub-session/handle-wire-offer state msg privkey-bytes)
                                     :channel-accept (hub-session/handle-wire-accept state msg privkey-bytes)
                                     :sealed-message (hub-session/handle-wire-sealed-msg
                                                      state msg privkey-bytes
                                                      (cond-> (or eff-transport-opts {})
                                                        peer-rpc-fn (assoc :handle-peer-rpc-frame-fn peer-rpc-fn)))
                                     :session-ack (hub-session/handle-wire-session-ack state msg privkey-bytes)
                                     :channel-close (hub-session/handle-wire-close
                                                     state msg
                                                     (cond-> {}
                                                       bump-gen-fn (assoc :bump-peer-rpc-generation-fn bump-gen-fn)))
                                     :rendezvous-offer-header (hub-session/handle-wire-rendezvous-header state msg privkey-bytes)
                                     :rendezvous-ack-voucher (hub-session/handle-wire-rendezvous-ack state msg privkey-bytes)
                                     :rendezvous-reveal (hub-session/handle-wire-rendezvous-reveal
                                                         state msg privkey-bytes
                                                         (cond-> {}
                                                           peer-rpc-fn (assoc :handle-peer-rpc-frame-fn peer-rpc-fn)))
                                     :chain-state-snapshot (handle-wire-chain-state-snapshot state msg)
                                     :p2p-offer (hub-msg/handle-wire-p2p-offer state msg privkey-bytes)
                                     :p2p-answer (hub-msg/handle-wire-p2p-answer state msg)
                                     :p2p-link-bind (hub-msg/handle-wire-p2p-link-bind
                                                     state msg privkey-bytes
                                                     (cond-> (or eff-transport-opts {})
                                                       retransmit-fn (assoc :retransmit-fn retransmit-fn)))
                                     :p2p-hub-relay (hub-msg/handle-wire-p2p-hub-relay-guarded
                                                     state msg privkey-bytes
                                                     (assoc (or eff-transport-opts {})
                                                            :dispatch-wire-payload-fn dispatch-fn))
                                     :p2p-broadcast (hub-msg/handle-wire-broadcast state msg privkey-bytes)
                                     :p2p-encrypted-broadcast (hub-msg/handle-wire-encrypted-broadcast state msg privkey-bytes eff-transport-opts)
                                     :sync-pointer (handle-wire-sync-pointer state msg)
                                     :storage-replicate (handle-wire-storage-replicate state msg)
                                     :artifact-replicate (handle-wire-artifact-replicate state msg)
                                     :replicate-pointer (handle-wire-artifact-replicate state msg)
                                     :capability-replicate (handle-wire-capability-replicate state msg)
                                     :governance-replicate (handle-wire-governance-replicate state msg)
                                     :transfer (hub-econ/handle-wire-transfer state msg)
                                     {:state state :net-envelopes [] :stdout-events []})
                               res' (if (and (not= msg-type :chain-state-snapshot)
                                             msg-epoch
                                             (not (:epoch-initialized? (:state res))))
                                      (update res :state assoc :epoch msg-epoch :epoch-initialized? true)
                                      res)
                               res'' (if (and open-session? (get-in (:state res') [:sessions target-sid]))
                                       (update-in res' [:state :sessions target-sid :epoch]
                                                  (fn [curr-ep]
                                                    (max (long (or curr-ep 0))
                                                         (long (or msg-epoch 0))
                                                         (long (or (:epoch (:state res')) 0)))))
                                       res')
                               st-enq (enq-fn (:state res'') (:stdout-events res''))]
                           (assoc res'' :state st-enq)))))))))))))))

;; -----------------------------------------------------------------------------
;; JSONL Line Processor
;; -----------------------------------------------------------------------------

(defn process-jsonl-line
  "Parses a single JSONL line, executes the command via `(:handle-command-fn opts)`,
   and returns the updated state and response."
  ([state line-str privkey-bytes]
   (process-jsonl-line state line-str privkey-bytes nil))
  ([state line-str privkey-bytes opts]
   (let [trimmed (when (string? line-str) (str/trim line-str))
         cmd-fn (:handle-command-fn opts)]
     (if (or (nil? trimmed) (str/blank? trimmed))
       {:state state :response {"ok" false "error" "empty-line"} :net-envelopes [] :stdout-events []}
       (try
         (let [cmd-map (hub-common/parse-json-str trimmed)]
           (if (and (map? cmd-map) (contains? cmd-map "cmd") (fn? cmd-fn))
             (cmd-fn state cmd-map privkey-bytes)
             {:state state :response {"ok" false "error" "malformed-request"} :net-envelopes [] :stdout-events []}))
         (catch #?(:clj Exception :cljs :default) _
           {:state state :response {"ok" false "error" "malformed-request"} :net-envelopes [] :stdout-events []}))))))
