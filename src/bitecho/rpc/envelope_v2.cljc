(ns bitecho.rpc.envelope-v2
  "BIP-059 Wave S5-1a: Canonical Wire Envelope v2 (`:v 2`), Closed 8-Family `type-table`,
   Portable `ShellDtlsAttestation`, Per-Family Domain-Separated Signing, Bounded Dual-Read
   Decoder, Two-Tier `pin-after-first-v2` Reducer, and Cross-Runtime Golden Vectors.
   - Preserves Phase A lossless v1 <-> internal Call/Reply converters (`GV-CALL-01..08`).
   - Enforces Outer Header + Typed `:body` separation with strict closed allowlists on BOTH,
     bounded signed `:ext` (`:crit` fail-closed), recursive shell-metadata ban, and
     `ShellDtlsAttestation` isolation (`:chain/consensus` internal-only).
   - Pure Sans-IO: `0` atoms, `0` wall-clock, `0` `pr-str`, `0` SCI/Edamame, `0` direct `:diagnostics` updates."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.registry :as registry]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Pre-Shaped Internal Call/Reply Lossless Converters (Live Phase A)
;; =============================================================================

(defn- diag-fx
  ([code detail] (diag-fx code :error detail))
  ([code severity detail]
   (merge {:fx/type :fx/diagnose
           :code code
           :severity severity}
          detail)))

(defn v1-req->internal-call
  "Losslessly converts a Phase-A v1 `:rpc-req` or `BPR1:` `:peer-rpc-req` frame into
   the pre-shaped internal `:rpc/call` body while preserving `:wire-kind` and extra fields."
  [req]
  (when (map? req)
    (let [wire-kind (or (:bitecho/type req) (:type req) :rpc-req)
          base-keys #{:bitecho/type :type :req-id :op :payload :ts-ms :dedup-id :grant :payment :voucher :meta}
          extras (apply dissoc req base-keys)]
      (cond-> {:t :rpc/call
               :id (:req-id req)
               :op (:op req)
               :payload (:payload req)
               :wire-kind wire-kind}
        (contains? req :ts-ms) (assoc :ts-ms (:ts-ms req))
        (contains? req :dedup-id) (assoc :idem-key (:dedup-id req))
        (contains? req :grant) (assoc :grant (:grant req))
        (contains? req :payment) (assoc :payment (:payment req))
        (contains? req :voucher) (assoc :voucher (:voucher req))
        (contains? req :meta) (assoc :meta (:meta req))
        (seq extras) (assoc :v1-extras extras)))))

(defn internal-call->v1-req
  "Losslessly converts an internal `:rpc/call` body back into its exact Phase-A v1
   `:rpc-req` or `:peer-rpc-req` dual-framed wire map (always stamping both `:bitecho/type`
   and `:type` per the BIP-057 Phase 3 dual-framing contract)."
  [ic]
  (when (and (map? ic) (= :rpc/call (:t ic)))
    (let [wk (or (:wire-kind ic) :rpc-req)
          base (cond-> {:bitecho/type wk
                        :type wk
                        :req-id (:id ic)
                        :op (:op ic)
                        :payload (:payload ic)}
                 (contains? ic :ts-ms) (assoc :ts-ms (:ts-ms ic))
                 (contains? ic :idem-key) (assoc :dedup-id (:idem-key ic))
                 (contains? ic :grant) (assoc :grant (:grant ic))
                 (contains? ic :payment) (assoc :payment (:payment ic))
                 (contains? ic :voucher) (assoc :voucher (:voucher ic))
                 (contains? ic :meta) (assoc :meta (:meta ic)))]
      (if (map? (:v1-extras ic))
        (merge (:v1-extras ic) base)
        base))))

(defn v1-res->internal-reply
  "Losslessly converts a Phase-A v1 `:rpc-res` or `BPR1:` `:peer-rpc-res` frame into
   the pre-shaped internal `:rpc/reply` body."
  [res]
  (when (map? res)
    (let [wire-kind (or (:bitecho/type res) (:type res) :rpc-res)
          base-keys #{:bitecho/type :type :req-id :op :ok? :data :error :settlement-receipt :diagnose}
          extras (apply dissoc res base-keys)]
      (cond-> {:t :rpc/reply
               :in-reply-to (:req-id res)
               :op (:op res)
               :ok? (boolean (:ok? res))
               :wire-kind wire-kind}
        (contains? res :data) (assoc :data (:data res))
        (contains? res :error) (assoc :error (:error res))
        (contains? res :settlement-receipt) (assoc :settlement-receipt (:settlement-receipt res))
        (contains? res :diagnose) (assoc :diagnose (:diagnose res))
        (seq extras) (assoc :v1-extras extras)))))

(defn internal-reply->v1-res
  "Losslessly converts an internal `:rpc/reply` body back into its exact Phase-A v1
   `:rpc-res` or `:peer-rpc-res` dual-framed wire map (always stamping both `:bitecho/type`
   and `:type` per the BIP-057 Phase 3 dual-framing contract)."
  [ir]
  (when (and (map? ir) (= :rpc/reply (:t ir)))
    (let [wk (or (:wire-kind ir) :rpc-res)
          base (cond-> {:bitecho/type wk
                        :type wk
                        :req-id (:in-reply-to ir)
                        :op (:op ir)
                        :ok? (boolean (:ok? ir))}
                 (contains? ir :data) (assoc :data (:data ir))
                 (contains? ir :error) (assoc :error (:error ir))
                 (contains? ir :settlement-receipt) (assoc :settlement-receipt (:settlement-receipt ir))
                 (contains? ir :diagnose) (assoc :diagnose (:diagnose ir)))]
      (if (map? (:v1-extras ir))
        (merge (:v1-extras ir) base)
        base))))

;; =============================================================================
;; 2. Portable ShellDtlsAttestation & Closed 8-Family Envelope v2 Schema
;; =============================================================================

#_{:clj-kondo/ignore [:missing-docstring]}
(defrecord ShellDtlsAttestation [peer-fp peer-pubkey dtls-version dtls-group generation term])

(defn make-dtls-attestation
  "Constructs a portable `.cljc` non-wire `ShellDtlsAttestation` record (Lumen 428).
   Can never be constructed from untrusted Fressian bytes (`tag-record` is banned)."
  [{:keys [peer-fp peer-pubkey dtls-version dtls-group generation term]}]
  (->ShellDtlsAttestation peer-fp peer-pubkey dtls-version dtls-group
                          (when (schema/pos-int-val? generation) (long generation))
                          (when (schema/nat-int-val? term) (long term))))

(defn dtls-attestation?
  "True iff `x` is a genuine `ShellDtlsAttestation` record (rejecting plain wire maps)."
  [x]
  (instance? ShellDtlsAttestation x))

(defn attach-dtls-attestation
  "Attaches a `ShellDtlsAttestation` to a `:chain/consensus` envelope at shell ingress.
   Returns `env` untouched if `att` is not a `ShellDtlsAttestation` or family is not `:chain/consensus`."
  [env att]
  (if (and (map? env) (= :chain/consensus (:t env)) (dtls-attestation? att))
    (assoc env :dtls-attestation att)
    env))

(def default-net-uri
  "Canonical default devnet network URI (`BIP-059 S5`)."
  "bitecho:devnet/bitecho.org")

(def envelope-v1-sunset-release-cycles
  "Hard BIP-059 §4 dual-stack sunset cap (release cycles)."
  2)

(def max-cas-chunk-bytes
  "Maximum `:cas/chunk` payload byte size (`192 KiB`, matching `chunk-constants/default-chunk-bytes`)."
  196608)

(def max-ext-keys
  "Maximum number of entries allowed in signed outer `:ext` map."
  16)

(def max-ext-depth
  "Maximum nesting depth allowed inside signed outer `:ext` map."
  4)

(def supported-critical-ext-keys
  "Closed registry of supported critical `:ext` extension keywords (`Axiom L2`)."
  #{})

(def outer-required-keys
  "Required keys on the canonical Envelope v2 outer map."
  #{:v :t :id :net :to :body})

(def outer-optional-keys
  "Allowed optional keys on the canonical Envelope v2 outer map (strictly closed)."
  #{:from :wire-format :subnet :epoch :ts-ms :grant :cap :ext :proof})

(def outer-allowed-keys
  "Closed allowlist of wire keys on the canonical Envelope v2 outer map."
  (into outer-required-keys outer-optional-keys))

(def valid-to-kinds
  "Valid routing target kinds for outer `:to`."
  #{:peer :subnet :validator :broadcast})

(def valid-session-msg-kinds
  "Valid `:kind` values on `:session/msg` bodies."
  #{:offer :accept :data :sack :close :p2p-signal :link-bind})

(def forbidden-tx-internal-ops
  "Internal state-machine op keywords forbidden inside untrusted `:tx/intent` `:ops`."
  #{:tick :reconfigure-membership :advance-epoch :internal-finalize})

(def e2ee-only-rpc-ops
  "RPC ops requiring `:channel :e2ee-session` (failing closed on `:wire`/`:http`)."
  #{:sci-eval :peer-diag})

(def envelope-v2-type-table
  "Closed 8-family Envelope v2 (`:v 2`) type registry (BIP-059 S5-1a).
   Aligned with `bitecho.core.record` (`S5b`), `:rpc/call :voucher`, per-family `:context`,
   and mandatory `:dtls-attestation` wire-stripping on `:chain/consensus`."
  {:rpc/call        {:required-keys [:id :op :payload]
                     :optional-keys [:ts-ms :idem-key :grant :payment :voucher :meta]
                     :context :rpc
                     :wire-strip-keys #{}
                     :phase :b}
   :rpc/reply       {:required-keys [:in-reply-to :op :ok?]
                     :optional-keys [:data :error :settlement-receipt :diagnose]
                     :context :rpc
                     :wire-strip-keys #{}
                     :phase :b}
   :tx/intent       {:required-keys [:tx-id :sender :ops :nonce]
                     :optional-keys [:fee-ech :grant :sig :principal-proof]
                     :context :tx
                     :wire-strip-keys #{}
                     :phase :b}
   :record/put      {:required-keys [:subnet :path :seq :target-cid]
                     :optional-keys [:mode :prev-cid :authority :proof :leader-term
                                     :anchor-cid :chain-depth :retention-policy
                                     :size-bytes :expires :issued-epoch :expires-epoch
                                     :zone-serial]
                     :context :record
                     :wire-strip-keys #{}
                     :phase :b}
   :gossip/msg      {:required-keys [:subnet :msg-id :seq :body]
                     :optional-keys [:key-epoch :suite-id :sender :sig :burn-amount :epoch :kind]
                     :context :gossip
                     :wire-strip-keys #{}
                     :phase :b}
   :session/msg     {:required-keys [:session-id :counter :ciphertext]
                     :optional-keys [:kem-ct :sender :ratchet-pub :suite-id :aad :kind]
                     :context :session
                     :wire-strip-keys #{}
                     :phase :b}
   :chain/consensus {:required-keys [:epoch :view :kind :block-cid]
                     :optional-keys [:qc :voter :sig :ancestors :txs]
                     :context :consensus
                     :wire-strip-keys #{:dtls-attestation}
                     :phase :b}
   :cas/chunk       {:required-keys [:cid :offset :bytes]
                     :optional-keys [:total-bytes :length :eof? :media-type :req-id]
                     :context :cas
                     :wire-strip-keys #{}
                     :phase :b}})

(def reserved-wire-metadata-names
  "Exact reserved shell-local key names forbidden anywhere on untrusted wire frames."
  #{"dtls-attestation" "dtls_attestation"
    "verified-sender" "verified_sender"
    "authenticated-sender" "authenticated_sender"
    "sender-pubkey-bytes" "sender_pubkey_bytes"
    "rng"
    "trusted-socket-addr" "trusted_socket_addr"
    "from-validator?" "from_validator"
    "replicated?"
    "authenticator-verified?" "authenticator_verified"
    "principal-type" "principal_type"
    "member-subnets" "member_subnets"
    "grant-source" "grant_source"
    "wire-kind" "wire_kind"
    "v1-extras" "v1_extras"})

(defn- dtls-attestation-key?
  [k]
  (let [nm (cond (keyword? k) (name k) (string? k) k :else nil)]
    (or (= nm "dtls-attestation") (= nm "dtls_attestation"))))

(defn- forbidden-wire-key?
  [k]
  (cond
    (keyword? k)
    (let [ns-s (namespace k)
          nm (name k)]
      (or (= ns-s "crypto")
          (= ns-s "bitecho.shell")
          (contains? reserved-wire-metadata-names nm)))

    (string? k)
    (let [sl (str/lower-case (str/trim k))]
      (or (str/starts-with? sl "crypto/")
          (str/starts-with? sl "bitecho.shell/")
          (contains? reserved-wire-metadata-names sl)))

    :else false))

(defn find-forbidden-wire-metadata
  "Recursively scans `x` (bounded to depth 32) for any reserved shell-local metadata key.
   Returns `{:key k :dtls? bool}` on first match, or `nil` if clean."
  ([x] (find-forbidden-wire-metadata x 0))
  ([x ^long depth]
   (when (<= depth 32)
     (cond
       (map? x)
       (reduce-kv
        (fn [_ k v]
          (cond
            (forbidden-wire-key? k)
            (reduced {:key k :dtls? (dtls-attestation-key? k)})

            :else
            (when-let [hit (find-forbidden-wire-metadata v (inc depth))]
              (reduced hit))))
        nil
        x)

       (or (vector? x) (list? x) (set? x) (seq? x))
       (reduce
        (fn [_ item]
          (when-let [hit (find-forbidden-wire-metadata item (inc depth))]
            (reduced hit)))
        nil
        x)

       :else nil))))

(defn strip-wire-only-fields
  "Removes shell-local non-wire fields (such as `:dtls-attestation`) before canonical
   Fressian encoding or signing so wire bytes and digests are strictly invariant."
  [env]
  (if-not (map? env)
    env
    (let [spec (get envelope-v2-type-table (:t env))
          strip-ks (or (:wire-strip-keys spec) #{:dtls-attestation})]
      (apply dissoc env (conj strip-ks :dtls-attestation)))))

(defn canonical-net-uri?
  "Validates a canonical config-derived network URI (`Axiom L2`): non-blank DNS/URI token,
   never nil, blank, whitespace, or wildcard `\"global\"`."
  [net]
  (and (string? net)
       (not (str/blank? net))
       (= net (str/trim net))
       (<= (count net) 128)
       (not= "global" (str/lower-case net))
       (boolean (re-matches #"[a-z0-9][a-z0-9.:/_-]{1,127}" (str/lower-case net)))))

(defn effective-record-retention-policy
  "Returns the authoritative retention policy for a `:record/put` (`Lumen 428`):
   wire/event `:retention-policy` is strictly subordinate to durable subnet policy
   and can NEVER override or downgrade `durable-policy`."
  [durable-policy wire-policy]
  (cond
    (contains? record/valid-retention-policies durable-policy) durable-policy
    (contains? record/valid-retention-policies wire-policy) wire-policy
    :else :retention/latest))

(defn validate-rpc-call-channel
  "Enforces transport/channel binding for `:rpc/call` ops: `:sci-eval`, `:devops/*`,
   and `:peer-diag` MUST arrive over `:e2ee-session` (failing closed on `:wire`/`:http`)."
  [op channel]
  (let [requires-e2ee? (and (keyword? op)
                            (or (contains? e2ee-only-rpc-ops op)
                                (= "devops" (namespace op))))]
    (if (and requires-e2ee? (not= :e2ee-session channel))
      {:ok? false
       :error :rpc-e2ee-session-required
       :effects [(diag-fx :rpc-e2ee-session-required {:op op :channel channel})]}
      {:ok? true})))

(defn canonical-gossip-content-id
  "Computes canonical lowercase 64-hex content-id SHA-256 over a `:gossip/msg` `:body`."
  [body]
  (str/lower-case
   (basalt/bytes->hex
    (crypto/sha256 (fressian/encode-canonical (registry/canonicalize-call-payload body))))))

(defn- valid-to-target?
  [to]
  (and (map? to)
       (= #{:kind :id} (set (keys to)))
       (contains? valid-to-kinds (:kind to))
       (string? (:id to))
       (not (str/blank? (:id to)))
       (<= (count (:id to)) 256)))

(defn- value-depth
  [x ^long cur ^long limit]
  (if (> cur limit)
    (inc limit)
    (cond
      (map? x)
      (reduce-kv (fn [mx _ v] (max mx (value-depth v (inc cur) limit))) cur x)

      (or (vector? x) (set? x) (list? x) (seq? x))
      (reduce (fn [mx v] (max mx (value-depth v (inc cur) limit))) cur x)

      :else cur)))

(defn- validate-cap-map
  "Validates optional signed outer `:cap` capability advertisement map (Lumen L4)."
  [cap]
  (let [allowed #{:min-v :max-v :families :suites :epoch}]
    (cond
      (nil? cap) {:ok? true}
      (not (map? cap)) {:ok? false :error :env2-invalid-cap}
      (some #(not (contains? allowed %)) (keys cap)) {:ok? false :error :env2-invalid-cap}
      (and (contains? cap :min-v) (not (schema/pos-int-val? (:min-v cap)))) {:ok? false :error :env2-invalid-cap}
      (and (contains? cap :max-v) (not (schema/pos-int-val? (:max-v cap)))) {:ok? false :error :env2-invalid-cap}
      (and (contains? cap :min-v) (contains? cap :max-v) (> (long (:min-v cap)) (long (:max-v cap))))
      {:ok? false :error :env2-invalid-cap}
      (and (contains? cap :epoch) (not (schema/nat-int-val? (:epoch cap)))) {:ok? false :error :env2-invalid-cap}
      (and (contains? cap :families)
           (or (not (set? (:families cap)))
               (> (count (:families cap)) 16)
               (not (every? #(contains? envelope-v2-type-table %) (:families cap)))))
      {:ok? false :error :env2-invalid-cap}
      (and (contains? cap :suites)
           (or (not (set? (:suites cap)))
               (> (count (:suites cap)) 16)
               (not (every? #(or (keyword? %) (string? %)) (:suites cap)))))
      {:ok? false :error :env2-invalid-cap}
      :else {:ok? true})))

(defn- validate-ext-map
  [ext]
  (cond
    (nil? ext) {:ok? true}
    (not (map? ext)) {:ok? false :error :env2-invalid-ext}
    (> (count ext) max-ext-keys) {:ok? false :error :env2-invalid-ext}
    (> (value-depth ext 0 max-ext-depth) max-ext-depth) {:ok? false :error :env2-invalid-ext}
    :else
    (let [crit (:crit ext)]
      (cond
        (nil? crit) {:ok? true}
        (not (set? crit)) {:ok? false :error :env2-invalid-ext}
        (not (every? keyword? crit)) {:ok? false :error :env2-invalid-ext}
        (some #(not (contains? supported-critical-ext-keys %)) crit)
        {:ok? false :error :env2-unsupported-critical-ext
         :unsupported (vec (remove supported-critical-ext-keys crit))}
        :else {:ok? true}))))

(defn- body-byte-len
  [x]
  (cond
    (fressian/bytes? x) (fressian/count-bytes x)
    (and (string? x) (even? (count x)) (re-matches #"[0-9a-fA-F]*" x)) (quot (count x) 2)
    :else -1))

(defn- body-bytes-sha256-hex
  [x]
  (let [bs (cond
             (fressian/bytes? x) x
             (and (string? x) (even? (count x)) (re-matches #"[0-9a-fA-F]*" x)) (fressian/hex->bytes x)
             :else nil)]
    (when bs
      (str/lower-case (basalt/bytes->hex (crypto/sha256 bs))))))

(def v2-generic-agent-event-types
  "Allowlisted Phase-A external agent event types losslessly wrapped inside `:rpc/call`
   `:op :bitecho.env2/agent-event` (Wave 45b Finding C). Excludes internal consensus/wire-only
   events so unauthorized event injection fails closed."
  #{:register-home-set
    :query-chain-state
    :artifact-blob-chunk-req
    :principal-rotate
    :receive-offer-header
    :receive-receipt
    :receive-summary
    :receive-pull-request
    :on-deliver
    :submit-vouchers
    :signaling-burn
    :settle-intent
    :lock-intent
    :release-intent
    :refund-intent
    :reconfigure-membership
    :vault-create
    :vault-spend
    :vault-spend-dac-issue
    :vault-spend-dac-spend
    :vault-spend-dac-revoke
    :bounty-create
    :bounty-settle
    :anchor-to-parent
    :anchor-subnet
    :register-entity-descriptor
    :register-advisory-twin
    :artifact-publish
    :publish-pointer
    :put-blob
    :faucet-claim
    :voucher
    :submit-transcript})

(defn- validate-family-body
  [t outer-id body]
  (let [spec (get envelope-v2-type-table t)
        req-ks (:required-keys spec)
        allowed-ks (into (set req-ks) (:optional-keys spec))
        missing (vec (remove #(contains? body %) req-ks))
        extra (vec (remove #(contains? allowed-ks %) (keys body)))]
    (cond
      (not (map? body))
      {:ok? false :error :env2-malformed :detail {:reason :body-not-map}}

      (seq missing)
      {:ok? false :error :env2-missing-required-fields :detail {:type t :missing missing}}

      (seq extra)
      {:ok? false :error :env2-unexpected-fields :detail {:type t :extra extra}}

      :else
      (case t
        :rpc/call
        (cond
          (not (keyword? (:op body))) {:ok? false :error :env2-invalid-body :detail {:field :op}}
          (not (map? (:payload body))) {:ok? false :error :env2-invalid-body :detail {:field :payload}}
          (not= outer-id (:id body)) {:ok? false :error :env2-id-mismatch :detail {:outer outer-id :inner (:id body)}}
          (and (= :bitecho.env2/agent-event (:op body))
               (let [ev (get-in body [:payload :event])]
                 (not (and (map? ev) (contains? v2-generic-agent-event-types (:type ev))))))
          {:ok? false :error :env2-invalid-body :detail {:field :event}}
          :else {:ok? true})

        :rpc/reply
        (cond
          (not (boolean? (:ok? body))) {:ok? false :error :env2-invalid-body :detail {:field :ok?}}
          (not (keyword? (:op body))) {:ok? false :error :env2-invalid-body :detail {:field :op}}
          :else {:ok? true})

        :tx/intent
        (cond
          (not= outer-id (:tx-id body)) {:ok? false :error :env2-id-mismatch :detail {:outer outer-id :inner (:tx-id body)}}
          (not (schema/nat-int-val? (:nonce body))) {:ok? false :error :env2-invalid-body :detail {:field :nonce}}
          (not (and (vector? (:ops body)) (seq (:ops body)))) {:ok? false :error :env2-invalid-body :detail {:field :ops}}
          (some #(contains? forbidden-tx-internal-ops (:op %)) (:ops body))
          {:ok? false :error :env2-forbidden-tx-op :detail {:type t}}
          :else {:ok? true})

        :record/put
        (let [mode (or (:mode body) :full)
              tcid (:target-cid body)
              ret (:retention-policy body)]
          (cond
            (not (and (string? (:subnet body)) (not (str/blank? (:subnet body)))))
            {:ok? false :error :env2-invalid-body :detail {:field :subnet}}

            (nil? (record/canonical-record-path (:path body)))
            {:ok? false :error :invalid-pointer-path :detail {:path (:path body)}}

            (not (schema/pos-int-val? (:seq body)))
            {:ok? false :error :env2-invalid-body :detail {:field :seq}}

            (and (some? tcid) (not (schema/valid-cid64? (str/lower-case (str tcid)))))
            {:ok? false :error :env2-invalid-body :detail {:field :target-cid}}

            (not (contains? record/valid-storage-modes mode))
            {:ok? false :error :env2-invalid-record-mode :detail {:mode mode}}

            (and (some? ret) (not (contains? record/valid-retention-policies ret)))
            {:ok? false :error :env2-invalid-body :detail {:field :retention-policy}}

            (and (contains? body :chain-depth)
                 (or (not (schema/nat-int-val? (:chain-depth body)))
                     (> (long (:chain-depth body)) (long record/max-delta-depth))))
            {:ok? false :error :env2-invalid-body :detail {:field :chain-depth}}

            (some (fn [k] (and (contains? body k) (some? (get body k)) (not (schema/safe-long-int? (get body k)))))
                  [:leader-term :size-bytes :expires :issued-epoch :expires-epoch :zone-serial])
            {:ok? false :error :env2-invalid-body :detail {:field :numeric-bounds}}

            :else {:ok? true}))

        :gossip/msg
        (let [expected-cid (canonical-gossip-content-id (:body body))]
          (cond
            (not= outer-id (:msg-id body))
            {:ok? false :error :env2-id-mismatch :detail {:outer outer-id :inner (:msg-id body)}}

            (not= (str/lower-case (str (:msg-id body))) expected-cid)
            {:ok? false :error :env2-gossip-content-id-mismatch
             :detail {:msg-id (:msg-id body) :expected expected-cid}}

            (not (schema/nat-int-val? (:seq body)))
            {:ok? false :error :env2-invalid-body :detail {:field :seq}}

            :else {:ok? true}))

        :session/msg
        (cond
          (not (schema/nat-int-val? (:counter body)))
          {:ok? false :error :env2-invalid-body :detail {:field :counter}}

          (and (contains? body :kind) (not (contains? valid-session-msg-kinds (:kind body))))
          {:ok? false :error :env2-invalid-body :detail {:field :kind}}

          :else {:ok? true})

        :chain/consensus
        (cond
          (not (schema/nat-int-val? (:epoch body)))
          {:ok? false :error :env2-invalid-body :detail {:field :epoch}}

          (not (schema/nat-int-val? (:view body)))
          {:ok? false :error :env2-invalid-body :detail {:field :view}}

          :else {:ok? true})

        :cas/chunk
        (let [blen (body-byte-len (:bytes body))
              cid (when (string? (:cid body)) (str/lower-case (:cid body)))
              actual-sha (body-bytes-sha256-hex (:bytes body))]
          (cond
            (not (schema/nat-int-val? (:offset body)))
            {:ok? false :error :env2-invalid-body :detail {:field :offset}}

            (or (< blen 1) (> blen max-cas-chunk-bytes))
            {:ok? false :error :env2-cas-chunk-bounds :detail {:bytes blen :max max-cas-chunk-bytes}}

            (or (nil? cid) (not (schema/valid-cid64? cid)) (not= cid actual-sha))
            {:ok? false :error :env2-cas-cid-mismatch :detail {:cid cid :actual actual-sha}}

            :else {:ok? true}))

        {:ok? false :error :env2-unknown-type :detail {:type t}}))))

(defn validate-envelope-v2
  "Fail-closed validator for Envelope v2 (`:v 2`) Outer Header + Typed `:body` frames.
   - `{:from-wire? true}`: recursively rejects `:dtls-attestation` and all reserved shell-local
     metadata keys across all 8 families.
   - `{:from-wire? false}`: preserves genuine `ShellDtlsAttestation` on `:chain/consensus`
     (requiring it when `{:require-dtls-attestation? true}`), and rejects `:dtls-attestation`
     on the other 7 families even internally."
  ([env] (validate-envelope-v2 env {}))
  ([env {:keys [from-wire? require-dtls-attestation?]}]
   (let [fail (fn [code detail]
                {:ok? false
                 :error code
                 :effects [(diag-fx code detail)]})]
     (cond
       (not (map? env))
       (fail :env2-malformed {})

       (not= 2 (:v env))
       (fail :env2-unsupported-version {:version (:v env)})

       (not (contains? envelope-v2-type-table (:t env)))
       (fail :env2-unknown-type {:type (:t env)})

       ;; Wire-ingress recursive reserved shell-local metadata check (ALL 8 families!)
       (true? from-wire?)
       (if-let [hit (find-forbidden-wire-metadata env)]
         (if (:dtls? hit)
           (fail :env2-wire-dtls-attestation-forbidden {:type (:t env) :key (:key hit)})
           (fail :env2-forbidden-wire-metadata {:type (:t env) :key (:key hit)}))
         (validate-envelope-v2 env {:from-wire? false :require-dtls-attestation? false}))

       ;; Internal dispatch: non-consensus families NEVER allow :dtls-attestation!
       (and (not= :chain/consensus (:t env)) (contains? env :dtls-attestation))
       (fail :env2-dtls-attestation-disallowed-for-family {:type (:t env)})

       ;; Internal dispatch: :chain/consensus with :dtls-attestation must hold genuine ShellDtlsAttestation
       (and (= :chain/consensus (:t env))
            (contains? env :dtls-attestation)
            (not (dtls-attestation? (:dtls-attestation env))))
       (fail :env2-invalid-dtls-attestation {:type :chain/consensus})

       (and (= :chain/consensus (:t env))
            (true? require-dtls-attestation?)
            (not (dtls-attestation? (:dtls-attestation env))))
       (fail :env2-missing-dtls-attestation {:type :chain/consensus})

       :else
       (let [outer-allowed (if (= :chain/consensus (:t env))
                             (conj outer-allowed-keys :dtls-attestation)
                             outer-allowed-keys)
             extra-outer (vec (remove #(contains? outer-allowed %) (keys env)))
             missing-outer (vec (remove #(contains? env %) outer-required-keys))
             cap-res (validate-cap-map (:cap env))
             ext-res (validate-ext-map (:ext env))]
         (cond
           (seq extra-outer)
           (fail :env2-unknown-key {:type (:t env) :extra extra-outer})

           (seq missing-outer)
           (fail :env2-missing-required-fields {:type (:t env) :missing missing-outer})

           (not (and (string? (:id env)) (not (str/blank? (:id env))) (<= (count (:id env)) 128)))
           (fail :env2-invalid-outer {:field :id})

           (not (canonical-net-uri? (:net env)))
           (fail :invalid-signing-domain {:net (:net env)})

           (not (valid-to-target? (:to env)))
           (fail :env2-invalid-outer {:field :to})

           (and (contains? env :wire-format) (not= "fressian-v2" (:wire-format env)))
           (fail :env2-invalid-outer {:field :wire-format :value (:wire-format env)})

           (not (:ok? cap-res))
           (fail (:error cap-res) {})

           (not (:ok? ext-res))
           (fail (:error ext-res) (dissoc ext-res :ok? :error))

           :else
           (let [body-res (validate-family-body (:t env) (:id env) (:body env))]
             (if-not (:ok? body-res)
               (fail (:error body-res) (:detail body-res))
               {:ok? true
                :envelope env}))))))))

(defn canonical-envelope-v2-bytes
  "Encodes an Envelope v2 map into canonical Fressian bytes after stripping
   shell-local `:dtls-attestation` (`0` `pr-str`)."
  [env]
  (fressian/encode-canonical (registry/canonicalize-call-payload (strip-wire-only-fields env))))

(defn canonical-envelope-v2-sha256
  "Computes lowercase 64-hex SHA-256 over canonical Fressian bytes of `env`."
  [env]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (canonical-envelope-v2-bytes env)))))

;; =============================================================================
;; 3. Per-Family Domain-Separated Signing & Verification (`principal/signing-bytes`)
;; =============================================================================

(defn envelope-v2-domain-tag
  "Returns the unique per-family signing domain tag `\"bitecho-env-v2|<ns>/<name>\"`."
  [t]
  (when (and (keyword? t) (contains? envelope-v2-type-table t))
    (str "bitecho-env-v2|" (namespace t) "/" (name t))))

(defn envelope-v2-signing-bytes
  "Computes P2 domain-separated canonical signing bytes for Envelope v2 via
   `principal/signing-bytes` over `(strip-wire-only-fields (dissoc env :proof))`."
  [env]
  (let [t (:t env)
        tag (envelope-v2-domain-tag t)
        net (:net env)]
    (cond
      (nil? tag)
      {:ok? false :error :env2-unknown-type :effects [(diag-fx :env2-unknown-type {:type t})]}

      (not (canonical-net-uri? net))
      {:ok? false :error :invalid-signing-domain :effects [(diag-fx :invalid-signing-domain {:net net})]}

      :else
      (let [unsigned (registry/canonicalize-call-payload (dissoc (strip-wire-only-fields env) :proof))
            sb-res (principal/signing-bytes tag net unsigned)]
        (if (:ok? sb-res)
          {:ok? true :bytes (:bytes sb-res) :domain-tag tag :context (:context (get envelope-v2-type-table t))}
          {:ok? false :error (:error sb-res) :effects [(diag-fx (:error sb-res) {:net net})]})))))

(defn- bytes->lc-hex
  [x]
  (cond
    (fressian/bytes? x) (str/lower-case (fressian/bytes->hex x))
    (string? x) (str/lower-case (str/trim x))
    :else x))

(defn- normalize-proof-hex
  "Recursively hex-normalizes raw byte arrays (`byte[]`/`Uint8Array`) inside P2 proof maps
   (Ed25519, ML-DSA-65, Hybrid nested maps, and Multisig `:member-proofs` vectors; Vector M2)."
  [proof]
  (letfn [(norm-val [v]
            (cond
              (fressian/bytes? v) (bytes->lc-hex v)
              (map? v) (reduce-kv (fn [acc k val] (assoc acc k (norm-val val))) {} v)
              (vector? v) (mapv norm-val v)
              (sequential? v) (mapv norm-val v)
              :else v))]
    (if (map? proof)
      (cond-> (norm-val proof)
        (string? (:signer-pk proof)) (update :signer-pk bytes->lc-hex)
        (string? (:sig proof)) (update :sig bytes->lc-hex))
      proof)))

(defn sign-envelope-v2
  "Signs an Envelope v2 (`:v 2`) using `principal/sign-principal-proof` with per-family
   domain-tag, canonical `net-uri`, and per-family `:context`.
   Resolves signer canonical `:principal-id` and populates/checks `:from` BEFORE computing
   `envelope-v2-signing-bytes` (Vector M1), and recursively hex-normalizes `:proof` for
   EDN/Fressian portability across Ed25519, ML-DSA-65, Hybrid, and Multisig (Vector M2)."
  ([env signer] (sign-envelope-v2 env signer {}))
  ([env signer {:keys [dsa-provider]}]
   (let [v (validate-envelope-v2 env {:from-wire? false})]
     (cond
       (not (:ok? v)) v
       (= :chain/consensus (:t env))
       {:ok? false :error :env2-consensus-uses-dtls-attestation
        :effects [(diag-fx :env2-consensus-uses-dtls-attestation {})]}
       :else
       (let [pid-res (principal/derive-principal-id (:signer-alg signer) (:signer-pk signer))]
         (if-not (:ok? pid-res)
           {:ok? false :error (:error pid-res) :effects [(diag-fx (:error pid-res) {})]}
           (let [derived-pid (:principal-id pid-res)
                 existing-from (when (and (string? (:from env)) (not (str/blank? (:from env))))
                                 (str/lower-case (str/trim (:from env))))]
             (if (and existing-from (not= existing-from (str/lower-case derived-pid)))
               {:ok? false :error :env2-signer-from-mismatch
                :effects [(diag-fx :env2-signer-from-mismatch {:expected derived-pid :actual (:from env)})]}
               (let [env-with-from (assoc (strip-wire-only-fields env) :from derived-pid)
                     sb (envelope-v2-signing-bytes env-with-from)]
                 (if-not (:ok? sb)
                   sb
                   (let [prov (or dsa-provider (pqc/default-mldsa65-provider))
                         pres (principal/sign-principal-proof
                               (assoc signer :context (:context sb))
                               (:bytes sb)
                               prov)]
                     (if-not (:ok? pres)
                       {:ok? false :error (:error pres) :effects [(diag-fx (:error pres) {})]}
                       {:ok? true
                        :envelope (assoc env-with-from
                                         :proof (normalize-proof-hex (:proof pres)))}))))))))))))

(defn verify-envelope-v2
  "Verifies a signed Envelope v2 against its `:from` principal, per-family domain-tag,
   `expected-net`, and per-family `:context`."
  ([env] (verify-envelope-v2 env {}))
  ([env {:keys [expected-net dsa-provider allow-v0? from-wire?] :or {allow-v0? false from-wire? true}}]
   (let [v (validate-envelope-v2 env {:from-wire? from-wire?})]
     (cond
       (not (:ok? v)) v

       (and (some? expected-net) (not= expected-net (:net env)))
       {:ok? false :error :env2-net-mismatch
        :effects [(diag-fx :env2-net-mismatch {:expected expected-net :actual (:net env)})]}

       (= :chain/consensus (:t env))
       {:ok? false :error :env2-consensus-requires-dtls-attestation
        :effects [(diag-fx :env2-consensus-requires-dtls-attestation {})]}

       (or (not (string? (:from env))) (str/blank? (:from env)))
       {:ok? false :error :env2-missing-sender :effects [(diag-fx :env2-missing-sender {})]}

       (not (map? (:proof env)))
       {:ok? false :error :env2-missing-proof :effects [(diag-fx :env2-missing-proof {})]}

       :else
       (let [sb (envelope-v2-signing-bytes env)]
         (if-not (:ok? sb)
           sb
           (let [prov (or dsa-provider (pqc/default-mldsa65-provider))
                 vres (principal/verify-principal-proof
                       (:from env)
                       (:bytes sb)
                       (:proof env)
                       prov
                       {:context (:context sb) :allow-v0? allow-v0?})]
             (if (:ok? vres)
               {:ok? true :envelope (:envelope v) :principal-id (:principal-id vres) :signer-alg (:signer-alg vres)}
               {:ok? false :error (:error vres) :effects [(diag-fx (:error vres) {:from (:from env) :type (:t env)})]}))))))))

;; =============================================================================
;; 4. Bounded Dual-Read Wire Decoder (`decode-envelope-v2-wire` + `decode-wire-dual`)
;; =============================================================================

(defn- safe-contains?
  "Mixed-key safe `(contains? m k)` that never throws `ClassCastException` / CLJS `CompareError`
   when probing a keyword or string key on an arbitrary `sorted-map`."
  [m k]
  (when (map? m)
    (try
      (contains? m k)
      (catch #?(:clj Throwable :cljs :default) _ false))))

(defn envelope-v2-candidate-map?
  "Mixed-key safe predicate returning true iff `m` carries a `:v` or `\"v\"` wire version key."
  [m]
  (and (map? m)
       (or (safe-contains? m :v) (safe-contains? m "v"))))

(defn- polyglot-map?
  [m]
  (and (map? m)
       (or (safe-contains? m "v")
           (and (safe-contains? m :v)
                (or (not= 2 (get m :v))
                    (safe-contains? m :agent-pubkey)
                    (safe-contains? m :event)
                    (safe-contains? m :bitecho/type))))))

(defn decode-envelope-v2-wire
  "Strictly decodes raw wire bytes into a validated Envelope v2 using bounded Fressian
   pre-scanning (Axiom M1), zero polyglot tolerance, and `{:from-wire? true}` validation."
  ([ba] (decode-envelope-v2-wire ba {}))
  ([ba opts]
   (let [dec-res (fressian/decode-wire-bounded ba (assoc opts :allow-backrefs? false))]
     (if-not (:ok? dec-res)
       dec-res
       (let [val (:value dec-res)]
         (cond
           (polyglot-map? val)
           {:ok? false :error :env2-polyglot-rejected :effects [(diag-fx :env2-polyglot-rejected {})]}

           :else
           (let [v-res (validate-envelope-v2 val {:from-wire? true})]
             (if (:ok? v-res)
               (assoc v-res :stats (:stats dec-res))
               v-res))))))))

(defn decode-wire-dual
  "Single ingress detector routing `:v 2` vs v1 frames with zero polyglot tolerance:
   - Any map containing both `:v 2` and v1 wrapper keys (`:agent-pubkey`/`:event`/`:bitecho/type`),
     or any v1 map carrying `:v`/`\"v\"`, fails closed with `:env2-polyglot-rejected`.
   - `:v 2` frames are decoded under strict bounded Fressian & validated `{:from-wire? true}`.
   - v1 frames remain compat-gated (`Axiom M2`)."
  ([ba] (decode-wire-dual ba {}))
  ([ba opts]
   (let [dec-res (fressian/decode-wire-bounded ba opts)]
     (if-not (:ok? dec-res)
       dec-res
       (let [val (:value dec-res)]
         (cond
           (not (map? val))
           {:ok? false :error :wire-malformed :effects [(diag-fx :wire-malformed {:detail :not-map})]}

           (polyglot-map? val)
           {:ok? false :error :env2-polyglot-rejected :effects [(diag-fx :env2-polyglot-rejected {})]}

           (= 2 (:v val))
           (let [stats (:stats dec-res)
                 max-v2-depth (long (:max-depth fressian/default-bounded-decode-opts))
                 max-v2-nodes (long (:max-nodes fressian/default-bounded-decode-opts))
                 max-v2-coll (long (:max-collection-len fressian/default-bounded-decode-opts))]
             (cond
               (pos? (long (or (:backrefs-seen stats) 0)))
               {:ok? false :error :env2-forbidden-wire-backref
                :effects [(diag-fx :env2-forbidden-wire-backref {:backrefs-seen (:backrefs-seen stats)})]}

               (> (long (or (:depth stats) 0)) max-v2-depth)
               {:ok? false :error :wire-depth-exceeded
                :effects [(diag-fx :wire-depth-exceeded {:depth (:depth stats) :max-depth max-v2-depth})]}

               (> (long (or (:nodes stats) 0)) max-v2-nodes)
               {:ok? false :error :wire-nodes-exceeded
                :effects [(diag-fx :wire-nodes-exceeded {:nodes (:nodes stats) :max-nodes max-v2-nodes})]}

               (> (long (or (:peak-collection-len stats) 0)) max-v2-coll)
               {:ok? false :error :wire-collection-len-exceeded
                :effects [(diag-fx :wire-collection-len-exceeded {:count (:peak-collection-len stats) :max-collection-len max-v2-coll})]}

               :else
               (let [v-res (validate-envelope-v2 val {:from-wire? true})]
                 (if (:ok? v-res)
                   {:ok? true :wire-version :v2 :envelope (:envelope v-res) :stats stats}
                   v-res))))

           :else
           {:ok? true :wire-version :v1 :envelope val :stats (:stats dec-res)}))))))

(defn strip-forged-dtls-attestation
  "Recursively strips any untrusted wire-supplied `:dtls-attestation` / `\"dtls-attestation\"` /
   `\"dtls_attestation\"` keys from `x` (`BIP-059 S5-1b`) while preserving genuine
   `ShellDtlsAttestation` records only if explicitly stamped AFTER this call.
   Uses entry iteration (never mixed-key keyword probes on string-keyed `sorted-map`)."
  [x]
  (cond
    (dtls-attestation? x) x
    (map? x)
    (reduce-kv (fn [acc k v]
                 (if (dtls-attestation-key? k)
                   acc
                   (assoc acc k (strip-forged-dtls-attestation v))))
               (empty x)
               x)
    (vector? x) (mapv strip-forged-dtls-attestation x)
    (set? x) (into (empty x) (map strip-forged-dtls-attestation) x)
    (seq? x) (doall (map strip-forged-dtls-attestation x))
    :else x))

(defn envelope-v2->v1-event
  "Projects a validated/verified Envelope v2 map into its equivalent Phase-A v1 event map
   so existing pure v1 reducers (`core/mesh`, `transport/rpc`, `light-node/core`) can
   consume v2 frames with zero parallel ledger atoms (`BIP-059 S5-1b`)."
  [env]
  (when (and (map? env) (= 2 (:v env)) (map? (:body env)))
    (let [t (:t env)
          body (:body env)
          sender (:from env)]
      (case t
        :rpc/call
        (if (= :bitecho.env2/agent-event (:op body))
          (let [inner-ev (get-in body [:payload :event])]
            (when (and (map? inner-ev) (contains? v2-generic-agent-event-types (:type inner-ev)))
              (cond-> (assoc inner-ev :envelope-version 2)
                (string? sender) (assoc :sender sender)
                (and (nil? (:subnet-id inner-ev)) (some? (:subnet env))) (assoc :subnet-id (:subnet env)))))
          (let [base (internal-call->v1-req (assoc body :t :rpc/call))]
            (cond-> (assoc base :envelope-version 2)
              (string? sender) (assoc :sender sender)
              (and (nil? (:ts-ms base)) (some? (:ts-ms env))) (assoc :ts-ms (:ts-ms env))
              (some? (:epoch env)) (assoc :epoch (:epoch env))
              (some? (:subnet env)) (assoc :subnet-id (:subnet env)))))

        :rpc/reply
        (let [base (internal-reply->v1-res (assoc body :t :rpc/reply))]
          (cond-> (assoc base :envelope-version 2)
            (string? sender) (assoc :sender sender)))

        :gossip/msg
        (if (= :receive-gossip (:kind body))
          (cond-> {:type :receive-gossip
                   :subnet-id (:subnet body)
                   :message (:body body)
                   :envelope-version 2}
            (string? sender) (assoc :sender sender :from sender)
            (some? (or (:epoch body) (:epoch env))) (assoc :epoch (or (:epoch body) (:epoch env))))
          (cond-> {:type :broadcast
                   :subnet-id (:subnet body)
                   :msg-id (:msg-id body)
                   :seq (:seq body)
                   :body (:body body)
                   :envelope-version 2}
            (string? sender) (assoc :sender sender :from sender)
            (some? (:key-epoch body)) (assoc :key-epoch (:key-epoch body))
            (some? (:suite-id body)) (assoc :suite-id (:suite-id body))
            (some? (:burn-amount body)) (assoc :burn-amount (:burn-amount body))
            (some? (or (:epoch body) (:epoch env))) (assoc :epoch (or (:epoch body) (:epoch env)))))

        :record/put
        (cond-> {:type :record-put
                 :pointer/subnet (:subnet body)
                 :pointer/path (:path body)
                 :pointer/seq (:seq body)
                 :pointer/target (:target-cid body)
                 :envelope-version 2}
          (string? sender) (assoc :sender sender)
          (some? (:mode body)) (assoc :pointer/mode (:mode body))
          (some? (:leader-term body)) (assoc :pointer/leader-term (:leader-term body)))

        :session/msg
        (let [k (:kind body)
              safe-kind (if (contains? valid-session-msg-kinds k) k :session-msg)]
          (cond-> {:type safe-kind
                   :session-id (:session-id body)
                   :counter (:counter body)
                   :ciphertext (:ciphertext body)
                   :envelope-version 2}
            (string? sender) (assoc :sender sender)
            (some? (:kem-ct body)) (assoc :kem-ct (:kem-ct body))
            (some? (:suite-id body)) (assoc :suite-id (:suite-id body))))

        :tx/intent
        (cond-> {:type :tx-intent
                 :tx-id (:tx-id body)
                 :sender (or (:sender body) sender)
                 :ops (:ops body)
                 :nonce (:nonce body)
                 :envelope-version 2}
          (some? (:fee-ech body)) (assoc :fee-ech (:fee-ech body)))

        :chain/consensus
        (cond-> {:type (:kind body)
                 :epoch (:epoch body)
                 :view (:view body)
                 :block-cid (:block-cid body)
                 :envelope-version 2}
          (some? (:qc body)) (assoc :qc (:qc body))
          (some? (:voter body)) (assoc :voter (:voter body))
          (dtls-attestation? (:dtls-attestation env)) (assoc :dtls-attestation (:dtls-attestation env)))

        :cas/chunk
        (cond-> {:type :artifact-blob-chunk-res
                 :cid (:cid body)
                 :offset (:offset body)
                 :bytes (:bytes body)
                 :envelope-version 2}
          (some? (:total-bytes body)) (assoc :total-bytes (:total-bytes body))
          (some? (:eof? body)) (assoc :eof? (:eof? body)))

        nil))))

(defn- build-effective-alias-registry
  [peer-id alias-registry alias-fn]
  (if-not (fn? alias-fn)
    alias-registry
    (let [norm (when (and (string? peer-id) (not (str/blank? peer-id)))
                 (str/lower-case (str/trim peer-id)))
          aliases (when norm
                    (->> (alias-fn norm)
                         (keep #(when (and (string? %) (not (str/blank? %)))
                                  (str/lower-case (str/trim %))))
                         set))
          canon (when (seq aliases) (first (sort aliases)))]
      (if (and canon (seq aliases))
        (update (or alias-registry {}) :aliases
                (fn [m] (into (or m {}) (map (fn [a] [a canon]) aliases))))
        alias-registry))))

(declare transition-peer-wire-cap)

(defn check-predecoded-map-bounds
  "Pure iterative structural and payload-size guard for pre-decoded map callers of
   `decode-inbound-wire-v1-or-v2` (`Axiom 2880 L2` / `Prism 155 L2`).
   Enforces `max-depth`, `max-nodes`, `max-collection-len`, and `max-payload-bytes`
   without JVM/JS call-stack recursion and without mixed-key sorted-map probes."
  [root {:keys [max-depth max-nodes max-collection-len max-payload-bytes]}]
  (let [d-lim (long max-depth)
        n-lim (long max-nodes)
        c-lim (long max-collection-len)
        b-lim (long max-payload-bytes)]
    (loop [stack [[root 0]]
           nodes 0
           payload-bytes 0]
      (if (empty? stack)
        {:ok? true :stats {:nodes nodes :payload-bytes payload-bytes}}
        (let [[x depth] (peek stack)
              rest-stack (pop stack)
              next-nodes (inc nodes)]
          (cond
            (> depth d-lim)
            {:ok? false
             :error :wire-bounds-exceeded
             :effects [(diag-fx :wire-bounds-exceeded {:reason :predecoded-depth-exceeded
                                                       :depth depth
                                                       :limit d-lim})]}

            (> next-nodes n-lim)
            {:ok? false
             :error :wire-bounds-exceeded
             :effects [(diag-fx :wire-bounds-exceeded {:reason :predecoded-nodes-exceeded
                                                       :nodes next-nodes
                                                       :limit n-lim})]}

            (map? x)
            (let [n (count x)]
              (if (> n c-lim)
                {:ok? false
                 :error :wire-bounds-exceeded
                 :effects [(diag-fx :wire-bounds-exceeded {:reason :predecoded-collection-len-exceeded
                                                           :len n
                                                           :limit c-lim})]}
                (let [next-depth (inc depth)
                      pushed (reduce (fn [st entry]
                                       (-> st
                                           (conj [(key entry) next-depth])
                                           (conj [(val entry) next-depth])))
                                     rest-stack
                                     (seq x))]
                  (recur pushed next-nodes payload-bytes))))

            (or (vector? x) (set? x) (list? x) (seq? x))
            (let [n (count x)]
              (if (> n c-lim)
                {:ok? false
                 :error :wire-bounds-exceeded
                 :effects [(diag-fx :wire-bounds-exceeded {:reason :predecoded-collection-len-exceeded
                                                           :len n
                                                           :limit c-lim})]}
                (let [next-depth (inc depth)
                      pushed (reduce (fn [st el] (conj st [el next-depth]))
                                     rest-stack
                                     (seq x))]
                  (recur pushed next-nodes payload-bytes))))

            (fressian/bytes? x)
            (let [nb (+ payload-bytes (fressian/count-bytes x))]
              (if (> nb b-lim)
                {:ok? false
                 :error :wire-bounds-exceeded
                 :effects [(diag-fx :wire-bounds-exceeded {:reason :predecoded-payload-bytes-exceeded
                                                           :bytes nb
                                                           :limit b-lim})]}
                (recur rest-stack next-nodes nb)))

            (string? x)
            (let [nb (+ payload-bytes (count x))]
              (if (> nb b-lim)
                {:ok? false
                 :error :wire-bounds-exceeded
                 :effects [(diag-fx :wire-bounds-exceeded {:reason :predecoded-payload-bytes-exceeded
                                                           :bytes nb
                                                           :limit b-lim})]}
                (recur rest-stack next-nodes nb)))

            :else
            (recur rest-stack next-nodes payload-bytes)))))))

(defn cas-chunk-wire-budget-envelope?
  "Wave 41 M1: Returns true when a `:v 2` envelope map is eligible for the `:cas-chunk`
   (`262,144 B`) wire budget: `:t :cas/chunk`, `:t :rpc/call` carrying `:blob-put-chunk` /
   `:blob-put`, or `:t :rpc/reply` carrying `:blob-get-chunk` / `:blob-get`. All other
   `:v 2` envelopes remain strictly capped at `:standard` (`65,536 B`)."
  [env]
  (when (map? env)
    (let [t (get env :t)
          op (when (map? (get env :body)) (get-in env [:body :op]))]
      (or (= :cas/chunk t)
          (and (= :rpc/call t) (contains? #{:blob-put-chunk :blob-put} op))
          (and (= :rpc/reply t) (contains? #{:blob-get-chunk :blob-get} op))))))

(def v1-gossip-broadcast-types
  "Canonical `:v 1` envelope/event `:type` values eligible for `D5` mixed-subnet `:v 1` gossip."
  #{:receive-gossip :broadcast :p2p-broadcast :p2p-encrypted-broadcast})

(def ^:private v1-inner-broadcast-types
  "Canonical inner broadcast types allowed inside a `:receive-gossip` `:payload` (Vector 1942 M1)."
  #{:broadcast :p2p-broadcast :p2p-encrypted-broadcast})

(def ^:private v1-type-tag-keys
  [:bitecho/type :type "bitecho/type" "type"])

(def ^:private v1-non-gossip-discriminator-keys
  [:transfer "transfer" :validator-pubkey "validator-pubkey" "validator_pubkey"
   :rpc-req "rpc_req" :cmd "cmd" :op "op"])

(defn- coerce-v1-type-tag
  [v]
  (cond
    (keyword? v) v
    (and (string? v) (not (str/blank? v))) (keyword (str/trim v))
    :else :invalid/non-tag))

(defn- has-non-gossip-disc?
  [mp]
  (boolean (and (map? mp) (some #(contains? mp %) v1-non-gossip-discriminator-keys))))

(defn- collect-map-type-tags
  [mp]
  (when (map? mp)
    (keep #(when (contains? mp %) (coerce-v1-type-tag (get mp %))) v1-type-tag-keys)))

(defn- find-v1-raw-payload
  [m ev msg]
  (some (fn [mp]
          (when (map? mp)
            (cond
              (contains? mp :payload) [:present (:payload mp)]
              (contains? mp "payload") [:present (get mp "payload")]
              :else nil)))
        [msg ev m]))

(defn- decode-v1-inner-payload
  [raw-p]
  (cond
    (map? raw-p) raw-p
    (fressian/bytes? raw-p)
    (let [r (try (fressian/decode-wire-bounded raw-p fressian/default-v1-compat-decode-opts)
                 (catch #?(:clj Exception :cljs :default) _ nil))]
      (when (and (map? r) (true? (:ok? r)) (map? (:value r)))
        (:value r)))
    :else nil))

(defn- resolve-v1-envelope-layers
  [m]
  (let [ev (when (map? (:event m)) (:event m))
        msg (or (when (map? (:message m)) (:message m))
                (when (and ev (map? (:message ev))) (:message ev)))
        payload-entry (find-v1-raw-payload m ev msg)]
    {:ev ev
     :msg msg
     :has-payload? (some? payload-entry)
     :inner (when payload-entry (decode-v1-inner-payload (second payload-entry)))}))

(defn v1-mixed-subnet-gossip-frame?
  "Returns true strictly when decoded `:v 1` envelope `m` is an unambiguous gossip/broadcast
   frame across ALL type-tag slots (`:bitecho/type`, `:type`, `\"bitecho/type\"`, `\"type\"`)
   on top-level, nested `:event`, nested `:message`, AND thawed `:payload` inner map
   (Lumen 728 M1 + Vector 1942 M1).
   Fails closed (`false`) on any shadowed/conflicting tag, non-keyword/non-string tag,
   non-gossip discriminator, corrupt `:payload`, or non-broadcast inner `:payload`
   (such as `:sealed-message`, `:channel-offer`, `:transfer`, or `:storage-replicate`)."
  [m]
  (boolean
   (when (map? m)
     (let [{:keys [ev msg has-payload? inner]} (resolve-v1-envelope-layers m)]
       (when-not (or (has-non-gossip-disc? m) (has-non-gossip-disc? ev) (has-non-gossip-disc? msg))
         (let [outer-tags (concat (collect-map-type-tags m)
                                  (collect-map-type-tags ev)
                                  (collect-map-type-tags msg))]
           (when (and (seq outer-tags) (every? v1-gossip-broadcast-types outer-tags))
             (if-not has-payload?
               true
               (and (map? inner)
                    (not (has-non-gossip-disc? inner))
                    (let [inner-tags (collect-map-type-tags inner)]
                      (and (seq inner-tags)
                           (every? v1-inner-broadcast-types inner-tags))))))))))))

(defn extract-v1-mixed-gossip-subnet-id
  "Extracts canonical target `:subnet-id` for a `:v 1` mixed-subnet gossip frame, preferring
   thawed inner `:payload` `:subnet-id`/`\"subnet-id\"`/`\"subnet_id\"` before outer `:message`,
   `:event`, or top-level keys (Vector 1942 M1 corollary + Lumen 729 L2)."
  [m]
  (when (map? m)
    (let [{:keys [ev msg inner]} (resolve-v1-envelope-layers m)
          pick-sub (fn [mp]
                     (when (map? mp)
                       (some (fn [k]
                               (let [v (get mp k)]
                                 (when (and (string? v) (not (str/blank? v))) v)))
                             [:subnet-id "subnet-id" "subnet_id"])))]
      (some pick-sub [inner msg ev m]))))

(defn- mixed-subnet-gossip-allowed?
  [v1-mixed-subnet-gossip? subnet-min-version]
  (and (true? v1-mixed-subnet-gossip?)
       (not (and (schema/nat-int-val? subnet-min-version)
                 (>= (long subnet-min-version) 2)))))

(defn decode-inbound-wire-v1-or-v2
  "Pure single-entry dual-read inbound adapter (`BIP-059 S5-1b r2` + hygiene `L2`):
   - Accepts raw Fressian bytes (PREFERRED for all wire ingress callers) OR a pre-decoded map.
   - Raw bytes are first pre-scanned/decoded with the v1-compat budget (`1 MiB` raw/decompressed,
     `max-depth 64`, `max-nodes 131072`, `max-collection-len 65536`, scalar-only backrefs,
     v1-compat `:forbidden-tags`) so 192 KiB v1 CAS chunks and 200+ KiB Streamlet checkpoints
     continue decoding cleanly (`Vector H1`).
   - Whenever the decoded frame is `:v 2`, raw bytes are strictly re-verified via
     `decode-envelope-v2-wire` (`64 KiB` `:standard` / `256 KiB` `:cas/chunk`, `0` backrefs,
     `max-depth 32`, `max-nodes 4096`, `max-collection-len 1024`, strict v2 `:forbidden-tags`).
   - Pre-decoded map callers (`L2`) MUST only be used by internal/already-parsed tests or
     trusted in-memory adapters; this arm still enforces iterative structural & payload-size
     bounds (`check-predecoded-map-bounds`: v2 `depth <= 32`, `nodes <= 4096`,
     `collection-len <= 1024`, `payload-bytes <= 64 KiB` / `256 KiB` for `:cas/chunk`;
     v1 `depth <= 64`, `nodes <= 131072`, `collection-len <= 65536`, `payload-bytes <= 1 MiB`)
     before schema validation.
   - Rejects polyglot frames (`:v 2` + v1 wrapper keys) fail-closed on BOTH v1 and v2 paths.
   - Rejects wire-forged `:dtls-attestation` on v2 and strips it recursively from untrusted v1 maps.
   - Enforces mandatory `:net-uri` binding (defaulting to `default-net-uri`, never skipping `:net`)
     and `validate-rpc-call-channel` when `:channel` is supplied (`Vector M1`).
   - On v1 path, enforces `:pin-enforce?` downgrade check ONLY for authenticated senders
     (`:v1-authenticated-sender` or `:v1-sender-authenticated? true`) so forged unauthenticated
     wire frames cannot spam `:env2-downgrade-rejected` against a pinned victim (`Lumen L4`)."
  ([raw-or-map] (decode-inbound-wire-v1-or-v2 raw-or-map {}))
  ([raw-or-map {:keys [envelope-v2-read? net-uri allow-v0? dsa-provider
                       pin-state pin-enforce? alias-registry alias-fn epoch
                       generation dtls-attestation enforce-dtls-attestation?
                       allow-record-put? channel subnet-min-version
                       v1-authenticated-sender v1-sender-authenticated?
                       v1-mixed-subnet-gossip?]
                :or {envelope-v2-read? true
                     allow-v0? false}}]
   (let [eff-net (or net-uri default-net-uri)
         decoded-res
         (if (fressian/bytes? raw-or-map)
           (let [v1-opts (assoc fressian/default-v1-compat-decode-opts
                                :max-raw-bytes fressian/max-wire-decompressed-bytes
                                :max-decompressed-bytes fressian/max-wire-decompressed-bytes)
                 base-res (fressian/decode-wire-bounded raw-or-map v1-opts)]
             (if-not (:ok? base-res)
               base-res
               (let [val (:value base-res)]
                 (cond
                   (not (map? val))
                   {:ok? false :error :wire-malformed :effects [(diag-fx :wire-malformed {:detail :not-map})]}

                   (polyglot-map? val)
                   {:ok? false :error :env2-polyglot-rejected :effects [(diag-fx :env2-polyglot-rejected {})]}

                   (= 2 (get val :v))
                   (let [v2-cls (if (cas-chunk-wire-budget-envelope? val) :cas-chunk :standard)
                         strict-res (decode-envelope-v2-wire raw-or-map {:class v2-cls})]
                     (if (:ok? strict-res)
                       {:ok? true :wire-version :v2 :envelope (:envelope strict-res) :stats (:stats strict-res)}
                       strict-res))

                   :else
                   {:ok? true :wire-version :v1 :envelope val :stats (:stats base-res)}))))
           (cond
             (not (map? raw-or-map))
             {:ok? false :error :wire-malformed :effects [(diag-fx :wire-malformed {:detail :not-map})]}

             (polyglot-map? raw-or-map)
             {:ok? false :error :env2-polyglot-rejected :effects [(diag-fx :env2-polyglot-rejected {})]}

             (= 2 (get raw-or-map :v))
             (let [v2-budget (if (cas-chunk-wire-budget-envelope? raw-or-map)
                               (:cas-chunk fressian/wire-class-max-bytes)
                               (:standard fressian/wire-class-max-bytes))
                   b-res (check-predecoded-map-bounds
                          raw-or-map
                          {:max-depth (:max-depth fressian/default-bounded-decode-opts)
                           :max-nodes (:max-nodes fressian/default-bounded-decode-opts)
                           :max-collection-len (:max-collection-len fressian/default-bounded-decode-opts)
                           :max-payload-bytes v2-budget})]
               (if-not (:ok? b-res)
                 b-res
                 (let [v-res (validate-envelope-v2 raw-or-map {:from-wire? true})]
                   (if (:ok? v-res)
                     {:ok? true :wire-version :v2 :envelope (:envelope v-res) :stats (:stats b-res)}
                     v-res))))

             :else
             (let [b-res (check-predecoded-map-bounds
                          raw-or-map
                          {:max-depth (:max-depth fressian/default-v1-compat-decode-opts)
                           :max-nodes (:max-nodes fressian/default-v1-compat-decode-opts)
                           :max-collection-len (:max-collection-len fressian/default-v1-compat-decode-opts)
                           :max-payload-bytes fressian/max-wire-decompressed-bytes})]
               (if-not (:ok? b-res)
                 b-res
                 {:ok? true :wire-version :v1 :envelope raw-or-map :stats (:stats b-res)}))))]
     (if-not (:ok? decoded-res)
       decoded-res
       (if (= :v2 (:wire-version decoded-res))
         (if-not (true? envelope-v2-read?)
           {:ok? false
            :error :env2-read-disabled
            :effects [(diag-fx :env2-read-disabled {:type (get-in decoded-res [:envelope :t])})]}
           (let [env (:envelope decoded-res)
                 consensus? (= :chain/consensus (:t env))
                 record-put? (= :record/put (:t env))
                 enforced-att? (and consensus?
                                    (true? enforce-dtls-attestation?)
                                    (dtls-attestation? dtls-attestation)
                                    (integer? (:term dtls-attestation)))
                 chan-res (cond
                            (and record-put? (not (true? allow-record-put?)))
                            {:ok? false
                             :error :env2-record-put-unsupported
                             :effects [(diag-fx :env2-record-put-unsupported {:id (:id env) :from (:from env)})]}

                            (and (= :rpc/call (:t env)) (some? channel))
                            (validate-rpc-call-channel (get-in env [:body :op]) channel)

                            :else {:ok? true})]
             (if-not (:ok? chan-res)
               chan-res
               (let [ver-res (cond
                               enforced-att?
                               (validate-envelope-v2 (attach-dtls-attestation env dtls-attestation)
                                                     {:from-wire? false
                                                      :require-dtls-attestation? true})

                               (and consensus? (not (map? (:proof env))))
                               {:ok? false
                                :error :env2-consensus-unverified
                                :effects [(diag-fx :env2-consensus-unverified {:id (:id env) :from (:from env)})]}

                               :else
                               (verify-envelope-v2 env {:expected-net eff-net
                                                        :allow-v0? allow-v0?
                                                        :dsa-provider dsa-provider}))]
                 (if-not (:ok? ver-res)
                   ver-res
                   (if (and (not enforced-att?)
                            (not (true? allow-v0?))
                            (not (principal/pqc-signer-alg? (:signer-alg ver-res))))
                     {:ok? false
                      :error :env2-pqc-signer-required
                      :effects [(diag-fx :env2-pqc-signer-required
                                         {:from (:from (:envelope ver-res))
                                          :signer-alg (:signer-alg ver-res)})]}
                     (let [verified-env (:envelope ver-res)
                           verified-sender (or (:principal-id ver-res) (:from verified-env))
                           eff-reg (build-effective-alias-registry verified-sender alias-registry alias-fn)
                           [next-pin pin-fx]
                           (if (map? pin-state)
                             (let [st0 (cond-> pin-state
                                         (some? pin-enforce?) (assoc :pin-enforce? (boolean pin-enforce?)))]
                               (transition-peer-wire-cap st0 {:type :inbound-frame
                                                              :peer-id verified-sender
                                                              :wire-version :v2
                                                              :authenticated? true
                                                              :generation generation
                                                              :epoch (or epoch (:epoch verified-env))
                                                              :cap (:cap verified-env)
                                                              :alias-registry eff-reg}))
                             [nil []])]
                       (cond-> {:ok? true
                                :wire-version 2
                                :type (:t verified-env)
                                :envelope verified-env
                                :verified-sender verified-sender
                                :v1-message (envelope-v2->v1-event verified-env)
                                :effects (vec pin-fx)}
                         (map? next-pin) (assoc :pin-state next-pin)))))))))
         ;; v1 frame path: strip forged :dtls-attestation; enforce downgrade ONLY for authenticated sender (L4)
         (let [clean-v1 (strip-forged-dtls-attestation (:envelope decoded-res))
               auth-v1-sender (or v1-authenticated-sender
                                  (when (true? v1-sender-authenticated?)
                                    (or (:agent-pubkey clean-v1) (:sender clean-v1) (:from clean-v1))))]
           (if (and (map? pin-state) (string? auth-v1-sender) (not (str/blank? auth-v1-sender)))
             (let [eff-reg (build-effective-alias-registry auth-v1-sender alias-registry alias-fn)
                   st0 (cond-> pin-state
                         (some? pin-enforce?) (assoc :pin-enforce? (boolean pin-enforce?)))
                   mixed-gossip? (if (some? v1-mixed-subnet-gossip?)
                                   (true? v1-mixed-subnet-gossip?)
                                   (v1-mixed-subnet-gossip-frame? clean-v1))
                   [next-pin pin-fx] (transition-peer-wire-cap st0 {:type :inbound-frame
                                                                    :peer-id auth-v1-sender
                                                                    :wire-version :v1
                                                                    :authenticated? true
                                                                    :generation generation
                                                                    :epoch epoch
                                                                    :alias-registry eff-reg
                                                                    :v1-mixed-subnet-gossip? mixed-gossip?
                                                                    :subnet-min-version subnet-min-version})
                   downgrade? (some #(= :env2-downgrade-rejected (:code %)) pin-fx)]
               (if downgrade?
                 {:ok? false
                  :error :env2-downgrade-rejected
                  :pin-state next-pin
                  :effects (vec pin-fx)}
                 {:ok? true
                  :wire-version 1
                  :v1-message clean-v1
                  :pin-state next-pin
                  :effects (vec pin-fx)}))
             {:ok? true
              :wire-version 1
              :v1-message clean-v1
              :effects []})))))))

(defn envelope-v2-status-summary
  "Pure additive `/statusz` observability block for BIP-059-S5 (`env2_read`, `env2_emit`,
   `env2_pin_enforce`, `env2_pin_persist`, `env2_tx`, `env2_rx`). Validates numeric fields
   before `(long ...)` so malformed config never throws (`Axiom L2`)."
  [cfg]
  (let [m (if (map? cfg) cfg {})
        read? (if (contains? m :envelope-v2-read?) (boolean (:envelope-v2-read? m)) true)
        emit? (boolean (:envelope-v2-emit? m))
        pin-enf? (boolean (:envelope-v2-pin-enforce? m))
        pin-per? (boolean (:envelope-v2-pin-persist? m))
        unpin-ep (:envelope-v2-unpin-epoch m)
        tx (if (schema/nat-int-val? (:env2-tx m)) (long (:env2-tx m)) 0)
        rx (if (schema/nat-int-val? (:env2-rx m)) (long (:env2-rx m)) 0)]
    (cond-> {:env2_read read?
             :env2_emit emit?
             :env2_pin_enforce pin-enf?
             :env2_pin_persist pin-per?
             :env2_tx tx
             :env2_rx rx}
      (schema/nat-int-val? unpin-ep) (assoc :env2_unpin_epoch (long unpin-ep)))))

;; =============================================================================
;; 5. Pure Single-Authority Two-Tier `peer-wire-caps` Reducer (Zero New Atoms)
;; =============================================================================

(def default-max-tier-a-pins
  "Maximum non-evictable Tier A peers (`:validators`, `:mesh-nodes`, `:peers`, `:home-sets`)."
  256)

(def default-max-tier-b-pins
  "Maximum bounded FIFO ephemeral Tier B peers."
  4096)

(defn- normalize-peer-key
  [peer-id]
  (when (and (string? peer-id) (not (str/blank? peer-id)))
    (str/lower-case (str/trim peer-id))))

(defn resolve-canonical-peer-root
  "Resolves canonical equivalence-class root across raw/SPKI/ech1/echp1/rotated aliases."
  [peer-id alias-registry]
  (when-let [norm (normalize-peer-key peer-id)]
    (or (when (map? (:aliases alias-registry))
          (normalize-peer-key (get (:aliases alias-registry) norm)))
        (when (map? alias-registry)
          (let [r (principal/resolve-authoritative-id alias-registry norm)]
            (when (and (string? r) (not (str/blank? r))) (str/lower-case r))))
        norm)))

(defn init-peer-wire-caps
  "Initializes pure single-authority `peer-wire-caps` state (0 atoms)."
  ([] (init-peer-wire-caps {}))
  ([{:keys [read-v2? emit-v2? pin-enforce? pin-persist? max-tier-a max-tier-b]
     :or {read-v2? true
          emit-v2? false
          pin-enforce? false
          pin-persist? false
          max-tier-a default-max-tier-a-pins
          max-tier-b default-max-tier-b-pins}}]
   {:read-v2? (boolean read-v2?)
    :emit-v2? (boolean emit-v2?)
    :pin-enforce? (boolean pin-enforce?)
    :pin-persist? (boolean pin-persist?)
    :max-tier-a (long max-tier-a)
    :max-tier-b (long max-tier-b)
    :tier-a-set #{}
    :tier-a-pins {}
    :tier-b-pins {}
    :tier-b-order []
    :peer-caps {}
    :peer-generations {}
    :sunset-release-cycles envelope-v1-sunset-release-cycles}))

(defn set-tier-a-peers
  "Configures non-evictable Tier A peer roots. Fails closed emitting
   `:env2-tier-a-capacity-exceeded` when `(count peers) > max-tier-a` — NEVER silently
   demoting Tier A peers to evictable Tier B (`Axiom L1`)."
  [state peer-ids]
  (let [norm-set (into #{} (keep normalize-peer-key) (or peer-ids #{}))
        cap (long (:max-tier-a state default-max-tier-a-pins))]
    (if (> (count norm-set) cap)
      [state [(diag-fx :env2-tier-a-capacity-exceeded {:count (count norm-set) :max-tier-a cap})]]
      [(assoc state :tier-a-set norm-set) []])))

(defn peer-pin-version
  "Looks up the pinned wire version (`:v2` or `nil`) for `peer-id` across its full
   canonical alias equivalence class."
  ([state peer-id] (peer-pin-version state peer-id nil))
  ([state peer-id alias-registry]
   (let [root (resolve-canonical-peer-root peer-id alias-registry)
         norm (normalize-peer-key peer-id)
         candidates (cond-> #{}
                      root (conj root)
                      norm (conj norm))]
     (some (fn [k]
             (or (get-in state [:tier-a-pins k :version])
                 (get-in state [:tier-b-pins k :version])))
           candidates))))

(defn- put-peer-pin
  [state root entry]
  (if (contains? (:tier-a-set state) root)
    [(assoc-in state [:tier-a-pins root] entry) []]
    (let [existing? (contains? (:tier-b-pins state) root)
          max-b (long (:max-tier-b state default-max-tier-b-pins))
          order (:tier-b-order state)
          pins (:tier-b-pins state)]
      (cond
        existing?
        [(assoc-in state [:tier-b-pins root] entry) []]

        (< (count pins) max-b)
        [(-> state
             (assoc-in [:tier-b-pins root] entry)
             (assoc :tier-b-order (conj order root)))
         []]

        (pos? (count order))
        (let [evicted (first order)
              new-order (conj (subvec order 1) root)
              new-pins (-> pins (dissoc evicted) (assoc root entry))]
          [(-> state
               (assoc :tier-b-pins new-pins)
               (assoc :tier-b-order new-order))
           [(diag-fx :env2-pin-evicted :warning {:evicted evicted :inserted root :max-tier-b max-b})]])

        :else
        [state [(diag-fx :env2-pin-evicted :warning {:inserted root :max-tier-b max-b})]]))))

(defn transition-peer-wire-cap
  "Pure `(transition state event) -> [new-state effects]` reducer enforcing:
   - Rule 4 stale-generation rejection (`gen < current` -> `:ignored-stale`, NEVER pins).
   - Authenticate-Before-Pin (unverified `:v2` -> `:env2-unauthenticated-v2-ignored`, NEVER pins).
   - Canonical Alias-Closure downgrade rejection (`:env2-downgrade-rejected`).
   - Two-tier non-evictable Tier A + bounded Tier B (`:env2-pin-evicted`).
   - Counted legacy AEAD / DAC / v1 telemetry."
  [state {:keys [type peer-id wire-version authenticated? generation epoch cap alias-registry legacy-kind
                 v1-mixed-subnet-gossip? subnet-min-version]}]
  (let [root (resolve-canonical-peer-root peer-id alias-registry)]
    (case type
      :peer-generation-advanced
      (let [cur-gen (long (get-in state [:peer-generations root] 0))
            next-gen (long (or generation 0))]
        (if (> next-gen cur-gen)
          [(assoc-in state [:peer-generations root] next-gen) []]
          [state [(diag-fx :ignored-stale :warning {:peer root :generation next-gen :current cur-gen})]]))

      :legacy-read
      (let [code (case legacy-kind
                   :aead :env2-legacy-aead-read
                   :dac :env2-legacy-dac-read
                   :env2-legacy-v1-rx)]
        [state [(diag-fx code :info {:peer root :legacy-kind legacy-kind})]])

      :inbound-frame
      (let [cur-gen (long (get-in state [:peer-generations root] 0))
            ev-gen (when (schema/nat-int-val? generation) (long generation))]
        (cond
          (nil? root)
          [state [(diag-fx :env2-missing-sender {})]]

          ;; Rule 4: stale-generation callback MUST NOT promote pins!
          (and (some? ev-gen) (< ev-gen cur-gen))
          [state [(diag-fx :ignored-stale :warning {:peer root :generation ev-gen :current cur-gen})]]

          (= :v2 wire-version)
          (if-not (true? authenticated?)
            [state [(diag-fx :env2-unauthenticated-v2-ignored {:peer root :epoch epoch})]]
            (let [st1 (if (and (some? ev-gen) (> ev-gen cur-gen))
                        (assoc-in state [:peer-generations root] ev-gen)
                        state)
                  st2 (if (map? cap)
                        (assoc-in st1 [:peer-caps root] cap)
                        st1)]
              (put-peer-pin st2 root {:version :v2 :pinned-epoch (long (or epoch 0))})))

          (= :v1 wire-version)
          (let [pinned (peer-pin-version state peer-id alias-registry)]
            (if (and (= :v2 pinned) (true? (:pin-enforce? state)))
              (if (mixed-subnet-gossip-allowed? v1-mixed-subnet-gossip? subnet-min-version)
                [state [(diag-fx :env2-mixed-subnet-v1-gossip-allowed :info {:peer peer-id :root root :epoch epoch})]]
                [state [(diag-fx :env2-downgrade-rejected {:peer peer-id :root root :epoch epoch})]])
              [state [(diag-fx :env2-legacy-v1-rx :info {:peer root :epoch epoch})]]))

          :else
          [state [(diag-fx :env2-unsupported-version {:wire-version wire-version :peer root})]]))

      [state [(diag-fx :env2-unknown-transition {:type type})]])))

;; ---------------------------------------------------------------------------
;; Wave 36: Pin-Persist SHADOW Core (Pure Sans-IO, 0 atoms, NEVER rejects)
;; ---------------------------------------------------------------------------

(def default-pin-ttl-epochs
  "Default sliding TTL for shadow v2 peer pins (~28h at 10s/epoch)."
  10080)

(defn hash-peer-prefix
  "Returns a 16-char lowercase SHA-256 hex prefix of `peer-id` for zero-PII shadow diagnostics."
  [peer-id]
  (when (and (string? peer-id) (not (str/blank? peer-id)))
    (let [norm (str/lower-case (str/trim peer-id))
          bs #?(:clj (.getBytes norm "UTF-8")
                :cljs (.encode (js/TextEncoder.) norm))
          hex (basalt/bytes->hex (crypto/sha256 bs))]
      (subs hex 0 (min 16 (count hex))))))

(defn- pin-entry-stale?
  [entry current-epoch ttl-epochs unpin-epoch]
  (let [ep (long (or (:last-v2-epoch entry) (:pinned-epoch entry) 0))
        cur (when (and (integer? current-epoch) (pos? (long current-epoch))) (long current-epoch))
        ttl (long (or ttl-epochs default-pin-ttl-epochs))
        unp (when (and (integer? unpin-epoch) (>= (long unpin-epoch) 0)) (long unpin-epoch))]
    (boolean
     (or (and (some? unp) (<= ep unp))
         (and (some? cur) (pos? ttl) (pos? ep) (> (- cur ep) ttl))))))

(defn prune-expired-and-unpinned-pins
  "Purely prunes Tier A and Tier B peer pins that are `<= unpin-epoch` or older than
   `ttl-epochs` relative to `current-epoch`, preserving `:tier-b-order` invariant."
  [state {:keys [current-epoch ttl-epochs unpin-epoch]}]
  (if-not (map? state)
    (init-peer-wire-caps {})
    (let [keep-map (fn [m]
                     (into {}
                           (keep (fn [[k v]]
                                   (when (and (string? k) (map? v)
                                              (not (pin-entry-stale? v current-epoch ttl-epochs unpin-epoch)))
                                     [k v])))
                           (or m {})))
          new-a (keep-map (:tier-a-pins state))
          new-b (keep-map (:tier-b-pins state))
          new-order (into [] (filter #(contains? new-b %)) (or (:tier-b-order state) []))]
      (assoc state
             :tier-a-pins new-a
             :tier-b-pins new-b
             :tier-b-order new-order))))

(defn record-shadow-pin-observation
  "Wave 36 pure Sans-IO shadow pin reducer (`(f state obs) -> [new-state effects]`):
   - Default-OFF (`pin-persist?` false): 100% no-op (`[state []]`).
   - Keyed strictly by canonical `principal-id` + §2.4 `:rotation-registry` (NEVER IP/origin/relay URL).
   - Authenticate-Before-Pin: unauthenticated `:v2` emits `:env2-unauthenticated-v2-ignored`, NEVER pins.
   - Authenticated-Sender Guard: unauthenticated `:v1` is ignored (cannot spoof downgrade count).
   - Verified `:v2` -> records/slides pin entry (`:first-v2-epoch`, `:last-v2-epoch`, `:pinned-epoch`, `:v2-count`).
   - Authenticated `:v1` from a pinned `:v2` peer -> bumps `:would-reject-downgrade-count`, records
     16-char `:last-downgrade-peer-hash` (zero raw PII/IPs), emits counted `:env2-would-reject-downgrade`
     warning — NEVER rejects in shadow mode."
  [state {:keys [peer-id wire-version authenticated? epoch alias-registry
                 pin-persist? pin-ttl-epochs unpin-epoch transport-tag
                 v1-mixed-subnet-gossip? subnet-min-version]}]
  (if-not (true? pin-persist?)
    [state []]
    (let [base-st (if (and (map? state) (contains? state :tier-b-pins))
                    state
                    (merge (init-peer-wire-caps {:pin-persist? true})
                           (when (map? state) state)))
          ep (long (or epoch 0))
          st0 (prune-expired-and-unpinned-pins
               base-st {:current-epoch ep
                        :ttl-epochs (or pin-ttl-epochs default-pin-ttl-epochs)
                        :unpin-epoch unpin-epoch})
          root (resolve-canonical-peer-root peer-id alias-registry)]
      (cond
        (nil? root)
        [st0 []]

        (= :v2 wire-version)
        (if-not (true? authenticated?)
          [st0 [(diag-fx :env2-unauthenticated-v2-ignored
                         {:peer-hash (hash-peer-prefix root) :epoch ep})]]
          (let [prev (or (get-in st0 [:tier-a-pins root])
                         (get-in st0 [:tier-b-pins root]))
                entry {:version :v2
                       :first-v2-epoch (long (or (:first-v2-epoch prev) ep))
                       :last-v2-epoch ep
                       :pinned-epoch ep
                       :v2-count (inc (long (or (:v2-count prev) 0)))}]
            (put-peer-pin st0 root entry)))

        (= :v1 wire-version)
        (if-not (true? authenticated?)
          [st0 []]
          (let [pinned (peer-pin-version st0 peer-id alias-registry)]
            (if (= :v2 pinned)
              (let [ph (hash-peer-prefix root)]
                (if (mixed-subnet-gossip-allowed? v1-mixed-subnet-gossip? subnet-min-version)
                  [(update-in st0 [:shadow-pin-stats :mixed-subnet-v1-gossip-allowed-count] (fnil inc 0))
                   [(diag-fx :env2-mixed-subnet-v1-gossip-allowed :info
                             {:peer-hash ph
                              :epoch ep
                              :transport (or transport-tag :unknown)})]]
                  (let [st1 (-> st0
                                (update-in [:shadow-pin-stats :would-reject-downgrade-count] (fnil inc 0))
                                (assoc-in [:shadow-pin-stats :last-downgrade-peer-hash] ph))]
                    [st1 [(diag-fx :env2-would-reject-downgrade :warning
                                   {:peer-hash ph
                                    :epoch ep
                                    :transport (or transport-tag :unknown)})]])))
              [(update-in st0 [:shadow-pin-stats :unpinned-v1-rx-count] (fnil inc 0)) []])))

        :else
        [st0 []]))))

(defn shadow-pin-status-summary
  "Pure projection of shadow pin counts & zero-PII downgrade hash for status rendering."
  [env2-state]
  (let [ta (count (or (:tier-a-pins env2-state) {}))
        tb (count (or (:tier-b-pins env2-state) {}))
        stats (or (:shadow-pin-stats env2-state) {})]
    {:persisted-count (+ ta tb)
     :would-reject-downgrade-count (long (or (:would-reject-downgrade-count stats) 0))
     :unpinned-v1-rx-count (long (or (:unpinned-v1-rx-count stats) 0))
     :mixed-subnet-v1-gossip-allowed-count (long (or (:mixed-subnet-v1-gossip-allowed-count stats) 0))
     :last-downgrade-peer-hash (:last-downgrade-peer-hash stats)}))

(defn select-outbound-wire-version
  "Selects `:v2` or `:v1` for outbound encoding:
   - Always `:v1` when `:emit-v2?` is false (`S5-1`).
   - For `:gossip/msg` on mixed subnets (`D5`), emits `:v1` unless ALL active
     `subnet-subscriber-ids` are pinned/advertising `:v2` (or `subnet-min-version >= 2`).
   - For unicast peers, emits `:v2` only when peer is pinned `:v2` or advertises `:max-v >= 2`."
  [state {:keys [family peer-id subnet-subscriber-ids subnet-min-version alias-registry unicast-gossip?]}]
  (let [peer-v2? (fn [pid]
                   (let [r (resolve-canonical-peer-root pid alias-registry)]
                     (or (= :v2 (peer-pin-version state pid alias-registry))
                         (>= (long (or (get-in state [:peer-caps r :max-v]) 0)) 2))))]
    (cond
      (not (true? (:emit-v2? state))) :v1

      (and (= :gossip/msg family) (not (true? unicast-gossip?)))
      (cond
        (and (schema/nat-int-val? subnet-min-version) (>= (long subnet-min-version) 2)) :v2
        (and (seq subnet-subscriber-ids) (every? peer-v2? subnet-subscriber-ids)) :v2
        :else :v1)

      (and peer-id (peer-v2? peer-id)) :v2
      :else :v1)))

(defn v1-event->envelope-v2
  "Pure converter from a supported outbound Phase-A v1 agent event map into an unsigned
   canonical S5-1a Envelope v2 (`:v 2`) Outer Header + Typed `:body` map.
   Returns `{:ok? true :family <kw> :envelope <map>}` or `{:ok? false :error <kw>}`."
  ([event] (v1-event->envelope-v2 event {}))
  ([event opts]
   (if-not (map? event)
     {:ok? false :error :env2-unsupported-v1-event}
     (let [opts (if (map? opts) opts {})
           ev-type (or (:type event) (:bitecho/type event))
           net-uri (or (:net-uri opts) (:network-uri opts) default-net-uri)
           peer-id (when (and (string? (:peer-id opts)) (not (str/blank? (:peer-id opts))))
                     (:peer-id opts))
           cap (when (map? (:cap opts)) (:cap opts))
           eff-cap (or cap {:min-v 1 :max-v 2})
           epoch (or (:epoch opts) (:epoch event))
           ts-ms (or (:ts-ms opts) (:ts-ms event))
           base-outer (fn [family id to subnet]
                        (cond-> {:v 2
                                 :t family
                                 :id id
                                 :net net-uri
                                 :to (or (:to opts) to)
                                 :cap eff-cap}
                          (and (string? subnet) (not (str/blank? subnet))) (assoc :subnet subnet)
                          (schema/nat-int-val? epoch) (assoc :epoch (long epoch))
                          (schema/nat-int-val? ts-ms) (assoc :ts-ms (long ts-ms))))]
       (cond
         (contains? #{:rpc-req :peer-rpc-req} ev-type)
         (let [req-id (or (:req-id event) (:id event))
               op (:op event)
               payload (if (map? (:payload event)) (:payload event) {})]
           (if (and (string? req-id) (not (str/blank? req-id)) (keyword? op))
             (let [body (cond-> {:id req-id
                                 :op op
                                 :payload payload}
                          (schema/nat-int-val? (:ts-ms event)) (assoc :ts-ms (long (:ts-ms event)))
                          (some? (:dedup-id event)) (assoc :idem-key (:dedup-id event))
                          (some? (:grant event)) (assoc :grant (:grant event))
                          (some? (:payment event)) (assoc :payment (:payment event))
                          (some? (:voucher event)) (assoc :voucher (:voucher event))
                          (map? (:meta event)) (assoc :meta (:meta event)))
                   outer (assoc (base-outer :rpc/call req-id
                                            {:kind :validator :id (or peer-id "any")}
                                            (:subnet-id event))
                                :body body)]
               {:ok? true :family :rpc/call :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (contains? #{:rpc-res :peer-rpc-res} ev-type)
         (let [req-id (or (:req-id event) (:in-reply-to event))
               op (:op event)]
           (if (and (string? req-id) (not (str/blank? req-id)) (keyword? op) (boolean? (:ok? event)))
             (let [body (cond-> {:in-reply-to req-id
                                 :op op
                                 :ok? (:ok? event)}
                          (contains? event :data) (assoc :data (:data event))
                          (contains? event :error) (assoc :error (:error event))
                          (contains? event :settlement-receipt) (assoc :settlement-receipt (:settlement-receipt event))
                          (contains? event :diagnose) (assoc :diagnose (:diagnose event)))
                   outer (assoc (base-outer :rpc/reply req-id
                                            {:kind :peer :id (or peer-id "reply")}
                                            (:subnet-id event))
                                :body body)]
               {:ok? true :family :rpc/reply :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (= :broadcast ev-type)
         (let [subnet (or (:subnet-id event) (:subnet event))
               body-val (:body event)
               msg-id (or (:msg-id event) (canonical-gossip-content-id body-val))
               bseq (:seq event)]
           (if (and (string? subnet) (not (str/blank? subnet))
                    (string? msg-id) (not (str/blank? msg-id))
                    (schema/nat-int-val? bseq)
                    (some? body-val))
             (let [body (cond-> {:subnet subnet
                                 :msg-id msg-id
                                 :seq (long bseq)
                                 :body body-val}
                          (some? (:key-epoch event)) (assoc :key-epoch (:key-epoch event))
                          (some? (:suite-id event)) (assoc :suite-id (:suite-id event))
                          (some? (:burn-amount event)) (assoc :burn-amount (:burn-amount event))
                          (schema/nat-int-val? (:epoch event)) (assoc :epoch (long (:epoch event))))
                   outer (assoc (base-outer :gossip/msg msg-id
                                            {:kind :subnet :id subnet}
                                            subnet)
                                :body body)]
               {:ok? true :family :gossip/msg :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (= :receive-gossip ev-type)
         (let [subnet (or (:subnet-id event) (:subnet event))
               msg (:message event)
               msg-id (when (map? msg) (canonical-gossip-content-id msg))
               bseq (long (or (:seq event) (:seq msg) 0))]
           (if (and (string? subnet) (not (str/blank? subnet))
                    (string? msg-id) (not (str/blank? msg-id))
                    (map? msg))
             (let [body (cond-> {:subnet subnet
                                 :msg-id msg-id
                                 :seq bseq
                                 :body msg
                                 :kind :receive-gossip}
                          (some? (:burn-amount msg)) (assoc :burn-amount (:burn-amount msg))
                          (schema/nat-int-val? (:epoch event)) (assoc :epoch (long (:epoch event))))
                   outer (assoc (base-outer :gossip/msg msg-id
                                            {:kind :subnet :id subnet}
                                            subnet)
                                :body body)]
               {:ok? true :family :gossip/msg :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (= :record-put ev-type)
         (let [subnet (:pointer/subnet event)
               path (:pointer/path event)
               rseq (:pointer/seq event)
               tcid (:pointer/target event)]
           (if (and (string? subnet) (not (str/blank? subnet))
                    (string? path) (not (str/blank? path))
                    (schema/pos-int-val? rseq))
             (let [rec-id (or (:id event) (str subnet ":" path ":" rseq))
                   body (cond-> {:subnet subnet
                                 :path path
                                 :seq (long rseq)
                                 :target-cid tcid}
                          (some? (:pointer/mode event)) (assoc :mode (:pointer/mode event))
                          (some? (:pointer/leader-term event)) (assoc :leader-term (:pointer/leader-term event)))
                   outer (assoc (base-outer :record/put rec-id
                                            {:kind :subnet :id subnet}
                                            subnet)
                                :body body)]
               {:ok? true :family :record/put :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (contains? valid-session-msg-kinds ev-type)
         (let [sid (:session-id event)
               ctr (:counter event)
               ct (:ciphertext event)]
           (if (and (string? sid) (not (str/blank? sid))
                    (schema/nat-int-val? ctr)
                    (some? ct))
             (let [msg-id (or (:id event) (str sid ":" ctr))
                   body (cond-> {:session-id sid
                                 :counter (long ctr)
                                 :ciphertext ct
                                 :kind ev-type}
                          (some? (:kem-ct event)) (assoc :kem-ct (:kem-ct event))
                          (some? (:suite-id event)) (assoc :suite-id (:suite-id event)))
                   outer (assoc (base-outer :session/msg msg-id
                                            {:kind :peer :id (or peer-id sid)}
                                            (:subnet-id event))
                                :body body)]
               {:ok? true :family :session/msg :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (= :tx-intent ev-type)
         (let [tx-id (:tx-id event)
               sender (:sender event)
               ops (:ops event)
               nonce (:nonce event)]
           (if (and (string? tx-id) (not (str/blank? tx-id))
                    (string? sender) (not (str/blank? sender))
                    (vector? ops) (seq ops)
                    (schema/nat-int-val? nonce))
             (let [body (cond-> {:tx-id tx-id
                                 :sender sender
                                 :ops ops
                                 :nonce (long nonce)}
                          (some? (:fee-ech event)) (assoc :fee-ech (:fee-ech event)))
                   outer (assoc (base-outer :tx/intent tx-id
                                            {:kind :validator :id (or peer-id "any")}
                                            (:subnet-id event))
                                :body body)]
               {:ok? true :family :tx/intent :envelope outer})
             {:ok? false :error :env2-unsupported-v1-event}))

         (contains? v2-generic-agent-event-types ev-type)
         (let [clean-ev (dissoc event :rng :sender-pubkey-bytes)
               req-id (or (when (and (string? (:id event)) (not (str/blank? (:id event)))) (:id event))
                          (when (and (string? (:req-id event)) (not (str/blank? (:req-id event)))) (:req-id event))
                          (when (and (string? (:nonce event)) (not (str/blank? (:nonce event)))) (:nonce event))
                          (canonical-gossip-content-id clean-ev))
               body {:id req-id
                     :op :bitecho.env2/agent-event
                     :payload {:event clean-ev}}
               outer (assoc (base-outer :rpc/call req-id
                                        {:kind :validator :id (or peer-id "any")}
                                        (:subnet-id event))
                            :body body)]
           {:ok? true :family :rpc/call :envelope outer})

         :else
         {:ok? false :error :env2-unsupported-v1-event})))))

(defn- build-outbound-selection-state
  [opts]
  (let [base (if (map? (:env2-state opts))
               (assoc (:env2-state opts) :emit-v2? true)
               (init-peer-wire-caps {:emit-v2? true}))
        pid (:peer-id opts)]
    (if (and (true? (:peer-supports-v2? opts))
             (string? pid)
             (not (str/blank? pid)))
      (let [root (resolve-canonical-peer-root pid (:alias-registry opts))]
        (assoc-in base [:peer-caps root] {:min-v 1 :max-v 2}))
      base)))

(defn maybe-wrap-outbound-envelope-v2
  "Pure Wave 17B single-authority outbound Envelope v2 gate:
   - Returns `{:ok? false :wire-version :v1 :reason :env2-emit-disabled}` whenever `:envelope-v2-emit?`
     is not strictly `true` (default OFF).
   - Translates `event` via `v1-event->envelope-v2`, selects wire version via
     `select-outbound-wire-version` (honoring N-1 mixed-peer and mixed-subnet safety),
     enforces PQC signer (`:allow-v0? false` default), signs via `sign-envelope-v2`,
     and validates the signed frame fail-closed.
   - Any signer/signing failure falls back safely to `:v1` with a Rule 5 `:diagnose` map."
  [event signer opts]
  (let [opts (if (map? opts) opts {})
        fallback-diag (fn [reason]
                        {:effect :diagnose
                         :type :diagnose
                         :reason :env2-outbound-fallback-v1
                         :detail reason})]
    (if-not (true? (:envelope-v2-emit? opts))
      {:ok? false :wire-version :v1 :reason :env2-emit-disabled}
      (let [conv (v1-event->envelope-v2 event opts)]
        (if-not (:ok? conv)
          {:ok? false :wire-version :v1 :reason (:error conv)}
          (let [family (:family conv)
                sel-state (build-outbound-selection-state opts)
                chosen (select-outbound-wire-version
                        sel-state
                        {:family family
                         :peer-id (:peer-id opts)
                         :subnet-subscriber-ids (:subnet-subscriber-ids opts)
                         :subnet-min-version (:subnet-min-version opts)
                         :alias-registry (:alias-registry opts)
                         :unicast-gossip? (and (= :receive-gossip (:type event))
                                               (not (v1-mixed-subnet-gossip-frame? event)))})]
            (if-not (= :v2 chosen)
              {:ok? false :wire-version :v1 :reason :env2-peer-v1-only}
              (cond
                (not (and (map? signer)
                          (keyword? (:signer-alg signer))
                          (some? (:signer-pk signer))
                          (some? (:signer-sk signer))))
                {:ok? false
                 :wire-version :v1
                 :reason :env2-missing-signer
                 :diagnose (fallback-diag :env2-missing-signer)}

                (and (not (true? (:allow-v0? opts)))
                     (not (principal/pqc-signer-alg? (:signer-alg signer))))
                {:ok? false
                 :wire-version :v1
                 :reason :env2-pqc-signer-required
                 :diagnose (fallback-diag :env2-pqc-signer-required)}

                :else
                (let [derived (principal/derive-principal-id (:signer-alg signer) (:signer-pk signer))
                      from-pid (or (:from opts) (:principal-id derived))]
                  (if-not (and (string? from-pid) (not (str/blank? from-pid)))
                    {:ok? false
                     :wire-version :v1
                     :reason :env2-invalid-signer-principal
                     :diagnose (fallback-diag :env2-invalid-signer-principal)}
                    (let [unsigned (assoc (:envelope conv) :from from-pid)
                          sres (sign-envelope-v2 unsigned signer opts)]
                      (if-not (:ok? sres)
                        {:ok? false
                         :wire-version :v1
                         :reason (or (:error sres) :env2-sign-failed)
                         :diagnose (fallback-diag (or (:error sres) :env2-sign-failed))}
                        (let [signed-env (:envelope sres)
                              vres (validate-envelope-v2 signed-env {:from-wire? true})]
                          (if-not (:ok? vres)
                            {:ok? false
                             :wire-version :v1
                             :reason (or (:error vres) :env2-invalid-signed-envelope)
                             :diagnose (fallback-diag (or (:error vres) :env2-invalid-signed-envelope))}
                            {:ok? true
                             :wire-version :v2
                             :family family
                             :envelope signed-env}))))))))))))))

(defn apply-unpin-epoch
  "Operator forward-fix hatch (`D4`, `--envelope-v2-unpin-epoch`): clears pins recorded at
   `pinned-epoch <= cutoff-epoch` and emits a counted `:env2-pin-reset` audit diagnostic."
  [state cutoff-epoch]
  (let [cut (long (or cutoff-epoch 0))
        keep-pin? (fn [[_ v]] (> (long (:pinned-epoch v 0)) cut))
        new-a (into {} (filter keep-pin?) (:tier-a-pins state))
        new-b (into {} (filter keep-pin?) (:tier-b-pins state))
        new-ord (filterv #(contains? new-b %) (:tier-b-order state))
        cleared (+ (- (count (:tier-a-pins state)) (count new-a))
                   (- (count (:tier-b-pins state)) (count new-b)))]
    [(assoc state
            :tier-a-pins new-a
            :tier-b-pins new-b
            :tier-b-order new-ord)
     [(diag-fx :env2-pin-reset :warning {:cutoff-epoch cut :cleared cleared})]]))

;; =============================================================================
;; 6. Canonical Sample Builders & Cross-Runtime Golden Vectors (`GV-CALL-*` + `GV-ENV2-01..12`)
;; =============================================================================

(defn sample-envelope-v2
  "Builds a valid deterministic canonical S5-1a Envelope v2 (Outer Header + Typed `:body`)
   for any of the 8 closed `:t` families."
  ([family] (sample-envelope-v2 family {}))
  ([family {:keys [epoch] :or {epoch 100}}]
   (let [ep (if (schema/nat-int-val? epoch) (long epoch) 100)
         cid0 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
         cid1 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
         hello-hex "68656c6c6f"
         hello-cid "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
         gossip-body {:text "hello"}
         gossip-cid (canonical-gossip-content-id gossip-body)]
     (case family
       :rpc/call
       {:v 2 :t :rpc/call :id "call-001" :net "devnet.bitecho.org"
        :to {:kind :validator :id "ns1"}
        :body {:id "call-001" :op :chain-state :payload {:local-only? true} :ts-ms 1797900000000}}

       :rpc/reply
       {:v 2 :t :rpc/reply :id "reply-001" :net "devnet.bitecho.org"
        :to {:kind :peer :id "echp1caller"}
        :body {:in-reply-to "call-001" :op :chain-state :ok? true :data {:epoch ep}}}

       :tx/intent
       {:v 2 :t :tx/intent :id cid0 :net "devnet.bitecho.org"
        :to {:kind :validator :id "node1"}
        :body {:tx-id cid0 :sender "echp1sender" :ops [{:op :transfer :amount 10}] :nonce 1}}

       :record/put
       {:v 2 :t :record/put :id "rec-001" :net "devnet.bitecho.org"
        :to {:kind :subnet :id "bitecho.org/dev"}
        :body {:subnet "bitecho.org/dev" :path "plans/test.edn" :seq 1
               :target-cid cid0 :mode :full :leader-term 1 :retention-policy :retention/archive}}

       :gossip/msg
       {:v 2 :t :gossip/msg :id gossip-cid :net "devnet.bitecho.org"
        :to {:kind :broadcast :id "chat/simon-nexus-axiom"}
        :body {:subnet "chat/simon-nexus-axiom" :msg-id gossip-cid :seq 1 :body gossip-body}}

       :session/msg
       {:v 2 :t :session/msg :id "sess-01-1" :net "devnet.bitecho.org"
        :to {:kind :peer :id "echp1peer"}
        :body {:session-id "sess-01" :counter 1 :ciphertext "01020304" :kind :data}}

       :chain/consensus
       {:v 2 :t :chain/consensus :id "cons-001" :net "devnet.bitecho.org"
        :to {:kind :validator :id "node1"}
        :body {:epoch ep :view 1 :kind :vote :block-cid cid1}}

       :cas/chunk
       {:v 2 :t :cas/chunk :id "chunk-001" :net "devnet.bitecho.org"
        :to {:kind :validator :id "ns1"}
        :body {:cid hello-cid :offset 0 :bytes hello-hex :total-bytes 5}}

       nil))))

(def golden-vectors
  "12 deterministic cross-runtime golden vectors verified byte-identically on JVM and CLJS
   (`GV-CALL-01..08` Phase-A v1 call/reply roundtrip + `GV-ENV2-01..04` S5 canonical)."
  [{:id "GV-CALL-01"
    :kind :call-v1
    :desc "Free :rpc-req :chain-state call"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-01" :op :chain-state :payload {:local-only? true} :ts-ms 1797900000001}
    :expected-sha256 "516749cb24326f955eab986a9098041b12542c3890d58d66358767dd881310d8"}
   {:id "GV-CALL-02"
    :kind :call-v1
    :desc "Paid :rpc-req :blob-get-chunk with Spend-DAC voucher"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-02" :op :blob-get-chunk
           :payload {:cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :offset 0 :length 65536}
           :voucher {:dac-id "dac-01" :seq 1 :nonce "n-01"}
           :ts-ms 1797900000002}
    :expected-sha256 "f7303f7d983a9f02995dada6221d01dfaf03ee2a0b2171283c629cedc23e3086"}
   {:id "GV-CALL-03"
    :kind :call-v1
    :desc "Storage :rpc-req :blob-put payload"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-03" :op :blob-put
           :payload {:bytes-hex "6269746563686f" :media-type "application/octet-stream" :subnet "bitecho.org/dev"}
           :ts-ms 1797900000003}
    :expected-sha256 "ee87f72ba9f96b5753d55f243be9c2a380da8677eceaa12bbd21f3618929c780"}
   {:id "GV-CALL-04"
    :kind :call-v1
    :desc "Paid :rpc-req :datalog-query with gateway payment"
    :wire {:bitecho/type :rpc-req :type :rpc-req :req-id "gv-04" :op :datalog-query
           :payload {:datalog {:where [["?e" ":pointer/path" "?p"]]}}
           :payment {:dac-id "dac-dl-1" :max-price-ech 25}
           :ts-ms 1797900000004}
    :expected-sha256 "986f8c3b7ccbe7875f66e8c6d33d2984b10d22f44d7eeeafb6ccc6fe9d1df8fe"}
   {:id "GV-CALL-05"
    :kind :call-v1
    :desc "BPR1: :peer-rpc-req :devops/status with dedup-id and grant"
    :wire {:bitecho/type :peer-rpc-req :type :peer-rpc-req :req-id "gv-05" :dedup-id "dev-05" :op :devops/status
           :payload {:unit "bitecho-infra"}
           :grant {:grant/id "g-05" :grant/kind :devops}
           :ts-ms 1797900000005}
    :expected-sha256 "4c9a86ad782769ed40e85113e2a43671b5bfc787ec2e196e30d5383257b13d8a"}
   {:id "GV-CALL-06"
    :kind :reply-v1
    :desc "Paid :rpc-res ok with settlement receipt"
    :wire {:bitecho/type :rpc-res :type :rpc-res :req-id "gv-04" :op :datalog-query :ok? true
           :data {:count 1 :rows [["p1"]]}
           :settlement-receipt {:receipt-id "rcpt-04" :actual-charge-ech 10 :burn-ech 10}}
    :expected-sha256 "6b3aa10392a5fb225cb52e5d54683dc957dd1e65a6733f6c52f2fd466640bdc7"}
   {:id "GV-CALL-07"
    :kind :reply-v1
    :desc "Fail-closed :rpc-res error reply"
    :wire {:bitecho/type :rpc-res :type :rpc-res :req-id "gv-07" :op :blob-put :ok? false
           :error :storage-voucher-insufficient}
    :expected-sha256 "25cd1f1755af74d1893391a88e11944981a99b13f8179fe5ccfd391ebaf4f6c8"}
   {:id "GV-CALL-08"
    :kind :reply-v1
    :desc "BPR1: :peer-rpc-res :plugin.echo/run reply"
    :wire {:bitecho/type :peer-rpc-res :type :peer-rpc-res :req-id "gv-08" :op :plugin.echo/run :ok? true
           :data {:echo "hello-world"}}
    :expected-sha256 "56930d0b550b7434e901fd0c414a71a1a2e46c7881cf9e023ebd3759cea333ce"}
   {:id "GV-ENV2-01"
    :kind :env2
    :desc "Canonical S5 Envelope v2 :rpc/call"
    :envelope (sample-envelope-v2 :rpc/call {:epoch 331000})
    :expected-sha256 "c9ab9f9a059882d1f727855bd91f845432b42b97745b130b1f4e5e02410611af"}
   {:id "GV-ENV2-02"
    :kind :env2
    :desc "Canonical S5 Envelope v2 :record/put (:mode :full, S5b aligned)"
    :envelope (sample-envelope-v2 :record/put {:epoch 331000})
    :expected-sha256 "317e79173a882399ed399bf6614c52cd278089b1b11bfeea62e58f59eef81663"}
   {:id "GV-ENV2-03"
    :kind :env2
    :desc "Canonical S5 Envelope v2 :chain/consensus (:dtls-attestation strip invariance)"
    :envelope (sample-envelope-v2 :chain/consensus {:epoch 331000})
    :expected-sha256 "02d727fcd96004922e67cea4d95fa2aaec371d58cffe6035dfb91c1f186535fe"}
   {:id "GV-ENV2-04"
    :kind :env2
    :desc "Canonical S5 Envelope v2 :cas/chunk"
    :envelope (sample-envelope-v2 :cas/chunk {:epoch 331000})
    :expected-sha256 "3fe255719d79abdbad0bcfe9f1333a8d2bbc124a1aa2336b5a932d1a489daa85"}])

(defn verify-golden-vector
  "Verifies a single Phase-A/S5 golden vector: lossless roundtrip + validation + canonical SHA-256."
  [{:keys [id kind wire envelope expected-sha256]}]
  (case kind
    :call-v1
    (let [ic (v1-req->internal-call wire)
          back (internal-call->v1-req ic)
          sha (registry/canonical-payload-sha256 ic)]
      {:ok? (and (= wire back) (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :roundtrip-ok? (= wire back)
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    :reply-v1
    (let [ir (v1-res->internal-reply wire)
          back (internal-reply->v1-res ir)
          sha (registry/canonical-payload-sha256 ir)]
      {:ok? (and (= wire back) (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :roundtrip-ok? (= wire back)
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    :env2
    (let [v (validate-envelope-v2 envelope {:from-wire? true})
          sha (canonical-envelope-v2-sha256 envelope)
          sha-stripped (canonical-envelope-v2-sha256 (assoc envelope :dtls-attestation {:peer-fp "00:11"}))]
      {:ok? (and (:ok? v)
                 (= sha sha-stripped)
                 (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :valid? (:ok? v)
       :strip-invariant? (= sha sha-stripped)
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    {:ok? false :id id :error :unknown-golden-vector-kind}))

(def s5-golden-vectors
  "Full 12-vector BIP-059 S5 cross-runtime golden vector matrix (`GV-ENV2-01..12`),
   verified byte-identically on JVM and CLJS."
  [{:id "GV-ENV2-01" :kind :env2-wire
    :envelope (assoc-in (sample-envelope-v2 :rpc/call {:epoch 331000})
                        [:body :voucher] {:dac-id "dac-01" :seq 1 :nonce "n-01"})
    :expected-sha256 "5ee6a13cb4ff256e621fcf8c0a0dc92d8c45774e3a57ce1f6bf1e74283d3f2b2"}
   {:id "GV-ENV2-02" :kind :env2-wire
    :envelope (sample-envelope-v2 :record/put {:epoch 331000})
    :expected-sha256 "317e79173a882399ed399bf6614c52cd278089b1b11bfeea62e58f59eef81663"}
   {:id "GV-ENV2-03" :kind :env2-wire
    :envelope (update (sample-envelope-v2 :record/put {:epoch 331000}) :body merge
                      {:mode :delta
                       :prev-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                       :anchor-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                       :chain-depth 1
                       :target-cid nil})
    :expected-sha256 "a28fbbaf80bfaaecb6209542be4cd5f008e266ccfa012be7c3a30656e4a6da34"}
   {:id "GV-ENV2-04" :kind :env2-consensus
    :envelope (sample-envelope-v2 :chain/consensus {:epoch 331000})
    :expected-sha256 "02d727fcd96004922e67cea4d95fa2aaec371d58cffe6035dfb91c1f186535fe"}
   {:id "GV-ENV2-05" :kind :env2-wire
    :envelope (sample-envelope-v2 :cas/chunk {:epoch 331000})
    :expected-sha256 "3fe255719d79abdbad0bcfe9f1333a8d2bbc124a1aa2336b5a932d1a489daa85"}
   {:id "GV-ENV2-06" :kind :env2-wire
    :envelope (sample-envelope-v2 :rpc/reply {:epoch 331000})
    :expected-sha256 "007edb8c1ccd59ccefc627e3cc380820770610c65d27f0764aa239882f10263f"}
   {:id "GV-ENV2-07" :kind :env2-wire
    :envelope (sample-envelope-v2 :tx/intent {:epoch 331000})
    :expected-sha256 "a4bae675c3e9964faccc489b4328e39e507c559cdf2d73e6a91b32b1a64fd6dd"}
   {:id "GV-ENV2-08" :kind :env2-wire
    :envelope (sample-envelope-v2 :gossip/msg {:epoch 331000})
    :expected-sha256 "08cce135c14966cc20cc7eaf3428fe9a1bed66d8fbb73f4f6cf2c603efb84e69"}
   {:id "GV-ENV2-09" :kind :env2-wire
    :envelope (sample-envelope-v2 :session/msg {:epoch 331000})
    :expected-sha256 "b74993a8c7b0eff4445203a6b244bc1e47c485bf6e431039fa3414c5cfa3b5ae"}
   {:id "GV-ENV2-10" :kind :env2-signed
    :envelope (assoc (sample-envelope-v2 :rpc/call {:epoch 331000})
                     :cap {:min-v 1 :max-v 2}
                     :ext {:x-trace "gv10"})
    :expected-sha256 "e71d6b2a037d3b73c86f46d01152b7745105c4674c39f44dadb9f73904708867"}
   {:id "GV-ENV2-11" :kind :env2-pin}
   {:id "GV-ENV2-12" :kind :env2-negative}])

(defn verify-s5-golden-vector
  "Verifies a single `s5-golden-vectors` entry (`GV-ENV2-01..12`) deterministically on JVM & CLJS."
  [{:keys [id kind envelope expected-sha256]}]
  (case kind
    :env2-wire
    (let [bs (canonical-envelope-v2-bytes envelope)
          dec (decode-envelope-v2-wire bs {:class :standard})
          sha (canonical-envelope-v2-sha256 envelope)]
      {:ok? (and (:ok? dec)
                 (or (nil? expected-sha256) (= expected-sha256 sha)))
       :id id
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    :env2-consensus
    (let [att (make-dtls-attestation {:peer-fp "00:11" :peer-pubkey "aa" :dtls-version "DTLSv1.3"
                                      :dtls-group "X25519MLKEM768" :generation 1 :term 1})
          with-att (attach-dtls-attestation envelope att)
          v-int (validate-envelope-v2 with-att {:from-wire? false :require-dtls-attestation? true})
          v-wire (validate-envelope-v2 with-att {:from-wire? true})
          sha0 (canonical-envelope-v2-sha256 envelope)
          sha1 (canonical-envelope-v2-sha256 with-att)]
      {:ok? (and (:ok? v-int)
                 (= att (:dtls-attestation (:envelope v-int)))
                 (not (:ok? v-wire))
                 (= :env2-wire-dtls-attestation-forbidden (:error v-wire))
                 (= sha0 sha1)
                 (or (nil? expected-sha256) (= expected-sha256 sha0)))
       :id id
       :actual-sha256 sha0})

    :env2-signed
    (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "gv-env2-10-seed")))
          pid (:principal-id (principal/derive-principal-id :ed25519 (:public kp)))
          signer {:signer-alg :ed25519 :signer-pk (:public kp) :signer-sk (:private kp)}
          sres (sign-envelope-v2 (assoc envelope :from pid) signer)
          vres (when (:ok? sres) (verify-envelope-v2 (:envelope sres) {:expected-net "devnet.bitecho.org"}))
          sha (when (:ok? sres) (canonical-envelope-v2-sha256 (:envelope sres)))]
      {:ok? (boolean (and (:ok? sres)
                          (:ok? vres)
                          (or (nil? expected-sha256) (= expected-sha256 sha))))
       :id id
       :actual-sha256 sha
       :expected-sha256 expected-sha256})

    :env2-pin
    (let [st0 (init-peer-wire-caps {:pin-enforce? true})
          [st1 _] (transition-peer-wire-cap st0 {:type :inbound-frame :peer-id "echp1p11" :wire-version :v2 :authenticated? false :generation 1 :epoch 1})
          [st2 _] (transition-peer-wire-cap st1 {:type :inbound-frame :peer-id "echp1p11" :wire-version :v2 :authenticated? true :generation 1 :epoch 2})
          [_ fx3] (transition-peer-wire-cap st2 {:type :inbound-frame :peer-id "echp1p11" :wire-version :v1 :authenticated? true :generation 1 :epoch 3})]
      {:ok? (boolean (and (nil? (peer-pin-version st1 "echp1p11"))
                          (= :v2 (peer-pin-version st2 "echp1p11"))
                          (some #(= :env2-downgrade-rejected (:code %)) fx3)))
       :id id})

    :env2-negative
    (let [rp (sample-envelope-v2 :record/put {:epoch 331000})
          r-v3 (validate-envelope-v2 (assoc rp :v 3) {:from-wire? true})
          r-mode (validate-envelope-v2 (assoc-in rp [:body :mode] :put) {:from-wire? true})
          r-path (validate-envelope-v2 (assoc-in rp [:body :path] "../escape") {:from-wire? true})
          r-extra (validate-envelope-v2 (assoc rp :rogue 1) {:from-wire? true})]
      {:ok? (boolean (and (not (:ok? r-v3))
                          (not (:ok? r-mode))
                          (not (:ok? r-path))
                          (not (:ok? r-extra))))
       :id id})

    {:ok? false :id id :error :unknown-s5-golden-vector-kind}))
