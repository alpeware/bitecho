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
            [bitecho.core.data :as data]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.rpc.registry :as registry]
            [bitecho.schema :as schema]
            [clojure.edn :as edn]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Pre-Shaped Internal Call/Reply Lossless Converters (Live Phase A)
;; =============================================================================

(defn- copy-present
  [dst src ks]
  (reduce (fn [a k] (if (contains? src k) (assoc a k (get src k)) a)) dst ks))

(defn v1-req->internal-call
  "Losslessly converts a Phase-A v1 `:rpc-req` or `BPR1:` `:peer-rpc-req` frame into
   the pre-shaped internal `:rpc/call` body while preserving `:wire-kind` and extra fields."
  [req]
  (when (map? req)
    (let [wire-kind (or (:bitecho/type req) (:type req) :rpc-req)
          base-keys #{:bitecho/type :type :req-id :op :payload :ts-ms :dedup-id :grant :payment :voucher :meta}
          extras (apply dissoc req base-keys)]
      (cond-> (copy-present {:t :rpc/call :id (:req-id req) :op (:op req)
                             :payload (:payload req) :wire-kind wire-kind}
                            req [:ts-ms :grant :payment :voucher :meta])
        (contains? req :dedup-id) (assoc :idem-key (:dedup-id req))
        (seq extras) (assoc :v1-extras extras)))))

(defn internal-call->v1-req
  "Losslessly converts an internal `:rpc/call` body back into its exact Phase-A v1
   `:rpc-req` or `:peer-rpc-req` dual-framed wire map (always stamping both `:bitecho/type`
   and `:type` per the BIP-057 Phase 3 dual-framing contract)."
  [ic]
  (when (and (map? ic) (= :rpc/call (:t ic)))
    (let [wk (or (:wire-kind ic) :rpc-req)
          base (cond-> (copy-present {:bitecho/type wk :type wk :req-id (:id ic)
                                      :op (:op ic) :payload (:payload ic)}
                                     ic [:ts-ms :grant :payment :voucher :meta])
                 (contains? ic :idem-key) (assoc :dedup-id (:idem-key ic)))]
      (if (map? (:v1-extras ic)) (merge (:v1-extras ic) base) base))))

(defn v1-res->internal-reply
  "Losslessly converts a Phase-A v1 `:rpc-res` or `BPR1:` `:peer-rpc-res` frame into
   the pre-shaped internal `:rpc/reply` body."
  [res]
  (when (map? res)
    (let [wire-kind (or (:bitecho/type res) (:type res) :rpc-res)
          base-keys #{:bitecho/type :type :req-id :op :ok? :data :error :settlement-receipt :diagnose}
          extras (apply dissoc res base-keys)]
      (cond-> (copy-present {:t :rpc/reply :in-reply-to (:req-id res) :op (:op res)
                             :ok? (boolean (:ok? res)) :wire-kind wire-kind}
                            res [:data :error :settlement-receipt :diagnose])
        (seq extras) (assoc :v1-extras extras)))))

(defn internal-reply->v1-res
  "Losslessly converts an internal `:rpc/reply` body back into its exact Phase-A v1
   `:rpc-res` or `:peer-rpc-res` dual-framed wire map (always stamping both `:bitecho/type`
   and `:type` per the BIP-057 Phase 3 dual-framing contract)."
  [ir]
  (when (and (map? ir) (= :rpc/reply (:t ir)))
    (let [wk (or (:wire-kind ir) :rpc-res)
          base (copy-present {:bitecho/type wk :type wk :req-id (:in-reply-to ir)
                              :op (:op ir) :ok? (boolean (:ok? ir))}
                             ir [:data :error :settlement-receipt :diagnose])]
      (if (map? (:v1-extras ir)) (merge (:v1-extras ir) base) base))))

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
  #{:from :wire-format :subnet :epoch :ts-ms :grant :cap :ext :proof :hop :max-hops})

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

(def protocol-skew-policy
  "Single canonical protocol clock/epoch skew policy table (re-exported from `bitecho.crypto`)."
  crypto/protocol-skew-policy)

(def envelope-v2-type-table
  "Closed 8-family Envelope v2 (`:v 2`) type registry (BIP-059 S5-1a & Item #15)."
  (let [p protocol-skew-policy
        ms (:relay/max-skew-ms p)
        e (fn [req opt ctx ep max-ms wmode wmax rpm adm hops & [strip]]
            {:required-keys req :optional-keys opt :context ctx
             :wire-strip-keys (or strip #{}) :max-skew-epochs ep :max-skew-ms max-ms
             :window {:mode wmode :max-entries wmax} :rate {:per-min rpm}
             :admission adm :max-hops hops :phase :b})]
    {:rpc/call        (e [:id :op :payload] [:ts-ms :idem-key :grant :payment :voucher :meta]
                         :rpc (:peer-rpc/max-epoch-skew p) ms :epoch-or-ms 2048 30 :principal-signed 4)
     :rpc/reply       (e [:in-reply-to :op :ok?] [:data :error :settlement-receipt :diagnose]
                         :rpc (:peer-rpc/max-epoch-skew p) ms :in-reply-to 2048 60 :principal-signed 4)
     :tx/intent       (e [:tx-id :sender :ops :nonce] [:fee-ech :grant :sig :principal-proof]
                         :tx (:wire/default-max-epoch-skew p) ms :nonce-monotonic 4096 60 :principal-signed 8)
     :record/put      (e [:subnet :path :seq :target-cid]
                         [:mode :prev-cid :authority :proof :leader-term :anchor-cid :chain-depth
                          :retention-policy :size-bytes :expires :issued-epoch :expires-epoch :zone-serial]
                         :record (:storage/transport-skew-epochs p) (:pointer/default-skew-ms p)
                         :seq-monotonic 4096 120 :authority-signed 8)
     :gossip/msg      (e [:subnet :msg-id :seq :body]
                         [:key-epoch :suite-id :sender :sig :burn-amount :epoch :kind]
                         :gossip (:wire/max-offer-epoch-skew p) ms :content-id-dedup 4096 240 :subnet-admitted 8)
     :session/msg     (e [:session-id :counter :ciphertext]
                         [:kem-ct :sender :ratchet-pub :suite-id :aad :kind]
                         :session (:wire/max-offer-epoch-skew p) ms :ratchet-counter 2048 240 :session-or-offer 6)
     :chain/consensus (e [:epoch :view :kind :block-cid] [:qc :voter :sig :ancestors :txs :payload]
                         :consensus (:validator-quorum/inband-max-epoch-skew p) (:pointer/acme-skew-ms p)
                         :epoch-view 1024 600 :dtls-attested 2 #{:dtls-attestation})
     :cas/chunk       (e [:cid :offset :bytes] [:total-bytes :length :eof? :media-type :req-id]
                         :cas (:http-read-auth/max-skew-epochs p) (:http-read-auth/max-skew-ms p)
                         :cid-dedup 4096 600 :content-addressed 4)}))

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
       :effects [(fx/diag-fx :rpc-e2ee-session-required {:op op :channel channel})]}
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
  (let [allowed #{:min-v :max-v :families :suites :epoch}
        inv {:ok? false :error :env2-invalid-cap}]
    (cond
      (nil? cap) {:ok? true}
      (not (map? cap)) inv
      (some #(not (contains? allowed %)) (keys cap)) inv
      (and (contains? cap :min-v) (not (schema/pos-int-val? (:min-v cap)))) inv
      (and (contains? cap :max-v) (not (schema/pos-int-val? (:max-v cap)))) inv
      (and (contains? cap :min-v) (contains? cap :max-v) (> (long (:min-v cap)) (long (:max-v cap)))) inv
      (and (contains? cap :epoch) (not (schema/nat-int-val? (:epoch cap)))) inv
      (and (contains? cap :families)
           (or (not (set? (:families cap)))
               (> (count (:families cap)) 16)
               (not (every? #(contains? envelope-v2-type-table %) (:families cap)))))
      inv
      (and (contains? cap :suites)
           (or (not (set? (:suites cap)))
               (> (count (:suites cap)) 16)
               (not (every? #(or (keyword? %) (string? %)) (:suites cap)))))
      inv
      :else {:ok? true})))

(defn- validate-ext-map
  [ext]
  (let [inv {:ok? false :error :env2-invalid-ext}]
    (cond
      (nil? ext) {:ok? true}
      (or (not (map? ext)) (> (count ext) max-ext-keys) (> (value-depth ext 0 max-ext-depth) max-ext-depth)) inv
      :else
      (let [crit (:crit ext)]
        (cond
          (nil? crit) {:ok? true}
          (or (not (set? crit)) (not (every? keyword? crit))) inv
          (some #(not (contains? supported-critical-ext-keys %)) crit)
          {:ok? false :error :env2-unsupported-critical-ext
           :unsupported (vec (remove supported-critical-ext-keys crit))}
          :else {:ok? true})))))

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
    :p2p-link-bind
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
    :htlc-lock
    :htlc-claim
    :htlc-refund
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
    :submit-transcript
    :channel-offer
    :channel-accept
    :channel-close
    :p2p-offer
    :p2p-answer
    :p2p-hub-relay
    :p2p-ping
    :p2p-pong
    :sealed-message
    :session-ack
    :rendezvous-offer-header
    :rendezvous-ack-voucher
    :rendezvous-reveal
    :receive-ack-voucher
    :receive-reveal})

(defn- validate-family-body
  [t outer-id body]
  (let [spec (get envelope-v2-type-table t)
        req-ks (:required-keys spec)
        allowed-ks (into (set req-ks) (:optional-keys spec))
        missing (vec (remove #(contains? body %) req-ks))
        extra (vec (remove #(contains? allowed-ks %) (keys body)))
        bfail (fn [e d] {:ok? false :error e :detail d})
        inv (fn [f] {:ok? false :error :env2-invalid-body :detail {:field f}})]
    (cond
      (not (map? body)) (bfail :env2-malformed {:reason :body-not-map})
      (seq missing) (bfail :env2-missing-required-fields {:type t :missing missing})
      (seq extra) (bfail :env2-unexpected-fields {:type t :extra extra})
      :else
      (case t
        :rpc/call
        (cond
          (not (keyword? (:op body))) (inv :op)
          (not (map? (:payload body))) (inv :payload)
          (not= outer-id (:id body)) (bfail :env2-id-mismatch {:outer outer-id :inner (:id body)})
          (and (= :bitecho.env2/agent-event (:op body))
               (let [ev (get-in body [:payload :event])]
                 (not (and (map? ev) (contains? v2-generic-agent-event-types (:type ev))))))
          (inv :event)
          :else {:ok? true})

        :rpc/reply
        (cond
          (not (boolean? (:ok? body))) (inv :ok?)
          (not (keyword? (:op body))) (inv :op)
          :else {:ok? true})

        :tx/intent
        (cond
          (not= outer-id (:tx-id body)) (bfail :env2-id-mismatch {:outer outer-id :inner (:tx-id body)})
          (not (schema/nat-int-val? (:nonce body))) (inv :nonce)
          (not (and (vector? (:ops body)) (seq (:ops body)))) (inv :ops)
          (some #(contains? forbidden-tx-internal-ops (:op %)) (:ops body)) (bfail :env2-forbidden-tx-op {:type t})
          :else {:ok? true})

        :record/put
        (let [mode (or (:mode body) :full)
              tcid (:target-cid body)
              ret (:retention-policy body)]
          (cond
            (not (and (string? (:subnet body)) (not (str/blank? (:subnet body))))) (inv :subnet)
            (nil? (record/canonical-record-path (:path body))) (bfail :invalid-pointer-path {:path (:path body)})
            (not (schema/pos-int-val? (:seq body))) (inv :seq)
            (and (some? tcid) (not (schema/valid-cid64? (str/lower-case (str tcid))))) (inv :target-cid)
            (not (contains? record/valid-storage-modes mode)) (bfail :env2-invalid-record-mode {:mode mode})
            (and (some? ret) (not (contains? record/valid-retention-policies ret))) (inv :retention-policy)
            (and (contains? body :chain-depth)
                 (or (not (schema/nat-int-val? (:chain-depth body)))
                     (> (long (:chain-depth body)) (long record/max-delta-depth)))) (inv :chain-depth)
            (some (fn [k] (and (contains? body k) (some? (get body k)) (not (schema/safe-long-int? (get body k)))))
                  [:leader-term :size-bytes :expires :issued-epoch :expires-epoch :zone-serial]) (inv :numeric-bounds)
            :else {:ok? true}))

        :gossip/msg
        (let [expected-cid (canonical-gossip-content-id (:body body))]
          (cond
            (not= outer-id (:msg-id body)) (bfail :env2-id-mismatch {:outer outer-id :inner (:msg-id body)})
            (not= (str/lower-case (str (:msg-id body))) expected-cid)
            (bfail :env2-gossip-content-id-mismatch {:msg-id (:msg-id body) :expected expected-cid})
            (not (schema/nat-int-val? (:seq body))) (inv :seq)
            :else {:ok? true}))

        :session/msg
        (cond
          (not (schema/nat-int-val? (:counter body))) (inv :counter)
          (and (contains? body :kind) (not (contains? valid-session-msg-kinds (:kind body)))) (inv :kind)
          :else {:ok? true})

        :chain/consensus
        (cond
          (not (schema/nat-int-val? (:epoch body))) (inv :epoch)
          (not (schema/nat-int-val? (:view body))) (inv :view)
          :else {:ok? true})

        :cas/chunk
        (let [blen (body-byte-len (:bytes body))
              cid (when (string? (:cid body)) (str/lower-case (:cid body)))
              actual-sha (body-bytes-sha256-hex (:bytes body))]
          (cond
            (not (schema/nat-int-val? (:offset body))) (inv :offset)
            (or (< blen 1) (> blen max-cas-chunk-bytes))
            (bfail :env2-cas-chunk-bounds {:bytes blen :max max-cas-chunk-bytes})
            (or (nil? cid) (not (schema/valid-cid64? cid)) (not= cid actual-sha))
            (bfail :env2-cas-cid-mismatch {:cid cid :actual actual-sha})
            :else {:ok? true}))

        (bfail :env2-unknown-type {:type t})))))

(defn- valid-max-hops?
  [v fam-max]
  (and (schema/nat-int-val? v) (pos? (long v)) (<= (long v) (long fam-max))))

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
                 :effects [(fx/diag-fx code detail)]})]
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

           (and (contains? env :hop) (not (schema/nat-int-val? (:hop env))))
           (fail :env2-invalid-outer {:field :hop :value (:hop env)})

           (and (contains? env :max-hops)
                (not (valid-max-hops? (:max-hops env) (:max-hops (get envelope-v2-type-table (:t env))))))
           (fail :env2-invalid-outer {:field :max-hops :value (:max-hops env)})

           (and (contains? env :hop)
                (> (long (:hop env))
                   (long (or (:max-hops env) (:max-hops (get envelope-v2-type-table (:t env)))))))
           (fail :env2-hop-limit-exceeded {:hop (:hop env) :max-hops (or (:max-hops env) (:max-hops (get envelope-v2-type-table (:t env))))})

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
   `principal/signing-bytes` over `(strip-wire-only-fields (dissoc env :proof :hop))`."
  [env]
  (let [t (:t env)
        tag (envelope-v2-domain-tag t)
        net (:net env)]
    (cond
      (nil? tag)
      {:ok? false :error :env2-unknown-type :effects [(fx/diag-fx :env2-unknown-type {:type t})]}

      (not (canonical-net-uri? net))
      {:ok? false :error :invalid-signing-domain :effects [(fx/diag-fx :invalid-signing-domain {:net net})]}

      :else
      (let [unsigned (registry/canonicalize-call-payload (dissoc (strip-wire-only-fields env) :proof :hop))
            sb-res (principal/signing-bytes tag net unsigned)]
        (if (:ok? sb-res)
          {:ok? true :bytes (:bytes sb-res) :domain-tag tag :context (:context (get envelope-v2-type-table t))}
          {:ok? false :error (:error sb-res) :effects [(fx/diag-fx (:error sb-res) {:net net})]})))))

(defn envelope-v2-msg-id
  "Returns deterministic lowercase 64-hex SHA-256 of `(envelope-v2-signing-bytes env)`,
   invariant to mutable `:hop` and `:proof` fields (or `nil` if signing bytes fail)."
  [env]
  (let [sb (envelope-v2-signing-bytes env)]
    (when (:ok? sb)
      (str/lower-case (basalt/bytes->hex (crypto/sha256 (:bytes sb)))))))

(defn advance-hop
  "Pure relay hop-counter incrementer for Envelope v2 (`BIP-059 Item #15`).
   Defaults omitted `:hop` to `0` and `:max-hops` to the family ceiling in
   `envelope-v2-type-table` (or `(:max-hops opts)`). Fails closed with
   `:env2-hop-limit-exceeded` + counted `:fx/diagnose` when `(>= hop max-hops)`."
  ([env] (advance-hop env {}))
  ([env opts]
   (let [fail (fn [code detail] (let [d (fx/diag-fx code detail)] {:ok? false :error code :diagnose d :effects [d]}))
         spec (when (map? env) (get envelope-v2-type-table (:t env)))]
     (cond
       (not (map? env)) (fail :env2-malformed {})
       (nil? spec) (fail :env2-unknown-type {:type (:t env)})
       (and (contains? env :hop) (not (schema/nat-int-val? (:hop env)))) (fail :env2-invalid-hop {:hop (:hop env)})
       :else
       (let [fam-max (:max-hops spec)
             raw-max (if (contains? env :max-hops) (:max-hops env) (get opts :max-hops fam-max))]
         (if-not (valid-max-hops? raw-max fam-max)
           (fail :env2-invalid-max-hops {:max-hops raw-max :family-max-hops fam-max})
           (let [cur-hop (long (or (:hop env) 0))
                 lim (long raw-max)]
             (if (>= cur-hop lim)
               (fail :env2-hop-limit-exceeded {:type (:t env) :hop cur-hop :max-hops lim})
               (let [nh (inc cur-hop)]
                 {:ok? true :envelope (assoc env :hop nh) :hop nh :max-hops lim})))))))))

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
        :effects [(fx/diag-fx :env2-consensus-uses-dtls-attestation {})]}
       :else
       (let [pid-res (principal/derive-principal-id (:signer-alg signer) (:signer-pk signer))]
         (if-not (:ok? pid-res)
           {:ok? false :error (:error pid-res) :effects [(fx/diag-fx (:error pid-res) {})]}
           (let [derived-pid (:principal-id pid-res)
                 existing-from (when (and (string? (:from env)) (not (str/blank? (:from env))))
                                 (str/lower-case (str/trim (:from env))))]
             (if (and existing-from (not= existing-from (str/lower-case derived-pid)))
               {:ok? false :error :env2-signer-from-mismatch
                :effects [(fx/diag-fx :env2-signer-from-mismatch {:expected derived-pid :actual (:from env)})]}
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
                       {:ok? false :error (:error pres) :effects [(fx/diag-fx (:error pres) {})]}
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
        :effects [(fx/diag-fx :env2-net-mismatch {:expected expected-net :actual (:net env)})]}

       (= :chain/consensus (:t env))
       {:ok? false :error :env2-consensus-requires-dtls-attestation
        :effects [(fx/diag-fx :env2-consensus-requires-dtls-attestation {})]}

       (or (not (string? (:from env))) (str/blank? (:from env)))
       {:ok? false :error :env2-missing-sender :effects [(fx/diag-fx :env2-missing-sender {})]}

       (not (map? (:proof env)))
       {:ok? false :error :env2-missing-proof :effects [(fx/diag-fx :env2-missing-proof {})]}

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
               {:ok? true
                :envelope (:envelope v)
                :principal-id (:principal-id vres)
                :signer-alg (:signer-alg vres)
                :msg-id (str/lower-case (basalt/bytes->hex (crypto/sha256 (:bytes sb))))}
               {:ok? false :error (:error vres) :effects [(fx/diag-fx (:error vres) {:from (:from env) :type (:t env)})]}))))))))

;; =============================================================================
;; 4. Bounded Wire Decoder (`decode-envelope-v2-wire`)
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
           {:ok? false :error :env2-polyglot-rejected :effects [(fx/diag-fx :env2-polyglot-rejected {})]}

           :else
           (let [v-res (validate-envelope-v2 val {:from-wire? true})]
             (if (:ok? v-res)
               (assoc v-res :stats (:stats dec-res))
               v-res))))))))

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
             :effects [(fx/diag-fx :wire-bounds-exceeded {:reason :predecoded-depth-exceeded
                                                          :depth depth
                                                          :limit d-lim})]}

            (> next-nodes n-lim)
            {:ok? false
             :error :wire-bounds-exceeded
             :effects [(fx/diag-fx :wire-bounds-exceeded {:reason :predecoded-nodes-exceeded
                                                          :nodes next-nodes
                                                          :limit n-lim})]}

            (map? x)
            (let [n (count x)]
              (if (> n c-lim)
                {:ok? false
                 :error :wire-bounds-exceeded
                 :effects [(fx/diag-fx :wire-bounds-exceeded {:reason :predecoded-collection-len-exceeded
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
                 :effects [(fx/diag-fx :wire-bounds-exceeded {:reason :predecoded-collection-len-exceeded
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
                 :effects [(fx/diag-fx :wire-bounds-exceeded {:reason :predecoded-payload-bytes-exceeded
                                                              :bytes nb
                                                              :limit b-lim})]}
                (recur rest-stack next-nodes nb)))

            (string? x)
            (let [nb (+ payload-bytes (count x))]
              (if (> nb b-lim)
                {:ok? false
                 :error :wire-bounds-exceeded
                 :effects [(fx/diag-fx :wire-bounds-exceeded {:reason :predecoded-payload-bytes-exceeded
                                                              :bytes nb
                                                              :limit b-lim})]}
                (recur rest-stack next-nodes nb)))

            :else
            (recur rest-stack next-nodes payload-bytes)))))))

(defn cas-chunk-wire-budget-envelope?
  "Wave 41 M1 + W3-C: Returns true when a `:v 2` envelope map is eligible for the `:cas-chunk`
   (`262,144 B`) wire budget: `:t :cas/chunk`, `:t :chain/consensus` (224 KiB Streamlet proposals),
   `:t :rpc/call` carrying `:blob-put-chunk` / `:blob-put`, or `:t :rpc/reply` carrying
   `:blob-get-chunk` / `:blob-get`. All other `:v 2` envelopes remain capped at `:standard` (`65,536 B`)."
  [env]
  (when (map? env)
    (let [t (get env :t)
          op (when (map? (get env :body)) (get-in env [:body :op]))]
      (or (= :cas/chunk t)
          (= :chain/consensus t)
          (and (= :rpc/call t) (contains? #{:blob-put-chunk :blob-put} op))
          (and (= :rpc/reply t) (contains? #{:blob-get-chunk :blob-get} op))))))

(defn wrap-dtls-consensus-v2
  "Wraps a Plane 2 DTLS peer-mesh consensus/gossip map in an unsigned `:v 2 :t :chain/consensus`
   envelope (`:admission :dtls-attested`, 0 extra PQC CPU). Preserves already-`:v 2` envelopes."
  ([msg] (wrap-dtls-consensus-v2 msg {}))
  ([msg {:keys [net-uri to-id id]}]
   (if (and (map? msg) (= 2 (:v msg)))
     msg
     (let [kind (or (:type msg) :consensus)
           ep (long (or (:epoch msg) (get-in msg [:block :epoch]) (get-in msg [:vote :epoch]) 0))
           bcid (str (or (:block-cid msg) (get-in msg [:block :hash]) (get-in msg [:vote :block-hash]) ""))]
       {:v 2
        :t :chain/consensus
        :id (str (or id (str "dtls-" (name kind) "-" ep "-" (subs bcid 0 (min 12 (count bcid))))))
        :net (if (canonical-net-uri? net-uri) net-uri default-net-uri)
        :to {:kind :validator :id (if (and (string? to-id) (not (str/blank? to-id))) to-id "peers")}
        :body {:epoch ep :view (long (or (:view msg) ep)) :kind kind :block-cid bcid :payload msg}}))))

(defn encode-dtls-consensus-v2
  "Wraps `msg` via `wrap-dtls-consensus-v2` and encodes to canonical Fressian wire bytes."
  ([msg] (encode-dtls-consensus-v2 msg {}))
  ([msg opts]
   (fressian/encode-wire (strip-wire-only-fields (wrap-dtls-consensus-v2 msg opts)))))

(def consensus-wire-decode-opts
  "Bounded decode options for DTLS-attested consensus frames and large RPC chunk replies."
  {:class :cas-chunk :max-raw-bytes fressian/max-wire-decompressed-bytes
   :max-decompressed-bytes fressian/max-wire-decompressed-bytes
   :max-depth 64 :max-nodes 131072 :max-collection-len 65536 :allow-backrefs? false})

(defn decode-inbound-wire-v1-or-v2
  "Pure single-entry strict Envelope v2 inbound adapter (`BIP-060 Wave 3A`):
   - Accepts raw Fressian bytes (PREFERRED for all wire ingress callers) OR a pre-decoded map.
   - Raw bytes are decoded in a single strict v2 bounded pass (`256 KiB` `:cas/chunk` outer
     ceiling, `64 KiB` `:standard` enforced on all non-CAS `:v 2` frames, `0` backrefs,
     `max-depth 32`, `max-nodes 4096`, `max-collection-len 1024`, strict v2 `:forbidden-tags`).
   - Pre-decoded map callers enforce iterative structural & payload-size bounds
     (`check-predecoded-map-bounds`) before schema validation.
   - Rejects polyglot frames (`:v 2` + v1 wrapper keys) fail-closed with `:env2-polyglot-rejected`.
   - Unconditionally rejects all non-v2 frames fail-closed with `:env2-v1-wire-retired` and a
     counted `:fx/diagnose` effect (zero silent drops).
   - Enforces mandatory `:net-uri` binding (defaulting to `default-net-uri`) and
     `validate-rpc-call-channel` when `:channel` is supplied."
  ([raw-or-map] (decode-inbound-wire-v1-or-v2 raw-or-map {}))
  ([raw-or-map {:keys [envelope-v2-read? net-uri allow-v0? dsa-provider
                       pin-state pin-enforce? alias-registry alias-fn epoch
                       generation dtls-attestation enforce-dtls-attestation?
                       allow-record-put? channel]
                :or {envelope-v2-read? true
                     allow-v0? false}}]
   (let [eff-net (or net-uri default-net-uri)
         v1-retired {:ok? false
                     :error :env2-v1-wire-retired
                     :effects [(fx/diag-fx :env2-v1-wire-retired {:wire-version :v1})]}
         decoded-res
         (if (fressian/bytes? raw-or-map)
           (let [raw-len (fressian/count-bytes raw-or-map)
                 std-max (:standard fressian/wire-class-max-bytes)
                 dec-res (fressian/decode-wire-bounded
                          raw-or-map
                          (if (dtls-attestation? dtls-attestation)
                            consensus-wire-decode-opts
                            {:class :cas-chunk :allow-backrefs? false}))]
             (if-not (:ok? dec-res)
               dec-res
               (let [{val :value stats :stats} dec-res
                     decomp (long (or (:decompressed-bytes stats) 0))]
                 (cond
                   (not (map? val)) {:ok? false :error :wire-malformed :effects [(fx/diag-fx :wire-malformed {:detail :not-map})]}
                   (polyglot-map? val) {:ok? false :error :env2-polyglot-rejected :effects [(fx/diag-fx :env2-polyglot-rejected {})]}
                   (not= 2 (get val :v)) v1-retired
                   (and (not (cas-chunk-wire-budget-envelope? val)) (or (> raw-len std-max) (> decomp std-max)))
                   {:ok? false :error :wire-size-exceeded :effects [(fx/diag-fx :wire-size-exceeded {:size (max raw-len decomp) :max std-max})]}
                   :else (let [v-res (validate-envelope-v2 val {:from-wire? true})]
                           (if (:ok? v-res) {:ok? true :wire-version :v2 :envelope (:envelope v-res) :stats stats} v-res))))))
           (cond
             (not (map? raw-or-map))
             {:ok? false :error :wire-malformed :effects [(fx/diag-fx :wire-malformed {:detail :not-map})]}

             (polyglot-map? raw-or-map)
             {:ok? false :error :env2-polyglot-rejected :effects [(fx/diag-fx :env2-polyglot-rejected {})]}

             (not= 2 (get raw-or-map :v))
             v1-retired

             :else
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
                     v-res))))))]
     (if-not (:ok? decoded-res)
       decoded-res
       (if-not (true? envelope-v2-read?)
         {:ok? false
          :error :env2-read-disabled
          :effects [(fx/diag-fx :env2-read-disabled {:type (get-in decoded-res [:envelope :t])})]}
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
                           :effects [(fx/diag-fx :env2-record-put-unsupported {:id (:id env) :from (:from env)})]}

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
                              :effects [(fx/diag-fx :env2-consensus-unverified {:id (:id env) :from (:from env)})]}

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
                    :effects [(fx/diag-fx :env2-pqc-signer-required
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
                              :effects (vec pin-fx)}
                       (map? next-pin) (assoc :pin-state next-pin)))))))))))))

(defn envelope-v2-status-summary
  "Pure additive `/statusz` observability block for BIP-059-S5 (`env2_read`, `env2_emit`,
   `env2_pin_enforce`, `env2_tx`, `env2_rx`). Defaults unconditionally to `true` at `t=0`."
  [cfg]
  (let [m (if (map? cfg) cfg {})
        b #(if (contains? m %) (boolean (get m %)) true)
        n #(if (schema/nat-int-val? (get m %)) (long (get m %)) 0)]
    {:env2_read (b :envelope-v2-read?)
     :env2_emit (b :envelope-v2-emit?)
     :env2_pin_enforce (b :envelope-v2-pin-enforce?)
     :env2_tx (n :env2-tx)
     :env2_rx (n :env2-rx)}))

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
  "Initializes pure single-authority `peer-wire-caps` state (0 atoms).
   Gate G-A (Wave 49b): defaults unconditionally to `:v 2` (`read/emit/pin-enforce = true`)."
  ([] (init-peer-wire-caps {}))
  ([{:keys [read-v2? emit-v2? pin-enforce? max-tier-a max-tier-b]
     :or {read-v2? true
          emit-v2? true
          pin-enforce? true
          max-tier-a default-max-tier-a-pins
          max-tier-b default-max-tier-b-pins}}]
   {:read-v2? (boolean read-v2?)
    :emit-v2? (boolean emit-v2?)
    :pin-enforce? (boolean pin-enforce?)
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
      [state [(fx/diag-fx :env2-tier-a-capacity-exceeded {:count (count norm-set) :max-tier-a cap})]]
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
           [(fx/diag-fx :env2-pin-evicted :warning {:evicted evicted :inserted root :max-tier-b max-b})]])

        :else
        [state [(fx/diag-fx :env2-pin-evicted :warning {:inserted root :max-tier-b max-b})]]))))

(defn transition-peer-wire-cap
  "Pure `(transition state event) -> [new-state effects]` reducer enforcing:
   - Rule 4 stale-generation rejection (`gen < current` -> `:ignored-stale`, NEVER pins).
   - Authenticate-Before-Pin (unverified `:v2` -> `:env2-unauthenticated-v2-ignored`, NEVER pins).
   - Canonical Alias-Closure downgrade rejection (`:env2-downgrade-rejected`).
   - Two-tier non-evictable Tier A + bounded Tier B (`:env2-pin-evicted`).
   - Counted legacy AEAD / DAC / v1 telemetry."
  [state {:keys [type peer-id wire-version authenticated? generation epoch cap alias-registry legacy-kind]}]
  (let [root (resolve-canonical-peer-root peer-id alias-registry)]
    (case type
      :peer-generation-advanced
      (let [cur-gen (long (get-in state [:peer-generations root] 0))
            next-gen (long (or generation 0))]
        (if (> next-gen cur-gen)
          [(assoc-in state [:peer-generations root] next-gen) []]
          [state [(fx/diag-fx :ignored-stale :warning {:peer root :generation next-gen :current cur-gen})]]))

      :legacy-read
      (let [code (case legacy-kind
                   :aead :env2-legacy-aead-read
                   :dac :env2-legacy-dac-read
                   :env2-legacy-v1-rx)]
        [state [(fx/diag-fx code :info {:peer root :legacy-kind legacy-kind})]])

      :inbound-frame
      (let [cur-gen (long (get-in state [:peer-generations root] 0))
            ev-gen (when (schema/nat-int-val? generation) (long generation))]
        (cond
          (nil? root)
          [state [(fx/diag-fx :env2-missing-sender {})]]

          ;; Rule 4: stale-generation callback MUST NOT promote pins!
          (and (some? ev-gen) (< ev-gen cur-gen))
          [state [(fx/diag-fx :ignored-stale :warning {:peer root :generation ev-gen :current cur-gen})]]

          (= :v2 wire-version)
          (if-not (true? authenticated?)
            [state [(fx/diag-fx :env2-unauthenticated-v2-ignored {:peer root :epoch epoch})]]
            (let [st1 (if (and (some? ev-gen) (> ev-gen cur-gen))
                        (assoc-in state [:peer-generations root] ev-gen)
                        state)
                  st2 (if (map? cap)
                        (assoc-in st1 [:peer-caps root] cap)
                        st1)]
              (put-peer-pin st2 root {:version :v2 :pinned-epoch (long (or epoch 0))})))

          (= :v1 wire-version)
          (let [pinned (peer-pin-version state peer-id alias-registry)]
            (if (= :v2 pinned)
              [state [(fx/diag-fx :env2-downgrade-rejected {:peer peer-id :root root :epoch epoch})]]
              [state [(fx/diag-fx :env2-v1-wire-retired {:peer peer-id :root root :epoch epoch})]]))

          :else
          [state [(fx/diag-fx :env2-unsupported-version {:wire-version wire-version :peer root})]]))

      [state [(fx/diag-fx :env2-unknown-transition {:type type})]])))

(defn hash-peer-prefix
  "Returns a 16-char lowercase SHA-256 hex prefix of `peer-id` for zero-PII diagnostics."
  [peer-id]
  (when (and (string? peer-id) (not (str/blank? peer-id)))
    (let [norm (str/lower-case (str/trim peer-id))
          bs #?(:clj (.getBytes norm "UTF-8")
                :cljs (.encode (js/TextEncoder.) norm))
          hex (basalt/bytes->hex (crypto/sha256 bs))]
      (subs hex 0 (min 16 (count hex))))))

(defn select-outbound-wire-version
  "Gate G-A (Wave 49b): Unconditionally selects `:v2` (`:v 1` agent wire emission retired)."
  [_state _opts]
  :v2)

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
         (let [clean-ev (cond-> (dissoc event :rng :sender-pubkey-bytes)
                          (and (= :on-deliver ev-type) (sequential? (:payload event)))
                          (assoc :payload
                                 #?(:clj (byte-array (map unchecked-byte (:payload event)))
                                    :cljs (let [v (vec (:payload event))
                                                n (count v)
                                                u8 (js/Uint8Array. n)]
                                            (dotimes [i n]
                                              (aset u8 i (bit-and (int (nth v i)) 0xff)))
                                            u8))))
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

(defn maybe-wrap-outbound-envelope-v2
  "Pure Gate G-A (Wave 49b) single-authority outbound Envelope v2 wrapper:
   - Unconditionally wraps `event` into a signed `:v 2` envelope via `v1-event->envelope-v2`
     and `sign-envelope-v2`, enforcing PQC signer (`:allow-v0? false` default).
   - Fails closed on missing/non-PQC signer, unsupported event, signing failure, or validation
     failure with a counted Rule 5 `:diagnose` map (NEVER falls back to `:v 1`)."
  [event signer opts]
  (let [opts (if (map? opts) opts {})
        fail (fn [reason]
               {:ok? false
                :error reason
                :reason reason
                :diagnose {:fx/type :fx/diagnose
                           :type :diagnose
                           :reason reason
                           :detail reason}})
        conv (v1-event->envelope-v2 event opts)]
    (if-not (:ok? conv)
      (fail (:error conv))
      (let [family (:family conv)]
        (cond
          (not (and (map? signer)
                    (keyword? (:signer-alg signer))
                    (some? (:signer-pk signer))
                    (some? (:signer-sk signer))))
          (fail :env2-missing-signer)

          (and (not (true? (:allow-v0? opts)))
               (not (principal/pqc-signer-alg? (:signer-alg signer))))
          (fail :env2-pqc-signer-required)

          :else
          (let [derived (principal/derive-principal-id (:signer-alg signer) (:signer-pk signer))
                from-pid (or (:from opts) (:principal-id derived))]
            (if-not (and (string? from-pid) (not (str/blank? from-pid)))
              (fail :env2-invalid-signer-principal)
              (let [unsigned (assoc (:envelope conv) :from from-pid)
                    sres (sign-envelope-v2 unsigned signer opts)]
                (if-not (:ok? sres)
                  (fail (or (:error sres) :env2-sign-failed))
                  (let [signed-env (:envelope sres)
                        vres (validate-envelope-v2 signed-env {:from-wire? true})]
                    (if-not (:ok? vres)
                      (fail (or (:error vres) :env2-invalid-signed-envelope))
                      {:ok? true
                       :wire-version :v2
                       :family family
                       :envelope signed-env})))))))))))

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

;; =============================================================================
;; 11. Light/Browser-Shared Agent Envelope Wrap/Unwrap & DTLS Fingerprint Helpers
;;     (Extracted from `bitecho.core.mesh` in BIP-060 Wave 1B)
;; =============================================================================

(def ^:private fingerprint-pattern
  #"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$")

(defn normalize-fingerprint
  "Normalizes a SHA-256 DTLS fingerprint string to 32 uppercase colon-separated hex pairs.
   Strips optional case-insensitive 'SHA-256:' prefix and surrounding whitespace.
   Throws ex-info if input is nil, blank, or does not match the 32-byte hex pattern."
  [fp]
  (when (or (nil? fp) (str/blank? (str fp)))
    (throw (ex-info "Invalid fingerprint: cannot be nil or blank" {:fingerprint fp})))
  (let [trimmed (str/trim (str fp))
        stripped (if (str/starts-with? (str/lower-case trimmed) "sha-256:")
                   (str/trim (subs trimmed 8))
                   trimmed)
        upper (str/upper-case stripped)]
    (if (re-matches fingerprint-pattern upper)
      upper
      (throw (ex-info "Invalid fingerprint format" {:fingerprint fp :normalized upper})))))

(def allowed-agent-events
  "Set of event types permitted from external agent connections on the agent ingress port."
  #{:receive-gossip
    :receive-summary
    :receive-pull-request
    :register-home-set
    :receive-offer-header
    :on-deliver
    :submit-vouchers
    :signaling-burn
    :settle-intent
    :lock-intent
    :release-intent
    :refund-intent
    :reconfigure-membership
    :principal-rotate
    :p2p-link-bind
    :query-chain-state
    :artifact-blob-chunk-req
    :rpc-req
    :vault-create
    :vault-spend-dac-issue
    :vault-spend-dac-spend
    :vault-spend-dac-revoke
    :bounty-create
    :bounty-settle
    :htlc-lock
    :htlc-claim
    :htlc-refund
    :channel-offer
    :channel-accept
    :channel-close
    :p2p-offer
    :p2p-answer
    :p2p-hub-relay
    :p2p-ping
    :p2p-pong
    :sealed-message
    :session-ack
    :rendezvous-offer-header
    :rendezvous-ack-voucher
    :rendezvous-reveal
    :receive-ack-voucher
    :receive-reveal})

(defn encode-agent-envelope-wire
  "Encodes an outbound Envelope v2 (`:v 2`) agent envelope to canonical zero-backref Fressian
   bytes via `canonical-envelope-v2-bytes`, or non-agent maps via `fressian/encode-wire`."
  [env]
  (if (and (map? env) (= 2 (:v env)))
    (canonical-envelope-v2-bytes env)
    (fressian/encode-wire env)))

(defn wrap-agent-event-detailed
  "Pure Gate G-A (Wave 49b) outbound Envelope v2 wrapper returning
   `{:ok? true :envelope <v2-map> :wire-version :v2 :family <kw>}` on success, or
   `{:ok? false :envelope nil :wire-version nil :error <kw> :reason <kw> :diagnose <map>}`
   fail-closed when PQC signer is missing or signing fails (NEVER falls back to `:v 1`)."
  [event _agent-pubkey-hex _agent-privkey-bytes & [dac opts]]
  (let [opts-m (if (map? opts) opts {})
        ev (if (and (some? dac) (map? event) (nil? (:dac event)))
             (assoc event :dac dac)
             event)
        signer (or (:mldsa65-signer opts-m) (:signer opts-m))
        res (maybe-wrap-outbound-envelope-v2 ev signer opts-m)]
    (if (and (:ok? res) (= :v2 (:wire-version res)))
      {:ok? true :envelope (:envelope res) :wire-version :v2 :family (:family res)}
      {:ok? false :envelope nil :wire-version nil
       :error (:error res) :reason (:reason res) :diagnose (:diagnose res)})))

(defn- make-event-rng []
  #?(:clj (java.util.Random.)
     :cljs (crypto/make-random)))

(defn- seq->bytes [coll]
  #?(:clj (byte-array (map unchecked-byte coll))
     :cljs (let [v (vec coll)
                 n (count v)
                 u8 (js/Uint8Array. n)]
             (dotimes [i n]
               (aset u8 i (bit-and (int (nth v i)) 0xff)))
             u8)))

(defn- verify-v2-event-principal-proof?
  "Verifies an ML-DSA-65 `:principal-proof` (`:context :tx`, `:allow-v0? false`) attached
   to a rotated `echp1...` payer/maintainer event (`:settle-intent`, `:lock-intent`,
   `:bounty-create`, `:bounty-settle`). Strips `:envelope-version` wire metadata before hashing."
  [event payer opts]
  (let [pproof (or (:principal-proof event) (get event "principal_proof"))]
    (boolean
     (and (string? payer)
          (str/starts-with? (str/lower-case payer) "echp1")
          (map? pproof)
          (let [unsigned-ev (reduce-kv assoc (sorted-map)
                                       (fressian/strip-untrusted-crypto-tags
                                        (dissoc event :sender :sender-pubkey-bytes :rng
                                                :signature "signature" :principal-proof "principal_proof"
                                                :protocol-version :dac
                                                :envelope-version "envelope-version" "envelope_version")))
                ev-bytes (fressian/encode-canonical unsigned-ev)
                dsa-prov (or (when (map? opts) (:dsa-provider opts)) (pqc/default-mldsa65-provider))]
            (true? (:ok? (principal/verify-principal-proof
                          payer ev-bytes pproof dsa-prov
                          {:context :tx :allow-v0? false}))))))))

(defn- verify-v2-on-deliver-transfer-sender
  "Verifies inner `:transfer` `:principal-proof` (including `0x04` `:multisig-mldsa65`) on
   `:on-deliver` events. Returns `{:ok? true :sender <effective-sender>}` or `{:ok? false}`."
  [v1-msg verified-sender opts]
  (let [raw-p (:payload v1-msg)
        payload (cond
                  (fressian/bytes? raw-p) raw-p
                  (sequential? raw-p) (seq->bytes raw-p)
                  :else nil)
        decoded (when (fressian/bytes? payload)
                  (or (try (let [v (fressian/decode-wire payload)]
                             (when (or (map? v) (record? v)) v))
                           (catch #?(:clj Exception :cljs :default) _ nil))
                      (try (let [v (fressian/decode payload)]
                             (when (or (map? v) (record? v)) v))
                           (catch #?(:clj Exception :cljs :default) _ nil))
                      (try (when-let [p-str (try (fressian/bytes->utf8 payload)
                                                 (catch #?(:clj Exception :cljs :default) _ nil))]
                             (edn/read-string {:default tagged-literal
                                               :readers {'bitecho.economy.account.Transfer account/map->Transfer
                                                         'bitecho.economy.account.AccountState account/map->AccountState}}
                                              p-str))
                           (catch #?(:clj Exception :cljs :default) _ nil))))
        raw-tx (when (map? decoded) (:transfer decoded))
        tx (when raw-tx
             (cond
               (tagged-literal? raw-tx) (:form raw-tx)
               (map? raw-tx) (reduce-kv assoc {} raw-tx)
               :else nil))
        tx-sender (when (map? tx) (:sender tx))
        pproof (when (map? tx) (or (:principal-proof tx) (get tx "principal_proof")))]
    (cond
      (not (map? tx))
      {:ok? true :sender verified-sender}

      (and (string? tx-sender) (str/starts-with? (str/lower-case (str/trim tx-sender)) "echp1"))
      (if (map? pproof)
        (let [unsigned-tx (reduce-kv assoc (sorted-map)
                                     (dissoc tx :signature :principal-proof "principal_proof"
                                             :envelope-version "envelope-version" "envelope_version"))
              tx-bytes (fressian/encode-canonical unsigned-tx)
              prov (or (when (map? opts) (:dsa-provider opts)) (pqc/default-mldsa65-provider))
              vres (principal/verify-principal-proof tx-sender tx-bytes pproof prov {:context :tx :allow-v0? false})]
          (if (:ok? vres)
            {:ok? true :sender (:principal-id vres)}
            {:ok? false}))
        {:ok? false})

      (string? tx-sender)
      (if (and (map? opts) (:require-pqc-identity? opts))
        {:ok? false}
        (let [sig (:signature tx)
              tx-sig-bytes (cond
                             (fressian/bytes? sig) sig
                             (and (sequential? sig) (seq sig)) (seq->bytes sig)
                             (and (string? sig) (not (str/blank? sig)))
                             (if (re-matches #"^[0-9a-fA-F]+$" sig)
                               (basalt/hex->bytes sig)
                               (fressian/utf8->bytes sig))
                             :else nil)
              tx-pk-bytes (try (basalt/hex->bytes tx-sender) (catch #?(:clj Exception :cljs :default) _ nil))
              unsigned-tx (reduce-kv assoc (sorted-map) (dissoc tx :signature))]
          (if (and tx-pk-bytes tx-sig-bytes (crypto/verify-canonical tx-pk-bytes unsigned-tx tx-sig-bytes))
            {:ok? true :sender tx-sender}
            {:ok? false})))

      :else
      {:ok? true :sender verified-sender})))

(defn- canon-agent-principal-id
  [s]
  (when (string? s)
    (principal/canonical-principal-id s {:allow-v0? true})))

(defn- echp1-str?
  [s]
  (and (string? s) (str/starts-with? (str/lower-case s) "echp1")))

(defn- v1-actor-proof-ok?
  [base-event actor opts default-non-v1]
  (if (echp1-str? actor)
    (verify-v2-event-principal-proof? base-event actor opts)
    default-non-v1))

(defn- valid-optional-bounty-id?
  [ev]
  (or (not (contains? ev :bounty-id))
      (let [bid (:bounty-id ev)]
        (and (string? bid) (not (str/blank? bid)) (not (re-find #"[\|\r\n]" bid))))))

(defn- validate-v2-agent-event
  "Enforces per-event semantic, DAC, & PQC `:principal-proof` invariants on a verified `:v 2`
   unwrapped agent event before returning it to the mesh/state-machine."
  [v1-msg verified-sender opts]
  (let [ev-type (:type v1-msg)
        protocol-ver (long (or (:protocol-version v1-msg) 1))
        base-event (assoc v1-msg :protocol-version protocol-ver)
        envelope-dac (:dac base-event)
        effective-epoch (or (when (map? opts) (:current-epoch opts)) (:epoch base-event))
        dac-ok? (if (nil? envelope-dac)
                  true
                  (and (integer? effective-epoch)
                       (let [dac-opts {:current-epoch effective-epoch
                                       :required-scope (when (map? opts) (:required-scope opts))
                                       :revoked-dac-ids (when (map? opts) (:revoked-dacs opts))
                                       :rotation-registry (when (map? opts) (:rotation-registry opts))}]
                         (boolean
                          (or (:ok? (data/verify-dac envelope-dac (assoc dac-opts :expected-agent-pubkey verified-sender)))
                              (when-let [alt-pk (or (:payer base-event) (:maintainer-pubkey base-event))]
                                (and (string? alt-pk)
                                     (not (str/starts-with? (str/lower-case alt-pk) "echp1"))
                                     (:ok? (data/verify-dac envelope-dac (assoc dac-opts :expected-agent-pubkey alt-pk))))))))))
        finalize (fn [ev eff-sender]
                   (-> ev
                       (dissoc :sender-pubkey-bytes :rng)
                       (assoc :sender eff-sender
                              :envelope-version 2
                              :rng (make-event-rng))))]
    (when dac-ok?
      (case ev-type
        :settle-intent
        (let [payer (:payer base-event)
              eff-payer (or payer verified-sender)
              receiver (:receiver base-event)
              amount (:amount base-event)]
          (when (and (v1-actor-proof-ok? base-event payer opts true)
                     (string? receiver)
                     (not (str/blank? receiver))
                     (not= eff-payer receiver)
                     (integer? amount)
                     (pos? amount))
            (finalize (assoc base-event :payer eff-payer) verified-sender)))

        :lock-intent
        (let [payer (:payer base-event)
              v1-payer? (echp1-str? payer)
              eff-payer (or payer verified-sender)
              receiver (:receiver base-event)
              amount (:amount base-event)
              deliverable-hash (or (:deliverable-hash base-event) (:puzzle-hash base-event))
              expires-epoch (:expires-epoch base-event)
              created-epoch (or (:created-epoch base-event) (:epoch base-event))
              take-bps-ok? (or (not (contains? base-event :take-bps))
                               (let [tb (:take-bps base-event)]
                                 (and (integer? tb)
                                      (<= 1 (long tb) burn/max-settlement-take-bps))))]
          (when (and (v1-actor-proof-ok? base-event payer opts true)
                     (valid-optional-bounty-id? base-event)
                     take-bps-ok?
                     (string? receiver)
                     (not (str/blank? receiver))
                     (not= eff-payer receiver)
                     (integer? amount)
                     (pos? amount)
                     (string? deliverable-hash)
                     (escrow/valid-deliverable-hash? deliverable-hash)
                     (integer? expires-epoch)
                     (or (not v1-payer?) (integer? (:created-epoch base-event)))
                     (if (some? created-epoch)
                       (and (integer? created-epoch) (> expires-epoch created-epoch))
                       (pos? expires-epoch)))
            (cond-> (finalize (assoc base-event :payer eff-payer) verified-sender)
              (and (not v1-payer?) (nil? (:created-epoch base-event)) (some? created-epoch))
              (assoc :created-epoch created-epoch))))

        :release-intent
        (let [escrow-id (:escrow-id base-event)
              preimage (:preimage base-event)
              payer-sig (:payer-signature base-event)]
          (when (and (string? escrow-id)
                     (not (str/blank? escrow-id))
                     (valid-optional-bounty-id? base-event)
                     (or (nil? preimage) (string? preimage))
                     (or (nil? payer-sig) (string? payer-sig)))
            (finalize base-event verified-sender)))

        :refund-intent
        (let [escrow-id (:escrow-id base-event)]
          (when (and (string? escrow-id) (not (str/blank? escrow-id)))
            (finalize base-event verified-sender)))

        :bounty-create
        (let [bounty-id (:bounty-id base-event)
              m-pub (or (:maintainer-pubkey base-event) (:payer base-event) verified-sender)
              m-canon (canon-agent-principal-id m-pub)
              gross (long (or (:gross-amount base-event) (:amount base-event) 0))]
          (when (and (v1-actor-proof-ok? base-event m-canon opts (some? m-canon))
                     (string? bounty-id) (not (str/blank? bounty-id)) (pos? gross))
            (finalize (assoc base-event :maintainer-pubkey m-pub) verified-sender)))

        :bounty-settle
        (let [reg (when (map? opts) (:rotation-registry opts))
              bounty-id (:bounty-id base-event)
              m-pub (or (:maintainer-pubkey base-event) verified-sender)
              m-canon (canon-agent-principal-id m-pub)
              b-pub (:builder-pubkey base-event)
              a-pub (:auditor-pubkey base-event)
              claim (:claim base-event)
              role-aliases (fn [& ids]
                             (reduce (fn [acc id]
                                       (if-let [als (principal/identity-alias-set id reg)]
                                         (into acc als)
                                         acc))
                                     #{}
                                     ids))
              m-als (when m-canon
                      (role-aliases m-canon verified-sender (get-in claim [:maintainer :pubkey])))
              b-als (when (principal/identity-alias-set b-pub reg)
                      (role-aliases b-pub (get-in claim [:builder :pubkey])))
              a-als (when (principal/identity-alias-set a-pub reg)
                      (role-aliases a-pub (get-in claim [:auditor :pubkey])))]
          (when (and (v1-actor-proof-ok? base-event m-canon opts (some? m-canon))
                     (string? bounty-id)
                     (not (str/blank? bounty-id))
                     (principal/identity-aliases-disjoint? b-als a-als)
                     (principal/identity-aliases-disjoint? m-als b-als)
                     (principal/identity-aliases-disjoint? m-als a-als)
                     (map? claim))
            (finalize (assoc base-event :maintainer-pubkey m-pub) verified-sender)))

        (:htlc-lock :htlc-claim :htlc-refund)
        (let [hid (:htlc-id base-event)
              actor (case ev-type :htlc-lock (:payer base-event) :htlc-claim (:caller base-event) nil)
              auth? (or (= :htlc-refund ev-type) (v1-actor-proof-ok? base-event actor opts true))
              eff-actor (or actor verified-sender)]
          (when (and auth? (string? hid) (not (str/blank? hid)))
            (finalize (cond-> base-event
                        (= :htlc-lock ev-type) (assoc :payer eff-actor)
                        (= :htlc-claim ev-type) (assoc :caller eff-actor))
                      verified-sender)))

        :query-chain-state
        (let [q-pk (or (:pubkey base-event) verified-sender)
              trimmed (when (string? q-pk) (str/trim q-pk))
              norm (when (and (string? trimmed) (not (str/blank? trimmed)))
                     (principal/normalize-principal trimmed {:allow-v0? true}))]
          (when (and (:ok? norm) (not= :bech32m-v0 (:format norm)))
            (finalize (assoc base-event :pubkey (str/lower-case trimmed)) verified-sender)))

        :signaling-burn
        (let [amt (or (:burn base-event) (:burn-amount base-event))]
          (when (or (nil? amt) (and (integer? amt) (pos? amt)))
            (finalize base-event verified-sender)))

        :reconfigure-membership
        (let [raw-rcpt (or (:receipt base-event) base-event)
              vals-coll (:validators raw-rcpt)
              mesh-coll (:mesh-nodes raw-rcpt)
              sig (:signature raw-rcpt)]
          (when (and (coll? vals-coll) (seq vals-coll) (some? mesh-coll)
                     (string? sig) (not (str/blank? sig)))
            (finalize base-event verified-sender)))

        :principal-rotate
        (let [rec (:record base-event)]
          (when (and (map? rec)
                     (string? (:prev-principal-id rec))
                     (string? (:new-principal-id rec))
                     (map? (:prev-proof rec))
                     (map? (:new-proof rec)))
            (finalize base-event verified-sender)))

        :artifact-blob-chunk-req
        (let [req-cid (:cid base-event)
              req-off (long (or (:offset base-event) 0))
              req-len (long (or (:length base-event) 196608))]
          (when (and (string? req-cid)
                     (re-matches #"^[0-9a-fA-F]{64}$" (str/trim req-cid))
                     (>= req-off 0)
                     (pos? req-len)
                     (<= req-len 262144))
            (-> base-event
                (dissoc :sender-pubkey-bytes :rng)
                (assoc :sender verified-sender
                       :envelope-version 2
                       :cid (str/lower-case (str/trim req-cid))
                       :offset req-off
                       :length req-len))))

        :register-home-set
        (let [raw-candidates (or (:candidates base-event) [])
              candidates (mapv (fn [c]
                                 (if (contains? c :node-id)
                                   (assoc c :node-id (rendezvous/normalize-home-node (:node-id c)))
                                   c))
                               raw-candidates)]
          (finalize (assoc base-event :candidates candidates) verified-sender))

        :on-deliver
        (let [od-res (verify-v2-on-deliver-transfer-sender base-event verified-sender opts)]
          (when (:ok? od-res)
            (finalize base-event (:sender od-res))))

        :submit-vouchers
        (let [vouchers (:vouchers base-event)
              norm-vouchers (when (and (sequential? vouchers) (seq vouchers))
                              (mapv (fn [v]
                                      (let [hn (rendezvous/normalize-home-node (:home-node v))]
                                        (when (and (string? hn) (not (str/blank? hn)))
                                          (assoc v :home-node hn))))
                                    vouchers))]
          (when (and (sequential? norm-vouchers)
                     (seq norm-vouchers)
                     (every? some? norm-vouchers)
                     (every? (fn [v]
                               (let [ack (if (record? v)
                                           v
                                           (try (rendezvous/map->DeliveryAck v)
                                                (catch #?(:clj Exception :cljs :default) _ nil)))]
                                 (and ack (rendezvous/verify-delivery-ack ack))))
                             norm-vouchers))
            (finalize (assoc base-event :vouchers norm-vouchers) verified-sender)))

        (let [eff-sender (if (and (= :p2p-link-bind ev-type) (string? (:sender base-event)))
                           (:sender base-event)
                           verified-sender)]
          (finalize base-event eff-sender))))))

(defn- project-v2-agent-event
  "Projects a verified `:v 2` Envelope into an agent event map (preserving Axiom L2 `:session/msg` `:kind` allowlist)."
  [env verified-sender]
  (when (and (map? env) (= 2 (:v env)) (map? (:body env)))
    (let [body (:body env)
          sender (or verified-sender (:from env))
          ep (or (:epoch body) (:epoch env))]
      (case (:t env)
        :rpc/call
        (if (= :bitecho.env2/agent-event (:op body))
          (let [inner (get-in body [:payload :event])]
            (when (and (map? inner) (contains? v2-generic-agent-event-types (:type inner)))
              (cond-> (assoc inner :envelope-version 2)
                (and (string? sender) (or (not= :p2p-link-bind (:type inner)) (nil? (:sender inner)))) (assoc :sender sender)
                (and (nil? (:subnet-id inner)) (:subnet env)) (assoc :subnet-id (:subnet env)))))
          (let [base (internal-call->v1-req (assoc body :t :rpc/call))]
            (cond-> (assoc base :envelope-version 2)
              (string? sender) (assoc :sender sender)
              (and (nil? (:ts-ms base)) (:ts-ms env)) (assoc :ts-ms (:ts-ms env))
              (:epoch env) (assoc :epoch (:epoch env))
              (:subnet env) (assoc :subnet-id (:subnet env)))))

        :gossip/msg
        (cond-> (if (= :receive-gossip (:kind body))
                  {:type :receive-gossip :subnet-id (:subnet body) :message (:body body) :envelope-version 2}
                  (merge (select-keys body [:msg-id :seq :body :key-epoch :suite-id :burn-amount])
                         {:type :broadcast :subnet-id (:subnet body) :envelope-version 2}))
          (string? sender) (assoc :sender sender :from sender)
          ep (assoc :epoch ep))

        :session/msg
        (let [k (:kind body)]
          (cond-> (merge (select-keys body [:session-id :counter :ciphertext :kem-ct :suite-id])
                         {:type (if (contains? valid-session-msg-kinds k) k :session-msg)
                          :envelope-version 2})
            (string? sender) (assoc :sender sender)))

        nil))))

(defn unwrap-authenticated-agent-event-detailed
  "Unwraps and verifies an authenticated `:v 2` agent envelope in a single bounded pass
   through `decode-inbound-wire-v1-or-v2` (`:agent-only? true`).
   Returns `{:ok? true :event ev :envelope env :verified-sender s :wire-version :v2 :effects [...]}`
   or `{:ok? false :error err :wire-version v :diagnose d :effects [...]}` (Rule 5)."
  ([raw-msg] (unwrap-authenticated-agent-event-detailed raw-msg nil))
  ([raw-msg opts]
   (let [fail-u (fn [err ver in-effs extra]
                  (let [d0 (when-not extra (first (filter #(or (fx/diagnose? %) (= :diagnose (:type %))) in-effs)))
                        d (if d0
                            (cond-> d0 (nil? (:reason d0)) (assoc :reason (or (:code d0) err)))
                            (merge {:fx/type :fx/diagnose :type :diagnose :reason err} extra))]
                    {:ok? false :error err :wire-version ver :diagnose d
                     :effects (if (and (seq in-effs) (not extra)) in-effs (conj (vec in-effs) d))}))]
     (try
       (let [m? (map? opts)
             inbound (decode-inbound-wire-v1-or-v2
                      raw-msg
                      {:envelope-v2-read? (if (and m? (contains? opts :envelope-v2-read?)) (boolean (:envelope-v2-read? opts)) true)
                       :agent-only? true
                       :net-uri (or (when m? (or (:net-uri opts) (:network-uri opts))) default-net-uri)
                       :channel (when m? (:channel opts))
                       :allow-v0? (boolean (when m? (:allow-v0? opts)))
                       :dsa-provider (when m? (:dsa-provider opts))})
             in-effs (vec (:effects inbound))
             in-ver (case (:wire-version inbound) (2 :v2) :v2 (1 :v1) :v1 (when (= :env2-v1-wire-retired (:error inbound)) :v1))
             env (when (and (:ok? inbound) (= 2 (:wire-version inbound))) (:envelope inbound))
             proj-ev (when (map? env) (project-v2-agent-event env (:verified-sender inbound)))]
         (if-not (map? proj-ev)
           (fail-u (or (:error inbound) :wire-malformed) in-ver in-effs nil)
           (let [ev-type (:type proj-ev)]
             (if-not (contains? allowed-agent-events ev-type)
               (fail-u :disallowed-agent-event :v2 in-effs {:event-type ev-type})
               (if-let [ev (validate-v2-agent-event proj-ev (:verified-sender inbound) opts)]
                 {:ok? true :event ev :envelope env
                  :verified-sender (:verified-sender inbound) :wire-version :v2 :effects in-effs}
                 (fail-u :invalid-agent-event :v2 in-effs {:event-type ev-type}))))))
       (catch #?(:clj Exception :cljs :default) e
         (fail-u :unwrap-agent-event-exception nil []
                 {:error #?(:clj (or (.getMessage e) (str e)) :cljs (or (.-message e) (str e)))}))))))

(defn unwrap-authenticated-agent-event
  "Compatibility shim delegating to `unwrap-authenticated-agent-event-detailed`.
   Returns sanitized event with bound `:sender` and `:envelope-version 2` if valid, or `nil`."
  [raw-msg & [opts]]
  (:event (unwrap-authenticated-agent-event-detailed raw-msg opts)))

;; =============================================================================
;; 7. BIP-061 Wave 2B: Shared Shell `:fx/crypto` Signing Boundary (`IShell` + `IKeyProvider`)
;; =============================================================================

(defn- crypto-payload->bytes
  [payload]
  (cond
    (fressian/bytes? payload) payload
    (string? payload) (fressian/utf8->bytes payload)
    (map? payload) (fressian/encode-canonical payload)
    :else nil))

(defn- sign-envelope-v2-via-key-provider
  "Signs unsigned Envelope v2 `unsigned` using an `IKeyProvider` / `IHybridKeyProvider`
   or PQC signer map, producing byte-identical `canonical-envelope-v2-bytes` to `sign-envelope-v2`."
  [unsigned key-provider alg dsa-provider]
  (let [v (validate-envelope-v2 unsigned {:from-wire? false})]
    (cond
      (not (:ok? v)) v
      (= :chain/consensus (:t unsigned)) {:ok? false :error :env2-consensus-uses-dtls-attestation}
      (and (map? key-provider) (some? (:signer-sk key-provider)))
      (sign-envelope-v2 unsigned key-provider {:dsa-provider dsa-provider})
      :else
      (let [hybrid? (and (satisfies? kp/IHybridKeyProvider key-provider)
                         (or (= :hybrid-ed25519-mldsa65 alg) (nil? alg)))
            eff-alg (if hybrid? :hybrid-ed25519-mldsa65 (or alg :ed25519))]
        (cond
          (not (satisfies? kp/IKeyProvider key-provider))
          {:ok? false :error :keystore-locked}

          (= :webauthn-locked (kp/security-tier key-provider))
          {:ok? false :error :keystore-locked}

          (not (contains? #{:ed25519 :hybrid-ed25519-mldsa65} eff-alg))
          {:ok? false :error :unsupported-signing-alg}

          :else
          (let [signer-pk (if hybrid? (kp/hybrid-public-key key-provider) (kp/public-key-bytes key-provider))
                pid-res (principal/derive-principal-id eff-alg signer-pk)]
            (if-not (:ok? pid-res)
              {:ok? false :error (:error pid-res)}
              (let [derived-pid (:principal-id pid-res)
                    existing-from (when (and (string? (:from unsigned)) (not (str/blank? (:from unsigned))))
                                    (str/lower-case (str/trim (:from unsigned))))]
                (if (and existing-from (not= existing-from (str/lower-case derived-pid)))
                  {:ok? false :error :env2-signer-from-mismatch}
                  (let [env-with-from (assoc (strip-wire-only-fields unsigned) :from derived-pid)
                        sb (envelope-v2-signing-bytes env-with-from)
                        ctx-res (when (:ok? sb) (principal/wrap-context-bytes (:context sb) (:bytes sb)))]
                    (cond
                      (not (:ok? sb)) sb
                      (not (:ok? ctx-res)) ctx-res
                      hybrid?
                      (let [sres (kp/sign-hybrid key-provider (:bytes ctx-res))]
                        (if-not (:ok? sres)
                          {:ok? false :error (if (= :hardware-unlock-required (:error sres)) :keystore-locked (or (:error sres) :crypto-sign-failed))}
                          {:ok? true
                           :alg :hybrid-ed25519-mldsa65
                           :envelope (assoc env-with-from
                                            :proof (normalize-proof-hex
                                                    (cond-> {:principal-id derived-pid
                                                             :signer-alg :hybrid-ed25519-mldsa65
                                                             :signer-pk signer-pk
                                                             :sig (select-keys sres [:sig-alg :ed25519-sig :mldsa65-sig])}
                                                      (:context sb) (assoc :context (:context sb)))))}))
                      :else
                      (let [sig (kp/sign key-provider (:bytes ctx-res))]
                        (cond
                          (and (map? sig) (false? (:ok? sig)))
                          {:ok? false :error (if (= :hardware-unlock-required (:error sig)) :keystore-locked (or (:error sig) :crypto-sign-failed))}
                          (fressian/bytes? sig)
                          {:ok? true
                           :alg :ed25519
                           :envelope (assoc env-with-from
                                            :proof (normalize-proof-hex
                                                    (cond-> {:principal-id derived-pid
                                                             :signer-alg :ed25519
                                                             :signer-pk signer-pk
                                                             :sig sig}
                                                      (:context sb) (assoc :context (:context sb)))))}
                          :else
                          {:ok? false :error :crypto-sign-failed})))))))))))))

(defn execute-crypto-effect
  "BIP-061 Wave 2B shared `.cljc` `:fx/crypto` shell executor for `JvmShell`, `NodeShell`,
   `BrowserShell`, and `SimShell`. Executes `:sign-envelope-v2`, `:sign-ed25519`, or `:sign-mldsa65`
   against `key-provider` and returns a typed `:crypto/done` or fail-closed `:crypto/failed` event."
  ([key-provider fx] (execute-crypto-effect key-provider fx {}))
  ([key-provider fx opts]
   (let [req-id (str (or (:req-id fx) ""))
         gcid (or (:genesis-cid fx) "0000000000000000000000000000000000000000000000000000000000000000")
         scope (or (:scope fx) :crypto)
         gen-num (long (or (:generation fx) 1))
         base {:ingress :shell :genesis-cid gcid :scope scope :req-id req-id :generation gen-num}
         fail-ev (fn [reason & [detail]]
                   (cond-> (assoc base :op :crypto/failed :reason reason :error reason)
                     (some? detail) (assoc :detail detail)))
         dsa-prov (or (:dsa-provider opts) (get-in fx [:opts :dsa-provider]) (pqc/default-mldsa65-provider))]
     (if (nil? key-provider)
       (fail-ev :keystore-locked)
       (try
         (case (:op fx)
           :sign-envelope-v2
           (let [unsigned-res (cond
                                (and (map? (:envelope fx)) (= 2 (:v (:envelope fx))))
                                {:ok? true :envelope (:envelope fx)}
                                (map? (:event fx))
                                (v1-event->envelope-v2 (:event fx) (:opts fx))
                                :else
                                {:ok? false :error :env2-malformed})]
             (if-not (:ok? unsigned-res)
               (fail-ev (or (:error unsigned-res) :env2-malformed))
               (let [sres (sign-envelope-v2-via-key-provider (:envelope unsigned-res) key-provider (:alg fx) dsa-prov)]
                 (if (:ok? sres)
                   (assoc base
                          :op :crypto/done
                          :signed-envelope (:envelope sres)
                          :result {:ok? true
                                   :alg (or (:alg sres) (:alg fx) :ed25519)
                                   :signed-envelope (:envelope sres)})
                   (fail-ev (or (:error sres) :crypto-sign-failed))))))

           :sign-ed25519
           (let [bs (crypto-payload->bytes (:payload fx))]
             (cond
               (not bs) (fail-ev :invalid-signing-payload)
               (not (satisfies? kp/IKeyProvider key-provider)) (fail-ev :keystore-locked)
               (= :webauthn-locked (kp/security-tier key-provider)) (fail-ev :keystore-locked)
               :else
               (let [sig (kp/sign key-provider bs)]
                 (if (fressian/bytes? sig)
                   (assoc base
                          :op :crypto/done
                          :signature sig
                          :result {:ok? true :alg :ed25519 :signature sig :sig-hex (bytes->lc-hex sig)})
                   (fail-ev (if (= :hardware-unlock-required (:error sig)) :keystore-locked (or (:error sig) :crypto-sign-failed)))))))

           :sign-mldsa65
           (let [bs (crypto-payload->bytes (:payload fx))]
             (cond
               (not bs) (fail-ev :invalid-signing-payload)
               (and (map? key-provider) (fressian/bytes? (or (:signer-sk key-provider) (:mldsa65-sk key-provider))))
               (let [sres (pqc/mldsa65-sign dsa-prov (or (:signer-sk key-provider) (:mldsa65-sk key-provider)) bs)]
                 (if (:ok? sres)
                   (assoc base
                          :op :crypto/done
                          :signature (:signature sres)
                          :result {:ok? true :alg :mldsa65 :signature (:signature sres) :sig-hex (bytes->lc-hex (:signature sres))})
                   (fail-ev (or (:error sres) :crypto-sign-failed))))
               (satisfies? kp/IHybridKeyProvider key-provider)
               (let [sres (kp/sign-hybrid key-provider bs)]
                 (if (:ok? sres)
                   (assoc base
                          :op :crypto/done
                          :signature (:mldsa65-sig sres)
                          :result {:ok? true :alg :mldsa65 :signature (:mldsa65-sig sres) :sig-hex (bytes->lc-hex (:mldsa65-sig sres))})
                   (fail-ev (or (:error sres) :crypto-sign-failed))))
               :else (fail-ev :keystore-locked)))

           (fail-ev :crypto-unsupported-op (str (:op fx))))
         (catch #?(:clj Throwable :cljs :default) e
           (fail-ev :crypto-provider-error (schema/err-msg e))))))))
