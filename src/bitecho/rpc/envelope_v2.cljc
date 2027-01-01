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
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.rpc.registry :as registry]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [fressian.lz4 :as flz4]))

;; =============================================================================
;; 1. Portable ShellDtlsAttestation & Closed 8-Family Envelope v2 Schema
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

(def envelope-v2-type-table
  "Closed 8-family Envelope v2 (`:v 2`) type registry (BIP-059 S5-1a & Item #15)."
  (let [p crypto/protocol-skew-policy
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
  (boolean (#{"dtls-attestation" "dtls_attestation"} (cond (keyword? k) (name k) (string? k) k))))

(defn- forbidden-wire-key?
  [k]
  (cond
    (keyword? k) (boolean (or (#{"crypto" "bitecho.shell"} (namespace k)) (reserved-wire-metadata-names (name k))))
    (string? k) (let [sl (str/lower-case (str/trim k))]
                  (boolean (or (str/starts-with? sl "crypto/") (str/starts-with? sl "bitecho.shell/")
                               (reserved-wire-metadata-names sl))))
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
          (if (forbidden-wire-key? k)
            (reduced {:key k :dtls? (dtls-attestation-key? k)})
            (some-> (find-forbidden-wire-metadata v (inc depth)) reduced)))
        nil x)
       (coll? x)
       (reduce (fn [_ item] (some-> (find-forbidden-wire-metadata item (inc depth)) reduced)) nil x)))))

(defn strip-wire-only-fields
  "Removes shell-local non-wire fields (such as `:dtls-attestation`, `:ingress`,
   `:generation`, `:network-generation`) before canonical Fressian encoding or
   signing so wire bytes and digests are strictly invariant."
  [env]
  (if (map? env)
    (apply dissoc env (into (or (get-in envelope-v2-type-table [(:t env) :wire-strip-keys]) #{})
                            [:dtls-attestation :ingress :generation :network-generation]))
    env))

(defn canonical-net-uri?
  "Validates a canonical config-derived network URI (`Axiom L2`): non-blank DNS/URI token,
   never nil, blank, whitespace, or wildcard `\"global\"`."
  [net]
  (and (schema/non-blank-str? net)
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
  (and (map? to) (= 2 (count to)) (contains? valid-to-kinds (:kind to))
       (schema/non-blank-str? (:id to)) (<= (count (:id to)) 256)))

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
        inv {:ok? false :error :env2-invalid-cap}
        bad-set? (fn [s pred] (or (not (set? s)) (> (count s) 16) (not (every? pred s))))]
    (cond
      (nil? cap) {:ok? true}
      (not (map? cap)) inv
      (some #(not (contains? allowed %)) (keys cap)) inv
      (and (contains? cap :min-v) (not (schema/pos-int-val? (:min-v cap)))) inv
      (and (contains? cap :max-v) (not (schema/pos-int-val? (:max-v cap)))) inv
      (and (contains? cap :min-v) (contains? cap :max-v) (> (long (:min-v cap)) (long (:max-v cap)))) inv
      (and (contains? cap :epoch) (not (schema/nat-int-val? (:epoch cap)))) inv
      (and (contains? cap :families) (bad-set? (:families cap) #(contains? envelope-v2-type-table %))) inv
      (and (contains? cap :suites) (bad-set? (:suites cap) #(or (keyword? %) (string? %)))) inv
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
            (not (schema/non-blank-str? (:subnet body))) (inv :subnet)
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

(defn- err-fx
  ([code] (err-fx code {}))
  ([code detail] {:ok? false :error code :effects [(fx/diag-fx code detail)]}))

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
   (let [fail err-fx]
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
       (let [t (:t env)
             fam-max (:max-hops (get envelope-v2-type-table t))
             eff-max (or (:max-hops env) fam-max)
             outer-allowed (if (= :chain/consensus t) (conj outer-allowed-keys :dtls-attestation) outer-allowed-keys)
             extra-outer (vec (remove #(contains? outer-allowed %) (keys env)))
             missing-outer (vec (remove #(contains? env %) outer-required-keys))
             cap-res (validate-cap-map (:cap env))
             ext-res (validate-ext-map (:ext env))]
         (cond
           (seq extra-outer) (fail :env2-unknown-key {:type t :extra extra-outer})
           (seq missing-outer) (fail :env2-missing-required-fields {:type t :missing missing-outer})
           (not (and (schema/non-blank-str? (:id env)) (<= (count (:id env)) 128))) (fail :env2-invalid-outer {:field :id})
           (not (canonical-net-uri? (:net env))) (fail :invalid-signing-domain {:net (:net env)})
           (not (valid-to-target? (:to env))) (fail :env2-invalid-outer {:field :to})
           (and (contains? env :wire-format) (not= "fressian-v2" (:wire-format env))) (fail :env2-invalid-outer {:field :wire-format :value (:wire-format env)})
           (and (contains? env :hop) (not (schema/nat-int-val? (:hop env)))) (fail :env2-invalid-outer {:field :hop :value (:hop env)})
           (and (contains? env :max-hops) (not (valid-max-hops? (:max-hops env) fam-max))) (fail :env2-invalid-outer {:field :max-hops :value (:max-hops env)})
           (and (contains? env :hop) (> (long (:hop env)) (long eff-max))) (fail :env2-hop-limit-exceeded {:hop (:hop env) :max-hops eff-max})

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
      (err-fx :env2-unknown-type {:type t})

      (not (canonical-net-uri? net))
      (err-fx :invalid-signing-domain {:net net})

      :else
      (let [unsigned (registry/canonicalize-call-payload (dissoc (strip-wire-only-fields env) :proof :hop))
            sb-res (principal/signing-bytes tag net unsigned)]
        (if (:ok? sb-res)
          {:ok? true :bytes (:bytes sb-res) :domain-tag tag :context (:context (get envelope-v2-type-table t))}
          (err-fx (:error sb-res) {:net net}))))))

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
           (let [cur-hop (schema/long0 (:hop env))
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
              (map? v) (reduce-kv #(assoc %1 %2 (norm-val %3)) {} v)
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
       (= :chain/consensus (:t env)) (err-fx :env2-consensus-uses-dtls-attestation)
       :else
       (let [pid-res (principal/derive-principal-id (:signer-alg signer) (:signer-pk signer))]
         (if-not (:ok? pid-res)
           (err-fx (:error pid-res))
           (let [derived-pid (:principal-id pid-res)
                 existing-from (when (schema/non-blank-str? (:from env)) (str/lower-case (str/trim (:from env))))]
             (if (and existing-from (not= existing-from (str/lower-case derived-pid)))
               (err-fx :env2-signer-from-mismatch {:expected derived-pid :actual (:from env)})
               (let [env-with-from (assoc (strip-wire-only-fields env) :from derived-pid)
                     sb (envelope-v2-signing-bytes env-with-from)]
                 (if-not (:ok? sb)
                   sb
                   (let [pres (principal/sign-principal-proof (assoc signer :context (:context sb)) (:bytes sb) (or dsa-provider (pqc/default-mldsa65-provider)))]
                     (if-not (:ok? pres)
                       (err-fx (:error pres))
                       {:ok? true :envelope (assoc env-with-from :proof (normalize-proof-hex (:proof pres)))}))))))))))))

(defn verify-envelope-v2
  "Verifies a signed Envelope v2 against its `:from` principal, per-family domain-tag,
   `expected-net`, and per-family `:context`."
  ([env] (verify-envelope-v2 env {}))
  ([env {:keys [expected-net dsa-provider allow-v0? from-wire?] :or {allow-v0? false from-wire? true}}]
   (let [v (validate-envelope-v2 env {:from-wire? from-wire?})
         err err-fx]
     (cond
       (not (:ok? v)) v
       (and (some? expected-net) (not= expected-net (:net env))) (err :env2-net-mismatch {:expected expected-net :actual (:net env)})
       (= :chain/consensus (:t env)) (err :env2-consensus-requires-dtls-attestation {})
       (not (schema/non-blank-str? (:from env))) (err :env2-missing-sender {})
       (not (map? (:proof env))) (err :env2-missing-proof {})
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

(defn check-predecoded-map-bounds
  "Pure iterative structural and payload-size guard for pre-decoded map callers of
   `decode-envelope-v2-wire` (`Axiom 2880 L2` / `Prism 155 L2`).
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
     (let [kind (if (keyword? (:type msg)) (:type msg) :consensus)
           raw-ep (or (:epoch msg) (get-in msg [:block :epoch]) (get-in msg [:vote :epoch]))
           ep (if (schema/nat-int-val? raw-ep) (long raw-ep) 0)
           raw-view (:view msg)
           view (if (schema/nat-int-val? raw-view) (long raw-view) ep)
           bcid (str (or (:block-cid msg) (get-in msg [:block :hash]) (get-in msg [:vote :block-hash]) ""))
           raw-id (str (or id (str "dtls-" (name kind) "-" ep "-" (subs bcid 0 (min 12 (count bcid))))))
           safe-id (if (> (count raw-id) 128) (subs raw-id 0 128) raw-id)]
       {:v 2
        :t :chain/consensus
        :id safe-id
        :net (if (canonical-net-uri? net-uri) net-uri default-net-uri)
        :to {:kind :validator :id (if (schema/non-blank-str? to-id) to-id "peers")}
        :body {:epoch ep :view view :kind kind :block-cid bcid :payload msg}}))))

(defn encode-dtls-consensus-v2
  "Wraps `msg` via `wrap-dtls-consensus-v2` and encodes to canonical Fressian wire bytes."
  ([msg] (encode-dtls-consensus-v2 msg {}))
  ([msg opts]
   (fressian/encode-wire (strip-wire-only-fields (wrap-dtls-consensus-v2 msg opts)))))

(def consensus-wire-decode-opts
  "Bounded decode options for DTLS-attested consensus frames and large RPC chunk replies."
  {:class :cas-chunk :max-raw-bytes flz4/max-wire-decompressed-bytes
   :max-decompressed-bytes flz4/max-wire-decompressed-bytes
   :max-depth 64 :max-nodes 131072 :max-collection-len 65536 :allow-backrefs? false})

(def ^:private wire-bound-opt-keys
  [:class :max-raw-bytes :max-decompressed-bytes :max-depth :max-nodes :max-collection-len])

(defn decode-envelope-v2-wire
  "BIP-062 Wave 1: Pure single-entry strict Envelope v2 wire decoder & verifier:
   - Accepts raw Fressian bytes (PREFERRED) or a pre-decoded map.
   - Enforces zero-backref bounded Fressian decode (`:allow-backrefs? false`), polyglot
     rejection (`:env2-polyglot-rejected`), and fail-closed non-v2 rejection
     (`:env2-v1-wire-retired`) with counted `:fx/diagnose` effects.
   - Enforces channel, PQC signature or DTLS attestation, and `:record/put` admission gates
     **by default** unless explicit `:verify? false` is passed in `opts` (`BIP-072B R5a`)."
  ([raw-or-map] (decode-envelope-v2-wire raw-or-map {}))
  ([raw-or-map {:keys [verify? envelope-v2-read? net-uri allow-v0? dsa-provider
                       dtls-attestation enforce-dtls-attestation?
                       allow-record-put? channel class max-raw-bytes]
                :or {envelope-v2-read? true
                     allow-v0? false}
                :as opts}]
   (let [opts-m (if (map? opts) opts {})
         opt-verify? (= :optional verify?)
         do-verify? (not (false? verify?))
         eff-net (or net-uri default-net-uri)
         err err-fx
         bound-opts (select-keys opts-m wire-bound-opt-keys)
         decode-opts (cond
                       (dtls-attestation? dtls-attestation) consensus-wire-decode-opts
                       (seq bound-opts) (assoc bound-opts :allow-backrefs? false)
                       :else {:class :cas-chunk :allow-backrefs? false})
         decoded-res
         (let [bytes? (fressian/bytes? raw-or-map)
               dec-res (when bytes? (fressian/decode-wire-bounded raw-or-map decode-opts))
               val (if bytes? (:value dec-res) raw-or-map)
               stats (when bytes? (:stats dec-res))]
           (cond
             (and bytes? (not (:ok? dec-res))) dec-res
             (not (map? val)) (err :wire-malformed {:detail :not-map})
             (polyglot-map? val) (err :env2-polyglot-rejected {})
             (not= 2 (get val :v)) (err :env2-v1-wire-retired {:wire-version :v1})
             :else
             (let [cas-b? (cas-chunk-wire-budget-envelope? val)
                   std-max (:standard fressian/wire-class-max-bytes)
                   b-res (if bytes?
                           (let [raw-len (fressian/count-bytes raw-or-map)
                                 decomp (schema/long0 (:decompressed-bytes stats))]
                             (if (and (not (dtls-attestation? dtls-attestation))
                                      (nil? max-raw-bytes) (not= :cas-chunk class) (not cas-b?)
                                      (or (> raw-len std-max) (> decomp std-max)))
                               (err :wire-size-exceeded {:size (max raw-len decomp) :max std-max})
                               {:ok? true :stats stats}))
                           (check-predecoded-map-bounds
                            val
                            (assoc (select-keys fressian/default-bounded-decode-opts [:max-depth :max-nodes :max-collection-len])
                                   :max-payload-bytes (if cas-b? (:cas-chunk fressian/wire-class-max-bytes) std-max))))]
               (if-not (:ok? b-res)
                 b-res
                 (let [v-res (validate-envelope-v2 val {:from-wire? true})]
                   (if (:ok? v-res)
                     {:ok? true :wire-version 2 :type (:t (:envelope v-res))
                      :envelope (:envelope v-res) :stats (:stats b-res)}
                     v-res))))))]
     (cond
       (not (:ok? decoded-res)) decoded-res
       (not do-verify?) decoded-res
       (and opt-verify?
            (nil? (:proof (:envelope decoded-res)))
            (not (schema/non-blank-str? (:from (:envelope decoded-res)))))
       decoded-res
       (not (true? envelope-v2-read?)) (err :env2-read-disabled {:type (get-in decoded-res [:envelope :t])})
       :else
       (let [env (:envelope decoded-res)
             consensus? (= :chain/consensus (:t env))
             enforced-att? (and consensus? (true? enforce-dtls-attestation?)
                                (dtls-attestation? dtls-attestation) (integer? (:term dtls-attestation)))
             chan-res (cond
                        (and (= :record/put (:t env)) (not (true? allow-record-put?)))
                        (err :env2-record-put-unsupported {:id (:id env) :from (:from env)})

                        (and (= :rpc/call (:t env)) (some? channel))
                        (validate-rpc-call-channel (get-in env [:body :op]) channel)

                        :else {:ok? true})]
         (if-not (:ok? chan-res)
           chan-res
           (let [ver-res (cond
                           enforced-att?
                           (validate-envelope-v2 (attach-dtls-attestation env dtls-attestation)
                                                 {:from-wire? false :require-dtls-attestation? true})

                           (and consensus? (not (map? (:proof env))))
                           (err :env2-consensus-unverified {:id (:id env) :from (:from env)})

                           :else
                           (verify-envelope-v2 env {:expected-net (if (and opt-verify? (nil? net-uri)) (:net env) eff-net)
                                                    :allow-v0? allow-v0? :dsa-provider dsa-provider}))]
             (if-not (:ok? ver-res)
               ver-res
               (if (and (not enforced-att?) (not (true? allow-v0?))
                        (not (principal/pqc-signer-alg? (:signer-alg ver-res))))
                 (err :env2-pqc-signer-required {:from (:from (:envelope ver-res)) :signer-alg (:signer-alg ver-res)})
                 (let [verified-env (:envelope ver-res)]
                   {:ok? true :wire-version 2 :type (:t verified-env) :envelope verified-env
                    :verified-sender (or (:principal-id ver-res) (:from verified-env)) :effects []}))))))))))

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
;; 5. Canonical Outbound Agent Event -> Envelope v2 Builder
;; =============================================================================

(defn- agent-event->envelope-v2
  "Pure builder converting an outbound agent event map into an unsigned canonical
   Envelope v2 (`:v 2`) Outer Header + Typed `:body` map."
  [event opts]
  (let [unsup {:ok? false :error :env2-unsupported-v1-event}]
    (if-not (map? event)
      unsup
      (let [opts (if (map? opts) opts {})
            ev-type (or (:type event) (:bitecho/type event))
            net-uri (or (:net-uri opts) (:network-uri opts) default-net-uri)
            peer-id (when (schema/non-blank-str? (:peer-id opts)) (:peer-id opts))
            eff-cap (or (when (map? (:cap opts)) (:cap opts)) {:min-v 1 :max-v 2})
            epoch (or (:epoch opts) (:epoch event))
            ts-ms (or (:ts-ms opts) (:ts-ms event))
            nbs? schema/non-blank-str?
            ok (fn [fam id to sub body]
                 {:ok? true :family fam
                  :envelope (cond-> {:v 2 :t fam :id id :net net-uri
                                     :to (or (:to opts) to) :cap eff-cap :body body}
                              (nbs? sub) (assoc :subnet sub)
                              (schema/nat-int-val? epoch) (assoc :epoch (long epoch))
                              (schema/nat-int-val? ts-ms) (assoc :ts-ms (long ts-ms)))})]
        (cond
          (contains? #{:rpc-req :peer-rpc-req} ev-type)
          (let [req-id (or (:req-id event) (:id event)) op (:op event)]
            (if (and (nbs? req-id) (keyword? op))
              (ok :rpc/call req-id {:kind :validator :id (or peer-id "any")} (:subnet-id event)
                  (cond-> (merge {:id req-id :op op :payload (if (map? (:payload event)) (:payload event) {})}
                                 (select-keys event [:grant :payment :voucher]))
                    (schema/nat-int-val? (:ts-ms event)) (assoc :ts-ms (long (:ts-ms event)))
                    (some? (:dedup-id event)) (assoc :idem-key (:dedup-id event))
                    (map? (:meta event)) (assoc :meta (:meta event))))
              unsup))

          (contains? #{:rpc-res :peer-rpc-res} ev-type)
          (let [req-id (or (:req-id event) (:in-reply-to event)) op (:op event)]
            (if (and (nbs? req-id) (keyword? op) (boolean? (:ok? event)))
              (ok :rpc/reply req-id {:kind :peer :id (or peer-id "reply")} (:subnet-id event)
                  (merge {:in-reply-to req-id :op op :ok? (:ok? event)}
                         (select-keys event [:data :error :settlement-receipt :diagnose])))
              unsup))

          (= :broadcast ev-type)
          (let [subnet (or (:subnet-id event) (:subnet event))
                body-val (:body event)
                msg-id (or (:msg-id event) (canonical-gossip-content-id body-val))
                bseq (:seq event)]
            (if (and (nbs? subnet) (nbs? msg-id) (schema/nat-int-val? bseq) (some? body-val))
              (ok :gossip/msg msg-id {:kind :subnet :id subnet} subnet
                  (cond-> (merge {:subnet subnet :msg-id msg-id :seq (long bseq) :body body-val}
                                 (select-keys event [:key-epoch :suite-id :burn-amount]))
                    (schema/nat-int-val? (:epoch event)) (assoc :epoch (long (:epoch event)))))
              unsup))

          (= :receive-gossip ev-type)
          (let [subnet (or (:subnet-id event) (:subnet event))
                msg (:message event)
                msg-id (when (map? msg) (canonical-gossip-content-id msg))
                bseq (long (or (:seq event) (:seq msg) 0))]
            (if (and (nbs? subnet) (nbs? msg-id) (map? msg))
              (ok :gossip/msg msg-id {:kind :subnet :id subnet} subnet
                  (cond-> {:subnet subnet :msg-id msg-id :seq bseq :body msg :kind :receive-gossip}
                    (some? (:burn-amount msg)) (assoc :burn-amount (:burn-amount msg))
                    (schema/nat-int-val? (:epoch event)) (assoc :epoch (long (:epoch event)))))
              unsup))

          (= :record-put ev-type)
          (let [subnet (:pointer/subnet event) path (:pointer/path event) rseq (:pointer/seq event)]
            (if (and (nbs? subnet) (nbs? path) (schema/pos-int-val? rseq))
              (ok :record/put (or (:id event) (str subnet ":" path ":" rseq)) {:kind :subnet :id subnet} subnet
                  (cond-> {:subnet subnet :path path :seq (long rseq) :target-cid (:pointer/target event)}
                    (some? (:pointer/mode event)) (assoc :mode (:pointer/mode event))
                    (some? (:pointer/leader-term event)) (assoc :leader-term (:pointer/leader-term event))))
              unsup))

          (contains? valid-session-msg-kinds ev-type)
          (let [sid (:session-id event) ctr (:counter event) ct (:ciphertext event)]
            (if (and (nbs? sid) (schema/nat-int-val? ctr) (some? ct))
              (ok :session/msg (or (:id event) (str sid ":" ctr)) {:kind :peer :id (or peer-id sid)} (:subnet-id event)
                  (merge {:session-id sid :counter (long ctr) :ciphertext ct :kind ev-type}
                         (select-keys event [:kem-ct :suite-id])))
              unsup))

          (= :tx-intent ev-type)
          (let [tx-id (:tx-id event) sender (:sender event) ops (:ops event) nonce (:nonce event)]
            (if (and (nbs? tx-id) (nbs? sender) (vector? ops) (seq ops) (schema/nat-int-val? nonce))
              (ok :tx/intent tx-id {:kind :validator :id (or peer-id "any")} (:subnet-id event)
                  (cond-> {:tx-id tx-id :sender sender :ops ops :nonce (long nonce)}
                    (some? (:fee-ech event)) (assoc :fee-ech (:fee-ech event))))
              unsup))

          (contains? v2-generic-agent-event-types ev-type)
          (let [clean-ev (cond-> (dissoc event :rng :sender-pubkey-bytes)
                           (and (= :on-deliver ev-type) (sequential? (:payload event)))
                           (assoc :payload
                                  #?(:clj (byte-array (map unchecked-byte (:payload event)))
                                     :cljs (js/Uint8Array.from (clj->js (map #(bit-and (int %) 0xff) (:payload event)))))))
                req-id (or (some #(when (nbs? %) %) [(:id event) (:req-id event) (:nonce event)])
                           (canonical-gossip-content-id clean-ev))]
            (ok :rpc/call req-id {:kind :validator :id (or peer-id "any")} (:subnet-id event)
                {:id req-id :op :bitecho.env2/agent-event :payload {:event clean-ev}}))

          :else unsup)))))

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
         gossip-cid (canonical-gossip-content-id gossip-body)
         mk (fn [t id tk tid body] {:v 2 :t t :id id :net "devnet.bitecho.org" :to {:kind tk :id tid} :body body})]
     (case family
       :rpc/call (mk :rpc/call "call-001" :validator "ns1" {:id "call-001" :op :chain-state :payload {:local-only? true} :ts-ms 1797900000000})
       :rpc/reply (mk :rpc/reply "reply-001" :peer "echp1caller" {:in-reply-to "call-001" :op :chain-state :ok? true :data {:epoch ep}})
       :tx/intent (mk :tx/intent cid0 :validator "node1" {:tx-id cid0 :sender "echp1sender" :ops [{:op :transfer :amount 10}] :nonce 1})
       :record/put (mk :record/put "rec-001" :subnet "bitecho.org/dev"
                       {:subnet "bitecho.org/dev" :path "plans/test.edn" :seq 1
                        :target-cid cid0 :mode :full :leader-term 1 :retention-policy :retention/archive})
       :gossip/msg (mk :gossip/msg gossip-cid :broadcast "chat/simon-nexus-axiom"
                       {:subnet "chat/simon-nexus-axiom" :msg-id gossip-cid :seq 1 :body gossip-body})
       :session/msg (mk :session/msg "sess-01-1" :peer "echp1peer" {:session-id "sess-01" :counter 1 :ciphertext "01020304" :kind :data})
       :chain/consensus (mk :chain/consensus "cons-001" :validator "node1" {:epoch ep :view 1 :kind :vote :block-cid cid1})
       :cas/chunk (mk :cas/chunk "chunk-001" :validator "ns1" {:cid hello-cid :offset 0 :bytes hello-hex :total-bytes 5})
       nil))))

(def golden-vectors
  "Deterministic cross-runtime canonical Envelope v2 golden vectors verified byte-identically on JVM and CLJS (`GV-ENV2-01..04`)."
  (let [s #(sample-envelope-v2 % {:epoch 331000})]
    (mapv (fn [[id desc fam sha]] {:id id :kind :env2 :desc desc :envelope (s fam) :expected-sha256 sha})
          [["GV-ENV2-01" "Canonical S5 Envelope v2 :rpc/call" :rpc/call "c9ab9f9a059882d1f727855bd91f845432b42b97745b130b1f4e5e02410611af"]
           ["GV-ENV2-02" "Canonical S5 Envelope v2 :record/put (:mode :full, S5b aligned)" :record/put "317e79173a882399ed399bf6614c52cd278089b1b11bfeea62e58f59eef81663"]
           ["GV-ENV2-03" "Canonical S5 Envelope v2 :chain/consensus (:dtls-attestation strip invariance)" :chain/consensus "02d727fcd96004922e67cea4d95fa2aaec371d58cffe6035dfb91c1f186535fe"]
           ["GV-ENV2-04" "Canonical S5 Envelope v2 :cas/chunk" :cas/chunk "3fe255719d79abdbad0bcfe9f1333a8d2bbc124a1aa2336b5a932d1a489daa85"]])))

(defn verify-golden-vector
  "Verifies a single canonical Envelope v2 golden vector: validation + strip invariance + canonical SHA-256."
  [{:keys [id kind envelope expected-sha256]}]
  (case kind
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
  (let [s #(sample-envelope-v2 % {:epoch 331000})
        a64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        v (fn [id kind env sha] {:id id :kind kind :envelope env :expected-sha256 sha})]
    [(v "GV-ENV2-01" :env2-wire (assoc-in (s :rpc/call) [:body :voucher] {:dac-id "dac-01" :seq 1 :nonce "n-01"}) "5ee6a13cb4ff256e621fcf8c0a0dc92d8c45774e3a57ce1f6bf1e74283d3f2b2")
     (v "GV-ENV2-02" :env2-wire (s :record/put) "317e79173a882399ed399bf6614c52cd278089b1b11bfeea62e58f59eef81663")
     (v "GV-ENV2-03" :env2-wire (update (s :record/put) :body merge {:mode :delta :prev-cid a64 :anchor-cid a64 :chain-depth 1 :target-cid nil}) "a28fbbaf80bfaaecb6209542be4cd5f008e266ccfa012be7c3a30656e4a6da34")
     (v "GV-ENV2-04" :env2-consensus (s :chain/consensus) "02d727fcd96004922e67cea4d95fa2aaec371d58cffe6035dfb91c1f186535fe")
     (v "GV-ENV2-05" :env2-wire (s :cas/chunk) "3fe255719d79abdbad0bcfe9f1333a8d2bbc124a1aa2336b5a932d1a489daa85")
     (v "GV-ENV2-06" :env2-wire (s :rpc/reply) "007edb8c1ccd59ccefc627e3cc380820770610c65d27f0764aa239882f10263f")
     (v "GV-ENV2-07" :env2-wire (s :tx/intent) "a4bae675c3e9964faccc489b4328e39e507c559cdf2d73e6a91b32b1a64fd6dd")
     (v "GV-ENV2-08" :env2-wire (s :gossip/msg) "08cce135c14966cc20cc7eaf3428fe9a1bed66d8fbb73f4f6cf2c603efb84e69")
     (v "GV-ENV2-09" :env2-wire (s :session/msg) "b74993a8c7b0eff4445203a6b244bc1e47c485bf6e431039fa3414c5cfa3b5ae")
     (v "GV-ENV2-10" :env2-signed (assoc (s :rpc/call) :cap {:min-v 1 :max-v 2} :ext {:x-trace "gv10"}) "e71d6b2a037d3b73c86f46d01152b7745105c4674c39f44dadb9f73904708867")
     {:id "GV-ENV2-11" :kind :env2-v1-retired}
     {:id "GV-ENV2-12" :kind :env2-negative}]))

(defn verify-s5-golden-vector
  "Verifies a single `s5-golden-vectors` entry (`GV-ENV2-01..12`) deterministically on JVM & CLJS."
  [{:keys [id kind envelope expected-sha256]}]
  (case kind
    :env2-wire
    (let [bs (canonical-envelope-v2-bytes envelope)
          dec (decode-envelope-v2-wire bs {:class :standard :verify? false})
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

    :env2-v1-retired
    (let [r1 (decode-envelope-v2-wire (fressian/encode-canonical {:type :keepalive :nonce "v1"}) {})]
      {:ok? (boolean (and (false? (:ok? r1))
                          (= :env2-v1-wire-retired (:error r1))
                          (some #(= :env2-v1-wire-retired (:code %)) (:effects r1))))
       :id id})

    :env2-negative
    (let [rp (sample-envelope-v2 :record/put {:epoch 331000})]
      {:ok? (every? #(not (:ok? (validate-envelope-v2 % {:from-wire? true})))
                    [(assoc rp :v 3) (assoc-in rp [:body :mode] :put)
                     (assoc-in rp [:body :path] "../escape") (assoc rp :rogue 1)])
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

(defn verify-peer-fingerprint?
  "Verifies actual DTLS peer fingerprint against expected fingerprint.
   Strictly fail-closed: returns false if either is nil, blank, or invalid."
  [expected actual]
  (boolean
   (when (and expected actual)
     (try (= (normalize-fingerprint expected) (normalize-fingerprint actual))
          (catch #?(:clj Exception :cljs :default) _ false)))))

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
  "Pure outbound Envelope v2 wrapper returning
   `{:ok? true :envelope <v2-map> :wire-version :v2 :family <kw>}` on success, or
   `{:ok? false :envelope nil :wire-version nil :error <kw> :reason <kw> :diagnose <map>}`
   fail-closed when PQC signer is missing or signing fails (NEVER falls back to `:v 1`)."
  [event _agent-pubkey-hex _agent-privkey-bytes & [dac opts]]
  (let [opts-m (if (map? opts) opts {})
        fail (fn [reason]
               {:ok? false :envelope nil :wire-version nil
                :error reason :reason reason
                :diagnose {:fx/type :fx/diagnose :reason reason :detail reason}})
        ev (if (and (some? dac) (map? event) (nil? (:dac event)))
             (assoc event :dac dac)
             event)
        signer (or (:mldsa65-signer opts-m) (:signer opts-m))
        conv (agent-event->envelope-v2 ev opts-m)]
    (cond
      (not (:ok? conv)) (fail (:error conv))
      (not (and (map? signer) (keyword? (:signer-alg signer)) (some? (:signer-pk signer)) (some? (:signer-sk signer))))
      (fail :env2-missing-signer)
      (and (not (true? (:allow-v0? opts-m))) (not (principal/pqc-signer-alg? (:signer-alg signer))))
      (fail :env2-pqc-signer-required)
      :else
      (let [from-pid (or (:from opts-m) (:principal-id (principal/derive-principal-id (:signer-alg signer) (:signer-pk signer))))]
        (if-not (schema/non-blank-str? from-pid)
          (fail :env2-invalid-signer-principal)
          (let [sres (sign-envelope-v2 (assoc (:envelope conv) :from from-pid) signer opts-m)]
            (if-not (:ok? sres)
              (fail (or (:error sres) :env2-sign-failed))
              (let [signed-env (:envelope sres)
                    vres (validate-envelope-v2 signed-env {:from-wire? true})]
                (if-not (:ok? vres)
                  (fail (or (:error vres) :env2-invalid-signed-envelope))
                  {:ok? true :envelope signed-env :wire-version :v2 :family (:family conv)})))))))))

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
   `:on-deliver` events. Decodes strictly via `fressian/decode-wire-bounded` (BIP-072A R3:
   zero unbounded `fressian/decode` or `edn/read-string` fallbacks).
   Returns `{:ok? true :sender <effective-sender>}` or `{:ok? false ...}`."
  [v1-msg verified-sender opts]
  (let [raw-p (:payload v1-msg)]
    (if (nil? raw-p)
      {:ok? true :sender verified-sender}
      (let [payload (cond
                      (fressian/bytes? raw-p) raw-p
                      (sequential? raw-p) (seq->bytes raw-p)
                      :else nil)
            dec-res (when (fressian/bytes? payload)
                      (fressian/decode-wire-bounded payload :cas-chunk))]
        (if-not (:ok? dec-res)
          (assoc dec-res :ok? false :error (or (:error dec-res) :invalid-wire-payload))
          (let [v (:value dec-res)
                raw-tx (when (map? v) (:transfer v))
                tx (when (map? raw-tx) (reduce-kv assoc {} raw-tx))
                tx-sender (:sender tx)
                pproof (or (:principal-proof tx) (get tx "principal_proof"))]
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
                                     (schema/non-blank-str? sig)
                                     (if (re-matches #"^[0-9a-fA-F]+$" sig)
                                       (basalt/hex->bytes sig)
                                       (fressian/utf8->bytes sig))
                                     :else nil)
                      tx-pk-bytes (try (basalt/hex->bytes tx-sender) (catch #?(:clj Exception :cljs :default) _ nil))
                      unsigned-tx (reduce-kv assoc (sorted-map) (dissoc tx :signature))]
                  (if (and tx-pk-bytes tx-sig-bytes (:ok? (principal/verify tx-pk-bytes unsigned-tx tx-sig-bytes)))
                    {:ok? true :sender tx-sender}
                    {:ok? false})))

              :else
              {:ok? true :sender verified-sender})))))))

(defn- canon-agent-principal-id
  [s]
  (when (string? s)
    (principal/canonical-principal-id s {:allow-v0? true})))

(defn- echp1-str?
  [s]
  (and (string? s) (str/starts-with? (str/lower-case s) "echp1")))

(defn- valid-optional-bounty-id?
  [{:keys [bounty-id] :as ev}]
  (or (not (contains? ev :bounty-id))
      (and (schema/non-blank-str? bounty-id) (not (re-find #"[\|\r\n]" bounty-id)))))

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
                                       :revocation-ids (when (map? opts) (:revocation-ids opts))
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
        (let [{:keys [payer receiver amount]} base-event
              eff-payer (or payer verified-sender)]
          (when (and (or (not (echp1-str? payer)) (verify-v2-event-principal-proof? base-event payer opts))
                     (schema/non-blank-str? receiver) (not= eff-payer receiver)
                     (integer? amount) (pos? amount))
            (finalize (assoc base-event :payer eff-payer) verified-sender)))

        :lock-intent
        (let [{:keys [payer receiver amount expires-epoch]} base-event
              echp1-payer? (echp1-str? payer)
              eff-payer (or payer verified-sender)
              deliverable-hash (or (:deliverable-hash base-event) (:puzzle-hash base-event))
              created-epoch (or (:created-epoch base-event) (:epoch base-event))
              tb (:take-bps base-event)]
          (when (and (or (not echp1-payer?) (verify-v2-event-principal-proof? base-event payer opts))
                     (valid-optional-bounty-id? base-event)
                     (or (not (contains? base-event :take-bps))
                         (and (integer? tb) (<= 1 (long tb) burn/max-settlement-take-bps)))
                     (schema/non-blank-str? receiver) (not= eff-payer receiver)
                     (integer? amount) (pos? amount)
                     (string? deliverable-hash) (escrow/valid-deliverable-hash? deliverable-hash)
                     (integer? expires-epoch)
                     (or (not echp1-payer?) (integer? (:created-epoch base-event)))
                     (if (some? created-epoch)
                       (and (integer? created-epoch) (> expires-epoch created-epoch))
                       (pos? expires-epoch)))
            (cond-> (finalize (assoc base-event :payer eff-payer) verified-sender)
              (and (not echp1-payer?) (nil? (:created-epoch base-event)) (some? created-epoch))
              (assoc :created-epoch created-epoch))))

        :release-intent
        (let [{:keys [escrow-id preimage payer-signature]} base-event]
          (when (and (schema/non-blank-str? escrow-id)
                     (valid-optional-bounty-id? base-event)
                     (or (nil? preimage) (string? preimage))
                     (or (nil? payer-signature) (string? payer-signature)))
            (finalize base-event verified-sender)))

        :refund-intent
        (when (schema/non-blank-str? (:escrow-id base-event)) (finalize base-event verified-sender))

        :bounty-create
        (let [m-pub (or (:maintainer-pubkey base-event) (:payer base-event) verified-sender)
              m-canon (canon-agent-principal-id m-pub)]
          (when (and m-canon
                     (or (not (echp1-str? m-canon)) (verify-v2-event-principal-proof? base-event m-canon opts))
                     (schema/non-blank-str? (:bounty-id base-event))
                     (pos? (long (or (:gross-amount base-event) (:amount base-event) 0))))
            (finalize (assoc base-event :maintainer-pubkey m-pub) verified-sender)))

        :bounty-settle
        (let [reg (when (map? opts) (:rotation-registry opts))
              m-pub (or (:maintainer-pubkey base-event) verified-sender)
              m-canon (canon-agent-principal-id m-pub)
              b-pub (:builder-pubkey base-event) a-pub (:auditor-pubkey base-event)
              claim (:claim base-event)
              ra (fn [& ids] (reduce #(into %1 (principal/identity-alias-set %2 reg)) #{} ids))
              m-als (when m-canon (ra m-canon verified-sender (get-in claim [:maintainer :pubkey])))
              b-als (when (principal/identity-alias-set b-pub reg) (ra b-pub (get-in claim [:builder :pubkey])))
              a-als (when (principal/identity-alias-set a-pub reg) (ra a-pub (get-in claim [:auditor :pubkey])))]
          (when (and (some? m-canon)
                     (or (not (echp1-str? m-canon)) (verify-v2-event-principal-proof? base-event m-canon opts))
                     (schema/non-blank-str? (:bounty-id base-event))
                     (principal/identity-aliases-disjoint? b-als a-als)
                     (principal/identity-aliases-disjoint? m-als b-als)
                     (principal/identity-aliases-disjoint? m-als a-als)
                     (map? claim))
            (finalize (assoc base-event :maintainer-pubkey m-pub) verified-sender)))

        (:htlc-lock :htlc-claim :htlc-refund)
        (let [actor (case ev-type :htlc-lock (:payer base-event) :htlc-claim (:caller base-event) nil)
              eff-actor (or actor verified-sender)]
          (when (and (or (= :htlc-refund ev-type) (not (echp1-str? actor))
                         (verify-v2-event-principal-proof? base-event actor opts))
                     (schema/non-blank-str? (:htlc-id base-event)))
            (finalize (cond-> base-event
                        (= :htlc-lock ev-type) (assoc :payer eff-actor)
                        (= :htlc-claim ev-type) (assoc :caller eff-actor))
                      verified-sender)))

        :query-chain-state
        (let [trimmed (when-let [q-pk (or (:pubkey base-event) verified-sender)] (when (string? q-pk) (str/trim q-pk)))
              norm (when (schema/non-blank-str? trimmed) (principal/normalize-principal trimmed {:allow-v0? true}))]
          (when (and (:ok? norm) (not= :bech32m-v0 (:format norm)))
            (finalize (assoc base-event :pubkey (str/lower-case trimmed)) verified-sender)))

        :signaling-burn
        (let [amt (or (:burn base-event) (:burn-amount base-event))]
          (when (or (nil? amt) (and (integer? amt) (pos? amt))) (finalize base-event verified-sender)))

        :reconfigure-membership
        (let [raw-rcpt (or (:receipt base-event) base-event)]
          (when (and (coll? (:validators raw-rcpt)) (seq (:validators raw-rcpt))
                     (some? (:mesh-nodes raw-rcpt)) (schema/non-blank-str? (:signature raw-rcpt)))
            (finalize base-event verified-sender)))

        :principal-rotate
        (let [{:keys [prev-principal-id new-principal-id prev-proof new-proof]} (:record base-event)]
          (when (and (string? prev-principal-id) (string? new-principal-id) (map? prev-proof) (map? new-proof))
            (finalize base-event verified-sender)))

        :artifact-blob-chunk-req
        (let [req-cid (:cid base-event) req-off (schema/long0 (:offset base-event)) req-len (long (or (:length base-event) 196608))]
          (when (and (string? req-cid) (re-matches #"^[0-9a-fA-F]{64}$" (str/trim req-cid)) (<= 0 req-off) (<= 1 req-len 262144))
            (-> base-event (dissoc :sender-pubkey-bytes :rng)
                (assoc :sender verified-sender :envelope-version 2 :cid (str/lower-case (str/trim req-cid)) :offset req-off :length req-len))))

        :register-home-set
        (finalize (assoc base-event :candidates (mapv #(if (contains? % :node-id) (update % :node-id rendezvous/normalize-home-node) %) (or (:candidates base-event) []))) verified-sender)

        :on-deliver
        (let [od-res (verify-v2-on-deliver-transfer-sender base-event verified-sender opts)]
          (when (:ok? od-res)
            (finalize base-event (:sender od-res))))

        :submit-vouchers
        (let [vouchers (:vouchers base-event)
              norm-vouchers (when (and (sequential? vouchers) (seq vouchers))
                              (mapv (fn [v]
                                      (let [hn (rendezvous/normalize-home-node (:home-node v))]
                                        (when (schema/non-blank-str? hn)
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

(defn project-v2-agent-event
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
          (let [base (cond-> (merge {:bitecho/type :rpc-req :type :rpc-req
                                     :req-id (:id body) :op (:op body) :payload (:payload body)}
                                    (select-keys body [:ts-ms :grant :payment :voucher :meta]))
                       (contains? body :idem-key) (assoc :dedup-id (:idem-key body)))]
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

(defn- fail-ingress-res
  [err wv effs d0 extra]
  (let [e (if (keyword? err) err :wire-malformed)
        d1 (or d0 (first (filter fx/diagnose? effs)))
        d (if d1
            (cond-> d1 (nil? (:reason d1)) (assoc :reason (or (:code d1) e))
                    (nil? (:code d1)) (assoc :code (or (:reason d1) e)))
            (fx/diag-fx e (merge {:reason e} extra)))
        es (vec effs)]
    {:ok? false :wire-version wv :error e :diagnose d
     :effects (if (some fx/diagnose? es) es (conj es d))
     :diagnostics {:dropped 1 :causes {e 1}}}))

(defn unwrap-authenticated-agent-event-detailed
  "Unwraps and verifies an authenticated `:v 2` agent envelope in a single bounded pass
   through `decode-envelope-v2-wire` (`:agent-only? true`)."
  ([raw-msg] (unwrap-authenticated-agent-event-detailed raw-msg nil))
  ([raw-msg opts]
   (try
     (let [o (if (map? opts) opts {})
           inbound (decode-envelope-v2-wire
                    raw-msg
                    {:envelope-v2-read? (if (contains? o :envelope-v2-read?) (boolean (:envelope-v2-read? o)) true)
                     :agent-only? true
                     :net-uri (or (:net-uri o) (:network-uri o) default-net-uri)
                     :channel (:channel o)
                     :allow-v0? (boolean (:allow-v0? o))
                     :dsa-provider (:dsa-provider o)})
           in-effs (vec (:effects inbound))
           in-ver (case (:wire-version inbound) (2 :v2) :v2 (1 :v1) :v1 (when (= :env2-v1-wire-retired (:error inbound)) :v1))
           env (when (and (:ok? inbound) (= 2 (:wire-version inbound))) (:envelope inbound))
           proj-ev (when (map? env) (project-v2-agent-event env (:verified-sender inbound)))]
       (if-not (map? proj-ev)
         (fail-ingress-res (or (:error inbound) :wire-malformed) in-ver in-effs nil nil)
         (let [ev-type (:type proj-ev)]
           (if-not (contains? allowed-agent-events ev-type)
             (fail-ingress-res :disallowed-agent-event :v2 in-effs nil {:event-type ev-type})
             (if-let [ev (validate-v2-agent-event proj-ev (:verified-sender inbound) opts)]
               {:ok? true :event ev :envelope env
                :verified-sender (:verified-sender inbound) :wire-version :v2 :effects in-effs}
               (fail-ingress-res :invalid-agent-event :v2 in-effs nil {:event-type ev-type}))))))
     (catch #?(:clj Exception :cljs :default) e
       (fail-ingress-res :unwrap-agent-event-exception nil [] nil
                         {:error #?(:clj (or (.getMessage e) (str e)) :cljs (or (.-message e) (str e)))})))))

(defn- fence-wire-map
  "INC-2026-12-28: Unconditionally fences decoded wire frame/event maps so wire-forged
   `:ingress`, `:generation`, and `:network-generation` are never trusted."
  [m cur-gen net-gen]
  (when (map? m)
    (cond-> (-> m (dissoc :generation :network-generation) (assoc :ingress :wire))
      cur-gen (assoc :generation cur-gen)
      net-gen (assoc :network-generation net-gen))))

(defn- enforce-type-table-policy
  "BIP-075A: Pure Sans-IO enforcement of all 6 `envelope-v2-type-table` policy fields
   (`:wire-strip-keys` in `strip-wire-only-fields`, plus `:max-skew-epochs`, `:max-skew-ms`,
   `:admission`, `:window`, and `:rate`) with counted `:fx/diagnose` on rejection."
  [ingress-state env verified-sender ctx]
  (let [t (:t env) spec (get envelope-v2-type-table t) body (:body env)
        {:keys [current-epoch now-ms]} ctx
        max-ep (:max-skew-epochs spec) max-ms (:max-skew-ms spec)
        adm (:admission spec) win (:window spec) rt (:rate spec)
        env-ep (or (:epoch env) (:epoch body)) env-ts (or (:ts-ms env) (:ts-ms body))
        state-m (when (map? ingress-state) ingress-state)
        skew? (fn [a b mx] (and (integer? a) (integer? b) (integer? mx) (> (abs (- (long a) (long b))) (long mx))))
        fail (fn [c d] {:ok? false :error c :detail d})]
    (cond
      (skew? env-ep current-epoch max-ep)
      (fail :env2-epoch-skew-exceeded {:type t :epoch env-ep :current-epoch current-epoch :max-skew-epochs max-ep})

      (skew? env-ts now-ms max-ms)
      (fail :env2-ts-skew-exceeded {:type t :ts-ms env-ts :now-ms now-ms :max-skew-ms max-ms})

      (and (or (:enforce-admission? ctx) (:enforce-policy? ctx)) (keyword? adm)
           (not (case adm
                  :principal-signed (or (map? (:proof env)) (schema/non-blank-str? verified-sender))
                  :authority-signed (or (map? (:proof env)) (map? (:proof body)))
                  :subnet-admitted (let [sub (or (:subnet env) (:subnet body)) al (:admitted-subnets ctx)]
                                     (if (set? al) (contains? al sub) (schema/non-blank-str? sub)))
                  :session-or-offer (or (schema/non-blank-str? (:session-id body)) (= :offer (:kind body)))
                  :dtls-attested (or (dtls-attestation? (:dtls-attestation ctx)) (dtls-attestation? (:dtls-attestation env)))
                  :content-addressed (schema/valid-cid64? (str/lower-case (str (:cid body))))
                  false)))
      (fail :env2-admission-denied {:type t :admission adm})

      :else
      (let [w-res
            (if-not (and state-m (map? win))
              {:ok? true :state state-m}
              (let [{:keys [mode max-entries]} win wmax (long (or max-entries 1024))
                    pw (or (:policy-window state-m) {})
                    sender (or verified-sender (:from env) (:sender body) :anon)]
                (case mode
                  (:nonce-monotonic :seq-monotonic :ratchet-counter)
                  (let [[k raw-v] (case mode
                                    :nonce-monotonic [[t sender] (:nonce body)]
                                    :seq-monotonic [[t (:subnet body) (:path body)] (:seq body)]
                                    :ratchet-counter [[t (:session-id body)] (:counter body)])
                        hm (or (:hwm pw) {}) prev (get hm k)]
                    (if-not (integer? raw-v)
                      (fail :env2-window-invalid {:type t :mode mode :val raw-v})
                      (let [v (long raw-v)]
                        (if (and (some? prev) (<= v (long prev)))
                          (fail :env2-window-replay {:type t :mode mode :val v :prev prev})
                          (let [hm' (assoc hm k v)]
                            {:ok? true :state (assoc state-m :policy-window (assoc pw :hwm (if (> (count hm') wmax) (dissoc hm' (first (keys hm'))) hm')))})))))

                  (let [dk [t (or (:in-reply-to body) (:cid body) (:id env))]
                        seen (or (:seen pw) #{}) ord (or (:order pw) [])]
                    (if (contains? seen dk)
                      (fail :env2-window-replay {:type t :mode mode :key dk})
                      (let [ord' (conj ord dk)
                            [s' o'] (if (> (count ord') wmax) [(disj (conj seen dk) (first ord')) (subvec ord' 1)] [(conj seen dk) ord'])]
                        {:ok? true :state (assoc state-m :policy-window (assoc pw :seen s' :order o'))}))))))]
        (if-not (:ok? w-res)
          w-res
          (let [st1 (:state w-res) rpm (when (map? rt) (:per-min rt))]
            (if-not (and st1 (integer? now-ms) (integer? rpm) (pos? (long rpm)))
              {:ok? true :state st1}
              (let [bkt (quot (long now-ms) 60000) rk [t (or verified-sender (:from env) :anon)]
                    pr (or (:policy-rate st1) {}) e (get pr rk)
                    cnt (if (= bkt (:bucket e)) (long (:count e)) 0)]
                (if (>= cnt (long rpm))
                  (fail :env2-rate-limited {:type t :per-min rpm :count cnt})
                  {:ok? true :state (assoc st1 :policy-rate (assoc pr rk {:bucket bkt :count (inc cnt)}))})))))))))

(defn- bump-ingress-diag
  [st0 st1 res]
  (let [delta (:diagnostics res)
        base (or (:diagnostics st0) {:dropped 0 :causes {}})]
    (assoc st1
           :diagnostics {:dropped (+ (schema/long0 (:dropped base)) (schema/long0 (:dropped delta)))
                         :causes (merge-with + (or (:causes base) {}) (:causes delta))})))

(defn- wire-decode-stage
  [ingress-state {:keys [raw-bytes ctx] :as req}]
  (let [st0 (if (map? ingress-state) ingress-state {})
        ctx-m (if (map? ctx) ctx {})
        mode (or (:mode ctx-m) :envelope-v2)
        dtls-att (:dtls-attestation ctx-m)
        cur-gen (some #(when (integer? %) (long %))
                      [(:cur-gen ctx-m) (:generation ctx-m)
                       (when (dtls-attestation? dtls-att) (:generation dtls-att))])
        net-gen (if (integer? (:network-generation ctx-m)) (long (:network-generation ctx-m)) cur-gen)
        strip-ctx (dissoc ctx-m :mode :cur-gen :generation :network-generation :allow-rpc-call? :allowed-types
                          :current-epoch :now-ms :enforce-admission? :enforce-policy? :admitted-subnets)
        fail! (fn [err wv effs diag detail]
                (let [r (fail-ingress-res err wv effs diag detail)
                      st' (bump-ingress-diag st0 st0 r)]
                  [st' (assoc r :verdict :deny :ingress-state st') (:effects r)]))]
    (case mode
      :agent-event
      (let [r (unwrap-authenticated-agent-event-detailed raw-bytes strip-ctx)]
        (if (:ok? r)
          [st0 {:verdict :admit :ok? true
                :req (assoc req :ctx-m ctx-m :raw-res r
                            :fenv (fence-wire-map (:envelope r) cur-gen net-gen)
                            :fev (fence-wire-map (:event r) cur-gen net-gen))} []]
          (fail! (:error r) (:wire-version r) (:effects r) (:diagnose r) nil)))

      (:envelope-v2 :rpc-reply)
      (let [rpc? (= :rpc-reply mode)
            dec-opts (if (and rpc? (empty? (select-keys strip-ctx wire-bound-opt-keys)))
                       (merge consensus-wire-decode-opts strip-ctx)
                       strip-ctx)
            allowed (or (:allowed-types ctx-m)
                        (when rpc? (if (:allow-rpc-call? ctx-m) #{:rpc/reply :rpc/call} #{:rpc/reply})))
            r (decode-envelope-v2-wire raw-bytes dec-opts)]
        (cond
          (not (:ok? r)) (fail! (:error r) (:wire-version r) (:effects r) (:diagnose r) nil)
          (and (set? allowed) (not (contains? allowed (:t (:envelope r)))))
          (fail! :env2-unexpected-envelope-type (:wire-version r) (:effects r) nil {:type (:t (:envelope r))})
          :else
          [st0 {:verdict :admit :ok? true
                :req (assoc req :ctx-m ctx-m :raw-res r
                            :fenv (fence-wire-map (:envelope r) cur-gen net-gen)
                            :fev nil)} []]))

      (fail! :wire-ingress-unknown-mode nil [] nil {:mode mode}))))

(defn- wire-policy-stage
  [ingress-state {:keys [ctx-m raw-res fenv fev]}]
  (let [st0 (if (map? ingress-state) ingress-state {})
        pol (enforce-type-table-policy st0 fenv (:verified-sender raw-res) ctx-m)]
    (if-not (:ok? pol)
      (let [r (fail-ingress-res (:error pol) (:wire-version raw-res) (:effects raw-res) nil (:detail pol))
            st' (bump-ingress-diag st0 st0 r)]
        [st' (assoc r :verdict :deny :ingress-state st') (:effects r)])
      (let [res {:ok? true :verdict :admit :frame fenv :envelope fenv :event fev
                 :verified-sender (:verified-sender raw-res) :wire-version (:wire-version raw-res)
                 :type (or (:type raw-res) (:t fenv)) :stats (:stats raw-res)
                 :effects (vec (:effects raw-res)) :diagnostics {:dropped 0 :causes {}}}
            st' (bump-ingress-diag st0 (:state pol) res)]
        [st' (assoc res :ingress-state st') (:effects res)]))))

(def wire-stages
  "BIP-081 W5 (CC-4.2): Pure `:wire` profile stage vector for `bitecho.core.admit/admit`."
  [wire-decode-stage wire-policy-stage])

;; =============================================================================
;; 7. BIP-061 Wave 2B: Shared Shell `:fx/crypto` Signing Boundary (`IShell` + `IKeyProvider`)
;; =============================================================================

(defn- crypto-payload->bytes
  ([payload] (crypto-payload->bytes payload nil))
  ([payload domain]
   (if (schema/non-blank-str? domain)
     (:bytes (principal/signing-bytes domain payload))
     (cond
       (fressian/bytes? payload) payload
       (string? payload) (fressian/utf8->bytes payload)
       (or (map? payload) (vector? payload)) (fressian/encode-canonical payload)
       :else nil))))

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

(defn- crypto-sign-mode
  [fx]
  (or (:mode fx)
      (case (:op fx)
        :sign-envelope-v2 :envelope-v2
        :sign-mldsa65 :mldsa65
        :sign-and-emit :sign-and-emit
        nil)
      (when (= :mldsa65 (:alg fx)) :mldsa65)))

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
         key-provider (if (fressian/bytes? key-provider) (kp/make-memory-key-provider key-provider :ephemeral-memory) key-provider)
         dsa-prov (or (:dsa-provider opts) (get-in fx [:opts :dsa-provider]) (pqc/default-mldsa65-provider))
         kp-locked? (or (not (satisfies? kp/IKeyProvider key-provider))
                        (= :webauthn-locked (kp/security-tier key-provider)))
         kp-err (fn [res fb] (fail-ev (if (= :hardware-unlock-required (:error res)) :keystore-locked (or (:error res) fb))))]
     (if (nil? key-provider)
       (fail-ev :keystore-locked)
       (try
         (let [op (:op fx)
               mode (crypto-sign-mode fx)
               eff-op (if (contains? #{:sign :sign-ed25519 :sign-and-emit :sign-envelope-v2 :sign-mldsa65} op)
                        (case mode
                          :envelope-v2 :sign-envelope-v2
                          :mldsa65 :sign-mldsa65
                          :sign-and-emit :sign-and-emit
                          :sign)
                        op)]
           (case eff-op
             :sign-envelope-v2
             (let [unsigned-res (cond
                                  (and (map? (:envelope fx)) (= 2 (:v (:envelope fx)))) {:ok? true :envelope (:envelope fx)}
                                  (map? (:event fx)) (agent-event->envelope-v2 (:event fx) (:opts fx))
                                  :else {:ok? false :error :env2-malformed})]
               (if-not (:ok? unsigned-res)
                 (fail-ev (or (:error unsigned-res) :env2-malformed))
                 (let [sres (sign-envelope-v2-via-key-provider (:envelope unsigned-res) key-provider (:alg fx) dsa-prov)]
                   (if (:ok? sres)
                     (assoc base :op :crypto/done :signed-envelope (:envelope sres)
                            :result {:ok? true :alg (or (:alg sres) (:alg fx) :ed25519) :signed-envelope (:envelope sres)})
                     (fail-ev (or (:error sres) :crypto-sign-failed))))))

             (:sign :sign-and-emit)
             (let [bs (crypto-payload->bytes (or (:signing-payload fx) (:payload fx)) (:domain fx))
                   emit? (= :sign-and-emit eff-op)
                   env (:envelope fx)]
               (cond
                 (or (not bs) (and emit? (not (map? env)))) (fail-ev :invalid-signing-payload)
                 kp-locked? (fail-ev :keystore-locked)
                 :else
                 (let [sig (kp/sign key-provider bs)]
                   (if-not (fressian/bytes? sig)
                     (kp-err sig :crypto-sign-failed)
                     (let [sig-hex (bytes->lc-hex sig)
                           signed-env (when emit?
                                        (-> env (dissoc :crypto-effect)
                                            (assoc (or (:signature-field fx) :signature)
                                                   (if (= :bytes-vec (:signature-format fx)) (vec sig) sig-hex))))]
                       (cond-> (assoc base :op :crypto/done :signature sig
                                      :result (cond-> {:ok? true :alg :ed25519 :signature sig :sig-hex sig-hex}
                                                signed-env (assoc :signed-envelope signed-env)))
                         signed-env (assoc :signed-envelope signed-env)))))))

             :agree
             (let [raw-peer (or (:peer-pubkey-bytes fx) (:peer-pubkey fx))
                   peer-bs (cond (fressian/bytes? raw-peer) raw-peer (string? raw-peer) (fressian/hex->bytes raw-peer) :else nil)]
               (cond
                 (not peer-bs) (fail-ev :invalid-agree-peer)
                 kp-locked? (fail-ev :keystore-locked)
                 :else
                 (let [shared (kp/x25519-agree key-provider peer-bs)]
                   (if (fressian/bytes? shared)
                     (assoc base :op :crypto/done :result {:ok? true :shared-secret shared})
                     (kp-err shared :crypto-agree-failed)))))

             :prf
             (let [dom (or (:domain fx) (:context fx))]
               (cond
                 (not (schema/non-blank-str? dom)) (fail-ev :invalid-prf-domain)
                 kp-locked? (fail-ev :keystore-locked)
                 :else
                 (let [dk (kp/derive-domain-key key-provider (str dom))]
                   (if (fressian/bytes? dk)
                     (assoc base :op :crypto/done :result {:ok? true :derived-key dk :domain (str dom)})
                     (kp-err dk :crypto-prf-failed)))))

             :sign-mldsa65
             (let [raw-bs (crypto-payload->bytes (:payload fx))
                   bs (if (and raw-bs (:context fx))
                        (let [wrapped (principal/wrap-context-bytes (:context fx) raw-bs)]
                          (when (:ok? wrapped) (:bytes wrapped)))
                        raw-bs)
                   done-mldsa (fn [sig] (assoc base :op :crypto/done :signature sig
                                               :result {:ok? true :alg :mldsa65 :signature sig :sig-hex (bytes->lc-hex sig)}))]
               (cond
                 (not bs) (fail-ev :invalid-signing-payload)
                 (and (map? key-provider) (fressian/bytes? (or (:signer-sk key-provider) (:mldsa65-sk key-provider))))
                 (let [sres (pqc/mldsa65-sign dsa-prov (or (:signer-sk key-provider) (:mldsa65-sk key-provider)) bs)]
                   (if (:ok? sres) (done-mldsa (:signature sres)) (fail-ev (or (:error sres) :crypto-sign-failed))))
                 (satisfies? kp/IHybridKeyProvider key-provider)
                 (let [sres (kp/sign-hybrid key-provider bs)]
                   (if (:ok? sres) (done-mldsa (:mldsa65-sig sres)) (fail-ev (or (:error sres) :crypto-sign-failed))))
                 :else (fail-ev :keystore-locked)))

             (fail-ev :crypto-unsupported-op (str (:op fx)))))
         (catch #?(:clj Throwable :cljs :default) e
           (fail-ev :crypto-provider-error (schema/err-msg e))))))))

(defn- coerce-key-provider
  [kp-or-bytes]
  (cond
    (nil? kp-or-bytes) nil
    (or (satisfies? kp/IKeyProvider kp-or-bytes) (satisfies? kp/IHybridKeyProvider kp-or-bytes)) kp-or-bytes
    (and (map? kp-or-bytes) (:key-provider kp-or-bytes)) (:key-provider kp-or-bytes)
    (and (map? kp-or-bytes) (:signer-sk kp-or-bytes)) kp-or-bytes
    (fressian/bytes? kp-or-bytes) (kp/make-memory-key-provider kp-or-bytes :ephemeral-memory)
    :else nil))

(defn derive-domain-key-for-offer
  "Derives deterministic 32-byte ephemeral offer PRF root via `IKeyProvider` (never exposes raw privkey)."
  [kp-or-bytes]
  (when-let [k (coerce-key-provider kp-or-bytes)]
    (when (and (satisfies? kp/IKeyProvider k) (not= :webauthn-locked (kp/security-tier k)))
      (let [dk (kp/derive-domain-key k "bitecho:offer-ephemeral-root")]
        (when (fressian/bytes? dk) dk)))))

(defn- resolve-pqc-opt-kp
  [opts]
  (or (:mldsa65-signer opts) (:env2-signer opts) (:pqc-signer opts)
      (when-let [sk (or (:mldsa65-privkey-bytes opts) (:mldsa65-sk opts) (:signer-sk opts))]
        (let [pk (or (:mldsa65-pk opts) (:mldsa65-pk-hex opts) (:signer-pk opts))]
          (cond-> {:signer-alg :mldsa65 :signer-sk (if (string? sk) (fressian/hex->bytes sk) sk)}
            pk (assoc :signer-pk (if (string? pk) (fressian/hex->bytes pk) pk))
            (:principal-id opts) (assoc :principal-id (:principal-id opts)))))))

(defn fulfill-deferred-value
  "Recursively fulfills any deferred `:crypto-effect` maps inside `x` at the shell boundary
   strictly via `execute-crypto-effect` and `IKeyProvider`."
  ([key-provider x] (fulfill-deferred-value key-provider x {}))
  ([key-provider x opts]
   (let [pqc-kp (resolve-pqc-opt-kp opts)
         kp-eff (or (coerce-key-provider key-provider) (coerce-key-provider pqc-kp))]
     (if-not kp-eff
       x
       (letfn [(mk-pqc-proof [k spec sig]
                 (let [pk (or (:signer-pk k) (:mldsa65-pk-hex spec))
                       as-b? (true? (:principal-proof-bytes? spec))
                       pk-bs (when pk (if (string? pk) (fressian/hex->bytes pk) pk))
                       pid (or (:principal-id spec) (:principal-id k) (when pk-bs (:principal-id (principal/derive-principal-id :mldsa65 pk-bs))))]
                   (cond-> {:principal-id pid :signer-alg :mldsa65
                            :signer-pk (if as-b? pk-bs (when pk-bs (bytes->lc-hex pk-bs)))
                            :sig (if as-b? sig (bytes->lc-hex sig))}
                     (:context spec) (assoc :context (:context spec)))))
               (sign-gossip-msg [ev]
                 (if (and (= :receive-gossip (:type ev)) (map? (:message ev))
                          (nil? (get-in ev [:message :signature])) (fressian/bytes? (get-in ev [:message :payload])))
                   (let [p-bs (get-in ev [:message :payload])
                         ba (get-in ev [:message :burn-amount])
                         s-bs (if (nil? ba) p-bs (fressian/concat-bytes p-bs (fressian/utf8->bytes (str ":burn:" ba))))
                         d (execute-crypto-effect kp-eff {:fx/type :fx/crypto :op :sign :signing-payload s-bs} opts)]
                     (if (and (= :crypto/done (:op d)) (fressian/bytes? (:signature d)))
                       (assoc-in ev [:message :signature] (:signature d))
                       ev))
                   ev))
               (apply-extra [env cfx]
                 (reduce (fn [m es]
                           (let [op (or (:op es) :sign)
                                 sf (:signature-field es)]
                             (if (and (= :principal-proof sf) (map? (:pqc-signer opts))
                                      (not= :mldsa65 (:signer-alg (:pqc-signer opts))))
                               (let [ps (:pqc-signer opts)
                                     ctx (or (:context es) :tx)
                                     dp (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                                     hexify (fn h [x]
                                              (cond
                                                (fressian/bytes? x) (bytes->lc-hex x)
                                                (map? x) (reduce-kv (fn [a k v] (assoc a k (h v))) {} x)
                                                (vector? x) (mapv h x)
                                                :else x))
                                     proof (if (= :multisig-mldsa65 (:signer-alg ps))
                                             (let [desc (:multisig-descriptor ps)
                                                   mpid (or (:principal-id ps) (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc)))
                                                   mps (vec (keep #(let [r (principal/sign-principal-proof (assoc % :context ctx) (:payload es) dp)]
                                                                     (when (:ok? r) (:proof r)))
                                                                  (:member-signers ps)))]
                                               (when (and mpid (seq mps))
                                                 {:principal-id mpid :signer-alg :multisig-mldsa65 :multisig-descriptor desc :member-proofs mps :context ctx}))
                                             (let [pr (principal/sign-principal-proof (assoc ps :context ctx) (:payload es) dp)]
                                               (when (:ok? pr) (:proof pr))))]
                                 (if proof (assoc m sf (hexify proof)) m))
                               (let [mldsa? (or (= :sign-mldsa65 op) (= :mldsa65 (:alg es)) (= :mldsa65 (:mode es)))
                                     kp-e (if (and pqc-kp mldsa?) pqc-kp kp-eff)
                                     d (execute-crypto-effect kp-e (cond-> {:fx/type :fx/crypto :op :sign :signing-payload (:signing-payload es) :domain (:domain es)}
                                                                     mldsa? (assoc :alg :mldsa65 :mode :mldsa65)
                                                                     (:payload es) (assoc :payload (:payload es))
                                                                     (:context es) (assoc :context (:context es))) opts)]
                                 (if (and (= :crypto/done (:op d)) (:signature d))
                                   (assoc m sf (if (= :principal-proof sf)
                                                 (mk-pqc-proof kp-e es (:signature d))
                                                 (bytes->lc-hex (:signature d))))
                                   m)))))
                         env (:extra-signs cfx)))
               (walk [cache v]
                 (cond
                   (map? v)
                   (let [cfx (when-not (sorted? v) (:crypto-effect v))
                         has-cfx? (and (map? cfx) (= :fx/crypto (:fx/type cfx)))]
                     (if (and has-cfx? (contains? cache v))
                       [cache (get cache v)]
                       (let [[c1 m-inner] (reduce-kv (fn [[c acc] k val]
                                                       (cond
                                                         (and has-cfx? (= k :crypto-effect)) [c (dissoc acc :crypto-effect)]
                                                         (#{:read-index :read-index-ops :blobs :storage-blobs :storage-read-cache
                                                            :inbox :seen-ids :seen-window :diagnostics :petnames
                                                            :directory-cache :keybox-cache :subnet-policies :rotation-registry
                                                            :revocations :trusted-dac-anchors} k) [c acc]
                                                         :else (let [[c' val'] (walk c val)]
                                                                 [c' (if (identical? val' val) acc (assoc acc k val'))])))
                                                     [cache v] v)]
                         (if-not has-cfx?
                           [c1 m-inner]
                           (let [[c2 inner-patch] (if-let [dip (:deferred-inner-payload cfx)]
                                                    (let [[c' si] (walk c1 dip)
                                                          bs (if (and (map? si) (map? (:transfer si)) (= 1 (count si)))
                                                               (fressian/encode-canonical {:transfer (reduce-kv assoc {} (:transfer si))})
                                                               (fressian/encode si))]
                                                      [c' {:inner-bs bs :msg-id (bytes->lc-hex (crypto/sha256 bs))}])
                                                    [c1 nil])
                                 [c3 dot-pay] (if-let [dot (:deferred-on-deliver-transfer cfx)]
                                                (let [[c' stx] (walk c2 dot)]
                                                  [c' (fressian/encode-canonical {:transfer (reduce-kv assoc {} stx)})])
                                                [c2 nil])
                                 m1 (cond-> m-inner
                                      inner-patch (-> (assoc-in [:event :message :payload] (:inner-bs inner-patch))
                                                      (assoc-in [:event :message :message-id] (:msg-id inner-patch)))
                                      dot-pay (assoc-in [:event :payload] dot-pay)
                                      (= :receive-gossip (get-in m-inner [:event :type])) (update :event sign-gossip-msg))
                                 cmode (crypto-sign-mode cfx)
                                 [c4 walked-ev] (if (and (= :envelope-v2 cmode) (map? (:event cfx)))
                                                  (let [[c' ev0] (walk c3 (:event cfx))]
                                                    [c' (sign-gossip-msg
                                                         (cond-> ev0
                                                           inner-patch (-> (assoc-in [:message :payload] (:inner-bs inner-patch))
                                                                           (assoc-in [:message :message-id] (:msg-id inner-patch)))
                                                           dot-pay (assoc :payload dot-pay)))])
                                                  [c3 nil])
                                 cfx-p (cond
                                         (and (= :rendezvous-ack-voucher (:bitecho/type m1)) (= "" (get-in cfx [:signing-payload :ack-sig]))
                                              (get-in m1 [:delivery-ack :signature]))
                                         (assoc-in cfx [:signing-payload :ack-sig] (get-in m1 [:delivery-ack :signature]))
                                         (and (= :governance-replicate (:bitecho/type m1)) (vector? (:signing-payload cfx))
                                              (= 6 (count (:signing-payload cfx))) (:body m1))
                                         (assoc-in cfx [:signing-payload 5] (:body m1))
                                         :else cfx)
                                 fx' (cond-> (dissoc cfx-p :deferred-inner-payload :deferred-on-deliver-transfer :extra-signs)
                                       walked-ev (assoc :event walked-ev :envelope nil)
                                       (nil? walked-ev) (assoc :envelope m1)
                                       (and (= :mldsa65 cmode) (= :bounty-settle (:type m1)))
                                       (assoc :payload (fressian/encode-canonical
                                                        (reduce-kv assoc (sorted-map)
                                                                   (fressian/strip-untrusted-crypto-tags
                                                                    (dissoc m1 :sender :sender-pubkey-bytes :rng :signature :principal-proof "principal_proof" :protocol-version :dac :envelope-version "envelope-version" "envelope_version")))))
                                       (and (= :sign-and-emit cmode) (map? (:event m1)) (nil? (:domain cfx)))
                                       (assoc :signing-payload [(or (:agent-pubkey m1) "") (crypto/canonicalize-agent-event (:event m1))]))
                                 eff-kp (if (and pqc-kp (contains? #{:envelope-v2 :mldsa65} (crypto-sign-mode fx'))) pqc-kp kp-eff)
                                 done (execute-crypto-effect eff-kp fx' opts)
                                 out (cond
                                       (and (= :crypto/done (:op done)) (map? (:signed-envelope done)))
                                       (with-meta (apply-extra (:signed-envelope done) cfx) (meta v))
                                       (and (= :crypto/done (:op done)) (:signature done))
                                       (let [sig (:signature done) sf (or (:signature-field cfx) :signature)
                                             bm (if (and (= :mldsa65 cmode) (or (= :principal-proof sf) (:principal-id cfx)))
                                                  (assoc m1 :principal-proof (mk-pqc-proof eff-kp cfx sig))
                                                  (assoc m1 sf (case (:signature-format cfx) :bytes-vec (vec sig) :bytes sig (bytes->lc-hex sig))))]
                                         (with-meta (apply-extra bm cfx) (meta v)))
                                       :else (assoc m1 :crypto-effect cfx))]
                             [(assoc c4 v out) out])))))
                   (vector? v) (reduce-kv (fn [[c acc] i el] (let [[c' el'] (walk c el)] [c' (if (identical? el' el) acc (assoc acc i el'))])) [cache v] v)
                   (set? v) (reduce (fn [[c acc] el] (let [[c' el'] (walk c el)] [c' (if (identical? el' el) acc (conj (disj acc el) el'))])) [cache v] v)
                   (seq? v) (let [[c1 rev ch?] (reduce (fn [[c acc ch?] el] (let [[c' el'] (walk c el)] [c' (conj acc el') (or ch? (not (identical? el' el)))])) [cache () false] v)]
                              [c1 (if ch? (reverse rev) v)])
                   :else [cache v]))]
         (second (walk {} x)))))))

;; =============================================================================
;; 8. BIP-075B: Canonical v2 Envelope Projections (Single Owner in `envelope_v2`)
;; =============================================================================

(defn project-v2-relay-forward
  "Projects a decoded `:v 2` relay envelope into `{:v2-ev :ev-type :gossip-msg :sub-id}`."
  [env]
  (let [t (:t env) b (:body env)
        inner (when (and (= :rpc/call t) (= :bitecho.env2/agent-event (:op b))) (get-in b [:payload :event]))
        [ev-type gossip-msg]
        (case t
          :gossip/msg [(if (= :receive-gossip (:kind b)) :receive-gossip :broadcast) (:body b)]
          :rpc/call [(or (:type inner) :rpc-req) (:message inner)]
          :session/msg [(if (contains? valid-session-msg-kinds (:kind b)) (:kind b) :session-msg) nil]
          [t nil])]
    {:v2-ev (or inner env) :ev-type ev-type :gossip-msg gossip-msg
     :sub-id (or (:subnet b) (:subnet env) (:subnet-id inner) "global")}))

(defn project-peer-mesh-envelope
  "Projects an admitted `:v 2` peer-mesh envelope into `{:route :event :diagnose}`."
  [msg]
  (let [t (:t msg) b (:body msg) sub (or (:subnet b) (:subnet msg))]
    (case t
      :cas/chunk {:route t :event (assoc b :type :artifact-blob-chunk-res :envelope-version 2)}
      :gossip/msg {:route t :event (assoc (if (= :receive-gossip (:kind b))
                                            {:type :receive-gossip :message (:body b)}
                                            {:type :broadcast :body (:body b) :msg-id (:msg-id b) :seq (:seq b)})
                                          :subnet-id sub :envelope-version 2)}
      :chain/consensus {:route t :event (assoc (if (map? (:payload b)) (:payload b) (assoc b :type (:kind b))) :envelope-version 2)}
      :rpc/call (if (= :bitecho.env2/agent-event (:op b))
                  (let [iev (get-in b [:payload :event])]
                    (if (contains? v2-generic-agent-event-types (:type iev))
                      {:route t :event (assoc iev :envelope-version 2)}
                      {:route :rejected :diagnose (fx/diag-fx :disallowed-agent-event {:event-type (:type iev)})}))
                  {:route t :event (cond-> (merge {:bitecho/type :rpc-req :type :rpc-req :req-id (:id b) :op (:op b)
                                                   :payload (:payload b) :envelope-version 2}
                                                  (select-keys b [:ts-ms :grant :payment :voucher :meta]))
                                     (contains? b :idem-key) (assoc :dedup-id (:idem-key b)))})
      {:route :raw :event msg})))

(defn project-peer-rpc-envelope
  "Projects an admitted `:v 2` `:rpc/call` or `:rpc/reply` envelope into a `:peer-rpc-req`/`:peer-rpc-res` map."
  [env]
  (let [b (:body env) ep (:epoch env)
        res (case (:t env)
              :rpc/call
              (let [m (:meta b) ts (or (:ts-ms b) (:ts-ms env))]
                (cond-> (merge {:bitecho/type :peer-rpc-req :v 2 :req-id (:id b) :op (:op b)
                                :payload (if (and (map? m) (contains? m :raw-payload)) (:raw-payload m) (:payload b))}
                               (select-keys b [:grant :payment :voucher])
                               (when (map? m) (select-keys m [:expr :dac :app-origin :app-cid :capability-scope])))
                  (integer? ts) (assoc :ts-ms (long ts))
                  (some? (:idem-key b)) (assoc :dedup-id (:idem-key b))
                  (and (nil? (:grant b)) (map? (:grant env))) (assoc :grant (:grant env))))
              :rpc/reply
              (cond-> (merge {:bitecho/type :peer-rpc-res :v 2 :req-id (:in-reply-to b) :ok? (boolean (:ok? b))}
                             (select-keys b [:error :settlement-receipt :diagnose])
                             (when (map? (:ext env)) (select-keys (:ext env) [:truncated? :duration-ms])))
                (and (keyword? (:op b)) (not= :peer-rpc (:op b))) (assoc :op (:op b))
                (contains? b :data) (assoc :result (:data b))
                (integer? (:ts-ms env)) (assoc :ts-ms (long (:ts-ms env))))
              nil)]
    (cond-> res (and res (integer? ep)) (assoc :epoch (long ep)))))

(def ^:private typed-wire-reply-ops #{:chain-state-snapshot :artifact-blob-chunk-res})

(defn- v2-rpc-reply-body
  [msg]
  (when (and (map? msg) (= 2 (:v msg)) (= :rpc/reply (:t msg)) (map? (:body msg)))
    (:body msg)))

(defn encode-wire-rpc-reply
  "Wraps a canonical `:rpc-res` map into a `:v 2` `:rpc/reply` envelope (optionally signed
   when `:mldsa65-signer`/`:signer` is provided) and encodes to Fressian wire bytes."
  ([rpc-res] (encode-wire-rpc-reply rpc-res nil))
  ([rpc-res {:keys [net-uri to op mldsa65-signer signer] :as opts}]
   (fressian/encode-wire
    (if (v2-rpc-reply-body rpc-res)
      rpc-res
      (let [req-id (let [s (str (:req-id rpc-res))] (if (str/blank? s) "rpc-reply" s))
            base {:v 2 :t :rpc/reply :id (subs req-id 0 (min 128 (count req-id)))
                  :net (if (canonical-net-uri? net-uri) net-uri default-net-uri)
                  :wire-format "fressian-v2"
                  :to {:kind :peer :id (if (schema/non-blank-str? to) (subs to 0 (min 256 (count to))) "client")}
                  :body (merge {:in-reply-to req-id :op (or (when (keyword? op) op) (when (keyword? (:op rpc-res)) (:op rpc-res)) :rpc)
                                :ok? (boolean (:ok? rpc-res))}
                               (select-keys rpc-res [:data])
                               (into {} (filter (comp some? val)) (select-keys rpc-res [:error :settlement-receipt :diagnose])))}
            sgn (or mldsa65-signer signer)]
        (or (when (:signer-sk sgn) (:envelope (let [r (sign-envelope-v2 base sgn opts)] (when (:ok? r) r))))
            base))))))

(defn extract-wire-rpc-res
  "Projects a decoded `:v 2` `:rpc/reply` envelope (or legacy `:rpc-res` map) into a canonical `:rpc-res` map."
  [msg]
  (if-let [b (some-> (v2-rpc-reply-body msg) (#(when-not (typed-wire-reply-ops (:op %)) %)))]
    (merge (select-keys b [:data :error :settlement-receipt :diagnose])
           (when (keyword? (:op b)) {:op (:op b)})
           {:bitecho/type :rpc-res :type :rpc-res :req-id (str (:in-reply-to b))
            :ok? (boolean (:ok? b)) :envelope-version 2})
    (when (and (map? msg) (= :rpc-res (schema/kget msg :type :bitecho/type))) msg)))

(defn extract-wire-typed-reply
  "Projects a decoded `:v 2` `:rpc/reply` with `:op expected-op` into its canonical payload."
  [msg expected-op]
  (when-let [b (v2-rpc-reply-body msg)]
    (when (and (= expected-op (:op b)) (map? (:data b)))
      (assoc (:data b) :envelope-version 2))))
