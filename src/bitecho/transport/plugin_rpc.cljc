(ns bitecho.transport.plugin-rpc
  "BIP-056 Wave 1: Pure Sans-IO Pluggable Live-Loaded SCI Sandbox RPC Policy,
   Safe Reader, Static Acyclic AST Validator, Synchronous Pure-Eval Metering
   Primitives, Dual-Key Capability/DAC Authorization, and Single-Authority
   Generation-Tagged Plugin Registry Reducer.

   Hard Invariants (Rules 1-6):
   - Zero top-level atoms, zero I/O, zero wall-clock reads (`now-ms` injected),
     zero static `sci.core` or `bitecho.economy.puzzle` requires
     (`FEAT-BROWSER-BUNDLE-SCI-SPLIT` safe).
   - Operator-only installation; default-deny boot (`0` plugins).
   - Dual-CID (`manifest` + `:source-cid`) and authority verification fail-closed.
   - Explicit minimal `clojure.core` allowlist + strictly acyclic top-level `defn`
     call graph; `mapv`/`filterv`/`reduce` accept ONLY top-level acyclic `defn`
     or allowlisted pure primitive symbols (zero anonymous `fn` / higher-order values).
   - Synchronous `step!`, `depth!`, `alloc!`, and `deadline!` metering; strictly
     realized vectors for `concat`/`keys`/`vals`; literal-substring-only `split`.
   - Single-authority idempotency delegated to `bitecho.rpc.pipeline` (`:committed-receipts` / `:idempotency-ring`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.pointer :as data]
            [bitecho.primitive.principal :as principal]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as rpc-reg]
            [bitecho.schema :as schema]
            [bitecho.sci.sandbox :as sandbox]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Canonical Constants, Closed Capability Enum & Hard Caps
;; =============================================================================

(def plugin-manifest-schema
  "Canonical schema identifier for BIP-056 plugin manifests."
  "bitecho.rpc.plugin/v1")

(def supported-capabilities
  "Closed v1 capability enum (4 safe capabilities; subprocess & devops-admin excluded)."
  #{:cap/none :cap/snapshot-ro :cap/artifact-ro :cap/kv-scoped})

(def reserved-service-ids
  "Service IDs reserved by built-in or system namespaces."
  #{"plugin" "mealy" "devops" "sci" "sci-eval" "statusz" "peer-diag"
    "system" "admin" "core" "describe"})

(def ^:private service-id-pattern
  #"^[a-z][a-z0-9-]{1,31}$")

(def ^:private op-name-pattern
  #"^[a-z][a-z0-9-]{0,31}$")

(def ^:const ^{:doc "Max UTF-8 bytes of plugin manifest."} max-manifest-bytes 65536)
(def ^:const ^{:doc "Max UTF-8 bytes of an invocation payload."} max-payload-bytes 32768)
(def ^:const ^{:doc "Max queued pending invocations per plugin service."} max-service-queue 8)

;; =============================================================================
;; 2. Key / Bounds / Manifest Validation, Dual-CID Pinning & Operator Intersection
;; =============================================================================

(defn- norm-pk
  [pk]
  (peer-rpc/normalize-pubkey pk))

(defn- plugin-fail-diag
  [reason detail]
  (let [diag (merge {:fx/type :fx/diagnose :reason reason} detail)]
    {:ok? false :error reason :detail detail :diagnose diag}))

(defn- intersect-bounds
  [op-bounds author-bounds]
  (merge-with min (schema/clamp-plugin-bounds op-bounds) (schema/clamp-plugin-bounds author-bounds)))

(defn- valid-plugin-op-entry?
  [service-id entry]
  (and (map? entry)
       (keyword? (:op entry))
       (boolean? (:readonly? entry))
       (= (str "plugin." service-id) (namespace (:op entry)))
       (boolean (re-matches op-name-pattern (name (:op entry))))))

(defn validate-plugin-manifest
  "Validates a `bitecho.rpc.plugin/v1` manifest + source bundle fail-closed:
   - Dual-CID verification (`SHA-256(manifest-bytes) == expected-manifest-cid` AND
     `SHA-256(source-bytes) == (:source-cid manifest)`).
   - Pinned authority check (`expected-authority == actual-authority`).
   - Reserved service-id guard, explicit `:plugin.<service-id>/<op>` + `:readonly?` check.
   - Closed 4-cap enum (rejects `:cap/subprocess-allowlisted`, `:cap/devops-admin`, etc.).
   - Fail-closed billing guard (`:price-ech > 0` -> `:plugin-billing-not-wired`).
   - Static safe-reader + acyclic AST validation of `source-bytes`."
  [manifest-bytes {:keys [expected-manifest-cid source-bytes expected-authority actual-authority allow-paid-billing?]}]
  (let [exp-mcid (schema/normalize-cid64 expected-manifest-cid)
        exp-auth (norm-pk expected-authority)
        act-auth (norm-pk actual-authority)]
    (cond
      (nil? manifest-bytes)
      (plugin-fail-diag :plugin-manifest-missing {})

      (> (fressian/count-bytes manifest-bytes) max-manifest-bytes)
      (plugin-fail-diag :plugin-manifest-too-large {:max-bytes max-manifest-bytes})

      (or (nil? exp-mcid) (not= exp-mcid (crypto/sha256-hex manifest-bytes)))
      (plugin-fail-diag :plugin-manifest-cid-mismatch {:expected exp-mcid})

      (or (nil? exp-auth) (nil? act-auth) (not= exp-auth act-auth))
      (plugin-fail-diag :plugin-authority-mismatch {:expected exp-auth :actual act-auth})

      (nil? source-bytes)
      (plugin-fail-diag :plugin-source-missing {})

      :else
      (let [mstr (platform/safe-try #(fressian/bytes->utf8 manifest-bytes))
            read-res (sandbox/safe-read-forms mstr max-manifest-bytes)]
        (if-not (and (:ok? read-res) (= 1 (count (:forms read-res))) (map? (first (:forms read-res))))
          (plugin-fail-diag :plugin-manifest-invalid {:detail (:error read-res)})
          (let [m (first (:forms read-res))
                svc (:service-id m)
                ver (:version m)
                ops (:ops m)
                req-caps (set (or (:requested-capabilities m) #{:cap/none}))
                unsupported (set/difference req-caps supported-capabilities)
                price (or (:price-ech m) 0)
                src-cid (schema/normalize-cid64 (:source-cid m))
                actual-scid (crypto/sha256-hex source-bytes)
                handler-sym (or (:handler-symbol m) "handle")]
            (cond
              (not= plugin-manifest-schema (:schema m))
              (plugin-fail-diag :plugin-invalid-schema {:schema (:schema m)})

              (not (and (string? svc) (re-matches service-id-pattern svc)))
              (plugin-fail-diag :plugin-invalid-service-id {:service-id svc})

              (contains? reserved-service-ids svc)
              (plugin-fail-diag :plugin-reserved-service-id {:service-id svc})

              (not (and (integer? ver) (pos? (long ver))))
              (plugin-fail-diag :plugin-invalid-version {:version ver})

              (not (and (sequential? ops) (seq ops) (every? #(valid-plugin-op-entry? svc %) ops)))
              (plugin-fail-diag :plugin-invalid-op {:service-id svc})

              (seq unsupported)
              (plugin-fail-diag :plugin-capability-unsupported {:unsupported (mapv str unsupported)})

              (not (schema/nat-int-val? price))
              (plugin-fail-diag :plugin-invalid-price {:price-ech price})

              (and (pos? (long price)) (not (true? allow-paid-billing?)))
              (plugin-fail-diag :plugin-billing-not-wired {:price-ech price})

              (or (nil? src-cid) (not= src-cid actual-scid))
              (plugin-fail-diag :plugin-source-cid-mismatch {:expected src-cid :actual actual-scid})

              :else
              (let [src-str (platform/safe-try #(fressian/bytes->utf8 source-bytes))
                    ast-res (sandbox/validate-plugin-source src-str handler-sym)]
                (if-not (:ok? ast-res)
                  ast-res
                  {:ok? true
                   :manifest (assoc m
                                    :version (long ver)
                                    :price-ech (long price)
                                    :requested-capabilities req-caps
                                    :bounds (schema/clamp-plugin-bounds (:bounds m))
                                    :source-cid src-cid
                                    :handler-symbol handler-sym)
                   :manifest-cid exp-mcid
                   :source-cid src-cid
                   :authority exp-auth
                   :ast ast-res})))))))))

(def max-plugin-reserve-ttl-ms
  "BIP-057 §4.3 (`Axiom L1`): Hard `90s` ceiling for `BIP-056` plugin reserve TTLs."
  90000)

(defn resolve-plugin-service-spec
  "BIP-057/063: Projects a validated `BIP-056` plugin bundle + local operator pricing overrides
   into a canonical `rpc/pipeline` service descriptor.
   - Operator `:price-ech` strictly overrides manifest `:price-ech` (including `0 ECH` allowlists).
   - Clamps `:reserve-ttl-ms` to `[1000 .. 90000]` for `BIP-056` plugins (`Axiom L1`).
   - Preserves opt-in `:advertise?` (default `false`, private)."
  [validated-bundle {:keys [price-ech settlement-mode recipient-principal reserve-ttl-ms split-policy advertise?]}]
  (let [m (:manifest validated-bundle)
        eff-price (long (if (some? price-ech) price-ech (or (:price-ech m) 0)))
        eff-mode (or settlement-mode (if (pos? eff-price) :escrow :free))
        free? (= :free eff-mode)
        raw-ttl (long (or reserve-ttl-ms rpc-reg/default-reserve-ttl-ms))
        clamped-ttl (max 1000 (min max-plugin-reserve-ttl-ms raw-ttl))
        ops-vec (mapv :op (:ops m))
        base (cond-> {:service-id (:service-id m)
                      :version (schema/long0 (:version m) 1)
                      :manifest-cid (:manifest-cid validated-bundle)
                      :ops ops-vec
                      :settlement-mode eff-mode
                      :pricing-model (if free? :free :flat)
                      :price-ech eff-price
                      :retention (if free? :durable-ring :wal-pinned)
                      :require-grant? false
                      :reserve-ttl-ms clamped-ttl
                      :advertise? (boolean advertise?)}
               recipient-principal (assoc :recipient-principal recipient-principal)
               split-policy (assoc :split-policy split-policy))
        v (rpc-reg/validate-service-descriptor base)]
    (if (:ok? v) (:service v) base)))

(defn intersect-operator-policy
  "Computes operator-tightened intersection of capabilities, bounds, and caller policy
   (`Axiom M3`). Author manifest can NEVER widen callers or raise bounds."
  [manifest operator-policy]
  (let [op (if (map? operator-policy) operator-policy {})
        req-caps (set (or (:requested-capabilities manifest) #{:cap/none}))
        granted-caps (set/intersection supported-capabilities
                                       (conj (set (or (:granted-capabilities op) #{})) :cap/none))
        missing-caps (set/difference req-caps granted-caps)]
    (if (seq missing-caps)
      (plugin-fail-diag :plugin-capability-denied {:missing (mapv str missing-caps)})
      (let [eff-bounds (intersect-bounds (:bounds op) (:bounds manifest))
            op-cp (or (:caller-policy op) {})
            au-cp (or (:caller-policy manifest) {})
            peers-of #(when (seq (:allowed-peers %)) (set (keep norm-pk (:allowed-peers %))))
            op-peers (peers-of op-cp)
            au-peers (peers-of au-cp)
            eff-peers (if (and op-peers au-peers) (set/intersection op-peers au-peers) (or op-peers au-peers))
            eff-subnet (or (:required-subnet op-cp) (:required-subnet au-cp))
            eff-dac? (and (not (false? (:allow-dac-scope? op-cp)))
                          (not (false? (:allow-dac-scope? au-cp))))]
        {:ok? true
         :effective-capabilities (set/intersection granted-caps req-caps)
         :effective-bounds eff-bounds
         :effective-caller-policy (cond-> {:allow-dac-scope? (boolean eff-dac?)}
                                    eff-subnet (assoc :required-subnet eff-subnet)
                                    (some? eff-peers) (assoc :allowed-peers eff-peers))}))))

(defn authorize-plugin-caller
  "Authorizes an authenticated E2EE sender against `effective-caller-policy`
   (subnet membership, explicit peer allowlist with rotation-registry alias expansion,
    or verified `BIP-026` DAC / PQC `:grant-v1` `:capability-invoke`)."
  [effective-caller-policy {:keys [sender member-subnets dac service-id op rotation-registry revocation-ids]}]
  (let [pk (norm-pk sender)
        subs (set (or member-subnets #{}))
        req-sub (:required-subnet effective-caller-policy)
        allowed-peers (:allowed-peers effective-caller-policy)
        rev-set (when (seq revocation-ids) (set (keep norm-pk revocation-ids)))
        dac-subj-ok? (and (map? dac)
                          (or (= pk (norm-pk (:subject dac)))
                              (and (map? rotation-registry)
                                   (principal/principal-equal? pk (:subject dac) rotation-registry))))
        dac-ok? (boolean
                 (and (:allow-dac-scope? effective-caller-policy)
                      (true? (:verified? dac))
                      dac-subj-ok?
                      (contains? (set (:ops dac)) :capability-invoke)
                      (let [scopes (set (:plugin-scopes dac))]
                        (or (contains? scopes [:plugin service-id])
                            (contains? scopes [:plugin service-id op])))))]
    (cond
      (nil? pk)
      (plugin-fail-diag :plugin-caller-unauthenticated {})

      (and rev-set (principal/principal-in-set? pk rev-set rotation-registry))
      (plugin-fail-diag :plugin-caller-revoked {:sender pk})

      (and (some? allowed-peers) (not (principal/principal-in-set? pk allowed-peers rotation-registry)))
      (plugin-fail-diag :plugin-caller-not-allowed {:sender pk})

      (and req-sub (not (contains? subs req-sub)) (not dac-ok?))
      (plugin-fail-diag :plugin-caller-subnet-or-dac-required {:sender pk :required-subnet req-sub})

      (and (nil? req-sub) (nil? allowed-peers) (not dac-ok?))
      (plugin-fail-diag :plugin-caller-default-deny {:sender pk})

      :else
      {:ok? true :sender pk :via (if dac-ok? :dac :policy)})))

;; =============================================================================
;; 6. Single-Authority Generation-Tagged Plugin Registry Reducer (Rule 4 & 5)
;; =============================================================================

(defn init-plugin-registry
  "Creates initial single-authority plugin registry state (`0` atoms, Rule 4)."
  ([] (init-plugin-registry nil))
  ([opts]
   {:generation 1
    :service-generations {}
    :allow-describe? (boolean (:allow-describe? opts))
    :allow-paid-billing? (boolean (:allow-paid-billing? opts))
    :plugins {}
    :diagnostics {:last-error nil}}))

(defn plugin-service-generation
  "Returns the per-service generation integer for `svc` (BIP-059 S4a-2 H2b)."
  [state svc]
  (long (get-in state [:service-generations svc] 1)))

(defn- bump-service-generation
  [state svc]
  (update-in state [:service-generations svc] #(inc (long (or % 1)))))

(defn- inc-diag
  [state reason]
  (-> state
      (update-in [:diagnostics reason] schema/inc0)
      (assoc-in [:diagnostics :last-error] reason)))

(defn- build-durable-pins
  "Extracts non-secret durable pin descriptors for `plugins-pins.edn` (`Prism L2`, `M1`, `BIP-057 H1`)."
  [plugins]
  (into {}
        (map (fn [[svc p]]
               (let [a (:active p)]
                 [svc (cond-> (assoc (select-keys a [:manifest-cid :source-cid :authority])
                                     :service-id svc :version (get-in a [:manifest :version])
                                     :enabled? (boolean (:enabled? p)) :advertise? (boolean (:advertise? p))
                                     :operator-policy {:granted-capabilities (:effective-capabilities a)
                                                       :bounds (:effective-bounds a)
                                                       :caller-policy (:effective-caller-policy a)})
                        (map? (:pricing-override p)) (assoc :pricing-override (:pricing-override p)))])))
        plugins))

(defn verify-signed-pointer-for-plugin-install
  "Verifies a signed artifact pointer for non-local plugin installation (`Axiom M1` / `Lumen M2` / `BIP-057 Pre-Gate` / `Gate HH-3a`).
   Derives `:actual-authority` strictly from the cryptographically verified `:pointer/authority`
   (never self-asserted), checks `(:pointer/target pointer) == expected-manifest-cid`, asserts
   `:pointer/subnet` / `:pointer/path` when supplied, and enforces optional `opts`
   (`:rotation-registry`, `:require-pqc?`/`:require-pqc-identity?`, `:now-epoch`/`:current-epoch`,
    `:now-ms`, `:dsa-provider`)."
  ([pointer expected-manifest-cid]
   (verify-signed-pointer-for-plugin-install pointer expected-manifest-cid nil nil nil))
  ([pointer expected-manifest-cid expected-subnet expected-path]
   (verify-signed-pointer-for-plugin-install pointer expected-manifest-cid expected-subnet expected-path nil))
  ([pointer expected-manifest-cid expected-subnet expected-path opts]
   (let [exp-cid (schema/normalize-cid64 expected-manifest-cid)
         req-pqc? (boolean (schema/kget opts :require-pqc-identity? :require-pqc?))
         cur-ep (schema/kget opts :current-epoch :now-epoch)
         rot-reg (:rotation-registry opts)
         ptr-ctx (when (map? opts)
                   (cond-> (merge {:replication-pin-only? true} opts)
                     req-pqc? (assoc :require-pqc-identity? true)
                     (some? cur-ep) (assoc :current-epoch cur-ep)))
         vptr (when (map? pointer) (if ptr-ctx (data/verify-pointer pointer ptr-ctx) (data/verify-pointer pointer)))
         target (schema/normalize-cid64 (:pointer/target pointer))
         actual-auth (norm-pk (:pointer/authority pointer))
         rot-chk (when (and (map? rot-reg) actual-auth)
                   (principal/check-authoritative-write rot-reg actual-auth))
         ptr-sub (some-> (:pointer/subnet pointer) str str/trim not-empty)
         ptr-path (some-> (:pointer/path pointer) str str/trim not-empty)
         exp-sub (some-> expected-subnet str str/trim not-empty)
         exp-path (some-> expected-path str str/trim not-empty)]
     (cond
       (not (and (map? vptr) (true? (:ok? vptr))))
       (plugin-fail-diag :plugin-pointer-signature-invalid {:detail (:error vptr)})

       (and (map? rot-chk) (not (:ok? rot-chk)))
       (plugin-fail-diag :plugin-pointer-authority-rotated {:authority actual-auth :detail (:error rot-chk)})

       (or (nil? exp-cid) (not= target exp-cid))
       (plugin-fail-diag :plugin-pointer-target-mismatch {:expected exp-cid :actual target})

       (or (and exp-sub (not= ptr-sub exp-sub))
           (and exp-path (not= ptr-path exp-path)))
       (plugin-fail-diag :plugin-pointer-scope-mismatch
                         {:expected-subnet exp-sub :actual-subnet ptr-sub
                          :expected-path exp-path :actual-path ptr-path})

       (nil? actual-auth)
       (plugin-fail-diag :plugin-authority-mismatch {:detail "missing-pointer-authority"})

       :else
       {:ok? true
        :actual-authority actual-auth
        :manifest-cid target
        :seq (:pointer/seq pointer)}))))

(defn- extract-grant-plugin-scopes
  [g]
  (let [op-scopes (keep (fn [k]
                          (when (keyword? k)
                            (let [ns-s (namespace k)]
                              (cond
                                (and ns-s (str/starts-with? ns-s "plugin.")) [:plugin (subs ns-s 7) k]
                                (= ns-s "plugin") [:plugin (name k)]
                                :else nil))))
                        (:grant/ops g))
        pglob (:grant/path-glob g)
        path-scope (when (and (string? pglob) (str/starts-with? pglob "plugin/"))
                     (let [seg (second (str/split pglob #"/"))]
                       (when (and (string? seg) (not (str/blank? seg)) (not= seg "*") (not= seg "**"))
                         [:plugin seg])))]
    (cond-> (set op-scopes)
      path-scope (conj path-scope))))

(defn- ->kw
  [x]
  (if (string? x)
    (some-> x str/trim (str/replace #"^:" "") not-empty keyword)
    x))

(defn- verify-wire-grant-v1
  [raw pk opts]
  (let [sanitized (grant/normalize-wire-grant-v1 raw)]
    (if-not (= :peer-rpc (:grant/kind sanitized))
      [:err :grant-kind-not-peer-rpc]
      (let [res (peer-rpc/verify-peer-rpc-grant
                 sanitized
                 (assoc opts :sender pk
                        :revocation-ids (set (or (:revocation-ids opts) #{}))))]
        (if (:ok? res)
          [:ok {:verified? true :subject pk :ops #{:capability-invoke}
                :plugin-scopes (extract-grant-plugin-scopes sanitized) :grant-id (:grant-id res)}]
          [:err (or (:error res) :grant-rejected)])))))

(defn verify-wire-dac-for-plugin-invoke
  "BIP-057 Pre-Gate (`Lumen H2`) + Gate HH-3a/HH-3b: Cryptographically verifies an untrusted wire `:dac`
   (legacy DAC via `data/verify-dac` OR first-class PQC `:grant-v1` `:peer-rpc` via
    `grant/verify-grant-signature` + `grant/authorized?`) before `:admit-invoke`.
   - Normalizes JSON string-keyed `:grant-v1` maps on ingress (`Vector L1`).
   - Strips `:verified?` / `:subject` / `:plugin-scopes` on ingress (never trusts wire assertions).
   - Emits structured Rule 5 `:diagnose` (`:plugin-wire-dac-rejected` / `:plugin-wire-grant-rejected`)
     via `:on-diagnose` callback and/or `:return-result? true`."
  [raw-dac {:keys [sender trust-anchors current-epoch revocation-ids rotation-registry
                   require-pqc-identity? disallow-never-expires? return-result? on-diagnose] :as opts}]
  (let [pk (norm-pk sender)
        emit-fail (fn [reason detail]
                    (let [f (plugin-fail-diag reason detail)]
                      (when (fn? on-diagnose) (on-diagnose (:diagnose f)))
                      (when return-result? f)))
        emit-ok #(if return-result? {:ok? true :dac %} %)]
    (cond
      (nil? raw-dac) (when return-result? {:ok? true :dac nil})
      (not (and (map? raw-dac) pk)) (emit-fail :plugin-wire-dac-rejected {:detail :malformed-wire-dac})
      :else
      (let [san (dissoc raw-dac :verified? "verified?" :subject "subject" :plugin-scopes "plugin-scopes")]
        (if (= :grant-v1 (->kw (schema/kget san :bitecho/type "bitecho/type")))
          (let [[tag v] (verify-wire-grant-v1 san pk opts)]
            (if (= :ok tag) (emit-ok v) (emit-fail :plugin-wire-grant-rejected {:detail v})))
          (if (true? require-pqc-identity?)
            (emit-fail :plugin-wire-dac-rejected {:detail :pqc-identity-required})
            (let [vres (data/verify-dac san {:expected-agent-pubkey pk :trust-anchors trust-anchors
                                             :current-epoch (schema/long0 current-epoch)
                                             :revocation-ids (or revocation-ids #{})
                                             :rotation-registry rotation-registry
                                             :disallow-never-expires? (if (contains? opts :disallow-never-expires?)
                                                                        (boolean disallow-never-expires?) true)
                                             :required-scope "capability-invoke"})]
              (if (true? (:ok? vres))
                (emit-ok {:verified? true :subject pk :ops #{:capability-invoke}
                          :plugin-scopes (into #{}
                                               (keep #(cond
                                                        (and (vector? %) (= :plugin (first %)) (string? (second %))) %
                                                        (and (string? %) (str/starts-with? % "plugin:")) [:plugin (subs % 7)]))
                                               (or (:scopes vres) (:scopes san) (get san "scopes") []))})
                (emit-fail :plugin-wire-dac-rejected {:detail (or (:error vres) :dac-rejected)})))))))))

(defn prune-cancelled-reply-routes
  "Removes `[sender op req-id]` entries from `reply-routes` for any cancelled invocations
   emitted by `cancel-pending-for-service` (`Axiom L1` / `Lumen L1`)."
  [reply-routes effects]
  (apply dissoc (or reply-routes {})
         (keep #(when (and (= :reply (:op %))
                           (= :send-peer-rpc-res (:kind %))
                           (= :plugin-cancelled-by-lifecycle (get-in % [:response :error])))
                  [(norm-pk (:sender %)) (:rpc-op %) (:req-id %)])
               effects)))

(defn- parse-service-from-op
  [op]
  (when (keyword? op)
    (let [ns-str (namespace op)]
      (when (and ns-str (str/starts-with? ns-str "plugin."))
        (subs ns-str 7)))))

(defn canonical-plugin-payload-sha256
  "BIP-059 S0/S4a-2: Computes canonical Fressian SHA-256 hex digest of a plugin RPC payload map,
   delegating to `bitecho.rpc.registry/canonical-payload-sha256` (key-order invariant, `0` `pr-str`)."
  [payload]
  (rpc-reg/canonical-payload-sha256 (if (some? payload) payload {})))

(defn- make-plugin-audit
  [m]
  (-> (select-keys m [:service-id :version :generation :caller :req-id :payload-sha256 :result-sha256 :error])
      (assoc :fx/type :fx/emit :op :event :kind :audit :rpc-op (:op m) :event :plugin-rpc-invocation :ok? (boolean (:ok? m))
             :steps (schema/long0 (:steps m)) :alloc-bytes (schema/long0 (:alloc-bytes m))
             :duration-ms (schema/long0 (:duration-ms m)) :ts-ms (schema/long0 (:now-ms m)))))

(defn- make-exec-invoke-fx
  [svc rec cur-gen svc-gen nsq kv-state active]
  {:sender (:sender rec)
   :req-id (:req-id rec)
   :payload (:payload rec)
   :payload-sha256 (:payload-sha256 rec)
   :fx/type :fx/host
   :op :spawn
   :action :execute-plugin-invoke
   :rpc-op (:op rec)
   :service-id svc
   :generation cur-gen
   :service-generation svc-gen
   :service-seq nsq
   :state kv-state
   :bounds (:effective-bounds active)
   :capabilities (:effective-capabilities active)})

(defn- cancel-pending-for-service
  "Drains `:in-flight` and `:queue` on generation-bumping lifecycle transitions (`Lumen M3`)
   so an orphaned `:in-flight` slot can never permanently wedge a service."
  [st svc p]
  (let [pending (cond-> []
                  (:in-flight p) (conj (:in-flight p))
                  (seq (:queue p)) (into (:queue p)))
        cancel-fx (mapv (fn [rec]
                          {:fx/type :fx/emit
                           :op :reply
                           :kind :send-peer-rpc-res
                           :service-id svc
                           :rpc-op (:op rec)
                           :sender (:sender rec)
                           :req-id (:req-id rec)
                           :response {:ok? false :error :plugin-cancelled-by-lifecycle}})
                        pending)
        st1 (if (seq pending)
              (reduce (fn [acc _] (inc-diag acc :plugin-cancelled-by-lifecycle)) st pending)
              st)
        diag-fx (mapv (fn [rec]
                        {:fx/type :fx/diagnose
                         :reason :plugin-cancelled-by-lifecycle
                         :service-id svc
                         :req-id (:req-id rec)})
                      pending)]
    [st1 (into cancel-fx diag-fx)]))

(defn- find-pending-invoke
  "Returns matching pending request in `:in-flight` or `:queue` for `[pk op req-id]` (`Lumen M2`)."
  [p pk op req-id]
  (let [match? (fn [r]
                 (and (map? r)
                      (= pk (:sender r))
                      (= op (:op r))
                      (= req-id (:req-id r))))]
    (or (when (match? (:in-flight p)) (:in-flight p))
        (some #(when (match? %) %) (:queue p)))))

(defn transition-plugin-registry
  "Pure single-authority reducer `(transition-plugin-registry state event) -> [new-state effects]`.
   Enforces stale-generation rejection, dual-CID/authority pinning, anti-downgrade + `.lkg`
   rollback, per-service single-flight serialization + bounded queue (`<= 8`), scoped
   `[sender service-id op req-id]` idempotency with `:payload-sha256` verification (`Axiom M1`),
   atomic KV state commit, and exact `:diagnose` + redacted audit conservation (Rules 4 & 5)."
  [state event]
  (let [st (or state (init-plugin-registry))
        cur-gen (schema/long0 (:generation st) 1)
        ev-gen (:generation event)
        fail (fn [reason detail]
               (let [diag (merge {:fx/type :fx/diagnose :reason reason} detail)]
                 [(inc-diag st reason) [diag]]))]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (fail :stale-generation-ignored {:event-gen ev-gen :current-gen cur-gen :event-type (:type event)})
      (case (:type event)
        :install-plugin
        (let [vres (validate-plugin-manifest
                    (:manifest-bytes event)
                    (assoc (select-keys event [:expected-manifest-cid :source-bytes
                                               :expected-authority :actual-authority])
                           :allow-paid-billing? (boolean (:allow-paid-billing? st))))]
          (if-not (:ok? vres)
            (fail (:error vres) (:detail vres))
            (let [manifest (:manifest vres)
                  svc (:service-id manifest)
                  existing (get-in st [:plugins svc])
                  op-res (intersect-operator-policy manifest (:operator-policy event))]
              (cond
                (not (:ok? op-res))
                (fail (:error op-res) (:detail op-res))

                (and existing (not= (:authority vres) (get-in existing [:active :authority])))
                (fail :plugin-service-id-already-installed
                      {:service-id svc :pinned-authority (get-in existing [:active :authority])})

                (and existing (<= (:version manifest) (get-in existing [:active :manifest :version])))
                (fail :plugin-version-downgrade-rejected
                      {:service-id svc
                       :current-version (get-in existing [:active :manifest :version])
                       :incoming-version (:version manifest)})

                :else
                (let [bundle {:manifest manifest
                              :manifest-cid (:manifest-cid vres)
                              :source-cid (:source-cid vres)
                              :authority (:authority vres)
                              :effective-capabilities (:effective-capabilities op-res)
                              :effective-bounds (:effective-bounds op-res)
                              :effective-caller-policy (:effective-caller-policy op-res)}
                      pricing-ov (when (map? (:pricing-override event)) (:pricing-override event))
                      entry (if existing
                              (-> existing
                                  (assoc :lkg (:active existing)
                                         :lkg-pricing-override (:pricing-override existing)
                                         :active bundle
                                         :pricing-override pricing-ov
                                         :in-flight nil
                                         :queue []))
                              (cond-> {:service-id svc
                                       :enabled? false
                                       :advertise? false
                                       :active bundle
                                       :lkg nil
                                       :lkg-pricing-override nil
                                       :kv-state nil
                                       :service-seq 0
                                       :in-flight nil
                                       :queue []}
                                pricing-ov (assoc :pricing-override pricing-ov)))
                      [st-c cancel-fx] (if existing
                                         (cancel-pending-for-service st svc existing)
                                         [st []])
                      st' (-> st-c
                              (assoc-in [:plugins svc] entry)
                              (bump-service-generation svc))]
                  [st' (into [{:fx/type :fx/persist :op :async :kind :plugin-pins
                               :installed-service-id svc
                               :pins (build-durable-pins (:plugins st'))}]
                             cancel-fx)])))))

        (:enable-plugin :disable-plugin :rollback-plugin :remove-plugin)
        (let [svc (:service-id event)
              p (get-in st [:plugins svc])
              ev-t (:type event)]
          (cond
            (nil? p) (fail :plugin-not-found {:service-id svc})
            (and (= :rollback-plugin ev-t) (nil? (:lkg p))) (fail :plugin-no-lkg-available {:service-id svc})
            :else
            (let [[st-c cancel-fx] (cancel-pending-for-service st svc p)
                  st1 (case ev-t
                        :remove-plugin (update st-c :plugins dissoc svc)
                        :enable-plugin (update-in st-c [:plugins svc]
                                                  #(cond-> (assoc % :enabled? true :in-flight nil :queue [])
                                                     (contains? event :advertise?)
                                                     (assoc :advertise? (boolean (:advertise? event)))))
                        :disable-plugin (update-in st-c [:plugins svc] assoc :enabled? false :in-flight nil :queue [])
                        :rollback-plugin (update-in st-c [:plugins svc] assoc
                                                    :active (:lkg p) :pricing-override (:lkg-pricing-override p)
                                                    :lkg nil :lkg-pricing-override nil :in-flight nil :queue []))
                  st' (bump-service-generation st1 svc)]
              [st' (into [{:fx/type :fx/persist :op :async :kind :plugin-pins :pins (build-durable-pins (:plugins st'))}] cancel-fx)])))

        :describe-plugins
        (let [pk (norm-pk (:sender event))]
          (cond
            (not (true? (:allow-describe? st)))
            (fail :plugin-describe-disabled {})

            (nil? pk)
            (fail :plugin-caller-unauthenticated {})

            :else
            (let [visible
                  (into []
                        (keep
                         (fn [[svc p]]
                           (when (:enabled? p)
                             (let [cp (get-in p [:active :effective-caller-policy])
                                   auth (authorize-plugin-caller
                                         cp {:sender pk
                                             :member-subnets (:member-subnets event)
                                             :dac (:dac event)
                                             :service-id svc
                                             :rotation-registry (:rotation-registry event)
                                             :revocation-ids (:revocation-ids event)})]
                               (when (:ok? auth)
                                 {:service-id svc
                                  :version (get-in p [:active :manifest :version])
                                  :ops (get-in p [:active :manifest :ops])})))))
                        (:plugins st))]
              [st [{:fx/type :fx/emit :op :reply :kind :send-plugin-describe :sender pk :plugins visible}]])))

        :admit-invoke
        (let [op (:op event)
              svc (parse-service-from-op op)
              p (when svc (get-in st [:plugins svc]))
              pk (norm-pk (:sender event))
              req-id (:req-id event)
              payload (or (:payload event) {})
              payload-bytes (fressian/encode-canonical payload)
              payload-sha (crypto/sha256-hex payload-bytes)]
          (cond
            (nil? svc)
            (fail :plugin-invalid-op {:op op})

            (nil? p)
            (fail :plugin-not-found {:service-id svc})

            (not (true? (:enabled? p)))
            (fail :plugin-disabled {:service-id svc})

            (not (some #(= op (:op %)) (get-in p [:active :manifest :ops])))
            (fail :plugin-op-not-registered {:service-id svc :op op})

            (not (and (string? req-id) (not (str/blank? req-id)) (<= (count req-id) 128)))
            (fail :plugin-missing-req-id {:service-id svc})

            (> (fressian/count-bytes payload-bytes) max-payload-bytes)
            (fail :plugin-payload-too-large {:service-id svc :max-bytes max-payload-bytes})

            (and (not (true? (:allow-paid-billing? st)))
                 (pos? (schema/long0 (get-in p [:active :manifest :price-ech]))))
            (fail :plugin-billing-not-wired {:service-id svc})

            :else
            (let [auth (authorize-plugin-caller
                        (get-in p [:active :effective-caller-policy])
                        {:sender pk
                         :member-subnets (:member-subnets event)
                         :dac (:dac event)
                         :service-id svc
                         :op op
                         :rotation-registry (:rotation-registry event)
                         :revocation-ids (:revocation-ids event)})]
              (if-not (:ok? auth)
                (fail (:error auth) (:detail auth))
                (let [pending-dup (find-pending-invoke p pk op req-id)
                      svc-gen (plugin-service-generation st svc)]
                  (cond
                    (and pending-dup (not= payload-sha (:payload-sha256 pending-dup)))
                    (fail :plugin-idempotency-payload-mismatch
                          {:service-id svc :op op :sender pk :req-id req-id :pending? true})

                    pending-dup
                    (fail :plugin-invoke-already-in-flight
                          {:service-id svc :op op :sender pk :req-id req-id})

                    (nil? (:in-flight p))
                    (let [next-seq (inc (schema/long0 (:service-seq p)))
                          req-rec {:req-id req-id :sender pk :op op :payload payload
                                   :payload-sha256 payload-sha :service-seq next-seq
                                   :service-generation svc-gen
                                   :now-ms (schema/long0 (:now-ms event))}
                          act (:active p)
                          st' (-> st
                                  (assoc-in [:plugins svc :in-flight] req-rec)
                                  (assoc-in [:plugins svc :service-seq] next-seq))]
                      [st' [(make-exec-invoke-fx
                             svc req-rec cur-gen svc-gen next-seq
                             (when (contains? (:effective-capabilities act) :cap/kv-scoped) (:kv-state p))
                             act)]])

                    (>= (count (:queue p)) max-service-queue)
                    (fail :plugin-service-busy {:service-id svc :queue-depth (count (:queue p))})

                    :else
                    (let [q-rec {:req-id req-id :sender pk :op op :payload payload
                                 :payload-sha256 payload-sha :service-generation svc-gen
                                 :now-ms (schema/long0 (:now-ms event))}]
                      [(update-in st [:plugins svc :queue] conj q-rec) []])))))))

        :complete-invoke
        (let [svc (:service-id event)
              p (get-in st [:plugins svc])
              inflight (:in-flight p)
              pk (norm-pk (:sender event))
              req-id (:req-id event)
              cur-sgen (plugin-service-generation st svc)
              ev-sgen (:service-generation event)]
          (cond
            ;; Per-service generation fence (H2b): enforces exact match whenever :service-generation is supplied
            ;; (all S4a-2 shell callers) or when live inflight was stamped under a prior service generation
            ;; (preserving legacy unit-test compat where :service-generation is omitted and inflight matches cur-sgen).
            (or (and (some? ev-sgen)
                     (or (not (integer? ev-sgen))
                         (not= (long ev-sgen) cur-sgen)
                         (and inflight
                              (some? (:service-generation inflight))
                              (not= (long ev-sgen) (long (:service-generation inflight))))))
                (and inflight
                     (some? (:service-generation inflight))
                     (not= (long (:service-generation inflight)) cur-sgen)))
            (fail :stale-generation-ignored
                  {:service-id svc
                   :event-service-gen ev-sgen
                   :current-service-gen cur-sgen
                   :event-type :complete-invoke})

            (or (nil? p) (nil? inflight) (not= req-id (:req-id inflight)) (not= pk (:sender inflight)))
            (fail :plugin-unknown-or-stale-completion {:service-id svc :req-id req-id})

            :else
            (let [op (:op inflight)
                  kv-granted? (contains? (get-in p [:active :effective-capabilities]) :cap/kv-scoped)
                  max-st-bytes (get-in p [:active :effective-bounds :max-state-bytes] schema/default-plugin-state-bytes)
                  max-out-bytes (get-in p [:active :effective-bounds :max-output-bytes] schema/max-sci-output-bytes)
                  next-st (:next-state event)
                  redacted-data (when (true? (:ok? event))
                                  (schema/sanitize-repl-snapshot (or (:data event) {})))
                  output-too-big? (and (true? (:ok? event))
                                       (> (fressian/utf8-byte-len (pr-str redacted-data)) max-out-bytes))
                  next-st-too-big? (and (true? (:ok? event))
                                        (not output-too-big?)
                                        kv-granted?
                                        (some? next-st)
                                        (> (fressian/utf8-byte-len (pr-str next-st)) max-st-bytes))
                  eff-ok? (and (true? (:ok? event)) (not output-too-big?) (not next-st-too-big?))
                  eff-err (cond
                            output-too-big? :plugin-output-too-large
                            next-st-too-big? :plugin-state-too-large
                            (not eff-ok?) (or (:error event) :plugin-exec-failed)
                            :else nil)
                  resp (if eff-ok?
                         {:ok? true :data redacted-data}
                         {:ok? false :error eff-err})
                  result-sha (rpc-reg/canonical-payload-sha256 resp)
                  q (:queue p)
                  [next-inflight rem-q next-seq next-exec-fx]
                  (if (seq q)
                    (let [head-q (first q)
                          nsq (inc (schema/long0 (:service-seq p)))
                          inf (assoc head-q :service-seq nsq :service-generation cur-sgen)]
                      [inf (vec (rest q)) nsq
                       [(make-exec-invoke-fx
                         svc head-q cur-gen cur-sgen nsq
                         (when kv-granted? (if (and eff-ok? (contains? event :next-state)) next-st (:kv-state p)))
                         (:active p))]])
                    [nil [] (:service-seq p) []])
                  p' (cond-> (-> p
                                 (assoc :in-flight next-inflight
                                        :queue rem-q
                                        :service-seq next-seq))
                       (and eff-ok? kv-granted? (contains? event :next-state))
                       (assoc :kv-state next-st))
                  st' (cond-> (assoc-in st [:plugins svc] p')
                        output-too-big? (inc-diag :plugin-output-too-large)
                        next-st-too-big? (inc-diag :plugin-state-too-large))
                  fx (cond-> [{:fx/type :fx/emit
                               :op :reply
                               :kind :send-peer-rpc-res
                               :service-id svc
                               :rpc-op op
                               :sender pk
                               :req-id req-id
                               :response resp}
                              (make-plugin-audit
                               {:service-id svc
                                :op op
                                :version (get-in p [:active :manifest :version])
                                :generation cur-gen
                                :caller pk
                                :req-id req-id
                                :payload-sha256 (:payload-sha256 inflight)
                                :result-sha256 result-sha
                                :ok? eff-ok?
                                :error eff-err
                                :steps (:steps event)
                                :alloc-bytes (:alloc-bytes event)
                                :duration-ms (:duration-ms event)
                                :now-ms (:now-ms event)})]
                       output-too-big?
                       (conj {:fx/type :fx/diagnose :reason :plugin-output-too-large :service-id svc})
                       next-st-too-big?
                       (conj {:fx/type :fx/diagnose :reason :plugin-state-too-large :service-id svc})
                       (seq next-exec-fx)
                       (into next-exec-fx))]
              [st' fx])))

        (fail :plugin-unknown-event {:event-type (:type event)})))))

(defn reload-durable-pins
  "Purely reloads persisted `plugins-pins.edn` entries at boot (`Prism L2` / `Lumen M1`).
   Verifies every manifest & source blob fail-closed via `:install-plugin` (+ `:enable-plugin`
   when `:enabled? true`). Any missing or tampered blob fails closed with a counted `:diagnose`
   and is NOT enabled. Returns `{:registry reg' :sources {scid src-str} :diagnostics [...]}`."
  [init-opts pins blob-lookup-fn now-ms]
  (let [ts (schema/long0 now-ms)
        diags-of #(filterv schema/diagnose? %)]
    (reduce-kv
     (fn [{:keys [registry sources diagnostics]} svc pin]
       (let [mcid (schema/normalize-cid64 (:manifest-cid pin))
             scid (schema/normalize-cid64 (:source-cid pin))
             auth (norm-pk (:authority pin))
             sbytes (when scid (blob-lookup-fn scid))
             [reg1 fx1] (transition-plugin-registry
                         registry
                         {:type :install-plugin :manifest-bytes (when mcid (blob-lookup-fn mcid))
                          :expected-manifest-cid mcid :source-bytes sbytes
                          :expected-authority auth :actual-authority auth
                          :operator-policy (or (:operator-policy pin) {})
                          :pricing-override (:pricing-override pin) :now-ms ts})
             d1 (diags-of fx1)]
         (if (seq d1)
           {:registry reg1 :sources sources :diagnostics (into diagnostics d1)}
           (let [sstr (platform/safe-try #(fressian/bytes->utf8 sbytes))
                 [reg2 fx2] (if (true? (:enabled? pin))
                              (transition-plugin-registry
                               reg1 {:type :enable-plugin :service-id svc
                                     :advertise? (boolean (:advertise? pin)) :now-ms ts})
                              [reg1 []])]
             {:registry reg2
              :sources (if (string? sstr) (assoc sources scid sstr) sources)
              :diagnostics (into diagnostics (diags-of fx2))}))))
     {:registry (init-plugin-registry init-opts) :sources {} :diagnostics []}
     (or pins {}))))

(defn register-plugin-entry-in-gateway
  "Purely registers a single plugin registry entry into `pipeline-state`, preserving `:pricing-override`
   and `:advertise?` while keeping `:burn` / `:free` `:recipient-principal` nil. Returns `[pipe' fx]`."
  [pipe entry]
  (let [b (:active entry)]
    (if-not (map? b)
      [pipe []]
      (let [ov0 (if (map? (:pricing-override entry)) (:pricing-override entry) {})
            eff-p (long (if (some? (:price-ech ov0)) (:price-ech ov0) (or (get-in b [:manifest :price-ech]) 0)))
            eff-m (or (:settlement-mode ov0) (if (pos? eff-p) :escrow :free))
            prov (:provider-principal pipe)
            ov (cond-> (assoc ov0 :advertise? (boolean (:advertise? entry)))
                 (and (= :escrow eff-m) prov (nil? (:recipient-principal ov0)))
                 (assoc :recipient-principal prov))]
        (pipeline/register-service pipe (resolve-plugin-service-spec b ov))))))

(defn register-reloaded-plugins-in-gateway
  "BIP-057/063 (`Nexus H1`, `Lumen L1`): Purely registers all reloaded plugins from `registry`
   into `pipeline-state` at boot, preserving each plugin's persisted `:pricing-override` and `:advertise?`
   so paid plugins NEVER fall back to free execution across restart, and `:burn` / `:free` plugins keep
   `nil` `:recipient-principal` (preserving exact `:descriptor-hash`).
   Returns `{:gateway pipe' :diagnostics [...]}`."
  [pipe-state registry]
  (reduce-kv
   (fn [{:keys [gateway diagnostics]} _svc entry]
     (let [[gw' fx] (register-plugin-entry-in-gateway gateway entry)]
       {:gateway gw' :diagnostics (into diagnostics (filter #(and (schema/diagnose? %) (not= :info (:severity %)))) fx)}))
   {:gateway (or pipe-state (pipeline/init-pipeline-state {:role :light-node})) :diagnostics []}
   (or (:plugins registry) {})))
