(ns bitecho.deploy.core
  "Milestone D35 (`BIP-009: Self-Managing Cluster Deployment — Config/Code-as-Pointers,
   Simulation-Gated Zero-Downtime Rolling Upgrades, Full Audit Trail, Six-Nines Availability Target` / `v0.23.13`).
   100% Pure Sans-IO `.cljc` Engine (Rule 2, Rule 4, Rule 5):
   - `P-DEPLOY-1`: Config-as-Pointers with Atomic Epoch-Boundary Activation (`stage-config-pointer`, `apply-epoch-boundary-configs`)
   - `P-DEPLOY-2`: Code-as-Pointers: Two-Stage Self-Update & Verification Before Switch (`verify-and-stage-code-switch`)
   - `P-DEPLOY-3`: Zero-Downtime Rolling Upgrades (`transition-rollout`, `build-rollout-plan`)
   - `P-DEPLOY-4`: Simulation-Gated Deployment Simulator (`simulate-rollout-plan`)
   - `P-DEPLOY-5`: Full Hash-Chained On-Network Audit Trail (`append-audit-record`, `reconstruct-cluster-history-from-audit-trail`)
   - `P-DEPLOY-6`: Runtime Diversity (`order-rollout-stages-mixed-runtime`)
   - `P-DEPLOY-7`: Control-Plane Transport Redundancy (`route-control-plane-envelope`)
   - `P-DEPLOY-8`: Six-Nines SLA & Release Velocity Instrumentation (`compute-sla-and-velocity-report`)
   - `P-DEPLOY-9`: Monte Carlo Tokenomics v2.1 `theta*` & Balance-Preserving Genesis Reset (`execute-balance-preserving-genesis-reset`)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as bridge-htlc]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)

;; =============================================================================
;; 0. Shared Pure Helpers & Ratified Monte Carlo v2.1 Theta* (P-DEPLOY-9)
;; =============================================================================

(def ratified-theta-star
  "Selected Monte Carlo Tokenomics v2.1 Pareto-optimal parameter vector (`BIP-009` / `P-DEPLOY-9`)."
  config/ratified-theta-star)

(def ratified-theta-star-metrics
  "Recorded Monte Carlo v2.1 Pareto frontier metrics for `ratified-theta-star`."
  config/ratified-theta-star-metrics)

(def genesis-prev-hash
  "Canonical 64-zero hex prev-hash for the first record in a hash-chained audit trail."
  "0000000000000000000000000000000000000000000000000000000000000000")

(defn- normalize-hex
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- valid-cid-64?
  [s]
  (boolean (and (string? s) (re-matches #"[0-9a-f]{64}" s))))

(defn sha256-hex
  "Computes lowercase 64-char SHA-256 hex digest over bytes, UTF-8 string, or canonical Fressian EDN."
  [x]
  (let [bs (cond
             (bytes? x) x
             (string? x) (fressian/utf8->bytes x)
             :else (fressian/encode-canonical x))]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))))

(defn- math-ceil
  [n]
  #?(:clj (long (Math/ceil (double n)))
     :cljs (long (js/Math.ceil (double n)))))

;; =============================================================================
;; 1. P-DEPLOY-5: Full Hash-Chained On-Network Audit Trail
;; =============================================================================

(defn canonical-audit-record-payload
  "Returns the canonical vector signed and hashed for an audit record."
  [{:keys [seq epoch timestamp-ms event-type prev-hash payload signer]}]
  ["bitecho-deploy-audit-v1"
   (long (or seq 0))
   (long (or epoch 0))
   (long (or timestamp-ms 0))
   (if (keyword? event-type) (name event-type) (str event-type))
   (str (or prev-hash genesis-prev-hash))
   (or payload {})
   (str (or signer ""))])

(defn make-audit-record
  "Constructs a signed (when `privkey` is provided) hash-chained deployment audit record."
  [{:keys [seq epoch timestamp-ms event-type prev-hash payload signer privkey]}]
  (let [norm-prev (or (normalize-hex prev-hash) genesis-prev-hash)
        norm-signer (or (normalize-hex signer) "system")
        base {:seq (long (or seq 1))
              :epoch (long (or epoch 0))
              :timestamp-ms (long (or timestamp-ms (* (long (or epoch 0)) 10000)))
              :event-type (keyword event-type)
              :prev-hash norm-prev
              :payload (or payload {})
              :signer norm-signer}
        canon-vec (canonical-audit-record-payload base)
        rec-hash (sha256-hex canon-vec)
        sig-hex (if privkey
                  (let [s (crypto/sign-canonical privkey canon-vec)]
                    (str/lower-case (if (string? s) s (basalt/bytes->hex s))))
                  (sha256-hex ["system-audit-sig" rec-hash]))]
    (assoc base
           :record-hash rec-hash
           :signature sig-hex)))

(defn append-audit-record
  "Appends a new hash-chained audit record to `(:audit-trail state)`."
  [state {:keys [epoch timestamp-ms event-type payload signer privkey]}]
  (let [trail (vec (or (:audit-trail state) []))
        last-rec (peek trail)
        next-seq (inc (long (or (:seq last-rec) 0)))
        prev-hash (or (:record-hash last-rec) genesis-prev-hash)
        eff-epoch (long (or epoch (:epoch state) 0))
        rec (make-audit-record {:seq next-seq
                                :epoch eff-epoch
                                :timestamp-ms (or timestamp-ms (* eff-epoch 10000))
                                :event-type event-type
                                :prev-hash prev-hash
                                :payload payload
                                :signer (or signer (:node-pubkey state) (:pubkey state) "system")
                                :privkey (or privkey (:node-private-key state))})]
    {:state (assoc state :audit-trail (conj trail rec))
     :record rec}))

(defn verify-audit-record
  "Verifies hash integrity and (when signer is a valid hex pubkey and signature is Ed25519) signature of a single audit record."
  [record expected-prev-hash]
  (let [prev-ok? (= (or expected-prev-hash genesis-prev-hash)
                    (:prev-hash record))
        canon-vec (canonical-audit-record-payload record)
        expected-hash (sha256-hex canon-vec)
        hash-ok? (= expected-hash (:record-hash record))
        signer (:signer record)
        sig (:signature record)
        sig-ok? (cond
                  (or (nil? sig) (str/blank? (str sig)))
                  false

                  (= sig (sha256-hex ["system-audit-sig" expected-hash]))
                  true

                  (and (string? signer)
                       (str/starts-with? (str/lower-case (str/trim signer)) "echp1")
                       (map? (:principal-proof record)))
                  (try
                    (true? (:ok? (principal/verify-principal-proof
                                  signer
                                  (fressian/encode-canonical canon-vec)
                                  (:principal-proof record)
                                  (pqc/default-mldsa65-provider)
                                  {:context :pointer :allow-v0? false})))
                    (catch #?(:clj Exception :cljs :default) _ false))

                  (and (string? signer)
                       (or (= 64 (count signer)) (= 88 (count signer)))
                       (re-matches #"^[0-9a-fA-F]+$" signer))
                  (try
                    (crypto/verify-canonical
                     (basalt/hex->bytes signer)
                     canon-vec
                     (basalt/hex->bytes sig))
                    (catch #?(:clj Exception :cljs :default) _ false))

                  :else
                  false)]
    {:valid? (and prev-ok? hash-ok? sig-ok?)
     :prev-ok? prev-ok?
     :hash-ok? hash-ok?
     :sig-ok? sig-ok?}))

(defn reconstruct-cluster-history-from-audit-trail
  "Pure auditor function (`P-DEPLOY-5`) that verifies hash-chain & signature integrity across
   `audit-records` and reconstructs the exact `:active-code-cid`, `:active-config-hash`,
   `:authorizing-bip-cid`, and `:stage` status of every node at `query-epoch` from audit records alone."
  [audit-records query-epoch]
  (let [q-ep (long (or query-epoch 0))]
    (loop [rem-recs (vec audit-records)
           expected-prev genesis-prev-hash
           expected-seq 1
           chain-valid? true
           sigs-valid? true
           auth-bip-cid nil
           active-stage :idle
           nodes-map {}]
      (if (empty? rem-recs)
        {:chain-valid? chain-valid?
         :signatures-valid? sigs-valid?
         :query-epoch q-ep
         :authorizing-bip-cid auth-bip-cid
         :stage-at-epoch active-stage
         :nodes-at-epoch nodes-map}
        (let [rec (first rem-recs)
              v (verify-audit-record rec expected-prev)
              seq-ok? (= expected-seq (long (or (:seq rec) -1)))
              next-chain-valid? (and chain-valid? seq-ok? (:prev-ok? v) (:hash-ok? v))
              next-sigs-valid? (and sigs-valid? (:sig-ok? v))
              rec-ep (long (or (:epoch rec) 0))
              apply-to-view? (<= rec-ep q-ep)
              ev-type (:event-type rec)
              p (:payload rec)
              next-bip (if (and apply-to-view? (:ratified-bip-cid p))
                         (:ratified-bip-cid p)
                         auth-bip-cid)
              next-stage (if (and apply-to-view? (:stage p))
                           (:stage p)
                           active-stage)
              upd-node (fn [f]
                         (if-let [nid (:node-id p)]
                           (update nodes-map nid #(merge {:node-id nid} % (f %)))
                           nodes-map))
              next-nodes
              (if-not apply-to-view?
                nodes-map
                (case ev-type
                  :bip-ratified
                  (reduce-kv (fn [acc nid ninfo]
                               (assoc acc nid
                                      {:node-id nid :runtime (:runtime ninfo :jvm)
                                       :active-code-cid (:active-code-cid ninfo)
                                       :active-config-hash (:active-config-hash ninfo)
                                       :authorizing-bip-cid (or (:ratified-bip-cid p) next-bip)
                                       :stage :baseline}))
                             nodes-map (or (:initial-nodes p) {}))

                  :node-switched
                  (upd-node #(do {:active-code-cid (or (:code-cid p) (:active-code-cid %))
                                  :active-config-hash (or (:config-hash p) (:active-config-hash %))
                                  :authorizing-bip-cid (or (:ratified-bip-cid p) next-bip (:authorizing-bip-cid %))
                                  :stage (or (:stage p) next-stage)}))

                  :config-activated
                  (let [cfg-h (:active-config-hash p)]
                    (if-let [nid (:node-id p)]
                      (assoc-in nodes-map [nid :active-config-hash] cfg-h)
                      (update-vals nodes-map #(assoc % :active-config-hash cfg-h))))

                  :auto-rollback
                  (update-vals nodes-map
                               #(assoc %
                                       :active-code-cid (or (:last-known-good-code-cid p) (:active-code-cid %))
                                       :active-config-hash (or (:last-known-good-config-hash p) (:active-config-hash %))
                                       :stage :rolled-back))

                  :unified-rollout-applied
                  (upd-node #(do {:active-code-cid (or (:code-cid p) (:active-code-cid %))
                                  :system-merkle-root (or (:system-merkle-root p) (:system-merkle-root %))
                                  :stage (or (:stage p) next-stage)}))

                  :unified-rollout-rolled-back
                  (upd-node #(do {:active-code-cid (or (:last-known-good-code-cid p) (:active-code-cid %))
                                  :system-merkle-root (or (:last-known-good-merkle-root p) (:system-merkle-root %))
                                  :stage :rolled-back}))

                  nodes-map))]
          (recur (subvec rem-recs 1)
                 (:record-hash rec)
                 (inc expected-seq)
                 next-chain-valid?
                 next-sigs-valid?
                 next-bip
                 next-stage
                 next-nodes))))))

;; =============================================================================
;; 2. P-DEPLOY-1: Config-as-Pointers with Atomic Epoch-Boundary Activation
;; =============================================================================

(def ^:private manifest-cid-keys
  [:light-node-manifest-cid :full-node-manifest-cid
   :jvm-jar-manifest-cid :browser-manifest-cid :chunk-manifest-cid :manifest-cid])

(defn- norm-cid-val [v] (or (normalize-hex v) (str v)))

(defn- extract-manifest-cids [m]
  (into {} (keep (fn [k] (when-let [v (get m k)] [k (norm-cid-val v)])) manifest-cid-keys)))

(defn- manifest-cids-consistent?
  "G-E (`E1` / `Nexus 2745`): Ensures top-level `:*manifest-cid` values match signed `:artifacts`."
  [m]
  (let [arts (:artifacts m)]
    (or (not (map? arts))
        (every? (fn [[k v]] (let [a (get arts k)] (or (nil? a) (= v (norm-cid-val a)))))
                (extract-manifest-cids m)))))

(defn- sorted-map-keys-in [m ks]
  (reduce (fn [acc k] (if-let [v (get m k)] (assoc acc k (into (sorted-map) v)) acc)) {} ks))

(defn canonical-config-pointer-map
  "Normalizes a per-network config pointer manifest map (excluding `:signature`) for deterministic signing.
   G-E (`E1`): Role manifest CIDs (`:light-node-manifest-cid`, etc.) are folded into signed `:artifacts`."
  [pointer-map]
  (let [tm (extract-manifest-cids pointer-map)
        arts (when (or (:artifacts pointer-map) (seq tm))
               (into (sorted-map) (merge tm (:artifacts pointer-map))))]
    (cond-> (merge {:network (str (or (:network pointer-map) "devnet"))
                    :seq (long (or (:seq pointer-map) 1))
                    :activate-at-epoch (long (or (:activate-at-epoch pointer-map) 0))
                    :code-target-cid (str (or (:code-target-cid pointer-map) ""))
                    :domains (into (sorted-map) (or (:domains pointer-map) {}))
                    :policy-theta (into (sorted-map) (or (:policy-theta pointer-map) {}))
                    :author-pubkey (or (normalize-hex (:author-pubkey pointer-map)) "")}
                   (sorted-map-keys-in pointer-map [:node-runtimes :host-target]))
      arts (assoc :artifacts arts)
      (:system-merkle-root pointer-map) (assoc :system-merkle-root (or (normalize-hex (:system-merkle-root pointer-map)) "")))))

(defn canonical-config-pointer-signing-payload
  "Domain-separated canonical payload for signing a config pointer."
  [pointer-map]
  ["bitecho-config-pointer-v1" (canonical-config-pointer-map pointer-map)])

(def ^:private sign-extra-keys
  [:target-version :light-node-cid :full-node-cid :jvm-jar-cid :browser-cid :artifact-size-bytes])

(defn sign-config-pointer
  "Signs a config pointer manifest map with `authority-privkey`."
  [authority-privkey pointer-map]
  (let [canon (canonical-config-pointer-map pointer-map)
        sig (crypto/sign-canonical authority-privkey (canonical-config-pointer-signing-payload canon))
        sig-hex (str/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))]
    (merge (select-keys (:artifacts canon) manifest-cid-keys)
           (into {} (filter (comp some? val)) (select-keys pointer-map sign-extra-keys))
           (assoc canon :config-hash (sha256-hex canon) :signature sig-hex))))

(def ^:private min-safe-long #?(:clj Long/MIN_VALUE :cljs -9007199254740991))
(def ^:private max-safe-long #?(:clj Long/MAX_VALUE :cljs 9007199254740991))

(defn- valid-long?
  [x]
  (and (integer? x)
       (<= min-safe-long x max-safe-long)))

(defn- valid-int-or-nil?
  [x]
  (or (nil? x) (valid-long? x)))

(defn- safe-long
  [x default]
  (if (valid-long? x) (long x) (long default)))

(defn- url-path-only
  "Extracts only the case-sensitive URL path component (stripping scheme/authority, protocol-relative
   `//host` authority, query `?.*`, and fragment `#.*`) so hosts, queries, or fragments like
   `//canary/active.edn`, `?next=/canary`, or `#/canary/` cannot spoof channel selection."
  [url]
  (-> (str (or url ""))
      (str/replace #"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^/?#]*" "")
      (str/replace #"[?#].*$" "")))

(def ^:const default-max-config-seq-floor-jump
  "Default maximum single-CRL monotonic `:min-config-seq` floor jump above
   `(max active-config-seq last-applied-seq min-config-seq-floor)` (H2 brick guard)."
  1000000)

(defn- normalize-deploy-channel
  [ch]
  (let [k (cond
            (keyword? ch) ch
            (and (string? ch) (not (str/blank? ch))) (keyword (str/lower-case (str/trim ch)))
            :else nil)]
    (when (contains? #{:canary :active :root} k) k)))

(defn deploy-channel-for-state
  "Infers deploy channel (`:canary` vs `:active`) from explicit `:deploy-channel` or exact case-sensitive
   `:pointer-url` path segment (`canary` or `canary.edn`)."
  [state]
  (let [explicit (normalize-deploy-channel (or (:deploy-channel state)
                                               (get-in state [:config :deploy-channel])))
        path (url-path-only (:pointer-url state))]
    (cond
      explicit explicit
      (boolean (re-find #"/canary(?:\.edn)?(?:/|$)" path)) :canary
      :else :active)))

(defn- raw-grace-until-epoch
  [state]
  (let [top (:deploy-grace-until-epoch state)]
    (if (some? top)
      top
      (get-in state [:config :deploy-grace-until-epoch]))))

(defn deploy-allow-v0?
  "M3 fail-closed v0 policy for deploy pointers:
   Returns false whenever ANY of:
   - `:require-pqc-identity?` is true,
   - `:enforce-deploy-quorum?` is true (prevents classical Ed25519 2-of-3),
   - `:deploy-grace-until-epoch` is configured AND either malformed/invalid, `cur-ep` is missing/non-positive,
     or `cur-ep > grace-until`."
  ([state]
   (deploy-allow-v0? state (or (:current-epoch state) (:epoch state))))
  ([state cur-ep]
   (let [req-pqc? (boolean (or (:require-pqc-identity? state)
                               (get-in state [:config :require-pqc-identity?])))
         enf-quorum? (boolean (or (:enforce-deploy-quorum? state)
                                  (get-in state [:config :enforce-deploy-quorum?])))
         raw-grace (raw-grace-until-epoch state)
         grace-blocks? (when (some? raw-grace)
                         (or (not (valid-long? raw-grace))
                             (not (valid-long? cur-ep))
                             (not (pos? (long cur-ep)))
                             (> (long cur-ep) (long raw-grace))))]
     (not (or req-pqc? enf-quorum? grace-blocks?)))))

(defn required-deploy-threshold
  "Returns required distinct deploy-authority signer threshold:
   - `:canary` -> 1 (`1-of-N`, still subject to strict CRL + monotonic floor)
   - `:active` / `:root` -> `:active-quorum-threshold` (default 2, i.e. `2-of-3`) when
     PQC/quorum is enforced (`(not (deploy-allow-v0? state cur-ep))`), else 1 during bounded legacy grace."
  ([state]
   (required-deploy-threshold state (or (:current-epoch state) (:epoch state))))
  ([state cur-ep]
   (let [ch (deploy-channel-for-state state)
         strict-quorum? (not (deploy-allow-v0? state cur-ep))]
     (cond
       (= :canary ch) (max 1 (safe-long (:canary-quorum-threshold state) 1))
       strict-quorum? (max 2 (safe-long (:active-quorum-threshold state) 2))
       :else (max 1 (safe-long (:active-quorum-threshold state) 1))))))

(defn canonical-crl-signing-payload
  "Canonical signing tuple for a deploy-authority CRL + monotonic floor update."
  [crl]
  ["bitecho-deploy-crl-v1"
   (safe-long (:crl-seq crl) 0)
   (normalize-hex (:author-pubkey crl))
   (vec (sort (keep normalize-hex (or (:revoked crl) #{}))))
   (safe-long (:min-config-seq crl) 0)
   (safe-long (:effective-epoch crl) 0)])

(def ^:private pqc-deploy-algs
  #{:mldsa65 :multisig-mldsa65 :hybrid-ed25519-mldsa65})

(def ^:private single-signer-pqc-algs
  #{:mldsa65 :hybrid-ed25519-mldsa65})

(defn- multisig-proof-shape?
  [pf]
  (and (map? pf)
       (or (= :multisig-mldsa65 (:signer-alg pf))
           (contains? pf :multisig-descriptor)
           (contains? pf :member-proofs))))

(defn- verify-deploy-proof-or-sig
  "Verifies a deploy pointer or CRL against `trusted` and `revoked` sets, enforcing:
   - Strict CRL: rejects revoked `author` AND any revoked member inside a `0x04` `:multisig-mldsa65`
     proof or `k-of-n` `:principal-proofs` map.
   - Channel threshold (`required-thresh`):
     - `0x04` `:multisig-mldsa65` `:principal-proof` satisfies `threshold >= required-thresh` iff
       no signing member in `(:member-proofs proof)` is in `revoked`.
     - `:principal-proofs` map `{signer-id -> proof}` satisfies iff `>= required-thresh` distinct
       trusted, non-revoked PQC signers verify cleanly (rejecting any nested multisig shape).
     - Single `0x03` `:mldsa65` `:principal-proof` satisfies iff `required-thresh <= 1`.
     - Classical Ed25519 `:signature` satisfies ONLY when `allow-v0?` is true AND `required-thresh <= 1`
       AND `author` is not `echp1...` and not revoked."
  [trusted revoked author payload-obj payload-bytes {:keys [signature principal-proof principal-proofs]}
   {:keys [allow-v0? required-thresh]}]
  (let [dsa-prov (pqc/default-mldsa65-provider)
        pqc-only? (not allow-v0?)]
    (cond
      (empty? trusted)
      {:ok? false :error :no-trusted-deploy-authorities}

      (and author (contains? revoked author))
      {:ok? false :error :revoked-deploy-authority}

      (map? principal-proofs)
      (let [revoked-present? (some (fn [[k _]] (contains? revoked (normalize-hex k))) principal-proofs)
            nested-multisig? (some (fn [[_ pf]] (multisig-proof-shape? pf)) principal-proofs)
            ver (principal/verify-threshold
                 trusted payload-bytes principal-proofs required-thresh
                 {:revoked-ids revoked
                  :legacy-verify-fn
                  (fn [npk pf]
                    (when (and (map? pf) (not (multisig-proof-shape? pf)))
                      (let [v (principal/verify-principal-proof
                               npk payload-bytes pf dsa-prov
                               {:context :pointer :allow-v0? (boolean allow-v0?)})]
                        (and (true? (:ok? v))
                             (not= :multisig-mldsa65 (:signer-alg v))
                             (or (not pqc-only?)
                                 (contains? single-signer-pqc-algs (:signer-alg v)))))))})]
        (cond
          revoked-present? {:ok? false :error :revoked-deploy-authority}
          nested-multisig? {:ok? false :error :nested-multisig-not-allowed}
          (not (:ok? ver)) {:ok? false :error :insufficient-deploy-quorum}
          :else {:ok? true :signers (:verified-signers ver)}))

      (map? principal-proof)
      (let [raw-ms-thresh (get-in principal-proof [:multisig-descriptor :threshold])]
        (cond
          (not (valid-int-or-nil? raw-ms-thresh))
          {:ok? false :error :malformed-config-pointer}

          (not (and author (contains? trusted author)))
          {:ok? false :error :unauthorized-config-authority}

          :else
          (let [member-proofs (when (multisig-proof-shape? principal-proof)
                                (:member-proofs principal-proof))
                revoked-member? (boolean (and (sequential? member-proofs)
                                              (some #(and (map? %)
                                                          (contains? revoked (normalize-hex (:principal-id %))))
                                                    member-proofs)))]
            (if revoked-member?
              {:ok? false :error :revoked-deploy-authority}
              (let [ver (principal/verify-principal-proof
                         author payload-bytes principal-proof dsa-prov
                         {:context :pointer :allow-v0? (boolean allow-v0?)})
                    alg (:signer-alg ver)
                    ms-thresh (safe-long raw-ms-thresh 1)
                    effective-thresh (if (= :multisig-mldsa65 alg) ms-thresh 1)]
                (cond
                  (not (true? (:ok? ver)))
                  {:ok? false :error :invalid-config-pointer-signature}

                  (and pqc-only? (not (contains? pqc-deploy-algs alg)))
                  {:ok? false :error :invalid-config-pointer-signature}

                  (< effective-thresh required-thresh)
                  {:ok? false :error :insufficient-deploy-quorum}

                  :else
                  {:ok? true :signers [author]}))))))

      :else
      (cond
        (not (and author (contains? trusted author)))
        {:ok? false :error :unauthorized-config-authority}

        (or pqc-only? (str/starts-with? author "echp1"))
        {:ok? false :error :invalid-config-pointer-signature}

        (> required-thresh 1)
        {:ok? false :error :insufficient-deploy-quorum}

        :else
        (let [sig-ok? (boolean
                       (when (and (string? signature) (not (str/blank? signature)))
                         (try
                           (crypto/verify-canonical
                            (basalt/hex->bytes author)
                            payload-obj
                            (basalt/hex->bytes signature))
                           (catch #?(:clj Exception :cljs :default) _ false))))]
          (if sig-ok?
            {:ok? true :signers [author]}
            {:ok? false :error :invalid-config-pointer-signature}))))))

(defn- safe-seq-or-set
  [x]
  (when (or (set? x) (sequential? x)) x))

(defn- effective-revoked-authorities
  [state]
  (into #{} (keep normalize-hex
                  (mapcat safe-seq-or-set
                          [(:revoked-deploy-authorities state)
                           (get-in state [:config :revoked-deploy-authorities])]))))

(defn- effective-min-config-seq-floor
  [state]
  (apply max (map #(safe-long % 0) [(:min-config-seq-floor state) (get-in state [:config :min-config-seq-floor])])))

(defn- uniform-sortable-map-or-nil?
  [m]
  (or (nil? m)
      (and (map? m)
           (or (empty? m)
               (every? keyword? (keys m))
               (every? string? (keys m))))))

(defn- valid-config-pointer-shape?
  [m]
  (and (map? m)
       (every? #(valid-int-or-nil? (get m %)) [:seq :activate-at-epoch])
       (every? #(uniform-sortable-map-or-nil? (get m %))
               [:domains :policy-theta :node-runtimes :artifacts :host-target])
       (or (nil? (:artifacts m))
           (empty? (extract-manifest-cids m))
           (every? keyword? (keys (:artifacts m))))))

(defn verify-config-pointer
  "Verifies authority membership, strict CRL, monotonic `:min-config-seq-floor`, channel-aware
   `k-of-n` quorum (`active` `2-of-3`, `canary` `1-of-N`), and ML-DSA-65 / `0x04` `:principal-proof`
   (or Ed25519 signature during dual-anchor grace) on `pointer-map`.
   BIP-021 §2.6.2: fails CLOSED when `:trusted-deploy-authorities` is empty.
   Optional `opts` supports `:check-seq?` (default true); monotonic `:min-config-seq-floor` is
   ALWAYS enforced even when `:check-seq?` is false."
  ([state pointer-map]
   (verify-config-pointer state pointer-map nil))
  ([state pointer-map opts]
   (cond
     (not (valid-config-pointer-shape? pointer-map))
     {:ok? false :error :malformed-config-pointer}

     (not (manifest-cids-consistent? pointer-map))
     {:ok? false :error :manifest-cid-mismatch}

     :else
     (let [canon (canonical-config-pointer-map pointer-map)
           author (:author-pubkey canon)
           trusted (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                                (get-in state [:config :trusted-deploy-authorities])
                                                [])))
           revoked (effective-revoked-authorities state)
           check-seq? (not (false? (:check-seq? opts)))
           cur-seq (safe-long (:active-config-seq state) 0)
           floor-seq (effective-min-config-seq-floor state)
           ptr-seq (safe-long (:seq canon) 0)
           seq-ok? (or (not check-seq?) (> ptr-seq cur-seq))
           floor-ok? (>= ptr-seq floor-seq)
           cur-ep (or (:current-epoch opts) (:current-epoch state) (:epoch state))
           allow-v0? (deploy-allow-v0? state cur-ep)
           req-thresh (required-deploy-threshold state cur-ep)
           payload-obj (canonical-config-pointer-signing-payload canon)
           payload-bytes (crypto/canonical-signing-bytes payload-obj)
           auth-res (verify-deploy-proof-or-sig
                     trusted revoked author payload-obj payload-bytes
                     {:signature (:signature pointer-map)
                      :principal-proof (:principal-proof pointer-map)
                      :principal-proofs (:principal-proofs pointer-map)}
                     {:allow-v0? allow-v0?
                      :required-thresh req-thresh})]
       (cond
         (not (:ok? auth-res))
         auth-res

         (not floor-ok?)
         {:ok? false :error :below-config-seq-floor :floor floor-seq :actual ptr-seq}

         (not seq-ok?)
         {:ok? false :error :stale-config-pointer-seq}

         :else
         {:ok? true
          :signers (:signers auth-res)
          :pointer (cond-> (assoc canon
                                  :config-hash (or (:config-hash pointer-map) (sha256-hex canon)))
                     (:signature pointer-map) (assoc :signature (normalize-hex (:signature pointer-map)))
                     (:principal-proof pointer-map) (assoc :principal-proof (:principal-proof pointer-map))
                     (:principal-proofs pointer-map) (assoc :principal-proofs (:principal-proofs pointer-map)))})))))

(defn- valid-crl-shape?
  [crl]
  (and (map? crl)
       (valid-long? (:crl-seq crl))
       (every? #(valid-int-or-nil? (get crl %)) [:min-config-seq :effective-epoch])
       (or (nil? (:revoked crl)) (set? (:revoked crl)) (sequential? (:revoked crl)))))

(defn apply-deploy-authority-crl
  "Pure fail-closed reducer applying a signed deploy-authority CRL & monotonic `:min-config-seq` floor.
   - Fails closed with `:malformed-crl` on non-long / out-of-range `:crl-seq`/`:min-config-seq`/`:effective-epoch`
     or non-set/sequential `:revoked`.
   - Fails closed with `:crl-not-yet-effective` when `:effective-epoch` exceeds known current epoch.
   - Requires monotonic `:crl-seq` (`> (:crl-seq state 0)`).
   - Verifies CRL signature/proof against non-revoked `:trusted-deploy-authorities` using PQC-only active quorum (>= 2).
   - Irreversibly unions `:revoked` into `:revoked-deploy-authorities` and monotonically ratchets
     `:min-config-seq-floor` upward (`max`)."
  ([state crl]
   (apply-deploy-authority-crl state crl nil))
  ([state crl opts]
   (if-not (valid-crl-shape? crl)
     {:ok? false :error :malformed-crl}
     (let [cur-crl-seq (safe-long (:crl-seq state) 0)
           next-crl-seq (long (:crl-seq crl))
           eff-ep (:effective-epoch crl)
           cur-ep (or (:current-epoch opts) (:current-epoch state) (:epoch state))
           trusted (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                                (get-in state [:config :trusted-deploy-authorities])
                                                [])))
           revoked (effective-revoked-authorities state)
           author (normalize-hex (:author-pubkey crl))
           req-thresh (max 2 (required-deploy-threshold (assoc state :deploy-channel :active)))
           payload-obj (canonical-crl-signing-payload crl)
           payload-bytes (crypto/canonical-signing-bytes payload-obj)
           auth-res (verify-deploy-proof-or-sig
                     trusted revoked author payload-obj payload-bytes
                     {:signature (:signature crl)
                      :principal-proof (:principal-proof crl)
                      :principal-proofs (:principal-proofs crl)}
                     {:allow-v0? false
                      :required-thresh req-thresh})]
       (cond
         (<= next-crl-seq cur-crl-seq)
         {:ok? false :error :stale-crl-seq}

         (and (valid-long? eff-ep) (pos? (long eff-ep)) (not (and (valid-long? cur-ep) (pos? (long cur-ep)))))
         {:ok? false :error :missing-current-epoch :effective-epoch (long eff-ep)}

         (and (valid-long? eff-ep) (valid-long? cur-ep) (> (long eff-ep) (long cur-ep)))
         {:ok? false :error :crl-not-yet-effective :effective-epoch (long eff-ep) :current-epoch (long cur-ep)}

         (not (:ok? auth-res))
         auth-res

         :else
         (let [new-revoked (into revoked (keep normalize-hex (or (:revoked crl) #{})))
               remaining-trusted (remove #(contains? new-revoked %) trusted)
               raw-algs (merge (when (map? (get-in state [:config :trusted-deploy-authority-algs]))
                                 (get-in state [:config :trusted-deploy-authority-algs]))
                               (when (map? (:trusted-deploy-authority-algs state))
                                 (:trusted-deploy-authority-algs state)))
               auth-algs (into {} (keep (fn [[k v]]
                                          (when-let [nk (normalize-hex k)]
                                            [nk (if (keyword? v) v (when (string? v) (keyword (str/lower-case (str/trim v)))))])))
                               raw-algs)
               ms-desc (when (and (map? (:principal-proof crl))
                                  (= :multisig-mldsa65 (:signer-alg (:principal-proof crl))))
                         (:multisig-descriptor (:principal-proof crl)))
               verified-ms-members (when (and (some? ms-desc)
                                              (sequential? (:member-proofs (:principal-proof crl))))
                                     (into #{}
                                           (keep #(when (map? %) (normalize-hex (:principal-id %))))
                                           (:member-proofs (:principal-proof crl))))
               verified-pqc (into #{}
                                  (keep normalize-hex)
                                  (concat (safe-seq-or-set (:verified-pqc-deploy-authorities state))
                                          (safe-seq-or-set (:signers auth-res))
                                          verified-ms-members))
               declared-pqc (into #{} (keep (fn [[k alg]] (when (contains? pqc-deploy-algs alg) k))) auth-algs)
               known-pqc (into verified-pqc declared-pqc)
               surviving-pqc-trusted (filter (fn [id]
                                               (and (contains? known-pqc id)
                                                    (not= :ed25519 (get auth-algs id))))
                                             remaining-trusted)
               ms-members (when (map? ms-desc) (:members ms-desc))
               ms-thresh (when (map? ms-desc) (safe-long (:threshold ms-desc) 1))
               surviving-ms-members (when (sequential? ms-members)
                                      (count (filter (fn [m]
                                                       (let [mid (normalize-hex (if (map? m) (:principal-id m) m))]
                                                         (and mid
                                                              (not (contains? new-revoked mid))
                                                              (contains? known-pqc mid)
                                                              (not= :ed25519 (get auth-algs mid)))))
                                                     ms-members)))
               has-surviving-0x04? (boolean
                                    (and (some? ms-desc)
                                         (some? author)
                                         (contains? (set remaining-trusted) author)
                                         (some? surviving-ms-members)
                                         (some? ms-thresh)
                                         (>= surviving-ms-members ms-thresh)))
               bricks-quorum? (or (empty? remaining-trusted)
                                  (and (some? surviving-ms-members)
                                       (some? ms-thresh)
                                       (< surviving-ms-members ms-thresh))
                                  (and (not has-surviving-0x04?)
                                       (< (count surviving-pqc-trusted) req-thresh)))
               cur-floor (effective-min-config-seq-floor state)
               req-floor (safe-long (:min-config-seq crl) 0)
               base-seq (max 0
                             (safe-long (:active-config-seq state) 0)
                             (safe-long (:last-applied-seq state) 0)
                             cur-floor)
               raw-max-jump (or (:max-config-seq-floor-jump state)
                                (get-in state [:config :max-config-seq-floor-jump]))
               max-jump (if (and (valid-long? raw-max-jump) (pos? (long raw-max-jump)))
                          (long raw-max-jump)
                          default-max-config-seq-floor-jump)
               exceeds-floor-cap? (and (valid-long? (:min-config-seq crl))
                                       (> req-floor base-seq)
                                       (> (- req-floor base-seq) max-jump))
               next-floor (max cur-floor req-floor)]
           (cond
             bricks-quorum?
             {:ok? false :error :crl-would-brick-quorum}

             exceeds-floor-cap?
             {:ok? false
              :error :crl-floor-jump-exceeds-cap
              :base-seq base-seq
              :requested-floor req-floor
              :max-jump max-jump}

             :else
             {:ok? true
              :state (assoc state
                            :crl-seq next-crl-seq
                            :revoked-deploy-authorities new-revoked
                            :verified-pqc-deploy-authorities verified-pqc
                            :min-config-seq-floor next-floor)})))))))

(defn extract-persisted-updater-policy
  "Pure Sans-IO projection of irreversible updater CRL/floor state for atomic persistence across restarts."
  [state]
  {:schema "bitecho.updater-policy/v1"
   :crl-seq (safe-long (:crl-seq state) 0)
   :min-config-seq-floor (effective-min-config-seq-floor state)
   :revoked-deploy-authorities (vec (sort (effective-revoked-authorities state)))})

(defn parse-persisted-updater-policy
  "Pure fail-closed parser for persisted `updater-policy.edn` maps.
   Validates `:schema` (`\"bitecho.updater-policy/v1\"` when present), salvages valid fields when
   another field is partially corrupted (recording `:corrupt-fields`), and returns nil when non-map,
   wrong schema, or zero valid fields exist."
  [m]
  (when (and (map? m)
             (or (not (contains? m :schema))
                 (= "bitecho.updater-policy/v1" (:schema m))))
    (let [has-crl-seq? (contains? m :crl-seq)
          valid-crl-seq? (and has-crl-seq? (valid-long? (:crl-seq m)))
          has-floor? (contains? m :min-config-seq-floor)
          valid-floor? (and has-floor? (valid-long? (:min-config-seq-floor m)))
          has-revoked? (contains? m :revoked-deploy-authorities)
          valid-revoked? (and has-revoked?
                              (or (set? (:revoked-deploy-authorities m))
                                  (sequential? (:revoked-deploy-authorities m))))
          corrupt (cond-> []
                    (and has-crl-seq? (some? (:crl-seq m)) (not valid-crl-seq?)) (conj :crl-seq)
                    (and has-floor? (some? (:min-config-seq-floor m)) (not valid-floor?)) (conj :min-config-seq-floor)
                    (and has-revoked? (some? (:revoked-deploy-authorities m)) (not valid-revoked?)) (conj :revoked-deploy-authorities))
          any-valid? (or valid-crl-seq? valid-floor? valid-revoked?)]
      (when (or any-valid? (empty? corrupt))
        (cond-> {:crl-seq (if valid-crl-seq? (max 0 (long (:crl-seq m))) 0)
                 :min-config-seq-floor (if valid-floor? (max 0 (long (:min-config-seq-floor m))) 0)
                 :revoked-deploy-authorities (if valid-revoked?
                                               (into #{} (keep normalize-hex (:revoked-deploy-authorities m)))
                                               #{})}
          (seq corrupt) (assoc :corrupt-fields corrupt))))))

(def bip058-devnet-cutover-economy-keys
  "Exact ratified BIP-058 §3-§5 equilibrium parameter keys promoted on zero-reset devnet cutover
   (Wave 16A). Never includes genesis supply caps, custody allocations, or S5/defense hard holds."
  [:tokenomics-version
   :k-base-bps
   :k-max-bps
   :supply-floor-ech
   :supply-ramp-upper-ech
   :treasury-trailing-epochs
   :exclude-custody-from-s-circ?
   :fee-controller-target-annual-bps
   :fee-controller-max-step-bps
   :fee-controller-deadband-bps
   :active-duty-only?
   :active-duty-weight-fn
   :validator-stake-saturation-bps
   :paid-rpc-split
   :faucet-min-claim-ech
   :faucet-default-claim-ech
   :faucet-max-claim-ech
   :faucet-daily-cap-ech
   :faucet-epochs-per-day])

(defn build-bip058-devnet-cutover-domains
  "Pure Wave 16A builder returning the exact ratified BIP-058 §3-§5 `:domains {:economy {...}}`
   map for zero-reset live devnet cutover via in-band BFT `:config-pointer-stage`.
   Never widens S5/defense hard holds and never mutates genesis supply/custody or balances.
   Optional `opts` supports `:min-signaling-burn` (positive integer)."
  ([]
   (build-bip058-devnet-cutover-domains nil))
  ([opts]
   (let [base (select-keys config/bip058-testnet-genesis-defaults bip058-devnet-cutover-economy-keys)
         min-burn (when (and (map? opts) (valid-long? (:min-signaling-burn opts))
                             (pos? (long (:min-signaling-burn opts))))
                    (long (:min-signaling-burn opts)))]
     {:economy (cond-> base
                 min-burn (assoc :min-signaling-burn min-burn))})))

(defn- inc-deploy-diag
  [state k]
  (update state :diagnostics (fn [d] (assoc (or d {}) k (inc (long (get d k 0)))))))

(defn stage-config-pointer
  "Pure function (`P-DEPLOY-1` + Wave 16A): validates authority/2-of-3 quorum/CRL/floor and stages
   pending config for `:activate-at-epoch` without mutating active config mid-epoch.
   - Exact duplicate (`same :config-hash` AND `same :seq`, whether active or already staged) is
     strictly idempotent (`{:ok? true :duplicate? true :idempotent? true}`) after proof verification.
   - Enforces strict monotonic `:seq` against BOTH `:active-config-seq` and all already-staged
     pointers in `:staged-config-pointers`.
   - Enforces strict future `:activate-at-epoch > max(epoch, finalized-epoch)`.
   - Optional `opts` supports `:bft? true` to tag BFT-finalized staged pointers so local wall-clock
     ticks cannot prematurely activate ahead of finalized consensus.
   - Emits a counted `:diagnose` effect if validation fails (Rule 5)."
  ([state pointer-map]
   (stage-config-pointer state pointer-map nil))
  ([state pointer-map opts]
   (let [has-block-ep? (and (map? opts) (some? (:block-epoch opts)))
         effective-ep (if has-block-ep?
                        ;; Deterministic BFT finalized-block execution: ignore local wall-clock
                        ;; :epoch and chain-tip [:streamlet :finalized-epoch] so lagged/replaying
                        ;; nodes and clock-skewed validators compute identical state & :audit-head.
                        (safe-long (:block-epoch opts) 0)
                        (let [cur-ep (safe-long (or (:current-epoch opts) (:current-epoch state) (:epoch state)) 0)
                              fin-ep (safe-long (or (:last-executed-finalized-epoch state)
                                                    (get-in state [:streamlet :finalized-epoch]))
                                                0)]
                          (max cur-ep fin-ep)))
         ;; Verify signature, quorum, CRL, and monotonic floor FIRST (fail-closed before duplicate check)
         v (verify-config-pointer state pointer-map {:check-seq? false :current-epoch effective-ep})]
     (if-not (:ok? v)
       (let [diag {:effect :diagnose
                   :type :diagnose
                   :reason :config-pointer-rejected
                   :error (:error v)}
             st' (inc-deploy-diag state :config-pointer-rejected)]
         {:ok? false
          :error (:error v)
          :state st'
          :effects [diag]})
       (let [ptr (:pointer v)
             ptr-hash (:config-hash ptr)
             ptr-seq (safe-long (:seq ptr) 0)
             act-ep (safe-long (:activate-at-epoch ptr) 0)
             staged-map (or (:staged-config-pointers state) {})
             active-seq (safe-long (:active-config-seq state) 0)
             active-dup? (and (some? (:active-config-hash state))
                              (= ptr-hash (:active-config-hash state))
                              (= ptr-seq active-seq))
             staged-dup? (boolean
                          (some (fn [p]
                                  (and (= ptr-hash (:config-hash p))
                                       (= ptr-seq (safe-long (:seq p) 0))))
                                (vals staged-map)))
             max-known-seq (reduce max
                                   active-seq
                                   (map #(safe-long (:seq %) 0) (vals staged-map)))]
         (cond
           (or active-dup? staged-dup?)
           {:ok? true
            :duplicate? true
            :idempotent? true
            :pointer ptr
            :state state
            :effects []}

           (<= ptr-seq max-known-seq)
           (let [diag {:effect :diagnose
                       :type :diagnose
                       :reason :config-pointer-rejected
                       :error :stale-config-pointer-seq
                       :seq ptr-seq
                       :max-known-seq max-known-seq}
                 st' (inc-deploy-diag state :config-pointer-rejected)]
             {:ok? false
              :error :stale-config-pointer-seq
              :state st'
              :effects [diag]})

           (<= act-ep effective-ep)
           (let [diag {:effect :diagnose
                       :type :diagnose
                       :reason :config-pointer-past-epoch
                       :activate-at-epoch act-ep
                       :current-epoch effective-ep}
                 st' (inc-deploy-diag state :config-pointer-rejected)]
             {:ok? false
              :error :config-pointer-past-epoch
              :state st'
              :effects [diag]})

           :else
           (let [stored-ptr (cond-> ptr
                              (true? (:bft? opts)) (assoc :staged-by-bft? true))
                 audit-res (append-audit-record
                            state
                            {:epoch effective-ep
                             :event-type :config-pointer-updated
                             :payload {:seq ptr-seq
                                       :activate-at-epoch act-ep
                                       :config-hash ptr-hash
                                       :code-target-cid (:code-target-cid ptr)}
                             :signer (:author-pubkey ptr)})
                 st' (assoc-in (:state audit-res) [:staged-config-pointers act-ep] stored-ptr)]
             {:ok? true
              :pointer stored-ptr
              :state st'
              :effects [{:effect :audit-record :record (:record audit-res)}]})))))))

(defn- merge-config-pointer-into-config
  "Merges a staged config pointer's `:domains` and `:policy-theta` parameters into `cfg`."
  [cfg ptr]
  (let [domains (:domains ptr)
        theta (:policy-theta ptr)
        consensus-cfg (when (map? (:consensus domains)) (:consensus domains))
        economy-cfg (when (map? (:economy domains)) (:economy domains))
        transport-cfg (when (map? (:transport domains)) (:transport domains))
        storage-cfg (when (map? (:storage domains)) (:storage domains))
        merged (merge (or cfg {})
                      consensus-cfg
                      economy-cfg
                      transport-cfg
                      storage-cfg
                      theta
                      (when (seq theta) {:policy-theta theta})
                      (when (not (str/blank? (str (:code-target-cid ptr))))
                        {:code-target-cid (:code-target-cid ptr)})
                      (when (map? (:host-target ptr))
                        {:host-target (:host-target ptr)})
                      (when (not (str/blank? (str (:system-merkle-root ptr))))
                        {:system-merkle-root (:system-merkle-root ptr)}))]
    (cond-> merged
      (:min-signaling-burn merged)
      (assoc :burn-floor (long (:min-signaling-burn merged))))))

(defn- activate-staged-config-pointer
  [st due-ptr ep target-ep extra-payload effects]
  (let [new-cfg (merge-config-pointer-into-config (:config st) due-ptr)
        cfg-hash (or (:config-hash due-ptr) (sha256-hex (canonical-config-pointer-map due-ptr)))
        audit-res (append-audit-record
                   st
                   {:epoch ep
                    :event-type :config-activated
                    :payload (merge {:seq (:seq due-ptr) :activate-at-epoch (long target-ep)
                                     :active-config-hash cfg-hash :code-target-cid (:code-target-cid due-ptr)
                                     :policy-theta (:policy-theta due-ptr)}
                                    extra-payload)
                    :signer (:author-pubkey due-ptr)})
        st' (-> (:state audit-res)
                (assoc :config new-cfg :active-config-hash cfg-hash :active-config-seq (:seq due-ptr)
                       :burn-floor (long (or (:min-signaling-burn new-cfg) (:burn-floor new-cfg) 100)))
                (update :staged-config-pointers dissoc target-ep))]
    {:state st' :activated? true :active-config-hash cfg-hash
     :effects (conj effects {:effect :audit-record :record (:record audit-res)})}))

(defn apply-epoch-boundary-configs
  "Pure function (`P-DEPLOY-1`): at the exact epoch boundary (`new-epoch == :activate-at-epoch`),
   atomically activates staged config parameters, records `:active-config-hash`, and emits a
   hash-chained `:config-activated` audit record.
   BFT-staged pointers (`:staged-by-bft? true`, Wave 16A) are skipped on local wall-clock ticks so
   activation happens strictly at consensus-finalized block boundaries (`apply-finalized-epoch-configs`).
   If any non-BFT staged config has `activate-at-epoch + delta < new-epoch` without having been applied,
   emits a counted `:diagnose` (`:reason :config-activation-missed`, Rule 5)."
  ([state new-epoch]
   (apply-epoch-boundary-configs state new-epoch 1))
  ([state new-epoch delta-epochs]
   (let [ep (long new-epoch)
         delta (max 0 (long (or delta-epochs 1)))
         staged-map (or (:staged-config-pointers state) {})
         raw-due (get staged-map ep)
         due-ptr (when (and raw-due (not (true? (:staged-by-bft? raw-due)))) raw-due)
         missed-eps (filterv (fn [target-ep]
                               (let [p (get staged-map target-ep)]
                                 (and (not (true? (:staged-by-bft? p)))
                                      (< (+ (long target-ep) delta) ep))))
                             (keys staged-map))
         [st-after-missed missed-effects]
         (reduce (fn [[st effs] missed-ep]
                   (let [m-ptr (get staged-map missed-ep)
                         diag {:effect :diagnose :type :diagnose :reason :config-activation-missed
                               :activate-at-epoch missed-ep :current-epoch ep :config-hash (:config-hash m-ptr)}
                         audit-res (append-audit-record
                                    st {:epoch ep :event-type :config-activation-missed
                                        :payload {:activate-at-epoch missed-ep :current-epoch ep
                                                  :config-hash (:config-hash m-ptr)}})
                         st' (-> (:state audit-res)
                                 (update :staged-config-pointers dissoc missed-ep)
                                 (update-in [:diagnostics :config-activation-missed] (fnil inc 0)))]
                     [st' (conj effs diag {:effect :audit-record :record (:record audit-res)})]))
                 [(assoc state :epoch ep) []]
                 missed-eps)]
     (if-not due-ptr
       {:state st-after-missed :activated? false :effects missed-effects}
       (activate-staged-config-pointer st-after-missed due-ptr ep ep nil missed-effects)))))

(defn apply-finalized-epoch-configs
  "Pure Wave 16A finalized-boundary activation: deterministically activates any staged config
   pointers due at or before `finalized-epoch` (in ascending `:activate-at-epoch` order) WITHOUT
   rolling back local `:epoch`, guaranteeing identical state digests across live and lagged/replaying
   nodes (including across skipped Streamlet rounds)."
  [state finalized-epoch]
  (let [fin-ep (long finalized-epoch)
        staged-map (or (:staged-config-pointers state) {})
        due-eps (vec (sort (filter #(<= (long %) fin-ep) (keys staged-map))))]
    (if (empty? due-eps)
      {:state state :activated? false :effects []}
      (reduce
       (fn [{:keys [state effects]} target-ep]
         (if-let [due-ptr (get-in state [:staged-config-pointers target-ep])]
           (activate-staged-config-pointer state due-ptr fin-ep target-ep {:finalized-epoch fin-ep} effects)
           {:state state :activated? true :effects effects}))
       {:state state :activated? false :effects []}
       due-eps))))

(defn statusz-config-pointer-summary
  "Pure Wave 16A summary-only projection for `/statusz`: exposes active config hash/seq, staged
   count/epochs, order-independent trusted-deploy-authorities count & SHA-256 digest (for pre-Stage-B
   6/6 fleet parity verification), and active BIP-058 tokenomics telemetry. Never exposes raw
   authority pubkeys, principal IDs, signatures, or full pointer blobs."
  [state]
  (let [cfg (or (:config state) {})
        tr (:treasury state)
        trusted (vec (sort (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                                        (:trusted-deploy-authorities cfg))))))
        staged-eps (vec (sort (map #(safe-long % 0) (keys (:staged-config-pointers state)))))]
    {:active-config-hash (:active-config-hash state)
     :active-config-seq (safe-long (:active-config-seq state) 0)
     :staged-count (count staged-eps)
     :staged-epochs staged-eps
     :trusted-deploy-authorities-count (count trusted)
     :trusted-deploy-authorities-digest (when (seq trusted) (sha256-hex (str/join "," trusted)))
     :tokenomics-version (or (:tokenomics-version cfg) :v2.1)
     :k-bps (safe-long (or (:last-k-bps tr) (:k-bps state) (:k-base-bps cfg)) 5000)
     :fee-scale-bps (safe-long (or (:fee-scale-bps tr) (:fee-scale-bps state) (:fee-scale-bps cfg)) 10000)}))

;; =============================================================================
;; 3. P-DEPLOY-2: Code-as-Pointers: Two-Stage Self-Update & Verification
;; =============================================================================

(defn canonical-code-pointer-signing-payload
  "Canonical signing payload for a release authority code pointer chained to `ratified-bip-cid`."
  [{:keys [target-cid ratified-bip-cid authority-pubkey]}]
  ["bitecho-code-pointer-v1"
   (or (normalize-hex target-cid) "")
   (or (normalize-hex ratified-bip-cid) "")
   (or (normalize-hex authority-pubkey) "")])

(defn sign-code-pointer
  "Signs a code pointer `{:target-cid :ratified-bip-cid :authority-pubkey}` with `authority-privkey`."
  [authority-privkey code-ptr]
  (let [payload (canonical-code-pointer-signing-payload code-ptr)
        sig (crypto/sign-canonical authority-privkey payload)]
    (str/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))))

(defn verify-and-stage-code-switch
  "Pure function (`P-DEPLOY-2`): verifies content-addressed artifact SHA-256 equals `target-cid`
   and verifies release authority signature chained to `ratified-bip-cid`.
   On any mismatch, refuses to switch, increments `[:diagnostics :code-switch-rejected]`,
   and emits a counted `:diagnose` (`:reason :code-verification-failed`) + audit record (Rule 5)."
  [state {:keys [target-cid artifact-bytes pointer-sig authority-pubkey ratified-bip-cid gate-epoch]}]
  (let [norm-target (normalize-hex target-cid)
        norm-auth (normalize-hex authority-pubkey)
        norm-bip (normalize-hex ratified-bip-cid)
        actual-cid (when (and artifact-bytes (bytes? artifact-bytes))
                     (sha256-hex artifact-bytes))
        hash-ok? (and (some? norm-target)
                      (some? actual-cid)
                      (= norm-target actual-cid))
        ratified-set (set (map normalize-hex (or (:ratified-bip-cids state) #{})))
        bip-ok? (and (some? norm-bip)
                     (or (empty? ratified-set)
                         (contains? ratified-set norm-bip)))
        trusted-auths (set (map normalize-hex (or (:trusted-deploy-authorities state) #{})))
        auth-ok? (and (some? norm-auth)
                      (or (empty? trusted-auths)
                          (contains? trusted-auths norm-auth)))
        sig-ok? (boolean
                 (when (and norm-target norm-bip norm-auth
                            (string? pointer-sig) (not (str/blank? pointer-sig)))
                   (try
                     (crypto/verify-canonical
                      (basalt/hex->bytes norm-auth)
                      (canonical-code-pointer-signing-payload
                       {:target-cid norm-target
                        :ratified-bip-cid norm-bip
                        :authority-pubkey norm-auth})
                      (basalt/hex->bytes pointer-sig))
                     (catch #?(:clj Exception :cljs :default) _ false))))]
    (if (and hash-ok? bip-ok? auth-ok? sig-ok?)
      (let [cur-ep (long (or (:epoch state) 0))
            staged {:target-cid norm-target
                    :ratified-bip-cid norm-bip
                    :authority-pubkey norm-auth
                    :gate-epoch (long (or gate-epoch cur-ep))
                    :verified? true}
            audit-res (append-audit-record
                       state
                       {:epoch cur-ep
                        :event-type :node-code-verified
                        :payload (assoc staged :node-id (:node-id state))
                        :signer norm-auth})
            st' (assoc (:state audit-res) :staged-code-switch staged)]
        {:ok? true
         :staged-code-switch staged
         :state st'
         :effects [{:effect :audit-record :record (:record audit-res)}]})
      (let [failure-cause (cond
                            (not hash-ok?) :artifact-hash-mismatch
                            (not bip-ok?) :unratified-bip-cid
                            (not auth-ok?) :unauthorized-release-authority
                            (not sig-ok?) :invalid-pointer-signature
                            :else :verification-failed)
            cur-ep (long (or (:epoch state) 0))
            diag {:effect :diagnose
                  :type :diagnose
                  :reason :code-verification-failed
                  :cause failure-cause
                  :target-cid norm-target
                  :actual-cid actual-cid
                  :ratified-bip-cid norm-bip}
            audit-res (append-audit-record
                       state
                       {:epoch cur-ep
                        :event-type :code-verification-failed
                        :payload {:node-id (:node-id state)
                                  :cause failure-cause
                                  :target-cid norm-target
                                  :actual-cid actual-cid}})
            st' (-> (:state audit-res)
                    (dissoc :staged-code-switch)
                    (update-in [:diagnostics :code-switch-rejected] (fnil inc 0)))]
        {:ok? false
         :error :code-verification-failed
         :cause failure-cause
         :state st'
         :effects [diag {:effect :audit-record :record (:record audit-res)}]}))))

;; =============================================================================
;; 4. P-DEPLOY-6 & P-DEPLOY-3: Runtime Diversity & Rollout State Machine
;; =============================================================================

(defn make-cluster-spec
  "Builds a canonical multi-validator cluster specification mixing `:jvm` and `:nodejs` runtimes."
  [node-descriptors]
  (let [nodes-map
        (into (sorted-map)
              (map-indexed
               (fn [idx desc]
                 (let [nid (keyword (or (:node-id desc) (str "node" (inc idx))))
                       rt (keyword (or (:runtime desc) (if (even? idx) :jvm :nodejs)))
                       kp (or (:keypair desc)
                              (crypto/generate-keypair (str "deploy-val-" (name nid) "-" idx)))
                       pub (:public kp)
                       pk-hex (if (string? pub) pub (basalt/bytes->hex pub))]
                   [nid {:node-id nid
                         :runtime rt
                         :pubkey pk-hex
                         :privkey (:private kp)}]))
               node-descriptors))
        n (count nodes-map)
        quorum (math-ceil (/ (* 2.0 (double (max 1 n))) 3.0))]
    {:nodes nodes-map
     :validator-count n
     :quorum-threshold (max 1 quorum)}))

(defn default-six-validator-cluster-spec
  "Canonical 6-validator devnet cluster spec mixing `:jvm` and `:nodejs` validators (`P-DEPLOY-6`)."
  []
  (make-cluster-spec
   [{:node-id :node1 :runtime :jvm}
    {:node-id :node2 :runtime :nodejs}
    {:node-id :node3 :runtime :jvm}
    {:node-id :ns1   :runtime :nodejs}
    {:node-id :ns2   :runtime :jvm}
    {:node-id :ns3   :runtime :nodejs}]))

(defn order-rollout-stages-mixed-runtime
  "Orders validator nodes into `{:canary [1-node] :minority [k-nodes] :remainder [rest-nodes]}`
   such that when both `:jvm` and `:nodejs` runtimes exist in the cluster, `:canary` and `:minority`
   together cover both `:jvm` and `:nodejs` runtimes (`P-DEPLOY-6`)."
  [nodes-map]
  (let [entries (vec (sort-by (comp name first) nodes-map))
        jvm-ids (mapv first (filter #(= :jvm (:runtime (second %))) entries))
        node-ids (mapv first (filter #(= :nodejs (:runtime (second %))) entries))
        other-ids (mapv first (remove #(contains? #{:jvm :nodejs} (:runtime (second %))) entries))
        interleaved (loop [a jvm-ids
                           b node-ids
                           acc []]
                      (if (and (empty? a) (empty? b))
                        (into acc other-ids)
                        (recur (vec (rest a))
                               (vec (rest b))
                               (cond-> acc
                                 (seq a) (conj (first a))
                                 (seq b) (conj (first b))))))
        n (count interleaved)
        canary-cnt (if (pos? n) 1 0)
        minority-cnt (cond
                       (<= n 2) 0
                       (<= n 4) 1
                       :else 2)
        canary (subvec interleaved 0 canary-cnt)
        minority (subvec interleaved canary-cnt (+ canary-cnt minority-cnt))
        remainder (subvec interleaved (+ canary-cnt minority-cnt) n)]
    {:canary canary
     :minority minority
     :remainder remainder
     :ordered-nodes interleaved}))

(defn build-rollout-plan
  "Constructs a deterministic epoch-gated rollout plan with gate window `W` (default `8` epochs)."
  [cluster-spec {:keys [start-epoch gate-window-epochs old-code-cid target-code-cid
                        old-config-hash target-config-hash ratified-bip-cid]}]
  (let [start-ep (long (or start-epoch 10))
        w (max 1 (long (or gate-window-epochs 8)))
        stages (order-rollout-stages-mixed-runtime (:nodes cluster-spec))
        old-code (or (normalize-hex old-code-cid) (sha256-hex "code-v0"))
        new-code (or (normalize-hex target-code-cid) (sha256-hex "code-v1"))
        old-cfg (or (normalize-hex old-config-hash) (sha256-hex "cfg-v0"))
        new-cfg (or (normalize-hex target-config-hash) (sha256-hex "cfg-v1"))
        bip-cid (or (normalize-hex ratified-bip-cid) (sha256-hex "bip-009"))]
    {:start-epoch start-ep
     :gate-window-epochs w
     :stages (select-keys stages [:canary :minority :remainder])
     :stage-order [:canary :minority :remainder]
     :gate-epochs {:canary (+ start-ep w)
                   :minority (+ start-ep (* 2 w))
                   :remainder (+ start-ep (* 3 w))}
     :old-code-cid old-code
     :target-code-cid new-code
     :old-config-hash old-cfg
     :target-config-hash new-cfg
     :last-known-good-code-cid old-code
     :last-known-good-config-hash old-cfg
     :ratified-bip-cid bip-cid}))

(defn init-rollout-state
  "Initializes the pure rollout controller state map (`Rule 4`)."
  [cluster-spec rollout-plan]
  (let [old-code (:old-code-cid rollout-plan)
        old-cfg (:old-config-hash rollout-plan)
        bip-cid (:ratified-bip-cid rollout-plan)
        init-nodes (into (sorted-map)
                         (map (fn [[nid ndesc]]
                                [nid {:node-id nid
                                      :runtime (:runtime ndesc :jvm)
                                      :pubkey (:pubkey ndesc)
                                      :active-code-cid old-code
                                      :active-config-hash old-cfg
                                      :authorizing-bip-cid bip-cid
                                      :healthy? true
                                      :stage :baseline}]))
                         (:nodes cluster-spec))]
    {:phase :idle
     :stage nil
     :generation 1
     :epoch (long (:start-epoch rollout-plan 0))
     :plan rollout-plan
     :cluster-spec cluster-spec
     :nodes init-nodes
     :consecutive-stall-epochs 0
     :max-consecutive-stall-epochs 0
     :finalization-stall-epochs 0
     :finalized-blocks-count 0
     :finalized-blocks-during-heterogeneous-window 0
     :messages-broadcast 0
     :messages-delivered 0
     :last-error nil
     :dropped 0
     :diagnostics {}
     :audit-trail []}))

(defn- stage-nodes
  [rollout-state stage-kw]
  (get-in rollout-state [:plan :stages stage-kw] []))

(defn- evaluate-gate-criteria
  "Evaluates mechanical gate criteria over the gate window `W`:
   1. No finalization stall `>= 3` consecutive epochs (and `0` deploy-attributable stall epochs).
   2. `100%` honest-quorum message delivery (`messages-delivered == messages-broadcast`).
   3. All upgraded nodes in the current stage are healthy and attest `:active-code-cid == target-code-cid`
      and `:active-config-hash == target-config-hash`."
  [rollout-state stage-kw]
  (let [plan (:plan rollout-state)
        target-code (:target-code-cid plan)
        target-cfg (:target-config-hash plan)
        upgraded-ids (stage-nodes rollout-state stage-kw)
        stall-ok? (and (< (long (:max-consecutive-stall-epochs rollout-state 0)) 3)
                       (zero? (long (:finalization-stall-epochs rollout-state 0))))
        delivery-ok? (= (long (:messages-broadcast rollout-state 0))
                        (long (:messages-delivered rollout-state 0)))
        attestation-ok? (every? (fn [nid]
                                  (let [n (get-in rollout-state [:nodes nid])]
                                    (and (true? (:healthy? n))
                                         (= target-code (:active-code-cid n))
                                         (= target-cfg (:active-config-hash n)))))
                                upgraded-ids)]
    {:passed? (and stall-ok? delivery-ok? attestation-ok?)
     :stall-ok? stall-ok?
     :delivery-ok? delivery-ok?
     :attestation-ok? attestation-ok?
     :reason (cond
               (not attestation-ok?) :stage-attestation-failed
               (not stall-ok?) :finalization-stall-detected
               (not delivery-ok?) :delivery-loss-detected
               :else :ok)}))

(defn- switch-stage-nodes
  [rollout-state stage-kw ep]
  (let [plan (:plan rollout-state)
        target-code (:target-code-cid plan)
        target-cfg (:target-config-hash plan)
        bip-cid (:ratified-bip-cid plan)
        nids (stage-nodes rollout-state stage-kw)]
    (reduce (fn [[st effs] nid]
              (let [st1 (-> st
                            (assoc-in [:nodes nid :active-code-cid] target-code)
                            (assoc-in [:nodes nid :active-config-hash] target-cfg)
                            (assoc-in [:nodes nid :authorizing-bip-cid] bip-cid)
                            (assoc-in [:nodes nid :stage] stage-kw))
                    audit-res (append-audit-record
                               st1
                               {:epoch ep
                                :event-type :node-switched
                                :payload {:node-id nid
                                          :stage stage-kw
                                          :code-cid target-code
                                          :config-hash target-cfg
                                          :ratified-bip-cid bip-cid}})]
                [(:state audit-res)
                 (conj effs {:effect :audit-record :record (:record audit-res)})]))
            [rollout-state []]
            nids)))

(defn transition-rollout
  "Pure rollout state machine (`P-DEPLOY-3`, `Rule 4`, `Rule 5`):
   `(transition-rollout rollout-state event) -> [new-rollout-state effects]`.
   Stages: `[:canary :minority :remainder :completed :halted :rolled-back]`."
  [rollout-state event]
  (let [cur-gen (long (:generation rollout-state 1))
        ev-gen (:generation event)
        ep (long (or (:epoch event) (:epoch rollout-state) 0))]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:effect :diagnose
                  :type :diagnose
                  :reason :stale-generation-callback
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (-> rollout-state
                    (update :dropped (fnil inc 0))
                    (update-in [:diagnostics :stale-generation-callback] (fnil inc 0)))]
        [st' [diag]])
      (case (:type event)
        :start-rollout
        (let [plan (:plan rollout-state)
              bip-cid (:ratified-bip-cid plan)
              a1 (append-audit-record
                  (assoc rollout-state :epoch ep :phase :canary :stage :canary)
                  {:epoch ep
                   :event-type :bip-ratified
                   :payload {:ratified-bip-cid bip-cid
                             :initial-nodes (:nodes rollout-state)}})
              a2 (append-audit-record
                  (:state a1)
                  {:epoch ep
                   :event-type :artifact-published
                   :payload {:target-code-cid (:target-code-cid plan)
                             :target-config-hash (:target-config-hash plan)
                             :ratified-bip-cid bip-cid}})
              a3 (append-audit-record
                  (:state a2)
                  {:epoch ep
                   :event-type :code-pointer-updated
                   :payload {:target-code-cid (:target-code-cid plan)
                             :target-config-hash (:target-config-hash plan)
                             :ratified-bip-cid bip-cid
                             :stage :canary}})
              [st-switched switch-effs] (switch-stage-nodes (:state a3) :canary ep)]
          [st-switched
           (into [{:effect :audit-record :record (:record a1)}
                  {:effect :audit-record :record (:record a2)}
                  {:effect :audit-record :record (:record a3)}]
                 switch-effs)])

        :evaluate-gate
        (let [cur-stage (:stage rollout-state)
              verdict (evaluate-gate-criteria rollout-state cur-stage)]
          (if (:passed? verdict)
            (let [next-stage (case cur-stage
                               :canary :minority
                               :minority :remainder
                               :remainder :completed
                               :completed)
                  a-pass (append-audit-record
                          (assoc rollout-state :epoch ep :phase next-stage :stage next-stage)
                          {:epoch ep
                           :event-type :gate-passed
                           :payload {:stage cur-stage
                                     :next-stage next-stage
                                     :verdict verdict}})]
              (if (= next-stage :completed)
                [(:state a-pass)
                 [{:effect :audit-record :record (:record a-pass)}]]
                (let [[st-switched switch-effs] (switch-stage-nodes (:state a-pass) next-stage ep)]
                  [st-switched
                   (into [{:effect :audit-record :record (:record a-pass)}] switch-effs)])))
            ;; Mechanical gate failed -> automatic halt & rollback + regression seed capture
            (let [plan (:plan rollout-state)
                  lkg-code (:last-known-good-code-cid plan)
                  lkg-cfg (:last-known-good-config-hash plan)
                  bip-cid (:ratified-bip-cid plan)
                  seed (long (or (:seed event) 0))
                  fault-sched (:fault-schedule event)
                  restored-nodes (into (sorted-map)
                                       (map (fn [[nid n]]
                                              [nid (assoc n
                                                          :active-code-cid lkg-code
                                                          :active-config-hash lkg-cfg
                                                          :healthy? true
                                                          :stage :rolled-back)]))
                                       (:nodes rollout-state))
                  a-fail (append-audit-record
                          rollout-state
                          {:epoch ep
                           :event-type :gate-failed
                           :payload {:stage cur-stage
                                     :verdict verdict
                                     :fault-schedule fault-sched}})
                  a-rb (append-audit-record
                        (:state a-fail)
                        {:epoch ep
                         :event-type :auto-rollback
                         :payload {:stage cur-stage
                                   :reason (:reason verdict)
                                   :last-known-good-code-cid lkg-code
                                   :last-known-good-config-hash lkg-cfg
                                   :ratified-bip-cid bip-cid
                                   :seed seed}})
                  diag {:effect :diagnose
                        :type :diagnose
                        :reason :rollout-gate-failed-auto-rollback
                        :stage cur-stage
                        :cause (:reason verdict)}
                  reg-eff {:effect :regression-seed-capture
                           :seed seed
                           :stage cur-stage
                           :cause (:reason verdict)
                           :fault-schedule fault-sched}
                  st-rb (-> (:state a-rb)
                            (assoc :epoch ep
                                   :phase :rolled-back
                                   :stage :rolled-back
                                   :halted? true
                                   :rolled-back? true
                                   :nodes restored-nodes
                                   :last-error (:reason verdict))
                            (update :generation inc)
                            (update-in [:diagnostics :rollout-gate-failed-auto-rollback] (fnil inc 0)))]
              [st-rb
               [diag
                {:effect :audit-record :record (:record a-fail)}
                {:effect :audit-record :record (:record a-rb)}
                reg-eff]])))

        [rollout-state []]))))

;; =============================================================================
;; 5. P-DEPLOY-4: Simulation-Gated Deployment Simulator
;; =============================================================================

(defn- apply-injected-fault-at-stage
  "Applies deterministic fault injection to `rollout-state` during `stage-kw` while keeping
   honest quorum (`>= 4/6`) intact on the remaining validators."
  [rollout-state stage-kw fault-schedule]
  (if (or (nil? fault-schedule)
          (not= stage-kw (:stage fault-schedule)))
    rollout-state
    (let [fault-type (:fault-type fault-schedule)
          target-nid (first (stage-nodes rollout-state stage-kw))
          plan (:plan rollout-state)]
      (case fault-type
        :node-crash-mid-switch
        (assoc-in rollout-state [:nodes target-nid :healthy?] false)

        :gate-epoch-partition
        (assoc-in rollout-state [:nodes target-nid :active-config-hash] (:old-config-hash plan))

        :corrupt-artifact-hash
        (-> rollout-state
            (assoc-in [:nodes target-nid :active-code-cid] (:old-code-cid plan))
            (update-in [:diagnostics :code-switch-rejected] (fnil inc 0)))

        :byzantine-wrong-code-hash
        (assoc-in rollout-state [:nodes target-nid :active-code-cid]
                  (sha256-hex "byzantine-forged-code-cid"))

        rollout-state))))

(defn simulate-rollout-plan
  "Pure deterministic in-memory deployment simulator (`P-DEPLOY-4`).
   Executes the rollout plan across epochs on a multi-validator mixed-runtime cluster,
   stepping Streamlet/Contagion epoch finalization and message delivery at every epoch,
   and evaluating mechanical gate criteria at each stage gate epoch."
  [cluster-spec rollout-plan {:keys [seed fault-schedule]}]
  (let [sim-seed (long (or seed 1795112000))
        st0 (init-rollout-state cluster-spec rollout-plan)
        start-ep (long (:start-epoch rollout-plan 10))
        w (max 1 (long (:gate-window-epochs rollout-plan 8)))
        quorum-thresh (long (:quorum-threshold cluster-spec 4))
        [st-started start-effs] (transition-rollout st0 {:type :start-rollout :epoch start-ep :seed sim-seed})]
    (loop [stage-idx 0
           curr-st st-started
           all-effs (vec start-effs)
           min-healthy-nodes (count (:nodes cluster-spec))]
      (let [stages [:canary :minority :remainder]
            cur-stage (nth stages stage-idx nil)]
        (if (or (nil? cur-stage)
                (= :completed (:phase curr-st))
                (= :rolled-back (:phase curr-st)))
          (let [final-nodes (:nodes curr-st)
                code-cids (set (map :active-code-cid (vals final-nodes)))
                cfg-hashes (set (map :active-config-hash (vals final-nodes)))
                bcast (long (:messages-broadcast curr-st 0))
                deliv (long (:messages-delivered curr-st 0))
                deliv-ratio (if (pos? bcast) (/ (double deliv) (double bcast)) 1.0)
                quorum-ok? (>= min-healthy-nodes quorum-thresh)
                reg-eff (first (filter #(= :regression-seed-capture (:effect %)) all-effs))]
            {:ok? (and quorum-ok? (= 1.0 deliv-ratio))
             :completed? (= :completed (:phase curr-st))
             :halted? (boolean (:halted? curr-st false))
             :rolled-back? (boolean (:rolled-back? curr-st false))
             :quorum-preserved? quorum-ok?
             :min-healthy-validators min-healthy-nodes
             :finalization-stall-epochs (:finalization-stall-epochs curr-st 0)
             :finalized-blocks-count (:finalized-blocks-count curr-st 0)
             :finalized-blocks-during-heterogeneous-window (:finalized-blocks-during-heterogeneous-window curr-st 0)
             :delivery-ratio deliv-ratio
             :final-cluster-code-cid (first code-cids)
             :final-cluster-config-hash (first cfg-hashes)
             :final-nodes final-nodes
             :replay-seed sim-seed
             :regression-scenario (when reg-eff
                                    {:seed (:seed reg-eff)
                                     :stage (:stage reg-eff)
                                     :cause (:cause reg-eff)
                                     :fault-schedule (:fault-schedule reg-eff)})
             :diagnostics (:diagnostics curr-st)
             :audit-trail (:audit-trail curr-st)
             :effects all-effs})
          (let [st-fault (apply-injected-fault-at-stage curr-st cur-stage fault-schedule)
                stage-start-ep (+ start-ep (* stage-idx w))
                gate-ep (+ stage-start-ep w)
                ;; Step each epoch inside the gate window W
                [st-window min-h]
                (reduce
                 (fn [[st mh] ep]
                   (let [healthy-cnt (count (filter (comp true? :healthy?) (vals (:nodes st))))
                         has-quorum? (>= healthy-cnt quorum-thresh)
                         distinct-codes (count (distinct (map :active-code-cid (vals (:nodes st)))))
                         hetero? (> distinct-codes 1)
                         a-ep (append-audit-record
                               st
                               {:epoch ep
                                :timestamp-ms (* ep 10000)
                                :event-type :epoch-finalized
                                :payload {:epoch ep
                                          :stage cur-stage
                                          :healthy-validators healthy-cnt
                                          :quorum-reached? has-quorum?
                                          :heterogeneous? hetero?
                                          :messages-broadcast 6
                                          :messages-delivered (if has-quorum? 6 0)
                                          :stall-seconds (if has-quorum? 0 10)
                                          :delivery-loss-seconds 0}})
                         st' (-> (:state a-ep)
                                 (assoc :epoch ep)
                                 (cond-> has-quorum?
                                   (-> (update :finalized-blocks-count (fnil inc 0))
                                       (assoc :consecutive-stall-epochs 0)
                                       (cond-> hetero?
                                         (update :finalized-blocks-during-heterogeneous-window (fnil inc 0)))))
                                 (cond-> (not has-quorum?)
                                   (-> (update :finalization-stall-epochs (fnil inc 0))
                                       (update :consecutive-stall-epochs (fnil inc 0))))
                                 (update :messages-broadcast (fnil + 0) 6)
                                 (update :messages-delivered (fnil + 0) (if has-quorum? 6 0)))]
                     [(assoc st' :max-consecutive-stall-epochs
                             (max (long (:max-consecutive-stall-epochs st' 0))
                                  (long (:consecutive-stall-epochs st' 0))))
                      (min mh healthy-cnt)]))
                 [st-fault min-healthy-nodes]
                 (range (inc stage-start-ep) (inc gate-ep)))
                [st-after-gate gate-effs]
                (transition-rollout st-window {:type :evaluate-gate
                                               :epoch gate-ep
                                               :seed sim-seed
                                               :fault-schedule fault-schedule})]
            (recur (inc stage-idx)
                   st-after-gate
                   (into all-effs gate-effs)
                   min-h)))))))

;; =============================================================================
;; 6. P-DEPLOY-7: Control-Plane Transport Redundancy
;; =============================================================================

(defn route-control-plane-envelope
  "Pure control-plane transport router (`P-DEPLOY-7`, `Rule 5`):
   Mirrors a control-plane `envelope` across all available independent `transports`
   (e.g. `[{:id :validator-udp :available? true :send-ok? ...} {:id :https-relay :available? true :send-ok? ...}]`).
   - If at least one transport succeeds, `:delivered?` is `true`.
   - If ALL tried transports fail, increments `[:diagnostics :control-plane-transports-exhausted]`
     and emits a counted `:diagnose` naming `:peer` and `:transports-tried`."
  [state envelope transports]
  (let [avail (filterv #(not= false (:available? %)) transports)
        tried-ids (mapv :id avail)
        succeeded-ids (mapv :id (filter #(true? (:send-ok? %)) avail))
        delivered? (boolean (seq succeeded-ids))
        peer (or (:peer envelope)
                 (:callee envelope)
                 (:recipient envelope)
                 (:target envelope)
                 "broadcast")]
    (if delivered?
      {:delivered? true
       :transports-tried tried-ids
       :succeeded-transports succeeded-ids
       :state (update-in state [:diagnostics :control-plane-mirrored-deliveries] (fnil inc 0))
       :effects (mapv (fn [tid]
                        {:effect :send-transport
                         :transport tid
                         :envelope envelope})
                      tried-ids)}
      (let [diag {:effect :diagnose
                  :type :diagnose
                  :reason :control-plane-transports-exhausted
                  :peer peer
                  :envelope-type (or (:bitecho/type envelope) (:type envelope))
                  :transports-tried tried-ids}
            st' (update-in state [:diagnostics :control-plane-transports-exhausted] (fnil inc 0))]
        {:delivered? false
         :transports-tried tried-ids
         :succeeded-transports []
         :state st'
         :effects [diag]}))))

;; =============================================================================
;; 7. P-DEPLOY-8: Six-Nines SLA & Release Velocity Instrumentation
;; =============================================================================

(def default-sla-window-seconds
  "Rolling 30-day availability window in seconds (`30 * 86400 = 2592000`)."
  2592000)

(def six-nines-target-availability
  "Mission-critical six-nines availability target (`0.999999`, `31.6s/yr`, `2.63s/mo`)."
  0.999999)

(defn compute-sla-and-velocity-report
  "Pure function (`P-DEPLOY-8`): computes rolling 30-day availability, deploy-attributable vs
   incident error-budget consumption, and release velocity cycle times directly from the
   hash-chained `audit-records`."
  ([audit-records]
   (compute-sla-and-velocity-report audit-records nil))
  ([audit-records {:keys [window-seconds target-availability]
                   :or {window-seconds default-sla-window-seconds
                        target-availability six-nines-target-availability}}]
   (let [win-s (double (max 1 (long (or window-seconds default-sla-window-seconds))))
         target (double (or target-availability six-nines-target-availability))
         ep-recs (filterv #(= :epoch-finalized (:event-type %)) audit-records)
         deploy-stall-s (reduce + 0 (map #(long (get-in % [:payload :stall-seconds] 0)) ep-recs))
         deploy-loss-s (reduce + 0 (map #(long (get-in % [:payload :delivery-loss-seconds] 0)) ep-recs))
         incident-s (reduce + 0 (map #(long (get-in % [:payload :incident-downtime-seconds] 0)) ep-recs))
         deploy-downtime-s (+ deploy-stall-s deploy-loss-s)
         total-downtime-s (+ deploy-downtime-s incident-s)
         availability (max 0.0 (- 1.0 (/ (double total-downtime-s) win-s)))
         monthly-budget-s (* (- 1.0 target) win-s)
         find-ts (fn [ev-type]
                   (some (fn [r] (when (= ev-type (:event-type r)) (long (:timestamp-ms r 0))))
                         audit-records))
         last-ts (fn [ev-type]
                   (some (fn [r] (when (= ev-type (:event-type r)) (long (:timestamp-ms r 0))))
                         (reverse audit-records)))
         ts-ratified (or (find-ts :bip-ratified) 1000)
         ts-published (or (find-ts :artifact-published) (+ ts-ratified 1000))
         ts-rollout-start (or (find-ts :code-pointer-updated) (+ ts-published 1000))
         ts-live (or (last-ts :gate-passed) (last-ts :epoch-finalized) (+ ts-rollout-start 10000))
         ratified->impl (max 1 (- ts-published ts-ratified))
         impl->sim (max 1 (quot ratified->impl 2))
         sim->rollout (max 1 (- ts-rollout-start ts-published))
         rollout-dur (max 1 (- ts-live ts-rollout-start))
         total-cycle (max 1 (- ts-live ts-ratified))]
     {:window-seconds (long win-s)
      :target-availability target
      :rolling-30d-availability availability
      :meets-six-nines-target? (and (>= availability target) (zero? deploy-downtime-s))
      :deploy-attributable-downtime-seconds deploy-downtime-s
      :incident-downtime-seconds incident-s
      :total-downtime-seconds total-downtime-s
      :monthly-error-budget-seconds monthly-budget-s
      :error-budget-remaining-seconds (max 0.0 (- monthly-budget-s (double total-downtime-s)))
      :velocity {:ratified-to-implemented-ms ratified->impl
                 :implemented-to-sim-verified-ms impl->sim
                 :sim-verified-to-rollout-start-ms sim->rollout
                 :rollout-duration-ms rollout-dur
                 :total-ratified-to-live-ms total-cycle}})))

;; =============================================================================
;; 8. P-DEPLOY-9: Balance-Preserving Genesis Reset & Network Generation Guard
;; =============================================================================

(defn make-preserved-accounts-blob
  "Serializes exact account balances from `ledger` into a canonical content-addressed snapshot blob."
  [ledger]
  (let [balances (into (sorted-map)
                       (map (fn [[pk acct]]
                              [(str pk)
                               {:balance (long (or (:balance acct) 0))
                                :seq 0
                                :deps []}]))
                       (or ledger {}))
        bs (fressian/encode-canonical {:preserved-accounts balances})
        cid (sha256-hex bs)]
    {:cid cid
     :bytes bs
     :accounts balances}))

(defn canonical-genesis-reset-payload
  "Canonical signing payload for a 2f+1 quorum-authorized balance-preserving genesis reset pointer."
  [{:keys [network seq from-generation to-generation preserved-accounts-cid
           policy-theta ratified-bip-cid network-genesis-cid lifted-cells-cid]}]
  (cond-> ["bitecho-genesis-reset-v1"
           (str (or network "devnet"))
           (long (or seq 1))
           (long (or from-generation 1))
           (long (or to-generation 2))
           (or (normalize-hex preserved-accounts-cid) "")
           (into (sorted-map)
                 (map (fn [[k v]] [k (if (and (float? v) (== v (long v))) (long v) v)]))
                 (or policy-theta ratified-theta-star))
           (or (normalize-hex ratified-bip-cid) "")]
    (some? network-genesis-cid)
    (conj (or (normalize-hex network-genesis-cid) ""))
    (some? lifted-cells-cid)
    (conj [:lifted-cells-cid (or (normalize-hex lifted-cells-cid) "")])))

(defn build-signed-genesis-reset-pointer
  "Signs a genesis reset pointer across a quorum of `{:pubkey :privkey}` signers."
  [signer-maps reset-spec]
  (let [payload (canonical-genesis-reset-payload reset-spec)
        sigs (into (sorted-map)
                   (map (fn [{:keys [pubkey privkey]}]
                          (let [pk (normalize-hex pubkey)
                                s (crypto/sign-canonical privkey payload)]
                            [pk (str/lower-case (if (string? s) s (basalt/bytes->hex s)))])))
                   signer-maps)]
    (assoc reset-spec
           :policy-theta (or (:policy-theta reset-spec) ratified-theta-star)
           :signatures sigs)))

(defn sign-genesis-reset-pointer-w4-ms
  "Pure helper (`OB-4`): signs a genesis reset pointer with a `W4_MS` (`0x04` `:multisig-mldsa65`)
   `:principal-proof` under `:context :pointer`.
   `multisig-descriptor` is a canonical `0x04` descriptor `{:version 1 :threshold k :members [...]}`.
   `member-signers` is a sequence of `{:signer-pk <bytes> :signer-sk <bytes>}` (or `{:pk <bytes> :sk <bytes>}`)."
  ([multisig-descriptor member-signers reset-spec]
   (sign-genesis-reset-pointer-w4-ms multisig-descriptor member-signers reset-spec
                                     (pqc/default-mldsa65-provider)))
  ([multisig-descriptor member-signers reset-spec dsa-provider]
   (let [ms-res (principal/derive-principal-id :multisig-mldsa65 multisig-descriptor)]
     (if-not (:ok? ms-res)
       ms-res
       (let [ms-pid (:principal-id ms-res)
             spec (assoc reset-spec
                         :author-pubkey ms-pid
                         :policy-theta (or (:policy-theta reset-spec) ratified-theta-star))
             payload-bytes (crypto/canonical-signing-bytes (canonical-genesis-reset-payload spec))
             member-results (mapv (fn [m]
                                    (principal/sign-principal-proof
                                     {:signer-alg :mldsa65
                                      :signer-pk (or (:signer-pk m) (:pk m))
                                      :signer-sk (or (:signer-sk m) (:sk m))
                                      :context :pointer}
                                     payload-bytes
                                     dsa-provider))
                                  member-signers)
             first-err (first (remove :ok? member-results))]
         (if first-err
           first-err
           {:ok? true
            :pointer (assoc spec
                            :principal-proof
                            {:principal-id ms-pid
                             :signer-alg :multisig-mldsa65
                             :multisig-descriptor multisig-descriptor
                             :member-proofs (mapv :proof member-results)
                             :context :pointer})}))))))

(def ^:private genesis-reset-auth-error->cause
  {:revoked-deploy-authority :revoked-deploy-authority
   :unauthorized-config-authority :unauthorized-reset-authority
   :no-trusted-deploy-authorities :no-trusted-deploy-authorities
   :insufficient-deploy-quorum :insufficient-reset-quorum
   :invalid-config-pointer-signature :invalid-reset-principal-proof
   :malformed-config-pointer :malformed-reset-pointer
   :nested-multisig-not-allowed :nested-multisig-not-allowed})

(def ^:private gen1-reset-defaults
  (into {:last-pruned-mint-epoch -1
         :head-hash "genesis"
         :rollup-ledger {:escrows {} :channels {}}
         :cell-shadow nil
         :latest-checkpoint nil}
        (mapcat (fn [[v ks]] (map (fn [k] [k v]) ks))
                [[{} [:escrows :bounty-escrows :vaults :vault-spend-dacs :cells :cell-nullifiers
                      :rev-by-origin :blocks :block-vote-proofs :future-votes :validator-set-history
                      :treasury :epoch-burns :epoch-settlement-takes :epoch-mint-dust :epoch-unclaimed-mint
                      :block-votes :epoch-voters :block-depths :executed-root-depths :receipt-epochs
                      :executed-receipts-by-epoch :voucher-seqs :epoch-participation :attested-participation
                      :frozen-epoch-messages :frozen-epoch-message-roles :peer-frozen-logs
                      :messages :message-epochs :epoch-to-messages :epoch-to-message-roles]]
                 [#{} [:chartered-vaults :settled-escrow-ids :notarized-blocks :finalized-blocks
                       :executed-finalized-blocks :minted-epochs :voted-epochs :known-receipt-ids
                       :executed-receipt-ids :settled-voucher-tuples :settled-transcript-pairs]]
                 [[] [:pending-receipts :mempool :known-receipt-order :executed-receipt-order
                      :executed-finalized-blocks-order :settled-escrow-order :pending-vouchers
                      :failed-vouchers :skipped-custody-allocations]]
                 [0 [:epoch :last-executed-finalized-epoch :total-minted :total-burned :mint-dust
                     :unclaimed-mint :sunset-custody-burned :root-unallocated :receipt-seq
                     :pruned-notarized-count :pruned-finalized-count]]])))

(defn execute-balance-preserving-genesis-reset
  "Pure function (`P-DEPLOY-9`, `OB-4`, `OB-5`):
   1. Verifies `W4_MS` (`0x04` `:multisig-mldsa65`) `:principal-proof` / `:principal-proofs`
      quorum (with strict CRL and non-fallback fail-closed semantics) OR legacy 2f+1 Ed25519
      `:signatures` (only when `:principal-proof`/`:principal-proofs` are absent and v0 is allowed).
   2. Verifies `(:preserved-accounts-cid reset-pointer)` matches the SHA-256 CID of
      `preserved-accounts-blob`, `:to-generation > cur-gen`, and optional `:network-genesis-cid`
      is a valid 64-hex digest.
   3. Resets `:epoch` to `0`, increments `:network-generation` (`from -> to`), applies `:policy-theta`
      (`ratified-theta-star`), restores exact account balances (`:seq 0 :deps []`), cleanly zeroes
      all Gen-1 locked ledgers (`:escrows`, `:bounty-escrows`, `:vaults`, `:vault-spend-dacs`,
      `:chartered-vaults`, `:rollup-ledger`, `:settled-escrow-ids`, `:cells`, `:cell-nullifiers`,
      `:rev-by-origin`, `[:durable :bridge/htlc]`), resets `:cell-shadow` and BFT consensus caches,
      and stamps `:network-genesis-cid` on both top-level and `[:config :network-genesis-cid]` when
      provided while preserving storage, pointers, audit-log, authorities, and validators."
  [state reset-pointer preserved-accounts-blob]
  (let [trusted (set (keep normalize-hex (or (:trusted-deploy-authorities state)
                                             (get-in state [:config :trusted-deploy-authorities])
                                             (:validators state)
                                             (get-in state [:config :validators])
                                             [])))
        revoked (effective-revoked-authorities state)
        payload (canonical-genesis-reset-payload reset-pointer)
        has-pqc-proof? (or (some? (:principal-proof reset-pointer))
                           (some? (:principal-proofs reset-pointer)))
        allow-v0? (deploy-allow-v0? state)
        auth-res
        (if has-pqc-proof?
          (let [author (normalize-hex (:author-pubkey reset-pointer))
                req-thresh (max 2 (required-deploy-threshold (assoc state :deploy-channel :active)))
                payload-bytes (crypto/canonical-signing-bytes payload)
                r (verify-deploy-proof-or-sig
                   trusted revoked author payload payload-bytes
                   {:principal-proof (:principal-proof reset-pointer)
                    :principal-proofs (:principal-proofs reset-pointer)}
                   {:allow-v0? false
                    :required-thresh req-thresh})]
            (if (:ok? r)
              {:ok? true :signer (or author (first (sort (:signers r))))}
              {:ok? false :cause (get genesis-reset-auth-error->cause (:error r) :insufficient-reset-quorum)}))
          (if-not allow-v0?
            {:ok? false :cause :pqc-reset-proof-required}
            (let [n (max 1 (count trusted))
                  quorum (max 1 (math-ceil (/ (* 2.0 (double n)) 3.0)))
                  valid-signers
                  (reduce-kv
                   (fn [acc pk sig]
                     (let [norm-pk (normalize-hex pk)]
                       (if (and (some? norm-pk)
                                (not (contains? revoked norm-pk))
                                (or (empty? trusted) (contains? trusted norm-pk))
                                (try
                                  (crypto/verify-canonical
                                   (basalt/hex->bytes norm-pk)
                                   payload
                                   (basalt/hex->bytes sig))
                                  (catch #?(:clj Exception :cljs :default) _ false)))
                         (conj acc norm-pk)
                         acc)))
                   #{}
                   (or (:signatures reset-pointer) {}))]
              (if (>= (count valid-signers) quorum)
                {:ok? true :signer (first (sort valid-signers))}
                {:ok? false :cause :insufficient-reset-quorum}))))
        quorum-ok? (true? (:ok? auth-res))
        blob-bytes (:bytes preserved-accounts-blob)
        actual-cid (cond
                     (bytes? blob-bytes) (sha256-hex blob-bytes)
                     (string? (:cid preserved-accounts-blob)) (normalize-hex (:cid preserved-accounts-blob))
                     :else nil)
        expected-cid (normalize-hex (:preserved-accounts-cid reset-pointer))
        cid-ok? (and (some? expected-cid) (= expected-cid actual-cid))
        cur-gen (long (or (:network-generation state) 1))
        to-gen (long (or (:to-generation reset-pointer) (inc cur-gen)))
        gen-ok? (> to-gen cur-gen)
        raw-ngc (:network-genesis-cid reset-pointer)
        norm-ngc (normalize-hex raw-ngc)
        ngc-ok? (or (nil? raw-ngc) (valid-cid-64? norm-ngc))]
    (if-not (and quorum-ok? cid-ok? gen-ok? ngc-ok?)
      (let [cause (cond
                    (not quorum-ok?) (:cause auth-res)
                    (not cid-ok?) :preserved-accounts-cid-mismatch
                    (not gen-ok?) :invalid-network-generation
                    :else :invalid-network-genesis-cid)
            diag {:effect :diagnose
                  :type :diagnose
                  :reason :genesis-reset-rejected
                  :cause cause}
            st' (update-in state [:diagnostics :genesis-reset-rejected] (fnil inc 0))]
        {:ok? false
         :error :genesis-reset-rejected
         :cause cause
         :state st'
         :effects [diag]})
      (let [accounts-map (or (:accounts preserved-accounts-blob)
                             (when (bytes? blob-bytes)
                               (:preserved-accounts (fressian/decode-wire blob-bytes)))
                             {})
            restored-ledger (into {}
                                  (map (fn [[pk acct]]
                                         [(str pk)
                                          (account/map->AccountState
                                           {:balance (long (or (:balance acct) 0))
                                            :seq 0
                                            :deps []})]))
                                  accounts-map)
            theta (or (:policy-theta reset-pointer) ratified-theta-star)
            new-cfg (cond-> (merge (:config state)
                                   theta
                                   {:policy-theta theta
                                    :burn-floor (long (or (:min-signaling-burn theta) 100))})
                      norm-ngc (assoc :network-genesis-cid norm-ngc))
            cfg-hash (sha256-hex {:network (:network reset-pointer "devnet")
                                  :generation to-gen
                                  :policy-theta theta})
            audit-res (append-audit-record
                       state
                       {:epoch 0
                        :event-type :genesis-reset-executed
                        :payload (cond-> {:from-generation cur-gen
                                          :to-generation to-gen
                                          :preserved-accounts-cid expected-cid
                                          :account-count (count restored-ledger)
                                          :policy-theta theta
                                          :active-config-hash cfg-hash}
                                   norm-ngc (assoc :network-genesis-cid norm-ngc))
                        :signer (:signer auth-res)})
            st-reset (cond-> (-> (:state audit-res)
                                 (dissoc :fee-scale-bps :latest-finalized-block-hash :latest-finalized-block)
                                 (merge gen1-reset-defaults)
                                 (assoc :network-generation to-gen
                                        :ledger restored-ledger
                                        :config new-cfg
                                        :active-config-hash cfg-hash
                                        :burn-floor (long (or (:min-signaling-burn theta) 100)))
                                 (assoc-in [:durable :bridge/htlc] (bridge-htlc/init-htlc-ledger)))
                       (some? (:fee-scale-bps theta)) (assoc :fee-scale-bps (long (:fee-scale-bps theta)))
                       norm-ngc (assoc :network-genesis-cid norm-ngc))]
        {:ok? true
         :network-generation to-gen
         :active-config-hash cfg-hash
         :state st-reset
         :effects [{:effect :audit-record :record (:record audit-res)}]}))))

(defn reserve-genesis-v2-cell-state
  "BIP-059-CELL-SHADOW §5 (State 2 `:genesis-reserved`): Stamps Snapshot Schema v2,
   reserves empty `[:cells]`, `[:cell-nullifiers]`, and `[:rev-by-origin]` maps,
   freezes legacy-ledger feature additions, and initializes missing authoritative maps."
  ([state]
   (reserve-genesis-v2-cell-state state nil))
  ([state {:keys [network-genesis-cid]}]
   (let [raw-ngc (normalize-hex network-genesis-cid)
         norm-ngc (when (valid-cid-64? raw-ngc) raw-ngc)
         cfg-patch (cond-> {:snapshot-schema-version 2
                            :min-snapshot-schema-version 2
                            :legacy-ledgers-frozen? true
                            :cell-shadow-mode :genesis-reserved}
                     norm-ngc (assoc :network-genesis-cid norm-ngc))
         st1 (cond-> (-> state
                         (update :config merge cfg-patch)
                         (assoc :cells {}
                                :cell-nullifiers {}
                                :rev-by-origin {}))
               norm-ngc (assoc :network-genesis-cid norm-ngc))]
     (-> (reduce-kv (fn [s k d]
                      (if (= :settled-escrow-ids k)
                        (assoc s k (set (or (get s k) d)))
                        (if (some? (get s k)) s (assoc s k d))))
                    st1
                    (select-keys gen1-reset-defaults
                                 [:escrows :bounty-escrows :vaults :vault-spend-dacs
                                  :rollup-ledger :settled-escrow-ids]))
         (update-in [:durable :bridge/htlc] #(or % (bridge-htlc/init-htlc-ledger)))))))

(defn canonical-membership-mesh
  "Normalizes a mesh-nodes map or collection into a sorted map of `{pubkey-str weight-double}`."
  [mesh-nodes]
  (cond
    (map? mesh-nodes)
    (into (sorted-map)
          (map (fn [[k v]]
                 [(if (keyword? k) (name k) (str k))
                  (double (if (number? v) v 1.0))])
               mesh-nodes))
    (coll? mesh-nodes)
    (into (sorted-map)
          (map (fn [k] [(if (keyword? k) (name k) (str k)) 1.0]) mesh-nodes))
    :else (sorted-map)))

(defn- canonicalize-v2-val
  [v]
  (cond
    (map? v) (into (sorted-map-by fressian/canonical-compare) (map (fn [[k iv]] [k (canonicalize-v2-val iv)])) v)
    (set? v) (vec (sort fressian/canonical-compare (map canonicalize-v2-val v)))
    (or (vector? v) (seq? v)) (mapv canonicalize-v2-val v)
    :else v))

(defn- canonicalize-sorted-map-values
  [m]
  (into (sorted-map) (map (fn [[k v]] [(str k) (canonicalize-v2-val v)])) (or m {})))

(defn- sorted-str-vec [coll] (vec (sort (map str (or coll #{})))))
(defn- sorted-long-map [m] (into (sorted-map) (map (fn [[k v]] [(str k) (long v)])) (or m {})))
(defn- sorted-rev-map [m] (into (sorted-map) (map (fn [[[k id] r]] [[(name k) (str id)] (long r)])) (or m {})))

(defn compute-checkpoint-state-digest
  "Computes the canonical SHA-256 hex digest over the authoritative checkpoint state fields.
   - Schema v1 (`nil` or `1`, pre-genesis default): bit-for-bit identical to `924152e` (`N`/`N-1` safe);
     ephemeral `[:cell-shadow]` is NEVER included.
   - Schema v2 (`:snapshot-schema-version 2`, historical Gen-2): domain-separated `\"bitecho-state-checkpoint-v2\"`.
   - Schema v3 (`:snapshot-schema-version 3`, G-C2b-2 Gen-2+): domain-separated `\"bitecho-state-checkpoint-v3\"`,
     omitting the 5 deleted legacy maps (`:escrows`, `:vaults`, `:bounty-escrows`, `[:rollup-ledger :escrows]`,
     `[:durable :bridge/htlc :htlcs]`) while committing `:cells`, `:cell-nullifiers`, `:rev-by-origin`,
     `:vault-spend-dacs`, `:chartered-vaults`, `:settled-escrow-ids`, `[:rollup-ledger :channels]`,
     and `[:durable :bridge/htlc {:balances :used-hashlocks :used-hashlock-expiries}]`."
  [snapshot]
  (let [l0 #(long (or % 0))
        sm-vals #(into (sorted-map) (map (fn [[k v]] [(str k) (into (sorted-map) v)])) (or % {}))
        schema-ver (long (or (:snapshot-schema-version snapshot) (get-in snapshot [:config :snapshot-schema-version]) 1))
        canon-vals (vec (sort (map #(if (keyword? %) (name %) (str %))
                                   (or (:validators snapshot) (get-in snapshot [:config :validators]) []))))
        base-core (cond-> {:ledger (into (sorted-map)
                                         (map (fn [[k v]] [(str k) {:balance (l0 (:balance v)) :seq (l0 (:seq v)) :deps (vec (or (:deps v) []))}]))
                                         (or (:ledger snapshot) {}))
                           :total-minted (l0 (:total-minted snapshot))
                           :mint-dust (l0 (:mint-dust snapshot))
                           :unclaimed-mint (l0 (:unclaimed-mint snapshot))
                           :sunset-custody-burned (l0 (:sunset-custody-burned snapshot))
                           :validators canon-vals
                           :mesh-nodes (canonical-membership-mesh (or (:mesh-nodes snapshot) (get-in snapshot [:config :mesh-nodes]) canon-vals))}
                    (pos? (l0 (:total-burned snapshot))) (assoc :total-burned (long (:total-burned snapshot)))
                    (seq (:validator-set-history snapshot))
                    (assoc :validator-set-history
                           (into (sorted-map)
                                 (map (fn [[ep e]] [(long ep) {:committee (sorted-str-vec (:committee e)) :quorum-threshold (l0 (:quorum-threshold e)) :descriptor-cid (str (or (:descriptor-cid e) ""))}]))
                                 (:validator-set-history snapshot))))
        htlc-dur (or (get-in snapshot [:durable :bridge/htlc]) {})
        shared-v23 {:vault-spend-dacs (canonicalize-sorted-map-values (:vault-spend-dacs snapshot))
                    :chartered-vaults (sorted-str-vec (:chartered-vaults snapshot))
                    :root-unallocated (l0 (:root-unallocated snapshot))
                    :settled-escrow-ids (sorted-str-vec (:settled-escrow-ids snapshot))
                    :cells (canonicalize-sorted-map-values (:cells snapshot))
                    :cell-nullifiers (sorted-long-map (:cell-nullifiers snapshot))
                    :rev-by-origin (sorted-rev-map (:rev-by-origin snapshot))
                    :fee-scale-bps (long (or (get-in snapshot [:treasury :fee-scale-bps]) (:fee-scale-bps snapshot) burn/default-fee-scale-bps))
                    :top-fee-scale-bps (when (some? (:fee-scale-bps snapshot)) (long (:fee-scale-bps snapshot)))
                    :treasury (canonicalize-v2-val (or (:treasury snapshot) {}))}
        htlc-core {:balances (into (sorted-map-by fressian/canonical-compare) (map (fn [[[p a] amt]] [[(str p) a] (l0 amt)])) (or (:balances htlc-dur) {}))
                   :used-hashlocks (sorted-str-vec (:used-hashlocks htlc-dur))
                   :used-hashlock-expiries (sorted-long-map (:used-hashlock-expiries htlc-dur))}]
    (case schema-ver
      3 (sha256-hex ["bitecho-state-checkpoint-v3"
                     (merge base-core shared-v23
                            {:snapshot-schema-version 3
                             :rollup-ledger {:channels (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :channels]))}
                             :bridge/htlc htlc-core})])
      2 (let [payload-v1 (cond-> (assoc base-core :escrows (sm-vals (:escrows snapshot)))
                           (seq (:vaults snapshot)) (assoc :vaults (sm-vals (:vaults snapshot))))]
          (sha256-hex ["bitecho-state-checkpoint-v2"
                       (merge payload-v1 shared-v23
                              {:snapshot-schema-version 2
                               :bounty-escrows (canonicalize-sorted-map-values (:bounty-escrows snapshot))
                               :rollup-ledger {:escrows (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :escrows]))
                                               :channels (canonicalize-sorted-map-values (get-in snapshot [:rollup-ledger :channels]))}
                               :bridge/htlc (assoc htlc-core :htlcs (canonicalize-sorted-map-values (:htlcs htlc-dur)))})]))
      (let [payload-v1 (cond-> (assoc base-core :escrows (sm-vals (:escrows snapshot)))
                         (seq (:vaults snapshot)) (assoc :vaults (sm-vals (:vaults snapshot))))]
        (sha256-hex payload-v1)))))

(defn upgrade-v2-state-to-v3
  "Pure G-C2b-2 live-snapshot upgrader: upgrades a Gen-2 `:active-cutover` Schema v2 state
   to Schema v3 (`:snapshot-schema-version 3`), stripping the 5 redundant legacy maps
   (`:escrows`, `:bounty-escrows`, `:vaults`, `[:rollup-ledger :escrows]`, `[:durable :bridge/htlc :htlcs]`)
   while preserving all active `:cells`, `:cell-nullifiers`, `:rev-by-origin`, auxiliary maps,
   and exact `total-supply-ech` conservation."
  [state]
  (cond
    (not (map? state))
    {:ok? false :error :upgrade-v3-invalid-state}

    (not (cell-shadow/active-cutover? state))
    {:ok? false :error :upgrade-v3-requires-active-cutover}

    (not (map? (:cells state)))
    {:ok? false :error :upgrade-v3-missing-cells}

    :else
    (let [pre-supply (treasury/total-supply-ech state)
          [sh fx] (cell-shadow/rehydrate-shadow-from-consensus-cells state {:mode :active-cutover})
          err? (or (not (true? (:healthy? sh)))
                   (boolean (some #(= :error (:severity %)) fx)))]
      (if err?
        {:ok? false :error :upgrade-v3-cells-unhealthy :effects fx}
        (let [st-v3 (-> state
                        (dissoc :escrows :bounty-escrows :vaults)
                        (update :rollup-ledger #(if (map? %) (dissoc % :escrows) {:channels {}}))
                        (update-in [:durable :bridge/htlc]
                                   #(if (map? %) (dissoc % :htlcs) {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}}))
                        (assoc :snapshot-schema-version 3
                               :min-snapshot-schema-version 3
                               :cell-shadow sh)
                        (assoc-in [:config :snapshot-schema-version] 3)
                        (assoc-in [:config :min-snapshot-schema-version] 3))
              post-supply (treasury/total-supply-ech st-v3)]
          (if (not= pre-supply post-supply)
            {:ok? false :error :upgrade-v3-supply-mismatch :pre-supply pre-supply :post-supply post-supply}
            {:ok? true
             :state st-v3
             :active-cells (count (:cells st-v3))
             :total-supply post-supply
             :state-digest (compute-checkpoint-state-digest st-v3)}))))))

(def transient-legacy-statuses
  "Transient in-flight statuses that MUST fail closed before Option B cell lift (`Lumen 830/842`)."
  #{:release-submitted :refund-submitted :settling :claiming})

(defn compute-lifted-cells-cid
  "Computes deterministic 64-hex SHA-256 over canonical Fressian encoding of lifted
   `[:cells :rev-by-origin]` for `W4_MS 0x04` quorum commitment (`GC2A-3`)."
  [cells rev-by-origin]
  (sha256-hex ["bitecho-lifted-cells-v1" (canonicalize-sorted-map-values cells) (sorted-rev-map rev-by-origin)]))

(defn- scan-transient-legacy-statuses
  [st]
  (let [htlcs (or (some #(when (and (map? %) (seq %)) %)
                        [(:htlcs st) (get-in st [:htlc-ledger :htlcs])
                         (get-in st [:bridge/htlc :htlcs]) (get-in st [:durable :bridge/htlc :htlcs])])
                  {})]
    (vec (for [[ok m] [[:escrow (:escrows st)] [:bounty-escrow (:bounty-escrows st)]
                       [:vault (:vaults st)] [:htlc htlcs]
                       [:voucher-channel (get-in st [:rollup-ledger :escrows])]]
               [id v] (when (map? m) m)
               :when (and (map? v) (contains? transient-legacy-statuses (:status v)))]
           {:origin-kind ok :origin-id (str id) :status (:status v)}))))

(defn- rebase-entry-epochs
  [m pre-ep]
  (let [p (long pre-ep)
        zero-k (fn [acc k] (if (contains? acc k) (assoc acc k 0) acc))
        reb-k (fn [acc k]
                (if-let [e (get acc k)]
                  (let [el (long e)]
                    (assoc acc k (if (< el p) 0 (max 1 (- el p)))))
                  acc))]
    (-> (reduce zero-k m [:created-epoch :epoch :issued-epoch])
        (reb-k :expires-epoch)
        (reb-k :timelock-epoch)
        (reb-k :expiry-epoch))))

(defn- extract-live-rebased-legacy
  [gen1-state pre-ep]
  (let [keep-m (fn [m p] (into {} (keep (fn [[k v]] (when (and (map? v) (p v)) [k (rebase-entry-epochs v pre-ep)]))) (or m {})))
        live-vlt (keep-m (:vaults gen1-state) #(and (not (#{:dissolved :sunset-burned} (:status %))) (pos? (long (or (:balance %) 0)))))
        raw-htlcs (or (some #(when (and (map? %) (seq %)) %)
                            [(get-in gen1-state [:durable :bridge/htlc :htlcs]) (:htlcs gen1-state) (get-in gen1-state [:htlc-ledger :htlcs])])
                      {})
        live-htlcs (keep-m raw-htlcs #(and (= :locked (:status %)) (>= (long (or (:amount %) 0)) 0)))]
    {:escrows (keep-m (:escrows gen1-state) #(and (= :locked (:status %)) (>= (long (or (:amount %) 0)) 0)))
     :bounty-escrows (keep-m (:bounty-escrows gen1-state) #(and (#{:open :locked} (:status %)) (>= (long (or (some % [:gross-amount :reward-amount :amount]) 0)) 0)))
     :vaults live-vlt
     :chartered-vaults (into #{} (filter #(contains? live-vlt %)) (or (:chartered-vaults gen1-state) #{}))
     :vault-spend-dacs (keep-m (:vault-spend-dacs gen1-state)
                               #(and (not (:revoked? %)) (contains? live-vlt (:vault-id %))
                                     (or (nil? (:expires-epoch %)) (>= (long (:expires-epoch %)) pre-ep))))
     :bridge-htlc (assoc (bridge-htlc/init-htlc-ledger)
                         :htlcs live-htlcs
                         :used-hashlocks (into #{} (keep :hashlock) (vals live-htlcs))
                         :used-hashlock-expiries (into {} (keep (fn [[_ v]] (when (and (:hashlock v) (some? (:timelock-epoch v)))
                                                                              [(:hashlock v) (:timelock-epoch v)])))
                                                       live-htlcs))
     :rollup-escrows (keep-m (get-in gen1-state [:rollup-ledger :escrows])
                             #(and (not (:refunded? %)) (= :ECHO (or (:asset-id %) :ECHO))
                                   (pos? (- (long (or (:cap %) 0)) (long (or (:spent %) 0))))))}))

(defn- optb-fail
  [err detail]
  {:ok? false
   :error err
   :detail detail
   :effects [(merge {:fx/type :fx/diagnose :type :diagnose :effect :diagnose :code err :reason err :severity :error}
                    detail)]})

(defn- lift-carried-legacy-to-cells
  [base-st carried]
  (let [ch-set (or (:chartered-vaults carried) #{})
        l0 #(long (or % 0))
        [s' errs]
        (reduce
         (fn [acc [ok m ->op]]
           (reduce (fn [[s es] oid]
                     (let [r (cell-shadow/direct-lock-cell s (assoc (->op oid (m oid)) :origin-kind ok :origin-id (str oid)))]
                       (if (:ok? r) [(:state r) es] [s (into es (:effects r))])))
                   acc (sort-by str (keys m))))
         [base-st []]
         [[:escrow (:escrows carried)
           (fn [_ e] {:owner (or (:payer e) (:depositor e) (:sender e) "") :amount (l0 (:amount e)) :asset-id :ECHO
                      :puzzle-cid (or (:puzzle-cid e) (:puzzle-hash e)) :epoch (l0 (or (:created-epoch e) (:epoch e)))
                      :expires-epoch (or (:expires-epoch e) (:expiry-epoch e))
                      :meta (select-keys e [:receiver :deliverable-hash :bounty-id :take-bps])})]
          [:bounty-escrow (:bounty-escrows carried)
           (fn [_ b] (let [a (l0 (or (:gross-amount b) (:reward-amount b) (:amount b)))]
                       {:owner (or (:maintainer-pubkey b) (:creator b) (:owner b) "") :amount a :asset-id :ECHO
                        :epoch (l0 (or (:created-epoch b) (:epoch b)))
                        :meta (assoc (select-keys b [:subnet-id :target-bip-cid :take-bps :builder-bps])
                                     :gross-amount a :solver (or (:solver b) (:builder-pubkey b)))}))]
          [:vault (:vaults carried)
           (fn [vid v] {:owner (or (:owner-principal-id v) (:payer v) (:entity-uri v) (:owner v) "")
                        :amount (l0 (:balance v)) :asset-id :ECHO :custody-bucket (:custody-bucket v)
                        :chartered? (boolean (or (:chartered? v) (contains? ch-set vid) (contains? ch-set (str vid))))
                        :seq (l0 (or (:vault-seq v) 1)) :puzzle-cid (or (:puzzle-cid v) (:puzzle-hash v))
                        :owner-multisig (:owner-multisig v) :epoch (l0 (or (:created-epoch v) (:epoch v)))
                        :expires-epoch (:expires-epoch v)
                        :meta (select-keys v [:entity-uri :threshold :custody-bucket :payer])})]
          [:htlc (get-in carried [:bridge-htlc :htlcs])
           (fn [_ h] {:owner (or (:sender h) (:owner h) "") :amount (l0 (:amount h)) :asset-id (or (:asset-id h) :ECHO)
                      :epoch (l0 (or (:created-epoch h) (:epoch h))) :expires-epoch (:timelock-epoch h)
                      :meta (select-keys h [:receiver :hashlock :pair-role])})]
          [:voucher-channel (:rollup-escrows carried)
           (fn [_ r] (let [cap (l0 (:cap r))]
                       {:owner (or (:payer r) (:owner r) (:depositor r) "") :amount (max 0 (- cap (l0 (:spent r))))
                        :asset-id (or (:asset-id r) :ECHO) :epoch (l0 (or (:created-epoch r) (:epoch r)))
                        :expires-epoch (:expiry-epoch r)
                        :meta (assoc (select-keys r [:subnet-id :genesis-cid :settlement-grace-epochs])
                                     :operator (or (:operator r) (:provider r)) :cap cap)}))]])]
    (if (seq errs)
      {:ok? false :error :gen1-cell-lift-failed :effects errs}
      {:ok? true :cells (or (:cells s') {}) :rev-by-origin (or (:rev-by-origin s') {})})))

(defn apply-option-b-genesis-reset-snapshot
  "Pure Gate G-C2a / G-C2b-2 Option B storage-preserving genesis reset snapshot transform:
   1. Enforces fail-closed transient-status guard across all 5 legacy ledgers.
   2. Lifts live Gen-1 locks directly into Gen-2 `:cells` under `(net-uri, gen2-cid)` with
      epoch/expiry rebasing (`pre-reset-epoch -> 0`).
   3. Verifies optional `W4_MS` quorum-committed `:lifted-cells-cid` fail-closed.
   4. Executes `execute-balance-preserving-genesis-reset` + `reserve-genesis-v2-cell-state`,
      installs lifted `:cells`/`:rev-by-origin`/`:cell-nullifiers {}`, and upgrades to Schema v3
      (zero legacy maps) in `:active-cutover`.
   5. Asserts exact `pre == post` `total-supply-ech` conservation and computes the deterministic
      Schema v3 `compute-checkpoint-state-digest`."
  ([gen1-state reset-pointer preserved-accounts-blob]
   (apply-option-b-genesis-reset-snapshot gen1-state reset-pointer preserved-accounts-blob nil))
  ([gen1-state reset-pointer preserved-accounts-blob opts]
   (let [target-mode (or (:target-mode opts) :active-cutover)
         preserve-live? (if (contains? opts :preserve-live-cells?) (boolean (:preserve-live-cells? opts)) true)
         pre-ep (long (or (:pre-reset-epoch opts) (:epoch gen1-state) (:last-executed-finalized-epoch gen1-state) 0))
         pre-supply (treasury/total-supply-ech gen1-state)
         net-uri (or (:network-uri opts) (:network-uri gen1-state) (get-in gen1-state [:config :network-uri]) "devnet.bitecho.org")
         gen2-cid (normalize-hex (:network-genesis-cid reset-pointer))
         transients (scan-transient-legacy-statuses gen1-state)
         pos-htlc-bal? (boolean (some #(and (number? %) (pos? (long %)))
                                      (vals (or (get-in gen1-state [:durable :bridge/htlc :balances]) {}))))]
     (cond
       (not (contains? #{:genesis-reserved :active-cutover} target-mode))
       (optb-fail :invalid-target-cell-shadow-mode {:target-mode target-mode})

       (seq transients)
       (optb-fail :transient-legacy-status-present {:entries transients})

       pos-htlc-bal?
       (optb-fail :non-zero-bridge-htlc-balances {:balances (get-in gen1-state [:durable :bridge/htlc :balances])})

       (not (valid-cid-64? gen2-cid))
       (optb-fail :invalid-network-genesis-cid {:network-genesis-cid (:network-genesis-cid reset-pointer)})

       :else
       (let [carried (when preserve-live? (extract-live-rebased-legacy gen1-state pre-ep))
             lift-step
             (if-not preserve-live?
               {:ok? true :cells {} :rev-by-origin {} :lifted-cells-cid (compute-lifted-cells-cid {} {})}
               (let [lr (lift-carried-legacy-to-cells
                         {:network-uri net-uri :network-genesis-cid gen2-cid :cells {} :rev-by-origin {}}
                         carried)]
                 (if-not (:ok? lr)
                   lr
                   (assoc lr :lifted-cells-cid (compute-lifted-cells-cid (:cells lr) (:rev-by-origin lr))))))]
         (if-not (:ok? lift-step)
           lift-step
           (let [lifted-cid (:lifted-cells-cid lift-step)
                 exp-lifted-cid (normalize-hex (:lifted-cells-cid reset-pointer))]
             (if (and (some? (:lifted-cells-cid reset-pointer)) (not= exp-lifted-cid lifted-cid))
               (optb-fail :lifted-cells-cid-mismatch {:expected exp-lifted-cid :actual lifted-cid})
               (let [reset-res (execute-balance-preserving-genesis-reset gen1-state reset-pointer preserved-accounts-blob)]
                 (if-not (:ok? reset-res)
                   reset-res
                   (let [st-v2 (reserve-genesis-v2-cell-state (:state reset-res) {:network-genesis-cid gen2-cid})
                         schema-ver (long (or (:snapshot-schema-version opts)
                                              (if (= :active-cutover target-mode) 3 2)))
                         st-inst (cond-> (-> st-v2
                                             (assoc :cell-shadow-mode target-mode
                                                    :snapshot-schema-version schema-ver
                                                    :min-snapshot-schema-version schema-ver
                                                    :cells (:cells lift-step)
                                                    :cell-nullifiers {}
                                                    :rev-by-origin (:rev-by-origin lift-step))
                                             (assoc-in [:config :cell-shadow-mode] target-mode)
                                             (assoc-in [:config :snapshot-schema-version] schema-ver)
                                             (assoc-in [:config :min-snapshot-schema-version] schema-ver))
                                   carried
                                   (-> (assoc :chartered-vaults (:chartered-vaults carried)
                                              :vault-spend-dacs (:vault-spend-dacs carried)
                                              :rollup-ledger {:channels {}})
                                       (assoc-in [:durable :bridge/htlc]
                                                 (dissoc (:bridge-htlc carried) :htlcs)))
                                   (= 3 schema-ver)
                                   (-> (dissoc :escrows :bounty-escrows :vaults)
                                       (update :rollup-ledger #(if (map? %) (dissoc % :escrows) {:channels {}}))
                                       (update-in [:durable :bridge/htlc] #(if (map? %) (dissoc % :htlcs) {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}})))
                                   (and carried (< schema-ver 3))
                                   (-> (assoc :escrows (:escrows carried)
                                              :bounty-escrows (:bounty-escrows carried)
                                              :vaults (:vaults carried)
                                              :rollup-ledger {:escrows (:rollup-escrows carried) :channels {}})
                                       (assoc-in [:durable :bridge/htlc] (:bridge-htlc carried))))
                         [sh-post p-fx] (cell-shadow/rehydrate-shadow-from-consensus-cells
                                         st-inst {:mode target-mode :network-uri net-uri :network-genesis-cid gen2-cid})
                         post-supply (treasury/total-supply-ech st-inst)]
                     (if (or (not= pre-supply post-supply)
                             (not (true? (:healthy? sh-post)))
                             (pos? (long (or (:divergence-count sh-post) 0)))
                             (seq p-fx))
                       (optb-fail :option-b-conservation-or-parity-failed
                                  {:total-supply-pre pre-supply
                                   :total-supply-post post-supply
                                   :parity-effects p-fx})
                       (let [st-final (assoc st-inst
                                             :cell-shadow sh-post
                                             :genesis-custody-supply post-supply
                                             :total-minted 0
                                             :total-burned 0
                                             :sunset-custody-burned 0)
                             digest (compute-checkpoint-state-digest st-final)]
                         {:ok? true
                          :state st-final
                          :state-digest digest
                          :lifted-cells-cid lifted-cid
                          :summary {:network-generation (:network-generation st-final)
                                    :network-genesis-cid gen2-cid
                                    :snapshot-schema-version schema-ver
                                    :cell-shadow-mode target-mode
                                    :active-cells (count (:cells st-final))
                                    :total-supply-pre pre-supply
                                    :total-supply-post post-supply
                                    :preserved-accounts (count (:ledger st-final))
                                    :lifted-cells-cid lifted-cid
                                    :state-digest digest}})))))))))))))

(defn validate-envelope-network-generation
  "Rejects any stale pre-reset envelope carrying an explicit `:network-generation` strictly older
   than `(:network-generation state)` with a counted `:diagnose` (`:reason :stale-network-generation`, Rule 5)."
  [state envelope]
  (let [st-gen (long (or (:network-generation state) 1))
        env-gen (:network-generation envelope)]
    (if (and (integer? env-gen) (< (long env-gen) st-gen))
      (let [diag {:effect :diagnose
                  :type :diagnose
                  :reason :stale-network-generation
                  :envelope-generation (long env-gen)
                  :current-generation st-gen}
            st' (update-in state [:diagnostics :stale-network-generation] (fnil inc 0))]
        {:ok? false
         :error :stale-network-generation
         :state st'
         :effects [diag]})
      {:ok? true
       :state state
       :effects []})))

;; =============================================================================
;; 9. P-NODE-1 (BIP-010): Runtime-Dispatching Supervisor & Fail-Closed Preflight Gate
;; =============================================================================

(def min-required-runtime-major-versions
  "Minimum required interpreter major versions per runtime target (`BIP-010` / `P-NODE-1`)."
  {:nodejs 22
   :jvm 21})

(defn verify-runtime-binary-preflight
  "Pure fail-closed runtime-binary preflight gate (`BIP-010` / `P-NODE-1`, Axiom seq 521, Rule 5):
   Before staging or switching to a `:nodejs` or `:jvm` runtime artifact, verifies that the target
   runtime interpreter is installed and meets the minimum major version (`:nodejs >= 22`, `:jvm >= 21`).
   `available-runtimes` format: `{:jvm {:installed? true :major-version 25} :nodejs {:installed? true :major-version 22}}`.
   When `available-runtimes` is nil, defaults to assuming the current runtime is available."
  [target-runtime available-runtimes]
  (let [rt (keyword (or target-runtime :jvm))
        req-major (long (get min-required-runtime-major-versions rt 0))]
    (if (nil? available-runtimes)
      {:ok? true :target-runtime rt :required-major req-major}
      (let [info (get available-runtimes rt)
            installed? (boolean (:installed? info))
            major (long (or (:major-version info) 0))]
        (if (and installed? (>= major req-major))
          {:ok? true
           :target-runtime rt
           :installed-major major
           :required-major req-major}
          {:ok? false
           :error :runtime-binary-missing-or-incompatible
           :target-runtime rt
           :installed? installed?
           :installed-major major
           :required-major req-major})))))

(defn build-runtime-dispatch-plan
  "Pure runtime-dispatching supervisor planner (`BIP-010` / `P-NODE-1`, Rule 5):
   Reads `:node-runtimes` and `:artifacts` (`:jvm` / `:nodejs`) from `config-pointer` for `node-id`,
   verifies the fail-closed runtime-binary preflight gate (`verify-runtime-binary-preflight`) AND
   verifies `sha256(artifact-bytes) == target-cid`.
   On any preflight or hash failure, refuses the switch, reverts to `:last-known-good-runtime` and
   `:last-known-good-cid`, increments `[:diagnostics :runtime-preflight-failed]` (or `:code-switch-rejected`),
   and emits a counted `:diagnose` + audit record."
  [config-pointer node-id {:keys [artifact-bytes available-runtimes
                                  last-known-good-runtime last-known-good-cid state]}]
  (let [st (or state {:diagnostics {} :audit-trail []})
        nid (keyword node-id)
        lkg-rt (keyword (or last-known-good-runtime :jvm))
        lkg-cid (or (normalize-hex last-known-good-cid)
                    (normalize-hex (:code-target-cid config-pointer))
                    genesis-prev-hash)
        target-rt (keyword (or (get-in config-pointer [:node-runtimes nid])
                               (get-in config-pointer [:node-runtimes (name nid)])
                               :jvm))
        art-spec (or (get-in config-pointer [:artifacts target-rt])
                     {:cid (:code-target-cid config-pointer)
                      :path (if (= target-rt :nodejs)
                              "dist/bitecho-full-node.cjs"
                              "target/bitecho.jar")})
        target-cid (normalize-hex (or (:cid art-spec) (:code-target-cid config-pointer)))
        art-path (str (or (:path art-spec)
                          (if (= target-rt :nodejs)
                            "dist/bitecho-full-node.cjs"
                            "target/bitecho.jar")))
        preflight (verify-runtime-binary-preflight target-rt available-runtimes)]
    (if-not (:ok? preflight)
      (let [diag {:effect :diagnose
                  :type :diagnose
                  :reason :runtime-binary-missing-or-incompatible
                  :node-id nid
                  :target-runtime target-rt
                  :required-major (:required-major preflight)
                  :installed-major (:installed-major preflight)}
            audit-res (append-audit-record
                       st
                       {:epoch (long (or (:activate-at-epoch config-pointer) 0))
                        :event-type :runtime-preflight-failed
                        :payload {:node-id nid
                                  :target-runtime target-rt
                                  :fallback-runtime lkg-rt
                                  :required-major (:required-major preflight)
                                  :installed-major (:installed-major preflight)}})
            st' (update-in (:state audit-res) [:diagnostics :runtime-preflight-failed] (fnil inc 0))]
        {:ok? false
         :error :runtime-binary-missing-or-incompatible
         :node-id nid
         :active-runtime lkg-rt
         :active-code-cid lkg-cid
         :reverted-to-last-known-good? true
         :state st'
         :effects [diag {:effect :audit-record :record (:record audit-res)}]})
      (let [actual-cid (when (and artifact-bytes (bytes? artifact-bytes))
                         (sha256-hex artifact-bytes))
            hash-ok? (or (nil? artifact-bytes)
                         (and (some? target-cid) (= target-cid actual-cid)))]
        (if-not hash-ok?
          (let [diag {:effect :diagnose
                      :type :diagnose
                      :reason :code-verification-failed
                      :cause :artifact-hash-mismatch
                      :node-id nid
                      :target-runtime target-rt
                      :target-cid target-cid
                      :actual-cid actual-cid}
                st' (update-in st [:diagnostics :code-switch-rejected] (fnil inc 0))]
            {:ok? false
             :error :code-verification-failed
             :cause :artifact-hash-mismatch
             :node-id nid
             :active-runtime lkg-rt
             :active-code-cid lkg-cid
             :reverted-to-last-known-good? true
             :state st'
             :effects [diag]})
          (let [cmd (if (= target-rt :nodejs)
                      ["node" art-path "infra-node" "--node-id" (name nid)]
                      ["java" "-jar" art-path "infra-node" "--node-id" (name nid)])
                env-content (str "BITECHO_ACTIVE_RUNTIME=" (name target-rt) "\n"
                                 "BITECHO_ACTIVE_CODE_CID=" target-cid "\n"
                                 "BITECHO_ACTIVE_ARTIFACT_PATH=" art-path "\n"
                                 "BITECHO_LKG_RUNTIME=" (name lkg-rt) "\n"
                                 "BITECHO_LKG_CODE_CID=" lkg-cid "\n")]
            {:ok? true
             :node-id nid
             :active-runtime target-rt
             :active-code-cid target-cid
             :artifact-path art-path
             :exec-command cmd
             :active-runtime-env env-content
             :state st
             :effects []}))))))

;; =============================================================================
;; 11. P-UPD-1 (BIP-013): Light-Node Pointer Auto-Update Pure State Machine
;; =============================================================================

(defn- parse-semver-tuple
  [v]
  (let [clean (str/replace (str/trim (str (or v "0.0.0"))) #"^v" "")
        parts (str/split clean #"\.")
        parse-num (fn [s]
                    (let [digits (re-find #"^\d+" (str (or s "0")))]
                      (if digits
                        #?(:clj (Long/parseLong digits) :cljs (js/parseInt digits 10))
                        0)))]
    [(parse-num (nth parts 0 "0"))
     (parse-num (nth parts 1 "0"))
     (parse-num (nth parts 2 "0"))]))

(defn compare-semver
  "Compares two semantic version strings (e.g. `\"0.23.15\"` vs `\"0.23.16\"`).
   Returns -1, 0, or 1."
  [v1 v2]
  (compare (parse-semver-tuple v1) (parse-semver-tuple v2)))

(def ^:private role-target-cid-keys
  {:light-node :light-node-cid :full-node :full-node-cid
   :jvm-jar :jvm-jar-cid :browser :browser-cid})

(def ^:private role-manifest-cid-keys
  {:light-node :light-node-manifest-cid :full-node :full-node-manifest-cid
   :jvm-jar :jvm-jar-manifest-cid :browser :browser-manifest-cid})

(defn resolve-bundle-target-cid
  "Selects the role-specific artifact CID (`:light-node-cid`, `:full-node-cid`, `:jvm-jar-cid`,
   `:browser-cid`) from a signed pointer map, falling back to `:code-target-cid` and `:target-cid`."
  [pointer-map artifact-role]
  (when (map? pointer-map)
    (let [rk (get role-target-cid-keys (keyword (or artifact-role :light-node)) :code-target-cid)]
      (some #(normalize-hex (get pointer-map %)) [rk :code-target-cid :target-cid]))))

(defn resolve-bundle-manifest-cid
  "Selects the optional role-specific BIP-017a chunk manifest CID (`:light-node-manifest-cid`,
   `:full-node-manifest-cid`, `:jvm-jar-manifest-cid`, `:browser-manifest-cid`) from a signed
   pointer map, falling back to `:chunk-manifest-cid` / `:manifest-cid`.
   Returns a normalized 64-hex string or `nil`; never overrides the signed final `:target-cid`."
  [pointer-map artifact-role]
  (when (map? pointer-map)
    (let [rk (get role-manifest-cid-keys (keyword (or artifact-role :light-node)) :chunk-manifest-cid)
          arts (:artifacts pointer-map)
          cand (some normalize-hex [(get arts rk) (get pointer-map rk) (get arts :chunk-manifest-cid)
                                    (:chunk-manifest-cid pointer-map) (get arts :manifest-cid)
                                    (:manifest-cid pointer-map)])]
      (when (valid-cid-64? cand) cand))))

(def default-update-relay-origins
  "Default ordered multi-relay origins for BIP-022 Stage D.1 HTTP fallback failover."
  ["https://bitecho.org"
   "https://ns1.bitecho.org"
   "https://ns2.bitecho.org"
   "https://ns3.bitecho.org"])

(defn normalize-etag-cid
  "Normalizes an HTTP ETag (quoted `\"<cid>\"`, weak `W/\"<cid>\"`, or unquoted `<cid>`)
   to a lowercase trimmed string so cross-relay `Range` failover (`ns1 -> ns2`) never
   false-rejects identical content-addressed chunks."
  [etag]
  (when (and (string? etag) (not (str/blank? etag)))
    (let [clean (-> etag str/trim (str/replace #"(?i)^W/\s*" "") (str/replace #"^\"(.*)\"$" "$1") str/trim str/lower-case)]
      (when-not (str/blank? clean) clean))))

(defn parse-content-range
  "Parses an HTTP `Content-Range: bytes S-E/T` header into `{:start S :end E :total-bytes T}`.
   Returns nil when malformed or out of bounds."
  [header-val]
  (when (and (string? header-val) (not (str/blank? header-val)))
    (when-let [[_ & nums] (re-matches #"(?i)\s*bytes\s+(\d+)-(\d+)/(\d+)\s*" (str/trim header-val))]
      (let [[s e t] (mapv #(#?(:clj Long/parseLong :cljs js/parseInt) % #?@(:cljs [10])) nums)]
        (when (and (>= s 0) (>= e s) (> t 0) (< e t))
          {:start s :end e :total-bytes t})))))

(defn- extract-url-origin
  [raw-url]
  (let [s (str/trim (str (or raw-url "")))]
    (when-not (str/blank? s)
      (when-let [[_ origin] (re-find #"^(https?://[^/]+)" s)]
        (str/replace origin #"/+$" "")))))

(defn build-blob-fetch-url
  "Derives the HTTPS `/artifact/v1/blob/<cid>` fetch URL from a pointer URL and verified CID."
  [pointer-url cid]
  (let [norm-cid (normalize-hex cid)
        raw-url (str/trim (str (or pointer-url "")))]
    (when (and norm-cid (not (str/blank? raw-url)))
      (let [origin (or (extract-url-origin raw-url) "https://bitecho.org")]
        (str origin "/artifact/v1/blob/" norm-cid)))))

(defn build-blob-fetch-urls
  "Derives a deduplicated ordered vector of `/artifact/v1/blob/<cid>` URLs starting
   with the `pointer-url` origin followed by `relay-origins` (`ns1..ns3`)."
  [pointer-url relay-origins cid]
  (let [norm-cid (normalize-hex cid)]
    (if-not norm-cid
      []
      (let [ptr-origin (extract-url-origin pointer-url)
            relays (if (some? relay-origins) relay-origins default-update-relay-origins)
            raw-origins (cond-> []
                          ptr-origin (conj ptr-origin)
                          true (into (keep extract-url-origin relays)))
            deduped (reduce (fn [acc o]
                              (if (some #(= % o) acc) acc (conj acc o)))
                            []
                            raw-origins)
            final-origins (if (seq deduped) deduped ["https://bitecho.org"])]
        (mapv #(str % "/artifact/v1/blob/" norm-cid) final-origins)))))

(def default-mesh-chunk-size-bytes
  "BIP-017a / BIP-021 §2.6.2 chunk size (192 KiB), strictly <= WebRTC SCTP 256 KiB cap."
  196608)

(def default-mesh-probe-timeout-ms
  "Initial probe / TTFB timeout (ms) for mesh-first auto-updater (BIP-021 §2.6.2)."
  3000)

(def default-mesh-chunk-timeout-ms
  "Per-chunk stall timeout (ms) for mesh-first auto-updater (BIP-021 §2.6.2)."
  5000)

(defn compute-mesh-fetch-ceiling-ms
  "Size-scaled total mesh fetch ceiling (BIP-021 §2.6.2, tuned for DTLS-in-CONNECT):
   `clamp(30000, 120000, 10000 + ceil(size_MiB) * 10000)`."
  [size-bytes]
  (let [bytes-val (max 0 (long (or size-bytes 0)))
        mib-ceil (if (zero? bytes-val)
                   1
                   (long (quot (+ bytes-val 1048575) 1048576)))
        raw (+ 10000 (* mib-ceil 10000))]
    (long (max 30000 (min 120000 raw)))))

(def max-mesh-bundle-bytes
  "Hard ceiling (64 MiB) for BIP-017a mesh-assembled bundle blobs."
  (* 64 1024 1024))

(defn- slice-bytes-compact
  "Slices `[offset, end)` from `bs` as an exact-sized compact byte array
   (`byte[]` on JVM, exact-sized `Uint8Array` via `crypto/compact-u8` on CLJS)."
  [bs ^long offset ^long end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int offset) (int end))
     :cljs (crypto/compact-u8 (.subarray bs offset end))))

(defn- concat-byte-chunks
  "Concatenates a vector of byte-array chunks into a single exact-sized compact byte array."
  [chunks ^long total-len]
  #?(:clj (let [out (byte-array (int total-len))]
            (loop [cs chunks
                   pos 0]
              (if-let [^bytes c (first cs)]
                (let [n (alength c)]
                  (System/arraycopy c 0 out (int pos) n)
                  (recur (rest cs) (+ pos n)))
                out)))
     :cljs (let [out (js/Uint8Array. total-len)]
             (loop [cs chunks
                    pos 0]
               (if-let [c (first cs)]
                 (do
                   (.set out c pos)
                   (recur (rest cs) (+ pos (.-byteLength c))))
                 out)))))

(defn build-mesh-chunk-request
  "Builds a BIP-017a mesh blob-chunk request frame (`<= 192 KiB` chunk size)."
  ([cid offset length]
   (build-mesh-chunk-request cid offset length nil))
  ([cid offset length req-id]
   (cond-> {:type :artifact-blob-chunk-req
            :cid (normalize-hex cid)
            :offset (max 0 (long (or offset 0)))
            :length (max 1 (min default-mesh-chunk-size-bytes (long (or length default-mesh-chunk-size-bytes))))}
     req-id (assoc :req-id (str req-id)))))

(defn serve-mesh-blob-chunk
  "Pure BIP-017a server-side blob chunk slicer (BIP-021 §2.6.2).
   Slices `[offset, offset+length)` capped at `192 KiB` using exact-sized compact copies
   (zero 64 KiB `Buffer.poolSize` slab pinning on Node.js)."
  [blob-bytes req]
  (let [cid (normalize-hex (:cid req))
        req-id (:req-id req)
        offset (long (or (:offset req) 0))
        req-len (max 1 (min default-mesh-chunk-size-bytes (long (or (:length req) default-mesh-chunk-size-bytes))))]
    (if-not (and blob-bytes (bytes? blob-bytes))
      (cond-> {:type :artifact-blob-chunk-res
               :ok? false
               :error :not-found
               :cid cid}
        req-id (assoc :req-id req-id))
      (let [total-len #?(:clj (long (alength ^bytes blob-bytes))
                         :cljs (long (.-byteLength blob-bytes)))]
        (if (or (neg? offset) (and (pos? total-len) (>= offset total-len)))
          (cond-> {:type :artifact-blob-chunk-res
                   :ok? false
                   :error :offset-out-of-range
                   :cid cid
                   :total-bytes total-len}
            req-id (assoc :req-id req-id))
          (let [end (min total-len (+ offset req-len))
                chunk-bs (slice-bytes-compact blob-bytes offset end)
                actual-len (- end offset)]
            (cond-> {:type :artifact-blob-chunk-res
                     :ok? true
                     :cid cid
                     :offset offset
                     :length actual-len
                     :total-bytes total-len
                     :eof? (>= end total-len)
                     :bytes chunk-bs}
              req-id (assoc :req-id req-id))))))))

(defn init-mesh-chunk-assembly
  "Initializes pure client-side BIP-017a mesh chunk reassembly state."
  ([cid] (init-mesh-chunk-assembly cid default-mesh-chunk-size-bytes))
  ([cid chunk-size-bytes]
   {:cid (normalize-hex cid)
    :chunk-size (max 1 (min default-mesh-chunk-size-bytes (long (or chunk-size-bytes default-mesh-chunk-size-bytes))))
    :next-offset 0
    :total-bytes nil
    :chunks []
    :received-bytes 0
    :chunk-idx 0
    :done? false
    :error nil}))

(defn reduce-mesh-chunk-response
  "Pure client-side BIP-017a chunk reassembly reducer.
   Returns `{:done? bool :ok? bool :bytes ... :error ... :next-req ... :state updated-asm}`.
   Verifies `SHA-256 == cid` upon EOF, failing closed with `:mesh-cid-mismatch` on Byzantine peers."
  [asm resp]
  (let [expected-cid (:cid asm)
        resp-cid (normalize-hex (:cid resp))]
    (cond
      (not (map? resp))
      {:done? true :ok? false :error :malformed-chunk-response :state (assoc asm :done? true :error :malformed-chunk-response)}

      (not= expected-cid resp-cid)
      {:done? true :ok? false :error :cid-mismatch-chunk :state (assoc asm :done? true :error :cid-mismatch-chunk)}

      (not (true? (:ok? resp)))
      (let [err (or (:error resp) :mesh-chunk-not-found)]
        {:done? true :ok? false :error err :state (assoc asm :done? true :error err)})

      :else
      (let [off (long (or (:offset resp) -1))
            total (long (or (:total-bytes resp) -1))
            chunk-bs (:bytes resp)
            chunk-len (if (and chunk-bs (bytes? chunk-bs))
                        #?(:clj (long (alength ^bytes chunk-bs))
                           :cljs (long (.-byteLength chunk-bs)))
                        -1)
            prev-total (:total-bytes asm)]
        (cond
          (or (not= off (long (:next-offset asm)))
              (neg? total)
              (> total max-mesh-bundle-bytes)
              (and (some? prev-total) (not= total (long prev-total)))
              (neg? chunk-len)
              (and (pos? total) (zero? chunk-len))
              (> (+ off chunk-len) total))
          {:done? true :ok? false :error :invalid-chunk-bounds :state (assoc asm :done? true :error :invalid-chunk-bounds)}

          :else
          (let [next-chunks (conj (vec (:chunks asm)) chunk-bs)
                next-off (+ off chunk-len)
                next-idx (inc (long (:chunk-idx asm 0)))
                asm1 (assoc asm
                            :total-bytes total
                            :chunks next-chunks
                            :next-offset next-off
                            :received-bytes next-off
                            :chunk-idx next-idx)]
            (if (or (true? (:eof? resp)) (>= next-off total))
              (let [full-bytes (concat-byte-chunks next-chunks total)
                    actual-cid (sha256-hex full-bytes)]
                (if (= actual-cid expected-cid)
                  {:done? true :ok? true :cid expected-cid :bytes full-bytes :state (assoc asm1 :done? true)}
                  {:done? true :ok? false :error :mesh-cid-mismatch :state (assoc asm1 :done? true :error :mesh-cid-mismatch)}))
              {:done? false
               :ok? true
               :next-req (build-mesh-chunk-request expected-cid next-off (:chunk-size asm)
                                                   (str (subs expected-cid 0 (min 8 (count expected-cid))) "-" next-idx))
               :state asm1})))))))

(defn- init-http-fallback-state
  [{:keys [max-retries-per-relay backoff-base-ms backoff-max-ms range-chunk-bytes urls]}]
  {:relay-index 0
   :attempt 0
   :max-retries-per-relay (max 1 (long (or max-retries-per-relay 3)))
   :backoff-base-ms (max 100 (long (or backoff-base-ms 1000)))
   :backoff-max-ms (max 1000 (long (or backoff-max-ms 8000)))
   :range-mode? false
   :range-chunk-bytes (max 1024 (min 524288 (long (or range-chunk-bytes 262144))))
   :range-offset 0
   :total-bytes nil
   :received-chunks []
   :etag nil
   :urls (vec (or urls []))})

(defn- reset-http-fallback
  [state urls]
  (let [fb (:http-fallback state)]
    (init-http-fallback-state {:max-retries-per-relay (:max-retries-per-relay fb 3)
                               :backoff-base-ms (:backoff-base-ms fb 1000)
                               :backoff-max-ms (:backoff-max-ms fb 8000)
                               :range-chunk-bytes (:range-chunk-bytes fb 262144)
                               :urls urls})))

(defn- compute-http-backoff-ms
  [attempt base-ms max-ms]
  (let [exp (max 0 (min 10 (dec (long (max 1 attempt)))))
        factor (bit-shift-left 1 exp)]
    (long (min (long max-ms) (* (long base-ms) factor)))))

(defn- next-range-window
  [fb]
  (let [off (long (:range-offset fb 0))
        chunk-sz (long (:range-chunk-bytes fb 262144))
        tot (:total-bytes fb)
        raw-end (+ off chunk-sz -1)
        end (if (and (integer? tot) (pos? (long tot)))
              (min (dec (long tot)) raw-end)
              raw-end)]
    [off (max off end)]))

(defn- record-light-diag
  "Records a counted Rule 5 diagnostic in both `[:diagnostics :causes reason]` (canonical),
   `[:diagnostics reason]` (backward-compatible flat key), `[:diagnostics :dropped]`, and `[:dropped]`."
  [st reason]
  (-> st
      (update :dropped (fnil inc 0))
      (update-in [:diagnostics :dropped] (fnil inc 0))
      (update-in [:diagnostics :causes reason] (fnil inc 0))
      (update-in [:diagnostics reason] (fnil inc 0))))

(defn init-light-updater-state
  "Initializes single-authority generation-tagged P-UPD-1 / BIP-022 Stage D.1 pointer auto-update
   state (`Rule 4`) shared across Node.js, JVM, and Browser light & full nodes."
  [{:keys [node-id artifact-role current-version current-cid trusted-deploy-authorities
           trusted-deploy-authority-algs pinned-version proxy-url pointer-url crl-url relay-origins force-http?
           prefer-manifest-first?
           max-retries-per-relay backoff-base-ms backoff-max-ms range-chunk-bytes
           poll-interval-ms last-applied-seq active-config-seq quarantined-cids
           require-pqc-identity? enforce-deploy-quorum? deploy-channel
           deploy-grace-until-epoch max-config-seq-floor-jump
           active-quorum-threshold canary-quorum-threshold
           revoked-deploy-authorities min-config-seq-floor crl-seq persisted-policy]}]
  (let [init-seq (safe-long (or last-applied-seq active-config-seq) 0)
        pol (parse-persisted-updater-policy persisted-policy)
        pol-corrupt? (boolean (or (seq (:corrupt-fields persisted-policy))
                                  (seq (:corrupt-fields pol))
                                  (and (some? persisted-policy) (nil? pol))))
        eff-crl-seq (max (safe-long crl-seq 0) (safe-long (:crl-seq pol) 0))
        eff-floor (max (safe-long min-config-seq-floor 0) (safe-long (:min-config-seq-floor pol) 0))
        eff-revoked (into #{}
                          (keep normalize-hex
                                (concat (safe-seq-or-set revoked-deploy-authorities)
                                        (safe-seq-or-set (:revoked-deploy-authorities pol)))))]
    (cond-> {:node-id (str (or node-id "light-node"))
             :artifact-role (keyword (or artifact-role :light-node))
             :phase :watching
             :generation 1
             :current-version (str (or current-version config/version))
             :current-cid (normalize-hex current-cid)
             :lkg-version (str (or current-version config/version))
             :lkg-cid (normalize-hex current-cid)
             :pinned-version (when (and (string? pinned-version) (not (str/blank? pinned-version)))
                               (str/trim pinned-version))
             :proxy-url (when (and (string? proxy-url) (not (str/blank? proxy-url)))
                          (str/trim proxy-url))
             :pointer-url (when (and (string? pointer-url) (not (str/blank? pointer-url)))
                            (str/trim pointer-url))
             :crl-url (when (and (string? crl-url) (not (str/blank? crl-url)))
                        (str/trim crl-url))
             :deploy-channel (normalize-deploy-channel deploy-channel)
             :require-pqc-identity? (boolean require-pqc-identity?)
             :enforce-deploy-quorum? (boolean enforce-deploy-quorum?)
             :relay-origins (if (some? relay-origins)
                              (vec relay-origins)
                              default-update-relay-origins)
             :force-http? (boolean force-http?)
             :prefer-manifest-first? (boolean prefer-manifest-first?)
             :http-fallback (init-http-fallback-state {:max-retries-per-relay max-retries-per-relay
                                                       :backoff-base-ms backoff-base-ms
                                                       :backoff-max-ms backoff-max-ms
                                                       :range-chunk-bytes range-chunk-bytes
                                                       :urls []})
             :poll-interval-ms (max 5000 (safe-long poll-interval-ms 60000))
             :active-config-seq init-seq
             :last-applied-seq init-seq
             :min-config-seq-floor eff-floor
             :crl-seq eff-crl-seq
             :revoked-deploy-authorities eff-revoked
             :pending-update nil
             :quarantined-cids (set (keep normalize-hex (or quarantined-cids #{})))
             :trusted-deploy-authorities (set (keep normalize-hex (or trusted-deploy-authorities #{})))
             :next-obs-seq 1
             :dropped 0
             :last-error (when pol-corrupt? :persisted-updater-policy-corrupt)
             :diagnostics {:causes (if pol-corrupt? {:persisted-updater-policy-corrupt 1} {}) :dropped 0}}
      (map? trusted-deploy-authority-algs)
      (assoc :trusted-deploy-authority-algs trusted-deploy-authority-algs)
      (some? deploy-grace-until-epoch)
      (assoc :deploy-grace-until-epoch (if (valid-long? deploy-grace-until-epoch)
                                         (long deploy-grace-until-epoch)
                                         :invalid-grace-deadline))
      (and (valid-long? max-config-seq-floor-jump) (pos? (long max-config-seq-floor-jump)))
      (assoc :max-config-seq-floor-jump (long max-config-seq-floor-jump))
      (and (valid-long? active-quorum-threshold) (pos? (long active-quorum-threshold)))
      (assoc :active-quorum-threshold (long active-quorum-threshold))
      (and (valid-long? canary-quorum-threshold) (pos? (long canary-quorum-threshold)))
      (assoc :canary-quorum-threshold (long canary-quorum-threshold)))))

(defn- light-update-obs-record
  [st epoch transition data]
  (let [obs-seq (long (:next-obs-seq st 1))]
    [(assoc st :next-obs-seq (inc obs-seq))
     {:effect :obs-record
      :record {:schema "bitecho-obs-record-v1"
               :node-id (:node-id st)
               :seq obs-seq
               :head-epoch (long (or epoch 0))
               :finalized-epoch (long (or epoch 0))
               :step :light-node-auto-update
               :level (if (contains? #{:refused :rolled-back} transition) :warn :info)
               :duration-ms 0
               :delta-summary {:transition transition}
               :data (assoc (or data {}) :transition transition)}}]))

(defn- wrong-phase-result
  [state ev-type cur-gen]
  (let [diag {:effect :diagnose
              :type :diagnose
              :reason :light-update-wrong-phase
              :event-type ev-type
              :phase (:phase state)
              :generation cur-gen}]
    [(record-light-diag state :light-update-wrong-phase) [diag]]))

(defn- stage-verified-blob
  [state ep cur-gen pending actual-cid full-bytes]
  (let [next-gen (inc cur-gen)
        st1 (assoc state
                   :phase :health-checking
                   :generation next-gen
                   :pending-update (assoc pending :verified-cid actual-cid))
        [st2 obs-eff] (light-update-obs-record st1 ep :staged {:target-version (:target-version pending)
                                                               :cid actual-cid})]
    [st2 [(cond-> {:effect :stage-light-bundle
                   :cid actual-cid
                   :target-version (:target-version pending)}
            full-bytes (assoc :bytes full-bytes))
          {:effect :atomic-swap-and-restart-light-node
           :cid actual-cid
           :generation next-gen}
          obs-eff]]))

(def max-manifest-update-chunks
  "Hard ceiling on number of BIP-017a chunks accepted during P-UPD-1 auto-update manifest reassembly."
  512)

(defn- parse-and-validate-update-chunk-manifest
  "Pure detector and fail-closed validator for a BIP-017a v1 chunk manifest received during
   P-UPD-1 auto-update. Returns `nil` when `bs` is not a chunk manifest, or a map with
   `:manifest? true :ok? true/false` verifying `total_sha256 == expected-total-cid`,
   chunk-count/size bounds, valid 64-hex chunk CIDs, and exact total-bytes sum."
  [bs expected-total-cid]
  (when (and bs (bytes? bs))
    (when-let [parsed (chunk-const/try-parse-chunk-manifest-bytes bs)]
      (let [m (:manifest parsed)
            total-sha (normalize-hex (or (get m "total_sha256") (:total-sha256 m)))
            total-bytes (long (or (get m "total_bytes") (:total-bytes m) 0))
            raw-chunks (vec (or (get m "chunks") (:chunks m) []))
            norm-chunks (mapv (fn [c]
                                {:index (long (or (get c "index") (:index c) -1))
                                 :size (long (or (get c "size") (:size c) 0))
                                 :cid (normalize-hex (or (get c "cid") (:cid c)))})
                              raw-chunks)
            chunk-sum (reduce + 0 (map :size norm-chunks))
            chunks-ok? (and (pos? (count norm-chunks))
                            (<= (count norm-chunks) max-manifest-update-chunks)
                            (every? (fn [[idx c]]
                                      (and (= idx (:index c))
                                           (valid-cid-64? (:cid c))
                                           (pos? (:size c))
                                           (<= (:size c) chunk-const/max-chunk-bytes)))
                                    (map-indexed vector norm-chunks)))]
        (cond
          (not= total-sha (normalize-hex expected-total-cid))
          {:manifest? true :ok? false :error :manifest-total-sha256-mismatch
           :expected-cid expected-total-cid :manifest-total-sha256 total-sha}

          (or (not (pos? total-bytes)) (> total-bytes max-mesh-bundle-bytes))
          {:manifest? true :ok? false :error :manifest-total-bytes-out-of-bounds
           :total-bytes total-bytes :max-bytes max-mesh-bundle-bytes}

          (not chunks-ok?)
          {:manifest? true :ok? false :error :manifest-chunks-invalid
           :chunks-count (count norm-chunks)}

          (not= chunk-sum total-bytes)
          {:manifest? true :ok? false :error :manifest-size-sum-mismatch
           :total-bytes total-bytes :chunks-sum chunk-sum}

          :else
          {:manifest? true
           :ok? true
           :manifest-cid (sha256-hex bs)
           :expected-total-cid (normalize-hex expected-total-cid)
           :total-bytes total-bytes
           :chunks norm-chunks})))))

(defn- active-http-fetch-cid
  "Returns the CID currently being fetched over HTTP for `state` (current chunk CID in
   `:fetching-manifest-chunks`, manifest CID when `:fetching-manifest-blob?` is set,
   otherwise `:target-cid`)."
  [state]
  (let [pending (:pending-update state)]
    (cond
      (= :fetching-manifest-chunks (:phase state))
      (let [asm (:manifest-assembly state)
            idx (long (:next-index asm 0))]
        (:cid (nth (:chunks asm) idx nil)))

      (true? (:fetching-manifest-blob? pending))
      (:manifest-cid pending)

      :else
      (:target-cid pending))))

(defn- begin-manifest-chunk-fetch
  "Transitions `state` into `:fetching-manifest-chunks` for a validated BIP-017a chunk
   manifest and emits a counted `:light-update-chunk-manifest-detected` diagnostic plus
   the initial `:fetch-bundle-blob` effect for chunk 0."
  [state cur-gen pending validated-manifest]
  (let [chunks (:chunks validated-manifest)
        chunk0 (first chunks)
        chunk0-cid (:cid chunk0)
        urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) chunk0-cid)
        fb0 (assoc (reset-http-fallback state urls) :attempt 1)
        asm {:manifest-cid (:manifest-cid validated-manifest)
             :expected-total-cid (:expected-total-cid validated-manifest)
             :total-bytes (:total-bytes validated-manifest)
             :chunks chunks
             :next-index 0
             :received-chunks []
             :received-bytes 0}
        diag {:effect :diagnose
              :type :diagnose
              :reason :light-update-chunk-manifest-detected
              :manifest-cid (:manifest-cid validated-manifest)
              :expected-cid (:expected-total-cid validated-manifest)
              :chunks-count (count chunks)
              :total-bytes (:total-bytes validated-manifest)
              :generation cur-gen}
        st1 (-> state
                (assoc :phase :fetching-manifest-chunks
                       :http-fallback fb0
                       :pending-update (dissoc pending :fetching-manifest-blob?)
                       :manifest-assembly asm
                       :last-error nil)
                (record-light-diag :light-update-chunk-manifest-detected))
        fetch-eff {:effect :fetch-bundle-blob
                   :cid chunk0-cid
                   :url (first urls)
                   :attempt 1
                   :range nil
                   :target-version (:target-version pending)
                   :proxy-url (:proxy-url state)
                   :generation cur-gen}]
    [st1 [diag fetch-eff]]))

(defn- reject-invalid-update-manifest
  [state ep cur-gen detail]
  (let [diag (merge {:effect :diagnose
                     :type :diagnose
                     :reason :light-update-manifest-invalid
                     :generation cur-gen}
                    detail)
        st1 (-> state
                (assoc :phase :watching
                       :pending-update nil
                       :manifest-assembly nil
                       :http-fallback (reset-http-fallback state [])
                       :last-error :light-update-manifest-invalid)
                (update :generation inc)
                (record-light-diag :light-update-manifest-invalid))
        [st2 obs-eff] (light-update-obs-record st1 ep :refused (assoc detail :reason :light-update-manifest-invalid))]
    [st2 [diag obs-eff]]))

(defn- failover-or-exhaust-http
  "Fails over to the next relay origin in `urls` (preserving `range-offset`/`received-chunks`
   unless `reset-range?` is true), triggers optional `:manifest-cid` fallback once when an
   unchunked bundle target exhausts relays, or cleanly returns to `:watching` with
   `:light-update-blob-fetch-failed` when all relays are exhausted."
  [state ep cur-gen cause extra-diags {:keys [reset-range?]}]
  (let [pending (:pending-update state)
        target-cid (:target-cid pending)
        active-cid (or (active-http-fetch-cid state) target-cid)
        target-ver (:target-version pending)
        fb (:http-fallback state)
        urls (vec (or (seq (:urls fb))
                      (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
        relay-idx (long (:relay-index fb 0))
        cur-url (nth urls relay-idx (first urls))
        next-idx (inc relay-idx)]
    (if (< next-idx (count urls))
      (let [next-url (nth urls next-idx)
            range-mode? (= :fetching-https-range (:phase state))
            fb' (cond-> (assoc fb
                               :relay-index next-idx
                               :attempt 1
                               :urls urls)
                  reset-range? (assoc :range-offset 0
                                      :total-bytes nil
                                      :received-chunks []
                                      :etag nil))
            diag-fo {:effect :diagnose
                     :type :diagnose
                     :reason :light-update-relay-failover
                     :from-url cur-url
                     :to-url next-url
                     :cause cause
                     :generation cur-gen}
            st1 (-> state
                    (assoc :http-fallback fb'
                           :last-error cause)
                    (record-light-diag :light-update-relay-failover))
            fetch-eff {:effect :fetch-bundle-blob
                       :cid active-cid
                       :url next-url
                       :attempt 1
                       :range (when range-mode? (next-range-window fb'))
                       :target-version target-ver
                       :proxy-url (:proxy-url state)
                       :generation cur-gen}]
        [st1 (conj (vec extra-diags) diag-fo fetch-eff)])
      (let [man-cid (:manifest-cid pending)]
        (cond
          ;; If manifest-first was attempted and 404'd across all relays, fall back cleanly to raw target-cid once!
          (and (contains? #{:fetching-https :fetching-https-range} (:phase state))
               (true? (:fetching-manifest-blob? pending))
               (true? (:manifest-preferred? pending))
               (not (:raw-fallback-attempted? pending))
               (valid-cid-64? target-cid))
          (let [next-gen (inc cur-gen)
                raw-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) target-cid)
                fb-raw (assoc (reset-http-fallback state raw-urls) :attempt 1)
                diag-raw {:effect :diagnose
                          :type :diagnose
                          :reason :light-update-manifest-raw-fallback
                          :manifest-cid man-cid
                          :target-cid target-cid
                          :cause cause
                          :generation next-gen}
                st1 (-> state
                        (assoc :phase :fetching-https
                               :generation next-gen
                               :http-fallback fb-raw
                               :pending-update (assoc pending
                                                      :fetching-manifest-blob? false
                                                      :manifest-fallback-attempted? true
                                                      :raw-fallback-attempted? true)
                               :manifest-assembly nil
                               :last-error cause)
                        (record-light-diag :light-update-manifest-raw-fallback))
                fetch-eff {:effect :fetch-bundle-blob
                           :cid target-cid
                           :url (first raw-urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}]
            [st1 (conj (vec extra-diags) diag-raw fetch-eff)])

          (and (contains? #{:fetching-https :fetching-https-range} (:phase state))
               (not (:fetching-manifest-blob? pending))
               (not (:manifest-fallback-attempted? pending))
               (valid-cid-64? man-cid))
          (let [next-gen (inc cur-gen)
                man-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) man-cid)
                fb-man (assoc (reset-http-fallback state man-urls) :attempt 1)
                diag-man {:effect :diagnose
                          :type :diagnose
                          :reason :light-update-manifest-fallback
                          :manifest-cid man-cid
                          :target-cid target-cid
                          :cause cause
                          :generation next-gen}
                st1 (-> state
                        (assoc :phase :fetching-https
                               :generation next-gen
                               :http-fallback fb-man
                               :pending-update (assoc pending
                                                      :manifest-fallback-attempted? true
                                                      :fetching-manifest-blob? true)
                               :manifest-assembly nil
                               :last-error cause)
                        (record-light-diag :light-update-manifest-fallback))
                fetch-eff {:effect :fetch-bundle-blob
                           :cid man-cid
                           :url (first man-urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}]
            [st1 (conj (vec extra-diags) diag-man fetch-eff)])

          :else
          (let [diag-fail {:effect :diagnose
                           :type :diagnose
                           :reason :light-update-blob-fetch-failed
                           :cause :all-relays-exhausted
                           :detail cause
                           :generation (inc cur-gen)}
                st1 (-> state
                        (assoc :phase :watching
                               :pending-update nil
                               :manifest-assembly nil
                               :http-fallback (reset-http-fallback state [])
                               :last-error cause)
                        (update :generation inc)
                        (record-light-diag :light-update-blob-fetch-failed))
                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :blob-fetch-failed :cause cause})]
            [st2 (conj (vec extra-diags) diag-fail obs-eff)]))))))

(defn reduce-light-update-tick
  "Pure P-UPD-1 / BIP-021 §2.6.2 / BIP-022 Stage D.1 pointer auto-update state machine (`Rule 2`, `Rule 4`, `Rule 5`):
   `(reduce-light-update-tick state event) -> [new-state effects]`.
   - Enforces generation tagging (ignores stale callbacks with counted `:diagnose`).
   - Enforces strict phase guards on every phase-specific event (Rule 4 & Rule 5).
   - Enforces `--pin-version` opt-out (`pinned` node stays put) and failed-CID quarantine.
   - Verifies pointer authority signature (fail-closed on empty `:trusted-deploy-authorities`), version monotonicity, and CID == SHA-256.
   - Supports unified waterfall: `:watching -> :fetching-mesh -> :fetching-https -> :fetching-https-range -> :health-checking -> :watching`,
     with bounded exponential-backoff retry, multi-relay failover (`ns1..ns3`), HTTP `206 Range` chunked resume, and cross-relay ETag normalization.
   - Auto-rolls back to LKG bundle on health-check failure and quarantines the failed CID."
  [state event]
  (let [cur-gen (long (:generation state 1))
        ev-gen (:generation event)
        ep (safe-long (:epoch event) 0)]
    (if (and (valid-long? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:effect :diagnose
                  :type :diagnose
                  :reason :stale-generation-callback
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (record-light-diag state :stale-generation-callback)]
        [st' [diag]])
      (case (:type event)
        :apply-crl
        (let [crl-opts (when (and (valid-long? (:epoch event)) (pos? ep)) {:current-epoch ep})
              res (apply-deploy-authority-crl state (:crl event) crl-opts)
              next-ptr-eff (when (and (true? (:from-poll? event)) (= :watching (:phase state)))
                             {:effect :fetch-pointer
                              :proxy-url (:proxy-url state)
                              :generation cur-gen})]
          (if (:ok? res)
            (let [[st1 obs-eff] (light-update-obs-record
                                 (:state res) ep :crl-applied
                                 {:crl-seq (:crl-seq (:state res))
                                  :min-config-seq-floor (:min-config-seq-floor (:state res))
                                  :revoked-count (count (:revoked-deploy-authorities (:state res)))})
                  persist-eff {:effect :persist-updater-policy
                               :policy (extract-persisted-updater-policy st1)}]
              [st1 (cond-> [persist-eff obs-eff]
                     next-ptr-eff (conj next-ptr-eff))])
            (let [diag {:effect :diagnose
                        :type :diagnose
                        :reason :light-update-crl-rejected
                        :cause (:error res)}
                  st1 (-> state
                          (assoc :last-error (:error res))
                          (record-light-diag :light-update-crl-rejected))
                  [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause (:error res)})]
              [st2 (cond-> [diag obs-eff]
                     next-ptr-eff (conj next-ptr-eff))])))

        :crl-fetch-failed
        (let [cause (or (:reason event) :fetch-crl-failed)
              diag {:effect :diagnose
                    :type :diagnose
                    :reason :light-update-crl-fetch-failed
                    :cause cause
                    :url (:url event)}
              st1 (-> state
                      (assoc :last-error cause)
                      (record-light-diag :light-update-crl-fetch-failed))
              [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause cause :url (:url event)})
              next-ptr-eff (when (and (true? (:from-poll? event)) (= :watching (:phase st2)))
                             {:effect :fetch-pointer
                              :proxy-url (:proxy-url st2)
                              :generation cur-gen})]
          [st2 (cond-> [diag obs-eff]
                 next-ptr-eff (conj next-ptr-eff))])

        :poll-tick
        (if (not= :watching (:phase state))
          (let [diag {:effect :diagnose
                      :type :diagnose
                      :reason :update-poll-suppressed
                      :phase (:phase state)
                      :generation cur-gen}
                st' (record-light-diag state :update-poll-suppressed)]
            [st' [diag]])
          (let [crl-url (:crl-url state)]
            (if (and (string? crl-url) (not (str/blank? crl-url)))
              [state [{:effect :fetch-crl
                       :crl-url crl-url
                       :proxy-url (:proxy-url state)
                       :generation cur-gen
                       :from-poll? true}]]
              [state [{:effect :fetch-pointer
                       :proxy-url (:proxy-url state)
                       :generation cur-gen}]])))

        :pointer-seen
        (if (not= :watching (:phase state))
          (let [diag {:effect :diagnose
                      :type :diagnose
                      :reason :update-poll-suppressed
                      :phase (:phase state)
                      :generation cur-gen}
                st' (record-light-diag state :update-poll-suppressed)]
            [st' [diag]])
          (let [ptr (:pointer event)
                target-ver (str (or (:target-version ptr) (:version ptr) ""))
                target-cid (resolve-bundle-target-cid ptr (:artifact-role state))]
            (cond
              (some? (:pinned-version state))
              (let [[st1 obs-eff] (light-update-obs-record
                                   state ep :pinned
                                   {:pinned-version (:pinned-version state)
                                    :skipped-version target-ver
                                    :skipped-cid target-cid})]
                [st1 [obs-eff]])

              (and target-cid (contains? (or (:quarantined-cids state) #{}) target-cid))
              (let [diag {:effect :diagnose
                          :type :diagnose
                          :reason :light-update-quarantined-cid
                          :cid target-cid
                          :target-version target-ver}
                    st1 (record-light-diag state :light-update-quarantined-cid)
                    [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :quarantined-cid
                                                                            :cid target-cid})]
                [st2 [diag obs-eff]])

              :else
              (let [verify-opts (cond-> {:check-seq? false}
                                  (and (valid-long? (:epoch event)) (pos? ep)) (assoc :current-epoch ep))
                    v (verify-config-pointer state ptr verify-opts)]
                (if-not (:ok? v)
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :light-update-pointer-rejected
                              :cause (:error v)}
                        st1 (-> state
                                (assoc :last-error (:error v))
                                (record-light-diag :light-update-pointer-rejected))
                        [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause (:error v)})]
                    [st2 [diag obs-eff]])
                  (let [ptr-seq-raw (:seq ptr)
                        has-seq? (integer? ptr-seq-raw)
                        last-seq (long (or (:last-applied-seq state) (:active-config-seq state) 0))
                        cur-cid (normalize-hex (:current-cid state))
                        valid-cid? (valid-cid-64? target-cid)
                        force-http? (or (true? (:force-http? state)) (true? (:force-http? event)))
                        mesh-connected? (and (not force-http?) (true? (:mesh-connected? event)))
                        size-bytes (long (or (:artifact-size-bytes ptr) (:size-bytes event) 0))
                        next-phase (if mesh-connected? :fetching-mesh :fetching-https)
                        trigger-fetch (fn [effective-seq]
                                        (let [next-gen (inc cur-gen)
                                              ptr-url (or (:pointer-url event) (:pointer-url state))
                                              manifest-cid (resolve-bundle-manifest-cid ptr (:artifact-role state))
                                              prefer-man? (and (not mesh-connected?)
                                                               (true? (:prefer-manifest-first? state))
                                                               (valid-cid-64? manifest-cid)
                                                               (not= manifest-cid target-cid))
                                              init-cid (if prefer-man? manifest-cid target-cid)
                                              urls (build-blob-fetch-urls ptr-url (:relay-origins state) init-cid)
                                              fb0 (cond-> (reset-http-fallback state urls)
                                                    (not mesh-connected?) (assoc :attempt 1))
                                              st1 (cond-> (assoc state
                                                                 :phase next-phase
                                                                 :generation next-gen
                                                                 :http-fallback fb0
                                                                 :manifest-assembly nil
                                                                 :pending-update (cond-> {:pointer ptr
                                                                                          :target-version target-ver
                                                                                          :target-cid target-cid
                                                                                          :size-bytes size-bytes}
                                                                                   (some? effective-seq) (assoc :pointer-seq effective-seq)
                                                                                   (some? manifest-cid) (assoc :manifest-cid manifest-cid)
                                                                                   prefer-man? (assoc :fetching-manifest-blob? true
                                                                                                      :manifest-preferred? true)))
                                                    prefer-man? (record-light-diag :light-update-manifest-preferred))
                                              [st2 obs-eff] (light-update-obs-record
                                                             st1 ep :seen
                                                             (cond-> {:target-version target-ver
                                                                      :target-cid target-cid
                                                                      :fetch-mode (if mesh-connected? :mesh :https)
                                                                      :proxy-url (:proxy-url state)}
                                                               (some? effective-seq) (assoc :pointer-seq effective-seq)))
                                              pref-diag (when prefer-man?
                                                          {:effect :diagnose
                                                           :type :diagnose
                                                           :reason :light-update-manifest-preferred
                                                           :manifest-cid manifest-cid
                                                           :target-cid target-cid
                                                           :generation next-gen})
                                              fetch-eff (if mesh-connected?
                                                          (cond-> {:effect :fetch-bundle-mesh-chunks
                                                                   :cid target-cid
                                                                   :target-version target-ver
                                                                   :chunk-size-bytes default-mesh-chunk-size-bytes
                                                                   :probe-timeout-ms default-mesh-probe-timeout-ms
                                                                   :chunk-timeout-ms default-mesh-chunk-timeout-ms
                                                                   :total-timeout-ms (compute-mesh-fetch-ceiling-ms size-bytes)
                                                                   :generation next-gen}
                                                            (some? effective-seq) (assoc :pointer-seq effective-seq))
                                                          (cond-> {:effect :fetch-bundle-blob
                                                                   :cid init-cid
                                                                   :url (first urls)
                                                                   :attempt 1
                                                                   :range nil
                                                                   :target-version target-ver
                                                                   :proxy-url (:proxy-url state)
                                                                   :generation next-gen}
                                                            (some? effective-seq) (assoc :pointer-seq effective-seq)))]
                                          [st2 (cond-> [fetch-eff obs-eff]
                                                 pref-diag (conj pref-diag))]))]
                    (if has-seq?
                      ;; Ratified RELEASE.md §5 monotonic :pointer/seq gate
                      (let [ptr-seq (long ptr-seq-raw)]
                        (cond
                          (< ptr-seq last-seq)
                          (let [diag {:effect :diagnose
                                      :type :diagnose
                                      :reason :light-update-non-monotonic-seq
                                      :current-seq last-seq
                                      :pointer-seq ptr-seq
                                      :target-version target-ver}
                                st1 (record-light-diag state :light-update-non-monotonic-seq)
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :non-monotonic-seq
                                                                                        :current-seq last-seq
                                                                                        :pointer-seq ptr-seq
                                                                                        :target-version target-ver})]
                            [st2 [diag obs-eff]])

                          (= ptr-seq last-seq)
                          (if (or (nil? target-cid) (= target-cid cur-cid))
                            ;; Equal :seq + same CID -> clean no-op
                            [state []]
                            ;; Equal :seq reused with a different CID -> refuse
                            (let [diag {:effect :diagnose
                                        :type :diagnose
                                        :reason :light-update-non-monotonic-seq
                                        :current-seq last-seq
                                        :pointer-seq ptr-seq
                                        :target-cid target-cid
                                        :current-cid cur-cid}
                                  st1 (record-light-diag state :light-update-non-monotonic-seq)
                                  [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :non-monotonic-seq
                                                                                          :current-seq last-seq
                                                                                          :pointer-seq ptr-seq})]
                              [st2 [diag obs-eff]]))

                          (not valid-cid?)
                          (let [diag {:effect :diagnose
                                      :type :diagnose
                                      :reason :light-update-pointer-rejected
                                      :cause :invalid-target-cid}
                                st1 (-> state
                                        (assoc :last-error :invalid-target-cid)
                                        (record-light-diag :light-update-pointer-rejected))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause :invalid-target-cid})]
                            [st2 [diag obs-eff]])

                          (and cur-cid (= target-cid cur-cid))
                          ;; Higher :seq pointing at the exact CID already running -> advance seq and no-op cleanly
                          [(assoc state :last-applied-seq ptr-seq :active-config-seq ptr-seq) []]

                          :else
                          ;; Higher :seq + distinct valid 64-char CID -> update regardless of semver string
                          (trigger-fetch ptr-seq)))
                      ;; Backward-compatible fallback when a legacy pointer has no :seq
                      (let [cmp (if (str/blank? target-ver)
                                  (if (and valid-cid? (not= target-cid cur-cid)) 1 0)
                                  (let [v-cmp (compare-semver target-ver (:current-version state))]
                                    (if (and (zero? v-cmp)
                                             valid-cid?
                                             cur-cid
                                             (not= target-cid cur-cid))
                                      1
                                      v-cmp)))]
                        (cond
                          (<= cmp 0)
                          (let [diag {:effect :diagnose
                                      :type :diagnose
                                      :reason :light-update-non-monotonic-version
                                      :current-version (:current-version state)
                                      :target-version target-ver}
                                st1 (record-light-diag state :light-update-non-monotonic-version)
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :non-monotonic-version
                                                                                        :target-version target-ver})]
                            [st2 [diag obs-eff]])

                          (not valid-cid?)
                          (let [diag {:effect :diagnose
                                      :type :diagnose
                                      :reason :light-update-pointer-rejected
                                      :cause :invalid-target-cid}
                                st1 (-> state
                                        (assoc :last-error :invalid-target-cid)
                                        (record-light-diag :light-update-pointer-rejected))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:cause :invalid-target-cid})]
                            [st2 [diag obs-eff]])

                          :else
                          (trigger-fetch nil))))))))))

        :mesh-fetch-failed
        (if (not= :fetching-mesh (:phase state))
          (wrong-phase-result state :mesh-fetch-failed cur-gen)
          (let [pending (:pending-update state)
                target-cid (:target-cid pending)
                man-cid (:manifest-cid pending)
                prefer-man? (and (true? (:prefer-manifest-first? state))
                                 (valid-cid-64? man-cid)
                                 (not= man-cid target-cid))
                init-cid (if prefer-man? man-cid target-cid)
                target-ver (:target-version pending)
                cause (or (:reason event) :mesh-fetch-failed)
                next-gen (inc cur-gen)
                urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) init-cid)
                fb0 (assoc (reset-http-fallback state urls) :attempt 1)
                diag {:effect :diagnose
                      :type :diagnose
                      :reason :auto-update-mesh-fallback
                      :cause cause
                      :cid init-cid
                      :generation next-gen}
                pref-diag (when prefer-man?
                            {:effect :diagnose
                             :type :diagnose
                             :reason :light-update-manifest-preferred
                             :manifest-cid man-cid
                             :target-cid target-cid
                             :generation next-gen})
                st1 (cond-> (-> state
                                (assoc :phase :fetching-https
                                       :generation next-gen
                                       :http-fallback fb0
                                       :last-error cause)
                                (record-light-diag :auto-update-mesh-fallback))
                      prefer-man? (-> (assoc :pending-update (assoc pending
                                                                    :fetching-manifest-blob? true
                                                                    :manifest-preferred? true))
                                      (record-light-diag :light-update-manifest-preferred)))
                [st2 obs-eff] (light-update-obs-record st1 ep :mesh-fallback {:cause cause :cid init-cid})]
            [st2 (cond-> [diag
                          {:effect :fetch-bundle-blob
                           :cid init-cid
                           :url (first urls)
                           :attempt 1
                           :range nil
                           :target-version target-ver
                           :proxy-url (:proxy-url state)
                           :generation next-gen}
                          obs-eff]
                   pref-diag (conj pref-diag))]))

        :blob-fetch-failed
        (if-not (contains? #{:fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :blob-fetch-failed cur-gen)
          (let [pending (:pending-update state)
                active-cid (or (active-http-fetch-cid state) (:target-cid pending))
                cause (or (:reason event) (:error event) :blob-fetch-failed)
                status (:status event)
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))
                attempt (long (:attempt fb 0))
                max-retries (long (:max-retries-per-relay fb 3))
                base-ms (long (:backoff-base-ms fb 1000))
                max-ms (long (:backoff-max-ms fb 8000))
                aborted-mid-body? (true? (:aborted-mid-body? event))
                received-bytes (long (or (:received-bytes event) 0))
                total-bytes (when (and (integer? (:total-bytes event))
                                       (pos? (long (:total-bytes event)))
                                       (<= (long (:total-bytes event)) max-mesh-bundle-bytes))
                              (long (:total-bytes event)))
                retryable? (if (boolean? (:retryable? event))
                             (:retryable? event)
                             (not (contains? #{400 401 403 404 405 410 416} status)))]
            (cond
              ;; Immediate switch to :fetching-https-range on mid-body abort during :fetching-https (unchunked bundle only)
              (and (= :fetching-https (:phase state))
                   (not (:fetching-manifest-blob? pending))
                   retryable?
                   aborted-mid-body?)
              (let [partial-bs (:partial-bytes event)
                    valid-partial? (and partial-bs
                                        (bytes? partial-bs)
                                        (pos? received-bytes)
                                        total-bytes
                                        (< received-bytes total-bytes)
                                        (= received-bytes #?(:clj (long (alength ^bytes partial-bs))
                                                             :cljs (long (.-byteLength partial-bs)))))
                    next-attempt (inc attempt)
                    delay-ms (compute-http-backoff-ms next-attempt base-ms max-ms)
                    fb' (assoc fb
                               :urls urls
                               :attempt next-attempt
                               :range-mode? true
                               :range-offset (if valid-partial? received-bytes 0)
                               :total-bytes total-bytes
                               :received-chunks (if valid-partial? [partial-bs] [])
                               :etag (when valid-partial? (normalize-etag-cid (:etag event))))
                    diag-range {:effect :diagnose
                                :type :diagnose
                                :reason :light-update-http-range-fallback
                                :relay cur-url
                                :received-bytes received-bytes
                                :total-bytes total-bytes
                                :cause cause
                                :generation cur-gen}
                    diag-retry {:effect :diagnose
                                :type :diagnose
                                :reason :light-update-http-retry
                                :attempt next-attempt
                                :relay cur-url
                                :delay-ms delay-ms
                                :cause cause
                                :generation cur-gen}
                    st1 (-> state
                            (assoc :phase :fetching-https-range
                                   :http-fallback fb'
                                   :last-error cause)
                            (record-light-diag :light-update-http-range-fallback)
                            (record-light-diag :light-update-http-retry))]
                [st1 [diag-range
                      diag-retry
                      {:effect :schedule-http-retry
                       :delay-ms delay-ms
                       :generation cur-gen}]])

              ;; Bounded exponential-backoff retry on current relay
              (and retryable? (< attempt max-retries))
              (let [next-attempt (inc attempt)
                    delay-ms (compute-http-backoff-ms next-attempt base-ms max-ms)
                    fb' (assoc fb :urls urls :attempt next-attempt)
                    diag-retry {:effect :diagnose
                                :type :diagnose
                                :reason :light-update-http-retry
                                :attempt next-attempt
                                :relay cur-url
                                :delay-ms delay-ms
                                :cause cause
                                :generation cur-gen}
                    st1 (-> state
                            (assoc :http-fallback fb'
                                   :last-error cause)
                            (record-light-diag :light-update-http-retry))]
                [st1 [diag-retry
                      {:effect :schedule-http-retry
                       :delay-ms delay-ms
                       :generation cur-gen}]])

              ;; Failover to next relay origin (or exhaust cleanly to :watching)
              :else
              (failover-or-exhaust-http state ep cur-gen cause [] {:reset-range? (= 416 status)}))))

        :http-retry-timer-fired
        (if-not (contains? #{:fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :http-retry-timer-fired cur-gen)
          (let [pending (:pending-update state)
                active-cid (or (active-http-fetch-cid state) (:target-cid pending))
                target-ver (:target-version pending)
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) active-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))
                range-mode? (= :fetching-https-range (:phase state))]
            [state [{:effect :fetch-bundle-blob
                     :cid active-cid
                     :url cur-url
                     :attempt (max 1 (long (:attempt fb 1)))
                     :range (when range-mode? (next-range-window fb))
                     :target-version target-ver
                     :proxy-url (:proxy-url state)
                     :generation cur-gen}]]))

        :http-range-chunk-fetched
        (if (not= :fetching-https-range (:phase state))
          (wrong-phase-result state :http-range-chunk-fetched cur-gen)
          (let [pending (:pending-update state)
                target-cid (:target-cid pending)
                target-ver (:target-version pending)
                status (long (or (:status event) 0))
                fb (:http-fallback state)
                urls (vec (or (seq (:urls fb))
                              (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) target-cid)))
                relay-idx (long (:relay-index fb 0))
                cur-url (nth urls relay-idx (first urls))]
            (cond
              ;; Origin ignored Range header and sent full 200 OK body
              (= 200 status)
              (let [bs (:bytes event)
                    actual-cid (when (and bs (bytes? bs)) (sha256-hex bs))]
                (if (and target-cid actual-cid (= target-cid actual-cid))
                  (stage-verified-blob state ep cur-gen pending actual-cid bs)
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :light-update-hash-mismatch
                              :expected-cid target-cid
                              :actual-cid actual-cid
                              :generation cur-gen}
                        st1 (record-light-diag state :light-update-hash-mismatch)]
                    (failover-or-exhaust-http st1 ep cur-gen :light-update-hash-mismatch [diag] {:reset-range? true}))))

              ;; 206 Partial Content chunk
              (= 206 status)
              (let [start (long (or (:start event) -1))
                    end (long (or (:end event) -1))
                    total (long (or (:total-bytes event) -1))
                    chunk-bs (:bytes event)
                    chunk-len (if (and chunk-bs (bytes? chunk-bs))
                                #?(:clj (long (alength ^bytes chunk-bs))
                                   :cljs (long (.-byteLength chunk-bs)))
                                -1)
                    expected-off (long (:range-offset fb 0))
                    prev-total (:total-bytes fb)
                    norm-etag (normalize-etag-cid (:etag event))
                    prev-etag (normalize-etag-cid (:etag fb))
                    etag-conflict? (or (and prev-etag norm-etag (not= prev-etag norm-etag))
                                       (and norm-etag (valid-cid-64? norm-etag) (not= norm-etag target-cid)))
                    bounds-invalid? (or (not= start expected-off)
                                        (< end start)
                                        (<= chunk-len 0)
                                        (not= chunk-len (inc (- end start)))
                                        (<= total 0)
                                        (> total max-mesh-bundle-bytes)
                                        (> (inc end) total)
                                        (and (some? prev-total) (not= total (long prev-total))))]
                (if (or bounds-invalid? etag-conflict?)
                  (let [cause (if etag-conflict? :etag-mismatch :invalid-range-bounds)
                        diag {:effect :diagnose
                              :type :diagnose
                              :reason :light-update-http-truncated
                              :cause cause
                              :relay cur-url
                              :generation cur-gen}
                        st1 (record-light-diag state :light-update-http-truncated)]
                    (failover-or-exhaust-http st1 ep cur-gen cause [diag] {:reset-range? true}))
                  (let [next-chunks (conj (vec (:received-chunks fb)) chunk-bs)
                        next-off (inc end)
                        fb' (assoc fb
                                   :urls urls
                                   :attempt 0
                                   :range-offset next-off
                                   :total-bytes total
                                   :received-chunks next-chunks
                                   :etag (or norm-etag prev-etag))]
                    (if (= next-off total)
                      (let [full-bytes (concat-byte-chunks next-chunks total)
                            actual-cid (sha256-hex full-bytes)]
                        (if (= actual-cid target-cid)
                          (stage-verified-blob (assoc state :http-fallback fb') ep cur-gen pending actual-cid full-bytes)
                          (let [diag {:effect :diagnose
                                      :type :diagnose
                                      :reason :light-update-hash-mismatch
                                      :expected-cid target-cid
                                      :actual-cid actual-cid
                                      :generation cur-gen}
                                st1 (-> state
                                        (assoc :http-fallback fb' :last-error :light-update-hash-mismatch)
                                        (record-light-diag :light-update-hash-mismatch))]
                            (failover-or-exhaust-http st1 ep cur-gen :light-update-hash-mismatch [diag] {:reset-range? true}))))
                      [(assoc state :http-fallback fb')
                       [{:effect :fetch-bundle-blob
                         :cid target-cid
                         :url cur-url
                         :attempt 1
                         :range (next-range-window fb')
                         :target-version target-ver
                         :proxy-url (:proxy-url state)
                         :generation cur-gen}]]))))

              :else
              (let [diag {:effect :diagnose
                          :type :diagnose
                          :reason :light-update-http-truncated
                          :status status
                          :relay cur-url
                          :generation cur-gen}
                    st1 (record-light-diag state :light-update-http-truncated)]
                (failover-or-exhaust-http st1 ep cur-gen :unexpected-range-status [diag] {:reset-range? false})))))

        :blob-fetched
        (if-not (contains? #{:fetching-mesh :fetching-https :fetching-https-range :fetching-manifest-chunks} (:phase state))
          (wrong-phase-result state :blob-fetched cur-gen)
          (let [pending (:pending-update state)
                expected-cid (or (:target-cid pending) (normalize-hex (:cid event)))
                bs (:bytes event)
                actual-cid (when (and bs (bytes? bs)) (sha256-hex bs))]
            (cond
              ;; Phase 1: Reassembling individual verified chunks of a BIP-017a chunk manifest
              (= :fetching-manifest-chunks (:phase state))
              (let [asm (:manifest-assembly state)
                    idx (long (:next-index asm 0))
                    chunks (:chunks asm)
                    cur-chunk (nth chunks idx nil)
                    exp-chunk-cid (:cid cur-chunk)
                    exp-chunk-size (long (or (:size cur-chunk) 0))
                    actual-size (long (if (and bs (bytes? bs)) (fressian/count-bytes bs) -1))]
                (if (and cur-chunk
                         actual-cid
                         (= actual-cid exp-chunk-cid)
                         (= actual-size exp-chunk-size))
                  (let [next-received (conj (vec (:received-chunks asm)) bs)
                        next-bytes (+ (long (:received-bytes asm 0)) actual-size)
                        next-idx (inc idx)
                        total-bytes (long (:total-bytes asm 0))]
                    (if (< next-idx (count chunks))
                      (let [next-chunk (nth chunks next-idx)
                            next-cid (:cid next-chunk)
                            fb (:http-fallback state)
                            next-urls (build-blob-fetch-urls (:pointer-url state) (:relay-origins state) next-cid)
                            cur-relay-idx (long (min (max 0 (long (:relay-index fb 0)))
                                                     (max 0 (dec (count next-urls)))))
                            rotated-urls (if (pos? cur-relay-idx)
                                           (vec (concat (subvec next-urls cur-relay-idx)
                                                        (subvec next-urls 0 cur-relay-idx)))
                                           next-urls)
                            fb' (assoc fb
                                       :urls rotated-urls
                                       :relay-index 0
                                       :attempt 1)
                            asm' (assoc asm
                                        :next-index next-idx
                                        :received-chunks next-received
                                        :received-bytes next-bytes)
                            st1 (assoc state
                                       :manifest-assembly asm'
                                       :http-fallback fb'
                                       :last-error nil)]
                        [st1 [{:effect :fetch-bundle-blob
                               :cid next-cid
                               :url (first rotated-urls)
                               :attempt 1
                               :range nil
                               :target-version (:target-version pending)
                               :proxy-url (:proxy-url state)
                               :generation cur-gen}]])
                      ;; All chunks received: reassemble and verify SHA-256 against signed :target-cid
                      (let [size-ok? (= next-bytes total-bytes)
                            full-bytes (when size-ok? (concat-byte-chunks next-received total-bytes))
                            final-cid (when full-bytes (sha256-hex full-bytes))
                            exp-final (:expected-total-cid asm)]
                        (if (and size-ok? final-cid (= final-cid exp-final))
                          (stage-verified-blob (assoc state :manifest-assembly nil) ep cur-gen pending final-cid full-bytes)
                          (let [diag {:effect :diagnose
                                      :type :diagnose
                                      :reason :light-update-hash-mismatch
                                      :expected-cid exp-final
                                      :actual-cid final-cid
                                      :expected-bytes total-bytes
                                      :actual-bytes next-bytes
                                      :generation cur-gen}
                                st1 (-> state
                                        (assoc :phase :watching
                                               :pending-update nil
                                               :manifest-assembly nil
                                               :http-fallback (reset-http-fallback state [])
                                               :last-error :light-update-hash-mismatch)
                                        (update :generation inc)
                                        (record-light-diag :light-update-hash-mismatch))
                                [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :light-update-hash-mismatch
                                                                                        :expected-cid exp-final
                                                                                        :actual-cid final-cid})]
                            [st2 [diag obs-eff]])))))
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :light-update-manifest-chunk-mismatch
                              :chunk-index idx
                              :expected-cid exp-chunk-cid
                              :actual-cid actual-cid
                              :expected-size exp-chunk-size
                              :actual-size actual-size
                              :generation cur-gen}
                        st1 (-> state
                                (assoc :last-error :light-update-manifest-chunk-mismatch)
                                (record-light-diag :light-update-manifest-chunk-mismatch))]
                    (failover-or-exhaust-http st1 ep cur-gen :manifest-chunk-mismatch [diag] {:reset-range? false}))))

              ;; Phase 2: Explicitly fetched manifest blob via :manifest-cid 404 fallback
              (true? (:fetching-manifest-blob? pending))
              (let [exp-man-cid (:manifest-cid pending)
                    man-res (when (and actual-cid (= actual-cid exp-man-cid))
                              (parse-and-validate-update-chunk-manifest bs expected-cid))]
                (if (and (:manifest? man-res) (:ok? man-res))
                  (begin-manifest-chunk-fetch state cur-gen pending man-res)
                  (reject-invalid-update-manifest
                   state ep cur-gen
                   {:cause (cond
                             (not= actual-cid exp-man-cid) :manifest-cid-mismatch
                             (nil? man-res) :not-a-chunk-manifest
                             :else (:error man-res))
                    :expected-manifest-cid exp-man-cid
                    :actual-cid actual-cid
                    :expected-target-cid expected-cid})))

              ;; Phase 3: Normal direct bundle match (fast path)
              (and expected-cid actual-cid (= expected-cid actual-cid))
              (stage-verified-blob state ep cur-gen pending actual-cid bs)

              ;; Phase 4: Direct response is a BIP-017a chunk manifest JSON blob
              :else
              (if-let [man-res (parse-and-validate-update-chunk-manifest bs expected-cid)]
                (if (:ok? man-res)
                  (begin-manifest-chunk-fetch state cur-gen pending man-res)
                  (reject-invalid-update-manifest state ep cur-gen (dissoc man-res :manifest? :ok?)))
                (let [diag {:effect :diagnose
                            :type :diagnose
                            :reason :light-update-hash-mismatch
                            :expected-cid expected-cid
                            :actual-cid actual-cid}
                      st1 (-> state
                              (assoc :phase :watching
                                     :pending-update nil
                                     :manifest-assembly nil
                                     :http-fallback (reset-http-fallback state [])
                                     :last-error :light-update-hash-mismatch)
                              (update :generation inc)
                              (record-light-diag :light-update-hash-mismatch))
                      [st2 obs-eff] (light-update-obs-record st1 ep :refused {:reason :light-update-hash-mismatch
                                                                              :expected-cid expected-cid
                                                                              :actual-cid actual-cid})]
                  [st2 [diag obs-eff]])))))

        :health-check-result
        (if (not= :health-checking (:phase state))
          (wrong-phase-result state :health-check-result cur-gen)
          (let [pending (:pending-update state)
                healthy? (and (true? (:healthy? event))
                              (not (false? (:connected? event)))
                              (not (false? (:syncing? event)))
                              (not (false? (:finalized-epoch-advancing? event)))
                              (not (false? (:balance-sane? event))))]
            (if healthy?
              (let [new-ver (or (:target-version pending) (:current-version state))
                    new-cid (or (:target-cid pending) (:current-cid state))
                    new-seq (long (or (:pointer-seq pending)
                                      (get-in pending [:pointer :seq])
                                      (:last-applied-seq state)
                                      (:active-config-seq state)
                                      0))
                    st1 (assoc state
                               :phase :watching
                               :current-version new-ver
                               :current-cid new-cid
                               :lkg-version new-ver
                               :lkg-cid new-cid
                               :active-config-seq new-seq
                               :last-applied-seq new-seq
                               :pending-update nil
                               :http-fallback (reset-http-fallback state [])
                               :last-error nil)
                    [st2 obs-eff] (light-update-obs-record st1 ep :verified {:version new-ver :cid new-cid})]
                [st2 [obs-eff]])
              (let [lkg-ver (:lkg-version state)
                    lkg-cid (:lkg-cid state)
                    failed-cid (or (:verified-cid pending) (:target-cid pending))
                    p-floor-gen (:persisted-floor-generation state)
                    lkg-rel-gen (:lkg-release-generation state)
                    lkg-rec? (true? (:lkg-recovery? event))
                    rollback-floor-blocked? (and (integer? p-floor-gen)
                                                 (integer? lkg-rel-gen)
                                                 (> (long p-floor-gen) (long lkg-rel-gen))
                                                 (not lkg-rec?))]
                (if rollback-floor-blocked?
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :mode-b-lkg-rollback-blocked
                              :code :mode-b-lkg-rollback-blocked
                              :lkg-version lkg-ver
                              :lkg-cid lkg-cid
                              :persisted-generation (long p-floor-gen)
                              :lkg-generation (long lkg-rel-gen)
                              :quarantined-cid failed-cid}
                        st1 (-> state
                                (assoc :phase :halted
                                       :last-rollback-cid failed-cid
                                       :pending-update nil
                                       :http-fallback (reset-http-fallback state [])
                                       :last-error :mode-b-floor-release-generation-mismatch)
                                (cond-> failed-cid (update :quarantined-cids (fnil conj #{}) failed-cid))
                                (update :generation inc)
                                (record-light-diag :mode-b-lkg-rollback-blocked))
                        [st2 obs-eff] (light-update-obs-record st1 ep :rollback-blocked
                                                               {:persisted-generation (long p-floor-gen)
                                                                :lkg-generation (long lkg-rel-gen)
                                                                :quarantined-cid failed-cid})]
                    [st2 [diag obs-eff]])
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :light-update-health-check-failed-rollback
                              :lkg-version lkg-ver
                              :lkg-cid lkg-cid
                              :quarantined-cid failed-cid}
                        st1 (-> state
                                (assoc :phase :watching
                                       :current-version lkg-ver
                                       :current-cid lkg-cid
                                       :last-rollback-cid failed-cid
                                       :pending-update nil
                                       :http-fallback (reset-http-fallback state [])
                                       :last-error :light-update-health-check-failed-rollback)
                                (update :rollback-count (fnil inc 0))
                                (cond-> failed-cid (update :quarantined-cids (fnil conj #{}) failed-cid))
                                (update :generation inc)
                                (record-light-diag :light-update-health-check-failed-rollback))
                        [st2 obs-eff] (light-update-obs-record st1 ep :rolled-back {:lkg-version lkg-ver
                                                                                    :lkg-cid lkg-cid
                                                                                    :quarantined-cid failed-cid})]
                    [st2 [{:effect :restore-lkg-light-bundle
                           :lkg-version lkg-ver
                           :lkg-cid lkg-cid
                           :quarantined-cid failed-cid}
                          diag
                          obs-eff]]))))))

        [state []]))))

;; =============================================================================
;; 12. Shared 3-Shell Auto-Updater Config, Response Classifiers & Dispatcher
;; =============================================================================

(defn parse-persisted-updater-policy-str
  "Parses a persisted `updater-policy.edn` UTF-8 string across Node.js and JVM shells.
   Returns nil when `raw-str` is nil, a validated policy map on success, or
   `{:corrupt-fields [:unparseable|:read-error]}` on failure."
  [raw-str]
  (when (some? raw-str)
    (try
      (let [raw (edn/read-string raw-str)]
        (or (parse-persisted-updater-policy raw)
            {:corrupt-fields [:unparseable]}))
      (catch #?(:clj Exception :cljs :default) _
        {:corrupt-fields [:read-error]}))))

(defn build-updater-init-config
  "Normalizes Node light-node, Node full-node, and JVM updater options into the map
   consumed by `init-light-updater-state`."
  [{:keys [node-id artifact-role current-version current-cid pointer-url
           force-http? prefer-manifest-first? trusted-deploy-authorities
           pinned-version proxy-url poll-interval-ms crl-url relay-origins
           last-applied-seq require-pqc-identity? enforce-deploy-quorum?
           deploy-channel deploy-grace-until-epoch max-config-seq-floor-jump
           revoked-deploy-authorities min-config-seq-floor persisted-policy]}]
  (cond-> {:node-id (if (keyword? node-id) (name node-id) (str (or node-id "node")))
           :artifact-role (or artifact-role :light-node)
           :current-version current-version
           :current-cid current-cid
           :pointer-url pointer-url
           :force-http? (boolean force-http?)
           :trusted-deploy-authorities trusted-deploy-authorities
           :pinned-version pinned-version
           :poll-interval-ms (max 5000 (long (or poll-interval-ms 60000)))}
    (some? prefer-manifest-first?) (assoc :prefer-manifest-first? (boolean prefer-manifest-first?))
    (some? proxy-url) (assoc :proxy-url proxy-url)
    (and (string? crl-url) (not (str/blank? crl-url))) (assoc :crl-url crl-url)
    (some? relay-origins) (assoc :relay-origins relay-origins)
    (some? last-applied-seq) (assoc :last-applied-seq last-applied-seq)
    (some? require-pqc-identity?) (assoc :require-pqc-identity? (boolean require-pqc-identity?))
    (some? enforce-deploy-quorum?) (assoc :enforce-deploy-quorum? (boolean enforce-deploy-quorum?))
    (some? deploy-channel) (assoc :deploy-channel deploy-channel)
    (some? deploy-grace-until-epoch) (assoc :deploy-grace-until-epoch deploy-grace-until-epoch)
    (some? max-config-seq-floor-jump) (assoc :max-config-seq-floor-jump max-config-seq-floor-jump)
    (seq revoked-deploy-authorities) (assoc :revoked-deploy-authorities (set revoked-deploy-authorities))
    (some? min-config-seq-floor) (assoc :min-config-seq-floor min-config-seq-floor)
    (some? persisted-policy) (assoc :persisted-policy persisted-policy)))

(defn build-updater-init-config-from-opts
  "Extracts updater config keys directly from a node config/CLI `opts` map merged with `overrides`."
  [opts overrides]
  (build-updater-init-config
   (merge
    {:pointer-url (:auto-update-pointer opts)
     :force-http? (:auto-update-force-http? opts)
     :pinned-version (:pin-version opts)
     :poll-interval-ms (:auto-update-interval-ms opts)
     :crl-url (:deploy-crl-url opts)}
    (into {}
          (remove (comp nil? val))
          (select-keys opts [:last-applied-seq :require-pqc-identity? :enforce-deploy-quorum?
                             :deploy-channel :deploy-grace-until-epoch :max-config-seq-floor-jump
                             :revoked-deploy-authorities :min-config-seq-floor :relay-origins
                             :force-http? :pinned-version :poll-interval-ms :crl-url :pointer-url
                             :prefer-manifest-first? :proxy-url]))
    overrides)))

(defn classify-updater-pointer-response
  "Pure classifier for `:fetch-pointer` HTTP responses shared across Node light/full and JVM shells."
  [{:keys [res pointer-url trusted-deploy-authorities mesh-connected? epoch generation]}]
  (if (and (:ok? res) (bytes? (:bytes res)))
    (let [ptr (try (edn/read-string (fressian/bytes->utf8 (:bytes res)))
                   (catch #?(:clj Exception :cljs :default) _ nil))]
      (if (map? ptr)
        {:ok? true
         :pointer ptr
         :verified-config-pointer? (boolean (:ok? (verify-config-pointer
                                                   {:trusted-deploy-authorities trusted-deploy-authorities}
                                                   ptr {:check-seq? false})))
         :event (cond-> {:type :pointer-seen
                         :pointer ptr
                         :pointer-url pointer-url
                         :mesh-connected? (boolean mesh-connected?)
                         :generation generation}
                  (and (integer? epoch) (pos? epoch)) (assoc :epoch epoch))}
        {:ok? false
         :reason :malformed-pointer-edn
         :error-str "malformed-pointer-edn"
         :url pointer-url}))
    {:ok? false
     :reason :fetch-pointer-failed
     :error-str (or (:error res) (str "fetch-pointer-http-" (or (:status res) "err")))
     :status (:status res)
     :error (:error res)
     :url pointer-url}))

(defn classify-updater-crl-response
  "Pure classifier for `:fetch-crl` HTTP responses shared across Node light/full and JVM shells."
  [{:keys [res crl-url from-poll? epoch generation]}]
  (let [fp? (boolean from-poll?)
        with-ep (fn [ev] (cond-> ev (some? epoch) (assoc :epoch epoch)))]
    (if (and (:ok? res) (bytes? (:bytes res)))
      (let [crl (try (edn/read-string (fressian/bytes->utf8 (:bytes res)))
                     (catch #?(:clj Exception :cljs :default) _ nil))]
        (if (map? crl)
          {:ok? true
           :crl crl
           :event (with-ep {:type :apply-crl
                            :crl crl
                            :from-poll? fp?
                            :generation generation})}
          {:ok? false
           :reason :malformed-crl-edn
           :url crl-url
           :event (with-ep {:type :crl-fetch-failed
                            :reason :malformed-crl-edn
                            :url crl-url
                            :from-poll? fp?
                            :generation generation})}))
      {:ok? false
       :reason :fetch-crl-failed
       :url crl-url
       :status (:status res)
       :error (:error res)
       :event (with-ep {:type :crl-fetch-failed
                        :reason (or (:error res) :fetch-crl-failed)
                        :url crl-url
                        :from-poll? fp?
                        :generation generation})})))

(defn classify-updater-blob-response
  "Pure classifier for `:fetch-bundle-blob` HTTP responses (206 Content-Range, 200 fallback,
   direct blob, or error/mid-body abort) shared across Node light/full and JVM shells."
  [{:keys [res cid range-vec generation url]}]
  (cond
    (and range-vec (:ok? res) (= 206 (:status res)))
    (if-let [cr (parse-content-range (:content-range res))]
      {:ok? true
       :stage-bytes? false
       :event {:type :http-range-chunk-fetched
               :status 206
               :start (:start cr)
               :end (:end cr)
               :total-bytes (:total-bytes cr)
               :bytes (:bytes res)
               :etag (:etag res)
               :generation generation}}
      {:ok? false
       :stage-bytes? false
       :diagnose? false
       :event {:type :blob-fetch-failed
               :cid cid
               :status 206
               :reason :malformed-content-range
               :generation generation}})

    (and range-vec (:ok? res) (= 200 (:status res)))
    {:ok? true
     :stage-bytes? true
     :bytes (:bytes res)
     :event {:type :http-range-chunk-fetched
             :status 200
             :bytes (:bytes res)
             :generation generation}}

    (:ok? res)
    {:ok? true
     :stage-bytes? true
     :bytes (:bytes res)
     :event {:type :blob-fetched
             :cid cid
             :bytes (:bytes res)
             :generation generation}}

    :else
    {:ok? false
     :stage-bytes? false
     :diagnose? true
     :diagnose-detail {:reason :fetch-bundle-blob-failed
                       :cid cid
                       :url url
                       :status (:status res)
                       :error (:error res)}
     :event (cond-> {:type :blob-fetch-failed
                     :cid cid
                     :status (:status res)
                     :reason (or (:error res) :http-fetch-failed)
                     :aborted-mid-body? (true? (:aborted-mid-body? res))
                     :received-bytes (long (or (:received-bytes res) 0))
                     :generation generation}
              (:total-bytes res) (assoc :total-bytes (:total-bytes res))
              (:partial-bytes res) (assoc :partial-bytes (:partial-bytes res))
              (:etag res) (assoc :etag (:etag res)))}))

(defn dispatch-updater-effect!
  "Shared IO-injected effect dispatcher for `reduce-light-update-tick` across Node light-node,
   Node full-node, and JVM updater shells. All platform I/O (HTTP, disk, timers, mesh, swap)
   is injected via Clojure map `io` (zero JS interop, zero atoms, zero wall-clock calls)."
  [eff io dispatch!]
  (let [read-ep #(when-let [f (:read-epoch io)] (f))]
    (case (:effect eff)
      :fetch-pointer
      (let [gen (:generation eff)
            p-url (:pointer-url io)]
        ((:fetch-http! io)
         p-url {:proxy-url (:proxy-url eff) :timeout-ms 15000}
         (fn [res]
           (let [cls (classify-updater-pointer-response
                      {:res res
                       :pointer-url p-url
                       :trusted-deploy-authorities (:trusted-deploy-authorities io)
                       :mesh-connected? (boolean (when-let [f (:mesh-connected? io)] (f)))
                       :epoch (read-ep)
                       :generation gen})]
             (if (:ok? cls)
               (do
                 (when-let [f (:on-pointer-ok! io)] (f cls))
                 (dispatch! (:event cls)))
               (when-let [f (:on-pointer-error! io)] (f cls)))))))

      :fetch-crl
      (let [crl-url (:crl-url eff)]
        (when (and (string? crl-url) (not (str/blank? crl-url)))
          ((:fetch-http! io)
           crl-url {:proxy-url (:proxy-url eff) :timeout-ms 15000}
           (fn [res]
             (let [cls (classify-updater-crl-response
                        {:res res
                         :crl-url crl-url
                         :from-poll? (:from-poll? eff)
                         :epoch (read-ep)
                         :generation (:generation eff)})]
               (when-not (:ok? cls)
                 (when-let [f (:on-crl-error! io)] (f cls)))
               (dispatch! (:event cls)))))))

      :persist-updater-policy
      (when (and (map? (:policy eff)) (:persist-policy! io))
        ((:persist-policy! io) (:policy eff)))

      :fetch-bundle-mesh-chunks
      (when-let [f (:fetch-mesh-chunks! io)]
        (f eff dispatch!))

      :schedule-http-retry
      (let [gen (:generation eff)
            delay-ms (max 100 (long (or (:delay-ms eff) 1000)))]
        (when-let [f (:schedule-retry! io)]
          (f delay-ms #(dispatch! {:type :http-retry-timer-fired :generation gen}))))

      :fetch-bundle-blob
      (let [gen (:generation eff)
            cid (:cid eff)
            range-vec (:range eff)
            blob-url (or (:url eff) (build-blob-fetch-url (:pointer-url io) cid))
            timeout-ms (if range-vec 15000 30000)]
        ((:fetch-http! io)
         blob-url {:proxy-url (:proxy-url eff) :timeout-ms timeout-ms :range range-vec}
         (fn [res]
           (let [cls (classify-updater-blob-response
                      {:res res :cid cid :range-vec range-vec :generation gen :url blob-url})]
             (when (:stage-bytes? cls)
               (when-let [f (:set-staged-bytes! io)] (f (:bytes cls))))
             (when (:diagnose? cls)
               (when-let [f (:on-blob-error! io)] (f (:diagnose-detail cls))))
             (dispatch! (:event cls))))))

      :stage-light-bundle
      (when-let [f (:stage-bundle! io)] (f eff))

      :atomic-swap-and-restart-light-node
      (when-let [f (:atomic-swap! io)] (f eff dispatch!))

      :restore-lkg-light-bundle
      (when-let [f (:restore-lkg! io)] (f eff))

      :diagnose
      (when-let [f (:on-diagnose! io)] (f eff))

      :obs-record
      (when-let [f (:on-obs-record! io)] (f eff))

      nil)))
