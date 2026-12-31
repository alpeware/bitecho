(ns bitecho.cap.witness
  "BIP-050 Wave 1b (§2): Pure 0-atom Sans-IO Permissionless Rotatable Witness Election,
   Chain-Verified Bond Escrow Checks (`state_machine` `:lock-intent` / `:release-intent`
   + SCI slash puzzle), Unbiasable QC-Seeded Sortition, Chained Committee Descriptors,
   Deterministic Equal-Epoch Fork Choice & Equivocation Ejection (`S-BIP050-R3`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Zero edits to `state_machine.cljc` or `streamlet/core.cljc`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            #?(:clj [bitecho.state.root-manifest :as rm])
            [clojure.string :as str])
  #?(:cljs (:require-macros [bitecho.state.root-manifest :as rm])))

;; =============================================================================
;; 1. Constants, Defaults & SCI Bond Slash Puzzle (`0` State Machine Edits)
;; =============================================================================

(def canonical-witness-slash-sink
  "Canonical non-spending slash destination SPKI pubkey for forfeited witness bonds."
  "302a300506032b6570032100000000000000000000000000000000000000000000000000000000736c617368")

(def witness-slash-puzzle-source
  "Pure ChiaLisp-style SCI puzzle constraining candidate `:lock-intent` bonds:
   - Blocks early payer unlock before `:timeout-epoch` (`:refund` requires `epoch >= timeout-epoch`).
   - Allows permissionless 100% forfeiture to `(:receiver env)` (`canonical-witness-slash-sink`)
     via `:release-intent` when supplied two conflicting valid domain-separated witness or
     committee signatures under `:mode :slash`."
  "(fn [env sol]
     (let [mode (:mode sol)
           pk (:pubkey sol)
           ep (:epoch env)
           to (:timeout-epoch env)]
       (if (= mode :refund)
         (if (and (integer? to) (>= ep to) (= (:payer sol) (:payer env)))
           [{:type :assert-epoch-gte :epoch to}
            {:type :refund :receiver (:payer env) :amount (:amount env)}]
           false)
         (if (= mode :slash)
           (let [m1 (:msg1 sol)
                 m2 (:msg2 sol)
                 s1 (:sig1 sol)
                 s2 (:sig2 sol)]
             (if (and (string? pk) (= pk (:payer env))
                      (string? s1) (string? s2)
                      (vector? m1) (vector? m2)
                      (>= (count m1) 4) (>= (count m2) 4)
                      (= (first m1) (first m2))
                      (if (= (first m1) \"bitecho-subnet-merkle-witness-v1\")
                        (and (= (count m1) 4) (= (count m2) 4)
                             (= (second m1) (second m2))
                             (= (nth m1 2) (nth m2 2))
                             (not= (nth m1 3) (nth m2 3)))
                        (and (= (first m1) \"bitecho-witness-committee-v1\")
                             (>= (count m1) 7) (>= (count m2) 7)
                             (= (nth m1 1) (nth m2 1))
                             (= (nth m1 2) (nth m2 2))
                             (= (nth m1 3) (nth m2 3))
                             (= (nth m1 5) (nth m2 5))
                             (= (nth m1 6) (nth m2 6))
                             (not= (last m1) (last m2))))
                      (verify-sig pk m1 s1)
                      (verify-sig pk m2 s2))
               [{:type :release :receiver (:receiver env) :amount (:amount env)}]
               false))
           false))))")

(def ^{:doc "Precomputed canonical AST CID of `witness-slash-puzzle-source` (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`)."}
  witness-slash-puzzle-cid-hex
  "2782471b2069e60276cc46f50f79eefc58fcfbd3cb1b883ae474c73b41331bc8")

(defn slash-puzzle-cid
  "Returns canonical 64-hex SHA-256 CID of `witness-slash-puzzle-source`."
  []
  witness-slash-puzzle-cid-hex)

(def default-witness-election-params
  "Canonical operational parameters for permissionless rotatable witness election (`BIP-050 §2`)."
  {:schema "bitecho.witness-election-params/v1"
   :desired-k 5
   :min-k 3
   :min-witness-bond-ech 10000
   :max-committee-validity-epochs 128
   :witness-anchor-interval-epochs 64
   :equivocation-ban-epochs 512
   :min-activation-lead-epochs 3
   :max-future-drift-epochs 2
   :wave1b-election-activation-epoch nil
   :slash-sink canonical-witness-slash-sink})

;; =============================================================================
;; 2. Key Normalization, Cross-Platform Signing & Fail-Closed Diagnostics
;; =============================================================================

(defn- ascii-hex-string?
  "Zero-regex O(N) lowercase hex validation."
  [s]
  (let [n (count s)]
    (and (pos? n)
         (even? n)
         (loop [i 0]
           (if (>= i n)
             true
             (let [c #?(:clj (.charAt ^String s i) :cljs (.charCodeAt s i))]
               (if #?(:clj (or (<= (int \0) (int c) (int \9))
                               (<= (int \a) (int c) (int \f)))
                      :cljs (or (<= 48 c 57) (<= 97 c 102)))
                 (recur (inc i))
                 false)))))))

(defn normalize-witness-pubkey
  "Normalizes an Ed25519 (raw 32 B / SPKI 44 B) or ML-DSA-65 (raw 1952 B / SPKI 1974 B)
   public key to lowercase SPKI hex. Returns `nil` for invalid encodings."
  [pk]
  (when-let [s (schema/normalize-hex pk)]
    (let [len (count s)]
      (cond
        (and (= 88 len)
             (str/starts-with? s principal/ed25519-spki-prefix-hex)
             (ascii-hex-string? s))
        s

        (and (= 64 len)
             (ascii-hex-string? s))
        (str principal/ed25519-spki-prefix-hex s)

        (and (= (* 2 pqc/mldsa65-spki-pk-bytes) len)
             (str/starts-with? s pqc/mldsa65-spki-prefix-hex)
             (ascii-hex-string? s))
        s

        (and (= (* 2 pqc/mldsa65-pk-bytes) len)
             (ascii-hex-string? s))
        (str pqc/mldsa65-spki-prefix-hex s)

        :else nil))))

(defn pqc-witness-pubkey?
  "Returns true iff `pk` normalizes to a FIPS 204 ML-DSA-65 public key."
  [pk]
  (boolean
   (when-let [norm (normalize-witness-pubkey pk)]
     (= (* 2 pqc/mldsa65-spki-pk-bytes) (count norm)))))

(defn- witness-fail
  ([code detail]
   (witness-fail code :witness-election detail))
  ([code phase detail]
   {:ok? false
    :error code
    :effects [(merge {:fx/type :fx/diagnose
                      :code code
                      :phase phase
                      :last-error code
                      :dropped 1}
                     detail)]}))

(defn sign-canonical-witness
  "Signs canonical Fressian bytes of `tuple` with either `:ed25519` or `:mldsa65` keypair."
  ([kp tuple]
   (sign-canonical-witness kp tuple nil))
  ([kp tuple dsa-provider]
   (let [alg (or (:alg kp)
                 (when (pqc-witness-pubkey? (or (:pub-hex kp) (:public kp))) :mldsa65)
                 :ed25519)
         msg-bytes (fressian/encode-canonical tuple)]
     (if (= :mldsa65 alg)
       (let [prov (or dsa-provider (pqc/default-mldsa65-provider))
             res (pqc/mldsa65-sign prov (:private kp) msg-bytes)]
         (if (:ok? res)
           (str/lower-case (basalt/bytes->hex (:signature res)))
           (throw (ex-info "ML-DSA-65 witness signing failed" res))))
       (:sig (principal/prove (:private kp) msg-bytes))))))

(defn- witness-th-opts
  [{:keys [require-pqc-identity? dsa-provider rotation-registry]}]
  (let [pqc? (boolean require-pqc-identity?)]
    {:pqc-only? pqc? :allow-v0? (not pqc?) :dsa-provider dsa-provider :rotation-registry rotation-registry}))

(defn- verify-norm-bytes-witness
  [norm-pk msg-bytes sig opts]
  (let [eff-sig (if (and (map? sig) (:sig sig) (not (contains? sig :signer-alg))) (:sig sig) sig)]
    (boolean (and norm-pk (fressian/bytes? msg-bytes)
                  (:ok? (principal/verify norm-pk msg-bytes eff-sig (witness-th-opts opts)))))))

(defn verify-canonical-witness
  "Verifies signature over `tuple` canonical Fressian bytes against `pubkey`."
  ([pubkey tuple sig]
   (verify-canonical-witness pubkey tuple sig {}))
  ([pubkey tuple sig opts]
   (verify-norm-bytes-witness (normalize-witness-pubkey pubkey) (fressian/encode-canonical tuple) sig opts)))

;; =============================================================================
;; 3. Governance Activation Policy (`bitecho.org/infra @ params/witness-election`)
;; =============================================================================

(defn witness-election-params-signing-tuple
  "Domain-separated canonical signing tuple for governance `params/witness-election`."
  [params]
  ["bitecho-witness-election-params-v1"
   (dissoc (if (map? params) params {}) :signatures :sig-alg)])

(defn sign-witness-election-params-policy
  "Signs a `params/witness-election` payload with `gov-kps`."
  ([payload gov-kps]
   (sign-witness-election-params-policy payload gov-kps nil))
  ([payload gov-kps dsa-provider]
   (let [tuple (witness-election-params-signing-tuple payload)
         sigs (mapv (fn [kp]
                      {:pubkey (normalize-witness-pubkey (or (:pub-hex kp) (:public kp)))
                       :sig (sign-canonical-witness kp tuple dsa-provider)})
                    gov-kps)]
     (assoc payload :signatures sigs))))

(defn verify-witness-election-params-policy
  "Verifies governance `bitecho.org/infra @ params/witness-election` policy (`Axiom L2`):
   - Enforces `>= 2/3` / configured Circle governance quorum over `params`
   - Enforces monotonic non-decreasing `:wave1b-election-activation-epoch`
   - Enforces non-backdating `activation-epoch >= (+ finalized-epoch effective-lead)`."
  ([policy]
   (verify-witness-election-params-policy policy {}))
  ([policy {:keys [governance prev-params finalized-epoch min-activation-lead] :as opts}]
   (if-not (map? policy)
     (witness-fail :invalid-witness-election-params :governance {})
     (let [gov-signers (set (keep normalize-witness-pubkey (:signers governance)))
           thresh (long (or (:threshold governance)
                            (max 1 (long (Math/ceil (* (/ 2.0 3.0) (max 1 (count gov-signers))))))))
           tuple (witness-election-params-signing-tuple policy)
           sig-res (principal/verify-threshold gov-signers tuple (:signatures policy) thresh (witness-th-opts opts))
           valid-cnt (long (or (:verified-count sig-res) 0))
           act-ep (:wave1b-election-activation-epoch policy)
           prev-ep (when (map? prev-params) (:wave1b-election-activation-epoch prev-params))
           eff-lead (max 3 (long (or min-activation-lead 3)))]
       (cond
         (or (empty? gov-signers) (< valid-cnt thresh))
         (witness-fail :unauthorized-governance-authority :governance
                       {:valid-sigs valid-cnt :required thresh})

         (not (and (integer? act-ep) (pos? (long act-ep))))
         (witness-fail :invalid-witness-election-params :governance {:wave1b-election-activation-epoch act-ep})

         (and (integer? prev-ep) (< (long act-ep) (long prev-ep)))
         (witness-fail :witness-activation-non-monotonic :governance
                       {:activation-epoch act-ep :previous-activation-epoch prev-ep})

         (and (integer? finalized-epoch)
              (< (long act-ep) (+ (long finalized-epoch) eff-lead)))
         (witness-fail :witness-activation-backdated :governance
                       {:activation-epoch act-ep :finalized-epoch finalized-epoch :min-lead eff-lead})

         :else
         {:ok? true
          :params (dissoc policy :signatures)
          :wave1b-election-activation-epoch (long act-ep)
          :effects []})))))

;; =============================================================================
;; 4. Candidate Registration & 6-Invariant Eligibility Filter (§2.2)
;; =============================================================================

(defn candidate-signing-tuple
  "Complete domain-separated candidate registration signing tuple (`Nexus N2` + `Vector L1`)."
  [cand]
  (let [bp (:bond-proof cand)
        norm-pk (or (normalize-witness-pubkey (:pubkey cand))
                    (schema/normalize-hex (:pubkey cand)))]
    ["bitecho-witness-candidate-v1"
     (str (:network-uri cand))
     norm-pk
     (str (:operator-id cand))
     (str (:controller-prefix cand))
     (:commercial-affiliation cand)
     (vec (sort (map str (:disjoint-from-commercial-operators cand))))
     (:asset bp)
     (long (or (:amount bp) 0))
     (str (:escrow-cid bp))
     (long (or (:locked-until-epoch bp) 0))
     (long (or (:registered-epoch cand) 0))]))

(defn canonical-candidate-summary
  "Deterministic projection used for `:candidate-pool-cid` hashing and descriptor `:committee` entries."
  [cand]
  {:pubkey (normalize-witness-pubkey (:pubkey cand))
   :operator-id (str (:operator-id cand))
   :controller-prefix (str (:controller-prefix cand))
   :escrow-cid (str (get-in cand [:bond-proof :escrow-cid]))
   :commercial-affiliation (:commercial-affiliation cand)})

(defn- disqualified-candidate?
  [cand norm-pk norm-ecid target-ep disqualified-candidates]
  (let [op-id (str (:operator-id cand))
        ctrl (str (:controller-prefix cand))
        ep (long (or target-ep 0))]
    (boolean
     (some (fn [entry]
             (when (map? entry)
               (let [until (long (or (:disqualified-until-epoch entry) 0))
                     b-pk (normalize-witness-pubkey (:pubkey entry))
                     b-op (str (:operator-id entry))
                     b-ctrl (str (:controller-prefix entry))
                     b-ecid (str (:escrow-cid entry))]
                 (and (< ep until)
                      (or (and norm-pk (= norm-pk b-pk))
                          (and (seq op-id) (= [op-id ctrl] [b-op b-ctrl]))
                          (and (seq norm-ecid) (= norm-ecid b-ecid)))))))
           disqualified-candidates))))

(defn- commercial-capability-conflict?
  [norm-pk {:keys [commercial-pubkeys commercial-capabilities]}]
  (or (contains? (set (keep normalize-witness-pubkey commercial-pubkeys)) norm-pk)
      (boolean
       (some (fn [cap]
               (and (map? cap)
                    (= :entity/capability (:entity/type cap))
                    (= norm-pk (normalize-witness-pubkey (or (:pubkey cap) (:owner cap))))
                    (some #(contains? #{:carrier :relay :indexer} %)
                          (or (:roles cap) (when (:role cap) [(:role cap)])))))
             commercial-capabilities))))

(defn verify-witness-candidate
  "Verifies a self-registered witness candidate fail-closed against all 6 `Draft 2 §2.2` invariants.
   Trust boundary (`Axiom L1`): `:chain-snapshot` and `:policy` MUST be shell/governance-authenticated
   inputs, never client- or wire-supplied. Without `:devnet? true` in `:policy`, `:min-witness-bond-ech`
   cannot be lowered below `(:min-witness-bond-ech default-witness-election-params)` (`10000 ECHO`)."
  ([cand]
   (verify-witness-candidate cand {}))
  ([cand {:keys [chain-snapshot policy committee-valid-until-epoch target-epoch
                 used-escrow-cids disqualified-candidates require-pqc-identity?
                 dsa-provider]
          :as ctx}]
   (let [eff-pol (merge default-witness-election-params (or policy {}))
         norm-pk (normalize-witness-pubkey (:pubkey cand))
         bp (:bond-proof cand)
         ecid (str (or (:escrow-cid bp) ""))
         esc (get-in chain-snapshot [:escrows ecid])
         pol-bond (if (integer? (:min-witness-bond-ech eff-pol))
                    (long (:min-witness-bond-ech eff-pol))
                    (long (:min-witness-bond-ech default-witness-election-params)))
         min-bond (if (true? (:devnet? eff-pol))
                    (max 1 pol-bond)
                    (max (long (:min-witness-bond-ech default-witness-election-params))
                         pol-bond))
         valid-until (long (or committee-valid-until-epoch (:registered-epoch cand) 0))
         req-roles #{:carrier :relay :indexer}
         disj-set (set (:disjoint-from-commercial-operators cand))]
     (cond
       (or (not (map? cand))
           (not= "bitecho.witness-candidate/v1" (:schema cand))
           (not= :witness/candidate (:entity/type cand))
           (nil? norm-pk)
           (not (schema/non-blank-string? (:operator-id cand)))
           (not (schema/non-blank-string? (:controller-prefix cand)))
           (not (map? bp)))
       (witness-fail :witness-candidate-sig-invalid :candidate-verify {:pubkey norm-pk})

       (and (true? require-pqc-identity?) (not (pqc-witness-pubkey? norm-pk)))
       (witness-fail :witness-pqc-identity-required :candidate-verify {:pubkey norm-pk})

       (not (verify-canonical-witness norm-pk (candidate-signing-tuple cand) (:sig cand)
                                      {:require-pqc-identity? require-pqc-identity?
                                       :dsa-provider dsa-provider}))
       (witness-fail :witness-candidate-sig-invalid :candidate-verify {:pubkey norm-pk})

       (not (and (= :none (:commercial-affiliation cand))
                 (every? #(contains? disj-set %) req-roles)
                 (not (commercial-capability-conflict? norm-pk ctx))))
       (witness-fail :witness-commercial-conflict :candidate-verify {:pubkey norm-pk})

       (contains? (set (map str (or used-escrow-cids #{}))) ecid)
       (witness-fail :witness-escrow-already-bound :candidate-verify {:escrow-cid ecid :pubkey norm-pk})

       (disqualified-candidate? cand norm-pk ecid target-epoch disqualified-candidates)
       (witness-fail :witness-equivocator-disqualified :candidate-verify {:pubkey norm-pk :escrow-cid ecid})

       (not (and (map? esc)
                 (= :locked (:status esc))
                 (= :ECHO (:asset bp))
                 (= norm-pk (normalize-witness-pubkey (:payer esc)))
                 (= canonical-witness-slash-sink (normalize-witness-pubkey (:receiver esc)))
                 (not= norm-pk canonical-witness-slash-sink)
                 (= (schema/normalize-hex (:puzzle-hash esc)) (slash-puzzle-cid))
                 (integer? (:amount esc))
                 (>= (long (:amount esc)) min-bond)
                 (>= (long (:amount esc)) (long (or (:amount bp) 0)))
                 (= (long (:expires-epoch esc)) (long (or (:locked-until-epoch bp) -1)))
                 (> (long (:expires-epoch esc)) valid-until)))
       (witness-fail :witness-insufficient-bond :candidate-verify {:pubkey norm-pk :escrow-cid ecid})

       :else
       {:ok? true
        :candidate (assoc (canonical-candidate-summary cand) :raw cand)
        :pubkey norm-pk
        :escrow-cid ecid
        :effects []}))))

(defn compute-candidate-pool-cid
  "Computes canonical lowercase 64-hex pool digest anchored inside `:witness/committee-descriptor-v1` (`Axiom M2`)."
  [eligible-pool]
  (let [canonical-list (->> (or eligible-pool [])
                            (map canonical-candidate-summary)
                            (sort-by :pubkey)
                            vec)]
    (str/lower-case (crypto/sha256-hex (fressian/encode-canonical canonical-list)))))

(defn build-verified-candidate-pool
  "Verifies every candidate against chain state + exclusivity (`1 Escrow : 1 Candidate`, `Axiom M1`).
   Fails closed immediately with `:witness-escrow-already-bound` on shared-escrow Sybil collisions,
   or filters/rejects invalid candidates per caller requirements."
  ([candidates ctx]
   (build-verified-candidate-pool candidates ctx nil))
  ([candidates ctx {:keys [strict?] :or {strict? true}}]
   (loop [rem (vec candidates)
          seen-escrows (set (map str (or (:used-escrow-cids ctx) #{})))
          accepted []]
     (if (empty? rem)
       (let [sorted (->> accepted (sort-by :pubkey) vec)]
         {:ok? true
          :pool sorted
          :candidate-pool-cid (compute-candidate-pool-cid sorted)
          :used-escrow-cids seen-escrows})
       (let [cand (first rem)
             ecid (str (get-in cand [:bond-proof :escrow-cid] ""))]
         (if (contains? seen-escrows ecid)
           (witness-fail :witness-escrow-already-bound :candidate-pool
                         {:escrow-cid ecid :pubkey (normalize-witness-pubkey (:pubkey cand))})
           (let [res (verify-witness-candidate cand (assoc ctx :used-escrow-cids seen-escrows))]
             (if (:ok? res)
               (recur (rest rem) (conj seen-escrows ecid) (conj accepted cand))
               (if strict?
                 res
                 (recur (rest rem) seen-escrows accepted))))))))))

;; =============================================================================
;; 5. Deterministic QC-Seeded Sortition & Quorum Intersection (§2.3)
;; =============================================================================

(defn extract-qc-digest
  "Extracts verified root digest from validator `:chain-state-qc` (`Nexus N1` + `Nexus L1`),
   requiring explicit upstream `(true? (:verified? final-qc))` and failing closed
   (`:witness-election-qc-missing`) if unverified or missing."
  [final-qc]
  (when (and (map? final-qc)
             (= :validator (:source final-qc))
             (integer? (:epoch final-qc))
             (true? (:verified? final-qc)))
    (let [raw-digest (or (:qc-hash final-qc)
                         (:state-root final-qc)
                         (crypto/sha256-hex (fressian/encode-canonical final-qc)))]
      (schema/normalize-hex raw-digest))))

(defn compute-election-seed
  "Computes ungrindable validator-QC-anchored sortition seed (`Nexus N1`):
   `SHA-256(encode-canonical [\"bitecho-witness-election-v1\" network-uri subnet-id final-qc-epoch qc-hash genesis-cid])`."
  [network-uri subnet-id final-qc-epoch qc-hash genesis-cid]
  (str/lower-case
   (crypto/sha256-hex
    (fressian/encode-canonical
     ["bitecho-witness-election-v1"
      (str network-uri)
      (str subnet-id)
      (long final-qc-epoch)
      (schema/normalize-hex qc-hash)
      (schema/normalize-hex genesis-cid)]))))

(defn compute-witness-ticket
  "Computes delimiter-free canonical sortition score (`Vector L2`):
   `SHA-256(encode-canonical [\"bitecho-witness-ticket-v1\" seed norm-pubkey operator-id controller-prefix])`."
  [seed pubkey operator-id controller-prefix]
  (str/lower-case
   (crypto/sha256-hex
    (fressian/encode-canonical
     ["bitecho-witness-ticket-v1"
      (schema/normalize-hex seed)
      (or (normalize-witness-pubkey pubkey) (schema/normalize-hex pubkey))
      (str operator-id)
      (str controller-prefix)]))))

(defn derive-elected-witness-committee
  "Purely derives the deterministically elected K-of-N witness committee (`4-of-5` default)
   over `eligible-pool`, enforcing `1` seat per `(operator-id, controller-prefix)` (`:witness-duplicate-operator`
   deduplication) and minimum size `>= 3` (`Axiom L1`)."
  [eligible-pool {:keys [network-uri subnet-id final-qc genesis-cid desired-k min-k]
                  :or {desired-k 5 min-k 3}}]
  (let [qc-hash (extract-qc-digest final-qc)]
    (cond
      (nil? qc-hash)
      (witness-fail :witness-election-qc-missing :election {:subnet-id subnet-id})

      (or (not (schema/non-blank-string? network-uri))
          (not (schema/non-blank-string? subnet-id))
          (not (schema/valid-cid64? genesis-cid)))
      (witness-fail :witness-election-qc-missing :election {:reason :missing-network-context})

      :else
      (let [qc-ep (long (:epoch final-qc))
            seed (compute-election-seed network-uri subnet-id qc-ep qc-hash genesis-cid)
            pool-cid (compute-candidate-pool-cid eligible-pool)
            scored (->> (or eligible-pool [])
                        (map (fn [c]
                               (let [summ (canonical-candidate-summary c)
                                     pk (:pubkey summ)
                                     op (:operator-id summ)
                                     ctrl (:controller-prefix summ)]
                                 (assoc summ :ticket (compute-witness-ticket seed pk op ctrl)))))
                        (sort-by (juxt :ticket :pubkey)))
            unique-by-op (:picked
                          (reduce (fn [acc item]
                                    (let [ok [(:operator-id item) (:controller-prefix item)]]
                                      (if (contains? (:seen acc) ok)
                                        acc
                                        (-> acc
                                            (update :seen conj ok)
                                            (update :picked conj (dissoc item :ticket))))))
                                  {:seen #{} :picked []}
                                  scored))
            min-req (max 3 (long min-k))
            avail (count unique-by-op)]
        (if (< avail min-req)
          (witness-fail :witness-insufficient-eligible-candidates :election
                        {:available avail :required min-req})
          (let [k (max min-req (min (long desired-k) avail))
                selected (vec (take k unique-by-op))
                threshold (max 2 (long (Math/ceil (/ (* 2.0 (double k)) 3.0))))]
            {:ok? true
             :committee selected
             :quorum-threshold threshold
             :election-seed seed
             :qc-hash qc-hash
             :candidate-pool-cid pool-cid
             :effects []}))))))

;; =============================================================================
;; 6. Chained Rotatable Committee Descriptor, Equivocation & Fork Choice (§2.4)
;; =============================================================================

(defn committee-descriptor-core
  "Extracts the canonical body fields of `desc` excluded from top-level tuple headers."
  [desc]
  (dissoc (if (map? desc) desc {})
          :network-uri :network-genesis-cid :subnet-id
          :rotation-kind :committee-epoch :prev-descriptor-cid :candidate-pool-cid
          :signatures :descriptor-cid))

(defn committee-descriptor-signing-tuple
  "Canonical signing tuple bound to `\"bitecho-witness-committee-v1\"` (`Axiom M2`)."
  [desc]
  ["bitecho-witness-committee-v1"
   (str (:network-uri desc))
   (schema/normalize-hex (:network-genesis-cid desc))
   (str (:subnet-id desc))
   (:rotation-kind desc)
   (long (or (:committee-epoch desc) 0))
   (when-let [p (:prev-descriptor-cid desc)] (schema/normalize-hex p))
   (schema/normalize-hex (:candidate-pool-cid desc))
   (committee-descriptor-core desc)])

(defn compute-descriptor-cid
  "Computes canonical lowercase 64-hex SHA-256 `:descriptor-cid` of `desc`."
  [desc]
  (str/lower-case (crypto/sha256-hex (fressian/encode-canonical (dissoc desc :descriptor-cid)))))

(defn sign-witness-committee-descriptor
  "Attaches handover/governance signatures and deterministic `:descriptor-cid`."
  ([desc signers]
   (sign-witness-committee-descriptor desc signers nil))
  ([desc signers dsa-provider]
   (let [tuple (committee-descriptor-signing-tuple desc)
         sigs (mapv (fn [kp]
                      {:pubkey (normalize-witness-pubkey (or (:pub-hex kp) (:public kp)))
                       :sig (sign-canonical-witness kp tuple dsa-provider)})
                    signers)
         with-sigs (assoc desc :signatures sigs)]
     (assoc with-sigs :descriptor-cid (compute-descriptor-cid with-sigs)))))

(defn verify-equivocation-proof
  "Verifies a signed `:equivocation-proof` targeting `bad-pk` (`Vector L3` + `Axiom M1`):
   - Accepts conflicting domain-separated witness batch roots (`\"bitecho-subnet-merkle-witness-v1\"`)
     at the same `(subnet-id, witness-epoch)`, OR
   - Conflicting committee descriptors (`\"bitecho-witness-committee-v1\"`)
     at the same `(subnet-id, prev-descriptor-cid, committee-epoch)`."
  ([proof]
   (verify-equivocation-proof proof {}))
  ([proof {:keys [committee require-pqc-identity? dsa-provider]}]
   (if-not (map? proof)
     (witness-fail :invalid-equivocation-proof :equivocation {})
     (let [bad-pk (normalize-witness-pubkey (:pubkey proof))
           m1 (:msg1 proof)
           m2 (:msg2 proof)
           s1 (:sig1 proof)
           s2 (:sig2 proof)
           comm-entry (first (filter #(= bad-pk (normalize-witness-pubkey (:pubkey %))) committee))
           in-comm? (or (empty? committee) (some? comm-entry))
           batch-eq? (and (vector? m1) (vector? m2)
                          (= 4 (count m1)) (= 4 (count m2))
                          (= "bitecho-subnet-merkle-witness-v1" (first m1) (first m2))
                          (= (second m1) (second m2))
                          (= (nth m1 2) (nth m2 2))
                          (not= (nth m1 3) (nth m2 3)))
           desc-eq? (and (vector? m1) (vector? m2)
                         (= 9 (count m1)) (= 9 (count m2))
                         (= "bitecho-witness-committee-v1" (first m1) (first m2))
                         (= (nth m1 1) (nth m2 1))
                         (= (nth m1 2) (nth m2 2))
                         (= (nth m1 3) (nth m2 3))
                         (= (nth m1 5) (nth m2 5))
                         (= (nth m1 6) (nth m2 6))
                         (not= (compute-descriptor-cid (nth m1 8))
                               (compute-descriptor-cid (nth m2 8))))]
       (if (and bad-pk
                in-comm?
                (or batch-eq? desc-eq?)
                (:ok? (principal/verify-equivocation
                       bad-pk m1 s1 m2 s2
                       {:require-pqc-identity? require-pqc-identity?
                        :dsa-provider dsa-provider})))
         {:ok? true
          :bad-pubkey bad-pk
          :operator-id (:operator-id comm-entry)
          :controller-prefix (:controller-prefix comm-entry)
          :escrow-cid (:escrow-cid comm-entry)}
         (witness-fail :invalid-equivocation-proof :equivocation {:pubkey bad-pk}))))))

(defn verify-witness-committee-descriptor
  "Purely verifies a single `:witness/committee-descriptor-v1` against optional `prev-desc`
   and `ctx`, enforcing all 8 Draft 2 `§2.4` invariants fail-closed."
  [desc prev-desc {:keys [eligible-pool final-qc validator-committee governance-signers
                          genesis-cid network-uri policy configured-lead
                          existing-disqualified require-pqc-identity? dsa-provider]
                   :or {configured-lead 3}}]
  (if-not (and (map? desc)
               (= "bitecho.witness-committee-descriptor/v1" (:schema desc))
               (= :witness/committee-descriptor (:bitecho/type desc)))
    (witness-fail :untrusted-witness-committee :descriptor {:reason :malformed-descriptor})
    (let [eff-pol (merge default-witness-election-params (or policy {}))
          q-thresh (long (or (:quorum-threshold desc) 0))
          sigs (:signatures desc)
          sig-budget (+ q-thresh 2)]
      (if (or (<= q-thresh 0)
              (not (sequential? sigs))
              (> (count sigs) sig-budget))
        (witness-fail :witness-signature-budget-exceeded :descriptor
                      {:sig-count (when (sequential? sigs) (count sigs)) :budget sig-budget})
        (let [rkind (:rotation-kind desc)
              net-uri (or network-uri (:network-uri desc))
              gen-cid (or genesis-cid (:network-genesis-cid desc))
              sub-id (:subnet-id desc)
              c-ep (long (or (:committee-epoch desc) -1))
              ep-fin (long (or (:epoch-finalized desc) -1))
              ep-nb (long (or (:not-before-epoch desc) 0))
              ep-eff (long (or (:epoch-effective desc) -1))
              v-from (long (or (:valid-from-epoch desc) -1))
              v-until (long (or (:valid-until-epoch desc) -1))
              min-ke (long (or (:min-key-epoch desc) 0))
              max-val-span (long (:max-committee-validity-epochs eff-pol))
              eff-lead (max 3 (long configured-lead))
              prev-cid (when prev-desc (compute-descriptor-cid prev-desc))
              computed-cid (compute-descriptor-cid desc)
              exp-min-ke (if prev-desc (long (or (:min-key-epoch prev-desc) 0)) 1)
              outgoing-pks (when prev-desc (mapv :pubkey (:committee prev-desc)))
              outgoing-thresh (when prev-desc (long (:quorum-threshold prev-desc)))
              val-pks (vec (keep normalize-witness-pubkey validator-committee))
              val-thresh (when (seq val-pks) (max 1 (long (Math/ceil (* (/ 2.0 3.0) (count val-pks))))))
              gov-pks (vec (keep normalize-witness-pubkey governance-signers))
              gov-thresh (when (seq gov-pks) (max 1 (long (Math/ceil (* (/ 2.0 3.0) (count gov-pks))))))
              tuple (committee-descriptor-signing-tuple desc)
              th-opts (witness-th-opts {:require-pqc-identity? require-pqc-identity? :dsa-provider dsa-provider})
              out-res (when prev-desc (principal/verify-threshold outgoing-pks tuple sigs outgoing-thresh th-opts))
              val-res (when val-thresh (principal/verify-threshold val-pks tuple sigs val-thresh th-opts))
              gov-res (when gov-thresh (principal/verify-threshold gov-pks tuple sigs gov-thresh th-opts))
              auth-ok? (or (:ok? out-res) (:ok? val-res) (:ok? gov-res))]
          (cond
            (not (contains? #{:scheduled-election :equivocation-ejection} rkind))
            (witness-fail :untrusted-witness-committee :descriptor {:rotation-kind rkind})

            (or (not= (str net-uri) (str (:network-uri desc)))
                (not= (schema/normalize-hex gen-cid) (schema/normalize-hex (:network-genesis-cid desc)))
                (not (schema/non-blank-string? sub-id)))
            (witness-fail :untrusted-witness-committee :descriptor {:subnet-id sub-id})

            (and (some? (:descriptor-cid desc))
                 (not= (schema/normalize-hex (:descriptor-cid desc)) computed-cid))
            (witness-fail :untrusted-witness-committee :descriptor {:reason :descriptor-cid-mismatch})

            (or (< c-ep 1)
                (and prev-desc (or (<= c-ep (long (:committee-epoch prev-desc)))
                                   (not= (schema/normalize-hex (:prev-descriptor-cid desc)) prev-cid)
                                   (not= (str (:subnet-id prev-desc)) (str sub-id))))
                (and (nil? prev-desc) (some? (:prev-descriptor-cid desc)))
                (< min-ke exp-min-ke))
            (witness-fail :untrusted-witness-committee :descriptor {:committee-epoch c-ep :min-key-epoch min-ke})

            (or (not= v-from ep-eff)
                (< v-until v-from)
                (> (- v-until v-from) max-val-span))
            (witness-fail :untrusted-witness-committee :descriptor {:valid-from v-from :valid-until v-until})

            (and (= :scheduled-election rkind)
                 (or (< (- ep-eff ep-fin) eff-lead)
                     (< ep-eff ep-nb)))
            (witness-fail :witness-rotation-lead-too-short :descriptor
                          {:epoch-effective ep-eff :epoch-finalized ep-fin :not-before ep-nb})

            (and (= :equivocation-ejection rkind)
                 (< ep-eff (inc ep-fin)))
            (witness-fail :witness-rotation-lead-too-short :descriptor
                          {:epoch-effective ep-eff :epoch-finalized ep-fin})

            (not auth-ok?)
            (witness-fail :untrusted-witness-committee :descriptor {:reason :insufficient-handover-sigs})

            (= :equivocation-ejection rkind)
            (if-not prev-desc
              (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-requires-prev-descriptor})
              (let [eq-res (verify-equivocation-proof (:equivocation-proof desc)
                                                      {:committee (:committee prev-desc)
                                                       :require-pqc-identity? require-pqc-identity?
                                                       :dsa-provider dsa-provider})
                    bad-pk (:bad-pubkey eq-res)
                    expected-surv (vec (remove #(= bad-pk (normalize-witness-pubkey (:pubkey %)))
                                               (:committee prev-desc)))
                    k' (count expected-surv)]
                (cond
                  (not (:ok? eq-res))
                  eq-res

                  (or (< k' 3) (< (count (:committee desc)) 3))
                  (witness-fail :witness-committee-too-small :descriptor
                                {:surviving-size (min k' (count (:committee desc)))})

                  (not= (mapv canonical-candidate-summary (:committee desc))
                        (mapv canonical-candidate-summary expected-surv))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-committee-mismatch})

                  (not= q-thresh (max 2 (long (Math/ceil (/ (* 2.0 (double k')) 3.0)))))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-threshold-mismatch})

                  (or (not= [bad-pk] (mapv normalize-witness-pubkey (:ejected-members desc)))
                      (not= (schema/normalize-hex (:election-seed desc)) (schema/normalize-hex (:election-seed prev-desc))))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-seed-or-members-mismatch})

                  :else
                  (let [ban-epochs (long (:equivocation-ban-epochs eff-pol))
                        ban-entry {:pubkey bad-pk
                                   :operator-id (:operator-id eq-res)
                                   :controller-prefix (:controller-prefix eq-res)
                                   :escrow-cid (:escrow-cid eq-res)
                                   :forfeited-at-epoch ep-fin
                                   :disqualified-until-epoch (+ ep-fin ban-epochs)}]
                    {:ok? true
                     :descriptor (assoc desc :descriptor-cid computed-cid)
                     :quorum-threshold q-thresh
                     :committee expected-surv
                     :disqualified-candidates (conj (vec existing-disqualified) ban-entry)
                     :slashed-record ban-entry
                     :valid-signers (set (:verified-signers out-res))
                     :effects []}))))

            :else ;; :scheduled-election
            (cond
              (or (some? (:equivocation-proof desc))
                  (seq (:ejected-members desc)))
              (witness-fail :untrusted-witness-committee :descriptor {:reason :scheduled-election-has-ejection-fields})

              (some? eligible-pool)
              (let [derived-pool-cid (compute-candidate-pool-cid eligible-pool)
                    el-res (derive-elected-witness-committee
                            eligible-pool
                            {:network-uri net-uri
                             :subnet-id sub-id
                             :final-qc (or final-qc
                                           {:source :validator :verified? true
                                            :epoch ep-fin :qc-hash (:qc-hash desc)})
                             :genesis-cid gen-cid
                             :desired-k (long (:desired-k eff-pol))
                             :min-k (long (:min-k eff-pol))})]
                (cond
                  (not= (schema/normalize-hex (:candidate-pool-cid desc)) derived-pool-cid)
                  (witness-fail :witness-pool-cid-mismatch :descriptor
                                {:expected derived-pool-cid :actual (:candidate-pool-cid desc)})

                  (not (:ok? el-res))
                  el-res

                  (or (not= (mapv canonical-candidate-summary (:committee desc))
                            (mapv canonical-candidate-summary (:committee el-res)))
                      (not= q-thresh (:quorum-threshold el-res))
                      (not= (schema/normalize-hex (:election-seed desc)) (:election-seed el-res)))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :committee-derivation-mismatch})

                  :else
                  {:ok? true
                   :descriptor (assoc desc :descriptor-cid computed-cid)
                   :quorum-threshold q-thresh
                   :committee (:committee desc)
                   :disqualified-candidates (vec existing-disqualified)
                   :valid-signers (into (set (:verified-signers out-res)) (:verified-signers val-res))
                   :effects []}))

              :else
              ;; Chain verification mode where eligible-pool isn't re-evaluated inline; verifies QC hash presence & quorum math
              (let [k (count (:committee desc))
                    exp-q (max 2 (long (Math/ceil (/ (* 2.0 (double k)) 3.0))))]
                (if (or (< k 3)
                        (not= q-thresh exp-q)
                        (not (schema/valid-cid64? (:candidate-pool-cid desc)))
                        (not (schema/valid-cid64? (:qc-hash desc)))
                        (not (schema/valid-cid64? (:election-seed desc))))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :invalid-committee-anchors})
                  {:ok? true
                   :descriptor (assoc desc :descriptor-cid computed-cid)
                   :quorum-threshold q-thresh
                   :committee (:committee desc)
                   :disqualified-candidates (vec existing-disqualified)
                   :valid-signers (into (set (:verified-signers out-res)) (:verified-signers val-res))
                   :effects []})))))))))

(defn verify-committee-descriptor-chain
  "Verifies a chronological vector of chained `:witness/committee-descriptor-v1` maps
   against `ctx`. Rejects gaps, breaks, downgrades, or bad signatures with `:untrusted-witness-committee`."
  [descriptors ctx]
  (if (empty? descriptors)
    (witness-fail :untrusted-witness-committee :descriptor-chain {:reason :empty-chain})
    (loop [rem (vec descriptors)
           prev nil
           disq (vec (:existing-disqualified ctx))
           verified []]
      (if (empty? rem)
        {:ok? true
         :chain verified
         :active-descriptor (peek verified)
         :disqualified-candidates disq
         :effects []}
        (let [d (first rem)
              r (verify-witness-committee-descriptor
                 d prev (assoc ctx :existing-disqualified disq))]
          (if-not (:ok? r)
            r
            (recur (rest rem) (:descriptor r) (:disqualified-candidates r) (conj verified (:descriptor r)))))))))

(defn resolve-committee-descriptor-fork
  "Deterministic equal-`committee-epoch` fork choice (`Axiom M2`):
   1. Verifies both chained descriptors share `(subnet-id, prev-descriptor-cid, committee-epoch)`.
   2. `:equivocation-ejection` beats `:scheduled-election`; same-kind picks lowest `:descriptor-cid`.
   3. Extracts `:equivocation-proofs` for all `>= 2*t - K` conflicting outgoing co-signers."
  [desc-a desc-b prev-desc ctx]
  (let [ra (verify-witness-committee-descriptor desc-a prev-desc ctx)
        rb (verify-witness-committee-descriptor desc-b prev-desc ctx)]
    (cond
      (not (:ok? ra)) ra
      (not (:ok? rb)) rb
      (or (not= (str (:subnet-id desc-a)) (str (:subnet-id desc-b)))
          (not= (schema/normalize-hex (:prev-descriptor-cid desc-a)) (schema/normalize-hex (:prev-descriptor-cid desc-b)))
          (not= (long (:committee-epoch desc-a)) (long (:committee-epoch desc-b))))
      (witness-fail :untrusted-witness-committee :fork-choice {:reason :non-conflicting-scope})

      :else
      (let [da (:descriptor ra)
            db (:descriptor rb)
            ka (:rotation-kind da)
            kb (:rotation-kind db)
            a-wins? (cond
                      (and (= :equivocation-ejection ka) (not= :equivocation-ejection kb)) true
                      (and (= :equivocation-ejection kb) (not= :equivocation-ejection ka)) false
                      :else (neg? (compare (:descriptor-cid da) (:descriptor-cid db))))
            winner (if a-wins? da db)
            loser (if a-wins? db da)
            tuple-a (committee-descriptor-signing-tuple da)
            tuple-b (committee-descriptor-signing-tuple db)
            allowed (set (keep normalize-witness-pubkey (map :pubkey (:committee prev-desc))))
            th-opts (witness-th-opts ctx)
            sigs-a (:verified-entries (principal/verify-threshold allowed tuple-a (:signatures da) 1 th-opts))
            sigs-b (:verified-entries (principal/verify-threshold allowed tuple-b (:signatures db) 1 th-opts))
            both-pks (filter #(contains? sigs-b %) (keys sigs-a))
            eq-proofs (mapv (fn [pk]
                              {:type :committee-descriptor-equivocation
                               :pubkey pk
                               :subnet-id (:subnet-id da)
                               :committee-epoch (:committee-epoch da)
                               :msg1 tuple-a
                               :sig1 (get-in sigs-a [pk :sig])
                               :msg2 tuple-b
                               :sig2 (get-in sigs-b [pk :sig])})
                            both-pks)]
        {:ok? true
         :winner winner
         :loser loser
         :equivocation-proofs eq-proofs
         :effects []}))))

;; =============================================================================
;; 7. Witness Cadence & Split-Budget Batch Quorum Verification (`§2.4`)
;; =============================================================================

(defn witness-bucket-id
  "Deterministic 64-epoch bucket identifier (`quot(witness-epoch, interval)`)."
  ([witness-epoch]
   (witness-bucket-id witness-epoch 64))
  ([witness-epoch interval-epochs]
   (quot (long witness-epoch) (max 1 (long interval-epochs)))))

(defn check-witness-cadence
  "Enforces at most `1` canonical witness batch per `(subnet-id, 64-epoch bucket)` (`Prism L3`):
   idempotent when identical `merkle-root`, fails closed `:witness-cadence-exceeded` when conflicting."
  ([seen-buckets subnet-id witness-epoch merkle-root]
   (check-witness-cadence seen-buckets subnet-id witness-epoch merkle-root 64))
  ([seen-buckets subnet-id witness-epoch merkle-root interval-epochs]
   (let [bucket [subnet-id (witness-bucket-id witness-epoch interval-epochs)]
         mroot (schema/normalize-hex merkle-root)
         existing (get seen-buckets bucket)]
     (cond
       (nil? existing)
       {:ok? true :buckets (assoc (or seen-buckets {}) bucket {:witness-epoch witness-epoch :merkle-root mroot})}

       (and (= (long (:witness-epoch existing)) (long witness-epoch))
            (= (:merkle-root existing) mroot))
       {:ok? true :buckets seen-buckets}

       :else
       (witness-fail :witness-cadence-exceeded :cadence
                     {:subnet-id subnet-id :bucket bucket :existing-epoch (:witness-epoch existing) :incoming-epoch witness-epoch})))))

(defn verify-witness-batch-quorum
  "Verifies a signed `[\"bitecho-subnet-merkle-witness-v1\" subnet-id witness-epoch merkle-root]`
   batch against committee descriptor `desc` with pre-crypto signature-count budgeting (`Axiom L1`)."
  ([subnet-id witness-epoch merkle-root sigs desc]
   (verify-witness-batch-quorum subnet-id witness-epoch merkle-root sigs desc {}))
  ([subnet-id witness-epoch merkle-root sigs desc opts]
   (if-not (and (map? desc) (integer? witness-epoch) (schema/non-blank-string? merkle-root))
     (witness-fail :untrusted-witness-committee :batch-verify {:subnet-id subnet-id})
     (let [q-thresh (long (or (:quorum-threshold desc) 4))
           budget (+ q-thresh 2)]
       (if (or (not (sequential? sigs)) (> (count sigs) budget))
         (witness-fail :witness-signature-budget-exceeded :batch-verify
                       {:sig-count (when (sequential? sigs) (count sigs)) :budget budget})
         (let [w-ep (long witness-epoch)
               v-from (long (or (:valid-from-epoch desc) 0))
               v-until (long (or (:valid-until-epoch desc) -1))]
           (if (or (< w-ep v-from) (> w-ep v-until))
             (witness-fail :mode-b-stale-checkpoint :batch-verify
                           {:witness-epoch w-ep :valid-from v-from :valid-until v-until})
             (let [tuple ["bitecho-subnet-merkle-witness-v1"
                          (str subnet-id)
                          w-ep
                          (schema/normalize-hex merkle-root)]
                   comm-pks (mapv :pubkey (:committee desc))
                   res (principal/verify-threshold comm-pks tuple sigs q-thresh (witness-th-opts opts))
                   valid-n (long (or (:verified-count res) 0))]
               (if (< valid-n q-thresh)
                 (witness-fail :untrusted-witness-committee :batch-verify
                               {:valid-witness-sigs valid-n :required q-thresh})
                 {:ok? true
                  :valid-witness-sigs valid-n
                  :quorum-threshold q-thresh
                  :signers (set (:verified-signers res))
                  :effects []})))))))))

(defn normalize-witness-subnet-id
  "Normalizes `subnet-id` for canonical witness ACL paths (`witness/<norm-subnet-id>/{committee,batch}/<epoch>`).
   Returns lower-cased segment path or `nil` when invalid."
  [subnet-id]
  (when (string? subnet-id)
    (let [s (-> subnet-id str/trim str/lower-case (str/replace #"/+$" ""))]
      (when (and (not (str/blank? s))
                 (not (str/includes? s ".."))
                 (re-matches #"[a-z0-9._-]+(?:/[a-z0-9._-]+)*" s))
        s))))

(defn canonical-witness-committee-path
  "Returns canonical committee pointer path `witness/<norm-subnet-id>/committee/<committee-epoch>`."
  [subnet-id committee-epoch]
  (when-let [norm-sub (normalize-witness-subnet-id subnet-id)]
    (when (and (integer? committee-epoch) (>= (long committee-epoch) 0))
      (str "witness/" norm-sub "/committee/" (long committee-epoch)))))

(defn canonical-witness-batch-path
  "Returns canonical witness batch pointer path `witness/<norm-subnet-id>/batch/<witness-epoch>`."
  [subnet-id witness-epoch]
  (when-let [norm-sub (normalize-witness-subnet-id subnet-id)]
    (when (and (integer? witness-epoch) (>= (long witness-epoch) 0))
      (str "witness/" norm-sub "/batch/" (long witness-epoch)))))

(defn parse-witness-pointer-path
  "Strictly parses canonical lowercase `witness/<norm-subnet-id>/{committee,batch}/<epoch>` paths.
   Rejects non-canonical uppercase, traversal segments, and non-numeric epochs with `nil`."
  [path]
  (when (string? path)
    (when-let [[_ sub kind ep-s]
               (re-matches #"^witness/([a-z0-9._-]+(?:/[a-z0-9._-]+)*)/(committee|batch)/([0-9]+)$"
                           (str/trim path))]
      (when-not (str/includes? sub "..")
        (let [ep (try
                   #?(:clj (Long/parseLong ep-s)
                      :cljs (let [n (js/parseInt ep-s 10)]
                              (when-not (js/isNaN n) n)))
                   (catch #?(:clj Exception :cljs :default) _ nil))]
          (when (some? ep)
            {:kind (keyword kind)
             :subnet-id sub
             :epoch (long ep)}))))))

(defn select-witness-coordinator
  "Deterministically elects the round-robin witness coordinator from `desc :committee`
   for `epoch`, seeded by `:descriptor-cid` and `:subnet-id`."
  [desc epoch]
  (let [members (vec (sort-by #(or (normalize-witness-pubkey (:pubkey %)) "")
                              (or (:committee desc) [])))
        n (count members)]
    (when (and (pos? n) (integer? epoch))
      (let [seed-hex (crypto/sha256-hex
                      (fressian/encode-canonical
                       ["bitecho-witness-coordinator-v1"
                        (or (schema/normalize-hex (:descriptor-cid desc)) "")
                        (or (normalize-witness-subnet-id (:subnet-id desc)) "")]))
            off-prefix (subs seed-hex 0 4)
            off #?(:clj (Integer/parseInt off-prefix 16)
                   :cljs (js/parseInt off-prefix 16))
            idx (mod (+ (long off) (long epoch)) n)]
        (nth members idx)))))

(defn admit-witness-pointer
  "Verifies and admits canonical `witness/<norm-subnet-id>/{committee,batch}/<epoch>` pointers (`W2.4`):
   - Enforces canonical lowercase path syntax & exact subnet match
   - Verifies content-addressed `:blob` bytes against `:pointer/target`
   - For `:committee`: requires validator/governance publisher & valid committee descriptor
   - For `:batch`: requires elected `select-witness-coordinator` authority, 64-epoch cadence guard,
     and PQC witness quorum (`:forbidden-witness-descriptor-publish` / `:witness-cadence-exceeded`)."
  [ptr {:keys [blob prev-desc committee-desc seen-witness-buckets validator-committee
               governance-signers cadence-interval-epochs]
        :as opts}]
  (let [parsed (parse-witness-pointer-path (:pointer/path ptr))
        norm-sub (normalize-witness-subnet-id (:pointer/subnet ptr))
        target-cid (schema/normalize-hex (:pointer/target ptr))
        blob-cid (schema/normalize-hex (or (:blob/cid blob) (:cid blob)))
        blob-bytes (or (:blob/bytes blob) (:bytes blob))
        blob-hash (when (fressian/bytes? blob-bytes)
                    (schema/normalize-hex (crypto/sha256-hex blob-bytes)))]
    (if-not (and (map? ptr)
                 parsed
                 norm-sub
                 (= norm-sub (:subnet-id parsed))
                 (schema/non-blank-string? target-cid)
                 (= target-cid blob-cid)
                 (= target-cid blob-hash))
      (witness-fail :forbidden-witness-descriptor-publish :pointer-admit
                    {:path (:pointer/path ptr) :subnet (:pointer/subnet ptr)})
      (let [decoded (:value (fressian/decode-wire-bounded blob-bytes))
            auth-pk (normalize-witness-pubkey (:pointer/authority ptr))]
        (if-not (and (map? decoded) auth-pk)
          (witness-fail :forbidden-witness-descriptor-publish :pointer-admit {:reason :malformed-payload})
          (case (:kind parsed)
            :committee
            (let [allowed-pubs (into (set (keep normalize-witness-pubkey validator-committee))
                                     (keep normalize-witness-pubkey governance-signers))]
              (if-not (and (contains? allowed-pubs auth-pk)
                           (= norm-sub (normalize-witness-subnet-id (:subnet-id decoded)))
                           (= (:epoch parsed) (long (or (:committee-epoch decoded) -1))))
                (witness-fail :forbidden-witness-descriptor-publish :committee-acl
                              {:authority auth-pk :epoch (:epoch parsed)})
                (let [v-desc (verify-witness-committee-descriptor decoded prev-desc opts)]
                  (if-not (:ok? v-desc)
                    (witness-fail :forbidden-witness-descriptor-publish :committee-verify
                                  {:cause (:error v-desc)})
                    {:ok? true
                     :kind :committee
                     :subnet-id norm-sub
                     :epoch (:epoch parsed)
                     :descriptor decoded
                     :effects []}))))

            :batch
            (let [coord (select-witness-coordinator committee-desc (:epoch parsed))
                  coord-pk (normalize-witness-pubkey (:pubkey coord))]
              (cond
                (or (nil? coord-pk) (not= auth-pk coord-pk))
                (witness-fail :forbidden-witness-descriptor-publish :coordinator-acl
                              {:expected coord-pk :actual auth-pk :epoch (:epoch parsed)})

                (or (not= "bitecho.witness-batch/v1" (:schema decoded))
                    (not= norm-sub (normalize-witness-subnet-id (:subnet-id decoded)))
                    (not= (:epoch parsed) (long (or (:witness-epoch decoded) -1)))
                    (not (schema/non-blank-string? (:merkle-root decoded))))
                (witness-fail :forbidden-witness-descriptor-publish :batch-malformed
                              {:epoch (:epoch parsed)})

                :else
                (let [cad (check-witness-cadence seen-witness-buckets
                                                 norm-sub
                                                 (:epoch parsed)
                                                 (:merkle-root decoded)
                                                 (long (or cadence-interval-epochs 64)))]
                  (if-not (:ok? cad)
                    cad
                    (let [qv (verify-witness-batch-quorum norm-sub
                                                          (:epoch parsed)
                                                          (:merkle-root decoded)
                                                          (:signatures decoded)
                                                          committee-desc
                                                          opts)]
                      (if-not (:ok? qv)
                        qv
                        {:ok? true
                         :kind :batch
                         :subnet-id norm-sub
                         :epoch (:epoch parsed)
                         :merkle-root (schema/normalize-hex (:merkle-root decoded))
                         :seen-witness-buckets (:buckets cad)
                         :effects []}))))))))))))

;; =============================================================================
;; Trust-Root Manifest, Boot Verification, & Mode-B Release-Generation Floors
;; (Consolidated from deleted `bitecho.state.root` in BIP-081 W2)
;; =============================================================================

;; =============================================================================
;; BIP-050 Wave 1a-2: Immutable Trust-Root Carrier, P-UPD-1 Guard, Monotonic
;; `:release-generation` Floor Guard, Single-Use `--lkg-recovery`, & Re-Seed
;; =============================================================================

(def default-mode-b-floor-limits
  "Canonical Mode B floor re-seeding rate limits (`BIP-050 §3.1`)."
  {:max-rebootstrap-per-peer-window 4
   :rebootstrap-window-ms 60000
   :max-tracked-peers 1024})

(def lkg-recovery-marker-spec
  "Contract for single-use operator rollback reset marker `<state-dir>/lkg-recovery.marker` (`Prism L2`).
   Shell executors must write `0600` + `fsync` file + parent-dir `fsync`, consume once ONLY when
   `persisted-gen > active-gen`, and delete atomically upon committed recovery."
  {:marker-filename "lkg-recovery.marker"
   :mode "0600"
   :fsync-file? true
   :fsync-parent-dir? true
   :consume-once? true})

(defn- valid-genesis-committee?
  [gc]
  (let [members (when (map? gc) (:members gc))
        threshold (when (map? gc) (:threshold gc))]
    (and (map? gc)
         (string? (:committee-id gc))
         (not (str/blank? (:committee-id gc)))
         (sequential? members)
         (>= (count members) 1)
         (integer? threshold)
         (>= (long threshold) 1)
         (<= (long threshold) (count members))
         (every? schema/valid-principal? members)
         (= (count members) (count (distinct (map str/lower-case members)))))))

(defn trusted-root-manifest-digest
  "Computes canonical lowercase 64-hex SHA-256 digest of a `:trusted-root-anchors` manifest map
   (excluding `:manifest/sha256` itself)."
  [manifest]
  (let [payload (dissoc (if (map? manifest) manifest {}) :manifest/sha256)]
    (str/lower-case (crypto/sha256-hex (fressian/encode-canonical payload)))))

(defn- diagnose-fail
  [code detail]
  (let [fx (merge {:fx/type :fx/diagnose :code code :last-error code} detail)]
    {:ok? false
     :error code
     :effects [fx]}))

(defn- valid-witness-members?
  [members commercial-operators]
  (let [comm-set (into #{} (map str) (or commercial-operators #{}))]
    (and (vector? members)
         (>= (count members) 3)
         (every? (fn [m]
                   (and (map? m)
                        (string? (:witness/operator-id m))
                        (not (str/blank? (:witness/operator-id m)))
                        (= :non-commercial-independent (:operator-kind m))
                        (= :none (:commercial-affiliation m))
                        (contains? (:disjoint-from-commercial-operators m) :indexer)
                        (contains? (:disjoint-from-commercial-operators m) :relay)
                        (contains? (:disjoint-from-commercial-operators m) :carrier)
                        (not (contains? comm-set (:witness/operator-id m)))
                        (schema/valid-principal? (:pubkey m))))
                 members)
         (let [op-ids (mapv :witness/operator-id members)
               pks (mapv #(str/lower-case (:pubkey %)) members)]
           (and (= (count op-ids) (count (distinct op-ids)))
                (= (count pks) (count (distinct pks))))))))

(defn verify-trusted-root-manifest
  "Verifies an immutable release-bundled `:trusted-root-anchors` carrier (`BIP-050 §2.3`, `Axiom L2`):
   - Validates structure, positive integer `:release-generation`, and SHA-256 match (`:trusted-root-manifest-unavailable`).
   - Enforces whichever-first witness-pin sunset metadata (`:max-days 90`, `:max-epochs 100000`).
   - Enforces `>= 3` distinct non-commercial witness operators disjoint from commercial operators
     (`:untrusted-witness-committee`)."
  ([manifest]
   (verify-trusted-root-manifest manifest nil))
  ([manifest {:keys [expected-digest active-generation commercial-operators]}]
   (let [gen-ctx (or active-generation (:release-generation manifest))]
     (cond
       (not (map? manifest))
       (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})

       (not (and (integer? (:release-generation manifest))
                 (pos? (long (:release-generation manifest)))))
       (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})

       :else
       (let [computed (trusted-root-manifest-digest manifest)
             embedded (:manifest/sha256 manifest)
             exp-str (when (schema/non-blank-str? expected-digest)
                       (str/lower-case (str/trim expected-digest)))
             emb-str (when (schema/non-blank-str? embedded)
                       (str/lower-case (str/trim embedded)))
             sunset (:witness-sunset manifest)
             sunset-ok? (and (map? sunset)
                             (= :whichever-first (:policy sunset))
                             (integer? (:max-days sunset))
                             (<= 1 (long (:max-days sunset)) 90)
                             (integer? (:max-epochs sunset))
                             (<= 1 (long (:max-epochs sunset)) 100000))
             wc (:trusted-witness-committee manifest)
             threshold (long (or (:threshold wc) 0))]
         (cond
           (or (not emb-str)
               (not= emb-str computed)
               (and exp-str (not= exp-str computed)))
           (diagnose-fail :trusted-root-manifest-unavailable
                          {:phase :boot
                           :generation gen-ctx
                           :expected-digest (or exp-str emb-str)
                           :computed-digest computed})

           (or (not sunset-ok?)
               (not (valid-genesis-committee? (:genesis-validator-committee manifest))))
           (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})

           (or (< threshold 2)
               (> threshold (count (:members wc)))
               (not (true? (:operator-independence-certified? wc)))
               (not (valid-witness-members? (:members wc) commercial-operators)))
           (diagnose-fail :untrusted-witness-committee
                          {:phase :boot :generation gen-ctx :threshold threshold})

           :else
           {:ok? true
            :digest computed
            :release-generation (long (:release-generation manifest))
            :manifest manifest
            :effects []}))))))

(defn verify-pupd1-trust-root-update
  "Verifies an incoming `P-UPD-1` release bundle trust-root manifest against `active-manifest` (`Prism L1`, `Axiom L2`):
   - Rejects elapsed whichever-first static-pin sunset (`>= max-days` or `>= max-epochs`) with `:mode-b-witness-pin-sunset-expired`.
   - Rejects missing, corrupt, digest-mismatched, or downgraded (`incoming-gen < active-gen`) manifests
     strictly with `:pupd1-trust-root-mismatch`."
  [active-manifest incoming-manifest {:keys [expected-digest active-generation commercial-operators
                                             elapsed-days-since-pin elapsed-epochs-since-pin]}]
  (let [sunset (or (:witness-sunset active-manifest) {:max-days 90 :max-epochs 100000})
        max-days (long (or (:max-days sunset) 90))
        max-epochs (long (or (:max-epochs sunset) 100000))
        cur-gen (long (or active-generation (:release-generation active-manifest) 1))]
    (cond
      (or (and (integer? elapsed-days-since-pin) (>= (long elapsed-days-since-pin) max-days))
          (and (integer? elapsed-epochs-since-pin) (>= (long elapsed-epochs-since-pin) max-epochs)))
      (diagnose-fail :mode-b-witness-pin-sunset-expired
                     {:phase :pupd1
                      :active-generation cur-gen
                      :elapsed-days elapsed-days-since-pin
                      :elapsed-epochs elapsed-epochs-since-pin})

      (not (map? incoming-manifest))
      (diagnose-fail :pupd1-trust-root-mismatch
                     {:phase :pupd1 :active-generation cur-gen :incoming-generation nil})

      :else
      (let [v (verify-trusted-root-manifest incoming-manifest
                                            {:expected-digest expected-digest
                                             :active-generation cur-gen
                                             :commercial-operators commercial-operators})]
        (cond
          (not (:ok? v))
          (if (= :untrusted-witness-committee (:error v))
            v
            (diagnose-fail :pupd1-trust-root-mismatch
                           {:phase :pupd1
                            :active-generation cur-gen
                            :incoming-generation (:release-generation incoming-manifest)}))

          (< (long (:release-generation incoming-manifest)) cur-gen)
          (diagnose-fail :pupd1-trust-root-mismatch
                         {:phase :pupd1
                          :active-generation cur-gen
                          :incoming-generation (long (:release-generation incoming-manifest))})

          :else
          {:ok? true
           :digest (:digest v)
           :release-generation (long (:release-generation incoming-manifest))
           :manifest incoming-manifest
           :effects []})))))

(defn check-floor-release-generation
  "Owner reducer for Mode B durable `(leader-term, seq, release-generation)` floors (`Nexus F-1`, `Prism L2`, `BIP-050 §2.5`):
   - Missing floors allow bounded unpaid rebootstrap (`:mode-b-floors-missing-rebootstrap`).
   - `persisted-gen <= active-gen` preserves existing valid floors without spurious reseed,
     and explicitly ignores/refuses `--lkg-recovery` (`:lkg-recovery-ignored-not-rollback`) so stale ops flags
     never wipe valid floors on normal/upgrade boots (`Prism L2`).
   - Unflagged `persisted-gen > active-gen` hard-fails loudly (`:mode-b-floor-release-generation-mismatch`).
   - Flagged `persisted-gen > active-gen` requires `0600` + `fsync` marker hygiene and a verified
     validator `:chain-state-qc`, then resets floors once to `(- qc-epoch staleness)` and marks
     the recovery marker for atomic single-use deletion (`:mode-b-lkg-floor-reset`)."
  [persisted-floors active-generation {:keys [lkg-recovery? chain-state-qc
                                              max-checkpoint-staleness-epochs
                                              marker-mode marker-fsynced?]
                                       :or {lkg-recovery? false
                                            max-checkpoint-staleness-epochs 8}}]
  (let [active-gen (long active-generation)
        persisted-gen (when (map? persisted-floors) (:release-generation persisted-floors))]
    (cond
      (not (and (map? persisted-floors) (integer? persisted-gen)))
      {:ok? true
       :action :missing-floors
       :reseed-required? true
       :consume-marker? false
       :floors {:release-generation active-gen
                :floor-epoch 0
                :pointer-floor 0
                :known-head-floors {}}
       :effects [{:fx/type :fx/diagnose
                  :code :mode-b-floors-missing-rebootstrap
                  :generation active-gen
                  :last-error :floors-missing}]}

      (<= (long persisted-gen) active-gen)
      (let [p-gen (long persisted-gen)
            floors' (assoc persisted-floors :release-generation active-gen)
            fx (if (true? lkg-recovery?)
                 [{:fx/type :fx/diagnose
                   :code :lkg-recovery-ignored-not-rollback
                   :generation active-gen
                   :persisted-generation p-gen
                   :last-error :not-a-rollback}]
                 [])]
        {:ok? true
         :action :preserved
         :reseed-required? false
         :consume-marker? false
         :floors floors'
         :effects fx})

      (not (true? lkg-recovery?))
      (diagnose-fail :mode-b-floor-release-generation-mismatch
                     {:generation active-gen
                      :persisted-generation (long persisted-gen)
                      :last-error :release-generation-mismatch})

      (or (not= "0600" marker-mode)
          (not (true? marker-fsynced?)))
      (diagnose-fail :lkg-recovery-marker-unhygienic
                     {:generation active-gen
                      :persisted-generation (long persisted-gen)
                      :marker-mode marker-mode
                      :marker-fsynced? marker-fsynced?
                      :last-error :marker-unhygienic})

      (not (and (map? chain-state-qc)
                (true? (:verified? chain-state-qc))
                (integer? (:finalized-epoch chain-state-qc))
                (not (neg? (long (:finalized-epoch chain-state-qc))))))
      (diagnose-fail :mode-b-lkg-recovery-qc-missing
                     {:generation active-gen
                      :persisted-generation (long persisted-gen)
                      :last-error :qc-missing})

      :else
      (let [p-gen (long persisted-gen)
            qc-ep (long (:finalized-epoch chain-state-qc))
            staleness (long (max 0 (long (or max-checkpoint-staleness-epochs 8))))
            new-floor (max 0 (- qc-ep staleness))]
        {:ok? true
         :action :lkg-reset
         :reseed-required? true
         :consume-marker? true
         :marker-spec lkg-recovery-marker-spec
         :floors {:release-generation active-gen
                  :floor-epoch new-floor
                  :pointer-floor new-floor
                  :known-head-floors {}
                  :recovered-from-gen p-gen}
         :effects [{:fx/type :fx/diagnose
                    :code :mode-b-lkg-floor-reset
                    :generation active-gen
                    :persisted-generation p-gen
                    :recovered-floor-epoch new-floor}]}))))

(defn plan-mode-b-floor-reseed
  "Sliding-window unpaid cold-floor rebootstrap rate limiter (`BIP-050 §2.5`, `Prism F-2`, `Axiom L3`).
   Enforces `[:max-rebootstrap-per-peer-window <= 4, :rebootstrap-window-ms >= 60000ms]`,
   drops future timestamps, prunes expired entries across all peers, and bounds tracker cardinality."
  ([reseed-tracker peer-key now-ms active-generation]
   (plan-mode-b-floor-reseed reseed-tracker peer-key now-ms active-generation nil))
  ([reseed-tracker peer-key now-ms active-generation limits]
   (let [max-per-win (min (long (:max-rebootstrap-per-peer-window default-mode-b-floor-limits))
                          (max 1 (long (or (:max-rebootstrap-per-peer-window limits)
                                           (:max-rebootstrap-per-peer-window default-mode-b-floor-limits)))))
         win-ms (max (long (:rebootstrap-window-ms default-mode-b-floor-limits))
                     (long (or (:rebootstrap-window-ms limits)
                               (:rebootstrap-window-ms default-mode-b-floor-limits))))
         max-peers (min (long (:max-tracked-peers default-mode-b-floor-limits))
                        (max 1 (long (or (:max-tracked-peers limits)
                                         (:max-tracked-peers default-mode-b-floor-limits)))))
         now (long now-ms)
         cutoff (- now win-ms)
         keep-in-win (fn [ts-coll]
                       (vec (filter #(let [t (long %)] (and (>= t cutoff) (<= t now))) ts-coll)))
         cleaned (reduce-kv (fn [acc p ts-coll]
                              (let [kept (keep-in-win ts-coll)]
                                (if (seq kept) (assoc acc p kept) acc)))
                            {}
                            (or reseed-tracker {}))
         prior (get cleaned peer-key [])
         gen (long (or active-generation 1))]
     (if (< (count prior) max-per-win)
       (let [updated (assoc cleaned peer-key (conj prior now))
             bounded (if (> (count updated) max-peers)
                       (into {} (take-last max-peers (sort-by #(apply max 0 (val %)) updated)))
                       updated)]
         {:ok? true
          :tracker bounded
          :effects [{:fx/type :fx/diagnose
                     :code :mode-b-floor-reseed
                     :phase :accepted
                     :peer peer-key
                     :generation gen
                     :last-error nil}]})
       {:ok? false
        :error :mode-b-floor-reseed-rate-limited
        :tracker cleaned
        :effects [{:fx/type :fx/diagnose
                   :code :mode-b-floor-reseed-rate-limited
                   :phase :aborted
                   :peer peer-key
                   :generation gen
                   :last-error :rate-limited}]}))))

;; =============================================================================
;; 5. W2.1 Embedded Trust-Root Carrier, Boot Gate, Pre-Swap P-UPD-1, & App-Release Bind
;; =============================================================================

(def ^:private wire-marker-prefix
  (str "__BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__:"))

(def ^:private wire-marker-suffix
  (str ":__END_BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__"))

(def ^:private wire-marker-regex
  (re-pattern (str wire-marker-prefix "([0-9a-fA-F]+)" wire-marker-suffix)))

(defn encode-bundle-trusted-root-marker
  "Encodes a `:trusted-root-anchors` manifest map into an unambiguous ASCII hex wire marker
   preserved verbatim across JVM uberjars and ClojureScript `:advanced` Node/Browser bundles."
  [manifest]
  (let [hx (str/lower-case (fressian/bytes->hex (fressian/utf8->bytes (pr-str manifest))))]
    (str wire-marker-prefix hx wire-marker-suffix)))

(defn- decode-wire-hex-manifest
  [hex-str]
  (try
    (when (and (string? hex-str)
               (pos? (count hex-str))
               (even? (count hex-str))
               (re-matches #"^[0-9a-fA-F]+$" hex-str))
      (let [txt (fressian/bytes->utf8 (fressian/hex->bytes (str/lower-case hex-str)))
            parsed (fressian/read-edn-bounded txt)]
        (when (map? parsed) parsed)))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn extract-bundle-trusted-root-manifest
  "Extracts the single embedded `:trusted-root-anchors` manifest from raw bundle text or bytes.
   Fails closed on missing (`0` matches), ambiguous (`> 1` matches), or corrupt wire markers."
  [payload]
  (let [txt (cond
              (string? payload) payload
              (fressian/bytes? payload) (try (fressian/bytes->utf8 payload)
                                             (catch #?(:clj Exception :cljs :default) _ nil))
              :else nil)]
    (if-not (string? txt)
      (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :unreadable-bundle-payload})
      (let [matches (vec (re-seq wire-marker-regex txt))
            distinct-hexes (vec (distinct (map #(str/lower-case (second %)) matches)))]
        (cond
          (empty? matches)
          (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :missing-trusted-root-carrier})

          (> (count distinct-hexes) 1)
          (diagnose-fail :pupd1-trust-root-mismatch
                         {:phase :pupd1
                          :cause :ambiguous-trusted-root-carrier
                          :match-count (count matches)
                          :distinct-count (count distinct-hexes)})

          :else
          (if-let [m (decode-wire-hex-manifest (first distinct-hexes))]
            {:ok? true :manifest m :effects []}
            (diagnose-fail :pupd1-trust-root-mismatch
                           {:phase :pupd1 :cause :corrupt-trusted-root-carrier})))))))

(def bundled-trusted-root-wire
  "Compile-time ASCII hex wire carrier generated from `resources/trusted-root-anchors.edn`."
  (rm/bundled-trusted-root-wire-literal))

(def bundled-trusted-root-manifest
  "Release-bundled `:trusted-root-anchors` manifest parsed identically at load time across JVM and CLJS."
  (:manifest (extract-bundle-trusted-root-manifest bundled-trusted-root-wire)))

(def bundled-trusted-root-digest
  "SHA-256 hex digest of `bundled-trusted-root-manifest`."
  (:manifest/sha256 bundled-trusted-root-manifest))

(defn verify-boot-trusted-root
  "W2.1 boot verifier for `:trusted-root-anchors` (`BIP-050 §2.3`, `Axiom seq 2681 M1`).
   Verifies `manifest` (or the decoded `bundled-trusted-root-wire` carrier when omitted)
   against `verify-trusted-root-manifest`, failing closed with counted `:trusted-root-manifest-unavailable`
   or `:untrusted-witness-committee` and safe `.lkg` retention metadata.
   `:config` and `:override` sources MUST supply an explicit `:expected-digest` or explicit
   `:allow-unpinned-override? true` (never silent in prod; emits counted warning diagnostic)."
  ([opts]
   (let [m (if (contains? opts :manifest)
             (:manifest opts)
             (:manifest (extract-bundle-trusted-root-manifest bundled-trusted-root-wire)))]
     (verify-boot-trusted-root m opts)))
  ([manifest {:keys [expected-digest active-generation commercial-operators
                     source has-lkg? allow-unpinned-override?]
              :or {source :bundled
                   allow-unpinned-override? false}}]
   (let [override-source? (contains? #{:config :override} source)
         explicit-exp (when (schema/non-blank-str? expected-digest)
                        (str/lower-case (str/trim expected-digest)))
         lkg? (boolean has-lkg?)
         lkg-act (if lkg? :retain-lkg :fail-closed)]
     (if (and override-source?
              (nil? explicit-exp)
              (not (true? allow-unpinned-override?)))
       (-> (diagnose-fail :trusted-root-manifest-unavailable
                          {:phase :boot
                           :source source
                           :cause :unpinned-trusted-root-override-rejected
                           :lkg-available? lkg?
                           :lkg-recovery-action lkg-act})
           (assoc :source source
                  :lkg-available? lkg?
                  :lkg-recovery-action lkg-act))
       (let [exp (or explicit-exp
                     (when (contains? #{:bundled :disk :classpath} source)
                       bundled-trusted-root-digest))
             unpinned-ovr? (boolean (and override-source? (nil? explicit-exp) (true? allow-unpinned-override?)))
             res (verify-trusted-root-manifest
                  manifest
                  (cond-> {}
                    exp (assoc :expected-digest exp)
                    active-generation (assoc :active-generation active-generation)
                    commercial-operators (assoc :commercial-operators commercial-operators)))]
         (if (:ok? res)
           (cond-> (assoc res
                          :source source
                          :lkg-available? lkg?
                          :unpinned-override? unpinned-ovr?)
             unpinned-ovr?
             (update :effects (fnil conj [])
                     {:fx/type :fx/diagnose
                      :code :trusted-root-unpinned-override-active
                      :severity :warn
                      :phase :boot
                      :source source
                      :digest (:digest res)}))
           (-> res
               (assoc :source source
                      :lkg-available? lkg?
                      :lkg-recovery-action lkg-act)
               (update-in [:effects 0] merge
                          {:phase :boot
                           :source source
                           :lkg-available? lkg?
                           :lkg-recovery-action lkg-act}))))))))

(defn plan-pupd1-pre-swap-trust-root-check
  "Pre-swap P-UPD-1 verifier run inside the live process BEFORE replacing active binary/bundle/JAR on disk
   or reloading Browser (`W2.1`). Accepts an incoming manifest map OR raw bundle text/bytes containing the
   embedded carrier and preserves active artifact + `.lkg` on `:pupd1-trust-root-mismatch` or sunset."
  ([active-manifest incoming-manifest-or-carrier]
   (plan-pupd1-pre-swap-trust-root-check active-manifest incoming-manifest-or-carrier nil))
  ([active-manifest incoming-manifest-or-carrier opts]
   (let [cur-manifest (or active-manifest bundled-trusted-root-manifest)
         extracted (cond
                     (map? incoming-manifest-or-carrier)
                     {:ok? true :manifest incoming-manifest-or-carrier}

                     (or (string? incoming-manifest-or-carrier)
                         (fressian/bytes? incoming-manifest-or-carrier))
                     (extract-bundle-trusted-root-manifest incoming-manifest-or-carrier)

                     :else
                     (diagnose-fail :pupd1-trust-root-mismatch
                                    {:phase :pupd1
                                     :active-generation (:release-generation cur-manifest)
                                     :cause :missing-incoming-manifest}))]
     (if-not (:ok? extracted)
       (-> extracted
           (assoc :preserve-active? true
                  :preserve-lkg? true)
           (update-in [:effects 0] merge {:phase :pupd1 :preserve-active? true :preserve-lkg? true}))
       (let [res (verify-pupd1-trust-root-update cur-manifest (:manifest extracted) opts)]
         (if (:ok? res)
           (assoc res :preserve-lkg? true)
           (-> res
               (assoc :preserve-active? true
                      :preserve-lkg? true)
               (update-in [:effects 0] merge {:phase :pupd1 :preserve-active? true :preserve-lkg? true}))))))))

(defn- get-any-key
  [m & ks]
  (when (map? m)
    (some (fn [k] (when (contains? m k) (get m k))) ks)))

(defn verify-app-release-bound-trust-root
  "Binds Browser trust-root manifest digest and `:release-generation` to verified `app_release` CID (`W2.1`).
   Enforces consistency between `app-release` metadata (`:release-cid`, `:trusted-root-digest`,
   `:release-generation`) and `incoming-manifest`, failing closed with `:pupd1-trust-root-mismatch` (or
   `:trusted-root-manifest-unavailable` in `:boot` mode)."
  [active-manifest app-release incoming-manifest
   {:keys [expected-release-cid computed-release-cid commercial-operators
           elapsed-days-since-pin elapsed-epochs-since-pin mode require-bound?]
    :or {mode :pupd1}}]
  (let [cur-manifest (or active-manifest bundled-trusted-root-manifest)
        decl-cid (some-> (get-any-key app-release :release-cid "release_cid" "release-cid")
                         str str/trim str/lower-case)
        comp-cid (some-> computed-release-cid str str/trim str/lower-case)
        exp-cid (some-> expected-release-cid str str/trim str/lower-case)
        eff-rel-cid (or comp-cid decl-cid)
        decl-digest (some-> (get-any-key app-release :trusted-root-digest "trusted_root_digest" "trusted-root-digest")
                            str str/trim str/lower-case)
        decl-gen (get-any-key app-release :release-generation "release_generation" "release-generation")
        inc-manifest (or incoming-manifest
                         (get-any-key app-release
                                      :trusted-root-manifest "trusted_root_manifest" "trusted-root-manifest"
                                      :trusted-root-anchors "trusted_root_anchors" "trusted-root-anchors")
                         (when (= mode :boot) cur-manifest))
        err-code (if (= mode :boot) :trusted-root-manifest-unavailable :pupd1-trust-root-mismatch)]
    (cond
      (and (some? exp-cid) (not= exp-cid eff-rel-cid))
      (diagnose-fail err-code {:phase mode
                               :cause :app-release-cid-mismatch
                               :expected-release-cid exp-cid
                               :actual-release-cid eff-rel-cid})

      (and comp-cid decl-cid (not= comp-cid decl-cid))
      (diagnose-fail err-code {:phase mode
                               :cause :app-release-cid-mismatch
                               :expected-release-cid comp-cid
                               :actual-release-cid decl-cid})

      (and require-bound? (or (str/blank? decl-digest) (not (integer? decl-gen))))
      (diagnose-fail err-code {:phase mode :cause :missing-bound-trust-root-metadata})

      (and (some? decl-gen) (not (and (integer? decl-gen) (pos? (long decl-gen)))))
      (diagnose-fail err-code {:phase mode :cause :invalid-bound-release-generation})

      :else
      (let [base-res (if (= mode :boot)
                       (verify-boot-trusted-root
                        inc-manifest
                        {:expected-digest (or decl-digest bundled-trusted-root-digest)
                         :commercial-operators commercial-operators})
                       (plan-pupd1-pre-swap-trust-root-check
                        cur-manifest
                        inc-manifest
                        {:expected-digest decl-digest
                         :commercial-operators commercial-operators
                         :elapsed-days-since-pin elapsed-days-since-pin
                         :elapsed-epochs-since-pin elapsed-epochs-since-pin}))]
        (cond
          (not (:ok? base-res))
          base-res

          (and decl-digest (not= decl-digest (:digest base-res)))
          (diagnose-fail err-code {:phase mode
                                   :cause :bound-trust-root-digest-mismatch
                                   :expected-digest decl-digest
                                   :actual-digest (:digest base-res)})

          (and (some? decl-gen) (not= (long decl-gen) (long (:release-generation base-res))))
          (diagnose-fail err-code {:phase mode
                                   :cause :bound-release-generation-mismatch
                                   :expected-generation (long decl-gen)
                                   :actual-generation (long (:release-generation base-res))})

          :else
          (assoc base-res
                 :app-release-cid eff-rel-cid
                 :trusted-root-digest (:digest base-res)))))))

(defn plan-non-crash-loop-lkg-fallback
  "Non-crash-loop guard for automatic `.lkg` fallback (`Prism seq 51 L2`, `W2.3`).
   When an upgrade increased persisted `:mode-b-floors :release-generation` above `.lkg`
   `lkg-generation`, automatic `.lkg` fallback without validated `--lkg-recovery`
   MUST NOT loop restarting `.lkg` (which would hit `:mode-b-floor-release-generation-mismatch`
   forever). Returns `{:ok? false :halt-crash-loop? true :quarantine-lkg? true :recovery-required? true}`."
  [persisted-floors lkg-generation opts]
  (let [lkg-gen (long (or lkg-generation 0))
        res (check-floor-release-generation persisted-floors lkg-gen opts)]
    (if (:ok? res)
      res
      (let [p-gen (when (map? persisted-floors) (:release-generation persisted-floors))]
        (if (= :mode-b-floor-release-generation-mismatch (:error res))
          {:ok? false
           :error :mode-b-floor-release-generation-mismatch
           :halt-crash-loop? true
           :quarantine-lkg? true
           :recovery-required? true
           :persisted-generation p-gen
           :lkg-generation lkg-gen
           :effects [{:fx/type :fx/diagnose
                      :code :mode-b-lkg-rollback-blocked
                      :phase :pupd1
                      :generation lkg-gen
                      :persisted-generation p-gen
                      :last-error :mode-b-floor-release-generation-mismatch}]}
          (assoc res :halt-crash-loop? true :recovery-required? true))))))

