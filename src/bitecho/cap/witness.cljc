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
            [clojure.string :as str])
  #?(:clj (:import [java.util HexFormat])))

;; =============================================================================
;; 1. Constants, Defaults & SCI Bond Slash Puzzle (`0` State Machine Edits)
;; =============================================================================

(def ^:const ed25519-spki-prefix-hex
  "X.509 SPKI DER hex prefix for raw 32-byte Ed25519 public keys."
  "302a300506032b6570032100")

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

(defn- fast-hex->bytes
  "Decodes valid hex string into exact bytes without regex backtracking."
  [s]
  (when (string? s)
    (let [t (str/trim s)
          n (count t)]
      (when (and (pos? n) (even? n))
        #?(:clj (try (.parseHex (HexFormat/of) t)
                     (catch IllegalArgumentException _ nil))
           :cljs (let [out (js/Uint8Array. (bit-shift-right n 1))]
                   (loop [i 0 j 0]
                     (if (>= i n)
                       out
                       (let [c1 (.charCodeAt t i)
                             c2 (.charCodeAt t (inc i))
                             h1 (cond (<= 48 c1 57) (- c1 48)
                                      (<= 97 c1 102) (- c1 87)
                                      (<= 65 c1 70) (- c1 55)
                                      :else -1)
                             h2 (cond (<= 48 c2 57) (- c2 48)
                                      (<= 97 c2 102) (- c2 87)
                                      (<= 65 c2 70) (- c2 55)
                                      :else -1)]
                         (when (and (>= h1 0) (>= h2 0))
                           (aset out j (bit-or (bit-shift-left h1 4) h2))
                           (recur (+ i 2) (inc j))))))))))))

(defn- normalize-hex
  [x]
  (cond
    (string? x) (str/lower-case (str/trim x))
    (fressian/bytes? x) (str/lower-case (basalt/bytes->hex x))
    :else nil))

(defn normalize-witness-pubkey
  "Normalizes an Ed25519 (raw 32 B / SPKI 44 B) or ML-DSA-65 (raw 1952 B / SPKI 1974 B)
   public key to lowercase SPKI hex. Returns `nil` for invalid encodings."
  [pk]
  (when-let [s (normalize-hex pk)]
    (let [len (count s)]
      (cond
        (and (= 88 len)
             (str/starts-with? s ed25519-spki-prefix-hex)
             (ascii-hex-string? s))
        s

        (and (= 64 len)
             (ascii-hex-string? s))
        (str ed25519-spki-prefix-hex s)

        (and (= (* 2 pqc/mldsa65-spki-pk-bytes) len)
             (str/starts-with? s principal/mldsa65-spki-prefix-hex)
             (ascii-hex-string? s))
        s

        (and (= (* 2 pqc/mldsa65-pk-bytes) len)
             (ascii-hex-string? s))
        (str principal/mldsa65-spki-prefix-hex s)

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

(defn- coerce-sig-bytes
  [sig]
  (cond
    (fressian/bytes? sig) sig
    (string? sig) (fast-hex->bytes sig)
    (and (map? sig) (:sig sig)) (fast-hex->bytes (:sig sig))
    :else nil))

(defn sign-canonical-witness
  "Signs canonical Fressian bytes of `tuple` with either `:ed25519` or `:mldsa65` keypair."
  ([kp tuple]
   (sign-canonical-witness kp tuple nil))
  ([kp tuple dsa-provider]
   (let [alg (or (:alg kp)
                 (when (pqc-witness-pubkey? (or (:pub-hex kp) (:public kp))) :mldsa65)
                 :ed25519)
         msg-bytes (crypto/canonical-signing-bytes tuple)]
     (if (= :mldsa65 alg)
       (let [prov (or dsa-provider (pqc/default-mldsa65-provider))
             res (pqc/mldsa65-sign prov (:private kp) msg-bytes)]
         (if (:ok? res)
           (str/lower-case (basalt/bytes->hex (:signature res)))
           (throw (ex-info "ML-DSA-65 witness signing failed" res))))
       (str/lower-case (basalt/bytes->hex (crypto/sign (:private kp) msg-bytes)))))))

(defn- verify-norm-bytes-witness
  [norm-pk msg-bytes sig {:keys [require-pqc-identity? dsa-provider]}]
  (let [sig-bytes (coerce-sig-bytes sig)]
    (cond
      (or (nil? norm-pk) (nil? sig-bytes) (not (fressian/bytes? msg-bytes)))
      false

      (= (* 2 pqc/mldsa65-spki-pk-bytes) (count norm-pk))
      (let [raw-pk-bytes (fast-hex->bytes (subs norm-pk (count principal/mldsa65-spki-prefix-hex)))]
        (boolean
         (and (fressian/bytes? raw-pk-bytes)
              (= pqc/mldsa65-pk-bytes (fressian/count-bytes raw-pk-bytes))
              (= pqc/mldsa65-sig-bytes (fressian/count-bytes sig-bytes))
              (:ok? (pqc/mldsa65-verify (or dsa-provider (pqc/default-mldsa65-provider))
                                        raw-pk-bytes
                                        msg-bytes
                                        sig-bytes)))))

      (true? require-pqc-identity?)
      false

      :else
      (try
        (boolean (crypto/verify norm-pk msg-bytes sig-bytes))
        (catch #?(:clj Throwable :cljs :default) _ false)))))

(defn verify-canonical-bytes-witness
  "Verifies pre-encoded canonical signing bytes against `pubkey` (`Ed25519` or `ML-DSA-65`).
   Strips optional ML-DSA-65 SPKI header so both JDK and Noble JS providers verify identically."
  ([pubkey msg-bytes sig]
   (verify-canonical-bytes-witness pubkey msg-bytes sig {}))
  ([pubkey msg-bytes sig opts]
   (verify-norm-bytes-witness (normalize-witness-pubkey pubkey) msg-bytes sig opts)))

(defn verify-canonical-witness
  "Verifies signature over `tuple` canonical Fressian bytes against `pubkey`."
  ([pubkey tuple sig]
   (verify-canonical-witness pubkey tuple sig {}))
  ([pubkey tuple sig opts]
   (verify-norm-bytes-witness (normalize-witness-pubkey pubkey) (crypto/canonical-signing-bytes tuple) sig opts)))

(defn- count-valid-witness-sigs
  [sigs allowed-pubkeys tuple {:keys [require-pqc-identity? dsa-provider]}]
  (let [allowed (set (keep normalize-witness-pubkey allowed-pubkeys))
        msg-bytes (crypto/canonical-signing-bytes tuple)
        eff-dsa (or dsa-provider (pqc/default-mldsa65-provider))
        v-opts {:require-pqc-identity? require-pqc-identity?
                :dsa-provider eff-dsa}
        raw-entries (cond
                      (map? sigs) (mapv (fn [[k v]] {:pubkey k :sig v}) sigs)
                      (sequential? sigs) sigs
                      :else [])
        candidates (loop [xs raw-entries
                          seen-pks #{}
                          acc []]
                     (if (empty? xs)
                       acc
                       (let [entry (first xs)
                             raw-pk (or (:pubkey entry) (:signer-pk entry) (when (vector? entry) (first entry)))
                             sig (or (:sig entry) (when (vector? entry) (second entry)))
                             canon-pk (normalize-witness-pubkey raw-pk)]
                         (if (and canon-pk
                                  (contains? allowed canon-pk)
                                  (not (contains? seen-pks canon-pk)))
                           (recur (rest xs) (conj seen-pks canon-pk) (conj acc {:canon-pk canon-pk :sig sig}))
                           (recur (rest xs) seen-pks acc)))))
        verified (if #?(:clj (> (count candidates) 1) :cljs false)
                   #?(:clj (let [head (first candidates)
                                 futs (mapv (fn [item]
                                              (future
                                                (when (verify-norm-bytes-witness (:canon-pk item) msg-bytes (:sig item) v-opts)
                                                  item)))
                                            (rest candidates))
                                 head-ok (when (verify-norm-bytes-witness (:canon-pk head) msg-bytes (:sig head) v-opts)
                                           head)]
                             (into (if head-ok [head-ok] []) (keep deref) futs))
                      :cljs candidates)
                   (filterv #(verify-norm-bytes-witness (:canon-pk %) msg-bytes (:sig %) v-opts) candidates))]
    (reduce (fn [acc {:keys [canon-pk sig]}]
              (-> acc
                  (update :seen conj canon-pk)
                  (assoc-in [:valid-entries canon-pk] {:pubkey canon-pk :sig sig :tuple tuple})))
            {:seen #{} :valid-entries {}}
            verified)))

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
  ([policy {:keys [governance prev-params finalized-epoch min-activation-lead
                   require-pqc-identity? dsa-provider]}]
   (if-not (map? policy)
     (witness-fail :invalid-witness-election-params :governance {})
     (let [gov-signers (set (keep normalize-witness-pubkey (:signers governance)))
           thresh (long (or (:threshold governance)
                            (max 1 (long (Math/ceil (* (/ 2.0 3.0) (max 1 (count gov-signers))))))))
           tuple (witness-election-params-signing-tuple policy)
           sig-res (count-valid-witness-sigs (:signatures policy) gov-signers tuple
                                             {:require-pqc-identity? require-pqc-identity?
                                              :dsa-provider dsa-provider})
           valid-cnt (count (:seen sig-res))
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
                    (normalize-hex (:pubkey cand)))]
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

(defn sign-witness-candidate
  "Signs a witness candidate descriptor with `kp` (`:ed25519` or `:mldsa65`)."
  ([cand kp]
   (sign-witness-candidate cand kp nil))
  ([cand kp dsa-provider]
   (let [norm-pk (normalize-witness-pubkey (or (:pubkey cand) (:pub-hex kp) (:public kp)))
         c' (assoc cand :pubkey norm-pk)
         sig (sign-canonical-witness kp (candidate-signing-tuple c') dsa-provider)]
     (assoc c' :sig sig))))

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
                 (= (normalize-hex (:puzzle-hash esc)) (slash-puzzle-cid))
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
      (normalize-hex raw-digest))))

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
      (normalize-hex qc-hash)
      (normalize-hex genesis-cid)]))))

(defn compute-witness-ticket
  "Computes delimiter-free canonical sortition score (`Vector L2`):
   `SHA-256(encode-canonical [\"bitecho-witness-ticket-v1\" seed norm-pubkey operator-id controller-prefix])`."
  [seed pubkey operator-id controller-prefix]
  (str/lower-case
   (crypto/sha256-hex
    (fressian/encode-canonical
     ["bitecho-witness-ticket-v1"
      (normalize-hex seed)
      (or (normalize-witness-pubkey pubkey) (normalize-hex pubkey))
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
   (normalize-hex (:network-genesis-cid desc))
   (str (:subnet-id desc))
   (:rotation-kind desc)
   (long (or (:committee-epoch desc) 0))
   (when-let [p (:prev-descriptor-cid desc)] (normalize-hex p))
   (normalize-hex (:candidate-pool-cid desc))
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
                (verify-canonical-witness bad-pk m1 s1
                                          {:require-pqc-identity? require-pqc-identity?
                                           :dsa-provider dsa-provider})
                (verify-canonical-witness bad-pk m2 s2
                                          {:require-pqc-identity? require-pqc-identity?
                                           :dsa-provider dsa-provider}))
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
              out-res (when prev-desc
                        (count-valid-witness-sigs sigs outgoing-pks tuple
                                                  {:require-pqc-identity? require-pqc-identity?
                                                   :dsa-provider dsa-provider}))
              val-res (when val-thresh
                        (count-valid-witness-sigs sigs val-pks tuple
                                                  {:require-pqc-identity? require-pqc-identity?
                                                   :dsa-provider dsa-provider}))
              gov-res (when gov-thresh
                        (count-valid-witness-sigs sigs gov-pks tuple
                                                  {:require-pqc-identity? require-pqc-identity?
                                                   :dsa-provider dsa-provider}))
              auth-ok? (or (and prev-desc (>= (count (:seen out-res)) outgoing-thresh))
                           (and val-thresh (>= (count (:seen val-res)) val-thresh))
                           (and gov-thresh (>= (count (:seen gov-res)) gov-thresh)))]
          (cond
            (not (contains? #{:scheduled-election :equivocation-ejection} rkind))
            (witness-fail :untrusted-witness-committee :descriptor {:rotation-kind rkind})

            (or (not= (str net-uri) (str (:network-uri desc)))
                (not= (normalize-hex gen-cid) (normalize-hex (:network-genesis-cid desc)))
                (not (schema/non-blank-string? sub-id)))
            (witness-fail :untrusted-witness-committee :descriptor {:subnet-id sub-id})

            (and (some? (:descriptor-cid desc))
                 (not= (normalize-hex (:descriptor-cid desc)) computed-cid))
            (witness-fail :untrusted-witness-committee :descriptor {:reason :descriptor-cid-mismatch})

            (or (< c-ep 1)
                (and prev-desc (or (<= c-ep (long (:committee-epoch prev-desc)))
                                   (not= (normalize-hex (:prev-descriptor-cid desc)) prev-cid)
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
                      (not= (normalize-hex (:election-seed desc)) (normalize-hex (:election-seed prev-desc))))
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
                     :valid-signers (:seen out-res)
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
                  (not= (normalize-hex (:candidate-pool-cid desc)) derived-pool-cid)
                  (witness-fail :witness-pool-cid-mismatch :descriptor
                                {:expected derived-pool-cid :actual (:candidate-pool-cid desc)})

                  (not (:ok? el-res))
                  el-res

                  (or (not= (mapv canonical-candidate-summary (:committee desc))
                            (mapv canonical-candidate-summary (:committee el-res)))
                      (not= q-thresh (:quorum-threshold el-res))
                      (not= (normalize-hex (:election-seed desc)) (:election-seed el-res)))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :committee-derivation-mismatch})

                  :else
                  {:ok? true
                   :descriptor (assoc desc :descriptor-cid computed-cid)
                   :quorum-threshold q-thresh
                   :committee (:committee desc)
                   :disqualified-candidates (vec existing-disqualified)
                   :valid-signers (into (or (:seen out-res) #{}) (:seen val-res))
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
                   :valid-signers (into (or (:seen out-res) #{}) (:seen val-res))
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
          (not= (normalize-hex (:prev-descriptor-cid desc-a)) (normalize-hex (:prev-descriptor-cid desc-b)))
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
            sigs-a (:valid-entries (count-valid-witness-sigs (:signatures da) allowed tuple-a ctx))
            sigs-b (:valid-entries (count-valid-witness-sigs (:signatures db) allowed tuple-b ctx))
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
         mroot (normalize-hex merkle-root)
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
  ([subnet-id witness-epoch merkle-root sigs desc {:keys [require-pqc-identity? dsa-provider] :as opts}]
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
                          (normalize-hex merkle-root)]
                   comm-pks (mapv :pubkey (:committee desc))
                   res (count-valid-witness-sigs sigs comm-pks tuple
                                                 {:require-pqc-identity? require-pqc-identity?
                                                  :dsa-provider (or dsa-provider (:dsa-provider opts))})
                   valid-n (count (:seen res))]
               (if (< valid-n q-thresh)
                 (witness-fail :untrusted-witness-committee :batch-verify
                               {:valid-witness-sigs valid-n :required q-thresh})
                 {:ok? true
                  :valid-witness-sigs valid-n
                  :quorum-threshold q-thresh
                  :signers (:seen res)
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
                        (or (normalize-hex (:descriptor-cid desc)) "")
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
        target-cid (normalize-hex (:pointer/target ptr))
        blob-cid (normalize-hex (or (:blob/cid blob) (:cid blob)))
        blob-bytes (or (:blob/bytes blob) (:bytes blob))
        blob-hash (when (fressian/bytes? blob-bytes)
                    (normalize-hex (crypto/sha256-hex blob-bytes)))]
    (if-not (and (map? ptr)
                 parsed
                 norm-sub
                 (= norm-sub (:subnet-id parsed))
                 (schema/non-blank-string? target-cid)
                 (= target-cid blob-cid)
                 (= target-cid blob-hash))
      (witness-fail :forbidden-witness-descriptor-publish :pointer-admit
                    {:path (:pointer/path ptr) :subnet (:pointer/subnet ptr)})
      (let [decoded (try (fressian/decode-wire blob-bytes)
                         (catch #?(:clj Exception :cljs :default) _ nil))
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
                         :merkle-root (normalize-hex (:merkle-root decoded))
                         :seen-witness-buckets (:buckets cad)
                         :effects []}))))))))))))
