(ns bitecho.cap.witness
  "BIP-050 Wave 1b (§2): Pure 0-atom Sans-IO Permissionless Rotatable Witness Election,
   Chain-Verified Bond Escrow Checks (`state_machine` `:lock-intent` / `:release-intent`
   + SCI slash puzzle), Equal-Epoch Fork Choice, Bundled Boot Trust-Root Gate & Floor Reseed."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            #?(:clj [bitecho.state.root-manifest :as rm])
            [bitecho.util.platform :as platform]
            [clojure.string :as str])
  #?(:cljs (:require-macros [bitecho.state.root-manifest :as rm])))

(def witness-slash-puzzle-source
  "Pure ChiaLisp-style SCI puzzle constraining candidate `:lock-intent` bonds."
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

(def ^{:doc "Precomputed canonical AST CID of `witness-slash-puzzle-source`."}
  witness-slash-puzzle-cid-hex
  "2782471b2069e60276cc46f50f79eefc58fcfbd3cb1b883ae474c73b41331bc8")

(defn slash-puzzle-cid
  "Returns canonical 64-hex SHA-256 CID of `witness-slash-puzzle-source`."
  []
  witness-slash-puzzle-cid-hex)

(defn- w-fail
  ([code detail] (w-fail code :witness-election detail))
  ([code phase detail]
   {:ok? false :error code
    :effects [(merge {:fx/type :fx/diagnose :code code :phase phase :last-error code :dropped 1} detail)]}))

(defn witness-election-params-signing-tuple "Canonical signing tuple for witness election parameter updates." [params]
  ["bitecho-witness-election-params-v1" (dissoc (if (map? params) params {}) :signatures :sig-alg)])

(defn sign-witness-election-params-policy "Signs a witness election parameter policy map across `signer-kps`." ([payload gov-kps] (sign-witness-election-params-policy payload gov-kps nil))
  ([payload gov-kps dsa-provider]
   (let [tuple (witness-election-params-signing-tuple payload)]
     (assoc payload :signatures
            (mapv (fn [kp]
                    {:pubkey (principal/normalize-witness-pubkey (schema/kget kp :pub-hex :public))
                     :sig (principal/sign-canonical-witness kp tuple dsa-provider)})
                  gov-kps)))))

(defn verify-witness-election-params-policy "Verifies quorum signatures and bounds on a witness election parameter policy." ([policy] (verify-witness-election-params-policy policy {}))
  ([policy {:keys [governance prev-params finalized-epoch min-activation-lead] :as opts}]
   (if-not (map? policy)
     (w-fail :invalid-witness-election-params :governance {})
     (let [gov-signers (set (keep principal/normalize-witness-pubkey (:signers governance)))
           thresh (long (or (:threshold governance)
                            (max 1 (long (platform/ceil (* (/ 2.0 3.0) (max 1 (count gov-signers))))))))
           sig-res (principal/verify-threshold gov-signers (witness-election-params-signing-tuple policy)
                                               (:signatures policy) thresh (principal/witness-th-opts opts))
           valid-cnt (schema/long0 (:verified-count sig-res))
           act-ep (:wave1b-election-activation-epoch policy)
           prev-ep (when (map? prev-params) (:wave1b-election-activation-epoch prev-params))
           eff-lead (max 3 (long (or min-activation-lead 3)))]
       (cond
         (or (empty? gov-signers) (< valid-cnt thresh))
         (w-fail :unauthorized-governance-authority :governance {:valid-sigs valid-cnt :required thresh})
         (not (and (integer? act-ep) (pos? (long act-ep))))
         (w-fail :invalid-witness-election-params :governance {:wave1b-election-activation-epoch act-ep})
         (and (integer? prev-ep) (< (long act-ep) (long prev-ep)))
         (w-fail :witness-activation-non-monotonic :governance {:activation-epoch act-ep :previous-activation-epoch prev-ep})
         (and (integer? finalized-epoch) (< (long act-ep) (+ (long finalized-epoch) eff-lead)))
         (w-fail :witness-activation-backdated :governance {:activation-epoch act-ep :finalized-epoch finalized-epoch :min-lead eff-lead})
         :else {:ok? true :params (dissoc policy :signatures) :wave1b-election-activation-epoch (long act-ep) :effects []})))))

(defn candidate-signing-tuple "Canonical signing tuple for a witness candidate registration." [cand]
  (let [bp (:bond-proof cand)]
    ["bitecho-witness-candidate-v1"
     (str (:network-uri cand))
     (or (principal/normalize-witness-pubkey (:pubkey cand)) (schema/normalize-hex (:pubkey cand)))
     (str (:operator-id cand))
     (str (:controller-prefix cand))
     (:commercial-affiliation cand)
     (vec (sort (map str (:disjoint-from-commercial-operators cand))))
     (:asset bp) (schema/long0 (:amount bp)) (str (:escrow-cid bp))
     (schema/long0 (:locked-until-epoch bp)) (schema/long0 (:registered-epoch cand))]))

(defn- disqualified-candidate? [cand norm-pk norm-ecid target-ep disqualified-candidates]
  (let [op-id (str (:operator-id cand)) ctrl (str (:controller-prefix cand)) ep (schema/long0 target-ep)]
    (boolean
     (some (fn [entry]
             (when (map? entry)
               (and (< ep (schema/long0 (:disqualified-until-epoch entry)))
                    (or (and norm-pk (= norm-pk (principal/normalize-witness-pubkey (:pubkey entry))))
                        (and (seq op-id) (= [op-id ctrl] [(str (:operator-id entry)) (str (:controller-prefix entry))]))
                        (and (seq norm-ecid) (= norm-ecid (str (:escrow-cid entry))))))))
           disqualified-candidates))))

(defn- commercial-capability-conflict? [norm-pk {:keys [commercial-pubkeys commercial-capabilities]}]
  (or (contains? (set (keep principal/normalize-witness-pubkey commercial-pubkeys)) norm-pk)
      (boolean
       (some (fn [cap]
               (and (map? cap) (= :entity/capability (:entity/type cap))
                    (= norm-pk (principal/normalize-witness-pubkey (schema/kget cap :pubkey :owner)))
                    (some #(contains? #{:carrier :relay :indexer} %)
                          (or (:roles cap) (when (:role cap) [(:role cap)])))))
             commercial-capabilities))))

(defn verify-witness-candidate "Verifies bond, operator independence, and signature of a witness candidate." ([cand] (verify-witness-candidate cand {}))
  ([cand {:keys [chain-snapshot policy committee-valid-until-epoch target-epoch
                 used-escrow-cids disqualified-candidates require-pqc-identity? dsa-provider] :as ctx}]
   (let [eff-pol (merge principal/default-witness-election-params (or policy {}))
         norm-pk (principal/normalize-witness-pubkey (:pubkey cand))
         bp (:bond-proof cand)
         ecid (str (:escrow-cid bp))
         esc (get-in chain-snapshot [:escrows ecid])
         pol-bond (if (integer? (:min-witness-bond-ech eff-pol))
                    (long (:min-witness-bond-ech eff-pol))
                    (long (:min-witness-bond-ech principal/default-witness-election-params)))
         min-bond (if (true? (:devnet? eff-pol)) (max 1 pol-bond)
                      (max (long (:min-witness-bond-ech principal/default-witness-election-params)) pol-bond))
         valid-until (long (or committee-valid-until-epoch (:registered-epoch cand) 0))
         disj-set (set (:disjoint-from-commercial-operators cand))]
     (cond
       (or (not (map? cand)) (not= "bitecho.witness-candidate/v1" (:schema cand))
           (not= :witness/candidate (:entity/type cand)) (nil? norm-pk)
           (not (schema/non-blank-string? (:operator-id cand)))
           (not (schema/non-blank-string? (:controller-prefix cand))) (not (map? bp)))
       (w-fail :witness-candidate-sig-invalid :candidate-verify {:pubkey norm-pk})

       (and (true? require-pqc-identity?) (not (principal/pqc-witness-pubkey? norm-pk)))
       (w-fail :witness-pqc-identity-required :candidate-verify {:pubkey norm-pk})

       (not (principal/verify-canonical-witness norm-pk (candidate-signing-tuple cand) (:sig cand)
                                                {:require-pqc-identity? require-pqc-identity? :dsa-provider dsa-provider}))
       (w-fail :witness-candidate-sig-invalid :candidate-verify {:pubkey norm-pk})

       (not (and (= :none (:commercial-affiliation cand))
                 (every? #(contains? disj-set %) #{:carrier :relay :indexer})
                 (not (commercial-capability-conflict? norm-pk ctx))))
       (w-fail :witness-commercial-conflict :candidate-verify {:pubkey norm-pk})

       (contains? (set (map str (or used-escrow-cids #{}))) ecid)
       (w-fail :witness-escrow-already-bound :candidate-verify {:escrow-cid ecid :pubkey norm-pk})

       (disqualified-candidate? cand norm-pk ecid target-epoch disqualified-candidates)
       (w-fail :witness-equivocator-disqualified :candidate-verify {:pubkey norm-pk :escrow-cid ecid})

       (not (and (map? esc) (= :locked (:status esc)) (= :ECHO (:asset bp))
                 (= norm-pk (principal/normalize-witness-pubkey (:payer esc)))
                 (= principal/canonical-witness-slash-sink (principal/normalize-witness-pubkey (:receiver esc)))
                 (not= norm-pk principal/canonical-witness-slash-sink)
                 (= (schema/normalize-hex (:puzzle-hash esc)) (slash-puzzle-cid))
                 (integer? (:amount esc)) (>= (long (:amount esc)) min-bond)
                 (>= (long (:amount esc)) (schema/long0 (:amount bp)))
                 (= (long (:expires-epoch esc)) (long (or (:locked-until-epoch bp) -1)))
                 (> (long (:expires-epoch esc)) valid-until)))
       (w-fail :witness-insufficient-bond :candidate-verify {:pubkey norm-pk :escrow-cid ecid})

       :else {:ok? true :candidate (assoc (principal/canonical-candidate-summary cand) :raw cand)
              :pubkey norm-pk :escrow-cid ecid :effects []}))))

(defn build-verified-candidate-pool "Filters and deduplicates verified witness candidates into a deterministic pool." ([candidates ctx] (build-verified-candidate-pool candidates ctx nil))
  ([candidates ctx {:keys [strict?] :or {strict? true}}]
   (loop [rem (vec candidates) seen-escrows (set (map str (or (:used-escrow-cids ctx) #{}))) accepted []]
     (if (empty? rem)
       (let [sorted (->> accepted (sort-by :pubkey) vec)]
         {:ok? true :pool sorted :candidate-pool-cid (principal/compute-candidate-pool-cid sorted) :used-escrow-cids seen-escrows})
       (let [cand (first rem) ecid (str (get-in cand [:bond-proof :escrow-cid] ""))]
         (if (contains? seen-escrows ecid)
           (w-fail :witness-escrow-already-bound :candidate-pool {:escrow-cid ecid :pubkey (principal/normalize-witness-pubkey (:pubkey cand))})
           (let [res (verify-witness-candidate cand (assoc ctx :used-escrow-cids seen-escrows))]
             (if (:ok? res)
               (recur (rest rem) (conj seen-escrows ecid) (conj accepted cand))
               (if strict? res (recur (rest rem) seen-escrows accepted))))))))))

(defn resolve-committee-descriptor-fork "Deterministically resolves competing verified witness committee descriptors." [desc-a desc-b prev-desc ctx]
  (let [ra (principal/verify-witness-committee-descriptor desc-a prev-desc ctx)
        rb (principal/verify-witness-committee-descriptor desc-b prev-desc ctx)]
    (cond
      (not (:ok? ra)) ra
      (not (:ok? rb)) rb
      (or (not= (str (:subnet-id desc-a)) (str (:subnet-id desc-b)))
          (not= (schema/normalize-hex (:prev-descriptor-cid desc-a)) (schema/normalize-hex (:prev-descriptor-cid desc-b)))
          (not= (long (:committee-epoch desc-a)) (long (:committee-epoch desc-b))))
      (w-fail :untrusted-witness-committee :fork-choice {:reason :non-conflicting-scope})
      :else
      (let [da (:descriptor ra) db (:descriptor rb)
            ka (:rotation-kind da) kb (:rotation-kind db)
            a-wins? (cond (and (= :equivocation-ejection ka) (not= :equivocation-ejection kb)) true
                          (and (= :equivocation-ejection kb) (not= :equivocation-ejection ka)) false
                          :else (neg? (compare (:descriptor-cid da) (:descriptor-cid db))))
            tuple-a (principal/committee-descriptor-signing-tuple da)
            tuple-b (principal/committee-descriptor-signing-tuple db)
            allowed (set (keep principal/normalize-witness-pubkey (map :pubkey (:committee prev-desc))))
            th-opts (principal/witness-th-opts ctx)
            sigs-a (:verified-entries (principal/verify-threshold allowed tuple-a (:signatures da) 1 th-opts))
            sigs-b (:verified-entries (principal/verify-threshold allowed tuple-b (:signatures db) 1 th-opts))
            both-pks (filter #(contains? sigs-b %) (keys sigs-a))]
        {:ok? true
         :winner (if a-wins? da db)
         :loser (if a-wins? db da)
         :equivocation-proofs (mapv (fn [pk]
                                      {:type :committee-descriptor-equivocation :pubkey pk
                                       :subnet-id (:subnet-id da) :committee-epoch (:committee-epoch da)
                                       :msg1 tuple-a :sig1 (get-in sigs-a [pk :sig])
                                       :msg2 tuple-b :sig2 (get-in sigs-b [pk :sig])})
                                    both-pks)
         :effects []}))))

(defn normalize-witness-subnet-id "Normalizes a witness subnet identifier to lowercase trimmed form." [subnet-id]
  (when (string? subnet-id)
    (let [s (-> subnet-id str/trim str/lower-case (str/replace #"/+$" ""))]
      (when (and (not (str/blank? s)) (not (str/includes? s "..")) (re-matches #"[a-z0-9._-]+(?:/[a-z0-9._-]+)*" s))
        s))))

(defn canonical-witness-committee-path "Returns canonical `witness/<subnet>/committee/<gen>` pointer path." [subnet-id committee-epoch]
  (when-let [norm-sub (normalize-witness-subnet-id subnet-id)]
    (when (and (integer? committee-epoch) (>= (long committee-epoch) 0))
      (str "witness/" norm-sub "/committee/" (long committee-epoch)))))

(defn canonical-witness-batch-path "Returns canonical `witness/<subnet>/batch/<epoch>` pointer path." [subnet-id witness-epoch]
  (when-let [norm-sub (normalize-witness-subnet-id subnet-id)]
    (when (and (integer? witness-epoch) (>= (long witness-epoch) 0))
      (str "witness/" norm-sub "/batch/" (long witness-epoch)))))

(defn parse-witness-pointer-path "Parses a canonical witness committee or batch pointer path." [path]
  (when (string? path)
    (when-let [[_ sub kind ep-s] (re-matches #"^witness/([a-z0-9._-]+(?:/[a-z0-9._-]+)*)/(committee|batch)/([0-9]+)$" (str/trim path))]
      (when-not (str/includes? sub "..")
        (when-let [ep (platform/parse-long ep-s 10)]
          {:kind (keyword kind) :subnet-id sub :epoch (long ep)})))))

(defn select-witness-coordinator "Deterministically selects the witness coordinator for `epoch`." [desc epoch]
  (let [members (vec (sort-by #(or (principal/normalize-witness-pubkey (:pubkey %)) "") (or (:committee desc) [])))
        n (count members)]
    (when (and (pos? n) (integer? epoch))
      (let [seed-hex (crypto/sha256-hex
                      (fressian/encode-canonical
                       ["bitecho-witness-coordinator-v1"
                        (or (schema/normalize-hex (:descriptor-cid desc)) "")
                        (or (normalize-witness-subnet-id (:subnet-id desc)) "")]))
            off (platform/parse-long (subs seed-hex 0 4) 16)]
        (nth members (mod (+ (long off) (long epoch)) n))))))

(defn- witness-pointer-eval
  [ptr {:keys [blob prev-desc committee-desc seen-witness-buckets validator-committee governance-signers cadence-interval-epochs] :as opts}]
  (let [parsed (parse-witness-pointer-path (:pointer/path ptr))
        norm-sub (normalize-witness-subnet-id (:pointer/subnet ptr))
        target-cid (schema/normalize-hex (:pointer/target ptr))
        blob-cid (schema/normalize-hex (schema/kget blob :blob/cid :cid))
        blob-bytes (schema/kget blob :blob/bytes :bytes)
        blob-hash (when (fressian/bytes? blob-bytes) (schema/normalize-hex (crypto/sha256-hex blob-bytes)))]
    (if-not (and (map? ptr) parsed norm-sub (= norm-sub (:subnet-id parsed))
                 (schema/non-blank-string? target-cid) (= target-cid blob-cid blob-hash))
      (w-fail :forbidden-witness-descriptor-publish :pointer-admit {:path (:pointer/path ptr) :subnet (:pointer/subnet ptr)})
      (let [decoded (:value (fressian/decode-wire-bounded blob-bytes))
            auth-pk (principal/normalize-witness-pubkey (:pointer/authority ptr))]
        (if-not (and (map? decoded) auth-pk)
          (w-fail :forbidden-witness-descriptor-publish :pointer-admit {:reason :malformed-payload})
          (case (:kind parsed)
            :committee
            (let [allowed-pubs (into (set (keep principal/normalize-witness-pubkey validator-committee))
                                     (keep principal/normalize-witness-pubkey governance-signers))]
              (if-not (and (contains? allowed-pubs auth-pk)
                           (= norm-sub (normalize-witness-subnet-id (:subnet-id decoded)))
                           (= (:epoch parsed) (long (or (:committee-epoch decoded) -1))))
                (w-fail :forbidden-witness-descriptor-publish :committee-acl {:authority auth-pk :epoch (:epoch parsed)})
                (let [v-desc (principal/verify-witness-committee-descriptor decoded prev-desc opts)]
                  (if-not (:ok? v-desc)
                    (w-fail :forbidden-witness-descriptor-publish :committee-verify {:cause (:error v-desc)})
                    {:ok? true :kind :committee :subnet-id norm-sub :epoch (:epoch parsed) :descriptor decoded :effects []}))))

            :batch
            (let [coord-pk (principal/normalize-witness-pubkey (:pubkey (select-witness-coordinator committee-desc (:epoch parsed))))]
              (cond
                (or (nil? coord-pk) (not= auth-pk coord-pk))
                (w-fail :forbidden-witness-descriptor-publish :coordinator-acl {:expected coord-pk :actual auth-pk :epoch (:epoch parsed)})
                (or (not= "bitecho.witness-batch/v1" (:schema decoded))
                    (not= norm-sub (normalize-witness-subnet-id (:subnet-id decoded)))
                    (not= (:epoch parsed) (long (or (:witness-epoch decoded) -1)))
                    (not (schema/non-blank-string? (:merkle-root decoded))))
                (w-fail :forbidden-witness-descriptor-publish :batch-malformed {:epoch (:epoch parsed)})
                :else
                (let [cad (principal/check-witness-cadence seen-witness-buckets norm-sub (:epoch parsed)
                                                           (:merkle-root decoded) (long (or cadence-interval-epochs 64)))]
                  (if-not (:ok? cad)
                    cad
                    (let [qv (principal/verify-witness-batch-quorum norm-sub (:epoch parsed) (:merkle-root decoded)
                                                                    (:signatures decoded) committee-desc opts)]
                      (if-not (:ok? qv)
                        qv
                        {:ok? true :kind :batch :subnet-id norm-sub :epoch (:epoch parsed)
                         :merkle-root (schema/normalize-hex (:merkle-root decoded))
                         :seen-witness-buckets (:buckets cad) :effects []}))))))))))))

(defn- witness-pointer-stage [state {:keys [ptr opts]}]
  (let [res (witness-pointer-eval ptr (or opts {}))]
    [state (assoc res :verdict (if (:ok? res) :admit :deny)) (vec (:effects res))]))

(def witness-pointer-stages
  "Ordered pure evaluation pipeline stages for witness pointer admission."
  [witness-pointer-stage])

(def default-mode-b-floor-limits
  "Default per-peer sliding-window rate limits for unpaid Mode-B floor reseeds."
  {:max-rebootstrap-per-peer-window 4 :rebootstrap-window-ms 60000 :max-tracked-peers 1024})

(defn plan-mode-b-floor-reseed "Enforces per-peer sliding-window rate limits on unpaid Mode-B floor reseeds." ([reseed-tracker peer-key now-ms active-generation]
                                                                                                               (plan-mode-b-floor-reseed reseed-tracker peer-key now-ms active-generation nil))
  ([reseed-tracker peer-key now-ms active-generation limits]
   (let [max-per-win (min 4 (max 1 (long (or (:max-rebootstrap-per-peer-window limits) 4))))
         win-ms (max 60000 (long (or (:rebootstrap-window-ms limits) 60000)))
         max-peers (min 1024 (max 1 (long (or (:max-tracked-peers limits) 1024))))
         now (long now-ms)
         cutoff (- now win-ms)
         cleaned (reduce-kv (fn [acc p ts-coll]
                              (let [kept (vec (filter #(let [t (long %)] (and (>= t cutoff) (<= t now))) ts-coll))]
                                (if (seq kept) (assoc acc p kept) acc)))
                            {} (or reseed-tracker {}))
         prior (get cleaned peer-key [])
         gen (long (or active-generation 1))]
     (if (< (count prior) max-per-win)
       (let [updated (assoc cleaned peer-key (conj prior now))
             bounded (if (> (count updated) max-peers)
                       (into {} (take-last max-peers (sort-by #(apply max 0 (val %)) updated)))
                       updated)]
         {:ok? true :tracker bounded
          :effects [{:fx/type :fx/diagnose :code :mode-b-floor-reseed :phase :accepted :peer peer-key :generation gen :last-error nil}]})
       {:ok? false :error :mode-b-floor-reseed-rate-limited :tracker cleaned
        :effects [{:fx/type :fx/diagnose :code :mode-b-floor-reseed-rate-limited :phase :aborted :peer peer-key :generation gen :last-error :rate-limited}]}))))

(def bundled-trusted-root-wire
  "Compile-time ASCII hex wire carrier generated from `resources/trusted-root-anchors.edn`."
  (rm/bundled-trusted-root-wire-literal))

(def bundled-trusted-root-manifest
  "Release-bundled `:trusted-root-anchors` manifest parsed identically at load time across JVM and CLJS."
  (:manifest (principal/extract-bundle-trusted-root-manifest bundled-trusted-root-wire)))

(def bundled-trusted-root-digest
  "SHA-256 hex digest of `bundled-trusted-root-manifest`."
  (:manifest/sha256 bundled-trusted-root-manifest))

(defn verify-boot-trusted-root "Verifies boot-time trusted-root manifest and persisted Mode-B floor generation." ([opts]
                                                                                                                  (let [m (if (contains? opts :manifest) (:manifest opts) bundled-trusted-root-manifest)]
                                                                                                                    (verify-boot-trusted-root m opts)))
  ([manifest {:keys [expected-digest active-generation commercial-operators source has-lkg? allow-unpinned-override?]
              :or {source :bundled allow-unpinned-override? false}}]
   (let [override-source? (contains? #{:config :override} source)
         explicit-exp (when (schema/non-blank-str? expected-digest) (schema/lower-trim expected-digest))
         lkg? (boolean has-lkg?)
         lkg-act (if lkg? :retain-lkg :fail-closed)]
     (if (and override-source? (nil? explicit-exp) (not (true? allow-unpinned-override?)))
       {:ok? false :error :trusted-root-manifest-unavailable :source source :lkg-available? lkg? :lkg-recovery-action lkg-act
        :effects [{:fx/type :fx/diagnose :code :trusted-root-manifest-unavailable :last-error :trusted-root-manifest-unavailable
                   :phase :boot :source source :cause :unpinned-trusted-root-override-rejected
                   :lkg-available? lkg? :lkg-recovery-action lkg-act}]}
       (let [exp (or explicit-exp (when (contains? #{:bundled :disk :classpath} source) bundled-trusted-root-digest))
             unpinned-ovr? (boolean (and override-source? (nil? explicit-exp) (true? allow-unpinned-override?)))
             res (principal/verify-trusted-root-manifest
                  manifest (cond-> {}
                             exp (assoc :expected-digest exp)
                             active-generation (assoc :active-generation active-generation)
                             commercial-operators (assoc :commercial-operators commercial-operators)))]
         (if (:ok? res)
           (cond-> (assoc res :source source :lkg-available? lkg? :unpinned-override? unpinned-ovr?)
             unpinned-ovr? (update :effects (fnil conj [])
                                   {:fx/type :fx/diagnose :code :trusted-root-unpinned-override-active
                                    :severity :warn :phase :boot :source source :digest (:digest res)}))
           (-> res
               (assoc :source source :lkg-available? lkg? :lkg-recovery-action lkg-act)
               (update-in [:effects 0] merge {:phase :boot :source source :lkg-available? lkg? :lkg-recovery-action lkg-act}))))))))

(defn plan-non-crash-loop-lkg-fallback "Plans bounded non-crash-loop fallback to LKG bundle on boot failure." [persisted-floors lkg-generation opts]
  (let [lkg-gen (schema/long0 lkg-generation)
        res (principal/check-floor-release-generation persisted-floors lkg-gen opts)]
    (if (:ok? res)
      res
      (let [p-gen (when (map? persisted-floors) (:release-generation persisted-floors))]
        (if (= :mode-b-floor-release-generation-mismatch (:error res))
          {:ok? false :error :mode-b-floor-release-generation-mismatch
           :halt-crash-loop? true :quarantine-lkg? true :recovery-required? true
           :persisted-generation p-gen :lkg-generation lkg-gen
           :effects [{:fx/type :fx/diagnose :code :mode-b-lkg-rollback-blocked :phase :pupd1
                      :generation lkg-gen :persisted-generation p-gen
                      :last-error :mode-b-floor-release-generation-mismatch}]}
          (assoc res :halt-crash-loop? true :recovery-required? true))))))
