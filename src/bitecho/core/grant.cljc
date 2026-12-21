(ns bitecho.core.grant
  "BIP-059 Phase A Wave S2 (`P3 Capability / Grant` + `authorized?`):
   - Frozen `:bitecho/grant-v1` capability/grant schema with closed explicit `:grant/kind`
     (`:admission`, `:read`, `:write`, `:spend`, `:vault-spend`, `:app-grant`, `:caretaker`, `:peer-rpc`).
   - Fail-closed anti-punning: zero `:budget nil` on spend kinds, admission grants never move funds,
     zero empty `#{}` / `nil` ops wildcards, overflow-safe exact integer `BigInt` math,
     non-nil verification clocks, and canonical issuer != subject alias disjointness.
   - Bounded `:parent-cid` attenuation (`default-max-attenuation-depth = 8`) with monotonic narrowing
     and offline revocation staleness bounds (`default-max-revocation-staleness-epochs = 64`).
   - Pure read-only legacy adapters for all 8 existing delegation types (including read-only
     `vault-dac->grant` leaving Vault-DAC issuance & custody in `circles/vault.cljc` until Phase B).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 static SCI/Edamame/puzzle dependencies (Rule 2 & SCI-SPLIT).
   - All failures return canonical `{:fx/type :fx/diagnose :code ... :severity :error}` effects (Rule 5)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [clojure.set :as set]
            [clojure.string :as str]))

(def ^:private grant-kinds #{:admission :read :write :spend :vault-spend :app-grant :caretaker :peer-rpc})
(def ^:private spend-kinds #{:spend :vault-spend})
(def ^:private non-spend-kinds #{:admission :read})
(def ^:private spend-ops #{:transfer :spend-dac-debit :vault-spend-dac-spend :paid-mutation :bounty-post})
(def ^:private reserved-path-prefixes #{"config/" "dir/root" "anchor/"})

(def default-max-attenuation-depth "Ratified §7 maximum `:parent-cid` delegation depth (`0..8`)." 8)
(def default-max-revocation-staleness-epochs "Ratified §7 offline revocation staleness ceiling (`64`)." 64)

(defn- diag-fx
  [code detail]
  (merge {:fx/type :fx/diagnose :code code :reason code :severity :error} detail))

(defn- fail-grant
  ([code] (fail-grant code nil {}))
  ([code legacy-err] (fail-grant code legacy-err {}))
  ([code legacy-err detail]
   {:ok? false :error code :legacy-error (or legacy-err code) :effects [(diag-fx code detail)]}))

(defn- strict-int?
  [x]
  (and (integer? x) (not (boolean? x))
       #?(:clj (or (instance? Long x) (instance? Integer x) (instance? clojure.lang.BigInt x) (instance? java.math.BigInteger x))
          :cljs (and (js/Number.isSafeInteger x) true))))

(defn- nonneg-int? [x] (and (strict-int? x) (>= x 0)))
(defn- exact-pos-int? [x] (and (strict-int? x) (> x 0)))

(defn- exact+
  [a b]
  #?(:clj (+' (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (let [s (js* "BigInt(~{}) + BigInt(~{})" (str a) (str b))]
               (if (js* "~{} <= BigInt(Number.MAX_SAFE_INTEGER)" s) (js/Number s) s))
             (+ a b))))

(defn- exact-
  [a b]
  #?(:clj (-' (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (let [s (js* "BigInt(~{}) - BigInt(~{})" (str a) (str b))]
               (if (js* "~{} >= BigInt(-Number.MAX_SAFE_INTEGER) && ~{} <= BigInt(Number.MAX_SAFE_INTEGER)" s s)
                 (js/Number s)
                 s))
             (- a b))))

(defn- exact->num
  [x]
  #?(:clj (let [bx (bigint x)] (if (and (>= bx Long/MIN_VALUE) (<= bx Long/MAX_VALUE)) (long bx) bx))
     :cljs (if (and (exists? js/BigInt) (not (number? x)))
             (if (js* "~{} >= BigInt(-Number.MAX_SAFE_INTEGER) && ~{} <= BigInt(Number.MAX_SAFE_INTEGER)" x x)
               (js/Number x)
               (str x))
             x)))

(defn- exact<=
  [a b]
  #?(:clj (<= (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (js* "BigInt(~{}) <= BigInt(~{})" (str a) (str b))
             (<= a b))))

(defn- exact>
  [a b]
  #?(:clj (> (bigint a) (bigint b))
     :cljs (if (exists? js/BigInt)
             (js* "BigInt(~{}) > BigInt(~{})" (str a) (str b))
             (> a b))))

(defn safe-mul-quot-10000
  "Exact `floor((bal * bps) / 10000)` without signed 64-bit Long overflow (JVM BigInt) or JS precision loss."
  [bal bps]
  (when (and #?(:clj (and (integer? bal) (>= bal 0))
                :cljs (and (or (integer? bal) (and (exists? js/BigInt) (identical? (type bal) js/BigInt)))
                           (exact<= 0 bal)))
             (integer? bps) (>= bps 0))
    #?(:clj (let [q (quot (*' (bigint bal) (bigint bps)) 10000N)]
              (if (<= q Long/MAX_VALUE) (long q) q))
       :cljs (if (exists? js/BigInt)
               (let [q (js* "(BigInt(~{}) * BigInt(~{})) / 10000n" (str bal) (str bps))]
                 (if (js* "~{} <= BigInt(Number.MAX_SAFE_INTEGER)" q)
                   (js/Number q)
                   q))
               (Math/floor (/ (* bal bps) 10000))))))

(defn- normalize-hex-lc
  [s]
  (when (and (string? s) (not (str/blank? s))) (str/lower-case (str/trim s))))

(defn match-path-pattern
  "Matches `:pointer/path` against ACL `:pattern` (exact, `prefix/*`, or `.../<pubkey>/*` extraction)."
  [pattern path]
  (let [pat (str pattern)
        p (str path)]
    (cond
      (= pat p) {:matched? true}
      (and (str/ends-with? pat "/<pubkey>/*") (str/includes? pat "/*/"))
      (let [si (str/index-of pat "/*/")
            pre (subs pat 0 (inc si))
            aft (subs pat (+ si 2))
            mid (subs aft 0 (- (count aft) (count "<pubkey>/*")))
            mi (when (str/starts-with? p pre) (str/index-of p mid (count pre)))]
        (if (and mi (> mi (count pre)))
          (let [rp (subs p (+ mi (count mid)))
                sl (str/index-of rp "/")]
            (if (and sl (pos? sl) (< (inc sl) (count rp)))
              {:matched? true :owner (normalize-hex-lc (subs rp 0 sl))}
              {:matched? false}))
          {:matched? false}))
      (str/ends-with? pat "/<pubkey>/*")
      (let [pre (subs pat 0 (- (count pat) (count "<pubkey>/*")))]
        (if (str/starts-with? p pre)
          (let [rp (subs p (count pre))
                sl (str/index-of rp "/")]
            (if (and sl (pos? sl) (< (inc sl) (count rp)))
              {:matched? true :owner (normalize-hex-lc (subs rp 0 sl))}
              {:matched? false}))
          {:matched? false}))
      (str/ends-with? pat "/<pubkey>")
      (let [pre (subs pat 0 (- (count pat) (count "<pubkey>")))
            owner (when (str/starts-with? p pre) (subs p (count pre)))]
        (if (and (seq owner) (nil? (str/index-of owner "/")))
          {:matched? true :owner (normalize-hex-lc owner)}
          {:matched? false}))
      (str/ends-with? pat "/*") {:matched? (str/starts-with? p (subs pat 0 (dec (count pat))))}
      :else {:matched? false})))

(defn- valid-path-glob?
  [glob]
  (and (string? glob) (not (str/blank? glob))
       (not (str/starts-with? glob "/")) (not (str/includes? glob "//")) (not (str/includes? glob "\\"))
       (let [segs (str/split glob #"/" -1)]
         (and (seq segs) (every? #(and (pos? (count %)) (not= "." %) (not= ".." %)) segs)))))

(defn- reserved-path?
  [p]
  (let [s (str p)]
    (or (str/starts-with? s "config/")
        (str/starts-with? s "anchor/")
        (= "dir/root" s)
        (str/starts-with? s "dir/root/"))))

(defn- reserved-path-allowed-by-glob?
  [glob path]
  (let [g (str glob)
        p (str path)]
    (cond
      (str/starts-with? p "config/") (str/starts-with? g "config/")
      (str/starts-with? p "anchor/") (str/starts-with? g "anchor/")
      (or (= "dir/root" p) (str/starts-with? p "dir/root/"))
      (or (= "dir/root" g) (str/starts-with? g "dir/root/"))
      :else false)))

(defn- path-matches-glob?
  [glob path]
  (and (valid-path-glob? glob) (valid-path-glob? path)
       (or (not (reserved-path? path)) (reserved-path-allowed-by-glob? glob path))
       (cond
         (or (= "*" glob) (= "/**" glob)) (not (reserved-path? path))
         (str/ends-with? glob "/**") (str/starts-with? path (subs glob 0 (- (count glob) 2)))
         :else (true? (:matched? (match-path-pattern glob path))))))

(defn- glob-reserved-prefix? [glob] (or (reserved-path? glob) (some #(str/starts-with? (str glob) %) reserved-path-prefixes)))

(defn- path-glob-subset?
  [child-glob parent-glob]
  (cond
    (nil? parent-glob) (nil? child-glob)
    (nil? child-glob) false
    (not (and (valid-path-glob? child-glob) (valid-path-glob? parent-glob))) false
    (= child-glob parent-glob) true
    (or (= "*" parent-glob) (= "/**" parent-glob)) (not (glob-reserved-prefix? child-glob))
    (or (str/ends-with? parent-glob "/*") (str/ends-with? parent-glob "/**"))
    (let [pre (subs parent-glob 0 (- (count parent-glob) (if (str/ends-with? parent-glob "/**") 2 1)))]
      (and (str/starts-with? child-glob pre)
           (or (not (glob-reserved-prefix? child-glob))
               (when-let [rp (some #(when (str/starts-with? child-glob %) %) reserved-path-prefixes)]
                 (str/starts-with? pre rp)))))
    :else false))

(defn canonical-grant-body
  "Extracts the canonical signable grant body map (`:grant/id` and proof metadata stripped)."
  [grant]
  (when (map? grant)
    (let [ops-norm (when (coll? (:grant/ops grant))
                     (->> (:grant/ops grant)
                          (map #(cond (keyword? %) %
                                      (or (string? %) (symbol? %)) (keyword %)
                                      :else %))
                          set))]
      (cond-> (dissoc grant :grant/id :grant/proof :grant/sig :sig :signature)
        (some? ops-norm) (assoc :grant/ops ops-norm)))))

(defn grant-id
  "Deterministic lowercase 64-hex SHA-256 CID of a canonical grant body."
  [grant]
  (when-let [body (canonical-grant-body grant)]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical body))))))

(defn validate-grant-schema
  "Fail-closed structural & semantic check for `:bitecho/grant-v1` (zero `:budget nil` punning or escalation)."
  ([grant] (validate-grant-schema grant {}))
  ([grant opts]
   (if-not (map? grant)
     (fail-grant :grant-malformed)
     (let [allow-legacy? (and (true? (:allow-legacy-adapter? opts)) (true? (:legacy-adapter? grant)))
           {kind :grant/kind ops :grant/ops budget :grant/budget nb :grant/not-before exp :grant/expires
            pglob :grant/path-glob net-uri :grant/network-uri gen-cid :grant/genesis-cid sub-net :grant/subnet
            sub :grant/subject} grant
           depth (:grant/depth grant 0)
           bkind (:kind budget)
           win-bad? (or (not (nonneg-int? nb)) (not (exact-pos-int? exp)) (exact<= exp nb)
                        (not (nonneg-int? depth)) (> depth default-max-attenuation-depth))
           path-req? (or (contains? #{:read :write} kind)
                         (and (coll? ops) (some #{:pointer-put :pointer-get} ops)))
           issuer-res (principal/normalize-principal (:grant/issuer grant) {:allow-v0? true})
           sub-res (if (map? sub) (principal/coerce-principal-spec sub) (principal/normalize-principal sub {:allow-v0? true}))]
       (cond
         (not= :grant-v1 (:bitecho/type grant)) (fail-grant :grant-unsupported-type nil {:type (:bitecho/type grant)})
         (and (contains? grant :legacy-adapter?) (not allow-legacy?))
         (fail-grant :grant-legacy-adapter-forbidden)
         (and allow-legacy? (or (some? (:grant/parent-cid grant)) (not (and (nonneg-int? depth) (zero? depth)))))
         (fail-grant :grant-legacy-chaining-forbidden)
         (not (contains? grant-kinds kind)) (fail-grant :grant-invalid-kind nil {:kind kind})
         (not (:ok? issuer-res)) (fail-grant :grant-invalid-issuer nil {:issuer (:grant/issuer grant)})
         (not (:ok? sub-res)) (fail-grant :grant-invalid-subject nil {:subject sub})
         (or (not (string? net-uri)) (str/blank? net-uri)) (fail-grant :grant-missing-network-uri)
         (if allow-legacy?
           (not (string? gen-cid))
           (or (not (string? gen-cid)) (not (re-matches #"[0-9a-f]{64}" (str/lower-case gen-cid)))))
         (fail-grant :grant-invalid-genesis-cid)
         (or (nil? sub-net) (and (string? sub-net) (str/blank? sub-net)) (and (coll? sub-net) (empty? sub-net)))
         (fail-grant :grant-missing-subnet)
         (or (not (coll? ops)) (empty? ops) (not (every? keyword? ops))) (fail-grant :grant-empty-ops-forbidden)
         (or (and path-req? (nil? pglob))
             (and (some? pglob) (not (valid-path-glob? pglob))))
         (fail-grant :grant-invalid-path-glob nil {:path-glob pglob})
         (not (map? budget)) (fail-grant :grant-missing-budget)
         (and (contains? non-spend-kinds kind) (or (not= :none bkind) (some spend-ops ops)))
         (fail-grant :grant-kind-forbids-spend nil {:kind kind :budget-kind bkind})
         (and (contains? spend-kinds kind) (= :none bkind))
         (fail-grant :grant-spend-missing-budget nil {:kind kind})
         (= :spend kind)
         (cond
           (not (and (= :cap-ech bkind) (exact-pos-int? (:cap budget)) (nonneg-int? (:spent budget 0)) (exact<= (:spent budget 0) (:cap budget))))
           (fail-grant :grant-invalid-spend-budget nil {:budget budget})
           win-bad? (fail-grant :grant-invalid-window-or-depth nil {:not-before nb :expires exp :depth depth})
           :else {:ok? true :grant grant})
         (= :vault-spend kind)
         (cond
           (not (and (= :bps bkind) (exact-pos-int? (:max-per-epoch-bps budget)) (<= (:max-per-epoch-bps budget) 10000)))
           (fail-grant :grant-invalid-vault-bps nil {:budget budget})
           win-bad? (fail-grant :grant-invalid-window-or-depth nil {:not-before nb :expires exp :depth depth})
           :else {:ok? true :grant grant})
         (or (not (or (= :none bkind) (and (= :cap-ech bkind) (exact-pos-int? (:cap budget)) (nonneg-int? (:spent budget 0)))))
             win-bad?)
         (fail-grant :grant-invalid-budget-or-window nil {:budget budget :not-before nb :expires exp :depth depth})
         :else {:ok? true :grant grant})))))

(defn sign-grant
  "Computes canonical `:grant/id` and signs `:bitecho/grant-v1` via P2 `:context :grant`."
  ([signer-or-priv grant-map] (sign-grant signer-or-priv grant-map (pqc/default-mldsa65-provider)))
  ([signer-or-priv grant-map dsa-provider]
   (let [issuer-canon (principal/canonical-principal-id (:grant/issuer grant-map) {:allow-v0? true})
         sub-raw (:grant/subject grant-map)
         d-raw (:grant/depth grant-map 0)
         base (-> (canonical-grant-body grant-map)
                  (assoc :bitecho/type :grant-v1
                         :grant/issuer (or issuer-canon (:grant/issuer grant-map))
                         :grant/subject (if (string? sub-raw) (or (principal/canonical-principal-id sub-raw {:allow-v0? true}) sub-raw) sub-raw)
                         :grant/depth (if (nonneg-int? d-raw) d-raw 0)))
         gid (grant-id base)
         sb-res (principal/signing-bytes "bitecho-grant-v1" (:grant/network-uri base) base)
         proof (if (map? signer-or-priv)
                 (:proof (principal/sign-principal-proof (assoc signer-or-priv :context :grant) (:bytes sb-res) dsa-provider))
                 (let [derived-spki (when (str/starts-with? (str (:grant/issuer base)) "echp1")
                                      (let [bs (cond (fressian/bytes? signer-or-priv) signer-or-priv
                                                     (string? signer-or-priv) (try (basalt/hex->bytes signer-or-priv)
                                                                                   (catch #?(:clj Exception :cljs :default) _ nil))
                                                     :else nil)
                                            n (when bs (fressian/count-bytes bs))
                                            seed32 (cond
                                                     (= n 32) bs
                                                     (= n 48) (fressian/hex->bytes (subs (basalt/bytes->hex bs) 32 96))
                                                     :else nil)]
                                        (when seed32
                                          (str/lower-case (basalt/bytes->hex (:public (crypto/generate-keypair seed32)))))))]
                   {:principal-id (:grant/issuer base)
                    :signer-alg :ed25519
                    :signer-pk (or derived-spki (:grant/issuer base))
                    :sig (str/lower-case (basalt/bytes->hex (crypto/sign signer-or-priv (:bytes (principal/wrap-context-bytes :grant (:bytes sb-res))))))
                    :context :grant}))]
     (assoc base :grant/id gid :grant/proof proof))))

(defn verify-grant-signature
  "Verifies `:grant/id` digest binding and `:grant/proof` signature under `:context :grant`."
  ([grant] (verify-grant-signature grant {}))
  ([grant opts]
   (let [v-schema (validate-grant-schema grant opts)]
     (if-not (:ok? v-schema)
       v-schema
       (let [expected-id (grant-id grant)
             supplied-id (normalize-hex-lc (:grant/id grant))
             sb-res (principal/signing-bytes "bitecho-grant-v1" (:grant/network-uri grant) (canonical-grant-body grant))
             issuer-canon (principal/canonical-principal-id (:grant/issuer grant) {:allow-v0? true})
             allow-v0? (not (boolean (:require-pqc-identity? opts)))]
         (cond
           (not= expected-id supplied-id) (fail-grant :grant-id-mismatch nil {:expected expected-id :actual supplied-id})
           (not (:ok? sb-res)) (fail-grant (:error sb-res))
           :else
           (let [p-res (principal/verify issuer-canon (:bytes sb-res) (:grant/proof grant)
                                         (merge opts {:context :grant :allow-v0? allow-v0? :pqc-only? (not allow-v0?)}))]
             (if (:ok? p-res)
               {:ok? true :grant grant :issuer issuer-canon}
               (fail-grant (or (:error p-res) :grant-signature-invalid) nil {:detail (:error p-res)})))))))))

(defn- grant-subject-principal-id
  [sub]
  (cond
    (string? sub) (principal/canonical-principal-id sub {:allow-v0? true})
    (and (map? sub) (= :pubkey (:kind sub)))
    (principal/canonical-principal-id (or (:id sub) (:pubkey sub)) {:allow-v0? true})
    :else nil))

(defn- budget-narrowed?
  [child-b parent-b]
  (let [pk (:kind parent-b)]
    (and (= (:kind child-b) pk)
         (case pk
           :none true
           :cap-ech (let [p-cap (:cap parent-b)
                          p-spent (:spent parent-b 0)
                          c-cap (:cap child-b)
                          c-spent (:spent child-b 0)]
                      (and (exact-pos-int? p-cap) (nonneg-int? p-spent)
                           (exact-pos-int? c-cap) (nonneg-int? c-spent)
                           (exact<= p-spent p-cap)
                           (let [p-rem (exact- p-cap p-spent)]
                             (and (exact<= c-cap p-cap)
                                  (exact<= c-cap p-rem)
                                  (zero? c-spent)))))
           :bps (and (exact-pos-int? (:max-per-epoch-bps child-b))
                     (exact-pos-int? (:max-per-epoch-bps parent-b))
                     (<= (:max-per-epoch-bps child-b) (:max-per-epoch-bps parent-b)))
           false))))

(defn- subnet-subset?
  [c-sub p-sub]
  (or (= c-sub p-sub)
      (and (string? c-sub) (set? p-sub) (contains? p-sub c-sub))
      (and (set? c-sub) (set? p-sub) (set/subset? c-sub p-sub))))

(defn- verify-attenuation-hop
  ([child parent] (verify-attenuation-hop child parent {}))
  ([child parent opts]
   (let [c-depth (:grant/depth child 0)
         p-depth (:grant/depth parent 0)
         p-sub-id (grant-subject-principal-id (:grant/subject parent))
         rot-reg (:rotation-registry opts)]
     (cond
       (not= (:grant/id parent) (grant-id parent)) (fail-grant :grant-parent-cid-tampered nil {:parent-id (:grant/id parent)})
       (not= (:grant/parent-cid child) (:grant/id parent)) (fail-grant :grant-parent-cid-mismatch)
       (or (not (nonneg-int? c-depth)) (not (nonneg-int? p-depth)) (not= c-depth (exact+ p-depth 1)))
       (fail-grant :grant-attenuation-depth-mismatch)
       (not= (:grant/kind child) (:grant/kind parent)) (fail-grant :grant-attenuation-kind-escalation)
       (not= (:grant/network-uri child) (:grant/network-uri parent)) (fail-grant :grant-attenuation-network-mismatch)
       (not= (:grant/genesis-cid child) (:grant/genesis-cid parent)) (fail-grant :grant-attenuation-genesis-mismatch)
       (not (subnet-subset? (:grant/subnet child) (:grant/subnet parent))) (fail-grant :grant-attenuation-subnet-escalation)
       (not (and (seq (:grant/ops child)) (set/subset? (:grant/ops child) (:grant/ops parent)))) (fail-grant :grant-attenuation-ops-escalation)
       (not (path-glob-subset? (:grant/path-glob child) (:grant/path-glob parent)))
       (fail-grant :grant-attenuation-path-escalation nil {:child (:grant/path-glob child) :parent (:grant/path-glob parent)})
       (not (budget-narrowed? (:grant/budget child) (:grant/budget parent))) (fail-grant :grant-attenuation-budget-escalation)
       (or (not (nonneg-int? (:grant/not-before child))) (not (nonneg-int? (:grant/not-before parent)))
           (exact> (:grant/not-before parent) (:grant/not-before child)))
       (fail-grant :grant-attenuation-window-escalation)
       (or (not (exact-pos-int? (:grant/expires child))) (not (exact-pos-int? (:grant/expires parent)))
           (exact> (:grant/expires child) (:grant/expires parent)))
       (fail-grant :grant-attenuation-expiry-escalation)
       (or (nil? p-sub-id) (not (principal/principal-equal? p-sub-id (:grant/issuer child) rot-reg)))
       (fail-grant :grant-attenuation-signer-mismatch)
       :else {:ok? true}))))

(defn attenuate-grant
  "Constructs and signs an attenuated child grant cleanly narrowed from `parent`."
  ([parent holder-priv-or-signer overrides]
   (attenuate-grant parent holder-priv-or-signer overrides (pqc/default-mldsa65-provider)))
  ([parent holder-priv-or-signer overrides dsa-provider]
   (let [raw-d (:grant/depth parent 0)]
     (if-not (nonneg-int? raw-d)
       (fail-grant :grant-invalid-window-or-depth nil {:depth raw-d})
       (let [next-depth (inc raw-d)]
         (if (> next-depth default-max-attenuation-depth)
           (fail-grant :grant-max-depth-exceeded nil {:depth next-depth})
           (let [p-sig-chk (verify-grant-signature parent)]
             (if-not (:ok? p-sig-chk)
               p-sig-chk
               (let [p-sub-id (grant-subject-principal-id (:grant/subject parent))
                     child (sign-grant holder-priv-or-signer
                                       (merge parent overrides
                                              {:grant/issuer (or (:grant/issuer overrides) p-sub-id (:grant/subject parent))
                                               :grant/parent-cid (:grant/id parent)
                                               :grant/depth next-depth})
                                       dsa-provider)
                     hop-chk (verify-attenuation-hop child parent)]
                 (if-not (:ok? hop-chk) hop-chk {:ok? true :grant child}))))))))))

(defn verify-attenuation-chain
  "Walks `:parent-cid` to trusted root, enforcing depth <= 8, cycle defense, narrowing, signatures & revocation."
  ([leaf parent-chain] (verify-attenuation-chain leaf parent-chain {}))
  ([leaf parent-chain opts]
   (let [max-d-raw (:max-attenuation-depth opts default-max-attenuation-depth)]
     (if-not (nonneg-int? max-d-raw)
       (fail-grant :grant-max-depth-exceeded nil {:depth max-d-raw})
       (let [by-id (cond (map? parent-chain) parent-chain
                         (sequential? parent-chain) (into {} (keep #(when (map? %) [(:grant/id %) %])) parent-chain)
                         :else {})
             revoked (into #{} (keep normalize-hex-lc) (or (:revoked-ids opts) (:revoked-dac-ids opts) #{}))
             has-anchors? (contains? opts :trust-anchors)
             anchors (when has-anchors?
                       (into #{} (mapcat #(or (principal/identity-alias-set % (:rotation-registry opts))
                                              (when-let [c (principal/canonical-principal-id % {:allow-v0? true})] #{c})))
                             (or (:trust-anchors opts) #{})))]
         (loop [cur leaf visited #{} steps 0]
           (let [cid (:grant/id cur)
                 trusted-legacy? (and (true? (:allow-legacy-adapter? opts))
                                      (true? (:legacy-adapter? cur)))
                 sig-ok (if trusted-legacy?
                          (validate-grant-schema cur opts)
                          (verify-grant-signature cur opts))]
             (cond
               (not (:ok? sig-ok)) sig-ok
               (contains? revoked cid) (fail-grant :grant-revoked nil {:grant-id cid})
               (contains? visited cid) (fail-grant :grant-parent-cycle nil {:grant-id cid})
               (> steps max-d-raw) (fail-grant :grant-max-depth-exceeded nil {:depth steps})
               (some? (:grant/parent-cid cur))
               (if-let [parent (let [p (get by-id (:grant/parent-cid cur))] (when (map? p) p))]
                 (let [hop (verify-attenuation-hop cur parent opts)]
                   (if (:ok? hop) (recur parent (conj visited cid) (inc steps)) hop))
                 (fail-grant :grant-missing-parent nil {:parent-cid (:grant/parent-cid cur)}))
               :else
               (let [issuer-als (or (principal/identity-alias-set (:grant/issuer cur) (:rotation-registry opts)) #{})]
                 (if (and has-anchors? (not-any? anchors issuer-als))
                   (fail-grant :grant-untrusted-root nil {:issuer (:grant/issuer cur)})
                   {:ok? true :root cur :depth steps}))))))))))

(defn- canon-id-or [x] (or (principal/canonical-principal-id x {:allow-v0? true}) x))

(defn- coerce-kw-set
  [xs lowercase?]
  (when (coll? xs)
    (loop [rem xs acc #{}]
      (if (empty? rem)
        acc
        (let [x (first rem)]
          (if (or (keyword? x) (string? x) (symbol? x))
            (let [s (name x)]
              (if (str/blank? s)
                nil
                (recur (rest rem) (conj acc (keyword (if lowercase? (str/lower-case s) s))))))
            nil))))))

(defn- legacy-grant
  [fields]
  {:ok? true
   :grant (merge {:bitecho/type :grant-v1 :grant/depth 0 :legacy-adapter? true} fields)})

(defn dac-v1->grant
  "Read-only adapter translating a `bitecho-dac-v1` map into canonical `:admission` grant."
  ([dac] (dac-v1->grant dac {}))
  ([dac {:keys [network-uri genesis-cid subnet path-glob] :or {network-uri "devnet.bitecho.org" genesis-cid "" subnet "global"}}]
   (if-not (map? dac)
     (fail-grant :malformed-dac "malformed-dac")
     (let [raw-exp (or (:expires-epoch dac) (get dac "expires_epoch") 0)
           raw-iss (or (:issued-epoch dac) (get dac "issued_epoch") 0)
           raw-scopes (or (:scopes dac) (get dac "scopes"))
           ops (when (sequential? raw-scopes) (coerce-kw-set raw-scopes true))]
       (cond
         (or (not (nonneg-int? raw-exp)) (not (nonneg-int? raw-iss)))
         (fail-grant :malformed-dac "malformed-dac")

         (or (nil? ops) (empty? ops))
         (fail-grant :malformed-dac "malformed-dac")

         :else
         (legacy-grant
          {:grant/id (or (:dac-id dac) (get dac "dac_id"))
           :grant/kind :admission
           :grant/issuer (canon-id-or (or (:anchor-pubkey dac) (get dac "anchor_pubkey") (get dac "anchor-pubkey")))
           :grant/subject (canon-id-or (or (:agent-pubkey dac) (get dac "agent_pubkey") (get dac "agent-pubkey")))
           :grant/network-uri network-uri :grant/genesis-cid genesis-cid :grant/subnet subnet :grant/path-glob (or path-glob "*")
           :grant/ops ops
           :grant/budget {:kind :none}
           :grant/not-before raw-iss
           :grant/expires (if (zero? raw-exp) 2147483647 raw-exp)
           :grant/nonce-policy {:mode :epoch-nullifier}
           :legacy-kind :dac-v1 :legacy-never-expires? (zero? raw-exp) :legacy-expiry-inclusive? true :legacy-raw dac}))))))

(defn spend-dac->grant
  "Read-only adapter translating a `bitecho-spend-dac-v1` voucher into canonical `:spend` grant."
  ([sdac] (spend-dac->grant sdac {}))
  ([sdac {:keys [network-uri genesis-cid subnet] :or {network-uri "devnet.bitecho.org" genesis-cid "" subnet "global"}}]
   (if-not (map? sdac)
     (fail-grant :malformed-spend-dac)
     (let [raw-ops (:allowed-ops sdac)
           ops (if (nil? raw-ops)
                 #{:transfer :burn-for-credit :blob-get-chunk :blob-put-chunk :pointer-get :pointer-put}
                 (coerce-kw-set raw-ops false))
           cap (:cap sdac)
           spent (or (:spent sdac) 0)
           iss (or (:issued-epoch sdac) 0)
           exp (or (:expiry-epoch sdac) 0)]
       (cond
         (not (exact-pos-int? cap)) (fail-grant :grant-invalid-spend-budget nil {:cap cap})
         (or (not (nonneg-int? spent)) (exact> spent cap) (not (nonneg-int? iss)) (not (exact-pos-int? exp)))
         (fail-grant :malformed-spend-dac)
         (or (nil? ops) (empty? ops)) (fail-grant :grant-empty-ops-forbidden)
         :else
         (legacy-grant
          {:grant/id (:dac-id sdac) :grant/kind :spend
           :grant/issuer (canon-id-or (:issuer sdac)) :grant/subject (canon-id-or (:holder sdac))
           :grant/network-uri network-uri :grant/genesis-cid genesis-cid :grant/subnet subnet :grant/path-glob "*"
           :grant/ops ops :grant/budget {:kind :cap-ech :cap cap :spent spent}
           :grant/not-before iss :grant/expires exp
           :grant/nonce-policy {:mode :epoch-nullifier}
           :legacy-kind :spend-dac :legacy-expiry-inclusive? false :legacy-raw sdac}))))))

(defn faucet-spend-dac->grant
  "Read-only adapter translating a faucet-issued holder-bound Spend-DAC into canonical `:spend` grant."
  ([sdac] (faucet-spend-dac->grant sdac {}))
  ([sdac opts]
   (let [res (spend-dac->grant sdac opts)]
     (if (:ok? res) (assoc-in res [:grant :legacy-kind] :faucet-spend-dac) res))))

(defn vault-dac->grant
  "Read-only unified Vault-DAC verifier adapter (`BIP-059.md` §3, Dissent D2)."
  ([vault dac] (vault-dac->grant vault dac {}))
  ([vault dac state]
   (if-not (and (map? vault) (map? dac))
     (fail-grant :vault-dac-not-found)
     (let [bps (or (:max-per-epoch-bps dac) 0)
           bal (or (:balance vault) 0)
           iss (or (:issued-epoch dac) 0)
           exp (or (:expires-epoch dac) 0)
           sp-map (or (:epoch-spent dac) {})]
       (if-not (and (exact-pos-int? bps) (<= bps 10000)
                    (nonneg-int? bal)
                    (nonneg-int? iss)
                    (exact-pos-int? exp)
                    (map? sp-map))
         (fail-grant :vault-dac-malformed)
         (let [issuer (or (:owner-principal-id vault) (:payer vault) (:root-principal-id state)
                          (get-in state [:config :root-principal-id]) (first (get-in vault [:owner-multisig :pubkeys])))]
           (legacy-grant
            {:grant/id (:dac-id dac) :grant/kind :vault-spend
             :grant/issuer (canon-id-or issuer) :grant/subject (canon-id-or (:holder-pubkey dac))
             :grant/network-uri (or (:network-uri state) (get-in state [:config :network-uri]) "devnet.bitecho.org")
             :grant/genesis-cid (or (:network-genesis-cid state) (get-in state [:config :network-genesis-cid]) "")
             :grant/subnet (or (:entity-uri vault) "global") :grant/path-glob nil :grant/ops #{:vault-spend-dac-spend}
             :grant/budget {:kind :bps :max-per-epoch-bps bps :vault-balance bal :spent-by-epoch sp-map}
             :grant/not-before iss :grant/expires exp
             :grant/nonce-policy {:mode :sequential-hwm} :legacy-kind :vault-dac
             :legacy-revoked? (true? (:revoked? dac)) :legacy-expiry-inclusive? false :legacy-raw {:vault vault :dac dac}})))))))

(defn caretaker->grant
  "Read-only adapter translating a `bitecho.core.caretaker` handle into canonical `:caretaker` grant."
  ([ct] (caretaker->grant ct {}))
  ([ct {:keys [issuer subject network-uri genesis-cid] :or {network-uri "devnet.bitecho.org" genesis-cid ""}}]
   (if-not (map? ct)
     (fail-grant :caretaker-malformed)
     (let [b-left (:caretaker/budget-left-ech ct)
           exp (or (:caretaker/expires-epoch ct) 2147483647)
           ops (coerce-kw-set (or (:caretaker/allowed-verbs ct) #{}) false)]
       (if-not (and (exact-pos-int? exp)
                    (or (nil? b-left) (nonneg-int? b-left))
                    (some? ops) (seq ops))
         (fail-grant :caretaker-malformed)
         (legacy-grant
          {:grant/id (:caretaker/id ct) :grant/kind :caretaker
           :grant/issuer (canon-id-or issuer) :grant/subject (canon-id-or subject)
           :grant/network-uri network-uri :grant/genesis-cid genesis-cid
           :grant/subnet (or (:caretaker/allowed-subnets ct) "global") :grant/path-glob nil
           :grant/ops ops
           :grant/budget (if (some? b-left)
                           (if (zero? b-left) {:kind :cap-ech :cap 1 :spent 1} {:kind :cap-ech :cap b-left :spent 0})
                           {:kind :none})
           :grant/not-before 0 :grant/expires exp
           :grant/nonce-policy {:mode :sequential-hwm} :legacy-kind :caretaker :legacy-raw ct}))))))

(defn reader-entitlement->grant
  "Read-only adapter translating an archival reader entitlement into canonical `:read` grant."
  ([ent] (reader-entitlement->grant ent {}))
  ([ent {:keys [issuer network-uri genesis-cid] :or {network-uri "devnet.bitecho.org" genesis-cid ""}}]
   (if-not (map? ent)
     (fail-grant :reader-entitlement-malformed)
     (let [er (:epoch-range ent)
           nb (or (when (sequential? er) (first er)) 0)
           raw-end (when (sequential? er) (second er))
           exp (or (:expires-at-epoch ent)
                   (when (nonneg-int? raw-end) (exact+ raw-end 1))
                   (when (nil? raw-end) 1)
                   raw-end)]
       (if-not (and (nonneg-int? nb) (exact-pos-int? exp))
         (fail-grant :reader-entitlement-malformed)
         (let [reader (principal/canonical-principal-id (:reader-pubkey ent) {:allow-v0? true})]
           (legacy-grant
            {:grant/id (str "reader-ent:" (:subnet-id ent) ":" (:nonce ent)) :grant/kind :read
             :grant/issuer (or (principal/canonical-principal-id issuer {:allow-v0? true}) reader) :grant/subject reader
             :grant/network-uri network-uri :grant/genesis-cid genesis-cid
             :grant/subnet (or (:subnet-id ent) "global") :grant/path-glob "archival/*"
             :grant/ops #{:archival-decrypt} :grant/budget {:kind :none}
             :grant/not-before nb :grant/expires exp
             :grant/nonce-policy {:mode :one-shot} :legacy-kind :reader-entitlement :legacy-raw ent})))))))

(defn peer-rpc-grant->grant
  "Read-only adapter translating a local peer/subnet E2EE RPC grant into canonical `:peer-rpc` grant."
  ([subject grant-entry] (peer-rpc-grant->grant subject grant-entry {}))
  ([subject grant-entry {:keys [issuer network-uri genesis-cid subnet] :or {network-uri "devnet.bitecho.org" genesis-cid "" subnet "peer-rpc"}}]
   (if-not (map? grant-entry)
     (fail-grant :peer-rpc-grant-malformed)
     (let [exp (or (:expires-epoch grant-entry) 2147483647)
           ops (coerce-kw-set (or (:allow grant-entry) #{}) false)
           sub-c (principal/canonical-principal-id subject {:allow-v0? true})]
       (if-not (and (exact-pos-int? exp) (some? ops) (seq ops))
         (fail-grant :peer-rpc-grant-malformed)
         (legacy-grant
          {:grant/id (str "peer-rpc:" sub-c ":" subnet) :grant/kind :peer-rpc
           :grant/issuer (or (principal/canonical-principal-id issuer {:allow-v0? true}) sub-c) :grant/subject sub-c
           :grant/network-uri network-uri :grant/genesis-cid genesis-cid :grant/subnet subnet :grant/path-glob nil
           :grant/ops ops :grant/budget {:kind :none} :grant/not-before 0 :grant/expires exp
           :grant/nonce-policy {:mode :sequential-hwm}
           :legacy-kind :peer-rpc :legacy-expiry-inclusive? true :legacy-raw grant-entry}))))))

(defn app-grant->grant
  "Read-only adapter translating a browser artifact-app session grant into canonical `:app-grant` grant."
  ([app-entry] (app-grant->grant app-entry {}))
  ([app-entry {:keys [issuer subject network-uri genesis-cid] :or {network-uri "devnet.bitecho.org" genesis-cid ""}}]
   (if-not (map? app-entry)
     (fail-grant :app-grant-malformed)
     (let [scope (:scope app-entry)
           exp (or (:expires-at-ms app-entry) 2147483647)
           cid (normalize-hex-lc (:cid app-entry))
           paid? (= :paid-mutation scope)]
       (if-not (and (exact-pos-int? exp)
                    (or (keyword? scope) (and (or (string? scope) (symbol? scope)) (not (str/blank? (name scope))))))
         (fail-grant :app-grant-malformed)
         (legacy-grant
          {:grant/id (str "app:" (:app-origin app-entry) ":" cid ":" (name scope)) :grant/kind :app-grant
           :grant/issuer (canon-id-or issuer) :grant/subject (canon-id-or subject)
           :grant/network-uri network-uri :grant/genesis-cid genesis-cid
           :grant/subnet (or (:app-origin app-entry) "app://local") :grant/path-glob nil
           :grant/ops #{(if (keyword? scope) scope (keyword (str scope)))}
           :grant/budget (if paid? {:kind :cap-ech :cap 1000000 :spent 0} {:kind :none})
           :grant/not-before 0 :grant/expires exp
           :grant/nonce-policy (if paid? {:mode :one-shot} {:mode :sequential-hwm})
           :legacy-kind :app-grant :legacy-raw app-entry}))))))

(defn authorized?
  "Single pure Sans-IO capability/grant evaluator across P2/P3 (Rules 2, 5)."
  [{:keys [grant parent-chain request policy]}]
  (let [pol (or policy {})
        req (or request {})
        cur-ep (:current-epoch pol)
        max-stale (:max-revocation-staleness-epochs pol default-max-revocation-staleness-epochs)
        sync-ep (:revocation-sync-epoch pol)
        chain-res (verify-attenuation-chain grant parent-chain pol)
        sub-id (grant-subject-principal-id (:grant/subject grant))]
    (cond
      (not (:ok? chain-res)) chain-res
      (or (not (nonneg-int? cur-ep))
          (not (nonneg-int? max-stale))
          (and (some? sync-ep) (not (nonneg-int? sync-ep))))
      (fail-grant :grant-missing-clock nil {:grant-id (:grant/id grant)})
      (true? (:legacy-revoked? grant)) (fail-grant :grant-revoked nil {:grant-id (:grant/id grant)})
      (and (some? sync-ep) (exact> (exact- cur-ep sync-ep) max-stale))
      (fail-grant :revocation-state-stale nil {:current-epoch cur-ep :sync-epoch sync-ep :max-staleness max-stale})
      (and (string? (:network-uri pol)) (not= (:network-uri pol) (:grant/network-uri grant))) (fail-grant :grant-network-mismatch)
      (and (string? (:genesis-cid pol)) (not (str/blank? (:genesis-cid pol))) (not= (:genesis-cid pol) (:grant/genesis-cid grant)))
      (fail-grant :grant-genesis-mismatch)
      (and (contains? spend-kinds (:grant/kind grant))
           (not (principal/identity-aliases-disjoint?
                 (principal/identity-alias-set (:grant/issuer grant) (:rotation-registry pol))
                 (principal/identity-alias-set (or sub-id (:grant/subject grant)) (:rotation-registry pol)))))
      (fail-grant :grant-issuer-subject-conflict)
      :else
      (let [nb (:grant/not-before grant)
            exp (:grant/expires grant)
            in-win? (and (exact<= nb cur-ep) (if (:legacy-expiry-inclusive? grant) (exact<= cur-ep exp) (exact> exp cur-ep)))
            {:keys [subnet op path actor amount burn-fee]} req
            burn (or burn-fee 0)
            op-kw (cond (keyword? op) op (or (string? op) (symbol? op)) (keyword (str op)) :else nil)
            b (:grant/budget grant)]
        (cond
          (not in-win?) (fail-grant :grant-expired nil {:current-epoch cur-ep :not-before nb :expires exp})
          (or (nil? subnet) (not (subnet-subset? subnet (:grant/subnet grant)))) (fail-grant :grant-subnet-denied nil {:subnet subnet})
          (or (nil? op-kw) (not (contains? (:grant/ops grant) op-kw))) (fail-grant :grant-op-denied nil {:op op})
          (and (or (some? path) (some? (:grant/path-glob grant)))
               (or (nil? (:grant/path-glob grant))
                   (nil? path)
                   (not (path-matches-glob? (:grant/path-glob grant) path))))
          (fail-grant :grant-path-denied nil {:path path :path-glob (:grant/path-glob grant)})
          (or (nil? actor) (not (principal/principal-equal? actor (or sub-id (:grant/subject grant)) (:rotation-registry pol))))
          (fail-grant :grant-actor-mismatch nil {:actor actor})
          (or (and (some? amount) (or (not (strict-int? amount)) (<= amount 0)))
              (and (some? burn-fee) (or (not (strict-int? burn)) (neg? burn))))
          (fail-grant :grant-invalid-spend-amount)
          (= :cap-ech (:kind b))
          (let [spent-cur (:spent b 0)
                new-spent (exact+ (exact+ spent-cur (or amount 0)) burn)]
            (if (exact> new-spent (:cap b))
              (fail-grant :grant-budget-exceeded nil {:cap (:cap b) :spent (exact->num new-spent)})
              {:ok? true :grant grant :remaining-budget (exact->num (exact- (:cap b) new-spent)) :effects []}))
          (= :bps (:kind b))
          (let [raw-already (get-in b [:spent-by-epoch cur-ep] 0)
                v-bal (or (:vault-balance b) 0)]
            (if-not (and (nonneg-int? raw-already) (nonneg-int? v-bal))
              (fail-grant :grant-invalid-vault-bps)
              (let [tot-bal (exact+ v-bal raw-already)
                    ep-cap (safe-mul-quot-10000 tot-bal (:max-per-epoch-bps b))
                    new-ep-spent (exact+ raw-already (or amount 0))]
                (if (exact> new-ep-spent ep-cap)
                  (fail-grant :grant-vault-bps-exceeded nil {:cap (exact->num ep-cap) :spent (exact->num new-ep-spent)})
                  {:ok? true :grant grant :remaining-budget (exact->num (exact- ep-cap new-ep-spent)) :effects []}))))
          (or (some? amount) (contains? spend-ops op-kw))
          (fail-grant :grant-kind-forbids-spend nil {:kind (:grant/kind grant) :op op})
          :else {:ok? true :grant grant :effects []})))))
