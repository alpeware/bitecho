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
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.walk :as walk]))

(def ^:private grant-kinds #{:admission :read :write :spend :vault-spend :app-grant :caretaker :peer-rpc})
(def ^:private spend-kinds #{:spend :vault-spend})
(def ^:private non-spend-kinds #{:admission :read})
(def ^:private spend-ops #{:transfer :spend-dac-debit :vault-spend-dac-spend :paid-mutation :bounty-post})
(def ^:private reserved-path-prefixes #{"config/" "dir/root" "anchor/"})

(def default-max-attenuation-depth "Ratified §7 maximum `:parent-cid` delegation depth (`0..8`)." 8)
(def default-max-revocation-staleness-epochs "Ratified §7 offline revocation staleness ceiling (`64`)." 64)
(def valid-revocation-reasons
  "Closed `:grant/reason` enum for `:grant-revocation-v1` (BIP-059-S5b r2 §1.2.1)."
  #{:key-compromise :policy-change :superseded :expired-early :operator-revoke :other})
(def ^:private revocation-fields
  #{:bitecho/type :grant/id :grant/issuer :grant/network-uri :grant/genesis-cid
    :grant/subnet :grant/revoked-at-epoch :grant/reason :grant/proof})

(defn- fail-grant
  ([code] (fail-grant code nil {}))
  ([code legacy-err] (fail-grant code legacy-err {}))
  ([code legacy-err detail]
   {:ok? false :error code :legacy-error (or legacy-err code) :effects [(fx/diag-fx code (assoc detail :reason code))]}))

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
              {:matched? true :owner (schema/normalize-hex (subs rp 0 sl))}
              {:matched? false}))
          {:matched? false}))
      (str/ends-with? pat "/<pubkey>/*")
      (let [pre (subs pat 0 (- (count pat) (count "<pubkey>/*")))]
        (if (str/starts-with? p pre)
          (let [rp (subs p (count pre))
                sl (str/index-of rp "/")]
            (if (and sl (pos? sl) (< (inc sl) (count rp)))
              {:matched? true :owner (schema/normalize-hex (subs rp 0 sl))}
              {:matched? false}))
          {:matched? false}))
      (str/ends-with? pat "/<pubkey>")
      (let [pre (subs pat 0 (- (count pat) (count "<pubkey>")))
            owner (when (str/starts-with? p pre) (subs p (count pre)))]
        (if (and (seq owner) (nil? (str/index-of owner "/")))
          {:matched? true :owner (schema/normalize-hex owner)}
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

(defn- validate-grant-structure
  [grant ledger-committed?]
  (if-not (map? grant)
    (fail-grant :grant-malformed)
    (let [{kind :grant/kind ops :grant/ops budget :grant/budget nb :grant/not-before exp :grant/expires
           pglob :grant/path-glob net-uri :grant/network-uri gen-cid :grant/genesis-cid sub-net :grant/subnet
           sub :grant/subject} grant
          depth (:grant/depth grant 0)
          bkind (:kind budget)
          win-bad? (or (not (nonneg-int? nb)) (not (exact-pos-int? exp))
                       (if (and ledger-committed? (:legacy-expiry-inclusive? grant)) (exact> nb exp) (exact<= exp nb))
                       (not (nonneg-int? depth)) (> depth default-max-attenuation-depth))
          path-req? (or (contains? #{:read :write} kind)
                        (and (coll? ops) (some #{:pointer-put :pointer-get} ops)))
          issuer-res (principal/normalize-principal (:grant/issuer grant) {:allow-v0? true})
          sub-res (if (map? sub) (principal/coerce-principal-spec sub) (principal/normalize-principal sub {:allow-v0? true}))]
      (cond
        (not= :grant-v1 (:bitecho/type grant)) (fail-grant :grant-unsupported-type nil {:type (:bitecho/type grant)})
        (and (or (contains? grant :legacy-adapter?) (contains? grant :legacy-kind)) (not ledger-committed?))
        (fail-grant :grant-legacy-adapter-forbidden)
        (and ledger-committed? (or (some? (:grant/parent-cid grant)) (not (and (nonneg-int? depth) (zero? depth)))))
        (fail-grant :grant-legacy-chaining-forbidden)
        (not (contains? grant-kinds kind)) (fail-grant :grant-invalid-kind nil {:kind kind})
        (not (:ok? issuer-res)) (fail-grant :grant-invalid-issuer nil {:issuer (:grant/issuer grant)})
        (not (:ok? sub-res)) (fail-grant :grant-invalid-subject nil {:subject sub})
        (or (not (string? net-uri)) (str/blank? net-uri)) (fail-grant :grant-missing-network-uri)
        (if ledger-committed?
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
        (and (contains? non-spend-kinds kind) (or (not= :none bkind) (and (not ledger-committed?) (some spend-ops ops))))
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
        (let [vid (or (:vault-id budget) (:grant/vault-id grant))]
          (cond
            (or (not (string? vid)) (str/blank? vid))
            (fail-grant :grant-missing-vault-id nil {:budget budget})
            (not (and (= :bps bkind) (exact-pos-int? (:max-per-epoch-bps budget)) (<= (:max-per-epoch-bps budget) 10000)))
            (fail-grant :grant-invalid-vault-bps nil {:budget budget})
            win-bad? (fail-grant :grant-invalid-window-or-depth nil {:not-before nb :expires exp :depth depth})
            :else {:ok? true :grant grant}))
        (or (not (or (= :none bkind) (and (= :cap-ech bkind) (exact-pos-int? (:cap budget)) (nonneg-int? (:spent budget 0)))))
            win-bad?)
        (fail-grant :grant-invalid-budget-or-window nil {:budget budget :not-before nb :expires exp :depth depth})
        :else {:ok? true :grant grant}))))

(defn validate-grant-schema
  "Fail-closed structural & semantic check for `:bitecho/grant-v1` (zero `:budget nil` punning or escalation)."
  ([grant] (validate-grant-schema grant {}))
  ([grant _opts]
   (validate-grant-structure grant false)))

(defn- hex-str?
  [x]
  (and (string? x) (pos? (count x)) (boolean (re-matches #"[0-9a-f]+" x))))

(def ^:private hex-proof-keys #{:signer-pk :sig :ed25519-pk :mldsa65-pk :ed25519-sig :mldsa65-sig})

(defn normalize-proof-hex
  "Hex-normalizes raw byte arrays (`byte[]`/`Uint8Array`) anywhere inside P2 proof maps
   (including `:multisig-descriptor` and `:member-proofs`) for safe EDN roundtrips."
  [proof]
  (when (map? proof)
    (walk/postwalk
     (fn [x]
       (cond
         (fressian/bytes? x) (str/lower-case (basalt/bytes->hex x))
         (and (map-entry? x) (hex-proof-keys (key x)) (string? (val x)))
         [(key x) (str/lower-case (str/trim (val x)))]
         :else x))
     proof)))

(defn- valid-hex-proof?
  "Verifies normalized P2 proof fields are closed key sets with lowercase hex strings
   (no raw bytes, nil, unknown keys, or non-EDN values)."
  [proof]
  (and (map? proof)
       (let [{:keys [signer-alg signer-pk sig member-proofs]} proof
             ks (keys proof)]
         (case signer-alg
           (:ed25519 :mldsa65)
           (and (every? #{:principal-id :signer-alg :signer-pk :sig :context} ks)
                (hex-str? signer-pk) (hex-str? sig))
           :hybrid-ed25519-mldsa65
           (and (every? #{:principal-id :signer-alg :signer-pk :sig :context} ks)
                (map? signer-pk) (every? #{:ed25519-pk :mldsa65-pk} (keys signer-pk))
                (hex-str? (:ed25519-pk signer-pk)) (hex-str? (:mldsa65-pk signer-pk))
                (map? sig) (every? #{:sig-alg :ed25519-sig :mldsa65-sig} (keys sig))
                (hex-str? (:ed25519-sig sig)) (hex-str? (:mldsa65-sig sig)))
           :multisig-mldsa65
           (and (every? #{:principal-id :signer-alg :multisig-descriptor :member-proofs :context} ks)
                (sequential? member-proofs) (seq member-proofs)
                (every? valid-hex-proof? member-proofs))
           false))))

(defn- ed25519-priv->spki
  [priv]
  (let [bs (cond (fressian/bytes? priv) priv
                 (string? priv) (try (basalt/hex->bytes priv) (catch #?(:clj Exception :cljs :default) _ nil)))
        n (when bs (fressian/count-bytes bs))
        seed32 (cond (= n 32) bs
                     (= n 48) (fressian/hex->bytes (subs (basalt/bytes->hex bs) 32 96)))]
    {:bytes bs
     :spki (when seed32 (str/lower-case (basalt/bytes->hex (:public (crypto/generate-keypair seed32)))))}))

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
                 (normalize-proof-hex
                  (:proof (principal/prove signer-or-priv (:bytes sb-res) {:context :grant :dsa-provider dsa-provider})))
                 (let [derived-spki (when (str/starts-with? (str (:grant/issuer base)) "echp1")
                                      (:spki (ed25519-priv->spki signer-or-priv)))]
                   {:principal-id (:grant/issuer base)
                    :signer-alg :ed25519
                    :signer-pk (or derived-spki (:grant/issuer base))
                    :sig (:sig (principal/prove signer-or-priv (:bytes sb-res) {:context :grant}))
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
             supplied-id (schema/normalize-hex (:grant/id grant))
             sb-res (principal/signing-bytes "bitecho-grant-v1" (:grant/network-uri grant) (canonical-grant-body grant))
             issuer-canon (principal/canonical-principal-id (:grant/issuer grant) {:allow-v0? true})
             allow-v0? (not (boolean (:require-pqc-identity? opts)))]
         (cond
           (not= expected-id supplied-id) (fail-grant :grant-id-mismatch nil {:expected expected-id :actual supplied-id})
           (not (:ok? sb-res)) (fail-grant (:error sb-res))
           (not (valid-hex-proof? (normalize-proof-hex (:grant/proof grant)))) (fail-grant :grant-malformed-proof)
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

(defn- normalize-revoked-set
  [opts]
  (let [raw-r (:revocations opts)
        from-store (cond
                     (set? raw-r) raw-r
                     (map? raw-r) (or (get-in raw-r [:grants :ids]) (:ids raw-r) #{})
                     (coll? raw-r) raw-r
                     :else #{})
        explicit (into #{} (keep schema/normalize-hex) (concat (:revocation-ids opts) from-store))
        rt (record/unified-record-table (or (:records opts) (:record-table opts) opts))]
    (if-not rt
      explicit
      (reduce-kv
       (fn [acc [_ path] rec]
         (if (and (map? rec) (nil? (:target rec)) (str/starts-with? (str path) "grant/"))
           (let [segs (str/split (str path) #"/")
                 raw-ptr (:raw-pointer rec)
                 dom (or (:revocation/domain raw-ptr)
                         (case (second segs)
                           "principal" :principals
                           "deploy-authority" :deploy-authorities
                           "lease" :leases
                           :grants))
                 rid (or (:revocation/id raw-ptr) (last segs))]
             (if (and (= :grants dom) (string? rid) (not (str/blank? rid)))
               (conj acc (or (schema/normalize-hex rid) (str/lower-case rid)))
               acc))
           acc))
       explicit
       (:records rt)))))

(defn- normalize-trust-anchor-aliases
  [opts]
  (into #{} (mapcat #(or (principal/identity-alias-set % (:rotation-registry opts))
                         (when-let [c (principal/canonical-principal-id % {:allow-v0? true})] #{c})))
        (or (:trust-anchors opts) #{})))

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
             revoked (normalize-revoked-set opts)
             enforce-anchors? (not (true? (:allow-self-signed-root? opts)))
             anchors (when enforce-anchors? (normalize-trust-anchor-aliases opts))]
         (loop [cur leaf visited #{} steps 0]
           (let [cid (:grant/id cur)
                 sig-ok (verify-grant-signature cur opts)]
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
                 (if (and enforce-anchors? (or (empty? anchors) (not-any? anchors issuer-als)))
                   (fail-grant :grant-untrusted-root nil {:issuer (:grant/issuer cur)
                                                          :missing-trust-anchors? (empty? anchors)})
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

(def ^:private ledger-committed-legacy-kinds
  #{:dac-v1 :spend-dac :faucet-spend-dac :vault-dac :caretaker :reader-entitlement :peer-rpc :app-grant})

(defn- legacy-grant
  [fields]
  {:ok? true
   :grant (merge {:bitecho/type :grant-v1 :grant/depth 0} fields)})

(defn dac-v1->grant
  "Read-only adapter translating a `bitecho-dac-v1` map into canonical `:admission` grant."
  ([dac] (dac-v1->grant dac {}))
  ([dac {:keys [network-uri genesis-cid subnet path-glob] :or {network-uri "devnet.bitecho.org" genesis-cid "" subnet "global"}}]
   (if-not (map? dac)
     (fail-grant :malformed-dac "malformed-dac")
     (let [raw-exp (or (:expires-epoch dac) (get dac "expires_epoch") (get dac "expires-epoch") 0)
           raw-iss (or (:issued-epoch dac) (get dac "issued_epoch") (get dac "issued-epoch") 0)
           raw-scopes (or (:scopes dac) (get dac "scopes"))
           ops (when (coll? raw-scopes) (coerce-kw-set raw-scopes true))]
       (cond
         (or (not (nonneg-int? raw-exp)) (not (nonneg-int? raw-iss)))
         (fail-grant :malformed-dac "malformed-dac")

         (or (nil? ops) (empty? ops))
         (fail-grant :malformed-dac "malformed-dac")

         :else
         (legacy-grant
          {:grant/id (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id"))
           :grant/kind :admission
           :grant/issuer (canon-id-or (or (:anchor-pubkey dac) (get dac "anchor_pubkey") (get dac "anchor-pubkey")))
           :grant/subject (canon-id-or (or (:agent-pubkey dac) (get dac "agent_pubkey") (get dac "agent-pubkey")))
           :grant/network-uri network-uri :grant/genesis-cid genesis-cid :grant/subnet subnet :grant/path-glob (or path-glob "*")
           :grant/ops ops
           :grant/budget {:kind :none}
           :grant/not-before raw-iss
           :grant/expires (if (zero? raw-exp) 2147483647 raw-exp)
           :grant/nonce-policy {:mode :epoch-nullifier}
           :legacy-kind :dac-v1 :legacy-never-expires? (zero? raw-exp) :legacy-expiry-inclusive? true
           :legacy-max-future-skew-epochs (:grant/legacy-max-future-skew-epochs crypto/protocol-skew-policy) :legacy-raw dac}))))))

(defn spend-dac->grant
  "Read-only adapter translating a `bitecho-spend-dac-v1` voucher into canonical `:spend` grant."
  ([sdac] (spend-dac->grant sdac {}))
  ([sdac {:keys [network-uri genesis-cid subnet] :or {network-uri "devnet.bitecho.org" genesis-cid "" subnet "global"}}]
   (if-not (map? sdac)
     (fail-grant :malformed-spend-dac)
     (let [raw-ops (:allowed-ops sdac)
           unconstrained? (nil? raw-ops)
           ops (if unconstrained?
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
          (cond-> {:grant/id (:dac-id sdac) :grant/kind :spend
                   :grant/issuer (canon-id-or (:issuer sdac)) :grant/subject (canon-id-or (:holder sdac))
                   :grant/network-uri network-uri :grant/genesis-cid genesis-cid :grant/subnet subnet :grant/path-glob "*"
                   :grant/ops ops :grant/budget {:kind :cap-ech :cap cap :spent spent}
                   :grant/not-before 0 :grant/expires exp
                   :grant/nonce-policy {:mode :epoch-nullifier}
                   :legacy-kind :spend-dac :legacy-revoked? (true? (:revoked? sdac))
                   :legacy-expiry-inclusive? false :legacy-raw sdac}
            unconstrained? (assoc :legacy-unconstrained-ops? true))))))))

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
             :grant/budget {:kind :bps :vault-id (or (:vault-id dac) (:vault-id vault))
                            :max-per-epoch-bps bps :vault-balance bal :spent-by-epoch sp-map}
             :grant/not-before 0 :grant/expires exp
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
           cid (schema/normalize-hex (:cid app-entry))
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

(defn evaluate-grant-policy
  "Pure post-chain grant policy evaluator (structural check, revocation, optional trust-anchors,
   clock/expiry/staleness, issuer/subject separation, subnet/op/path/actor scope, and cap-ech/bps
   budget enforcement). Used by `authorized?` after cryptographic chain verification and by
   ledger-committed / cryptographically verified DAC evaluators (`vault-dac`, `spend-dac`, `dac-v1`)."
  [{:keys [grant request policy]}]
  (let [pol (or policy {})
        req (or request {})
        ledger-committed? (contains? ledger-committed-legacy-kinds (:legacy-kind grant))
        struct-res (validate-grant-structure grant ledger-committed?)
        cur-ep (:current-epoch pol)
        max-stale (:max-revocation-staleness-epochs pol default-max-revocation-staleness-epochs)
        sync-ep (:revocation-sync-epoch pol)
        revoked (normalize-revoked-set pol)
        cid (:grant/id grant)
        check-anchors? (contains? pol :trust-anchors)
        anchors (when check-anchors? (normalize-trust-anchor-aliases pol))
        issuer-als (when check-anchors?
                     (or (principal/identity-alias-set (:grant/issuer grant) (:rotation-registry pol)) #{}))
        sub-id (grant-subject-principal-id (:grant/subject grant))]
    (cond
      (not (:ok? struct-res)) struct-res
      (or (contains? revoked cid) (true? (:legacy-revoked? grant)))
      (fail-grant :grant-revoked nil {:grant-id cid})
      (and check-anchors? (or (empty? anchors) (not-any? anchors issuer-als)))
      (fail-grant :grant-untrusted-root nil {:issuer (:grant/issuer grant)
                                             :missing-trust-anchors? (empty? anchors)})
      (or (nil? cur-ep)
          (not (nonneg-int? cur-ep))
          (not (nonneg-int? max-stale))
          (and (some? sync-ep) (not (nonneg-int? sync-ep))))
      (fail-grant :grant-missing-clock nil {:grant-id cid})
      (and (true? (:disallow-never-expires? pol)) (true? (:legacy-never-expires? grant)))
      (fail-grant :grant-expired nil {:grant-id cid})
      (and (some? cur-ep) (some? sync-ep) (exact> (exact- cur-ep sync-ep) max-stale))
      (fail-grant :revocation-state-stale nil {:current-epoch cur-ep :sync-epoch sync-ep :max-staleness max-stale})
      (and (string? (:network-uri pol)) (not= (:network-uri pol) (:grant/network-uri grant))) (fail-grant :grant-network-mismatch)
      (and (string? (:genesis-cid pol)) (not (str/blank? (:genesis-cid pol))) (not= (:genesis-cid pol) (:grant/genesis-cid grant)))
      (fail-grant :grant-genesis-mismatch)
      (and (contains? spend-kinds (:grant/kind grant))
           (not (or (#{:spend-dac :faucet-spend-dac} (:legacy-kind grant))
                    (and (= :vault-dac (:legacy-kind grant))
                         (map? (get-in grant [:legacy-raw :vault :owner-multisig])))))
           (not (principal/identity-aliases-disjoint?
                 (principal/identity-alias-set (:grant/issuer grant) (:rotation-registry pol))
                 (principal/identity-alias-set (or sub-id (:grant/subject grant)) (:rotation-registry pol)))))
      (fail-grant :grant-issuer-subject-conflict)
      :else
      (let [nb (:grant/not-before grant)
            exp (:grant/expires grant)
            skew (when ledger-committed? (:legacy-max-future-skew-epochs grant))
            exp-ok? (or (nil? cur-ep)
                        (true? (:legacy-never-expires? grant))
                        (if (:legacy-expiry-inclusive? grant) (exact<= cur-ep exp) (exact> exp cur-ep)))
            nb-ok? (or (nil? cur-ep)
                       (if skew
                         (exact<= nb (exact+ cur-ep skew))
                         (exact<= nb cur-ep)))
            {:keys [subnet op ops path actor amount burn-fee]} req
            burn (or burn-fee 0)
            op-kw (cond (keyword? op) op (or (string? op) (symbol? op)) (keyword (str op)) :else nil)
            req-ops (when (coll? ops) (coerce-kw-set ops true))
            unconstrained-ops? (and ledger-committed? (true? (:legacy-unconstrained-ops? grant)))
            op-ok? (cond
                     (seq req-ops) (or unconstrained-ops? (boolean (some (:grant/ops grant) req-ops)))
                     (some? op-kw) (or unconstrained-ops? (contains? (:grant/ops grant) op-kw))
                     :else false)
            b (:grant/budget grant)]
        (cond
          (not exp-ok?) (fail-grant :grant-expired nil {:current-epoch cur-ep :not-before nb :expires exp})
          (and (not nb-ok?) (some? skew)) (fail-grant :grant-future-epoch nil {:current-epoch cur-ep :not-before nb :max-skew skew})
          (not nb-ok?) (fail-grant :grant-expired nil {:current-epoch cur-ep :not-before nb :expires exp})
          (or (nil? subnet) (not (subnet-subset? subnet (:grant/subnet grant)))) (fail-grant :grant-subnet-denied nil {:subnet subnet})
          (not op-ok?) (fail-grant :grant-op-denied nil {:op (or op ops)})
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
          (let [sp-map (if (contains? pol :spent-by-epoch) (:spent-by-epoch pol) (:spent-by-epoch b))
                raw-already (if (map? sp-map) (get sp-map cur-ep 0) :invalid)
                v-bal (if (contains? pol :vault-balance) (:vault-balance pol) (or (:vault-balance b) 0))]
            (if-not (and (nonneg-int? raw-already) (nonneg-int? v-bal))
              (fail-grant :grant-invalid-vault-bps)
              (let [tot-bal (exact+ v-bal raw-already)
                    ep-cap (safe-mul-quot-10000 tot-bal (:max-per-epoch-bps b))
                    new-ep-spent (exact+ raw-already (or amount 0))]
                (if (exact> new-ep-spent ep-cap)
                  (fail-grant :grant-vault-bps-exceeded nil {:cap (exact->num ep-cap) :spent (exact->num new-ep-spent)})
                  {:ok? true :grant grant :remaining-budget (exact->num (exact- ep-cap new-ep-spent)) :effects []}))))
          (and (not ledger-committed?) (or (some? amount) (contains? spend-ops op-kw)))
          (fail-grant :grant-kind-forbids-spend nil {:kind (:grant/kind grant) :op op})
          :else {:ok? true :grant grant :effects []})))))

(defn authorized?
  "Single pure Sans-IO capability/grant evaluator across P2/P3 (Rules 2, 5).
   Always fail-closed: requires a cryptographically verified `:grant/proof` chain
   anchored in `:trust-anchors` (unless `:allow-self-signed-root? true`), then
   delegates post-chain policy/budget/expiry/revocation enforcement to `evaluate-grant-policy`."
  [{:keys [grant parent-chain request policy]}]
  (let [pol (or policy {})
        chain-res (verify-attenuation-chain grant parent-chain pol)]
    (if-not (:ok? chain-res)
      chain-res
      (evaluate-grant-policy {:grant grant
                              :request request
                              :policy (dissoc pol :trust-anchors)}))))

(defn format-dac-v1-signing-str
  "Single-source canonical signing string for a `bitecho-dac-v1` delegation/anchor DAC."
  [anchor-pk agent-pk issued-epoch expires-epoch max-spend-per-epoch scopes]
  (let [norm-anchor (schema/normalize-hex anchor-pk)
        norm-agent (schema/normalize-hex agent-pk)
        sorted-scopes (vec (sort (distinct (map #(str/lower-case (name %)) scopes))))]
    (str "bitecho-dac-v1|" norm-anchor "|" norm-agent "|"
         (long issued-epoch) "|" (long expires-epoch) "|"
         (schema/long0 max-spend-per-epoch) "|" (str/join "," sorted-scopes))))

(defn- valid-dac-v1-hex?
  [s]
  (when-let [h (schema/normalize-hex s)]
    (boolean (and (re-matches #"[0-9a-f]+" h) (or (= 64 (count h)) (= 88 (count h)))))))

(defn verify-dac-v1
  "Canonical `bitecho-dac-v1` verifier (`Slice P2-B`): combines canonical
   `\"bitecho-dac-v1|...\"` SHA-256 `dac_id` + Ed25519 signature verification with
   `dac-v1->grant` + `authorized?`, preserving exact legacy error strings & return map shape."
  ([dac] (verify-dac-v1 dac {}))
  ([dac {:keys [expected-agent-pubkey trust-anchors current-epoch revocation-ids revocations records record-table
                required-scope disallow-never-expires? rotation-registry]}]
   (let [err (fn ([e] {:ok? false :valid? false :error e})
               ([e eid] {:ok? false :valid? false :error e :expected_dac_id eid}))]
     (try
       (if-not (map? dac)
         (err "malformed-dac")
         (let [g (fn [k1 k2 k3 k4] (or (get dac k1) (get dac k2) (get dac k3) (get dac k4)))
               raw-anchor (g :anchor-pubkey "anchor_pubkey" "anchor-pubkey" :anchor_pubkey)
               raw-agent (g :agent-pubkey "agent_pubkey" "agent-pubkey" :agent_pubkey)
               raw-id (g :dac-id "dac_id" "dac-id" :dac_id)
               raw-sig (or (:signature dac) (get dac "signature"))
               raw-iss (g :issued-epoch "issued_epoch" "issued-epoch" :issued_epoch)
               raw-exp (g :expires-epoch "expires_epoch" "expires-epoch" :expires_epoch)
               raw-max (if (contains? dac :max-spend-per-epoch)
                         (:max-spend-per-epoch dac)
                         (or (get dac "max_spend_per_epoch") (get dac "max-spend-per-epoch") 0))
               raw-scopes (or (:scopes dac) (get dac "scopes"))
               valid-agent? #(boolean (or (valid-dac-v1-hex? %) (principal/canonical-principal-id % {:allow-v0? false})))]
           (cond
             (or (some #(or (not (string? %)) (str/blank? %)) [raw-anchor raw-agent raw-id raw-sig])
                 (not (integer? raw-iss)) (not (integer? raw-exp))
                 (not (integer? raw-max)) (neg? (long raw-max))
                 (and (some? current-epoch) (not (integer? current-epoch)))
                 (and (some? expected-agent-pubkey) (not (string? expected-agent-pubkey)))
                 (not (coll? raw-scopes)) (empty? raw-scopes)
                 (not (every? #(and (or (string? %) (keyword? %) (symbol? %)) (not (str/blank? (name %)))) raw-scopes)))
             (err "malformed-dac")

             (or (not (valid-dac-v1-hex? raw-anchor))
                 (not (valid-agent? raw-agent))
                 (and (valid-dac-v1-hex? raw-agent) (principal/principal-equal? raw-anchor raw-agent)))
             (err "invalid-dac-keys")

             (and expected-agent-pubkey (not (valid-agent? expected-agent-pubkey)))
             (err "dac-agent-mismatch")

             :else
             (let [norm-anchor (schema/normalize-hex raw-anchor)
                   norm-agent (schema/normalize-hex raw-agent)
                   iss-ep (long raw-iss)
                   exp-ep (long raw-exp)
                   max-spend (long raw-max)
                   sorted-scopes (vec (sort (distinct (map #(str/lower-case (name %)) raw-scopes))))
                   g-res (dac-v1->grant {:dac-id (schema/normalize-hex raw-id) :anchor-pubkey norm-anchor
                                         :agent-pubkey norm-agent :issued-epoch iss-ep
                                         :expires-epoch exp-ep :scopes sorted-scopes})
                   req-ops (when required-scope
                             (map #(keyword (str/lower-case (name %)))
                                  (if (coll? required-scope) required-scope [required-scope])))
                   auth-res (when (:ok? g-res)
                              (evaluate-grant-policy
                               {:grant (:grant g-res)
                                :request {:subnet "global" :path "dac/v1"
                                          :actor (or expected-agent-pubkey norm-agent)
                                          :op (when-not req-ops (keyword (first sorted-scopes)))
                                          :ops req-ops}
                                :policy (cond-> {:current-epoch (or current-epoch iss-ep)
                                                 :disallow-never-expires? (boolean disallow-never-expires?)
                                                 :revocation-ids revocation-ids :revocations revocations
                                                 :records records :record-table record-table
                                                 :rotation-registry rotation-registry}
                                          (some? trust-anchors) (assoc :trust-anchors trust-anchors))}))]
               (cond
                 (or (neg? exp-ep) (and (pos? exp-ep) (< exp-ep iss-ep))) (err "dac-expired")
                 (not (:ok? g-res)) (err "malformed-dac")
                 (not (:ok? auth-res))
                 (err (case (:error auth-res)
                        :grant-actor-mismatch "dac-agent-mismatch"
                        :grant-untrusted-root "dac-anchor-untrusted"
                        :grant-expired "dac-expired"
                        :grant-future-epoch "dac-future-epoch"
                        :grant-revoked "dac-revoked"
                        :grant-op-denied "dac-scope-not-permitted"
                        "malformed-dac"))
                 :else
                 (let [canonical-str (format-dac-v1-signing-str norm-anchor norm-agent iss-ep exp-ep max-spend sorted-scopes)
                       expected-id (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str))))
                       canon-payload {:anchor-pubkey norm-anchor
                                      :agent-pubkey norm-agent
                                      :issued-epoch iss-ep
                                      :expires-epoch exp-ep
                                      :max-spend-per-epoch max-spend
                                      :scopes sorted-scopes}
                       sig-norm (schema/normalize-hex raw-sig)
                       ver-res (when (and (string? sig-norm) (seq sig-norm))
                                 (principal/verify-dual-wire
                                  norm-anchor
                                  canonical-str
                                  "bitecho-dac-v1"
                                  canon-payload
                                  sig-norm
                                  {:allow-v0? true :rotation-registry rotation-registry}))]
                   (cond
                     (not= (schema/normalize-hex raw-id) expected-id) (err "invalid-dac-id" expected-id)
                     (not (:ok? ver-res)) (err "invalid-dac-signature")
                     :else
                     (let [base (assoc canon-payload :dac-id expected-id)]
                       (cond-> (assoc base :ok? true :valid? true
                                      :dac (assoc base :bitecho/type :dac :signature sig-norm))
                         (seq (:effects ver-res)) (assoc :effects (vec (:effects ver-res))))))))))))
       (catch #?(:clj Exception :cljs :default) _ (err "malformed-dac"))))))

;; =============================================================================
;; BIP-059-S5b-1 Wave A: Signed `:grant-revocation-v1` & Non-Vault Grant Builders
;; =============================================================================

(defn- valid-sha256-hex?
  [s]
  (and (string? s)
       (boolean (re-matches #"[0-9a-f]{64}" (str/lower-case (str/trim s))))))

(defn- valid-subnet-field?
  [sub]
  (cond
    (string? sub) (not (str/blank? sub))
    (set? sub) (and (seq sub) (every? #(and (string? %) (not (str/blank? %))) sub))
    :else false))

(defn- sign-grant-context-proof
  "Signs `msg-bytes` under P2 `:context :grant`, failing closed on invalid signer maps
   or issuer mismatch, and returns hex-normalized `{:ok? true :proof ...}`."
  [signer-or-priv expected-issuer msg-bytes dsa-provider]
  (let [issuer-canon (principal/canonical-principal-id expected-issuer {:allow-v0? true})]
    (if (map? signer-or-priv)
      (let [p-res (principal/sign-principal-proof
                   (assoc signer-or-priv :context :grant)
                   msg-bytes
                   dsa-provider)]
        (cond
          (not (:ok? p-res))
          (fail-grant (or (:error p-res) :grant-signature-failed) nil {:detail (:error p-res)})

          (and issuer-canon
               (not= (principal/canonical-principal-id (:principal-id (:proof p-res)) {:allow-v0? true})
                     issuer-canon))
          (fail-grant :grant-issuer-signer-mismatch
                      nil
                      {:expected issuer-canon :actual (:principal-id (:proof p-res))})

          :else
          (let [norm-proof (normalize-proof-hex (:proof p-res))]
            (if (valid-hex-proof? norm-proof)
              {:ok? true :proof norm-proof}
              (fail-grant :grant-malformed-proof nil {:signer-alg (:signer-alg norm-proof)})))))
      (let [{bs :bytes derived-spki :spki} (ed25519-priv->spki signer-or-priv)]
        (cond
          (nil? bs) (fail-grant :grant-invalid-signer)
          (and (str/starts-with? (str issuer-canon) "echp1") (nil? derived-spki))
          (fail-grant :grant-invalid-signer)
          (and issuer-canon derived-spki
               (let [derived-id (if (str/starts-with? (str issuer-canon) "echp1")
                                  (principal/canonical-principal-id (:principal-id (principal/derive-principal-id :ed25519 derived-spki)))
                                  (principal/canonical-principal-id derived-spki {:allow-v0? true}))]
                 (not= derived-id issuer-canon)))
          (fail-grant :grant-issuer-signer-mismatch nil {:expected issuer-canon :actual derived-spki})
          :else
          (let [p-res (principal/prove signer-or-priv msg-bytes {:context :grant})]
            (if-not (:ok? p-res)
              (fail-grant (or (:error p-res) :grant-signature-failed))
              {:ok? true
               :proof {:principal-id (or issuer-canon expected-issuer)
                       :signer-alg :ed25519
                       :signer-pk (or derived-spki issuer-canon expected-issuer)
                       :sig (:sig p-res)
                       :context :grant}})))))))

(defn- normalize-revocation-fields
  [rev]
  (when (map? rev)
    (let [issuer-canon (principal/canonical-principal-id (:grant/issuer rev) {:allow-v0? true})
          sub (:grant/subnet rev)]
      (cond-> rev
        (some? (:grant/id rev)) (update :grant/id schema/normalize-hex)
        (some? issuer-canon) (assoc :grant/issuer issuer-canon)
        (some? (:grant/genesis-cid rev)) (update :grant/genesis-cid schema/normalize-hex)
        (string? sub) (assoc :grant/subnet (str/trim sub))))))

(defn canonical-revocation-body
  "Extracts the canonical signable `:grant-revocation-v1` body map (proof metadata stripped)."
  [rev]
  (when (map? rev)
    (-> rev
        (dissoc :grant/proof :grant/sig :sig :signature)
        normalize-revocation-fields)))

(defn revocation-id
  "Deterministic lowercase 64-hex SHA-256 CID of a canonical `:grant-revocation-v1` body."
  [rev]
  (when-let [body (canonical-revocation-body rev)]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical body))))))

(defn validate-revocation-schema
  "Fail-closed structural validation for `:grant-revocation-v1` (closed fields & reason enum)."
  ([rev] (validate-revocation-schema rev {}))
  ([rev opts]
   (if-not (map? rev)
     (fail-grant :grant-revocation-malformed)
     (let [allow-unsigned? (true? (:allow-unsigned? opts))
           extra-keys (set/difference (set (keys rev)) revocation-fields)
           {t :bitecho/type gid :grant/id issuer :grant/issuer net-uri :grant/network-uri
            gen-cid :grant/genesis-cid subnet :grant/subnet rev-ep :grant/revoked-at-epoch
            reason :grant/reason proof :grant/proof} rev
           issuer-res (principal/normalize-principal issuer {:allow-v0? true})]
       (cond
         (seq extra-keys)
         (fail-grant :grant-revocation-unknown-field nil {:fields extra-keys})

         (not= :grant-revocation-v1 t)
         (fail-grant :grant-revocation-unsupported-type nil {:type t})

         (not (valid-sha256-hex? gid))
         (fail-grant :grant-revocation-invalid-id nil {:grant-id gid})

         (not (:ok? issuer-res))
         (fail-grant :grant-revocation-invalid-issuer nil {:issuer issuer})

         (or (not (string? net-uri)) (str/blank? net-uri))
         (fail-grant :grant-revocation-missing-network-uri)

         (not (valid-sha256-hex? gen-cid))
         (fail-grant :grant-revocation-invalid-genesis-cid)

         (not (valid-subnet-field? subnet))
         (fail-grant :grant-revocation-missing-subnet)

         (not (nonneg-int? rev-ep))
         (fail-grant :grant-revocation-invalid-epoch nil {:grant/revoked-at-epoch rev-ep})

         (not (contains? valid-revocation-reasons reason))
         (fail-grant :grant-revocation-invalid-reason nil {:reason reason})

         (and (not allow-unsigned?) (not (map? proof)))
         (fail-grant :grant-revocation-missing-proof)

         :else
         {:ok? true :revocation (normalize-revocation-fields rev)})))))

(defn make-grant-revocation
  "Constructs and validates an unsigned `:grant-revocation-v1` record."
  [{:keys [grant-id issuer network-uri genesis-cid subnet revoked-at-epoch reason]}]
  (let [raw {:bitecho/type :grant-revocation-v1
             :grant/id grant-id
             :grant/issuer issuer
             :grant/network-uri network-uri
             :grant/genesis-cid genesis-cid
             :grant/subnet subnet
             :grant/revoked-at-epoch revoked-at-epoch
             :grant/reason reason}]
    (validate-revocation-schema raw {:allow-unsigned? true})))

(defn sign-grant-revocation
  "Validates and signs `:grant-revocation-v1` via `bitecho-grant-revocation-v1` and P2 `:context :grant`.
   Hex-normalizes `:grant/proof` so Ed25519, ML-DSA-65, and Hybrid revocations roundtrip through EDN."
  ([signer-or-priv rev-map]
   (sign-grant-revocation signer-or-priv rev-map (pqc/default-mldsa65-provider)))
  ([signer-or-priv rev-map dsa-provider]
   (let [v-res (validate-revocation-schema rev-map {:allow-unsigned? true})]
     (if-not (:ok? v-res)
       v-res
       (let [base (canonical-revocation-body (:revocation v-res))
             sb-res (principal/signing-bytes "bitecho-grant-revocation-v1" (:grant/network-uri base) base)]
         (if-not (:ok? sb-res)
           (fail-grant (:error sb-res))
           (let [p-res (sign-grant-context-proof signer-or-priv (:grant/issuer base) (:bytes sb-res) dsa-provider)]
             (if-not (:ok? p-res)
               p-res
               {:ok? true
                :revocation (assoc base :grant/proof (:proof p-res))
                :effects []}))))))))

(defn- expand-anchor-aliases
  [pinned-anchors rotation-registry]
  (into #{}
        (mapcat #(or (principal/identity-alias-set % rotation-registry)
                     (when-let [c (principal/canonical-principal-id % {:allow-v0? true})] #{c})))
        (or pinned-anchors #{})))

(defn verify-grant-revocation
  "Verifies `:grant-revocation-v1` schema, future epoch bound, cross-network/genesis/subnet
   isolation, pinned-config-only anchor or target-grant issuer binding, and P2 `:context :grant` proof.
   Never trusts anchor sets embedded in the revocation record or target grant."
  ([rev] (verify-grant-revocation rev {}))
  ([rev opts]
   (let [v-res (validate-revocation-schema rev opts)]
     (if-not (:ok? v-res)
       v-res
       (let [norm-rev (:revocation v-res)
             fin-ep (:finalized-epoch opts)
             max-skew (:max-revocation-staleness-epochs opts default-max-revocation-staleness-epochs)
             rot-reg (:rotation-registry opts)
             target (:target-grant opts)
             pinned-anchors (expand-anchor-aliases (:pinned-anchors opts) rot-reg)
             rev-issuer (:grant/issuer norm-rev)
             rev-issuer-als (or (principal/identity-alias-set rev-issuer rot-reg) #{rev-issuer})
             rev-ep (:grant/revoked-at-epoch norm-rev)
             target-gid (when (map? target) (grant-id target))
             target-issuer (when (map? target)
                             (principal/canonical-principal-id (:grant/issuer target) {:allow-v0? true}))
             expected-issuer (or target-issuer
                                 (when (some? (:expected-grant-issuer opts))
                                   (principal/canonical-principal-id (:expected-grant-issuer opts) {:allow-v0? true})))
             authorized-issuer? (cond
                                  (some? expected-issuer)
                                  (or (principal/principal-equal? rev-issuer expected-issuer rot-reg)
                                      (boolean (some pinned-anchors rev-issuer-als)))
                                  (seq pinned-anchors)
                                  (boolean (some pinned-anchors rev-issuer-als))
                                  :else false)
             body (canonical-revocation-body norm-rev)
             sb-res (principal/signing-bytes "bitecho-grant-revocation-v1" (:grant/network-uri body) body)
             allow-v0? (not (boolean (:require-pqc-identity? opts)))]
         (cond
           (or (not (nonneg-int? fin-ep)) (not (nonneg-int? max-skew)))
           (fail-grant :grant-revocation-missing-clock nil {:finalized-epoch fin-ep})

           (exact> rev-ep (exact+ fin-ep max-skew))
           (fail-grant :grant-revocation-future-epoch
                       nil
                       {:grant/revoked-at-epoch rev-ep :finalized-epoch fin-ep :max-skew max-skew})

           (or (and (string? (:network-uri opts)) (not= (:network-uri opts) (:grant/network-uri norm-rev)))
               (and (some? target) (not= (:grant/network-uri target) (:grant/network-uri norm-rev))))
           (fail-grant :grant-revocation-network-mismatch)

           (or (and (string? (:genesis-cid opts)) (not (str/blank? (:genesis-cid opts)))
                    (not= (schema/normalize-hex (:genesis-cid opts)) (:grant/genesis-cid norm-rev)))
               (and (some? target) (not= (schema/normalize-hex (:grant/genesis-cid target)) (:grant/genesis-cid norm-rev))))
           (fail-grant :grant-revocation-genesis-mismatch)

           (or (and (some? (:subnet opts)) (not (subnet-subset? (:grant/subnet norm-rev) (:subnet opts))))
               (and (some? target) (not (subnet-subset? (:grant/subnet norm-rev) (:grant/subnet target)))))
           (fail-grant :grant-revocation-subnet-mismatch)

           (and (some? target) (or (nil? target-gid) (not= target-gid (:grant/id norm-rev))))
           (fail-grant :grant-revocation-id-mismatch nil {:expected target-gid :actual (:grant/id norm-rev)})

           (not authorized-issuer?)
           (fail-grant :grant-revocation-unauthorized-issuer
                       nil
                       {:issuer rev-issuer :expected expected-issuer})

           (not (:ok? sb-res))
           (fail-grant (:error sb-res))

           :else
           (let [p-res (principal/verify rev-issuer (:bytes sb-res) (:grant/proof norm-rev)
                                         (merge opts {:context :grant :allow-v0? allow-v0? :pqc-only? (not allow-v0?)}))]
             (if (:ok? p-res)
               {:ok? true :revocation norm-rev :revocation-id (revocation-id norm-rev) :issuer rev-issuer :effects []}
               (fail-grant (or (:error p-res) :grant-revocation-signature-invalid) nil {:detail (:error p-res)})))))))))

(defn apply-grant-revocation
  "Monotonically folds a verified `:grant-revocation-v1` into `{:by-grant-id {} :ids #{}}`.
   Exact duplicates are accepted idempotently; older epochs never overwrite newer revocations."
  ([rev-state rev] (apply-grant-revocation rev-state rev {}))
  ([rev-state rev opts]
   (let [v-res (verify-grant-revocation rev opts)]
     (if-not (:ok? v-res)
       v-res
       (let [st (merge {:by-grant-id {} :ids #{}} rev-state)
             norm-rev (:revocation v-res)
             gid (:grant/id norm-rev)
             rid (:revocation-id v-res)
             existing (get-in st [:by-grant-id gid])
             ep (:grant/revoked-at-epoch norm-rev)
             ex-ep (:grant/revoked-at-epoch existing)
             ok (fn [status rev st' fxs] {:ok? true :status status :revocation rev :state st' :effects fxs})
             diag (fn [code sev extra] [(merge {:fx/type :fx/diagnose :code code :reason code :severity sev :grant-id gid :epoch ep} extra)])]
         (cond
           (nil? existing)
           (ok :revoked norm-rev (-> st (assoc-in [:by-grant-id gid] norm-rev) (update :ids (fnil conj #{}) gid)) [])

           (= rid (revocation-id existing))
           (ok :duplicate existing st [])

           (exact> ep ex-ep)
           (ok :updated norm-rev (assoc-in st [:by-grant-id gid] norm-rev) [])

           (not (exact> ex-ep ep))
           (ok :ignored-same-epoch-conflict existing st (diag :grant-revocation-same-epoch-conflict :warn nil))

           :else
           (ok :ignored-stale existing st (diag :grant-revocation-ignored-stale :info {:existing-epoch ex-ep}))))))))

(defn hydrate-grant-revocations
  "Purely hydrates a grant revocation map, deriving `:ids` from `:by-grant-id`
   so persisted snapshots never drift on reload."
  [rev-state]
  (let [raw (when (map? rev-state) (:by-grant-id rev-state))
        m (if (map? raw) raw {})]
    {:by-grant-id m :ids (set (keys m))}))

(defn replay-grant-revocations
  "Purely folds a sequence of `:grant-revocation-v1` records monotonically via
   `apply-grant-revocation`, aggregating all `:effects`."
  ([rev-state revs] (replay-grant-revocations rev-state revs {}))
  ([rev-state revs opts]
   (reduce
    (fn [acc rev]
      (let [{:keys [ok? state effects]} (apply-grant-revocation (:state acc) rev opts)]
        (-> acc
            (update :effects into effects)
            (update (if ok? :applied-count :rejected-count) inc)
            (cond-> ok? (assoc :state (or state (:state acc)))))))
    {:state (hydrate-grant-revocations rev-state) :effects [] :applied-count 0 :rejected-count 0}
    revs)))

(def ^:private wire-grant-kw-keys
  #{:bitecho/type :grant/kind :grant/reason :kind :signer-alg :context :sig-alg})

(defn- ->wire-kw [x]
  (if (string? x) (some-> x str/trim (str/replace #"^:" "") not-empty keyword) x))

(defn- legacy-relaxation-key?
  [k]
  (and (keyword? k)
       (nil? (namespace k))
       (str/starts-with? (name k) "legacy-")))

(defn normalize-wire-grant-v1
  "Normalizes JSON string/snake_case keys and keyword fields on wire `:grant-v1`
   and `:grant-revocation-v1` maps. Strips untrusted `:legacy-*` relaxation flags
   (such as `:legacy-adapter?`) so wire grants can never trigger internal
   legacy-adapter relaxations (`BIP-072B R6a`)."
  [x]
  (cond
    (map? x)
    (reduce-kv
     (fn [acc k v]
       (let [k' (if (string? k) (->wire-kw (str/replace k "_" "-")) k)]
         (if (legacy-relaxation-key? k')
           acc
           (assoc acc k' (cond (= :grant/ops k') (if (coll? v) (into #{} (map ->wire-kw) v) v)
                               (wire-grant-kw-keys k') (->wire-kw v)
                               :else (normalize-wire-grant-v1 v))))))
     {} x)
    (sequential? x) (mapv normalize-wire-grant-v1 x)
    :else x))

(defn issue-grant
  "Pure Wave A root `:grant-v1` issuer wrapping `validate-grant-schema` + P2 `:context :grant`.
   Rejects `:vault-spend` (`:grant-vault-issuance-held`) unless `(true? (:enable-vault-dac-issuance? opts))`,
   legacy adapters, parent-cid roots, and nil/missing `:grant/budget`. Signs with hex-normalized proof for EDN safety."
  ([signer-or-priv spec] (issue-grant signer-or-priv spec (pqc/default-mldsa65-provider) nil))
  ([signer-or-priv spec dsa-provider]
   (if (and (map? dsa-provider) (not (contains? dsa-provider :sign-fn)) (contains? dsa-provider :enable-vault-dac-issuance?))
     (issue-grant signer-or-priv spec (pqc/default-mldsa65-provider) dsa-provider)
     (issue-grant signer-or-priv spec dsa-provider nil)))
  ([signer-or-priv spec dsa-provider opts]
   (cond
     (not (map? spec))
     (fail-grant :grant-malformed)

     (and (= :vault-spend (:grant/kind spec))
          (not (true? (:enable-vault-dac-issuance? opts))))
     (fail-grant :grant-vault-issuance-held nil {:kind :vault-spend})

     (contains? spec :legacy-adapter?)
     (fail-grant :grant-legacy-adapter-forbidden)

     (some? (:grant/parent-cid spec))
     (fail-grant :grant-root-cannot-have-parent)

     (nil? (:grant/budget spec))
     (fail-grant :grant-missing-budget)

     :else
     (let [issuer-canon (principal/canonical-principal-id (:grant/issuer spec) {:allow-v0? true})
           sub-raw (:grant/subject spec)
           base (-> (canonical-grant-body spec)
                    (assoc :bitecho/type :grant-v1
                           :grant/issuer (or issuer-canon (:grant/issuer spec))
                           :grant/subject (if (string? sub-raw)
                                            (or (principal/canonical-principal-id sub-raw {:allow-v0? true}) sub-raw)
                                            sub-raw)
                           :grant/depth 0))
           v-res (validate-grant-schema base)]
       (if-not (:ok? v-res)
         v-res
         (let [gid (grant-id base)
               sb-res (principal/signing-bytes "bitecho-grant-v1" (:grant/network-uri base) base)]
           (if-not (:ok? sb-res)
             (fail-grant (:error sb-res))
             (let [p-res (sign-grant-context-proof signer-or-priv (:grant/issuer base) (:bytes sb-res) dsa-provider)]
               (if-not (:ok? p-res)
                 p-res
                 {:ok? true
                  :grant (assoc base :grant/id gid :grant/proof (:proof p-res))
                  :effects []})))))))))

(defn- build-typed-grant
  [signer-or-priv kind default-budget spec dsa-provider]
  (if-not (map? spec)
    (fail-grant :grant-malformed)
    (let [merged (cond-> (assoc spec :grant/kind kind)
                   (and (some? default-budget) (not (contains? spec :grant/budget)))
                   (assoc :grant/budget default-budget))]
      (issue-grant signer-or-priv merged dsa-provider))))

(defn issue-admission-grant
  "Pure Wave A `:admission` root grant builder (explicitly non-monetary `{:kind :none}`)."
  ([signer-or-priv spec] (issue-admission-grant signer-or-priv spec (pqc/default-mldsa65-provider)))
  ([signer-or-priv spec dsa-provider]
   (build-typed-grant signer-or-priv :admission {:kind :none} spec dsa-provider)))

(defn issue-peer-rpc-grant
  "Pure Wave A `:peer-rpc` root grant builder (requires explicit `:grant/budget`)."
  ([signer-or-priv spec] (issue-peer-rpc-grant signer-or-priv spec (pqc/default-mldsa65-provider)))
  ([signer-or-priv spec dsa-provider]
   (build-typed-grant signer-or-priv :peer-rpc nil spec dsa-provider)))

(defn issue-app-grant
  "Pure Wave A `:app-grant` root grant builder (requires explicit `:grant/budget`)."
  ([signer-or-priv spec] (issue-app-grant signer-or-priv spec (pqc/default-mldsa65-provider)))
  ([signer-or-priv spec dsa-provider]
   (build-typed-grant signer-or-priv :app-grant nil spec dsa-provider)))

(defn issue-caretaker-grant
  "Pure Wave A `:caretaker` root grant builder (requires explicit `:grant/budget`)."
  ([signer-or-priv spec] (issue-caretaker-grant signer-or-priv spec (pqc/default-mldsa65-provider)))
  ([signer-or-priv spec dsa-provider]
   (build-typed-grant signer-or-priv :caretaker nil spec dsa-provider)))

(defn issue-read-grant
  "Pure Wave A `:read` root grant builder (explicitly non-monetary `{:kind :none}`)."
  ([signer-or-priv spec] (issue-read-grant signer-or-priv spec (pqc/default-mldsa65-provider)))
  ([signer-or-priv spec dsa-provider]
   (build-typed-grant signer-or-priv :read {:kind :none} spec dsa-provider)))

;; =============================================================================
;; BIP-070 Wave 1: Single Canonical Partitioned Revocation Store API
;; =============================================================================

(def revocation-domains
  "Partitioned domains managed by the canonical revocation store."
  #{:grants :principals :deploy-authorities :leases})

(def ^:private principal-alias-domains #{:principals :deploy-authorities})

(defn- normalize-rev-id
  [domain id]
  (when-let [s (cond (string? id) (str/lower-case (str/trim id))
                     (keyword? id) (str/lower-case (name id))
                     (fressian/bytes? id) (str/lower-case (basalt/bytes->hex id)))]
    (when-not (str/blank? s)
      (if (principal-alias-domains domain)
        (or (principal/canonical-principal-id s {:allow-v0? true}) s)
        s))))

(defn init-revocation-store
  "Initializes an empty pure Sans-IO canonical partitioned revocation store."
  []
  (zipmap revocation-domains (repeat {:ids #{} :records {}})))

(defn revoke-id
  "Purely records a revocation for `id` in `domain` with optional `record` metadata."
  ([store domain id] (revoke-id store domain id nil))
  ([store domain id record]
   (let [st (merge (init-revocation-store) (when (map? store) store))
         nid (normalize-rev-id domain id)]
     (if (and (revocation-domains domain) nid)
       (cond-> (update-in st [domain :ids] (fnil conj #{}) nid)
         (some? record) (assoc-in [domain :records nid] record))
       st))))

(defn- fold-rev-coll
  [store domain xs]
  (cond
    (map? xs) (reduce-kv #(revoke-id %1 domain %2 (when (map? %3) %3)) store xs)
    (coll? xs) (reduce #(revoke-id %1 domain %2) store xs)
    :else store))

(defn revocation-record-path
  "BIP-081 W5 (CC-5.2): Canonical Record tombstone path for a revocation:
   - `:grants` -> `\"grant/<issuer>/<grant-id>\"` (with `\"_\"` when issuer is omitted)
   - `:principals` -> `\"grant/principal/<id>\"`
   - `:deploy-authorities` -> `\"grant/deploy-authority/<id>\"`
   - `:leases` -> `\"grant/lease/<id>\"`"
  ([domain id] (revocation-record-path domain id nil))
  ([domain id issuer]
   (when-let [nid (normalize-rev-id domain id)]
     (case domain
       :grants (str "grant/" (or (when issuer (principal/canonical-principal-id issuer {:allow-v0? true}))
                                 (when (schema/non-blank-str? issuer) (str/lower-case (str/trim issuer)))
                                 "_") "/" nid)
       :principals (str "grant/principal/" nid)
       :deploy-authorities (str "grant/deploy-authority/" nid)
       :leases (str "grant/lease/" nid)
       nil))))

(defn record-revocation-tombstone
  "BIP-081 W5 (CC-5.2): Stores a revocation as a canonical `nil`-target Record tombstone
   at `grant/<issuer>/<grant-id>` (or domain prefix) in the unified Record table via
   `record/apply-revocation-tombstone`. Returns `{:ok? bool :state state' :table table' :path path :effects [...]}`."
  ([state-or-table domain id] (record-revocation-tombstone state-or-table domain id {}))
  ([state-or-table domain id opts]
   (let [path (revocation-record-path domain id (or (:issuer opts) (get-in opts [:record :grant/issuer])))]
     (if-not (and (revocation-domains domain) path)
       (fail-grant :grant-revocation-malformed)
       (record/apply-revocation-tombstone state-or-table (assoc opts :path path :domain domain :id (normalize-rev-id domain id)))))))

(defn revocation-table-ids
  "BIP-081 W5 (CC-5.2): Pure view over the unified Record table returning the set of
   revoked IDs for `domain` from `nil`-target tombstones under the `\"grant/\"` prefix."
  [state-or-table domain]
  (into #{}
        (keep (fn [[dom rid]] (when (= domain dom) (normalize-rev-id dom rid))))
        (record/revocation-tombstone-entries state-or-table)))

(defn hydrate-revocations
  "Purely hydrates a canonical partitioned revocation view from unified Record table tombstones
   (`[:durable :records]` / `:record-table` under `grant/`) and `:revocations`."
  [state]
  (let [base (init-revocation-store)
        existing (when (map? state)
                   (or (when (map? (:revocations state)) (:revocations state))
                       (when (every? #(map? (get state %)) revocation-domains) state)))
        st0 (if existing
              (reduce #(-> %1 (fold-rev-coll %2 (:ids (get existing %2))) (fold-rev-coll %2 (:records (get existing %2))))
                      base revocation-domains)
              base)]
    (if-not (map? state)
      st0
      (let [st1 (reduce #(fold-rev-coll %1 %2 (revocation-table-ids state %2)) st0 revocation-domains)]
        (cond-> st1
          (map? (:revocations state)) (-> (fold-rev-coll :grants (:by-grant-id (:revocations state)))
                                          (fold-rev-coll :grants (:ids (:revocations state))))
          (coll? (:revocation-ids state)) (fold-rev-coll :grants (:revocation-ids state))
          (coll? (:deploy-authority-revocations state)) (fold-rev-coll :deploy-authorities (:deploy-authority-revocations state))
          (coll? (:signer-revocations state)) (fold-rev-coll :principals (:signer-revocations state))
          (coll? (:lease-revocations state)) (fold-rev-coll :leases (:lease-revocations state)))))))

(defn revocation-ids-for
  "BIP-081 W5 (CC-5.2): Pure view returning the canonical set of revoked IDs in `domain`
   (or union across all domains when `domain` is `:all`) from unified Record table tombstones
   and `:revocations`."
  [state-or-opts domain]
  (cond
    (set? state-or-opts) state-or-opts
    (map? state-or-opts) (let [store (hydrate-revocations state-or-opts)]
                           (into (set (:revocation-ids state-or-opts))
                                 (mapcat #(get-in store [% :ids]))
                                 (if (= :all domain) revocation-domains [domain])))
    (coll? state-or-opts) (set state-or-opts)
    :else #{}))

(defn revoked?
  "Purely checks whether `id` is revoked in `domain` of `store-or-state` (alias-aware for principals).
   BIP-081 W5 (CC-5.2): Reads as a pure view over the unified Record table (`[:durable :records]` /
   `:record-table`) tombstones under `grant/`, with compatibility fallback to `:revocations`."
  ([store-or-state domain id] (revoked? store-or-state domain id {}))
  ([store-or-state domain id {:keys [rotation-registry]}]
   (boolean
    (when (and (revocation-domains domain) (some? id) (map? store-or-state))
      (let [rt-ids (revocation-table-ids store-or-state domain)
            store (cond
                    (set? (get-in store-or-state [domain :ids])) store-or-state
                    (set? (get-in store-or-state [:revocations domain :ids])) (:revocations store-or-state)
                    (seq rt-ids) nil
                    :else (hydrate-revocations store-or-state))
            id-set (into rt-ids (get-in store [domain :ids] #{}))
            nid (normalize-rev-id domain id)]
        (when (and (seq id-set) nid)
          (or (contains? id-set nid)
              (when (principal-alias-domains domain)
                (or (some id-set (or (principal/identity-alias-set id rotation-registry) #{nid}))
                    (some #(principal/principal-equal? id % rotation-registry) id-set))))))))))

(defn check-revocation-view
  "BIP-081 W5 (CC-5.2, Lumen 1163): Pure fail-closed revocation check over the unified
   Record table prefix view (`grant/`), enforcing `:max-revocation-staleness-epochs`
   (default 64) BEFORE accepting a non-revoked verdict."
  ([store-or-state domain id] (check-revocation-view store-or-state domain id {}))
  ([store-or-state domain id {:keys [current-epoch revocation-sync-epoch max-revocation-staleness-epochs] :as opts}]
   (let [max-stale (if (contains? opts :max-revocation-staleness-epochs)
                     max-revocation-staleness-epochs
                     default-max-revocation-staleness-epochs)]
     (cond
       (or (not (nonneg-int? current-epoch)) (not (nonneg-int? max-stale))
           (and (some? revocation-sync-epoch) (not (nonneg-int? revocation-sync-epoch))))
       (fail-grant :grant-missing-clock nil {:domain domain :id id})

       (and (some? revocation-sync-epoch) (exact> (exact- current-epoch revocation-sync-epoch) max-stale))
       (fail-grant :revocation-state-stale nil {:current-epoch current-epoch :sync-epoch revocation-sync-epoch :max-staleness max-stale})

       (revoked? store-or-state domain id opts)
       (fail-grant :grant-revoked nil {:domain domain :id id})

       :else {:ok? true :revoked? false :effects []}))))

