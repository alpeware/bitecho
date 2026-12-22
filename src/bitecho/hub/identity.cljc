(ns bitecho.hub.identity
  "BIP-059-S6-5c: Pure Sans-IO Identity, Petnames, Directory, Rolodex, Backup & State Export/Import Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Collapses all inline diagnostic map mutations into `common/bump-diag` (`DIAG_UPDATE_IN` ratchet).
   - Mounts into `bitecho.kernel` via `bitecho.fx/mount` (`step-identity-hub`, `mount-identity-hub`) matching
     the locked S6-1 r2 / S6-2 r1 / S6-3 r2 template (ingress guard + subtracted `diag-delta-effects` +
     `:privkey-bytes` stripping per `Axiom 2895 L1`)."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as common]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.index.datalog :as read-index]
            [bitecho.rendezvous.core :as rendezvous]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(defn- sync-read-index-subnets
  [state prev-state]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/sync-subscribed-subnets prev-ri (:subscribed-subnets state))
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(def ^:private petname-validation-reason
  "Petname must be 1-64 chars matching ^[a-zA-Z0-9._-]+$ (optional leading @) and must not be a hex pubkey or ech1... address.")

(defn- effective-chain-epoch
  "Returns the best-known on-chain epoch from :epoch and [:account :finalized-epoch]."
  [state]
  (max (long (or (:epoch state) 0))
       (long (or (get-in state [:account :finalized-epoch]) 0))))

;; =============================================================================
;; 1. Directory Proof-of-Possession, Descriptor Validation & Signing
;; =============================================================================

(defn valid-directory-path?
  "Validates either a flat nickname (e.g. `alice`) or a BIP-024 hierarchical directory path
   (e.g. `root/protocol/dev/nexus`) where every slash-separated segment satisfies `common/valid-petname?`,
   rejecting leading/trailing slashes, empty segments, and `.` / `..` traversal segments."
  [s]
  (boolean
   (and (string? s)
        (not (str/blank? s))
        (let [t (str/trim s)]
          (and (not (str/starts-with? t "/"))
               (not (str/ends-with? t "/"))
               (not (str/includes? t "//"))
               (let [segs (str/split t #"/" -1)]
                 (and (seq segs)
                      (every? (fn [seg]
                                (and (not (str/blank? seg))
                                     (not (contains? #{"." ".."} seg))
                                     (common/valid-petname? seg)))
                              segs))))))))

(defn normalize-directory-path
  "Normalizes a flat nickname or BIP-024 hierarchical directory path segment-by-segment."
  [s]
  (when (string? s)
    (let [trimmed (str/replace (str/trim s) #"^/+|/+$" "")]
      (str/join "/" (map common/normalize-petname (str/split trimmed #"/"))))))

(defn create-directory-pop
  "Creates an agent Proof-of-Possession (PoP) map signed by agent-privkey-bytes.
   Optionally signs with prev-privkey-bytes to prove key rotation continuity.
   Optionally binds advertised :crypto-suites and BIP B §3 static hybrid :kem-keys."
  [agent-privkey-bytes {:keys [domain nickname pubkey home-set epoch prev-pubkey prev-privkey-bytes crypto-suites kem-keys]}]
  (let [kem-res (when (some? kem-keys) (sb/normalize-kem-keys-input kem-keys))]
    (when (and (valid-directory-path? nickname)
               (common/valid-pubkey-hex? pubkey)
               (or (nil? epoch) (integer? epoch))
               (or (nil? kem-keys) (:ok? kem-res))
               (or (nil? prev-pubkey)
                   (and (common/valid-pubkey-hex? prev-pubkey)
                        (not= (common/normalize-pubkey-hex prev-pubkey) (common/normalize-pubkey-hex pubkey))
                        (some? prev-privkey-bytes))))
      (let [norm-nick (normalize-directory-path nickname)
            norm-pub (common/normalize-pubkey-hex pubkey)
            norm-domain (if (or (nil? domain) (str/blank? domain)) "bitecho.org" (str/lower-case (str/trim domain)))
            sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                   (let [n (rendezvous/normalize-home-node hn)]
                                                     (when (and (string? n) (not (str/blank? n))) n)))
                                                 home-set))))
            ep (long (or epoch 0))
            norm-prev (when prev-pubkey (common/normalize-pubkey-hex prev-pubkey))
            suites-str (when (seq crypto-suites)
                         (str/join "," (map #(if (keyword? %) (name %) (str %)) crypto-suites)))
            norm-kem (:kem-keys kem-res)
            kem-str (when norm-kem (sb/canonical-kem-keys-str norm-kem))
            base-canonical (str "bitecho-directory-pop-v1|" norm-domain "|" norm-nick "|" norm-pub "|"
                                (str/join "," sorted-hs) "|" ep "|" (or norm-prev ""))
            with-suites (if (seq suites-str)
                          (str base-canonical "|" suites-str)
                          base-canonical)
            canonical-str (if kem-str
                            (str with-suites "|kem=" kem-str)
                            with-suites)
            sig-bytes (crypto/sign agent-privkey-bytes (fressian/utf8->bytes canonical-str))
            sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
            rot-sig-bytes (when norm-prev
                            (crypto/sign prev-privkey-bytes (fressian/utf8->bytes canonical-str)))
            rot-sig-hex (when rot-sig-bytes
                          (if (string? rot-sig-bytes) rot-sig-bytes (basalt/bytes->hex rot-sig-bytes)))]
        (cond-> {:domain norm-domain
                 :nickname norm-nick
                 :pubkey norm-pub
                 :home-set sorted-hs
                 :epoch ep
                 :pop-signature sig-hex}
          (seq crypto-suites) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) crypto-suites)))
          norm-kem (assoc :kem-keys norm-kem)
          norm-prev (assoc :prev-pubkey norm-prev
                           :rotation-signature rot-sig-hex))))))

(defn normalize-wire-map
  "Normalizes map keys to hyphenated keywords. Handles string or keyword keys.
   Returns nil if m is not a map."
  [m]
  (when (map? m)
    (into {}
          (for [[k v] m]
            (let [k-norm (cond
                           (keyword? k)
                           (if-let [ns (namespace k)]
                             (keyword ns (str/replace (name k) #"_" "-"))
                             (keyword (str/replace (name k) #"_" "-")))
                           (string? k)
                           (let [cleaned (str/replace (str/replace k #"^:+" "") #"_" "-")]
                             (if (str/includes? cleaned "/")
                               (let [[ns n] (str/split cleaned #"/" 2)]
                                 (keyword ns n))
                               (keyword cleaned)))
                           :else (keyword (str/replace (str k) #"_" "-")))]
              [k-norm v])))))

(defn verify-directory-pop
  "Verifies an agent Proof-of-Possession (PoP) map.
   Returns true iff the agent signature verifies under pubkey and (if key rotation)
   the rotation signature verifies under prev-pubkey.
   Strictly fails closed returning false on any malformed, mistyped, or invalid input."
  [pop-map]
  (try
    (let [pop-m (normalize-wire-map pop-map)]
      (boolean
       (when (and (map? pop-m)
                  (string? (:nickname pop-m))
                  (valid-directory-path? (:nickname pop-m))
                  (string? (:pubkey pop-m))
                  (common/valid-pubkey-hex? (:pubkey pop-m))
                  (string? (:domain pop-m))
                  (not (str/blank? (:domain pop-m)))
                  (string? (:pop-signature pop-m))
                  (not (str/blank? (:pop-signature pop-m)))
                  (or (nil? (:epoch pop-m)) (integer? (:epoch pop-m)))
                  (or (nil? (:home-set pop-m))
                      (and (coll? (:home-set pop-m))
                           (every? (fn [x] (or (string? x) (keyword? x) (symbol? x))) (:home-set pop-m)))))
         (let [norm-domain (str/lower-case (str/trim (:domain pop-m)))
               norm-nick (normalize-directory-path (:nickname pop-m))
               norm-pub (common/normalize-pubkey-hex (:pubkey pop-m))
               hs (or (:home-set pop-m) [])
               sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                      (let [n (rendezvous/normalize-home-node hn)]
                                                        (when (and (string? n) (not (str/blank? n))) n)))
                                                    hs))))
               ep (long (or (:epoch pop-m) 0))
               prev-pk (:prev-pubkey pop-m)
               rot-sig (:rotation-signature pop-m)
               has-rot? (or (some? prev-pk) (some? rot-sig))
               norm-prev (when (and (string? prev-pk) (common/valid-pubkey-hex? prev-pk))
                           (common/normalize-pubkey-hex prev-pk))
               suites (or (:crypto-suites pop-m) (get pop-m "crypto_suites") (get pop-m "crypto-suites"))
               suites-str (when (seq suites)
                            (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
               raw-kem (:kem-keys pop-m)
               kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))
               kem-ok? (or (nil? raw-kem) (:ok? kem-res))
               kem-str (when (and kem-ok? (some? raw-kem))
                         (sb/canonical-kem-keys-str (:kem-keys kem-res)))
               base-canonical (str "bitecho-directory-pop-v1|" norm-domain "|" norm-nick "|" norm-pub "|"
                                   (str/join "," sorted-hs) "|" ep "|" (or norm-prev ""))
               with-suites (if (seq suites-str)
                             (str base-canonical "|" suites-str)
                             base-canonical)
               canonical-str (if kem-str
                               (str with-suites "|kem=" kem-str)
                               with-suites)
               pub-bytes (try (basalt/hex->bytes norm-pub) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-bytes (try (basalt/hex->bytes (:pop-signature pop-m)) (catch #?(:clj Exception :cljs :default) _ nil))
               pop-valid? (boolean (and kem-ok?
                                        pub-bytes sig-bytes
                                        (crypto/verify pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes)))]
           (if-not pop-valid?
             false
             (if has-rot?
               (let [rot-keys-valid? (and (string? prev-pk)
                                          (common/valid-pubkey-hex? prev-pk)
                                          (string? rot-sig)
                                          (not (str/blank? rot-sig))
                                          norm-prev
                                          (not= norm-prev norm-pub))
                     prev-pub-bytes (when rot-keys-valid? (try (basalt/hex->bytes norm-prev) (catch #?(:clj Exception :cljs :default) _ nil)))
                     rot-sig-bytes (when rot-keys-valid? (try (basalt/hex->bytes rot-sig) (catch #?(:clj Exception :cljs :default) _ nil)))]
                 (boolean (and prev-pub-bytes rot-sig-bytes
                               (crypto/verify prev-pub-bytes (fressian/utf8->bytes canonical-str) rot-sig-bytes))))
               true))))))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn- principal-matches-pubkey?
  "Returns true if `principal-id` (v0 hex or v1 `echp1...`) matches Ed25519 `pubkey-hex`."
  [principal-id pubkey-hex]
  (let [norm-pk (common/normalize-pubkey-hex pubkey-hex)
        pid-str (when (string? principal-id) (str/lower-case (str/trim principal-id)))]
    (boolean
     (and norm-pk pid-str
          (or (= pid-str norm-pk)
              (let [ed-pid (principal/derive-principal-id :ed25519 norm-pk)]
                (and (:ok? ed-pid)
                     (= pid-str (str/lower-case (:principal-id ed-pid))))))))))

(defn validate-directory-register-request
  "Pure Sans-IO BIP A Wave 1a (U1) validator for directory registration/renewal requests.
   Enforces fail-closed:
   1. Optional `:kem-keys` validation (`:invalid-kem-keys` -> 400, monotonic `:kem/seq` -> 400).
   2. Valid cryptographic PoP (`verify-directory-pop`) -> 400 `:invalid-directory-pop`.
   3. Strict PoP <-> URL domain and nickname/path binding (case-normalized) -> 400 `:directory-pop-path-mismatch`.
   4. Reserved Circle/system directory names require allowlisted pubkey -> 403 `:directory-name-reserved`.
   5. Sticky owner lock (persists past descriptor expiry): existing name owned by another pubkey
      is rejected with 403 `:directory-owner-mismatch` unless authorized by either:
      - a valid §2.4 `rotation-record` (`principal/verify-rotation-record`) binding `existing -> pop-pub`, or
      - a PoP-embedded `prev-pubkey` + `rotation-signature` matching `existing-pubkey`.
   Every rejection includes a counted `:diagnose` map (Rule 5)."
  [{:keys [net-uri dir-path pop existing-descriptor rotation-record allowlist reserved-names current-epoch]}]
  (let [pop-m (normalize-wire-map pop)
        raw-kem (when (map? pop-m) (:kem-keys pop-m))
        kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))]
    (cond
      (and (some? raw-kem) (not (:ok? kem-res)))
      {:ok? false
       :status 400
       :error :invalid-kem-keys
       :diagnose {:effect :diagnose
                  :reason :invalid-kem-keys
                  :path dir-path}}

      (not (and (map? pop) (verify-directory-pop pop)))
      {:ok? false
       :status 400
       :error :invalid-directory-pop
       :diagnose {:effect :diagnose
                  :reason :invalid-directory-pop
                  :path dir-path}}

      :else
      (let [pop-domain (str/lower-case (str/trim (str (:domain pop-m))))
            pop-nick (normalize-directory-path (:nickname pop-m))
            pop-pub (common/normalize-pubkey-hex (:pubkey pop-m))
            req-domain (when (and (string? net-uri) (not (str/blank? net-uri)))
                         (str/lower-case (str/trim net-uri)))
            req-nick (when (and (string? dir-path) (valid-directory-path? dir-path))
                       (normalize-directory-path dir-path))
            eff-reserved (if (some? reserved-names)
                           (into #{} (keep (fn [s]
                                             (when (and (string? s) (not (str/blank? s)))
                                               (str/lower-case (str/trim s)))))
                                 reserved-names)
                           config/default-reserved-directory-names)
            eff-allowlist (into #{} (keep common/normalize-pubkey-hex)
                                (if (some? allowlist)
                                  allowlist
                                  (vals config/default-circle-member-pubkeys)))
            first-seg (when req-nick (first (str/split req-nick #"/")))
            existing-m (when (map? existing-descriptor) (normalize-wire-map existing-descriptor))
            existing-pub (when existing-m
                           (common/normalize-pubkey-hex (or (:pubkey existing-m) (:agent-pubkey existing-m))))
            prev-kem-res (when (some? (:kem-keys existing-m))
                           (sb/normalize-kem-keys-input (:kem-keys existing-m)))
            prev-kem (when (:ok? prev-kem-res) (:kem-keys prev-kem-res))
            next-kem (when (:ok? kem-res) (:kem-keys kem-res))
            kem-downgrade? (and prev-kem next-kem
                                (not= prev-kem next-kem)
                                (not (:ok? (sb/validate-kem-keys-transition (:kem/seq prev-kem) next-kem))))
            pop-prev-pub (when-let [p (:prev-pubkey pop-m)] (common/normalize-pubkey-hex p))
            pop-rot-authorized? (and existing-pub
                                     (= pop-prev-pub existing-pub)
                                     (string? (:rotation-signature pop-m))
                                     (not (str/blank? (:rotation-signature pop-m))))
            rot-rec-authorized? (when (and existing-pub (map? rotation-record))
                                  (let [vr (principal/verify-rotation-record rotation-record)]
                                    (and (:ok? vr)
                                         (principal-matches-pubkey? (:prev-principal-id vr) existing-pub)
                                         (principal-matches-pubkey? (:new-principal-id vr) pop-pub))))]
        (cond
          (or (nil? req-nick)
              (not= pop-nick req-nick)
              (and req-domain (not= pop-domain req-domain)))
          {:ok? false
           :status 400
           :error :directory-pop-path-mismatch
           :diagnose {:effect :diagnose
                      :reason :directory-pop-path-mismatch
                      :expected-path req-nick
                      :pop-path pop-nick
                      :expected-domain req-domain
                      :pop-domain pop-domain}}

          (and (or (contains? eff-reserved req-nick)
                   (contains? eff-reserved first-seg))
               (not (contains? eff-allowlist pop-pub)))
          {:ok? false
           :status 403
           :error :directory-name-reserved
           :diagnose {:effect :diagnose
                      :reason :directory-name-reserved
                      :path req-nick
                      :pubkey pop-pub}}

          (and existing-pub
               (not= existing-pub pop-pub)
               (not pop-rot-authorized?)
               (not rot-rec-authorized?))
          {:ok? false
           :status 403
           :error :directory-owner-mismatch
           :diagnose {:effect :diagnose
                      :reason :directory-owner-mismatch
                      :path req-nick
                      :existing-pubkey existing-pub
                      :requester-pubkey pop-pub}}

          kem-downgrade?
          {:ok? false
           :status 400
           :error :stale-kem-seq
           :diagnose {:effect :diagnose
                      :reason :stale-kem-seq
                      :path req-nick
                      :prev-seq (:kem/seq prev-kem)
                      :new-seq (:kem/seq next-kem)}}

          :else
          (cond-> {:ok? true
                   :status 200
                   :domain pop-domain
                   :nickname pop-nick
                   :pubkey pop-pub
                   :current-epoch current-epoch}
            next-kem (assoc :kem-keys next-kem)))))))

(defn sign-directory-descriptor
  "Signs a directory attestation descriptor under a directory authority key after verifying PoP.
   Agent self-signature proves continuity only; directory signature attests the entry."
  [directory-privkey-bytes directory-pubkey-hex pop-map {:keys [mailbox issued-epoch expires-epoch]}]
  (when (and (string? directory-pubkey-hex)
             (common/valid-pubkey-hex? directory-pubkey-hex)
             (verify-directory-pop pop-map)
             (integer? issued-epoch)
             (integer? expires-epoch)
             (>= (long expires-epoch) (long issued-epoch)))
    (let [pop-m (normalize-wire-map pop-map)
          raw-kem (:kem-keys pop-m)
          kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))]
      (when (or (nil? raw-kem) (:ok? kem-res))
        (let [domain (str/lower-case (str/trim (or (:domain pop-m) "bitecho.org")))
              norm-nick (normalize-directory-path (:nickname pop-m))
              norm-pub (common/normalize-pubkey-hex (:pubkey pop-m))
              sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                     (let [n (rendezvous/normalize-home-node hn)]
                                                       (when (and (string? n) (not (str/blank? n))) n)))
                                                   (:home-set pop-m)))))
              norm-prev (when-let [p (:prev-pubkey pop-m)] (common/normalize-pubkey-hex p))
              pop-sig (:pop-signature pop-m)
              rot-sig (or (:rotation-signature pop-m) "")
              mbox (or mailbox "")
              iss-ep (long issued-epoch)
              exp-ep (long expires-epoch)
              suites (or (:crypto-suites pop-m) (get pop-m "crypto_suites") (get pop-m "crypto-suites"))
              suites-str (when (seq suites)
                           (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
              norm-kem (:kem-keys kem-res)
              kem-str (when norm-kem (sb/canonical-kem-keys-str norm-kem))
              base-canonical (str "bitecho-directory-attestation-v1|" domain "|" norm-nick "|" norm-pub "|"
                                  (str/join "," sorted-hs) "|" mbox "|" iss-ep "|" exp-ep "|"
                                  (or norm-prev "") "|" pop-sig "|" rot-sig)
              with-suites (if (seq suites-str)
                            (str base-canonical "|" suites-str)
                            base-canonical)
              canonical-str (if kem-str
                              (str with-suites "|kem=" kem-str)
                              with-suites)
              dir-sig-bytes (crypto/sign directory-privkey-bytes (fressian/utf8->bytes canonical-str))
              dir-sig-hex (if (string? dir-sig-bytes) dir-sig-bytes (basalt/bytes->hex dir-sig-bytes))]
          (cond-> {:bitecho/type :directory-descriptor
                   :domain domain
                   :nickname norm-nick
                   :uri (str domain "/" norm-nick)
                   :pubkey norm-pub
                   :home-set sorted-hs
                   :epoch (long (or (:epoch pop-m) iss-ep))
                   :issued-epoch iss-ep
                   :expires-epoch exp-ep
                   :pop-signature pop-sig
                   :directory-pubkey (common/normalize-pubkey-hex directory-pubkey-hex)
                   :directory-signature dir-sig-hex}
            (seq suites) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) suites)))
            norm-kem (assoc :kem-keys norm-kem)
            (seq mbox) (assoc :mailbox mbox)
            norm-prev (assoc :prev-pubkey norm-prev)
            (:rotation-signature pop-m) (assoc :rotation-signature (:rotation-signature pop-m))))))))

(def default-directory-descriptor-ttl-epochs
  "Default validity window (in consensus epochs) for server-countersigned directory descriptors (~24h at 10s/epoch)."
  8640)

(defn directory-descriptor->wire-map
  "Converts a canonical keywordized directory descriptor map into a canonical
   snake_case string-keyed wire map suitable for JSON/Fressian HTTP responses."
  [desc]
  (when (map? desc)
    (let [wire-kem (when-let [k (:kem-keys desc)] (sb/kem-keys->wire-map k))]
      (cond-> {"domain" (:domain desc)
               "nickname" (:nickname desc)
               "uri" (:uri desc)
               "pubkey" (:pubkey desc)
               "home_set" (vec (or (:home-set desc) []))
               "epoch" (long (or (:epoch desc) (:issued-epoch desc) 0))
               "issued_epoch" (long (:issued-epoch desc))
               "expires_epoch" (long (:expires-epoch desc))
               "pop_signature" (:pop-signature desc)
               "directory_pubkey" (:directory-pubkey desc)
               "directory_signature" (:directory-signature desc)}
        (seq (:crypto-suites desc)) (assoc "crypto_suites" (vec (:crypto-suites desc)))
        wire-kem (assoc "kem_keys" wire-kem)
        (seq (:mailbox desc)) (assoc "mailbox" (:mailbox desc))
        (:prev-pubkey desc) (assoc "prev_pubkey" (:prev-pubkey desc))
        (:rotation-signature desc) (assoc "rotation_signature" (:rotation-signature desc))))))

(defn countersign-directory-pop
  "Countersigns a verified agent PoP map into a canonical directory descriptor
   (plus snake_case wire map) using the server's directory authority keypair.
   Returns `{:ok? true :descriptor <kw-map> :wire-map <snake-str-map>}` or
   `{:ok? false :error <reason>}`."
  ([auth-priv auth-pub pop-map current-epoch]
   (countersign-directory-pop auth-priv auth-pub pop-map current-epoch default-directory-descriptor-ttl-epochs))
  ([auth-priv auth-pub pop-map current-epoch ttl-epochs]
   (let [pop-ep (long (or (get pop-map "epoch") (:epoch pop-map) 0))
         cur-ep (long (or current-epoch 0))
         issued-ep (cond
                     (> cur-ep 1) cur-ep
                     (pos? pop-ep) pop-ep
                     :else (max 1 cur-ep))
         ttl (max 1 (long (or ttl-epochs default-directory-descriptor-ttl-epochs)))
         expires-ep (+ issued-ep ttl)
         mailbox (or (get pop-map "mailbox") (:mailbox pop-map))
         desc (sign-directory-descriptor auth-priv auth-pub pop-map
                                         {:mailbox mailbox
                                          :issued-epoch issued-ep
                                          :expires-epoch expires-ep})]
     (if desc
       {:ok? true
        :descriptor desc
        :wire-map (directory-descriptor->wire-map desc)}
       {:ok? false
        :error :invalid-directory-pop}))))

(defn verify-directory-descriptor
  "Verifies a directory descriptor against a trusted directory authority public key
   (single HEX string) or a non-empty collection/set of trusted directory authority
   public keys (per-node `:trusted-directory-pubkeys` config) and current epoch.
   Strictly fails closed returning {:ok? false :valid? false :error <reason>} on any validation failure."
  [descriptor trusted-directory-pubkey current-epoch]
  (try
    (let [desc (normalize-wire-map descriptor)
          raw-kem (when (map? desc) (:kem-keys desc))
          kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))
          trusted-set (cond
                        (string? trusted-directory-pubkey)
                        (when (common/valid-pubkey-hex? trusted-directory-pubkey)
                          #{(common/normalize-pubkey-hex trusted-directory-pubkey)})

                        (coll? trusted-directory-pubkey)
                        (let [ks (set (keep #(when (and (string? %) (common/valid-pubkey-hex? %))
                                               (common/normalize-pubkey-hex %))
                                            trusted-directory-pubkey))]
                          (when (seq ks) ks))

                        :else nil)
          desc-dir-pub (when (and (map? desc) (string? (:directory-pubkey desc))
                                  (common/valid-pubkey-hex? (:directory-pubkey desc)))
                         (common/normalize-pubkey-hex (:directory-pubkey desc)))]
      (cond
        (or (not (map? desc))
            (not (string? (:domain desc))) (str/blank? (:domain desc))
            (not (string? (:nickname desc))) (str/blank? (:nickname desc))
            (not (string? (:pubkey desc))) (str/blank? (:pubkey desc))
            (not (string? (:directory-pubkey desc))) (str/blank? (:directory-pubkey desc))
            (not (string? (:directory-signature desc))) (str/blank? (:directory-signature desc))
            (not (string? (:pop-signature desc))) (str/blank? (:pop-signature desc))
            (not (integer? (:issued-epoch desc)))
            (not (integer? (:expires-epoch desc)))
            (and (some? (:epoch desc)) (not (integer? (:epoch desc))))
            (and (some? current-epoch) (not (integer? current-epoch)))
            (and (some? (:home-set desc))
                 (not (and (coll? (:home-set desc))
                           (every? (fn [x] (or (string? x) (keyword? x) (symbol? x))) (:home-set desc)))))
            (and (some? (:prev-pubkey desc)) (not (string? (:prev-pubkey desc))))
            (and (some? (:rotation-signature desc)) (not (string? (:rotation-signature desc))))
            (and (some? (:mailbox desc)) (not (string? (:mailbox desc)))))
        {:ok? false :valid? false :error "malformed-descriptor"}

        (and (some? raw-kem) (not (:ok? kem-res)))
        {:ok? false :valid? false :error "invalid-kem-keys"}

        (or (nil? trusted-set)
            (nil? desc-dir-pub)
            (not (contains? trusted-set desc-dir-pub)))
        {:ok? false :valid? false :error "untrusted-directory-authority"}

        (or (< (long (:expires-epoch desc)) (long (:issued-epoch desc)))
            (and (integer? current-epoch) (< (long (:expires-epoch desc)) (long current-epoch))))
        {:ok? false :valid? false :error "descriptor-expired"}

        (and (integer? current-epoch) (> (long (:issued-epoch desc)) (+ (long current-epoch) 2)))
        {:ok? false :valid? false :error "descriptor-future-epoch"}

        (not (verify-directory-pop desc))
        {:ok? false :valid? false :error "invalid-pop-signature"}

        :else
        (let [domain (str/lower-case (str/trim (:domain desc)))
              norm-nick (normalize-directory-path (:nickname desc))
              norm-pub (common/normalize-pubkey-hex (:pubkey desc))
              hs (or (:home-set desc) [])
              sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                     (let [n (rendezvous/normalize-home-node hn)]
                                                       (when (and (string? n) (not (str/blank? n))) n)))
                                                   hs))))
              mbox (or (:mailbox desc) "")
              iss-ep (long (:issued-epoch desc))
              exp-ep (long (:expires-epoch desc))
              norm-prev (when-let [p (:prev-pubkey desc)] (common/normalize-pubkey-hex p))
              pop-sig (:pop-signature desc)
              rot-sig (or (:rotation-signature desc) "")
              suites (or (:crypto-suites desc) (get desc "crypto_suites") (get desc "crypto-suites"))
              suites-str (when (seq suites)
                           (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
              norm-kem (:kem-keys kem-res)
              kem-str (when norm-kem (sb/canonical-kem-keys-str norm-kem))
              base-canonical (str "bitecho-directory-attestation-v1|" domain "|" norm-nick "|" norm-pub "|"
                                  (str/join "," sorted-hs) "|" mbox "|" iss-ep "|" exp-ep "|"
                                  (or norm-prev "") "|" pop-sig "|" rot-sig)
              with-suites (if (seq suites-str)
                            (str base-canonical "|" suites-str)
                            base-canonical)
              canonical-str (if kem-str
                              (str with-suites "|kem=" kem-str)
                              with-suites)
              dir-pub-bytes (try (basalt/hex->bytes desc-dir-pub) (catch #?(:clj Exception :cljs :default) _ nil))
              dir-sig-bytes (try (basalt/hex->bytes (:directory-signature desc)) (catch #?(:clj Exception :cljs :default) _ nil))]
          (if-not (and dir-pub-bytes dir-sig-bytes
                       (crypto/verify dir-pub-bytes (fressian/utf8->bytes canonical-str) dir-sig-bytes))
            {:ok? false :valid? false :error "invalid-directory-signature"}
            (let [canonical-desc (cond-> {:bitecho/type :directory-descriptor
                                          :domain domain
                                          :nickname norm-nick
                                          :uri (str domain "/" norm-nick)
                                          :pubkey norm-pub
                                          :home-set sorted-hs
                                          :epoch (long (or (:epoch desc) iss-ep))
                                          :issued-epoch iss-ep
                                          :expires-epoch exp-ep
                                          :pop-signature pop-sig
                                          :directory-pubkey desc-dir-pub
                                          :directory-signature (:directory-signature desc)}
                                   (seq suites) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) suites)))
                                   norm-kem (assoc :kem-keys norm-kem)
                                   (seq mbox) (assoc :mailbox mbox)
                                   norm-prev (assoc :prev-pubkey norm-prev)
                                   (seq rot-sig) (assoc :rotation-signature rot-sig))]
              {:ok? true :valid? true :descriptor canonical-desc})))))
    (catch #?(:clj Exception :cljs :default) _ {:ok? false :valid? false :error "malformed-descriptor"})))

(defn check-directory-suite-compatibility
  "Inspects a directory descriptor and validates compatibility with local crypto-suites.
   When `{:require-pqc? true}` is supplied, classical-only or legacy descriptors fail closed
   with `:error \"pqc-suite-required\"`.
   Returns {:ok? true :compatible? true :selected-suite suite ...} on match,
   or {:ok? false :compatible? false :error reason} on incompatibility."
  ([descriptor]
   (check-directory-suite-compatibility descriptor sealed/default-crypto-suites nil))
  ([descriptor local-suites]
   (check-directory-suite-compatibility descriptor local-suites nil))
  ([descriptor local-suites opts]
   (let [desc (normalize-wire-map descriptor)
         desc-suites (:crypto-suites desc)
         require-pqc? (boolean (:require-pqc? opts))]
     (if (seq desc-suites)
       (let [neg (sealed/negotiate-crypto-suite desc-suites local-suites {:require-pqc? require-pqc?})]
         (if (:ok? neg)
           {:ok? true :compatible? true :selected-suite (:selected-suite neg) :descriptor-suites desc-suites}
           {:ok? false
            :compatible? false
            :error (if (= "pqc-suite-required" (:error neg))
                     "pqc-suite-required"
                     "incompatible-directory-crypto-suites")
            :descriptor-suites desc-suites
            :local-suites (vec local-suites)}))
       (if require-pqc?
         {:ok? false :compatible? false :error "pqc-suite-required"}
         ;; Legacy descriptor without suite advertisement defaults to chacha20-poly1305
         (let [legacy-supported? (contains? (set (map #(if (keyword? %) (name %) (str %)) local-suites))
                                            sealed/suite-v1-chacha20poly1305)]
           (if legacy-supported?
             {:ok? true :compatible? true :selected-suite sealed/suite-v1-chacha20poly1305 :legacy? true}
             {:ok? false :compatible? false :error "legacy-descriptor-incompatible"})))))))

(defn parse-directory-descriptor-text
  "Extracts and parses a directory descriptor map from raw JSON, raw EDN,
   or a Markdown document containing a fenced ```json ... ``` block.
   Returns nil on malformed input."
  [text]
  (when (and (string? text) (not (str/blank? text)))
    (let [fenced-match (re-find #"(?s)```(?:json)?\s*([\s\S]*?)\s*```" text)
          candidate (if fenced-match (str/trim (second fenced-match)) (str/trim text))]
      (or (try
            (let [parsed (common/parse-json-str candidate true)]
              (when (and (map? parsed)
                         (or (:nickname parsed) (:pubkey parsed) (= (:bitecho/type parsed) "directory-descriptor")))
                parsed))
            (catch #?(:clj Exception :cljs :default) _ nil))
          (try
            (let [parsed (edn/read-string candidate)]
              (when (and (map? parsed)
                         (or (:nickname parsed) (:pubkey parsed) (= (:bitecho/type parsed) :directory-descriptor)))
                parsed))
            (catch #?(:clj Exception :cljs :default) _ nil))))))

;; =============================================================================
;; 2. Petnames Address-Book Reducers
;; =============================================================================

(defn exec-petname-set
  "Sets or updates a petname mapping in state."
  [state cmd-map]
  (let [raw-pname (or (get cmd-map "petname") (get cmd-map "name") (get cmd-map "nickname")
                      (:petname cmd-map) (:name cmd-map) (:nickname cmd-map))
        raw-pub (or (get cmd-map "pubkey") (:pubkey cmd-map))
        pname (common/normalize-petname raw-pname)
        pub (common/normalize-pubkey-hex raw-pub)
        ov (if (contains? cmd-map "overwrite")
             (get cmd-map "overwrite")
             (:overwrite cmd-map))
        overwrite? (boolean (or (true? ov)
                                (and (string? ov) (= "true" (str/lower-case (str/trim ov))))))]
    (cond
      (nil? pname)
      {:state state
       :response {"ok" false "error" "invalid-petname" "reason" petname-validation-reason}
       :net-envelopes []
       :stdout-events []}

      (nil? pub)
      {:state state
       :response {"ok" false "error" "invalid-pubkey"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [existing-pub (get-in state [:petnames pname])
            existing-pname (common/pubkey->petname state pub)]
        (cond
          ;; Idempotent: already bound to the same pubkey
          (= existing-pub pub)
          {:state state
           :response {"ok" true "petname" pname "pubkey" pub}
           :net-envelopes []
           :stdout-events []}

          ;; Conflict without overwrite
          (and (not overwrite?) (or (some? existing-pub) (some? existing-pname)))
          {:state state
           :response (cond-> {"ok" false "error" "petname-conflict"}
                       existing-pub (assoc "existing_pubkey" existing-pub)
                       existing-pname (assoc "existing_petname" existing-pname))
           :net-envelopes []
           :stdout-events []}

          ;; Valid set or overwrite: clean old bindings and set new 1:1 binding
          :else
          (let [clean-petnames (cond-> (:petnames state {})
                                 existing-pname (dissoc existing-pname))
                new-petnames (assoc clean-petnames pname pub)
                new-state (assoc state :petnames new-petnames)]
            {:state new-state
             :response {"ok" true "petname" pname "pubkey" pub}
             :net-envelopes []
             :stdout-events []}))))))

(defn exec-petname-list
  "Lists all petname mappings in state."
  [state]
  {:state state
   :response {"ok" true
              "petnames" (into (sorted-map) (:petnames state {}))
              "count" (count (:petnames state {}))}
   :net-envelopes []
   :stdout-events []})

(defn exec-petname-remove
  "Removes a petname mapping from state."
  [state cmd-map]
  (let [raw-pname (or (get cmd-map "petname") (get cmd-map "name") (get cmd-map "nickname")
                      (:petname cmd-map) (:name cmd-map) (:nickname cmd-map))
        raw-pub (or (get cmd-map "pubkey") (:pubkey cmd-map))
        pname (or (when raw-pname (common/normalize-petname raw-pname))
                  (when raw-pub (common/pubkey->petname state raw-pub)))
        pub (when pname (get-in state [:petnames pname]))]
    (if (and pname pub)
      (let [norm-pub (or (kp/normalize-pubkey-hex pub) pub)
            prev-seq (long (or (get-in state [:petname-tombstones norm-pub :seq])
                               (get-in state [:rolodex :seq])
                               (:backup-seq state)
                               0))
            now-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))
            new-state (-> state
                          (update :petnames dissoc pname)
                          (update :petname-meta dissoc norm-pub pub)
                          (assoc-in [:petname-tombstones norm-pub]
                                    {:deleted-ms now-ms
                                     :seq (inc prev-seq)
                                     :petname pname}))]
        {:state new-state
         :response {"ok" true "removed" true "petname" pname "pubkey" pub}
         :net-envelopes []
         :stdout-events []})
      {:state state
       :response {"ok" false "error" "petname-not-found"}
       :net-envelopes []
       :stdout-events []})))

(defn exec-petname-resolve
  "Resolves a petname or pubkey via the local address book."
  [state cmd-map]
  (let [raw-pname (or (get cmd-map "petname") (get cmd-map "name") (get cmd-map "nickname")
                      (:petname cmd-map) (:name cmd-map) (:nickname cmd-map))
        raw-pub (or (get cmd-map "pubkey") (:pubkey cmd-map))
        raw-tgt (or (get cmd-map "target") (:target cmd-map))
        resolved (cond
                   raw-pname
                   (when-let [pname (common/normalize-petname raw-pname)]
                     (when-let [pub (get-in state [:petnames pname])]
                       {:petname pname :pubkey pub}))

                   raw-pub
                   (when-let [pub (common/normalize-pubkey-hex raw-pub)]
                     (when-let [pname (common/pubkey->petname state pub)]
                       {:petname pname :pubkey pub}))

                   raw-tgt
                   (let [res (common/resolve-counterparty state raw-tgt)]
                     (when (and (:ok? res) (:petname res))
                       {:petname (:petname res) :pubkey (:pubkey res)}))

                   :else nil)]
    (if resolved
      {:state state
       :response {"ok" true "petname" (:petname resolved) "pubkey" (:pubkey resolved)}
       :net-envelopes []
       :stdout-events []}
      {:state state
       :response {"ok" false "error" "petname-not-found"}
       :net-envelopes []
       :stdout-events []})))

;; =============================================================================
;; 3. Directory Lookup, Verify, Register & Outcome Commit Reducers
;; =============================================================================

(defn split-qualified-directory-name
  "Splits a possibly domain-qualified `<domain>/<path...>` string into `[domain-or-nil path]`
   while preserving BIP-024 hierarchical slash paths (e.g. `root/protocol/dev/nexus`) and
   legacy flat nicknames (`P-SOAK-2` + `BIP-024`)."
  [raw-nick explicit-domain]
  (if (and (string? raw-nick) (not (str/blank? raw-nick)))
    (let [trimmed (str/replace (str/trim raw-nick) #"^/+|/+$" "")
          first-slash (.indexOf trimmed "/")
          non-blank-dom (when (and (string? explicit-domain) (not (str/blank? explicit-domain)))
                          (str/trim explicit-domain))]
      (if (pos? first-slash)
        (let [head (subs trimmed 0 first-slash)
              tail (subs trimmed (inc first-slash))]
          (if (str/includes? head ".")
            [(or non-blank-dom head) tail]
            [non-blank-dom trimmed]))
        [non-blank-dom trimmed]))
    [explicit-domain raw-nick]))

(defn resolve-trusted-directory-pubkeys
  "Resolves the effective trusted directory authority pubkey (string) or set of
   pubkeys for directory verification/lookup.
   Precedence (per-node-owned config with `ns1..ns3` shipped defaults):
   1. Explicit per-command `directory_pubkey` / `directory-pubkey` (pinned to that single key).
   2. Node-owned `:trusted-directory-pubkeys` set on `state` (may be empty `#{}` to distrust all).
   3. Legacy persisted state without `:trusted-directory-pubkeys`: union of
      `config/default-trusted-directory-pubkeys` (`ns1..ns3`) plus any legacy
      `(:trusted-directory-pubkey state)` / bootstrap `:directory-pubkey`."
  [state cmd-map]
  (let [cmd-pub (or (get cmd-map "directory_pubkey") (get cmd-map "directory-pubkey")
                    (:directory_pubkey cmd-map) (:directory-pubkey cmd-map))]
    (cond
      (some? cmd-pub)
      cmd-pub

      (contains? state :trusted-directory-pubkeys)
      (:trusted-directory-pubkeys state)

      :else
      (into config/default-trusted-directory-pubkeys
            (keep #(when (and (string? %) (common/valid-pubkey-hex? %))
                     (common/normalize-pubkey-hex %))
                  [(:trusted-directory-pubkey state)
                   (get-in state [:bootstrap :directory-pubkey])])))))

(defn exec-directory-verify
  "Verifies a signed directory descriptor against trusted directory keys."
  [state cmd-map]
  (let [raw-desc (or (get cmd-map "descriptor") (:descriptor cmd-map) cmd-map)
        dir-pub (resolve-trusted-directory-pubkeys state cmd-map)
        cur-ep (when (:epoch-initialized? state) (:epoch state))
        res (verify-directory-descriptor raw-desc dir-pub cur-ep)]
    (if-not (:ok? res)
      {:state state
       :response {"ok" false "error" (:error res)}
       :net-envelopes []
       :stdout-events []}
      (let [desc-map (:descriptor res)
            nick (:nickname desc-map)
            pub (:pubkey desc-map)
            prev-pub (:prev-pubkey desc-map)
            existing (get-in state [:directory-cache nick])
            existing-pub (when existing (or (:pubkey existing) (get existing "pubkey")))
            norm-pub (common/normalize-pubkey-hex pub)
            norm-existing (when existing-pub (common/normalize-pubkey-hex existing-pub))
            norm-prev (when prev-pub (common/normalize-pubkey-hex prev-pub))]
        (if (and norm-existing
                 (not= norm-existing norm-pub)
                 (or (nil? norm-prev)
                     (not= norm-existing norm-prev)))
          {:state state
           :response {"ok" false "error" "broken-key-continuity"}
           :net-envelopes []
           :stdout-events []}
          (let [new-state (assoc-in state [:directory-cache nick] desc-map)]
            {:state new-state
             :response {"ok" true
                        "nickname" nick
                        "uri" (or (:uri desc-map) (str "bitecho.org/" nick))
                        "pubkey" pub
                        "home_set" (or (:home-set desc-map) [])
                        "directory_pubkey" (:directory-pubkey desc-map)
                        "expires_epoch" (:expires-epoch desc-map)}
             :net-envelopes []
             :stdout-events []}))))))

(defn exec-directory-register
  "Prepares a signed directory registration request."
  [state cmd-map ^bytes privkey-bytes]
  (let [raw-nick (or (get cmd-map "nickname") (:nickname cmd-map)
                     (get cmd-map "name") (:name cmd-map))
        raw-domain (or (get cmd-map "domain") (:domain cmd-map))
        [split-dom nick] (split-qualified-directory-name raw-nick raw-domain)
        domain (or split-dom "bitecho.org")
        prev-pk (or (get cmd-map "prev_pubkey") (get cmd-map "prev-pubkey")
                    (:prev_pubkey cmd-map) (:prev-pubkey cmd-map))
        prev-sk-raw (or (get cmd-map "prev_privkey") (get cmd-map "prev-privkey")
                        (:prev_privkey cmd-map) (:prev-privkey cmd-map))
        raw-kem (or (get cmd-map "kem_keys") (get cmd-map "kem-keys")
                    (:kem-keys cmd-map) (:kem-keys state))
        kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))
        prev-sk-bytes (when prev-sk-raw
                        (try
                          (if (common/bytes? prev-sk-raw)
                            prev-sk-raw
                            (basalt/hex->bytes prev-sk-raw))
                          (catch #?(:clj Exception :cljs :default) _ nil)))]
    (cond
      (not (valid-directory-path? nick))
      {:state state
       :response {"ok" false "error" "invalid-nickname"}
       :net-envelopes []
       :stdout-events []}

      (and (some? raw-kem) (not (:ok? kem-res)))
      {:state (common/bump-diag state :invalid-kem-keys)
       :response {"ok" false "error" "invalid-kem-keys"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [norm-nick (normalize-directory-path nick)
            norm-domain (if (or (nil? domain) (str/blank? domain)) "bitecho.org" (str/lower-case (str/trim domain)))
            hs (if (seq (:home-set state))
                 (vec (for [hn (:home-set state)]
                        (if (map? hn) (name (or (:node-id hn) (:node hn) "node1")) (name hn))))
                 ["node1" "node2" "node3"])
            ep (effective-chain-epoch state)
            norm-kem (:kem-keys kem-res)
            pop-opts (cond-> {:domain norm-domain
                              :nickname norm-nick
                              :pubkey (:pubkey state)
                              :home-set hs
                              :epoch ep}
                       norm-kem (assoc :kem-keys norm-kem)
                       prev-pk (assoc :prev-pubkey prev-pk
                                      :prev-privkey-bytes prev-sk-bytes))
            pop (create-directory-pop privkey-bytes pop-opts)]
        (if-not pop
          {:state state
           :response {"ok" false "error" "invalid-pop-parameters"}
           :net-envelopes []
           :stdout-events []}
          (let [wire-kem (when norm-kem (sb/kem-keys->wire-map norm-kem))
                pop-str-map (cond-> {"domain" (:domain pop)
                                     "nickname" (:nickname pop)
                                     "pubkey" (:pubkey pop)
                                     "home_set" (:home-set pop)
                                     "epoch" (:epoch pop)
                                     "pop_signature" (:pop-signature pop)}
                              wire-kem
                              (assoc "kem_keys" wire-kem)
                              (:prev-pubkey pop)
                              (assoc "prev_pubkey" (:prev-pubkey pop)
                                     "rotation_signature" (:rotation-signature pop)))]
            {:state state
             :response {"ok" true
                        "nickname" norm-nick
                        "domain" norm-domain
                        "uri" (str norm-domain "/" norm-nick)
                        "pop" pop-str-map}
             :effects [{:effect :http/post-directory
                        :domain norm-domain
                        :nickname norm-nick
                        :uri (str norm-domain "/" norm-nick)
                        :path (str "/directory/v1/" norm-domain "/" norm-nick)
                        :pop pop-str-map}]
             :net-envelopes []
             :stdout-events []}))))))

(defn exec-directory-lookup
  "Looks up a directory descriptor in local state."
  [state cmd-map]
  (let [raw-nick (or (get cmd-map "nickname") (:nickname cmd-map)
                     (get cmd-map "name") (:name cmd-map))
        raw-domain (or (get cmd-map "domain") (:domain cmd-map))
        [_ nick] (split-qualified-directory-name raw-nick raw-domain)
        raw-desc (or (get cmd-map "descriptor") (:descriptor cmd-map))]
    (if-not (valid-directory-path? nick)
      {:state state
       :response {"ok" false "error" "invalid-nickname"}
       :net-envelopes []
       :stdout-events []}
      (let [norm-nick (normalize-directory-path nick)
            trusted-pub (resolve-trusted-directory-pubkeys state cmd-map)]
        (if (some? raw-desc)
          (let [verify-map (cond-> (assoc cmd-map "nickname" norm-nick)
                             (string? trusted-pub) (assoc "directory_pubkey" trusted-pub))
                v-res (exec-directory-verify state verify-map)]
            (if-not (get-in v-res [:response "ok"])
              v-res
              (let [desc (get-in (:state v-res) [:directory-cache norm-nick])]
                {:state (:state v-res)
                 :response {"ok" true "descriptor" desc}
                 :net-envelopes []
                 :stdout-events []})))
          (let [cached (get-in state [:directory-cache norm-nick])]
            (if-not cached
              {:state state
               :response {"ok" false "error" "directory-entry-not-found"}
               :net-envelopes []
               :stdout-events []}
              (if trusted-pub
                (let [v-res (verify-directory-descriptor cached trusted-pub (effective-chain-epoch state))]
                  (if (:ok? v-res)
                    {:state state
                     :response {"ok" true "descriptor" cached}
                     :net-envelopes []
                     :stdout-events []}
                    {:state state
                     :response {"ok" false "error" "directory-entry-not-found"}
                     :net-envelopes []
                     :stdout-events []}))
                {:state state
                 :response {"ok" true "descriptor" cached}
                 :net-envelopes []
                 :stdout-events []}))))))))

(defn commit-directory-register-outcome
  "Pure shell-outcome commit reducer (`BIP-037` Wave 2 #1 & Wave 3 F4; Axiom M1).
   Ingests the full-node `POST /directory/v1/<domain>/<nickname>` HTTP outcome.
   When a signed `:descriptor` is returned, verifies it via `exec-directory-verify`
   without ever weakening `verify-directory-descriptor`."
  [state res outcome]
  (let [resp (or (:response res) {})
        ok? (true? (:ok? outcome))
        status (:status outcome)
        raw-desc (or (:descriptor outcome)
                     (get outcome "descriptor"))]
    (if-not ok?
      (let [st' (common/bump-diag state :directory-register-failed)]
        {:state st'
         :response (cond-> (assoc resp
                                  "ok" false
                                  "registered" false
                                  "error" (or (:error outcome) "directory-register-failed")
                                  "failure_type" (if (= 403 status) "capability-denied" "directory-register-failed"))
                     status (assoc "http_status" status))
         :effects [{:effect :diagnose
                    :type :diagnose
                    :reason :directory-register-failed
                    :status status}]})
      (if (some? raw-desc)
        (let [nick (or (get resp "nickname") (:nickname outcome))
              v-res (exec-directory-verify state {"nickname" nick "descriptor" raw-desc})]
          (if (true? (get-in v-res [:response "ok"]))
            {:state (:state v-res)
             :response (assoc resp
                              "ok" true
                              "registered" true
                              "verified" true
                              "descriptor" raw-desc)
             :effects []}
            {:state (-> state
                        (common/bump-diag :directory-register-verify-failed)
                        (common/bump-diag :protocol-mismatch))
             :response (assoc resp
                              "ok" false
                              "registered" false
                              "error" (or (get-in v-res [:response "error"]) "directory-descriptor-invalid")
                              "failure_type" "protocol-mismatch")
             :effects [{:effect :diagnose
                        :type :diagnose
                        :reason :protocol-mismatch
                        :detail :directory-register-verify-failed}]}))
        {:state state
         :response (cond-> (assoc resp "ok" true "registered" true)
                     status (assoc "http_status" status))
         :effects []}))))

;; =============================================================================
;; 4. Subnet Subscriptions, Rolodex, Backup & State Export/Import Reducers
;; =============================================================================

(defn- subnet-root-prefix
  [sub]
  (let [s (str/lower-case (str/trim (str sub)))
        idx (str/index-of s "/")]
    (if (and idx (pos? idx)) (subs s 0 idx) s)))

(defn exec-subscribe-subnets
  "Adds subnets to `:subscribed-subnets` and proactively plans rate-limited
   `:http/fetch-keybox-bundle` rehydration for any encrypted subnets missing an active
   key epoch (`Wave 12C` / `Wave 13C`, `Axiom 2954 M2`, `Axiom 2961`, `Lumen 507`).
   - Rejects retired legacy `\"global\"` visibly with counted `:legacy-global-subnet-rejected`.
   - Counts `:subscribe-subnets-invalid` when no valid non-blank subnets are supplied.
   - Preserves additive cross-subnet subscribe (e.g. `devnet.bitecho.org` + `bitecho.org/welcome-01`
     + `chat/*`) while surfacing `\"added_subnets\"`, `\"rejected_subnets\"`,
     `\"cross_subnet_warning\"`, and truthful secret-free `\"subnet_keybox_status\"`."
  [state cmd-map]
  (let [raw-subs (or (get cmd-map "subnets") (:subnets cmd-map)
                     (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))
        items (cond
                (coll? raw-subs) raw-subs
                (string? raw-subs) (str/split raw-subs #",")
                :else [])
        trimmed (vec (remove str/blank? (map (comp str/trim str) items)))
        rejected (vec (filter #(= "global" (str/lower-case %)) trimmed))
        subs (into #{} (remove #(= "global" (str/lower-case %)) trimmed))
        node-sub (or (:subnet-id state) "global")
        node-root (when-not (= "global" node-sub) (subnet-root-prefix node-sub))]
    (cond
      (empty? subs)
      (let [err-kw (if (seq rejected) :legacy-global-subnet-rejected :subscribe-subnets-invalid)
            err-str (if (seq rejected) "legacy-global-subnet-retired" "subscribe-subnets-invalid")
            st-err (common/bump-diag state err-kw)]
        {:state st-err
         :response (cond-> {"ok" false
                            "error" err-str
                            "subnet_id" node-sub
                            "subscribed_subnets" (vec (sort (or (:subscribed-subnets state) #{})))}
                     (seq rejected) (assoc "rejected_subnets" rejected))
         :effects []
         :net-envelopes []
         :stdout-events []})

      :else
      (let [cur-subs (set (or (:subscribed-subnets state) #{}))
            added (vec (sort (remove cur-subs subs)))
            new-subs (into cur-subs subs)
            cross-subs (when node-root
                         (vec (sort (filter #(not= node-root (subnet-root-prefix %)) added))))
            now-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)
                                                         (get cmd-map "timestamp_ms") (:timestamp-ms cmd-map))
                                                     nil)
                             (:now-ms state)
                             0))
            st0 (cond-> state
                  (seq rejected) (common/bump-diag :legacy-global-subnet-rejected))
            st1 (-> st0
                    (assoc :subscribed-subnets new-subs)
                    (sync-read-index-subnets state))
            hyd (hub-msg/plan-keybox-boot-hydration st1 {:now-ms now-ms :bypass-rate-limit? false})
            st2 (:state hyd)
            hyd-effects (vec (or (:effects hyd) []))
            kb-status (p2p-ring/project-subnet-keybox-status st2 (:runtime-ctx st2))]
        {:state st2
         :response (cond-> {"ok" true
                            "subnet_id" (or (:subnet-id st2) "global")
                            "subscribed_subnets" (vec (sort new-subs))
                            "added_subnets" added
                            "keybox_hydration_queued" (count hyd-effects)
                            "subnet_keybox_status" kb-status}
                     (seq rejected) (assoc "rejected_subnets" rejected)
                     (seq cross-subs) (assoc "cross_subnet_warning" true
                                             "cross_subnet_added" cross-subs))
         :effects hyd-effects
         :net-envelopes []
         :stdout-events []}))))

(defn exec-unsubscribe-subnets
  "BIP-039 Wave B (Lumen seq 91): Removes specified subnets from `:subscribed-subnets`."
  [state cmd-map]
  (let [raw-subs (or (get cmd-map "subnets") (:subnets cmd-map)
                     (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))
        items (cond
                (coll? raw-subs) raw-subs
                (string? raw-subs) (str/split raw-subs #",")
                :else [])
        remove-set (into #{} (remove str/blank? (map (comp str/trim str) items)))
        cur-subs (set (or (:subscribed-subnets state) #{}))
        new-subs (reduce disj cur-subs remove-set)]
    {:state (-> state
                (assoc :subscribed-subnets new-subs)
                (sync-read-index-subnets state))
     :response {"ok" true
                "subnet_id" (or (:subnet-id state) "global")
                "removed" (vec (sort remove-set))
                "subscribed_subnets" (vec (sort new-subs))}
     :net-envelopes []
     :stdout-events []}))

(defn sanitize-rolodex-snapshot
  "Builds a deterministic, secret-free BIP-016 Rolodex snapshot from light-node state."
  [state next-seq node-role]
  (let [petnames (into (sorted-map)
                       (for [[k v] (or (:petnames state) {})
                             :when (and (some? k) (some? v))]
                         [(if (keyword? k) (name k) (str k)) (str v)]))
        petname-meta (into (sorted-map)
                           (for [[pk meta-m] (or (:petname-meta state) {})
                                 :when (and (some? pk) (map? meta-m))]
                             [(str pk) (select-keys meta-m [:petname :voice-id :color])]))
        subnets (vec (sort (distinct (map str (or (:subscribed-subnets state) [])))))
        sessions (into (sorted-map)
                       (for [[sid s] (or (:sessions state) {})
                             :when (and (some? sid) (map? s))]
                         [(str sid) {:peer (str (:peer s))
                                     :state (str (or (:state s) "unknown"))
                                     :epoch (long (or (:epoch s) 0))}]))]
    {:schema "bitecho/rolodex-snapshot-v1"
     :pubkey (str (or (:pubkey state) ""))
     :node-role (str (or node-role "light"))
     :seq next-seq
     :petnames petnames
     :petname-meta petname-meta
     :subscribed-subnets subnets
     :sessions sessions}))

(defn exec-rolodex-put
  "Stores a rolodex snapshot."
  [state cmd-map]
  (let [prev-seq (long (or (get-in state [:rolodex :seq]) 0))
        next-seq (inc prev-seq)
        node-role (or (get cmd-map "nodeRole") (get cmd-map "node_role") (:node-role cmd-map) "light")
        snap (sanitize-rolodex-snapshot state next-seq node-role)
        snap-cid (crypto/sha256-hex (pr-str snap))
        rolodex-rec {:seq next-seq
                     :cid snap-cid
                     :node-role (str node-role)
                     :snapshot snap}
        new-state (assoc state :rolodex rolodex-rec)]
    {:state new-state
     :response {"ok" true
                "seq" next-seq
                "cid" snap-cid
                "petnames" (count (:petnames snap))
                "subnets" (count (:subscribed-subnets snap))
                "sessions" (count (:sessions snap))
                "snapshot" snap}
     :net-envelopes []
     :stdout-events []}))

(defn exec-rolodex-status
  "Reports rolodex snapshot status."
  [state]
  (let [rec (:rolodex state)
        snap (:snapshot rec)]
    {:state state
     :response {"ok" true
                "seq" (long (or (:seq rec) 0))
                "cid" (:cid rec)
                "petnames" (count (or (:petnames state) {}))
                "subnets" (count (or (:subscribed-subnets state) []))
                "sessions" (count (or (:sessions state) {}))
                "has_snapshot" (some? snap)}
     :net-envelopes []
     :stdout-events []}))

(defn exec-rolodex-restore
  "Restores petnames/directory state from a rolodex snapshot."
  [state cmd-map]
  (let [raw-snap (or (get cmd-map "snapshot") (:snapshot cmd-map) (get-in state [:rolodex :snapshot]))]
    (if-not (map? raw-snap)
      {:state state
       :response {"ok" false "error" "missing-rolodex-snapshot"}
       :net-envelopes []
       :stdout-events []}
      (let [pnames (or (:petnames raw-snap) (get raw-snap "petnames") {})
            pmeta (or (:petname-meta raw-snap) (get raw-snap "petname-meta") (get raw-snap "petname_meta") {})
            ptomb (or (:petname-tombstones raw-snap) (get raw-snap "petname-tombstones") (get raw-snap "petname_tombstones") {})
            subs (or (:subscribed-subnets raw-snap) (get raw-snap "subscribed-subnets") (get raw-snap "subscribed_subnets") [])
            sessions (or (:sessions raw-snap) (get raw-snap "sessions") {})
            restored-seq (long (or (:seq raw-snap) (get raw-snap "seq") (get-in state [:rolodex :seq]) 0))
            clean-snap (dissoc raw-snap :private-key "private-key" :privkey "privkey")
            snap-cid (crypto/sha256-hex (pr-str clean-snap))
            merged (backup/merge-restored-state
                    state
                    {:schema backup/backup-schema-version
                     :seq restored-seq
                     :petnames pnames
                     :petname-meta pmeta
                     :petname-tombstones ptomb
                     :subscribed-subnets subs
                     :sessions sessions}
                    (or (:observed-hwm cmd-map) (get cmd-map "observed_hwm")))
            new-state (assoc (:state merged) :rolodex {:seq restored-seq :cid snap-cid :snapshot clean-snap})]
        {:state new-state
         :response {"ok" true
                    "restored" true
                    "seq" restored-seq
                    "cid" snap-cid
                    "petnames" (count (:petnames new-state))
                    "subnets" (count (:subscribed-subnets new-state))
                    "quarantined_sessions" (get-in merged [:summary :quarantined-sessions] 0)}
         :effects (:effects merged)
         :net-envelopes []
         :stdout-events []}))))

(defn exec-backup-status
  "Reports local backup status."
  [state]
  (let [pk (kp/normalize-pubkey-hex (:pubkey state))
        q-ids (vec (sort (keep (fn [[sid s]] (when (:quarantined? s) (str sid))) (:sessions state))))]
    {:state state
     :response {"ok" true
                "schema" backup/backup-schema-version
                "path" (when pk (backup/backup-pointer-path pk))
                "backup_seq" (long (or (:backup-seq state) 0))
                "last_cid" (:backup-last-cid state)
                "petnames" (count (or (:petnames state) {}))
                "petname_tombstones" (count (or (:petname-tombstones state) {}))
                "quarantined_sessions" (count q-ids)
                "quarantined_session_ids" q-ids
                "keystore_security_tier" (name (or (:keystore-security-tier state) :legacy-file-0600))}
     :net-envelopes []
     :stdout-events []}))

(defn exec-export-state
  "Batch 2 (#21): Pure Sans-IO full light-node state export via `encode-light-state`
   (or injected `:encode-fn`) with SHA-256 integrity checksum."
  ([state]
   (exec-export-state state nil))
  ([state opts]
   (let [enc-fn (or (:encode-fn opts)
                    (fn [s] (fressian/encode-wire (common/strip-secret-keys (dissoc s :ephemeral-priv)))))
         bs (enc-fn state)
         hex (str/lower-case (basalt/bytes->hex bs))
         sha (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))]
     {:state state
      :response {"ok" true
                 "state_hex" hex
                 "sha256" sha
                 "size_bytes" (fressian/count-bytes bs)
                 "pubkey" (:pubkey state)
                 "epoch" (long (or (:epoch state) 0))}
      :net-envelopes []
      :stdout-events []})))

(defn exec-import-state
  "Batch 2 (#21): Pure Sans-IO full light-node state import with fail-closed SHA-256
   verification and `decode-light-state` (or injected `:decode-fn`) restoration."
  ([state effective-map]
   (exec-import-state state effective-map nil))
  ([state effective-map opts]
   (let [dec-fn (or (:decode-fn opts) fressian/decode-local-persistence-wire)
         raw-hex (or (get effective-map "state_hex")
                     (get effective-map "state-hex")
                     (:state-hex effective-map))
         expected-sha (some-> (or (get effective-map "sha256")
                                  (:sha256 effective-map))
                              str str/trim str/lower-case not-empty)
         bs (when (and (string? raw-hex) (not (str/blank? raw-hex)))
              (try (basalt/hex->bytes (str/trim raw-hex))
                   (catch #?(:clj Exception :cljs :default) _ nil)))]
     (cond
       (nil? bs)
       {:state (common/bump-diag state :state-import-rejected)
        :response {"ok" false "error" "malformed-state-export"}
        :net-envelopes []
        :stdout-events []}

       (nil? expected-sha)
       {:state (common/bump-diag state :state-import-rejected)
        :response {"ok" false "error" "missing-state-checksum"}
        :net-envelopes []
        :stdout-events []}

       (not= expected-sha (str/lower-case (basalt/bytes->hex (crypto/sha256 bs))))
       {:state (common/bump-diag state :state-import-rejected)
        :response {"ok" false "error" "invalid-state-checksum"}
        :net-envelopes []
        :stdout-events []}

       :else
       (let [decoded (try (dec-fn bs)
                          (catch #?(:clj Exception :cljs :default) _ nil))]
         (if-not (map? decoded)
           {:state (common/bump-diag state :state-import-rejected)
            :response {"ok" false "error" "malformed-state-export"}
            :net-envelopes []
            :stdout-events []}
           (let [restored (-> state
                              (assoc :epoch (long (or (:epoch decoded) (:epoch state) 0)))
                              (update :petnames merge (or (:petnames decoded) {}))
                              (update :petname-tombstones merge (or (:petname-tombstones decoded) {}))
                              (update :artifact-pointers merge (or (:artifact-pointers decoded) {}))
                              (update :artifact-min-seqs merge (or (:artifact-min-seqs decoded) {}))
                              (update :subscribed-subnets #(into (set (or % #{})) (or (:subscribed-subnets decoded) #{})))
                              (cond-> (:governance decoded) (assoc :governance (:governance decoded))
                                      (:dac decoded) (assoc :dac (:dac decoded))
                                      (:spend-dacs decoded) (update :spend-dacs merge (:spend-dacs decoded))))]
             {:state restored
              :response {"ok" true
                         "epoch" (:epoch restored)
                         "petnames" (count (or (:petnames restored) {}))
                         "sha256" (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))}
              :net-envelopes []
              :stdout-events []})))))))

;; =============================================================================
;; BIP-059-S6-5c: Canonical Hub Step Reducer & `fx/mount`
;; =============================================================================

(defn- diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for diagnostic counters incremented between
   `prev-state` and `next-state`, subtracting already-lifted `:fx/diagnose` frequencies
   (`S6-1 r2 M1`) so failure paths never double-count."
  [prev-state next-state lifted-fx op]
  (let [d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (integer? v1)
         (let [v0 (long (or (get d0 k) 0))
               delta (- (long v1) v0)
               extra (- delta (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose
                                      :code k
                                      :op op}))
             acc))
         acc))
     []
     d1)))

(defn exec-identity
  "Pure identity query returning local pubkey, fingerprint, ICE credentials, and optional DAC summary."
  [state]
  {:state state
   :response (cond-> {"ok" true
                      "pubkey" (:pubkey state)
                      "fingerprint" (:fingerprint state)
                      "ice_ufrag" (get-in state [:ice-creds :ufrag])
                      "ice_pwd" (get-in state [:ice-creds :pwd])}
               (:dac state) (assoc "dac" (common/dac-summary (:dac state))))
   :net-envelopes []
   :stdout-events []})

(defn step-identity-hub
  "Pure canonical hub step reducer `(step-identity-hub slice event) -> [slice' canonical-fx]`.
   Routes `:hub.identity/*` ops (or `:action` keywords via `:hub.identity/exec`) onto the
   extracted identity/petname/directory/rolodex/backup/export/import hub functions and lifts
   outcomes into the 10-family `:fx/*` algebra (`bitecho.fx/lift-result`), strictly stripping
   secret keys via single-source `common/strip-secret-keys` (`Axiom 2895 L1` / `Lumen 464 L1`)."
  [slice event]
  (let [st0 (if (map? slice) slice {})
        raw-op (or (:action event) (:op event))
        op (if (and (keyword? raw-op) (nil? (namespace raw-op)))
             (keyword "hub.identity" (name raw-op))
             raw-op)
        cmd (or (:cmd event) {})
        priv (:privkey-bytes event)
        raw-res
        (case op
          :hub.identity/exec-identity
          (exec-identity st0)

          :hub.identity/exec-petname-set
          (exec-petname-set st0 cmd)

          :hub.identity/exec-petname-list
          (exec-petname-list st0)

          :hub.identity/exec-petname-remove
          (exec-petname-remove st0 cmd)

          :hub.identity/exec-petname-resolve
          (exec-petname-resolve st0 cmd)

          :hub.identity/exec-directory-verify
          (exec-directory-verify st0 cmd)

          :hub.identity/exec-directory-register
          (exec-directory-register st0 cmd priv)

          :hub.identity/exec-directory-lookup
          (exec-directory-lookup st0 cmd)

          :hub.identity/commit-directory-register
          (commit-directory-register-outcome st0 (:res event) (:outcome event))

          :hub.identity/exec-subscribe-subnets
          (exec-subscribe-subnets st0 cmd)

          :hub.identity/exec-unsubscribe-subnets
          (exec-unsubscribe-subnets st0 cmd)

          :hub.identity/exec-rolodex-put
          (exec-rolodex-put st0 cmd)

          :hub.identity/exec-rolodex-status
          (exec-rolodex-status st0)

          :hub.identity/exec-rolodex-restore
          (exec-rolodex-restore st0 cmd)

          :hub.identity/exec-backup-status
          (exec-backup-status st0)

          :hub.identity/exec-export-state
          (exec-export-state st0 (or (:opts event) cmd))

          :hub.identity/exec-import-state
          (exec-import-state st0 cmd (:opts event))

          {:state st0
           :effects [{:fx/type :fx/diagnose
                      :code :unknown-identity-hub-op
                      :op op}]})
        safe-res (if (map? raw-res)
                   (-> raw-res
                       (dissoc :privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
                               :mldsa65-privkey-bytes :mldsa65_privkey_bytes
                               "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
                               :private-key :private_key "private-key" "private_key"
                               :privkey "privkey" :ephemeral-priv :ephemeral_priv
                               "ephemeral-priv" "ephemeral_priv")
                       (cond-> (contains? raw-res :response)
                         (update :response #(common/strip-secret-keys % priv)))
                       (cond-> (contains? raw-res :effects)
                         (update :effects #(common/strip-secret-keys % priv)))
                       (cond-> (contains? raw-res :net-envelopes)
                         (update :net-envelopes #(common/strip-secret-keys % priv)))
                       (cond-> (contains? raw-res :stdout-events)
                         (update :stdout-events #(common/strip-secret-keys % priv))))
                   raw-res)
        [st1 lifted-fx] (fx/lift-result st0 safe-res)
        diag-fx (diag-delta-effects st0 st1 lifted-fx op)]
    [st1 (mapv #(common/strip-secret-keys % priv) (into lifted-fx diag-fx))]))

(def mount-identity-hub
  "Mounted identity/petnames/directory/rolodex/backup hub reducer at `[:durable :hub/identity]` via `bitecho.fx/mount`."
  (fx/mount [:durable :hub/identity]
            step-identity-hub
            {:init-fn (fn [] {})}))
