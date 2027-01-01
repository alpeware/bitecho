(ns bitecho.core.bootstrap-codec
  "BIP-059-S6-4: Leaf pure `.cljc` bootstrap descriptor parser (`bootstrap.txt` & `bootstrap.edn`)
   shared identically across JVM (`bitecho.shell.discovery`) and Node.js (`bitecho.node-main`).
   - §5.7 Acyclicity invariant: ZERO requires of `bitecho.rpc.*`, `bitecho.hub.*`,
     `bitecho.storage.*`, or `sci.core`.
   - 0 atoms, 0 I/O, 0 wall-clock calls."
  (:require [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

(defn- normalize-relay-base-url
  "Local §5.7-acyclic mirror of `relay/normalize-relay-base-url` so `bootstrap-codec`
   never requires `bitecho.core.protocol.relay` (which requires `bitecho.rpc.envelope-v2`)."
  [relay-url]
  (when (schema/non-blank-str? relay-url)
    (-> relay-url
        str/trim
        (str/replace #"/+$" "")
        (str/replace #"/relay/v1(/+.*)?$" "")
        (str/replace #"/+$" ""))))

(def valid-pubkey-regex
  "Matches either a 64-hex raw public key or an 88-hex SubjectPublicKeyInfo string."
  #"^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{88}$")

(defn bytes->lower-hex
  "Encodes a byte array into lowercase hexadecimal."
  [bs]
  (str/lower-case (fressian/bytes->hex bs)))

(def ^:private boot-fingerprint-pattern
  #"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")

(defn normalize-fingerprint
  "Normalizes a SHA-256 DTLS fingerprint string to 32 uppercase colon-separated hex pairs,
   stripping optional leading `sha-256:` prefix and throwing `ex-info` if invalid."
  [fp]
  (when (or (nil? fp) (str/blank? (str fp)))
    (throw (ex-info "Invalid fingerprint: cannot be nil or blank" {:fingerprint fp})))
  (let [trimmed (str/trim (str fp))
        stripped (if (str/starts-with? (str/lower-case trimmed) "sha-256:")
                   (str/trim (subs trimmed 8))
                   trimmed)
        upper (str/upper-case stripped)]
    (if (re-matches boot-fingerprint-pattern upper)
      upper
      (throw (ex-info "Invalid fingerprint format" {:fingerprint fp :normalized upper})))))

(defn validate-pubkey!
  "Validates a public key hex string or v1 `echp1...` Principal ID, returning its
   canonical lowercase string or throwing `ex-info` on failure."
  [pubkey-str context-label]
  (let [cleaned (when (string? pubkey-str) (str/trim pubkey-str))]
    (cond
      (and cleaned (re-matches valid-pubkey-regex cleaned))
      (str/lower-case cleaned)

      (and cleaned (str/starts-with? (str/lower-case cleaned) "echp1"))
      (let [r (principal/normalize-id cleaned {:allow-v0? false})]
        (if (:ok? r)
          (:principal-id r)
          (throw (ex-info (str "Invalid descriptor: " context-label " principal ID is invalid")
                          {:error :invalid-descriptor
                           :field context-label
                           :pubkey pubkey-str}))))

      :else
      (throw (ex-info (str "Invalid descriptor: " context-label " public key hex string is invalid")
                      {:error :invalid-descriptor
                       :field context-label
                       :pubkey pubkey-str})))))

(defn normalize-node-entry
  "Validates and normalizes a single validator node entry map."
  [node-id-key node-map]
  (let [node-id (keyword node-id-key)
        ip (when-let [ip-raw (:ip node-map)] (str/trim (str ip-raw)))
        port (when-let [p (:port node-map)] (schema/parse-long-safe p nil))
        agent-port (when-let [ap (:agent-port node-map)] (schema/parse-long-safe ap nil))
        agent-tcp-port (when-let [atp (:agent-tcp-port node-map)] (schema/parse-long-safe atp nil))
        ingress-host (when-let [ih (:ingress-host node-map)] (str/trim (str ih)))
        ingress-port (when-let [ip-p (:ingress-port node-map)] (schema/parse-long-safe ip-p nil))
        pubkey (validate-pubkey! (:pubkey node-map) (str "node " node-id))
        raw-fp (:fingerprint node-map)
        fp (try
             (normalize-fingerprint raw-fp)
             (catch #?(:clj Exception :cljs :default) e
               (throw (ex-info (str "Invalid descriptor: invalid fingerprint for node " node-id ": " (ex-message e))
                               {:error :invalid-descriptor
                                :node-id node-id
                                :fingerprint raw-fp}))))
        ufrag (when-let [u (:ice-ufrag node-map)] (str/trim (str u)))
        pwd (when-let [p (:ice-pwd node-map)] (str/trim (str p)))]
    (when (or (str/blank? ip) (nil? port) (nil? agent-port) (str/blank? ufrag) (str/blank? pwd))
      (throw (ex-info (str "Invalid descriptor: incomplete node entry for " node-id)
                      {:error :invalid-descriptor :node-id node-id :node node-map})))
    (cond-> {:node-id node-id
             :ip ip
             :port port
             :agent-port agent-port
             :pubkey pubkey
             :fingerprint fp
             :ice-ufrag ufrag
             :ice-pwd pwd}
      agent-tcp-port (assoc :agent-tcp-port agent-tcp-port)
      (seq ingress-host) (assoc :ingress-host ingress-host)
      ingress-port (assoc :ingress-port ingress-port))))

(defn parse-bootstrap-edn
  "Parses a `bootstrap.edn` string or map, validating all node entries and normalizing fingerprints.
   Optional `opts`: `:default-bitecho-relay?` (when true, defaults `bitecho.org` domain relay to `https://ns1.bitecho.org`)."
  ([edn-or-map]
   (parse-bootstrap-edn edn-or-map {}))
  ([edn-or-map {:keys [default-bitecho-relay?]}]
   (let [data (if (map? edn-or-map)
                edn-or-map
                (try
                  (fressian/read-edn-bounded edn-or-map)
                  (catch #?(:clj Exception :cljs :default) e
                    (throw (ex-info (str "Invalid EDN descriptor: " (ex-message e))
                                    {:error :invalid-descriptor :cause e})))))
         network (keyword (:network data :devnet))
         treasury-pk (validate-pubkey! (:treasury-pubkey data) "treasury")
         custody-pk (validate-pubkey! (:custody-pubkey data) "custody")
         dir-pk (when-let [dp (:directory-pubkey data)] (validate-pubkey! dp "directory"))
         dom (when-let [d (:domain data)] (str/trim (str d)))
         auth-pk (when-let [ap (:authority-pubkey data)] (validate-pubkey! ap "authority"))
         issued-ep (when-let [ie (:issued-epoch data)] (schema/parse-long-safe ie nil))
         expires-ep (when-let [ee (:expires-epoch data)] (schema/parse-long-safe ee nil))
         sig (when-let [s (:signature data)] (str/trim (str s)))
         pproof (when (map? (:principal-proof data)) (:principal-proof data))
         relay-url (or (when-let [ru (:relay-url data)] (normalize-relay-base-url ru))
                       (when (and default-bitecho-relay? (= dom "bitecho.org"))
                         "https://ns1.bitecho.org"))
         gen-cid (when-let [g (:network-genesis-cid data)]
                   (when (string? g)
                     (let [s (schema/lower-trim g)]
                       (when (re-matches #"[0-9a-f]{64}" s) s))))
         nodes-map (or (:nodes data) {})
         _ (when (empty? nodes-map)
             (throw (ex-info "Bootstrap descriptor contains no validator nodes"
                             {:error :invalid-descriptor :data data})))
         normalized-nodes (into {} (for [[k v] nodes-map]
                                     [(keyword k)
                                      (try
                                        (normalize-node-entry k v)
                                        (catch #?(:clj Exception :cljs :default) e
                                          (throw (ex-info "Invalid validator entry in bootstrap descriptor"
                                                          {:line (str k " " v)
                                                           :entry k
                                                           :node v
                                                           :error :invalid-validator-entry}
                                                          e))))]))]
     (cond-> {:network network
              :treasury-pubkey treasury-pk
              :custody-pubkey custody-pk
              :nodes normalized-nodes}
       dir-pk (assoc :directory-pubkey dir-pk)
       dom (assoc :domain dom)
       auth-pk (assoc :authority-pubkey auth-pk)
       issued-ep (assoc :issued-epoch issued-ep)
       expires-ep (assoc :expires-epoch expires-ep)
       sig (assoc :signature sig)
       (map? pproof) (assoc :principal-proof pproof)
       (seq relay-url) (assoc :relay-url relay-url)
       (contains? data :economy-enabled?) (assoc :economy-enabled? (boolean (:economy-enabled? data)))
       (some? (:burn-floor data)) (assoc :burn-floor (long (:burn-floor data)))
       (some? (:min-signaling-burn data)) (assoc :min-signaling-burn (long (:min-signaling-burn data)))
       gen-cid (assoc :network-genesis-cid gen-cid)))))

(defn parse-single-node-txt-block
  "Extracts a validator `[node-id normalized-map]` pair from a `Node: <id>` text block."
  [block-str]
  (let [id-match (re-find #"(?i)Node:\s*([a-zA-Z0-9_\-]+)" block-str)
        node-id (when id-match (keyword (second id-match)))
        cluster-match (re-find #"(?i)Cluster Address:\s*([^\s:]+):([0-9]+)" block-str)
        agent-match (re-find #"(?i)Agent Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        agent-tcp-match (re-find #"(?i)Agent TCP Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        agent-proxy-match (re-find #"(?i)Agent HTTPS/Proxy Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        pubkey-match (re-find #"(?i)Ed25519 Pubkey:\s*([0-9a-fA-F]+)" block-str)
        fp-match (re-find #"(?i)DTLS Fingerprint:\s*([0-9a-fA-F:]+)" block-str)
        ice-match (re-find #"(?i)ICE Credentials:\s*ufrag=([^\s]+)\s+pwd=([^\s]+)" block-str)]
    (when node-id
      [node-id
       (normalize-node-entry
        node-id
        (cond-> {:ip (when cluster-match (nth cluster-match 1))
                 :port (when cluster-match (schema/parse-long-safe (nth cluster-match 2) nil))
                 :agent-port (when agent-match (schema/parse-long-safe (nth agent-match 2) nil))
                 :pubkey (when pubkey-match (second pubkey-match))
                 :fingerprint (when fp-match (second fp-match))
                 :ice-ufrag (when ice-match (nth ice-match 1))
                 :ice-pwd (when ice-match (nth ice-match 2))}
          agent-tcp-match (assoc :agent-tcp-port (schema/parse-long-safe (nth agent-tcp-match 2) nil))
          agent-proxy-match (assoc :ingress-host (nth agent-proxy-match 1)
                                   :ingress-port (schema/parse-long-safe (nth agent-proxy-match 2) nil))))])))

(defn parse-bootstrap-txt
  "Parses a `bootstrap.txt` descriptor string into a validated descriptor map.
   Optional `opts`: `:default-bitecho-relay?`."
  ([txt-str]
   (parse-bootstrap-txt txt-str {}))
  ([txt-str {:keys [default-bitecho-relay?]}]
   (when (or (nil? txt-str) (str/blank? txt-str))
     (throw (ex-info "Empty bootstrap.txt descriptor" {:error :invalid-descriptor})))
   (let [lines (str/split-lines txt-str)
         _ (doseq [line lines]
             (let [trimmed (str/trim line)]
               (when (re-find #"(?i)^validator[=:]" trimmed)
                 (let [parts (str/split trimmed #"[=:\s]+")]
                   (when (< (count parts) 2)
                     (throw (ex-info "Invalid validator entry in bootstrap.txt"
                                     {:line trimmed :error :invalid-validator-entry})))
                   (let [cand-pk (last parts)]
                     (when-not (re-matches valid-pubkey-regex cand-pk)
                       (throw (ex-info "Invalid validator entry in bootstrap.txt"
                                       {:line trimmed :error :invalid-validator-entry}))))))))
         find-header (fn [prefix-re]
                       (some (fn [line]
                               (when-let [m (re-find prefix-re line)]
                                 (second m)))
                             lines))
         net-str (find-header #"(?i)^Network:\s*([a-zA-Z0-9_\-]+)")
         dom (find-header #"(?i)^Domain:\s*([^\s]+)")
         auth-raw (find-header #"(?i)^Authority Pubkey:\s*([^\s]+)")
         issued-raw (find-header #"(?i)^Issued Epoch:\s*([0-9]+)")
         expires-raw (find-header #"(?i)^Expires Epoch:\s*([0-9]+)")
         sig (find-header #"(?i)^Authority Signature:\s*([0-9a-fA-F]+)")
         pp-raw (find-header #"(?i)^Authority Principal Proof:\s*([^\s]+)")
         pproof (when pp-raw
                  (let [raw-pp (str/trim pp-raw)
                        parsed-pp (when (and (<= (count raw-pp) 262144) (even? (count raw-pp)))
                                    (platform/safe-try #(:value (fressian/decode-wire-bounded (fressian/hex->bytes raw-pp) :local-persistence))))]
                    (when-not (map? parsed-pp)
                      (throw (ex-info "Invalid descriptor: Authority Principal Proof hex is invalid or oversized"
                                      {:error :invalid-descriptor :field "principal-proof"})))
                    parsed-pp))
         treasury-raw (find-header #"(?i)^Treasury Public Key:\s*([^\s]+)")
         custody-raw (find-header #"(?i)^Custody Public Key:\s*([^\s]+)")
         dir-raw (find-header #"(?i)^Directory Authority Public Key:\s*([^\s]+)")
         econ-raw (find-header #"(?i)^Economy Enabled:\s*([^\s]+)")
         burn-floor-raw (find-header #"(?i)^Burn Floor:\s*([0-9]+)")
         min-burn-raw (find-header #"(?i)^Min Signaling Burn:\s*([0-9]+)")
         gen-cid (some-> (find-header #"(?i)^Network Genesis CID:\s*([0-9a-fA-F]{64})") str/lower-case)
         relay-match (or (find-header #"(?i)^Relay URL:\s*([^\s]+)")
                         (find-header #"(?i)^relay[=:]\s*([^\s]+)"))
         relay-url (or (when relay-match (normalize-relay-base-url relay-match))
                       (when (and default-bitecho-relay? (= dom "bitecho.org"))
                         "https://ns1.bitecho.org"))
         network (keyword (str/lower-case (or net-str "devnet")))
         auth-pk (when auth-raw (validate-pubkey! auth-raw "authority"))
         issued-ep (when issued-raw (schema/parse-long-safe issued-raw nil))
         expires-ep (when expires-raw (schema/parse-long-safe expires-raw nil))
         treasury-pk (validate-pubkey! treasury-raw "treasury")
         custody-pk (validate-pubkey! custody-raw "custody")
         dir-pk (when dir-raw (validate-pubkey! dir-raw "directory"))
         econ-enabled (when econ-raw (= "true" (schema/lower-trim econ-raw)))
         burn-floor (when burn-floor-raw (schema/parse-long-safe burn-floor-raw nil))
         min-burn (when min-burn-raw (schema/parse-long-safe min-burn-raw nil))
         blocks (loop [rem-lines lines
                       curr nil
                       acc []]
                  (if (empty? rem-lines)
                    (if curr (conj acc (str/join "\n" curr)) acc)
                    (let [ln (first rem-lines)]
                      (if (re-find #"(?i)^Node:\s*" ln)
                        (recur (rest rem-lines) [ln] (if curr (conj acc (str/join "\n" curr)) acc))
                        (recur (rest rem-lines) (when curr (conj curr ln)) acc)))))
         nodes-entries (mapv (fn [b]
                               (let [trimmed (str/trim b)
                                     entry (try
                                             (parse-single-node-txt-block b)
                                             (catch #?(:clj Exception :cljs :default) e
                                               (throw (ex-info "Invalid validator entry in bootstrap.txt"
                                                               {:line trimmed :error :invalid-validator-entry}
                                                               e))))]
                                 (when-not entry
                                   (throw (ex-info "Invalid validator entry in bootstrap.txt"
                                                   {:line trimmed :error :invalid-validator-entry})))
                                 entry))
                             blocks)
         nodes-map (into {} nodes-entries)]
     (when (empty? nodes-map)
       (throw (ex-info "No validator node blocks found in bootstrap.txt"
                       {:error :invalid-descriptor :raw-text txt-str})))
     (cond-> {:network network
              :treasury-pubkey treasury-pk
              :custody-pubkey custody-pk
              :nodes nodes-map}
       dir-pk (assoc :directory-pubkey dir-pk)
       dom (assoc :domain dom)
       auth-pk (assoc :authority-pubkey auth-pk)
       issued-ep (assoc :issued-epoch issued-ep)
       expires-ep (assoc :expires-epoch expires-ep)
       sig (assoc :signature sig)
       (map? pproof) (assoc :principal-proof pproof)
       (seq relay-url) (assoc :relay-url relay-url)
       (some? econ-enabled) (assoc :economy-enabled? econ-enabled)
       burn-floor (assoc :burn-floor burn-floor)
       min-burn (assoc :min-signaling-burn min-burn)
       gen-cid (assoc :network-genesis-cid gen-cid)))))

(defn parse-bootstrap-descriptor
  "Auto-detects EDN, `bitecho-bootstrap-v1:<base64-edn>`, or canonical text format
   and parses into a validated descriptor map."
  ([str-or-map]
   (parse-bootstrap-descriptor str-or-map {}))
  ([str-or-map opts]
   (cond
     (map? str-or-map)
     (parse-bootstrap-edn str-or-map opts)

     (string? str-or-map)
     (let [trimmed (str/trim str-or-map)]
       (cond
         (str/starts-with? trimmed "{")
         (parse-bootstrap-edn trimmed opts)

         (str/starts-with? trimmed "bitecho-bootstrap-v1:")
         (let [b64 (str/replace (subs trimmed (count "bitecho-bootstrap-v1:")) #"\s+" "")]
           (when (or (str/blank? b64)
                     (not (zero? (mod (count b64) 4)))
                     (not (re-matches #"^[A-Za-z0-9+/]+={0,2}$" b64)))
             (throw (ex-info "Invalid descriptor: malformed bitecho-bootstrap-v1 base64 payload"
                             {:error :invalid-descriptor})))
           (let [decoded #?(:clj
                            (try
                              (String. (.decode (java.util.Base64/getDecoder) ^String b64)
                                       java.nio.charset.StandardCharsets/UTF_8)
                              (catch Exception e
                                (throw (ex-info (str "Invalid descriptor: bitecho-bootstrap-v1 base64 decode failed: " (ex-message e))
                                                {:error :invalid-descriptor} e))))
                            :cljs
                            (platform/decode-utf8 (platform/base64-decode b64)))]
             (parse-bootstrap-edn decoded opts)))

         (str/starts-with? trimmed ";;")
         (try
           (parse-bootstrap-edn trimmed opts)
           (catch #?(:clj Exception :cljs :default) _
             (parse-bootstrap-txt trimmed opts)))

         :else
         (parse-bootstrap-txt trimmed opts)))

     :else
     (throw (ex-info "Unsupported descriptor format: expected EDN map or string"
                     {:error :invalid-descriptor :input str-or-map})))))

;; =============================================================================
;; Authority-Signed Bootstrap Descriptor Verification (BIP-059-S5 §5.7 Acyclic Edge)
;; =============================================================================

(defn normalize-nodes-for-bootstrap
  "Deterministically sorts and canonicalizes a collection or map of validator node descriptors."
  [nodes]
  (let [node-seq (cond
                   (map? nodes) (map (fn [[k v]] (assoc v :node-id (name k))) nodes)
                   (sequential? nodes) nodes
                   :else [])
        canon (mapv (fn [n]
                      (cond-> {:node-id (str (or (:node-id n) (:id n) "node"))
                               :ip (str (:ip n "127.0.0.1"))
                               :port (schema/long0 (:port n) 9000)
                               :agent-port (schema/long0 (:agent-port n) 9001)
                               :pubkey (str (:pubkey n))
                               :fingerprint (str (:fingerprint n))
                               :ice-ufrag (str (:ice-ufrag n))
                               :ice-pwd (str (:ice-pwd n))}
                        (:agent-tcp-port n) (assoc :agent-tcp-port (long (:agent-tcp-port n)))
                        (:ingress-host n) (assoc :ingress-host (str (:ingress-host n)))
                        (:ingress-port n) (assoc :ingress-port (long (:ingress-port n)))))
                    node-seq)]
    (vec (sort-by (fn [n] (str (:node-id n) "|" (:pubkey n))) canon))))

(defn canonical-bootstrap-payload
  "Constructs the canonical tuple for Ed25519 / ML-DSA-65 signing and verification of a bootstrap descriptor."
  [descriptor]
  ["bitecho-bootstrap-descriptor-v1"
   (str (:domain descriptor))
   (normalize-nodes-for-bootstrap (:nodes descriptor))
   (str (:authority-pubkey descriptor))
   (schema/long0 (:issued-epoch descriptor))
   (schema/long0 (:expires-epoch descriptor))])

(defn- bootstrap-valid-long?
  [x]
  (and (integer? x)
       #?(:clj (<= Long/MIN_VALUE x Long/MAX_VALUE)
          :cljs (and (>= x -9007199254740991) (<= x 9007199254740991)))))

(defn- normalize-bootstrap-authority
  "Normalizes classical hex authority pubkeys to lowercase, and strictly validates
   v1 `echp1...` Principal IDs (failing closed on uppercase or bad checksum)."
  [s]
  (when (string? s)
    (let [tr (str/trim s)]
      (when-not (str/blank? tr)
        (if (str/starts-with? (str/lower-case tr) "echp1")
          (let [r (principal/normalize-id tr {:allow-v0? false})]
            (when (:ok? r) (:principal-id r)))
          (str/lower-case tr))))))

(defn sign-bootstrap-descriptor
  "Signs a bootstrap descriptor map using either:
   - a classical Ed25519 private key (bytes/hex), returning `:signature`, OR
   - a PQC signer-ctx map (`{:signer-alg :mldsa65|:multisig-mldsa65 ...}`),
     returning `:principal-proof` (`:context :pointer`)."
  [authority-signer descriptor]
  (if (map? authority-signer)
    (let [canon-bytes (principal/encode-signing-payload (canonical-bootstrap-payload descriptor))
          proof (if (= :multisig-mldsa65 (:signer-alg authority-signer))
                  (let [ms-desc (schema/kget authority-signer :multisig-descriptor :descriptor)
                        ms-id-res (principal/derive-principal-id :multisig-mldsa65 ms-desc)
                        member-proofs (mapv (fn [s]
                                              (let [r (principal/sign-principal-proof
                                                       {:signer-alg :mldsa65
                                                        :signer-pk (:signer-pk s)
                                                        :signer-sk (:signer-sk s)
                                                        :context :pointer}
                                                       canon-bytes
                                                       (pqc/default-mldsa65-provider))]
                                                (when-not (:ok? r)
                                                  (throw (ex-info (str "Failed to sign multisig bootstrap member proof: " (:error r))
                                                                  {:error (:error r)})))
                                                (:proof r)))
                                            (:signers authority-signer))]
                    (when-not (:ok? ms-id-res)
                      (throw (ex-info (str "Failed to derive multisig bootstrap principal ID: " (:error ms-id-res))
                                      {:error (:error ms-id-res)})))
                    {:principal-id (:principal-id ms-id-res)
                     :signer-alg :multisig-mldsa65
                     :multisig-descriptor ms-desc
                     :member-proofs member-proofs
                     :context :pointer})
                  (let [proof-res (principal/sign-principal-proof
                                   (assoc authority-signer :context :pointer)
                                   canon-bytes
                                   (pqc/default-mldsa65-provider))]
                    (when-not (:ok? proof-res)
                      (throw (ex-info (str "Failed to sign bootstrap descriptor principal-proof: " (:error proof-res))
                                      {:error (:error proof-res)})))
                    (:proof proof-res)))]
      (assoc descriptor :principal-proof proof))
    (let [payload (canonical-bootstrap-payload descriptor)
          sig-hex (:sig (principal/prove authority-signer payload))]
      (assoc descriptor :signature sig-hex))))

(defn verify-bootstrap-descriptor
  "Cryptographically verifies an authority-signed bootstrap descriptor against
   `expected-authority-pubkey` (single authority string or non-empty collection of
   trusted authorities — Ed25519 SPKI/raw hex or `echp1...` Principal ID) and `current-epoch`.
   Supports optional 4th `opts` `{:require-pqc-identity? <bool>}`.
   Fails closed on classical Ed25519 when `:require-pqc-identity?` is true or authority is `echp1...`."
  ([expected-authority-pubkey descriptor current-epoch]
   (verify-bootstrap-descriptor expected-authority-pubkey descriptor current-epoch nil))
  ([expected-authority-pubkey descriptor current-epoch opts]
   (let [[expected-auths desc epoch]
         (if (and (map? expected-authority-pubkey)
                  (or (string? descriptor) (set? descriptor) (sequential? descriptor)))
           [descriptor expected-authority-pubkey current-epoch]
           [expected-authority-pubkey descriptor current-epoch])]
     (try
       (let [raw-auth-seq (cond
                            (string? expected-auths) [expected-auths]
                            (or (set? expected-auths) (sequential? expected-auths)) (seq expected-auths)
                            :else nil)
             valid-expected? (when raw-auth-seq
                               (every? #(some? (normalize-bootstrap-authority %)) raw-auth-seq))
             trusted-auths (when (and raw-auth-seq valid-expected?)
                             (into #{} (keep normalize-bootstrap-authority) raw-auth-seq))]
         (cond
           (or (nil? raw-auth-seq) (not valid-expected?) (empty? trusted-auths))
           {:ok? false :valid? false :error :missing-expected-authority-pubkey}

           (not (map? desc))
           {:ok? false :valid? false :error "invalid-descriptor-map"}

           :else
           (let [raw-auth-pub (:authority-pubkey desc)
                 auth-pub (when (some? raw-auth-pub)
                            (normalize-bootstrap-authority (str raw-auth-pub)))
                 sig (:signature desc)
                 pproof (schema/kget desc :principal-proof "principal_proof")
                 single-trusted (when (= 1 (count trusted-auths)) (first trusted-auths))
                 eff-auth (or auth-pub single-trusted)]
             (cond
               (and (not (map? pproof)) (str/blank? (str sig)))
               {:ok? false :valid? false :error "missing-signature"}

               (and (some? raw-auth-pub) (nil? auth-pub))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (and (some? auth-pub) (not (contains? trusted-auths auth-pub)))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (some? (:principal-proof-error desc))
               {:ok? false :valid? false :error "invalid-principal-proof"}

               (and (nil? auth-pub) (nil? single-trusted))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (and (some? epoch) (not (bootstrap-valid-long? epoch)))
               {:ok? false :valid? false :error "verification-failed: invalid-current-epoch"}

               (and (some? (:expires-epoch desc)) (not (bootstrap-valid-long? (:expires-epoch desc))))
               {:ok? false :valid? false :error "verification-failed: invalid-expires-epoch"}

               (and (some? (:issued-epoch desc)) (not (bootstrap-valid-long? (:issued-epoch desc))))
               {:ok? false :valid? false :error "verification-failed: invalid-issued-epoch"}

               (and (some? epoch) (integer? (:expires-epoch desc))
                    (> (long epoch) (long (:expires-epoch desc))))
               {:ok? false :valid? false :error "descriptor-expired"}

               (and (some? epoch) (integer? (:issued-epoch desc))
                    (< (long epoch) (long (:issued-epoch desc))))
               {:ok? false :valid? false :error "descriptor-not-yet-valid"}

               :else
               (let [req-pqc? (boolean (:require-pqc-identity? opts))
                     pqc-auth? (boolean (and (string? eff-auth) (str/starts-with? eff-auth "echp1")))
                     allow-v0? (and (not req-pqc?) (not pqc-auth?))
                     payload (canonical-bootstrap-payload desc)
                     valid? (cond
                              (map? pproof)
                              (let [canon-bytes (principal/encode-signing-payload payload)
                                    ver (principal/verify-principal-proof
                                         eff-auth canon-bytes pproof
                                         (pqc/default-mldsa65-provider)
                                         {:context :pointer :allow-v0? allow-v0?})]
                                (and (true? (:ok? ver))
                                     (or allow-v0?
                                         (principal/pqc-signer-alg? (:signer-alg ver)))))

                              (and allow-v0? (string? sig) (not (str/blank? sig)))
                              (boolean (:ok? (principal/verify eff-auth payload sig)))

                              :else false)]
                 (if valid?
                   {:ok? true :valid? true :descriptor desc}
                   {:ok? false :valid? false :error "invalid-authority-signature"}))))))
       (catch #?(:clj Exception :cljs :default) e
         {:ok? false :valid? false :error (str "verification-failed: " (schema/err-msg e))})))))

(def ^:private bootstrap-txt-headers
  [[:domain "Domain"] [:authority-pubkey "Authority Pubkey"]
   [:issued-epoch "Issued Epoch"] [:expires-epoch "Expires Epoch"]
   [:signature "Authority Signature"] [:treasury-pubkey "Treasury Public Key"]
   [:custody-pubkey "Custody Public Key"] [:directory-pubkey "Directory Authority Public Key"]
   [:relay-url "Relay URL"] [:burn-floor "Burn Floor"]
   [:min-signaling-burn "Min Signaling Burn"]])

(defn format-bootstrap-txt-pure
  "Renders a bootstrap descriptor map into canonical bootstrap.txt string format in pure .cljc."
  [desc]
  (let [header-lines (cond-> (into [(str "Network: " (name (or (:network desc) :devnet)))]
                                   (keep (fn [[k lbl]] (when-let [v (get desc k)] (str lbl ": " v))))
                                   bootstrap-txt-headers)
                       (map? (:principal-proof desc))
                       (conj (str "Authority Principal Proof: " (fressian/bytes->hex (fressian/encode-wire (:principal-proof desc)))))
                       (contains? desc :economy-enabled?)
                       (conj (str "Economy Enabled: " (boolean (:economy-enabled? desc)))))
        node-blocks (map (fn [n]
                           (str "Node: " (:node-id n) "\n"
                                "Cluster Address: " (:ip n) ":" (:port n) "\n"
                                "Agent Ingress: " (:ip n) ":" (:agent-port n) "\n"
                                (when-let [atp (:agent-tcp-port n)] (str "Agent TCP Ingress: " (:ip n) ":" atp "\n"))
                                (when-let [ih (:ingress-host n)] (str "Agent HTTPS/Proxy Ingress: " ih ":" (or (:ingress-port n) 443) "\n"))
                                "Ed25519 Pubkey: " (:pubkey n) "\n"
                                "DTLS Fingerprint: " (:fingerprint n) "\n"
                                "ICE Credentials: ufrag=" (:ice-ufrag n) " pwd=" (:ice-pwd n) "\n"))
                         (normalize-nodes-for-bootstrap (:nodes desc)))]
    (str (str/join "\n" header-lines) "\n\n" (str/join "\n" node-blocks))))
