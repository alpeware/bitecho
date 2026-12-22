(ns bitecho.shell.bootstrap-codec
  "BIP-059-S6-4: Leaf pure `.cljc` bootstrap descriptor parser (`bootstrap.txt` & `bootstrap.edn`)
   shared identically across JVM (`bitecho.shell.discovery`) and Node.js (`bitecho.node-main`).
   - §5.7 Acyclicity invariant: ZERO requires of `bitecho.rpc.*`, `bitecho.hub.*`,
     `bitecho.storage.*`, or `sci.core`.
   - 0 atoms, 0 I/O, 0 wall-clock calls."
  (:require [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [clojure.edn :as edn]
            [clojure.string :as str]))

(def valid-pubkey-regex
  "Matches either a 64-hex raw public key or an 88-hex SubjectPublicKeyInfo string."
  #"^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{88}$")

(defn bytes->lower-hex
  "Encodes a byte array into lowercase hexadecimal."
  [bs]
  (str/lower-case (fressian/bytes->hex bs)))

(defn parse-long-safe
  "Cross-platform integer parser returning `default-val` on nil or malformed input."
  [v default-val]
  (if (nil? v)
    default-val
    (let [s (str/trim (str v))]
      (if (re-matches #"^-?[0-9]+$" s)
        #?(:clj (try (Long/parseLong s) (catch Exception _ default-val))
           :cljs (let [n (js/parseInt s 10)] (if (js/isNaN n) default-val n)))
        default-val))))

(def ^:private fingerprint-pattern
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
    (if (re-matches fingerprint-pattern upper)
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
        port (when-let [p (:port node-map)] (parse-long-safe p nil))
        agent-port (when-let [ap (:agent-port node-map)] (parse-long-safe ap nil))
        agent-tcp-port (when-let [atp (:agent-tcp-port node-map)] (parse-long-safe atp nil))
        ingress-host (when-let [ih (:ingress-host node-map)] (str/trim (str ih)))
        ingress-port (when-let [ip-p (:ingress-port node-map)] (parse-long-safe ip-p nil))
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
                  (edn/read-string edn-or-map)
                  (catch #?(:clj Exception :cljs :default) e
                    (throw (ex-info (str "Invalid EDN descriptor: " (ex-message e))
                                    {:error :invalid-descriptor :cause e})))))
         network (keyword (:network data :devnet))
         treasury-pk (validate-pubkey! (:treasury-pubkey data) "treasury")
         custody-pk (validate-pubkey! (:custody-pubkey data) "custody")
         dir-pk (when-let [dp (:directory-pubkey data)] (validate-pubkey! dp "directory"))
         dom (when-let [d (:domain data)] (str/trim (str d)))
         auth-pk (when-let [ap (:authority-pubkey data)] (validate-pubkey! ap "authority"))
         issued-ep (when-let [ie (:issued-epoch data)] (parse-long-safe ie nil))
         expires-ep (when-let [ee (:expires-epoch data)] (parse-long-safe ee nil))
         sig (when-let [s (:signature data)] (str/trim (str s)))
         pproof (when (map? (:principal-proof data)) (:principal-proof data))
         relay-url (or (when-let [ru (:relay-url data)] (relay/normalize-relay-base-url ru))
                       (when (and default-bitecho-relay? (= dom "bitecho.org"))
                         "https://ns1.bitecho.org"))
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
       (some? (:min-signaling-burn data)) (assoc :min-signaling-burn (long (:min-signaling-burn data)))))))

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
                 :port (when cluster-match (parse-long-safe (nth cluster-match 2) nil))
                 :agent-port (when agent-match (parse-long-safe (nth agent-match 2) nil))
                 :pubkey (when pubkey-match (second pubkey-match))
                 :fingerprint (when fp-match (second fp-match))
                 :ice-ufrag (when ice-match (nth ice-match 1))
                 :ice-pwd (when ice-match (nth ice-match 2))}
          agent-tcp-match (assoc :agent-tcp-port (parse-long-safe (nth agent-tcp-match 2) nil))
          agent-proxy-match (assoc :ingress-host (nth agent-proxy-match 1)
                                   :ingress-port (parse-long-safe (nth agent-proxy-match 2) nil))))])))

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
                                    (try (fressian/decode-wire (fressian/hex->bytes raw-pp))
                                         (catch #?(:clj Exception :cljs :default) _ nil)))]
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
         relay-match (or (find-header #"(?i)^Relay URL:\s*([^\s]+)")
                         (find-header #"(?i)^relay[=:]\s*([^\s]+)"))
         relay-url (or (when relay-match (relay/normalize-relay-base-url relay-match))
                       (when (and default-bitecho-relay? (= dom "bitecho.org"))
                         "https://ns1.bitecho.org"))
         network (keyword (str/lower-case (or net-str "devnet")))
         auth-pk (when auth-raw (validate-pubkey! auth-raw "authority"))
         issued-ep (when issued-raw (parse-long-safe issued-raw nil))
         expires-ep (when expires-raw (parse-long-safe expires-raw nil))
         treasury-pk (validate-pubkey! treasury-raw "treasury")
         custody-pk (validate-pubkey! custody-raw "custody")
         dir-pk (when dir-raw (validate-pubkey! dir-raw "directory"))
         econ-enabled (when econ-raw (= "true" (str/lower-case (str/trim econ-raw))))
         burn-floor (when burn-floor-raw (parse-long-safe burn-floor-raw nil))
         min-burn (when min-burn-raw (parse-long-safe min-burn-raw nil))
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
       min-burn (assoc :min-signaling-burn min-burn)))))
