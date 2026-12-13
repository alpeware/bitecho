(ns bitecho.shell.discovery
  "Bootstrap peer and WebRTC connection descriptor discovery and parsing.
   Supports both canonical EDN (devnet/bootstrap.edn) and text (devnet/bootstrap.txt) formats."
  (:require [bitecho.config :as config]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-node]
            [bitecho.shell.identity :as identity]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import [java.net URI]))

(def valid-pubkey-regex
  "Matches either a 64-hex raw public key or an 88-hex SubjectPublicKeyInfo string."
  #"^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{88}$")

(defn- validate-pubkey!
  "Validates a public key hex string or v1 `echp1...` Principal ID, returning its
   canonical lowercase string or throwing on failure."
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

(defn- normalize-node-entry
  "Validates and normalizes a single validator node entry map."
  [node-id-key node-map]
  (let [node-id (keyword node-id-key)
        ip (when-let [ip-raw (:ip node-map)] (str/trim (str ip-raw)))
        port (when-let [p (:port node-map)] (long p))
        agent-port (when-let [ap (:agent-port node-map)] (long ap))
        agent-tcp-port (when-let [atp (:agent-tcp-port node-map)] (long atp))
        ingress-host (when-let [ih (:ingress-host node-map)] (str/trim (str ih)))
        ingress-port (when-let [ip-p (:ingress-port node-map)] (long ip-p))
        pubkey (validate-pubkey! (:pubkey node-map) (str "node " node-id))
        raw-fp (:fingerprint node-map)
        fp (try
             (identity/normalize-fingerprint raw-fp)
             (catch Exception e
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
  "Parses a bootstrap.edn string or map, validating all node entries and normalizing fingerprints."
  [edn-or-map]
  (let [data (if (map? edn-or-map)
               edn-or-map
               (try
                 (edn/read-string edn-or-map)
                 (catch Exception e
                   (throw (ex-info (str "Invalid EDN descriptor: " (ex-message e))
                                   {:error :invalid-descriptor :cause e})))))
        network (keyword (:network data :devnet))
        treasury-pk (validate-pubkey! (:treasury-pubkey data) "treasury")
        custody-pk (validate-pubkey! (:custody-pubkey data) "custody")
        dir-pk (when-let [dp (:directory-pubkey data)] (validate-pubkey! dp "directory"))
        dom (when-let [d (:domain data)] (str/trim (str d)))
        auth-pk (when-let [ap (:authority-pubkey data)] (validate-pubkey! ap "authority"))
        issued-ep (when-let [ie (:issued-epoch data)] (long ie))
        expires-ep (when-let [ee (:expires-epoch data)] (long ee))
        sig (when-let [s (:signature data)] (str/trim (str s)))
        pproof (when (map? (:principal-proof data)) (:principal-proof data))
        relay-url (when-let [ru (:relay-url data)] (relay/normalize-relay-base-url ru))
        nodes-map (or (:nodes data) {})
        _ (when (empty? nodes-map)
            (throw (ex-info "Bootstrap descriptor contains no validator nodes"
                            {:error :invalid-descriptor :data data})))
        normalized-nodes (into {} (for [[k v] nodes-map]
                                    [(keyword k)
                                     (try
                                       (normalize-node-entry k v)
                                       (catch Exception e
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
      (some? (:min-signaling-burn data)) (assoc :min-signaling-burn (long (:min-signaling-burn data))))))

(defn- parse-single-node-txt-block
  "Extracts a validator node map from a text block starting with 'Node: <id>'."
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
                 :port (when cluster-match (Long/parseLong (nth cluster-match 2)))
                 :agent-port (when agent-match (Long/parseLong (nth agent-match 2)))
                 :pubkey (when pubkey-match (second pubkey-match))
                 :fingerprint (when fp-match (second fp-match))
                 :ice-ufrag (when ice-match (nth ice-match 1))
                 :ice-pwd (when ice-match (nth ice-match 2))}
          agent-tcp-match (assoc :agent-tcp-port (Long/parseLong (nth agent-tcp-match 2)))
          agent-proxy-match (assoc :ingress-host (nth agent-proxy-match 1)
                                   :ingress-port (Long/parseLong (nth agent-proxy-match 2)))))])))

(defn parse-bootstrap-txt
  "Parses a bootstrap.txt descriptor, extracting network, keys, and validator entries."
  [^String txt-str]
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
        net-match (re-find #"(?im)^Network:\s*([a-zA-Z0-9_\-]+)" txt-str)
        dom-match (re-find #"(?im)^Domain:\s*([^\s]+)" txt-str)
        auth-match (re-find #"(?im)^Authority Pubkey:\s*([^\s]+)" txt-str)
        issued-match (re-find #"(?im)^Issued Epoch:\s*([0-9]+)" txt-str)
        expires-match (re-find #"(?im)^Expires Epoch:\s*([0-9]+)" txt-str)
        sig-match (re-find #"(?im)^Authority Signature:\s*([0-9a-fA-F]+)" txt-str)
        pp-match (re-find #"(?im)^Authority Principal Proof:\s*([^\s]+)" txt-str)
        pproof (when pp-match
                 (let [raw-pp (str/trim (second pp-match))
                       parsed-pp (when (and (<= (count raw-pp) 262144) (even? (count raw-pp)))
                                   (try (fressian/decode-wire (fressian/hex->bytes raw-pp))
                                        (catch Exception _ nil)))]
                   (when-not (map? parsed-pp)
                     (throw (ex-info "Invalid descriptor: Authority Principal Proof hex is invalid or oversized"
                                     {:error :invalid-descriptor :field "principal-proof"})))
                   parsed-pp))
        treasury-match (re-find #"(?im)^Treasury Public Key:\s*([^\s]+)" txt-str)
        custody-match (re-find #"(?im)^Custody Public Key:\s*([^\s]+)" txt-str)
        dir-match (re-find #"(?im)^Directory Authority Public Key:\s*([^\s]+)" txt-str)
        econ-match (re-find #"(?im)^Economy Enabled:\s*([^\s]+)" txt-str)
        burn-floor-match (re-find #"(?im)^Burn Floor:\s*([0-9]+)" txt-str)
        min-burn-match (re-find #"(?im)^Min Signaling Burn:\s*([0-9]+)" txt-str)
        relay-match (or (re-find #"(?im)^Relay URL:\s*([^\s]+)" txt-str)
                        (re-find #"(?im)^relay[=:]\s*([^\s]+)" txt-str))
        relay-url (when relay-match (relay/normalize-relay-base-url (second relay-match)))
        network (keyword (str/lower-case (or (second net-match) "devnet")))
        dom (when dom-match (second dom-match))
        auth-pk (when (second auth-match) (validate-pubkey! (second auth-match) "authority"))
        issued-ep (when (second issued-match) (Long/parseLong (second issued-match)))
        expires-ep (when (second expires-match) (Long/parseLong (second expires-match)))
        sig (when sig-match (second sig-match))
        treasury-pk (validate-pubkey! (second treasury-match) "treasury")
        custody-pk (validate-pubkey! (second custody-match) "custody")
        dir-pk (when (second dir-match) (validate-pubkey! (second dir-match) "directory"))
        econ-enabled (when econ-match (Boolean/parseBoolean (str/lower-case (second econ-match))))
        burn-floor (when burn-floor-match (Long/parseLong (second burn-floor-match)))
        min-burn (when min-burn-match (Long/parseLong (second min-burn-match)))
        node-blocks (rest (str/split txt-str #"(?im)(?=^Node:\s*)"))
        nodes-entries (mapv (fn [b]
                              (let [trimmed (str/trim b)
                                    entry (try
                                            (parse-single-node-txt-block b)
                                            (catch Exception e
                                              (throw (ex-info "Invalid validator entry in bootstrap.txt"
                                                              {:line trimmed :error :invalid-validator-entry}
                                                              e))))]
                                (when-not entry
                                  (throw (ex-info "Invalid validator entry in bootstrap.txt"
                                                  {:line trimmed :error :invalid-validator-entry})))
                                entry))
                            node-blocks)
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
      min-burn (assoc :min-signaling-burn min-burn))))

(defn format-bootstrap-txt
  "Renders a validated bootstrap descriptor map into canonical bootstrap.txt string format."
  [desc]
  (let [sb (StringBuilder.)]
    (.append sb (str "Network: " (name (or (:network desc) :devnet)) "\n"))
    (when-let [dom (:domain desc)]
      (.append sb (str "Domain: " dom "\n")))
    (when-let [auth-pk (:authority-pubkey desc)]
      (.append sb (str "Authority Pubkey: " auth-pk "\n")))
    (when-let [ie (:issued-epoch desc)]
      (.append sb (str "Issued Epoch: " ie "\n")))
    (when-let [ee (:expires-epoch desc)]
      (.append sb (str "Expires Epoch: " ee "\n")))
    (when-let [sig (:signature desc)]
      (.append sb (str "Authority Signature: " sig "\n")))
    (when-let [pproof (:principal-proof desc)]
      (when (map? pproof)
        (.append sb (str "Authority Principal Proof: "
                         (fressian/bytes->hex (fressian/encode-wire pproof)) "\n"))))
    (.append sb (str "Treasury Public Key: " (:treasury-pubkey desc) "\n"))
    (.append sb (str "Custody Public Key: " (:custody-pubkey desc) "\n"))
    (when-let [dp (:directory-pubkey desc)]
      (.append sb (str "Directory Authority Public Key: " dp "\n")))
    (when-let [ru (:relay-url desc)]
      (.append sb (str "Relay URL: " ru "\n")))
    (when (contains? desc :economy-enabled?)
      (.append sb (str "Economy Enabled: " (boolean (:economy-enabled? desc)) "\n")))
    (when-let [bf (:burn-floor desc)]
      (.append sb (str "Burn Floor: " bf "\n")))
    (when-let [msb (:min-signaling-burn desc)]
      (.append sb (str "Min Signaling Burn: " msb "\n")))
    (.append sb "\n")
    (doseq [[node-id n] (sort-by #(name (first %)) (:nodes desc))]
      (.append sb (str "Node: " (name node-id) "\n"))
      (.append sb (str "Cluster Address: " (:ip n) ":" (:port n) "\n"))
      (.append sb (str "Agent Ingress: " (:ip n) ":" (:agent-port n) "\n"))
      (when-let [atp (:agent-tcp-port n)]
        (.append sb (str "Agent TCP Ingress: " (:ip n) ":" atp "\n")))
      (when-let [ih (:ingress-host n)]
        (.append sb (str "Agent HTTPS/Proxy Ingress: " ih ":" (or (:ingress-port n) 443) "\n")))
      (.append sb (str "Ed25519 Pubkey: " (:pubkey n) "\n"))
      (.append sb (str "DTLS Fingerprint: " (:fingerprint n) "\n"))
      (.append sb (str "ICE Credentials: ufrag=" (:ice-ufrag n) " pwd=" (:ice-pwd n) "\n\n")))
    (.toString sb)))

(defn parse-bootstrap-descriptor
  "Auto-detects EDN, `bitecho-bootstrap-v1:<base64-edn>`, or canonical text format
   and parses into a validated descriptor map."
  [str-or-map]
  (cond
    (map? str-or-map)
    (parse-bootstrap-edn str-or-map)

    (string? str-or-map)
    (let [trimmed (str/trim str-or-map)]
      (cond
        (str/starts-with? trimmed "{")
        (parse-bootstrap-edn trimmed)

        (str/starts-with? trimmed "bitecho-bootstrap-v1:")
        (let [b64 (str/replace (subs trimmed (count "bitecho-bootstrap-v1:")) #"\s+" "")]
          (when (or (str/blank? b64) (not (re-matches #"^[A-Za-z0-9+/=]+$" b64)))
            (throw (ex-info "Invalid descriptor: malformed bitecho-bootstrap-v1 base64 payload"
                            {:error :invalid-descriptor})))
          (let [decoded (try
                          (String. (.decode (java.util.Base64/getDecoder) b64)
                                   java.nio.charset.StandardCharsets/UTF_8)
                          (catch Exception e
                            (throw (ex-info (str "Invalid descriptor: bitecho-bootstrap-v1 base64 decode failed: " (ex-message e))
                                            {:error :invalid-descriptor} e))))]
            (parse-bootstrap-edn decoded)))

        (str/starts-with? trimmed ";;")
        (try
          (parse-bootstrap-edn trimmed)
          (catch Exception _
            (parse-bootstrap-txt trimmed)))

        :else
        (parse-bootstrap-txt trimmed)))

    :else
    (throw (ex-info "Unsupported descriptor format: expected EDN map or string"
                    {:error :invalid-descriptor :input str-or-map}))))

(def ^:private recognized-header-prefixes
  [#"(?i)^Network:"
   #"(?i)^Domain:"
   #"(?i)^Authority Pubkey:"
   #"(?i)^Issued Epoch:"
   #"(?i)^Expires Epoch:"
   #"(?i)^Authority Signature:"
   #"(?i)^Authority Principal Proof:"
   #"(?i)^Treasury Public Key:"
   #"(?i)^Custody Public Key:"
   #"(?i)^Directory Authority Public Key:"
   #"(?i)^Economy Enabled:"
   #"(?i)^Burn Floor:"
   #"(?i)^Min Signaling Burn:"
   #"(?i)^Relay URL:"
   #"(?i)^relay[=:]"
   #"(?i)^Bootstrap Validators:"
   #"(?i)^Connection Instructions"
   #"(?i)^Node:"
   #"(?i)^Cluster Address:"
   #"(?i)^Agent Ingress:"
   #"(?i)^Agent TCP Ingress:"
   #"(?i)^Agent HTTPS/Proxy Ingress:"
   #"(?i)^HTTP Diagnostics:"
   #"(?i)^Ed25519 Pubkey:"
   #"(?i)^DTLS Fingerprint:"
   #"(?i)^ICE Credentials:"
   #"(?i)^Generated:"
   #"(?i)^Agents connect"
   #"(?i)^\"bitecho\""
   #"(?i)^All inbound"
   #"(?i)^Ed25519-signed"])

(defn parse-bootstrap-descriptor-with-diagnostics
  "Parses a bootstrap descriptor (EDN or text) with strict validation, returning the
   descriptor map augmented with :diagnostics (vector of dropped/unrecognized lines/elements)
   and :dropped count. Fails closed throwing on invalid validator entries."
  [str-or-map]
  (let [desc (parse-bootstrap-descriptor str-or-map)
        diags (if (string? str-or-map)
                (let [trimmed-input (str/trim str-or-map)]
                  (if (or (str/starts-with? trimmed-input "{")
                          (str/starts-with? trimmed-input ";;"))
                    ;; EDN string diagnostics
                    (let [data (try (edn/read-string trimmed-input) (catch Exception _ {}))
                          known-keys #{:network :domain :authority-pubkey :issued-epoch :expires-epoch
                                       :signature :principal-proof :treasury-pubkey :custody-pubkey :directory-pubkey
                                       :economy-enabled? :burn-floor :min-signaling-burn :relay-url
                                       :nodes :dropped-entries :diagnostics :dropped}
                          extra (remove known-keys (keys data))]
                      (mapv (fn [k] {:reason :unrecognized-key :key k :value (get data k)}) extra))
                    ;; Text descriptor line diagnostics
                    (let [lines (str/split-lines str-or-map)]
                      (loop [rem-lines lines
                             acc []]
                        (if (empty? rem-lines)
                          acc
                          (let [line (first rem-lines)
                                tr (str/trim line)]
                            (cond
                              (str/blank? tr)
                              (recur (rest rem-lines) acc)

                              (or (str/starts-with? tr "#")
                                  (str/starts-with? tr ";")
                                  (str/starts-with? tr "=")
                                  (str/starts-with? tr "-"))
                              (recur (rest rem-lines) acc)

                              ;; Optional keys with format checks
                              (re-find #"(?i)^turn[=:]" tr)
                              (let [val (str/trim (subs tr (if (str/includes? tr "=") (inc (str/index-of tr "=")) (inc (str/index-of tr ":")))))]
                                (if (re-matches #"^turn:[^\s]+:[0-9]+" val)
                                  (recur (rest rem-lines) acc)
                                  (recur (rest rem-lines) (conj acc {:reason :malformed-optional :line tr :element :turn}))))

                              (re-find #"(?i)^signal[=:]" tr)
                              (let [val (str/trim (subs tr (if (str/includes? tr "=") (inc (str/index-of tr "=")) (inc (str/index-of tr ":")))))]
                                (if (re-matches #"^https?://[^\s]+" val)
                                  (recur (rest rem-lines) acc)
                                  (recur (rest rem-lines) (conj acc {:reason :malformed-optional :line tr :element :signal}))))

                              (some #(re-find % tr) recognized-header-prefixes)
                              (recur (rest rem-lines) acc)

                              :else
                              (recur (rest rem-lines) (conj acc {:reason :unrecognized-line :line tr})))))))))
                [])]
    (assoc desc
           :diagnostics diags
           :dropped (count diags)
           :descriptor desc)))

(def default-devnet-authority-pubkey
  "Pinned Directory Authority public key for bitecho.org devnet."
  "302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9")

(defn load-bootstrap-descriptor!
  "Loads and parses a bootstrap descriptor from a file path or HTTP/HTTPS URL.
   Defaults to 'https://bitecho.org/devnet/bootstrap.txt', falling back to local file when offline.
   Accepts optional opts map: {:expected-authority-pubkey <hex> :verify-signature? <bool> :current-epoch <int>}."
  ([] (load-bootstrap-descriptor! "https://bitecho.org/devnet/bootstrap.txt" nil))
  ([source-or-url] (load-bootstrap-descriptor! source-or-url nil))
  ([source-or-url opts]
   (let [remote-url? (and (string? source-or-url) (boolean (re-matches #"^https?://.*" source-or-url)))
         desc (if (map? source-or-url)
                source-or-url
                (let [content (if remote-url?
                                (try
                                  (slurp (.toURL (URI/create source-or-url)))
                                  (catch Exception e
                                    (let [fallback-file (io/file "devnet/bootstrap.txt")]
                                      (if (.exists fallback-file)
                                        (slurp fallback-file)
                                        (throw (ex-info (str "Failed to load remote bootstrap descriptor: " (ex-message e))
                                                        {:error :descriptor-load-failed :url source-or-url}
                                                        e))))))
                                (let [f (io/file source-or-url)]
                                  (if (.exists f)
                                    (slurp f)
                                    (throw (ex-info (str "Bootstrap descriptor file not found: " source-or-url)
                                                    {:error :descriptor-file-not-found :file source-or-url})))))]
                  (parse-bootstrap-descriptor content)))
         expected-pk (:expected-authority-pubkey opts)
         verify-sig? (:verify-signature? opts)
         current-epoch (:current-epoch opts)
         req-pqc-id? (boolean (:require-pqc-identity? opts))
         missing-expected? (if (coll? expected-pk)
                             (empty? expected-pk)
                             (str/blank? (str expected-pk)))
         must-verify? (or (true? verify-sig?)
                          (true? req-pqc-id?)
                          (some? expected-pk)
                          (and (not (false? verify-sig?))
                               (or remote-url? (some? (:signature desc)) (map? (:principal-proof desc)))))]
     (when must-verify?
       (if (and (true? verify-sig?) missing-expected?)
         (throw (ex-info "Missing required expected-authority-pubkey for bootstrap verification"
                         {:type :UntrustedBootstrapDescriptor :error :missing-expected-authority-pubkey :descriptor desc}))
         (let [auth-pk (or expected-pk
                           config/default-devnet-bootstrap-authorities)
               v-res (light-node/verify-bootstrap-descriptor
                      auth-pk desc current-epoch
                      (cond-> {}
                        (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? req-pqc-id?)))]
           (when-not (:ok? v-res)
             (throw (ex-info (str "Bootstrap descriptor verification failed: " (:error v-res))
                             {:type :UntrustedBootstrapDescriptor :error (:error v-res) :descriptor desc}))))))
     desc)))

(defn load-verified-bootstrap-descriptor!
  "Unconditionally verifies expected-authority-pubkey signature on bootstrap descriptor.
   Fails closed throwing ex-info if descriptor is missing, unsigned, tampered, or expired."
  ([source-or-url expected-authority-pubkey]
   (load-verified-bootstrap-descriptor! source-or-url expected-authority-pubkey nil nil))
  ([source-or-url expected-authority-pubkey current-epoch]
   (load-verified-bootstrap-descriptor! source-or-url expected-authority-pubkey current-epoch nil))
  ([source-or-url expected-authority-pubkey current-epoch opts]
   (when (str/blank? (str expected-authority-pubkey))
     (throw (ex-info "expected-authority-pubkey must not be blank"
                     {:type :UntrustedBootstrapDescriptor :error :missing-expected-authority-pubkey})))
   (load-bootstrap-descriptor! source-or-url
                               (merge (when (map? opts) opts)
                                      {:expected-authority-pubkey expected-authority-pubkey
                                       :verify-signature? true
                                       :current-epoch current-epoch}))))
