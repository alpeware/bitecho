(ns bitecho.shell.discovery
  "Bootstrap peer and WebRTC connection descriptor discovery and parsing.
   Supports both canonical EDN (devnet/bootstrap.edn) and text (devnet/bootstrap.txt) formats."
  (:require [bitecho.config :as config]
            [bitecho.core.infra :as core-infra]
            [bitecho.fressian :as fressian]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import [java.net URI]))

(def valid-pubkey-regex
  "Matches either a 64-hex raw public key or an 88-hex SubjectPublicKeyInfo string."
  boot-codec/valid-pubkey-regex)

(defn parse-bootstrap-edn
  "Parses a bootstrap.edn string or map, validating all node entries and normalizing fingerprints."
  [edn-or-map]
  (boot-codec/parse-bootstrap-edn edn-or-map))

(defn parse-bootstrap-txt
  "Parses a bootstrap.txt descriptor, extracting network, keys, and validator entries."
  [^String txt-str]
  (boot-codec/parse-bootstrap-txt txt-str))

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
               v-res (core-infra/verify-bootstrap-descriptor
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
