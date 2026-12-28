(ns bitecho.shell.discovery
  "Bootstrap peer and WebRTC connection descriptor discovery and parsing.
   Supports both canonical EDN (devnet/bootstrap.edn) and text (devnet/bootstrap.txt) formats."
  (:require [bitecho.config :as config]
            [bitecho.fressian :as fressian]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import [java.net URI]
           [java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers]
           [java.time Duration]))

(def valid-pubkey-regex
  "Matches either a 64-hex raw public key or an 88-hex SubjectPublicKeyInfo string."
  boot-codec/valid-pubkey-regex)

(def parse-bootstrap-edn
  "Parses a bootstrap.edn string or map, validating all node entries and normalizing fingerprints."
  boot-codec/parse-bootstrap-edn)

(def parse-bootstrap-txt
  "Parses a bootstrap.txt descriptor, extracting network, keys, and validator entries."
  boot-codec/parse-bootstrap-txt)

(defn format-bootstrap-txt
  "Renders a validated bootstrap descriptor map into canonical bootstrap.txt string format."
  [desc]
  (let [sb (StringBuilder.)
        app! (fn [lbl v] (when (some? v) (.append sb (str lbl v "\n"))))]
    (app! "Network: " (name (or (:network desc) :devnet)))
    (run! (fn [[k lbl]] (app! lbl (get desc k)))
          {:domain "Domain: " :authority-pubkey "Authority Pubkey: " :issued-epoch "Issued Epoch: "
           :expires-epoch "Expires Epoch: " :signature "Authority Signature: "})
    (when (map? (:principal-proof desc))
      (app! "Authority Principal Proof: " (fressian/bytes->hex (fressian/encode-wire (:principal-proof desc)))))
    (.append sb (str "Treasury Public Key: " (:treasury-pubkey desc) "\nCustody Public Key: " (:custody-pubkey desc) "\n"))
    (app! "Directory Authority Public Key: " (:directory-pubkey desc))
    (app! "Relay URL: " (:relay-url desc))
    (when (contains? desc :economy-enabled?) (app! "Economy Enabled: " (boolean (:economy-enabled? desc))))
    (app! "Burn Floor: " (:burn-floor desc))
    (app! "Min Signaling Burn: " (:min-signaling-burn desc))
    (.append sb "\n")
    (doseq [[node-id n] (sort-by #(name (first %)) (:nodes desc))]
      (.append sb (str "Node: " (name node-id) "\nCluster Address: " (:ip n) ":" (:port n)
                       "\nAgent Ingress: " (:ip n) ":" (:agent-port n) "\n"))
      (when-let [atp (:agent-tcp-port n)] (app! "Agent TCP Ingress: " (str (:ip n) ":" atp)))
      (when-let [ih (:ingress-host n)] (app! "Agent HTTPS/Proxy Ingress: " (str ih ":" (or (:ingress-port n) 443))))
      (.append sb (str "Ed25519 Pubkey: " (:pubkey n) "\nDTLS Fingerprint: " (:fingerprint n)
                       "\nICE Credentials: ufrag=" (:ice-ufrag n) " pwd=" (:ice-pwd n) "\n\n")))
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

(def ^:private recognized-header-pattern
  #"(?i)^(?:Network:|Domain:|Authority Pubkey:|Issued Epoch:|Expires Epoch:|Authority Signature:|Authority Principal Proof:|Treasury Public Key:|Custody Public Key:|Directory Authority Public Key:|Economy Enabled:|Burn Floor:|Min Signaling Burn:|Relay URL:|relay[=:]|Bootstrap Validators:|Connection Instructions|Node:|Cluster Address:|Agent Ingress:|Agent TCP Ingress:|Agent HTTPS/Proxy Ingress:|HTTP Diagnostics:|Ed25519 Pubkey:|DTLS Fingerprint:|ICE Credentials:|Generated:|Agents connect|\"bitecho\"|All inbound|Ed25519-signed)")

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
                    (vec
                     (keep
                      (fn [line]
                        (let [tr (str/trim line)]
                          (when-not (or (str/blank? tr)
                                        (some #(str/starts-with? tr %) ["#" ";" "=" "-"])
                                        (re-find recognized-header-pattern tr))
                            (if-let [[elem pat] (cond
                                                  (re-find #"(?i)^turn[=:]" tr) [:turn #"^turn:[^\s]+:[0-9]+"]
                                                  (re-find #"(?i)^signal[=:]" tr) [:signal #"^https?://[^\s]+"]
                                                  :else nil)]
                              (let [val (str/trim (subs tr (inc (or (str/index-of tr "=") (str/index-of tr ":")))))]
                                (when-not (re-matches pat val)
                                  {:reason :malformed-optional :line tr :element elem}))
                              {:reason :unrecognized-line :line tr}))))
                      (str/split-lines str-or-map)))))
                [])]
    (assoc desc
           :diagnostics diags
           :dropped (count diags)
           :descriptor desc)))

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
                (parse-bootstrap-descriptor
                 (if remote-url?
                   (try
                     (slurp (.toURL (URI/create source-or-url)))
                     (catch Exception e
                       (let [f (io/file "devnet/bootstrap.txt")]
                         (if (.exists f)
                           (slurp f)
                           (throw (ex-info (str "Failed to load remote bootstrap descriptor: " (ex-message e))
                                           {:error :descriptor-load-failed :url source-or-url} e))))))
                   (let [f (io/file source-or-url)]
                     (if (.exists f)
                       (slurp f)
                       (throw (ex-info (str "Bootstrap descriptor file not found: " source-or-url)
                                       {:error :descriptor-file-not-found :file source-or-url})))))))
         {:keys [expected-authority-pubkey verify-signature? current-epoch require-pqc-identity?]} opts
         missing? (if (coll? expected-authority-pubkey)
                    (empty? expected-authority-pubkey)
                    (str/blank? (str expected-authority-pubkey)))
         must-verify? (or (true? verify-signature?) (true? require-pqc-identity?) (some? expected-authority-pubkey)
                          (and (not (false? verify-signature?))
                               (or remote-url? (some? (:signature desc)) (map? (:principal-proof desc)))))]
     (when must-verify?
       (if (and (true? verify-signature?) missing?)
         (throw (ex-info "Missing required expected-authority-pubkey for bootstrap verification"
                         {:type :UntrustedBootstrapDescriptor :error :missing-expected-authority-pubkey :descriptor desc}))
         (let [v-res (boot-codec/verify-bootstrap-descriptor
                      (or expected-authority-pubkey config/default-devnet-bootstrap-authorities)
                      desc current-epoch
                      (if (contains? opts :require-pqc-identity?) {:require-pqc-identity? (boolean require-pqc-identity?)} {}))]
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

(defn log-cold-epoch-diag!
  "Logs a cold-boot `/statusz?format=json` `:fx/diagnose` event to `*err*` as JSON."
  [diag]
  (binding [*out* *err*]
    (println (json/write-str {"event" "diagnose" "reason" (name (:reason diag)) "url" (:url diag) "error" (:error diag)}))))

(defn- cold-epoch-fail!
  [on-diagnose! reason url err status]
  (let [d (cond-> {:fx/type :fx/diagnose :reason reason :url url :error err} status (assoc :status status))]
    ((or on-diagnose! log-cold-epoch-diag!) d)
    nil))

(defn fetch-cold-jvm-epoch!
  "Cold-boot safety: fetches synced consensus epoch from `<base>/statusz?format=json`
   when local state has `synced-epoch == 0`. Emits counted `:fx/diagnose` events
   (`:cold-epoch-uri-invalid`, `:cold-epoch-fetch-failed`) via `:on-diagnose!` on every failure."
  ([url-or-base] (fetch-cold-jvm-epoch! url-or-base nil))
  ([url-or-base {:keys [client state-atom on-diagnose! timeout-ms]}]
   (let [raw (str url-or-base)
         t-dur (Duration/ofMillis (long (or timeout-ms 4000)))
         fail! (fn [reason url err status]
                 (cold-epoch-fail! on-diagnose! reason url (if (instance? Throwable err) (or (ex-message err) (.getSimpleName (class err))) err) status))
         base (try
                (let [u (URI/create raw) s (.getScheme u) h (.getHost u) p (.getPort u)]
                  (if (and (#{"http" "https"} s) (not (str/blank? h)))
                    (str s "://" h (when (pos? p) (str ":" p)))
                    (fail! :cold-epoch-uri-invalid raw "missing-http-scheme-or-host" nil)))
                (catch Exception e (fail! :cold-epoch-uri-invalid raw e nil)))]
     (when base
       (let [u (str base "/statusz?format=json")]
         (try
           (let [^HttpClient c (or client (.build (.connectTimeout (HttpClient/newBuilder) t-dur)))
                 req (.build (.GET (.header (.timeout (HttpRequest/newBuilder (URI/create u)) t-dur) "Accept" "application/json")))
                 resp (.send c req (HttpResponse$BodyHandlers/ofString))
                 st (.statusCode resp)]
             (if (<= 200 st 299)
               (let [m (json/read-str (.body resp))
                     ep (long (or (get m "finalized_epoch") (get m "finalized-epoch") (get m "epoch") 0))]
                 (if (pos? ep)
                   (do (when state-atom (swap! state-atom assoc :epoch ep)) ep)
                   (fail! :cold-epoch-fetch-failed u "non-positive-or-missing-epoch" st)))
               (fail! :cold-epoch-fetch-failed u (str "http-status-" st) st)))
           (catch Exception e (fail! :cold-epoch-fetch-failed u e nil))))))))
