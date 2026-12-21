(ns bitecho.shell.http
  "Unified Edge HTTP (`:80`) + Port `:443` Passthrough Multiplexer + mTLS HTTPS Shell (Gaps G6, G12, G17):
   - Single-authority generation-tagged lifecycle state via `bitecho.shell.infra/transition-shell` (Rule 4).
   - Port `:443` front-door multiplexer with bounded `<= 1024`-byte / `2s`-timeout initial peek:
     1. RFC 4571 DTLS (`0x16 0xFE`) -> `:ingress-target`
     2. RFC 4571 STUN (`0x00 0x01` + `0x2112A442`) -> `:ingress-target`
     3. TLS SNI `ingress.<domain>` / `*.ingress.<domain>` -> `:ingress-target`
     4. Allowlisted `HTTP CONNECT <host>:<port> HTTP/1.1` tunnel (failing closed with `403` + counted `:diagnose` otherwise)
     5. Internal JDK 25 Virtual-Thread `HttpsServer` configured with `SSLParameters.setWantClientAuth(true)` mTLS.
   - Serves immutable `Blob`s referenced by Subnet `Pointer`s (`\"web/<path>\"`) after enforcing the
     target Subnet's `:subnet/gate` (`check-gate-admission`, Gap G12), with `ETag: \"<cid>\"`, `304 Not Modified`,
     `206 Partial Content`, gzip compression, and zero-heap `FileChannel` streaming via `bitecho.shell.blob-fs` (Gap G6).
   - Hot-reloadable X.509 TLS manager integrated with `\"tls/current-cert\"` follower replication."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.core.bip041 :as bip041]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.acme :as acme-proto]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.core :as light-core]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.shell.infra :as infra]
            [bitecho.shell.light-node :as light-node]
            [bitecho.shell.mesh :as mesh]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.core.async :as async]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datalog.query :as dq])
  (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer HttpsConfigurator HttpsExchange HttpsParameters HttpsServer]
           [java.io ByteArrayInputStream ByteArrayOutputStream File InputStream OutputStream RandomAccessFile]
           [java.lang.management BufferPoolMXBean ManagementFactory]
           [java.net InetSocketAddress ServerSocket Socket SocketException URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file CopyOption Files OpenOption StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute PosixFilePermissions]
           [java.security KeyFactory KeyPair MessageDigest PrivateKey SecureRandom Signature]
           [java.security.cert CertificateFactory X509Certificate]
           [java.security.spec PKCS8EncodedKeySpec]
           [java.text SimpleDateFormat]
           [java.time Duration]
           [java.util Arrays Base64 Date]
           [java.util.concurrent Executors ExecutorService]
           [java.util.concurrent.atomic AtomicInteger]
           [java.util.zip GZIPOutputStream]
           [javax.crypto Mac]
           [javax.crypto.spec SecretKeySpec]
           [javax.net.ssl KeyManager SSLContext SSLEngine SSLPeerUnverifiedException TrustManager X509ExtendedKeyManager X509TrustManager]))

;; =============================================================================
;; 1. X.509 Certificate Generation, PEM Codec, & Dynamic mTLS SSLContext
;; =============================================================================

(def ^:private mime-encoder
  (Base64/getMimeEncoder 64 (.getBytes "\n" StandardCharsets/US_ASCII)))

(defn generate-self-signed-cert
  "Generates a self-signed ECDSA (P-256) X.509 certificate and private key for `domain`."
  ([domain] (generate-self-signed-cert domain 30))
  ([domain validity-days]
   (let [c (sun.security.tools.keytool.CertAndKeyGen. "EC" "SHA256withECDSA")
         validity-secs (* (long (or validity-days 30)) 86400)]
     (.generate c 256)
     (let [x500 (sun.security.x509.X500Name. (str "CN=" domain))
           exts (sun.security.x509.CertificateExtensions.)
           gn (sun.security.x509.GeneralNames.)
           _ (when (and domain (not (str/starts-with? domain "*")))
               (try
                 (.add gn (sun.security.x509.GeneralName. (sun.security.x509.DNSName. domain)))
                 (catch Exception _ nil)))
           _ (.add gn (sun.security.x509.GeneralName. (sun.security.x509.DNSName. "localhost")))
           _ (.add gn (sun.security.x509.GeneralName. (sun.security.x509.IPAddressName. "127.0.0.1")))
           san-ext (sun.security.x509.SubjectAlternativeNameExtension. gn)
           _ (.setExtension exts (sun.security.x509.SubjectAlternativeNameExtension/NAME) san-ext)
           cert (.getSelfCertificate c x500 (Date.) validity-secs exts)
           priv-key (.getPrivateKey c)]
       {:certificate cert
        :certificates [cert]
        :private-key priv-key
        :expires-at (.getTime (.getNotAfter cert))
        :self-signed? true}))))

(defn generate-ed25519-client-cert
  "Generates a self-signed Ed25519 X.509 client certificate whose `SubjectPublicKeyInfo` is an exact
   44-byte (`88`-hex) Bitecho Ed25519 public key (UNIFICATION.md §6 Instance #5 mTLS + DAC)."
  ([common-name] (generate-ed25519-client-cert common-name 30))
  ([common-name validity-days]
   (let [c (sun.security.tools.keytool.CertAndKeyGen. "Ed25519" "Ed25519")
         validity-secs (* (long (or validity-days 30)) 86400)]
     (.generate c 255)
     (let [cert (.getSelfCertificate c (sun.security.x509.X500Name. (str "CN=" common-name)) validity-secs)
           priv-key (.getPrivateKey c)
           spki-hex (str/lower-case (basalt/bytes->hex (.getEncoded (.getPublicKey cert))))]
       {:certificate cert
        :certificates [cert]
        :private-key priv-key
        :pubkey-hex spki-hex
        :expires-at (.getTime (.getNotAfter cert))
        :self-signed? true}))))

(defn generate-cert-and-keypair
  "Generates an X.509 certificate and matching `^KeyPair` covering `domain` using `CertAndKeyGen`."
  ([domain] (generate-cert-and-keypair domain 90))
  ([domain validity-days]
   (let [bundle (generate-self-signed-cert domain validity-days)
         ^X509Certificate cert (:certificate bundle)
         ^PrivateKey priv (:private-key bundle)]
     (assoc bundle
            :keypair (KeyPair. (.getPublicKey cert) priv)
            :self-signed? false))))

(defn encode-cert-pem
  "Serializes an `X509Certificate` to PEM."
  [^X509Certificate cert]
  (str "-----BEGIN CERTIFICATE-----\n"
       (.encodeToString mime-encoder (.getEncoded cert))
       "\n-----END CERTIFICATE-----\n"))

(defn encode-private-key-pem
  "Serializes a PKCS#8 `PrivateKey` to PEM."
  [^PrivateKey k]
  (str "-----BEGIN PRIVATE KEY-----\n"
       (.encodeToString mime-encoder (.getEncoded k))
       "\n-----END PRIVATE KEY-----\n"))

(defn parse-cert-chain-pem
  "Parses one or more X.509 certificates from a PEM string."
  [pem-str]
  (when (and pem-str (not (str/blank? pem-str)))
    (let [cf (CertificateFactory/getInstance "X.509")
          in (ByteArrayInputStream. (.getBytes ^String pem-str StandardCharsets/US_ASCII))]
      (vec (.generateCertificates cf in)))))

(defn parse-private-key-pem
  "Parses a PKCS#8 `PrivateKey` from PEM (EC, Ed25519, or RSA)."
  [pem-str]
  (when (and pem-str (not (str/blank? pem-str)))
    (let [cleaned (-> pem-str
                      (str/replace #"-----BEGIN [A-Z0-9 ]+-----" "")
                      (str/replace #"-----END [A-Z0-9 ]+-----" "")
                      (str/replace #"\s+" ""))
          spec (PKCS8EncodedKeySpec. (.decode (Base64/getDecoder) ^String cleaned))]
      (or (try (.generatePrivate (KeyFactory/getInstance "EC") spec) (catch Exception _ nil))
          (try (.generatePrivate (KeyFactory/getInstance "Ed25519") spec) (catch Exception _ nil))
          (.generatePrivate (KeyFactory/getInstance "RSA") spec)))))

(defn- cert-covers-domain?
  [^X509Certificate cert ^String expected-domain]
  (let [expected (str/lower-case (str/trim expected-domain))
        sans (try
               (when-let [alt-names (.getSubjectAlternativeNames cert)]
                 (keep (fn [entry]
                         (when (= (first entry) 2)
                           (str/lower-case (str (second entry)))))
                       alt-names))
               (catch Exception _ nil))
        cn (try
             (let [dn (.getName (.getSubjectX500Principal cert))]
               (when-let [[_ cn-val] (re-find #"(?i)CN=([^,]+)" dn)]
                 (str/lower-case (str/trim cn-val))))
             (catch Exception _ nil))
        names (set (concat sans (when cn [cn])))]
    (boolean
     (or (contains? names expected)
         (some (fn [pattern]
                 (when (str/starts-with? pattern "*.")
                   (let [suffix (subs pattern 1)]
                     (and (> (count expected) (count suffix))
                          (str/ends-with? expected suffix)
                          (let [prefix (subs expected 0 (- (count expected) (count suffix)))]
                            (and (pos? (count prefix))
                                 (not (str/includes? prefix "."))))))))
               names)))))

(defn validate-tls-bundle!
  "Validates a TLS certificate chain and matching private key against `expected-domain`."
  [certs ^PrivateKey priv-key expected-domain]
  (when (or (empty? certs) (nil? priv-key))
    (throw (ex-info "Missing TLS certificates or private key" {})))
  (let [^X509Certificate leaf (first certs)
        now (System/currentTimeMillis)
        not-after (.getTime (.getNotAfter leaf))
        not-before (.getTime (.getNotBefore leaf))]
    (when (or (<= not-after now) (>= not-before (+ now 300000)))
      (throw (ex-info "Leaf certificate is expired or not yet valid" {:not-after not-after})))
    (let [pub-key (.getPublicKey leaf)
          alg (.getAlgorithm priv-key)
          sig-alg (cond
                    (= alg "RSA") "SHA256withRSA"
                    (= alg "EdDSA") "Ed25519"
                    :else "SHA256withECDSA")
          challenge (.getBytes "bitecho-tls-key-check" StandardCharsets/UTF_8)
          signer (Signature/getInstance sig-alg)
          verifier (Signature/getInstance sig-alg)]
      (.initSign signer priv-key)
      (.update signer challenge)
      (let [sig (.sign signer)]
        (.initVerify verifier pub-key)
        (.update verifier challenge)
        (when-not (.verify verifier sig)
          (throw (ex-info "Private key does not match leaf certificate" {})))))
    (when (and (string? expected-domain) (not (str/blank? expected-domain)) (not= expected-domain "localhost"))
      (when-not (cert-covers-domain? leaf expected-domain)
        (throw (ex-info (str "Certificate does not cover domain: " expected-domain) {:domain expected-domain}))))
    true))

(defn build-ssl-context
  "Builds a dynamic server `SSLContext` supporting hot certificate reload AND optional self-signed
   mTLS client certificates (`SSLParameters.setWantClientAuth(true)` verified at Subnet gate)."
  [bundle-atom]
  (let [km (proxy [X509ExtendedKeyManager] []
             (chooseEngineServerAlias [_ _ ^SSLEngine _] "node-key")
             (chooseServerAlias [_ _ ^Socket _] "node-key")
             (getCertificateChain [alias]
               (when (= alias "node-key")
                 (let [b (if (instance? clojure.lang.IDeref bundle-atom) @bundle-atom bundle-atom)]
                   (into-array X509Certificate (:certificates b)))))
             (getPrivateKey [alias]
               (when (= alias "node-key")
                 (let [b (if (instance? clojure.lang.IDeref bundle-atom) @bundle-atom bundle-atom)]
                   ^PrivateKey (:private-key b))))
             (getServerAliases [_ _] (into-array String ["node-key"]))
             (getClientAliases [_ _] (into-array String []))
             (chooseClientAlias [_ _ ^Socket _] nil)
             (chooseEngineClientAlias [_ _ ^SSLEngine _] nil))
        ;; Permissive X509TrustManager allows self-signed agent client certs to complete TLS CertificateVerify;
        ;; cryptographic pubkey authorization is enforced fail-closed in Subnet check-gate-admission!
        tm (reify X509TrustManager
             (getAcceptedIssuers [_] (into-array X509Certificate []))
             (checkClientTrusted [_ _ _] nil)
             (checkServerTrusted [_ _ _] nil))
        ssl-ctx (SSLContext/getInstance "TLS")]
    (.init ssl-ctx (into-array KeyManager [km]) (into-array TrustManager [tm]) (SecureRandom.))
    ssl-ctx))

(defn- save-tls-bundle!
  [state-dir cert-pem key-pem]
  (when state-dir
    (let [certs-dir (io/file state-dir "certs")
          _ (.mkdirs certs-dir)
          bundle-file (io/file certs-dir "bundle.edn")
          tmp (File/createTempFile "bundle-" ".tmp" certs-dir)]
      (spit tmp (pr-str {:cert-pem cert-pem :key-pem key-pem}))
      (try
        (Files/setPosixFilePermissions (.toPath tmp) (PosixFilePermissions/fromString "rw-------"))
        (catch UnsupportedOperationException _ nil))
      (try
        (Files/move (.toPath tmp) (.toPath bundle-file)
                    (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))
        (catch Exception _
          (Files/move (.toPath tmp) (.toPath bundle-file)
                      (into-array CopyOption [StandardCopyOption/REPLACE_EXISTING])))))))

(defn- load-tls-bundle
  [state-dir domain]
  (when state-dir
    (let [bundle-file (io/file state-dir "certs" "bundle.edn")]
      (when (.exists bundle-file)
        (try
          (let [{:keys [cert-pem key-pem]} (edn/read-string (slurp bundle-file))
                certs (parse-cert-chain-pem cert-pem)
                priv (parse-private-key-pem key-pem)]
            (validate-tls-bundle! certs priv domain)
            {:certificates certs
             :private-key priv
             :cert-pem cert-pem
             :key-pem key-pem
             :expires-at (.getTime (.getNotAfter ^X509Certificate (first certs)))
             :self-signed? false})
          (catch Exception _ nil))))))

(defn update-tls-bundle!
  "Validates, persists, and atomically hot-reloads `cert-pem` + `key-pem` into `tls-manager`."
  [tls-manager cert-pem key-pem]
  (let [certs (parse-cert-chain-pem cert-pem)
        priv-key (parse-private-key-pem key-pem)]
    (validate-tls-bundle! certs priv-key (:domain tls-manager))
    (save-tls-bundle! (:state-dir tls-manager) cert-pem key-pem)
    (let [new-bundle {:certificates certs
                      :private-key priv-key
                      :cert-pem cert-pem
                      :key-pem key-pem
                      :expires-at (.getTime (.getNotAfter ^X509Certificate (first certs)))
                      :self-signed? false}]
      (reset! (:bundle-atom tls-manager) new-bundle)
      (reset! (:ssl-context-atom tls-manager) (build-ssl-context (:bundle-atom tls-manager)))
      tls-manager)))

(defn init-tls-manager!
  "Initializes hot-reloadable TLS manager (with `:reload-fn` hook for `bitecho.shell.infra`)."
  [config]
  (let [state-dir (:state-dir config)
        domain (or (:domain config) "localhost")
        disk-bundle (load-tls-bundle state-dir domain)
        now (System/currentTimeMillis)
        bundle (if (and disk-bundle (> (:expires-at disk-bundle) now))
                 disk-bundle
                 (generate-self-signed-cert domain 30))
        bundle-atom (atom bundle)
        ssl-ctx-atom (atom (build-ssl-context bundle-atom))
        mgr-base {:ssl-context-atom ssl-ctx-atom
                  :bundle-atom bundle-atom
                  :state-dir state-dir
                  :domain domain}]
    (assoc mgr-base :reload-fn (fn [cert-pem key-pem]
                                 (update-tls-bundle! mgr-base cert-pem key-pem)))))

(defn make-https-configurator
  "Creates an `HttpsConfigurator` setting TLSv1.3/TLSv1.2 AND `SSLParameters.setWantClientAuth(true)` (Gap G17)."
  [ssl-context-atom]
  (proxy [HttpsConfigurator] [@ssl-context-atom]
    (getSSLContext [] @ssl-context-atom)
    (configure [^HttpsParameters params]
      (let [^SSLContext ctx @ssl-context-atom
            ssl-params (.getDefaultSSLParameters ctx)]
        (.setProtocols ssl-params (into-array String ["TLSv1.3" "TLSv1.2"]))
        (.setWantClientAuth ssl-params true)
        (.setSSLParameters params ssl-params)))))

;; =============================================================================
;; 2. Request / Response Helpers & Subnet Pointer -> Blob Content Serving
;; =============================================================================

(defn- extract-mtls-client-pubkey
  "Extracts lowercase hex-encoded SubjectPublicKeyInfo (`SPKI`) from peer TLS client certificate, if presented."
  [^HttpExchange exchange]
  (when (instance? HttpsExchange exchange)
    (try
      (when-let [sess (.getSSLSession ^HttpsExchange exchange)]
        (let [certs (.getPeerCertificates sess)]
          (when (and certs (pos? (alength certs)))
            (let [^X509Certificate leaf (aget certs 0)]
              (str/lower-case (basalt/bytes->hex (.getEncoded (.getPublicKey leaf))))))))
      (catch SSLPeerUnverifiedException _ nil)
      (catch Exception _ nil))))

(defn exchange->request
  "Converts `HttpExchange` into a clean request map (including `:request/mtls-pubkey` if mTLS client cert present)."
  ([^HttpExchange exchange]
   (exchange->request exchange nil))
  ([^HttpExchange exchange forwarded-ips-atom]
   (let [uri (.getRequestURI exchange)
         path (or (.getPath uri) "/")
         query (.getRawQuery uri)
         scheme (if (instance? HttpsExchange exchange) "https" "http")
         method (keyword (str/upper-case (.getRequestMethod exchange)))
         remote-addr (.getRemoteAddress exchange)
         socket-ip (if remote-addr
                     (.getHostAddress (.getAddress remote-addr))
                     "127.0.0.1")
         forwarded-ip (when (and remote-addr forwarded-ips-atom)
                        (get @forwarded-ips-atom (.getPort remote-addr)))
         remote-ip (or forwarded-ip socket-ip)
         headers (into {}
                       (map (fn [[k v]]
                              [(keyword "header" (str/lower-case k)) (vec v)]))
                       (.getRequestHeaders exchange))
         host-hdr (first (get headers :header/host))
         host (if host-hdr (str/lower-case (first (str/split host-hdr #":"))) "localhost")
         dac-hdr (first (get headers :header/x-bitecho-dac))
         parsed-dac (when (and (string? dac-hdr) (not (str/blank? dac-hdr)))
                      (try
                        (let [d (fressian/decode-wire (acme-proto/base64url-decode (str/trim dac-hdr)))]
                          (when (map? d) d))
                        (catch Exception _ nil)))]
     {:request/method method
      :request/uri {:scheme scheme :host host :path path :query query}
      :request/headers headers
      :request/remote-ip remote-ip
      :request/socket-remote-ip socket-ip
      :request/mtls-pubkey (extract-mtls-client-pubkey exchange)
      :request/dac parsed-dac
      :request/exchange exchange})))

(defn send-response
  "Sends polymorphic HTTP response (`nil`, `byte[]`, `String`, `File`, or `{:file f :offset off :length len}` zero-heap slice)."
  [^HttpExchange exchange response]
  (let [status (int (or (:response/status response) 200))
        headers (or (:response/headers response) {})
        resp-headers (.getResponseHeaders exchange)]
    (doseq [[k v] headers]
      (when (and k v)
        (.set resp-headers (name k) (str v))))
    (let [body (:response/body response)]
      (cond
        (or (nil? body) (= status 304) (= status 204))
        (do (.sendResponseHeaders exchange status -1)
            (.close exchange))

        (bytes? body)
        (let [len (alength ^bytes body)]
          (.sendResponseHeaders exchange status len)
          (with-open [os (.getResponseBody exchange)]
            (.write os ^bytes body 0 len)
            (.flush os)))

        (string? body)
        (let [bs (.getBytes ^String body StandardCharsets/UTF_8)]
          (.sendResponseHeaders exchange status (alength bs))
          (with-open [os (.getResponseBody exchange)]
            (.write os bs 0 (alength bs))
            (.flush os)))

        (instance? File body)
        (let [len (.length ^File body)]
          (.sendResponseHeaders exchange status len)
          (with-open [raf (RandomAccessFile. ^File body "r")
                      os (.getResponseBody exchange)]
            (let [fc (.getChannel raf)
                  buf (ByteBuffer/allocate 65536)]
              (loop []
                (let [n (.read fc buf)]
                  (when (pos? n)
                    (.flip buf)
                    (.write os (.array buf) 0 n)
                    (.clear buf)
                    (recur))))
              (.flush os))))

        (and (map? body) (:file body))
        (let [^File file (:file body)
              offset (long (or (:offset body) 0))
              len (long (or (:length body) (- (.length file) offset)))]
          (.sendResponseHeaders exchange status len)
          (with-open [raf (RandomAccessFile. file "r")
                      os (.getResponseBody exchange)]
            (.seek raf offset)
            (let [fc (.getChannel raf)
                  buf (ByteBuffer/allocate 65536)]
              (loop [rem len]
                (when (pos? rem)
                  (.limit buf (int (min rem 65536)))
                  (let [n (.read fc buf)]
                    (when (pos? n)
                      (.flip buf)
                      (.write os (.array buf) 0 n)
                      (.clear buf)
                      (recur (- rem n))))))
              (.flush os))))

        :else
        (do (.sendResponseHeaders exchange status -1)
            (.close exchange))))))

(defn- compressible-content-type?
  [ct]
  (core-infra/compressible-content-type? ct))

(defn- gzip-bytes
  [^bytes bs]
  (let [baos (ByteArrayOutputStream.)]
    (with-open [gz (GZIPOutputStream. baos)]
      (.write gz bs 0 (alength bs)))
    (.toByteArray baos)))

(defn apply-app-release-http-compression
  "Applies RFC 9110 `ETag`/`If-None-Match` (`304 Not Modified`), `Accept-Encoding` (`gzip`)
   negotiation, `Vary: Accept-Encoding`, and bounded `[cid :gzip]` caching to `/app/*` responses."
  [req rt rel-res method]
  (let [status (long (:status rel-res 200))
        raw-hdrs (or (:headers rel-res) {})
        raw-body (:body rel-res)
        ct (or (get raw-hdrs "Content-Type") "application/octet-stream")
        cid (or (:cid rel-res) (get raw-hdrs "X-Bitecho-Blob-Cid") (get raw-hdrs "X-Checksum-SHA256"))
        etag (or (get raw-hdrs "ETag") (when (string? cid) (str "\"" cid "\"")))
        inm (get-in req [:request/headers "if-none-match"])
        ae (get-in req [:request/headers "accept-encoding"])
        compressible? (core-infra/compressible-content-type? ct)
        hdrs-with-vary (cond-> raw-hdrs
                         compressible? (core-infra/merge-vary-accept-encoding)
                         (and etag (not (contains? raw-hdrs "ETag"))) (assoc "ETag" etag))]
    (if (and (= 200 status) (core-infra/etag-matches? inm etag))
      {:response/status 304
       :response/headers (dissoc hdrs-with-vary "Content-Length" "Content-Encoding")
       :response/body nil}
      (let [raw-bytes (when (bytes? raw-body) raw-body)
            total-size (if raw-bytes (alength ^bytes raw-bytes) 0)
            enc (when raw-bytes
                  (core-infra/should-compress-response?
                   {:content-type ct
                    :size-bytes total-size
                    :accept-encoding ae
                    :supported-encodings [:gzip]}))
            cache-atom (:compressed-cache-atom rt)
            cached (when (and (= :gzip enc) cache-atom (string? cid))
                     (core-infra/compression-cache-get @cache-atom cid :gzip))
            gz-bytes (cond
                       (not= :gzip enc) nil
                       cached cached
                       :else
                       (let [out (gzip-bytes raw-bytes)]
                         (when (< (alength ^bytes out) total-size)
                           (when (and cache-atom (string? cid))
                             (swap! cache-atom core-infra/compression-cache-put cid :gzip out (alength ^bytes out)))
                           out)))]
        (if gz-bytes
          {:response/status status
           :response/headers (assoc hdrs-with-vary
                                    "Content-Encoding" "gzip"
                                    "Content-Length" (str (alength ^bytes gz-bytes)))
           :response/body (when (not= method :HEAD) gz-bytes)}
          {:response/status status
           :response/headers hdrs-with-vary
           :response/body (when (not= method :HEAD) raw-body)})))))

(defn- parse-byte-range
  [range-header ^long total-size]
  (when (and range-header (str/starts-with? range-header "bytes="))
    (let [spec (subs range-header 6)]
      (cond
        (re-matches #"^(\d+)-(\d+)$" spec)
        (let [[_ s e] (re-matches #"^(\d+)-(\d+)$" spec)
              start (Long/parseLong s)
              end (Long/parseLong e)]
          (when (and (<= start end) (< start total-size))
            [start (min end (dec total-size))]))

        (re-matches #"^(\d+)-$" spec)
        (let [[_ s] (re-matches #"^(\d+)-$" spec)
              start (Long/parseLong s)]
          (when (< start total-size)
            [start (dec total-size)]))

        (re-matches #"^-(\d+)$" spec)
        (let [[_ suf] (re-matches #"^-(\d+)$" spec)
              slen (Long/parseLong suf)]
          (when (pos? slen)
            [(max 0 (- total-size slen)) (dec total-size)]))))))

(def extension->media-type
  "Canonical ordered extension-to-MIME-type table (`R2` & `M2a-3`).
   Both `content-type-for-file` and `default-extension-media-types` are derived from this table."
  [[".tar.gz" "application/gzip"]
   [".tgz" "application/gzip"]
   [".md" "text/markdown; charset=utf-8"]
   [".js" "application/javascript; charset=utf-8"]
   [".mjs" "application/javascript; charset=utf-8"]
   [".cjs" "application/javascript; charset=utf-8"]
   [".html" "text/html; charset=utf-8"]
   [".htm" "text/html; charset=utf-8"]
   [".css" "text/css; charset=utf-8"]
   [".json" "application/json; charset=utf-8"]
   [".xml" "application/xml; charset=utf-8"]
   [".pom" "application/xml; charset=utf-8"]
   [".clj" "text/plain; charset=utf-8"]
   [".cljc" "text/plain; charset=utf-8"]
   [".cljs" "text/plain; charset=utf-8"]
   [".edn" "text/plain; charset=utf-8"]
   [".txt" "text/plain; charset=utf-8"]
   [".sha1" "text/plain; charset=utf-8"]
   [".sha256" "text/plain; charset=utf-8"]
   [".sri" "text/plain; charset=utf-8"]
   [".sh" "text/x-shellscript; charset=utf-8"]
   [".jar" "application/java-archive"]])

(def default-extension-media-types
  "Complete set of default extension-derived MIME types returned by `content-type-for-file`."
  (conj (set (map second extension->media-type))
        "application/octet-stream"))

(defn content-type-for-file
  "Resolves the default extension-based MIME type for `name-str` from `extension->media-type`."
  [name-str]
  (let [l (str/lower-case (or name-str ""))]
    (if (= l "head")
      "text/plain; charset=utf-8"
      (or (some (fn [[ext mt]]
                  (when (str/ends-with? l ext) mt))
                extension->media-type)
          "application/octet-stream"))))

(defn- sha256-file-hex
  [^File f]
  (let [md (java.security.MessageDigest/getInstance "SHA-256")
        buf (byte-array 65536)]
    (with-open [is (io/input-stream f)]
      (loop []
        (let [n (.read is buf)]
          (when (pos? n)
            (.update md buf 0 n)
            (recur)))))
    (str/lower-case (basalt/bytes->hex (.digest md)))))

(defn- resolve-safe-content-root
  "Safely resolves `req-path` under `content-root` (blocking `\\u0000`, `..`, dotfiles, and canonical
   symlink escapes). Used for zero-copy static/git-pack fallback during Phase C `ns1..ns3` cutover."
  [content-root req-path]
  (try
    (let [raw (or req-path "/")]
      (if (str/includes? raw "\u0000")
        {:ok? false :error :forbidden}
        (let [decoded (try (java.net.URLDecoder/decode raw StandardCharsets/UTF_8) (catch Exception _ nil))]
          (if (or (nil? decoded) (str/includes? decoded "\u0000"))
            {:ok? false :error :forbidden}
            (let [segs (remove str/blank? (str/split (first (str/split decoded #"\?")) #"[/\\]"))]
              (if (some #(or (= % "..") (and (str/starts-with? % ".") (not= % "."))) segs)
                {:ok? false :error :forbidden}
                (let [root-f (io/file content-root)]
                  (if-not (.exists root-f)
                    {:ok? false :error :not-found}
                    (let [root-p (.toRealPath (.toPath root-f) (into-array java.nio.file.LinkOption []))
                          cand-p (.normalize (.resolve root-p (str/join File/separator segs)))]
                      (if-not (.startsWith cand-p root-p)
                        {:ok? false :error :forbidden}
                        (let [cand-f (.toFile cand-p)]
                          (if-not (.exists cand-f)
                            {:ok? false :error :not-found}
                            (let [real-p (.toRealPath cand-p (into-array java.nio.file.LinkOption []))]
                              (if-not (.startsWith real-p root-p)
                                {:ok? false :error :forbidden}
                                (let [^File rf (.toFile real-p)
                                      target-f (cond
                                                 (not (.isDirectory rf)) rf
                                                 (.exists (io/file rf "index.html")) (io/file rf "index.html")
                                                 (.exists (io/file rf "index.md")) (io/file rf "index.md")
                                                 :else nil)]
                                  (if-not target-f
                                    {:ok? false :error :not-found}
                                    (let [cid (sha256-file-hex target-f)
                                          ct (content-type-for-file (.getName target-f))
                                          bs (when (<= (.length target-f) 2097152)
                                               (Files/readAllBytes (.toPath target-f)))]
                                      {:ok? true
                                       :file target-f
                                       :blob {:blob/cid cid
                                              :blob/media-type ct
                                              :blob/bytes bs}})))))))))))))))))
    (catch Exception _
      {:ok? false :error :not-found})))

(defn- sanitize-web-subpath
  [raw-path]
  (when-not (str/includes? (or raw-path "") "\u0000")
    (let [decoded (try (java.net.URLDecoder/decode (or raw-path "/") StandardCharsets/UTF_8)
                       (catch Exception _ nil))]
      (when (and decoded (not (str/includes? decoded "\u0000")))
        (let [segs (remove str/blank? (str/split decoded #"[/\\]"))]
          (when-not (some #(or (= % "..") (and (str/starts-with? % ".") (not= % "."))) segs)
            (str/join "/" segs)))))))

(defn- resolve-web-blob!
  [config rt req-path now-ms]
  (if-let [subpath (sanitize-web-subpath req-path)]
    (let [try-paths (core-infra/web-subpath-candidates subpath)
          ptr-res (loop [ps try-paths]
                    (if-let [p (first ps)]
                      (let [r (infra/resolve-path-blob! rt p now-ms)]
                        (if (or (:ok? r) (:denied? r)) r (recur (rest ps))))
                      {:ok? false :error :not-found}))]
      (cond
        (:ok? ptr-res) ptr-res
        (:denied? ptr-res) ptr-res
        :else
        (if-let [content-root (get-in config [:http :content-root])]
          (resolve-safe-content-root content-root req-path)
          ptr-res)))
    {:ok? false :error :forbidden}))

(defn- list-all-bips
  [rt now-ms]
  (let [inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        ptrs (get-in inst [:data :pointers] {})]
    (->> ptrs
         (keep (fn [[[psub ppath] ptr]]
                 (when (and (= psub sid)
                            (or (str/starts-with? ppath "bip/")
                                (str/starts-with? ppath "web/bip/"))
                            (some? (data/resolve-pointer (:data inst) sid ppath now-ms)))
                   (let [bip-id (last (str/split ppath #"/"))]
                     {:bip-id bip-id
                      :path ppath
                      :target (:pointer/target ptr)
                      :seq (:pointer/seq ptr)
                      :authority-pubkey (or (:pointer/authority ptr) (:pointer/authority-pubkey ptr))}))))
         (group-by :bip-id)
         (map (fn [[_ entries]] (first (sort-by :path entries))))
         (sort-by :bip-id)
         vec)))

(defn- render-bips-index
  [bips accept-hdr]
  (let [accept (str/lower-case (or accept-hdr ""))]
    (cond
      (str/includes? accept "application/edn")
      {:response/status 200
       :response/headers {"Content-Type" "application/edn; charset=utf-8"
                          "Cache-Control" "public, max-age=60"}
       :response/body (pr-str bips)}

      (str/includes? accept "application/json")
      {:response/status 200
       :response/headers {"Content-Type" "application/json; charset=utf-8"
                          "Cache-Control" "public, max-age=60"}
       :response/body (json/write-str bips)}

      :else
      {:response/status 200
       :response/headers {"Content-Type" "text/html; charset=utf-8"
                          "Cache-Control" "public, max-age=60"}
       :response/body (str "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Bitecho Improvement Proposals (BIPs)</title></head><body>\n"
                           "<h1>Bitecho Improvement Proposals (BIPs)</h1>\n<ul>\n"
                           (str/join "\n" (map (fn [b] (str "<li><a href=\"/bip/" (:bip-id b) "\">" (:bip-id b) "</a> (CID: " (:target b) ")</li>")) bips))
                           "\n</ul>\n</body></html>\n")})))

(defn- render-resolved-blob
  [config req resolved method]
  (let [blob (:blob resolved)
        cid (:blob/cid blob)
        raw-ct (:blob/media-type blob)
        ptr (:pointer resolved)
        ptr-pk (or (:pointer/authority ptr) (:pointer/authority-pubkey ptr) (:authority-pubkey ptr) (:authority ptr))
        ptr-seq (or (:pointer/seq ptr) (:seq ptr))
        ptr-sig (or (:pointer/sig ptr) (:pointer/signature ptr) (:signature ptr) (:sig ptr))
        auth-hdrs (cond-> {}
                    cid (assoc "X-Bitecho-Blob-Cid" cid)
                    ptr-pk (assoc "X-Bitecho-Pointer-Pubkey" ptr-pk)
                    ptr-seq (assoc "X-Bitecho-Pointer-Seq" (str ptr-seq))
                    ptr-sig (assoc "X-Bitecho-Pointer-Signature" ptr-sig))
        fallback-name (or (get-in resolved [:pointer :pointer/path])
                          (when-let [^File df (:file resolved)] (.getName df))
                          (get-in req [:request/uri :path]))
        path-ct (content-type-for-file fallback-name)
        ct (cond
             (and (string? raw-ct)
                  (not (str/blank? raw-ct))
                  (not (contains? default-extension-media-types raw-ct)))
             raw-ct

             (not= path-ct "application/octet-stream")
             path-ct

             (and (string? raw-ct) (not (str/blank? raw-ct)))
             raw-ct

             :else
             "application/octet-stream")
        ^bytes raw-bs (:blob/bytes blob)
        ^File disk-file (:file resolved)
        total-size (long (if (and disk-file (.exists disk-file))
                           (.length disk-file)
                           (if raw-bs (alength raw-bs) 0)))
        max-tier1 (long (get-in config [:http :cache-max-file-bytes] 2097152))
        tier1? (or (<= total-size max-tier1) (nil? disk-file) (not (.exists disk-file)))
        etag (str "\"" cid "\"")
        inm (first (get (:request/headers req) :header/if-none-match))
        range-hdr (first (get (:request/headers req) :header/range))]
    (cond
      (and inm (= (str/trim inm) etag))
      {:response/status 304
       :response/headers (merge auth-hdrs
                                {"ETag" etag
                                 "Cache-Control" "public, max-age=3600"})
       :response/body nil}

      range-hdr
      (if-let [[start end] (parse-byte-range range-hdr total-size)]
        (let [part-len (inc (- end start))
              hdrs (merge auth-hdrs
                          {"Content-Type" ct
                           "Content-Range" (str "bytes " start "-" end "/" total-size)
                           "Accept-Ranges" "bytes"
                           "Content-Length" (str part-len)
                           "ETag" etag
                           "X-Checksum-SHA256" (or cid "")})
              body (cond
                     (= method :HEAD) nil
                     tier1? (Arrays/copyOfRange raw-bs (int start) (int (inc end)))
                     :else {:file disk-file :offset start :length part-len})]
          {:response/status 206 :response/headers hdrs :response/body body})
        {:response/status 416
         :response/headers {"Content-Range" (str "bytes */" total-size)}
         :response/body nil})

      :else
      (let [ae (first (get (:request/headers req) :header/accept-encoding))
            max-gz-bytes (long (get-in config [:http :gzip-max-file-bytes] 16777216))
            want-gz? (and (<= total-size max-gz-bytes)
                          ae
                          (str/includes? (str/lower-case ae) "gzip")
                          (compressible-content-type? ct))
            src-bs (when want-gz?
                     (or raw-bs
                         (when (and disk-file (.exists disk-file))
                           (Files/readAllBytes (.toPath disk-file)))))
            gz-bs (when src-bs (gzip-bytes src-bs))]
        (if (and gz-bs (< (alength gz-bs) total-size))
          {:response/status 200
           :response/headers (merge auth-hdrs
                                    {"Content-Type" ct
                                     "Content-Encoding" "gzip"
                                     "Vary" "Accept-Encoding"
                                     "ETag" etag
                                     "X-Checksum-SHA256" (or cid "")
                                     "Content-Length" (str (alength gz-bs))})
           :response/body (if (= method :HEAD) nil gz-bs)}
          {:response/status 200
           :response/headers (merge auth-hdrs
                                    {"Content-Type" ct
                                     "Accept-Ranges" "bytes"
                                     "ETag" etag
                                     "X-Checksum-SHA256" (or cid "")
                                     "Content-Length" (str total-size)})
           :response/body (cond
                            (= method :HEAD) nil
                            tier1? raw-bs
                            :else {:file disk-file :offset 0 :length total-size})})))))

(declare parse-query-params)

(defn- normalize-dist-response
  [resp]
  (let [st (or (:response/status resp) (:status resp) 200)
        hdrs (or (:response/headers resp) (:headers resp) {})
        body (if (contains? resp :response/body) (:response/body resp) (:body resp))]
    (assoc resp
           :status st
           :response/status st
           :headers hdrs
           :response/headers hdrs
           :body body
           :response/body body)))

(defn- dist-404-response
  []
  {:status 404
   :response/status 404
   :headers {"Content-Type" "text/plain; charset=utf-8"}
   :response/headers {"Content-Type" "text/plain; charset=utf-8"}
   :body "Not Found\n"
   :response/body "Not Found\n"})

(defn serve-dist-request
  "Serves /dist/* bundle artifacts, Node.js scripts, SEA binaries, and their .sha256 digests (`F-D29-19`, `BIP-004` `F-R7`, `F-R10`).
   When `rt` (`:rt` or `:subnet-runtime`) is present in `ctx`:
   1. Resolves `\"dist/<rel-path>\"` (and `\"dist/<base-name>\"` for `.sha256`) via `infra/resolve-path-blob!` FIRST.
   2. Enforces hard `404 Not Found` immediately on tombstones (`:pointer/target nil`) or `:subnet/denied-cids`,
      never falling back to disk `dist/`.
   3. Supports pinned immutable CID fetches via `?cid=<cid>` or `If-Match: \"<cid>\"` across Pointer advances (`S-D30-4`).
   4. Dynamically synthesizes `<cid>  <base-name>\\n` for `.sha256` from the active Pointer's target CID."
  ([path ctx]
   (serve-dist-request path ctx :GET))
  ([path ctx method]
   (let [dist-dir-path (or (get-in ctx [:config :dist-dir])
                           (get-in ctx [:config :http :dist-dir])
                           (get-in ctx [:dist-dir])
                           "dist")
         dist-dir (io/file dist-dir-path)
         raw-p (or path "")
         [path-only inline-query] (str/split raw-p #"\?" 2)
         subpath (sanitize-web-subpath path-only)
         rel-path (cond
                    (nil? subpath) nil
                    (str/starts-with? subpath "dist/") (subs subpath 5)
                    (= subpath "dist") ""
                    :else subpath)]
     (if (or (nil? rel-path) (str/blank? rel-path))
       (dist-404-response)
       (let [rt (or (:rt ctx) (:subnet-runtime ctx) (get-in ctx [:config :rt]))
             now-ms (long (or (:now-ms ctx) (System/currentTimeMillis)))
             req-headers (or (:headers ctx) (get-in ctx [:req :request/headers]) {})
             query-str (or (:query ctx) (get-in ctx [:req :request/uri :query]) inline-query)
             query-params (parse-query-params query-str)
             if-match-hdr (first (or (get req-headers :header/if-match)
                                     (get req-headers "if-match")
                                     (get req-headers "If-Match")))
             if-match-cid (when (and (string? if-match-hdr) (not (str/blank? if-match-hdr)))
                            (-> if-match-hdr str/trim (str/replace #"^\"|\"$" "") str/lower-case))
             query-cid (get query-params "cid")
             pinned-cid (or (when (and (string? query-cid) (re-matches #"[0-9a-fA-F]{64}" (str/trim query-cid)))
                              (str/lower-case (str/trim query-cid)))
                            (when (and (string? if-match-cid) (re-matches #"[0-9a-fA-F]{64}" if-match-cid))
                              if-match-cid))
             req-map (or (:req ctx)
                         {:request/method method
                          :request/uri {:path (str "/dist/" rel-path) :query query-str}
                          :request/headers req-headers})
             sha-req? (str/ends-with? rel-path ".sha256")
             target-name (if sha-req? (subs rel-path 0 (- (count rel-path) 7)) rel-path)
             dist-path (str "dist/" rel-path)
             base-dist-path (str "dist/" target-name)
             direct-resolved (when rt (infra/resolve-path-blob! rt dist-path now-ms))
             base-resolved (when (and rt sha-req?) (infra/resolve-path-blob! rt base-dist-path now-ms))
             pinned-resolved (when (and rt (not sha-req?) pinned-cid)
                               (infra/resolve-cid-blob! rt pinned-cid now-ms))]
         (cond
           ;; 1. Hard-404 on tombstoned or denied-cid Pointer (never fall back to disk!)
           (or (:denied? direct-resolved)
               (:denied? base-resolved)
               (:denied? pinned-resolved))
           (dist-404-response)

           ;; 2. Explicit .sha256 Pointer or synthesized .sha256 from active base Pointer in rt
           (and sha-req? (:ok? direct-resolved))
           (normalize-dist-response (render-resolved-blob (:config ctx) req-map direct-resolved method))

           (and sha-req? (:ok? base-resolved))
           (let [cid (get-in base-resolved [:blob :blob/cid])
                 ptr (:pointer base-resolved)
                 ptr-pk (or (:pointer/authority ptr) (:pointer/authority-pubkey ptr))
                 ptr-seq (:pointer/seq ptr)
                 ptr-sig (:pointer/sig ptr)
                 base-file-name (.getName (io/file target-name))
                 body (str cid "  " base-file-name "\n")
                 hdrs (cond-> {"Content-Type" "text/plain; charset=utf-8"
                               "Content-Length" (str (count body))
                               "ETag" (str "\"" cid "\"")
                               "X-Checksum-SHA256" (or cid "")}
                        cid (assoc "X-Bitecho-Blob-Cid" cid)
                        ptr-pk (assoc "X-Bitecho-Pointer-Pubkey" ptr-pk)
                        ptr-seq (assoc "X-Bitecho-Pointer-Seq" (str ptr-seq))
                        ptr-sig (assoc "X-Bitecho-Pointer-Signature" ptr-sig))]
             {:status 200
              :response/status 200
              :headers hdrs
              :response/headers hdrs
              :body (if (= method :HEAD) nil body)
              :response/body (if (= method :HEAD) nil body)})

           ;; 3. Pinned immutable CID (?cid=<cid> or If-Match: "<cid>") from rt / blob-fs
           (and (not sha-req?) (:ok? pinned-resolved))
           (let [active-ptr (:pointer direct-resolved)
                 eff-ptr (if (and active-ptr (= (:pointer/target active-ptr) pinned-cid))
                           active-ptr
                           {:pointer/path dist-path})]
             (normalize-dist-response
              (render-resolved-blob (:config ctx) req-map (assoc pinned-resolved :pointer eff-ptr) method)))

           ;; 4. Live active Pointer in rt for "dist/<rel-path>"
           (and (not sha-req?) (:ok? direct-resolved))
           (normalize-dist-response
            (render-resolved-blob (:config ctx) req-map direct-resolved method))

           ;; 5. Disk fallback when no active or denied Pointer exists in rt
           :else
           (let [target-file (io/file dist-dir target-name)
                 direct-file (io/file dist-dir rel-path)]
             (cond
               (and sha-req? (.exists target-file))
               (let [sha (sha256-file-hex target-file)
                     body (str sha "  " (.getName target-file) "\n")]
                 {:status 200
                  :response/status 200
                  :headers {"Content-Type" "text/plain; charset=utf-8"
                            "Content-Length" (str (count body))}
                  :response/headers {"Content-Type" "text/plain; charset=utf-8"
                                     "Content-Length" (str (count body))}
                  :body body
                  :response/body body})

               (and sha-req? (.exists direct-file))
               (let [body (slurp direct-file)]
                 {:status 200
                  :response/status 200
                  :headers {"Content-Type" "text/plain; charset=utf-8"
                            "Content-Length" (str (count body))}
                  :response/headers {"Content-Type" "text/plain; charset=utf-8"
                                     "Content-Length" (str (count body))}
                  :body body
                  :response/body body})

               (.exists target-file)
               (let [total-size (.length target-file)
                     ct (content-type-for-file (.getName target-file))
                     max-tier1 (long (get-in ctx [:config :http :cache-max-file-bytes] 2097152))
                     tier1? (<= total-size max-tier1)
                     sha (sha256-file-hex target-file)
                     body (cond
                            (= method :HEAD) nil
                            tier1? (Files/readAllBytes (.toPath target-file))
                            :else {:file target-file :offset 0 :length total-size})]
                 {:status 200
                  :response/status 200
                  :headers {"Content-Type" ct
                            "Content-Length" (str total-size)
                            "X-Checksum-SHA256" sha
                            "ETag" (str "\"" sha "\"")}
                  :response/headers {"Content-Type" ct
                                     "Content-Length" (str total-size)
                                     "X-Checksum-SHA256" sha
                                     "ETag" (str "\"" sha "\"")}
                  :body body
                  :response/body body})

               :else
               (dist-404-response)))))))))

(defn serve-subnet-request
  "Evaluates target Subnet `:subnet/gate` (Gap G12 & `F-B1`) and serves Pointer -> Blob with `ETag: \"<cid>\"`,
   `304`, `206`, gzip, and Tier-2 zero-heap `blob-fs` / `content-root` file streaming (Gap G6)."
  [config shell-atom rt req now-ms]
  (let [method (:request/method req)]
    (cond
      (= method :OPTIONS)
      {:response/status 204
       :response/headers {"Access-Control-Allow-Origin" "*"
                          "Access-Control-Allow-Methods" "GET, HEAD, POST, OPTIONS"
                          "Access-Control-Allow-Headers" "Content-Type, Range, If-None-Match, If-Match, X-Bitecho-DAC, X-Bitecho-Pubkey, X-Bitecho-Signature, X-Bitecho-Nonce, X-Bitecho-Timestamp-Ms, X-Bitecho-Since-Seq, X-Bitecho-Since-Broadcast-Seq, X-Bitecho-Wait-Ms, X-Bitecho-Ack-Seq, X-Bitecho-Ack-Broadcast-Seq, X-Bitecho-Blob-Cid, X-Bitecho-Blob-Ts, X-Bitecho-Blob-Sig, X-Bitecho-Read-Sig, X-Bitecho-Read-Ts, X-Bitecho-Read-Nonce"}
       :response/body nil}

      (not (or (= method :GET) (= method :HEAD)))
      {:response/status 405
       :response/headers {"Allow" "GET, HEAD, OPTIONS"
                          "Content-Type" "text/plain; charset=utf-8"}
       :response/body "Method Not Allowed\n"}

      :else
      (let [inst @(:subnet-atom rt)
            policy (:policy inst)
            gate (:subnet/gate policy)
            admission (:gate/admission gate)
            ;; Public web subnets (:open or cluster-write :allowlist without :gate/private-read?) allow public GET/HEAD;
            ;; :mtls-cert, :dac, :min-stake, or :gate/private-read? subnets strictly enforce check-gate-admission!
            requires-read-auth? (or (contains? #{:mtls-cert :dac :min-stake} admission)
                                    (true? (:gate/private-read? gate)))
            adm (if-not requires-read-auth?
                  {:admitted? true}
                  (subnet/check-gate-admission policy inst
                                               (cond-> {:type :http-read
                                                        :mtls-client-pubkey (:request/mtls-pubkey req)
                                                        ;; Require TLS client-cert possession (:mtls-pubkey) as sender so X-Bitecho-DAC cannot be replayed as a bearer header!
                                                        :sender (:request/mtls-pubkey req)
                                                        :now-ms now-ms}
                                                 (:request/dac req) (assoc :dac (:request/dac req))
                                                 (some? (infra/current-runtime-epoch rt))
                                                 (assoc :epoch (infra/current-runtime-epoch rt)))))]
        (if-not (:admitted? adm)
          (do
            (infra/apply-shell-event! shell-atom {:type :drop :reason :http-subnet-gate-denied :detail (:error adm)})
            {:response/status 403
             :response/headers {"Content-Type" "text/plain; charset=utf-8"}
             :response/body "Forbidden: Subnet Gate Denied\n"})
          (let [raw-path (get-in req [:request/uri :path] "/")
                subpath (sanitize-web-subpath raw-path)]
            (if-not subpath
              (do
                (infra/apply-shell-event! shell-atom {:type :drop :reason :http-forbidden-path})
                {:response/status 403
                 :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                 :response/body "Forbidden\n"})
              (cond
                (= subpath "bip")
                (let [bips (list-all-bips rt now-ms)
                      accept (first (get (:request/headers req) :header/accept))]
                  (render-bips-index bips accept))

                (str/starts-with? subpath "bip/")
                (let [target-path subpath
                      r1 (infra/resolve-path-blob! rt target-path now-ms)
                      r (if (or (:ok? r1) (:denied? r1)) r1 (infra/resolve-path-blob! rt (str "web/" target-path) now-ms))]
                  (if (:ok? r)
                    (render-resolved-blob config req r method)
                    (do
                      (infra/apply-shell-event! shell-atom {:type :drop :reason :http-bip-not-found})
                      {:response/status 404
                       :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                       :response/body "Not Found\n"})))

                (str/starts-with? subpath "releases/")
                (let [target-path subpath
                      r1 (infra/resolve-path-blob! rt target-path now-ms)
                      r2 (if (or (:ok? r1) (:denied? r1)) r1 (infra/resolve-path-blob! rt (str "web/" target-path) now-ms))
                      r (cond
                          (:ok? r2) r2
                          (:denied? r2) r2
                          :else
                          (if-let [cr (get-in config [:http :content-root])]
                            (resolve-safe-content-root cr raw-path)
                            r2))]
                  (if (:ok? r)
                    (render-resolved-blob config req r method)
                    (do
                      (infra/apply-shell-event! shell-atom {:type :drop :reason :http-release-not-found})
                      {:response/status 404
                       :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                       :response/body "Not Found\n"})))

                (str/starts-with? subpath "dist/")
                (serve-dist-request raw-path {:config config :rt rt :req req :headers (:request/headers req) :now-ms now-ms} method)

                (or (= subpath "blog") (str/starts-with? subpath "blog/"))
                (let [target-path subpath
                      r1 (infra/resolve-path-blob! rt target-path now-ms)
                      r2 (if (or (:ok? r1) (:denied? r1)) r1 (infra/resolve-path-blob! rt (str "web/" target-path) now-ms))
                      r3 (if (or (:ok? r2) (:denied? r2)) r2 (infra/resolve-path-blob! rt (str "web/" target-path ".html") now-ms))
                      r (if (or (:ok? r3) (:denied? r3)) r3 (infra/resolve-path-blob! rt (str "web/" target-path ".md") now-ms))]
                  (if (:ok? r)
                    (render-resolved-blob config req r method)
                    (do
                      (infra/apply-shell-event! shell-atom {:type :drop :reason :http-blog-not-found})
                      {:response/status 404
                       :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                       :response/body "Not Found\n"})))

                ;; BIP-055 PR 2/PR 3: Static opaque-origin HTML artifact host outside /app/* CSP boundary (strict GET/HEAD)
                (= raw-path "/sandbox-frame")
                (if-not (or (= method :GET) (= method :HEAD))
                  {:response/status 405
                   :response/headers {"Allow" "GET, HEAD"
                                      "Content-Type" "text/plain; charset=utf-8"}
                   :response/body "Method Not Allowed\n"}
                  {:response/status 200
                   :response/headers artifact-browser/sandbox-frame-headers
                   :response/body (when (not= method :HEAD) artifact-browser/sandbox-frame-html)})

                ;; BIP-026 S6.4: Permanent HTTP 301 redirect GET /app -> /app/ (preserving ?query)
                (= raw-path "/app")
                (let [q (get-in req [:request/uri :query])
                      loc (if (and (string? q) (not (str/blank? q)))
                            (str "/app/?" q)
                            "/app/")]
                  {:response/status 301
                   :response/headers {"Location" loc
                                      "Cache-Control" "public, max-age=86400"
                                      "Content-Type" "text/plain; charset=utf-8"}
                   :response/body (when (not= method :HEAD) (str "Moved Permanently: " loc "\n"))})

                ;; Onboarding Wizard alias redirects: /onboard, /onboarding, /chat -> /app/
                (contains? #{"/onboard" "/onboard/" "/onboarding" "/onboarding/" "/chat" "/chat/"} raw-path)
                (let [q (get-in req [:request/uri :query])
                      loc (if (and (string? q) (not (str/blank? q)))
                            (str "/app/?" q)
                            "/app/")]
                  {:response/status 302
                   :response/headers {"Location" loc
                                      "Cache-Control" "public, max-age=300"
                                      "Content-Type" "text/plain; charset=utf-8"}
                   :response/body (when (not= method :HEAD) (str "Found: " loc "\n"))})

                (or (= subpath "app") (str/starts-with? subpath "app/"))
                (let [rel-res (infra/resolve-app-release-asset! rt raw-path now-ms)]
                  (cond
                    (:ok? rel-res)
                    (apply-app-release-http-compression req rt rel-res method)

                    (:fallback? rel-res)
                    (let [resolved (resolve-web-blob! config rt raw-path now-ms)]
                      (case (:error resolved)
                        :forbidden
                        (do
                          (infra/apply-shell-event! shell-atom {:type :drop :reason :http-forbidden-path})
                          {:response/status 403
                           :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                           :response/body "Forbidden\n"})

                        (:not-found :missing-blob :tombstoned :denied-cid)
                        {:response/status 404
                         :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                         :response/body "Not Found\n"}

                        (if (:ok? resolved)
                          (render-resolved-blob config req resolved method)
                          {:response/status 404
                           :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                           :response/body "Not Found\n"})))

                    :else
                    (do
                      (infra/apply-shell-event! shell-atom {:type :drop :reason (or (:error rel-res) :http-app-release-error)})
                      {:response/status (or (:status rel-res) 404)
                       :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                       :response/body (case (int (or (:status rel-res) 404))
                                        403 "Forbidden\n"
                                        503 "Service Unavailable\n"
                                        "Not Found\n")})))

                :else
                (let [resolved (resolve-web-blob! config rt raw-path now-ms)]
                  (case (:error resolved)
                    :forbidden
                    (do
                      (infra/apply-shell-event! shell-atom {:type :drop :reason :http-forbidden-path})
                      {:response/status 403
                       :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                       :response/body "Forbidden\n"})

                    (:not-found :missing-blob :tombstoned :denied-cid)
                    {:response/status 404
                     :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                     :response/body "Not Found\n"}

                    (if (:ok? resolved)
                      (render-resolved-blob config req resolved method)
                      {:response/status 404
                       :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                       :response/body "Not Found\n"})))))))))))

;; =============================================================================
;; 3. Port `:80` Handler, Port `:443` Handler, & Bounded-Peek Multiplexer
;; =============================================================================

(defn- lookup-acme-http01-key-auth
  [subnet-runtime token now-ms]
  (when (and subnet-runtime (string? token) (not (str/blank? token)))
    (let [res (infra/resolve-path-blob! subnet-runtime (str "acme/challenge/" token) now-ms)]
      (when (:ok? res)
        (let [bs (get-in res [:blob :blob/bytes])
              mt (get-in res [:blob :blob/media-type])]
          (if (= mt "application/fressian")
            (let [d (try (fressian/decode-wire bs) (catch Exception _ nil))]
              (when (map? d) (:key-auth d)))
            (fressian/bytes->utf8 bs)))))))

;; =============================================================================
;; 6. HTTP Gateway Relay Handlers (/relay/v1/*)
;; =============================================================================

(defn- parse-query-params
  [^String raw-query]
  (if (str/blank? raw-query)
    {}
    (into {}
          (keep (fn [pair]
                  (let [[k v] (str/split pair #"=" 2)]
                    (when (and k (seq k))
                      [(str/lower-case (java.net.URLDecoder/decode k StandardCharsets/UTF_8))
                       (if v (java.net.URLDecoder/decode v StandardCharsets/UTF_8) "")]))))
          (str/split raw-query #"&"))))

(defn- read-body-bounded
  "Reads from InputStream up to `(inc max-bytes)`.
   Returns `[body-bytes exceeded?]` where `exceeded?` is true if the stream
   contained more than `max-bytes`."
  [^InputStream is ^long max-bytes]
  (let [baos (ByteArrayOutputStream.)
        buf (byte-array 8192)
        limit (inc max-bytes)]
    (loop [total 0]
      (if (> total max-bytes)
        [nil true]
        (let [to-read (int (min (long (alength buf)) (- limit total)))
              n (if (pos? to-read) (.read is buf 0 to-read) -1)]
          (cond
            (neg? n) [(.toByteArray baos) false]
            (zero? n) (recur total)
            :else
            (let [new-total (+ total n)]
              (if (> new-total max-bytes)
                [nil true]
                (do
                  (.write baos buf 0 n)
                  (recur new-total))))))))))

(defn compute-relay-auth-hmac
  "Computes lowercase hex HMAC-SHA256 over endpoint-path and body-bytes using secret-bytes."
  [^bytes secret-bytes ^String endpoint ^bytes body-bytes]
  (when (and secret-bytes (pos? (alength secret-bytes)))
    (let [mac (Mac/getInstance "HmacSHA256")
          key-spec (SecretKeySpec. secret-bytes "HmacSHA256")
          path-bytes (.getBytes endpoint StandardCharsets/UTF_8)
          colon-bytes (.getBytes ":" StandardCharsets/UTF_8)]
      (.init mac key-spec)
      (.update mac path-bytes)
      (.update mac colon-bytes)
      (when (and body-bytes (pos? (alength body-bytes)))
        (.update mac body-bytes))
      (basalt/bytes->hex (.doFinal mac)))))

(defn- resolve-relay-shared-secret
  [config]
  (or (:tls-secret-bytes config)
      (try (infra/resolve-tls-secret config) (catch Exception _ nil))
      (when-let [s (:tls-secret config)]
        (if (bytes? s) s (when (string? s) (.getBytes ^String s StandardCharsets/UTF_8))))
      (when-let [s (:shared-secret config)]
        (if (bytes? s) s (when (string? s) (.getBytes ^String s StandardCharsets/UTF_8))))
      (when-let [s (:relay-shared-secret config)]
        (if (bytes? s) s (when (string? s) (.getBytes ^String s StandardCharsets/UTF_8))))
      (when-let [s (get-in config [:cluster :secret])]
        (if (bytes? s) s (when (string? s) (.getBytes ^String s StandardCharsets/UTF_8))))
      (when-let [s (get-in config [:cluster :shared-secret])]
        (if (bytes? s) s (when (string? s) (.getBytes ^String s StandardCharsets/UTF_8))))))

(defn- check-relay-replication-auth
  "Validates X-Bitecho-Relay-Replicated header with X-Bitecho-Relay-Auth HMAC (F-P0-1 / F-Bb-1).
   Returns:
     {:ok? true :replicated? true}   if claimed and auth is valid
     {:ok? true :replicated? false}  if not claimed
     {:ok? false :error :unauthorized-replication} if claimed but auth is missing/invalid"
  [req config endpoint ^bytes body-bytes]
  (let [headers (:request/headers req)
        rep-val (str (first (or (get headers :header/x-bitecho-relay-replicated)
                                (get headers "x-bitecho-relay-replicated"))))
        replicated-header? (= "true" (str/lower-case rep-val))]
    (if-not replicated-header?
      {:ok? true :replicated? false}
      (let [auth-hdr (str (first (or (get headers :header/x-bitecho-relay-auth)
                                     (get headers "x-bitecho-relay-auth"))))
            secret-bytes (resolve-relay-shared-secret config)]
        (if (and secret-bytes (pos? (alength ^bytes secret-bytes)))
          (let [expected (compute-relay-auth-hmac secret-bytes endpoint body-bytes)
                valid? (and (string? auth-hdr)
                            (seq auth-hdr)
                            (MessageDigest/isEqual (.getBytes auth-hdr StandardCharsets/UTF_8)
                                                   (.getBytes ^String expected StandardCharsets/UTF_8)))]
            (if valid?
              {:ok? true :replicated? true}
              {:ok? false :error :unauthorized-replication}))
          (if-let [vf (:verify-relay-auth-fn config)]
            (if (vf req body-bytes)
              {:ok? true :replicated? true}
              {:ok? false :error :unauthorized-replication})
            {:ok? false :error :unauthorized-replication}))))))

(defn default-http-client
  "Returns the shared process-wide JDK 25 `HttpClient` instance (`P-SOAK-1` / `BUG-SOAK-01`)."
  ^HttpClient []
  (light-node/default-http-client))

(defn default-http11-client
  "Returns the shared process-wide HTTP/1.1 `HttpClient` instance (`P-SOAK-1` / `BUG-SOAK-01`)."
  ^HttpClient []
  (light-node/default-http11-client))

(defn- replicate-relay-request!
  "Replicates a raw relay request body in parallel across all cluster nodes (excluding self)."
  [config endpoint ^bytes body-bytes]
  (let [peers (get-in config [:cluster :nodes])
        my-id (or (:node/id config) (:node-id config) (get-in config [:node :id]))]
    (when (and (map? peers) (pos? (count peers)) body-bytes (pos? (alength body-bytes)))
      (let [secret-bytes (resolve-relay-shared-secret config)
            auth-hmac (when (and secret-bytes (pos? (alength ^bytes secret-bytes)))
                        (compute-relay-auth-hmac secret-bytes endpoint body-bytes))
            client (default-http-client)
            eligible-peers (for [[nid pinfo] peers
                                 :let [ip (or (:ip4 pinfo) (:ip pinfo) (:host pinfo))
                                       port (or (:http-port pinfo)
                                                (when (and (:port pinfo) (not= 5000 (long (:port pinfo))))
                                                  (:port pinfo))
                                                (get-in config [:http :http-port])
                                                80)]
                                 :when (and (not= (name (keyword nid)) (when my-id (name (keyword my-id))))
                                            (some? ip))]
                             [ip port])]
        (doseq [res (pmap (fn [[ip port]]
                            (try
                              (let [uri (URI/create (str "http://" ip ":" port endpoint))
                                    req (-> (HttpRequest/newBuilder)
                                            (.uri uri)
                                            (.timeout (Duration/ofMillis 1500))
                                            (.header "Content-Type" "application/json")
                                            (.header "X-Bitecho-Relay-Replicated" "true")
                                            (cond-> auth-hmac (.header "X-Bitecho-Relay-Auth" auth-hmac))
                                            (.POST (HttpRequest$BodyPublishers/ofByteArray body-bytes))
                                            (.build))]
                                (.send client req (HttpResponse$BodyHandlers/discarding)))
                              (catch Exception _ nil)))
                          eligible-peers)]
          res)))))

(defn- normalize-artifact-proof
  [proof]
  (if (map? proof)
    (let [raw-type (or (:proof/type proof) (get proof "proof/type") (:type proof) (get proof "type") :self)
          ptype (if (keyword? raw-type)
                  raw-type
                  (keyword (str/replace (str/trim (str raw-type)) #"^:+" "")))]
      (cond-> {:proof/type ptype}
        (or (:signatures proof) (get proof "signatures"))
        (assoc :signatures (into {}
                                 (map (fn [[k v]]
                                        [(str/lower-case (str/trim (if (keyword? k) (name k) (str k))))
                                         (str/lower-case (str/trim (str v)))]))
                                 (or (:signatures proof) (get proof "signatures"))))
        (or (:agent-pubkey proof) (get proof "agent_pubkey") (get proof "agent-pubkey"))
        (assoc :agent-pubkey (str/lower-case (str/trim (str (or (:agent-pubkey proof) (get proof "agent_pubkey") (get proof "agent-pubkey"))))))
        (or (:pop-sig proof) (get proof "pop_sig") (get proof "pop-sig"))
        (assoc :pop-sig (str/lower-case (str/trim (str (or (:pop-sig proof) (get proof "pop_sig") (get proof "pop-sig"))))))))
    {:proof/type :self}))

(defn- normalize-artifact-pointer
  [raw-p]
  (let [p (if (and (map? raw-p) (or (map? (:pointer raw-p)) (map? (get raw-p "pointer"))))
            (or (:pointer raw-p) (get raw-p "pointer"))
            raw-p)]
    (when (map? p)
      (let [auth (or (:pointer/authority p) (get p "pointer/authority") (:authority p) (get p "authority")
                     (:pointer/authority-pubkey p) (get p "authority_pubkey"))
            sub (or (:pointer/subnet p) (get p "pointer/subnet") (:subnet p) (get p "subnet")
                    (:subnet-id p) (get p "subnet_id") "bitecho.org/infra")
            path (or (:pointer/path p) (get p "pointer/path") (:path p) (get p "path"))
            seq-raw (or (:pointer/seq p) (get p "pointer/seq") (:seq p) (get p "seq") 1)
            seq-num (try (Long/parseLong (str seq-raw)) (catch Exception _ 1))
            has-term? (or (contains? p :pointer/leader-term)
                          (contains? p "pointer/leader-term")
                          (contains? p :leader-term)
                          (contains? p "leader_term")
                          (contains? p "leader-term"))
            term-raw (or (:pointer/leader-term p) (get p "pointer/leader-term")
                         (:leader-term p) (get p "leader_term") (get p "leader-term"))
            has-exp? (or (contains? p :pointer/expires)
                         (contains? p "pointer/expires")
                         (contains? p :expires)
                         (contains? p "expires"))
            exp-raw (or (:pointer/expires p) (get p "pointer/expires") (:expires p) (get p "expires"))
            has-ts? (or (contains? p :pointer/timestamp)
                        (contains? p "pointer/timestamp")
                        (contains? p :timestamp)
                        (contains? p "timestamp"))
            ts-raw (or (:pointer/timestamp p) (get p "pointer/timestamp") (:timestamp p) (get p "timestamp"))
            raw-target (if (or (contains? p :pointer/target) (contains? p "pointer/target")
                               (contains? p :target) (contains? p "target")
                               (contains? p :cid) (contains? p "cid"))
                         (or (:pointer/target p) (get p "pointer/target")
                             (:target p) (get p "target")
                             (:cid p) (get p "cid"))
                         nil)
            target (when (and (some? raw-target) (not (str/blank? (str raw-target))))
                     (str/lower-case (str/trim (str raw-target))))
            sig (or (:pointer/sig p) (get p "pointer/sig") (:sig p) (get p "sig")
                    (:pointer/signature p) (get p "signature"))
            proof (normalize-artifact-proof
                   (or (:pointer/proof p) (get p "pointer/proof") (:proof p) (get p "proof")))
            sig-alg-raw (or (:pointer/sig-alg p) (get p "pointer/sig-alg")
                            (:sig-alg p) (get p "sig_alg") (get p "sig-alg"))
            sig-alg (when (some? sig-alg-raw)
                      (let [s (str/lower-case (str/trim (if (keyword? sig-alg-raw)
                                                          (name sig-alg-raw)
                                                          (str/replace (str sig-alg-raw) #"^:+" ""))))]
                        (when-not (str/blank? s) (keyword s))))
            dsa-pk-raw (or (:pointer/mldsa65-pk p) (get p "pointer/mldsa65-pk")
                           (:mldsa65-pk p) (get p "mldsa65_pk") (get p "mldsa65-pk"))
            dsa-pk (when (and (some? dsa-pk-raw) (not (str/blank? (str dsa-pk-raw))))
                     (str/lower-case (str/trim (str dsa-pk-raw))))
            dsa-sig-raw (or (:pointer/mldsa65-sig p) (get p "pointer/mldsa65-sig")
                            (:mldsa65-sig p) (get p "mldsa65_sig") (get p "mldsa65-sig"))
            dsa-sig (when (and (some? dsa-sig-raw) (not (str/blank? (str dsa-sig-raw))))
                      (str/lower-case (str/trim (str dsa-sig-raw))))
            dsa-pk-sig-raw (or (:pointer/mldsa65-pk-sig p) (get p "pointer/mldsa65-pk-sig")
                               (:mldsa65-pk-sig p) (get p "mldsa65_pk_sig") (get p "mldsa65-pk-sig"))
            dsa-pk-sig (when (and (some? dsa-pk-sig-raw) (not (str/blank? (str dsa-pk-sig-raw))))
                         (str/lower-case (str/trim (str dsa-pk-sig-raw))))]
        (cond-> {:pointer/authority (when auth (str/lower-case (str/trim (str auth))))
                 :pointer/subnet (str sub)
                 :pointer/path (when path (str/replace (str/trim (str path)) #"^/+" ""))
                 :pointer/seq (long seq-num)
                 :pointer/target target
                 :pointer/proof proof
                 :pointer/sig (when sig (str/lower-case (str/trim (str sig))))}
          (some? sig-alg) (assoc :pointer/sig-alg sig-alg)
          (some? dsa-pk) (assoc :pointer/mldsa65-pk dsa-pk)
          (some? dsa-sig) (assoc :pointer/mldsa65-sig dsa-sig)
          (some? dsa-pk-sig) (assoc :pointer/mldsa65-pk-sig dsa-pk-sig)
          (and has-term? (some? term-raw))
          (assoc :pointer/leader-term (long (try (Long/parseLong (str term-raw)) (catch Exception _ 1))))
          (and has-exp? (some? exp-raw))
          (assoc :pointer/expires (long (try (Long/parseLong (str exp-raw)) (catch Exception _ 0))))
          (and has-ts? (some? ts-raw))
          (assoc :pointer/timestamp (long (try (Long/parseLong (str ts-raw)) (catch Exception _ 0)))))))))

(defn- normalize-artifact-blob
  [raw-b]
  (let [b (if (and (map? raw-b) (or (map? (:blob raw-b)) (map? (get raw-b "blob"))))
            (or (:blob raw-b) (get raw-b "blob"))
            raw-b)]
    (when (map? b)
      (let [media (str (or (:blob/media-type b) (get b "blob/media-type")
                           (:media-type b) (get b "media_type") (get b "media-type")
                           "application/octet-stream"))
            raw-bytes (or (:blob/bytes b) (get b "blob/bytes")
                          (:bytes b) (get b "bytes")
                          (:bytes-hex b) (get b "bytes_hex") (get b "bytes-hex")
                          (:data b) (get b "data"))
            bs (cond
                 (bytes? raw-bytes) raw-bytes
                 (and (string? raw-bytes)
                      (or (contains? b :bytes-hex) (contains? b "bytes_hex") (contains? b "bytes-hex")
                          (and (even? (count (str/trim raw-bytes)))
                               (re-matches #"[0-9a-fA-F]+" (str/trim raw-bytes)))))
                 (try (basalt/hex->bytes (str/trim raw-bytes))
                      (catch Exception _ (.getBytes ^String raw-bytes StandardCharsets/UTF_8)))
                 (string? raw-bytes)
                 (.getBytes ^String raw-bytes StandardCharsets/UTF_8)
                 :else nil)
            blob (when (bytes? bs) (data/make-blob bs media))
            declared-cid (or (:blob/cid b) (get b "blob/cid") (:cid b) (get b "cid"))]
        (when blob
          (if (and (string? declared-cid) (not (str/blank? declared-cid))
                   (not= (str/lower-case (str/trim declared-cid)) (:blob/cid blob)))
            {:ok? false :error :blob-cid-mismatch :expected (str/lower-case (str/trim declared-cid)) :actual (:blob/cid blob)}
            {:ok? true :blob blob}))))))

(defn- maybe-ingest-artifact-envelope!
  [subnet-runtime raw-env now-ms]
  (when subnet-runtime
    (try
      (let [env-val (if (and (string? raw-env) (re-matches #"[0-9a-fA-F]+" (str/trim raw-env)))
                      (try (basalt/hex->bytes (str/trim raw-env)) (catch Exception _ raw-env))
                      raw-env)
            unwrapped (or (try (light-core/unwrap-wire-message env-val) (catch Exception _ nil))
                          (when (bytes? env-val) (try (fressian/decode-wire env-val) (catch Exception _ nil)))
                          (when (map? env-val) env-val))]
        (when (map? unwrapped)
          (let [mtype (keyword (or (:bitecho/type unwrapped) (:type unwrapped) (get unwrapped "type")))]
            (when (contains? #{:sync-pointer :artifact-replicate :replicate-pointer} mtype)
              (let [ptr (normalize-artifact-pointer (or (:pointer unwrapped) (get unwrapped "pointer") unwrapped))
                    blob-res (normalize-artifact-blob (or (:blob unwrapped) (get unwrapped "blob")))
                    sender (or (:pointer/authority ptr)
                               (:sender unwrapped)
                               (get unwrapped "sender")
                               (:default-sender subnet-runtime))]
                (when (and blob-res (:ok? blob-res))
                  (infra/submit-event! subnet-runtime
                                       {:type :put-blob
                                        :blob (:blob blob-res)
                                        :sender sender
                                        :now-ms now-ms}))
                (when ptr
                  (infra/submit-event! subnet-runtime
                                       {:type :publish-pointer
                                        :pointer ptr
                                        :sender (or (:pointer/authority ptr) sender)
                                        :now-ms now-ms})))))))
      (catch Exception _ nil))))

(defonce ^:private default-http-runtime-atom
  (atom {:voucher-ledger (transport-rpc/init-voucher-ledger-state)
         :storage-metering (transport-rpc/init-storage-metering-state)}))

(defn- http-runtime-cursor
  "Zero-atom `clojure.lang.IDeref`/`IAtom` lens into single-authority `default-http-runtime-atom`.
   Intentionally omits `IWatchable`, `IMeta`, and `IAtom2` (`add-watch`, `meta`,
   `swap-vals!`, and `reset-vals!` are unsupported on this cursor)."
  [k]
  (reify
    clojure.lang.IDeref
    (deref [_] (get @default-http-runtime-atom k))
    clojure.lang.IAtom
    (reset [_ v] (swap! default-http-runtime-atom assoc k v) v)
    (swap [_ f] (get (swap! default-http-runtime-atom update k f) k))
    (swap [_ f a] (get (swap! default-http-runtime-atom update k f a) k))
    (swap [_ f a b] (get (swap! default-http-runtime-atom update k f a b) k))
    (swap [_ f x y args]
      (get (swap! default-http-runtime-atom #(assoc % k (apply f (get % k) x y args))) k))
    (compareAndSet [_ o n]
      (let [ok? (volatile! false)]
        (swap! default-http-runtime-atom
               #(if (= (get % k) o) (do (vreset! ok? true) (assoc % k n)) (do (vreset! ok? false) %)))
        @ok?))))

(def ^:private default-voucher-ledger-atom (http-runtime-cursor :voucher-ledger))
(def ^:private default-storage-metering-atom (http-runtime-cursor :storage-metering))

(defn- swap-state-result!
  "Atomically swaps `a` with pure state-plus-result step function `(f st) -> {:state st' ...}`
   and returns the winning step map. Under JVM `swap!` CAS retries, the `volatile!` result box
   is overwritten on each replay, so `f` MUST be strictly pure and side-effect-free."
  [a f]
  (let [box (volatile! nil)]
    (swap! a (fn [st] (let [r (f st)] (vreset! box r) (:state r))))
    @box))

(defn- apply-storage-rpc-metering!
  "Applies pure `transport-rpc/reduce-storage-rpc-metering` against `meter-atom`
   (default `:metering-mode :shadow`, zero voucher secrets logged)."
  [meter-atom ev policy]
  (let [res-box (volatile! nil)]
    (swap! meter-atom
           (fn [st]
             (let [[st' r] (transport-rpc/reduce-storage-rpc-metering st ev policy)]
               (vreset! res-box r)
               st')))
    @res-box))

(defn- read-local-config-blob-utf8
  "Reads an immutable local blob by CID as UTF-8 string for `resolve-public-config-asset-cids-cached`."
  [rt cid]
  (when-let [res (when rt (infra/resolve-cid-blob! rt cid))]
    (when-let [bs (:bytes res)]
      (String. ^bytes bs "UTF-8"))))

(defn- effective-public-blob-cids
  "Unions configured `:public-blob-cids` with deploy asset and BIP-017a chunk-manifest CIDs
   referenced by public `config/*` and `bitecho.org/infra` pointers (JVM parity with
   `full_node_main.cljs` `6b83c0f`). Caches immutable manifest CIDs inside `(:subnet-atom rt)`
   (0 extra atoms)."
  [rt inst config meter-policy]
  (let [base (or (:public-blob-cids config)
                 (:public-blob-cids meter-policy))
        sub-atom (:subnet-atom rt)
        prev-cache (when sub-atom (:config-manifest-cids-cache @sub-atom))
        {:keys [cids cache]} (core-infra/resolve-public-config-asset-cids-cached
                              inst
                              prev-cache
                              #(read-local-config-blob-utf8 rt %))]
    (when (and sub-atom (not= cache prev-cache))
      (swap! sub-atom assoc :config-manifest-cids-cache cache))
    (if (seq cids)
      (into (set (or base #{})) cids)
      base)))

(defn build-jvm-rpc-ctx
  "BIP-039 Wave E (Axiom H1) + BIP-038 Gate 4 (Axiom H1) + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 2:
   Production JVM RPC context builder invoked by `handle-relay-send` (`POST /relay/v1/send`)
   when `:rpc-ctx` is not overridden. Binds all canonical RPC ops directly to `relay-atom`,
   `subnet-runtime`, and `config`, threading `:voucher-ledger-atom` and `:storage-metering-atom`."
  [relay-atom subnet-runtime config]
  (let [subnet-st (when (and subnet-runtime (:subnet-atom subnet-runtime))
                    @(:subnet-atom subnet-runtime))
        cur-ep (long (or (:current-epoch config)
                         (when-let [vn (:validator-node subnet-runtime)]
                           (when-let [sa (:state-atom vn)]
                             (:epoch @sa)))
                         (:epoch subnet-st)
                         0))
        trusted-anchors (transport-rpc/resolve-trusted-dac-anchors config subnet-st)
        revoked-dacs (set (or (:revoked-dacs config) []))
        meter-atom (or (:storage-metering-atom config)
                       (:storage-metering-atom subnet-runtime)
                       default-storage-metering-atom)
        voucher-atom (or (:voucher-ledger-atom config) default-voucher-ledger-atom)
        meter-policy (transport-rpc/resolve-storage-metering-policy config)
        check-voucher (fn [op auth-ctx]
                        (transport-rpc/verify-storage-rpc-voucher-balance
                         (:voucher auth-ctx)
                         {:current-epoch cur-ep
                          :trusted-dac-anchors trusted-anchors
                          :revoked-dacs revoked-dacs
                          :op op
                          :req-id (:req-id auth-ctx)
                          :verified-sender (:sender auth-ctx)
                          :require-verified-sender? (boolean (:paid-reads-enabled? config))
                          :voucher-ledger-state @voucher-atom}))
        commit-voucher-charge! (fn [op auth-ctx mres]
                                 (when (and (= :enforce (:metering-mode meter-policy))
                                            (:voucher-verified? mres)
                                            (pos? (long (or (:charged-ech mres) 0)))
                                            (map? (:voucher auth-ctx)))
                                   (let [res-box (volatile! nil)]
                                     (swap! voucher-atom
                                            (fn [st]
                                              (let [[st' r] (transport-rpc/reduce-rpc-voucher-charge
                                                             st
                                                             {:op op :voucher (:voucher auth-ctx) :req-id (:req-id auth-ctx)}
                                                             {:current-epoch cur-ep
                                                              :trusted-dac-anchors trusted-anchors
                                                              :revoked-dacs revoked-dacs
                                                              :charge-amount (:charged-ech mres)})]
                                                (vreset! res-box r)
                                                st')))
                                     (let [r @res-box]
                                       (if (and (map? r) (not (:ok? r)))
                                         (do
                                           (swap! voucher-atom update-in [:diagnostics :commit-failed] (fnil inc 0))
                                           (assoc r :diagnose (or (:diagnose r)
                                                                  {:effect :diagnose
                                                                   :type :diagnose
                                                                   :reason :voucher-commit-failed
                                                                   :op op
                                                                   :error (:error r)})))
                                         r)))))]
    {:paid-reads-enabled? (boolean (:paid-reads-enabled? config))
     :require-verified-sender? (boolean (:paid-reads-enabled? config))
     :defer-voucher-commit-ops #{:datalog-query :blob-get-chunk}
     :gateway-paid-ops (when (or (:service-gateway-atom config) (:service-gateway-atom subnet-runtime))
                         #{:datalog-query})
     :current-epoch cur-ep
     :trusted-dac-anchors trusted-anchors
     :revoked-dacs revoked-dacs
     :voucher-ledger-atom voucher-atom
     :voucher-ledger-read-fn (fn [] @voucher-atom)
     :voucher-charge-fn (fn [reduce-fn]
                          (let [box (volatile! nil)]
                            (swap! voucher-atom
                                   (fn [st]
                                     (let [[st' r] (reduce-fn st)]
                                       (vreset! box r)
                                       st')))
                            @box))
     :handlers
     {:relay-send
      (fn [p]
        (let [r (swap-state-result! relay-atom #(relay/reduce-relay % {:type :relay-submit :envelope (:envelope p) :now-ms (System/currentTimeMillis)}))]
          (if (:ok? r)
            {:ok? true :data (:response r)}
            {:ok? false :error (or (:error r) :relay-submit-failed)})))

      :relay-poll
      (fn [p]
        (let [r (swap-state-result! relay-atom #(relay/reduce-relay % (assoc p :type :relay-poll :now-ms (System/currentTimeMillis))))]
          (if (:ok? r)
            {:ok? true :data (:response r)}
            {:ok? false :error (or (:error r) :relay-poll-failed)})))

      :relay-ack
      (fn [p]
        (let [r (swap-state-result! relay-atom #(relay/reduce-relay % (assoc p :type :relay-ack :now-ms (System/currentTimeMillis))))]
          (if (:ok? r)
            {:ok? true :data (:response r)}
            {:ok? false :error (or (:error r) :relay-ack-failed)})))

      :chain-state
      (fn [p]
        (let [pk (or (:pubkey p) (get p "pubkey"))
              nonce (or (:nonce p) (get p "nonce"))
              snaps (cond
                      (:validator-state-fn config)
                      (let [r ((:validator-state-fn config) pk nonce)]
                        (if (sequential? r) (vec r) (if (map? r) [r] [])))

                      (:chain-state-fetcher config)
                      (vec (or ((:chain-state-fetcher config) pk nonce) []))

                      (and subnet-runtime (:validator-node subnet-runtime) pk)
                      (vec (or (infra/fetch-validator-chain-state-snapshots!
                                subnet-runtime nil pk (or nonce (str (System/currentTimeMillis)))
                                {:local-only? (boolean (or (:local-only? p) (:local_only p)))})
                               []))

                      :else [])]
          {:ok? true :data {:epoch cur-ep :snapshots snaps :runtime "jvm"}}))

      :statusz
      (fn [_]
        (let [sfn (or (:statusz-fn config) (:statusz-fn subnet-runtime))
              m-sum (transport-rpc/storage-metering-status-summary @meter-atom meter-policy @voucher-atom)
              base-payload (if (fn? sfn)
                             (sfn)
                             {:role (if (:validator-node subnet-runtime) "validator" "relay")
                              :epoch cur-ep
                              :runtime "jvm"})
              payload (if (map? base-payload)
                        (if (or (contains? base-payload :storage_rpc_metering)
                                (contains? base-payload "storage_rpc_metering"))
                          base-payload
                          (assoc base-payload :storage_rpc_metering m-sum))
                        base-payload)]
          {:ok? true :data payload}))

      :blob-put
      (fn [p auth-ctx]
        (let [raw-bytes (or (:bytes p)
                            (when-let [hx (:bytes-hex p)] (basalt/hex->bytes hx)))
              verified-sender (:sender auth-ctx)]
          (cond
            (not raw-bytes)
            {:ok? false :error :missing-blob-bytes}

            (not subnet-runtime)
            {:ok? false :error :subnet-runtime-unavailable}

            (or (not (string? verified-sender)) (str/blank? verified-sender))
            {:ok? false :error :rpc-unverified-sender}

            :else
            (let [cid (basalt/bytes->hex (crypto/sha256 raw-bytes))
                  vchk (check-voucher :blob-put auth-ctx)
                  mev {:op :blob-put
                       :sender verified-sender
                       :cid cid
                       :bytes-count (alength ^bytes raw-bytes)
                       :subnet (or (:subnet p) (:subnet-id subnet-st))
                       :voucher-balance (:balance vchk)
                       :voucher-present? (:present? vchk)
                       :voucher-verified? (:ok? vchk)}
                  mres (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? false))]
              (if-not (:ok? mres)
                (cond-> {:ok? false :error (or (:error mres) :storage-voucher-insufficient)}
                  (:diagnose mres) (assoc :diagnose (:diagnose mres)))
                (let [r (infra/submit-event! subnet-runtime
                                             {:type :publish-blob
                                              :sender verified-sender
                                              :blob {:blob/cid cid
                                                     :blob/bytes raw-bytes
                                                     :blob/media-type (or (:media-type p) "application/octet-stream")}
                                              :now-ms (System/currentTimeMillis)})]
                  (if (:ok? r)
                    (let [cm (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? true))
                          cres (commit-voucher-charge! :blob-put auth-ctx cm)]
                      (if (and (map? cres) (false? (:ok? cres)))
                        (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                          (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                        {:ok? true :data {:cid cid :size_bytes (alength ^bytes raw-bytes)}}))
                    {:ok? false :error (or (:error r) :blob-put-failed)})))))))

      :blob-put-chunk
      (fn [p auth-ctx]
        (let [raw-bytes (:bytes p)
              cid (when (string? (:cid p)) (str/lower-case (:cid p)))
              verified-sender (:sender auth-ctx)]
          (cond
            (not (and raw-bytes cid))
            {:ok? false :error :invalid-chunk-bytes}

            (not subnet-runtime)
            {:ok? false :error :subnet-runtime-unavailable}

            (or (not (string? verified-sender)) (str/blank? verified-sender))
            {:ok? false :error :rpc-unverified-sender}

            :else
            (let [sz (alength ^bytes raw-bytes)
                  vchk (check-voucher :blob-put-chunk auth-ctx)
                  mev {:op :blob-put-chunk
                       :sender verified-sender
                       :cid cid
                       :bytes-count sz
                       :subnet (or (:subnet p) (:subnet-id subnet-st))
                       :voucher-balance (:balance vchk)
                       :voucher-present? (:present? vchk)
                       :voucher-verified? (:ok? vchk)}
                  mres (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? false))]
              (if-not (:ok? mres)
                (cond-> {:ok? false :error (or (:error mres) :storage-voucher-insufficient)}
                  (:diagnose mres) (assoc :diagnose (:diagnose mres)))
                (let [r (infra/submit-event! subnet-runtime
                                             {:type :publish-blob
                                              :sender verified-sender
                                              :blob {:blob/cid cid
                                                     :blob/bytes raw-bytes
                                                     :blob/media-type (or (:media-type p) "application/octet-stream")}
                                              :now-ms (System/currentTimeMillis)})]
                  (if (:ok? r)
                    (let [cm (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? true))
                          cres (commit-voucher-charge! :blob-put-chunk auth-ctx cm)]
                      (if (and (map? cres) (false? (:ok? cres)))
                        (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                          (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                        {:ok? true :data {:cid cid :stored? true :bytes_received sz}}))
                    {:ok? false :error (or (:error r) :blob-put-failed)})))))))

      :blob-get-chunk
      (fn [p auth-ctx]
        (let [cid (or (:cid p) (get p "cid"))
              offset (long (or (:offset p) 0))
              length (long (or (:length p) transport-rpc/max-blob-chunk-bytes))
              res (when (and subnet-runtime cid) (infra/resolve-cid-blob! subnet-runtime cid))
              blob (or (when (:ok? res) (:blob res))
                       (when (and subnet-st cid)
                         (or (get-in subnet-st [:data :blobs :entries cid])
                             (get-in subnet-st [:blobs cid]))))
              raw-bytes (or (:blob/bytes blob)
                            (when-let [^File f (and (:ok? res) (:disk-file res))]
                              (when (.exists f)
                                (java.nio.file.Files/readAllBytes (.toPath f)))))]
          (if-not raw-bytes
            {:ok? false :error :not-found}
            (let [total (alength ^bytes raw-bytes)
                  start (min total (max 0 offset))
                  end (min total (+ start (min length transport-rpc/max-blob-chunk-bytes)))
                  slice (java.util.Arrays/copyOfRange ^bytes raw-bytes (int start) (int end))
                  vchk (check-voucher :blob-get-chunk auth-ctx)
                  mres (apply-storage-rpc-metering!
                        meter-atom
                        {:op :blob-get-chunk
                         :sender (or (:sender auth-ctx) "anon")
                         :cid cid
                         :bytes-count (alength slice)
                         :subnet (or (:subnet p) (:subnet-id subnet-st))
                         :public-web-allowlisted? (contains? (or (effective-public-blob-cids subnet-runtime subnet-st config meter-policy) #{})
                                                             (str/lower-case (str cid)))
                         :voucher-balance (:balance vchk)
                         :voucher-present? (:present? vchk)
                         :voucher-verified? (:ok? vchk)}
                        meter-policy)]
              (if-not (:ok? mres)
                (cond-> {:ok? false :error (or (:error mres) :storage-voucher-insufficient)}
                  (:diagnose mres) (assoc :diagnose (:diagnose mres)))
                (let [cres (commit-voucher-charge! :blob-get-chunk auth-ctx mres)]
                  (if (and (map? cres) (false? (:ok? cres)))
                    (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                      (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                    (let [mt (transport-rpc/normalize-blob-media-type blob)]
                      {:ok? true
                       :data {:cid cid
                              :offset start
                              :length (alength slice)
                              :total_bytes total
                              :media_type mt
                              :media-type mt
                              :bytes slice}}))))))))

      :pointer-put
      (fn [p auth-ctx]
        (let [verified-sender (:sender auth-ctx)]
          (cond
            (not (map? (:pointer p)))
            {:ok? false :error :invalid-pointer}

            (not subnet-runtime)
            {:ok? false :error :subnet-runtime-unavailable}

            (or (not (string? verified-sender)) (str/blank? verified-sender))
            {:ok? false :error :rpc-unverified-sender}

            :else
            (let [ptr (core-infra/normalize-artifact-pointer (:pointer p))
                  signers-by-path (when (map? subnet-st)
                                    (subnet/resolve-circle-signers-map subnet-st))
                  quorum-signers (transport-rpc/extract-quorum-signers-for-pointer
                                  (:policy subnet-st) ptr {:signers-by-path signers-by-path})]
              (if-not (transport-rpc/pointer-sender-authorized? ptr verified-sender {:quorum-signers quorum-signers})
                {:ok? false :error :unauthorized-pointer-sender}
                (let [vchk (check-voucher :pointer-put auth-ctx)
                      mev {:op :pointer-put
                           :sender verified-sender
                           :cid (str (or (:pointer/subnet ptr) "") "/" (or (:pointer/path ptr) "") "@" (or (:pointer/seq ptr) 0))
                           :bytes-count 0
                           :subnet (:pointer/subnet ptr)
                           :voucher-balance (:balance vchk)
                           :voucher-present? (:present? vchk)
                           :voucher-verified? (:ok? vchk)}
                      mres (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? false))]
                  (if-not (:ok? mres)
                    (cond-> {:ok? false :error (or (:error mres) :storage-voucher-insufficient)}
                      (:diagnose mres) (assoc :diagnose (:diagnose mres)))
                    (let [now-ms (System/currentTimeMillis)
                          _ (when (core-infra/pointer-requires-target-blob-hydration? ptr)
                              (infra/resolve-cid-blob! subnet-runtime (:pointer/target ptr) now-ms)
                              (when (or (str/starts-with? (str (:pointer/path ptr)) "anchor/")
                                        (str/starts-with? (str (:pointer/path ptr)) "witness/"))
                                (let [inst (when (:subnet-atom subnet-runtime) @(:subnet-atom subnet-runtime))
                                      sid (or (:subnet-id inst) (:pointer/subnet ptr))
                                      prev-ptr (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                                                   (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]]))
                                      prev-target (:pointer/target prev-ptr)]
                                  (when (and (string? prev-target) (not= prev-target (:pointer/target ptr)))
                                    (infra/resolve-cid-blob! subnet-runtime prev-target now-ms)))))
                          r (infra/submit-event! subnet-runtime
                                                 {:type :publish-pointer
                                                  :pointer ptr
                                                  :sender verified-sender
                                                  :now-ms now-ms})]
                      (if (:ok? r)
                        (let [cm (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? true))
                              cres (commit-voucher-charge! :pointer-put auth-ctx cm)]
                          (if (and (map? cres) (false? (:ok? cres)))
                            (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                              (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                            {:ok? true :data {:pointer ptr}}))
                        {:ok? false :error (or (:error r) :pointer-put-failed)})))))))))

      :pointer-get
      (fn [p]
        (let [path (or (:path p) (get p "path"))
              sid (str (or (:subnet-id p) (:subnet_id p) (:subnet-id subnet-st) ""))
              ptr (when (and subnet-st path)
                    (or (get-in subnet-st [:data :pointers [sid path]])
                        (get-in subnet-st [:pointers [sid path]])
                        (get-in subnet-st [:pointers path])))]
          (if ptr
            {:ok? true :data {:pointer ptr}}
            {:ok? false :error :not-found})))

      :pointer-list
      (fn [p]
        (let [prefix (str (or (:prefix p) ""))
              req-sid (or (:subnet-id p) (:subnet_id p))
              ptrs (or (get-in subnet-st [:data :pointers])
                       (:pointers subnet-st)
                       {})
              matched (->> ptrs
                           (keep (fn [[k v]]
                                   (let [[ksid kpath] (if (vector? k)
                                                        [(str (first k)) (str (second k))]
                                                        [(str (or (:pointer/subnet v) (:subnet-id subnet-st) "")) (str k)])]
                                     (when (and (or (nil? req-sid) (= (str req-sid) ksid))
                                                (str/starts-with? kpath prefix))
                                       (assoc v :path kpath :subnet ksid)))))
                           vec)]
          {:ok? true :data {:pointers matched :count (count matched)}}))

      :directory-lookup
      (fn [p]
        (let [raw-name (or (:name p) (get p "name"))
              domain (or (:domain p)
                         (when (and (string? raw-name) (str/includes? raw-name "/"))
                           (first (str/split raw-name #"/" 2)))
                         "bitecho.org")
              nick (or (:nickname p)
                       (when (string? raw-name)
                         (if (str/includes? raw-name "/")
                           (second (str/split raw-name #"/" 2))
                           raw-name)))
              candidates (when (and (string? nick) (not (str/blank? nick)))
                           [(str "dir/" domain "/" nick)
                            (str "dir/" nick)
                            (str "directory/" nick ".json")])
              desc (when subnet-runtime
                     (some (fn [cand]
                             (let [r (infra/resolve-path-blob! subnet-runtime cand)]
                               (when-let [^bytes bs (and (:ok? r) (:blob/bytes (:blob r)))]
                                 (or (try
                                       (let [d (fressian/decode-wire bs)]
                                         (when (map? d) d))
                                       (catch Exception _ nil))
                                     (try
                                       (light-core/parse-directory-descriptor-text (String. bs StandardCharsets/UTF_8))
                                       (catch Exception _ nil))))))
                           candidates))]
          (if desc
            {:ok? true :data {:descriptor desc}}
            {:ok? false :error :not-found})))

      :directory-register
      (fn [_]
        {:ok? false :error :directory-register-not-configured})

      :datalog-query
      (fn [p auth-ctx]
        (let [raw-q (or (:datalog p) (:query p) (get p "datalog") (get p "query")
                        (when (or (:where p) (:subnet-id p)) p))
              parsed (cap-dl/parse-datalog-rpc-query raw-q)
              node-role (if (or (:validator-node subnet-runtime)
                                (= :validator (:role subnet-runtime))
                                (= :validator (:role config)))
                          :validator
                          :relay)
              def-atom (or (:defense-atom config) (:defense-atom subnet-runtime) relay-atom)
              dl-atom (or (:datalog-conn-atom config) relay-atom)
              now-ms (long (or (:now-ms auth-ctx) (System/currentTimeMillis)))
              gw-payment (let [pm (or (:payment p) (get p "payment") (:payment auth-ctx))]
                           (when (map? pm) pm))
              gw-atom (or (:service-gateway-atom config) (:service-gateway-atom subnet-runtime))
              gw-wal-fn (or (:service-gateway-wal-fn config) (:service-gateway-wal-fn subnet-runtime))
              cur-ep-gw (max (long (or cur-ep 0))
                             (long (or (:epoch subnet-st) (:finalized-epoch subnet-st) 0)))
              gw-adm (when (and gw-payment gw-atom)
                       (let [norm-pm (service-gw/normalize-wire-payment gw-payment)
                             ch-id (or (:dac-id norm-pm) (:channel-id auth-ctx))
                             svc-mode (get-in @gw-atom [:services service-gw/native-datalog-service-id :settlement-mode])
                             ch-meta (service-gw/resolve-local-channel-meta
                                      subnet-st ch-id cur-ep-gw
                                      {:sender (:sender auth-ctx)
                                       :settlement-mode svc-mode
                                       :require-explicit-holder? true})
                             prior-spent (long (or (get-in @gw-atom [:channel-hwm ch-id :spent]) 0))
                             rem-bal (max 0 (- (long (or (:channel-cap ch-meta) 0)) prior-spent))
                             res-cell (volatile! nil)]
                         (swap! gw-atom
                                (fn [g]
                                  (let [r (service-gw/admit-native-datalog-gateway-request
                                           g {:sender (:sender auth-ctx)
                                              :req-id (or (:req-id auth-ctx) (str "dl-" now-ms))
                                              :payload (dissoc p :payment "payment")
                                              :current-epoch cur-ep-gw
                                              :now-ms now-ms
                                              :channel-id ch-id
                                              :channel-cap (:channel-cap ch-meta)
                                              :channel-expiry-epoch (:channel-expiry-epoch ch-meta)
                                              :faucet-dac? (:faucet-dac? ch-meta)
                                              :payment norm-pm})]
                                    (vreset! res-cell (assoc r :channel-meta ch-meta :remaining-balance rem-bal))
                                    (:gateway r))))
                         (let [ar @res-cell]
                           (when (and (fn? gw-wal-fn) (seq (:effects ar)))
                             (gw-wal-fn (:effects ar)))
                           ar)))
              gw-paid? (boolean (and gw-adm (:ok? gw-adm) (not (:cached? gw-adm))))
              vchk (if gw-adm {:ok? gw-paid? :present? gw-paid? :balance (long (or (:remaining-balance gw-adm) 0))}
                       (check-voucher :datalog-query auth-ctx))
              paid? (boolean (and (:ok? vchk) (:present? vchk) (pos? (long (or (:balance vchk) 0)))))
              finish-gw! (fn [out-res]
                           (if-not (and gw-paid? (:lease-id gw-adm))
                             out-res
                             (let [comp-cell (volatile! nil)
                                   gw-sign-fn (or (:service-gateway-sign-fn config)
                                                  (:service-gateway-sign-fn subnet-runtime))
                                   comp-now-ms (long (or (:complete-now-ms auth-ctx) (:now-ms auth-ctx) (System/currentTimeMillis)))]
                               (swap! gw-atom
                                      (fn [g]
                                        (let [r (service-gw/complete-native-datalog-gateway-request
                                                 g (cond-> {:lease-id (:lease-id gw-adm)
                                                            :generation (:generation gw-adm)
                                                            :ok? (true? (:ok? out-res))
                                                            :result (:data out-res)
                                                            :error (:error out-res)
                                                            :fuel-used (long (or (get-in out-res [:data :fuel-used]) 0))
                                                            :now-ms comp-now-ms
                                                            :current-epoch cur-ep-gw
                                                            :claim-deadline-epoch (max cur-ep-gw (dec (long (or (get-in gw-adm [:channel-meta :channel-expiry-epoch]) (+ cur-ep-gw 100)))))}
                                                     (fn? gw-sign-fn) (assoc :provider-sign-fn gw-sign-fn)))]
                                          (vreset! comp-cell r)
                                          (:gateway r))))
                               (let [cr @comp-cell]
                                 (when (and (fn? gw-wal-fn) (seq (:effects cr)))
                                   (gw-wal-fn (:effects cr)))
                                 (if (:ok? out-res)
                                   (if (:ok? cr)
                                     (assoc out-res :settlement-receipt (:settlement-receipt cr))
                                     ;; Nexus M1 / Lumen H1: fail closed on settlement failure (NEVER return unbilled data)
                                     (cond-> {:ok? false :error (or (:error cr) :rpc-settlement-failed)}
                                       (:diagnose cr) (assoc :diagnose (:diagnose cr))))
                                   out-res)))))
              trusted-ip (or (:trusted-socket-addr auth-ctx) (:trusted-socket-addr config))
              hmac-salt (or (:hmac-salt config)
                            (:datalog-hmac-salt @relay-atom)
                            (let [fresh (basalt/bytes->hex (crypto/random-bytes 16))]
                              (swap! relay-atom update :datalog-hmac-salt #(or % fresh))
                              (:datalog-hmac-salt @relay-atom)))]
          (cond
            (and gw-adm (:cached? gw-adm))
            {:ok? true :data (:result gw-adm) :settlement-receipt (:settlement-receipt gw-adm)}

            (and gw-adm (not (:ok? gw-adm)))
            (cond-> {:ok? false :error (or (:error gw-adm) :rpc-payment-rejected)}
              (:diagnose gw-adm) (assoc :diagnose (:diagnose gw-adm)))

            (not (:ok? parsed))
            (finish-gw! {:ok? false :error (:error parsed)})

            :else
            (let [q (:q parsed)
                  map-q? (map? q)
                  ri-src (when-not map-q?
                           (let [base (or subnet-st {})]
                             (if (and (empty? (:pointers base))
                                      (map? (get-in base [:data :pointers])))
                               (assoc base :pointers (get-in base [:data :pointers]))
                               base)))
                  ri (when-not map-q? (read-index/ensure-read-index ri-src))
                  datoms (if map-q?
                           (vec (or (:mode-b-datoms config)
                                    (:mode-b-datoms subnet-st)
                                    (get-in subnet-st [:data :mode-b-datoms])
                                    []))
                           (read-index/db->mode-b-datoms (:db ri) (when-not paid? 512)))
                  scan-q (if map-q? q {:where []})
                  proofs-by-cid (or (:mode-b-proofs-by-cid config)
                                    (:mode-b-proofs-by-cid subnet-st)
                                    (get-in subnet-st [:data :mode-b-proofs-by-cid])
                                    {})
                  qc (or (:chain-state-qc config)
                         (:chain-state-qc subnet-st)
                         (get-in subnet-st [:data :chain-state-qc]))
                  srv-sub (or (:subnet-id config) (:subnet-id subnet-st) "global")
                  basis (assoc (or (:mode-b-basis config)
                                   (:mode-b-basis subnet-st)
                                   {:epoch cur-ep})
                               :subnet-id srv-sub)
                  run-res (locking dl-atom
                            (let [cur-conn (or (:datalog-conn @dl-atom) (cap-dl/init-datalog-conn))
                                  cur-def (or (:defense-state @def-atom) (defense/init-defense-state))
                                  res (cap-dl/run-mode-b-server-query
                                       cur-conn cur-def
                                       {:node-role node-role
                                        :verified-sender (:sender auth-ctx)
                                        :trusted-socket-addr trusted-ip
                                        :query scan-q
                                        :datoms datoms
                                        :proofs-by-cid proofs-by-cid
                                        :basis basis
                                        :chain-state-qc qc
                                        :paid? paid?
                                        :voucher-balance (when paid? (long (or (:balance vchk) 0)))
                                        :now-ms now-ms
                                        :hmac-salt hmac-salt
                                        :limits (:datalog-limits config)
                                        :ech-cost-opts (or (:datalog-ech-cost-opts config)
                                                           (:datalog-ech-cost-opts subnet-runtime))
                                        :require-paid? (boolean (or (:datalog-require-paid? config)
                                                                    (:datalog-require-paid? subnet-runtime)))})]
                              (swap! dl-atom assoc :datalog-conn (:conn-state res))
                              (swap! def-atom assoc :defense-state (:defense-state res))
                              res))]
              (if-not (:ok? run-res)
                (finish-gw! {:ok? false :error (or (:error run-res) :datalog-query-failed) :data (select-keys run-res [:fuel-used :scanned])})
                (let [cres (when (and paid? (not gw-paid?) (pos? (long (or (:charged-ech run-res) 0))))
                             (let [mev {:op :datalog-query
                                        :sender (or (:sender auth-ctx) "anon")
                                        :cid (str "datalog:" (or (:req-id auth-ctx) now-ms))
                                        :bytes-count (long (or (:fuel-used run-res) 0))
                                        :charge-ech (:charged-ech run-res)
                                        :subnet (:subnet-id basis)
                                        :voucher-balance (:balance vchk)
                                        :voucher-present? (:present? vchk)
                                        :voucher-verified? (:ok? vchk)}
                                   cm (apply-storage-rpc-metering! meter-atom mev (assoc meter-policy :commit? true))]
                               (commit-voucher-charge! :datalog-query auth-ctx (assoc cm :charged-ech (:charged-ech run-res)))))]
                  (if (and (map? cres) (false? (:ok? cres)))
                    (cond-> {:ok? false :error (or (:error cres) :voucher-commit-failed)}
                      (:diagnose cres) (assoc :diagnose (:diagnose cres)))
                    (let [max-res (long (max 1 (or (:max-datalog-results config) (if paid? 4096 256))))]
                      (if map-q?
                        (let [d0 (:data run-res)
                              rows (vec (or (:results d0) (:tuples d0) []))
                              trunc? (> (count rows) max-res)
                              capped (if trunc? (subvec rows 0 max-res) rows)
                              d1 (cond-> (-> d0
                                             (assoc-in [:basis :subnet-id] srv-sub)
                                             (assoc :count (count capped)
                                                    :total-count (count rows)
                                                    :truncated? trunc?))
                                   (contains? d0 :results) (assoc :results capped)
                                   (contains? d0 :tuples) (assoc :tuples capped))]
                          (finish-gw! {:ok? true :data d1}))
                        (let [qres (try
                                     (dq/q (:db ri) q {:allow-partial? true :allow-full-scan? paid?})
                                     (catch Exception _
                                       {:ok? false :error :invalid-datalog-query}))]
                          (if (:ok? qres)
                            (let [all-rows (vec (:results qres))
                                  trunc? (> (count all-rows) max-res)
                                  rows (if trunc? (subvec all-rows 0 max-res) all-rows)
                                  out-basis (assoc (or (:basis qres) {}) :subnet-id srv-sub)]
                              (finish-gw! {:ok? true :data {:results rows
                                                            :count (count rows)
                                                            :total-count (count all-rows)
                                                            :truncated? trunc?
                                                            :basis out-basis
                                                            :fuel-used (:fuel-used run-res)
                                                            :scanned (:scanned run-res)}}))
                            (finish-gw! {:ok? false :error (or (:error qres) :datalog-query-failed)}))))))))))))

      :capability-invoke
      (fn [_]
        {:ok? false :error :capability-invoke-not-configured})}}))

(defonce ^:private upstream-validator-http-client
  (delay
    (-> (java.net.http.HttpClient/newBuilder)
        (.connectTimeout (java.time.Duration/ofSeconds 5))
        (.build))))

(defn forward-upstream-validator-http!
  "BUG-OFFER-CONSENSUS-BURN (L1): Forwards signed `:wire-bytes` to each upstream
   validator `/relay/v1/send` URL using a shared `HttpClient`, incrementing
   `:peer-relay-validator-forward-failed` on transport errors or HTTP >= 400."
  [urls ^bytes wb relay-atom]
  (let [client @upstream-validator-http-client]
    (doseq [u urls]
      (try
        (let [hreq (-> (java.net.http.HttpRequest/newBuilder (java.net.URI/create u))
                       (.timeout (java.time.Duration/ofSeconds 10))
                       (.header "Content-Type" "application/octet-stream")
                       (.header "X-Bitecho-Relay-Upstream" "true")
                       (.POST (java.net.http.HttpRequest$BodyPublishers/ofByteArray wb))
                       (.build))
              resp (.send client hreq (java.net.http.HttpResponse$BodyHandlers/discarding))]
          (when (>= (.statusCode resp) 400)
            (when relay-atom
              (swap! relay-atom update-in [:diagnostics :peer-relay-validator-forward-failed] (fnil inc 0)))))
        (catch Exception _
          (when relay-atom
            (swap! relay-atom update-in [:diagnostics :peer-relay-validator-forward-failed] (fnil inc 0))))))))

(defn- handle-relay-send
  ([^HttpExchange exchange req relay-atom relay-waiters-atom config]
   (handle-relay-send exchange req relay-atom relay-waiters-atom config nil))
  ([^HttpExchange exchange req relay-atom relay-waiters-atom config subnet-runtime]
   (let [max-payload (long (or (get @relay-atom :max-payload-bytes) 262144))
         [body-bytes body-exceeded?] (with-open [is (.getRequestBody exchange)]
                                       (read-body-bounded is max-payload))]
     (if body-exceeded?
       (send-response exchange
                      {:response/status 413
                       :response/headers {"Content-Type" "application/json; charset=utf-8"}
                       :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
       (let [rep-auth (check-relay-replication-auth req config "/relay/v1/send" (or body-bytes (byte-array 0)))]
         (if-not (:ok? rep-auth)
           (do
             (swap! relay-atom update-in [:diagnostics :unauthorized-replication] (fnil inc 0))
             (send-response exchange
                            {:response/status 403
                             :response/headers {"Content-Type" "application/json; charset=utf-8"}
                             :response/body (json/write-str {"ok" false "error" "unauthorized-replication"})}))
           (let [replicated? (:replicated? rep-auth)
                 ct (first (get (:request/headers req) :header/content-type ""))
                 parsed-json (try
                               (when (or (and (string? ct) (str/includes? (str/lower-case ct) "application/json"))
                                         (and (pos? (alength ^bytes body-bytes)) (= 0x7B (aget ^bytes body-bytes 0))))
                                 (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8)))
                               (catch Exception _ nil))
                 env (if (map? parsed-json)
                       (or (get parsed-json "envelope_hex") (get parsed-json "envelope") parsed-json)
                       body-bytes)
                 async-rpc? (boolean (and (map? parsed-json) (get parsed-json "async")))
                 rpc-ctx (-> (or (:rpc-ctx config) (build-jvm-rpc-ctx relay-atom subnet-runtime config))
                             (assoc :trusted-socket-addr (or (:request/socket-remote-ip req)
                                                             (:request/remote-ip req)
                                                             "127.0.0.1")))
                 rpc-out (transport-rpc/try-dispatch-relay-rpc-envelope env rpc-ctx {:async? async-rpc?})]
             (if (:handled? rpc-out)
               (let [rpc-res (:rpc-res rpc-out)
                     now-ms (System/currentTimeMillis)]
                 (if (:enqueue-poll? rpc-out)
                   (let [norm-sender (relay/normalize-pubkey-hex (:sender rpc-out))]
                     (swap! relay-atom
                            (fn [st]
                              (:state (relay/enqueue-rpc-res-item
                                       st norm-sender (:rpc-res-bytes rpc-out) (:req-id rpc-res) now-ms))))
                     (when-let [waiters (get @relay-waiters-atom norm-sender)]
                       (doseq [p waiters] (deliver p true)))
                     (send-response exchange
                                    {:response/status 200
                                     :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                     :response/body (json/write-str {"ok" true "queued" true "async" true "req_id" (:req-id rpc-res)})}))
                   (send-response exchange
                                  {:response/status (int (:status rpc-out))
                                   :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                   :response/body (json/write-str
                                                   (cond-> {"ok" (boolean (:ok? rpc-res))
                                                            "req_id" (:req-id rpc-res)
                                                            "rpc_res_hex" (:rpc-res-hex rpc-out)}
                                                     (:error rpc-res) (assoc "error" (name (:error rpc-res)))))})))
               (let [now-ms (System/currentTimeMillis)
                     r (swap-state-result! relay-atom #(relay/reduce-relay % {:type :relay-submit :envelope env :now-ms now-ms}))]
                 (if (:ok? r)
                   (do
                     (maybe-ingest-artifact-envelope! subnet-runtime env now-ms)
                     (when-not replicated?
                       ;; BUG-OFFER-CONSENSUS-BURN (Axiom M1): Never trust unauthenticated
                       ;; X-Bitecho-Relay-Upstream headers to suppress validator forwarding;
                       ;; reduce-relay envelope-id deduplication already prevents loops.
                       (let [forwarder (:on-relay-forward config)]
                         (doseq [eff (:effects r)]
                           (when (= :forward-to-validators (:effect eff))
                             (if forwarder
                               (try (forwarder eff) (catch Exception _ nil))
                               (let [plan (relay/plan-upstream-validator-forwards
                                           config
                                           eff
                                           {:local-validator? false
                                            :upstream-forwarded? false})]
                                 (case (:mode plan)
                                   :upstream-http
                                   (when-let [^bytes wb (:wire-bytes plan)]
                                     (future
                                       (forward-upstream-validator-http! (:urls plan) wb relay-atom)))

                                   (when-let [diag (:diagnose plan)]
                                     (swap! relay-atom update-in [:diagnostics (:reason diag)] (fnil inc 0))))))))))
                     (when-let [agent-forwarder (:on-agent-forward config)]
                       (doseq [eff (:effects r)]
                         (when (= :forward-to-agents (:effect eff))
                           (try (agent-forwarder eff) (catch Exception _ nil)))))
                     (when (relay/should-replicate-to-peers? r {:replicated? replicated?})
                       (replicate-relay-request! config "/relay/v1/send" body-bytes))
                     (let [recip (or (get-in r [:response "recipient"])
                                     (when-let [eff (first (filter #(= :forward-to-validators (:effect %)) (:effects r)))]
                                       (:recipient eff)))
                           broadcast? (boolean (get-in r [:response "broadcast"]))]
                       (when (or recip broadcast?)
                         (let [to-wake (concat
                                        (when recip (get @relay-waiters-atom recip #{}))
                                        (get @relay-waiters-atom :broadcast #{}))]
                           (doseq [p to-wake]
                             (deliver p :notified)))))
                     (send-response exchange
                                    {:response/status 200
                                     :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                     :response/body (json/write-str (:response r))}))
                   (let [status (case (:error r)
                                  :payload-too-large 413
                                  (:invalid-signature
                                   :subnet-speak-denied
                                   :cleartext-rejected-on-encrypted-subnet
                                   :encrypted-broadcast-epoch-revoked) 403
                                  400)]
                     (send-response exchange
                                    {:response/status status
                                     :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                     :response/body (json/write-str (:response r))}))))))))))))

(defn- handle-relay-poll
  [^HttpExchange exchange req relay-atom relay-waiters-atom config]
  (let [method (:request/method req)
        [body-bytes body-exceeded?] (if (= method :POST)
                                      (with-open [is (.getRequestBody exchange)]
                                        (read-body-bounded is 65536))
                                      [nil false])]
    (if body-exceeded?
      (send-response exchange
                     {:response/status 413
                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                      :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
      (let [rep-auth (check-relay-replication-auth req config "/relay/v1/poll" (or body-bytes (byte-array 0)))]
        (if-not (:ok? rep-auth)
          (do
            (swap! relay-atom update-in [:diagnostics :unauthorized-replication] (fnil inc 0))
            (send-response exchange
                           {:response/status 403
                            :response/headers {"Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "unauthorized-replication"})}))
          (let [body-json (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                            (try (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8))
                                 (catch Exception _ nil)))
                query-params (parse-query-params (get-in req [:request/uri :query]))
                headers (:request/headers req)
                pubkey (or (get body-json "pubkey")
                           (get query-params "pubkey")
                           (first (get headers :header/x-bitecho-pubkey)))
                since-seq (try (Long/parseLong (str (or (get body-json "since_seq")
                                                        (get body-json "since-seq")
                                                        (get query-params "since_seq")
                                                        (get query-params "since-seq")
                                                        (first (get headers :header/x-bitecho-since-seq))
                                                        0)))
                               (catch Exception _ 0))
                since-bseq (try (Long/parseLong (str (or (get body-json "since_broadcast_seq")
                                                         (get body-json "since-broadcast-seq")
                                                         (get query-params "since_broadcast_seq")
                                                         (get query-params "since-broadcast-seq")
                                                         (first (get headers :header/x-bitecho-since-broadcast-seq))
                                                         0)))
                                (catch Exception _ 0))
                query-pop? (boolean (some #(contains? query-params %) ["signature" "sig" "nonce" "timestamp_ms" "timestamp-ms" "ts"]))
                ts-ms (try (Long/parseLong (str (or (get body-json "timestamp_ms")
                                                    (get body-json "timestamp-ms")
                                                    (get body-json "ts")
                                                    (first (get headers :header/x-bitecho-timestamp-ms))
                                                    0)))
                           (catch Exception _ 0))
                nonce (or (get body-json "nonce")
                          (first (get headers :header/x-bitecho-nonce)))
                signature (or (get body-json "signature")
                              (get body-json "sig")
                              (first (get headers :header/x-bitecho-signature)))
                raw-subs (or (get body-json "subnets")
                             (get query-params "subnets")
                             (first (get headers :header/x-bitecho-subnets)))
                subnets (cond
                          (coll? raw-subs) (mapv (comp str/trim str) raw-subs)
                          (string? raw-subs) (mapv str/trim (str/split raw-subs #","))
                          :else nil)
                raw-wait-val (or (get body-json "wait_ms")
                                 (get body-json "wait-ms")
                                 (get body-json "timeout_ms")
                                 (get body-json "timeout-ms")
                                 (get query-params "wait_ms")
                                 (get query-params "wait-ms")
                                 (get query-params "timeout_ms")
                                 (get query-params "timeout-ms")
                                 (first (get headers :header/x-bitecho-wait-ms)))
                parsed-wait (when (some? raw-wait-val)
                              (try (Long/parseLong (str/trim (str raw-wait-val)))
                                   (catch Exception _ :invalid)))
                invalid-wait? (or (= parsed-wait :invalid)
                                  (and (number? parsed-wait)
                                       (or (neg? parsed-wait) (> parsed-wait 25000))))]
            (cond
              (and query-pop? (or (str/blank? (str signature)) (str/blank? (str nonce)) (zero? ts-ms)))
              (send-response exchange
                             {:response/status 403
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (json/write-str {"ok" false "error" "missing-pop-headers" "status" "rejected"})})

              invalid-wait?
              (send-response exchange
                             {:response/status 400
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (json/write-str {"ok" false "error" "invalid-wait-ms"})})

              :else
              (let [wait-ms (long (or parsed-wait 0))
                    now-ms (System/currentTimeMillis)
                    poll-event (cond-> {:type :relay-poll
                                        :pubkey pubkey
                                        :since-seq since-seq
                                        :since-broadcast-seq since-bseq
                                        :timestamp-ms ts-ms
                                        :nonce nonce
                                        :signature signature
                                        :now-ms now-ms}
                                 subnets (assoc :subnets subnets))
                    r (swap-state-result! relay-atom #(relay/reduce-relay % poll-event))]
                (if-not (:ok? r)
                  (send-response exchange
                                 {:response/status 403
                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                  :response/body (json/write-str (:response r))})
                  (let [msgs (get-in r [:response "messages"] [])
                        bcasts (get-in r [:response "broadcasts"] [])
                        norm-pk (get-in r [:response "pubkey"] pubkey)]
                    (if (and (empty? msgs) (empty? bcasts) (pos? wait-ms))
                      (let [max-waiters (long (or (:max-relay-waiters config) 256))
                            max-client-waiters (long (or (:max-relay-waiters-per-pubkey config) 4))
                            p (promise)
                            waiter-id (System/identityHashCode p)
                            by-pk (reduce-kv (fn [acc k v]
                                               (if (= k :broadcast)
                                                 acc
                                                 (assoc acc k (into {} (map (fn [wp] [(System/identityHashCode wp) wp]) v)))))
                                             {}
                                             @relay-waiters-atom)
                            [_ admitted? effs] (state-root/admit-bounded-waiter
                                                by-pk norm-pk waiter-id p
                                                {:max-waiters max-waiters
                                                 :max-per-pubkey max-client-waiters})
                            reject-reason (:reason (first effs))]
                        (cond
                          (and (not admitted?) (= reject-reason :http-waiter-global-cap-exceeded))
                          (send-response exchange
                                         {:response/status 429
                                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                          :response/body (json/write-str {"ok" false "error" "too-many-waiters" "status" "rejected"})})

                          (not admitted?)
                          (send-response exchange
                                         {:response/status 429
                                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                          :response/body (json/write-str {"ok" false "error" "too-many-client-waiters" "status" "rejected" "reason" "too-many-client-waiters"})})

                          :else
                          (let [_ (swap! relay-waiters-atom (fn [m]
                                                              (-> m
                                                                  (update norm-pk (fnil conj #{}) p)
                                                                  (update :broadcast (fnil conj #{}) p))))
                                _ (deref p wait-ms :timeout)
                                _ (swap! relay-waiters-atom (fn [m]
                                                              (-> m
                                                                  (update norm-pk disj p)
                                                                  (update :broadcast disj p))))
                                st @relay-atom
                                ttl-ms (long (get st :ttl-ms 86400000))
                                cutoff-ms (- (System/currentTimeMillis) ttl-ms)
                                max-inbox-seq (long (get-in st [:inbox-seqs norm-pk] 0))
                                max-bcast-seq (long (get st :next-broadcast-seq 0))
                                eff-since-seq (if (> since-seq max-inbox-seq) 0 since-seq)
                                eff-since-bseq (if (> since-bseq max-bcast-seq) 0 since-bseq)
                                fresh-msgs (filterv (fn [e] (and (> (long (:relay-seq e)) eff-since-seq)
                                                                 (>= (long (:received-at e 0)) cutoff-ms)))
                                                    (get-in st [:inboxes norm-pk] []))
                                sub-filter-set (when (and subnets (seq (cond (coll? subnets) subnets
                                                                             (string? subnets) (str/split subnets #",")
                                                                             :else [])))
                                                 (set (map (comp str/trim str)
                                                           (if (coll? subnets) subnets (str/split subnets #",")))))
                                retained-bcasts (filterv (fn [e] (>= (long (:received-at e 0)) cutoff-ms))
                                                         (get st :broadcasts []))
                                min-avail-bseq (if (seq retained-bcasts)
                                                 (long (apply min (map :broadcast-seq retained-bcasts)))
                                                 (if (pos? max-bcast-seq) (inc max-bcast-seq) 0))
                                all-fresh-bcasts (filterv (fn [e] (> (long (:broadcast-seq e)) eff-since-bseq))
                                                          retained-bcasts)
                                last-bseq (if (seq all-fresh-bcasts)
                                            (apply max (map :broadcast-seq all-fresh-bcasts))
                                            eff-since-bseq)
                                fresh-bcasts (if sub-filter-set
                                               (filterv (fn [e]
                                                          (let [esub (str (or (:subnet-id e) (:subnet_id e) (get e "subnet_id") "global"))]
                                                            (or (contains? sub-filter-set esub)
                                                                (contains? sub-filter-set "*"))))
                                                        all-fresh-bcasts)
                                               all-fresh-bcasts)
                                resp {"ok" true
                                      "pubkey" norm-pk
                                      "relay_id" (str (or (:relay-id st) "relay-default"))
                                      "messages" fresh-msgs
                                      "broadcasts" fresh-bcasts
                                      "last_broadcast_seq" last-bseq
                                      "min_available_broadcast_seq" min-avail-bseq}]
                            (send-response exchange
                                           {:response/status 200
                                            :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                            :response/body (json/write-str resp)}))))
                      (send-response exchange
                                     {:response/status 200
                                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                      :response/body (json/write-str (:response r))}))))))))))))

(defn- handle-relay-ack
  [^HttpExchange exchange req relay-atom config]
  (let [[body-bytes body-exceeded?] (with-open [is (.getRequestBody exchange)]
                                      (read-body-bounded is 65536))]
    (if body-exceeded?
      (send-response exchange
                     {:response/status 413
                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                      :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
      (let [rep-auth (check-relay-replication-auth req config "/relay/v1/ack" (or body-bytes (byte-array 0)))]
        (if-not (:ok? rep-auth)
          (do
            (swap! relay-atom update-in [:diagnostics :unauthorized-replication] (fnil inc 0))
            (send-response exchange
                           {:response/status 403
                            :response/headers {"Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "unauthorized-replication"})}))
          (let [replicated? (:replicated? rep-auth)
                body-json (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                            (try (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8))
                                 (catch Exception _ nil)))
                query-params (parse-query-params (get-in req [:request/uri :query]))
                headers (:request/headers req)
                pubkey (or (get body-json "pubkey")
                           (get query-params "pubkey")
                           (first (get headers :header/x-bitecho-pubkey)))
                ack-seq (try (Long/parseLong (str (or (get body-json "ack_seq")
                                                      (get body-json "ack-seq")
                                                      (get body-json "up_to_seq")
                                                      (get body-json "up-to-seq")
                                                      (get query-params "ack_seq")
                                                      (get query-params "ack-seq")
                                                      (get query-params "up_to_seq")
                                                      (get query-params "up-to-seq")
                                                      (first (get headers :header/x-bitecho-ack-seq))
                                                      0)))
                             (catch Exception _ 0))
                ack-bseq (try (Long/parseLong (str (or (get body-json "ack_broadcast_seq")
                                                       (get body-json "ack-broadcast-seq")
                                                       (get query-params "ack_broadcast_seq")
                                                       (get query-params "ack-broadcast-seq")
                                                       (first (get headers :header/x-bitecho-ack-broadcast-seq))
                                                       0)))
                              (catch Exception _ 0))
                query-pop? (boolean (some #(contains? query-params %) ["signature" "sig" "nonce" "timestamp_ms" "timestamp-ms" "ts"]))
                ts-ms (try (Long/parseLong (str (or (get body-json "timestamp_ms")
                                                    (get body-json "timestamp-ms")
                                                    (get body-json "ts")
                                                    (first (get headers :header/x-bitecho-timestamp-ms))
                                                    0)))
                           (catch Exception _ 0))
                nonce (or (get body-json "nonce")
                          (first (get headers :header/x-bitecho-nonce)))
                signature (or (get body-json "signature")
                              (get body-json "sig")
                              (first (get headers :header/x-bitecho-signature)))]
            (if (and query-pop? (or (str/blank? (str signature)) (str/blank? (str nonce)) (zero? ts-ms)))
              (send-response exchange
                             {:response/status 403
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (json/write-str {"ok" false "error" "missing-pop-headers" "status" "rejected"})})
              (let [now-ms (System/currentTimeMillis)
                    ack-event (cond-> {:type :relay-ack
                                       :pubkey pubkey
                                       :ack-seq ack-seq
                                       :timestamp-ms ts-ms
                                       :nonce nonce
                                       :signature signature
                                       :now-ms now-ms}
                                (pos? ack-bseq) (assoc :ack-broadcast-seq ack-bseq))
                    r (swap-state-result! relay-atom #(relay/reduce-relay % ack-event))]
                (if-not (:ok? r)
                  (send-response exchange
                                 {:response/status 403
                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                  :response/body (json/write-str (:response r))})
                  (do
                    (when-not replicated?
                      (replicate-relay-request! config "/relay/v1/ack" body-bytes))
                    (send-response exchange
                                   {:response/status 200
                                    :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                    :response/body (json/write-str (:response r))})))))))))))

(defn valid-pubkey-or-principal?
  "Returns true iff `s` is a valid legacy v0 64/88-hex Ed25519 key OR a checksum-verified
   v1 `echp1...` Principal ID (case-insensitive input normalized to lowercase before Bech32m check)."
  [s]
  (boolean
   (and (string? s)
        (relay/valid-chain-state-pubkey? s))))

(defn- handle-relay-chain-state
  [^HttpExchange exchange req config subnet-runtime]
  (let [method (:request/method req)
        [body-bytes body-exceeded?] (if (= method :POST)
                                      (with-open [is (.getRequestBody exchange)]
                                        (read-body-bounded is 65536))
                                      [nil false])]
    (if body-exceeded?
      (send-response exchange
                     {:response/status 413
                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                      :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
      (let [body-json (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                        (try (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8))
                             (catch Exception _ nil)))
            query-params (parse-query-params (get-in req [:request/uri :query]))
            pubkey (or (get body-json "pubkey")
                       (get query-params "pubkey")
                       (first (get (:request/headers req) :header/x-bitecho-pubkey)))
            nonce (or (get body-json "nonce")
                      (get query-params "nonce"))
            op (or (get body-json "op")
                   (get query-params "op"))
            signer (or (get body-json "signer")
                       (get query-params "signer")
                       (first (get (:request/headers req) :header/x-bitecho-signer)))
            sig (or (get body-json "sig")
                    (get body-json "signature")
                    (get query-params "sig")
                    (first (get (:request/headers req) :header/x-bitecho-signature)))
            ep-raw (or (get body-json "epoch") (get query-params "epoch"))
            ep-num (when (some? ep-raw)
                     (try (Long/parseLong (str/trim (str ep-raw))) (catch Exception _ 0)))
            local-only? (contains? #{"true" "1"}
                                   (str/lower-case (str (or (get body-json "local_only")
                                                            (get body-json "local-only")
                                                            (get query-params "local_only")
                                                            (get query-params "local-only")
                                                            ""))))
            socket-ip (:request/socket-remote-ip req)
            def-atom (or (:defense-atom config) (:defense-atom subnet-runtime))
            cur-def (or (when def-atom (:defense-state @def-atom)) (defense/init-defense-state))
            inst (when (:subnet-atom subnet-runtime) @(:subnet-atom subnet-runtime))
            auth-ev (relay/evaluate-chain-state-request
                     {:op op :signer signer :sig sig :pubkey pubkey :nonce nonce :epoch ep-num}
                     cur-def
                     {:trusted-socket-addr socket-ip
                      :trusted-cosign-pubkeys (:trusted-cosign-pubkeys config)
                      :validator-committee (or (:validator-committee config)
                                               (get-in inst [:streamlet :validators]))
                      :allowed-peer-pubkeys (:allowed-peer-pubkeys config)
                      :require-chain-state-auth? (:require-chain-state-auth? config)
                      :now-ms (System/currentTimeMillis)})
            _ (when (and def-atom (:defense-state auth-ev))
                (swap! def-atom assoc :defense-state (:defense-state auth-ev)))]
        (if-not (:ok? auth-ev)
          (send-response exchange
                         {:response/status (int (or (:status auth-ev) 403))
                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                          :response/body (json/write-str {"ok" false
                                                          "error" (name (or (:error auth-ev) :unauthorized-chain-state-cosign))})})
          (let [valid-pk? (or (nil? pubkey)
                              (valid-pubkey-or-principal? pubkey))]
            (if-not valid-pk?
              (send-response exchange
                             {:response/status 400
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (json/write-str {"ok" false "error" "invalid-pubkey"})})
              (let [chain-cache (or (:relay-chain-state-cache config)
                                    (when subnet-runtime (:chain-state-cache @(:subnet-atom subnet-runtime))))
                    now-ms (System/currentTimeMillis)
                    cached (when (and chain-cache pubkey)
                             (get @chain-cache pubkey))
                    snapshots (cond
                                (and local-only? (:validator-state-fn config))
                                (try
                                  (let [r ((:validator-state-fn config) pubkey nonce)]
                                    (if (sequential? r) (vec r) (if (map? r) [r] [])))
                                  (catch Exception _ []))

                                (and local-only? subnet-runtime (:validator-node subnet-runtime))
                                (let [effective-pk (or (relay/normalize-chain-state-pubkey pubkey) (:default-sender subnet-runtime) (get-in subnet-runtime [:peer-identity :pubkey-hex]))]
                                  (if (and effective-pk (valid-pubkey-or-principal? (str effective-pk)))
                                    (infra/fetch-validator-chain-state-snapshots!
                                     subnet-runtime
                                     nil
                                     effective-pk
                                     (or nonce (str now-ms))
                                     {:local-only? true})
                                    []))

                                (:chain-state-fetcher config)
                                (try ((:chain-state-fetcher config) pubkey nonce) (catch Exception _ []))

                                (and (nil? nonce) cached (< (- now-ms (long (or (:cached-at-ms cached) 0))) 25000))
                                (:snapshots cached)

                                (and subnet-runtime (or (:validator-node subnet-runtime)
                                                        (:validator-bootstrap config)
                                                        (:validator-bootstrap subnet-runtime)))
                                (let [effective-pk (or (relay/normalize-chain-state-pubkey pubkey) (:default-sender subnet-runtime) (get-in subnet-runtime [:peer-identity :pubkey-hex]))]
                                  (if (and effective-pk (valid-pubkey-or-principal? (str effective-pk)))
                                    (let [v-snaps (try
                                                    (infra/fetch-validator-chain-state-snapshots!
                                                     subnet-runtime
                                                     (or (:validator-bootstrap config) (:validator-bootstrap subnet-runtime))
                                                     effective-pk
                                                     (or nonce (str (System/currentTimeMillis))))
                                                    (catch Exception _ []))
                                          merged-snaps (if (and (< (count v-snaps) 4)
                                                                cached
                                                                (< (- now-ms (long (or (:cached-at-ms cached) 0))) 60000))
                                                         (let [fresh-by-val (into {} (map (fn [s] [(:validator-pubkey s) s]) v-snaps))
                                                               cached-by-val (into {} (map (fn [s] [(:validator-pubkey s) s]) (:snapshots cached)))]
                                                           (vec (vals (merge cached-by-val fresh-by-val))))
                                                         v-snaps)]
                                      (when (and chain-cache (seq v-snaps))
                                        (swap! chain-cache (fn [c]
                                                             (let [trimmed (if (>= (count c) 1024) (into {} (take-last 512 c)) c)]
                                                               (assoc trimmed effective-pk {:snapshots merged-snaps :cached-at-ms now-ms})))))
                                      (or (not-empty merged-snaps) []))
                                    []))

                                (and subnet-runtime (seq (:chain-state-snapshots @(:subnet-atom subnet-runtime))))
                                (vec (:chain-state-snapshots @(:subnet-atom subnet-runtime)))

                                :else [])
                    burn-fl (long (or (get-in config [:burn-floor]) (get-in config [:min-signaling-burn]) 100))
                    st (when subnet-runtime (try (infra/runtime-status subnet-runtime) (catch Exception _ nil)))
                    resp (cond-> {"ok" true
                                  "pubkey" (or pubkey (:default-sender subnet-runtime) (get-in subnet-runtime [:peer-identity :pubkey-hex]))
                                  "snapshots" snapshots
                                  "min_signaling_burn" burn-fl
                                  "bootstrap" (or (:bootstrap config) (:domain config) "bitecho.org")}
                           subnet-runtime (assoc "epoch" (or (infra/current-runtime-epoch subnet-runtime) 1)
                                                 "tip_seq" (or (:last-applied-seq st) 0)
                                                 "root" (or (:state-root st) "")))]
                (send-response exchange
                               {:response/status 200
                                :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                :response/body (json/write-str resp)})))))))))

(defn handle-relay-endpoint
  "Dispatches HTTP /relay/v1/* endpoints:
   - POST /relay/v1/send
   - GET/POST /relay/v1/poll (with virtual thread parking)
   - POST /relay/v1/ack
   - GET/POST /relay/v1/chain-state"
  ([^HttpExchange exchange req relay-atom relay-waiters-atom config subnet-runtime]
   (handle-relay-endpoint exchange req relay-atom relay-waiters-atom config subnet-runtime nil))
  ([^HttpExchange exchange req relay-atom relay-waiters-atom config subnet-runtime limiter-atom]
   (let [path (get-in req [:request/uri :path])
         method (:request/method req)
         clean-path (str/replace path #"/+$" "")
         remote-ip (:request/remote-ip req "127.0.0.1")
         subnet-key (dns-proto/ip->subnet-key remote-ip)
         now-ms (System/currentTimeMillis)]
     (if (and limiter-atom
              (let [rl-res (swap-state-result! limiter-atom #(dns-proto/check-and-consume % subnet-key 1.0 now-ms))]
                (and rl-res (not (:allowed? rl-res)))))
       (send-response exchange
                      {:response/status 429
                       :response/headers {"Content-Type" "application/json; charset=utf-8"}
                       :response/body (json/write-str {"ok" false "error" "rate-limited"})})
       (cond
         (and (= method :POST) (= clean-path "/relay/v1/send"))
         (handle-relay-send exchange req relay-atom relay-waiters-atom config subnet-runtime)

         (and (or (= method :GET) (= method :POST)) (= clean-path "/relay/v1/poll"))
         (handle-relay-poll exchange req relay-atom relay-waiters-atom config)

         (and (= method :POST) (= clean-path "/relay/v1/ack"))
         (handle-relay-ack exchange req relay-atom config)

         (and (or (= method :GET) (= method :POST)) (= clean-path "/relay/v1/chain-state"))
         (handle-relay-chain-state
          exchange req
          (cond-> (or config {})
            (nil? (:defense-atom config)) (assoc :defense-atom (or (:defense-atom subnet-runtime) relay-atom)))
          subnet-runtime)

         :else
         (send-response exchange
                        {:response/status 404
                         :response/headers {"Content-Type" "application/json; charset=utf-8"}
                         :response/body (json/write-str {"ok" false "error" "not-found" "path" path})}))))))

(defn handle-faucet-endpoint
  "Dispatches HTTP /faucet/v1/* endpoints:
   - POST/GET /faucet/v1/challenge
   - POST /faucet/v1/claim
   - POST /faucet/v1/spend-dac (disabled by default, BIP-038 §3.5)"
  [^HttpExchange exchange req faucet-atom config target-rt limiter-atom]
  (let [path (get-in req [:request/uri :path])
        method (:request/method req)
        clean-path (str/replace path #"/+$" "")
        remote-ip (:request/remote-ip req "127.0.0.1")
        subnet-key (dns-proto/ip->subnet-key remote-ip)
        now-ms (System/currentTimeMillis)]
    (if (and limiter-atom
             (let [rl-res (swap-state-result! limiter-atom #(dns-proto/check-and-consume % subnet-key 1.0 now-ms))]
               (and rl-res (not (:allowed? rl-res)))))
      (send-response exchange
                     {:response/status 429
                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                      :response/body (json/write-str {"ok" false "error" "rate-limited"})})
      (cond
        (= clean-path "/faucet/v1/challenge")
        (let [query-params (parse-query-params (get-in req [:request/uri :query]))
              body-json (when (= method :POST)
                          (with-open [is (.getRequestBody exchange)]
                            (let [[body-bytes _] (read-body-bounded is 16384)]
                              (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                                (try (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8))
                                     (catch Exception _ nil))))))
              net-uri (or (get body-json "network_uri")
                          (get query-params "network_uri")
                          (:network-uri config)
                          "devnet.bitecho.org")
              ch (:challenge (swap-state-result! faucet-atom #(faucet/issue-faucet-challenge % {:network-uri net-uri} now-ms)))]
          (send-response exchange
                         {:response/status 200
                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                          :response/body (json/write-str {"ok" true "challenge" ch})}))

        (= clean-path "/faucet/v1/claim")
        (if-not (= method :POST)
          (send-response exchange
                         {:response/status 405
                          :response/headers {"Allow" "POST" "Content-Type" "application/json; charset=utf-8"}
                          :response/body (json/write-str {"ok" false "error" "method-not-allowed"})})
          (let [[body-bytes body-exceeded?] (with-open [is (.getRequestBody exchange)]
                                              (read-body-bounded is 65536))]
            (if body-exceeded?
              (send-response exchange
                             {:response/status 413
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
              (let [body-json (try
                                (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                                  (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8)))
                                (catch Exception _ nil))
                    nonce (get body-json "nonce")
                    cred-hash (or (get body-json "credential_id_hash") (get body-json "credential_hash"))
                    claimant-pk (or (get body-json "claimant_pubkey") (get body-json "pubkey"))
                    voucher-comm (or (get body-json "voucher_commitment") (get body-json "voucher-commitment"))
                    claim-net (or (get body-json "network_uri") (:network-uri config) "devnet.bitecho.org")
                    raw-att (get body-json "attestation")
                    attestation (when (map? raw-att)
                                  {:attestation-object-hex (or (get raw-att "attestation_object_hex")
                                                               (get raw-att "attestation-object-hex")
                                                               (get raw-att "attestationObject"))
                                   :client-data-hash-hex (or (get raw-att "client_data_hash_hex")
                                                             (get raw-att "client-data-hash-hex")
                                                             (get raw-att "clientDataHash"))
                                   :hw-pubkey (or (get raw-att "hw_pubkey") (get raw-att "hw-pubkey"))
                                   :assertion-sig (or (get raw-att "assertion_sig") (get raw-att "assertion-sig"))
                                   :claimant-pop-sig (or (get raw-att "claimant_pop_sig") (get raw-att "claimant-pop-sig"))
                                   :cred-hash-bound? (boolean (or (get raw-att "cred_hash_bound?") (get raw-att "cred-hash-bound?")))})
                    ;; BIP-024 §2.9 (Blocker 5 / MUT-11 / F10): Fail closed; NEVER trust client-supplied authenticator_verified
                    claim-req (cond-> {:nonce nonce
                                       :credential-id-hash cred-hash
                                       :claimant-pubkey claimant-pk
                                       :network-uri claim-net
                                       :authenticator-verified? false}
                                voucher-comm (assoc :voucher-commitment voucher-comm)
                                attestation (assoc :attestation attestation))
                    claim-res (swap-state-result! faucet-atom #(faucet/reduce-faucet-claim % claim-req now-ms))]
                (if-not (:ok? claim-res)
                  (send-response exchange
                                 {:response/status 400
                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                  :response/body (json/write-str {"ok" false
                                                                  "error" (name (or (:error claim-res) :faucet-claim-rejected))
                                                                  "reason" (:reason claim-res)})})
                  (do
                    ;; BIP-024 §2.9 item 4 (F10): publish ONLY the unlinkable hardware-nullifier blob & pointer
                    (when (and target-rt (:subnet-atom target-rt) (:nullifier-blob claim-res))
                      (try
                        (swap! (:subnet-atom target-rt)
                               (fn [inst]
                                 (let [nb (:nullifier-blob claim-res)
                                       nptr (:nullifier-pointer claim-res)
                                       bs (or (get-in inst [:data :blobs])
                                              (:blob-store inst)
                                              (data/init-blob-store))
                                       bs' (-> (:store (data/put-blob bs nb now-ms))
                                               (data/pin-blob (:blob/cid nb)))]
                                   (cond-> (-> inst
                                               (assoc-in [:data :blobs] bs')
                                               (assoc :blob-store bs'))
                                     nptr (-> (assoc-in [:data :pointers [(:pointer/subnet nptr) (:pointer/path nptr)]] nptr)
                                              (assoc-in [:pointers [(:pointer/path nptr)]] nptr))))))
                        (catch Exception _ nil)))
                    (send-response exchange
                                   {:response/status 200
                                    :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                    :response/body (json/write-str
                                                    (cond-> {"ok" true
                                                             "mode" (name (or (:mode claim-res) :direct))
                                                             "nullifier_path" (:nullifier-path claim-res)
                                                             "nullifier_cid" (:nullifier-cid claim-res)
                                                             "hardware_nullifier" (:hardware-nullifier claim-res)}
                                                      (:blinded-voucher claim-res)
                                                      (assoc "blinded_voucher" (:blinded-voucher claim-res))
                                                      (:transfer-intent claim-res)
                                                      (assoc "transfer_intent" (:transfer-intent claim-res))
                                                      (:receipt-path claim-res)
                                                      (assoc "receipt_path" (:receipt-path claim-res))
                                                      (:receipt-cid claim-res)
                                                      (assoc "receipt_cid" (:receipt-cid claim-res))
                                                      (:signed-transfer claim-res)
                                                      (assoc "signed_transfer" (:signed-transfer claim-res))))})))))))

        (= clean-path "/faucet/v1/spend-dac")
        (if-not (= method :POST)
          (send-response exchange
                         {:response/status 405
                          :response/headers {"Allow" "POST" "Content-Type" "application/json; charset=utf-8"}
                          :response/body (json/write-str {"ok" false "error" "method-not-allowed"})})
          (let [[body-bytes body-exceeded?] (with-open [is (.getRequestBody exchange)]
                                              (read-body-bounded is 65536))]
            (if body-exceeded?
              (send-response exchange
                             {:response/status 413
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
              (let [body-json (try
                                (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                                  (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8)))
                                (catch Exception _ nil))
                    raw-att (get body-json "attestation")
                    attestation (when (map? raw-att)
                                  {:attestation-object-hex (or (get raw-att "attestation_object_hex")
                                                               (get raw-att "attestation-object-hex")
                                                               (get raw-att "attestationObject"))
                                   :client-data-hash-hex (or (get raw-att "client_data_hash_hex")
                                                             (get raw-att "client-data-hash-hex")
                                                             (get raw-att "clientDataHash"))
                                   :hw-pubkey (or (get raw-att "hw_pubkey") (get raw-att "hw-pubkey"))
                                   :assertion-sig (or (get raw-att "assertion_sig") (get raw-att "assertion-sig"))
                                   :claimant-pop-sig (or (get raw-att "claimant_pop_sig") (get raw-att "claimant-pop-sig"))
                                   :cred-hash-bound? (boolean (or (get raw-att "cred_hash_bound?") (get raw-att "cred-hash-bound?")))})
                    cur-epoch (long (or (when (and target-rt (:subnet-atom target-rt))
                                          (get-in @(:subnet-atom target-rt) [:chain :finalized-epoch]))
                                        (get body-json "epoch")
                                        0))
                    sd-req (cond-> {:nonce (get body-json "nonce")
                                    :network-uri (or (get body-json "network_uri") (:network-uri config) "devnet.bitecho.org")
                                    :holder-pubkey (or (get body-json "holder_pubkey") (get body-json "holder"))
                                    :holder-pop-sig (or (get body-json "holder_pop_sig") (get body-json "pop_sig"))
                                    :epoch cur-epoch}
                             (get body-json "invite_code") (assoc :invite-code (get body-json "invite_code"))
                             (get body-json "credential_id_hash") (assoc :credential-id-hash (get body-json "credential_id_hash"))
                             (some? (get body-json "cap")) (assoc :cap (get body-json "cap"))
                             (some? (get body-json "max_per_epoch_bps")) (assoc :max-per-epoch-bps (get body-json "max_per_epoch_bps"))
                             (some? (get body-json "ttl_epochs")) (assoc :ttl-epochs (get body-json "ttl_epochs"))
                             attestation (assoc :attestation attestation))
                    sd-res (swap-state-result! faucet-atom #(faucet/reduce-faucet-spend-dac-issue % sd-req now-ms))]
                (if-not (:ok? sd-res)
                  (send-response exchange
                                 {:response/status (if (= :faucet-spend-dac-disabled (:error sd-res)) 403 400)
                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                  :response/body (json/write-str {"ok" false
                                                                  "error" (name (or (:error sd-res) :faucet-spend-dac-rejected))
                                                                  "reason" (:reason sd-res)})})
                  (do
                    (when (and target-rt (:subnet-atom target-rt) (:nullifier-blob sd-res))
                      (try
                        (swap! (:subnet-atom target-rt)
                               (fn [inst]
                                 (let [nb (:nullifier-blob sd-res)
                                       nptr (:nullifier-pointer sd-res)
                                       bs (or (get-in inst [:data :blobs])
                                              (:blob-store inst)
                                              (data/init-blob-store))
                                       bs' (-> (:store (data/put-blob bs nb now-ms))
                                               (data/pin-blob (:blob/cid nb)))]
                                   (cond-> (-> inst
                                               (assoc-in [:data :blobs] bs')
                                               (assoc :blob-store bs'))
                                     nptr (-> (assoc-in [:data :pointers [(:pointer/subnet nptr) (:pointer/path nptr)]] nptr)
                                              (assoc-in [:pointers [(:pointer/path nptr)]] nptr))))))
                        (catch Exception _ nil)))
                    (send-response exchange
                                   {:response/status 200
                                    :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                    :response/body (json/write-str
                                                    (cond-> {"ok" true
                                                             "dac_id" (:dac-id sd-res)
                                                             "vault_id" (:vault-id sd-res)
                                                             "issuer" (:issuer sd-res)
                                                             "holder" (:holder sd-res)
                                                             "cap" (:cap sd-res)
                                                             "max_per_epoch_bps" (:max-per-epoch-bps sd-res)
                                                             "issued_epoch" (:issued-epoch sd-res)
                                                             "expires_epoch" (:expires-epoch sd-res)
                                                             "auth_mode" (name (or (:auth-mode sd-res) :invite))
                                                             "vault_spend_dac_issue_payload" (:vault-spend-dac-issue-payload sd-res)
                                                             "signed_spend_dac" (:signed-spend-dac sd-res)}
                                                      (:nullifier-path sd-res)
                                                      (assoc "nullifier_path" (:nullifier-path sd-res)
                                                             "nullifier_cid" (:nullifier-cid sd-res)
                                                             "hardware_nullifier" (:hardware-nullifier sd-res))))})))))))

        :else
        (send-response exchange
                       {:response/status 404
                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                        :response/body (json/write-str {"ok" false "error" "not-found" "path" path})})))))

(defn handle-directory-endpoint
  "Dispatches HTTP /directory/v1/* endpoints:
   - GET/HEAD /directory/v1/<network-uri>/<path...>
   - GET/HEAD /directory/v1/<nickname>
   - POST /directory/v1/<network-uri>/<path...> (BIP-026 S5.1 / B9)"
  [^HttpExchange exchange req config target-rt]
  (let [path (get-in req [:request/uri :path])
        method (:request/method req)
        clean-path (str/replace path #"/+$" "")
        now-ms (System/currentTimeMillis)
        subpath (subs clean-path (count "/directory/v1/"))
        segs (remove str/blank? (str/split subpath #"/"))
        ;; BIP-024 §2.2 (Blocker 2): Multi-segment /directory/v1/<network-uri>/<path...> routing
        [net-uri dir-path] (if (>= (count segs) 2)
                             [(first segs) (str/join "/" (rest segs))]
                             [(or (:network-uri config) "bitecho.org") (first segs)])]
    (cond
      (= method :POST)
      (if-not (and target-rt dir-path (light-core/valid-directory-path? dir-path))
        (send-response exchange
                       {:response/status 400
                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                        :response/body (json/write-str {"ok" false "error" "invalid-directory-path" "path" dir-path})})
        (let [[body-bytes exceeded?] (with-open [is (.getRequestBody exchange)]
                                       (read-body-bounded is 65536))]
          (if exceeded?
            (send-response exchange
                           {:response/status 413
                            :response/headers {"Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
            (let [ct (str/lower-case (str (first (get (:request/headers req) :header/content-type ""))))
                  parsed (try
                           (if (str/includes? ct "fressian")
                             (fressian/decode-wire body-bytes)
                             (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8)))
                           (catch Exception _ nil))
                  pop-map (if (and (map? parsed) (map? (or (get parsed "pop") (:pop parsed))))
                            (or (get parsed "pop") (:pop parsed))
                            parsed)]
              (if-not (and (map? pop-map) (light-core/verify-directory-pop pop-map))
                (send-response exchange
                               {:response/status 400
                                :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                :response/body (json/write-str {"ok" false "error" "invalid-directory-pop"})})
                (let [ptr-path (str "dir/" net-uri "/" dir-path)
                      inst @(:subnet-atom target-rt)
                      sid (or (get-in inst [:policy :subnet/id]) net-uri)
                      prev-seq (long (or (get-in inst [:data :pointers [sid ptr-path] :pointer/seq]) 0))
                      resolved-auth (core-infra/resolve-directory-authority target-rt)
                      kp (when-not resolved-auth
                           (crypto/generate-keypair (str "dir-authority-" sid)))
                      auth-priv (or (:auth-priv resolved-auth) (:private kp))
                      auth-pub (or (:auth-pub resolved-auth) (basalt/bytes->hex (:public kp)))
                      node-ep (long (or (when-let [ea (:epoch-atom target-rt)] @ea) 0))
                      cs (light-core/countersign-directory-pop auth-priv auth-pub pop-map node-ep)]
                  (if-not (:ok? cs)
                    (send-response exchange
                                   {:response/status 400
                                    :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                    :response/body (json/write-str {"ok" false "error" "invalid-directory-pop"})})
                    (let [desc-wire (:wire-map cs)
                          out-bytes (if (str/includes? ct "fressian")
                                      (fressian/encode-wire (:descriptor cs))
                                      (.getBytes ^String (json/write-str desc-wire) StandardCharsets/UTF_8))
                          media-type (if (str/includes? ct "fressian")
                                       "application/fressian"
                                       "application/json")
                          blob (data/make-blob out-bytes media-type)
                          pop-tuple ["bitecho-pointer-pop-v1"
                                     (str/lower-case auth-pub)
                                     (str sid)
                                     ptr-path
                                     (:blob/cid blob)
                                     (str/lower-case auth-pub)
                                     ""]
                          pop-sig-raw (crypto/sign-canonical auth-priv pop-tuple)
                          pop-sig (if (string? pop-sig-raw) pop-sig-raw (basalt/bytes->hex pop-sig-raw))
                          ptr (data/sign-pointer auth-priv
                                                 {:pointer/subnet sid
                                                  :pointer/path ptr-path
                                                  :pointer/authority auth-pub
                                                  :pointer/seq (inc prev-seq)
                                                  :pointer/leader-term 1
                                                  :pointer/target (:blob/cid blob)
                                                  :pointer/proof {:proof/type :pop
                                                                  :agent-pubkey auth-pub
                                                                  :pop-sig pop-sig}
                                                  :pointer/timestamp now-ms})
                          blob-res (infra/submit-event! target-rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms})
                          ptr-res (when (:applied? blob-res)
                                    (infra/submit-event! target-rt {:type :publish-pointer :pointer ptr :sender auth-pub :now-ms now-ms}))
                          pk (or (get pop-map "pubkey") (:pubkey pop-map))]
                      (if (and (:applied? blob-res) (:applied? ptr-res))
                        (send-response exchange
                                       {:response/status 200
                                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                        :response/body (json/write-str {"ok" true
                                                                        "network_uri" net-uri
                                                                        "path" dir-path
                                                                        "uri" (str net-uri "/" dir-path)
                                                                        "pubkey" pk
                                                                        "cid" (:blob/cid blob)
                                                                        "descriptor" desc-wire})})
                        (let [err-kw (or (:error ptr-res) (:error blob-res) :directory-publish-rejected)]
                          (when-let [da (:diagnostics-atom target-rt)]
                            (swap! da update :http-directory-rejected (fnil inc 0)))
                          (send-response exchange
                                         {:response/status 403
                                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                          :response/body (json/write-str {"ok" false
                                                                          "error" (name err-kw)
                                                                          "path" dir-path})})))))))))))

      (or (= method :GET) (= method :HEAD))
      (let [resolved (when (and target-rt dir-path)
                       (let [r1 (infra/resolve-path-blob! target-rt (str "dir/" net-uri "/" dir-path) now-ms)]
                         (if (:ok? r1)
                           r1
                           (infra/resolve-path-blob! target-rt (str "dir/" dir-path) now-ms))))]
        (if (and resolved (:ok? resolved))
          (let [blob (:blob resolved)
                bs (or (:blob/bytes blob)
                       (when-let [^File f (:file resolved)]
                         (when (.exists f) (Files/readAllBytes (.toPath f))))
                       (byte-array 0))
                ct (if (= "application/fressian" (:blob/media-type blob))
                     "application/fressian"
                     "application/json; charset=utf-8")]
            (send-response exchange
                           {:response/status 200
                            :response/headers {"Content-Type" ct
                                               "Cache-Control" "public, max-age=60"}
                            :response/body (if (= method :HEAD) nil bs)}))
          (send-response exchange
                         {:response/status 404
                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                          :response/body (json/write-str {"ok" false "error" "nickname-not-found" "nickname" dir-path "path" dir-path "network_uri" net-uri})})))

      :else
      (send-response exchange
                     {:response/status 405
                      :response/headers {"Allow" "GET, HEAD, POST" "Content-Type" "application/json; charset=utf-8"}
                      :response/body (json/write-str {"ok" false "error" "method-not-allowed"})}))))

(defn handle-artifact-endpoint
  "Dispatches HTTP /artifact/v1/* endpoints (BIP-004 D30):
   - POST /artifact/v1/blob
   - POST /artifact/v1/pointer
   - GET  /artifact/v1/list"
  [^HttpExchange exchange req config target-rt]
  (let [path (get-in req [:request/uri :path])
        method (:request/method req)
        clean-path (str/replace path #"/+$" "")
        now-ms (System/currentTimeMillis)]
    (if-not target-rt
      (send-response exchange
                     {:response/status 503
                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                      :response/body (json/write-str {"ok" false "error" "subnet-runtime-unavailable"})})
      (let [def-st (when-let [da (:defense-atom target-rt)] @da)
            meter-policy (transport-rpc/resolve-storage-metering-policy config)
            replicated? (= "true" (str/lower-case (str (or (first (get (:request/headers req) :header/x-bitecho-artifact-replicated)) ""))))]
        (cond
          (= clean-path "/artifact/v1/blob")
          (if-not (= method :POST)
            (send-response exchange
                           {:response/status 405
                            :response/headers {"Allow" "POST" "Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "method-not-allowed"})})
            (let [peer-auth-hdr (first (get (:request/headers req) :header/x-bitecho-artifact-auth))
                  pre-enf-gate (if (and (= :enforce (:metering-mode meter-policy))
                                        replicated?
                                        (not (str/blank? (str peer-auth-hdr))))
                                 ;; Defer final enforcement verdict until peer HMAC is verified against body
                                 {:admitted? true :mode :enforce}
                                 (core-infra/evaluate-http-artifact-enforcement
                                  {:method :POST
                                   :path clean-path
                                   :metering-mode (:metering-mode meter-policy)
                                   :replicated? replicated?
                                   :peer-auth-verified? false}))]
              (if-not (:admitted? pre-enf-gate)
                (do
                  (when-let [da (:diagnostics-atom target-rt)]
                    (swap! da update (get-in pre-enf-gate [:diagnose :reason]) (fnil inc 0)))
                  (send-response exchange
                                 {:response/status (:status pre-enf-gate)
                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                  :response/body (json/write-str {"ok" false
                                                                  "error" (name (:error pre-enf-gate))
                                                                  "mode" (name (:mode pre-enf-gate))})}))
                (let [p-gate (core-infra/evaluate-artifact-http-pressure
                              {:pressure-state (:pressure-state def-st)
                               :backoff-ms (:backoff-ms def-st)
                               :method :POST
                               :replicated? replicated?})]
                  (if-not (:admitted? p-gate)
                    (do
                      (when-let [da (:diagnostics-atom target-rt)]
                        (swap! da update (get-in p-gate [:diagnose :reason]) (fnil inc 0)))
                      (send-response exchange
                                     {:response/status (:status p-gate)
                                      :response/headers {"Content-Type" "application/json; charset=utf-8"
                                                         "Retry-After" (str (:retry-after-sec p-gate))}
                                      :response/body (json/write-str {"ok" false
                                                                      "error" (:error p-gate)
                                                                      "retry_after_ms" (:retry-after-ms p-gate)})}))
                    (let [req-max (long (or (get-in config [:http :max-artifact-blob-bytes])
                                            chunk-const/max-chunk-bytes))
                          clamp-res (chunk-const/clamp-cap :max-chunk-bytes chunk-const/max-chunk-bytes req-max)
                          max-blob (:value clamp-res)
                          [body-bytes body-exceeded?] (with-open [is (.getRequestBody exchange)]
                                                        (read-body-bounded is max-blob))]
                      (if body-exceeded?
                        (send-response exchange
                                       {:response/status 413
                                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                        :response/body (json/write-str {"ok" false "error" "payload-too-large"
                                                                        "max_chunk_bytes" max-blob})})
                        (let [ct (first (get (:request/headers req) :header/content-type ""))
                              header-cid (first (get (:request/headers req) :header/x-bitecho-blob-cid))
                              parsed-json (when (and body-bytes
                                                     (pos? (alength ^bytes body-bytes))
                                                     (or (and (string? ct) (str/includes? (str/lower-case ct) "application/json"))
                                                         (= 0x7B (aget ^bytes body-bytes 0))))
                                            (try
                                              (let [m (json/read-str (String. ^bytes body-bytes StandardCharsets/UTF_8))]
                                                (when (and (map? m)
                                                           (some #(contains? m %) ["bytes_hex" "bytes-hex" "data" "bytes" "blob"]))
                                                  (or (get m "blob") m)))
                                              (catch Exception _ nil)))
                              blob-res (if parsed-json
                                         (normalize-artifact-blob parsed-json)
                                         (normalize-artifact-blob {:bytes (or body-bytes (byte-array 0))
                                                                   :media-type (if (str/blank? (str ct)) "application/octet-stream" (str ct))
                                                                   :cid header-cid}))]
                          (if-not (:ok? blob-res)
                            (send-response exchange
                                           {:response/status 400
                                            :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                            :response/body (json/write-str {"ok" false
                                                                            "error" (name (or (:error blob-res) :invalid-blob))})})
                            (let [blob (:blob blob-res)
                                  blob-len (alength ^bytes (:blob/bytes blob))
                                  quota-res (infra/check-chunk-store-quota! target-rt config blob-len)
                                  auth-res (if replicated?
                                             (let [secret-bytes (resolve-relay-shared-secret config)
                                                   expected (when (and secret-bytes (pos? (alength ^bytes secret-bytes)))
                                                              (compute-relay-auth-hmac secret-bytes "/artifact/v1/blob" (or body-bytes (byte-array 0))))
                                                   got (first (get (:request/headers req) :header/x-bitecho-artifact-auth))]
                                               (if (core-infra/verify-peer-artifact-hmac expected got)
                                                 {:ok? true
                                                  :sender (or (first (get (:request/headers req) :header/x-bitecho-pubkey))
                                                              (:default-sender target-rt))}
                                                 {:ok? false
                                                  :error :invalid-peer-artifact-auth
                                                  :diagnose {:effect :diagnose
                                                             :type :diagnose
                                                             :reason :http-blob-auth-failed
                                                             :error :invalid-peer-artifact-auth}}))
                                             (core-infra/verify-http-blob-auth
                                              {:pubkey (first (get (:request/headers req) :header/x-bitecho-pubkey))
                                               :sig-hex (first (get (:request/headers req) :header/x-bitecho-blob-sig))
                                               :ts-str (first (get (:request/headers req) :header/x-bitecho-blob-ts))
                                               :cid (:blob/cid blob)
                                               :now-ms now-ms}))
                                  post-enf-gate (core-infra/evaluate-http-artifact-enforcement
                                                 {:method :POST
                                                  :path clean-path
                                                  :metering-mode (:metering-mode meter-policy)
                                                  :replicated? replicated?
                                                  :peer-auth-verified? (and replicated? (true? (:ok? auth-res)))})]
                              (cond
                                (not (:admitted? post-enf-gate))
                                (do
                                  (when-let [da (:diagnostics-atom target-rt)]
                                    (swap! da update (get-in post-enf-gate [:diagnose :reason]) (fnil inc 0)))
                                  (send-response exchange
                                                 {:response/status (:status post-enf-gate)
                                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                                  :response/body (json/write-str {"ok" false
                                                                                  "error" (name (:error post-enf-gate))
                                                                                  "mode" (name (:mode post-enf-gate))})}))

                                (not (:ok? quota-res))
                                (send-response exchange
                                               {:response/status 507
                                                :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                                :response/body (json/write-str {"ok" false
                                                                                "error" "chunk-store-quota-exceeded"
                                                                                "bytes_at_rest" (:bytes-at-rest quota-res)
                                                                                "quota_bytes" (:quota-bytes quota-res)})})

                                (not (:ok? auth-res))
                                (do
                                  (when-let [da (:diagnostics-atom target-rt)]
                                    (swap! da update :http-blob-auth-failed (fnil inc 0)))
                                  (send-response exchange
                                                 {:response/status 403
                                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                                  :response/body (json/write-str {"ok" false
                                                                                  "error" (name (or (:error auth-res) :http-blob-auth-failed))})}))

                                :else
                                (let [sender (:sender auth-res)
                                      sub-res (infra/submit-event! target-rt
                                                                   {:type :put-blob
                                                                    :blob blob
                                                                    :sender sender
                                                                    :now-ms now-ms})]
                                  (if-not (:applied? sub-res)
                                    (let [err-kw (or (:error sub-res) :put-blob-rejected)
                                          status (cond
                                                   (contains? #{:not-in-allowlist :unauthorized-pointer-authority
                                                                :invalid-or-missing-dac :mtls-admission-denied
                                                                :insufficient-stake :invalid-blob-cid}
                                                              err-kw) 403
                                                   (= :payload-too-large err-kw) 413
                                                   (= :self-path-owner-blob-rate-limited err-kw) 429
                                                   (= :chunk-store-quota-exceeded err-kw) 507
                                                   :else 503)]
                                      (when-let [da (:diagnostics-atom target-rt)]
                                        (swap! da update :http-blob-rejected (fnil inc 0)))
                                      (send-response exchange
                                                     {:response/status status
                                                      :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                                      :response/body (json/write-str {"ok" false
                                                                                      "error" (name err-kw)})}))
                                    (send-response exchange
                                                   {:response/status 200
                                                    :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                                    :response/body (json/write-str {"ok" true
                                                                                    "cid" (:blob/cid blob)
                                                                                    "size_bytes" blob-len})}))))))))))))))

          (str/starts-with? clean-path "/artifact/v1/blob/")
          (if-not (or (= method :GET) (= method :HEAD))
            (send-response exchange
                           {:response/status 405
                            :response/headers {"Allow" "GET, HEAD" "Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "method-not-allowed"})})
            (let [req-cid (subs clean-path (count "/artifact/v1/blob/"))
                  inst (when (:subnet-atom target-rt) @(:subnet-atom target-rt))
                  qparams (parse-query-params (get-in req [:request/uri :query]))
                  q-subnet (or (get qparams "subnet") (get qparams "subnet_id"))
                  matching-ptrs (core-infra/matching-hosted-pointers-for-cid inst req-cid)
                  hdr-fn (fn [k] (first (get (:request/headers req) k)))
                  read-auth (core-infra/verify-http-read-auth
                             {:pubkey (hdr-fn :header/x-bitecho-pubkey)
                              :sig-hex (hdr-fn :header/x-bitecho-read-sig)
                              :ts-str (hdr-fn :header/x-bitecho-read-ts)
                              :nonce (hdr-fn :header/x-bitecho-read-nonce)
                              :method (name method)
                              :path clean-path
                              :subnet (or q-subnet "")
                              :now-ms (System/currentTimeMillis)})
                  kb-read-acl (when (:ok? read-auth)
                                (core-infra/evaluate-blob-read-acl
                                 {:cid req-cid
                                  :matching-ptrs matching-ptrs
                                  :requested-subnet q-subnet
                                  :default-subnet (:subnet-id inst)
                                  :subnet-policies (when (:relay-atom target-rt) (:subnet-policies @(:relay-atom target-rt)))
                                  :reader-pubkey (:reader read-auth)
                                  :read-auth-ok? true
                                  :current-epoch 0
                                  :enforce-read-acl? true}))
                  admitted-kb-sub (when (and (:admitted? kb-read-acl) (= :allowlist (:policy kb-read-acl)))
                                    (:subnet kb-read-acl))
                  enf-gate (core-infra/evaluate-http-artifact-enforcement
                            {:method method
                             :path clean-path
                             :metering-mode (:metering-mode meter-policy)
                             :replicated? false
                             :peer-auth-verified? false
                             :public-blob-cids (effective-public-blob-cids target-rt inst config meter-policy)
                             :public-web-pointer-target? (core-infra/public-web-pointer-target-cid? inst req-cid)
                             :authenticated-keybox-target? (core-infra/authenticated-keybox-pointer-target?
                                                            matching-ptrs
                                                            admitted-kb-sub
                                                            (:ok? read-auth))
                             :allow-unauthenticated-blob-get? (or (:allow-unauthenticated-blob-get? config)
                                                                  (:allow-unauthenticated-blob-get? meter-policy))})]
              (if-not (:admitted? enf-gate)
                (do
                  (when-let [da (:diagnostics-atom target-rt)]
                    (swap! da update (get-in enf-gate [:diagnose :reason]) (fnil inc 0)))
                  (send-response exchange
                                 {:response/status (:status enf-gate)
                                  :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                  :response/body (json/write-str {"ok" false
                                                                  "error" (name (:error enf-gate))
                                                                  "mode" (name (:mode enf-gate))})}))
                (let [p-gate (core-infra/evaluate-artifact-http-pressure
                              {:pressure-state (:pressure-state def-st)
                               :backoff-ms (:backoff-ms def-st)
                               :method :GET
                               :replicated? replicated?})]
                  (if-not (:admitted? p-gate)
                    (do
                      (when-let [da (:diagnostics-atom target-rt)]
                        (swap! da update (get-in p-gate [:diagnose :reason]) (fnil inc 0)))
                      (send-response exchange
                                     {:response/status (:status p-gate)
                                      :response/headers {"Content-Type" "application/json; charset=utf-8"
                                                         "Retry-After" (str (:retry-after-sec p-gate))}
                                      :response/body (json/write-str {"ok" false
                                                                      "error" (:error p-gate)
                                                                      "retry_after_ms" (:retry-after-ms p-gate)})}))
                    (let [cid (subs clean-path (count "/artifact/v1/blob/"))
                          res (infra/resolve-cid-blob! target-rt cid)]
                      (if (:ok? res)
                        (let [b (:blob res)
                              bs ^bytes (:blob/bytes b)
                              ^File disk-file (:disk-file res)
                              tier1? (some? bs)
                              total-size (long (if tier1? (alength bs) (if (and disk-file (.exists disk-file)) (.length disk-file) 0)))
                              ct (or (:blob/media-type b) "application/octet-stream")
                              range-hdr (first (get (:request/headers req) :header/range))]
                          (if range-hdr
                            (if-let [[start end] (parse-byte-range range-hdr total-size)]
                              (let [part-len (inc (- end start))
                                    hdrs (chunk-const/safe-blob-response-headers
                                          {:cid (:blob/cid b)
                                           :content-type ct
                                           :content-length part-len
                                           :content-range (str "bytes " start "-" end "/" total-size)})
                                    body (cond
                                           (= method :HEAD) nil
                                           tier1? (Arrays/copyOfRange bs (int start) (int (inc end)))
                                           :else {:file disk-file :offset start :length part-len})]
                                (send-response exchange
                                               {:response/status 206
                                                :response/headers hdrs
                                                :response/body body}))
                              (send-response exchange
                                             {:response/status 416
                                              :response/headers (chunk-const/safe-blob-response-headers
                                                                 {:cid (:blob/cid b)
                                                                  :content-type ct
                                                                  :content-length 0
                                                                  :content-range (str "bytes */" total-size)})
                                              :response/body nil}))
                            (let [hdrs (chunk-const/safe-blob-response-headers
                                        {:cid (:blob/cid b)
                                         :content-type ct
                                         :content-length total-size})
                                  body (cond
                                         (= method :HEAD) nil
                                         tier1? bs
                                         :else {:file disk-file :offset 0 :length total-size})]
                              (send-response exchange
                                             {:response/status 200
                                              :response/headers hdrs
                                              :response/body body}))))
                        (send-response exchange
                                       {:response/status 404
                                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                        :response/body (json/write-str {"ok" false "error" "blob-not-found" "cid" cid})}))))))))

          (= clean-path "/artifact/v1/pointer")
          (cond
            (or (= method :GET) (= method :HEAD))
            (let [qparams (parse-query-params (get-in req [:request/uri :query]))
                  req-path (or (get qparams "path") "")
                  req-subnet (or (get qparams "subnet") (get qparams "subnet_id"))
                  inst (when (:subnet-atom target-rt) @(:subnet-atom target-rt))
                  ptr (core-infra/lookup-hosted-pointer inst req-subnet req-path)]
              (if-not ptr
                (send-response exchange
                               {:response/status 404
                                :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                :response/body (json/write-str {"ok" false
                                                                "error" "pointer-not-found"
                                                                "subnet" (or req-subnet (:subnet-id inst))
                                                                "path" req-path})})
                (let [headers (cond-> {"Content-Type" "application/edn; charset=utf-8"
                                       "Cache-Control" "no-store"}
                                (:pointer/target ptr) (assoc "X-Bitecho-Blob-Cid" (str (:pointer/target ptr))))
                      body (pr-str {:ok true
                                    :subnet (:pointer/subnet ptr)
                                    :path (:pointer/path ptr)
                                    :cid (:pointer/target ptr)
                                    :seq (:pointer/seq ptr)
                                    :authority (:pointer/authority ptr)
                                    :pointer ptr})]
                  (send-response exchange
                                 {:response/status 200
                                  :response/headers headers
                                  :response/body (when-not (= method :HEAD) body)}))))

            (not= method :POST)
            (send-response exchange
                           {:response/status 405
                            :response/headers {"Allow" "GET, HEAD, POST" "Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "method-not-allowed"})})

            :else
            (let [[body-bytes body-exceeded?] (with-open [is (.getRequestBody exchange)]
                                                (read-body-bounded is 65536))]
              (if body-exceeded?
                (send-response exchange
                               {:response/status 413
                                :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                :response/body (json/write-str {"ok" false "error" "payload-too-large"})})
                (let [body-str (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                                 (String. ^bytes body-bytes StandardCharsets/UTF_8))
                      parsed (or (when body-str
                                   (try (json/read-str body-str) (catch Exception _ nil)))
                                 (when body-str
                                   (try (edn/read-string body-str) (catch Exception _ nil)))
                                 (when (and body-bytes (pos? (alength ^bytes body-bytes)))
                                   (try (fressian/decode-wire body-bytes) (catch Exception _ nil))))
                      raw-ptr (when (map? parsed)
                                (or (get parsed "pointer") (:pointer parsed) parsed))
                      ptr (normalize-artifact-pointer raw-ptr)]
                  (if-not ptr
                    (send-response exchange
                                   {:response/status 400
                                    :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                    :response/body (json/write-str {"ok" false "error" "invalid-pointer"})})
                    (let [_ (when (core-infra/pointer-requires-target-blob-hydration? ptr)
                              (infra/resolve-cid-blob! target-rt (:pointer/target ptr) now-ms)
                              (when (str/starts-with? (str (:pointer/path ptr)) "anchor/")
                                (let [inst (when (:subnet-atom target-rt) @(:subnet-atom target-rt))
                                      sid (or (:subnet-id inst) (:pointer/subnet ptr))
                                      prev-ptr (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                                                   (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]]))
                                      prev-target (:pointer/target prev-ptr)]
                                  (when (and (string? prev-target) (not= prev-target (:pointer/target ptr)))
                                    (infra/resolve-cid-blob! target-rt prev-target now-ms)))))
                          sub-res (infra/submit-event! target-rt
                                                       {:type :publish-pointer
                                                        :pointer ptr
                                                        :sender (or (:pointer/authority ptr) (:default-sender target-rt))
                                                        :now-ms now-ms})
                          after-diag (:diagnostics @(:shell-atom target-rt))
                          accepted? (boolean (:applied? sub-res))
                          inst (when (:subnet-atom target-rt) @(:subnet-atom target-rt))
                          sid (:subnet-id inst)
                          existing (when inst
                                     (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                                         (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]])
                                         (get-in inst [:pointers [(str sid) (:pointer/path ptr)]])
                                         (get-in inst [:pointers (:pointer/path ptr)])))
                          idempotent? (boolean
                                       (and (not accepted?)
                                            existing
                                            (= (:pointer/target existing) (:pointer/target ptr))
                                            (>= (long (or (:pointer/seq existing) 0))
                                                (long (or (:pointer/seq ptr) 0)))))]
                      (cond
                        accepted?
                        (send-response exchange
                                       {:response/status 200
                                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                        :response/body (json/write-str {"ok" true
                                                                        "path" (:pointer/path ptr)
                                                                        "cid" (:pointer/target ptr)
                                                                        "seq" (:pointer/seq ptr)
                                                                        "authority" (:pointer/authority ptr)
                                                                        "tombstoned" (nil? (:pointer/target ptr))})})

                        idempotent?
                        (send-response exchange
                                       {:response/status 200
                                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                        :response/body (json/write-str {"ok" true
                                                                        "idempotent" true
                                                                        "path" (:pointer/path ptr)
                                                                        "cid" (:pointer/target existing)
                                                                        "seq" (:pointer/seq existing)
                                                                        "authority" (:pointer/authority existing)
                                                                        "tombstoned" (nil? (:pointer/target existing))})})

                        :else
                        (send-response exchange
                                       {:response/status 403
                                        :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                        :response/body (json/write-str {"ok" false
                                                                        "error" (name (or (:error sub-res) (:last-error after-diag) :pointer-rejected))
                                                                        "path" (:pointer/path ptr)
                                                                        "seq" (:pointer/seq ptr)})}))))))))

          (= clean-path "/artifact/v1/list")
          (if-not (or (= method :GET) (= method :HEAD))
            (send-response exchange
                           {:response/status 405
                            :response/headers {"Allow" "GET, HEAD" "Content-Type" "application/json; charset=utf-8"}
                            :response/body (json/write-str {"ok" false "error" "method-not-allowed"})})
            (let [query-params (parse-query-params (get-in req [:request/uri :query]))
                  prefix (or (get query-params "prefix") (get query-params "path_prefix") "")
                  st @(:subnet-atom target-rt)
                  raw-ptrs (core-infra/authoritative-hosted-pointers st)
                  ptrs (->> raw-ptrs
                            (keep (fn [[k ptr]]
                                    (let [psub (when (vector? k) (str (first k)))
                                          p (if (vector? k) (str (second k)) (str k))]
                                      (when (and (some? (:pointer/target ptr))
                                                 (or (str/blank? prefix) (str/starts-with? p prefix)))
                                        (cond-> {"path" p
                                                 "subnet" (or (:pointer/subnet ptr) psub)
                                                 "cid" (:pointer/target ptr)
                                                 "seq" (:pointer/seq ptr)
                                                 "leader_term" (:pointer/leader-term ptr)
                                                 "authority" (:pointer/authority ptr)
                                                 "sig" (:pointer/sig ptr)
                                                 "timestamp" (:pointer/timestamp ptr)}
                                          (:pointer/sig-alg ptr) (assoc "sig_alg" (name (:pointer/sig-alg ptr)))
                                          (:pointer/mldsa65-pk ptr) (assoc "mldsa65_pk" (:pointer/mldsa65-pk ptr))
                                          (:pointer/mldsa65-sig ptr) (assoc "mldsa65_sig" (:pointer/mldsa65-sig ptr))
                                          (:pointer/mldsa65-pk-sig ptr) (assoc "mldsa65_pk_sig" (:pointer/mldsa65-pk-sig ptr)))))))
                            (sort-by #(get % "path"))
                            vec)
                  ptr-tombs (->> raw-ptrs
                                 (keep (fn [[k ptr]]
                                         (let [p (if (vector? k) (str (second k)) (str k))]
                                           (when (and (nil? (:pointer/target ptr))
                                                      (or (str/blank? prefix) (str/starts-with? p prefix)))
                                             p)))))
                  tombs (->> (concat (or (:tombstones st) #{}) ptr-tombs)
                             (map str)
                             distinct
                             (filter #(or (str/blank? prefix) (str/starts-with? % prefix)))
                             sort
                             vec)]
              (send-response exchange
                             {:response/status 200
                              :response/headers {"Content-Type" "application/json; charset=utf-8"}
                              :response/body (if (= method :HEAD)
                                               nil
                                               (json/write-str {"ok" true
                                                                "count" (count ptrs)
                                                                "pointers" ptrs
                                                                "tombstones" tombs}))})))

          :else
          (send-response exchange
                         {:response/status 404
                          :response/headers {"Content-Type" "application/json; charset=utf-8"}
                          :response/body (json/write-str {"ok" false "error" "not-found" "path" path})}))))))

(defn- make-port-80-handler
  ([subnet-runtime https-port limiter-atom]
   (make-port-80-handler {} subnet-runtime https-port limiter-atom (atom (relay/init-relay-state)) (atom {})))
  ([config subnet-runtime https-port limiter-atom relay-atom relay-waiters-atom]
   (reify HttpHandler
     (handle [_ exchange]
       (let [req (exchange->request exchange)
             path (get-in req [:request/uri :path])
             method (:request/method req)
             now-ms (System/currentTimeMillis)]
         (cond
           (str/starts-with? path "/relay/v1/")
           (handle-relay-endpoint exchange req relay-atom relay-waiters-atom config subnet-runtime limiter-atom)

           (str/starts-with? path "/artifact/v1/")
           (handle-artifact-endpoint exchange req config subnet-runtime)

           (str/starts-with? path "/faucet/v1/")
           (let [f-atom (or (:faucet-atom config) (atom (faucet/init-faucet-state (or (:faucet config) {}))))]
             (handle-faucet-endpoint exchange req f-atom config subnet-runtime limiter-atom))

           (str/starts-with? path "/directory/v1/")
           (handle-directory-endpoint exchange req config subnet-runtime)

           (and (or (= method :GET) (= method :HEAD))
                (str/starts-with? path "/.well-known/acme-challenge/"))
           (let [token (subs path (count "/.well-known/acme-challenge/"))
                 key-auth (lookup-acme-http01-key-auth subnet-runtime token now-ms)]
             (if key-auth
               (send-response exchange
                              {:response/status 200
                               :response/headers {"Content-Type" "application/octet-stream"}
                               :response/body (if (= method :HEAD) nil key-auth)})
               (send-response exchange
                              {:response/status 404
                               :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                               :response/body "Not Found\n"})))

           (and (or (= method :GET) (= method :HEAD)) (= path "/healthz"))
           (send-response exchange
                          {:response/status 200
                           :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                           :response/body (if (= method :HEAD) nil "ok\n")})

           (and (or (= method :GET) (= method :HEAD))
                (= path "/statusz")
                (#{"127.0.0.1" "::1" "0:0:0:0:0:0:0:1"} (:request/remote-ip req)))
           (let [st (when subnet-runtime (infra/runtime-status subnet-runtime))
                 sdf (SimpleDateFormat. "yyyy-MM")
                 month-key (.format sdf (Date. now-ms))
                 egress (get-in @limiter-atom [:egress-by-month month-key] 0)
                 rt-jvm (Runtime/getRuntime)
                 heap-used (- (.totalMemory rt-jvm) (.freeMemory rt-jvm))
                 direct-pool (try
                               (first (filter #(= "direct" (.getName ^BufferPoolMXBean %))
                                              (ManagementFactory/getPlatformMXBeans BufferPoolMXBean)))
                               (catch Exception _ nil))
                 direct-bytes (if direct-pool (.getMemoryUsed ^BufferPoolMXBean direct-pool) 0)
                 direct-count (if direct-pool (.getCount ^BufferPoolMXBean direct-pool) 0)
                 meter-atom (or (:storage-metering-atom config)
                                (:storage-metering-atom subnet-runtime)
                                default-storage-metering-atom)
                 voucher-atom (or (:voucher-ledger-atom config) default-voucher-ledger-atom)
                 meter-policy (transport-rpc/resolve-storage-metering-policy config)
                 m-sum (transport-rpc/storage-metering-status-summary @meter-atom meter-policy @voucher-atom)
                 accept-hdr (str/lower-case (str (or (first (get (:request/headers req) :header/accept)) "")))
                 q-str (str (or (get-in req [:request/uri :query]) ""))
                 wants-json? (or (str/includes? accept-hdr "application/json")
                                 (str/includes? q-str "format=json"))]
             (if wants-json?
               (let [payload (status-core/merge-full-node-statusz-contract
                              {"role" (name (or (:role st) :standalone))
                               "leader" (str (or (:leader-id st) :none))
                               "term" (long (or (:term st) 0))
                               "epoch" (or (:epoch st) 0)
                               "healthy" (count (or (:healthy-nodes st) #{}))
                               "egress_bytes" (long egress)
                               "jvm_heap_used" (long heap-used)
                               "jvm_direct_buf_bytes" (long direct-bytes)
                               "jvm_direct_buf_count" (long direct-count)}
                              {:storage-rpc-metering m-sum})]
                 (send-response exchange
                                {:response/status 200
                                 :response/headers {"Content-Type" "application/json; charset=utf-8"}
                                 :response/body (if (= method :HEAD) nil (json/write-str payload))}))
               (let [body (format "role=%s leader=%s term=%s epoch=%s healthy=%d egress_bytes=%d jvm_heap_used=%d jvm_direct_buf_bytes=%d jvm_direct_buf_count=%d storage_rpc_mode=%s storage_rpc_total=%d storage_rpc_would_charge=%d storage_rpc_charged=%d storage_rpc_rejected_unpaid=%d storage_rpc_dedupe_hits=%d storage_rpc_dedupe_entries=%d storage_rpc_ech_metered=%d\n"
                                  (name (or (:role st) :standalone))
                                  (str (or (:leader-id st) :none))
                                  (str (or (:term st) 0))
                                  (str (or (:epoch st) :none))
                                  (count (or (:healthy-nodes st) #{}))
                                  (long egress)
                                  (long heap-used)
                                  (long direct-bytes)
                                  (long direct-count)
                                  (:mode m-sum)
                                  (long (:total_requests m-sum))
                                  (long (:would_charge_count m-sum))
                                  (long (:charged_count m-sum))
                                  (long (:rejected_unpaid_count m-sum))
                                  (long (:dedupe_hits m-sum))
                                  (long (:dedupe_entries m-sum))
                                  (long (:total_ech_metered m-sum)))]
                 (send-response exchange
                                {:response/status 200
                                 :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                                 :response/body (if (= method :HEAD) nil body)}))))

           :else
           (let [host (get-in req [:request/uri :host] "localhost")
                 port-suffix (if (and https-port (not= https-port 443)) (str ":" https-port) "")
                 query (get-in req [:request/uri :query])
                 q-suffix (if (seq query) (str "?" query) "")
                 loc (str "https://" host port-suffix path q-suffix)]
             (send-response exchange
                            {:response/status 308
                             :response/headers {"Location" loc "Connection" "close"}
                             :response/body nil}))))))))

(defn- make-port-443-handler
  ([config shell-atom default-runtime limiter-atom forwarded-ips-atom]
   (make-port-443-handler config shell-atom default-runtime limiter-atom forwarded-ips-atom (atom (relay/init-relay-state)) (atom {})))
  ([config shell-atom default-runtime limiter-atom forwarded-ips-atom relay-atom relay-waiters-atom]
   (let [host-subnets (get-in config [:http :host-subnets] {})]
     (reify HttpHandler
       (handle [_ exchange]
         (let [req (exchange->request exchange forwarded-ips-atom)
               path (get-in req [:request/uri :path])
               method (:request/method req)
               host (get-in req [:request/uri :host])
               target-rt (or (get host-subnets host) default-runtime)
               remote-ip (:request/remote-ip req)
               subnet-key (dns-proto/ip->subnet-key remote-ip)
               now-ms (System/currentTimeMillis)]
           (cond
             (str/starts-with? path "/relay/v1/")
             (handle-relay-endpoint exchange req relay-atom relay-waiters-atom config target-rt limiter-atom)

             (str/starts-with? path "/artifact/v1/")
             (handle-artifact-endpoint exchange req config target-rt)

             (str/starts-with? path "/faucet/v1/")
             (let [f-atom (or (:faucet-atom config) (atom (faucet/init-faucet-state (or (:faucet config) {}))))]
               (handle-faucet-endpoint exchange req f-atom config target-rt limiter-atom))

             (str/starts-with? path "/directory/v1/")
             (handle-directory-endpoint exchange req config target-rt)

             (and (or (= method :GET) (= method :HEAD)) (= path "/healthz"))
             (send-response exchange
                            {:response/status 200
                             :response/headers {"Content-Type" "text/plain; charset=utf-8"}
                             :response/body (if (= method :HEAD) nil "ok\n")})

             :else
             (let [rl-res (swap-state-result! limiter-atom #(dns-proto/check-and-consume % subnet-key 1.0 now-ms))]
               (if-not (:allowed? rl-res)
                 (let [retry-s (max 1 (long (Math/ceil (/ (long (:retry-after-ms rl-res 1000)) 1000.0))))]
                   (infra/apply-shell-event! shell-atom {:type :drop :reason :https-rate-limited :detail subnet-key})
                   (send-response exchange
                                  {:response/status 429
                                   :response/headers {"Retry-After" (str retry-s)
                                                      "Content-Type" "text/plain; charset=utf-8"}
                                   :response/body "Too Many Requests\n"}))
                 (let [resp (-> (serve-subnet-request config shell-atom target-rt req now-ms)
                                (update :response/headers assoc
                                        "Strict-Transport-Security" "max-age=31536000; includeSubDomains"))
                       body (:response/body resp)
                       body-len (cond
                                  (bytes? body) (alength ^bytes body)
                                  (string? body) (alength (.getBytes ^String body StandardCharsets/UTF_8))
                                  (map? body) (long (or (:length body) 0))
                                  (instance? File body) (.length ^File body)
                                  :else 0)]
                   (if (pos? body-len)
                     (let [month-key (.format (SimpleDateFormat. "yyyy-MM") (Date. now-ms))
                           eg-res (swap-state-result! limiter-atom #(dns-proto/record-egress % body-len month-key))]
                       (if-not (:allowed? eg-res)
                         (do
                           (infra/apply-shell-event! shell-atom {:type :drop :reason :monthly-egress-exceeded})
                           (send-response exchange
                                          {:response/status 429
                                           :response/headers {"Retry-After" "3600"
                                                              "Content-Type" "text/plain; charset=utf-8"}
                                           :response/body "Monthly egress limit exceeded\n"}))
                         (send-response exchange resp)))
                     (send-response exchange resp))))))))))))

(defn- pipe-stream!
  [^InputStream in ^OutputStream out ^Socket dst-sock ^Socket other-sock cleanup-fn]
  (try
    (.transferTo in out)
    (.flush out)
    (try (.shutdownOutput dst-sock) (catch Exception _ nil))
    (catch Exception _
      (try (.close dst-sock) (catch Exception _ nil))
      (try (.close other-sock) (catch Exception _ nil)))
    (finally
      (cleanup-fn))))

(defn- peek-initial-bytes
  "Bounded initial peek (`<= 1024` bytes, `peek-timeout-ms` default `2000ms` — Gap G17)."
  [^Socket client-sock ^long peek-timeout-ms]
  (.setSoTimeout client-sock (int peek-timeout-ms))
  (let [in (.getInputStream client-sock)
        buf (byte-array 1024)
        n0 (.read in buf 0 1024)]
    (if (pos? n0)
      (let [tls-hdr? (and (>= n0 5)
                          (= (bit-and (aget buf 0) 0xff) 0x16)
                          (= (bit-and (aget buf 1) 0xff) 0x03))
            needed (if tls-hdr?
                     (min 1024 (+ 5 (bit-or (bit-shift-left (bit-and (aget buf 3) 0xff) 8)
                                            (bit-and (aget buf 4) 0xff))))
                     n0)]
        (loop [curr n0]
          (if (and (< curr needed) (.isConnected client-sock) (not (.isClosed client-sock)))
            (let [r (.read in buf curr (- needed curr))]
              (if (pos? r)
                (recur (+ curr r))
                [buf curr]))
            [buf curr])))
      [buf 0])))

(defn- find-header-end-idx
  "Finds the byte offset immediately after `\r\n\r\n` in `buf[0..len)`, or `nil`."
  [^bytes buf ^long len]
  (loop [i 0]
    (when (<= (+ i 4) len)
      (if (and (= (aget buf i) 13)
               (= (aget buf (+ i 1)) 10)
               (= (aget buf (+ i 2)) 13)
               (= (aget buf (+ i 3)) 10))
        (+ i 4)
        (recur (inc i))))))

(defn- splice-bidirectional!
  [^Socket client-sock ^Socket backend-sock ^ExecutorService vthread-executor extra-cleanup-fn]
  (let [client-in (.getInputStream client-sock)
        client-out (.getOutputStream client-sock)
        backend-in (.getInputStream backend-sock)
        backend-out (.getOutputStream backend-sock)
        rem-dirs (AtomicInteger. 2)
        cleanup (fn []
                  (when (zero? (.decrementAndGet rem-dirs))
                    (when extra-cleanup-fn (extra-cleanup-fn))
                    (try (.close client-sock) (catch Exception _ nil))
                    (try (.close backend-sock) (catch Exception _ nil))))]
    (.submit vthread-executor ^Runnable (fn [] (pipe-stream! client-in backend-out backend-sock client-sock cleanup)))
    (.submit vthread-executor ^Runnable (fn [] (pipe-stream! backend-in client-out client-sock backend-sock cleanup)))))

(defn- resolve-connect-backend
  "Purely resolves an `HTTP CONNECT` request (`{:host <lowercase-host> :port <int>}`) against
   `connect-targets` (set/vector of `\"host:port\"` strings or map of `{\"host:port\" {:host ... :port ...}}`),
   optional `connect-routes` map, and `ingress-target`.
   When an allowlisted external ingress hostname (e.g. `nexus.ingress.bitecho.org:443` or
   `<bech32m>.ingress.bitecho.org:443`) is requested and `ingress-target` is present, routes directly
   to `ingress-target` (the local RFC 4571 DTLS-over-TCP listener) instead of looping back to `:443`."
  [conn-req connect-targets connect-routes ingress-target]
  (let [h (str/lower-case (str (:host conn-req)))
        p (int (:port conn-req))
        target-key (str h ":" p)
        routes-map (into {}
                         (concat
                          (when (map? connect-targets)
                            (for [[k v] connect-targets]
                              [(str/lower-case (str k)) v]))
                          (when (map? connect-routes)
                            (for [[k v] connect-routes]
                              [(str/lower-case (str k)) v]))))
        allowed-keys (if (map? connect-targets)
                       (set (keys routes-map))
                       (into (set (keys routes-map))
                             (map #(str/lower-case (str %)) (or connect-targets #{}))))
        wildcard-ingress? (some #(and (str/starts-with? % "*.")
                                      (str/ends-with? target-key (subs % 1)))
                                allowed-keys)
        allowed? (or (contains? allowed-keys target-key)
                     (boolean wildcard-ingress?))]
    (when allowed?
      (or (get routes-map target-key)
          (if (and (map? ingress-target)
                   (or (not (contains? #{"127.0.0.1" "localhost" "::1"} h))
                       (= p 443)))
            ingress-target
            {:host h :port p})))))

(defn- normalize-node-entries
  [m]
  (cond
    (map? m) (for [[k v] m :when (map? v)]
               (assoc v :node-id (or (:node-id v) (:id v) (:node/id v) k)))
    (sequential? m) m
    :else nil))

(defn- build-ingress-routes
  "Builds ufrag-routes and sni-routes from cluster config and bootstrap nodes."
  [config val-bootstrap]
  (let [node-entries (concat (normalize-node-entries (get-in config [:validator :cluster :nodes]))
                             (when (map? val-bootstrap)
                               (normalize-node-entries (:nodes val-bootstrap)))
                             (normalize-node-entries (get-in config [:cluster :nodes])))
        raw-my-id (or (:node/id config)
                      (:node-id config)
                      (get-in config [:validator :node/id])
                      (get-in config [:validator :node-id])
                      (get-in config [:node :node-id]))
        my-node-id (when raw-my-id (keyword (name raw-my-id)))
        local-ingress (get-in config [:http :ingress-target] {:host "127.0.0.1" :port 5010})
        connect-routes (get-in config [:http :connect-routes] {})]
    (reduce
     (fn [acc node]
       (let [raw-nid (or (:node-id node) (:id node) (:node/id node))
             node-id (when raw-nid (keyword (name raw-nid)))
             self? (and (some? my-node-id) (= node-id my-node-id))
             ip (or (:ip node) (:ip4 node))
             port (int (or (:agent-tcp-port node) (:agent-port node) (:port node) 5010))
             ice-ufrag (when-let [u (or (:ice-ufrag node) (get-in node [:ice-creds :ufrag]))]
                         (str/lower-case (str u)))
             ingress-host (when-let [h (:ingress-host node)]
                            (str/lower-case (str h)))]
         (if (and (not self?) (nil? ip))
           acc
           (let [target (if self?
                          local-ingress
                          {:host ip :port port})]
             (-> acc
                 (cond->
                  ice-ufrag (assoc-in [:ufrag-routes ice-ufrag] target)
                  ingress-host (-> (assoc-in [:sni-routes ingress-host] target)
                                   (assoc-in [:sni-routes (str ingress-host ":443")] target))))))))
     {:ufrag-routes {}
      :sni-routes (into {} (for [[k v] connect-routes] [(str/lower-case (str k)) v]))}
     node-entries)))

(defn- handle-passthrough-connection!
  "Classifies initial `<= 1024` peeked bytes on port `:443` and splices to `HTTP CONNECT` target,
   `:ingress-target`, or internal `HttpsServer`."
  [^Socket client-sock ctx]
  (let [{:keys [domain internal-https-port ingress-target connect-targets connect-routes ufrag-routes sni-routes peek-timeout-ms
                forwarded-ips-atom shell-atom ^ExecutorService vthread-executor]} ctx]
    (try
      (let [[^bytes buf n] (peek-initial-bytes client-sock (long (or peek-timeout-ms 2000)))]
        (.setSoTimeout client-sock 0)
        (if-not (pos? n)
          (try (.close client-sock) (catch Exception _ nil))
          (if-let [conn-req (dns-proto/parse-http-connect-request buf n)]
            ;; 1. Explicit HTTP CONNECT tunnel (strictly allowlisted, never open proxy!)
            (let [target-key (str (:host conn-req) ":" (:port conn-req))
                  backend-target (resolve-connect-backend conn-req connect-targets connect-routes ingress-target)]
              (if-not backend-target
                (do
                  (infra/apply-shell-event! shell-atom {:type :drop :reason :http-connect-denied :detail target-key})
                  (with-open [out (.getOutputStream client-sock)]
                    (.write out (.getBytes "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n" StandardCharsets/UTF_8))
                    (.flush out))
                  (try (.close client-sock) (catch Exception _ nil)))
                (let [backend-sock (Socket. ^String (:host backend-target) (int (:port backend-target)))
                      client-out (.getOutputStream client-sock)
                      backend-out (.getOutputStream backend-sock)
                      hdr-end (or (find-header-end-idx buf n) n)]
                  (.setTcpNoDelay client-sock true)
                  (.setTcpNoDelay backend-sock true)
                  (.write client-out (.getBytes "HTTP/1.1 200 Connection Established\r\n\r\n" StandardCharsets/UTF_8))
                  (.flush client-out)
                  (when (< hdr-end n)
                    (.write backend-out buf (int hdr-end) (int (- n hdr-end)))
                    (.flush backend-out))
                  (splice-bidirectional! client-sock backend-sock vthread-executor nil))))

            ;; 2. Ingress stream (RFC 4571 DTLS/STUN or SNI *.ingress.<sni-domain> + :sni-routes) vs internal HttpsServer
            (let [eff-sni-dom (or (:sni-domain ctx) domain)
                  default-https {:host "127.0.0.1" :port internal-https-port}
                  ingress? (and (some? ingress-target) (dns-proto/ingress-stream? buf n eff-sni-dom))
                  ufrag (when ingress? (dns-proto/extract-stun-target-ufrag buf n))
                  sni (dns-proto/extract-tls-sni buf n)
                  sni-target (bip041/dispatch-sni-route sni sni-routes eff-sni-dom ingress-target default-https)
                  target (or (when (and ufrag ufrag-routes)
                               (get ufrag-routes (str/lower-case ufrag)))
                             (when (and (some? sni-target) (not= sni-target default-https))
                               sni-target)
                             (if ingress? ingress-target default-https))
                  backend-sock (Socket. ^String (:host target) (int (:port target)))
                  local-backend-port (.getLocalPort backend-sock)
                  client-ip (some-> (.getInetAddress client-sock) (.getHostAddress))]
              (.setTcpNoDelay client-sock true)
              (.setTcpNoDelay backend-sock true)
              (when (and (not ingress?) forwarded-ips-atom client-ip)
                (swap! forwarded-ips-atom assoc local-backend-port client-ip))
              (let [backend-out (.getOutputStream backend-sock)]
                (.write backend-out buf 0 n)
                (.flush backend-out))
              (splice-bidirectional! client-sock
                                     backend-sock
                                     vthread-executor
                                     (fn []
                                       (when (and (not ingress?) forwarded-ips-atom)
                                         (swap! forwarded-ips-atom dissoc local-backend-port))))))))
      (catch Exception e
        (infra/apply-shell-event! shell-atom {:type :drop :reason :passthrough-conn-error :detail (.getMessage e)})
        (try (.close client-sock) (catch Exception _ nil))))))

;; =============================================================================
;; 4. Server Lifecycle (`start-http-servers!` & `stop-http-servers!`)
;; =============================================================================

(defn start-http-servers!
  "Starts JDK 25 Virtual-Thread `HttpServer` (`:80`), internal `HttpsServer` (`setWantClientAuth(true)`),
   and front-door Port `:443` passthrough multiplexer backed by `subnet-runtime`."
  [config tls-manager subnet-runtime]
  (let [shell-atom (atom (infra/init-shell-state :http-shell))
        _ (infra/apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        bind-ip (get-in config [:http :bind-ip] "0.0.0.0")
        http-port (int (get-in config [:http :http-port] 80))
        https-port (int (get-in config [:http :https-port] 443))
        vthread-executor (Executors/newVirtualThreadPerTaskExecutor)
        forwarded-ips-atom (atom {})
        relay-opts (let [base (or (get-in config [:http :relay]) {})
                         merged-pols (merge-with merge (:subnet-policies config) (:subnet-policies base))]
                     (cond-> base
                       (seq merged-pols) (assoc :subnet-policies merged-pols)))
        relay-atom (or (:relay-atom config) (atom (relay/init-relay-state relay-opts)))
        relay-waiters-atom (or (:relay-waiters-atom config) (atom {}))
        cas-retry-atom (atom (state-root/init-cas-retry-window))
        state-root-atom (atom
                         (reduce (fn [r spec]
                                   (first (state-root/register-resource-registry r spec)))
                                 (state-root/init-state-root {:node-id (or (:node/id config) :http-shell) :runtime :jvm-http})
                                 [{:registry/name :shell/http-waiters
                                   :registry/bound {:max-entries (long (or (:max-relay-waiters config) state-root/default-max-waiters))
                                                    :max-bytes nil
                                                    :eviction :reject-429}
                                   :registry/reaper {:timeout-ms 30000 :on-shutdown true}
                                   :registry/destroy! (fn [p] (when p (try (deliver p :shutdown) (catch Exception _ nil))))}
                                  {:registry/name :shell/http-forwarded-ips
                                   :registry/bound {:max-entries 4096 :max-bytes nil :eviction :ttl}
                                   :registry/reaper {:on-shutdown true}
                                   :registry/destroy! (fn [k] (swap! forwarded-ips-atom dissoc k))}
                                  {:registry/name :shell/relay-chain-state-cache
                                   :registry/bound {:max-entries 256 :max-bytes nil :eviction :ttl}
                                   :registry/reaper {:on-shutdown true}
                                   :registry/destroy! (fn [_] nil)}]))
        val-bootstrap (infra/resolve-validator-bootstrap (or (:validator-bootstrap config) (when subnet-runtime (:validator-bootstrap subnet-runtime))))
        bridge-conn-atom (atom nil)
        on-bridge-msg (fn [payload]
                        (try
                          (maybe-ingest-artifact-envelope! subnet-runtime payload (System/currentTimeMillis))
                          (swap! relay-atom
                                 (fn [st]
                                   (let [res (relay/reduce-relay st {:type :relay-submit
                                                                     :envelope payload
                                                                     :from-validator? true
                                                                     :now-ms (System/currentTimeMillis)})]
                                     (when (:ok? res)
                                       (let [recip (or (get-in res [:response "recipient"])
                                                       (get-in res [:response "pubkey"]))
                                             broadcast? (boolean (get-in res [:response "broadcast"]))]
                                         (when (relay/should-replicate-to-peers? res {:replicated? false :from-validator? true})
                                           (try
                                             (let [payload-bytes (if (bytes? payload) payload (fressian/encode-wire payload))
                                                   wire-hex (basalt/bytes->hex payload-bytes)
                                                   body-bytes (.getBytes (json/write-str {"envelope_hex" wire-hex}) "UTF-8")]
                                               (replicate-relay-request! config "/relay/v1/send" body-bytes))
                                             (catch Exception _ nil)))
                                         (when (or recip broadcast?)
                                           (let [to-wake (concat
                                                          (when recip (get @relay-waiters-atom recip #{}))
                                                          (get @relay-waiters-atom :broadcast #{}))]
                                             (doseq [p to-wake]
                                               (deliver p :notified))))))
                                     (:state res))))
                          (catch Exception _ nil)))
        connect-bridge! (fn []
                          (when-let [colocated-val (:validator-node subnet-runtime)]
                            (when-let [acs (:agent-conns colocated-val)]
                              (let [bridge-key (keyword (str "colocated-bridge-" (or (:node-id subnet-runtime) "infra")))]
                                (swap! acs assoc bridge-key
                                       {:channel-id 0
                                        :on-message on-bridge-msg
                                        :node nil
                                        :generation 1
                                        :sent-msg-ids (atom #{})}))))
                          (when (and (:peer-identity subnet-runtime) val-bootstrap)
                            (try
                              (when-let [old-c @bridge-conn-atom]
                                (when-let [n (:node old-c)]
                                  (try (api/close! n) (catch Exception _ nil))))
                              (let [c (light-node/connect-validators!
                                       (:peer-identity subnet-runtime)
                                       val-bootstrap
                                       {:timeout-ms 5000
                                        :on-message on-bridge-msg})]
                                (when (:ok? c)
                                  (reset! bridge-conn-atom c)
                                  (try
                                    (let [edge-id (:peer-identity subnet-runtime)
                                          edge-pk (or (:pubkey-hex edge-id) (:pubkey edge-id))
                                          edge-priv (:privkey-bytes edge-id)
                                          reg-env (mesh/wrap-agent-event
                                                   {:type :register-home-set
                                                    :callee edge-pk
                                                    :candidates [{:node-id "node1" :price 100}]
                                                    :price 100
                                                    :price-max 100
                                                    :epoch (long (or (infra/current-runtime-epoch subnet-runtime) 1))}
                                                   edge-pk edge-priv)]
                                      (light-node/send-all-envelopes! (:send-fn c) [(fressian/encode-wire reg-env)]))
                                    (catch Exception _ nil))
                                  c))
                              (catch Exception _ nil))))
        default-forwarder (when (and (nil? (:on-relay-forward config))
                                     (or (:validator-node subnet-runtime)
                                         (and (:peer-identity subnet-runtime)
                                              val-bootstrap)))
                            (fn [eff]
                              (.submit vthread-executor
                                       ^Runnable
                                       (fn []
                                         (try
                                           (let [raw-env (:envelope eff)
                                                 env (if (bytes? raw-env)
                                                       (try (fressian/decode-wire raw-env) (catch Exception _ raw-env))
                                                       raw-env)
                                                 edge-id (:peer-identity subnet-runtime)
                                                 edge-pk (or (:pubkey-hex edge-id) (:pubkey edge-id))
                                                 edge-priv (:privkey-bytes edge-id)
                                                 ev-type (when (map? env) (or (get-in env [:event :type]) (:type env)))
                                                 gossip-msg (when (map? env)
                                                              (if (= :receive-gossip ev-type)
                                                                (or (get-in env [:event :message]) (:message env))
                                                                (or (:message env) (get-in env [:event :message]))))
                                                 sub-id (or (when (map? env) (:subnet-id env))
                                                            (when (map? env) (get-in env [:event :subnet-id]))
                                                            "global")
                                                 _ (when-let [colocated-val (:validator-node subnet-runtime)]
                                                     (cond
                                                       gossip-msg
                                                       (let [sender-pk (or edge-pk
                                                                           (when (map? env) (:agent-pubkey env))
                                                                           (get-in colocated-val [:identity :pubkey-hex]))
                                                             gossip-ev {:type :receive-gossip
                                                                        :subnet-id sub-id
                                                                        :message gossip-msg
                                                                        :sender sender-pk
                                                                        :rng (java.util.Random.)}]
                                                         (when-let [net-in (get-in colocated-val [:shell-node :network-in])]
                                                           (async/put! net-in gossip-ev))
                                                         (when-let [acs (:agent-conns colocated-val)]
                                                           (mesh/forward-gossip-to-agents!
                                                            acs
                                                            (fressian/encode-wire {:type :receive-gossip
                                                                                   :subnet-id sub-id
                                                                                   :message gossip-msg})
                                                            nil)))

                                                       ;; BIP-026 S1.1 (B8): Forward valid wrap-agent-event receipts into consensus!
                                                       (and (map? env) (map? (:event env)) (keyword? (get-in env [:event :type])))
                                                       (let [unwrapped (try (mesh/unwrap-authenticated-agent-event env) (catch Exception _ nil))
                                                             inner-ev (if (:signature env) unwrapped (:event env))
                                                             sender-pk (when (map? inner-ev)
                                                                         (or (:sender inner-ev)
                                                                             (:agent-pubkey env)
                                                                             edge-pk
                                                                             (get-in colocated-val [:identity :pubkey-hex])))]
                                                         (when (map? inner-ev)
                                                           (when-let [net-in (get-in colocated-val [:shell-node :network-in])]
                                                             (async/put! net-in (assoc inner-ev :sender sender-pk)))))

                                                       :else
                                                       (swap! relay-atom update-in [:diagnostics :relay-forward-unrecognized-envelope] (fnil inc 0))))
                                                 payload-to-send (if (and edge-pk edge-priv gossip-msg)
                                                                   (let [rewrapped (mesh/wrap-agent-event
                                                                                    {:type :receive-gossip
                                                                                     :subnet-id sub-id
                                                                                     :message gossip-msg}
                                                                                    edge-pk edge-priv)]
                                                                     (fressian/encode-wire rewrapped))
                                                                   (:wire-bytes eff))
                                                 active-conn (when (and (:peer-identity subnet-runtime) val-bootstrap)
                                                               (or (when-let [c @bridge-conn-atom]
                                                                     (when (:ok? c) c))
                                                                   (connect-bridge!)))]
                                             (when active-conn
                                               (let [sent-res (light-node/send-all-envelopes! (:send-fn active-conn) [payload-to-send])]
                                                 (when-not (pos? (long (or (:sent sent-res) 0)))
                                                   (when-let [reconn (connect-bridge!)]
                                                     (light-node/send-all-envelopes! (:send-fn reconn) [payload-to-send]))))))
                                           (catch Exception _ nil))))))
        default-agent-forwarder (when (and (nil? (:on-agent-forward config))
                                           (:validator-node subnet-runtime))
                                  (fn [eff]
                                    (when-let [acs (get-in subnet-runtime [:validator-node :agent-conns])]
                                      (.submit vthread-executor
                                               ^Runnable
                                               (fn []
                                                 (try
                                                   (mesh/forward-relay-agent-effect! acs eff)
                                                   (catch Exception _ nil)))))))
        relay-chain-state-cache (or (:relay-chain-state-cache config) (atom {}))
        faucet-atom (or (:faucet-atom config) (atom (faucet/init-faucet-state (or (:faucet config) {}))))
        effective-config (cond-> (assoc config :relay-chain-state-cache relay-chain-state-cache :faucet-atom faucet-atom)
                           default-forwarder (assoc :on-relay-forward default-forwarder)
                           default-agent-forwarder (assoc :on-agent-forward default-agent-forwarder))
        bridge-enabled? (and (get-in config [:http :relay-validator-bridge?] true)
                             (:peer-identity subnet-runtime)
                             val-bootstrap)
        _ (when bridge-enabled?
            (.submit vthread-executor
                     ^Runnable
                     (fn []
                       (connect-bridge!))))
        limiter-atom (atom (dns-proto/init-limiter
                            {:capacity 100.0
                             :refill-per-sec 20.0
                             :monthly-egress-limit-bytes (get-in config [:http :monthly-egress-limit-bytes] 900000000)}))]
    (try
      (let [https-server (HttpsServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
            _ (.setHttpsConfigurator https-server (make-https-configurator (:ssl-context-atom tls-manager)))
            _ (.setExecutor https-server vthread-executor)
            _ (.createContext https-server "/" (make-port-443-handler effective-config shell-atom subnet-runtime limiter-atom forwarded-ips-atom relay-atom relay-waiters-atom))
            _ (.start https-server)
            internal-https-port (.getPort (.getAddress https-server))
            ingress-routes (build-ingress-routes effective-config val-bootstrap)
            zs (bip041/normalize-zone-sni-config effective-config)
            passthrough-ctx {:domain (:zone zs)
                             :sni-domain (:sni-domain zs)
                             :internal-https-port internal-https-port
                             :ingress-target (get-in config [:http :ingress-target])
                             :connect-targets (get-in config [:http :connect-targets])
                             :connect-routes (get-in config [:http :connect-routes])
                             :ufrag-routes (:ufrag-routes ingress-routes)
                             :sni-routes (merge (:sni-routes ingress-routes) (:sni-routes zs))
                             :peek-timeout-ms (get-in config [:http :peek-timeout-ms] 2000)
                             :forwarded-ips-atom forwarded-ips-atom
                             :shell-atom shell-atom
                             :vthread-executor vthread-executor}
            front-door-sock (doto (ServerSocket.)
                              (.setReuseAddress true)
                              (.bind (InetSocketAddress. ^String bind-ip https-port)))
            bound-https-port (.getLocalPort front-door-sock)
            _ (.submit vthread-executor
                       ^Runnable
                       (fn []
                         (while (not (.isClosed front-door-sock))
                           (try
                             (let [client (.accept front-door-sock)]
                               (.submit vthread-executor
                                        ^Runnable
                                        (fn [] (handle-passthrough-connection! client passthrough-ctx))))
                             (catch SocketException _ nil)
                             (catch Throwable t
                               (when-not (.isClosed front-door-sock)
                                 (infra/apply-shell-event! shell-atom {:type :diagnose :reason :https-accept-error :detail (.getMessage t)})))))))
            http-server (HttpServer/create (InetSocketAddress. ^String bind-ip http-port) 0)
            _ (.setExecutor http-server vthread-executor)
            _ (.createContext http-server "/" (make-port-80-handler effective-config subnet-runtime bound-https-port limiter-atom relay-atom relay-waiters-atom))
            _ (.start http-server)
            bound-http-port (.getPort (.getAddress http-server))
            close-resources! (fn [{:keys [front http https exec]}]
                               (when-let [c @bridge-conn-atom]
                                 (when-let [n (:node c)]
                                   (try (api/close! n) (catch Exception _ nil))))
                               (doseq [ws (vals @relay-waiters-atom)
                                       p ws]
                                 (try (deliver p :shutdown) (catch Exception _ nil)))
                               (reset! relay-waiters-atom {})
                               (reset! forwarded-ips-atom {})
                               (reset! relay-chain-state-cache {})
                               (when front (try (.close ^ServerSocket front) (catch Exception _ nil)))
                               (when http (try (.stop ^HttpServer http 0) (catch Exception _ nil)))
                               (when https (try (.stop ^HttpsServer https 0) (catch Exception _ nil)))
                               (when exec (try (.shutdownNow ^ExecutorService exec) (catch Exception _ nil))))
            resources {:front front-door-sock :http http-server :https https-server :exec vthread-executor}]
        (infra/apply-shell-event! shell-atom {:type :started :generation gen :resources resources})
        {:shell-atom shell-atom
         :state-root-atom state-root-atom
         :cas-retry-atom cas-retry-atom
         :http-server http-server
         :https-server https-server
         :front-door-sock front-door-sock
         :http-port bound-http-port
         :https-port bound-https-port
         :limiter-atom limiter-atom
         :relay-atom relay-atom
         :relay-waiters-atom relay-waiters-atom
         :faucet-atom faucet-atom
         :stop-fn (fn []
                    (infra/apply-shell-event! shell-atom {:type :stop} close-resources!))})
      (catch Exception e
        (infra/apply-shell-event! shell-atom {:type :failed :generation gen :error :http-bind-failed :detail (.getMessage e)})
        (throw e)))))

(defn stop-http-servers!
  "Stops HTTP and HTTPS servers and transitions lifecycle state to `:stopped`."
  [servers]
  (when-let [stop-fn (:stop-fn servers)]
    (stop-fn))
  servers)

(defn http-status
  "Returns generation-tagged HTTP shell lifecycle & diagnostic counters."
  [servers]
  (infra/shell-status-summary @(:shell-atom servers)))

;; =============================================================================
;; BIP-057 Phase 3 Dormant Enablement: 0600 Fsync WAL & Opt-In Gateway Init
;; =============================================================================

(defn load-service-gateway-wal-lines!
  "BIP-057 Phase 3 (`L1`): Reads persisted EDN lines from `<state-dir>/rpc-receipts.wal.edn`,
   returning `[]` when the file does not exist."
  [state-dir]
  (when (and (string? state-dir) (not (str/blank? state-dir)))
    (let [f (io/file state-dir "rpc-receipts.wal.edn")]
      (if (.exists f)
        (vec (str/split-lines (slurp f)))
        []))))

(defn append-service-gateway-wal-effects!
  "BIP-057 Phase 3 (`L1`): Persists every `:wal-append-fsync` effect in `effects` to
   `0600` (`rw-------`) `<state-dir>/rpc-receipts.wal.edn` and calls `FileChannel/.force(true)`
   (`fsync`) before returning. Fails closed loudly if `state-dir` is blank (Axiom M1)."
  [state-dir effects]
  (let [wal-recs (keep #(when (= :wal-append-fsync (:effect %)) (:record %)) effects)]
    (when (seq wal-recs)
      (when-not (and (string? state-dir) (not (str/blank? state-dir)))
        (throw (ex-info "Cannot persist service-gateway WAL: blank or missing state-dir"
                        {:error :service-gateway-wal-invalid-state-dir :state-dir state-dir})))
      (let [dir (io/file state-dir)
            _ (.mkdirs dir)
            f (io/file dir "rpc-receipts.wal.edn")
            p (.toPath f)
            perms (PosixFilePermissions/fromString "rw-------")
            _ (when-not (.exists f)
                (Files/createFile p (into-array java.nio.file.attribute.FileAttribute
                                                [(PosixFilePermissions/asFileAttribute perms)])))
            _ (try (Files/setPosixFilePermissions p perms) (catch Exception _ nil))
            payload (apply str (map #(str (pr-str %) "\n") wal-recs))
            buf (ByteBuffer/wrap (.getBytes payload StandardCharsets/UTF_8))]
        (with-open [ch (FileChannel/open p (into-array OpenOption [StandardOpenOption/CREATE
                                                                   StandardOpenOption/WRITE
                                                                   StandardOpenOption/APPEND]))]
          (while (.hasRemaining buf)
            (.write ch buf))
          (.force ch true))))))

(defn maybe-init-native-datalog-service-gateway!
  "BIP-057 Phase 3 (`L1`–`L3`): Opt-in native `:datalog-query` service gateway initializer.
   - Strictly **default-OFF**: returns `nil` (zero atoms, zero disk I/O) unless
     `:enable-datalog-service-gateway?` is explicitly `true`.
   - When explicitly enabled, fails closed on blank `:state-dir` or missing provider signing
     identity (`Axiom M1`/`L2`), replays `<state-dir>/rpc-receipts.wal.edn`, registers
     `core.datalog`, and surfaces `:boot-diagnostics` (`Nexus L1`)."
  [cfg ident]
  (let [pol (service-gw/resolve-native-datalog-gateway-policy cfg)]
    (when (:enabled? pol)
      (let [raw-sd (if (contains? cfg :state-dir) (:state-dir cfg) "data/infra")
            _ (when-not (and (string? raw-sd) (not (str/blank? raw-sd)))
                (throw (ex-info "Cannot enable service gateway: blank or invalid :state-dir"
                                {:error :service-gateway-invalid-state-dir :state-dir raw-sd})))
            prov-pk (or (:pubkey ident) (:pubkey-hex ident))
            prov-sk (or (:privkey ident) (:privkey-bytes ident) (:private ident))
            _ (when-not (and (string? prov-pk) (not (str/blank? prov-pk)) (some? prov-sk))
                (throw (ex-info "Cannot enable service gateway: missing provider signing key"
                                {:error :service-gateway-missing-provider-key})))
            wal-lines (load-service-gateway-wal-lines! raw-sd)
            gw-st (service-gw/init-native-datalog-gateway-state
                   {:provider-principal prov-pk
                    :signing-configured? true
                    :price-ech (:price-ech pol)
                    :settlement-mode (:settlement-mode pol)
                    :advertise? (:advertise? pol)
                    :wal-lines wal-lines
                    :now-ms (System/currentTimeMillis)})
            gw-atom (atom gw-st)
            gw-sign-fn (fn [msg-bytes] (crypto/sign prov-sk msg-bytes))
            wal-fn (fn [effects]
                     (append-service-gateway-wal-effects! raw-sd effects))]
        {:service-gateway-atom gw-atom
         :service-gateway-sign-fn gw-sign-fn
         :service-gateway-wal-fn wal-fn
         :boot-diagnostics (:boot-diagnostics gw-st)
         :policy pol}))))
