(ns bitecho.shell.updater
  "JVM P-UPD-1 Self-Update Boundary Shell (D40.2).
   Shared across JVM light nodes (`bitecho.shell.light-node`) and JVM full/infra nodes
   (`bitecho.main`), delegating all pointer verification, monotonic version checks,
   SHA-256 == CID checks, pin-version opt-out, stale-generation guards, and LKG rollback
   decisions to pure `.cljc` `bitecho.deploy.core/reduce-light-update-tick`."
  (:require [bitecho.config :as config]
            [bitecho.deploy.core :as deploy]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state.root :as state-root]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import [java.io ByteArrayOutputStream InputStream]
           [java.net URI]
           [java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers]
           [java.nio.file CopyOption Files Path StandardCopyOption]
           [java.time Duration]
           [java.util.concurrent Executors ScheduledExecutorService TimeUnit]))

(defn- current-jar-path
  "Returns the Path of the currently executing uberjar, or nil when running from source."
  []
  (try
    (let [loc (-> (class (fn [])) .getProtectionDomain .getCodeSource .getLocation)
          p (when loc (Path/of (.toURI loc)))]
      (when (and p (str/ends-with? (str p) ".jar") (Files/isRegularFile p (into-array java.nio.file.LinkOption [])))
        p))
    (catch Exception _ nil)))

(defn- file-sha256-hex
  [^Path p]
  (when (and p (Files/isRegularFile p (into-array java.nio.file.LinkOption [])))
    (try
      (deploy/sha256-hex (Files/readAllBytes p))
      (catch Exception _ nil))))

(defn- fetch-bytes!
  "Fetches raw bytes from `url-str` over HTTP/HTTPS, streaming via `InputStream` into a
   `ByteArrayOutputStream` so mid-body `IOException`/premature EOF preserves already-received
   `:partial-bytes` for `206 Range` resume (BIP-022 Stage D.1 F5)."
  ([^HttpClient client ^String url-str timeout-ms]
   (fetch-bytes! client url-str timeout-ms nil))
  ([^HttpClient client ^String url-str timeout-ms {:keys [range]}]
   (try
     (let [b (-> (HttpRequest/newBuilder (URI/create url-str))
                 (.timeout (Duration/ofMillis (long (or timeout-ms 15000))))
                 (.header "Accept-Encoding" "identity")
                 (.GET))
           _ (when (and (vector? range) (= 2 (count range)))
               (.header b "Range" (str "bytes=" (first range) "-" (second range))))
           req (.build b)
           resp (.send client req (HttpResponse$BodyHandlers/ofInputStream))
           status (.statusCode resp)
           hdrs (.headers resp)
           cl-str (.orElse (.firstValue hdrs "content-length") nil)
           expected-len (when cl-str
                          (try (Long/parseLong (str/trim cl-str)) (catch Exception _ nil)))
           cr-str (.orElse (.firstValue hdrs "content-range") nil)
           etag (.orElse (.firstValue hdrs "etag") nil)
           baos (ByteArrayOutputStream.)]
       (try
         (with-open [^InputStream is (.body resp)]
           (let [buf (byte-array 16384)]
             (loop []
               (let [n (.read is buf)]
                 (when (pos? n)
                   (.write baos buf 0 n)
                   (recur))))))
         (let [body (.toByteArray baos)
               actual-len (alength body)]
           (if (and (>= status 200) (< status 300) expected-len (< actual-len expected-len))
             {:ok? false
              :status status
              :aborted-mid-body? true
              :received-bytes actual-len
              :total-bytes expected-len
              :partial-bytes (when (pos? actual-len) body)
              :etag etag
              :error "truncated-body"}
             {:ok? (and (>= status 200) (< status 300))
              :status status
              :bytes body
              :content-range cr-str
              :etag etag
              :total-bytes expected-len}))
         (catch Exception e
           (let [partial-bs (.toByteArray baos)
                 n (alength partial-bs)]
             {:ok? false
              :status status
              :aborted-mid-body? (or (pos? n)
                                     (boolean (and (.getMessage e)
                                                   (or (str/includes? (str/lower-case (.getMessage e)) "eof")
                                                       (str/includes? (str/lower-case (.getMessage e)) "reset")
                                                       (str/includes? (str/lower-case (.getMessage e)) "aborted")))))
              :received-bytes n
              :total-bytes expected-len
              :partial-bytes (when (pos? n) partial-bs)
              :etag etag
              :error (or (.getMessage e) (str e))}))))
     (catch Exception e
       {:ok? false
        :status 500
        :aborted-mid-body? (boolean (and (.getMessage e)
                                         (or (str/includes? (str/lower-case (.getMessage e)) "eof")
                                             (str/includes? (str/lower-case (.getMessage e)) "reset")
                                             (str/includes? (str/lower-case (.getMessage e)) "aborted"))))
        :error (or (.getMessage e) (str e))}))))

(defn resolve-boot-trusted-root-manifest
  "Resolves JVM boot `:trusted-root-anchors` manifest from explicit option, config/env path,
   classpath resource, repo `resources/trusted-root-anchors.edn`, or compile-time embedded carrier."
  [opts]
  (let [explicit-path (or (:trusted-root-manifest-path opts)
                          (System/getenv "BITECHO_TRUSTED_ROOT_MANIFEST"))
        lkg-cand (or (:lkg-path opts)
                     (when-let [jp (:jar-path opts)] (str jp ".lkg"))
                     (when-let [sd (:state-dir opts)] (str (io/file sd "bitecho.jar.lkg"))))
        has-lkg? (boolean (and lkg-cand (.exists (io/file (str lkg-cand)))))
        parse-edn-file (fn [src]
                         (try
                           (edn/read-string (slurp src))
                           (catch Exception _ nil)))]
    (cond
      (contains? opts :trusted-root-manifest)
      {:source :config :manifest (:trusted-root-manifest opts) :has-lkg? has-lkg?}

      (and (string? explicit-path) (not (str/blank? explicit-path)))
      (let [f (io/file explicit-path)]
        {:source :override
         :manifest (when (.exists f) (parse-edn-file f))
         :has-lkg? has-lkg?})

      :else
      (let [res (io/resource "trusted-root-anchors.edn")
            disk-f (io/file "resources/trusted-root-anchors.edn")]
        (cond
          res {:source :classpath :manifest (parse-edn-file res) :has-lkg? has-lkg?}
          (.exists disk-f) {:source :disk :manifest (parse-edn-file disk-f) :has-lkg? has-lkg?}
          :else {:source :bundled :manifest state-root/bundled-trusted-root-manifest :has-lkg? has-lkg?})))))

(defn verify-boot-trusted-root!
  "Verifies `:trusted-root-anchors` at JVM boot (`W2.1`), failing closed with counted
   `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and safe `.lkg` retention."
  ([] (verify-boot-trusted-root! {}))
  ([opts]
   (let [{:keys [source manifest has-lkg?]} (resolve-boot-trusted-root-manifest opts)
         exp-dig (or (:expected-trust-root-digest opts)
                     (:expected-digest opts)
                     (let [ev (System/getenv "BITECHO_TRUSTED_ROOT_EXPECTED_DIGEST")]
                       (when (and (string? ev) (not (str/blank? ev))) ev)))
         allow-ovr? (boolean (or (:allow-unpinned-override? opts)
                                 (= "1" (System/getenv "BITECHO_ALLOW_UNPINNED_TRUSTED_ROOT_OVERRIDE"))))
         res (state-root/verify-boot-trusted-root
              manifest
              (cond-> {:source source
                       :has-lkg? has-lkg?
                       :allow-unpinned-override? allow-ovr?}
                exp-dig (assoc :expected-digest exp-dig)
                (:commercial-operators opts) (assoc :commercial-operators (:commercial-operators opts))))]
     (when (:unpinned-override? res)
       (binding [*out* *err*]
         (println (str "{\"event\":\"boot-diagnose\",\"reason\":\"trusted-root-unpinned-override-active\",\"source\":\""
                       (name source) "\",\"digest\":\"" (:digest res) "\"}"))))
     res)))

(defn read-jar-trusted-root-manifest
  "Reads `trusted-root-anchors.edn` from a staged JVM uberjar BEFORE swapping active JAR on disk."
  [^Path jar-path]
  (when jar-path
    (try
      (with-open [jf (java.util.jar.JarFile. (.toFile jar-path))]
        (when-let [entry (or (.getJarEntry jf "trusted-root-anchors.edn")
                             (.getJarEntry jf "resources/trusted-root-anchors.edn"))]
          (with-open [is (.getInputStream jf entry)]
            (let [parsed (edn/read-string (slurp is :encoding "UTF-8"))]
              (when (map? parsed) parsed)))))
      (catch Exception _ nil))))

(defn verify-staged-jar-trust-root
  "Pre-swap P-UPD-1 gate on a staged JVM JAR (`W2.1`). Reads `trusted-root-anchors.edn` from
   the staged JAR without executing untrusted JAR code and enforces `verify-pupd1-trust-root-update`."
  ([^Path staged-jar]
   (verify-staged-jar-trust-root staged-jar {}))
  ([^Path staged-jar {:keys [active-manifest commercial-operators expected-digest
                             elapsed-days-since-pin elapsed-epochs-since-pin]}]
   (let [cur-m (or active-manifest
                   (:manifest (verify-boot-trusted-root! {}))
                   state-root/bundled-trusted-root-manifest)
         incoming-m (read-jar-trusted-root-manifest staged-jar)]
     (state-root/plan-pupd1-pre-swap-trust-root-check
      cur-m
      incoming-m
      (cond-> {}
        expected-digest (assoc :expected-digest expected-digest)
        commercial-operators (assoc :commercial-operators commercial-operators)
        elapsed-days-since-pin (assoc :elapsed-days-since-pin elapsed-days-since-pin)
        elapsed-epochs-since-pin (assoc :elapsed-epochs-since-pin elapsed-epochs-since-pin))))))

(defn- verify-staged-jar!
  "Pre-swap health & P-UPD-1 trust-root gate (`W2.1`): validates incoming JAR `trusted-root-anchors.edn`
   via `plan-pupd1-pre-swap-trust-root-check` BEFORE spawning `java -jar <staged-jar> light-node --help`
   with a 15s timeout."
  [^Path staged-jar]
  (let [tr-res (verify-staged-jar-trust-root staged-jar {})]
    (if-not (:ok? tr-res)
      (do
        (binding [*out* *err*]
          (println (str "{\"event\":\"auto-update-diagnose\",\"reason\":\""
                        (name (or (:error tr-res) :pupd1-trust-root-mismatch))
                        "\",\"preserve_active\":true,\"preserve_lkg\":true}")))
        false)
      (try
        (let [java-bin (str (System/getProperty "java.home") "/bin/java")
              pb (ProcessBuilder. ^java.util.List [java-bin "-jar" (str staged-jar) "light-node" "--help"])
              _ (.redirectErrorStream pb true)
              proc (.start pb)
              finished? (.waitFor proc 15 TimeUnit/SECONDS)]
          (if finished?
            (zero? (.exitValue proc))
            (do
              (.destroyForcibly proc)
              false)))
        (catch Exception _ false)))))

(defn- load-persisted-updater-policy-jvm
  [state-dir]
  (when (and (string? state-dir) (not (str/blank? state-dir)))
    (let [f (io/file state-dir "updater-policy.edn")]
      (when (.exists f)
        (deploy/parse-persisted-updater-policy-str (try (slurp f) (catch Exception _ "{:unclosed")))))))

(defn- persist-updater-policy-jvm!
  [state-dir policy]
  (when (and (string? state-dir) (not (str/blank? state-dir)) (map? policy))
    (try
      (let [dir (io/file state-dir)
            _ (.mkdirs dir)
            target (io/file dir "updater-policy.edn")
            tmp (io/file dir "updater-policy.edn.tmp")]
        (spit tmp (pr-str policy))
        (try
          (Files/move (.toPath tmp) (.toPath target)
                      (into-array CopyOption [StandardCopyOption/REPLACE_EXISTING StandardCopyOption/ATOMIC_MOVE]))
          (catch Exception _
            (Files/move (.toPath tmp) (.toPath target)
                        (into-array CopyOption [StandardCopyOption/REPLACE_EXISTING]))))
        true)
      (catch Exception _ false))))

(defn start-jvm-auto-updater!
  "Starts a background daemon `ScheduledExecutorService` polling `pointer-url` (and optional `crl-url`)
   via `deploy/reduce-light-update-tick` (`:artifact-role :jvm-jar`).
   Persists applied CRL/floor policy atomically to `<state-dir>/updater-policy.edn` across restarts.
   Returns a zero-arg stop function, or nil when `pointer-url` is blank."
  [{:keys [node-id pointer-url crl-url state-dir poll-interval-ms current-version pinned-version
           trusted-deploy-authorities last-applied-seq force-http? prefer-manifest-first? relay-origins
           require-pqc-identity? enforce-deploy-quorum? deploy-channel
           deploy-grace-until-epoch max-config-seq-floor-jump
           revoked-deploy-authorities min-config-seq-floor current-epoch-fn
           on-event on-verified-pointer stop-node-fn! mesh-connected-fn mesh-chunk-fetch-fn]}]
  (when (and (string? pointer-url) (not (str/blank? pointer-url)))
    (let [jar-path (current-jar-path)
          cur-cid (file-sha256-hex jar-path)
          poll-ms (max 5000 (long (or poll-interval-ms 60000)))
          client (-> (HttpClient/newBuilder)
                     (.connectTimeout (Duration/ofSeconds 10))
                     (.build))
          eff-trusted (if (some? trusted-deploy-authorities)
                        (set trusted-deploy-authorities)
                        config/default-trusted-deploy-authorities)
          persisted-pol (load-persisted-updater-policy-jvm state-dir)
          read-epoch (fn [] (when (fn? current-epoch-fn)
                              (try
                                (let [ep (current-epoch-fn)]
                                  (when (and (integer? ep) (pos? ep)) ep))
                                (catch Exception _ nil))))
          init-cfg (deploy/build-updater-init-config
                    {:node-id (or node-id "jvm-node")
                     :artifact-role :jvm-jar
                     :current-version (or current-version config/version)
                     :current-cid cur-cid
                     :pointer-url pointer-url
                     :force-http? force-http?
                     :prefer-manifest-first? (boolean prefer-manifest-first?)
                     :trusted-deploy-authorities eff-trusted
                     :pinned-version pinned-version
                     :poll-interval-ms poll-ms
                     :crl-url crl-url
                     :relay-origins relay-origins
                     :last-applied-seq last-applied-seq
                     :require-pqc-identity? require-pqc-identity?
                     :enforce-deploy-quorum? enforce-deploy-quorum?
                     :deploy-channel deploy-channel
                     :deploy-grace-until-epoch deploy-grace-until-epoch
                     :max-config-seq-floor-jump max-config-seq-floor-jump
                     :revoked-deploy-authorities revoked-deploy-authorities
                     :min-config-seq-floor min-config-seq-floor
                     :persisted-policy persisted-pol})
          updater-root-atom (atom {:updater (deploy/init-light-updater-state init-cfg)
                                   :staged-bytes nil
                                   :staged-path nil})
          updater-atom (server-shared/make-atom-cursor updater-root-atom [:updater])
          staged-bytes-atom (server-shared/make-atom-cursor updater-root-atom [:staged-bytes])
          staged-path-atom (server-shared/make-atom-cursor updater-root-atom [:staged-path])
          emit! (fn [m] (when on-event (try (on-event m) (catch Exception _ nil))))
          ^ScheduledExecutorService exec
          (Executors/newSingleThreadScheduledExecutor
           (reify java.util.concurrent.ThreadFactory
             (newThread [_ r]
               (doto (Thread. r "bitecho-jvm-auto-updater")
                 (.setDaemon true)))))
          updater-io
          {:pointer-url pointer-url
           :trusted-deploy-authorities eff-trusted
           :read-epoch read-epoch
           :mesh-connected? #(boolean (and mesh-connected-fn (mesh-connected-fn)))
           :fetch-http! (fn [url {:keys [timeout-ms range]} cb]
                          (cb (fetch-bytes! client url timeout-ms {:range range})))
           :on-pointer-ok! (fn [{:keys [pointer verified-config-pointer?]}]
                             (when (and (fn? on-verified-pointer) verified-config-pointer?)
                               (try (on-verified-pointer pointer) (catch Exception _ nil))))
           :on-pointer-error! (fn [{:keys [reason error]}]
                                (emit! (cond-> {"event" "auto-update-diagnose" "reason" (name reason)}
                                         (some? error) (assoc "error" error))))
           :on-crl-error! (fn [{:keys [reason url error]}]
                            (emit! (cond-> {"event" "auto-update-diagnose" "reason" (name reason) "url" url}
                                     (some? error) (assoc "error" error))))
           :persist-policy! (fn [pol]
                              (when-not (persist-updater-policy-jvm! state-dir pol)
                                (emit! {"event" "auto-update-diagnose" "reason" "persist-updater-policy-failed"})))
           :fetch-mesh-chunks! (fn [eff dispatch!]
                                 (let [gen (:generation eff)
                                       cid (:cid eff)]
                                   (if (fn? mesh-chunk-fetch-fn)
                                     (let [mres (try (mesh-chunk-fetch-fn cid eff)
                                                     (catch Exception e {:ok? false :reason (.getMessage e)}))]
                                       (if (and (:ok? mres) (bytes? (:bytes mres)))
                                         (do
                                           (reset! staged-bytes-atom (:bytes mres))
                                           (dispatch! {:type :blob-fetched
                                                       :cid cid
                                                       :bytes (:bytes mres)
                                                       :source (or (:source mres) :mesh)
                                                       :generation gen}))
                                         (dispatch! {:type :mesh-fetch-failed
                                                     :cid cid
                                                     :reason (or (:reason mres) (:error mres) :mesh-chunk-fetch-failed)
                                                     :generation gen})))
                                     (dispatch! {:type :mesh-fetch-failed
                                                 :cid cid
                                                 :reason :mesh-chunk-unavailable-jvm
                                                 :generation gen}))))
           :schedule-retry! (fn [delay-ms f]
                              (.schedule exec ^Runnable (fn [] (try (f) (catch Exception _ nil)))
                                         (long delay-ms) TimeUnit/MILLISECONDS))
           :set-staged-bytes! #(reset! staged-bytes-atom %)
           :on-blob-error! (fn [{:keys [cid status error]}]
                             (emit! {"event" "auto-update-diagnose" "reason" "fetch-bundle-blob-failed"
                                     "cid" cid "status" status "error" error}))
           :stage-bundle! (fn [eff]
                            (let [bs (or (:bytes eff) @staged-bytes-atom)]
                              (when (and jar-path bs)
                                (reset! staged-bytes-atom bs)
                                (try
                                  (let [dir (.getParent ^Path jar-path)
                                        cid8 (subs (str (:cid eff)) 0 (min 8 (count (str (:cid eff)))))
                                        tmp-p (.resolve dir (str ".bitecho-update-" cid8 ".jar.tmp"))]
                                    (Files/write tmp-p ^bytes bs (into-array java.nio.file.OpenOption []))
                                    (reset! staged-path-atom tmp-p))
                                  (catch Exception e
                                    (emit! {"event" "auto-update-diagnose" "reason" "stage-write-failed" "detail" (.getMessage e)}))))))
           :atomic-swap! (fn [eff dispatch!]
                           (let [gen (:generation eff)
                                 cid (:cid eff)
                                 ^Path tmp-p @staged-path-atom]
                             (when (and jar-path tmp-p)
                               (if-not (verify-staged-jar! tmp-p)
                                 (dispatch! {:type :health-check-result :healthy? false :generation gen})
                                 (try
                                   (let [lkg-p (Path/of (str jar-path ".lkg") (into-array String []))]
                                     (Files/copy ^Path jar-path lkg-p (into-array java.nio.file.CopyOption [StandardCopyOption/REPLACE_EXISTING]))
                                     (Files/move tmp-p ^Path jar-path (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))
                                     (emit! {"event" "auto-update-applied" "cid" cid "restarting" true})
                                     (when stop-node-fn! (try (stop-node-fn!) (catch Exception _ nil)))
                                     (System/exit 0))
                                   (catch Exception e
                                     (emit! {"event" "auto-update-diagnose" "reason" "atomic-swap-failed" "detail" (.getMessage e)})
                                     (dispatch! {:type :health-check-result :healthy? false :generation gen})))))))
           :restore-lkg! (fn [eff]
                           (when-let [^Path tmp-p @staged-path-atom]
                             (try (Files/deleteIfExists tmp-p) (catch Exception _ nil)))
                           (emit! {"event" "auto-update-rolled-back" "lkg_version" (:lkg-version eff) "lkg_cid" (:lkg-cid eff)}))
           :on-diagnose! (fn [eff] (emit! {"event" "auto-update-diagnose" "reason" (name (or (:reason eff) :unknown))}))
           :on-obs-record! (fn [eff] (emit! {"event" "auto-update-obs" "transition" (name (or (get-in eff [:record :data :transition]) :unknown))}))}
          dispatch!
          (fn dispatch! [ev]
            (let [effs (server-shared/step-atom-pair! updater-atom #(deploy/reduce-light-update-tick % ev))]
              (doseq [eff effs]
                (deploy/dispatch-updater-effect! eff updater-io dispatch!))))]
      (.scheduleAtFixedRate exec
                            ^Runnable (fn [] (try (dispatch! {:type :poll-tick}) (catch Exception _ nil)))
                            15000
                            poll-ms
                            TimeUnit/MILLISECONDS)
      (fn []
        (.shutdownNow exec)))))
