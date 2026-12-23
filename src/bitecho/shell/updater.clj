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
           [java.nio.charset StandardCharsets]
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
        (try
          (let [raw (edn/read-string (slurp f))]
            (or (deploy/parse-persisted-updater-policy raw)
                {:corrupt-fields [:unparseable]}))
          (catch Exception _
            {:corrupt-fields [:read-error]}))))))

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
          updater-root-atom (atom {:updater (deploy/init-light-updater-state
                                             (cond-> {:node-id (or node-id "jvm-node")
                                                      :artifact-role :jvm-jar
                                                      :current-version (or current-version config/version)
                                                      :current-cid cur-cid
                                                      :pointer-url pointer-url
                                                      :force-http? (boolean force-http?)
                                                      :prefer-manifest-first? (boolean prefer-manifest-first?)
                                                      :trusted-deploy-authorities eff-trusted
                                                      :pinned-version pinned-version
                                                      :poll-interval-ms poll-ms}
                                               (and (string? crl-url) (not (str/blank? crl-url))) (assoc :crl-url crl-url)
                                               (some? relay-origins) (assoc :relay-origins relay-origins)
                                               (some? last-applied-seq) (assoc :last-applied-seq last-applied-seq)
                                               (some? require-pqc-identity?) (assoc :require-pqc-identity? (boolean require-pqc-identity?))
                                               (some? enforce-deploy-quorum?) (assoc :enforce-deploy-quorum? (boolean enforce-deploy-quorum?))
                                               (some? deploy-channel) (assoc :deploy-channel deploy-channel)
                                               (some? deploy-grace-until-epoch) (assoc :deploy-grace-until-epoch deploy-grace-until-epoch)
                                               (some? max-config-seq-floor-jump) (assoc :max-config-seq-floor-jump max-config-seq-floor-jump)
                                               (seq revoked-deploy-authorities) (assoc :revoked-deploy-authorities (set revoked-deploy-authorities))
                                               (some? min-config-seq-floor) (assoc :min-config-seq-floor min-config-seq-floor)
                                               (some? persisted-pol) (assoc :persisted-policy persisted-pol)))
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
          dispatch!
          (fn dispatch! [ev]
            (let [effs (server-shared/step-atom-pair! updater-atom #(deploy/reduce-light-update-tick % ev))]
              (doseq [eff effs]
                (case (:effect eff)
                  :fetch-pointer
                  (let [gen (:generation eff)
                        res (fetch-bytes! client pointer-url 15000)]
                    (if (:ok? res)
                      (let [txt (String. ^bytes (:bytes res) StandardCharsets/UTF_8)
                            ptr (try (edn/read-string txt) (catch Exception _ nil))]
                        (if (map? ptr)
                          (do
                            (when (and (fn? on-verified-pointer)
                                       (:ok? (deploy/verify-config-pointer
                                              {:trusted-deploy-authorities eff-trusted}
                                              ptr {:check-seq? false})))
                              (try (on-verified-pointer ptr) (catch Exception _ nil)))
                            (dispatch! (cond-> {:type :pointer-seen
                                                :pointer ptr
                                                :pointer-url pointer-url
                                                :mesh-connected? (boolean (and mesh-connected-fn (mesh-connected-fn)))
                                                :generation gen}
                                         (integer? (read-epoch)) (assoc :epoch (read-epoch)))))
                          (emit! {"event" "auto-update-diagnose" "reason" "malformed-pointer-edn"})))
                      (emit! {"event" "auto-update-diagnose" "reason" "fetch-pointer-failed" "error" (:error res)})))

                  :fetch-crl
                  (let [gen (:generation eff)
                        from-poll? (boolean (:from-poll? eff))
                        fetch-url (:crl-url eff)
                        cur-ep (read-epoch)
                        res (when (and (string? fetch-url) (not (str/blank? fetch-url)))
                              (fetch-bytes! client fetch-url 15000))]
                    (cond
                      (and (:ok? res) (bytes? (:bytes res)))
                      (let [txt (String. ^bytes (:bytes res) StandardCharsets/UTF_8)
                            crl (try (edn/read-string txt) (catch Exception _ nil))]
                        (if (map? crl)
                          (dispatch! (cond-> {:type :apply-crl
                                              :crl crl
                                              :from-poll? from-poll?
                                              :generation gen}
                                       (some? cur-ep) (assoc :epoch cur-ep)))
                          (do
                            (emit! {"event" "auto-update-diagnose" "reason" "malformed-crl-edn" "url" fetch-url})
                            (dispatch! (cond-> {:type :crl-fetch-failed
                                                :reason :malformed-crl-edn
                                                :url fetch-url
                                                :from-poll? from-poll?
                                                :generation gen}
                                         (some? cur-ep) (assoc :epoch cur-ep))))))

                      :else
                      (do
                        (emit! {"event" "auto-update-diagnose"
                                "reason" "fetch-crl-failed"
                                "url" fetch-url
                                "error" (:error res)})
                        (dispatch! (cond-> {:type :crl-fetch-failed
                                            :reason (or (:error res) :fetch-crl-failed)
                                            :url fetch-url
                                            :from-poll? from-poll?
                                            :generation gen}
                                     (some? cur-ep) (assoc :epoch cur-ep))))))

                  :persist-updater-policy
                  (when-not (persist-updater-policy-jvm! state-dir (:policy eff))
                    (emit! {"event" "auto-update-diagnose" "reason" "persist-updater-policy-failed"}))

                  :fetch-bundle-mesh-chunks
                  (let [gen (:generation eff)
                        cid (:cid eff)]
                    (if (fn? mesh-chunk-fetch-fn)
                      (let [mres (try
                                   (mesh-chunk-fetch-fn cid eff)
                                   (catch Exception e
                                     {:ok? false :reason (.getMessage e)}))]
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
                                  :generation gen})))

                  :schedule-http-retry
                  (let [gen (:generation eff)
                        delay-ms (max 100 (long (or (:delay-ms eff) 1000)))]
                    (.schedule exec
                               ^Runnable (fn []
                                           (try
                                             (dispatch! {:type :http-retry-timer-fired :generation gen})
                                             (catch Exception _ nil)))
                               delay-ms
                               TimeUnit/MILLISECONDS))

                  :fetch-bundle-blob
                  (let [gen (:generation eff)
                        cid (:cid eff)
                        range-vec (:range eff)
                        blob-url (or (:url eff) (deploy/build-blob-fetch-url pointer-url cid))
                        timeout-ms (if range-vec 15000 30000)
                        res (fetch-bytes! client blob-url timeout-ms {:range range-vec})]
                    (cond
                      (and range-vec (:ok? res) (= 206 (:status res)))
                      (if-let [cr (deploy/parse-content-range (:content-range res))]
                        (dispatch! {:type :http-range-chunk-fetched
                                    :status 206
                                    :start (:start cr)
                                    :end (:end cr)
                                    :total-bytes (:total-bytes cr)
                                    :bytes (:bytes res)
                                    :etag (:etag res)
                                    :generation gen})
                        (dispatch! {:type :blob-fetch-failed
                                    :cid cid
                                    :status 206
                                    :reason :malformed-content-range
                                    :generation gen}))

                      (and range-vec (:ok? res) (= 200 (:status res)))
                      (do
                        (reset! staged-bytes-atom (:bytes res))
                        (dispatch! {:type :http-range-chunk-fetched
                                    :status 200
                                    :bytes (:bytes res)
                                    :generation gen}))

                      (:ok? res)
                      (do
                        (reset! staged-bytes-atom (:bytes res))
                        (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes res) :generation gen}))

                      :else
                      (do
                        (emit! {"event" "auto-update-diagnose" "reason" "fetch-bundle-blob-failed" "cid" cid "status" (:status res) "error" (:error res)})
                        (dispatch! (cond-> {:type :blob-fetch-failed
                                            :cid cid
                                            :status (:status res)
                                            :reason (or (:error res) :http-fetch-failed)
                                            :aborted-mid-body? (true? (:aborted-mid-body? res))
                                            :received-bytes (long (or (:received-bytes res) 0))
                                            :generation gen}
                                     (:total-bytes res) (assoc :total-bytes (:total-bytes res))
                                     (:partial-bytes res) (assoc :partial-bytes (:partial-bytes res))
                                     (:etag res) (assoc :etag (:etag res)))))))

                  :stage-light-bundle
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
                          (emit! {"event" "auto-update-diagnose" "reason" "stage-write-failed" "detail" (.getMessage e)})))))

                  :atomic-swap-and-restart-light-node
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
                            (dispatch! {:type :health-check-result :healthy? false :generation gen}))))))

                  :restore-lkg-light-bundle
                  (do
                    (when-let [^Path tmp-p @staged-path-atom]
                      (try (Files/deleteIfExists tmp-p) (catch Exception _ nil)))
                    (emit! {"event" "auto-update-rolled-back" "lkg_version" (:lkg-version eff) "lkg_cid" (:lkg-cid eff)}))

                  :diagnose
                  (emit! {"event" "auto-update-diagnose" "reason" (name (or (:reason eff) :unknown))})

                  :obs-record
                  (emit! {"event" "auto-update-obs" "transition" (name (or (get-in eff [:record :data :transition]) :unknown))})

                  nil))))]
      (.scheduleAtFixedRate exec
                            ^Runnable (fn [] (try (dispatch! {:type :poll-tick}) (catch Exception _ nil)))
                            15000
                            poll-ms
                            TimeUnit/MILLISECONDS)
      (fn []
        (.shutdownNow exec)))))
