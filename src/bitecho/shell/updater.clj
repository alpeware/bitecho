(ns bitecho.shell.updater
  "JVM P-UPD-1 Self-Update Boundary Shell (D40.2).
   Shared across JVM light nodes (`bitecho.shell.light-node`) and JVM full/infra nodes
   (`bitecho.main`), delegating all pointer verification, monotonic version checks,
   SHA-256 == CID checks, pin-version opt-out, stale-generation guards, and LKG rollback
   decisions to pure `.cljc` `bitecho.deploy.core/reduce-light-update-tick`."
  (:require [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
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

(def ^:private no-link-opts (into-array java.nio.file.LinkOption []))
(def ^:private no-open-opts (into-array java.nio.file.OpenOption []))
(def ^:private copy-replace-opts (into-array CopyOption [StandardCopyOption/REPLACE_EXISTING]))
(def ^:private move-atomic-opts (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE StandardCopyOption/REPLACE_EXISTING]))

(defn- try-or [f fallback]
  (try (f) (catch Exception _ fallback)))

(defn- aborted-err? [^Exception e]
  (when-let [m (.getMessage e)]
    (let [lm (str/lower-case m)]
      (boolean (or (str/includes? lm "eof") (str/includes? lm "reset") (str/includes? lm "aborted"))))))

(defn- current-jar-path
  "Returns the Path of the currently executing uberjar, or nil when running from source."
  []
  (try-or
   #(let [loc (-> (class (fn [])) .getProtectionDomain .getCodeSource .getLocation)
          p (when loc (Path/of (.toURI loc)))]
      (when (and p (str/ends-with? (str p) ".jar") (Files/isRegularFile p no-link-opts))
        p))
   nil))

(defn- file-sha256-hex
  [^Path p]
  (when (and p (Files/isRegularFile p no-link-opts))
    (try-or #(crypto/sha256-hex (Files/readAllBytes p)) nil)))

(defn- fetch-bytes!
  "Fetches raw bytes from `url-str` over HTTP/HTTPS, streaming via `InputStream` into a
   `ByteArrayOutputStream` so mid-body `IOException`/premature EOF preserves already-received
   `:partial-bytes` for `206 Range` resume (BIP-022 Stage D.1 F5)."
  ([^HttpClient client ^String url-str timeout-ms] (fetch-bytes! client url-str timeout-ms nil))
  ([^HttpClient client ^String url-str timeout-ms {:keys [range]}]
   (try
     (let [b (-> (HttpRequest/newBuilder (URI/create url-str))
                 (.timeout (Duration/ofMillis (long (or timeout-ms 15000))))
                 (.header "Accept-Encoding" "identity")
                 (.GET))
           _ (when (and (vector? range) (= 2 (count range)))
               (.header b "Range" (str "bytes=" (first range) "-" (second range))))
           resp (.send client (.build b) (HttpResponse$BodyHandlers/ofInputStream))
           status (.statusCode resp)
           hdrs (.headers resp)
           hdr #(.orElse (.firstValue hdrs %) nil)
           expected-len (when-let [s (hdr "content-length")] (try-or #(Long/parseLong (str/trim s)) nil))
           cr-str (hdr "content-range")
           etag (hdr "etag")
           baos (ByteArrayOutputStream.)]
       (try
         (with-open [^InputStream is (.body resp)] (io/copy is baos))
         (let [body (.toByteArray baos)
               n (alength body)
               ok? (<= 200 status 299)]
           (if (and ok? expected-len (< n expected-len))
             {:ok? false :status status :aborted-mid-body? true :received-bytes n
              :total-bytes expected-len :partial-bytes (when (pos? n) body) :etag etag :error "truncated-body"}
             {:ok? ok? :status status :bytes body :content-range cr-str :etag etag :total-bytes expected-len}))
         (catch Exception e
           (let [partial-bs (.toByteArray baos)
                 n (alength partial-bs)]
             {:ok? false :status status :aborted-mid-body? (or (pos? n) (boolean (aborted-err? e)))
              :received-bytes n :total-bytes expected-len :partial-bytes (when (pos? n) partial-bs)
              :etag etag :error (or (.getMessage e) (str e))}))))
     (catch Exception e
       {:ok? false :status 500 :aborted-mid-body? (boolean (aborted-err? e))
        :error (or (.getMessage e) (str e))}))))

(defn resolve-boot-trusted-root-manifest
  "Resolves JVM boot `:trusted-root-anchors` manifest from explicit option, config/env path,
   classpath resource, repo `resources/trusted-root-anchors.edn`, or compile-time embedded carrier."
  [opts]
  (let [explicit-path (or (:trusted-root-manifest-path opts) (System/getenv "BITECHO_TRUSTED_ROOT_MANIFEST"))
        lkg-cand (or (:lkg-path opts) (some-> (:jar-path opts) (str ".lkg"))
                     (some-> (:state-dir opts) (io/file "bitecho.jar.lkg") str))
        has-lkg? (boolean (and lkg-cand (.exists (io/file (str lkg-cand)))))
        read-edn #(try-or (fn [] (edn/read-string (slurp %))) nil)]
    (cond
      (contains? opts :trusted-root-manifest)
      {:source :config :manifest (:trusted-root-manifest opts) :has-lkg? has-lkg?}

      (and (string? explicit-path) (not (str/blank? explicit-path)))
      (let [f (io/file explicit-path)]
        {:source :override :manifest (when (.exists f) (read-edn f)) :has-lkg? has-lkg?})

      :else
      (let [res (io/resource "trusted-root-anchors.edn")
            disk-f (io/file "resources/trusted-root-anchors.edn")]
        (cond
          res {:source :classpath :manifest (read-edn res) :has-lkg? has-lkg?}
          (.exists disk-f) {:source :disk :manifest (read-edn disk-f) :has-lkg? has-lkg?}
          :else {:source :bundled :manifest state-root/bundled-trusted-root-manifest :has-lkg? has-lkg?})))))

(defn verify-boot-trusted-root!
  "Verifies `:trusted-root-anchors` at JVM boot (`W2.1`), failing closed with counted
   `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and safe `.lkg` retention."
  ([] (verify-boot-trusted-root! {}))
  ([opts]
   (let [{:keys [source manifest has-lkg?]} (resolve-boot-trusted-root-manifest opts)
         ev (System/getenv "BITECHO_TRUSTED_ROOT_EXPECTED_DIGEST")
         exp-dig (or (:expected-trust-root-digest opts) (:expected-digest opts) (when (schema/non-blank-str? ev) ev))
         allow-ovr? (boolean (or (:allow-unpinned-override? opts)
                                 (= "1" (System/getenv "BITECHO_ALLOW_UNPINNED_TRUSTED_ROOT_OVERRIDE"))))
         res (state-root/verify-boot-trusted-root
              manifest
              (cond-> {:source source :has-lkg? has-lkg? :allow-unpinned-override? allow-ovr?}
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
    (try-or
     #(with-open [jf (java.util.jar.JarFile. (.toFile jar-path))]
        (when-let [entry (or (.getJarEntry jf "trusted-root-anchors.edn")
                             (.getJarEntry jf "resources/trusted-root-anchors.edn"))]
          (with-open [is (.getInputStream jf entry)]
            (let [parsed (edn/read-string (slurp is :encoding "UTF-8"))]
              (when (map? parsed) parsed)))))
     nil)))

(defn verify-staged-jar-trust-root
  "Pre-swap P-UPD-1 gate on a staged JVM JAR (`W2.1`). Reads `trusted-root-anchors.edn` from
   the staged JAR without executing untrusted JAR code and enforces `verify-pupd1-trust-root-update`."
  ([^Path staged-jar] (verify-staged-jar-trust-root staged-jar {}))
  ([^Path staged-jar {:keys [active-manifest] :as opts}]
   (state-root/plan-pupd1-pre-swap-trust-root-check
    (or active-manifest (:manifest (verify-boot-trusted-root! {})) state-root/bundled-trusted-root-manifest)
    (read-jar-trusted-root-manifest staged-jar)
    (into {} (filter (comp some? val))
          (select-keys opts [:expected-digest :commercial-operators :elapsed-days-since-pin :elapsed-epochs-since-pin])))))

(defn- verify-staged-jar!
  "Pre-swap health & P-UPD-1 trust-root gate (`W2.1`): validates incoming JAR `trusted-root-anchors.edn`
   via `plan-pupd1-pre-swap-trust-root-check` BEFORE spawning `java -jar <staged-jar> light-node --help`
   with a 15s timeout."
  [^Path staged-jar]
  (let [tr-res (verify-staged-jar-trust-root staged-jar {})]
    (if-not (:ok? tr-res)
      (do (binding [*out* *err*]
            (println (str "{\"event\":\"auto-update-diagnose\",\"reason\":\""
                          (name (or (:error tr-res) :pupd1-trust-root-mismatch))
                          "\",\"preserve_active\":true,\"preserve_lkg\":true}")))
          false)
      (try-or
       #(let [pb (doto (ProcessBuilder. ^java.util.List [(str (System/getProperty "java.home") "/bin/java")
                                                         "-jar" (str staged-jar) "light-node" "--help"])
                   (.redirectErrorStream true))
              proc (.start pb)]
          (if (.waitFor proc 15 TimeUnit/SECONDS)
            (zero? (.exitValue proc))
            (do (.destroyForcibly proc) false)))
       false))))

(defn- load-persisted-updater-policy-jvm
  [state-dir]
  (when (schema/non-blank-str? state-dir)
    (let [f (io/file state-dir "updater-policy.edn")]
      (when (.exists f)
        (state-root/parse-persisted-updater-policy-str (try-or #(slurp f) "{:unclosed"))))))

(defn- persist-updater-policy-jvm!
  [state-dir policy]
  (when (and (schema/non-blank-str? state-dir) (map? policy))
    (try-or
     #(let [dir (doto (io/file state-dir) (.mkdirs))
            target (.toPath (io/file dir "updater-policy.edn"))
            tmp (io/file dir "updater-policy.edn.tmp")]
        (spit tmp (pr-str policy))
        (try (Files/move (.toPath tmp) target move-atomic-opts)
             (catch Exception _ (Files/move (.toPath tmp) target copy-replace-opts)))
        true)
     false)))

(defn start-jvm-auto-updater!
  "Starts a background daemon `ScheduledExecutorService` polling `pointer-url` (and optional `crl-url`)
   via `deploy/reduce-light-update-tick` (`:artifact-role :jvm-jar`).
   Persists applied CRL/floor policy atomically to `<state-dir>/updater-policy.edn` across restarts.
   Returns a zero-arg stop function, or nil when `pointer-url` is blank."
  [{:keys [node-id pointer-url state-dir poll-interval-ms current-version
           trusted-deploy-authorities prefer-manifest-first?
           current-epoch-fn on-event on-verified-pointer stop-node-fn!
           mesh-connected-fn mesh-chunk-fetch-fn] :as opts}]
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
          init-cfg (state-root/build-updater-init-config-from-opts
                    opts
                    {:node-id (or node-id "jvm-node")
                     :artifact-role :jvm-jar
                     :current-version (or current-version config/version)
                     :current-cid cur-cid
                     :prefer-manifest-first? (boolean prefer-manifest-first?)
                     :trusted-deploy-authorities eff-trusted
                     :poll-interval-ms poll-ms
                     :persisted-policy persisted-pol})
          updater-root-atom (atom {:updater (state-root/init-light-updater-state init-cfg)
                                   :staged-bytes nil
                                   :staged-path nil})
          updater-atom (rt-adapter/make-atom-cursor updater-root-atom [:updater])
          staged-bytes-atom (rt-adapter/make-atom-cursor updater-root-atom [:staged-bytes])
          staged-path-atom (rt-adapter/make-atom-cursor updater-root-atom [:staged-path])
          emit! (fn [m] (when on-event (try-or #(on-event m) nil)))
          diag! (fn [reason & [extra]] (emit! (merge {"event" "auto-update-diagnose" "reason" reason} extra)))
          ^ScheduledExecutorService exec
          (Executors/newSingleThreadScheduledExecutor
           (reify java.util.concurrent.ThreadFactory
             (newThread [_ r] (doto (Thread. r "bitecho-jvm-auto-updater") (.setDaemon true)))))
          updater-io
          {:pointer-url pointer-url
           :trusted-deploy-authorities eff-trusted
           :read-epoch (fn [] (when (fn? current-epoch-fn) (try-or #(let [ep (current-epoch-fn)] (when (and (integer? ep) (pos? ep)) ep)) nil)))
           :mesh-connected? #(boolean (and mesh-connected-fn (mesh-connected-fn)))
           :fetch-http! (fn [url {:keys [timeout-ms range]} cb] (cb (fetch-bytes! client url timeout-ms {:range range})))
           :on-pointer-ok! (fn [{:keys [pointer verified-config-pointer?]}]
                             (when (and (fn? on-verified-pointer) verified-config-pointer?)
                               (try-or #(on-verified-pointer pointer) nil)))
           :on-pointer-error! (fn [{:keys [reason error]}] (diag! (name reason) (when (some? error) {"error" error})))
           :on-crl-error! (fn [{:keys [reason url error]}]
                            (diag! (name reason) (cond-> {"url" url} (some? error) (assoc "error" error))))
           :persist-policy! #(when-not (persist-updater-policy-jvm! state-dir %) (diag! "persist-updater-policy-failed"))
           :fetch-mesh-chunks! (fn [{:keys [generation cid] :as eff} dispatch!]
                                 (let [mres (if (fn? mesh-chunk-fetch-fn)
                                              (try (mesh-chunk-fetch-fn cid eff)
                                                   (catch Exception e {:ok? false :reason (.getMessage e)}))
                                              {:ok? false :reason :mesh-chunk-unavailable-jvm})]
                                   (if (and (:ok? mres) (bytes? (:bytes mres)))
                                     (do (reset! staged-bytes-atom (:bytes mres))
                                         (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes mres)
                                                     :source (or (:source mres) :mesh) :generation generation}))
                                     (dispatch! {:type :mesh-fetch-failed :cid cid
                                                 :reason (or (:reason mres) (:error mres) :mesh-chunk-fetch-failed)
                                                 :generation generation}))))
           :schedule-retry! (fn [delay-ms f]
                              (.schedule exec ^Runnable #(try-or f nil) (long delay-ms) TimeUnit/MILLISECONDS))
           :set-staged-bytes! #(reset! staged-bytes-atom %)
           :on-blob-error! (fn [{:keys [cid status error]}]
                             (diag! "fetch-bundle-blob-failed" {"cid" cid "status" status "error" error}))
           :stage-bundle! (fn [eff]
                            (when-let [bs (and jar-path (or (:bytes eff) @staged-bytes-atom))]
                              (reset! staged-bytes-atom bs)
                              (try
                                (let [cid8 (subs (str (:cid eff)) 0 (min 8 (count (str (:cid eff)))))
                                      tmp-p (.resolve (.getParent ^Path jar-path) (str ".bitecho-update-" cid8 ".jar.tmp"))]
                                  (Files/write tmp-p ^bytes bs no-open-opts)
                                  (reset! staged-path-atom tmp-p))
                                (catch Exception e (diag! "stage-write-failed" {"detail" (.getMessage e)})))))
           :atomic-swap! (fn [{:keys [generation cid]} dispatch!]
                           (when-let [^Path tmp-p (and jar-path @staged-path-atom)]
                             (if-not (verify-staged-jar! tmp-p)
                               (dispatch! {:type :health-check-result :healthy? false :generation generation})
                               (try
                                 (let [lkg-p (Path/of (str jar-path ".lkg") (into-array String []))]
                                   (Files/copy ^Path jar-path lkg-p copy-replace-opts)
                                   (Files/move tmp-p ^Path jar-path move-atomic-opts)
                                   (emit! {"event" "auto-update-applied" "cid" cid "restarting" true})
                                   (when stop-node-fn! (try-or stop-node-fn! nil))
                                   (System/exit 0))
                                 (catch Exception e
                                   (diag! "atomic-swap-failed" {"detail" (.getMessage e)})
                                   (dispatch! {:type :health-check-result :healthy? false :generation generation}))))))
           :restore-lkg! (fn [eff]
                           (when-let [^Path tmp-p @staged-path-atom] (try-or #(Files/deleteIfExists tmp-p) nil))
                           (emit! {"event" "auto-update-rolled-back" "lkg_version" (:lkg-version eff) "lkg_cid" (:lkg-cid eff)}))
           :on-diagnose! #(diag! (name (or (:reason %) :unknown)))
           :on-obs-record! #(emit! {"event" "auto-update-obs" "transition" (name (or (get-in % [:record :data :transition]) :unknown))})}
          dispatch!
          (fn dispatch! [ev]
            (doseq [eff (rt-adapter/step-atom-pair! updater-atom #(state-root/reduce-light-update-tick % ev))]
              (kernel-exec/dispatch-updater-effect! eff updater-io dispatch!)))]
      (.scheduleAtFixedRate exec ^Runnable #(try-or (fn [] (dispatch! {:type :poll-tick})) nil)
                            15000 poll-ms TimeUnit/MILLISECONDS)
      (fn []
        (.shutdownNow exec)))))
