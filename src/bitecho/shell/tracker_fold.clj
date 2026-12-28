(ns bitecho.shell.tracker-fold
  "Thin JVM steward fold & Datalog query shell wiring `bitecho.index.tracker`
   (retiring ad-hoc `fold-tracker.py` per Axiom seq 1754).

   Hard invariants:
   - Fetches per-actor logs from `tracker/canonical-actor-paths` via `/artifact/v1/pointer`
     + `/artifact/v1/blob/<cid>`, verifying `SHA-256 == CID` fail-closed.
   - Delegates folding, Datalog querying, and Markdown rendering strictly to pure
     `bitecho.index.tracker/build-steward-snapshot` and `tracker/query-tracker`.
   - When `--publish` is explicitly passed, publishes ONLY to canonical
     `tracker/canonical-snapshot-edn-path` (`plans/tracker.edn`) and
     `tracker/canonical-snapshot-md-path` (`plans/tracker.md`)."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.index.tracker :as tracker]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.pprint :as pprint]
            [clojure.string :as str])
  (:import [java.io File]
           [java.net URL URLEncoder]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]
           [java.security MessageDigest]
           [java.util.concurrent TimeUnit]))

(defn- sha256-hex
  [^bytes bs]
  (let [md (MessageDigest/getInstance "SHA-256")
        digest (.digest md bs)]
    (apply str (map #(format "%02x" (bit-and % 0xff)) digest))))

(defonce ^:private read-auth-nonce-seq (atom 0))

(defn build-read-auth-headers
  "Purely builds signed BIP A Wave 2 (`U5`) / Wave 10B `X-Bitecho-Read-Sig` headers for
   `GET url-str` on `subnet` when `read-auth-identity` (`{:pubkey-hex :signer}` + optional
   `:epoch`) is provided; returns `nil` when `read-auth-identity` is nil. Emits v2
   `X-Bitecho-Read-Epoch` when synced `:epoch > 0`, falling back to legacy v1 `X-Bitecho-Read-Ts`
   on cold boot."
  ([read-auth-identity subnet url-str]
   (build-read-auth-headers read-auth-identity subnet url-str (System/currentTimeMillis) nil))
  ([read-auth-identity subnet url-str now-ms]
   (build-read-auth-headers read-auth-identity subnet url-str now-ms nil))
  ([read-auth-identity subnet url-str now-ms opts]
   (when (and (map? read-auth-identity)
              (string? (:pubkey-hex read-auth-identity))
              (not (str/blank? (:pubkey-hex read-auth-identity)))
              (fn? (:signer read-auth-identity)))
     (let [path (.getPath (URL. (str url-str)))
           nonce (str "tf-" now-ms "-" (swap! read-auth-nonce-seq inc))
           ep (or (:epoch opts) (:epoch read-auth-identity))]
       (core-infra/sign-http-read-auth
        (:signer read-auth-identity)
        (:pubkey-hex read-auth-identity)
        {:method "GET"
         :path path
         :subnet (str subnet)
         :timestamp-ms (long now-ms)
         :epoch ep
         :nonce nonce
         :force-v1? (boolean (:force-v1? opts))})))))

(defn- load-read-auth-identity-readonly!
  "Opens an existing encrypted keystore under `state-dir` read-only (never mutating
   or creating files) to obtain `{:pubkey-hex :signer}` for `X-Bitecho-Read-Sig`."
  [state-dir passphrase-file]
  (when (and (string? state-dir) (not (str/blank? state-dir)))
    (let [candidates [(io/file state-dir "identity" "keystore.enc.edn")
                      (io/file state-dir "keystore.enc.edn")]
          ks-file (first (filter #(.exists ^java.io.File %) candidates))
          pass (or (when (and (string? passphrase-file) (not (str/blank? passphrase-file)))
                     (str/trim (slurp passphrase-file)))
                   (some-> (System/getenv "BITECHO_KEYSTORE_PASSPHRASE") str/trim))]
      (when (and ks-file (string? pass) (not (str/blank? pass)))
        (let [ks-edn (edn/read-string (slurp ks-file))
              opened (kp/open-keystore-edn ks-edn pass)]
          (when-not (:ok? opened)
            (throw (ex-info (str "Failed to open keystore for tracker-fold read-auth: " (:error opened))
                            {:error (:error opened) :keystore (.getPath ^java.io.File ks-file)})))
          (let [provider (kp/make-memory-key-provider (:seed-bytes opened) :encrypted-keystore-0600)]
            {:pubkey-hex (kp/public-key provider)
             :signer #(kp/sign provider %)}))))))

(defn- http-get-bytes!
  ([url-str]
   (http-get-bytes! url-str nil))
  ([url-str extra-headers]
   (let [^java.net.HttpURLConnection conn (.openConnection (URL. url-str))]
     (.setConnectTimeout conn 10000)
     (.setReadTimeout conn 15000)
     (doseq [[k v] extra-headers]
       (.setRequestProperty conn (str k) (str v)))
     (let [status (.getResponseCode conn)]
       (if (<= 200 status 299)
         (with-open [in (.getInputStream conn)]
           (.readAllBytes in))
         (let [err-body (try
                          (when-let [es (.getErrorStream conn)]
                            (with-open [in es]
                              (String. (.readAllBytes in) StandardCharsets/UTF_8)))
                          (catch Exception _ nil))]
           (throw (ex-info (str "HTTP " status " for " url-str)
                           {:status status :url url-str :body err-body}))))))))

(defn- make-http-get-bytes-fn
  [subnet read-auth-identity]
  (if read-auth-identity
    (fn [url-str]
      (let [hdrs (build-read-auth-headers read-auth-identity subnet url-str)]
        (try
          (http-get-bytes! url-str hdrs)
          (catch clojure.lang.ExceptionInfo ex
            (let [{:keys [status body]} (ex-data ex)]
              (if (and (contains? hdrs "X-Bitecho-Read-Epoch")
                       (core-infra/should-fallback-http-auth-v1?
                        {:kind :read :status status :body-str body}))
                (do
                  (binding [*out* *err*]
                    (println (pr-str {:fx/type :fx/diagnose
                                      :reason :http-auth-v1-n1-fallback
                                      :kind :read
                                      :url url-str})))
                  (http-get-bytes! url-str (build-read-auth-headers
                                            read-auth-identity subnet url-str
                                            (System/currentTimeMillis) {:force-v1? true})))
                (throw ex)))))))
    http-get-bytes!))

(defn fetch-blob-bytes-verified!
  "Fetches `/artifact/v1/blob/<cid>?subnet=<subnet>` via `get-bytes-fn`, verifies
   `SHA-256 == cid` fail-closed, and if the blob is a canonical BIP-017a v1 chunk
   manifest (`chunk-const/try-parse-chunk-manifest-bytes`), transparently fetches
   and verifies every chunk (`SHA-256 == ch-cid`, `alength == ch-size`) plus
   assembled `total_bytes` and `total_sha256` fail-closed."
  [base subnet cid get-bytes-fn label]
  (let [enc-sub (URLEncoder/encode (str subnet) "UTF-8")
        fetch-one (fn [target-cid]
                    (let [^bytes bs (get-bytes-fn (str base "/artifact/v1/blob/" target-cid "?subnet=" enc-sub))
                          actual (sha256-hex bs)]
                      (when (not= actual target-cid)
                        (throw (ex-info (str "SHA-256 mismatch for " label ": expected " target-cid ", got " actual)
                                        {:label label :expected target-cid :actual actual})))
                      bs))
        ^bytes bs (fetch-one cid)]
    (if-let [mval (chunk-const/try-parse-chunk-manifest-bytes bs)]
      (let [manifest (:manifest mval)
            chunks (get manifest "chunks")
            total-bytes (long (get manifest "total_bytes"))
            expected-sha (str/lower-case (str (get manifest "total_sha256")))
            out (byte-array total-bytes)]
        (loop [rem chunks off 0]
          (if-let [ch (first rem)]
            (let [ch-cid (str/lower-case (str (get ch "cid")))
                  ch-size (long (get ch "size"))
                  ^bytes ch-bs (fetch-one ch-cid)]
              (when (not= (alength ch-bs) ch-size)
                (throw (ex-info (str "Chunk size mismatch for " label " chunk " (get ch "index"))
                                {:label label :chunk-cid ch-cid :expected ch-size :actual (alength ch-bs)})))
              (System/arraycopy ch-bs 0 out off ch-size)
              (recur (rest rem) (+ off ch-size)))
            (let [actual-total-sha (sha256-hex out)]
              (when (not= actual-total-sha expected-sha)
                (throw (ex-info (str "Assembled SHA-256 mismatch for " label ": expected " expected-sha ", got " actual-total-sha)
                                {:label label :expected expected-sha :actual actual-total-sha})))
              out))))
      bs)))

(def default-light-node-bundle
  "Default Node.js light-node bundle path used for signed Storage RPC fetches."
  "dist/bitecho-light-node.cjs")

(def default-storage-rpc-timeout-ms
  "Bounded subprocess timeout (ms) for `ctl artifact-get` Storage RPC fetches (Axiom M2)."
  60000)

(defn resolve-storage-rpc-bundle
  "Returns the bundle path to use for signed Storage RPC fetches when `--state-dir`
   is provided and either `--bundle`, `default-light-node-bundle`, or
   `~/.local/share/bitecho/bitecho-light-node.cjs` exists; otherwise returns `nil`."
  [{:keys [state-dir bundle]}]
  (when (and (string? state-dir) (not (str/blank? state-dir)))
    (let [home (System/getProperty "user.home")
          home-bundle (when (and (string? home) (not (str/blank? home)))
                        (.getPath (io/file home ".local" "share" "bitecho" "bitecho-light-node.cjs")))
          candidates (if (and (string? bundle) (not (str/blank? bundle)))
                       [bundle]
                       (cond-> [default-light-node-bundle]
                         home-bundle (conj home-bundle)))]
      (first (filter #(.exists (io/file %)) candidates)))))

(defn- not-found-storage-rpc-receipt?
  [parsed out err]
  (if (map? parsed)
    (let [err-code (str/lower-case (str (or (get parsed "error") (get parsed "reason") "")))
          diag-reason (str/lower-case (str (or (get-in parsed ["diagnose" "reason"]) "")))
          status (or (get parsed "status") (get parsed "http_status"))]
      (and (not (contains? #{401 402 403} status))
           (not (contains? #{"payment-required" "unauthorized" "forbidden" "spend-dac-denied"} err-code))
           (or (= 404 status)
               (and (nil? status)
                    (or (true? (get parsed "not_found"))
                        (contains? #{"missing-artifact" "pointer-not-found" "artifact-not-found"
                                     "not-found" "not_found" "blob-not-found"}
                                   err-code)
                        (= "artifact-missing-on-replicas" diag-reason))))))
    (let [combined (str/lower-case (str out " " err))]
      (and (not (str/includes? combined "http 401"))
           (not (str/includes? combined "http 402"))
           (not (str/includes? combined "http 403"))
           (not (str/includes? combined "payment-required"))
           (not (str/includes? combined "spend-dac-denied"))
           (or (str/includes? combined "pointer-not-found")
               (str/includes? combined "artifact-not-found")
               (str/includes? combined "http 404"))))))

(defn- exec-process-with-timeout!
  "Executes `cmd` via `ProcessBuilder` with a bounded `timeout-ms`, draining stdout and
   stderr concurrently and forcibly destroying the child process on timeout (Axiom M2)."
  [cmd timeout-ms path label]
  (let [pb (ProcessBuilder. ^java.util.List (mapv str cmd))
        proc (.start pb)
        out-fut (future (slurp (.getInputStream proc)))
        err-fut (future (slurp (.getErrorStream proc)))]
    (if (.waitFor proc (long timeout-ms) TimeUnit/MILLISECONDS)
      {:exit (.exitValue proc)
       :out @out-fut
       :err @err-fut}
      (do
        (.destroyForcibly proc)
        (try (.waitFor proc 1000 TimeUnit/MILLISECONDS) (catch Exception _ nil))
        (future-cancel out-fut)
        (future-cancel err-fut)
        (throw (ex-info (str "Storage RPC artifact-get timed out after " timeout-ms " ms for " label " at " path)
                        {:label label :path path :timeout-ms timeout-ms :reason :storage-rpc-timeout}))))))

(defn make-storage-rpc-fetch-fn
  "FIX-TRACKER-FOLD-STORAGE-RPC: Builds a `(fn [path label] -> {:cid :seq :bytes})`
   fetcher backed by signed Storage RPC (`node <bundle> ctl artifact-get --state-dir ...
   --subnet-id ... --path ... --out <tmpfile> --sync [--relay-url ...]`).
   - Enforces a bounded subprocess timeout (`:timeout-ms`, default 60,000 ms, Axiom M2).
   - Verifies `SHA-256 == CID` fail-closed on the fetched bytes.
   - Throws `java.io.FileNotFoundException` on 404 / `missing-artifact` / `pointer-not-found`
     so callers preserve `optional-actor-tolerated?` and `fetch-prior-actor-cids` semantics cleanly.
   - Never masks HTTP 401/402/403 or payment/auth errors as 404 (fail-closed).
   - Accepts optional `:sh-fn` and `:timeout-ms` for unit tests."
  [{:keys [bundle state-dir keystore-passphrase-file subnet relay-url sh-fn timeout-ms]}]
  (let [eff-timeout (long (or timeout-ms default-storage-rpc-timeout-ms))]
    (fn [path label]
      (let [^File tmp (File/createTempFile "tracker-fold-rpc-" ".bin")]
        (try
          (let [cmd (cond-> ["node" bundle "ctl" "artifact-get"
                             "--state-dir" state-dir
                             "--subnet-id" (str subnet)
                             "--path" (str path)
                             "--out" (.getAbsolutePath tmp)
                             "--sync"]
                      (and (string? keystore-passphrase-file) (not (str/blank? keystore-passphrase-file)))
                      (into ["--keystore-passphrase-file" keystore-passphrase-file])
                      (and (string? relay-url) (not (str/blank? relay-url)))
                      (into ["--relay-url" relay-url]))
                res (if sh-fn
                      (let [fut (future (apply sh-fn cmd))
                            v (deref fut eff-timeout ::timeout)]
                        (if (= v ::timeout)
                          (do
                            (future-cancel fut)
                            (throw (ex-info (str "Storage RPC artifact-get timed out after " eff-timeout " ms for " label " at " path)
                                            {:label label :path path :timeout-ms eff-timeout :reason :storage-rpc-timeout})))
                          v))
                      (exec-process-with-timeout! cmd eff-timeout path label))
                out-str (str/trim (str (:out res)))
                err-str (str/trim (str (:err res)))
                parsed (when-not (str/blank? out-str)
                         (try (json/read-str out-str) (catch Exception _ nil)))]
            (when (not-found-storage-rpc-receipt? parsed out-str err-str)
              (throw (java.io.FileNotFoundException.
                      (str "Artifact not found via Storage RPC for " label " at " path))))
            (when (or (not (zero? (long (or (:exit res) -1))))
                      (not (map? parsed))
                      (not (true? (get parsed "ok"))))
              (throw (ex-info (str "Storage RPC artifact-get failed for " label " at " path ": "
                                   (if (str/blank? err-str) out-str err-str))
                              {:label label :path path :exit (:exit res) :response parsed})))
            (let [raw-cid (or (get parsed "total_sha256") (get parsed "cid"))
                  expected-cid (when (string? raw-cid) (str/lower-case (str/trim raw-cid)))]
              (when-not (and (string? expected-cid) (= 64 (count expected-cid)))
                (throw (ex-info (str "Missing or invalid CID in Storage RPC receipt for " label " at " path)
                                {:label label :path path :response parsed})))
              (let [^bytes bs (Files/readAllBytes (.toPath tmp))
                    actual-cid (sha256-hex bs)]
                (when (not= actual-cid expected-cid)
                  (throw (ex-info (str "SHA-256 mismatch for " label ": expected " expected-cid ", got " actual-cid)
                                  {:label label :path path :expected expected-cid :actual actual-cid})))
                {:cid expected-cid
                 :seq (get parsed "seq")
                 :bytes bs})))
          (finally
            (.delete tmp)))))))

(defn fetch-prior-actor-cids
  "Fetches `:actor-log-cids` from the published canonical snapshot
   (`plans/tracker.edn`). Returns `{}` only when the snapshot pointer returns
   HTTP 404 (`FileNotFoundException`, never published yet); network errors,
   corrupt pointers/EDN, or SHA-256 mismatches fail closed.
   Accepts either a custom `get-bytes-fn` or an opts map `{:fetch-artifact-fn ... :get-bytes-fn ...}`."
  ([relay-url subnet]
   (fetch-prior-actor-cids relay-url subnet http-get-bytes!))
  ([relay-url subnet get-bytes-or-opts]
   (let [opts (if (map? get-bytes-or-opts)
                get-bytes-or-opts
                (if (ifn? get-bytes-or-opts) {:get-bytes-fn get-bytes-or-opts} {}))]
     (if-let [fetch-artifact-fn (:fetch-artifact-fn opts)]
       (let [art (try
                   (fetch-artifact-fn tracker/canonical-snapshot-edn-path "canonical tracker snapshot")
                   (catch java.io.FileNotFoundException _ nil))]
         (if-not art
           {}
           (or (:actor-log-cids (edn/read-string (String. ^bytes (:bytes art) "UTF-8"))) {})))
       (let [get-bytes-fn (or (:get-bytes-fn opts) http-get-bytes!)
             base (str/replace (str relay-url) #"/+$" "")
             ptr-url (str base "/artifact/v1/pointer?subnet="
                          (URLEncoder/encode (str subnet) "UTF-8")
                          "&path="
                          (URLEncoder/encode tracker/canonical-snapshot-edn-path "UTF-8"))
             ptr-bytes (try
                         (get-bytes-fn ptr-url)
                         (catch java.io.FileNotFoundException _ nil))]
         (if-not ptr-bytes
           {}
           (let [ptr-edn (edn/read-string (String. ^bytes ptr-bytes "UTF-8"))
                 cid (or (:cid ptr-edn) (get-in ptr-edn [:pointer :pointer/target]))]
             (when-not (and (string? cid) (= 64 (count cid)))
               (throw (ex-info "Missing or invalid pointer CID for canonical tracker snapshot"
                               {:path tracker/canonical-snapshot-edn-path :pointer-response ptr-edn})))
             (let [^bytes bs (fetch-blob-bytes-verified! base subnet cid get-bytes-fn "canonical tracker snapshot")]
               (or (:actor-log-cids (edn/read-string (String. ^bytes bs "UTF-8"))) {})))))))))

(defn fetch-actor-log!
  "Fetches the latest pointer & blob for `actor` from `relay-url`, verifying `SHA-256 == CID`.
   For optional actors tolerated by `tracker/optional-actor-tolerated?`, an HTTP 404
   (unpublished pointer prior to first publish and `optional-actor-expiry-ms`) returns
   `{:actor <kw> :optional-absent? true}` cleanly instead of throwing; if previously seen,
   expired, or published, full verification or `FileNotFoundException` applies fail-closed."
  ([relay-url subnet actor path]
   (fetch-actor-log! relay-url subnet actor path
                     {:prior-cids (fetch-prior-actor-cids relay-url subnet)
                      :now-ms (System/currentTimeMillis)}))
  ([relay-url subnet actor path opts-or-fn]
   (let [opts (if (map? opts-or-fn)
                opts-or-fn
                (if (ifn? opts-or-fn) {:get-bytes-fn opts-or-fn} {}))
         prior-cids (or (:prior-cids opts) {})
         now-ms (:now-ms opts)
         actor-str (name actor)
         prior-seen? (boolean (or (get prior-cids (keyword actor-str))
                                  (get prior-cids actor-str)))
         tolerated? (tracker/optional-actor-tolerated? actor-str now-ms prior-seen?)]
     (if-let [fetch-artifact-fn (:fetch-artifact-fn opts)]
       (let [art (try
                   (fetch-artifact-fn path (str "actor " actor))
                   (catch java.io.FileNotFoundException e
                     (if tolerated?
                       nil
                       (throw e))))]
         (if-not art
           {:actor (keyword actor-str) :optional-absent? true}
           {:actor (keyword actor-str)
            :cid (:cid art)
            :seq (:seq art)
            :log (edn/read-string (String. ^bytes (:bytes art) "UTF-8"))}))
       (let [get-bytes-fn (or (:get-bytes-fn opts) http-get-bytes!)
             base (str/replace (str relay-url) #"/+$" "")
             ptr-url (str base "/artifact/v1/pointer?subnet="
                          (URLEncoder/encode (str subnet) "UTF-8")
                          "&path="
                          (URLEncoder/encode (str path) "UTF-8"))
             ptr-bytes (try
                         (get-bytes-fn ptr-url)
                         (catch java.io.FileNotFoundException e
                           (if tolerated?
                             nil
                             (throw e))))]
         (if-not ptr-bytes
           {:actor (keyword actor-str) :optional-absent? true}
           (let [ptr-edn (edn/read-string (String. ^bytes ptr-bytes "UTF-8"))
                 cid (or (:cid ptr-edn) (get-in ptr-edn [:pointer :pointer/target]))]
             (when-not (and (string? cid) (= 64 (count cid)))
               (throw (ex-info (str "Missing or invalid pointer CID for actor " actor " at " path)
                               {:actor actor :path path :pointer-response ptr-edn})))
             (let [^bytes bs (fetch-blob-bytes-verified! base subnet cid get-bytes-fn (str "actor " actor))]
               {:actor (keyword actor-str)
                :cid cid
                :seq (or (:seq ptr-edn) (get-in ptr-edn [:pointer :pointer/seq]))
                :log (edn/read-string (String. ^bytes bs "UTF-8"))}))))))))

(defn- parse-nat-long-flag
  [flag v]
  (when (or (nil? v) (not (string? v)) (str/blank? v))
    (throw (ex-info (str "Missing value for flag " flag) {:flag flag :reason :missing-flag-value})))
  (let [n (try
            (Long/parseLong (str/trim v))
            (catch NumberFormatException _
              (throw (ex-info (str "Expected non-negative integer for " flag ": " v)
                              {:flag flag :value v :reason :invalid-flag-value}))))]
    (when (neg? n)
      (throw (ex-info (str "Expected non-negative integer for " flag ": " v)
                      {:flag flag :value v :reason :invalid-flag-value})))
    n))

(defn- parse-prev-marker-epochs-flag
  [v]
  (when (or (nil? v) (not (string? v)) (str/blank? v))
    (throw (ex-info "Missing value for flag --prev-marker-epochs"
                    {:flag "--prev-marker-epochs" :reason :missing-flag-value})))
  (let [parsed (try
                 (edn/read-string v)
                 (catch Throwable t
                   (throw (ex-info (str "Malformed EDN for --prev-marker-epochs: " (.getMessage t))
                                   {:flag "--prev-marker-epochs" :value v :reason :invalid-flag-value}))))]
    (when-not (map? parsed)
      (throw (ex-info "Expected EDN map for --prev-marker-epochs"
                      {:flag "--prev-marker-epochs" :value v :reason :invalid-flag-value})))
    (reduce (fn [acc [actor ep]]
              (when-not (and (or (keyword? actor) (and (string? actor) (not (str/blank? actor))))
                             (integer? ep)
                             (>= (bigint ep) 1N)
                             (<= (bigint ep) (bigint Long/MAX_VALUE)))
                (throw (ex-info "Invalid entry in --prev-marker-epochs (expected {actor pos-int<=Long/MAX_VALUE})"
                                {:flag "--prev-marker-epochs" :actor actor :epoch ep :reason :invalid-flag-value})))
              (let [norm-actor (tracker/normalize-owner actor)]
                (when (contains? acc norm-actor)
                  (throw (ex-info "Duplicate normalized actor in --prev-marker-epochs"
                                  {:flag "--prev-marker-epochs" :actor actor :normalized norm-actor :reason :invalid-flag-value})))
                (assoc acc norm-actor (long ep))))
            (sorted-map)
            parsed)))

(defn- require-flag-value
  [flag v]
  (when (nil? v)
    (throw (ex-info (str "Missing value for flag " flag) {:flag flag :reason :missing-flag-value})))
  v)

(defn parse-args
  "Parses CLI arguments for `bitecho.shell.tracker-fold/-main` (fail-closed on unknown,
   missing, or malformed values, including S5b-3 `--finalized-epoch`, `--max-chain-epoch`,
   and `--prev-marker-epochs`)."
  [args]
  (loop [xs args
         opts {:relay-url "https://ns1.bitecho.org"
               :subnet "bitecho.org/dev"
               :steward :axiom
               :dry-run? true
               :publish? false
               :burn 100}]
    (if (empty? xs)
      opts
      (let [[k v & more] xs]
        (case k
          "--relay-url" (recur more (assoc opts :relay-url (require-flag-value k v)))
          "--subnet" (recur more (assoc opts :subnet (require-flag-value k v)))
          "--steward" (recur more (assoc opts :steward (keyword (require-flag-value k v))))
          "--out-edn" (recur more (assoc opts :out-edn (require-flag-value k v)))
          "--out-md" (recur more (assoc opts :out-md (require-flag-value k v)))
          "--query" (recur more (assoc opts :query (require-flag-value k v)))
          "--state-dir" (recur more (assoc opts :state-dir (require-flag-value k v)))
          "--keystore-passphrase-file" (recur more (assoc opts :keystore-passphrase-file (require-flag-value k v)))
          "--bundle" (recur more (assoc opts :bundle (require-flag-value k v)))
          "--burn" (recur more (assoc opts :burn (parse-nat-long-flag k v)))
          "--finalized-epoch" (recur more (assoc opts :finalized-epoch (parse-nat-long-flag k v)))
          "--max-chain-epoch" (recur more (assoc opts :max-chain-epoch (parse-nat-long-flag k v)))
          "--prev-marker-epochs" (recur more (assoc opts :prev-marker-epochs (parse-prev-marker-epochs-flag v)))
          "--dry-run" (recur (rest xs) (assoc opts :dry-run? true :publish? false))
          "--publish" (recur (rest xs) (assoc opts :publish? true :dry-run? false))
          (throw (ex-info (str "Unknown flag: " k) {:flag k})))))))

(defn- publish-file!
  [{:keys [bundle state-dir keystore-passphrase-file subnet relay-url burn]} canonical-path file-path]
  (let [cmd (cond-> ["node" bundle "ctl" "artifact-put"
                     "--state-dir" state-dir
                     "--subnet-id" subnet
                     "--path" canonical-path
                     "--file" file-path
                     "--burn" (str burn)]
              (and (string? keystore-passphrase-file) (not (str/blank? keystore-passphrase-file)))
              (into ["--keystore-passphrase-file" keystore-passphrase-file])
              (and (string? relay-url) (not (str/blank? relay-url)))
              (into ["--relay-url" relay-url]))
        res (apply sh/sh cmd)]
    (when-not (zero? (:exit res))
      (throw (ex-info (str "Failed to publish " canonical-path ": " (:err res) (:out res))
                      {:path canonical-path :exit (:exit res)})))
    (str/trim (:out res))))

(defn -main
  "Fetches all canonical actor logs, folds via `bitecho.index.tracker/build-steward-snapshot`,
   optionally executes a Datalog query or publishes strictly to `plans/tracker.{edn,md}`."
  [& args]
  (let [opts (parse-args args)
        now-ms (System/currentTimeMillis)
        rpc-bundle (resolve-storage-rpc-bundle opts)
        _ (when (and (string? (:state-dir opts))
                     (not (str/blank? (:state-dir opts)))
                     (nil? rpc-bundle))
            (binding [*out* *err*]
              (println "WARN tracker-fold: --state-dir provided but no light-node bundle found (checked --bundle, dist/bitecho-light-node.cjs, ~/.local/share/bitecho/bitecho-light-node.cjs); falling back to raw HTTP read-auth")))
        fetch-opts (if rpc-bundle
                     {:fetch-artifact-fn (make-storage-rpc-fetch-fn (assoc opts :bundle rpc-bundle))}
                     (let [read-auth-id (load-read-auth-identity-readonly! (:state-dir opts) (:keystore-passphrase-file opts))]
                       {:get-bytes-fn (make-http-get-bytes-fn (:subnet opts) read-auth-id)}))
        prior-cids (fetch-prior-actor-cids (:relay-url opts) (:subnet opts) fetch-opts)
        fetched (mapv (fn [[actor path]]
                        (fetch-actor-log! (:relay-url opts)
                                          (:subnet opts)
                                          actor
                                          path
                                          (assoc fetch-opts
                                                 :prior-cids prior-cids
                                                 :now-ms now-ms)))
                      (sort-by key tracker/canonical-actor-paths))
        absent-actors (set (keep #(when (:optional-absent? %) (:actor %)) fetched))
        present (vec (remove :optional-absent? fetched))
        actor-logs (mapv :log present)
        actor-cids (into (sorted-map) (map (juxt :actor :cid)) present)
        built (tracker/build-steward-snapshot actor-logs
                                              actor-cids
                                              (cond-> {:steward (:steward opts)
                                                       :now-ms now-ms
                                                       :pinned-pubkeys tracker/canonical-actor-pubkeys
                                                       :optional-absent-actors absent-actors}
                                                (some? (:finalized-epoch opts)) (assoc :finalized-epoch (:finalized-epoch opts))
                                                (some? (:max-chain-epoch opts)) (assoc :max-chain-epoch (:max-chain-epoch opts))
                                                (some? (:prev-marker-epochs opts)) (assoc :prev-marker-epochs (:prev-marker-epochs opts))))
        snap (:snapshot built)
        md (:markdown built)
        edn-str (with-out-str (pprint/pprint snap))
        _ (when (seq (remove #(= :warning (:severity %)) (:diagnostics built)))
            (throw (ex-info (str "Tracker fold diagnostics (fail-closed, nothing written/published): "
                                 (pr-str (:diagnostics built)))
                            {:diagnostics (:diagnostics built)})))
        warnings (filterv #(= :warning (:severity %)) (:diagnostics built))
        mixed-era? (boolean (some #(= :tracker-mixed-era-fold (:reason %)) warnings))
        _ (doseq [w warnings]
            (binding [*out* *err*]
              (println "WARN tracker-fold:" (pr-str w))))
        edn-sha (sha256-hex (.getBytes edn-str "UTF-8"))
        md-sha (sha256-hex (.getBytes md "UTF-8"))]
    (when-let [p (:out-edn opts)]
      (io/make-parents p)
      (spit p edn-str))
    (when-let [p (:out-md opts)]
      (io/make-parents p)
      (spit p md))
    (println (pr-str {:ok true
                      :canonical-edn-path tracker/canonical-snapshot-edn-path
                      :canonical-md-path tracker/canonical-snapshot-md-path
                      :edn-sha256 edn-sha
                      :md-sha256 md-sha
                      :counts (:counts snap)
                      :open-bips-ok? (get-in built [:open-bips-result :ok?])
                      :open-bips-count (count (get-in built [:open-bips-result :results]))
                      :actionable-count (count (get-in snap [:next-queue :actionable]))
                      :awaiting-count (count (get-in snap [:next-queue :awaiting-simon-go]))
                      :diagnostics-count (count (:diagnostics built))
                      :warning-count (count warnings)
                      :mixed-era? mixed-era?
                      :optional-absent-actors (vec (sort-by name absent-actors))
                      :actor-log-cids actor-cids}))
    (when-let [q-str (:query opts)]
      (let [q-vec (edn/read-string q-str)
            qres (tracker/query-tracker snap q-vec)]
        (println "DATALOG_QUERY_RESULT:" (pr-str qres))))
    (when (:publish? opts)
      (when-not (and (:bundle opts) (:state-dir opts))
        (throw (ex-info "--publish requires --bundle and --state-dir" opts)))
      (let [tmp-edn (or (:out-edn opts) "/tmp/tracker-fold-canonical.edn")
            tmp-md (or (:out-md opts) "/tmp/tracker-fold-canonical.md")]
        (spit tmp-edn edn-str)
        (spit tmp-md md)
        (println "PUBLISHED_EDN:" (publish-file! opts tracker/canonical-snapshot-edn-path tmp-edn))
        (println "PUBLISHED_MD:" (publish-file! opts tracker/canonical-snapshot-md-path tmp-md))))))
