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
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.pprint :as pprint]
            [clojure.string :as str])
  (:import [java.net URL URLEncoder]
           [java.security MessageDigest]))

(defn- sha256-hex
  [^bytes bs]
  (let [md (MessageDigest/getInstance "SHA-256")
        digest (.digest md bs)]
    (apply str (map #(format "%02x" (bit-and % 0xff)) digest))))

(defonce ^:private read-auth-nonce-seq (atom 0))

(defn build-read-auth-headers
  "Purely builds signed BIP A Wave 2 (`U5`) `X-Bitecho-Read-Sig` headers for
   `GET url-str` on `subnet` when `read-auth-identity` (`{:pubkey-hex :signer}`)
   is provided; returns `nil` when `read-auth-identity` is nil."
  ([read-auth-identity subnet url-str]
   (build-read-auth-headers read-auth-identity subnet url-str (System/currentTimeMillis)))
  ([read-auth-identity subnet url-str now-ms]
   (when (and (map? read-auth-identity)
              (string? (:pubkey-hex read-auth-identity))
              (not (str/blank? (:pubkey-hex read-auth-identity)))
              (fn? (:signer read-auth-identity)))
     (let [path (.getPath (URL. (str url-str)))
           nonce (str "tf-" now-ms "-" (swap! read-auth-nonce-seq inc))]
       (core-infra/sign-http-read-auth
        (:signer read-auth-identity)
        (:pubkey-hex read-auth-identity)
        {:method "GET"
         :path path
         :subnet (str subnet)
         :timestamp-ms (long now-ms)
         :nonce nonce})))))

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
   (let [conn (.openConnection (URL. url-str))]
     (.setConnectTimeout conn 10000)
     (.setReadTimeout conn 15000)
     (doseq [[k v] extra-headers]
       (.setRequestProperty conn (str k) (str v)))
     (with-open [in (.getInputStream conn)]
       (.readAllBytes in)))))

(defn- make-http-get-bytes-fn
  [subnet read-auth-identity]
  (if read-auth-identity
    (fn [url-str]
      (http-get-bytes! url-str (build-read-auth-headers read-auth-identity subnet url-str)))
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

(defn fetch-prior-actor-cids
  "Fetches `:actor-log-cids` from the published canonical snapshot
   (`plans/tracker.edn`). Returns `{}` only when the snapshot pointer returns
   HTTP 404 (`FileNotFoundException`, never published yet); network errors,
   corrupt pointers/EDN, or SHA-256 mismatches fail closed."
  ([relay-url subnet]
   (fetch-prior-actor-cids relay-url subnet http-get-bytes!))
  ([relay-url subnet get-bytes-fn]
   (let [base (str/replace (str relay-url) #"/+$" "")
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
           (or (:actor-log-cids (edn/read-string (String. ^bytes bs "UTF-8"))) {})))))))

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
         get-bytes-fn (or (:get-bytes-fn opts) http-get-bytes!)
         prior-cids (or (:prior-cids opts) {})
         now-ms (:now-ms opts)
         actor-str (name actor)
         prior-seen? (boolean (or (get prior-cids (keyword actor-str))
                                  (get prior-cids actor-str)))
         tolerated? (tracker/optional-actor-tolerated? actor-str now-ms prior-seen?)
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
            :log (edn/read-string (String. ^bytes bs "UTF-8"))}))))))

(defn- parse-args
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
          "--relay-url" (recur more (assoc opts :relay-url v))
          "--subnet" (recur more (assoc opts :subnet v))
          "--steward" (recur more (assoc opts :steward (keyword v)))
          "--out-edn" (recur more (assoc opts :out-edn v))
          "--out-md" (recur more (assoc opts :out-md v))
          "--query" (recur more (assoc opts :query v))
          "--state-dir" (recur more (assoc opts :state-dir v))
          "--keystore-passphrase-file" (recur more (assoc opts :keystore-passphrase-file v))
          "--bundle" (recur more (assoc opts :bundle v))
          "--burn" (recur more (assoc opts :burn (Long/parseLong v)))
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
        read-auth-id (load-read-auth-identity-readonly! (:state-dir opts) (:keystore-passphrase-file opts))
        get-bytes-fn (make-http-get-bytes-fn (:subnet opts) read-auth-id)
        prior-cids (fetch-prior-actor-cids (:relay-url opts) (:subnet opts) get-bytes-fn)
        fetched (mapv (fn [[actor path]]
                        (fetch-actor-log! (:relay-url opts)
                                          (:subnet opts)
                                          actor
                                          path
                                          {:prior-cids prior-cids
                                           :now-ms now-ms
                                           :get-bytes-fn get-bytes-fn}))
                      (sort-by key tracker/canonical-actor-paths))
        absent-actors (set (keep #(when (:optional-absent? %) (:actor %)) fetched))
        present (vec (remove :optional-absent? fetched))
        actor-logs (mapv :log present)
        actor-cids (into (sorted-map) (map (juxt :actor :cid)) present)
        built (tracker/build-steward-snapshot actor-logs
                                              actor-cids
                                              {:steward (:steward opts)
                                               :now-ms now-ms
                                               :optional-absent-actors absent-actors})
        snap (:snapshot built)
        md (:markdown built)
        edn-str (with-out-str (pprint/pprint snap))
        _ (when (seq (remove #(= :warning (:severity %)) (:diagnostics built)))
            (throw (ex-info (str "Tracker fold diagnostics (fail-closed, nothing written/published): "
                                 (pr-str (:diagnostics built)))
                            {:diagnostics (:diagnostics built)})))
        warnings (filterv #(= :warning (:severity %)) (:diagnostics built))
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
