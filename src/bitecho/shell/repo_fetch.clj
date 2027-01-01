(ns bitecho.shell.repo-fetch
  "BIP-043 Wave 1 Imperative Shell (`repo-fetch` & `repo-publish`):
   - Creates CAS artifacts (`git bundle`, deterministic `.tar.gz`, `GLEP 74` tree
     manifest, and signed `repo-manifest.edn` with optional `:base-manifest-cid`
     & `:base-bundle-cid` lineage).
   - Fetches manifests and blobs via local CAS (`blob-fs`) and HTTP relay
     artifact endpoints with fail-closed SHA-256 verification.
   - Walks `:base-bundle-cid` chains topologically via `bitecho.core.bip043`,
     hydrates a local bare Git mirror, extracts `.tar.gz` safely (rejecting
     path traversal), and verifies `GLEP 74` cross-format tree equivalence."
  (:require [bitecho.core.bip043 :as bip043]
            [bitecho.core.data :as data]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.schema :as schema]
            [bitecho.shell.infra :as blob-fs]
            [bitecho.shell.light-node :as ln-jvm]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str])
  (:import [java.io File]
           [java.net URI URLEncoder]
           [java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers]
           [java.nio.charset StandardCharsets]
           [java.nio.file CopyOption Files StandardCopyOption]
           [java.nio.file.attribute FileAttribute]
           [java.time Duration]
           [java.util UUID])
  (:gen-class))

(def ^:private empty-file-attrs
  "Empty NIO FileAttribute array for temp creation."
  (into-array FileAttribute []))

(defn- make-tmp-dir!
  [prefix]
  (.toFile (Files/createTempDirectory prefix empty-file-attrs)))

(defn- delete-tree!
  [^File root]
  (when (and root (.exists root))
    (doseq [^File f (reverse (file-seq root))]
      (.delete f))))

(defn- copy-tree!
  [^File src-dir ^File dst-dir]
  (let [src-path (.toPath (.getCanonicalFile src-dir))
        dst-path (.toPath (.getCanonicalFile dst-dir))]
    (Files/createDirectories dst-path empty-file-attrs)
    (doseq [^File f (file-seq src-dir)]
      (let [rel (.relativize src-path (.toPath (.getCanonicalFile f)))
            target (.resolve dst-path rel)]
        (if (.isDirectory f)
          (Files/createDirectories target empty-file-attrs)
          (do
            (when-let [parent (.getParent target)]
              (Files/createDirectories parent empty-file-attrs))
            (Files/copy (.toPath f) target
                        ^"[Ljava.nio.file.CopyOption;" (into-array CopyOption [StandardCopyOption/REPLACE_EXISTING
                                                                               StandardCopyOption/COPY_ATTRIBUTES]))))))))

(defn- commit-staged-dir!
  "Atomically swaps verified `staged-dir` into `target-dir` via a sibling staging directory
   in `target-dir`'s parent directory, rolling back cleanly if swap fails."
  [^File staged-dir ^File target-dir]
  (let [abs-target (.getAbsoluteFile target-dir)
        parent (or (.getParentFile abs-target) (io/file "."))
        _ (.mkdirs parent)
        tag (str (UUID/randomUUID))
        sibling-stage (io/file parent (str "." (.getName abs-target) ".stage-" tag))
        sibling-bak (io/file parent (str "." (.getName abs-target) ".bak-" tag))]
    (try
      (try
        (Files/move (.toPath staged-dir) (.toPath sibling-stage)
                    ^"[Ljava.nio.file.CopyOption;" (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE]))
        (catch Exception _
          (delete-tree! sibling-stage)
          (copy-tree! staged-dir sibling-stage)))
      (when (.exists abs-target)
        (Files/move (.toPath abs-target) (.toPath sibling-bak)
                    ^"[Ljava.nio.file.CopyOption;" (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE])))
      (try
        (Files/move (.toPath sibling-stage) (.toPath abs-target)
                    ^"[Ljava.nio.file.CopyOption;" (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE]))
        (catch Throwable t
          (when (and (.exists sibling-bak) (not (.exists abs-target)))
            (Files/move (.toPath sibling-bak) (.toPath abs-target)
                        ^"[Ljava.nio.file.CopyOption;" (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE])))
          (throw t)))
      (finally
        (delete-tree! sibling-stage)
        (delete-tree! sibling-bak)))))

(defn- run-proc!
  [& args]
  (let [res (apply sh/sh args)]
    (if (zero? (:exit res))
      {:ok? true :out (:out res) :err (:err res)}
      {:ok? false
       :error :command-failed
       :cmd (vec args)
       :exit (:exit res)
       :out (:out res)
       :err (:err res)})))

(defn- collect-tree-files
  "Reads regular files under `root-dir` (excluding `.git`) as `{rel-path -> byte[]}`."
  [^File root-dir]
  (let [root-path (.toPath (.getCanonicalFile root-dir))]
    (reduce (fn [acc ^File f]
              (if (.isFile f)
                (let [rel (.toString (.relativize root-path (.toPath (.getCanonicalFile f))))
                      rel-unix (str/replace rel File/separator "/")]
                  (if (or (= ".git" rel-unix)
                          (str/starts-with? rel-unix ".git/"))
                    acc
                    (assoc acc rel-unix (Files/readAllBytes (.toPath f)))))
                acc))
            {}
            (file-seq root-dir))))

(defn- safe-tar-paths?
  "Verifies every path inside a tar archive is relative, free of `..` traversal,
   and represents only regular files (`-`) or directories (`d`) (rejecting symlinks/hardlinks)."
  [^File tar-gz-file]
  (let [path (.getAbsolutePath tar-gz-file)
        z-res (run-proc! "tar" "-tzf" path)
        v-res (when (:ok? z-res) (run-proc! "tar" "-tvzf" path))]
    (if-not (and (:ok? z-res) (:ok? v-res))
      false
      (let [z-lines (remove str/blank? (str/split-lines (:out z-res)))
            v-lines (remove str/blank? (str/split-lines (:out v-res)))]
        (and (= (count z-lines) (count v-lines))
             (every? (fn [entry]
                       (and (not (str/starts-with? entry "/"))
                            (not (some #(= ".." %) (str/split entry #"/")))))
                     z-lines)
             (every? (fn [line]
                       (contains? #{\- \d} (first line)))
                     v-lines))))))

(defn- base-artifact-url
  [relay-url]
  (let [u (str/replace (str/trim (str relay-url)) #"/+$" "")]
    (if (str/ends-with? u "/relay/v1")
      (subs u 0 (- (count u) (count "/relay/v1")))
      u)))

(defn- http-get-bytes
  [url timeout-ms]
  (try
    (let [client (-> (HttpClient/newBuilder)
                     (.connectTimeout (Duration/ofMillis timeout-ms))
                     (.build))
          req (-> (HttpRequest/newBuilder (URI/create url))
                  (.timeout (Duration/ofMillis timeout-ms))
                  (.GET)
                  (.build))
          resp (.send client req (HttpResponse$BodyHandlers/ofByteArray))]
      (when (= 200 (.statusCode resp))
        (.body resp)))
    (catch Exception _
      nil)))

(defn fetch-blob-bytes!
  "Fetches and SHA-256-verifies blob bytes for `cid` from `cas-dir`, signed Storage RPC
   (`storage-rpc-get-blob!` when both `:pubkey-hex` and `:privkey-bytes` are provided),
   or legacy HTTP `GET /artifact/v1/blob/<cid>` fallback.
   Fails closed immediately across all relays on Storage-RPC HTTP 402 / enforcement errors
   without falling back to raw HTTP."
  [{:keys [cid cas-dir relay-urls timeout-ms subnet pubkey-hex privkey-bytes voucher spend-dac-id
           send-http-rpc! state-atom]
    :or {timeout-ms 10000}}]
  (when (bip043/valid-cid-hex? cid)
    (let [local-res (when cas-dir (blob-fs/read-blob! cas-dir cid))
          local-bs (when (and local-res (:ok? local-res))
                     (get-in local-res [:blob :blob/bytes]))
          can-rpc? (and (schema/non-blank-str? pubkey-hex)
                        (some? privkey-bytes))
          rpc-sender (or send-http-rpc! ln-jvm/jvm-http-rpc-sender!)]
      (if (and local-bs (= cid (data/compute-cid local-bs)))
        local-bs
        (reduce (fn [_ rurl]
                  (let [rpc-res (when can-rpc?
                                  (let [p (promise)]
                                    (ln-shared/storage-rpc-get-blob!
                                     state-atom
                                     {:cid cid
                                      :subnet (or subnet "bitecho.org/dev")
                                      :voucher voucher
                                      :spend-dac-id spend-dac-id}
                                     {:pubkey-hex pubkey-hex
                                      :privkey-bytes privkey-bytes
                                      :relay-url (base-artifact-url rurl)
                                      :relay-only? true
                                      :wire-available? false}
                                     {:send-http-rpc! rpc-sender}
                                     #(deliver p %))
                                    (deref p timeout-ms {:ok? false :error :storage-rpc-timeout})))]
                    (cond
                      (and (:ok? rpc-res) (some? (:bytes rpc-res)) (= cid (data/compute-cid (:bytes rpc-res))))
                      (let [bs (:bytes rpc-res)]
                        (when cas-dir
                          (blob-fs/write-blob! cas-dir {:blob/cid cid
                                                        :blob/media-type (or (:media-type rpc-res) "application/octet-stream")
                                                        :blob/bytes bs}))
                        (reduced bs))

                      (and (map? rpc-res) (conn-core/storage-rpc-payment-or-enforce-error? rpc-res))
                      (do
                        (when state-atom
                          (swap! state-atom fx/record-diag :repo-fetch-storage-rpc-payment-required))
                        (reduced nil))

                      :else
                      (do
                        (when state-atom
                          (swap! state-atom fx/record-diag :repo-fetch-legacy-http-blob-fallback))
                        (let [url (str (base-artifact-url rurl) "/artifact/v1/blob/" cid)
                              bs (http-get-bytes url timeout-ms)]
                          (if (and bs (= cid (data/compute-cid bs)))
                            (do
                              (when cas-dir
                                (blob-fs/write-blob! cas-dir {:blob/cid cid
                                                              :blob/media-type "application/octet-stream"
                                                              :blob/bytes bs}))
                              (reduced bs))
                            nil))))))
                nil
                relay-urls)))))

(defn- fetch-pointer-manifest-cid
  [{:keys [subnet-id path authority relay-urls timeout-ms] :or {timeout-ms 10000}}]
  (some (fn [rurl]
          (let [enc #(URLEncoder/encode (str %) "UTF-8")
                qs (cond-> (str "subnet=" (enc subnet-id) "&path=" (enc path))
                     authority (str "&authority=" (enc authority)))
                url (str (base-artifact-url rurl) "/artifact/v1/pointer?" qs)
                bs (http-get-bytes url timeout-ms)]
            (when bs
              (let [s (String. ^bytes bs StandardCharsets/UTF_8)
                    parsed (or (try (fressian/read-edn-bounded s) (catch Exception _ nil))
                               (try (json/read-str s :key-fn keyword) (catch Exception _ nil)))]
                (or (:cid parsed)
                    (:target parsed)
                    (get-in parsed [:pointer :pointer/target]))))))
        relay-urls))

(defn create-snapshot-artifacts!
  "Creates content-addressed BIP-043 `:git-bundle-v2` snapshot artifacts from a local
   Git repo:
   - `git bundle` (incremental from `base-rev` when given, else full history)
   - deterministic `.tar.gz` via `git archive`
   - `GLEP 74` working-tree manifest verified against the unpacked tarball
   - Ed25519-signed `repo-manifest.edn` stored in `cas-dir`"
  [{:keys [repo-dir repo-name ref tag base-rev base-manifest-cid base-bundle-cid cas-dir signers]}]
  (let [tmp (make-tmp-dir! "bip043-snap-")]
    (try
      (let [target-ref (or ref "HEAD")
            rev-res (run-proc! "git" "-C" (str repo-dir) "rev-parse" target-ref)]
        (if-not (:ok? rev-res)
          (assoc rev-res :step :rev-parse)
          (let [head-sha (str/trim (:out rev-res))
                bundle-file (io/file tmp "repo.bundle")
                tar-file (io/file tmp "repo.tar.gz")
                tree-dir (io/file tmp "tree")
                bundle-spec (if (schema/non-blank-str? base-rev)
                              (str base-rev ".." target-ref)
                              target-ref)
                b-res (run-proc! "git" "-C" (str repo-dir) "bundle" "create"
                                 (.getAbsolutePath bundle-file) bundle-spec)]
            (if-not (:ok? b-res)
              (assoc b-res :step :git-bundle-create)
              (let [a-res (run-proc! "git" "-C" (str repo-dir) "archive"
                                     "--format=tar.gz" "-o" (.getAbsolutePath tar-file) target-ref)]
                (if-not (:ok? a-res)
                  (assoc a-res :step :git-archive)
                  (do
                    (.mkdirs tree-dir)
                    (let [u-res (run-proc! "tar" "-xzf" (.getAbsolutePath tar-file)
                                           "-C" (.getAbsolutePath tree-dir))]
                      (if-not (:ok? u-res)
                        (assoc u-res :step :unpack-tar-for-glep74)
                        (let [tree-files (collect-tree-files tree-dir)
                              glep (bip043/build-glep74-manifest tree-files)]
                          (if-not (:ok? glep)
                            glep
                            (let [bundle-bytes (Files/readAllBytes (.toPath bundle-file))
                                  bundle-cid (data/compute-cid bundle-bytes)
                                  tar-bytes (Files/readAllBytes (.toPath tar-file))
                                  tar-cid (data/compute-cid tar-bytes)
                                  _ (.mkdirs (io/file cas-dir))
                                  _ (blob-fs/write-blob! cas-dir {:blob/cid bundle-cid
                                                                  :blob/media-type "application/octet-stream"
                                                                  :blob/bytes bundle-bytes})
                                  _ (blob-fs/write-blob! cas-dir {:blob/cid tar-cid
                                                                  :blob/media-type "application/gzip"
                                                                  :blob/bytes tar-bytes})
                                  _ (blob-fs/write-blob! cas-dir {:blob/cid (:manifest-cid glep)
                                                                  :blob/media-type "text/plain"
                                                                  :blob/bytes (:bytes glep)})
                                  base-m (cond-> {:manifest/version 1
                                                  :storage-format :git-bundle-v2
                                                  :repo (or repo-name "bitecho")
                                                  :ref (or ref "refs/heads/main")
                                                  :tag (or tag "verified")
                                                  :commit-sha head-sha
                                                  :bundle-cid bundle-cid
                                                  :tarball-cid tar-cid
                                                  :manifest-cid (:manifest-cid glep)}
                                           base-bundle-cid (assoc :base-bundle-cid base-bundle-cid)
                                           base-manifest-cid (assoc :base-manifest-cid base-manifest-cid))
                                  signed-m (reduce (fn [m {:keys [privkey pubkey]}]
                                                     (bip043/sign-repo-manifest m privkey pubkey))
                                                   base-m
                                                   signers)
                                  m-bytes (.getBytes (pr-str signed-m) StandardCharsets/UTF_8)
                                  m-cid (data/compute-cid m-bytes)
                                  _ (blob-fs/write-blob! cas-dir {:blob/cid m-cid
                                                                  :blob/media-type "application/edn"
                                                                  :blob/bytes m-bytes})]
                              {:ok? true
                               :manifest signed-m
                               :manifest-blob-cid m-cid
                               :bundle-cid bundle-cid
                               :tarball-cid tar-cid
                               :glep74-cid (:manifest-cid glep)}))))))))))))
      (finally
        (delete-tree! tmp)))))

(defn- read-manifest-by-cid
  [cid fetch-opts]
  (when-let [bs (fetch-blob-bytes! (assoc fetch-opts :cid cid))]
    (try
      (let [m (fressian/read-edn-bounded (String. ^bytes bs StandardCharsets/UTF_8))]
        (when (map? m) m))
      (catch Exception _
        nil))))

(defn- hydrate-manifest-chain!
  "Loads `tip-manifest` and walks `:base-manifest-cid` ancestors in CAS/relays to populate
   `:manifest-by-bundle-cid` and `:blob-bytes-by-cid` for `bip043/resolve-repo-fetch-plan`."
  [tip-manifest fetch-opts]
  (loop [cur tip-manifest
         visited-m #{}
         manifests {}
         blobs {}
         depth 0]
    (let [b-cid (:bundle-cid cur)
          b-bytes (when b-cid (fetch-blob-bytes! (assoc fetch-opts :cid b-cid)))
          next-manifests (if b-cid (assoc manifests b-cid cur) manifests)
          next-blobs (if (and b-cid b-bytes) (assoc blobs b-cid b-bytes) blobs)
          parent-m-cid (:base-manifest-cid cur)]
      (cond
        (not parent-m-cid)
        {:manifests next-manifests :blobs next-blobs}

        (or (contains? visited-m parent-m-cid)
            (>= depth bip043/max-bundle-chain-depth))
        {:manifests next-manifests :blobs next-blobs}

        :else
        (if-let [parent-m (read-manifest-by-cid parent-m-cid fetch-opts)]
          (recur parent-m
                 (conj visited-m parent-m-cid)
                 next-manifests
                 next-blobs
                 (inc depth))
          {:manifests next-manifests :blobs next-blobs})))))

(defn fetch-repo!
  "Fetches a BIP-043 repository manifest, verifies owner quorum & format dispatch,
   resolves and verifies the full `:base-bundle-cid` chain topologically, hydrates a
   bare Git mirror in `cache-dir`, extracts verified `.tar.gz` into `unpack-dir`, and
   enforces cross-format `GLEP 74` equivalence between mirror and tarball."
  [{:keys [manifest-cid manifest-blob-cid cas-dir relay-urls subnet-id subnet path authority
           cache-dir unpack-dir trusted-owners quorum-threshold
           pubkey-hex privkey-bytes voucher spend-dac-id send-http-rpc! state-atom timeout-ms]}]
  (let [eff-subnet (or subnet subnet-id)
        fetch-opts (cond-> {:cas-dir cas-dir
                            :relay-urls relay-urls}
                     eff-subnet (assoc :subnet eff-subnet)
                     pubkey-hex (assoc :pubkey-hex pubkey-hex)
                     privkey-bytes (assoc :privkey-bytes privkey-bytes)
                     voucher (assoc :voucher voucher)
                     spend-dac-id (assoc :spend-dac-id spend-dac-id)
                     send-http-rpc! (assoc :send-http-rpc! send-http-rpc!)
                     state-atom (assoc :state-atom state-atom)
                     timeout-ms (assoc :timeout-ms timeout-ms))
        tip-cid (or manifest-cid
                    manifest-blob-cid
                    (when (and subnet-id path (seq relay-urls))
                      (fetch-pointer-manifest-cid {:subnet-id subnet-id
                                                   :path path
                                                   :authority authority
                                                   :relay-urls relay-urls})))]
    (if-not (bip043/valid-cid-hex? tip-cid)
      {:ok? false :error :invalid-or-missing-manifest-cid :cid tip-cid}
      (if-let [tip-manifest (read-manifest-by-cid tip-cid fetch-opts)]
        (let [{:keys [manifests blobs]} (hydrate-manifest-chain! tip-manifest fetch-opts)
              plan (bip043/resolve-repo-fetch-plan
                    tip-manifest
                    {:trusted-owners trusted-owners
                     :quorum-threshold (or quorum-threshold 2)
                     :manifest-by-bundle-cid manifests
                     :blob-bytes-by-cid blobs})]
          (if-not (:ok? plan)
            plan
            (let [tmp (make-tmp-dir! "bip043-fetch-")
                  staged-mirror (io/file tmp "mirror.git")
                  staged-unpack (io/file tmp "unpack-verify")
                  mirror-target (io/file (or cache-dir staged-mirror))
                  unpack-file (when unpack-dir (io/file unpack-dir))]
              (try
                (let [res
                      (do
                        (.mkdirs staged-mirror)
                        (let [init-res (run-proc! "git" "init" "--bare" (.getAbsolutePath staged-mirror))]
                          (if-not (:ok? init-res)
                            (assoc init-res :step :git-init-bare)
                            (let [apply-err
                                  (reduce (fn [_ {:keys [bundle-cid bytes]}]
                                            (let [bf (io/file tmp (str bundle-cid ".bundle"))]
                                              (Files/write (.toPath bf) ^bytes bytes (into-array java.nio.file.OpenOption []))
                                              (let [v-res (run-proc! "git" "-C" (.getAbsolutePath staged-mirror)
                                                                     "bundle" "verify" (.getAbsolutePath bf))]
                                                (if-not (:ok? v-res)
                                                  (reduced (assoc v-res :step :git-bundle-verify :bundle-cid bundle-cid))
                                                  (let [f-res (run-proc! "git" "-C" (.getAbsolutePath staged-mirror)
                                                                         "fetch" (.getAbsolutePath bf) "+refs/*:refs/*")]
                                                    (when-not (:ok? f-res)
                                                      (reduced (assoc f-res :step :git-bundle-fetch :bundle-cid bundle-cid))))))))
                                          nil
                                          (:bundle-chain plan))]
                              (if apply-err
                                apply-err
                                (let [target-ref (:ref tip-manifest)
                                      rev-res (run-proc! "git" "-C" (.getAbsolutePath staged-mirror)
                                                         "rev-parse" target-ref)]
                                  (if-not (:ok? rev-res)
                                    (assoc rev-res :step :verify-head-ref :ref target-ref)
                                    (let [resolved-sha (str/trim (:out rev-res))]
                                      (if (not= resolved-sha (:commit-sha tip-manifest))
                                        {:ok? false
                                         :error :commit-sha-mismatch
                                         :expected (:commit-sha tip-manifest)
                                         :actual resolved-sha}
                                        (let [_ (when (str/starts-with? target-ref "refs/")
                                                  (run-proc! "git" "-C" (.getAbsolutePath staged-mirror)
                                                             "symbolic-ref" "HEAD" target-ref))
                                              mirror-tar (io/file tmp "mirror-export.tar.gz")
                                              mirror-tree (io/file tmp "mirror-tree")
                                              _ (.mkdirs mirror-tree)
                                              _ (run-proc! "git" "-C" (.getAbsolutePath staged-mirror)
                                                           "archive" "--format=tar.gz"
                                                           "-o" (.getAbsolutePath mirror-tar)
                                                           resolved-sha)
                                              _ (run-proc! "tar" "-xzf" (.getAbsolutePath mirror-tar)
                                                           "-C" (.getAbsolutePath mirror-tree))
                                              mirror-files (collect-tree-files mirror-tree)
                                              glep-cid (:manifest-cid tip-manifest)
                                              glep-bytes (fetch-blob-bytes! (assoc fetch-opts :cid glep-cid))
                                              glep-text (when glep-bytes (String. ^bytes glep-bytes StandardCharsets/UTF_8))
                                              parsed-glep (when glep-text (bip043/parse-glep74-manifest glep-text))
                                              glep-mirror-v (if parsed-glep
                                                              (bip043/verify-glep74-manifest parsed-glep mirror-files)
                                                              {:ok? false :error :missing-glep74-manifest :cid glep-cid})]
                                          (if-not (:ok? glep-mirror-v)
                                            glep-mirror-v
                                            (let [tar-cid (:tarball-cid tip-manifest)
                                                  tar-bytes (when tar-cid (fetch-blob-bytes! (assoc fetch-opts :cid tar-cid)))
                                                  unpack-check
                                                  (when (or unpack-file tar-cid)
                                                    (cond
                                                      (and tar-cid (nil? tar-bytes))
                                                      {:ok? false :error :missing-tarball-blob :cid tar-cid}

                                                      tar-bytes
                                                      (let [tf (io/file tmp "snapshot.tar.gz")]
                                                        (Files/write (.toPath tf) ^bytes tar-bytes (into-array java.nio.file.OpenOption []))
                                                        (if-not (safe-tar-paths? tf)
                                                          {:ok? false :error :unsafe-tar-path :cid tar-cid}
                                                          (do
                                                            (.mkdirs staged-unpack)
                                                            (let [x-res (run-proc! "tar" "-xzf" (.getAbsolutePath tf)
                                                                                   "-C" (.getAbsolutePath staged-unpack))]
                                                              (if-not (:ok? x-res)
                                                                x-res
                                                                (let [unpack-files (collect-tree-files staged-unpack)
                                                                      v-u (bip043/verify-glep74-manifest parsed-glep unpack-files)
                                                                      eq-v (bip043/tree-equivalent? mirror-files unpack-files)]
                                                                  (cond
                                                                    (not (:ok? v-u)) v-u
                                                                    (not (:ok? eq-v)) eq-v
                                                                    :else {:ok? true :unpacked? true})))))))

                                                      :else {:ok? true}))]
                                              (if (and unpack-check (not (:ok? unpack-check)))
                                                unpack-check
                                                (do
                                                  (when cache-dir
                                                    (commit-staged-dir! staged-mirror mirror-target))
                                                  (when (and unpack-file (:unpacked? unpack-check))
                                                    (commit-staged-dir! staged-unpack unpack-file))
                                                  {:ok? true
                                                   :head-sha resolved-sha
                                                   :chain-length (count (:bundle-chain plan))
                                                   :glep74-verified? true
                                                   :mirror-dir (.getAbsolutePath mirror-target)
                                                   :unpack-dir (when unpack-file (.getAbsolutePath unpack-file))
                                                   :manifest tip-manifest}))))))))))))))]
                  (when (or cache-dir (not (:ok? res)))
                    (delete-tree! tmp))
                  res)
                (catch Throwable t
                  (delete-tree! tmp)
                  (throw t))))))
        {:ok? false :error :manifest-not-found :cid tip-cid}))))

(defn- parse-kv-flags
  [args]
  (loop [xs args
         opts {:multi {}}]
    (if (empty? xs)
      opts
      (let [k (first xs)]
        (if (str/starts-with? (str k) "--")
          (let [kw (keyword (subs (str k) 2))]
            (if (empty? (rest xs))
              (assoc opts :missing-value-flag kw)
              (let [v (second xs)]
                (recur (nnext xs)
                       (-> opts
                           (assoc kw v)
                           (update-in [:multi kw] (fnil conj []) v))))))
          (recur (rest xs) (assoc opts :subcmd (or (:subcmd opts) k))))))))

(defn- read-signers-edn
  [path]
  (try
    (let [entries (fressian/read-edn-bounded (slurp path))]
      (if (and (sequential? entries)
               (every? (fn [e]
                         (and (map? e)
                              (string? (:pubkey e))
                              (or (bytes? (:privkey e))
                                  (string? (:privkey-hex e)))))
                       entries))
        {:ok? true
         :signers (mapv (fn [e]
                          {:pubkey (:pubkey e)
                           :privkey (or (:privkey e)
                                        (fressian/hex->bytes (:privkey-hex e)))})
                        entries)}
        {:ok? false :error :invalid-signers-edn :path path}))
    (catch Exception e
      {:ok? false :error :invalid-signers-edn :path path :detail (.getMessage e)})))

(defn- resolve-cli-signers
  [opts]
  (let [pubkeys (get-in opts [:multi :owner-pubkey] [])
        privs (get-in opts [:multi :privkey-hex] [])]
    (if (not= (count pubkeys) (count privs))
      {:ok? false
       :error :mismatched-signer-flags
       :pubkey-count (count pubkeys)
       :privkey-count (count privs)}
      (let [pair-signers (try
                           {:ok? true
                            :signers (mapv (fn [pk sk]
                                             {:pubkey pk
                                              :privkey (fressian/hex->bytes sk)})
                                           pubkeys
                                           privs)}
                           (catch Exception e
                             {:ok? false :error :invalid-privkey-hex :detail (.getMessage e)}))]
        (if-not (:ok? pair-signers)
          pair-signers
          (if-let [s-path (:signers-edn opts)]
            (let [file-res (read-signers-edn s-path)]
              (if-not (:ok? file-res)
                file-res
                {:ok? true
                 :signers (vec (concat (:signers pair-signers) (:signers file-res)))}))
            pair-signers))))))

(defn run-cli
  "Executes `bitecho.shell.repo-fetch` CLI arguments (`fetch` / `snapshot` subcommands)
   and returns the structured result map without exiting the JVM."
  [args]
  (let [opts (parse-kv-flags args)]
    (if-let [bad-flag (:missing-value-flag opts)]
      {:ok? false :error :missing-flag-value :flag (name bad-flag)}
      (let [subcmd (or (:subcmd opts) "fetch")
            owners (when-let [o (:trusted-owners opts)]
                     (into #{} (remove str/blank?) (str/split o #",")))
            quorum (when-let [q (:quorum opts)]
                     (Long/parseLong q))
            relay-urls (when-let [r (:relay-urls opts)]
                         (vec (remove str/blank? (str/split r #","))))]
        (case subcmd
          "snapshot"
          (let [s-res (resolve-cli-signers opts)]
            (if-not (:ok? s-res)
              s-res
              (create-snapshot-artifacts!
               {:repo-dir (:repo-dir opts ".")
                :repo-name (:repo-name opts "bitecho")
                :ref (:ref opts "refs/heads/main")
                :tag (:tag opts "verified")
                :base-rev (:base-rev opts)
                :base-manifest-cid (:base-manifest-cid opts)
                :base-bundle-cid (:base-bundle-cid opts)
                :cas-dir (:cas-dir opts "/tmp/bitecho-repo-cas")
                :signers (:signers s-res)})))
          "fetch"
          (let [priv-res (if-let [sk-hex (:privkey-hex opts)]
                           (try
                             {:ok? true :bytes (fressian/hex->bytes sk-hex)}
                             (catch Exception e
                               {:ok? false :error :invalid-privkey-hex :detail (.getMessage e)}))
                           {:ok? true :bytes nil})]
            (if-not (:ok? priv-res)
              priv-res
              (fetch-repo!
               {:manifest-cid (:manifest-cid opts)
                :cas-dir (:cas-dir opts)
                :relay-urls relay-urls
                :subnet-id (:subnet-id opts)
                :subnet (schema/kget opts :subnet :subnet-id)
                :path (:path opts)
                :authority (:authority opts)
                :cache-dir (:cache-dir opts)
                :unpack-dir (:unpack-dir opts)
                :trusted-owners owners
                :quorum-threshold quorum
                :pubkey-hex (:pubkey-hex opts)
                :privkey-bytes (:bytes priv-res)
                :voucher (:voucher opts)
                :spend-dac-id (:spend-dac-id opts)})))
          {:ok? false :error :unknown-subcommand :subcmd subcmd})))))

(defn -main
  "CLI entrypoint for `bitecho.shell.repo-fetch` (`fetch` / `snapshot` subcommands)."
  [& args]
  (let [res (run-cli args)]
    (println (json/write-str (dissoc res :bytes)))
    (System/exit (if (:ok? res) 0 1))))
