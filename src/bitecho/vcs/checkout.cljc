(ns bitecho.vcs.checkout
  "Pure Sans-IO `:vcs/tree` checkout planner, hardened materializer (`0700` dir,
   `\"100644\"`/`\"100755\"` modes, `Prism L2` byte cap & `ENOSPC` fail-closed),
   deterministic Git `fast-import` stream exporter, pure `ctl vcs` parser, and
   `BIP-052 §2.3.1` Datalog lifecycle entity projector (`0` atoms, Rule 2)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.vcs.patch :as vcs-patch]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]))

(def max-safe-integer
  "IEEE-754 / JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), preventing BigInt `(long ...)` throws."
  9007199254740991)

(def default-max-checkout-bytes
  "Default maximum aggregate checkout size in bytes (`64 MiB`, Prism L2)."
  (* 64 1024 1024))

(def checkout-root-dir-mode
  "Default restrictive directory permission for materialized checkout workspaces."
  "0700")

(def valid-lifecycle-entity-types
  "Canonical BIP-052 §2.3.1 Datalog lifecycle entity types."
  #{:entity/issue :entity/bip :entity/patch :entity/commit})

(defn- safe-pos-int?
  [x]
  (boolean (and (integer? x) (>= x 1) (<= x max-safe-integer))))

(defn- safe-nat-int?
  [x]
  (boolean (and (integer? x) (>= x 0) (<= x max-safe-integer))))

(defn plan-checkout
  "Validates a `:vcs/tree` and resolves all blobs in deterministic sorted path order,
   verifying every blob CID and enforcing `:max-checkout-bytes` fail-closed (`Prism L2`)."
  ([tree blob-lookup-fn]
   (plan-checkout tree blob-lookup-fn {}))
  ([tree blob-lookup-fn {:keys [max-checkout-bytes expected-tree-cid]
                         :or {max-checkout-bytes default-max-checkout-bytes}}]
   (if-not (safe-pos-int? max-checkout-bytes)
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes max-checkout-bytes}}
     (let [cap (long max-checkout-bytes)
           tv (vcs-patch/validate-tree tree)]
       (if-not (:ok? tv)
         tv
         (let [tree-cid (:tree-cid tv)]
           (if (and expected-tree-cid
                    (not= tree-cid (str/lower-case (str/trim (str expected-tree-cid)))))
             {:ok? false
              :error :vcs-tree-hash-mismatch
              :detail {:expected expected-tree-cid :actual tree-cid}}
             (loop [remaining (seq (into (sorted-map) (:entries tree)))
                    files []
                    total-bytes 0]
               (if (empty? remaining)
                 {:ok? true
                  :tree-cid tree-cid
                  :total-bytes total-bytes
                  :files files}
                 (let [[path {:keys [cid mode]}] (first remaining)
                       raw (blob-lookup-fn cid)]
                   (cond
                     (nil? raw)
                     {:ok? false :error :vcs-missing-base-blob :detail {:path path :cid cid}}

                     :else
                     (let [ba (if (string? raw) (fressian/utf8->bytes raw) raw)]
                       (cond
                         (not (fressian/bytes? ba))
                         {:ok? false :error :vcs-missing-base-blob :detail {:path path :cid cid}}

                         (not= (vcs-patch/blob-cid ba) (str/lower-case cid))
                         {:ok? false :error :vcs-blob-cid-mismatch
                          :detail {:path path :expected cid :actual (vcs-patch/blob-cid ba)}}

                         :else
                         (let [blen (fressian/count-bytes ba)
                               next-total (+ total-bytes blen)]
                           (if (> next-total cap)
                             {:ok? false :error :vcs-checkout-too-large
                              :detail {:bytes next-total :max-checkout-bytes cap}}
                             (recur (rest remaining)
                                    (conj files {:path path :cid (str/lower-case cid) :mode mode :bytes ba})
                                    next-total))))))))))))))))

(defn- join-dest-path
  [dest-dir rel-path]
  (let [clean-dest (str/replace (str dest-dir) #"/+$" "")]
    (str clean-dest "/" rel-path)))

(defn- parent-rel-dir
  [rel-path]
  (let [idx (str/last-index-of rel-path "/")]
    (when (and idx (pos? idx))
      (subs rel-path 0 idx))))

(defn- validate-checkout-plan
  [plan]
  (cond
    (not (and (map? plan) (:ok? plan) (sequential? (:files plan)) (safe-nat-int? (:total-bytes plan))))
    {:ok? false :error :vcs-invalid-checkout-plan}

    :else
    (loop [remaining (:files plan)
           sum-bytes 0]
      (if (empty? remaining)
        (if (= sum-bytes (long (:total-bytes plan)))
          {:ok? true}
          {:ok? false :error :vcs-invalid-checkout-plan
           :detail {:declared (:total-bytes plan) :actual sum-bytes}})
        (let [{:keys [path mode bytes]} (first remaining)]
          (cond
            (not (vcs-patch/valid-vcs-path? path))
            {:ok? false :error :vcs-invalid-path :detail {:path path}}

            (not (contains? vcs-patch/valid-modes mode))
            {:ok? false :error :vcs-invalid-mode :detail {:path path :mode mode}}

            (not (fressian/bytes? bytes))
            {:ok? false :error :vcs-invalid-checkout-plan :detail {:path path :reason :non-bytes}}

            :else
            (recur (rest remaining) (+ sum-bytes (fressian/count-bytes bytes)))))))))

(defn materialize-checkout!
  "Materializes a validated `plan-checkout` result into `dest-dir` via an injected
   `fs-ops` port (`{:check-free-space! :mkdir! :write-file!}`), revalidating the plan,
   requiring `check-free-space!` (`Prism L2`), enforcing `0700` root & nested parent dirs,
   exact `\"100644\"`/`\"100755\"` modes, and fail-closed `ENOSPC`."
  [plan dest-dir {:keys [check-free-space! mkdir! write-file!]}]
  (cond
    (and (map? plan) (false? (:ok? plan)))
    plan

    (or (not (string? dest-dir)) (str/blank? dest-dir) (str/includes? dest-dir "\u0000"))
    {:ok? false :error :vcs-invalid-dest-dir :detail {:dest-dir dest-dir}}

    (not (fn? check-free-space!))
    {:ok? false :error :vcs-missing-free-space-check}

    (or (not (fn? mkdir!)) (not (fn? write-file!)))
    {:ok? false :error :vcs-invalid-fs-ops}

    :else
    (let [pv (validate-checkout-plan plan)]
      (if-not (:ok? pv)
        pv
        (let [space-res (check-free-space! dest-dir (long (:total-bytes plan)))]
          (if-not (:ok? space-res)
            space-res
            (let [mk-root (mkdir! dest-dir checkout-root-dir-mode)]
              (if-not (:ok? mk-root)
                mk-root
                (loop [remaining (:files plan)
                       created-dirs #{dest-dir}
                       written 0]
                  (if (empty? remaining)
                    {:ok? true
                     :tree-cid (:tree-cid plan)
                     :dest-dir dest-dir
                     :files-written written
                     :total-bytes (:total-bytes plan)}
                    (let [{:keys [path mode bytes]} (first remaining)
                          p-rel (parent-rel-dir path)
                          p-full (when p-rel (join-dest-path dest-dir p-rel))
                          mk-res (if (and p-full (not (contains? created-dirs p-full)))
                                   (mkdir! p-full checkout-root-dir-mode)
                                   {:ok? true})]
                      (if-not (:ok? mk-res)
                        mk-res
                        (let [full-path (join-dest-path dest-dir path)
                              w-res (write-file! full-path bytes mode)]
                          (if-not (:ok? w-res)
                            w-res
                            (recur (rest remaining)
                                   (if p-full (conj created-dirs p-full) created-dirs)
                                   (inc written))))))))))))))))

(defn- valid-git-ref-name?
  [s]
  (boolean (and (string? s)
                (re-matches #"[A-Za-z0-9._/\-]{1,128}" s)
                (not (str/starts-with? s "/"))
                (not (str/ends-with? s "/"))
                (not (str/includes? s ".."))
                (not (str/includes? s "//"))
                (every? (fn [seg]
                          (and (pos? (count seg))
                               (not (str/starts-with? seg "."))
                               (not (str/ends-with? seg ".lock"))))
                        (str/split s #"/" -1)))))

(defn- single-line-header-safe?
  [s]
  (boolean (and (string? s)
                (pos? (count s))
                (not (str/includes? s "\n"))
                (not (str/includes? s "\r"))
                (not (str/includes? s "\u0000"))
                (not (str/includes? s "<"))
                (not (str/includes? s ">")))))

(defn plan-export-git
  "Produces a deterministic Git `fast-import` stream from a verified `:vcs/tree`
   without invoking `/usr/bin/git` (`0` subprocesses, JVM & CLJS identical)."
  ([tree blob-lookup-fn]
   (plan-export-git tree blob-lookup-fn {}))
  ([tree blob-lookup-fn {:keys [branch commit-message author-name author-email timestamp-sec max-checkout-bytes]
                         :or {branch "main"
                              commit-message "Bitecho VCS export"
                              author-name "Bitecho VCS"
                              author-email "vcs@bitecho.org"
                              timestamp-sec 0
                              max-checkout-bytes default-max-checkout-bytes}}]
   (cond
     (not (valid-git-ref-name? branch))
     {:ok? false :error :vcs-invalid-git-ref :detail {:branch branch}}

     (or (not (single-line-header-safe? author-name))
         (not (single-line-header-safe? author-email))
         (not (string? commit-message))
         (not (safe-nat-int? timestamp-sec)))
     {:ok? false :error :vcs-invalid-git-header}

     :else
     (let [plan (plan-checkout tree blob-lookup-fn {:max-checkout-bytes max-checkout-bytes})]
       (if-not (:ok? plan)
         plan
         (if-let [bad-file (some #(when-not (vcs-patch/valid-utf8-text-bytes? (:bytes %)) %) (:files plan))]
           {:ok? false :error :vcs-binary-or-non-utf8-not-supported :detail {:path (:path bad-file)}}
           (let [msg-bytes (fressian/utf8->bytes commit-message)
                 header (str "commit refs/heads/" branch "\n"
                             "committer " author-name " <" author-email "> " (long timestamp-sec) " +0000\n"
                             "data " (fressian/count-bytes msg-bytes) "\n"
                             commit-message "\n"
                             "deleteall\n")
                 entries-str (apply str
                                    (map (fn [{:keys [path mode bytes]}]
                                           (str "M " mode " inline " path "\n"
                                                "data " (fressian/count-bytes bytes) "\n"
                                                (fressian/bytes->utf8 bytes) "\n"))
                                         (:files plan)))]
             {:ok? true
              :tree-cid (:tree-cid plan)
              :total-bytes (:total-bytes plan)
              :stream (str header entries-str "done\n")})))))))

;; =============================================================================
;; Pure `ctl vcs` Command Parser (BIP-052 §2.3.2, Lumen seq 218 L3)
;; =============================================================================

(defn- parse-safe-pos-long-str
  [s]
  (when (and (string? s) (re-matches #"[0-9]{1,16}" s))
    (let [n #?(:clj (try (Long/parseLong s) (catch Exception _ nil))
               :cljs (let [v (js/Number s)]
                       (when (and (js/Number.isSafeInteger v) (pos? v)) v)))]
      (when (safe-pos-int? n) n))))

(defn- parse-safe-nat-long-str
  [s]
  (when (and (string? s) (re-matches #"[0-9]{1,16}" s))
    (let [n #?(:clj (try (Long/parseLong s) (catch Exception _ nil))
               :cljs (let [v (js/Number s)]
                       (when (and (js/Number.isSafeInteger v) (>= v 0)) v)))]
      (when (safe-nat-int? n) n))))

(defn- normalize-vcs-opt-path
  [raw-path]
  (when (some? raw-path)
    (let [trimmed (str/trim (str raw-path))
          stripped (str/replace trimmed #"^/+" "")]
      (cond
        (or (str/blank? stripped)
            (str/includes? trimmed "..")
            (str/includes? trimmed "\u0000")
            (str/includes? trimmed "\\"))
        {:ok? false :error :vcs-invalid-path :detail {:path raw-path}}

        :else
        {:ok? true :path stripped}))))

(defn decode-and-validate-vcs-tree
  "BIP-052 Phase A: Purely decodes EDN or canonical Fressian `:vcs/tree` bytes and
   validates closed schema, path hygiene, string modes, CIDs, and optional tree-cid."
  ([raw-bytes]
   (decode-and-validate-vcs-tree raw-bytes {}))
  ([raw-bytes opts]
   (if-not raw-bytes
     {:ok? false :error :vcs-invalid-tree-blob}
     (let [tree (or (try
                      (let [m (edn/read-string (fressian/bytes->utf8 raw-bytes))]
                        (when (map? m) m))
                      (catch #?(:clj Exception :cljs :default) _ nil))
                    (try
                      (let [m (fressian/decode-wire raw-bytes)]
                        (when (map? m) m))
                      (catch #?(:clj Exception :cljs :default) _ nil)))]
       (if-not (map? tree)
         {:ok? false :error :vcs-invalid-tree-blob}
         (let [v (vcs-patch/validate-tree tree (or opts {}))]
           (if-not (:ok? v)
             v
             {:ok? true
              :tree tree
              :tree-cid (:tree-cid v)})))))))

(defn build-vcs-tree-from-files
  "BIP-052 Phase A: Purely validates scanned `{:path :bytes :mode}` entries, enforces
   per-file and aggregate size/count caps fail-closed, builds canonical `:vcs/tree`,
   and encodes deterministic Fressian tree blob bytes whose CID equals `:tree-cid`."
  ([file-entries]
   (build-vcs-tree-from-files file-entries {}))
  ([file-entries {:keys [max-file-bytes max-tree-entries max-checkout-bytes]
                  :or {max-file-bytes vcs-patch/default-max-file-bytes
                       max-tree-entries vcs-patch/default-max-tree-entries
                       max-checkout-bytes default-max-checkout-bytes}}]
   (cond
     (not (safe-pos-int? max-file-bytes))
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-file-bytes max-file-bytes}}

     (not (safe-pos-int? max-checkout-bytes))
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes max-checkout-bytes}}

     (not (sequential? file-entries))
     {:ok? false :error :vcs-invalid-source-dir}

     (> (count file-entries) (long max-tree-entries))
     {:ok? false :error :vcs-tree-too-large
      :detail {:entries (count file-entries) :max-tree-entries max-tree-entries}}

     :else
     (let [sorted-entries (sort-by #(str (:path %)) file-entries)
           file-cap (long max-file-bytes)
           total-cap (long max-checkout-bytes)]
       (loop [rem sorted-entries
              entries (sorted-map)
              file-blobs {}
              total-bytes 0]
         (if (empty? rem)
           (let [base-tree {:schema vcs-patch/tree-schema
                            :entries entries}
                 enc (vcs-patch/encode-tree-blob base-tree)]
             (if-not (:ok? enc)
               enc
               {:ok? true
                :tree (:tree enc)
                :tree-cid (:tree-cid enc)
                :tree-blob (:blob enc)
                :file-blobs file-blobs
                :files-count (count entries)
                :total-bytes total-bytes}))
           (let [{:keys [path bytes mode]} (first rem)
                 eff-mode (or mode "100644")]
             (cond
               (not (vcs-patch/valid-vcs-path? path))
               {:ok? false :error :vcs-invalid-path :detail {:path path}}

               (contains? entries path)
               {:ok? false :error :vcs-duplicate-import-path :detail {:path path}}

               (not (contains? vcs-patch/valid-modes eff-mode))
               {:ok? false :error :vcs-invalid-mode :detail {:path path :mode eff-mode}}

               (not (fressian/bytes? bytes))
               {:ok? false :error :vcs-invalid-file-bytes :detail {:path path}}

               :else
               (let [sz (fressian/count-bytes bytes)
                     next-total (+ total-bytes sz)]
                 (cond
                   (> sz file-cap)
                   {:ok? false :error :vcs-file-too-large
                    :detail {:path path :bytes sz :max-file-bytes file-cap}}

                   (> next-total total-cap)
                   {:ok? false :error :vcs-checkout-too-large
                    :detail {:total-bytes next-total :max-checkout-bytes total-cap}}

                   :else
                   (let [cid (vcs-patch/blob-cid bytes)
                         blob-map {:blob/cid cid
                                   :blob/bytes bytes
                                   :blob/media-type "application/octet-stream"}]
                     (recur (rest rem)
                            (assoc entries path {:cid cid :mode eff-mode})
                            (assoc file-blobs cid blob-map)
                            next-total))))))))))))

(defn- split-vcs-tokens-opts-and-pos
  [rest-toks]
  (loop [xs rest-toks
         opts {}
         pos []
         after-double-dash? false]
    (if (empty? xs)
      {:opts opts :pos pos}
      (let [t (first xs)]
        (cond
          after-double-dash?
          (recur (subvec xs 1) opts (conj pos t) true)

          (= t "--")
          (recur (subvec xs 1) opts pos true)

          (and (str/starts-with? t "--") (str/includes? t "="))
          (let [[k v] (str/split t #"=" 2)]
            (recur (subvec xs 1) (assoc opts k v) pos false))

          (str/starts-with? t "--")
          (let [val-flag? (contains? schema/value-taking-cli-flags t)
                nxt (second xs)
                takes-next? (and (seq (rest xs))
                                 (or (not (str/starts-with? nxt "--"))
                                     (and val-flag?
                                          (= t "--patch")
                                          (not (contains? cli/ctl-allowed-flags-set (first (str/split nxt #"=" 2)))))))]
            (cond
              (and val-flag? takes-next?)
              (recur (subvec xs 2) (assoc opts t nxt) pos false)

              val-flag?
              {:error {:ok? false :error :vcs-missing-flag-value :detail {:flag t}}}

              :else
              (recur (subvec xs 1) (assoc opts t true) pos false)))

          :else
          (recur (subvec xs 1) opts (conj pos t) false))))))

(defn parse-vcs-ctl-command
  "Purely parses `ctl vcs` subcommands (`checkout`, `export-git`, `fetch`, `import`, `apply`),
   validating flags against `bitecho.light-node.cli/validate-ctl-flags`, 64-hex CIDs, paths,
   byte caps, burn, and seq fail-closed."
  [tokens]
  (let [toks (vec (map str tokens))]
    (cond
      (or (< (count toks) 2) (not= "vcs" (first toks)))
      {:ok? false :error :vcs-invalid-ctl-command}

      :else
      (let [sub (second toks)
            rest-toks (subvec toks 2)
            flag-chk (cli/validate-ctl-flags "ctl" rest-toks)]
        (if-not (:ok? flag-chk)
          {:ok? false :error :vcs-unknown-cli-flag :detail flag-chk}
          (let [split-res (split-vcs-tokens-opts-and-pos rest-toks)]
            (if-let [split-err (:error split-res)]
              split-err
              (let [{:keys [opts pos]} split-res
                    raw-cap (get opts "--max-checkout-bytes")
                    eff-cap (if (some? raw-cap)
                              (parse-safe-pos-long-str (str raw-cap))
                              default-max-checkout-bytes)
                    raw-sub (or (get opts "--subnet-id") (get opts "--subnet"))
                    subnet-id (when (and (some? raw-sub) (not (str/blank? (str raw-sub))))
                                (str/trim (str raw-sub)))
                    local-only? (boolean (or (true? (get opts "--local-only"))
                                             (= "true" (some-> (get opts "--local-only") str str/trim str/lower-case))))
                    sync? (boolean (or (true? (get opts "--sync"))
                                       (= "true" (some-> (get opts "--sync") str str/trim str/lower-case))))
                    raw-seq (get opts "--seq")
                    parsed-seq (when (some? raw-seq) (parse-safe-pos-long-str (str raw-seq)))
                    raw-burn (get opts "--burn")
                    parsed-burn (when (some? raw-burn) (parse-safe-nat-long-str (str raw-burn)))
                    path-chk (normalize-vcs-opt-path (get opts "--path"))]
                (cond
                  (nil? eff-cap)
                  {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes raw-cap}}

                  (and (some? raw-seq) (nil? parsed-seq))
                  {:ok? false :error :vcs-invalid-seq :detail {:seq raw-seq}}

                  (and (some? raw-burn) (nil? parsed-burn))
                  {:ok? false :error :vcs-invalid-burn :detail {:burn raw-burn}}

                  (and path-chk (false? (:ok? path-chk)))
                  path-chk

                  (or (= sub "checkout") (= sub "export-git") (= sub "fetch"))
                  (let [raw-cid (or (get opts "--tree-cid")
                                    (when (= sub "fetch") (get opts "--cid"))
                                    (first pos))]
                    (cond
                      (not (schema/valid-cid64? raw-cid))
                      {:ok? false :error :vcs-invalid-cid :detail {:tree-cid raw-cid}}

                      (= sub "fetch")
                      (cond-> {:ok? true
                               :op :vcs/fetch
                               :tree-cid (str/lower-case raw-cid)
                               :max-checkout-bytes eff-cap
                               :local-only? local-only?
                               :sync? sync?}
                        subnet-id (assoc :subnet-id subnet-id))

                      (= sub "checkout")
                      (let [out-dir (or (get opts "--out-dir") (second pos))]
                        (if (or (not (string? out-dir)) (str/blank? out-dir) (str/includes? out-dir "\u0000"))
                          {:ok? false :error :vcs-invalid-dest-dir :detail {:out-dir out-dir}}
                          (cond-> {:ok? true
                                   :op :vcs/checkout
                                   :tree-cid (str/lower-case raw-cid)
                                   :out-dir out-dir
                                   :max-checkout-bytes eff-cap
                                   :local-only? local-only?
                                   :sync? sync?}
                            subnet-id (assoc :subnet-id subnet-id))))

                      (= sub "export-git")
                      (let [out-file (or (get opts "--out") (second pos))]
                        (if (or (not (string? out-file)) (str/blank? out-file) (str/includes? out-file "\u0000"))
                          {:ok? false :error :vcs-invalid-dest-dir :detail {:out out-file}}
                          (cond-> {:ok? true
                                   :op :vcs/export-git
                                   :tree-cid (str/lower-case raw-cid)
                                   :out out-file
                                   :max-checkout-bytes eff-cap
                                   :local-only? local-only?
                                   :sync? sync?}
                            subnet-id (assoc :subnet-id subnet-id))))))

                  (= sub "import")
                  (let [in-dir (or (get opts "--in-dir") (first pos))]
                    (if (or (not (string? in-dir)) (str/blank? in-dir) (str/includes? in-dir "\u0000"))
                      {:ok? false :error :vcs-invalid-source-dir :detail {:in-dir in-dir}}
                      (cond-> {:ok? true
                               :op :vcs/import
                               :in-dir in-dir
                               :max-checkout-bytes eff-cap
                               :local-only? local-only?}
                        subnet-id (assoc :subnet-id subnet-id)
                        path-chk (assoc :path (:path path-chk))
                        (some? parsed-seq) (assoc :seq parsed-seq)
                        (some? parsed-burn) (assoc :burn parsed-burn))))

                  (= sub "apply")
                  (let [raw-base (or (get opts "--base-tree-cid") (get opts "--tree-cid") (first pos))
                        raw-exp (get opts "--expected-result-tree-cid")
                        patch-str (get opts "--patch")
                        patch-file (get opts "--patch-file")
                        has-patch-str? (and (string? patch-str) (not (str/blank? patch-str)))
                        has-patch-file? (and (string? patch-file)
                                             (not (str/blank? patch-file))
                                             (not (str/includes? patch-file "\u0000")))]
                    (cond
                      (not (schema/valid-cid64? raw-base))
                      {:ok? false :error :vcs-invalid-cid :detail {:base-tree-cid raw-base}}

                      (and (some? raw-exp) (not (schema/valid-cid64? raw-exp)))
                      {:ok? false :error :vcs-invalid-cid :detail {:expected-result-tree-cid raw-exp}}

                      (= has-patch-str? has-patch-file?)
                      {:ok? false :error :vcs-invalid-patch-source
                       :detail {:has-patch has-patch-str? :has-patch-file has-patch-file?}}

                      :else
                      (cond-> {:ok? true
                               :op :vcs/apply
                               :base-tree-cid (str/lower-case raw-base)
                               :max-checkout-bytes eff-cap
                               :local-only? local-only?
                               :sync? sync?}
                        has-patch-str? (assoc :patch patch-str)
                        has-patch-file? (assoc :patch-file patch-file)
                        (some? raw-exp) (assoc :expected-result-tree-cid (str/lower-case raw-exp))
                        subnet-id (assoc :subnet-id subnet-id)
                        path-chk (assoc :path (:path path-chk))
                        (some? parsed-seq) (assoc :seq parsed-seq)
                        (some? parsed-burn) (assoc :burn parsed-burn))))

                  :else
                  {:ok? false :error :vcs-unknown-subcommand :detail {:subcommand sub}})))))))))

;; =============================================================================
;; Pure Datalog Lifecycle Entity Projection (BIP-052 §2.3.1)
;; =============================================================================

(defn project-vcs-lifecycle-datoms
  "Projects a verified `:entity/{issue,bip,patch,commit}` map into deterministic
   Mode B `cap/datalog` `[e a v tx]` datom tuples."
  [{:keys [entity/type entity/id repo pointer-path tree-cid patch-cid bip-cid seq status tx]
    :as entity}]
  (cond
    (or (not (map? entity))
        (not (contains? valid-lifecycle-entity-types type))
        (not (schema/non-blank-string? id))
        (not (safe-nat-int? tx)))
    {:ok? false :error :vcs-invalid-lifecycle-entity}

    (and (some? tree-cid) (not (schema/valid-cid64? tree-cid)))
    {:ok? false :error :vcs-invalid-cid :detail {:tree-cid tree-cid}}

    (and (some? patch-cid) (not (schema/valid-cid64? patch-cid)))
    {:ok? false :error :vcs-invalid-cid :detail {:patch-cid patch-cid}}

    (and (some? bip-cid) (not (schema/valid-cid64? bip-cid)))
    {:ok? false :error :vcs-invalid-cid :detail {:bip-cid bip-cid}}

    (and (some? seq) (not (safe-nat-int? seq)))
    {:ok? false :error :vcs-invalid-lifecycle-entity :detail {:seq seq}}

    :else
    (let [tx-l (long tx)
          attrs (cond-> [[:entity/type type]]
                  (schema/non-blank-string? repo) (conj [:vcs/repo repo])
                  (schema/non-blank-string? pointer-path) (conj [:vcs/pointer-path pointer-path])
                  (some? tree-cid) (conj [:vcs/tree-cid (str/lower-case tree-cid)])
                  (some? patch-cid) (conj [:vcs/patch-cid (str/lower-case patch-cid)])
                  (some? bip-cid) (conj [:vcs/bip-cid (str/lower-case bip-cid)])
                  (some? seq) (conj [:vcs/seq (long seq)])
                  (keyword? status) (conj [:vcs/status status]))
          datoms (mapv (fn [[a v]] [id a v tx-l]) (sort-by (comp str first) attrs))]
      {:ok? true
       :entity/id id
       :entity/type type
       :datoms datoms})))
