(ns bitecho.vcs.checkout
  "Pure Sans-IO `:vcs/tree` checkout planner, injectable materializer (`0700` dir,
   `\"100644\"`/`\"100755\"` modes, `Prism L2` byte cap & `ENOSPC` fail-closed),
   and deterministic Git `fast-import` stream exporter (BIP-052 Wave 2, `S-BIP052-R5`).

   Strictly adheres to AGENTS.md Rule 2 (Pure Functions / Sans-IO, `0` atoms)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.string :as str]))

(def default-max-checkout-bytes
  "Default maximum aggregate checkout size in bytes (`64 MiB`, Prism L2)."
  (* 64 1024 1024))

(def checkout-root-dir-mode
  "Default restrictive directory permission for materialized checkout workspaces."
  "0700")

(defn plan-checkout
  "Validates a `:vcs/tree` and resolves all blobs in deterministic sorted path order,
   verifying every blob CID and enforcing `:max-checkout-bytes` fail-closed (`Prism L2`)."
  ([tree blob-lookup-fn]
   (plan-checkout tree blob-lookup-fn {}))
  ([tree blob-lookup-fn {:keys [max-checkout-bytes expected-tree-cid]
                         :or {max-checkout-bytes default-max-checkout-bytes}}]
   (if-not (and (integer? max-checkout-bytes) (pos? (long max-checkout-bytes)))
     {:ok? false :error :vcs-invalid-checkout-cap :detail {:max-checkout-bytes max-checkout-bytes}}
     (let [tv (vcs-patch/validate-tree tree)]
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
                           (if (> next-total (long max-checkout-bytes))
                             {:ok? false :error :vcs-checkout-too-large
                              :detail {:bytes next-total :max-checkout-bytes max-checkout-bytes}}
                             (recur (rest remaining)
                                    (conj files {:path path :cid (str/lower-case cid) :mode mode :bytes ba})
                                    next-total))))))))))))))))

(defn- join-dest-path
  [dest-dir rel-path]
  (let [clean-dest (str/replace (str dest-dir) #"/+$" "")]
    (str clean-dest "/" rel-path)))

(defn materialize-checkout!
  "Materializes a validated `plan-checkout` result into `dest-dir` via an injected
   `fs-ops` port (`{:check-free-space! :mkdir! :write-file!}`), enforcing `0700` root dir,
   strict relative path hygiene, exact `\"100644\"`/`\"100755\"` modes, and fail-closed `ENOSPC`."
  [plan dest-dir {:keys [check-free-space! mkdir! write-file!]}]
  (cond
    (not (:ok? plan))
    plan

    (or (not (string? dest-dir)) (str/blank? dest-dir) (str/includes? dest-dir "\u0000"))
    {:ok? false :error :vcs-invalid-dest-dir :detail {:dest-dir dest-dir}}

    :else
    (let [space-res (if check-free-space!
                      (check-free-space! dest-dir (long (or (:total-bytes plan) 0)))
                      {:ok? true})]
      (if-not (:ok? space-res)
        space-res
        (let [mk-root (mkdir! dest-dir checkout-root-dir-mode)]
          (if-not (:ok? mk-root)
            mk-root
            (loop [remaining (:files plan)
                   written 0]
              (if (empty? remaining)
                {:ok? true
                 :tree-cid (:tree-cid plan)
                 :dest-dir dest-dir
                 :files-written written
                 :total-bytes (:total-bytes plan)}
                (let [{:keys [path mode bytes]} (first remaining)]
                  (if-not (vcs-patch/valid-vcs-path? path)
                    {:ok? false :error :vcs-invalid-path :detail {:path path}}
                    (let [full-path (join-dest-path dest-dir path)
                          w-res (write-file! full-path bytes mode)]
                      (if-not (:ok? w-res)
                        w-res
                        (recur (rest remaining) (inc written))))))))))))))

(defn- valid-git-ref-name?
  [s]
  (boolean (and (string? s)
                (re-matches #"[A-Za-z0-9._/\-]{1,128}" s)
                (not (str/starts-with? s "/"))
                (not (str/ends-with? s "/"))
                (not (str/includes? s ".."))
                (not (str/includes? s "//")))))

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
         (not (integer? timestamp-sec)))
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
