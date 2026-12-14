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
  (:require [bitecho.index.tracker :as tracker]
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

(defn- http-get-bytes!
  [url-str]
  (let [conn (.openConnection (URL. url-str))]
    (.setConnectTimeout conn 10000)
    (.setReadTimeout conn 15000)
    (with-open [in (.getInputStream conn)]
      (.readAllBytes in))))

(defn fetch-actor-log!
  "Fetches the latest pointer & blob for `actor` from `relay-url`, verifying `SHA-256 == CID`."
  [relay-url subnet actor path]
  (let [base (str/replace (str relay-url) #"/+$" "")
        ptr-url (str base "/artifact/v1/pointer?subnet="
                     (URLEncoder/encode (str subnet) "UTF-8")
                     "&path="
                     (URLEncoder/encode (str path) "UTF-8"))
        ptr-edn (edn/read-string (String. ^bytes (http-get-bytes! ptr-url) "UTF-8"))
        cid (or (:cid ptr-edn) (get-in ptr-edn [:pointer :pointer/target]))]
    (when-not (and (string? cid) (= 64 (count cid)))
      (throw (ex-info (str "Missing or invalid pointer CID for actor " actor " at " path)
                      {:actor actor :path path :pointer-response ptr-edn})))
    (let [blob-url (str base "/artifact/v1/blob/" cid)
          bs (http-get-bytes! blob-url)
          actual (sha256-hex bs)]
      (when (not= actual cid)
        (throw (ex-info (str "SHA-256 mismatch for actor " actor ": expected " cid ", got " actual)
                        {:actor actor :expected cid :actual actual})))
      {:actor (keyword actor)
       :cid cid
       :seq (or (:seq ptr-edn) (get-in ptr-edn [:pointer :pointer/seq]))
       :log (edn/read-string (String. ^bytes bs "UTF-8"))})))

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
          "--bundle" (recur more (assoc opts :bundle v))
          "--burn" (recur more (assoc opts :burn (Long/parseLong v)))
          "--dry-run" (recur (rest xs) (assoc opts :dry-run? true :publish? false))
          "--publish" (recur (rest xs) (assoc opts :publish? true :dry-run? false))
          (throw (ex-info (str "Unknown flag: " k) {:flag k})))))))

(defn- publish-file!
  [{:keys [bundle state-dir subnet relay-url burn]} canonical-path file-path]
  (let [cmd (cond-> ["node" bundle "ctl" "artifact-put"
                     "--state-dir" state-dir
                     "--subnet-id" subnet
                     "--path" canonical-path
                     "--file" file-path
                     "--burn" (str burn)]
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
        fetched (mapv (fn [[actor path]]
                        (fetch-actor-log! (:relay-url opts) (:subnet opts) actor path))
                      (sort-by key tracker/canonical-actor-paths))
        actor-logs (mapv :log fetched)
        actor-cids (into (sorted-map) (map (juxt :actor :cid)) fetched)
        built (tracker/build-steward-snapshot actor-logs
                                              actor-cids
                                              {:steward (:steward opts)
                                               :now-ms (System/currentTimeMillis)})
        snap (:snapshot built)
        md (:markdown built)
        edn-str (with-out-str (pprint/pprint snap))
        _ (when (seq (remove #(= :warning (:severity %)) (:diagnostics built)))
            (throw (ex-info (str "Tracker fold diagnostics (fail-closed, nothing written/published): "
                                 (pr-str (:diagnostics built)))
                            {:diagnostics (:diagnostics built)})))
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
