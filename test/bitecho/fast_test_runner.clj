(ns bitecho.fast-test-runner
  "Dynamic headless JVM test runner for the `:fast` cloud-VM test group.

   Key properties:
   - Zero static 219-namespace `:require` block: loads ONLY the selected namespaces
     via dynamic `require` (`-n <ns>` executes in seconds instead of ~2.5m).
   - No `knossos` / `elle` / `rhizome` dependency on classpath (zero `HeadlessException`).
   - Enforces the versioned `bitecho.fast-test-plan` exclusion list by default, skips
     `^:integration` and `^:slow` vars, supports disjoint `--shard k/N`, and prints
     exact `(tests, assertions, fail, error)` accounting for reviewer comparison."
  (:require [bitecho.fast-test-plan :as plan]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :as t]))

(defn- file->ns-sym
  [test-root ^java.io.File f]
  (let [root-path (.toPath (io/file test-root))
        rel (str (.relativize root-path (.toPath f)))
        norm (-> rel
                 (str/replace #"\\" "/")
                 (str/replace #"\.cljc?$" "")
                 (str/replace "/" ".")
                 (str/replace "_" "-"))]
    (symbol norm)))

(def ^:private default-test-roots
  ["test" "plugins/tracker/test" "plugins/artifact-browser/test" "plugins/rolodex-backup/test"])

(defn discover-test-namespaces
  "Discovers `bitecho.*-test` namespaces from `{test,plugins/*/test}/bitecho/**/*_test.{clj,cljc}`
   without requiring or loading any of them."
  ([] (discover-test-namespaces default-test-roots))
  ([test-root-or-roots]
   (let [roots (if (string? test-root-or-roots) [test-root-or-roots] test-root-or-roots)]
     (->> roots
          (mapcat (fn [test-root]
                    (let [base (io/file test-root "bitecho")]
                      (if-not (.exists base)
                        []
                        (->> (file-seq base)
                             (filter #(.isFile ^java.io.File %))
                             (filter #(re-matches #".*_test\.cljc?$" (.getName ^java.io.File %)))
                             (map #(file->ns-sym test-root %)))))))
          distinct
          (sort-by name)
          vec))))

(defn -main
  "CLI entrypoint for the headless `:fast` cloud-VM test group runner."
  [& args]
  (let [parsed (plan/parse-fast-args args)]
    (when-not (:ok? parsed)
      (binding [*out* *err*]
        (println "FAST-TEST-RUNNER ERROR:" (pr-str parsed)))
      (System/exit 2))
    (let [explicit? (boolean (seq (:namespaces parsed)))
          discovered (if explicit?
                       (:namespaces parsed)
                       (discover-test-namespaces))]
      (when (and (not explicit?) (empty? discovered))
        (binding [*out* *err*]
          (println "FAST-TEST-RUNNER ERROR:"
                   (pr-str {:ok? false
                            :error :empty-test-discovery
                            :diagnostics [{:reason :empty-test-discovery}]})))
        (System/exit 2))
      (let [selection (plan/select-fast-namespaces discovered parsed)
            target-nses (:namespaces selection)
            skip-int? (:skip-integration? parsed)]
        (when (:list? parsed)
          (println (pr-str {:mode :fast
                            :fast-group-version (:fast-group-version selection)
                            :shard (:shard selection)
                            :selected-count (:selected-count selection)
                            :excluded-count (:excluded-count selection)
                            :namespaces target-nses}))
          (System/exit 0))
        (let [sel-check (plan/validate-target-selection
                         selection
                         (assoc parsed :explicit? explicit?))]
          (when-not (:ok? sel-check)
            (binding [*out* *err*]
              (println "FAST-TEST-RUNNER ERROR:"
                       (pr-str (assoc sel-check :mode :fast))))
            (System/exit 2)))
        (doseq [ns-sym target-nses]
          (require ns-sym))
        (let [orig-test-var t/test-var
              skipped (atom 0)
              results (if skip-int?
                        (with-redefs [t/test-var
                                      (fn [v]
                                        (let [m (meta v)]
                                          (if (or (:integration m) (:slow m))
                                            (do
                                              (swap! skipped inc)
                                              (println "Skipping"
                                                       (if (:integration m) "^:integration" "^:slow")
                                                       "test:" (str (ns-name (:ns m)) "/" (:name m))))
                                            (orig-test-var v))))]
                          (apply t/run-tests target-nses))
                        (apply t/run-tests target-nses))
              summary {:mode :fast
                       :fast-group-version (:fast-group-version selection)
                       :shard (:shard selection)
                       :namespaces-run (count target-nses)
                       :excluded-count (:excluded-count selection)
                       :skipped-vars @skipped
                       :tests (:test results 0)
                       :assertions (+ (:pass results 0) (:fail results 0) (:error results 0))
                       :pass (:pass results 0)
                       :fail (:fail results 0)
                       :error (:error results 0)}]
          (println "FAST-SUMMARY:" (pr-str summary))
          (System/exit (+ (:fail results 0) (:error results 0))))))))
