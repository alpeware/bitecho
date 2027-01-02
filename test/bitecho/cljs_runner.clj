(ns bitecho.cljs-runner
  "Compiles and runs ClojureScript test runner on Node.js.

   - Zero args (`clojure -M:test-cljs`): preserves full-suite `bitecho.cljs-test-runner`
     build in `target/cljs-test/` for full-rig verification (`Nexus`, `Vector`).
   - Targeted/fast/sharded args (`-n <ns>`, `--shard k/N`, `--list`, `--fast`): uses
     `bitecho.fast-test-plan` to compile ONLY selected portable CLJS namespaces into
     `target/cljs-test-fast/`, eliminating 150+ namespace compilation overhead on cloud VMs."
  (:require [bitecho.fast-test-plan :as plan]
            [cljs.build.api :as cljs]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:gen-class))

(defn- resolve-node-bin []
  (or (System/getenv "NODE_BIN")
      (let [local-node (java.io.File. (System/getProperty "user.home") ".local/bin/node")]
        (if (.canExecute local-node)
          (.getAbsolutePath local-node)
          "node"))))

(defn- delete-tree! [^java.io.File f]
  (when (.exists f)
    (when (.isDirectory f)
      (doseq [child (.listFiles f)]
        (delete-tree! child)))
    (.delete f)))

(def ^:private cljs-src-roots
  ["src" "plugins/tracker/src" "plugins/artifact-browser/src" "plugins/rolodex-backup/src"])

(def ^:private cljs-test-roots
  ["test" "plugins/tracker/test" "plugins/artifact-browser/test" "plugins/rolodex-backup/test"])

(defn- cljs-test-ns-file-exists? [ns-sym]
  (let [rel (-> (name ns-sym)
                (str/replace "." "/")
                (str/replace "-" "_"))]
    (boolean
     (some (fn [root]
             (or (.exists (io/file root (str rel ".cljc")))
                 (.exists (io/file root (str rel ".cljs")))))
           cljs-test-roots))))

(defn- run-node-script! [script-path fast?]
  (let [node-bin (resolve-node-bin)
        pb (doto (ProcessBuilder. [node-bin script-path])
             (.inheritIO))]
    (when fast?
      (.put (.environment pb) "BITECHO_CLJS_FAST" "1"))
    (let [proc (.start pb)]
      (.waitFor proc))))

(defn -main
  "Builds ClojureScript tests and executes Node test runner.
   Supports `-n <ns>` / `--ns <ns>`, `--shard k/N`, `--list`, `--fast`, and `--include-excluded`."
  [& args]
  (if (empty? args)
    (do
      (println "\n=== Compiling ClojureScript tests for Node.js ===")
      (try
        (cljs/build (apply cljs/inputs (into cljs-src-roots cljs-test-roots))
                    {:main 'bitecho.cljs-test-runner
                     :output-to "target/cljs-test/test.js"
                     :target :nodejs
                     :output-dir "target/cljs-test/out"
                     :optimizations :none})
        (println "=== Running Node.js test runner ===")
        (System/exit (run-node-script! "target/cljs-test/test.js" false))
        (catch Throwable t
          (.printStackTrace t)
          (System/exit 1))))
    (let [parsed (plan/parse-fast-args args)]
      (when-not (:ok? parsed)
        (binding [*out* *err*]
          (println "CLJS-TEST-RUNNER ERROR:" (pr-str parsed)))
        (System/exit 2))
      (let [fast? (boolean (:fast? parsed))
            explicit-nses (:namespaces parsed)
            missing-nses (when (seq explicit-nses)
                           (vec (remove cljs-test-ns-file-exists? explicit-nses)))]
        (when (seq missing-nses)
          (binding [*out* *err*]
            (println "CLJS-TEST-RUNNER ERROR:"
                     (pr-str {:ok? false
                              :error :missing-cljs-test-namespace
                              :diagnostics (mapv (fn [ns-sym]
                                                   {:reason :missing-cljs-test-namespace
                                                    :ns ns-sym})
                                                 missing-nses)})))
          (System/exit 2))
        (let [discovered (if (seq explicit-nses)
                           explicit-nses
                           (plan/extract-cljs-runner-namespaces
                            (slurp "test/bitecho/cljs_test_runner.cljs")))
              selection (plan/select-cljs-fast-namespaces discovered parsed)
              target-nses (:namespaces selection)]
          (when (:list? parsed)
            (println (pr-str {:mode (if fast? :cljs-fast :cljs-targeted)
                              :fast-group-version (:fast-group-version selection)
                              :shard (:shard selection)
                              :selected-count (:selected-count selection)
                              :excluded-count (:excluded-count selection)
                              :namespaces target-nses}))
            (System/exit 0))
          (let [sel-check (plan/validate-target-selection
                           selection
                           (assoc parsed :explicit? (boolean (seq explicit-nses))))]
            (when-not (:ok? sel-check)
              (binding [*out* *err*]
                (println "CLJS-TEST-RUNNER ERROR:"
                         (pr-str (assoc sel-check :mode (if fast? :cljs-fast :cljs-targeted)))))
              (System/exit 2)))
          (if (and fast?
                   (empty? explicit-nses)
                   (nil? (:shard parsed))
                   (:include-excluded? parsed))
            (do
              (println "\n=== Compiling ClojureScript tests for Node.js (:fast mode, include-excluded) ===")
              (try
                (cljs/build (apply cljs/inputs (into cljs-src-roots cljs-test-roots))
                            {:main 'bitecho.cljs-test-runner
                             :output-to "target/cljs-test/test.js"
                             :target :nodejs
                             :output-dir "target/cljs-test/out"
                             :optimizations :none})
                (println "=== Running Node.js test runner (:fast mode) ===")
                (System/exit (run-node-script! "target/cljs-test/test.js" true))
                (catch Throwable t
                  (.printStackTrace t)
                  (System/exit 1))))
            (let [stage-dir (io/file "target/cljs-test-fast")
                  runner-file (io/file stage-dir "bitecho" "cljs_targeted_runner.cljs")
                  out-js "target/cljs-test-fast/test.js"
                  out-dir "target/cljs-test-fast/out"]
              (delete-tree! stage-dir)
              (.mkdirs (.getParentFile runner-file))
              (spit runner-file (plan/render-cljs-targeted-runner-source
                                 target-nses
                                 {:main-ns 'bitecho.cljs-targeted-runner}))
              (println (str "\n=== Compiling targeted ClojureScript tests for Node.js ("
                            (count target-nses) " namespace(s)) ==="))
              (try
                (cljs/build (apply cljs/inputs (conj (into cljs-src-roots cljs-test-roots) "target/cljs-test-fast"))
                            {:main 'bitecho.cljs-targeted-runner
                             :output-to out-js
                             :target :nodejs
                             :output-dir out-dir
                             :optimizations :none})
                (println "=== Running targeted Node.js test runner ===")
                (let [exit-code (run-node-script! out-js fast?)]
                  (delete-tree! stage-dir)
                  (System/exit exit-code))
                (catch Throwable t
                  (.printStackTrace t)
                  (delete-tree! stage-dir)
                  (System/exit 1))))))))))
