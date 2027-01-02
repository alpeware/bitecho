(ns build
  "Build script for bitecho using tools.build."
  (:require [clojure.java.io :as io]
            [clojure.tools.build.api :as b]))

(def class-dir "target/classes")
(def uber-file "target/bitecho.jar")

(def java-cmd
  (or (System/getenv "JAVA_CMD")
      (let [jhome (System/getProperty "java.home")
            jexe (io/file jhome "bin" "java")]
        (if (.exists jexe)
          (.getAbsolutePath jexe)
          "java"))))

(def java-opts
  ["--enable-native-access=ALL-UNNAMED"
   "--add-exports=java.base/sun.security.tools.keytool=ALL-UNNAMED"
   "--add-exports=java.base/sun.security.x509=ALL-UNNAMED"])

(defn clean [_]
  (b/delete {:path "target"}))

(defn uber [_]
  (clean nil)
  (let [basis (b/create-basis {:project "deps.edn"})
        code-dirs ["src" "plugins/tracker/src" "plugins/artifact-browser/src" "plugins/rolodex-backup/src"]
        src-dirs (filterv #(.exists (io/file %)) (conj code-dirs "resources"))]
    (b/copy-dir {:src-dirs src-dirs
                 :target-dir class-dir})
    (b/compile-clj {:basis basis
                    :src-dirs code-dirs
                    :class-dir class-dir
                    :ns-compile ['bitecho.main]
                    :java-cmd java-cmd
                    :java-opts java-opts})
    (b/uber {:class-dir class-dir
             :uber-file uber-file
             :basis basis
             :main 'bitecho.main
             :manifest {"Add-Exports" "java.base/sun.security.tools.keytool java.base/sun.security.x509"}})
    (println (format "Uberjar built successfully at %s" uber-file))))
