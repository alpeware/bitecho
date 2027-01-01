(ns bitecho.web-skill-alias-parity-test
  (:require [bitecho.core.infra :as infra]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-safe-seg
  (gen/such-that (fn [s]
                   (and (seq s)
                        (not (str/starts-with? s "."))
                        (not (#{"blog" "skill"} (str/lower-case s)))))
                 (gen/fmap #(apply str %)
                           (gen/vector (gen/elements (concat (map char (range 97 123))
                                                             (map char (range 48 58))
                                                             [\- \_]))
                                       1 12))
                 100))

(def ^:private gen-safe-subpath
  (gen/fmap #(str/join "/" %) (gen/vector gen-safe-seg 1 3)))

(deftest web-subpath-candidates-skill-alias-and-special-routes-test
  (testing "root and blog preserve canonical index resolution order"
    (is (and (= ["web/index.html" "web/index.md"]
                (infra/web-subpath-candidates ""))
             (= ["web/index.html" "web/index.md"]
                (infra/web-subpath-candidates "" {:include-bare? true}))
             (= ["web/blog/index.html" "web/blog/index.md"]
                (infra/web-subpath-candidates "blog"))
             (= ["web/blog/index.html" "web/blog/index.md"]
                (infra/web-subpath-candidates "blog" {:include-bare? true})))))

  (testing "/skill aliases web/SKILL.md first across both JVM and CLJS modes"
    (is (and (= ["web/SKILL.md" "web/skill"]
                (infra/web-subpath-candidates "skill"))
             (= ["web/SKILL.md" "web/skill" "skill"]
                (infra/web-subpath-candidates "skill" {:include-bare? true}))
             (= "web/SKILL.md"
                (first (infra/web-subpath-candidates "SKILL" {:include-bare? true}))))))

  (testing "public-web-http-read-allowed? permits both /skill and /SKILL.md"
    (let [opts {:public-blob-cids #{} :allow-unauthenticated-blob-get? false}]
      (is (true? (:allowed? (infra/public-web-http-read-allowed? "/skill" opts))))
      (is (true? (:allowed? (infra/public-web-http-read-allowed? "/SKILL.md" opts)))))))

(defspec ^{:doc "generative invariants for arbitrary safe subpaths (JVM & CLJS parity)"}
  web-subpath-candidates-property-test
  50
  (prop/for-all [subpath gen-safe-subpath]
                (let [jvm-cands (infra/web-subpath-candidates subpath)
                      cljs-cands (infra/web-subpath-candidates subpath {:include-bare? true})]
                  (and (= jvm-cands
                          [(str "web/" subpath)
                           (str "web/" subpath ".html")
                           (str "web/" subpath "/index.html")
                           (str "web/" subpath "/index.md")])
                       (= cljs-cands
                          [(str "web/" subpath)
                           subpath
                           (str "web/" subpath ".html")
                           (str "web/" subpath "/index.html")
                           (str "web/" subpath "/index.md")])
                       (= (first jvm-cands) (first cljs-cands))
                       (every? string? cljs-cands)
                       (= (count cljs-cands) (count (distinct cljs-cands)))))))
