(ns bitecho.cors-header-inventory-test
  "Strict-TDD (Rule 1 & Rule 6) CORS header-inventory gate ensuring every
   `X-Bitecho-*` request header sent by `browser_main.cljs` is allowlisted in
   both Node.js (`full_node_main.cljs`) and JVM (`shell/http.clj`) CORS preflight
   responses, preventing silent browser preflight blocks."
  (:require [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private non-header-tokens
  #{"x-bitecho-e2ee-fressian"})

(defn- extract-browser-x-bitecho-headers
  [src]
  (->> (re-seq #"(?i)x-bitecho-[a-z0-9-]+" src)
       (map str/lower-case)
       (remove non-header-tokens)
       set))

(defn- extract-cors-allow-headers
  [src]
  (let [m (re-find #"\"Access-Control-Allow-Headers\"\s+\"([^\"]+)\"" src)]
    (when m
      (->> (str/split (second m) #",")
           (map #(str/lower-case (str/trim %)))
           (remove str/blank?)
           set))))

(def ^:private browser-headers
  (delay (extract-browser-x-bitecho-headers
          (str (slurp "src/bitecho/browser_main.cljs")
               "\n"
               (slurp "src/bitecho/shell/browser.cljc")))))

(def ^:private node-cors-headers
  (delay (extract-cors-allow-headers (slurp "src/bitecho/full_node_main.cljs"))))

(def ^:private jvm-cors-headers
  (delay (extract-cors-allow-headers (slurp "src/bitecho/shell/http.clj"))))

(defspec ^{:doc "Property: every X-Bitecho-* request header sent by browser_main.cljs is present in both Node.js and JVM Access-Control-Allow-Headers."}
  prop-cors-allow-headers-parity 40
  (prop/for-all [hdr (gen/elements (vec @browser-headers))]
                (and (contains? @node-cors-headers hdr)
                     (contains? @jvm-cors-headers hdr))))

(deftest test-browser-x-bitecho-headers-in-cors-allowlist
  (testing "Node.js full_node_main.cljs and JVM shell/http.clj allowlist all browser X-Bitecho-* headers"
    (let [req-hdrs @browser-headers
          node-hdrs @node-cors-headers
          jvm-hdrs @jvm-cors-headers]
      (is (and (contains? node-hdrs "x-bitecho-ack-broadcast-seq")
               (contains? node-hdrs "x-bitecho-ack-seq")
               (contains? req-hdrs "x-bitecho-blob-cid")))
      (is (= #{} (set/difference req-hdrs node-hdrs))
          (str "full_node_main.cljs missing CORS headers: " (set/difference req-hdrs node-hdrs)))
      (is (= #{} (set/difference req-hdrs jvm-hdrs))
          (str "shell/http.clj missing CORS headers: " (set/difference req-hdrs jvm-hdrs)))
      (is (= node-hdrs jvm-hdrs)
          "Node.js and JVM Access-Control-Allow-Headers must stay in 100% parity"))))
