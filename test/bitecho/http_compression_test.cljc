(ns bitecho.http-compression-test
  "Strict TDD + generative tests for RFC 9110 HTTP Brotli/Gzip content negotiation,
   bounded CID-keyed compression caching, ETag `304 Not Modified` matching, and
   `Vary: Accept-Encoding` merging (`FEAT-HTTP-BROTLI-GZIP-APP-SERVING`)."
  (:require [bitecho.core.infra :as core-infra]
            #?(:clj [bitecho.shell.http :as shell-http])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.io ByteArrayInputStream ByteArrayOutputStream]
                   [java.util.zip GZIPInputStream])))

(deftest negotiate-content-encoding-unit-test
  (testing "prefers br over gzip when both are accepted at equal q-value"
    (is (and (= :br (core-infra/negotiate-content-encoding "gzip, deflate, br" [:br :gzip]))
             (= :br (core-infra/negotiate-content-encoding "gzip, br;q=1.0" [:br :gzip]))
             (= :gzip (core-infra/negotiate-content-encoding "gzip, deflate, br" [:gzip])))))

  (testing "respects explicit q-values and q=0 exclusions"
    (is (and (= :gzip (core-infra/negotiate-content-encoding "br;q=0.5, gzip;q=0.9" [:br :gzip]))
             (= :gzip (core-infra/negotiate-content-encoding "br;q=0, gzip;q=1.0" [:br :gzip]))
             (nil? (core-infra/negotiate-content-encoding "br;q=0, gzip;q=0" [:br :gzip]))))
    (is (nil? (core-infra/negotiate-content-encoding "br;q=0.000, *;q=0" [:br :gzip]))))

  (testing "wildcard * selects first supported encoding not explicitly excluded"
    (is (= :br (core-infra/negotiate-content-encoding "*" [:br :gzip])))
    (is (= :gzip (core-infra/negotiate-content-encoding "br;q=0, *;q=0.8" [:br :gzip]))))

  (testing "fail-closed on nil, blank, or unsupported encodings"
    (is (and (nil? (core-infra/negotiate-content-encoding nil [:br :gzip]))
             (nil? (core-infra/negotiate-content-encoding "" [:br :gzip]))
             (nil? (core-infra/negotiate-content-encoding "zstd, deflate" [:br :gzip]))))
    (is (nil? (core-infra/negotiate-content-encoding "br;q=notanumber" [:br :gzip])))))

(deftest should-compress-response-policy-test
  (testing "compresses JS/HTML/CSS/JSON/EDN/WASM above min-bytes and below max-bytes"
    (is (and (= :br (core-infra/should-compress-response?
                     {:content-type "application/javascript; charset=utf-8"
                      :size-bytes 2319827
                      :accept-encoding "gzip, deflate, br"
                      :supported-encodings [:br :gzip]}))
             (= :gzip (core-infra/should-compress-response?
                       {:content-type "application/edn; charset=utf-8"
                        :size-bytes 4096
                        :accept-encoding "gzip"
                        :supported-encodings [:br :gzip]}))
             (= :br (core-infra/should-compress-response?
                     {:content-type "application/wasm"
                      :size-bytes 65536
                      :accept-encoding "br, gzip"
                      :supported-encodings [:br :gzip]})))))

  (testing "skips tiny, oversized, or incompressible responses"
    (is (and (nil? (core-infra/should-compress-response?
                    {:content-type "application/javascript; charset=utf-8"
                     :size-bytes 124
                     :accept-encoding "br, gzip"
                     :supported-encodings [:br :gzip]}))
             (nil? (core-infra/should-compress-response?
                    {:content-type "application/javascript; charset=utf-8"
                     :size-bytes (* 17 1024 1024)
                     :accept-encoding "br, gzip"
                     :supported-encodings [:br :gzip]}))
             (nil? (core-infra/should-compress-response?
                    {:content-type "image/png"
                     :size-bytes 100000
                     :accept-encoding "br, gzip"
                     :supported-encodings [:br :gzip]}))
             (nil? (core-infra/should-compress-response?
                    {:content-type "application/octet-stream"
                     :size-bytes 100000
                     :accept-encoding "br, gzip"
                     :supported-encodings [:br :gzip]}))))))

(deftest etag-matches-and-vary-merge-test
  (testing "ETag matching supports exact, weak W/, comma lists, and *"
    (is (and (true? (core-infra/etag-matches? "\"abc123\"" "\"abc123\""))
             (true? (core-infra/etag-matches? "W/\"abc123\"" "\"abc123\""))
             (true? (core-infra/etag-matches? "\"other\", \"abc123\"" "\"abc123\""))
             (true? (core-infra/etag-matches? "*" "\"abc123\""))
             (false? (core-infra/etag-matches? "\"different\"" "\"abc123\""))
             (false? (core-infra/etag-matches? nil "\"abc123\""))))
    (is (false? (core-infra/etag-matches? "\"abc123\"" nil))))

  (testing "merge-vary-accept-encoding is idempotent and preserves existing Vary tokens"
    (is (and (= {"Vary" "Accept-Encoding"}
                (core-infra/merge-vary-accept-encoding {}))
             (= {"Vary" "Origin, Accept-Encoding"}
                (core-infra/merge-vary-accept-encoding {"Vary" "Origin"}))
             (= {"Vary" "Origin, Accept-Encoding"}
                (core-infra/merge-vary-accept-encoding {"Vary" "Origin, Accept-Encoding"}))
             (= {"Vary" "accept-encoding"}
                (core-infra/merge-vary-accept-encoding {"Vary" "accept-encoding"}))))))

(defspec ^{:doc "generative: negotiate-content-encoding only ever returns a member of supported-encodings or nil"}
  prop-negotiate-content-encoding-always-supported-or-nil-test
  100
  (let [tok-gen (gen/elements ["br" "gzip" "deflate" "zstd" "identity" "*" "br;q=0" "gzip;q=0.5" "br;q=0.9" "gzip;q=0" "bad;q=xyz"])
        hdr-gen (gen/fmap #(str/join ", " %) (gen/vector tok-gen 0 6))
        supp-gen (gen/elements [[:br :gzip] [:gzip] [:br] []])]
    (prop/for-all [hdr hdr-gen
                   supp supp-gen]
                  (let [chosen (core-infra/negotiate-content-encoding hdr supp)]
                    (or (nil? chosen) (some #(= chosen %) supp))))))

(defspec ^{:doc "generative: bounded compression cache strictly enforces max-entries and max-total-bytes"}
  prop-bounded-compression-cache-invariants-test
  80
  (let [entry-gen (gen/tuple (gen/fmap #(str "cid-" %) (gen/choose 1 20))
                             (gen/elements [:br :gzip])
                             (gen/choose 100 1200))]
    (prop/for-all [ops (gen/vector entry-gen 1 40)]
                  (let [max-entries 4
                        max-bytes 2000
                        final-cache
                        (reduce (fn [c [cid enc sz]]
                                  (core-infra/compression-cache-put
                                   c cid enc {:size sz :data (str cid "-" (name enc))} sz
                                   {:max-entries max-entries :max-total-bytes max-bytes}))
                                (core-infra/new-compression-cache)
                                ops)]
                    (and (<= (count (:entries final-cache)) max-entries)
                         (<= (:total-bytes final-cache) max-bytes)
                         (= (:total-bytes final-cache)
                            (reduce + 0 (map :size (vals (:entries final-cache)))))
                         (= (count (:order final-cache))
                            (count (:entries final-cache))))))))

(deftest compression-cache-oversized-item-not-cached-test
  (testing "an entry larger than max-total-bytes is skipped cleanly without corrupting cache"
    (let [c0 (core-infra/compression-cache-put
              (core-infra/new-compression-cache) "cid-small" :br :small 500
              {:max-entries 4 :max-total-bytes 1000})
          c1 (core-infra/compression-cache-put
              c0 "cid-huge" :br :huge 1500
              {:max-entries 4 :max-total-bytes 1000})]
      (is (and (= :small (core-infra/compression-cache-get c1 "cid-small" :br))
               (nil? (core-infra/compression-cache-get c1 "cid-huge" :br))
               (= 500 (:total-bytes c1)))))))

#?(:clj
   (deftest jvm-app-release-http-compression-roundtrip-and-304-test
     (testing "JVM shell /app/* handler compresses with gzip, populates bounded cache, round-trips exact bytes, and returns 304 on ETag match"
       (let [payload-str (apply str (repeat 200 "console.log('bitecho-browser-bundle');\n"))
             raw-bytes (.getBytes payload-str "UTF-8")
             cid "871ef8596671618707c1a2f430ac70b3d04be14b0ffd50005dba9fdb1d024a1b"
             cache-atom (atom (core-infra/new-compression-cache))
             rt {:compressed-cache-atom cache-atom}
             rel-res {:ok? true
                      :status 200
                      :cid cid
                      :headers {"Content-Type" "application/javascript; charset=utf-8"
                                "X-Bitecho-Blob-Cid" cid}
                      :body raw-bytes}
             req-gz {:request/headers {"accept-encoding" "gzip, br"}}
             resp1 (shell-http/apply-app-release-http-compression req-gz rt rel-res :GET)
             gz-body ^bytes (:response/body resp1)
             gunzipped (with-open [in (GZIPInputStream. (ByteArrayInputStream. gz-body))
                                   out (ByteArrayOutputStream.)]
                         (let [buf (byte-array 4096)]
                           (loop []
                             (let [n (.read in buf)]
                               (when (pos? n)
                                 (.write out buf 0 n)
                                 (recur)))))
                         (String. (.toByteArray out) "UTF-8"))
             resp2 (shell-http/apply-app-release-http-compression req-gz rt rel-res :GET)
             resp-head (shell-http/apply-app-release-http-compression req-gz rt rel-res :HEAD)
             resp-304 (shell-http/apply-app-release-http-compression
                       {:request/headers {"accept-encoding" "gzip"
                                          "if-none-match" (str "\"" cid "\"")}}
                       rt rel-res :GET)]
         (is (and (= 200 (:response/status resp1))
                  (= "gzip" (get-in resp1 [:response/headers "Content-Encoding"]))
                  (= "Accept-Encoding" (get-in resp1 [:response/headers "Vary"]))
                  (< (alength gz-body) (alength raw-bytes))
                  (= payload-str gunzipped)
                  (some? (core-infra/compression-cache-get @cache-atom cid :gzip))
                  (= (alength gz-body) (alength ^bytes (:response/body resp2)))
                  (nil? (:response/body resp-head))
                  (= "gzip" (get-in resp-head [:response/headers "Content-Encoding"]))
                  (= 304 (:response/status resp-304))
                  (nil? (:response/body resp-304))))
         (is (= "Accept-Encoding" (get-in resp-304 [:response/headers "Vary"])))))))
