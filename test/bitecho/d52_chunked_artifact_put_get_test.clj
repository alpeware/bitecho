(ns bitecho.d52-chunked-artifact-put-get-test
  "Strict-TDD generative & wiring tests for BIP-044 / GAP-CHUNKED-PUT:
   light-node `artifact-put-chunked` and `artifact-get-chunked` pure planning,
   canonical manifest construction, CLI `--seq` parsing, runtime classification,
   and Node.js / JVM shell wiring (Rules 1, 2, 5, 6)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

(def ^:private sample-owner-pubkey
  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")

(deftest plan-chunk-slices-generative-test
  (testing "any valid total-bytes and chunk-size produces exact contiguous slices summing to total-bytes"
    (let [res (tc/quick-check
               100
               (prop/for-all [total-bytes (gen/choose 1 (* 100 1024 1024))
                              req-chunk (gen/elements [nil
                                                       chunk-const/min-chunk-bytes
                                                       262144
                                                       chunk-const/default-chunk-bytes
                                                       chunk-const/max-chunk-bytes
                                                       (* 8 1024 1024)])]
                             (let [plan (chunk-const/plan-chunk-slices total-bytes req-chunk)]
                               (and (:ok? plan)
                                    (let [slices (:slices plan)
                                          eff-cs (:chunk-size plan)
                                          sum-sz (reduce + 0 (map :size slices))
                                          contiguous? (every? true?
                                                              (map-indexed
                                                               (fn [idx {:keys [index offset size]}]
                                                                 (and (= idx index)
                                                                      (= (* idx eff-cs) offset)
                                                                      (pos? size)
                                                                      (<= size eff-cs)))
                                                               slices))
                                          clamped-expected? (boolean (and req-chunk (> req-chunk chunk-const/max-chunk-bytes)))]
                                      (and (= total-bytes sum-sz)
                                           contiguous?
                                           (<= (count slices) chunk-const/max-chunks-per-manifest)
                                           (if clamped-expected?
                                             (and (= eff-cs chunk-const/max-chunk-bytes)
                                                  (some #(= :cap-ceiling-clamped (:kind %)) (:effects plan)))
                                             (empty? (:effects plan)))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "non-positive total-bytes, below-min chunk-size, or > max-chunks-per-manifest fail closed with counted :diagnose"
    (let [bad-zero (chunk-const/plan-chunk-slices 0 chunk-const/default-chunk-bytes)
          bad-neg (chunk-const/plan-chunk-slices -42 chunk-const/default-chunk-bytes)
          bad-small (chunk-const/plan-chunk-slices 100000 1024)
          too-many (chunk-const/plan-chunk-slices (* (inc chunk-const/max-chunks-per-manifest) chunk-const/min-chunk-bytes)
                                                  chunk-const/min-chunk-bytes)]
      (doseq [r [bad-zero bad-neg bad-small too-many]]
        (is (false? (:ok? r)) (pr-str r))
        (is (seq (:effects r)) (str "expected :diagnose effect on failure: " (pr-str r)))))))

(deftest build-chunk-manifest-generative-test
  (testing "built manifests always pass validate-manifest and produce deterministic JCS + blob-cid + manifest-cid"
    (let [res (tc/quick-check
               50
               (prop/for-all [chunk-count (gen/choose 1 12)
                              last-size (gen/choose 1 chunk-const/default-chunk-bytes)
                              cids (gen/vector gen-hex64 12)
                              total-sha gen-hex64
                              grace (gen/choose chunk-const/min-grace-epochs 64)]
                             (let [cs chunk-const/default-chunk-bytes
                                   chunks (vec
                                           (for [i (range chunk-count)]
                                             {"index" i
                                              "cid" (nth cids i)
                                              "size" (if (= i (dec chunk-count)) last-size cs)}))
                                   total-bytes (reduce + 0 (map #(get % "size") chunks))
                                   built (chunk-const/build-chunk-manifest
                                          {:artifact-name "episode.mp3"
                                           :content-type "application/octet-stream"
                                           :chunk-size cs
                                           :total-bytes total-bytes
                                           :total-sha256 total-sha
                                           :state-owner sample-owner-pubkey
                                           :grace-epochs grace
                                           :chunks chunks})
                                   validated (when (:ok? built)
                                               (chunk-const/validate-manifest (:manifest built)))
                                   expected-blob-cid (when (:ok? built)
                                                       (fressian/bytes->hex
                                                        (crypto/sha256 (fressian/utf8->bytes (:jcs-json built)))))]
                               (and (:ok? built)
                                    (:ok? validated)
                                    (= (:manifest-cid built) (:manifest-cid validated))
                                    (= (:blob-cid built) expected-blob-cid)))))]
      (is (:pass? res) (pr-str res))))

  (testing "mismatched chunk sum or invalid owner fails closed"
    (let [bad (chunk-const/build-chunk-manifest
               {:artifact-name "bad.bin"
                :content-type "application/octet-stream"
                :chunk-size chunk-const/default-chunk-bytes
                :total-bytes 999
                :total-sha256 (apply str (repeat 64 "a"))
                :state-owner sample-owner-pubkey
                :grace-epochs 4
                :chunks [{"index" 0 "cid" (apply str (repeat 64 "b")) "size" 500}]})]
      (is (false? (:ok? bad)))
      (is (= :storage-accounting-mismatch (:error bad))))))

(deftest cli-and-runtime-chunked-verb-wiring-test
  (testing "cli/parse-cli-command extracts --seq on artifact-put-chunked"
    (let [parsed (:cmd-map
                  (cli/parse-cli-command
                   ["artifact-put-chunked"
                    "--subnet-id" "bitecho.org/dev"
                    "--path" "storage/abc/ep.mp3"
                    "--file" "/tmp/ep.mp3"
                    "--chunk-size" "1048576"
                    "--concurrency" "3"
                    "--seq" "7"]))]
      (is (= "artifact-put-chunked" (get parsed "cmd")))
      (is (= "bitecho.org/dev" (get parsed "subnet_id")))
      (is (= "storage/abc/ep.mp3" (get parsed "path")))
      (is (= "/tmp/ep.mp3" (get parsed "file")))
      (is (= 1048576 (get parsed "chunk_size")))
      (is (= 3 (get parsed "concurrency")))
      (is (= 7 (get parsed "seq")))))

  (testing "runtime/classify-command-execution classifies artifact-put-chunked and artifact-get-chunked"
    (let [put-cls (light-rt/classify-command-execution "artifact-put-chunked" {"cmd" "artifact-put-chunked"} {} "https://ns1.bitecho.org")
          get-cls (light-rt/classify-command-execution "artifact-get-chunked" {"cmd" "artifact-get-chunked"} {} "https://ns1.bitecho.org")]
      (is (true? (:chunked-artifact-put-verb? put-cls)))
      (is (false? (:chunked-artifact-get-verb? put-cls)))
      (is (true? (:chunked-artifact-get-verb? get-cls)))
      (is (false? (:chunked-artifact-put-verb? get-cls)))))

  (testing "light_node_shared.cljc, node_main.cljs, and shell/light_node.clj wire chunked artifact handlers"
    (let [shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
          node-src (slurp "src/bitecho/node_main.cljs")
          jvm-src (slurp "src/bitecho/shell/light_node.clj")]
      (is (str/includes? shared-src ":chunked-artifact-put-verb?"))
      (is (str/includes? shared-src ":handle-artifact-put-chunked!"))
      (is (str/includes? shared-src ":chunked-artifact-get-verb?"))
      (is (str/includes? shared-src ":handle-artifact-get-chunked!"))
      (is (str/includes? node-src ":handle-artifact-put-chunked!"))
      (is (str/includes? node-src ":handle-artifact-get-chunked!"))
      (is (str/includes? node-src "chunk-const/resolve-chunked-pointer-seq"))
      (is (str/includes? jvm-src ":handle-artifact-put-chunked!"))
      (is (str/includes? jvm-src ":handle-artifact-get-chunked!"))
      (is (str/includes? jvm-src "chunk-const/resolve-chunked-pointer-seq")))))

(deftest resolve-chunked-pointer-seq-generative-test
  (testing "M1: defaults to (inc prev-seq) across min-seqs, pointers, tombstones, and remote-seq; rejects stale explicit --seq"
    (let [res (tc/quick-check
               100
               (prop/for-all [min-s (gen/choose 0 50)
                              ptr-s (gen/choose 0 50)
                              tomb-s (gen/choose 0 50)
                              rem-s (gen/choose 0 50)
                              delta (gen/choose 1 10)]
                             (let [sub "bitecho.org/dev"
                                   p "storage/abc/ep.mp3"
                                   st {:artifact-min-seqs {[sub p] min-s}
                                       :artifact-pointers {[sub p] {:pointer/seq ptr-s}}
                                       :artifact-tombstones {[sub p] {:pointer/seq tomb-s}}}
                                   expected-prev (max min-s ptr-s tomb-s rem-s)
                                   auto-res (chunk-const/resolve-chunked-pointer-seq st sub (str "/" p) nil rem-s)
                                   explicit-ok (chunk-const/resolve-chunked-pointer-seq st sub p (+ expected-prev delta) rem-s)
                                   stale-res (when (pos? expected-prev)
                                               (chunk-const/resolve-chunked-pointer-seq st sub p expected-prev rem-s))]
                               (and (:ok? auto-res)
                                    (= (inc expected-prev) (:seq auto-res))
                                    (= p (:path auto-res))
                                    (:ok? explicit-ok)
                                    (= (+ expected-prev delta) (:seq explicit-ok))
                                    (if stale-res
                                      (and (false? (:ok? stale-res))
                                           (= :stale-pointer-seq (:error stale-res))
                                           (some #(= :stale-pointer-seq (:kind %)) (:effects stale-res)))
                                      true)))))]
      (is (:pass? res) (pr-str res)))))
