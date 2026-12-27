(ns bitecho.wave26a-telemetry-unification-and-server-slimming-test
  "Wave 26A RED-first TDD & generative property tests (`clojure.test.check`) verifying:
   1. Pure telemetry rate-delta, runtime-summary, stall-transition, monotonic-seq, and
      publication-builder helpers unified in `bitecho.shell.server-shared` and consumed by
      a single `start-node-telemetry-loop!` driver in `bitecho.full-node-main`.
   2. Pure `/artifact/v1/*` pre-enforcement, error-status classification, gate rejection,
      pointer GET/POST response, and list projection helpers unified across
      `bitecho.full-node-main` and `bitecho.shell.http`.
   3. Single-authority validator root atom collapsing `state-atom` + `validator-shell-atom`
      (`full_node_main.cljs` `(atom ` count <= 3, down from 4) while holding `0/0/0`
      server duplicate `defn`s and browser-safe zero-atom `server_shared.cljc`."
  (:require [bitecho.observability.core :as obs]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (Rule 1: Strict TDD)
;; =============================================================================

(def ^:private gen-token
  (gen/such-that #(pos? (count %)) gen/string-alphanumeric 50))

(def ^:private gen-cid
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(defspec ^{:doc "compute-counter-rate-deltas always yields non-negative deltas, zero on nil prev-rates, and exact next-rates."}
  prop-compute-counter-rate-deltas
  50
  (prop/for-all [prev-failed (gen/one-of [(gen/return nil) (gen/choose 0 5000)])
                 prev-verr (gen/choose 0 5000)
                 cur-failed (gen/choose 0 5000)
                 cur-verr (gen/choose 0 5000)
                 cur-5xx (gen/choose 0 5000)]
                (let [prev (when (some? prev-failed) {:failed prev-failed :verr prev-verr})
                      cur {:failed cur-failed :verr cur-verr :http-5xx cur-5xx}
                      {:keys [deltas next-rates]} (server-shared/compute-counter-rate-deltas prev cur)]
                  (and (= {:failed (long cur-failed) :verr (long cur-verr) :http-5xx (long cur-5xx)}
                          next-rates)
                       (every? #(>= (val %) 0) deltas)
                       (if (nil? prev)
                         (every? zero? (vals deltas))
                         (and (= (max 0 (- cur-failed prev-failed)) (:failed deltas))
                              (= (max 0 (- cur-verr prev-verr)) (:verr deltas))
                              (= (long cur-5xx) (:http-5xx deltas))))))))

(defspec ^{:doc "next-monotonic-telemetry-seq strictly exceeds prev-seq and prev-on-chain and is >= floor(now-ms / 1000)."}
  prop-next-monotonic-telemetry-seq
  50
  (prop/for-all [prev-seq (gen/choose 0 1000000)
                 prev-on-chain (gen/one-of [(gen/return nil) (gen/choose 0 1000000)])
                 now-ms (gen/choose 0 2000000000000)]
                (let [s (server-shared/next-monotonic-telemetry-seq prev-seq now-ms prev-on-chain)]
                  (and (> s prev-seq)
                       (> s (long (or prev-on-chain 0)))
                       (>= s (quot now-ms 1000))))))

(defspec ^{:doc "build-node-telemetry-runtime-summary preserves bounds: max >= p99 >= 0 and rounded slope."}
  prop-build-node-telemetry-runtime-summary
  40
  (prop/for-all [rss (gen/choose 0 1000000000)
                 heap-used (gen/choose 0 500000000)
                 heap-total (gen/choose 0 1000000000)
                 slope (gen/double* {:min -1e6 :max 1e6 :NaN? false :infinite? false})
                 headroom (gen/choose 0 100)
                 samples (gen/vector (gen/choose 0 2000) 0 32)
                 enc-ms (gen/choose 0 5000)]
                (let [summary (server-shared/build-node-telemetry-runtime-summary
                               {:rss-bytes rss
                                :heap-used-bytes heap-used
                                :heap-total-bytes heap-total
                                :heap-slope-bytes-per-min slope
                                :v8-heap-headroom-pct headroom
                                :lag-samples samples
                                :rtm {:last-snapshot-encode-ms enc-ms
                                      :snapshot-encode-cpu-ms (quot enc-ms 2)
                                      :snapshot-encode-wall-ms enc-ms}})]
                  (and (= "nodejs" (:runtime summary))
                       (= rss (:rss-bytes summary))
                       (= (Math/round (double slope)) (:heap-slope-bytes-per-min summary))
                       (>= (:event-loop-lag-max-ms summary) (:event-loop-lag-p99-ms summary))
                       (>= (:event-loop-lag-p99-ms summary) 0.0)
                       (= enc-ms (:last-snapshot-encode-ms summary))))))

(defspec ^{:doc "build-artifact-list-payload partitions live pointers vs tombstones, filters subnet & prefix, and sorts deterministically."}
  prop-build-artifact-list-payload
  40
  (prop/for-all [sub-a gen-token
                 sub-b (gen/such-that #(not= % "other") gen-token 50)
                 p1 gen-token
                 p2 gen-token
                 cid1 gen-cid
                 cid2 gen-cid
                 seq1 (gen/choose 1 1000)]
                (let [inst {:subnet-id sub-a
                            :data {:pointers {[sub-a (str "pfx/" p1)] {:pointer/subnet sub-a
                                                                       :pointer/path (str "pfx/" p1)
                                                                       :pointer/target cid1
                                                                       :pointer/seq seq1
                                                                       :pointer/authority "auth1"
                                                                       :pointer/sig-alg :mldsa65}
                                              [sub-a (str "pfx/tomb-" p2)] {:pointer/subnet sub-a
                                                                            :pointer/path (str "pfx/tomb-" p2)
                                                                            :pointer/target nil
                                                                            :pointer/seq (inc seq1)}
                                              [(str sub-b "-other") (str "pfx/" p2)] {:pointer/subnet (str sub-b "-other")
                                                                                      :pointer/path (str "pfx/" p2)
                                                                                      :pointer/target cid2
                                                                                      :pointer/seq seq1}}}
                            :tombstones #{(str "pfx/legacy-" p1) "other/x"}}
                      filtered (server-shared/build-artifact-list-payload
                                inst {:subnet-filter sub-a :prefix "pfx/" :include-legacy-tombstones? false})
                      unfiltered (server-shared/build-artifact-list-payload
                                  inst {:prefix "pfx/" :include-legacy-tombstones? true})]
                  (and (true? (:ok filtered))
                       (= 1 (:count filtered))
                       (= (str "pfx/" p1) (get (first (:pointers filtered)) "path"))
                       (= "mldsa65" (get (first (:pointers filtered)) "sig_alg"))
                       (= [(str "pfx/tomb-" p2)] (:tombstones filtered))
                       (= 2 (:count unfiltered))
                       (some #(= (str "pfx/legacy-" p1) %) (:tombstones unfiltered))
                       (not (some #(= "other/x" %) (:tombstones unfiltered)))))))

(defspec ^{:doc "build-pointer-publish-response handles accepted, idempotent, and rejected pointer updates deterministically."}
  prop-build-pointer-publish-response
  40
  (prop/for-all [sid gen-token
                 p gen-token
                 cid gen-cid
                 other-cid (gen/such-that #(not= % "0") gen-cid 50)
                 s (gen/choose 1 1000)
                 applied? gen/boolean
                 same-target? gen/boolean
                 existing-higher? gen/boolean]
                (let [ptr {:pointer/subnet sid :pointer/path p :pointer/target cid :pointer/seq s :pointer/authority "a1"}
                      ex-seq (if existing-higher? (+ s 2) (max 0 (dec s)))
                      ex-target (if same-target? cid (str "diff-" other-cid))
                      inst {:subnet-id sid
                            :data {:pointers {[sid p] {:pointer/subnet sid :pointer/path p
                                                       :pointer/target ex-target :pointer/seq ex-seq :pointer/authority "a1"}}}}
                      resp (server-shared/build-pointer-publish-response
                            {:ptr ptr
                             :sub-res {:applied? applied? :error :stale-seq}
                             :inst inst
                             :fallback-error :pointer-rejected})]
                  (cond
                    applied?
                    (and (= 200 (:status resp))
                         (true? (get (:body resp) "ok"))
                         (nil? (get (:body resp) "idempotent"))
                         (= s (get (:body resp) "seq")))

                    (and same-target? existing-higher?)
                    (and (= 200 (:status resp))
                         (true? (get (:body resp) "ok"))
                         (true? (get (:body resp) "idempotent"))
                         (= ex-seq (get (:body resp) "seq")))

                    :else
                    (and (= 403 (:status resp))
                         (false? (get (:body resp) "ok"))
                         (= "stale-seq" (get (:body resp) "error")))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest telemetry-stall-step-and-publication-builder-test
  (testing "record-telemetry-stall-step detects stall onset & recovery transitions"
    (let [ledger0 (obs/record-startup-event nil {:node-id "node1" :now-ms 1000})
          [l1 t1?] (server-shared/record-telemetry-stall-step
                    ledger0 {:node-id "node1" :now-ms 2000 :head-epoch 10 :finalized-epoch 10 :max-frozen-ms 5000})
          [l2 t2?] (server-shared/record-telemetry-stall-step
                    l1 {:node-id "node1" :now-ms 10000 :head-epoch 10 :finalized-epoch 10 :max-frozen-ms 5000})
          [l3 t3?] (server-shared/record-telemetry-stall-step
                    l2 {:node-id "node1" :now-ms 15000 :head-epoch 11 :finalized-epoch 11 :max-frozen-ms 5000})]
      (is (false? t1?))
      (is (true? t2?) "crossing max-frozen-ms flips active stall on")
      (is (some? (:active-stall-started-ms l2)))
      (is (true? t3?) "advancing finalized-epoch flips active stall off")
      (is (nil? (:active-stall-started-ms l3)))))

  (testing "prepare-node-telemetry-publication builds canonical signed digest EDN payload"
    (let [ledger (obs/record-startup-event nil {:node-id "ns1" :now-ms 1000})
          pub (server-shared/prepare-node-telemetry-publication
               {:node-id "ns1"
                :version "0.23.28-test"
                :bundle-sha256 "abc123"
                :started-ms 1000
                :now-ms 61000
                :ledger ledger
                :head-epoch 42
                :finalized-epoch 42
                :runtime-summary (server-shared/build-node-telemetry-runtime-summary
                                  {:rss-bytes 1000 :heap-used-bytes 500 :heap-total-bytes 800
                                   :heap-slope-bytes-per-min 12.6 :v8-heap-headroom-pct 50
                                   :lag-samples [1.0 2.0 3.0] :rtm {}})
                :service-counters {:peers-connected 3}
                :defense-counters {:conn-dropped 0 :conn-stale 0}})]
      (is (= "telemetry/ns1/digest.edn" (:path pub)))
      (is (bytes? (:edn-bytes pub)))
      (is (= 60000 (get-in pub [:digest :uptime-ms]))))))

(deftest artifact-http-shared-helpers-test
  (testing "evaluate-artifact-blob-pre-enforcement defers only when replicated with non-blank auth header"
    (let [deferred (server-shared/evaluate-artifact-blob-pre-enforcement
                    {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                     :replicated? true :peer-auth-hdr "deadbeef"})
          rejected (server-shared/evaluate-artifact-blob-pre-enforcement
                    {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                     :replicated? false :peer-auth-hdr nil})]
      (is (true? (:defer-peer-pressure? deferred)))
      (is (true? (get-in deferred [:gate :admitted?])))
      (is (false? (:defer-peer-pressure? rejected)))
      (is (false? (get-in rejected [:gate :admitted?])))))

  (testing "classify-blob-put-error-status maps all rejection reasons consistently"
    (is (= 413 (server-shared/classify-blob-put-error-status :payload-too-large)))
    (is (= 429 (server-shared/classify-blob-put-error-status :self-path-owner-blob-rate-limited)))
    (is (= 507 (server-shared/classify-blob-put-error-status :chunk-store-quota-exceeded)))
    (is (= 403 (server-shared/classify-blob-put-error-status :not-in-allowlist)))
    (is (= 403 (server-shared/classify-blob-put-error-status :invalid-blob-cid)))
    (is (= 503 (server-shared/classify-blob-put-error-status :unknown-transient)))
    (is (= 403 (server-shared/classify-blob-put-error-status :unknown-gate {:default-status 403}))))

  (testing "build-artifact-gate-rejection formats enforcement and pressure responses identically"
    (let [enf (server-shared/build-artifact-gate-rejection
               :enforcement {:status 403 :error :http-storage-write-disabled :mode :enforce :diagnose {:reason :r1}})
          prs (server-shared/build-artifact-gate-rejection
               :pressure {:status 503 :error "node-under-pressure" :retry-after-sec 5 :retry-after-ms 5000 :diagnose {:reason :r2}})]
      (is (= 403 (:status enf)))
      (is (= {"ok" false "error" "http-storage-write-disabled" "mode" "enforce"} (:body enf)))
      (is (= 503 (:status prs)))
      (is (= {"Retry-After" "5"} (:headers prs)))
      (is (= {"ok" false "error" "node-under-pressure" "retry_after_ms" 5000} (:body prs)))))

  (testing "build-pointer-get-response handles found (with target header) and 404"
    (let [miss (server-shared/build-pointer-get-response {:ptr nil :subnet "s1" :path "p1"})
          hit (server-shared/build-pointer-get-response
               {:ptr {:pointer/subnet "s1" :pointer/path "p1" :pointer/target "cid99" :pointer/seq 7 :pointer/authority "auth1"}
                :subnet "s1" :path "p1"})]
      (is (= 404 (:status miss)))
      (is (= {"ok" false "error" "pointer-not-found" "subnet" "s1" "path" "p1"} (:body-json miss)))
      (is (= 200 (:status hit)))
      (is (= "cid99" (get (:headers hit) "X-Bitecho-Blob-Cid")))
      (is (string? (:body-edn hit))))))

;; =============================================================================
;; 3. Static Structural Ratchets (Northstar Atom Ceiling, Unification & 0/0/0)
;; =============================================================================

(defn- extract-defn-names
  [src]
  (->> (re-seq #"(?m)^\(defn-?\s+(?:\^[^\s]+\s+)?([a-zA-Z0-9_*+?!<>=-]+)" src)
       (map second)
       set))

(deftest wave26a-structural-ratchets-test
  (let [fnm-src (slurp "src/bitecho/full_node_main.cljs")
        http-src (slurp "src/bitecho/shell/http.clj")
        infra-src (slurp "src/bitecho/shell/infra.clj")
        mesh-src (slurp "src/bitecho/shell/mesh.clj")
        shared-src (slurp "src/bitecho/shell/server_shared.cljc")
        fnm-defns (extract-defn-names fnm-src)]
    (testing "full_node_main.cljs shell atom count drops from 4 to <= 3 (validator-root-atom)"
      (is (<= (count (re-seq #"\(atom\s" fnm-src)) 3)
          "full_node_main.cljs must collapse state-atom + validator-shell-atom into validator-root-atom (<= 3 atoms)"))
    (testing "unified telemetry driver start-node-telemetry-loop! exists in full_node_main.cljs"
      (is (contains? fnm-defns "start-node-telemetry-loop!"))
      (is (str/includes? fnm-src "server-shared/compute-counter-rate-deltas"))
      (is (str/includes? fnm-src "server-shared/build-node-telemetry-runtime-summary"))
      (is (str/includes? fnm-src "server-shared/build-artifact-list-payload"))
      (is (str/includes? http-src "server-shared/build-artifact-list-payload"))
      (is (or (str/includes? http-src "server-shared/build-pointer-publish-response")
              (and (str/includes? http-src "server-shared/execute-artifact-pointer-post!")
                   (str/includes? shared-src "build-pointer-publish-response")))))
    (testing "0/0/0 duplicate defns across all 3 server shell pairs held"
      (is (empty? (set/intersection fnm-defns (extract-defn-names http-src))))
      (is (empty? (set/intersection fnm-defns (extract-defn-names infra-src))))
      (is (empty? (set/intersection fnm-defns (extract-defn-names mesh-src)))))
    (testing "server_shared.cljc remains 100% browser-safe (zero node:* imports, zero atoms)"
      (is (not (str/includes? shared-src "\"node:")))
      (is (zero? (count (re-seq #"\(atom\s" shared-src)))))))
