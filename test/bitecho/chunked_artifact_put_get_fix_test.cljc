(ns bitecho.chunked-artifact-put-get-fix-test
  "Strict-TDD verification suite (Rules 1, 2, 5, 6) for:
   - BUG-ARTIFACT-PUT-CHUNKED-TIMEOUT-STALL:
     1. Pure bounded/monotonic `cli/compute-ctl-request-timeout-ms` & `conn-core/compute-ctl-timeout-ms`
        scaling for chunked `artifact-put` / `artifact-get` / `artifact-put-chunked` / `artifact-get-chunked`.
     2. Off-lock chunked artifact execution (`ln-shared/off-lock-ctl-cmd?` + JVM `start-control-server!`
        concurrency proof that `ctl status` does not stall while `artifact-put-chunked` is uploading).
     3. Counted `:diagnose` progress, retry, and failure events in `ln-shared/handle-artifact-put-chunked!`.
   - BUG-ARTIFACT-GET-CHUNKED-LEGACY-HTTP-402:
     4. `ln-shared/handle-artifact-get-chunked!` routes pointer, manifest, and chunk downloads
        through authenticated Storage-RPC (`storage-rpc-pointer-get!` + `storage-rpc-get-blob!`)
        with ZERO legacy HTTP 402 fallback when Storage-RPC is available, and counted `:diagnose`
        on success/failure."
  (:require [bitecho.crypto :as crypto]
            #?(:clj [bitecho.fressian :as fressian])
            [bitecho.light-node.conn :as conn-core]
            [bitecho.primitive.blob :as chunk-const]
            [bitecho.schema :as schema]
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.data.json :as json])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.net URI]
                   [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute]
                   [java.time Duration]
                   [java.util.concurrent CountDownLatch TimeUnit])))

(def ^:private fake-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private fake-sk #?(:clj (byte-array 32 (byte 7))
                          :cljs (js/Uint8Array. (clj->js (repeat 32 7)))))
(def ^:private fake-id {:pubkey-hex fake-pk :privkey-bytes fake-sk})

(defn- byte-len [bs]
  #?(:clj (alength ^bytes bs)
     :cljs (.-length bs)))

(defn- utf8->bytes [s]
  #?(:clj (fressian/utf8->bytes s)
     :cljs (.from js/Buffer s "utf8")))

(defn- bytes->utf8 [bs]
  #?(:clj (String. ^bytes bs "UTF-8")
     :cljs (.toString (.from js/Buffer bs) "utf8")))

(defn- parse-json-bytes [bs]
  #?(:clj (json/read-str (bytes->utf8 bs))
     :cljs (js->clj (js/JSON.parse (bytes->utf8 bs)))))

(defn- make-test-manifest-bytes
  [chunk-payloads]
  (let [chunks (mapv (fn [idx payload]
                       (let [bs (utf8->bytes payload)]
                         {"index" idx
                          "cid" (crypto/sha256-hex bs)
                          "size" (byte-len bs)}))
                     (range (count chunk-payloads))
                     chunk-payloads)
        all-bytes (utf8->bytes (apply str chunk-payloads))
        built (chunk-const/build-chunk-manifest
               {:artifact-name "sample.bin"
                :content-type "application/octet-stream"
                :chunk-size 65536
                :total-bytes (byte-len all-bytes)
                :total-sha256 (crypto/sha256-hex all-bytes)
                :state-owner fake-pk
                :grace-epochs 4
                :chunks chunks})]
    {:manifest-bytes (utf8->bytes (:jcs-json built))
     :blob-cid (:blob-cid built)
     :manifest-cid (:manifest-cid built)
     :total-sha256 (crypto/sha256-hex all-bytes)
     :chunk-map (into {} (map (fn [ch payload] [(get ch "cid") (utf8->bytes payload)])
                              chunks chunk-payloads))}))

;; =============================================================================
;; 1. BUG-ARTIFACT-PUT-CHUNKED-TIMEOUT-STALL — Pure Timeout Scaling
;; =============================================================================

(defspec ^{:fast true
           :doc "compute-ctl-request-timeout-ms scales monotonically and stays bounded [60s, 30m] for chunked/artifact put & get."}
  prop-compute-ctl-request-timeout-ms-artifact-scaling 60
  (prop/for-all [verb (gen/elements ["put" "artifact-put" "get" "artifact-get"
                                     "artifact-put-chunked" "artifact-get-chunked"])
                 b1 (gen/choose 0 (* 50 1024 1024))
                 delta (gen/choose 0 (* 50 1024 1024))
                 chunk-sz (gen/elements [65536 196608 262144 1048576])]
                (let [b2 (+ b1 delta)
                      t1 (schema/compute-ctl-request-timeout-ms verb {"cmd" verb "total_bytes" b1 "chunk_size" chunk-sz})
                      t2 (schema/compute-ctl-request-timeout-ms verb {"cmd" verb "total_bytes" b2 "chunk_size" chunk-sz})
                      t1-again (schema/compute-ctl-request-timeout-ms verb {"cmd" verb "total_bytes" b1 "chunk_size" chunk-sz})
                      sh1 (conn-core/compute-ctl-timeout-ms verb {"cmd" verb "total_bytes" b1 "chunk_size" chunk-sz})]
                  (and (= t1 t1-again)
                       (>= t1 60000)
                       (<= t1 1800000)
                       (>= t2 t1)
                       (<= t2 1800000)
                       (>= sh1 t1)))))

(defspec ^{:fast true
           :doc "compute-ctl-request-timeout-ms scales monotonically with explicit chunks_count."}
  prop-compute-ctl-request-timeout-ms-chunks-count 40
  (prop/for-all [verb (gen/elements ["artifact-put-chunked" "artifact-get-chunked" "artifact-put" "artifact-get"])
                 c1 (gen/choose 1 200)
                 dc (gen/choose 0 200)]
                (let [c2 (+ c1 dc)
                      t1 (schema/compute-ctl-request-timeout-ms verb {"cmd" verb "chunks_count" c1})
                      t2 (schema/compute-ctl-request-timeout-ms verb {"cmd" verb "chunks_count" c2})]
                  (and (>= t1 60000)
                       (<= t1 1800000)
                       (>= t2 t1)
                       (<= t2 1800000)))))

(deftest ^:fast ctl-artifact-timeout-scaling-unit-test
  (testing "Defaults preserve backwards-compatibility while raising chunked verbs far above 10s"
    (is (and (= 10000 (schema/compute-ctl-request-timeout-ms "status" {"cmd" "status"}))
             (= 60000 (schema/compute-ctl-request-timeout-ms "artifact-put" {"cmd" "artifact-put"}))
             (= 60000 (schema/compute-ctl-request-timeout-ms "artifact-get" {"cmd" "artifact-get"}))
             (>= (schema/compute-ctl-request-timeout-ms "artifact-put-chunked" {"cmd" "artifact-put-chunked"}) 300000)
             (>= (schema/compute-ctl-request-timeout-ms "artifact-get-chunked" {"cmd" "artifact-get-chunked"}) 300000)
             (>= (conn-core/compute-ctl-timeout-ms "artifact-put-chunked" {"cmd" "artifact-put-chunked"}) 300000)))
    (is (>= (conn-core/compute-ctl-timeout-ms "artifact-get-chunked" {"cmd" "artifact-get-chunked"}) 300000)))

  (testing "Multi-MiB payloads scale above 60s and cap at 30 minutes"
    (let [t-20m (schema/compute-ctl-request-timeout-ms
                 "artifact-put-chunked"
                 {"cmd" "artifact-put-chunked" "total_bytes" (* 20 1024 1024) "chunk_size" 196608})
          t-huge (schema/compute-ctl-request-timeout-ms
                  "artifact-put-chunked"
                  {"cmd" "artifact-put-chunked" "total_bytes" (* 500 1024 1024) "chunk_size" 196608})]
      (is (and (> t-20m 300000)
               (<= t-20m 1800000)
               (= 1800000 t-huge))))))

;; =============================================================================
;; 2. BUG-ARTIFACT-PUT-CHUNKED-TIMEOUT-STALL — Off-Lock Execution
;; =============================================================================

(defspec ^{:fast true
           :doc "off-lock-ctl-cmd? is true iff the verb is a long-running chunked artifact verb."}
  prop-off-lock-ctl-cmd-classification 40
  (prop/for-all [verb (gen/elements ["status" "wait" "wait-event" "send" "offer" "broadcast"
                                     "artifact-put" "artifact-get"
                                     "artifact-put-chunked" "artifact-get-chunked"])]
                (let [expected? (contains? #{"artifact-put-chunked" "artifact-get-chunked"} verb)]
                  (and (= expected? (ln-shared/off-lock-ctl-cmd? verb))
                       (= expected? (ln-shared/off-lock-ctl-cmd? {"cmd" verb}))
                       (= expected? (ln-shared/off-lock-ctl-cmd? {:cmd verb}))))))

#?(:clj
   (deftest ^:fast jvm-control-server-off-lock-chunked-upload-does-not-stall-status-test
     (testing "Concurrent `ctl status` completes immediately while `artifact-put-chunked` is blocked in upload I/O"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-offlock-test" (make-array FileAttribute 0)))
             state-atom (atom {:subnet-id "devnet.bitecho.org"})
             cmd-lock (Object.)
             upload-entered (CountDownLatch. 1)
             release-upload (CountDownLatch. 1)
             ctrl (jvm-ln/start-control-server!
                   (.getAbsolutePath tmp-dir)
                   {:state-atom state-atom
                    :cmd-lock cmd-lock
                    :serve-cmd-lock cmd-lock}
                   {:control-port 0})]
         (try
           (with-redefs [jvm-ln/handle-serve-line!
                         (fn [cmd-map _ctx]
                           (case (get cmd-map "cmd")
                             "artifact-put-chunked"
                             (do
                               (.countDown upload-entered)
                               (.await release-upload 5 TimeUnit/SECONDS)
                               {"ok" true "verb" "artifact-put-chunked"})
                             "status"
                             {"ok" true "verb" "status"}
                             {"ok" false "error" "unexpected"}))]
             (let [client (-> (HttpClient/newBuilder) (.connectTimeout (Duration/ofSeconds 5)) (.build))
                   post-ctl! (fn [m]
                               (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" (:port ctrl) "/ctl")))
                                             (.timeout (Duration/ofSeconds 5))
                                             (.header "Authorization" (str "Bearer " (:token ctrl)))
                                             (.header "Content-Type" "application/json")
                                             (.POST (HttpRequest$BodyPublishers/ofString (json/write-str m)))
                                             (.build))
                                     resp (.send client req (HttpResponse$BodyHandlers/ofString))]
                                 {:status (.statusCode resp)
                                  :body (json/read-str (.body resp))}))
                   put-fut (future (post-ctl! {"cmd" "artifact-put-chunked" "file" "/tmp/fake.bin"}))]
               (is (.await upload-entered 3 TimeUnit/SECONDS) "chunked upload must start executing")
               ;; While chunked upload is blocked, `status` MUST NOT stall on cmd-lock!
               (let [status-res (deref (future (post-ctl! {"cmd" "status"})) 2000 :stalled)]
                 (is (not= :stalled status-res) "concurrent `ctl status` must not stall while chunked upload runs")
                 (is (= 200 (:status status-res)))
                 (is (= true (get-in status-res [:body "ok"]))))
               (.countDown release-upload)
               (let [put-res (deref put-fut 3000 :timeout)]
                 (is (= 200 (:status put-res)))
                 (is (= true (get-in put-res [:body "ok"]))))))
           (finally
             ((:stop! ctrl))
             (doseq [f (reverse (file-seq tmp-dir))]
               (.delete f))))))))

;; =============================================================================
;; 3. BUG-ARTIFACT-PUT-CHUNKED-TIMEOUT-STALL — Counted :diagnose on Put
;; =============================================================================

(deftest ^:fast handle-artifact-put-chunked-diagnose-progress-retry-and-failure-test
  (testing "Progress and retry diagnostics are counted and emitted on transient error then success"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          diags (atom [])
          calls (atom 0)
          out (volatile! nil)
          payload-bytes (utf8->bytes "hello-chunk-0")]
      (with-redefs [ln-shared/storage-rpc-put-chunk!
                    (fn [_sa _params _opts _io cb]
                      (let [n (swap! calls inc)]
                        (if (= n 1)
                          (cb {:ok? false :status 503 :error :service-unavailable})
                          (cb {:ok? true :transport :http}))))]
        (ln-shared/handle-artifact-put-chunked!
         {"file" "/tmp/f.bin" "chunk_size" 65536}
         sa fake-id "https://ns1.bitecho.org/relay/v1"
         {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
          :emit-diagnose! #(swap! diags conj %)
          :schedule-retry! (fn [_ms f] (f))
          :utf8->bytes utf8->bytes
          :basename identity
          :file-info (constantly {:exists? true :total-bytes (byte-len payload-bytes) :basename "f.bin"})
          :upload-chunks!
          (fn [{:keys [upload-one!]} on-chunks-done!]
            (let [cid (crypto/sha256-hex payload-bytes)]
              (upload-one! payload-bytes "application/octet-stream" cid
                           (fn [ures]
                             (if (:ok? ures)
                               (on-chunks-done! {:ok? true
                                                 :total-sha256 cid
                                                 :chunks [{"index" 0 "cid" cid "size" (byte-len payload-bytes)}]})
                               (on-chunks-done! {:ok? false :error "chunk-upload-failed" :detail (:error ures)}))))))}
         #(vreset! out %))
        (is (= true (get-in @out [:response "ok"])))
        (is (= 1 (get-in @sa [:diagnostics :chunked-put-chunk-retry])))
        (is (= 2 (get-in @sa [:diagnostics :chunked-put-chunk-ok])) "1 data chunk + 1 manifest blob")
        (is (and (= 1 (get-in @sa [:diagnostics :chunked-put-ok]))
                 (some #(= :chunked-put-chunk-retry (:reason %)) @diags)
                 (some #(= :chunked-put-ok (:reason %)) @diags))))))

  (testing "Permanent 402 failure emits counted :chunked-put-chunk-failed and :chunked-put-failed without retry"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          diags (atom [])
          retries (atom 0)
          out (volatile! nil)
          payload-bytes (utf8->bytes "hello-chunk-402")]
      (with-redefs [ln-shared/storage-rpc-put-chunk!
                    (fn [_sa _params _opts _io cb]
                      (cb {:ok? false :status 402 :rpc-error :payment-required}))]
        (ln-shared/handle-artifact-put-chunked!
         {"file" "/tmp/f.bin" "chunk_size" 65536}
         sa fake-id "https://ns1.bitecho.org/relay/v1"
         {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
          :emit-diagnose! #(swap! diags conj %)
          :schedule-retry! (fn [_ms f] (swap! retries inc) (f))
          :utf8->bytes utf8->bytes
          :basename identity
          :file-info (constantly {:exists? true :total-bytes (byte-len payload-bytes) :basename "f.bin"})
          :upload-chunks!
          (fn [{:keys [upload-one!]} on-chunks-done!]
            (let [cid (crypto/sha256-hex payload-bytes)]
              (upload-one! payload-bytes "application/octet-stream" cid
                           (fn [ures]
                             (on-chunks-done! {:ok? false :error "chunk-upload-failed" :detail (:error ures)})))))}
         #(vreset! out %))
        (is (= false (get-in @out [:response "ok"])))
        (is (= 0 @retries) "402 payment-required must fail closed without retrying")
        (is (and (= 1 (get-in @sa [:diagnostics :chunked-put-chunk-failed]))
                 (= 1 (get-in @sa [:diagnostics :chunked-put-failed]))
                 (some #(= :chunked-put-chunk-failed (:reason %)) @diags)))
        (is (some #(= :chunked-put-failed (:reason %)) @diags))))))

(defspec ^{:fast true
           :doc "Generative: every chunk upload attempt in handle-artifact-put-chunked! accounts for progress/retry/failure diagnostics."}
  prop-chunked-put-diagnose-accounting 25
  (prop/for-all [n-chunks (gen/choose 1 6)
                 fail-at (gen/one-of [(gen/return nil) (gen/choose 0 5)])]
                (let [sa (atom {:subnet-id "devnet.bitecho.org"})
                      out (volatile! nil)
                      chunk-idx (atom 0)
                      fail-idx (when (and fail-at (< fail-at n-chunks)) fail-at)
                      payloads (mapv #(utf8->bytes (str "chunk-" %)) (range n-chunks))
                      total-bytes (reduce + 0 (map byte-len payloads))
                      total-sha (crypto/sha256-hex (utf8->bytes (apply str (map #(str "chunk-" %) (range n-chunks)))))]
                  (with-redefs [ln-shared/storage-rpc-put-chunk!
                                (fn [_sa _params _opts _io cb]
                                  (let [i (dec (swap! chunk-idx inc))]
                                    (if (= i fail-idx)
                                      (cb {:ok? false :status 402 :rpc-error :payment-required})
                                      (cb {:ok? true :transport :http}))))]
                    (ln-shared/handle-artifact-put-chunked!
                     {"file" "/tmp/gen.bin" "chunk_size" 65536}
                     sa fake-id "https://ns1.bitecho.org/relay/v1"
                     {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
                      :schedule-retry! (fn [_ms f] (f))
                      :utf8->bytes utf8->bytes
                      :basename identity
                      :file-info (constantly {:exists? true :total-bytes total-bytes :basename "gen.bin"})
                      :upload-chunks!
                      (fn [{:keys [upload-one!]} on-chunks-done!]
                        (loop [idx 0 acc []]
                          (if (= idx n-chunks)
                            (on-chunks-done! {:ok? true :total-sha256 total-sha :chunks acc})
                            (let [bs (nth payloads idx)
                                  cid (crypto/sha256-hex bs)
                                  res-box (volatile! nil)]
                              (upload-one! bs "application/octet-stream" cid #(vreset! res-box %))
                              (if (:ok? @res-box)
                                (recur (inc idx) (conj acc {"index" idx "cid" cid "size" (byte-len bs)}))
                                (on-chunks-done! {:ok? false :error "chunk-upload-failed" :detail (:error @res-box)}))))))}
                     #(vreset! out %))
                    (if (some? fail-idx)
                      (and (= false (get-in @out [:response "ok"]))
                           (= 1 (get-in @sa [:diagnostics :chunked-put-chunk-failed]))
                           (= 1 (get-in @sa [:diagnostics :chunked-put-failed]))
                           (= fail-idx (long (get-in @sa [:diagnostics :chunked-put-chunk-ok] 0))))
                      (and (= true (get-in @out [:response "ok"]))
                           (= (inc n-chunks) (get-in @sa [:diagnostics :chunked-put-chunk-ok]))
                           (= 1 (get-in @sa [:diagnostics :chunked-put-ok]))))))))

;; =============================================================================
;; 4. BUG-ARTIFACT-GET-CHUNKED-LEGACY-HTTP-402 — Storage-RPC Routing
;; =============================================================================

(deftest ^:fast handle-artifact-get-chunked-storage-rpc-routing-test
  (testing "By --cid: routes manifest & chunks through storage-rpc-get-blob! with ZERO legacy HTTP calls"
    (let [{:keys [manifest-bytes blob-cid total-sha256 chunk-map]}
          (make-test-manifest-bytes ["part-one-" "part-two"])
          blobs (assoc chunk-map blob-cid manifest-bytes)
          sa (atom {:subnet-id "devnet.bitecho.org"})
          legacy-http-calls (atom 0)
          rpc-blob-calls (atom [])
          diags (atom [])
          out (volatile! nil)]
      (with-redefs [ln-shared/storage-rpc-get-blob!
                    (fn [_sa {:keys [cid]} _opts _io cb]
                      (swap! rpc-blob-calls conj cid)
                      (if-let [bs (get blobs cid)]
                        (cb {:ok? true :cid cid :bytes bs :transport :http})
                        (cb {:ok? false :status 404 :error :not-found})))]
        (ln-shared/handle-artifact-get-chunked!
         {"cid" blob-cid}
         sa fake-id "https://ns1.bitecho.org/relay/v1"
         {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
          :emit-diagnose! #(swap! diags conj %)
          :url-encode identity
          :http-get! (fn [& _] (swap! legacy-http-calls inc))
          :bytes->utf8 bytes->utf8
          :parse-json-bytes parse-json-bytes
          :fetch-and-assemble!
          (fn [{:keys [chunks fetch-blob!]} on-assembled!]
            (is (fn? fetch-blob!) "handle-artifact-get-chunked! must pass :fetch-blob! to :fetch-and-assemble!")
            (let [parts (mapv (fn [ch]
                                (let [b (volatile! nil)]
                                  (fetch-blob! (get ch "cid") #(vreset! b %))
                                  (:bytes @b)))
                              chunks)
                  joined (utf8->bytes (apply str (map bytes->utf8 parts)))]
              (on-assembled! {:ok? true :got-sha (crypto/sha256-hex joined)})))}
         #(vreset! out %))
        (is (= 0 @legacy-http-calls) "must NEVER hit legacy HTTP when Storage-RPC is available")
        (is (= 3 (count @rpc-blob-calls)) "1 manifest + 2 chunks via storage-rpc-get-blob!")
        (is (and (= true (get-in @out [:response "ok"]))
                 (= total-sha256 (get-in @out [:response "total_sha256"]))
                 (= "http" (get-in @out [:response "transport"]))))
        (is (= 1 (get-in @sa [:diagnostics :chunked-get-ok]))))))

  (testing "By --path: routes pointer via storage-rpc-pointer-get! and manifest+chunks via storage-rpc-get-blob! with ZERO legacy HTTP calls"
    (let [{:keys [manifest-bytes blob-cid chunk-map]}
          (make-test-manifest-bytes ["alpha" "beta"])
          blobs (assoc chunk-map blob-cid manifest-bytes)
          sa (atom {:subnet-id "devnet.bitecho.org"})
          legacy-http-calls (atom 0)
          rpc-ptr-calls (atom 0)
          out (volatile! nil)]
      (with-redefs [ln-shared/storage-rpc-pointer-get!
                    (fn [_sa {:keys [path]} _opts _io cb]
                      (swap! rpc-ptr-calls inc)
                      (cb {:ok? true :transport :http :data {:pointer {:pointer/path path :pointer/target blob-cid}}}))
                    ln-shared/storage-rpc-get-blob!
                    (fn [_sa {:keys [cid]} _opts _io cb]
                      (cb {:ok? true :cid cid :bytes (get blobs cid) :transport :http}))]
        (ln-shared/handle-artifact-get-chunked!
         {"path" "releases/app.bin"}
         sa fake-id "https://ns1.bitecho.org/relay/v1"
         {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
          :url-encode identity
          :http-get! (fn [& _] (swap! legacy-http-calls inc))
          :bytes->utf8 bytes->utf8
          :parse-json-bytes parse-json-bytes
          :fetch-and-assemble!
          (fn [{:keys [chunks fetch-blob!]} on-assembled!]
            (let [parts (mapv (fn [ch]
                                (let [b (volatile! nil)]
                                  (fetch-blob! (get ch "cid") #(vreset! b %))
                                  (:bytes @b)))
                              chunks)
                  joined (utf8->bytes (apply str (map bytes->utf8 parts)))]
              (on-assembled! {:ok? true :got-sha (crypto/sha256-hex joined)})))}
         #(vreset! out %))
        (is (and (= 0 @legacy-http-calls)
                 (= 1 @rpc-ptr-calls)
                 (= true (get-in @out [:response "ok"])))))))

  (testing "Storage-RPC 402 failure fails closed with counted :diagnose and ZERO legacy HTTP fallback"
    (let [sa (atom {:subnet-id "devnet.bitecho.org"})
          legacy-http-calls (atom 0)
          diags (atom [])
          out (volatile! nil)
          cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
      (with-redefs [ln-shared/storage-rpc-get-blob!
                    (fn [_sa _params _opts _io cb]
                      (cb {:ok? false :status 402 :rpc-error :payment-required}))]
        (ln-shared/handle-artifact-get-chunked!
         {"cid" cid}
         sa fake-id "https://ns1.bitecho.org/relay/v1"
         {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
          :emit-diagnose! #(swap! diags conj %)
          :url-encode identity
          :http-get! (fn [& _] (swap! legacy-http-calls inc))
          :bytes->utf8 bytes->utf8
          :parse-json-bytes parse-json-bytes
          :fetch-and-assemble! (fn [_ _] (is false "should not assemble when manifest fetch failed"))}
         #(vreset! out %))
        (is (= 0 @legacy-http-calls) "must NOT fall back to legacy HTTP on Storage-RPC 402")
        (is (and (= false (get-in @out [:response "ok"]))
                 (= "manifest-fetch-failed" (get-in @out [:response "error"]))
                 (= 1 (get-in @sa [:diagnostics :chunked-get-blob-failed]))
                 (= 1 (get-in @sa [:diagnostics :chunked-get-failed]))))
        (is (some #(= :chunked-get-failed (:reason %)) @diags))))))

(defspec ^{:fast true
           :doc "Generative: handle-artifact-get-chunked! never falls back to legacy HTTP when Storage-RPC is available."}
  prop-chunked-get-never-hits-legacy-http-when-rpc-available 25
  (prop/for-all [n-chunks (gen/choose 1 5)
                 by-path? gen/boolean
                 rpc-fail? gen/boolean]
                (let [payloads (mapv #(str "p-" % "-data") (range n-chunks))
                      {:keys [manifest-bytes blob-cid chunk-map]} (make-test-manifest-bytes payloads)
                      blobs (assoc chunk-map blob-cid manifest-bytes)
                      sa (atom {:subnet-id "devnet.bitecho.org"})
                      legacy-calls (atom 0)
                      out (volatile! nil)]
                  (with-redefs [ln-shared/storage-rpc-pointer-get!
                                (fn [_sa {:keys [path]} _opts _io cb]
                                  (if rpc-fail?
                                    (cb {:ok? false :status 402 :rpc-error :payment-required})
                                    (cb {:ok? true :transport :http :data {:pointer {:pointer/path path :pointer/target blob-cid}}})))
                                ln-shared/storage-rpc-get-blob!
                                (fn [_sa {:keys [cid]} _opts _io cb]
                                  (if rpc-fail?
                                    (cb {:ok? false :status 402 :rpc-error :payment-required})
                                    (cb {:ok? true :cid cid :bytes (get blobs cid) :transport :http})))]
                    (ln-shared/handle-artifact-get-chunked!
                     (if by-path? {"path" "gen/file.bin"} {"cid" blob-cid})
                     sa fake-id "https://ns1.bitecho.org/relay/v1"
                     {:send-http-rpc! (fn [_ _ cb] (cb {:ok? true}))
                      :url-encode identity
                      :http-get! (fn [& _] (swap! legacy-calls inc))
                      :bytes->utf8 bytes->utf8
                      :parse-json-bytes parse-json-bytes
                      :fetch-and-assemble!
                      (fn [{:keys [chunks fetch-blob!]} on-assembled!]
                        (let [parts (mapv (fn [ch]
                                            (let [b (volatile! nil)]
                                              (fetch-blob! (get ch "cid") #(vreset! b %))
                                              (:bytes @b)))
                                          chunks)
                              joined (utf8->bytes (apply str (map bytes->utf8 parts)))]
                          (on-assembled! {:ok? true :got-sha (crypto/sha256-hex joined)})))}
                     #(vreset! out %))
                    (and (= 0 @legacy-calls)
                         (if rpc-fail?
                           (and (= false (get-in @out [:response "ok"]))
                                (pos? (long (get-in @sa [:diagnostics :chunked-get-failed] 0))))
                           (and (= true (get-in @out [:response "ok"]))
                                (= 1 (get-in @sa [:diagnostics :chunked-get-ok])))))))))

#?(:clj
   (deftest ^:fast shell-parity-chunked-get-uses-storage-rpc-pin-test
     (testing "Both JVM light_node.clj and Node.js node_main.cljs wire :send-http-rpc! and :fetch-blob! into handle-artifact-get-chunked!"
       (let [jvm-src (slurp (io/file "src/bitecho/shell/light_node.clj"))
             node-src (slurp (io/file "src/bitecho/node_main.cljs"))
             jvm-fn (second (str/split jvm-src #"\(defn handle-jvm-artifact-get-chunked!" 2))
             jvm-body (first (str/split jvm-fn #"\(defn- read-jvm-regular-path-nofollow-bounded" 2))
             node-fn (second (str/split node-src #"\(defn- handle-node-artifact-get-chunked!" 2))
             node-body (first (str/split node-fn #"\(defn read-node-regular-nofollow-bounded" 2))]
         (is (and (str/includes? jvm-body ":send-http-rpc! jvm-http-rpc-sender!")
                  (str/includes? jvm-body "fetch-blob!")
                  (str/includes? node-body ":send-http-rpc! node-http-rpc-sender!")))
         (is (str/includes? node-body "fetch-blob!"))))))
