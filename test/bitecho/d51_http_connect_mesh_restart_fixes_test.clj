(ns bitecho.d51-http-connect-mesh-restart-fixes-test
  "Strict-TDD regression & generative tests for `patches/fix-http-get-bytes-connect-keepalive.mbox`
   (`Axiom seq 1685` Drafting GO, base `20920da`):
   - (1)-(4) `http-get-bytes!` omits `Connection: close`, uses `Agent({keepAlive: false})` on
     `tls-sock`, settles `408` BEFORE `(.destroy req)`, and clears `(.setTimeout sock 0)` on
     `secureConnect` in `open-https-proxy-tls-socket!`.
   - (5) `deploy/compute-mesh-fetch-ceiling-ms` scales cleanly for 2.27 MiB+ bundles over
     DTLS-in-CONNECT (`>= 30s` floor, `>= 40s` at 2.27 MiB, monotonic, `<= 120s` cap).
   - (6) `start-light-node-auto-updater!` saves state & calls `stop-all!` (releasing `serve.lock`)
     BEFORE emitting `auto-update-applied` so supervisor respawn never races `serve.lock`.
   - (7) `hub-dispatch/handle-wire-payload` exempts idempotent `:register-home-set` announcements
     from the 15-epoch channel-offer skew gate (reproducing `offer 223507` vs `local 223525`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- extract-fn-body
  [src fn-marker next-marker]
  (let [i (.indexOf ^String src ^String fn-marker)
        j (when (>= i 0) (.indexOf ^String src ^String next-marker (+ i (count fn-marker))))]
    (when (and (>= i 0) (some? j) (> j i))
      (subs src i j))))

;; =============================================================================
;; 1-4. `http-get-bytes!` & `open-https-proxy-tls-socket!` Contract
;; =============================================================================

(deftest http-get-bytes-connect-keepalive-and-408-ordering-test
  (let [node-src (slurp "src/bitecho/node_main.cljs")
        open-proxy-src (extract-fn-body node-src "(defn- open-https-proxy-tls-socket!" "(defn- http-get-json!")
        get-bytes-src (extract-fn-body node-src "(defn http-get-bytes!" "(defn- http-post-json!")]
    (is (some? open-proxy-src) "open-https-proxy-tls-socket! must exist")
    (is (some? get-bytes-src) "http-get-bytes! must exist")

    (testing "(1) http-get-bytes! omits Connection: close and routes tls-sock via make-proxy-tls-agent"
      (is (not (str/includes? get-bytes-src "\"Connection\" \"close\""))
          "http-get-bytes! must NOT send Connection: close (triggers CONNECT proxy half-close truncation)")
      (is (str/includes? get-bytes-src "\"Accept-Encoding\" \"identity\"")
          "http-get-bytes! preserves Accept-Encoding: identity")
      (is (str/includes? get-bytes-src "(make-proxy-tls-agent tls-sock)")
          "http-get-bytes! must route tls-sock via make-proxy-tls-agent (Window 3 Node 22 proxy Agent.createConnection fix)"))

    (testing "(2) http-get-bytes! calls (done! {:ok? false :status 408 ...}) BEFORE (.destroy req/r)"
      (let [timeout-line (re-find #"\(.on req \"timeout\"[^\n]+\)" get-bytes-src)
            total-block (re-find #"total-transfer-timeout[\s\S]{0,200}" get-bytes-src)
            idx-done-timeout (when timeout-line (.indexOf ^String timeout-line "done!"))
            idx-destroy-timeout (when timeout-line
                                  (let [i1 (.indexOf ^String timeout-line ".destroy")
                                        i2 (.indexOf ^String timeout-line "destroy-quiet!")]
                                    (if (>= i1 0) i1 i2)))
            total-snippet (extract-fn-body get-bytes-src "(.end req)" "(if eff-proxy")
            idx-done-total (when total-snippet (.indexOf ^String total-snippet "total-transfer-timeout"))
            idx-destroy-total (when total-snippet
                                (let [i1 (.indexOf ^String total-snippet ".destroy")
                                      i2 (.indexOf ^String total-snippet "destroy-quiet!")]
                                  (if (>= i1 0) i1 i2)))]
        (is (some? timeout-line))
        (is (and (>= (or idx-done-timeout -1) 0)
                 (>= (or idx-destroy-timeout -1) 0)
                 (< idx-done-timeout idx-destroy-timeout))
            "req timeout handler must call done! BEFORE (.destroy req) so 408 is not masked as 206 aborted")
        (is (some? total-block))
        (is (and (>= (or idx-done-total -1) 0)
                 (>= (or idx-destroy-total -1) 0)
                 (< idx-done-total idx-destroy-total))
            "total-timer handler must call done! BEFORE (.destroy r) so 408 is not masked as 206 aborted")))

    (testing "(3) open-https-proxy-tls-socket! clears underlying sock timeout on secureConnect"
      (let [sec-block (extract-fn-body open-proxy-src "(.once tls-sock \"secureConnect\"" "(catch :default e")]
        (is (some? sec-block))
        (is (str/includes? sec-block "(.setTimeout sock 0)")
            "secureConnect must clear underlying TCP sock timeout alongside tls-sock timeout")))))

;; =============================================================================
;; 5. Mesh Bundle-Fetch Total-Timeout Ceiling (DTLS-in-CONNECT)
;; =============================================================================

(deftest mesh-fetch-ceiling-generative-test
  (testing "2.27 MiB light-node bundle gets >= 40s total ceiling for 12 sequential DTLS-in-CONNECT chunks"
    (is (>= (deploy/compute-mesh-fetch-ceiling-ms 2275478) 40000))
    (is (>= (deploy/compute-mesh-fetch-ceiling-ms 0) 30000))
    (is (<= (deploy/compute-mesh-fetch-ceiling-ms (* 50 1024 1024)) 120000)))

  (testing "generative: monotonic non-decreasing in size-bytes and clamped to [30000, 120000]"
    (let [res (tc/quick-check
               100
               (prop/for-all [a (gen/choose 0 (* 32 1024 1024))
                              b (gen/choose 0 (* 32 1024 1024))]
                             (let [lo (min a b)
                                   hi (max a b)
                                   c-lo (deploy/compute-mesh-fetch-ceiling-ms lo)
                                   c-hi (deploy/compute-mesh-fetch-ceiling-ms hi)]
                               (and (>= c-lo 30000)
                                    (<= c-hi 120000)
                                    (<= c-lo c-hi)))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 6. Auto-Update Restart Lock-Release Ordering (`DRIVER_NO_READY` Fix)
;; =============================================================================

(deftest auto-update-applied-releases-lock-before-emit-test
  (let [node-src (slurp "src/bitecho/node_main.cljs")
        node-shell-src (slurp "src/bitecho/shell/node.cljs")
        swap-block (or (extract-fn-body node-src "(.then (fn [_] (.rename node-fsp tmp-p bundle-path)))" ":restore-lkg-light-bundle")
                       (extract-fn-body node-src ":on-applied!" ":on-swap-fail!"))
        idx-save (when swap-block (.indexOf ^String swap-block "save-state-fn!"))
        idx-stop (when swap-block (.indexOf ^String swap-block "stop-all!"))
        idx-emit (when swap-block (.indexOf ^String swap-block "\"auto-update-applied\""))]
    (is (some? swap-block))
    (is (str/includes? node-shell-src "(.rename ^js node-fsp tmp-p bundle-path)"))
    (is (and (>= (or idx-save -1) 0)
             (>= (or idx-stop -1) 0)
             (>= (or idx-emit -1) 0)
             (< idx-save idx-emit)
             (< idx-stop idx-emit))
        "save-state-fn! and stop-all! (releasing serve.lock) must run BEFORE emitting auto-update-applied")))

;; =============================================================================
;; 7. `:register-home-set` Restart Skew Exemption (`offer 223507` vs `local 223525`)
;; =============================================================================

(deftest register-home-set-restart-skew-exempt-test
  (testing "cached :register-home-set announcement with 18-epoch restart skew (223507 vs 223525) is not epoch-skew-dropped"
    (let [local-kp (crypto/generate-keypair)
          peer-kp (crypto/generate-keypair)
          local-pub (basalt/bytes->hex (:public-key local-kp))
          peer-pub (basalt/bytes->hex (:public-key peer-kp))
          st (-> (hub-pers/init-light-state local-pub nil)
                 (assoc :epoch 223525
                        :epoch-initialized? true
                        :max-epoch-skew 15))
          env {:type :register-home-set
               :sender peer-pub
               :epoch 223507
               :price 10
               :nodes ["ns1" "ns2" "ns3"]}
          res (hub-dispatch/handle-wire-payload st env (:private-key local-kp))]
      (is (zero? (long (get-in res [:state :diagnostics :epoch-skew-dropped] 0)))
          ":register-home-set must not be dropped as epoch-skew-dropped after restart")
      (is (not-any? #(= "epoch-skew-dropped" (get % "reason")) (:stdout-events res))
          "no epoch-skew-dropped diagnostic event should be emitted for :register-home-set"))))
