(ns bitecho.bip044-replication-backpressure-test
  "Phase 1 TDD invariants for BUG-BIP044-EAGER-REPLICATION-BACKPRESSURE:
   1. Pure bounded per-peer replication queue with in-flight cap, queue cap, backoff,
      and counted :diagnose on overflow (Rules 1, 2, 4, 5).
   2. Pure adaptive pressure shedding for POST/GET /artifact/v1/blob (429/503 + Retry-After).
   3. Pure signed HTTP blob upload auth (closes unsigned X-Bitecho-Pubkey DoS bypass).
   4. Pure client Retry-After backoff calculator.
   5. O(1) committed-bytes tracking in bitecho.core.data blob store.
   6. Shell wiring parity guards across full_node_main.cljs, http.clj, and light_node.clj."
  (:require [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Separate Replication Agent Config & Bounded Per-Peer Replication Queue
;; =============================================================================

(deftest test-replication-agent-config-isolated-and-bounded
  (testing "Replication HTTP agent config is separate from heartbeat agent and strictly bounded"
    (is (map? core-infra/default-peer-replication-http-agent-config))
    (is (<= 1 (:max-sockets core-infra/default-peer-replication-http-agent-config) 2)
        "Replication agent must cap max-sockets <= 2 so bulk chunks cannot starve heartbeats")
    (is (< (:max-sockets core-infra/default-peer-replication-http-agent-config)
           (:max-sockets core-infra/default-peer-http-agent-config)))))

(def ^:private gen-peer-id
  (gen/elements [:ns2 :ns3]))

(def ^:private gen-queue-op
  (gen/one-of
   [(gen/fmap (fn [[peer id]] {:op :enqueue :peer peer :item {:id id :endpoint "/artifact/v1/blob"}})
              (gen/tuple gen-peer-id (gen/choose 1 1000)))
    (gen/fmap (fn [peer] {:op :complete-ok :peer peer}) gen-peer-id)
    (gen/fmap (fn [[peer retry-ms]] {:op :complete-busy :peer peer :status 503 :retry-after-ms retry-ms})
              (gen/tuple gen-peer-id (gen/choose 1000 5000)))
    (gen/fmap (fn [peer] {:op :complete-timeout :peer peer}) gen-peer-id)
    (gen/fmap (fn [dt] {:op :advance :dt-ms dt}) (gen/choose 500 6000))]))

(defspec ^{:doc "Model-based property: bounded per-peer replication queue ALWAYS obeys max-in-flight, max-queued, backoff cooldown, and emits counted :diagnose on overflow."}
  prop-peer-replication-queue-invariants 100
  (prop/for-all [max-in-flight (gen/elements [1 2])
                 max-queued (gen/elements [2 4 8])
                 ops (gen/vector gen-queue-op 1 60)]
                (let [q0 (core-infra/init-peer-replication-queue
                          {:max-in-flight-per-peer max-in-flight
                           :max-queued-per-peer max-queued
                           :default-backoff-ms 2000})]
                  (loop [rem-ops ops
                         q q0
                         now-ms 10000
                         ok? true]
                    (if (or (empty? rem-ops) (not ok?))
                      ok?
                      (let [{:keys [op peer item status retry-after-ms dt-ms]} (first rem-ops)
                            [q' effs next-now inv-ok?]
                            (case op
                              :enqueue
                              (let [r (core-infra/enqueue-peer-replication q peer item now-ms)
                                    st (:queue r)
                                    es (:effects r)
                                    ps (get-in st [:peers peer])
                                    in-fl (count (:in-flight ps))
                                    qd (count (:pending ps))
                                    backoff-until (long (or (:backoff-until-ms ps) 0))
                                    dispatched (filter #(= :dispatch-peer-replication (:op %)) es)
                                    dropped-diags (filter #(and (= :fx/diagnose (:fx/type %))
                                                                (= :peer-artifact-replicate-queue-full (:reason %)))
                                                          es)
                        ;; Must never dispatch during active backoff window
                                    backoff-ok? (or (empty? dispatched) (>= now-ms backoff-until))]
                                [st es now-ms (and (<= in-fl max-in-flight)
                                                   (<= qd max-queued)
                                                   backoff-ok?
                                                   (or (:accepted? r) (seq dropped-diags)))])

                              :complete-ok
                              (let [in-fl-ids (keys (get-in q [:peers peer :in-flight]))]
                                (if-let [req-id (first in-fl-ids)]
                                  (let [r (core-infra/complete-peer-replication q peer req-id {:ok? true :status 200} now-ms)
                                        st (:queue r)
                                        ps (get-in st [:peers peer])]
                                    [st (:effects r) now-ms (and (<= (count (:in-flight ps)) max-in-flight)
                                                                 (<= (count (:pending ps)) max-queued))])
                                  [q [] now-ms true]))

                              :complete-busy
                              (let [in-fl-ids (keys (get-in q [:peers peer :in-flight]))]
                                (if-let [req-id (first in-fl-ids)]
                                  (let [r (core-infra/complete-peer-replication q peer req-id
                                                                                {:ok? false :status status :retry-after-ms retry-after-ms}
                                                                                now-ms)
                                        st (:queue r)
                                        ps (get-in st [:peers peer])
                                        bu (long (or (:backoff-until-ms ps) 0))]
                                    [st (:effects r) now-ms (and (>= bu (+ now-ms retry-after-ms))
                                                                 (<= (count (:in-flight ps)) max-in-flight))])
                                  [q [] now-ms true]))

                              :complete-timeout
                              (let [in-fl-ids (keys (get-in q [:peers peer :in-flight]))]
                                (if-let [req-id (first in-fl-ids)]
                                  (let [r (core-infra/complete-peer-replication q peer req-id
                                                                                {:ok? false :error "timeout"}
                                                                                now-ms)
                                        st (:queue r)
                                        ps (get-in st [:peers peer])
                                        bu (long (or (:backoff-until-ms ps) 0))]
                                    [st (:effects r) now-ms (> bu now-ms)])
                                  [q [] now-ms true]))

                              :advance
                              (let [t' (+ now-ms dt-ms)
                                    r (core-infra/drain-peer-replication q t')
                                    st (:queue r)]
                                [st (:effects r) t'
                                 (every? (fn [[_ ps]]
                                           (and (<= (count (:in-flight ps)) max-in-flight)
                                                (<= (count (:pending ps)) max-queued)))
                                         (:peers st))]))]
                        (recur (rest rem-ops) q' next-now (and ok? inv-ok? (vector? effs)))))))))

;; =============================================================================
;; 2. Pure Adaptive Pressure Shedding for POST/GET /artifact/v1/blob
;; =============================================================================

(defspec ^{:doc "Property: evaluate-artifact-http-pressure sheds unverified/client traffic under :shedding (503 + Retry-After), admits verified peer replication & public read-only GET under :shedding, throttles unverified POST under :elevated (429 + Retry-After), and admits under :nominal."}
  prop-artifact-http-pressure-admission 100
  (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                 method (gen/elements [:POST :GET])
                 replicated? gen/boolean
                 peer-auth-verified? gen/boolean
                 public-read-tier? gen/boolean
                 backoff-ms (gen/elements [0 500 1000 2500 5000])]
                (let [res (core-infra/evaluate-artifact-http-pressure
                           {:pressure-state tier
                            :backoff-ms backoff-ms
                            :method method
                            :replicated? replicated?
                            :peer-auth-verified? peer-auth-verified?
                            :public-read-tier? public-read-tier?})
                      verified-peer-post? (and (= method :POST) replicated? peer-auth-verified?)
                      public-get? (and (= method :GET) public-read-tier?)]
                  (cond
                    (= tier :nominal)
                    (true? (:admitted? res))

                    (= tier :shedding)
                    (cond
                      verified-peer-post?
                      (and (true? (:admitted? res))
                           (= :artifact-http-shed-peer-replication-admitted (get-in res [:diagnose :reason])))

                      public-get?
                      (and (true? (:admitted? res))
                           (= :artifact-http-shed-read-tier-admitted (get-in res [:diagnose :reason])))

                      :else
                      (and (false? (:admitted? res))
                           (= 503 (:status res))
                           (>= (long (:retry-after-sec res)) 1)
                           (= :artifact-http-shed-pressure (get-in res [:diagnose :reason]))))

                    (and (= tier :elevated) (= method :POST) (not verified-peer-post?))
                    (and (false? (:admitted? res))
                         (= 429 (:status res))
                         (>= (long (:retry-after-sec res)) 1)
                         (= :artifact-http-backpressure (get-in res [:diagnose :reason])))

                    :else
                    (true? (:admitted? res))))))

;; =============================================================================
;; 3. Pure Signed HTTP Blob Upload Proof (Closes Unsigned X-Bitecho-Pubkey DoS)
;; =============================================================================

(defspec ^{:doc "Property: signed HTTP blob upload auth succeeds iff pubkey, cid, epoch within skew, and valid Ed25519 signature match."}
  prop-signed-http-blob-auth 40
  (prop/for-all [seed (gen/choose 1 100000)
                 payload-str gen/string-alphanumeric
                 skew-ep (gen/choose -100 100)]
                (let [kp (crypto/generate-keypair seed)
                      pk-hex (fressian/bytes->hex (:public kp))
                      sk (:private kp)
                      cid (data/compute-cid (fressian/utf8->bytes payload-str))
                      srv-ep 336000
                      cli-ep (+ srv-ep skew-ep)
                      hdrs (core-infra/sign-http-blob-auth sk pk-hex cid 0 {:epoch cli-ep})
                      ok-res (core-infra/verify-http-blob-auth
                              {:pubkey (get hdrs "X-Bitecho-Pubkey")
                               :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
                               :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
                               :cid cid
                               :server-epoch srv-ep})
          ;; Tampered CID must fail closed
                      bad-cid-res (core-infra/verify-http-blob-auth
                                   {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                    :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
                                    :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
                                    :cid (data/compute-cid (fressian/utf8->bytes (str payload-str "!tamper")))
                                    :server-epoch srv-ep})
          ;; Missing sig (unsigned X-Bitecho-Pubkey spoofing) must fail closed
                      unsigned-res (core-infra/verify-http-blob-auth
                                    {:pubkey pk-hex
                                     :sig-hex nil
                                     :epoch-str (str cli-ep)
                                     :cid cid
                                     :server-epoch srv-ep})
          ;; Expired epoch (> max skew) must fail closed
                      expired-res (core-infra/verify-http-blob-auth
                                   {:pubkey (get hdrs "X-Bitecho-Pubkey")
                                    :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
                                    :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
                                    :cid cid
                                    :server-epoch (+ cli-ep 500)})]
                  (and (true? (:ok? ok-res))
                       (= (str/lower-case pk-hex) (:sender ok-res))
                       (false? (:ok? bad-cid-res))
                       (= :http-blob-auth-failed (get-in bad-cid-res [:diagnose :reason]))
                       (false? (:ok? unsigned-res))
                       (= :http-blob-auth-failed (get-in unsigned-res [:diagnose :reason]))
                       (false? (:ok? expired-res))
                       (= :http-blob-auth-failed (get-in expired-res [:diagnose :reason]))))))

;; =============================================================================
;; 4. Pure Client Retry-After Delay Calculator
;; =============================================================================

(defspec ^{:doc "Property: compute-retry-after-delay-ms honors numeric Retry-After seconds clamped to [250, 30000] and falls back safely."}
  prop-retry-after-delay-ms 100
  (prop/for-all [attempt (gen/choose 0 8)
                 hdr (gen/one-of [(gen/return nil)
                                  (gen/return "")
                                  (gen/return "not-a-number")
                                  (gen/fmap str (gen/choose 0 120))])]
                (let [ms (core-infra/compute-retry-after-delay-ms hdr attempt)]
                  (and (integer? ms)
                       (<= 250 ms 30000)))))

;; =============================================================================
;; 5. O(1) Committed-Bytes Accounting in bitecho.core.data
;; =============================================================================

(defspec ^{:doc "Property: data/committed-blob-bytes equals exact sum of unique stored blob sizes after arbitrary puts (including duplicates and cold demotion)."}
  prop-data-committed-bytes-o1 60
  (prop/for-all [payloads (gen/vector (gen/such-that seq gen/string-alphanumeric) 1 25)]
                (let [s0 (data/init-blob-store {:max-hot-bytes 64})
                      s-final (reduce (fn [st s]
                                        (let [b (data/make-blob s "text/plain")
                                              r (data/put-blob st b {:now-ms 1000})]
                                          (:store r)))
                                      s0
                                      payloads)
                      expected (reduce (fn [acc [_ entry]]
                                         (+ acc (long (or (:size entry) 0))))
                                       0
                                       (:entries s-final))]
                  (= expected (data/committed-blob-bytes s-final)))))

(defspec ^{:doc "Property: replacing a size-0 placeholder (e.g. pre-pinned CID) with a real blob updates :committed-bytes and :unpinned-bytes by the exact delta in both hot and cold paths."}
  prop-data-committed-bytes-placeholder-delta 60
  (prop/for-all [payload (gen/such-that seq gen/string-alphanumeric)
                 pre-pin? gen/boolean
                 force-cold? gen/boolean]
                (let [b (data/make-blob payload "text/plain")
                      cid (:blob/cid b)
                      sz (alength ^bytes (:blob/bytes b))
                      s0 (data/init-blob-store (if force-cold?
                                                 {:max-hot-blob-bytes (max 1 (dec sz))}
                                                 {:max-hot-bytes 4096}))
                      ;; Seed a size-0 placeholder entry (same shape as pin-blob on unknown CID)
                      s1 (assoc-in s0 [:entries cid]
                                   {:cid cid :media-type "application/octet-stream"
                                    :bytes nil :size 0
                                    :pins (if pre-pin? 1 0)
                                    :app-pinned? false :last-access 0})
                      s2 (:store (data/put-blob s1 b {:now-ms 1000}))
                      expected-committed (reduce (fn [acc [_ e]] (+ acc (long (or (:size e) 0)))) 0 (:entries s2))
                      expected-unpinned (reduce (fn [acc [_ e]]
                                                  (if (zero? (long (or (:pins e) 0)))
                                                    (+ acc (long (or (:size e) 0)))
                                                    acc))
                                                0
                                                (:entries s2))]
                  (and (= expected-committed (data/committed-blob-bytes s2))
                       (= sz (data/committed-blob-bytes s2))
                       (= expected-unpinned (long (or (:unpinned-bytes s2) 0)))))))

(deftest test-verify-peer-artifact-hmac-fail-closed
  (testing "verify-peer-artifact-hmac fails closed on nil/blank/mismatched/tampered HMACs (H2)"
    (is (false? (core-infra/verify-peer-artifact-hmac nil nil))
        "nil expected (missing :tls-secret) MUST fail closed, never open")
    (is (false? (core-infra/verify-peer-artifact-hmac nil "deadbeef")))
    (is (false? (core-infra/verify-peer-artifact-hmac "deadbeef" nil)))
    (is (false? (core-infra/verify-peer-artifact-hmac "" "")))
    (is (false? (core-infra/verify-peer-artifact-hmac "deadbeef" "deadbee0")))
    (is (false? (core-infra/verify-peer-artifact-hmac "deadbeef" "deadbeef00")))
    (is (true? (core-infra/verify-peer-artifact-hmac "deadbeef" "deadbeef")))))

;; =============================================================================
;; 6. Shell Wiring Parity Guards (JVM-only)
;; =============================================================================

#?(:clj
   (deftest test-shell-wiring-parity-guards
     (let [fnm-src (slurp "src/bitecho/full_node_main.cljs")
           http-src (slurp "src/bitecho/shell/http.clj")
           ss-src (slurp "src/bitecho/shell/server_shared.cljc")
           infra-src (slurp "src/bitecho/core/infra.cljc")
           ln-src (slurp "src/bitecho/shell/light_node.clj")
           lns-src (slurp "src/bitecho/shell/light_node_shared.cljc")
           nm-src (slurp "src/bitecho/node_main.cljs")
           bm-src (slurp "src/bitecho/browser_main.cljs")]
       (testing "full_node_main.cljs + server_shared.cljc isolate peer replication agent, queue replication, shed pressure, and verify blob auth"
         (is (str/includes? fnm-src "peer-replication-http-agent")
             "full_node_main.cljs must use a dedicated peer-replication-http-agent separate from peer-http-agent")
         (is (str/includes? fnm-src "enqueue-peer-replication")
             "full_node_main.cljs must route peer artifact replication through bounded enqueue-peer-replication")
         (is (or (str/includes? fnm-src "evaluate-artifact-http-pressure")
                 (and (str/includes? fnm-src "check-artifact-http-pressure!")
                      (str/includes? infra-src "evaluate-artifact-http-pressure")))
             "full_node_main.cljs must enforce defense pressure shedding on /artifact/v1/blob")
         (is (str/includes? ss-src "verify-http-blob-auth")
             "server_shared.cljc must verify signed HTTP blob upload auth (no unsigned X-Bitecho-Pubkey bypass)")
         (is (str/includes? ss-src "verify-peer-artifact-hmac")
             "server_shared.cljc must use fail-closed constant-time verify-peer-artifact-hmac (H2)")
         (is (not (str/includes? fnm-src "(or (nil? expected) (= expected got))"))
             "full_node_main.cljs must never fail open when :tls-secret is missing")
         (is (str/includes? fnm-src "x-bitecho-artifact-auth")
             "full_node_main.cljs must HMAC-authenticate replicated peer artifact POSTs")
         (is (str/includes? fnm-src "data/committed-blob-bytes")
             "full_node_main.cljs must use O(1) data/committed-blob-bytes on POST /artifact/v1/blob"))
       (testing "http.clj + server_shared.cljc enforce signed blob auth, peer HMAC auth, and pressure shedding in parity with full_node_main.cljs"
         (is (or (str/includes? http-src "verify-http-blob-auth")
                 (str/includes? http-src "server-shared/authorize-artifact-blob-upload")
                 (str/includes? ss-src "verify-http-blob-auth"))
             "http.clj + server_shared.cljc must verify signed HTTP blob upload auth on POST /artifact/v1/blob")
         (is (or (str/includes? http-src "verify-peer-artifact-hmac")
                 (str/includes? http-src "server-shared/authorize-artifact-blob-upload")
                 (str/includes? ss-src "verify-peer-artifact-hmac"))
             "http.clj + server_shared.cljc must verify X-Bitecho-Artifact-Auth HMAC on replicated POST /artifact/v1/blob")
         (is (str/includes? http-src ":header/x-bitecho-artifact-auth")
             "http.clj must read X-Bitecho-Artifact-Auth header for replicated peer artifact POSTs")
         (is (str/includes? http-src "evaluate-artifact-http-pressure")
             "http.clj must enforce defense pressure shedding on /artifact/v1/blob"))
       (testing "All JVM, Node.js, and Browser POST /artifact/v1/blob callers sign requests via shared light_node_shared.cljc (H1)"
         (is (>= (+ (count (re-seq #"sign-http-blob-auth" ln-src))
                    (count (re-seq #"sign-http-blob-auth" lns-src)))
                 4)
             "light_node.clj + light_node_shared.cljc must sign all POST /artifact/v1/blob callers")
         (is (>= (+ (count (re-seq #"sign-http-blob-auth" nm-src))
                    (count (re-seq #"sign-http-blob-auth" lns-src)))
                 4)
             "node_main.cljs + light_node_shared.cljc must sign all POST /artifact/v1/blob callers")
         (is (or (str/includes? bm-src "sign-http-blob-auth")
                 (str/includes? bm-src "http-blob-auth-v2-signing-bytes"))
             "browser_main.cljs must sign E2EE backup POST /artifact/v1/blob")
         (is (str/includes? lns-src "compute-retry-after-delay-ms")
             "light_node_shared.cljc must honor Retry-After on 429/503 during chunked uploads")))))
