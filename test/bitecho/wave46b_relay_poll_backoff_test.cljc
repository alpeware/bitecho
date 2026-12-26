(ns bitecho.wave46b-relay-poll-backoff-test
  "Strict-TDD generative + regression tests for Wave 46b (Both-Sides Ban Fix):
   - Client side:
     - `relay/build-relay-poll-request` honors `:timeout-ms` AND `:wait-ms` fallback alias
       (including `X-Bitecho-Wait-Ms` header) so callers never send non-blocking `timeout_ms=0` loops.
     - `relay/compute-relay-poll-delay-ms` enforces bounded exponential backoff on
       `429`/error/nil poll responses (honoring `retry_after_ms` / `retry_after_sec` / `retry_after`)
       and resets cleanly to `base-delay-ms` on healthy responses.
     - `relay/should-fallback-poll-auth-v1?` never retries on HTTP 429 or 503.
   - Server/Limiter side:
     - `relay/extract-authenticated-relay-poll-source` keeps cryptographically valid Ed25519 v2 PoP
       polls isolated in `principal:<pubkey>` `:zero-burn-relay-authenticated` buckets even on
       transient `:poll-epoch-unsynced` or bounded `:poll-skew-exceeded`, while failing closed to
       raw-IP `:unauthenticated-ingress` on missing/forged/replayed/stale/ancient-skew requests.
     - `relay/compute-retry-after-ms` computes bounded `Retry-After` from defense decisions.
   - Source-level regression guards for `light_node.clj`, `node_main.cljs`, `full_node_main.cljs`, `http.clj`."
  (:require [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest build-relay-poll-request-wait-ms-alias-test
  (testing "build-relay-poll-request emits timeout_ms and X-Bitecho-Wait-Ms for both :timeout-ms and legacy :wait-ms"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          res (tc/quick-check
               50
               (prop/for-all [ms (gen/choose 250 10000)]
                             (let [r-timeout (relay/build-relay-poll-request
                                              "https://bitecho.org/relay/v1" pk-hex priv
                                              {:since-seq 0 :timeout-ms ms :timestamp-ms 1700000000000 :nonce "n1"})
                                   r-wait (relay/build-relay-poll-request
                                           "https://bitecho.org/relay/v1" pk-hex priv
                                           {:since-seq 0 :wait-ms ms :timestamp-ms 1700000000000 :nonce "n2"})
                                   r-both (relay/build-relay-poll-request
                                           "https://bitecho.org/relay/v1" pk-hex priv
                                           {:since-seq 0 :timeout-ms ms :wait-ms 99999 :timestamp-ms 1700000000000 :nonce "n3"})]
                               (and (str/includes? (:url r-timeout) (str "timeout_ms=" ms))
                                    (str/includes? (:url r-wait) (str "timeout_ms=" ms))
                                    (= (str ms) (get-in r-wait [:headers "X-Bitecho-Wait-Ms"]))
                                    (str/includes? (:url r-both) (str "timeout_ms=" ms))
                                    (not (str/includes? (:url r-both) "timeout_ms=99999"))))))]
      (is (:pass? res) (pr-str res)))))

(deftest compute-relay-poll-delay-ms-generative-test
  (testing "compute-relay-poll-delay-ms backs off exponentially on errors/429, honors retry-after variants, caps at max-delay-ms, and resets on ok"
    (let [res (tc/quick-check
               100
               (prop/for-all [base-ms (gen/choose 200 2000)
                              max-ms (gen/choose 5000 60000)
                              consec (gen/choose 0 10)
                              retry-sec (gen/choose 1 45)]
                             (let [ok-out (relay/compute-relay-poll-delay-ms
                                           {:poll-res {:ok true :messages [] :broadcasts []}
                                            :consecutive-errors consec
                                            :base-delay-ms base-ms
                                            :max-delay-ms max-ms})
                                   err-out (relay/compute-relay-poll-delay-ms
                                            {:poll-res {:ok false :status 429 :error "rate-limited"}
                                             :consecutive-errors consec
                                             :base-delay-ms base-ms
                                             :max-delay-ms max-ms})
                                   err-next (relay/compute-relay-poll-delay-ms
                                             {:poll-res nil
                                              :consecutive-errors (:consecutive-errors err-out)
                                              :base-delay-ms base-ms
                                              :max-delay-ms max-ms})
                                   ra-out (relay/compute-relay-poll-delay-ms
                                           {:poll-res {"ok" false "status" 429 "retry_after" retry-sec}
                                            :consecutive-errors 0
                                            :base-delay-ms base-ms
                                            :max-delay-ms max-ms})
                                   ra-sec-out (relay/compute-relay-poll-delay-ms
                                               {:poll-res {:ok false :status 429 :retry_after_sec retry-sec}
                                                :consecutive-errors 0
                                                :base-delay-ms base-ms
                                                :max-delay-ms max-ms})
                                   ;; Lumen 765 M1: Node http-get-json! failure maps omit :ok
                                   timeout-408 (relay/compute-relay-poll-delay-ms
                                                {:poll-res {:status 408 :error "timeout"}
                                                 :consecutive-errors consec
                                                 :base-delay-ms base-ms
                                                 :max-delay-ms max-ms})
                                   raw-502 (relay/compute-relay-poll-delay-ms
                                            {:poll-res {:status 502 :raw-body "<html>502</html>"}
                                             :consecutive-errors consec
                                             :base-delay-ms base-ms
                                             :max-delay-ms max-ms})
                                   expected-min-ra (min max-ms (max 1000 (* 1000 retry-sec)))]
                               (and (zero? (:consecutive-errors ok-out))
                                    (= base-ms (:delay-ms ok-out))
                                    (false? (:rate-limited? ok-out))
                                    (= (inc consec) (:consecutive-errors err-out))
                                    (<= 1000 (:delay-ms err-out) max-ms)
                                    (true? (:rate-limited? err-out))
                                    (>= (:delay-ms err-next) (:delay-ms err-out))
                                    (<= (:delay-ms err-next) max-ms)
                                    (>= (:delay-ms ra-out) expected-min-ra)
                                    (<= (:delay-ms ra-out) max-ms)
                                    (>= (:delay-ms ra-sec-out) expected-min-ra)
                                    (<= (:delay-ms ra-sec-out) max-ms)
                                    (= (inc consec) (:consecutive-errors timeout-408))
                                    (<= 1000 (:delay-ms timeout-408) max-ms)
                                    (= (inc consec) (:consecutive-errors raw-502))
                                    (<= 1000 (:delay-ms raw-502) max-ms)))))]
      (is (:pass? res) (pr-str res)))))

(deftest extract-authenticated-relay-poll-source-epoch-skew-isolation-test
  (testing "validly signed v2 polls with transient unsynced/bounded-skew epochs stay in principal bucket while forged/replayed/stale/ancient fail closed"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public kp))
          priv (:private kp)
          now-ms 1798251000000
          remote-ip "198.51.100.77"
          res (tc/quick-check
               40
               (prop/for-all [srv-ep (gen/choose 2000 400000)
                              skew (gen/choose (inc relay/default-max-poll-skew-epochs) 400)
                              nonce-num (gen/choose 1 1000000)]
                             (let [poll-ep (- srv-ep skew)
                                   nonce (str "nonce-" nonce-num)
                                   sig (relay/sign-poll-request
                                        priv {:pubkey pk-hex :since-seq 0 :poll-epoch poll-ep :nonce nonce})
                                   skew-req {:type :relay-poll :pubkey pk-hex :since-seq 0
                                             :poll-epoch poll-ep :current-epoch srv-ep
                                             :timestamp-ms now-ms :now-ms now-ms
                                             :nonce nonce :signature sig}
                                   unsynced-req (assoc skew-req :current-epoch 0)
                                   forged-req (assoc skew-req :signature (apply str (repeat 128 "0")))
                                   stale-ts-req (assoc skew-req :timestamp-ms (- now-ms 600000))
                                   zero-ts-req (assoc skew-req :timestamp-ms 0)
                                   ancient-ep 1
                                   ancient-sig (relay/sign-poll-request
                                                priv {:pubkey pk-hex :since-seq 0 :poll-epoch ancient-ep :nonce (str "anc-" nonce-num)})
                                   ancient-req (assoc skew-req :poll-epoch ancient-ep :nonce (str "anc-" nonce-num) :signature ancient-sig)
                                   used-state {:relay-id "relay-default"
                                               :used-poll-nonces-v2 {[pk-hex :poll-v2 "relay-default" nonce] srv-ep}}
                                   r-skew (relay/extract-authenticated-relay-poll-source {} skew-req remote-ip)
                                   r-unsynced (relay/extract-authenticated-relay-poll-source {} unsynced-req remote-ip)
                                   r-forged (relay/extract-authenticated-relay-poll-source {} forged-req remote-ip)
                                   r-stale (relay/extract-authenticated-relay-poll-source {} stale-ts-req remote-ip)
                                   r-zero-ts (relay/extract-authenticated-relay-poll-source {} zero-ts-req remote-ip)
                                   r-ancient (relay/extract-authenticated-relay-poll-source {} ancient-req remote-ip)
                                   r-replay (relay/extract-authenticated-relay-poll-source used-state skew-req remote-ip)
                                   ;; Verify downstream reduce-relay STILL rejects skewed/unsynced (zero auth bypass!)
                                   d-skew (relay/reduce-relay (relay/init-relay-state) skew-req)
                                   d-unsync (relay/reduce-relay (relay/init-relay-state) unsynced-req)]
                               (and (true? (:authenticated? r-skew))
                                    (= :zero-burn-relay-authenticated (:traffic-class r-skew))
                                    (= (str "principal:" pk-hex) (:source-id r-skew))
                                    (true? (:authenticated? r-unsynced))
                                    (= :zero-burn-relay-authenticated (:traffic-class r-unsynced))
                                    (= (str "principal:" pk-hex) (:source-id r-unsynced))
                                    (false? (:authenticated? r-forged))
                                    (= remote-ip (:source-id r-forged))
                                    (false? (:authenticated? r-stale))
                                    (= remote-ip (:source-id r-stale))
                                    (false? (:authenticated? r-zero-ts))
                                    (= remote-ip (:source-id r-zero-ts))
                                    (false? (:authenticated? r-ancient))
                                    (= remote-ip (:source-id r-ancient))
                                    (false? (:authenticated? r-replay))
                                    (= remote-ip (:source-id r-replay))
                                    (false? (:ok? d-skew))
                                    (= :poll-skew-exceeded (:error d-skew))
                                    (false? (:ok? d-unsync))
                                    (= :poll-epoch-unsynced (:error d-unsync))))))]
      (is (:pass? res) (pr-str res)))))

(deftest should-fallback-and-retry-after-invariants-test
  (testing "should-fallback-poll-auth-v1? never falls back on 429 or 503"
    (doseq [st [429 503]
            err ["rate-limited" "poll-epoch-unsynced" "poll-auth-failed" "poll-skew-exceeded"]]
      (is (false? (relay/should-fallback-poll-auth-v1? {:status st :error err})))))
  (testing "compute-defense-retry-after returns bounded positive retry-after-ms and retry-after-sec"
    (let [now 1798251000000
          ban-r (relay/compute-defense-retry-after {:action :ban :ban-until-ms (+ now 45000)} now)
          drop-r (relay/compute-defense-retry-after {:action :drop} now)
          cap-r (relay/compute-defense-retry-after {:action :ban :ban-until-ms (+ now 9999999)} now)]
      (is (= 45000 (:retry-after-ms ban-r)))
      (is (= 45 (:retry-after-sec ban-r)))
      (is (= 1000 (:retry-after-ms drop-r)))
      (is (= 1 (:retry-after-sec drop-r)))
      (is (= 300000 (:retry-after-ms cap-r)))
      (is (= 300 (:retry-after-sec cap-r))))))

(deftest resolve-passthrough-client-ip-test
  (testing "loopback passthrough resolves real client IP by local port; non-loopback ignores map and strips ::ffff:"
    (let [res (tc/quick-check
               50
               (prop/for-all [port (gen/choose 1024 65535)
                              o1 (gen/choose 1 223)
                              o2 (gen/choose 0 255)
                              o3 (gen/choose 0 255)
                              o4 (gen/choose 1 254)]
                             (let [real-ip (str o1 "." o2 "." o3 "." o4)
                                   fwd {port (str "::ffff:" real-ip)}]
                               (and (= real-ip (server-shared/resolve-passthrough-client-ip "127.0.0.1" port fwd))
                                    (= real-ip (server-shared/resolve-passthrough-client-ip "::ffff:127.0.0.1" port fwd))
                                    (= real-ip (server-shared/resolve-passthrough-client-ip "::1" port fwd))
                                    (= "127.0.0.1" (server-shared/resolve-passthrough-client-ip "127.0.0.1" (inc port) fwd))
                                    (= "198.51.100.9" (server-shared/resolve-passthrough-client-ip "198.51.100.9" port fwd))
                                    (= "198.51.100.9" (server-shared/resolve-passthrough-client-ip "::ffff:198.51.100.9" port fwd))
                                    (= "unknown" (server-shared/resolve-passthrough-client-ip nil port fwd))))))]
      (is (:pass? res) (pr-str res)))))

#?(:clj
   (deftest wave46b-jvm-node-and-relay-wiring-regression-test
     (testing "JVM/Node poll loops use backoff, honor Retry-After, and relays preserve passthrough client IP & emit Retry-After on 429"
       (let [ln-src (slurp "src/bitecho/shell/light_node.clj")
             nm-src (slurp "src/bitecho/node_main.cljs")
             fn-src (slurp "src/bitecho/full_node_main.cljs")
             http-src (slurp "src/bitecho/shell/http.clj")]
         (is (not (str/includes? ln-src ":wait-ms 5000"))
             "light_node.clj main relay poll must pass :timeout-ms, not :wait-ms")
         (is (not (str/includes? ln-src ":wait-ms 2000"))
             "light_node.clj P2P HTTPS poll must pass :timeout-ms, not :wait-ms")
         (is (str/includes? ln-src "compute-relay-poll-delay-ms"))
         (is (str/includes? ln-src "retry-after"))
         (is (str/includes? nm-src "compute-relay-poll-delay-ms"))
         (is (not (str/includes? nm-src "(js/setInterval poll-tick! 1000)"))
             "node_main.cljs --relay-only poll loop must self-schedule with backoff, not blind 1000ms setInterval")
         (is (str/includes? nm-src "retry-after"))
         (is (str/includes? fn-src "Retry-After"))
         (is (str/includes? fn-src "compute-defense-retry-after"))
         (is (str/includes? fn-src "resolve-passthrough-client-ip"))
         (is (str/includes? fn-src ":https-forwarded-ips"))
         (is (str/includes? http-src "Retry-After"))))))
