(ns bitecho.wave10b-epoch-http-auth-test
  "Strict TDD generative and unit tests for Wave 10B (`BIP-EPOCH-AUTH` Sites #2 & #3):
   1. Generative wall-clock immunity (`+/- 24h` drift!) for `v2` epoch-bound HTTP blob auth
      (`X-Bitecho-Blob-Epoch`, `bitecho-http-blob-auth-v2`) and HTTP read auth
      (`X-Bitecho-Read-Epoch`, `bitecho-http-read-auth-v2`).
   2. Anti-downgrade & cross-domain separation (`Axiom 2922 M1`):
      - A `v1` wall-clock signature NEVER validates under `v2` (and vice-versa).
      - When `epoch-str` is present, verifier NEVER falls back to `v1` even when a valid `v1`
        `ts-str` + `v1` signature are supplied or when `server-epoch` is `0`/nil (cold-boot
        fails closed with `:server-epoch-unsynced` and `:retryable? true`).
      - Out-of-window epoch skew (`> max-skew-epochs`, default `180`), negative/zero/non-integer/
        huge BigInt epochs fail closed cleanly without throwing.
   3. N-1 dual-accept for legacy `v1` wall-clock headers when `epoch-str` is absent, emitting
      counted Rule 5 `:legacy-wallclock-blob-auth` / `:legacy-wallclock-read-auth` diagnostics.
   4. Generative epoch-bounded replay nonce tracking (`check-and-record-http-read-nonce`):
      retains unexpired nonces across full accepted skew window, fails closed `:http-read-nonce-replayed`
      on duplicate, fails closed `:http-read-nonce-rate-limited` when at cap with all-fresh nonces
      (never evicting unexpired entries), and bounds map size `<= max-nonces`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-signer
  []
  (let [kp (crypto/generate-keypair)]
    {:pub-hex (basalt/bytes->hex (:public kp))
     :priv-bytes (:private kp)}))

(def ^:private test-signer (make-test-signer))
(def ^:private sample-cid "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defspec ^{:doc "Generative wall-clock immunity (Site #3): valid v2 epoch-bound HTTP blob auth succeeds under arbitrary +/-24h wall-clock drift, and fails closed outside max-skew-epochs."}
  prop-http-blob-auth-v2-wallclock-immune-and-skew-bounded 50
  (prop/for-all
   [server-epoch (gen/choose 1000 500000)
    epoch-delta (gen/choose -300 300)
    clock-drift-ms (gen/choose -86400000 86400000)
    base-now-ms (gen/choose 1700000000000 1900000000000)]
   (let [client-epoch (max 1 (+ server-epoch epoch-delta))
         actual-delta (Math/abs (- (long server-epoch) (long client-epoch)))
         client-ts (+ base-now-ms clock-drift-ms)
         hdrs (core-infra/sign-http-blob-auth
               (:priv-bytes test-signer)
               (:pub-hex test-signer)
               sample-cid
               client-ts
               {:epoch client-epoch})
         res (core-infra/verify-http-blob-auth
              {:pubkey (get hdrs "X-Bitecho-Pubkey")
               :sig-hex (get hdrs "X-Bitecho-Blob-Sig")
               :epoch-str (get hdrs "X-Bitecho-Blob-Epoch")
               :ts-str (get hdrs "X-Bitecho-Blob-Ts")
               :cid sample-cid
               :now-ms base-now-ms
               :server-epoch server-epoch
               :max-skew-epochs core-infra/http-blob-auth-max-skew-epochs})]
     (if (<= actual-delta core-infra/http-blob-auth-max-skew-epochs)
       (and (true? (:ok? res))
            (= :v2 (:auth-version res))
            (not (:legacy-wallclock? res))
            (= client-epoch (:epoch res))
            (= (:pub-hex test-signer) (:sender res)))
       (and (false? (:ok? res))
            (= :blob-epoch-skew-exceeded (:error res)))))))

(defspec ^{:doc "Generative wall-clock immunity (Site #2): valid v2 epoch-bound HTTP read auth succeeds under arbitrary +/-24h wall-clock drift, and fails closed outside max-skew-epochs."}
  prop-http-read-auth-v2-wallclock-immune-and-skew-bounded 50
  (prop/for-all
   [server-epoch (gen/choose 1000 500000)
    epoch-delta (gen/choose -300 300)
    clock-drift-ms (gen/choose -86400000 86400000)
    base-now-ms (gen/choose 1700000000000 1900000000000)
    nonce-num (gen/choose 1 1000000)]
   (let [client-epoch (max 1 (+ server-epoch epoch-delta))
         actual-delta (Math/abs (- (long server-epoch) (long client-epoch)))
         client-ts (+ base-now-ms clock-drift-ms)
         nonce (str "n-" nonce-num)
         hdrs (core-infra/sign-http-read-auth
               (:priv-bytes test-signer)
               (:pub-hex test-signer)
               {:method "GET"
                :path "/artifact/v1/pointer"
                :subnet "bitecho.org/dev"
                :timestamp-ms client-ts
                :epoch client-epoch
                :nonce nonce})
         res (core-infra/verify-http-read-auth
              {:pubkey (get hdrs "X-Bitecho-Pubkey")
               :sig-hex (get hdrs "X-Bitecho-Read-Sig")
               :epoch-str (get hdrs "X-Bitecho-Read-Epoch")
               :ts-str (get hdrs "X-Bitecho-Read-Ts")
               :nonce (get hdrs "X-Bitecho-Read-Nonce")
               :method "GET"
               :path "/artifact/v1/pointer"
               :subnet "bitecho.org/dev"
               :now-ms base-now-ms
               :server-epoch server-epoch
               :max-skew-epochs core-infra/http-read-auth-max-skew-epochs})]
     (if (<= actual-delta core-infra/http-read-auth-max-skew-epochs)
       (and (true? (:ok? res))
            (= :v2 (:auth-version res))
            (not (:legacy-wallclock? res))
            (= client-epoch (:epoch res))
            (= nonce (:nonce res))
            (= (:pub-hex test-signer) (:reader res)))
       (and (false? (:ok? res))
            (= :read-epoch-skew-exceeded (:error res)))))))

(defspec ^{:doc "Generative epoch-bounded replay nonce tracking: duplicates always fail closed, cap is strictly bounded <= max-nonces, and unexpired nonces are never evicted to admit replays."}
  prop-http-read-nonce-epoch-bounded-replay-and-cap 60
  (prop/for-all
   [max-nonces (gen/choose 2 8)
    skew (gen/choose 5 20)
    ops (gen/vector
         (gen/tuple
          (gen/elements ["pk-a" "pk-b"])
          (gen/elements ["n1" "n2" "n3" "n4" "n5" "n6" "n7" "n8" "n9" "n10"])
          (gen/choose 0 6))
         1 30)]
   (let [res
         (reduce
          (fn [{:keys [table server-ep accepted-v2 ok?]} [pk nonce ep-step]]
            (let [cur-ep (+ server-ep ep-step)
                  cutoff (- cur-ep skew)
                  step-res (core-infra/check-and-record-http-read-nonce
                            table
                            {:reader pk
                             :nonce nonce
                             :auth-version :v2
                             :epoch cur-ep
                             :server-epoch cur-ep
                             :max-skew-epochs skew
                             :max-nonces max-nonces})
                  next-table (or (:nonces step-res) table)
                  seen-ep (get accepted-v2 [pk nonce])
                  was-fresh-dup? (and (some? seen-ep) (>= seen-ep cutoff))
                  invariants-ok?
                  (and (<= (count next-table) max-nonces)
                       (if was-fresh-dup?
                         (and (false? (:ok? step-res))
                              (= :http-read-nonce-replayed (:error step-res)))
                         (or (true? (:ok? step-res))
                             (= :http-read-nonce-rate-limited (:error step-res)))))]
              {:table next-table
               :server-ep cur-ep
               :accepted-v2 (if (:ok? step-res)
                              (assoc accepted-v2 [pk nonce] cur-ep)
                              accepted-v2)
               :ok? (and ok? invariants-ok?)}))
          {:table {} :server-ep 100 :accepted-v2 {} :ok? true}
          ops)]
     (:ok? res))))

(deftest anti-downgrade-and-cold-boot-fail-closed-test
  (testing "Blob auth: v1 signature NEVER validates as v2, and presence of X-Bitecho-Blob-Epoch NEVER downgrades to v1"
    (let [now-ms 1797947000000
          v1-hdrs (core-infra/sign-http-blob-auth (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms)
          ;; Present valid v1 sig + valid v1 ts alongside X-Bitecho-Blob-Epoch -> MUST fail closed on v2!
          downgrade-attempt (core-infra/verify-http-blob-auth
                             {:pubkey (get v1-hdrs "X-Bitecho-Pubkey")
                              :sig-hex (get v1-hdrs "X-Bitecho-Blob-Sig")
                              :ts-str (get v1-hdrs "X-Bitecho-Blob-Ts")
                              :epoch-str "336000"
                              :cid sample-cid
                              :now-ms now-ms
                              :server-epoch 336000})
          ;; Cold-boot server (server-epoch = 0) with v2 header -> MUST fail closed retryable-unsynced, NEVER fall back to v1!
          v2-hdrs (core-infra/sign-http-blob-auth (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms {:epoch 336000})
          cold-boot (core-infra/verify-http-blob-auth
                     {:pubkey (get v2-hdrs "X-Bitecho-Pubkey")
                      :sig-hex (get v2-hdrs "X-Bitecho-Blob-Sig")
                      :ts-str (str now-ms)
                      :epoch-str (get v2-hdrs "X-Bitecho-Blob-Epoch")
                      :cid sample-cid
                      :now-ms now-ms
                      :server-epoch 0})]
      (is (false? (:ok? downgrade-attempt)))
      (is (= :invalid-blob-signature (:error downgrade-attempt)))
      (is (false? (:ok? cold-boot)))
      (is (= :server-epoch-unsynced (:error cold-boot)))
      (is (true? (:retryable? cold-boot)))))

  (testing "Read auth: v1 signature NEVER validates as v2, v2 signature NEVER validates as v1, and cold-boot fails closed"
    (let [now-ms 1797947000000
          v1-hdrs (core-infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                    :timestamp-ms now-ms :nonce "n-v1"})
          v2-hdrs (core-infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                    :timestamp-ms now-ms :epoch 336000 :nonce "n-v2"})
          v1-as-v2 (core-infra/verify-http-read-auth
                    {:pubkey (get v1-hdrs "X-Bitecho-Pubkey")
                     :sig-hex (get v1-hdrs "X-Bitecho-Read-Sig")
                     :ts-str (get v1-hdrs "X-Bitecho-Read-Ts")
                     :epoch-str "336000"
                     :nonce "n-v1"
                     :method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                     :now-ms now-ms :server-epoch 336000})
          v2-as-v1 (core-infra/verify-http-read-auth
                    {:pubkey (get v2-hdrs "X-Bitecho-Pubkey")
                     :sig-hex (get v2-hdrs "X-Bitecho-Read-Sig")
                     :ts-str (str now-ms)
                     :nonce "n-v2"
                     :method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                     :now-ms now-ms :server-epoch 336000})
          cold-boot (core-infra/verify-http-read-auth
                     {:pubkey (get v2-hdrs "X-Bitecho-Pubkey")
                      :sig-hex (get v2-hdrs "X-Bitecho-Read-Sig")
                      :ts-str (str now-ms)
                      :epoch-str (get v2-hdrs "X-Bitecho-Read-Epoch")
                      :nonce "n-v2"
                      :method "GET" :path "/artifact/v1/list" :subnet "bitecho.org/dev"
                      :now-ms now-ms :server-epoch 0})]
      (is (false? (:ok? v1-as-v2)))
      (is (= :invalid-read-signature (:error v1-as-v2)))
      (is (false? (:ok? v2-as-v1)))
      (is (= :invalid-read-signature (:error v2-as-v1)))
      (is (false? (:ok? cold-boot)))
      (is (= :server-epoch-unsynced (:error cold-boot)))
      (is (true? (:retryable? cold-boot))))))

(deftest n-minus-1-legacy-v1-dual-accept-and-counted-rule5-diagnostics-test
  (testing "Legacy v1 blob & read headers still succeed during N-1 rollout and emit counted Rule 5 diagnostics"
    (let [now-ms 1797947000000
          blob-v1 (core-infra/sign-http-blob-auth (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms)
          blob-res (core-infra/verify-http-blob-auth
                    {:pubkey (get blob-v1 "X-Bitecho-Pubkey")
                     :sig-hex (get blob-v1 "X-Bitecho-Blob-Sig")
                     :ts-str (get blob-v1 "X-Bitecho-Blob-Ts")
                     :cid sample-cid
                     :now-ms now-ms
                     :server-epoch 336000})
          read-v1 (core-infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                    :timestamp-ms now-ms :nonce "legacy-1"})
          read-res (core-infra/verify-http-read-auth
                    {:pubkey (get read-v1 "X-Bitecho-Pubkey")
                     :sig-hex (get read-v1 "X-Bitecho-Read-Sig")
                     :ts-str (get read-v1 "X-Bitecho-Read-Ts")
                     :nonce (get read-v1 "X-Bitecho-Read-Nonce")
                     :method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                     :now-ms now-ms
                     :server-epoch 336000})]
      (is (true? (:ok? blob-res)))
      (is (= :v1 (:auth-version blob-res)))
      (is (true? (:legacy-wallclock? blob-res)))
      (is (= :legacy-wallclock-blob-auth (get-in blob-res [:diagnose :reason])))
      (is (true? (:ok? read-res)))
      (is (= :v1 (:auth-version read-res)))
      (is (true? (:legacy-wallclock? read-res)))
      (is (= :legacy-wallclock-read-auth (get-in read-res [:diagnose :reason]))))))

(deftest malformed-and-out-of-range-epoch-headers-fail-closed-test
  (testing "Negative, zero, non-numeric, and huge BigInt epoch strings fail closed without throwing"
    (let [now-ms 1797947000000
          v2-blob (core-infra/sign-http-blob-auth (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms {:epoch 336000})
          v2-read (core-infra/sign-http-read-auth
                   (:priv-bytes test-signer) (:pub-hex test-signer)
                   {:method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                    :timestamp-ms now-ms :epoch 336000 :nonce "n-bad"})]
      (doseq [bad-ep ["0" "-5" "abc" "999999999999999999999999999999"]]
        (let [br (core-infra/verify-http-blob-auth
                  {:pubkey (get v2-blob "X-Bitecho-Pubkey")
                   :sig-hex (get v2-blob "X-Bitecho-Blob-Sig")
                   :epoch-str bad-ep
                   :cid sample-cid
                   :now-ms now-ms
                   :server-epoch 336000})
              rr (core-infra/verify-http-read-auth
                  {:pubkey (get v2-read "X-Bitecho-Pubkey")
                   :sig-hex (get v2-read "X-Bitecho-Read-Sig")
                   :epoch-str bad-ep
                   :nonce "n-bad"
                   :method "GET" :path "/artifact/v1/pointer" :subnet "bitecho.org/dev"
                   :now-ms now-ms
                   :server-epoch 336000})]
          (is (false? (:ok? br)))
          (is (= :invalid-blob-epoch (:error br)))
          (is (false? (:ok? rr)))
          (is (= :invalid-read-epoch (:error rr))))))))

;; =============================================================================
;; Wave 10B-r2: Narrow N-1 Client Fallback + Nonce Expiry + Cold-Boot 503 Tests
;; =============================================================================

(defspec ^{:doc "Wave 10B-r2: should-fallback-http-auth-v1? NEVER falls back on non-403 statuses or Wave 10+ epoch/skew/sig/nonce/acl errors."}
  prop-http-auth-v1-fallback-fail-closed-on-wave10-and-non-403 100
  (prop/for-all [kind (gen/elements [:read :blob])
                 status (gen/elements [200 400 401 403 404 429 500 503])
                 w10-err (gen/elements ["invalid-read-epoch"
                                        "read-epoch-skew-exceeded"
                                        "invalid-read-signature"
                                        "http-read-nonce-replayed"
                                        "http-read-nonce-rate-limited"
                                        "invalid-blob-epoch"
                                        "blob-epoch-skew-exceeded"
                                        "invalid-blob-signature"
                                        "storage-rpc-enforcement-required"
                                        "server-epoch-unsynced"
                                        "not-in-allowlist"])]
                (let [body-direct (str "{\"ok\":false,\"error\":\"" w10-err "\"}")
                      body-reason (str "{\"ok\":false,\"error\":\"subnet-read-denied\",\"reason\":\"" w10-err "\"}")]
                  (and (false? (core-infra/should-fallback-http-auth-v1?
                                {:kind kind :status status :body-str body-direct}))
                       (false? (core-infra/should-fallback-http-auth-v1?
                                {:kind kind :status status :body-str body-reason}))
                       (if (not= 403 status)
                         (and (false? (core-infra/should-fallback-http-auth-v1?
                                       {:kind :read :status status :body-str "{\"ok\":false,\"error\":\"invalid-read-timestamp\"}"}))
                              (false? (core-infra/should-fallback-http-auth-v1?
                                       {:kind :read :status status :body-str "{\"ok\":false,\"error\":\"subnet-read-denied\"}"}))
                              (false? (core-infra/should-fallback-http-auth-v1?
                                       {:kind :blob :status status :body-str "{\"ok\":false,\"error\":\"invalid-blob-timestamp\"}"})))
                         true)))))

(deftest http-auth-v1-fallback-narrow-n1-signatures-and-force-v1-test
  (testing "should-fallback-http-auth-v1? returns true ONLY on exact Wave 9 N-1 403 rejection signatures"
    ;; Read N-1: Wave 9 relay returns bare 403 {"ok":false,"error":"subnet-read-denied"} (no reason) OR invalid-read-timestamp
    (is (true? (core-infra/should-fallback-http-auth-v1?
                {:kind :read :status 403 :body-str "{\"ok\":false,\"error\":\"subnet-read-denied\"}"})))
    (is (true? (core-infra/should-fallback-http-auth-v1?
                {:kind :read :status 403 :body-str "{\"ok\":false,\"error\":\"invalid-read-timestamp\"}"})))
    ;; Wave 10B-r2 relay ALWAYS attaches uniform anti-oracle "auth_v2": true on 403 subnet-read-denied -> NEVER fallback!
    (is (false? (core-infra/should-fallback-http-auth-v1?
                 {:kind :read :status 403 :body-str "{\"ok\":false,\"error\":\"subnet-read-denied\",\"auth_v2\":true}"})))
    (is (false? (core-infra/should-fallback-http-auth-v1?
                 {:kind :read :status 403 :body-str "{\"ok\":false,\"error\":\"subnet-read-denied\",\"reason\":\"invalid-read-epoch\"}"})))
    (is (false? (core-infra/should-fallback-http-auth-v1?
                 {:kind :read :status 403 :body-str "{\"ok\":false,\"error\":\"subnet-read-denied\",\"reason\":\"not-in-allowlist\"}"})))
    ;; Blob N-1: ONLY invalid-blob-timestamp on 403
    (is (true? (core-infra/should-fallback-http-auth-v1?
                {:kind :blob :status 403 :body-str "{\"ok\":false,\"error\":\"invalid-blob-timestamp\"}"})))
    (is (false? (core-infra/should-fallback-http-auth-v1?
                 {:kind :blob :status 403 :body-str "{\"ok\":false,\"error\":\"subnet-read-denied\"}"})))
    (is (false? (core-infra/should-fallback-http-auth-v1?
                 {:kind :blob :status 403 :body-str "{\"ok\":false,\"error\":\"storage-rpc-enforcement-required\"}"}))))
  (testing "sign-http-read-auth and sign-http-blob-auth honor :force-v1? true even when :epoch > 0"
    (let [now-ms 1797947000000
          r-hdrs (core-infra/sign-http-read-auth
                  (:priv-bytes test-signer) (:pub-hex test-signer)
                  {:method "GET" :path "/artifact/v1/pointer" :subnet "chat/simon-nexus-axiom"
                   :timestamp-ms now-ms :epoch 336200 :nonce "n1-fallback-1" :force-v1? true})
          b-hdrs (core-infra/sign-http-blob-auth
                  (:priv-bytes test-signer) (:pub-hex test-signer) sample-cid now-ms
                  {:epoch 336200 :force-v1? true})]
      (is (nil? (get r-hdrs "X-Bitecho-Read-Epoch")))
      (is (= (str now-ms) (get r-hdrs "X-Bitecho-Read-Ts")))
      (is (nil? (get b-hdrs "X-Bitecho-Blob-Epoch")))
      (is (= (str now-ms) (get b-hdrs "X-Bitecho-Blob-Ts"))))))

(deftest read-nonce-behind-head-epoch-and-cold-boot-503-acl-test
  (testing "Behind-head client epoch (server-epoch - skew) stays protected in replay table for full server skew window"
    (let [srv-ep 336200
          client-ep (- srv-ep 180)
          r1 (core-infra/check-and-record-http-read-nonce
              {}
              {:reader (:pub-hex test-signer) :nonce "behind-1" :auth-version :v2
               :epoch client-ep :server-epoch srv-ep :max-skew-epochs 180 :max-nonces 1})
          ;; Advancing server-epoch by 1 must NOT evict behind-1 prematurely!
          r2 (core-infra/check-and-record-http-read-nonce
              (:nonces r1)
              {:reader (:pub-hex test-signer) :nonce "behind-1" :auth-version :v2
               :epoch client-ep :server-epoch (inc srv-ep) :max-skew-epochs 180 :max-nonces 1})]
      (is (true? (:ok? r1)))
      (is (false? (:ok? r2)))
      (is (= :http-read-nonce-replayed (:error r2)))))
  (testing "evaluate-artifact-read-acl & evaluate-blob-read-acl surface 503 on :server-epoch-unsynced and :auth-error on 403"
    (let [priv-policies {"chat/simon-nexus-axiom" {:read-policy :allowlist :allowlist #{(:pub-hex test-signer)}}}
          r503 (core-infra/evaluate-artifact-read-acl
                {:subnet-id "chat/simon-nexus-axiom"
                 :artifact-path "keys/abc/2/bundle.edn"
                 :subnet-policies priv-policies
                 :read-auth-ok? false
                 :read-auth-error :server-epoch-unsynced
                 :current-epoch 0
                 :enforce-read-acl? true})
          b503 (core-infra/evaluate-blob-read-acl
                {:cid sample-cid
                 :matching-ptrs [{:subnet "chat/simon-nexus-axiom" :path "keys/abc/2/bundle.edn"}]
                 :requested-subnet "chat/simon-nexus-axiom"
                 :default-subnet "bitecho.org/infra"
                 :subnet-policies priv-policies
                 :read-auth-ok? false
                 :read-auth-error :server-epoch-unsynced
                 :current-epoch 0
                 :enforce-read-acl? true})
          r403 (core-infra/evaluate-artifact-read-acl
                {:subnet-id "chat/simon-nexus-axiom"
                 :artifact-path "keys/abc/2/bundle.edn"
                 :subnet-policies priv-policies
                 :read-auth-ok? false
                 :read-auth-error :invalid-read-epoch
                 :current-epoch 336200
                 :enforce-read-acl? true})]
      (is (false? (:admitted? r503)))
      (is (= 503 (:status r503)))
      (is (= :server-epoch-unsynced (:error r503)))
      (is (true? (:retryable? r503)))
      (is (false? (:admitted? b503)))
      (is (= 503 (:status b503)))
      (is (= :server-epoch-unsynced (:error b503)))
      (is (false? (:admitted? r403)))
      (is (= 403 (:status r403)))
      (is (= :invalid-read-epoch (:auth-error r403))))))
