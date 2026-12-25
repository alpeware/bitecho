(ns bitecho.wave41-relay-auth-and-browser-hardening-test
  "Wave 41 TDD suite (Rule 1 RED-first):
   - D1a (`BUG-RELAY-SEND-AUTH-64K-CAP`): `relay/extract-authenticated-relay-send-source`
     authenticates signed v1 & v2 Storage RPC `:blob-put-chunk` frames up to `262,144 B`
     (`:class :cas-chunk`) into `:zero-burn-relay-authenticated` while preserving all
     v1-compat bounds and failing closed above `262,144 B`.
   - D1b (`Vector 1924 M1`): `env2/cas-chunk-wire-budget-envelope?` & `decode-inbound-wire-v1-or-v2`
     grant `:cas-chunk` (`262,144 B`) to `:cas/chunk`, `:rpc/call` (`:blob-put-chunk`/`:blob-put`),
     and `:rpc/reply` (`:blob-get-chunk`/`:blob-get`), keeping all other v2 frames strictly capped
     at `:standard` (`65,536 B`).
   - D1c (`Vector 1924 L1` + `Lumen 711 L3`): `storage-rpc-payment-or-enforce-error?` and
     `post-artifact-to-relay!` fail closed on HTTP `429` (`:rate-limited`) and
     `:storage-rpc-async-sign-failed` without falling back to legacy `POST /artifact/v1/blob`.
   - D2 (`Lumen 711 L1-L3`): browser inbound env2 pinned-downgrade vs unpinned-v1 counter split,
     async-sign `try/catch` guard, and fail-closed cancelled WebAuthn/passkey gesture."
  (:require [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.transport.rpc :as rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- utf8-bytes
  [s]
  #?(:clj (.getBytes (str s) "UTF-8")
     :cljs (.encode (js/TextEncoder.) (str s))))

(defn- make-incompressible-bytes
  "Deterministic pseudo-random bytes of length `n` that defeat LZ4/BTEC compression."
  [seed n]
  (let [seed-bytes (utf8-bytes (str "w41-seed-" seed))
        out #?(:clj (byte-array n)
               :cljs (js/Uint8Array. n))]
    (loop [pos 0
           blk 0]
      (if (>= pos n)
        out
        (let [h (crypto/sha256 (utf8-bytes (str seed ":" blk ":" (fressian/count-bytes seed-bytes))))
              hlen (fressian/count-bytes h)
              take-n (min hlen (- n pos))]
          (dotimes [i take-n]
            #?(:clj (aset-byte out (+ pos i) (aget ^bytes h i))
               :cljs (aset out (+ pos i) (aget h i))))
          (recur (+ pos take-n) (inc blk)))))))

(defn- make-ed-creds
  [tag]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (utf8-bytes tag)))]
    {:pubkey-hex (fressian/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- make-mldsa-signer
  []
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:prov prov
     :signer {:signer-alg :mldsa65
              :signer-pk (:public-key kp)
              :signer-sk (:private-key kp)
              :principal-id pid}}))

(deftest d1a-authenticated-v1-storage-rpc-chunks-above-64k-classify-authenticated-test
  (testing "Signed v1 :blob-put-chunk at 64 KiB, 65 KiB, 80 KiB, and 180 KiB classifies as :zero-burn-relay-authenticated"
    (let [{:keys [pubkey-hex privkey-bytes]} (make-ed-creds "w41-v1-chunk-test")]
      (doseq [sz [64000 65000 80000 180000]]
        (let [raw (make-incompressible-bytes sz sz)
              cid (crypto/sha256-hex raw)
              req (rpc/make-rpc-req (str "w41-req-" sz)
                                    :blob-put-chunk
                                    {:subnet "bitecho.org/dev"
                                     :cid cid
                                     :bytes raw
                                     :media-type "application/octet-stream"})
              built (ln-shared/build-signed-storage-rpc-envelope
                     req {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes})
              wb (:wire-bytes built)
              auth (relay/extract-authenticated-relay-send-source wb "198.51.100.77")]
          (is (:ok? built) (str "build failed for sz=" sz))
          (when (>= sz 65000)
            (is (> (fressian/count-bytes wb) 65536)
                (str "wire-bytes must exceed 64 KiB for sz=" sz)))
          (is (true? (:authenticated? auth))
              (str "expected authenticated=true for sz=" sz ", got: " (pr-str auth)))
          (is (= :zero-burn-relay-authenticated (:traffic-class auth)))
          (is (= (str "principal:" pubkey-hex) (:source-id auth)))
          (is (= 1 (:wire-version auth))))))))

(deftest d1a-oversized-above-256k-fails-closed-without-decode-test
  (testing "Payload > 262,144 B fails closed as :payload-too-large / :unauthenticated-ingress"
    (let [oversized (make-incompressible-bytes 999 262145)
          auth (relay/extract-authenticated-relay-send-source oversized "198.51.100.88")]
      (is (false? (:authenticated? auth)))
      (is (= :unauthenticated-ingress (:traffic-class auth)))
      (is (= "198.51.100.88" (:source-id auth)))
      (is (= :payload-too-large (:reason auth))))))

(deftest d1b-cas-chunk-wire-budget-envelope-and-v2-180k-rpc-parity-test
  (testing "cas-chunk-wire-budget-envelope? grants 256 KiB ONLY to :cas/chunk, :blob-put-chunk/:blob-put calls, and :blob-get-chunk/:blob-get replies"
    (is (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :cas/chunk :body {:cid "a"}}))))
    (is (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :blob-put-chunk}}))))
    (is (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :blob-put}}))))
    (is (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/reply :body {:op :blob-get-chunk}}))))
    (is (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/reply :body {:op :blob-get}}))))
    (is (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :directory-lookup}}))))
    (is (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :pointer-put}}))))
    (is (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/reply :body {:op :directory-lookup}}))))
    (is (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :gossip/msg :body {:op :blob-put-chunk}}))))
    (is (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :session/msg :body {:op :blob-put-chunk}})))))

  (testing "Live ~180 KiB signed Envelope v2 :rpc/call (:blob-put-chunk) and :rpc/reply (:blob-get-chunk) decode & authenticate end-to-end"
    (let [{:keys [prov signer]} (make-mldsa-signer)
          raw (make-incompressible-bytes 180000 180000)
          cid (crypto/sha256-hex raw)
          ;; 1. :rpc/call :blob-put-chunk (~180 KiB)
          call-req (rpc/make-rpc-req "w41-v2-put-180k"
                                     :blob-put-chunk
                                     {:subnet "bitecho.org/dev"
                                      :cid cid
                                      :bytes raw
                                      :media-type "application/octet-stream"})
          call-conv (env2/v1-event->envelope-v2 call-req {:epoch 360100})
          call-signed (env2/sign-envelope-v2 (:envelope call-conv) signer {:dsa-provider prov})
          call-wire (env2/canonical-envelope-v2-bytes (:envelope call-signed))
          call-dec (env2/decode-inbound-wire-v1-or-v2 call-wire {:envelope-v2-read? true :dsa-provider prov})
          call-map-dec (env2/decode-inbound-wire-v1-or-v2 (:envelope call-signed) {:envelope-v2-read? true :dsa-provider prov})
          v2-verifier (server-shared/make-relay-send-v2-verifier {:envelope-v2-read? true} nil nil)
          relay-auth (relay/extract-authenticated-relay-send-source
                      call-wire "198.51.100.99" {:verify-v2-fn v2-verifier})
          ;; 2. :rpc/reply :blob-get-chunk (~180 KiB)
          reply-ev {:type :rpc-res
                    :bitecho/type :rpc-res
                    :req-id "w41-v2-get-180k"
                    :op :blob-get-chunk
                    :ok? true
                    :data {:cid cid :bytes raw :media-type "application/octet-stream"}}
          reply-conv (env2/v1-event->envelope-v2 reply-ev {:epoch 360100})
          reply-signed (env2/sign-envelope-v2 (:envelope reply-conv) signer {:dsa-provider prov})
          reply-wire (env2/canonical-envelope-v2-bytes (:envelope reply-signed))
          reply-dec (env2/decode-inbound-wire-v1-or-v2 reply-wire {:envelope-v2-read? true :dsa-provider prov})
          ;; 3. Non-CAS :rpc/call (:directory-lookup) with ~80 KiB payload MUST remain rejected at :standard 64 KiB cap!
          non-cas-raw (make-incompressible-bytes 80000 80000)
          non-cas-req (rpc/make-rpc-req "w41-v2-dir-80k"
                                        :directory-lookup
                                        {:subnet "bitecho.org/dev" :junk non-cas-raw})
          non-cas-conv (env2/v1-event->envelope-v2 non-cas-req {:epoch 360100})
          non-cas-signed (env2/sign-envelope-v2 (:envelope non-cas-conv) signer {:dsa-provider prov})
          non-cas-wire (env2/canonical-envelope-v2-bytes (:envelope non-cas-signed))
          non-cas-dec (env2/decode-inbound-wire-v1-or-v2 non-cas-wire {:envelope-v2-read? true :dsa-provider prov})]
      (is (:ok? call-signed))
      (is (> (fressian/count-bytes call-wire) 180000))
      (is (true? (:ok? call-dec)) (str "v2 180K :blob-put-chunk raw decode failed: " (pr-str call-dec)))
      (is (= 2 (:wire-version call-dec)))
      (is (true? (:ok? call-map-dec)) (str "v2 180K :blob-put-chunk map decode failed: " (pr-str call-map-dec)))
      (is (true? (:authenticated? relay-auth)) (str "v2 180K relay auth failed: " (pr-str relay-auth)))
      (is (= 2 (:wire-version relay-auth)))
      (is (= :zero-burn-relay-authenticated (:traffic-class relay-auth)))
      (is (= (str "principal:" (:principal-id signer)) (:source-id relay-auth)))

      (is (:ok? reply-signed))
      (is (> (fressian/count-bytes reply-wire) 180000))
      (is (true? (:ok? reply-dec)) (str "v2 180K :blob-get-chunk reply decode failed: " (pr-str reply-dec)))

      (is (:ok? non-cas-signed))
      (is (> (fressian/count-bytes non-cas-wire) 65536))
      (is (false? (:ok? non-cas-dec))
          "Non-CAS :rpc/call > 64 KiB MUST stay strictly rejected at :standard cap"))))

(deftest d1c-429-and-async-sign-failed-never-fallback-to-legacy-http-test
  (testing "storage-rpc-payment-or-enforce-error? returns true for 429, :rate-limited, and :storage-rpc-async-sign-failed"
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error?
                {:ok? false :status 429 :error :rate-limited})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error?
                {:ok? false :status 429 :error :http-error})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error?
                {:ok? false :error :rate-limited})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error?
                {:ok? false :error :storage-rpc-async-sign-failed})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error?
                 {:ok? false :status 503 :error :service-unavailable}))))

  (testing "post-artifact-to-relay! fails closed on 429 rate-limited without invoking :legacy-upload!"
    (let [{:keys [pubkey-hex privkey-bytes]} (make-ed-creds "w41-429-test")
          raw (make-incompressible-bytes 429 1024)
          cid (crypto/sha256-hex raw)
          legacy-called? (atom false)
          result (atom nil)]
      (ln-shared/post-artifact-to-relay!
       "https://ns2.bitecho.org"
       "artifact-put"
       {"ok" true
        "cid" cid
        "subnet_id" "bitecho.org/dev"
        "blob" {:blob/cid cid :blob/bytes raw :blob/media-type "application/octet-stream"}
        "pointer" {:pointer/subnet "bitecho.org/dev" :pointer/path "patches/test.bin" :pointer/seq 1 :pointer/target cid}
        :blob-auth-identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}}
       {:require-resp-ok? true
        :require-blob-on-put? true
        :send-http-rpc! (fn [_url _wb _req cb]
                          (cb (ln-shared/decode-http-rpc-response
                               {:status 429
                                :body-map {"ok" false "error" "rate-limited" "action" "ban"}})))
        :format-rpc-error (fn [base-url rpc-res _r]
                            {:ok? false
                             :error "artifact-storage-rpc-failed"
                             :status (:status rpc-res)
                             :detail (name (or (:rpc-error rpc-res) (:error rpc-res) :rate-limited))
                             :relay-url base-url})
        :legacy-upload! (fn [_ctx on-done]
                          (reset! legacy-called? true)
                          (on-done {:ok? false :status 402 :error "storage-rpc-enforcement-required"}))}
       (fn [res] (reset! result res)))
      (is (false? @legacy-called?) "429 MUST NOT fall back to legacy POST /artifact/v1/blob")
      (is (= 429 (:status @result)))
      (is (= "rate-limited" (:detail @result))))))

(deftest d2-lumen-711-l2-l3-browser-env2-downgrade-split-and-async-sign-error-test
  (testing "Lumen 711 L2: record-browser-inbound-env2-event splits pinned :v2->:v1 downgrades from unpinned :v1"
    (let [pinned-pk "echp1pinnedpeer000000000000000000000000000000000000000000000000"
          unpinned-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          node0 {:light-state {:epoch 360100
                               :finalized-epoch 360100
                               :diagnostics {}
                               :env2-state {:tier-a-pins {}
                                            :tier-b-pins {pinned-pk {:version :v2 :first-v2-epoch 360000 :last-v2-epoch 360050}}}}}
          ;; Unpinned v1 -> bumps :env2-unpinned-v1-rx-count, NOT downgrade
          node1 (browser/record-browser-inbound-env2-event node0 {:sender unpinned-pk :type :broadcast} nil nil {:authenticated? true})
          ;; Pinned v2 -> unicast v1 -> bumps :env2-would-reject-downgrade-count, NOT unpinned
          node2 (browser/record-browser-inbound-env2-event node1 {:sender pinned-pk :type :sealed-message} nil nil {:authenticated? true})
          ;; Native v2 -> bumps :env2-rx-count
          node3 (browser/record-browser-inbound-env2-event node2 {:from pinned-pk :v 2} :v2 nil {:authenticated? true})
          ;; Rejected -> bumps :env2-rejected-count
          node4 (browser/record-browser-inbound-env2-event node3 {:error :env2-invalid-sig} :rejected)
          counters (browser/build-browser-env2-counters (:light-state node4))]
      (is (= 1 (get counters "env2_unpinned_v1_rx_count")))
      (is (= 1 (get counters "env2_would_reject_downgrade_count")))
      (is (= 1 (get counters "env2_rx_count")))
      (is (= 1 (get counters "env2_rejected_count")))))

  (testing "Lumen 711 L2: when :envelope-v2-emit? and :envelope-v2-pin-persist? are true, v2 pins and v1 downgrade records :last-downgrade-peer-hash"
    (let [peer-pk "echp1shadowbrowserpeer00000000000000000000000000000000000000000"
          node0 {:light-state {:epoch 360100
                               :finalized-epoch 360100
                               :envelope-v2-emit? true
                               :envelope-v2-pin-persist? true
                               :diagnostics {}
                               :env2-state (env2/init-peer-wire-caps {:emit-v2? true})}}
          node1 (browser/record-browser-inbound-env2-event
                 node0 {:from peer-pk :v 2} :v2 env2/record-shadow-pin-observation {:authenticated? true})
          node2 (browser/record-browser-inbound-env2-event
                 node1 {:sender peer-pk :type :sealed-message} nil env2/record-shadow-pin-observation {:authenticated? true})
          counters (browser/build-browser-env2-counters (:light-state node2))]
      (is (= "shadow-active" (get counters "env2_pin_status")))
      (is (= 1 (get counters "env2_pin_persisted_count")))
      (is (= 1 (get counters "env2_would_reject_downgrade_count")))
      (is (= 0 (get counters "env2_unpinned_v1_rx_count")))
      (is (string? (get counters "last_downgrade_peer_hash")))))

  (testing "Lumen 711 L3: format-backup-restore-payment-error surfaces 401 + storage-rpc-async-sign-failed cleanly"
    (let [pe (browser/format-backup-restore-payment-error {:ok? false :error :storage-rpc-async-sign-failed})]
      (is (= 401 (:status pe)))
      (is (= "storage-rpc-async-sign-failed" (:error-name pe)))
      (is (= "storage-rpc-async-sign-failed" (get (:wire pe) "rpc_error")))
      (is (= 401 (get (:wire pe) "status"))))))

(defspec ^{:doc "Generative invariant: authenticated Storage RPC chunks up to 192 KiB never degrade to :unauthenticated-ingress."}
  prop-authenticated-storage-rpc-chunks-up-to-192k-never-degrade 15
  (prop/for-all [sz (gen/elements [16 1024 32000 64000 65000 65536 96000 128000 180000 196608])
                 seed gen/nat]
                (let [{:keys [pubkey-hex privkey-bytes]} (make-ed-creds (str "prop-" seed))
                      raw (make-incompressible-bytes (+ seed sz) sz)
                      cid (crypto/sha256-hex raw)
                      req (rpc/make-rpc-req (str "prop-req-" seed "-" sz)
                                            :blob-put-chunk
                                            {:subnet "bitecho.org/dev"
                                             :cid cid
                                             :bytes raw
                                             :media-type "application/octet-stream"})
                      built (ln-shared/build-signed-storage-rpc-envelope
                             req {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes})
                      auth (relay/extract-authenticated-relay-send-source (:wire-bytes built) "203.0.113.5")]
                  (and (:ok? built)
                       (true? (:authenticated? auth))
                       (= :zero-burn-relay-authenticated (:traffic-class auth))
                       (= (str "principal:" pubkey-hex) (:source-id auth))))))

(defspec ^{:doc "Generative invariant: HTTP 429, :rate-limited, 402, and :storage-rpc-async-sign-failed always fail closed without legacy HTTP fallback."}
  prop-storage-rpc-429-and-async-sign-fail-closed 40
  (prop/for-all [err-case (gen/elements [{:ok? false :status 429 :error :rate-limited}
                                         {:ok? false :status 429 :error :http-error}
                                         {:ok? false :error :rate-limited}
                                         {:ok? false :status 402 :error :storage-voucher-insufficient}
                                         {:ok? false :error :storage-rpc-async-sign-failed}])
                 transient-case (gen/elements [{:ok? false :status 500 :error :http-error}
                                               {:ok? false :status 502 :error :bad-gateway}
                                               {:ok? false :status 503 :error :service-unavailable}
                                               {:ok? false :error :wire-rpc-timeout}])]
                (and (true? (ln-shared/storage-rpc-payment-or-enforce-error? err-case))
                     (false? (ln-shared/storage-rpc-payment-or-enforce-error? transient-case)))))
