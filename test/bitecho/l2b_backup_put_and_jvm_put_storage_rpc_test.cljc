(ns bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test
  "L2 Part B (FIX-CTL-BACKUP-PUT-AND-JVM-PUT-STORAGE-RPC):
   Verifies Storage-RPC migration and HTTP 402 fail-closed parity for `ctl backup-put`
   (JVM + Node contract) and status preservation in `execute-storage-rpc-wire-first!`."
  (:require [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as rpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.light-node :as shell-light])))

(deftest storage-rpc-payment-or-enforce-error-classification-test
  (testing "classifies HTTP 400/402/403/409/413/422 and enforcement/semantic errors as fail-closed"
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 400 :error :http-rpc-non-2xx :rpc-error :unauthorized-pointer-path})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 402 :error :http-rpc-non-2xx})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 403 :error :http-rpc-non-2xx :rpc-error :forbidden})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 409 :error :http-rpc-non-2xx :rpc-error :pointer-seq-stale})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 413 :error :http-rpc-non-2xx :rpc-error :payload-too-large})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 422 :error :http-rpc-non-2xx :rpc-res {:ok? false :error :bad-request}})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :payment-required})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :storage-rpc-enforcement-required})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :spend-dac-denied})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :voucher-required})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :insufficient-burn})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :unauthorized-pointer-path})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :pointer-seq-stale})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :http-rpc-non-2xx :rpc-error :unauthorized-pointer-path}))))
  (testing "does not misclassify transport, 404/405, or 5xx errors as semantic/payment refusals"
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 404 :error :http-rpc-non-2xx})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 405 :error :http-rpc-non-2xx})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 500 :error :http-rpc-non-2xx})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 503 :error :http-rpc-non-2xx})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :http-rpc-transport-error})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :chunk-length-exceeds-mtu})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? true})))))

(deftest prop-decode-http-rpc-non-2xx-preserves-rpc-error-test
  (testing "BUG-STORAGE-RPC-400-MASKED-AS-402: non-2xx HTTP responses preserve structured rpc-error (JSON + Fressian)"
    (let [gen-status (gen/elements [400 402 403 409 413 422 500 503])
          gen-err (gen/elements [:unauthorized-pointer-path
                                 :pointer-seq-stale
                                 :payment-required
                                 :spend-dac-denied
                                 :invalid-pointer-put
                                 :cid-mismatch])
          res (tc/quick-check
               40
               (prop/for-all [status gen-status
                              err-kw gen-err
                              use-fressian? gen/boolean]
                             (let [body-map (if use-fressian?
                                              (let [rpc-res (rpc/make-rpc-res "req-1" false nil err-kw)
                                                    hex (fressian/bytes->hex (fressian/encode-wire rpc-res))]
                                                {"ok" false "error" (name err-kw) "rpc_res_hex" hex})
                                              {"ok" false "error" (name err-kw) "detail" "refused"})
                                   decoded (ln-shared/decode-http-rpc-response {:status status :body-map body-map})]
                               (and (false? (:ok? decoded))
                                    (= :http-rpc-non-2xx (:error decoded))
                                    (= status (:status decoded))
                                    (= err-kw (:rpc-error decoded))
                                    (if use-fressian?
                                      (= err-kw (get-in decoded [:rpc-res :error]))
                                      (= "refused" (:detail decoded)))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest storage-rpc-l1-l2-error-and-detail-bounds-test
  (testing "L1: strips leading colon, rejects oversized/invalid untrusted JSON error strings without interning"
    (let [colon-res (ln-shared/decode-http-rpc-response
                     {:status 400 :body-map {"error" ":unauthorized-pointer-path"}})
          oversized-res (ln-shared/decode-http-rpc-response
                         {:status 400 :body-map {"error" (apply str (repeat 80 "a"))}})
          badchars-res (ln-shared/decode-http-rpc-response
                        {:status 400 :body-map {"error" "bad error! with spaces"}})]
      (is (= :unauthorized-pointer-path (:rpc-error colon-res)))
      (is (nil? (:rpc-error oversized-res)))
      (is (nil? (:rpc-error badchars-res)))))
  (testing "L2: bounds :detail length to <= 256 chars and drops non-scalar :detail / non-nameable :rpc-error"
    (let [long-detail (apply str (repeat 400 "x"))
          d1 (ln-shared/decode-http-rpc-response
              {:status 400 :body-map {"error" "unauthorized-pointer-path" "detail" long-detail}})
          d2 (ln-shared/decode-http-rpc-response
              {:status 400 :body-map {"error" 12345 "detail" {:nested "map"}}})]
      (is (string? (:detail d1)))
      (is (<= (count (:detail d1)) 256))
      (is (nil? (:rpc-error d2)))
      (is (nil? (:detail d2))))
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          pair (kp/make-memory-key-provider seed :encrypted-keystore-0600)
          pk (kp/public-key pair)
          captured (atom nil)]
      (ln-shared/storage-rpc-pointer-put!
       nil
       {:pointer {:pointer/subnet "bitecho.org/dev"
                  :pointer/path "plans/test.md"
                  :pointer/authority pk
                  :pointer/seq 1
                  :pointer/target "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
        :subnet "bitecho.org/dev"}
       {:pubkey-hex pk :privkey-bytes seed :relay-url "https://ns1.bitecho.org"
        :relay-only? true :wire-available? false}
       {:send-http-rpc! (fn [_url _wire _req on-done]
                          (on-done {:ok? false :status 400 :error :http-rpc-non-2xx
                                    :rpc-error {:non-nameable true}
                                    :detail (apply str (repeat 400 "z"))}))}
       #(reset! captured %))
      (is (nil? (:rpc-error @captured)))
      (is (<= (count (:detail @captured)) 256)))))

(deftest execute-storage-rpc-wire-first-preserves-http-status-test
  (testing "HTTP 402 status from decode-http-rpc-response survives unwrap-res"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          pair (kp/make-memory-key-provider seed :encrypted-keystore-0600)
          pk (kp/public-key pair)
          captured (atom nil)]
      (ln-shared/storage-rpc-pointer-put!
       nil
       {:pointer {:pointer/subnet "bitecho.org/infra"
                  :pointer/path (str "backup/" pk "/state-backup-v1")
                  :pointer/authority pk
                  :pointer/seq 1
                  :pointer/target "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
        :subnet "bitecho.org/infra"}
       {:pubkey-hex pk
        :privkey-bytes seed
        :relay-url "https://ns1.bitecho.org"
        :relay-only? true
        :wire-available? false}
       {:send-http-rpc! (fn [_url _wire _req on-done]
                          (on-done (ln-shared/decode-http-rpc-response {:status 402 :body-map {"error" "payment-required"}})))}
       #(reset! captured %))
      (is (false? (:ok? @captured)))
      (is (= 402 (:status @captured)))
      (is (= :http-rpc-non-2xx (:error @captured)))
      (is (= :payment-required (:rpc-error @captured)))))
  (testing "HTTP 400 unauthorized-pointer-path survives unwrap-res and classifies as fail-closed (no legacy 402 fallback)"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          pair (kp/make-memory-key-provider seed :encrypted-keystore-0600)
          pk (kp/public-key pair)
          captured (atom nil)]
      (ln-shared/storage-rpc-pointer-put!
       nil
       {:pointer {:pointer/subnet "bitecho.org/dev"
                  :pointer/path "plans/unauthorized.md"
                  :pointer/authority pk
                  :pointer/seq 1
                  :pointer/target "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
        :subnet "bitecho.org/dev"}
       {:pubkey-hex pk
        :privkey-bytes seed
        :relay-url "https://ns1.bitecho.org"
        :relay-only? true
        :wire-available? false}
       {:send-http-rpc! (fn [_url _wire _req on-done]
                          (on-done (ln-shared/decode-http-rpc-response
                                    {:status 400
                                     :body-map {"ok" false "error" "unauthorized-pointer-path"}})))}
       #(reset! captured %))
      (is (false? (:ok? @captured)))
      (is (= 400 (:status @captured)))
      (is (= :http-rpc-non-2xx (:error @captured)))
      (is (= :unauthorized-pointer-path (:rpc-error @captured)))
      (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? @captured))))))

#?(:clj
   (deftest jvm-backup-put-storage-rpc-success-402-and-fallback-test
     (let [seed (byte-array (map unchecked-byte (range 32)))
           provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
           state {:pubkey (kp/public-key provider)
                  :subnet-id "bitecho.org/infra"
                  :petnames (sorted-map "alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                  :backup-seq 7}]
       (testing "succeeds via Storage-RPC without touching legacy HTTP endpoints"
         (let [rpc-calls (atom [])
               legacy-blob (atom 0)
               legacy-ptr (atom 0)
               res (shell-light/publish-encrypted-backup!
                    {:key-provider provider
                     :state state
                     :subnet-id "bitecho.org/infra"
                     :node-role :jvm
                     :now-ms 1700000010000
                     :relay-url "https://ns1.bitecho.org"
                     :storage-rpc-put-fn (fn [payload]
                                           (swap! rpc-calls conj payload)
                                           {:ok? true :transport :http})
                     :http-post-blob-fn (fn [_] (swap! legacy-blob inc) {:ok? true :status 200})
                     :http-post-pointer-fn (fn [_] (swap! legacy-ptr inc) {:ok? true :status 200})})]
           (is (true? (:ok? res)))
           (is (= 1 (count @rpc-calls)))
           (is (= :http (:transport res)))
           (is (= 0 @legacy-blob))
           (is (= 0 @legacy-ptr))
           (is (= 8 (:seq res)))
           (is (= 8 (get-in res [:state :backup-seq])))))

       (testing "fails closed on Storage-RPC 402 with exact status parity and zero legacy fallback"
         (let [legacy-blob (atom 0)
               legacy-ptr (atom 0)
               res (shell-light/publish-encrypted-backup!
                    {:key-provider provider
                     :state state
                     :subnet-id "bitecho.org/infra"
                     :node-role :jvm
                     :now-ms 1700000011000
                     :relay-url "https://ns1.bitecho.org"
                     :storage-rpc-put-fn (fn [_payload]
                                           {:ok? false
                                            :status 402
                                            :stage :blob-put-chunk
                                            :error :storage-rpc-enforcement-required})
                     :http-post-blob-fn (fn [_] (swap! legacy-blob inc) {:ok? true :status 200})
                     :http-post-pointer-fn (fn [_] (swap! legacy-ptr inc) {:ok? true :status 200})})]
           (is (false? (:ok? res)))
           (is (= :storage-publish-failed (:error res)))
           (is (= 402 (:status res)))
           (is (= :storage-rpc-enforcement-required (:rpc-error res)))
           (is (= :blob-put-chunk (:stage res)))
           (is (= 0 @legacy-blob))
           (is (= 0 @legacy-ptr))
           (is (= 7 (get-in res [:state :backup-seq])))
           (is (= 1 (get-in res [:state :diagnostics :backup-publish-failed])))))

       (testing "fails closed on Storage-RPC 400 unauthorized-pointer-path with zero legacy fallback"
         (let [legacy-blob (atom 0)
               legacy-ptr (atom 0)
               res (shell-light/publish-encrypted-backup!
                    {:key-provider provider
                     :state state
                     :subnet-id "bitecho.org/infra"
                     :node-role :jvm
                     :now-ms 1700000011500
                     :relay-url "https://ns1.bitecho.org"
                     :storage-rpc-put-fn (fn [_payload]
                                           {:ok? false
                                            :status 400
                                            :stage :pointer-put
                                            :error :http-rpc-non-2xx
                                            :rpc-error :unauthorized-pointer-path})
                     :http-post-blob-fn (fn [_] (swap! legacy-blob inc) {:ok? true :status 200})
                     :http-post-pointer-fn (fn [_] (swap! legacy-ptr inc) {:ok? true :status 200})})]
           (is (false? (:ok? res)))
           (is (= :storage-publish-failed (:error res)))
           (is (= 400 (:status res)))
           (is (= :unauthorized-pointer-path (:rpc-error res)))
           (is (= :pointer-put (:stage res)))
           (is (= 0 @legacy-blob))
           (is (= 0 @legacy-ptr))
           (is (= 7 (get-in res [:state :backup-seq])))))

       (testing "falls back to legacy HTTP blob+pointer when Storage-RPC fails with transport error"
         (let [legacy-blob (atom 0)
               legacy-ptr (atom 0)
               res (shell-light/publish-encrypted-backup!
                    {:key-provider provider
                     :state state
                     :subnet-id "bitecho.org/infra"
                     :node-role :jvm
                     :now-ms 1700000012000
                     :relay-url "https://ns1.bitecho.org"
                     :storage-rpc-put-fn (fn [_payload]
                                           {:ok? false
                                            :stage :blob-put-chunk
                                            :error :http-rpc-transport-error})
                     :http-post-blob-fn (fn [_] (swap! legacy-blob inc) {:ok? true :status 200})
                     :http-post-pointer-fn (fn [_] (swap! legacy-ptr inc) {:ok? true :status 200})})]
           (is (true? (:ok? res)))
           (is (= 1 @legacy-blob))
           (is (= 1 @legacy-ptr))
           (is (= 8 (get-in res [:state :backup-seq]))))))))
