(ns bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test
  "L2 Part B (FIX-CTL-BACKUP-PUT-AND-JVM-PUT-STORAGE-RPC):
   Verifies Storage-RPC migration and HTTP 402 fail-closed parity for `ctl backup-put`
   (JVM + Node contract) and status preservation in `execute-storage-rpc-wire-first!`."
  (:require [bitecho.crypto.key-provider :as kp]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [bitecho.shell.light-node :as shell-light])))

(deftest storage-rpc-payment-or-enforce-error-classification-test
  (testing "classifies HTTP 402 and enforcement/voucher errors as fail-closed"
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 402 :error :http-rpc-non-2xx})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :payment-required})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :storage-rpc-enforcement-required})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :spend-dac-denied})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :voucher-required})))
    (is (true? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :insufficient-burn}))))
  (testing "does not misclassify transport or 5xx errors as payment/enforcement"
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :status 503 :error :http-rpc-non-2xx})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :http-rpc-transport-error})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? false :error :chunk-length-exceeds-mtu})))
    (is (false? (ln-shared/storage-rpc-payment-or-enforce-error? {:ok? true})))))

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
      (is (= :http-rpc-non-2xx (:error @captured))))))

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
