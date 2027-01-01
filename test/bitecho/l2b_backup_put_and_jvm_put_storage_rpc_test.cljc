(ns bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test
  "L2 Part B (FIX-CTL-BACKUP-PUT-AND-JVM-PUT-STORAGE-RPC):
   Verifies Storage-RPC migration and HTTP 402 fail-closed parity for `ctl backup-put`
   (JVM + Node contract) and status preservation in `execute-storage-rpc-wire-first!`."
  (:require #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:clj [bitecho.core.data :as data])
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            #?(:clj [bitecho.hub.dispatch :as hub-dispatch])
            #?(:clj [bitecho.hub.persistence :as hub-pers])
            [bitecho.light-node.conn :as conn-core]
            #?(:clj [bitecho.shell.light-node :as shell-light])
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [bitecho.shell.repo-fetch :as repo-fetch])
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.edn :as edn])
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing #?(:cljs async)]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:cljs [goog.object :as gobj])))

(deftest storage-rpc-payment-or-enforce-error-classification-test
  (testing "classifies HTTP 400/402/403/409/413/422 and enforcement/semantic errors as fail-closed"
    (is (and (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 400 :error :http-rpc-non-2xx :rpc-error :unauthorized-pointer-path}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 402 :error :http-rpc-non-2xx}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 403 :error :http-rpc-non-2xx :rpc-error :forbidden}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 409 :error :http-rpc-non-2xx :rpc-error :pointer-seq-stale}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 413 :error :http-rpc-non-2xx :rpc-error :payload-too-large}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 422 :error :http-rpc-non-2xx :rpc-res {:ok? false :error :bad-request}}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :payment-required}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :storage-rpc-enforcement-required}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :spend-dac-denied}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :voucher-required}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :insufficient-burn}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :unauthorized-pointer-path}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :pointer-seq-stale}))))
    (is (true? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :http-rpc-non-2xx :rpc-error :unauthorized-pointer-path}))))
  (testing "does not misclassify transport, 404/405, or 5xx errors as semantic/payment refusals"
    (is (and (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 404 :error :http-rpc-non-2xx}))
             (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 405 :error :http-rpc-non-2xx}))
             (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 500 :error :http-rpc-non-2xx}))
             (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :status 503 :error :http-rpc-non-2xx}))
             (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :http-rpc-transport-error}))
             (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? false :error :chunk-length-exceeds-mtu}))))
    (is (false? (conn-core/storage-rpc-payment-or-enforce-error? {:ok? true})))))

(defspec ^{:doc "BUG-STORAGE-RPC-400-MASKED-AS-402: non-2xx HTTP responses preserve structured rpc-error (JSON + Fressian)"}
  prop-decode-http-rpc-non-2xx-preserves-rpc-error-test
  40
  (let [gen-status (gen/elements [400 402 403 409 413 422 500 503])
        gen-err (gen/elements [:unauthorized-pointer-path
                               :pointer-seq-stale
                               :payment-required
                               :spend-dac-denied
                               :invalid-pointer-put
                               :cid-mismatch])]
    (prop/for-all [status gen-status
                   err-kw gen-err
                   use-fressian? gen/boolean]
                  (let [body-map (if use-fressian?
                                   (let [rpc-res (rpc/make-rpc-res "req-1" false nil err-kw)
                                         hex (fressian/bytes->hex (rpc/encode-rpc-res-v2-bytes rpc-res))]
                                     {"ok" false "error" (name err-kw) "rpc_res_hex" hex})
                                   {"ok" false "error" (name err-kw) "detail" "refused"})
                        decoded (conn-core/decode-http-rpc-response {:status status :body-map body-map})]
                    (and (false? (:ok? decoded))
                         (= :http-rpc-non-2xx (:error decoded))
                         (= status (:status decoded))
                         (= err-kw (:rpc-error decoded))
                         (if use-fressian?
                           (= err-kw (get-in decoded [:rpc-res :error]))
                           (= "refused" (:detail decoded))))))))

(deftest storage-rpc-l1-l2-error-and-detail-bounds-test
  (testing "L1: strips leading colon, rejects oversized/invalid untrusted JSON error strings without interning"
    (let [colon-res (conn-core/decode-http-rpc-response
                     {:status 400 :body-map {"error" ":unauthorized-pointer-path"}})
          oversized-res (conn-core/decode-http-rpc-response
                         {:status 400 :body-map {"error" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
          badchars-res (conn-core/decode-http-rpc-response
                        {:status 400 :body-map {"error" "bad error! with spaces"}})]
      (is (and (= :unauthorized-pointer-path (:rpc-error colon-res))
               (nil? (:rpc-error oversized-res))
               (nil? (:rpc-error badchars-res))))))
  (testing "L2: bounds :detail length to <= 256 chars and drops non-scalar :detail / non-nameable :rpc-error"
    (let [long-detail (apply str (repeat 400 "x"))
          d1 (conn-core/decode-http-rpc-response
              {:status 400 :body-map {"error" "unauthorized-pointer-path" "detail" long-detail}})
          d2 (conn-core/decode-http-rpc-response
              {:status 400 :body-map {"error" 12345 "detail" {:nested "map"}}})]
      (is (and (string? (:detail d1))
               (<= (count (:detail d1)) 256)
               (nil? (:rpc-error d2))))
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
                          (on-done (conn-core/decode-http-rpc-response {:status 402 :body-map {"error" "payment-required"}})))}
       #(reset! captured %))
      (is (and (false? (:ok? @captured))
               (= 402 (:status @captured))
               (= :http-rpc-non-2xx (:error @captured))))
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
                          (on-done (conn-core/decode-http-rpc-response
                                    {:status 400
                                     :body-map {"ok" false "error" "unauthorized-pointer-path"}})))}
       #(reset! captured %))
      (is (and (false? (:ok? @captured))
               (= 400 (:status @captured))
               (= :http-rpc-non-2xx (:error @captured))
               (= :unauthorized-pointer-path (:rpc-error @captured))))
      (is (true? (conn-core/storage-rpc-payment-or-enforce-error? @captured))))))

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
           (is (and (true? (:ok? res))
                    (= 1 (count @rpc-calls))
                    (= :http (:transport res))
                    (= 0 @legacy-blob)
                    (= 0 @legacy-ptr)
                    (= 8 (:seq res))))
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
           (is (and (false? (:ok? res))
                    (= :storage-publish-failed (:error res))
                    (= 402 (:status res))
                    (= :storage-rpc-enforcement-required (:rpc-error res))
                    (= :blob-put-chunk (:stage res))
                    (= 0 @legacy-blob)
                    (= 0 @legacy-ptr)
                    (= 7 (get-in res [:state :backup-seq]))))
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
           (is (and (false? (:ok? res))
                    (= :storage-publish-failed (:error res))
                    (= 400 (:status res))
                    (= :unauthorized-pointer-path (:rpc-error res))
                    (= :pointer-put (:stage res))
                    (= 0 @legacy-blob)
                    (= 0 @legacy-ptr)))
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
           (is (and (true? (:ok? res))
                    (= 1 @legacy-blob)
                    (= 1 @legacy-ptr)))
           (is (= 8 (get-in res [:state :backup-seq]))))))))

#?(:clj
   (deftest fix-bitecho-deps-resources-classpath-test
     (testing "FIX-BITECHO-DEPS-RESOURCES-CLASSPATH: deps.edn top-level :paths includes resources and trusted-root-anchors.edn is on classpath"
       (let [deps-map (edn/read-string (slurp "deps.edn"))]
         (is (some #(= "resources" %) (:paths deps-map))
             "deps.edn top-level :paths must include \"resources\" for :local/root consumers")
         (is (some? (io/resource "trusted-root-anchors.edn"))
             "resources/trusted-root-anchors.edn must be resolvable via clojure.java.io/resource")))))

#?(:clj
   (deftest jvm-replicate-published-pointer-storage-rpc-test
     (let [seed (byte-array (map unchecked-byte (range 32)))
           provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
           pubkey (kp/public-key provider)
           init-state (hub-pers/init-light-state {:pubkey pubkey}
                                                 {:subnet-id "bitecho.org/lab-01"
                                                  :subscribed-subnets #{"bitecho.org/lab-01"}
                                                  :epoch 10})
           pub-res (-> (hub-dispatch/handle-command init-state
                                                    {"cmd" "capability-publish"
                                                     "subnet_id" "bitecho.org/lab-01"
                                                     "capability_id" "cap-jvm-rpc"
                                                     "capability_type" "storage/blob-pinning"
                                                     "price_echo" 10
                                                     "burn_floor" 1
                                                     "seq" 1}
                                                    seed)
                       (assoc :blob-auth-identity {:pubkey-hex pubkey :privkey-bytes seed}))]
       (testing "FIX-JVM-REPLICATE-PUBLISHED-POINTER-STORAGE-RPC: routes capability-publish through signed storage-rpc-put-artifact!"
         (let [st-atom (atom (:state pub-res))
               rpc-calls (atom [])
               res (with-redefs [ln-shared/storage-rpc-put-artifact!
                                 (fn [_sa payload opts _io on-done]
                                   (swap! rpc-calls conj {:payload payload :opts opts})
                                   (on-done {:ok? true :storage-rpc? true :transport :http}))]
                     (shell-light/replicate-published-pointer!
                      st-atom "capability-publish" pub-res "https://ns1.bitecho.org"))]
           (is (= 1 (count @rpc-calls)) "must invoke storage-rpc-put-artifact! once")
           (is (and (true? (:ok? res))
                    (true? (:storage-rpc? res))
                    (= :http (:transport res))
                    (= 200 (:status res))
                    (= :publish-pointer (:stage res))))
           (is (nil? (get-in @st-atom [:diagnostics :capability-publish-legacy-http-fallback])))))

       (testing "FIX-JVM-REPLICATE-PUBLISHED-POINTER-STORAGE-RPC: HTTP 402 enforcement error fails closed loudly without legacy HTTP fallback"
         (let [st-atom (atom (:state pub-res))
               res (with-redefs [ln-shared/storage-rpc-put-artifact!
                                 (fn [_sa _payload _opts _io on-done]
                                   (on-done {:ok? false :status 402 :error :http-rpc-non-2xx :rpc-error :payment-required}))]
                     (shell-light/replicate-published-pointer!
                      st-atom "capability-publish" pub-res "https://ns1.bitecho.org"))]
           (is (and (false? (:ok? res))
                    (= 402 (:status res))
                    (= "payment-required" (:error res))
                    (= 1 (get-in @st-atom [:diagnostics :remote-pointer-publish-failed]))))
           (is (nil? (get-in @st-atom [:diagnostics :capability-publish-legacy-http-fallback]))))))))

#?(:cljs
   (deftest browser-backup-put-storage-rpc-test
     (async done
            (let [seed (js/Uint8Array. (clj->js (vec (range 32))))
                  provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                  pub-hex (kp/public-key provider)
                  pet-pk "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                  na (atom {:relay-url "https://ns1.bitecho.org/relay/v1"
                            :key-provider provider
                            :identity {:pubkey-hex pub-hex
                                       :privkey-bytes seed
                                       :key-provider provider}
                            :light-state {:pubkey pub-hex
                                          :subnet-id "bitecho.org/infra"
                                          :petnames (sorted-map "nexus" pet-pk)
                                          :backup-seq 0
                                          :diagnostics {}}})
                  orig-na @browser-main/active-node-atom
                  orig-fetch (gobj/get js/globalThis "fetch")
                  orig-put ln-shared/storage-rpc-put-artifact!
                  rpc-calls (atom [])
                  raw-http-calls (atom 0)
                  restore! (fn []
                             (set! ln-shared/storage-rpc-put-artifact! orig-put)
                             (if (some? orig-fetch)
                               (gobj/set js/globalThis "fetch" orig-fetch)
                               (js-delete js/globalThis "fetch"))
                             (reset! browser-main/active-node-atom orig-na))]
              (reset! browser-main/active-node-atom na)
              (gobj/set js/globalThis "fetch"
                        (fn [url _init]
                          (swap! raw-http-calls inc)
                          (js/Promise.resolve #js {:ok false :status 500 :url (str url)})))
              (set! ln-shared/storage-rpc-put-artifact!
                    (fn [_sa payload opts _io on-done]
                      (swap! rpc-calls conj {:payload payload :opts opts})
                      (on-done {:ok? true :storage-rpc? true :transport :http})))
              (-> (.backupPut browser-main/light-node-api
                              #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"})
                  (.then (fn [put-res-js]
                           (let [put-res (js->clj put-res-js)]
                             (is (true? (get put-res "ok")) (str "browser backupPut via Storage RPC must succeed: " (pr-str put-res)))
                             (is (= 1 (get put-res "seq")))
                             (is (= "http" (get put-res "transport")))
                             (is (= 1 (count @rpc-calls)) "must invoke storage-rpc-put-artifact! once")
                             (is (= 0 @raw-http-calls) "must NOT call raw HTTP /artifact/v1/blob on Storage RPC success")
                             (is (= 1 (get-in @na [:light-state :backup-seq]))))
                           ;; Now verify HTTP 402 enforcement error fails closed without raw HTTP fallback
                           (set! ln-shared/storage-rpc-put-artifact!
                                 (fn [_sa _payload _opts _io on-done]
                                   (on-done {:ok? false
                                             :status 402
                                             :stage :blob-put-chunk
                                             :error :http-rpc-non-2xx
                                             :rpc-error :payment-required})))
                           (.backupPut browser-main/light-node-api
                                       #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"})))
                  (.then (fn [err-res-js]
                           (let [err-res (js->clj err-res-js)]
                             (is (false? (get err-res "ok")) (str "browser backupPut must fail closed on 402: " (pr-str err-res)))
                             (is (= "storage-publish-failed" (get err-res "error")))
                             (is (= "payment-required" (get err-res "rpc_error")))
                             (is (= 0 @raw-http-calls) "must NOT fall back to raw HTTP /artifact/v1/blob on HTTP 402")
                             (is (= 1 (get-in @na [:light-state :backup-seq])) "backup-seq must not advance on 402")
                             (is (= 1 (get-in @na [:light-state :diagnostics :backup-publish-failed]))))))
                  (.catch (fn [err]
                            (is false (str "Unexpected error in browser-backup-put-storage-rpc-test: " err))))
                  (.finally (fn []
                              (restore!)
                              (done))))))))

#?(:clj
   (deftest repo-fetch-blob-storage-rpc-and-402-fail-closed-test
     (testing "FIX-RAW-HTTP-BLOB-LEGACY-CALLERS: repo-fetch/fetch-blob-bytes! uses signed Storage RPC first, halts multi-relay on 402, and requires signing creds"
       (let [payload (.getBytes "hello-repo-fetch-storage-rpc" "UTF-8")
             cid (data/compute-cid payload)
             st-ok (atom {:diagnostics {}})
             rpc-calls (atom 0)
             res-ok (with-redefs [ln-shared/storage-rpc-get-blob!
                                  (fn [_sa _req _opts _io on-done]
                                    (swap! rpc-calls inc)
                                    (on-done {:ok? true :bytes payload :media-type "application/octet-stream"}))]
                      (repo-fetch/fetch-blob-bytes!
                       {:cid cid
                        :relay-urls ["https://ns1.bitecho.org"]
                        :pubkey-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        :privkey-bytes (byte-array 32)
                        :state-atom st-ok}))
             ;; Multi-relay 402 MUST halt immediately on relay #1 without probing relay #2
             st-402 (atom {:diagnostics {}})
             rpc-402-calls (atom 0)
             res-402 (with-redefs [ln-shared/storage-rpc-get-blob!
                                   (fn [_sa _req _opts _io on-done]
                                     (swap! rpc-402-calls inc)
                                     (on-done {:ok? false :status 402 :error :http-rpc-non-2xx :rpc-error :payment-required}))]
                       (repo-fetch/fetch-blob-bytes!
                        {:cid cid
                         :relay-urls ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                         :pubkey-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                         :privkey-bytes (byte-array 32)
                         :state-atom st-402}))
             ;; Missing signing creds MUST NOT invoke storage-rpc-get-blob! even when :send-http-rpc! is supplied
             st-nocreds (atom {:diagnostics {}})
             nocreds-rpc-calls (atom 0)
             _ (with-redefs [ln-shared/storage-rpc-get-blob!
                             (fn [_sa _req _opts _io on-done]
                               (swap! nocreds-rpc-calls inc)
                               (on-done {:ok? false :error :should-not-run}))]
                 (repo-fetch/fetch-blob-bytes!
                  {:cid cid
                   :relay-urls ["http://127.0.0.1:1"]
                   :timeout-ms 50
                   :send-http-rpc! (fn [& _] nil)
                   :state-atom st-nocreds}))]
         (is (and (= 1 @rpc-calls)
                  (java.util.Arrays/equals payload ^bytes res-ok)
                  (nil? (get-in @st-ok [:diagnostics :repo-fetch-legacy-http-blob-fallback]))))
         (is (nil? res-402) "HTTP 402 must fail closed without raw HTTP fallback")
         (is (= 1 @rpc-402-calls) "Multi-relay loop must halt immediately on first HTTP 402")
         (is (= 1 (get-in @st-402 [:diagnostics :repo-fetch-storage-rpc-payment-required])))
         (is (nil? (get-in @st-402 [:diagnostics :repo-fetch-legacy-http-blob-fallback])))
         (is (= 0 @nocreds-rpc-calls) "Missing signing creds must skip Storage RPC rather than sending unsigned")
         (is (= 1 (get-in @st-nocreds [:diagnostics :repo-fetch-legacy-http-blob-fallback])))))
     (testing "M1 closure: fetch-repo! and run-cli fetch forward Storage-RPC credentials, voucher, spend-dac-id, and state-atom"
       (let [tip-cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
             pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
             sk (byte-array 32)
             captured-req (atom nil)
             captured-opts (atom nil)
             st-atom (atom {:diagnostics {}})
             fetch-res (with-redefs [ln-shared/storage-rpc-get-blob!
                                     (fn [_sa req opts _io on-done]
                                       (reset! captured-req req)
                                       (reset! captured-opts opts)
                                       (on-done {:ok? false :status 402 :error :http-rpc-non-2xx :rpc-error :payment-required}))]
                         (repo-fetch/fetch-repo!
                          {:manifest-cid tip-cid
                           :relay-urls ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                           :subnet-id "bitecho.org/dev"
                           :pubkey-hex pk
                           :privkey-bytes sk
                           :voucher "vdac-v1"
                           :spend-dac-id "dac-fetch-1"
                           :state-atom st-atom}))
             cli-captured (atom nil)
             _ (with-redefs [repo-fetch/fetch-repo! (fn [m] (reset! cli-captured m) {:ok? true})]
                 (repo-fetch/run-cli ["fetch"
                                      "--manifest-cid" tip-cid
                                      "--relay-urls" "https://ns1.bitecho.org"
                                      "--subnet-id" "bitecho.org/dev"
                                      "--pubkey-hex" pk
                                      "--privkey-hex" "0000000000000000000000000000000000000000000000000000000000000000"
                                      "--voucher" "vdac-cli-1"
                                      "--spend-dac-id" "dac-cli-1"]))]
         (is (and (false? (:ok? fetch-res))
                  (= tip-cid (:cid @captured-req))
                  (= "bitecho.org/dev" (:subnet @captured-req))
                  (= "vdac-v1" (:voucher @captured-req))
                  (= "dac-fetch-1" (:spend-dac-id @captured-req))
                  (= pk (:pubkey-hex @captured-opts))
                  (= 1 (get-in @st-atom [:diagnostics :repo-fetch-storage-rpc-payment-required]))
                  (= pk (:pubkey-hex @cli-captured))
                  (= 32 (alength ^bytes (:privkey-bytes @cli-captured)))
                  (= "vdac-cli-1" (:voucher @cli-captured))))
         (is (= "dac-cli-1" (:spend-dac-id @cli-captured)))))))

#?(:cljs
   (deftest browser-backup-restore-storage-rpc-and-402-fail-closed-test
     (testing "FIX-RAW-HTTP-BLOB-LEGACY-CALLERS: browser backupRestore uses storage-rpc-get-blob! and fails closed on 402"
       (async done
              (let [seed (js/Uint8Array. 32)
                    _ (dotimes [i 32] (aset seed i (+ 21 i)))
                    provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                    pk (kp/public-key provider)
                    orig-na @browser-main/active-node-atom
                    orig-fetch (gobj/get js/globalThis "fetch")
                    orig-rpc-get ln-shared/storage-rpc-get-blob!
                    raw-blob-calls (atom 0)
                    rpc-calls (atom 0)
                    fake-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    na (atom {:key-provider provider
                              :pubkey pk
                              :identity {:pubkey-hex pk
                                         :privkey-bytes seed
                                         :key-provider provider}
                              :relay-url "https://ns1.bitecho.org/relay/v1"
                              :light-state {:pubkey pk
                                            :epoch 300000
                                            :backup-seq 0
                                            :diagnostics {}}})
                    restore! (fn []
                               (set! ln-shared/storage-rpc-get-blob! orig-rpc-get)
                               (if orig-fetch
                                 (gobj/set js/globalThis "fetch" orig-fetch)
                                 (js-delete js/globalThis "fetch"))
                               (reset! browser-main/active-node-atom orig-na))]
                (reset! browser-main/active-node-atom na)
                (gobj/set js/globalThis "fetch"
                          (fn [url _init]
                            (if (re-find #"/artifact/v1/list" (str url))
                              (js/Promise.resolve
                               #js {:ok true
                                    :status 200
                                    :json (fn []
                                            (js/Promise.resolve
                                             #js {:pointers
                                                  #js [#js {:path (str "storage/" pk "/state-backup-v1")
                                                            :subnet "bitecho.org/infra"
                                                            :authority pk
                                                            :seq 1
                                                            :leader_term 1
                                                            :cid fake-cid
                                                            :sig "00"}]}))})
                              (do
                                (swap! raw-blob-calls inc)
                                (js/Promise.resolve #js {:ok false :status 500 :url (str url)})))))
                (set! ln-shared/storage-rpc-get-blob!
                      (fn [_sa _payload _opts _io on-done]
                        (swap! rpc-calls inc)
                        (on-done {:ok? false
                                  :status 402
                                  :error :http-rpc-non-2xx
                                  :rpc-error :payment-required})))
                (-> (.backupRestore browser-main/light-node-api
                                    #js {:subnetId "bitecho.org/infra" :relayUrl "https://ns1.bitecho.org/relay/v1"})
                    (.then (fn [res-js]
                             (let [res (js->clj res-js)]
                               (is (and (false? (get res "ok"))
                                        (= "backup-blob-fetch-failed" (get res "error"))
                                        (= 402 (get res "status"))
                                        (= "payment-required" (get res "rpc_error"))))
                               (is (= 1 @rpc-calls) "must invoke storage-rpc-get-blob! once")
                               (is (= 0 @raw-blob-calls) "must NOT fall back to raw HTTP /artifact/v1/blob on HTTP 402")
                               (is (= 1 (get-in @na [:light-state :diagnostics :backup-restore-failed]))))))
                    (.catch (fn [err]
                              (is false (str "Unexpected error in browser-backup-restore-storage-rpc-test: " err))))
                    (.finally (fn []
                                (restore!)
                                (done)))))))))
