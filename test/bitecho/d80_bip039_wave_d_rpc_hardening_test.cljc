(ns bitecho.d80-bip039-wave-d-rpc-hardening-test
  "BIP-039 Wave D — Strict TDD (Rules 1, 2, 4, 5, 6):
   - L3: Real cryptographic Spend-DAC verification (`spend-dac/verify-spend-dac-signature`)
     on `:voucher` path across both `:wire` and `:http` (rejecting forged/shape-only/expired/
     revoked/untrusted vouchers fail-closed).
   - L4: Legacy HTTP sunset enforcement (`legacy-http-route-allowed?` -> 410 Gone after sunset
     for `/relay/v1/*`, `/artifact/v1/*`, `/directory/v1/*`) while explicitly exempting Tier 1
     core-asset routes (`/`, `/docs/*`, `/git/*`, `/dist/*`, `/config/*`, `/healthz`, `/statusz`,
     `/rpc/v1`, `/.well-known/*`).
   - M3: Real loopback `HttpServer` (`127.0.0.1:0`) `POST /rpc/v1` + Fressian `:wire` roundtrip
     integration test exercising real JSON parsing, Spend-DAC 402/200 parity, MTU 400 rejection,
     `:directory-lookup` descriptor resolution, and 410 sunset enforcement.
   - L1: JVM telemetry writer updates `:conn-phase`, `:conn-generation`, `:pending-rpc-count`
     so `build-light-runtime-ctx` surfaces live `:runtime-root`."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [clojure.data.json :as json])
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
                   [java.net InetSocketAddress URI]
                   [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
                   [java.nio.charset StandardCharsets])))

(def ^:private sample-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- make-kp [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pub (fressian/bytes->hex (:public-key kp))
     :priv (:private-key kp)}))

(deftest bip039-wave-d-l3-real-spend-dac-voucher-verification-test
  (testing "L3: Real Ed25519 Spend-DAC passes identically across :wire and :http; shape-only/forged/expired/revoked/untrusted fail closed"
    (let [issuer (make-kp "d80-dac-issuer")
          other-issuer (make-kp "d80-untrusted-issuer")
          holder (make-kp "d80-dac-holder")
          valid-dac (spend-dac/issue-spend-dac
                     (:pub issuer) (:priv issuer)
                     {:dac-id "dac-wave-d-1"
                      :holder (:pub holder)
                      :cap 1000
                      :issued-epoch 10
                      :expiry-epoch 100
                      :spent 0})
          untrusted-dac (spend-dac/issue-spend-dac
                         (:pub other-issuer) (:priv other-issuer)
                         {:dac-id "dac-untrusted-1"
                          :holder (:pub holder)
                          :cap 1000
                          :issued-epoch 10
                          :expiry-epoch 100})
          tampered-dac (assoc valid-dac :cap 999999)
          forged-shape {:type :spend-dac :amount 100 :sig "deadbeef"}
          req-base {:cid sample-cid :offset 0 :length 1024}
          opts {:paid-reads-enabled? true
                :current-epoch 50
                :trusted-dac-anchors #{(:pub issuer)}
                :revoked-dacs #{}}]
      ;; Valid Ed25519-signed Spend-DAC passes on both :wire and :http
      (let [req (rpc/make-rpc-req "v-ok" :blob-get-chunk req-base valid-dac)
            w (rpc/enforce-rpc-voucher-policy :wire req opts)
            h (rpc/enforce-rpc-voucher-policy :http req opts)]
        (is (= w h))
        (is (true? (:ok? w)))
        (is (true? (:charged? w))))
      ;; Shape-only fake voucher MUST FAIL CLOSED (replaces Wave C shape-only stub)
      (let [req (rpc/make-rpc-req "v-fake" :blob-get-chunk req-base forged-shape)
            w (rpc/enforce-rpc-voucher-policy :wire req opts)
            h (rpc/enforce-rpc-voucher-policy :http req opts)]
        (is (= w h))
        (is (false? (:ok? w)))
        (is (= :voucher-required (:error w))))
      ;; Tampered signature fails closed
      (let [req (rpc/make-rpc-req "v-tamp" :blob-get-chunk req-base tampered-dac)]
        (is (false? (:ok? (rpc/enforce-rpc-voucher-policy :wire req opts))))
        (is (false? (:ok? (rpc/enforce-rpc-voucher-policy :http req opts)))))
      ;; Expired epoch fails closed
      (let [req (rpc/make-rpc-req "v-exp" :blob-get-chunk req-base valid-dac)]
        (is (false? (:ok? (rpc/enforce-rpc-voucher-policy :http req (assoc opts :current-epoch 101))))))
      ;; Revoked dac-id fails closed
      (let [req (rpc/make-rpc-req "v-rev" :blob-get-chunk req-base valid-dac)]
        (is (false? (:ok? (rpc/enforce-rpc-voucher-policy :http req (assoc opts :revoked-dacs #{"dac-wave-d-1"}))))))
      ;; Untrusted issuer fails closed
      (let [req (rpc/make-rpc-req "v-untr" :blob-get-chunk req-base untrusted-dac)]
        (is (false? (:ok? (rpc/enforce-rpc-voucher-policy :http req opts))))))))

(deftest bip039-wave-d-l4-legacy-http-sunset-enforcement-test
  (testing "L4: Legacy protocol routes return 410 Gone after sunset while Tier 1 core-asset routes remain exempt"
    (let [legacy-paths ["/relay/v1/chain-state"
                        "/artifact/v1/pointer/sub/p" "/artifact/v1/list"
                        "/artifact/v1/blob/deadbeef" "/directory/v1/bitecho.org/nexus"]
          tier1-exempt ["/" "/docs/index.html" "/plans/bip-039.md" "/git/bitecho"
                        "/dist/bitecho-light-node.cjs" "/config/devnet/active.edn"
                        "/healthz" "/statusz" "/status"
                        "/relay/v1/send" "/relay/v1/poll" "/relay/v1/ack"
                        "/.well-known/acme-challenge/tok"]
          sunset-prop (tc/quick-check
                       40
                       (prop/for-all [p (gen/elements legacy-paths)
                                      ep (gen/choose 200 500)]
                                     (let [r (rpc/legacy-http-route-allowed?
                                              p {:legacy-http-sunset-epoch 200
                                                 :current-epoch ep})]
                                       (and (false? (:allowed? r))
                                            (= 410 (:status r))
                                            (= :legacy-http-sunset (:error r))
                                            (= :fx/diagnose (get-in r [:diagnose :fx/type]))))))
          exempt-prop (tc/quick-check
                       40
                       (prop/for-all [p (gen/elements tier1-exempt)]
                                     (let [r (rpc/legacy-http-route-allowed?
                                              p {:legacy-http-sunset-enforced? true})]
                                       (true? (:allowed? r)))))]
      (is (:pass? sunset-prop) (pr-str sunset-prop))
      (is (:pass? exempt-prop) (pr-str exempt-prop)))))

(deftest bip039-wave-d-m3-wire-fressian-roundtrip-test
  (testing "M3 + H1 (Wire leg): wrap-agent-event -> Fressian encode -> unwrap-authenticated-agent-event -> dispatch-rpc-request :wire -> reduce-rpc-client :recv-res"
    (let [agent (make-kp "d80-wire-agent")
          req (rpc/make-rpc-req "wire-rt-1" :directory-lookup {:domain "bitecho.org" :nickname "nexus" :name "bitecho.org/nexus"})
          wrapped (env2-h/wrap-v2 req (:pub agent) (:priv agent))
          wire-req-bytes (fressian/encode-wire wrapped)
          decoded-req (:event (core-mesh/unwrap-authenticated-agent-event-detailed wire-req-bytes))
          [st1 _] (rpc/reduce-rpc-client (rpc/init-rpc-client-state)
                                         {:type :send-req :req-id "wire-rt-1" :op :directory-lookup :route :wire :now-ms 1000 :timeout-ms 5000})
          ctx {:handlers {:directory-lookup (fn [{:keys [name]}]
                                              {:ok? true :data {:path (str "dir/" name) :pubkey "302a...nexus"}})}}
          res (rpc/dispatch-rpc-request :wire decoded-req ctx)
          wire-res-bytes (fressian/encode-wire res)
          decoded-res (fressian/decode-wire wire-res-bytes)
          [st2 effs] (rpc/reduce-rpc-client st1 {:type :recv-res :gen 1 :res decoded-res})]
      (is (contains? core-mesh/allowed-agent-events :rpc-req))
      (is (contains? core-mesh/ephemeral-agent-rpc-types :rpc-req))
      (is (map? decoded-req) "unwrap-authenticated-agent-event must accept signed :rpc-req")
      (is (= :rpc-req (:type decoded-req)))
      (is (true? (:ok? decoded-res)))
      (is (= "302a...nexus" (get-in decoded-res [:data :pubkey])))
      (is (empty? (:pending st2)))
      (is (= 1 (get-in st2 [:diagnostics :completed])))
      (is (some #(= :complete-rpc (:op %)) effs)))))

#?(:clj
   (deftest bip039-wave-d-m3-loopback-http-rpc-and-l1-jvm-telemetry-test
     (testing "M3 (HTTP loopback): real 127.0.0.1 HttpServer POST /rpc/v1 + Spend-DAC 402/200 + MTU 400 + 410 sunset"
       (let [issuer (make-kp "d80-http-issuer")
             holder (make-kp "d80-http-holder")
             valid-dac (spend-dac/issue-spend-dac
                        (:pub issuer) (:priv issuer)
                        {:dac-id "dac-http-1"
                         :holder (:pub holder)
                         :cap 500
                         :issued-epoch 1
                         :expiry-epoch 1000})
             rpc-ctx {:paid-reads-enabled? true
                      :current-epoch 50
                      :trusted-dac-anchors #{(:pub issuer)}
                      :handlers {:chain-state (fn [_] {:ok? true :data {:epoch 201200 :node_id "loopback"}})
                                 :directory-lookup (fn [{:keys [name]}]
                                                     {:ok? true
                                                      :data {:path (str "dir/" name)
                                                             :pubkey (:pub holder)
                                                             :descriptor {:pubkey (:pub holder) :nickname "nexus"}}})
                                 :blob-get-chunk (fn [{:keys [cid offset length]}]
                                                   {:ok? true
                                                    :data {:cid cid :offset offset :length length :bytes_hex "cafebabe"}})}}
             server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)]
         (try
           (.createContext server "/rpc/v1"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     body-str (String. (.readAllBytes (.getRequestBody ex)) StandardCharsets/UTF_8)
                                     raw (json/read-str body-str)
                                     req-map (rpc/json-map->rpc-req raw)
                                     rpc-res (rpc/dispatch-rpc-request :http req-map rpc-ctx)
                                     code (cond
                                            (:ok? rpc-res) 200
                                            (= :voucher-required (:error rpc-res)) 402
                                            :else 400)
                                     out-bytes (.getBytes (json/write-str (rpc/rpc-res->json-map rpc-res)) StandardCharsets/UTF_8)]
                                 (.add (.getResponseHeaders ex) "Content-Type" "application/json")
                                 (.sendResponseHeaders ex code (alength out-bytes))
                                 (with-open [os (.getResponseBody ex)]
                                   (.write os out-bytes))))))
           (.createContext server "/relay/v1/chain-state"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     chk (rpc/legacy-http-route-allowed? "/relay/v1/chain-state" {:legacy-http-sunset-enforced? true})
                                     code (if (:allowed? chk) 200 (:status chk))
                                     out-bytes (.getBytes (json/write-str {"ok" false "error" (name (:error chk))}) StandardCharsets/UTF_8)]
                                 (.sendResponseHeaders ex code (alength out-bytes))
                                 (with-open [os (.getResponseBody ex)]
                                   (.write os out-bytes))))))
           (.start server)
           (let [port (.getPort (.getAddress server))
                 client (HttpClient/newHttpClient)
                 post-rpc (fn [m]
                            (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/rpc/v1")))
                                          (.header "Content-Type" "application/json")
                                          (.POST (HttpRequest$BodyPublishers/ofString (json/write-str m) StandardCharsets/UTF_8))
                                          (.build))
                                  resp (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                              {:status (.statusCode resp)
                               :body (json/read-str (.body resp))}))
                 r-dir (post-rpc {"type" "rpc-req" "req_id" "h1" "op" "directory-lookup"
                                  "payload" {"domain" "bitecho.org" "nickname" "nexus" "name" "bitecho.org/nexus"}})
                 r-402 (post-rpc {"type" "rpc-req" "req_id" "h2" "op" "blob-get-chunk"
                                  "payload" {"cid" sample-cid "offset" 0 "length" 1024}
                                  "voucher" {"type" "spend-dac" "amount" 100 "sig" "deadbeef"}})
                 r-200 (post-rpc {"type" "rpc-req" "req_id" "h3" "op" "blob-get-chunk"
                                  "payload" {"cid" sample-cid "offset" 0 "length" 1024}
                                  "voucher" {"dac_id" (:dac-id valid-dac)
                                             "type" "spend-dac"
                                             "issuer" (:issuer valid-dac)
                                             "holder" (:holder valid-dac)
                                             "cap" (:cap valid-dac)
                                             "issued_epoch" (:issued-epoch valid-dac)
                                             "expiry_epoch" (:expiry-epoch valid-dac)
                                             "spent" (:spent valid-dac)
                                             "revoked" false
                                             "signature" (:signature valid-dac)}})
                 r-mtu (post-rpc {"type" "rpc-req" "req_id" "h4" "op" "blob-get-chunk"
                                  "payload" {"cid" sample-cid "offset" 0 "length" 200000}})
                 r-410 (.send client
                              (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/relay/v1/chain-state")))
                                  (.GET)
                                  (.build))
                              (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
             (is (= 200 (:status r-dir)))
             (is (true? (get-in r-dir [:body "ok"])))
             (is (= (:pub holder) (get-in r-dir [:body "data" "pubkey"])))
             (is (= 402 (:status r-402)))
             (is (= "voucher-required" (get-in r-402 [:body "error"])))
             (is (= 200 (:status r-200)) (pr-str r-200))
             (is (= "cafebabe" (get-in r-200 [:body "data" "bytes_hex"])))
             (is (= 400 (:status r-mtu)))
             (is (= "chunk-length-exceeds-mtu" (get-in r-mtu [:body "error"])))
             (is (= 410 (.statusCode r-410))))
           (finally
             (.stop server 0)))))

     (testing "L1: JVM telemetry writer updates :conn-phase, :conn-generation, :pending-rpc-count in build-light-runtime-ctx"
       (jvm-ln/record-jvm-runtime-root-telemetry! {:conn-phase :open :conn-generation 4 :pending-rpc-count 2})
       (let [rctx (jvm-ln/build-light-runtime-ctx)]
         (is (= :open (get-in rctx [:runtime-root :phase])))
         (is (= 4 (get-in rctx [:runtime-root :generation])))
         (is (= 2 (get-in rctx [:runtime-root :pending_rpc_count])))))))
