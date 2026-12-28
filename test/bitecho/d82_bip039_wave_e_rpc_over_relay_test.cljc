(ns bitecho.d82-bip039-wave-e-rpc-over-relay-test
  "BIP-039 Wave E — Strict TDD (Rules 1, 2, 4, 5, 6):
   Retiring `POST /rpc/v1` and folding signed Fressian `:rpc-req`/`:rpc-res`
   into `/relay/v1/{send,poll,ack}` (one Fressian codec, two byte-pipes).

   Three Mandatory Acceptance Gates:
   - Gate 1: `/relay/v1/send` `:max-payload-bytes` >= 262144 (above 192 KiB chunk MTU),
     rejecting oversized payloads fail-closed (413).
   - Gate 2: `/relay/v1/send`, `/relay/v1/poll`, and `/relay/v1/ack` are permanently
     EXEMPT in `legacy-http-route-allowed?`, while `/artifact/v1/*`, `/directory/v1/*`,
     and `/relay/v1/chain-state` still return 410 Gone after sunset; `select-transport-route`
     targets `/relay/v1/send` (not `/rpc/v1`).
   - Gate 3: Strict `inline` XOR `async /poll` dispatch (`try-dispatch-relay-rpc-envelope`)
     with NO peer replication (`:replicate? false`), plus real `127.0.0.1:0` loopback
     1-RTT one-shot CLI settlement via `POST /relay/v1/send` (`rpc_res_hex`), Spend-DAC
     402/200 parity, 192 KiB chunk roundtrip, and `POST /rpc/v1` retired."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [bitecho.core.data :as core-data])
            #?(:clj [bitecho.economy.spend-dac :as spend-dac])
            #?(:clj [bitecho.shell.http :as jvm-http])
            #?(:clj [clojure.data.json :as json])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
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

(defn- gen-kp []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

;; =============================================================================
;; Gate 1: Payload Cap >= 262144 (Above 192 KiB :blob-get-chunk MTU)
;; =============================================================================

(deftest wave-e-gate1-relay-payload-cap-test
  (testing "init-relay-state defaults :max-payload-bytes >= 262144 (above 192 KiB chunk MTU)"
    (let [st (relay/init-relay-state)
          cap (:max-payload-bytes st)]
      (is (>= cap 262144))
      (is (> cap rpc/max-blob-chunk-bytes))))

  (testing "signed Fressian :rpc-req envelopes up to 192 KiB payload fit within default relay cap"
    (let [agent (gen-kp)
          cap (:max-payload-bytes (relay/init-relay-state))
          res (tc/quick-check
               15
               (prop/for-all
                [sz (gen/elements [0 1024 65536 131072 rpc/max-blob-chunk-bytes])]
                (let [blob-bytes #?(:clj (byte-array sz)
                                    :cljs (js/Uint8Array. sz))
                      req (rpc/make-rpc-req (str "put-" sz) :blob-put {:bytes blob-bytes})
                      env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent))
                      wire-bytes (fressian/encode-wire env)]
                  (<= (alength ^bytes wire-bytes) cap))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; Gate 2: Permanent /relay/v1/{send,poll,ack} Sunset Exemption & Route Target
;; =============================================================================

(deftest wave-e-gate2-permanent-relay-tunnel-exemption-prop-test
  (testing "/relay/v1/{send,poll,ack} are permanently exempt from L4 sunset; legacy routes still 410"
    (let [res (tc/quick-check
               50
               (prop/for-all
                [sunset-ep (gen/choose 100 500)
                 extra-ep (gen/choose 0 500)
                 tunnel-path (gen/elements ["/relay/v1/send" "/relay/v1/poll" "/relay/v1/ack"])
                 legacy-path (gen/elements ["/relay/v1/chain-state"
                                            "/artifact/v1/blob/abc"
                                            "/artifact/v1/pointer/x"
                                            "/artifact/v1/list"
                                            "/directory/v1/bitecho.org/nexus"])]
                (let [cur-ep (+ sunset-ep extra-ep)
                      opts {:legacy-http-sunset-enforced? true
                            :legacy-http-sunset-epoch sunset-ep
                            :current-epoch cur-ep
                            :paid-reads-enabled? true}
                      r-tunnel (rpc/legacy-http-route-allowed? tunnel-path opts)
                      r-legacy (rpc/legacy-http-route-allowed? legacy-path opts)]
                  (and (true? (:allowed? r-tunnel))
                       (true? (:exempt? r-tunnel))
                       (false? (:allowed? r-legacy))
                       (= 410 (:status r-legacy))
                       (= :legacy-http-sunset (:error r-legacy))
                       (= :fx/diagnose (get-in r-legacy [:diagnose :fx/type]))))))]
      (is (:pass? res) (pr-str res))))

  (testing "select-transport-route targets /relay/v1/send (not /rpc/v1) for HTTP fallback"
    (let [r-http (rpc/select-transport-route {:wire-open? false :http-url "https://ns1.bitecho.org/"})
          r-relay-only (rpc/select-transport-route {:wire-open? true :relay-only? true :http-url "https://ns1.bitecho.org"})]
      (is (= :http (:route r-http)))
      (is (= "https://ns1.bitecho.org/relay/v1/send" (:endpoint r-http)))
      (is (= :http (:route r-relay-only)))
      (is (= "https://ns1.bitecho.org/relay/v1/send" (:endpoint r-relay-only))))))

;; =============================================================================
;; Gate 3: Strict Inline XOR Async /poll Dispatch + No Peer Replication + Loopback
;; =============================================================================

(deftest wave-e-gate3-inline-xor-poll-pure-prop-test
  (testing "try-dispatch-relay-rpc-envelope enforces strict inline XOR async /poll and never replicates"
    (let [agent (gen-kp)
          ctx {:chain-state-fn (fn [_] {:ok? true :data {:epoch 999}})
               :directory-lookup-fn (fn [_] {:ok? true :data {:descriptor {:uri "bitecho.org/nexus"}}})}
          res (tc/quick-check
               30
               (prop/for-all
                [req-n gen/nat
                 async? gen/boolean
                 op (gen/elements [:chain-state :directory-lookup])]
                (let [req (rpc/make-rpc-req (str "r-" req-n) op {:name "bitecho.org/nexus"})
                      env (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent))
                      wire-bytes (fressian/encode-wire env)
                      out (rpc/try-dispatch-relay-rpc-envelope wire-bytes ctx {:async? async?})]
                  (and (true? (:handled? out))
                       (false? (:replicate? out))
                       (= (:principal-id (env2-h/signer-for-key (:privkey-bytes agent))) (:sender out))
                       (= 200 (:status out))
                       (true? (get-in out [:rpc-res :ok?]))
                       (= (str "r-" req-n) (get-in out [:rpc-res :req-id]))
                       ;; Strict inline XOR async /poll
                       (if async?
                         (and (false? (:inline? out))
                              (true? (:enqueue-poll? out))
                              (nil? (:rpc-res-hex out)))
                         (and (true? (:inline? out))
                              (false? (:enqueue-poll? out))
                              (string? (:rpc-res-hex out))
                              (let [decoded (fressian/decode-wire (basalt/hex->bytes (:rpc-res-hex out)))]
                                (= (:rpc-res out) decoded))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "non-:rpc-req signed envelopes return {:handled? false} so normal relay traffic is untouched"
    (let [agent (gen-kp)
          chat-env (env2-h/wrap-v2 {:type :chat-broadcast :text "hi"}
                                   (:pubkey-hex agent) (:privkey-bytes agent))
          out (rpc/try-dispatch-relay-rpc-envelope (fressian/encode-wire chat-env) {} {})]
      (is (false? (:handled? out))))))

#?(:clj
   (deftest wave-e-gate3-loopback-one-shot-relay-rpc-test
     (testing "127.0.0.1:0 loopback POST /relay/v1/send: 1-RTT inline settlement, 192 KiB chunk, Spend-DAC 402/200, 413 cap, /rpc/v1 404"
       (let [agent (gen-kp)
             issuer (gen-kp)
             issuer-pub (:pubkey-hex issuer)
             valid-dac (spend-dac/issue-spend-dac
                        issuer-pub (:privkey-bytes issuer)
                        {:dac-id "dac-wave-e-1" :holder (:principal-id (env2-h/signer-for-key (:privkey-bytes agent))) :cap 500 :issued-epoch 10 :expiry-epoch 100})
             chunk-192k (byte-array rpc/max-blob-chunk-bytes)
             _ (dotimes [i 16] (aset-byte chunk-192k i (byte i)))
             replicated-count (atom 0)
             poll-enqueued-count (atom 0)
             rpc-ctx {:paid-reads-enabled? true
                      :current-epoch 50
                      :trusted-dac-anchors #{issuer-pub}
                      :revoked-dacs #{}
                      :directory-lookup-fn (fn [p] {:ok? true :data {:descriptor {:uri (:name p) :pubkey (:pubkey-hex agent)}}})
                      :chain-state-fn (fn [_] {:ok? true :data {:epoch 50 :node_id "loopback-ns1"}})
                      :blob-put-fn (fn [p] {:ok? true :data {:size_bytes (alength ^bytes (:bytes p))}})
                      :blob-get-chunk-fn (fn [p] {:ok? true :data {:cid (:cid p) :offset (:offset p) :bytes chunk-192k}})}
             relay-atom (atom (relay/init-relay-state {:rotation-registry (env2-h/rot-reg-for agent)}))
             server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress server))
             http-client (HttpClient/newHttpClient)
             post-json! (fn [path body-map]
                          (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port path)))
                                        (.header "Content-Type" "application/json")
                                        (.POST (HttpRequest$BodyPublishers/ofString (json/write-str body-map) StandardCharsets/UTF_8))
                                        (.build))
                                resp (.send http-client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                            {:status (.statusCode resp)
                             :body (try (json/read-str (.body resp)) (catch Exception _ (.body resp)))}))
             post-binary! (fn [path ^bytes body-bytes]
                            (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port path)))
                                          (.header "Content-Type" "application/octet-stream")
                                          (.POST (HttpRequest$BodyPublishers/ofByteArray body-bytes))
                                          (.build))
                                  resp (.send http-client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))]
                              {:status (.statusCode resp)
                               :body (try (json/read-str (.body resp)) (catch Exception _ (.body resp)))}))]
         (try
           (.createContext server "/relay/v1/send"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     body-bytes (.readAllBytes (.getRequestBody ex))
                                     max-cap (:max-payload-bytes @relay-atom)]
                                 (if (> (alength body-bytes) max-cap)
                                   (let [out (.getBytes (json/write-str {"ok" false "error" "payload-too-large"}) StandardCharsets/UTF_8)]
                                     (.sendResponseHeaders ex 413 (alength out))
                                     (with-open [os (.getResponseBody ex)] (.write os out)))
                                   (let [ct (str (or (.getFirst (.getRequestHeaders ex) "Content-Type") ""))
                                         json? (or (.contains (.toLowerCase ct) "application/json")
                                                   (and (pos? (alength body-bytes)) (= 0x7B (aget body-bytes 0))))
                                         m (when json? (json/read-str (String. body-bytes StandardCharsets/UTF_8)))
                                         env (if (map? m) (or (get m "envelope_hex") (get m "envelope") m) body-bytes)
                                         async? (boolean (and (map? m) (get m "async")))
                                         r (rpc/try-dispatch-relay-rpc-envelope env rpc-ctx {:async? async?})]
                                     (when (:replicate? r) (swap! replicated-count inc))
                                     (when (:enqueue-poll? r)
                                       (swap! poll-enqueued-count inc)
                                       (swap! relay-atom
                                              (fn [st]
                                                (:state (relay/enqueue-rpc-res-item
                                                         st (:sender r) (:rpc-res-bytes r)
                                                         (get-in r [:rpc-res :req-id]) 10000)))))
                                     (let [payload (if (:handled? r)
                                                     (cond-> {"ok" (boolean (get-in r [:rpc-res :ok?]))
                                                              "req_id" (get-in r [:rpc-res :req-id])}
                                                       (:inline? r) (assoc "rpc_res_hex" (:rpc-res-hex r))
                                                       (:enqueue-poll? r) (assoc "queued" true "async" true)
                                                       (get-in r [:rpc-res :error]) (assoc "error" (name (get-in r [:rpc-res :error]))))
                                                     {"ok" true})
                                           out (.getBytes (json/write-str payload) StandardCharsets/UTF_8)]
                                       (.sendResponseHeaders ex (int (or (:status r) 200)) (alength out))
                                       (with-open [os (.getResponseBody ex)] (.write os out))))))
                               (.close ex))))
           (.start server)

           ;; 1. One-shot :directory-lookup settles in 1 RTT via inline rpc_res_hex, 0 poll enqueue, 0 replication
           (let [req (rpc/make-rpc-req "dir-1" :directory-lookup {:name "bitecho.org/nexus"})
                 wire-bytes (fressian/encode-wire (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent)))
                 [st1 _] (rpc/reduce-rpc-client (rpc/init-rpc-client-state)
                                                {:type :send-req :req-id "dir-1" :op :directory-lookup :route :http :now-ms 1000 :timeout-ms 5000})
                 resp (post-binary! "/relay/v1/send" wire-bytes)
                 decoded (fressian/decode-wire (basalt/hex->bytes (get-in resp [:body "rpc_res_hex"])))
                 [st2 _] (rpc/reduce-rpc-client st1 {:type :recv-res :gen (:generation st1) :res decoded})]
             (is (= 200 (:status resp)))
             (is (true? (:ok? decoded)))
             (is (= "bitecho.org/nexus" (get-in decoded [:data :descriptor :uri])))
             (is (empty? (:pending st2)))
             (is (= 0 @replicated-count))
             (is (= 0 @poll-enqueued-count)))

           ;; 2. M1: 192 KiB :blob-put via raw binary application/octet-stream fits <= 262144 (200); > 262144 fails closed (413)
           (let [put-req (rpc/make-rpc-req "put-192k" :blob-put {:bytes chunk-192k})
                 put-wire (fressian/encode-wire (env2-h/wrap-v2 put-req (:pubkey-hex agent) (:privkey-bytes agent)))
                 resp-put (post-binary! "/relay/v1/send" put-wire)
                 dec-put (fressian/decode-wire (basalt/hex->bytes (get-in resp-put [:body "rpc_res_hex"])))
                 resp-413 (post-binary! "/relay/v1/send" (byte-array 270000))]
             (is (= 200 (:status resp-put)))
             (is (true? (:ok? dec-put)))
             (is (= rpc/max-blob-chunk-bytes (get-in dec-put [:data :size_bytes])))
             (is (= 413 (:status resp-413))))

           ;; 3. Paid-read :blob-get-chunk (192 KiB): 402 without voucher, 200 with valid Spend-DAC
           (let [sample-cid (apply str (repeat 64 "a"))
                 req-no-v (rpc/make-rpc-req "blk-1" :blob-get-chunk {:cid sample-cid :offset 0 :length rpc/max-blob-chunk-bytes})
                 wire-no-v (fressian/encode-wire (env2-h/wrap-v2 req-no-v (:pubkey-hex agent) (:privkey-bytes agent)))
                 resp-402 (post-binary! "/relay/v1/send" wire-no-v)
                 req-v (rpc/make-rpc-req "blk-2" :blob-get-chunk {:cid sample-cid :offset 0 :length rpc/max-blob-chunk-bytes} valid-dac)
                 wire-v (fressian/encode-wire (env2-h/wrap-v2 req-v (:pubkey-hex agent) (:privkey-bytes agent)))
                 resp-200 (post-binary! "/relay/v1/send" wire-v)
                 dec-200 (fressian/decode-wire (basalt/hex->bytes (get-in resp-200 [:body "rpc_res_hex"])))]
             (is (= 402 (:status resp-402)))
             (is (= 200 (:status resp-200)))
             (is (true? (:ok? dec-200)))
             (is (= rpc/max-blob-chunk-bytes (alength ^bytes (get-in dec-200 [:data :bytes])))))

           ;; 4. M2: async? true enqueues canonical relay inbox item readable via relay/reduce-relay :relay-poll
           (let [req-async (rpc/make-rpc-req "cs-async-1" :chain-state {})
                 hex-async (basalt/bytes->hex (fressian/encode-wire (env2-h/wrap-v2 req-async (:pubkey-hex agent) (:privkey-bytes agent))))
                 resp-async (post-json! "/relay/v1/send" {"envelope_hex" hex-async "async" true})
                 poll-sig (relay/sign-poll-request (:privkey-bytes agent)
                                                   {:pubkey (:pubkey-hex agent)
                                                    :since-seq 0
                                                    :timestamp-ms 10050
                                                    :nonce "n-async-1"})
                 poll-res (relay/reduce-relay @relay-atom
                                              {:type :relay-poll
                                               :pubkey (:pubkey-hex agent)
                                               :since-seq 0
                                               :nonce "n-async-1"
                                               :timestamp-ms 10050
                                               :signature poll-sig
                                               :now-ms 10050})
                 polled-items (get-in poll-res [:response "messages"])
                 polled-res (when-let [item (first polled-items)]
                              (fressian/decode-wire (basalt/hex->bytes (or (:envelope item) (get item "envelope")))))]
             (is (= 200 (:status resp-async)))
             (is (true? (get-in resp-async [:body "async"])))
             (is (nil? (get-in resp-async [:body "rpc_res_hex"])))
             (is (true? (:ok? poll-res)))
             (is (= 1 (count polled-items)))
             (is (= "cs-async-1" (:req-id polled-res)))
             (is (= 50 (get-in polled-res [:data :epoch]))))

           ;; 5. POST /rpc/v1 is retired (404)
           (let [resp-404 (post-json! "/rpc/v1" {"op" "chain-state"})]
             (is (= 404 (:status resp-404))))
           (finally
             (.stop server 0)))))))

#?(:clj
   (deftest wave-e-production-jvm-handle-relay-send-test
     (testing "Axiom H1 + L4 + Lumen M1: production bitecho.shell.http/handle-relay-send auto-builds JVM rpc-ctx against a real subnet-runtime"
       (let [agent (gen-kp)
             sid "bitecho.org/infra"
             sample-bytes (.getBytes "hello-wave-e-jvm-blob" StandardCharsets/UTF_8)
             sample-cid (basalt/bytes->hex (crypto/sha256 sample-bytes))
             dir-desc-json (json/write-str {"uri" "bitecho.org/nexus"
                                            "pubkey" (:pubkey-hex agent)
                                            "nickname" "nexus"})
             dir-bytes (.getBytes dir-desc-json StandardCharsets/UTF_8)
             dir-cid (basalt/bytes->hex (crypto/sha256 dir-bytes))
             store0 (core-data/init-blob-store {:max-bytes 1048576})
             store1 (:store (core-data/put-blob store0
                                                {:blob/cid sample-cid :blob/bytes sample-bytes :blob/media-type "text/plain"}
                                                {:subnet sid :now-ms 1000}))
             store2 (:store (core-data/put-blob store1
                                                {:blob/cid dir-cid :blob/bytes dir-bytes :blob/media-type "application/json"}
                                                {:subnet sid :now-ms 1000}))
             subnet-rt {:subnet-id sid
                        :subnet-atom (atom {:subnet-id sid
                                            :epoch 777
                                            :data {:blobs store2
                                                   :pointers {[sid "web/hello.txt"] {:pointer/subnet sid
                                                                                     :pointer/path "web/hello.txt"
                                                                                     :pointer/target sample-cid
                                                                                     :pointer/seq 1}
                                                              [sid "dir/bitecho.org/nexus"] {:pointer/subnet sid
                                                                                             :pointer/path "dir/bitecho.org/nexus"
                                                                                             :pointer/target dir-cid
                                                                                             :pointer/seq 1}}}})}
             relay-atom (atom (relay/init-relay-state {:rotation-registry (env2-h/rot-reg-for agent)}))
             waiters-atom (atom {})
             server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress server))
             http-client (HttpClient/newHttpClient)
             call-rpc! (fn [rpc-req]
                         (let [wire-bytes (fressian/encode-wire (env2-h/wrap-v2 rpc-req (:pubkey-hex agent) (:privkey-bytes agent)))
                               http-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/relay/v1/send")))
                                            (.header "Content-Type" "application/octet-stream")
                                            (.POST (HttpRequest$BodyPublishers/ofByteArray wire-bytes))
                                            (.build))
                               resp (.send http-client http-req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8))
                               body (json/read-str (.body resp))]
                           {:status (.statusCode resp)
                            :body body
                            :res (when-let [hx (get body "rpc_res_hex")]
                                   (fressian/decode-wire (basalt/hex->bytes hx)))}))]
         (try
           (.createContext server "/relay/v1/send"
                           (reify HttpHandler
                             (handle [_ ex]
                               (let [^HttpExchange ex ex
                                     req {:request/method :POST
                                          :request/path "/relay/v1/send"
                                          :request/headers {:header/content-type [(or (.getFirst (.getRequestHeaders ex) "Content-Type")
                                                                                      "application/octet-stream")]}}]
                                 (#'jvm-http/handle-relay-send ex req relay-atom waiters-atom {:current-epoch 777} subnet-rt)))))
           (.start server)

           ;; 1. :chain-state
           (let [{:keys [status res]} (call-rpc! (rpc/make-rpc-req "jvm-prod-1" :chain-state {}))]
             (is (= 200 status))
             (is (true? (:ok? res)))
             (is (= 777 (get-in res [:data :epoch])))
             (is (= "jvm" (get-in res [:data :runtime]))))

           ;; 2. :blob-get-chunk via infra/resolve-cid-blob!
           (let [{:keys [status res]} (call-rpc! (rpc/make-rpc-req "jvm-prod-2" :blob-get-chunk {:cid sample-cid :offset 0 :length 1024}))]
             (is (= 200 status))
             (is (true? (:ok? res)))
             (is (= "hello-wave-e-jvm-blob" (String. ^bytes (get-in res [:data :bytes]) StandardCharsets/UTF_8))))

           ;; 3. :pointer-get & :pointer-list via [:data :pointers [sid path]]
           (let [{s-get :status r-get :res} (call-rpc! (rpc/make-rpc-req "jvm-prod-3" :pointer-get {:subnet-id sid :path "web/hello.txt"}))
                 {s-list :status r-list :res} (call-rpc! (rpc/make-rpc-req "jvm-prod-4" :pointer-list {:subnet-id sid :prefix "web/"}))]
             (is (= 200 s-get))
             (is (= sample-cid (get-in r-get [:data :pointer :pointer/target])))
             (is (= 200 s-list))
             (is (= 1 (get-in r-list [:data :count]))))

           ;; 4. :directory-lookup via dir/<domain>/<nick> + infra/resolve-path-blob!
           (let [{:keys [status res]} (call-rpc! (rpc/make-rpc-req "jvm-prod-5" :directory-lookup {:name "bitecho.org/nexus"}))]
             (is (= 200 status))
             (is (true? (:ok? res)))
             (is (= (:pubkey-hex agent) (or (get-in res [:data :descriptor :pubkey])
                                            (get-in res [:data :descriptor "pubkey"])))))
           (finally
             (.stop server 0)))))))

#?(:clj
   (deftest wave-e-source-audit-rpc-v1-retired-and-atom-gate-test
     (testing "POST /rpc/v1 route handler is removed from full_node_main.cljs and node_main.cljs atom gate <= 3 holds"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             nm-src (slurp "src/bitecho/node_main.cljs")
             atom-ctors (count (re-seq #"\(atom\b" nm-src))]
         (is (not (.contains fn-src "(= clean-path \"/rpc/v1\")")))
         (is (<= atom-ctors 3))))))
