(ns bitecho.storage.sync-and-pinning-regressions-test
  "Canonical domain test suite: replication pinning, stale-seq artifact put sync, relay send failure, DAC ID collision, live key divergence guard, and gate scenarios."
  (:require [bitecho.basalt.core :as basalt]
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [bitecho.codec.webauthn :as webauthn])
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.envelope :as env2]
            [bitecho.primitive.pointer :as record]
            [bitecho.primitive.principal :as principal]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.driver :as driver]
            #?(:clj [bitecho.shell.light-node :as jvm-light]
               :cljs [bitecho.node-main :as node-main])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.data.json :as json])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer [deftest is testing async]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:cljs [goog.object :as gobj]))
  #?(:clj (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
                   [java.net InetSocketAddress]
                   [java.nio.charset StandardCharsets]
                   [com.sun.net.httpserver HttpHandler HttpServer]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

;; =============================================================================
;; Section: bug_jvm_ctl_put_relay_send_failed
;; =============================================================================

;; =============================================================================
;; 1. Generative Property: Pure Relay Send Classification (Rule 1 & Rule 2)
;; =============================================================================

(def ^:private gen-semantic-error-str
  (gen/elements ["insufficient-burn"
                 "invalid-signature"
                 "stale-pointer-seq"
                 "forbidden"
                 "unauthorized"
                 "not-found"
                 "bad-request"
                 "policy-denied"
                 "invalid-envelope"
                 "payload-too-large"
                 "dac-required"
                 "insufficient-balance"]))

(def ^:private gen-4xx-semantic-status
  (gen/elements [400 401 403 404 409 413 422]))

(def ^:private gen-transport-status
  (gen/elements [nil 408 429 500 502 503 504]))

(def ^:private gen-transport-error-str
  (gen/elements ["network-or-timeout"
                 "connection-refused"
                 "connection-reset"
                 "server-busy-backpressure"
                 "service-unavailable"
                 "gateway-timeout"
                 "invalid-json-response"]))

(defspec ^{:doc "Pure classifier separates semantic/application 4xx rejections from transport failures, treats 429 as transient with retry-after-ms, and never lets ok=true override non-2xx HTTP status."}
  prop-classify-relay-send-result-invariants 100
  (prop/for-all [sem-err gen-semantic-error-str
                 st-4xx gen-4xx-semantic-status
                 custom-err (gen/such-that #(pos? (count %)) gen/string-alphanumeric)
                 st-tr gen-transport-status
                 tr-err gen-transport-error-str
                 retry-ms (gen/choose 0 60000)
                 non-2xx-err-status (gen/elements [400 401 403 404 408 409 422 429 500 502 503 504])]
                (let [ok-r (hub-storage/classify-relay-send-result {"ok" true "status" 200})
                      sem-by-err (hub-storage/classify-relay-send-result {"ok" false "error" sem-err})
                      sem-by-4xx (hub-storage/classify-relay-send-result {"ok" false "error" custom-err "status" st-4xx})
                      tr-r (hub-storage/classify-relay-send-result (cond-> {"ok" false "error" tr-err}
                                                                     st-tr (assoc "status" st-tr)))
                      r-429 (hub-storage/classify-relay-send-result {"ok" false
                                                                     "status" 429
                                                                     "error" "server-busy-backpressure"
                                                                     "retry_after_ms" retry-ms})
                      r-429-kw (hub-storage/classify-relay-send-result {:ok false
                                                                        :status 429
                                                                        :error "rate-limited"
                                                                        :retry-after-ms retry-ms})
                      ok-override-r (hub-storage/classify-relay-send-result {"ok" true "status" non-2xx-err-status})]
                  (and (true? (:ok? ok-r))
                       (= :ok (:kind ok-r))

                       (false? (:ok? sem-by-err))
                       (= :semantic-rejection (:kind sem-by-err))
                       (true? (:permanent? sem-by-err))
                       (= sem-err (:error sem-by-err))

                       (false? (:ok? sem-by-4xx))
                       (= :semantic-rejection (:kind sem-by-4xx))
                       (true? (:permanent? sem-by-4xx))
                       (= custom-err (:error sem-by-4xx))
                       (= st-4xx (:status sem-by-4xx))

                       (false? (:ok? tr-r))
                       (= :transport-failure (:kind tr-r))
                       (false? (:permanent? tr-r))
                       (= tr-err (:error tr-r))

                       ;; M1: HTTP 429 is transient (never permanent) and preserves :retry-after-ms
                       (false? (:ok? r-429))
                       (= :transport-failure (:kind r-429))
                       (false? (:permanent? r-429))
                       (= 429 (:status r-429))
                       (= retry-ms (:retry-after-ms r-429))

                       (false? (:ok? r-429-kw))
                       (= :transport-failure (:kind r-429-kw))
                       (false? (:permanent? r-429-kw))
                       (= 429 (:status r-429-kw))
                       (= retry-ms (:retry-after-ms r-429-kw))

                       ;; L1: :ok true must NEVER override a non-2xx HTTP error status (>= 400)
                       (false? (:ok? ok-override-r))
                       (= non-2xx-err-status (:status ok-override-r))))))

(deftest test-classify-relay-send-result-m1-429-and-l1-non-2xx-fail-closed
  (testing "M1: HTTP 429 Too Many Requests / server-busy-backpressure is transient and preserves :retry-after-ms"
    (let [r1 (hub-storage/classify-relay-send-result {"ok" false "status" 429 "error" "server-busy-backpressure" "retry_after_ms" 1500})
          r2 (hub-storage/classify-relay-send-result {:ok false :status 429 :error "rate-limited" :retry-after-ms 3000})]
      (is (and (and (false? (:ok? r1))
                    (= :transport-failure (:kind r1))
                    (false? (:permanent? r1))
                    (= 429 (:status r1))
                    (= 1500 (:retry-after-ms r1))
                    (= "server-busy-backpressure" (:error r1)))
               (and (false? (:ok? r2))
                    (= :transport-failure (:kind r2))
                    (false? (:permanent? r2))
                    (= 429 (:status r2)))
               (= 3000 (:retry-after-ms r2))))))

  (testing "L1: {:ok true} never overrides non-2xx HTTP error status (4xx/5xx fails closed)"
    (let [r400 (hub-storage/classify-relay-send-result {"ok" true "status" 400})
          r429 (hub-storage/classify-relay-send-result {"ok" true "status" 429 "retry_after_ms" 500})
          r503 (hub-storage/classify-relay-send-result {:ok true :status 503})]
      (is (and (and (false? (:ok? r400))
                    (= :semantic-rejection (:kind r400))
                    (true? (:permanent? r400))
                    (= 400 (:status r400)))
               (and (false? (:ok? r429))
                    (= :transport-failure (:kind r429))
                    (false? (:permanent? r429))
                    (= 500 (:retry-after-ms r429)))
               (and (false? (:ok? r503))
                    (= :transport-failure (:kind r503))
                    (false? (:permanent? r503)))
               (= 503 (:status r503)))))))

;; =============================================================================
;; 2. Generative Model-Based Test: Single-Authority Connection Reducer (Rule 1, 4, 5)
;; =============================================================================

(def ^:private gen-conn-op
  (gen/one-of
   [(gen/fmap (fn [[err st]] {:op :send-rejected :error err :status st})
              (gen/tuple gen-semantic-error-str (gen/one-of [(gen/return nil) gen-4xx-semantic-status])))
    (gen/fmap (fn [err] {:op :stale-send-rejected :error err}) gen-semantic-error-str)
    (gen/fmap (fn [err] {:op :send-failed :error err}) gen-transport-error-str)
    (gen/return {:op :redial})]))

(defspec ^{:doc "Single-authority conn reducer: :send-rejected never tears down an :open transport and always emits counted :diagnose."}
  prop-conn-semantic-rejection-never-tears-down-open-transport 100
  (prop/for-all [ops (gen/vector gen-conn-op 1 25)]
                (let [dummy-send (fn [_] true)
                      [c1 _] (conn-core/transition-conn (conn-core/init-conn-state) {:type :dial-started :generation 1})
                      [c-open _] (conn-core/transition-conn c1 {:type :dial-ok
                                                                :generation 1
                                                                :validator-id :http-relay
                                                                :send-fn dummy-send})]
                  (loop [conn c-open
                         rem ops]
                    (if (empty? rem)
                      true
                      (let [op (first rem)
                            cur-gen (:generation conn)
                            was-open? (= :open (:phase conn))]
                        (case (:op op)
                          :send-rejected
                          (let [[conn' effs] (conn-core/transition-conn conn
                                                                        (cond-> {:type :send-rejected
                                                                                 :generation cur-gen
                                                                                 :error (:error op)}
                                                                          (:status op) (assoc :status (:status op))))
                                diag-effs (filter #(= :fx/diagnose (:fx/type %)) effs)
                                close-effs (filter #(= :close (:op %)) effs)]
                            (and (= (:phase conn) (:phase conn'))
                                 (if was-open?
                                   (and (= :open (:phase conn'))
                                        (true? (:ok? conn'))
                                        (= dummy-send (:send-fn conn')))
                                   true)
                                 (empty? close-effs)
                                 (= 1 (count diag-effs))
                                 (= :send-rejected (:reason (first diag-effs)))
                                 (= (:error op) (:error (first diag-effs)))
                                 (= (inc (long (:dropped conn 0))) (:dropped conn'))
                                 (= (:error op) (:last-error conn'))
                                 (recur conn' (rest rem))))

                          :stale-send-rejected
                          (let [[conn' effs] (conn-core/transition-conn conn
                                                                        {:type :send-rejected
                                                                         :generation (dec cur-gen)
                                                                         :error (:error op)})]
                            (and (= (:phase conn) (:phase conn'))
                                 (= (:ok? conn) (:ok? conn'))
                                 (= (inc (long (:ignored-stale conn 0))) (:ignored-stale conn'))
                                 (= 1 (count effs))
                                 (= :ignore-stale (:code (first effs)))
                                 (recur conn' (rest rem))))

                          :send-failed
                          (let [[conn' effs] (conn-core/transition-conn conn
                                                                        {:type :send-failed
                                                                         :generation cur-gen
                                                                         :error (:error op)})]
                            (and (= :failed (:phase conn'))
                                 (false? (:ok? conn'))
                                 (some #(= :fx/diagnose (:fx/type %)) effs)
                                 (recur conn' (rest rem))))

                          :redial
                          (let [next-gen (inc cur-gen)
                                [cd _] (conn-core/transition-conn conn {:type :dial-started :generation next-gen})
                                [co _] (conn-core/transition-conn cd {:type :dial-ok
                                                                      :generation next-gen
                                                                      :validator-id :http-relay
                                                                      :send-fn dummy-send})]
                            (and (= :open (:phase co))
                                 (true? (:ok? co))
                                 (recur co (rest rem)))))))))))

;; =============================================================================
;; 3. Shared `handle-serve-line!` Semantic Rejection Preserves Connected Phase
;; =============================================================================

(deftest test-handle-serve-line-semantic-rejection-preserves-connected-phase
  (testing "Semantic 4xx rejection on relay send surfaces error, emits :send-rejected diagnose, and keeps connection :open / :connected? true"
    (let [kp (crypto/generate-keypair)
          pk-hex (basalt/bytes->hex (:public kp))
          ident {:pubkey pk-hex :pubkey-hex pk-hex :privkey-bytes (:private kp)}
          state-atom (atom (assoc (hub-pers/init-light-state pk-hex {:subnet-id "bitecho.org/dev"})
                                  :connected? true
                                  :connection-error nil))
          [c1 _] (conn-core/transition-conn (conn-core/init-conn-state) {:type :dial-started :generation 1})
          [c-open _] (conn-core/transition-conn c1 {:type :dial-ok
                                                    :generation 1
                                                    :validator-id :http-relay
                                                    :send-fn (fn [_] true)})
          conn-atom (atom (assoc c-open :transport :http-relay))
          reconnect-calls (atom 0)
          emitted (atom [])
          diag-events (atom [])
          io {:parse-json (fn [x] x)
              :emit! (fn [m] (swap! emitted conj m))
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ r _] {:applied? false :response r})
              :build-runtime-ctx (fn [] {})
              :connection-live? (fn [c s] (and (= :open (:phase c)) (not (false? (:connected? s)))))
              :apply-conn-event! (fn [ca ev _opts]
                                   (let [[nc effs] (conn-core/transition-conn @ca ev)]
                                     (reset! ca nc)
                                     (doseq [e effs]
                                       (when (= :fx/diagnose (:fx/type e))
                                         (swap! diag-events conj e)))
                                     nc))
              :sync-conn-diagnostics! (fn [sa ca]
                                        (swap! sa assoc :conn-diagnostics {:phase (name (:phase @ca))
                                                                           :dropped (:dropped @ca)
                                                                           :last-error (:last-error @ca)}))
              :save-state-async! (fn [_ _] nil)
              :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))
              :send-all-envelopes-async! (fn [_conn _envs cb]
                                           (cb {:ok? false
                                                :kind :semantic-rejection
                                                :permanent? true
                                                :status 400
                                                :error "insufficient-burn"}))
              :connect-validators! (fn [_id _bs _opts cb]
                                     (swap! reconnect-calls inc)
                                     (cb {:ok? false :error "should-not-reconnect"}))}
          ctx {:state-atom state-atom
               :conn-atom conn-atom
               :identity ident
               :bootstrap {}
               :conn-opts {:relay-url "https://ns1.bitecho.org"}}
          resp (ln-shared/handle-serve-line! {"cmd" "register-home-set"} ctx io)]
      (is (false? (get resp "ok")) (pr-str resp))
      (is (= "insufficient-burn" (get resp "error")) (pr-str resp))
      (is (zero? @reconnect-calls) "Semantic rejection must NOT trigger validator reconnect")
      (is (= :open (:phase @conn-atom)) "Connection phase must stay :open")
      (is (true? (:ok? @conn-atom)) "Connection :ok? must stay true")
      (is (true? (:connected? @state-atom)) "State :connected? must stay true")
      (is (nil? (:connection-error @state-atom)) "State :connection-error must stay nil")
      (is (and (= 1 (:dropped @conn-atom))
               (= "insufficient-burn" (:last-error @conn-atom))
               (= 1 (count @diag-events))))
      (is (= :send-rejected (:reason (first @diag-events)))))))

;; =============================================================================
;; 4. JVM End-to-End Integration: `ctl artifact-put` / `ctl put` in `--relay-url` mode
;; =============================================================================

#?(:clj
   (defn- start-mock-relay-server!
     "Starts an ephemeral HTTP mock relay serving `/artifact/v1/blob`, `/artifact/v1/pointer`,
      and `/relay/v1/send` with controllable response atoms."
     [send-resp-atom ptr-resp-atom req-log-atom]
     (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
           send-json! (fn [^HttpExchange ex status body-map]
                        (let [bs (.getBytes (json/write-str body-map) StandardCharsets/UTF_8)]
                          (.add (.getResponseHeaders ex) "Content-Type" "application/json")
                          (.sendResponseHeaders ex (int status) (long (alength bs)))
                          (with-open [os (.getResponseBody ex)]
                            (.write os bs))))]
       (.createContext srv "/artifact/v1/blob"
                       (reify HttpHandler
                         (handle [_ ex]
                           (let [body (slurp (.getRequestBody ex) :encoding "UTF-8")
                                 parsed (try (json/read-str body) (catch Exception _ {}))
                                 cid (or (get parsed "cid")
                                         (.getFirst (.getRequestHeaders ex) "X-Bitecho-Blob-Cid"))]
                             (swap! req-log-atom conj {:path "/artifact/v1/blob" :cid cid})
                             (send-json! ex 200 {"ok" true "cid" cid})))))
       (.createContext srv "/artifact/v1/pointer"
                       (reify HttpHandler
                         (handle [_ ex]
                           (let [_ (slurp (.getRequestBody ex) :encoding "UTF-8")
                                 {:keys [status body]} @ptr-resp-atom]
                             (swap! req-log-atom conj {:path "/artifact/v1/pointer" :status status})
                             (send-json! ex status body)))))
       (.createContext srv "/relay/v1/send"
                       (reify HttpHandler
                         (handle [_ ex]
                           (let [_ (slurp (.getRequestBody ex) :encoding "UTF-8")
                                 {:keys [status body]} @send-resp-atom]
                             (swap! req-log-atom conj {:path "/relay/v1/send" :status status})
                             (send-json! ex status body)))))
       (.start srv)
       {:server srv
        :url (str "http://127.0.0.1:" (.getPort (.getAddress srv)))})))

#?(:clj
   (deftest test-jvm-ctl-put-and-artifact-put-relay-mode-semantic-rejection-and-recovery
     (testing "JVM ctl artifact-put getting HTTP 400 insufficient-burn surfaces error, keeps phase :open, and subsequent ctl put succeeds"
       (let [send-resp-atom (atom {:status 400 :body {"ok" false "error" "insufficient-burn"}})
             ptr-resp-atom (atom {:status 200 :body {"ok" true}})
             req-log-atom (atom [])
             {:keys [server url]} (start-mock-relay-server! send-resp-atom ptr-resp-atom req-log-atom)]
         (try
           (let [kp (crypto/generate-keypair)
                 pk-hex (basalt/bytes->hex (:public kp))
                 ident {:pubkey pk-hex :pubkey-hex pk-hex :privkey-bytes (:private kp)}
                 state-atom (atom (assoc (hub-pers/init-light-state pk-hex {:subnet-id "bitecho.org/dev"})
                                         :connected? true
                                         :connection-error nil
                                         :account {:balance 1000 :spendable 1000}))
                 conn-atom (atom (jvm-light/init-conn-state))
                 conn-opts {:relay-url url :state-atom state-atom}
                 ;; Connect to mock relay using real JVM connect-validators!
                 _ (jvm-light/apply-conn-event! conn-atom {:type :dial-started :generation 1} conn-opts)
                 conn-res (jvm-light/connect-validators! ident {} conn-opts)
                 _ (is (true? (:ok? conn-res)))
                 _ (jvm-light/apply-conn-event! conn-atom (assoc conn-res :type :dial-ok :generation 1) conn-opts)
                 _ (is (= :open (:phase @conn-atom)))
                 out-sw (java.io.StringWriter.)
                 ctx {:state-atom state-atom
                      :conn-atom conn-atom
                      :identity ident
                      :bootstrap {:relay-url url}
                      :conn-opts conn-opts
                      :out-writer (java.io.PrintWriter. out-sw true)}
                 ;; 1. artifact-put with burn 10 -> relay rejects with HTTP 400 {"ok":false,"error":"insufficient-burn"}
                 resp1 (jvm-light/handle-serve-line!
                        {"cmd" "artifact-put"
                         "path" "/test/low-burn.txt"
                         "text" "hello"
                         "burn" 10}
                        ctx)]
             (is (false? (get resp1 "ok")) (pr-str resp1))
             (is (= "insufficient-burn" (get resp1 "error"))
                 "Must surface upstream insufficient-burn instead of generic send-failed")
             (is (= :open (:phase @conn-atom))
                 "Daemon connection phase must remain :open after semantic rejection")
             (is (true? (:ok? @conn-atom)))
             (is (true? (:connected? @state-atom))
                 "Daemon state :connected? must remain true after semantic rejection")
             (is (= 1 (:dropped @conn-atom))
                 "Rule 5: semantic rejection must increment counted :dropped")
             (is (= "insufficient-burn" (:last-error @conn-atom)))
             (is (some #(and (= :fx/diagnose (:fx/type %)) (= :send-rejected (:reason %)))
                       (:diagnostics @conn-atom)))

             ;; 2. Subsequent `ctl put` with burn 100 succeeds WITHOUT daemon restart/reconnect
             (reset! send-resp-atom {:status 200 :body {"ok" true}})
             (let [resp2 (jvm-light/handle-serve-line!
                          {"cmd" "put"
                           "path" "/test/good-burn.txt"
                           "text" "hello world"
                           "burn" 100}
                          ctx)]
               (is (true? (get resp2 "ok")) (pr-str resp2))
               (is (= [url] (get resp2 "confirmed_replicas")) (pr-str resp2))
               (is (and (= :open (:phase @conn-atom))
                        (true? (:connected? @state-atom))
                        (some #(= "/artifact/v1/blob" (:path %)) @req-log-atom)))
               (is (some #(= "/artifact/v1/pointer" (:path %)) @req-log-atom)))

             ;; 3. Pointer upload HTTP 409 stale-pointer-seq surfaces upstream error detail and keeps :open
             (reset! ptr-resp-atom {:status 409 :body {"ok" false "error" "stale-pointer-seq"}})
             (let [resp3 (jvm-light/handle-serve-line!
                          {"cmd" "put"
                           "path" "/test/stale.txt"
                           "text" "stale"
                           "burn" 100}
                          ctx)
                   diag (get resp3 "diagnose")]
               (is (false? (get resp3 "ok")) (pr-str resp3))
               (is (or (= "stale-pointer-seq" (get resp3 "error"))
                       (str/includes? (pr-str diag) "stale-pointer-seq"))
                   (str "Must surface stale-pointer-seq detail, got: " (pr-str resp3)))
               (is (= :open (:phase @conn-atom)))
               (is (true? (:connected? @state-atom)))))
           (finally
             (.stop ^HttpServer server 0)))))))

;; =============================================================================
;; Section: followup_2d_replication_pinning
;; =============================================================================

(defn- make-hybrid-actor
  "Builds a deterministic Ed25519 + ML-DSA-65 hybrid actor, plus an adversarial CRQC attacker
   sharing the SAME Ed25519 private key (simulating a CRQC break of Ed25519) with a DIFFERENT
   ML-DSA-65 keypair."
  [label]
  (let [ed-kp (crypto/generate-keypair)
        ed-priv (or (:private ed-kp) (:private-key ed-kp))
        dsa-seed-honest (crypto/sha256 (fressian/utf8->bytes (str "2d-pin|dsa-honest|" label)))
        dsa-seed-crqc (crypto/sha256 (fressian/utf8->bytes (str "2d-pin|dsa-crqc|" label)))
        honest-prov (kp/make-hybrid-software-key-provider ed-priv dsa-seed-honest)
        crqc-prov (kp/make-hybrid-software-key-provider ed-priv dsa-seed-crqc)
        ed-spki (kp/pubkey-hex->spki-hex (kp/public-key honest-prov))
        honest-dsa-pk (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key honest-prov)))
        crqc-dsa-pk (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key crqc-prov)))]
    {:ed-spki ed-spki
     :ed-priv ed-priv
     :honest-prov honest-prov
     :crqc-prov crqc-prov
     :honest-dsa-pk honest-dsa-pk
     :crqc-dsa-pk crqc-dsa-pk}))

(defn- make-pinned-light-state
  [subnet auth-spki pinned-dsa-pk]
  (-> (hub-pers/init-light-state {:pubkey auth-spki} {:subnet-id subnet :epoch 500})
      (assoc-in [:subnets subnet :policy :subnet/gate :gate/trusted-mldsa65-pubkeys]
                {auth-spki pinned-dsa-pk})))

(defn- make-test-blob
  [text]
  (data/make-blob (fressian/utf8->bytes text) "text/plain"))

(defn- make-signed-gov-envelope
  [subnet op actor ep body]
  (let [sig (crypto/sign-canonical
             (:ed-priv actor)
             ["bitecho-governance-replicate-v1"
              (str subnet)
              (if (keyword? op) (name op) (str op))
              (str (:ed-spki actor))
              (schema/long0 ep)
              body])]
    {:bitecho/type :governance-replicate
     :subnet-id subnet
     :op op
     :sender (:ed-spki actor)
     :epoch ep
     :body body
     :signature (if (string? sig) sig (basalt/bytes->hex sig))}))

(deftest replication-pointer-verify-ctx-extracts-subnet-and-state-pins-test
  (let [actor (make-hybrid-actor "ctx")
        subnet "bitecho.org/dev"
        st-unpinned (hub-pers/init-light-state {:pubkey (:ed-spki actor)} {:subnet-id subnet})
        st-subnet-pinned (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        st-state-pinned (assoc st-unpinned :trusted-mldsa65-pubkeys {(:ed-spki actor) (:honest-dsa-pk actor)})]
    (is (nil? (hub-wire/replication-pointer-verify-ctx st-unpinned subnet)))
    (let [ctx-sub (hub-wire/replication-pointer-verify-ctx st-subnet-pinned subnet)
          ctx-st (hub-wire/replication-pointer-verify-ctx st-state-pinned subnet)]
      (is (and (true? (:replication-pin-only? ctx-sub))
               (= {(:ed-spki actor) (:honest-dsa-pk actor)} (:trusted-mldsa65-pubkeys ctx-sub))
               (= {(:ed-spki actor) (:honest-dsa-pk actor)} (:trusted-mldsa65-pubkeys ctx-st)))))))

(deftest storage-artifact-capability-replication-pinning-test
  (let [actor (make-hybrid-actor "mesh-rep")
        subnet "bitecho.org/dev"
        st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        blob (make-test-blob "pinned-payload-v1")]
    (doseq [[msg-type path state-key]
            [[:storage-replicate "kv/pinned-key" :storage-pointers]
             [:artifact-replicate "docs/pinned.md" :artifact-pointers]
             [:capability-replicate "cap/pinned-svc" :capabilities]]]
      (let [base-ptr {:pointer/subnet subnet
                      :pointer/path path
                      :pointer/target (:blob/cid blob)
                      :pointer/seq 1
                      :pointer/authority (:ed-spki actor)
                      :pointer/proof {:proof/type :self}}
            honest-ptr (record/sign-pointer-hybrid base-ptr (:honest-prov actor))
            crqc-ptr (record/sign-pointer-hybrid base-ptr (:crqc-prov actor))
            ed-downgrade-ptr (record/sign-pointer (:ed-priv actor) base-ptr)]
        (testing (str (name msg-type) ": CRQC-substituted ML-DSA-65 pointer is REJECTED fail-closed")
          (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                           :subnet-id subnet
                                                           :path path
                                                           :blob blob
                                                           :pointer crqc-ptr}
                                                      (:ed-priv actor))]
            (is (and (nil? (get-in (:state res) [state-key [subnet path]]))
                     (= 1 (get-in (:state res) [:diagnostics :replication-rejected]))
                     (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))
            (is (= "pqc-mldsa65-pk-mismatch" (get (first (hub-common/fx-stdout-events res)) "cause")))))

        (testing (str (name msg-type) ": classical Ed25519 downgrade for pinned authority is REJECTED fail-closed")
          (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                           :subnet-id subnet
                                                           :path path
                                                           :blob blob
                                                           :pointer ed-downgrade-ptr}
                                                      (:ed-priv actor))]
            (is (and (nil? (get-in (:state res) [state-key [subnet path]]))
                     (= 1 (get-in (:state res) [:diagnostics :replication-rejected]))
                     (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))
            (is (= "pqc-downgrade-rejected" (get (first (hub-common/fx-stdout-events res)) "cause")))))

        (testing (str (name msg-type) ": honest pinned ML-DSA-65 hybrid pointer is ACCEPTED and cached")
          (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                           :subnet-id subnet
                                                           :path path
                                                           :blob blob
                                                           :pointer honest-ptr}
                                                      (:ed-priv actor))]
            (is (and (some? (or (get-in (:state res) [state-key [subnet path]])
                                (record/state-resolve-pointer (:state res) subnet path)))
                     (zero? (get-in (:state res) [:diagnostics :replication-rejected] 0))
                     (zero? (get-in (:state res) [:diagnostics :replication-pin-rejected] 0))))))))))

(deftest governance-replication-embedded-pointer-pinning-test
  (let [actor (make-hybrid-actor "gov-rep")
        subnet "bitecho.org/dev"
        st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        blob (make-test-blob "bip-058-body")
        bip-ptr-base {:pointer/subnet subnet
                      :pointer/path "bip/BIP-999"
                      :pointer/target (:blob/cid blob)
                      :pointer/seq 1
                      :pointer/authority (:ed-spki actor)
                      :pointer/proof {:proof/type :self}}
        honest-bip-ptr (record/sign-pointer-hybrid bip-ptr-base (:honest-prov actor))
        crqc-bip-ptr (record/sign-pointer-hybrid bip-ptr-base (:crqc-prov actor))
        bounty-ptr-base (assoc bip-ptr-base :pointer/path "bounty/BNT-999")
        honest-bounty-ptr (record/sign-pointer-hybrid bounty-ptr-base (:honest-prov actor))
        crqc-bounty-ptr (record/sign-pointer-hybrid bounty-ptr-base (:crqc-prov actor))]
    (testing ":governance-replicate :bip-submit rejects CRQC-substituted embedded pointer fail-closed"
      (let [env (make-signed-gov-envelope subnet :bip-submit actor 500
                                          {:bip-id "BIP-999"
                                           :bip {:bip-id "BIP-999" :title "Test"}
                                           :cid (:blob/cid blob)
                                           :blob blob
                                           :pointer crqc-bip-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (and (nil? (get-in (:state res) [:governance :bips [subnet "BIP-999"]]))
                 (nil? (get-in (:state res) [:record-table :records [subnet "bip/BIP-999"]]))
                 (= 1 (get-in (:state res) [:diagnostics :governance-replication-rejected]))
                 (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))
        (is (= "pqc-mldsa65-pk-mismatch" (get (first (hub-common/fx-stdout-events res)) "cause")))))

    (testing ":governance-replicate :bip-submit accepts honest pinned embedded pointer"
      (let [env (make-signed-gov-envelope subnet :bip-submit actor 500
                                          {:bip-id "BIP-999"
                                           :bip {:bip-id "BIP-999" :title "Test"}
                                           :cid (:blob/cid blob)
                                           :blob blob
                                           :pointer honest-bip-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (and (some? (get-in (:state res) [:governance :bips [subnet "BIP-999"]]))
                 (some? (record/state-resolve-pointer (:state res) subnet "bip/BIP-999"))
                 (zero? (get-in (:state res) [:diagnostics :governance-replication-rejected] 0))))))

    (testing ":governance-replicate :bounty-create rejects CRQC-substituted capability-pointer fail-closed"
      (let [env (make-signed-gov-envelope subnet :bounty-create actor 500
                                          {:bounty-id "BNT-999"
                                           :bounty {:bounty-id "BNT-999" :title "Test"}
                                           :capability-cid (:blob/cid blob)
                                           :capability-blob blob
                                           :capability-pointer crqc-bounty-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (and (nil? (get-in (:state res) [:governance :bounties [subnet "BNT-999"]]))
                 (nil? (get-in (:state res) [:capabilities [subnet "bounty/BNT-999"]]))
                 (= 1 (get-in (:state res) [:diagnostics :governance-replication-rejected]))
                 (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))
        (is (= "pqc-mldsa65-pk-mismatch" (get (first (hub-common/fx-stdout-events res)) "cause")))))

    (testing ":governance-replicate :bounty-create accepts honest pinned capability-pointer"
      (let [env (make-signed-gov-envelope subnet :bounty-create actor 500
                                          {:bounty-id "BNT-999"
                                           :bounty {:bounty-id "BNT-999" :title "Test"}
                                           :capability-cid (:blob/cid blob)
                                           :capability-blob blob
                                           :capability-pointer honest-bounty-ptr})
            res (hub-dispatch/handle-wire-payload st0 env (:ed-priv actor))]
        (is (and (some? (get-in (:state res) [:governance :bounties [subnet "BNT-999"]]))
                 (some? (record/state-resolve-capability (:state res) subnet "bounty/BNT-999"))
                 (zero? (get-in (:state res) [:diagnostics :governance-replication-rejected] 0))))))))

(deftest outer-vs-inner-subnet-and-case-normalization-pin-bypass-test
  (let [actor (make-hybrid-actor "m1-bypass")
        subnet "bitecho.org/dev"
        st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
        blob (make-test-blob "m1-bypass-payload")
        path "docs/pinned-m1.md"
        base-ptr {:pointer/subnet subnet
                  :pointer/path path
                  :pointer/target (:blob/cid blob)
                  :pointer/seq 1
                  :pointer/authority (:ed-spki actor)
                  :pointer/proof {:proof/type :self}}
        crqc-ptr (record/sign-pointer-hybrid base-ptr (:crqc-prov actor))]
    (testing "Mixed-case / whitespace outer :subnet-id cannot bypass subnet ML-DSA-65 pin"
      (doseq [msg-type [:storage-replicate :artifact-replicate :capability-replicate]]
        (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                         :subnet-id "  BITECHO.ORG/DEV  "
                                                         :path path
                                                         :blob blob
                                                         :pointer crqc-ptr}
                                                    (:ed-priv actor))]
          (is (and (nil? (get-in (:state res) [:pointers ["  BITECHO.ORG/DEV  " path]]))
                   (= 1 (get-in (:state res) [:diagnostics :replication-rejected]))
                   (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))
          (is (= "pqc-mldsa65-pk-mismatch" (get (first (hub-common/fx-stdout-events res)) "cause"))))))

    (testing "Spoofed unpinned outer :subnet-id carrying pinned inner :pointer/subnet fails closed (pointer-subnet-mismatch)"
      (doseq [msg-type [:storage-replicate :artifact-replicate :capability-replicate]]
        (let [res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                         :subnet-id "unpinned-spoof"
                                                         :path path
                                                         :blob blob
                                                         :pointer crqc-ptr}
                                                    (:ed-priv actor))]
          (is (and (nil? (get-in (:state res) [:pointers ["unpinned-spoof" path]]))
                   (nil? (get-in (:state res) [:storage-pointers ["unpinned-spoof" path]]))
                   (nil? (get-in (:state res) [:artifact-pointers ["unpinned-spoof" path]]))
                   (nil? (get-in (:state res) [:capabilities ["unpinned-spoof" path]]))
                   (= 1 (get-in (:state res) [:diagnostics :replication-rejected]))
                   (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))
          (is (= "pointer-subnet-mismatch" (get (first (hub-common/fx-stdout-events res)) "cause"))))))))

(defspec ^{:doc "Property: Under subnet ML-DSA-65 pinning, CRQC-substituted pointers are ALWAYS rejected across all replication handlers with zero cache mutation."}
  prop-pinned-replication-always-rejects-crqc-substitution
  15
  (prop/for-all [label (gen/not-empty gen/string-alphanumeric)
                 msg-type (gen/elements [:storage-replicate :artifact-replicate :capability-replicate])
                 downgrade? gen/boolean]
                (let [actor (make-hybrid-actor (str "prop-" label))
                      subnet "bitecho.org/dev"
                      path (str "items/" label)
                      st0 (make-pinned-light-state subnet (:ed-spki actor) (:honest-dsa-pk actor))
                      blob (make-test-blob (str "payload-" label))
                      base-ptr {:pointer/subnet subnet
                                :pointer/path path
                                :pointer/target (:blob/cid blob)
                                :pointer/seq 1
                                :pointer/authority (:ed-spki actor)
                                :pointer/proof {:proof/type :self}}
                      bad-ptr (if downgrade?
                                (record/sign-pointer (:ed-priv actor) base-ptr)
                                (record/sign-pointer-hybrid base-ptr (:crqc-prov actor)))
                      res (hub-dispatch/handle-wire-payload st0 {:bitecho/type msg-type
                                                                 :subnet-id subnet
                                                                 :path path
                                                                 :blob blob
                                                                 :pointer bad-ptr}
                                                            (:ed-priv actor))]
                  (and (nil? (get-in (:state res) [:pointers [subnet path]]))
                       (nil? (get-in (:state res) [:storage-pointers [subnet path]]))
                       (nil? (get-in (:state res) [:artifact-pointers [subnet path]]))
                       (nil? (get-in (:state res) [:capabilities [subnet path]]))
                       (= 1 (get-in (:state res) [:diagnostics :replication-rejected]))
                       (= 1 (get-in (:state res) [:diagnostics :replication-pin-rejected]))))))

;; =============================================================================
;; Section: followup_artifact_put_stale_seq_sync
;; =============================================================================

(defn- make-node
  [seed & [{:keys [subnet-id epoch]
            :or {subnet-id "bitecho.org/dev"
                 epoch 10}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (fressian/bytes->hex (:public kp))
        st (hub-pers/init-light-state {:pubkey pub}
                                      {:subnet-id subnet-id
                                       :subscribed-subnets #{subnet-id}
                                       :epoch epoch})]
    {:pubkey pub :pubkey-hex pub :privkey (:private kp) :privkey-bytes (:private kp) :state st}))

(defn- make-signed-artifact
  [pub-node subnet path seq-num content & [{:keys [media-type leader-term]
                                            :or {media-type "text/plain"
                                                 leader-term 1}}]]
  (let [bs (fressian/utf8->bytes content)
        blob (data/make-blob bs media-type)
        cid (:blob/cid blob)
        ptr (record/sign-pointer
             (:privkey pub-node)
             {:pointer/subnet subnet
              :pointer/path path
              :pointer/seq (long seq-num)
              :pointer/leader-term (long leader-term)
              :pointer/target cid
              :pointer/authority (:pubkey pub-node)
              :pointer/timestamp (+ 1798000000000 (long (* 1000 seq-num)))
              :pointer/proof {:proof/type :self}})]
    {:bytes bs :blob blob :cid cid :pointer ptr}))

(defn- assert-prop-ok!
  [prop-name num-tests prop-val]
  (let [res (tc/quick-check num-tests prop-val)]
    (is (true? (:pass? res)) (str prop-name " failed: " (pr-str res)))))

;; =============================================================================
;; 1. Pure Sans-IO `plan-artifact-get-pointer-sync`
;; =============================================================================

(deftest prop-plan-artifact-get-pointer-sync-test
  (testing "Generative (Rule 1): plan-artifact-get-pointer-sync classifies cid/invalid, no-relay, local-only, explicit-sync, and default-sync"
    (assert-prop-ok!
     "plan-artifact-get-pointer-sync"
     40
     (prop/for-all [has-relay? gen/boolean
                    target-kind (gen/elements [:cid-only :both :neither :path-only])
                    flag-mode (gen/elements [:default :sync-true :sync-false :local-only :no-sync :local-only-and-sync])
                    key-style (gen/elements [:string-snake :string-kebab :keyword])]
                   (let [st {:subnet-id "bitecho.org/dev"}
                         cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                         base-cmd (case target-kind
                                    :cid-only {"cid" cid}
                                    :both {"cid" cid "path" "docs/a.md"}
                                    :neither {}
                                    :path-only {"path" "/docs/a.md"})
                         cmd (case [flag-mode key-style]
                               [:default :string-snake] base-cmd
                               [:default :string-kebab] base-cmd
                               [:default :keyword] base-cmd
                               [:sync-true :string-snake] (assoc base-cmd "sync" true)
                               [:sync-true :string-kebab] (assoc base-cmd "sync" true)
                               [:sync-true :keyword] (assoc base-cmd :sync true)
                               [:sync-false :string-snake] (assoc base-cmd "sync" false)
                               [:sync-false :string-kebab] (assoc base-cmd "sync" false)
                               [:sync-false :keyword] (assoc base-cmd :sync false)
                               [:local-only :string-snake] (assoc base-cmd "local_only" true)
                               [:local-only :string-kebab] (assoc base-cmd "local-only" true)
                               [:local-only :keyword] (assoc base-cmd :local-only true)
                               [:no-sync :string-snake] (assoc base-cmd "no_sync" true)
                               [:no-sync :string-kebab] (assoc base-cmd "no-sync" true)
                               [:no-sync :keyword] (assoc base-cmd :no-sync true)
                               [:local-only-and-sync :string-snake] (assoc base-cmd "local_only" true "sync" true)
                               [:local-only-and-sync :string-kebab] (assoc base-cmd "local-only" true "sync" true)
                               [:local-only-and-sync :keyword] (assoc base-cmd :local-only true :sync true))
                         plan (hub-storage/plan-artifact-get-pointer-sync st cmd has-relay?)]
                     (cond
                       (not= target-kind :path-only)
                       (= {:sync-pointer? false :fail-closed? false :mode :cid-or-invalid} plan)

                       (not has-relay?)
                       (= {:sync-pointer? false :fail-closed? false :mode :no-relay} plan)

                       (contains? #{:local-only :no-sync :sync-false :local-only-and-sync} flag-mode)
                       (= {:sync-pointer? false :fail-closed? false :mode :local-only} plan)

                       (= :sync-true flag-mode)
                       (= {:sync-pointer? true :fail-closed? true :mode :explicit-sync} plan)

                       :else
                       (= {:sync-pointer? true :fail-closed? false :mode :default-sync} plan)))))))

;; =============================================================================
;; 2. Pure Sans-IO `extract-verified-remote-pointer-seq`
;; =============================================================================

(deftest prop-extract-verified-remote-pointer-seq-test
  (testing "Generative (Rule 1): extract-verified-remote-pointer-seq accepts only verified signed pointers and rejects unsigned/tampered/mismatched ones"
    (assert-prop-ok!
     "extract-verified-remote-pointer-seq"
     30
     (prop/for-all [seq-n (gen/choose 1 500)
                    sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra"])
                    idx (gen/choose 1 50)]
                   (let [pub (make-node (str "ext-pub-" idx) {:subnet-id sub})
                         path (str "plans/item-" idx ".edn")
                         art (make-signed-artifact pub sub path seq-n (str "payload-" seq-n))
                         ptr (:pointer art)
                         ok-res (hub-storage/extract-verified-remote-pointer-seq ptr sub (str "/" path))
                         seq0-res (hub-storage/extract-verified-remote-pointer-seq (:pointer (make-signed-artifact pub sub path 0 "payload-0")) sub path)
                         unsigned-res (hub-storage/extract-verified-remote-pointer-seq {"path" path "subnet" sub "seq" 999} sub path)
                         tampered-sig (hub-storage/extract-verified-remote-pointer-seq (assoc ptr :pointer/sig "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000") sub path)
                         tampered-seq (hub-storage/extract-verified-remote-pointer-seq (assoc ptr :pointer/seq (inc seq-n)) sub path)
                         wrong-sub (hub-storage/extract-verified-remote-pointer-seq ptr "bitecho.org/other" path)
                         wrong-path (hub-storage/extract-verified-remote-pointer-seq ptr sub "plans/other.edn")
                         nil-res (hub-storage/extract-verified-remote-pointer-seq nil sub path)]
                     (and (true? (:ok? ok-res))
                          (true? (:found? ok-res))
                          (= (long seq-n) (:seq ok-res))
                          (map? (:pointer ok-res))
                          (false? (:ok? seq0-res))
                          (false? (:ok? unsigned-res))
                          (false? (:ok? tampered-sig))
                          (false? (:ok? tampered-seq))
                          (false? (:ok? wrong-sub))
                          (false? (:ok? wrong-path))
                          (false? (:ok? nil-res))))))))

;; =============================================================================
;; 3. Pure Sans-IO `merge-artifact-put-remote-seq`
;; =============================================================================

(deftest prop-merge-artifact-put-remote-seq-test
  (testing "Generative (Rule 1): merge-artifact-put-remote-seq preserves monotonic local floor, raises min_remote_seq, never resets on 404/error, and emits Rule 5 diagnostics"
    (assert-prop-ok!
     "merge-artifact-put-remote-seq"
     40
     (prop/for-all [min-seq (gen/choose 0 20)
                    ptr-seq (gen/choose 0 20)
                    tomb-seq (gen/choose 0 20)
                    existing-rem (gen/choose 0 20)
                    outcome (gen/elements [:found :not-found :failed])
                    remote-seq (gen/choose 0 40)]
                   (let [pub (make-node "merge-pub")
                         sub "bitecho.org/dev"
                         path "docs/spec.md"
                         st0 (cond-> (:state pub)
                               (pos? min-seq) (assoc-in [:artifact-min-seqs [sub path]] min-seq)
                               (pos? ptr-seq) (assoc-in [:artifact-pointers [sub path]] {:pointer/seq ptr-seq})
                               (pos? tomb-seq) (assoc-in [:artifact-tombstones [sub path]] {:pointer/seq tomb-seq}))
                         local-prev (max min-seq ptr-seq tomb-seq)
                         cmd0 (cond-> {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "hello"}
                                (pos? existing-rem) (assoc "min_remote_seq" existing-rem))
                         lookup-res (case outcome
                                      :found {:ok? true :found? true :seq remote-seq}
                                      :not-found {:ok? true :found? false :seq 0}
                                      :failed {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status 503})
                         merged (hub-storage/merge-artifact-put-remote-seq st0 sub path cmd0 lookup-res)
                         prep (hub-dispatch/prepare-artifact-put (:state merged) (:cmd-map merged) (:privkey pub) sub)
                         expected-floor (case outcome
                                          :found (max local-prev existing-rem remote-seq)
                                          :not-found (max local-prev existing-rem)
                                          :failed (max local-prev existing-rem))]
                     (and (true? (:ok? prep))
                          (= (inc expected-floor) (get-in prep [:publish-intent :seq]))
                          (case outcome
                            :found
                            (and (true? (:ok? merged))
                                 (= (max existing-rem remote-seq) (get (:cmd-map merged) "min_remote_seq"))
                                 (if (> remote-seq local-prev)
                                   (and (= 1 (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-synced]))
                                        (= :artifact-put-remote-seq-synced (get-in merged [:diagnose :reason])))
                                   (and (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-synced]) 0)))
                                        (nil? (:diagnose merged))))
                                 (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-lookup-failed]) 0))))

                            :not-found
                            (and (true? (:ok? merged))
                                 (= (get cmd0 "min_remote_seq") (get (:cmd-map merged) "min_remote_seq"))
                                 (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-synced]) 0)))
                                 (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-lookup-failed]) 0)))
                                 (nil? (:diagnose merged)))

                            :failed
                            (and (false? (:ok? merged))
                                 (= (get cmd0 "min_remote_seq") (get (:cmd-map merged) "min_remote_seq"))
                                 (= 1 (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-lookup-failed]))
                                 (= :artifact-put-remote-seq-lookup-failed (get-in merged [:diagnose :reason]))))))))))

;; =============================================================================
;; 4. CLI Flags & Rule 6 Inventory (`--no-sync` and `--local-only`)
;; =============================================================================

(deftest cli-artifact-get-no-sync-and-local-only-flags-test
  (testing "Rule 6: --no-sync and --local-only are in known-command-flags, pass ctl validation, and parse on artifact-get & get"
    (let [flags (set cli/known-command-flags)]
      (is (and (contains? flags "--no-sync")
               (contains? flags "--local-only")
               (contains? schema/ctl-allowed-flags-set "--no-sync")))
      (is (contains? schema/ctl-allowed-flags-set "--local-only")))
    (doseq [verb ["artifact-get" "get"]]
      (let [v-no-sync (cli/validate-ctl-flags verb [] ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--no-sync"])
            v-local (cli/validate-ctl-flags verb [] ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--local-only"])
            m-no-sync (cli/build-cmd-map verb ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--no-sync"])
            m-local (cli/build-cmd-map verb ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--local-only"])
            m-def (cli/build-cmd-map verb ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md"])]
        (is (true? (:ok? v-no-sync)) (str verb " --no-sync validation"))
        (is (true? (:ok? v-local)) (str verb " --local-only validation"))
        (is (and (= "artifact-get" (get m-no-sync "cmd"))
                 (true? (get m-no-sync "no_sync"))
                 (true? (get m-local "local_only"))
                 (= :local-only (:mode (hub-storage/plan-artifact-get-pointer-sync {} m-no-sync true)))
                 (= :local-only (:mode (hub-storage/plan-artifact-get-pointer-sync {} m-local true)))))
        (is (= :default-sync (:mode (hub-storage/plan-artifact-get-pointer-sync {} m-def true))))))))

;; =============================================================================
;; 5. Shared Shell (`enrich-artifact-cmd-map` + Daemon & One-Shot `:artifact-put-net?`)
;; =============================================================================

(deftest shared-shell-enrich-and-artifact-put-pre-flight-seq-sync-test
  (testing "enrich-artifact-cmd-map passes subnet_id to 3-arg fetch-relay-pointer-seq for artifact-put & artifact-revoke while preserving 2-arg mocks"
    (let [calls-3 (atom [])
          calls-2 (atom [])
          io-3 {:fetch-relay-pointer-seq (fn [r p s] (swap! calls-3 conj [r p s]) 11)}
          io-2 {:fetch-relay-pointer-seq (fn [r p] (swap! calls-2 conj [r p]) 7)}
          e-put (cli/enrich-artifact-cmd-map
                 "artifact-put"
                 {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "plans/a.md" "text" "hi"}
                 "https://ns1.bitecho.org/relay/v1"
                 io-3)
          e-rev (cli/enrich-artifact-cmd-map
                 "artifact-revoke"
                 {"cmd" "artifact-revoke" "subnet_id" "bitecho.org/team" "path" "plans/b.md"}
                 "https://ns1.bitecho.org/relay/v1"
                 io-3)
          e-2arg (cli/enrich-artifact-cmd-map
                  "put"
                  {"cmd" "put" "subnet_id" "bitecho.org/dev" "path" "plans/c.md" "text" "hi"}
                  "https://ns1.bitecho.org/relay/v1"
                  io-2)]
      (is (and (= 11 (get e-put "min_remote_seq"))
               (= 11 (get e-rev "min_remote_seq"))
               (= [["https://ns1.bitecho.org/relay/v1" "plans/a.md" "bitecho.org/dev"]
                   ["https://ns1.bitecho.org/relay/v1" "plans/b.md" "bitecho.org/team"]]
                  @calls-3)
               (= 7 (get e-2arg "min_remote_seq"))
               (= [["https://ns1.bitecho.org/relay/v1" "plans/c.md"]] @calls-2)))))

  (testing "Daemon handle-serve-line! pre-flight syncs remote pointer seq before prepare-artifact-put (sync, 404, failure, explicit-seq)"
    (let [node (make-node "daemon-put-sync")
          sub "bitecho.org/dev"
          path "docs/live.md"
          st-init (assoc-in (:state node) [:artifact-min-seqs [sub path]] 2)
          state-atom (atom st-init)
          conn-atom (atom {:phase :connected :generation 1})
          fetch-calls (atom [])
          posted (atom [])
          diags (atom [])
          lookup-reply (atom {:ok? true :found? true :seq 7})
          io {:emit! (fn [_] nil)
              :on-diagnose! (fn [d] (swap! diags conj d))
              :parse-json (fn [_] nil)
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
              :connection-live? (fn [_ _] true)
              :sync-conn-diagnostics! (fn [_ _] nil)
              :save-state-async! (fn [_ _] nil)
              :apply-conn-event! (fn [_ _ _] nil)
              :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))
              :fetch-remote-pointer-seq! (fn [r s p cb]
                                           (swap! fetch-calls conj [r s p])
                                           (cb @lookup-reply))
              :post-artifact! (fn [_r _v intent cb]
                                (swap! posted conj intent)
                                (cb {:ok? true :storage-rpc? true :transport :http :confirmed-replicas ["https://ns1.bitecho.org"]}))}
          ctx {:state-atom state-atom
               :conn-atom conn-atom
               :identity {:pubkey (:pubkey node) :pubkey-hex (:pubkey node) :privkey-bytes (:privkey node)}
               :bootstrap {:relay-url "https://ns1.bitecho.org"}
               :conn-opts {}}]
      ;; 1. Remote seq 7 > local 2 -> bumps seq to 8 and increments :artifact-put-remote-seq-synced
      (let [resp1 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v8"}
                   ctx io)]
        (is (true? (get resp1 "ok")) (pr-str resp1))
        (is (and (= 8 (get resp1 "seq"))
                 (= 8 (get-in (last @posted) [:pointer :pointer/seq]))
                 (= [["https://ns1.bitecho.org" sub path]] @fetch-calls)
                 (= 1 (get-in @state-atom [:diagnostics :artifact-put-remote-seq-synced]))))
        (is (some #(= :artifact-put-remote-seq-synced (:reason %)) @diags)))

      ;; 2. Clean 404 preserves local floor (now 8) -> signs seq 9, zero lookup-failed diagnostics
      (reset! lookup-reply {:ok? true :found? false :seq 0})
      (let [resp2 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v9"}
                   ctx io)]
        (is (true? (get resp2 "ok")) (pr-str resp2))
        (is (= 9 (get resp2 "seq")))
        (is (zero? (schema/long0 (get-in @state-atom [:diagnostics :artifact-put-remote-seq-lookup-failed])))))

      ;; 3. Remote lookup failure increments :artifact-put-remote-seq-lookup-failed and preserves local floor (now 9 -> 10)
      (reset! lookup-reply {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status 503})
      (let [resp3 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v10"}
                   ctx io)]
        (is (true? (get resp3 "ok")) (pr-str resp3))
        (is (and (= 10 (get resp3 "seq"))
                 (= 1 (get-in @state-atom [:diagnostics :artifact-put-remote-seq-lookup-failed]))
                 (some #(= :artifact-put-remote-seq-lookup-failed (:reason %)) @diags))))

      ;; 4. Explicit --seq skips pre-flight remote lookup
      (let [calls-before (count @fetch-calls)
            resp4 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v15" "seq" 15}
                   ctx io)]
        (is (true? (get resp4 "ok")) (pr-str resp4))
        (is (= 15 (get resp4 "seq")))
        (is (= calls-before (count @fetch-calls))))))

  (testing "One-shot run-one-shot! pre-flight syncs remote pointer seq before prepare-artifact-put"
    (let [node (make-node "oneshot-put-sync")
          sub "bitecho.org/dev"
          path "docs/oneshot.md"
          st-init (assoc-in (:state node) [:artifact-min-seqs [sub path]] 1)
          state-atom-holder (atom nil)
          emitted (atom nil)
          fetch-calls (atom [])
          io {:emit! (fn [r] (reset! emitted r))
              :emit-stderr! (fn [_] nil)
              :on-diagnose! (fn [_] nil)
              :finish-exit! (fn [_ _] nil)
              :try-delegate! (fn [_ _ _ cb] (cb nil))
              :state-file-path (fn [sd] (str sd "/state.fressian"))
              :load-identity! (fn [_ _] {:pubkey (:pubkey node) :pubkey-hex (:pubkey node) :privkey-bytes (:privkey node)})
              :load-bootstrap! (fn [_ cb] (cb {:ok? true :descriptor {:relay-url "https://ns1.bitecho.org"}}))
              :load-state! (fn [_ _] st-init)
              :apply-startup-diagnostics! (fn [st _] st)
              :save-state! (fn [_ _] nil)
              :save-state-async! (fn [_ _] nil)
              :make-state-atom (fn [s] (let [a (atom s)] (reset! state-atom-holder a) a))
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
              :fetch-remote-pointer-seq! (fn [r s p cb]
                                           (swap! fetch-calls conj [r s p])
                                           (cb {:ok? true :found? true :seq 9}))
              :post-artifact! (fn [_r _v _intent cb]
                                (cb {:ok? true :storage-rpc? true :transport :http :confirmed-replicas ["https://ns1.bitecho.org"]}))}]
      (ln-shared/run-one-shot!
       {:verb "artifact-put"
        :state-dir "/tmp/oneshot-sync-test"
        :relay-url "https://ns1.bitecho.org"
        :cmd-map {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v10"}}
       io)
      (is (true? (get @emitted "ok")) (pr-str @emitted))
      (is (and (= 10 (get @emitted "seq"))
               (= [["https://ns1.bitecho.org" sub path]] @fetch-calls)
               (= 1 (get-in @@state-atom-holder [:diagnostics :artifact-put-remote-seq-synced])))))))

;; =============================================================================
;; 6. JVM Parity: `artifact-get` Default Sync & Authenticated `:fetch-remote-pointer-seq!`
;; =============================================================================

#?(:clj
   (deftest jvm-artifact-get-default-sync-and-authenticated-pointer-seq-test
     (testing "JVM maybe-hydrate-state-for-read! syncs mutable --path by default, honors --local-only/--no-sync, falls back with Rule 5 diagnostic, and keeps --sync fail-closed"
       (let [pub (make-node "jvm-get-sync-pub")
             sub "bitecho.org/dev"
             path "docs/mutable.md"
             a2 (make-signed-artifact pub sub path 2 "version-2")
             a5 (make-signed-artifact pub sub path 5 "version-5")
             a1 (make-signed-artifact pub sub path 1 "version-1")
             remote-mode (atom {:status 200 :ptr (:pointer a5) :blobs {(:cid a5) (:bytes a5) (:cid a2) (:bytes a2)}})
             ptr-hits (atom 0)
             read-sig-seen (atom [])
             srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress srv))
             base-url (str "http://127.0.0.1:" port)
             tmp-dir (Files/createTempDirectory "followup-art-sync-" (into-array FileAttribute []))]
         (try
           (.createContext
            srv "/artifact/v1/pointer"
            (reify HttpHandler
              (handle [_ ex]
                (swap! ptr-hits inc)
                (when-let [sig (.getFirst (.getRequestHeaders ex) "X-Bitecho-Read-Sig")]
                  (swap! read-sig-seen conj sig))
                (let [{:keys [status ptr raw-body]} @remote-mode
                      body-bytes (.getBytes (or raw-body
                                                (if ptr (pr-str {:ok true :pointer ptr}) "{\"ok\":false,\"error\":\"not-found\"}"))
                                            StandardCharsets/UTF_8)]
                  (.add (.getResponseHeaders ex) "Content-Type" "application/edn; charset=utf-8")
                  (.sendResponseHeaders ex (int status) (long (alength body-bytes)))
                  (with-open [os (.getResponseBody ex)] (.write os body-bytes))))))
           (.createContext
            srv "/artifact/v1/blob/"
            (reify HttpHandler
              (handle [_ ex]
                (let [cid (last (str/split (.getPath (.getRequestURI ex)) #"/"))
                      bs (get-in @remote-mode [:blobs cid])]
                  (if bs
                    (do
                      (.sendResponseHeaders ex 200 (long (alength ^bytes bs)))
                      (with-open [os (.getResponseBody ex)] (.write os ^bytes bs)))
                    (do
                      (.sendResponseHeaders ex 404 0)
                      (.close (.getResponseBody ex))))
                  nil))))
           (.start srv)

           ;; Warm cache starts at seq 2
           (let [st0 (-> (:state pub)
                         (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer a2) (:bytes a2))
                         :state)
                 sa (atom st0)
                 rpc-opts {:pubkey-hex (:pubkey pub) :privkey-bytes (:privkey pub)}]
             ;; 1. --local-only and --no-sync skip remote pointer fetch and keep seq 2
             (let [hits0 @ptr-hits
                   h-local (jvm-light/maybe-hydrate-state-for-read!
                            (.toString tmp-dir) sa "artifact-get"
                            {"cmd" "artifact-get" "subnet_id" sub "path" path "local_only" true}
                            [base-url] rpc-opts)
                   h-nosync (jvm-light/maybe-hydrate-state-for-read!
                             (.toString tmp-dir) sa "artifact-get"
                             {"cmd" "artifact-get" "subnet_id" sub "path" path "no_sync" true}
                             [base-url] rpc-opts)]
               (is (= hits0 @ptr-hits) "--local-only and --no-sync must not hit remote pointer endpoint")
               (is (= 2 (:pointer/seq (record/state-resolve-pointer h-local sub path))))
               (is (= 2 (:pointer/seq (record/state-resolve-pointer h-nosync sub path)))))

             ;; 2. Default mutable --path (no --sync) syncs remote seq 5 automatically
             (let [h-def (jvm-light/maybe-hydrate-state-for-read!
                          (.toString tmp-dir) sa "artifact-get"
                          {"cmd" "artifact-get" "subnet_id" sub "path" path}
                          [base-url] rpc-opts)]
               (is (and (pos? @ptr-hits)
                        (= 5 (:pointer/seq (record/state-resolve-pointer h-def sub path)))
                        (some? (get-in h-def [:artifact-blobs (:cid a5)]))))
               (is (true? (:bitecho/sync-completed? (meta h-def)))))

             ;; 3. Stale remote pointer (seq 1 < local seq 5) preserves local seq 5 and counts :stale-remote-pointer-ignored
             (swap! remote-mode assoc :status 200 :ptr (:pointer a1))
             (let [h-stale (jvm-light/maybe-hydrate-state-for-read!
                            (.toString tmp-dir) sa "artifact-get"
                            {"cmd" "artifact-get" "subnet_id" sub "path" path}
                            [base-url] rpc-opts)]
               (is (= 5 (:pointer/seq (record/state-resolve-pointer h-stale sub path))))
               (is (= 1 (get-in @sa [:diagnostics :stale-remote-pointer-ignored]))))

             ;; 4. Default sync offline/500 falls back to cached seq 5 and increments :artifact-get-pointer-sync-fallback
             (swap! remote-mode assoc :status 503 :ptr nil)
             (let [h-fb (jvm-light/maybe-hydrate-state-for-read!
                         (.toString tmp-dir) sa "artifact-get"
                         {"cmd" "artifact-get" "subnet_id" sub "path" path}
                         [base-url] rpc-opts)]
               (is (and (= 5 (:pointer/seq (record/state-resolve-pointer h-fb sub path)))
                        (= 1 (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback]))
                        (true? (:bitecho/sync-completed? (meta h-fb))))))

             ;; 5. Explicit --sync offline/500 stays fail-closed (no fallback counter bump, no :bitecho/sync-completed?)
             (let [fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])
                   h-exp (jvm-light/maybe-hydrate-state-for-read!
                          (.toString tmp-dir) sa "artifact-get"
                          {"cmd" "artifact-get" "subnet_id" sub "path" path "sync" true}
                          [base-url] rpc-opts)]
               (is (= fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])))
               (is (not (:bitecho/sync-completed? (meta h-exp)))))

             ;; 6. JVM fetch-relay-pointer-seq-result: authenticated GET /artifact/v1/pointer fallback, 404, 403, tampered sig
             (reset! read-sig-seen [])
             (swap! remote-mode assoc :status 200 :ptr (:pointer a5) :raw-body nil)
             (let [r-ok (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (and (true? (:ok? r-ok)) (pr-str r-ok)
                        (true? (:found? r-ok))
                        (= 5 (:seq r-ok))))
               (is (seq @read-sig-seen) "Fallback GET /artifact/v1/pointer must include X-Bitecho-Read-Sig header"))

             (swap! remote-mode assoc :status 404 :ptr nil :raw-body nil)
             (let [r-404 (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (true? (:ok? r-404)) (pr-str r-404))
               (is (false? (:found? r-404)))
               (is (= 0 (:seq r-404))))

             (swap! remote-mode assoc :status 403 :ptr nil :raw-body nil)
             (let [r-403 (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (false? (:ok? r-403)))
               (is (= 403 (:status r-403))))

             (swap! remote-mode assoc :status 200 :ptr nil :raw-body (json/write-str {"seq" 99 "path" path "subnet" sub}))
             (let [r-unsigned (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (false? (:ok? r-unsigned)) "Unsigned pointer seq must fail closed"))

             ;; 7. JVM fetch-relay-pointer-seq-result prefers authenticated Storage RPC :pointer-get first
             (let [hits-before @ptr-hits]
               (with-redefs [ln-shared/storage-rpc-pointer-get!
                             (fn [_sa _req _opts _io on-done]
                               (on-done {:ok? true :transport :http :data {:pointer (:pointer a5)}}))]
                 (let [r-rpc (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
                   (is (and (true? (:ok? r-rpc))
                            (true? (:found? r-rpc))
                            (= 5 (:seq r-rpc))))
                   (is (= hits-before @ptr-hits) "Must not hit HTTP fallback when Storage RPC succeeds")))
               (with-redefs [ln-shared/storage-rpc-pointer-get!
                             (fn [_sa _req _opts _io on-done]
                               (on-done {:ok? false :transport :http :error :not-found}))]
                 (let [r-nf (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
                   (is (and (true? (:ok? r-nf))
                            (false? (:found? r-nf))
                            (= 0 (:seq r-nf))))
                   (is (= hits-before @ptr-hits) "Clean RPC :not-found must not hit HTTP fallback")))
               (with-redefs [ln-shared/storage-rpc-pointer-get!
                             (fn [_sa _req _opts _io on-done]
                               (on-done {:ok? true :transport :http :data {:pointer (assoc (:pointer a5) :pointer/seq 999)}}))]
                 (let [r-tamp (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
                   (is (false? (:ok? r-tamp)))
                   (is (= hits-before @ptr-hits) "Tampered RPC pointer must fail closed without HTTP fallback")))))
           (finally
             (.stop srv 0)
             (doseq [f (reverse (file-seq (.toFile tmp-dir)))]
               (.delete f))))))))

;; =============================================================================
;; 7. Node.js Parity: `hydrate-artifact-get-async!` & `fetch-remote-pointer-seq-async!`
;; =============================================================================

#?(:cljs
   (deftest node-artifact-get-default-sync-and-authenticated-pointer-seq-test
     (testing "Node hydrate-artifact-get-async! syncs mutable --path by default, honors --local-only/--no-sync, falls back with Rule 5 diagnostic, and keeps --sync fail-closed"
       (let [pub (make-node "node-get-sync-pub")
             sub "bitecho.org/dev"
             path "docs/mutable.md"
             a2 (make-signed-artifact pub sub path 2 "node-v2")
             a5 (make-signed-artifact pub sub path 5 "node-v5")
             a1 (make-signed-artifact pub sub path 1 "node-v1")
             st0 (-> (:state pub)
                     (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer a2) (:bytes a2))
                     :state)
             sa (atom st0)
             opts {:pubkey-hex (:pubkey pub) :privkey-bytes (:privkey pub)}
             rpc-ptr-reply (atom {:ok? true :data {:pointer (:pointer a5)}})
             rpc-blob-map (atom {(:cid a5) (:bytes a5) (:cid a2) (:bytes a2)})
             rpc-ptr-calls (atom 0)
             legacy-ptr-calls (atom 0)]
         (with-redefs [ln-shared/storage-rpc-pointer-get!
                       (fn [_sa _req _opts _io on-done]
                         (swap! rpc-ptr-calls inc)
                         (on-done @rpc-ptr-reply))
                       ln-shared/storage-rpc-get-blob!
                       (fn [_sa {:keys [cid]} _opts _io on-done]
                         (if-let [bs (get @rpc-blob-map cid)]
                           (on-done {:ok? true :bytes bs})
                           (on-done {:ok? false :error :not-found})))
                       node-main/node-http-get-string-signed!
                       (fn [_sa _url _timeout _auth-ctx cb]
                         (swap! legacy-ptr-calls inc)
                         (cb nil))]
           ;; 1. --local-only and --no-sync skip remote pointer fetch
           (let [r-local (atom nil)
                 r-nosync (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path "local_only" true}
              "https://ns1.bitecho.org" opts #(reset! r-local %))
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path "no_sync" true}
              "https://ns1.bitecho.org" opts #(reset! r-nosync %))
             (is (and (zero? @rpc-ptr-calls)
                      (= 2 (:pointer/seq (record/state-resolve-pointer @r-local sub path)))
                      (= 2 (:pointer/seq (record/state-resolve-pointer @r-nosync sub path))))))

           ;; 2. Default mutable --path (no --sync) syncs remote seq 5
           (let [r-def (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path}
              "https://ns1.bitecho.org" opts #(reset! r-def %))
             (is (and (= 1 @rpc-ptr-calls)
                      (= 5 (:pointer/seq (record/state-resolve-pointer @r-def sub path)))
                      (some? (get-in @r-def [:artifact-blobs (:cid a5)]))))
             (is (true? (:bitecho/sync-completed? (meta @r-def)))))

           ;; 3. Stale remote pointer (seq 1 < local seq 5) preserves local seq 5
           (reset! rpc-ptr-reply {:ok? true :data {:pointer (:pointer a1)}})
           (let [r-stale (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path}
              "https://ns1.bitecho.org" opts #(reset! r-stale %))
             (is (= 5 (:pointer/seq (record/state-resolve-pointer @r-stale sub path))))
             (is (= 1 (get-in @sa [:diagnostics :stale-remote-pointer-ignored]))))

           ;; 4. Default sync failure falls back to cached seq 5 & increments :artifact-get-pointer-sync-fallback
           (reset! rpc-ptr-reply {:ok? false :error :rpc-transport-failed})
           (let [r-fb (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path}
              "https://ns1.bitecho.org" opts #(reset! r-fb %))
             (is (and (= 5 (:pointer/seq (record/state-resolve-pointer @r-fb sub path)))
                      (= 1 (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback]))
                      (true? (:bitecho/sync-completed? (meta @r-fb))))))

           ;; 5. Explicit --sync failure does NOT increment fallback or set :bitecho/sync-completed?
           (let [fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])
                 r-exp (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path "sync" true}
              "https://ns1.bitecho.org" opts #(reset! r-exp %))
             (is (= fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])))
             (is (not (:bitecho/sync-completed? (meta @r-exp))))))))

     (testing "Node fetch-remote-pointer-seq-async! prefers Storage RPC :pointer-get, verifies signature fail-closed, distinguishes 404 vs errors, and attaches read-auth on HTTP fallback"
       (let [pub (make-node "node-seq-pub")
             sub "bitecho.org/dev"
             path "docs/seq.md"
             a7 (make-signed-artifact pub sub path 7 "v7")
             sa (atom (:state pub))
             ident {:pubkey-hex (:pubkey pub) :privkey-bytes (:privkey pub)}
             rpc-reply (atom {:ok? true :data {:pointer (:pointer a7)}})
             http-reply (atom {:ok? false :status 404})
             seen-http (atom [])]
         (with-redefs [ln-shared/storage-rpc-pointer-get!
                       (fn [_sa _req _opts _io on-done]
                         (on-done @rpc-reply))
                       node-main/http-get-bytes!
                       (fn [url _proxy _timeout extra-opts cb]
                         (swap! seen-http conj {:url url :headers (:headers extra-opts)})
                         (cb @http-reply))]
           ;; 1. RPC verified pointer -> {:ok? true :found? true :seq 7}
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (and (true? (:ok? @out))
                      (true? (:found? @out))
                      (= 7 (:seq @out))))
             (is (empty? @seen-http)))

           ;; 2. RPC clean :not-found -> {:ok? true :found? false :seq 0} without HTTP fallback
           (reset! rpc-reply {:ok? false :error :not-found})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (and (true? (:ok? @out))
                      (false? (:found? @out))
                      (= 0 (:seq @out))))
             (is (empty? @seen-http)))

           ;; 3. RPC tampered pointer fails closed immediately (no HTTP fallback)
           (reset! rpc-reply {:ok? true :data {:pointer (assoc (:pointer a7) :pointer/seq 999)}})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (false? (:ok? @out)))
             (is (empty? @seen-http)))

           ;; 4. RPC unavailable -> authenticated GET /artifact/v1/pointer fallback (404 -> clean not-found)
           (reset! rpc-reply {:ok? false :error :rpc-transport-failed})
           (reset! http-reply {:ok? false :status 404})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (and (true? (:ok? @out))
                      (false? (:found? @out))
                      (= 0 (:seq @out))
                      (= 1 (count @seen-http))
                      (str/includes? (:url (first @seen-http)) "/artifact/v1/pointer?")
                      (not (str/includes? (:url (first @seen-http)) "/artifact/v1/list"))))
             (is (some? (get-in (first @seen-http) [:headers "X-Bitecho-Read-Sig"]))))

           ;; 5. HTTP fallback 200 signed pointer -> verified seq 7
           (reset! http-reply {:ok? true :status 200 :bytes (fressian/utf8->bytes (pr-str {:ok true :pointer (:pointer a7)}))})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (and (true? (:ok? @out))
                      (true? (:found? @out))
                      (= 7 (:seq @out)))))

           ;; 6. HTTP fallback 403 -> fail-closed {:ok? false :status 403}
           (reset! http-reply {:ok? false :status 403})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (false? (:ok? @out)))
             (is (= 403 (:status @out)))))))))

;; =============================================================================
;; Section: followup_lumen0173_dac_id_collision
;; =============================================================================

(defn- make-deterministic-ed-actor
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "lumen0173|" label)))
        kp (crypto/generate-keypair seed)
        spki-hex (basalt/bytes->hex (:public-key kp))
        raw-hex (if (and (= 88 (count spki-hex))
                         (str/starts-with? spki-hex "302a300506032b6570032100"))
                  (subs spki-hex 24)
                  spki-hex)]
    {:spki-hex spki-hex
     :raw-hex raw-hex
     :priv (:private-key kp)}))

(deftest auto-storage-voucher-dac-id-per-issuer-isolation-test
  (let [alice (make-deterministic-ed-actor "circle-alice")
        bob (make-deterministic-ed-actor "circle-bob")
        ep 300000]
    (testing "Distinct Circle issuers at the same epoch mint distinct auto-provisioned dac-ids (zero collision)"
      (let [expected-alice (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" ep (:spki-hex alice))
            expected-bob (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" ep (:spki-hex bob))
            r-alice (rpc/ensure-self-signed-storage-voucher
                     {:epoch ep}
                     {:op :blob-get-chunk
                      :pubkey-hex (:spki-hex alice)
                      :privkey-bytes (:priv alice)
                      :cap 1000
                      :req-id "alice-req-1"})
            r-alice-raw (rpc/ensure-self-signed-storage-voucher
                         {:epoch ep}
                         {:op :blob-get-chunk
                          :pubkey-hex (:raw-hex alice)
                          :privkey-bytes (:priv alice)
                          :cap 1000
                          :req-id "alice-req-2"})
            r-bob (rpc/ensure-self-signed-storage-voucher
                   {:epoch ep}
                   {:op :blob-get-chunk
                    :pubkey-hex (:spki-hex bob)
                    :privkey-bytes (:priv bob)
                    :cap 1000
                    :req-id "bob-req-1"})]
        (is (and (true? (:ok? r-alice))
                 (true? (:ok? r-bob))
                 (= expected-alice (:dac-id r-alice))
                 (= expected-bob (:dac-id r-bob))))
        (is (not= (:dac-id r-alice) (:dac-id r-bob))
            "Circle users at identical epoch MUST NOT collide on auto-provisioned dac-id")
        (is (= (:dac-id r-alice) (:dac-id r-alice-raw))
            "SPKI 88-hex and raw 64-hex for the same issuer MUST canonicalize to identical dac-id")

        (testing "Server reduce-rpc-voucher-charge isolates [:spent dac-id] and [:seen-seq-hwm dac-id] between Alice and Bob"
          (let [anchors #{(:spki-hex alice) (:spki-hex bob)}
                [st1 charge-a1] (server-ctx/reduce-rpc-voucher-charge
                                 (rpc/init-voucher-ledger-state)
                                 {:op :blob-get-chunk
                                  :req-id "a-1"
                                  :voucher (assoc (:voucher r-alice) :nonce "n-1" :seq 5)}
                                 {:current-epoch ep
                                  :trusted-dac-anchors anchors
                                  :charge-amount 120})
                [st2 charge-b1] (server-ctx/reduce-rpc-voucher-charge
                                 st1
                                 {:op :blob-get-chunk
                                  :req-id "b-1"
                                  :voucher (assoc (:voucher r-bob) :nonce "n-1" :seq 1)}
                                 {:current-epoch ep
                                  :trusted-dac-anchors anchors
                                  :charge-amount 45})]
            (is (true? (:ok? charge-a1)))
            (is (true? (:ok? charge-b1)) (pr-str charge-b1))
            (is (and (= 120 (get-in st2 [:channel-hwm (:dac-id r-alice) :spent]))
                     (= 45 (get-in st2 [:channel-hwm (:dac-id r-bob) :spent]))
                     (= 5 (get-in st2 [:channel-hwm (:dac-id r-alice) :seq]))))
            (is (= 1 (get-in st2 [:channel-hwm (:dac-id r-bob) :seq])))))))))

(deftest prop-circle-auto-dac-ids-never-collide-test
  (testing "Property: Distinct issuer suffixes never collide on auto-provisioned dac-ids or shared ledger charges"
    (let [prop (prop/for-all [ep (gen/choose 100 500000)
                              label-a (gen/not-empty gen/string-alphanumeric)
                              label-b (gen/not-empty gen/string-alphanumeric)
                              amt-a (gen/choose 10 200)
                              amt-b (gen/choose 10 200)]
                             (let [u-a (make-deterministic-ed-actor (str "pa-" label-a))
                                   u-b (make-deterministic-ed-actor (str "pb-" label-b))]
                               (if (= (:spki-hex u-a) (:spki-hex u-b))
                                 true
                                 (let [ra (rpc/ensure-self-signed-storage-voucher
                                           {:epoch ep}
                                           {:op :blob-get-chunk :pubkey-hex (:spki-hex u-a) :privkey-bytes (:priv u-a) :cap 1000})
                                       rb (rpc/ensure-self-signed-storage-voucher
                                           {:epoch ep}
                                           {:op :blob-get-chunk :pubkey-hex (:spki-hex u-b) :privkey-bytes (:priv u-b) :cap 1000})
                                       anchors #{(:spki-hex u-a) (:spki-hex u-b)}
                                       [l1 ca] (server-ctx/reduce-rpc-voucher-charge
                                                (rpc/init-voucher-ledger-state)
                                                {:op :blob-get-chunk :req-id "r1" :voucher (assoc (:voucher ra) :nonce "n-a" :seq 3)}
                                                {:current-epoch ep :trusted-dac-anchors anchors :charge-amount amt-a})
                                       [l2 cb] (server-ctx/reduce-rpc-voucher-charge
                                                l1
                                                {:op :blob-get-chunk :req-id "r2" :voucher (assoc (:voucher rb) :nonce "n-b" :seq 1)}
                                                {:current-epoch ep :trusted-dac-anchors anchors :charge-amount amt-b})]
                                   (and (not= (:dac-id ra) (:dac-id rb))
                                        (true? (:ok? ca))
                                        (true? (:ok? cb))
                                        (= amt-a (get-in l2 [:channel-hwm (:dac-id ra) :spent]))
                                        (= amt-b (get-in l2 [:channel-hwm (:dac-id rb) :spent])))))))]
      (is (:pass? (tc/quick-check 20 prop))))))

#?(:cljs
   (deftest browser-get-artifact-merges-spend-dacs-without-clobbering-test
     (testing "get-artifact-v1 merges auto-provisioned :spend-dacs into [:light-state :spend-dacs] without overwriting existing entries"
       (async done
              (let [alice (make-deterministic-ed-actor "cljs-alice")
                    payload (.encode (js/TextEncoder.) "hello-lumen0173-artifact")
                    cid (basalt/bytes->hex (crypto/sha256 payload))
                    existing-dac-id "vdac-concurrent-existing-1"
                    existing-dac {:dac-id existing-dac-id :cap 500 :holder (:spki-hex alice)}
                    na (atom {:pubkey (:spki-hex alice)
                              :keypair {:public-key (:spki-hex alice)
                                        :private-key (:priv alice)}
                              :identity {:pubkey-hex (:spki-hex alice)
                                         :privkey-bytes (:priv alice)}
                              :relay-url "https://ns1.bitecho.org/relay/v1"
                              :light-state {:pubkey (:spki-hex alice)
                                            :epoch 300000
                                            :spend-dacs {existing-dac-id existing-dac}
                                            :diagnostics {}}})
                    orig-fetch (gobj/get js/globalThis "fetch")
                    orig-rpc-get ln-shared/storage-rpc-get-blob!
                    seen-state-snap (atom nil)
                    restore! (fn []
                               (set! ln-shared/storage-rpc-get-blob! orig-rpc-get)
                               (if orig-fetch
                                 (gobj/set js/globalThis "fetch" orig-fetch)
                                 (js-delete js/globalThis "fetch")))]
                ;; Mock js/fetch presence so get-artifact-v1 takes the Storage-RPC fetch branch
                (gobj/set js/globalThis "fetch" (fn [& _] (js/Promise.reject (js/Error. "unexpected-raw-fetch"))))
                (set! ln-shared/storage-rpc-get-blob!
                      (fn [_sa _req opts _io on-done]
                        (reset! seen-state-snap (:state-snapshot opts))
                        (on-done {:ok? true
                                  :cid cid
                                  :bytes payload
                                  :media-type "text/plain"
                                  :transport :http})))
                (-> (browser-main/get-artifact-v1 {:cid cid
                                                   :baseUrl "https://ns1.bitecho.org"
                                                   :node-atom na})
                    (.then (fn [res-js]
                             (let [dacs (get-in @na [:light-state :spend-dacs])
                                   snap-dacs (:spend-dacs @seen-state-snap)
                                   exp-dac-id (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" 300000 (:spki-hex alice))]
                               (is (true? (gobj/get res-js "ok")))
                               (is (contains? dacs existing-dac-id)
                                   "Existing concurrent :spend-dacs entry MUST NOT be clobbered")
                               (is (contains? dacs exp-dac-id)
                                   "Newly auto-provisioned per-issuer Spend-DAC MUST be merged in")
                               (is (contains? snap-dacs existing-dac-id))
                               (is (contains? snap-dacs exp-dac-id)))))
                    (.catch (fn [err]
                              (is false (str "Unexpected rejection: " err))))
                    (.finally (fn []
                                (restore!)
                                (done)))))))))

;; =============================================================================
;; Section: followup_lumen0174_live_key_divergence_guard
;; =============================================================================

(defn- deterministic-dsa-pair
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "lumen0174|" label)))
        res (pqc/mldsa65-keygen-deterministic seed)
        pk-hex (basalt/bytes->hex (:public-key res))
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk-hex))]
    {:seed seed
     :principal-id pid
     :live {:mldsa65-pk-hex pk-hex
            :mldsa65-privkey-bytes (:private-key res)}}))

(deftest shell-browser-live-mldsa65-divergence-guard-test
  (let [k1 (deterministic-dsa-pair "primary")
        k2 (deterministic-dsa-pair "rotated-prf")
        ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|ed"))
        ed-kp (crypto/generate-keypair ed-seed)
        ed-hex (basalt/bytes->hex (:public-key ed-kp))
        hyb-pid (:principal-id (principal/derive-principal-id
                                :hybrid-ed25519-mldsa65
                                {:ed25519-pk ed-hex
                                 :mldsa65-pk (get-in k1 [:live :mldsa65-pk-hex])}))]
    (testing "Unrotated legacy account (nil or v0 principal-id) continues allowing ephemeral :live-mldsa65"
      (let [r-nil (browser/verify-live-mldsa65-principal-binding nil (:live k1) ed-hex)
            r-v0 (browser/verify-live-mldsa65-principal-binding ed-hex (:live k1) ed-hex)]
        (is (and (true? (:ok? r-nil))
                 (false? (:bound? r-nil))
                 (= (:live k1) (:live r-nil))
                 (true? (:ok? r-v0))))
        (is (false? (:bound? r-v0)))))

    (testing "Matching rotated :mldsa65 OR :hybrid-ed25519-mldsa65 principal-id binds cleanly"
      (let [r-dsa (browser/verify-live-mldsa65-principal-binding (:principal-id k1) (:live k1) ed-hex)
            r-hyb (browser/verify-live-mldsa65-principal-binding hyb-pid (:live k1) ed-hex)]
        (is (and (true? (:ok? r-dsa))
                 (true? (:bound? r-dsa))
                 (= (:principal-id k1) (get-in r-dsa [:live :principal-id]))
                 (true? (:ok? r-hyb))
                 (true? (:bound? r-hyb))))
        (is (= hyb-pid (get-in r-hyb [:live :principal-id])))))

    (testing "Divergent rotated principal-id fails closed with counted :diagnose and strips :live-mldsa65"
      (let [node {:light-state {:pubkey ed-hex
                                :principal-id (:principal-id k2)
                                :diagnostics {}}
                  :live-mldsa65 (:live k1)}
            v (browser/verify-live-mldsa65-principal-binding (:principal-id k2) (:live k1) ed-hex)
            guarded (browser/guard-browser-live-mldsa65-node node (:live k1))]
        (is (and (false? (:ok? v))
                 (= :live-mldsa65-principal-divergence (:error v))
                 (= :fx/diagnose (get-in v [:diagnose :fx/type]))
                 (= :live-mldsa65-principal-divergence (get-in v [:diagnose :reason]))
                 (= (:principal-id k2) (get-in v [:diagnose :expected-principal-id]))
                 (= (:principal-id k1) (get-in v [:diagnose :derived-principal-id]))
                 (false? (:ok? guarded))
                 (nil? (:live guarded))
                 (nil? (get-in guarded [:node :live-mldsa65]))))
        (is (= 1 (get-in guarded [:node :light-state :diagnostics :live-mldsa65-principal-divergence])))))

    (testing "Malformed echp1..., non-string principal-id, and invalid/malformed ML-DSA-65 public keys fail closed"
      (let [bad-pid (browser/verify-live-mldsa65-principal-binding "echp1invalidchecksum" (:live k1) ed-hex)
            num-pid (browser/verify-live-mldsa65-principal-binding 12345 (:live k1) ed-hex)
            kw-pid (browser/verify-live-mldsa65-principal-binding :bad-pid (:live k1) ed-hex)
            map-pid (browser/verify-live-mldsa65-principal-binding {:bad true} (:live k1) ed-hex)
            bad-pk (browser/verify-live-mldsa65-principal-binding (:principal-id k1) {:mldsa65-pk-hex "00"} ed-hex)
            num-pk (browser/verify-live-mldsa65-principal-binding (:principal-id k1) {:mldsa65-pk-hex 12345} ed-hex)
            vec-pk (browser/verify-live-mldsa65-principal-binding (:principal-id k1) {:mldsa65-pk-hex [:bad]} 999)]
        (is (false? (:ok? bad-pid)))
        (is (= :fx/diagnose (get-in bad-pid [:diagnose :fx/type])))
        (doseq [res [num-pid kw-pid map-pid]]
          (is (and (false? (:ok? res))
                   (= :invalid-expected-principal-id (:error res))
                   (= :fx/diagnose (get-in res [:diagnose :fx/type])))))
        (doseq [res [bad-pk num-pk vec-pk]]
          (is (false? (:ok? res)))
          (is (= :live-mldsa65-principal-divergence (:error res))))))))

(deftest rotated-echp1-broadcast-no-ed25519-downgrade-test
  (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|bcast-ed"))
        ed-kp (crypto/generate-keypair ed-seed)
        ed-hex (basalt/bytes->hex (:public-key ed-kp))
        ed-priv (:private-key ed-kp)
        k1 (deterministic-dsa-pair "bcast-pqc")
        sub "chat/simon-nexus-axiom"
        ep-key (crypto/sha256 (fressian/utf8->bytes "lumen0174|ep2"))
        kr (assoc-in (sb/init-keybox-keyring-state)
                     [:subnets sub]
                     {:min-key-epoch 1
                      :current-key-epoch 2
                      :last-bundle-cid "63865c6302b59dc865cb14dbe62abe25c83a5459aa8c5d918ceeda02361dd543"
                      :keys {2 {:epoch-master-key ep-key :key-epoch 2}}})
        st-rot-enc (-> (hub-pers/init-light-state {:pubkey ed-hex
                                                   :principal-id (:principal-id k1)
                                                   :sig-alg :mldsa65}
                                                  {:subnet-id sub :epoch 10 :require-pqc? false})
                       (assoc :keybox-keyring kr)
                       (assoc-in [:account :balance] 5000)
                       (assoc-in [:account :spendable] 5000))
        st-rot-clear (-> (hub-pers/init-light-state {:pubkey ed-hex
                                                     :principal-id (:principal-id k1)
                                                     :sig-alg :mldsa65}
                                                    {:subnet-id "global" :epoch 10 :require-pqc? false})
                         (assoc-in [:account :balance] 5000)
                         (assoc-in [:account :spendable] 5000))
        pqc-opts {:mldsa65-pk-hex (get-in k1 [:live :mldsa65-pk-hex])
                  :mldsa65-privkey-bytes (get-in k1 [:live :mldsa65-privkey-bytes])}]
    (testing "Rotated echp1 prepare-broadcast and handle-command reject nil PQC opts on encrypted subnet even when :require-pqc? false (no Ed25519 downgrade, zero burn deducted)"
      (let [prep-fail (hub-msg/prepare-broadcast st-rot-enc
                                                 {"subnet_id" sub "text" "must-not-downgrade" "burn" 100 "now_ms" 1797567000000}
                                                 ed-priv
                                                 nil)
            cmd-fail (hub-dispatch/handle-command st-rot-enc
                                                  {"cmd" "broadcast" "subnet_id" sub "text" "must-not-downgrade" "burn" 100 "now_ms" 1797567000000}
                                                  ed-priv
                                                  nil)
            ed-downgrade (hub-msg/prepare-broadcast st-rot-enc
                                                    {"subnet_id" sub "text" "downgrade" "burn" 100 "now_ms" 1797567000000}
                                                    ed-priv
                                                    (assoc pqc-opts :sig-alg :ed25519))]
        (doseq [res [prep-fail cmd-fail ed-downgrade]
                :let [st (if (vector? res) (first res) (:state res))]]
          (is (and (false? (hub-common/fx-reply res "ok"))
                   (= "missing-mldsa65-keypair" (hub-common/fx-reply res "error"))
                   (empty? (hub-common/fx-envelopes res))
                   (= 5000 (get-in st [:account :spendable]))))
          (is (= 1 (get-in st [:diagnostics :broadcast-missing-mldsa65-keypair]))))))

    (testing "Rotated echp1 also refuses cleartext Ed25519 fallback when ML-DSA-65 credentials are nil"
      (let [[cf-st cf-fx] (hub-msg/prepare-broadcast st-rot-clear
                                                     {"subnet_id" "global" "text" "no-clear-downgrade" "burn" 100 "now_ms" 1797567000000}
                                                     ed-priv
                                                     nil)]
        (is (and (false? (hub-common/fx-reply cf-fx "ok"))
                 (= "missing-mldsa65-keypair" (hub-common/fx-reply cf-fx "error"))
                 (empty? (hub-common/fx-envelopes cf-fx))))
        (is (= 5000 (get-in cf-st [:account :spendable])))))

    (testing "Rotated echp1 with valid ML-DSA-65 credentials seals Hybrid Ed25519+ML-DSA-65 cleanly"
      (let [ok-res (hub-dispatch/handle-command st-rot-enc
                                                {"cmd" "broadcast" "subnet_id" sub "text" "valid-pqc" "now_ms" 1797567000000}
                                                ed-priv
                                                pqc-opts)
            wire-env (first (hub-common/fx-envelopes ok-res))
            inner (when wire-env (hub-wire/unwrap-wire-message wire-env))]
        (is (and (true? (hub-common/fx-reply ok-res "pending"))
                 (= :p2p-encrypted-broadcast (:bitecho/type inner))
                 (= :hybrid-ed25519-mldsa65 (:sig-alg inner))))))))

#?(:cljs
   (deftest browser-hydrate-live-mldsa65-divergence-guard-test
     (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|cljs-ed"))
           ed-kp (crypto/pure-ed25519-keypair ed-seed)
           ed-spki-hex (basalt/bytes->hex (:public ed-kp))
           prf-out (crypto/sha256 (fressian/utf8->bytes "lumen0174|yubikey-prf"))
           prf-derived (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out})
           prf-pid (:principal-id prf-derived)
           seed-v2-kp (let [provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
                            dsa-seed (kp/derive-domain-key provider "bitecho-bip047-mldsa65-seed-v2")]
                        (pqc/mldsa65-keygen-deterministic dsa-seed))
           seed-v2-pk-hex (basalt/bytes->hex (:public-key seed-v2-kp))
           seed-v2-pid (:principal-id (principal/derive-principal-id :mldsa65 seed-v2-pk-hex))]
       (is (not= prf-pid seed-v2-pid) "Test fixture must use distinct WebAuthn PRF and HKDF seed-v2 principals")

       (testing "Reloaded node rotated to WebAuthn PRF fails closed on hydrate-browser-live-mldsa65! with counted :diagnose and honest hybrid_broadcast_pqc=false"
         (let [na (atom {:keypair {:public-key (:public ed-kp) :private-key nil}
                         :key-provider (kp/make-memory-key-provider ed-seed :webauthn-prf-non-extractable)
                         :webauthn {:hardware-unlocked? true :prf-active? true}
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :light-state {:pubkey ed-spki-hex
                                       :principal-id prf-pid
                                       :sig-alg "mldsa65"
                                       :subnet-id "devnet.bitecho.org"
                                       :diagnostics {}}})
               live (browser-main/hydrate-browser-live-mldsa65! na)
               st-js (browser-main/get-status na)]
           (is (nil? live) "Divergent seed-v2 ML-DSA-65 key MUST NOT be hydrated when principal-id belongs to rotated PRF key")
           (is (and (nil? (:live-mldsa65 @na))
                    (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence]))
                    (false? (gobj/get st-js "hybrid_broadcast_pqc"))))
           (is (= prf-pid (gobj/get st-js "principal_id")))))

       (testing "Stale divergent :live-mldsa65 already present in node atom is evicted fail-closed and not reported by get-status"
         (let [na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                         :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :live-mldsa65 {:mldsa65-pk-hex seed-v2-pk-hex
                                        :mldsa65-privkey-bytes (:private-key seed-v2-kp)}
                         :light-state {:pubkey ed-spki-hex
                                       :principal-id prf-pid
                                       :sig-alg "mldsa65"
                                       :subnet-id "devnet.bitecho.org"
                                       :diagnostics {}}})
               st-before (browser-main/get-status na)
               live-after (browser-main/hydrate-browser-live-mldsa65! na)]
           (is (and (false? (gobj/get st-before "hybrid_broadcast_pqc"))
                    (nil? live-after)
                    (nil? (:live-mldsa65 @na))))
           (is (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence])))))

       (testing "Matching rotated seed-v2 principal-id hydrates cleanly with zero divergence diagnostic"
         (let [na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                         :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :light-state {:pubkey ed-spki-hex
                                       :principal-id seed-v2-pid
                                       :sig-alg "mldsa65"
                                       :subnet-id "devnet.bitecho.org"
                                       :diagnostics {}}})
               live (browser-main/hydrate-browser-live-mldsa65! na)
               st-js (browser-main/get-status na)]
           (is (and (map? live)
                    (= seed-v2-pk-hex (:mldsa65-pk-hex live))
                    (= seed-v2-pid (:principal-id live))
                    (true? (gobj/get st-js "hybrid_broadcast_pqc"))))
           (is (zero? (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence] 0)))))

       (testing "broadcast-message on divergent rotated echp1 node with unlocked Ed25519 keypair fails closed without Ed25519 downgrade"
         (let [st0 (assoc (hub-pers/init-light-state {:pubkey ed-spki-hex
                                                      :principal-id prf-pid
                                                      :sig-alg :mldsa65}
                                                     {:subnet-id "devnet.bitecho.org" :require-pqc? false})
                          :account {:balance 5000 :spendable 5000})
               na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                         :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                         :active-channels {}
                         :mesh-conns {:peers {}}
                         :chat-history []
                         :light-state st0})
               res-js (browser-main/broadcast-message na "must-not-downgrade" "devnet.bitecho.org")]
           (is (and (false? (gobj/get res-js "ok"))
                    (= "live-mldsa65-principal-divergence" (gobj/get res-js "error"))
                    (= 0 (gobj/get res-js "envelopesSent"))
                    (empty? (:chat-history @na))
                    (= 5000 (get-in @na [:light-state :account :spendable]))
                    (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence]))))
           (is (= 1 (get-in @na [:light-state :diagnostics :broadcast-missing-mldsa65-keypair]))))))))

#?(:cljs
   (deftest browser-send-broadcast-v1-divergence-no-downgrade-test
     (async done
            (let [ed-seed (crypto/sha256 (fressian/utf8->bytes "lumen0174|cljs-v1-ed"))
                  ed-kp (crypto/pure-ed25519-keypair ed-seed)
                  ed-spki-hex (basalt/bytes->hex (:public ed-kp))
                  prf-out (crypto/sha256 (fressian/utf8->bytes "lumen0174|cljs-v1-prf"))
                  prf-pid (:principal-id (webauthn/derive-mldsa65-from-prf {:prfOutput prf-out}))
                  st0 (assoc (hub-pers/init-light-state {:pubkey ed-spki-hex
                                                         :principal-id prf-pid
                                                         :sig-alg :mldsa65}
                                                        {:subnet-id "devnet.bitecho.org" :require-pqc? false})
                             :account {:balance 5000 :spendable 5000})
                  na (atom {:keypair {:public-key (:public ed-kp) :private-key (:private ed-kp)}
                            :key-provider (kp/make-memory-key-provider ed-seed :encrypted-keystore-0600)
                            :active-channels {}
                            :mesh-conns {:peers {}}
                            :chat-history []
                            :light-state st0})]
              (-> (browser-main/send-broadcast-v1 "devnet.bitecho.org" "must-not-downgrade-v1" {:node-atom na})
                  (.then (fn [res-js]
                           (is (and (false? (gobj/get res-js "ok"))
                                    (= "live-mldsa65-principal-divergence" (gobj/get res-js "error"))
                                    (false? (gobj/get res-js "meshSubmitted"))
                                    (nil? (gobj/get res-js "seq"))
                                    (empty? (:chat-history @na))
                                    (= 5000 (get-in @na [:light-state :account :spendable]))
                                    (= 1 (get-in @na [:light-state :diagnostics :live-mldsa65-principal-divergence]))
                                    (= 1 (get-in @na [:light-state :diagnostics :broadcast-missing-mldsa65-keypair]))))
                           (done)))
                  (.catch (fn [e]
                            (is false (str "Unexpected rejection: " e))
                            (done))))))))

(defspec ^{:doc "Property: Guarding a node against mismatched :live-mldsa65 vs rotated :principal-id fails closed, evicts :live-mldsa65, and increments diagnostics."}
  prop-live-mldsa65-divergence-always-fails-closed
  20
  (prop/for-all [label-a (gen/not-empty gen/string-alphanumeric)
                 label-b (gen/not-empty gen/string-alphanumeric)]
                (let [a (deterministic-dsa-pair (str "pa-" label-a))
                      b (deterministic-dsa-pair (str "pb-" label-b))
                      node {:light-state {:principal-id (:principal-id b)
                                          :diagnostics {}}
                            :live-mldsa65 (:live a)}
                      res (browser/guard-browser-live-mldsa65-node node (:live a))]
                  (if (= (:principal-id a) (:principal-id b))
                    (and (true? (:ok? res))
                         (= (:principal-id b) (get-in res [:node :live-mldsa65 :principal-id])))
                    (and (false? (:ok? res))
                         (nil? (:live res))
                         (nil? (get-in res [:node :live-mldsa65]))
                         (= 1 (get-in res [:node :light-state :diagnostics :live-mldsa65-principal-divergence])))))))

;; =============================================================================
;; Section: wave45_gate2_findings_ab_and_scenarios
;; =============================================================================

(defn- make-deterministic-mldsa65-pub-bytes
  [seed-str]
  (let [h (crypto/sha256 (fressian/utf8->bytes seed-str))
        ;; Deterministic 1952-byte ML-DSA-65 public key material for fast pure Bech32m principal derivation
        bs #?(:clj (let [arr (byte-array 1952)]
                     (dotimes [i 1952]
                       (aset-byte arr i (aget ^bytes h (mod i 32))))
                     arr)
              :cljs (let [arr (js/Uint8Array. 1952)]
                      (dotimes [i 1952]
                        (aset arr i (aget h (mod i 32))))
                      arr))]
    bs))

(defn- make-rotated-identity
  [seed-str]
  (let [ed-kp (crypto/generate-keypair (str "ed-" seed-str))
        ed-spki (basalt/bytes->hex (:public ed-kp))
        ed-raw (subs ed-spki (- (count ed-spki) 64))
        v0-pid (:principal-id (principal/derive-principal-id :ed25519 ed-spki))
        v1-pid (:principal-id (principal/derive-principal-id :mldsa65 (make-deterministic-mldsa65-pub-bytes (str "mldsa65-" seed-str))))
        rot-reg (assoc (principal/init-rotation-registry)
                       :prev->new {ed-spki {:v1-id v1-pid :epoch 10}
                                   v0-pid {:v1-id v1-pid :epoch 10}}
                       :new->prev {v1-pid ed-spki})]
    {:ed-kp ed-kp
     :ed-spki ed-spki
     :ed-raw ed-raw
     :v0-pid v0-pid
     :v1-pid v1-pid
     :rot-reg rot-reg}))

;; =============================================================================
;; 2. Gate G-A: Unconditional :v 1 Rejection Across Server, Light-Node & Browser
;; =============================================================================

(defspec ^{:doc "Gate G-A: Server, wire-ingress, and browser unconditionally reject :v 1 agent frames with :env2-v1-wire-retired."}
  prop-finding-a-full-node-v1-retired-and-v2-counted 25
  (prop/for-all [seed-n (gen/choose 1 10000)
                 alias-kind (gen/elements [:ed-spki :ed-raw :v0-pid :v1-pid])]
                (let [{:keys [ed-spki ed-raw v0-pid v1-pid]} (make-rotated-identity (str "fa-" seed-n))
                      v1-alias (case alias-kind
                                 :ed-spki ed-spki
                                 :ed-raw ed-raw
                                 :v0-pid v0-pid
                                 :v1-pid v1-pid)
                      m0 (server-shared/init-server-env2-metrics)
                      m1 (server-shared/record-server-env2-metric
                          m0 {:type :rx-v2 :peer-id v1-pid :authenticated? true} {:epoch 500})
                      r2 (server-shared/record-server-env2-metric-detailed
                          m1 {:type :rx-v1 :peer-id v1-alias :authenticated? true} {:epoch 501})
                      s2 (server-shared/server-env2-metrics->statusz-map (:metrics r2))]
                  (and (true? (:downgrade-rejected? r2))
                       (= :env2-v1-wire-retired (get-in r2 [:downgrade-diag :reason]))
                       (= 1 (get s2 "env2_rx_count"))
                       (= 1 (get s2 "env2_rejected_count"))
                       (= 1 (get s2 "env2_v1_wire_retired_count"))))))

(deftest g2-sim-2-cross-shell-findings-a-and-b-parity-test
  (let [{:keys [ed-spki rot-reg]} (make-rotated-identity "g2-sim-2-cross-shell")
        v1-gossip {:agent-pubkey ed-spki
                   :event {:type :receive-gossip :subnet-id "bitecho.org/welcome-01"
                           :message {:payload (hub-common/freeze-payload {:type :broadcast :from ed-spki :seq 1})}}
                   :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}
        v1-unicast {:agent-pubkey ed-spki
                    :event {:type :receive-offer-header :session-id "s-w45-u1" :seq 1}
                    :signature (basalt/hex->bytes "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")}]

    (testing "Gate G-A: Light-node wire_ingress & Browser unconditionally reject :v 1 gossip and unicast with :env2-v1-wire-retired"
      (let [st0 {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
                 :epoch 600
                 :rotation-registry rot-reg}
            [s1 _] (hub-wire/handle-wire-payload st0 (fressian/encode-canonical v1-gossip) 1798213001000 {:transport :wire})
            [s2 _] (hub-wire/handle-wire-payload s1 (fressian/encode-canonical v1-unicast) 1798213002000 {:transport :wire})
            st2-resp (get (:payload (first (second (hub-ops/exec-status s2 1798213000000)))) "envelope_v2")
            node0 {:light-state {:epoch 600 :rotation-registry rot-reg}}
            b-gossip {:type :p2p-broadcast :p2p-broadcast? true :from ed-spki :subnet-id "bitecho.org/welcome-01"}
            b-unicast {:type :sealed-message :from ed-spki}
            n1 (browser/record-browser-inbound-env2-event node0 b-gossip :v1 nil {:authenticated? true})
            n2 (browser/record-browser-inbound-env2-event n1 b-unicast :v1 nil {:authenticated? true})
            c2 (browser/build-browser-env2-counters (:light-state n2))]
        (is (and (= 2 (get st2-resp "env2_rejected_count"))
                 (= 2 (get st2-resp "env2_v1_wire_retired_count"))
                 (= 2 (get c2 "env2_rejected_count"))))
        (is (= 2 (get c2 "env2_v1_wire_retired_count")))))))

;; =============================================================================
;; Wave 45b (Finding C — Leaks #1-#8): End-to-End :v 2 Emission Across All Light-Node
;; Shell Paths & Generic External Agent Events + Non-PII Server Downgrade Forensics
;; =============================================================================

(def ^:private finding-c-test-mldsa-kp
  (delay
    (let [seed (crypto/sha256 (fressian/utf8->bytes "wave45b-finding-c-mldsa65-seed-v1"))
          kp (pqc/mldsa65-keygen-deterministic seed)
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
      {:pk (:public-key kp)
       :sk (:private-key kp)
       :pid pid
       :signer {:signer-alg :mldsa65
                :signer-pk (:public-key kp)
                :signer-sk (:private-key kp)
                :principal-id pid}})))

(defspec ^{:doc "Wave 45b Finding C (Leak #7): Allowlisted external agent events round-trip losslessly over Envelope v2 (:rpc/call :op :bitecho.env2/agent-event) with unspoofable outer :sender and fall through try-dispatch-relay-rpc-envelope, while internal consensus/unknown events fail closed."}
  prop-finding-c-generic-agent-event-v2-roundtrip-and-fail-closed 20
  (let [dsa @finding-c-test-mldsa-kp
        relay-url "https://ns1.bitecho.org/relay/v1"
        e2-st {:peer-caps {relay-url {:min-v 1 :max-v 2}}}]
    (prop/for-all
     [ev-type (gen/elements [:register-home-set :query-chain-state :artifact-blob-chunk-req
                             :principal-rotate :submit-vouchers :lock-intent :release-intent
                             :refund-intent :settle-intent :receive-offer-header :signaling-burn])
      bad-type (gen/elements [:propose-block :cast-vote :tick :deliver-block :evil-internal])
      nonce (gen/choose 1 100000)
      epoch (gen/choose 100 900000)]
     (let [ed-kp (crypto/generate-keypair)
           ed-hex (basalt/bytes->hex (:public ed-kp))
           ev {:type ev-type
               :nonce (str "fc-" nonce)
               :epoch epoch
               :sender "spoofed-inner-sender"
               :price 10
               :subnet-id "devnet.bitecho.org"}
           wrap-opts {:envelope-v2-emit? true
                      :mldsa65-signer (:signer dsa)
                      :env2-state e2-st
                      :peer-id relay-url
                      :epoch epoch}
           w-res (core-mesh/wrap-agent-event-detailed ev ed-hex (:private ed-kp) nil wrap-opts)
           wire (core-mesh/encode-agent-envelope-wire (:envelope w-res))
           in-res (env2/decode-envelope-v2-wire wire {:envelope-v2-read? true :channel :http})
           inner-ev (get-in in-res [:envelope :body :payload :event])
           rpc-probe (rpc/try-dispatch-relay-rpc-envelope wire {:envelope-v2-read? true})
           ;; Negative: forbidden/internal consensus event MUST fail closed on encode AND validate
           bad-conv (env2/wrap-agent-event-detailed {:type bad-type :epoch epoch} ed-hex (:private ed-kp) nil wrap-opts)
           forged-v2 {:v 2 :t :rpc/call :id "forged-1" :net env2/default-net-uri
                      :from (:pid dsa) :to {:kind :validator :id "ns1"} :cap {:min-v 1 :max-v 2}
                      :body {:id "forged-1" :op :bitecho.env2/agent-event
                             :payload {:event {:type bad-type :epoch epoch}}}}
           bad-val (env2/validate-envelope-v2 forged-v2 {:from-wire? false})]
       (and (= :v2 (:wire-version w-res))
            (true? (:ok? in-res))
            (= 2 (:wire-version in-res))
            (not (contains? in-res :v1-message))
            (= ev-type (:type inner-ev))
            (= (:pid dsa) (:verified-sender in-res))
            (= (str "fc-" nonce) (:nonce inner-ev))
            (false? (:handled? rpc-probe))
            (false? (:ok? bad-conv))
            (false? (:ok? bad-val)))))))

(defspec ^{:doc "Wave 45b Finding C (Leak #7b): Unicast :receive-gossip frames (e.g. build-gossip-envelope :sealed-message / :p2p-offer) select :v2 whenever peer-id is v2-capable without requiring subnet-subscriber-ids, while mixed-subnet broadcasts continue honoring D5."}
  prop-finding-c-unicast-gossip-selects-v2-without-subscribers 15
  (let [dsa @finding-c-test-mldsa-kp
        relay-url "https://ns1.bitecho.org/relay/v1"
        e2-st {:peer-caps {relay-url {:min-v 1 :max-v 2}}}]
    (prop/for-all
     [unicast-kind (gen/elements [:sealed-message :p2p-offer :channel-offer :transfer])
      seq-n (gen/choose 1 5000)]
     (let [ed-kp (crypto/generate-keypair)
           ed-hex (basalt/bytes->hex (:public ed-kp))
           u-env (hub-common/build-gossip-envelope
                  ed-hex (:private ed-kp)
                  (fressian/encode-wire {:type unicast-kind :session-id (str "s-" seq-n) :seq seq-n})
                  0 "devnet.bitecho.org")
           b-env (hub-common/build-gossip-envelope
                  ed-hex (:private ed-kp)
                  (fressian/encode-wire {:bitecho/type :p2p-encrypted-broadcast :subnet-id "chat/simon-nexus-axiom" :seq seq-n})
                  0 "devnet.bitecho.org")
           opts-no-subs {:envelope-v2-emit? true
                         :mldsa65-signer (:signer dsa)
                         :env2-state e2-st
                         :peer-id relay-url
                         :subnet-subscriber-ids nil
                         :epoch 650}
           u-res (core-mesh/wrap-agent-event-detailed (:event u-env) ed-hex (:private ed-kp) nil opts-no-subs)
           b-res (core-mesh/wrap-agent-event-detailed (:event b-env) ed-hex (:private ed-kp) nil opts-no-subs)]
       (and (= :v2 (:wire-version u-res))
            (= :v2 (:wire-version b-res)))))))

(deftest wave45b-finding-c-light-node-shell-leaks-and-server-forensics-test
  (let [dsa @finding-c-test-mldsa-kp
        ed-kp (crypto/generate-keypair)
        ed-hex (basalt/bytes->hex (:public ed-kp))
        ed-priv (:private ed-kp)
        ident {:pubkey ed-hex
               :pubkey-hex ed-hex
               :privkey-bytes ed-priv
               :mldsa65-pk-hex (basalt/bytes->hex (:pk dsa))
               :mldsa65-privkey-bytes (:sk dsa)
               :principal-id (:pid dsa)}
        relay-url "https://ns1.bitecho.org/relay/v1"
        relay-origin "https://ns1.bitecho.org"
        base-st (-> {:pubkey ed-hex
                     :finalized-epoch 362400
                     :epoch 362400
                     :envelope-v2-emit? true
                     :env2-state {}}
                    (ln-shared/record-peer-env2-capability relay-url true)
                    (ln-shared/record-peer-env2-capability relay-origin true))
        cli-opts {:envelope-v2-emit? true :relay-url relay-url}]

    (testing "Leak #8: build-outbound-env2-opts resolves :http-url in extra-opts & cli-opts"
      (let [o1 (ln-shared/build-outbound-env2-opts base-st ident {:envelope-v2-emit? true} {:http-url "https://ns1.bitecho.org/"})
            o2 (ln-shared/build-outbound-env2-opts base-st ident {:envelope-v2-emit? true :http-url "https://ns1.bitecho.org/"})]
        (is (= "https://ns1.bitecho.org" (:peer-id o1)))
        (is (= "https://ns1.bitecho.org" (:peer-id o2)))))

    (testing "Leak #6: run-auto-sync-tick! upgrades :register-home-set AND unacked :sealed-message replays to :v 2"
      (let [st-atom (atom (assoc base-st
                                 :sessions {"sess-1" {:session-id "sess-1"
                                                      :peer ed-hex
                                                      :unacked-outbound {1 {:payload-bytes (fressian/encode-wire {:type :sealed-message :session-id "sess-1" :seq 1})
                                                                            :burn 0
                                                                            :subnet-id "devnet.bitecho.org"}}}}))
            sync-atom (atom (sync-core/init-sync-state {:interval-ms 1000 :stall-threshold-ms 60000}))
            sent-envs (atom [])
            conn-atom (atom {:phase :open :send-fn (fn [e] (swap! sent-envs conj e) true)})
            done-p (atom nil)]
        (ln-shared/run-auto-sync-tick!
         st-atom {:nodes {}} ident nil
         {:conn-atom conn-atom
          :relay-url relay-url
          :envelope-v2-emit? true
          :auto-register-home-set? true
          :home-set-price 10
          :now-ms-fn (constantly 100000)}
         sync-atom
         {:sync-account! (fn [_ _ _ _ _ cb] (cb {:ok? true :finalized-epoch 362401}))
          :connection-live? (fn [_ _] true)
          :send-all-envelopes! (fn [sfn envs] (doseq [e envs] (sfn e)) true)
          :sync-conn-diagnostics! (fn [_ _] nil)
          :save-state-async! (fn [_ _] nil)
          :on-done #(reset! done-p %)})
        (is (pos? (count @sent-envs)) "run-auto-sync-tick! should send home-set + replay envelopes")
        (is (every? #(= 2 (:v %)) @sent-envs)
            (str "ALL auto-sync home-set & replay envelopes MUST be :v 2 when relay is v2-capable; got: "
                 (mapv #(select-keys % [:v :t :event]) @sent-envs)))))

    (testing "Leaks #1 & #2: make-chain-state-query-callbacks & make-statusz-query-callbacks emit :v 2 wire bytes"
      (let [env2-wrap (ln-shared/build-outbound-env2-opts base-st ident cli-opts {:peer-id relay-origin})
            q-sent (atom nil)
            s-sent (atom nil)
            q-cbs (ln-shared/make-chain-state-query-callbacks
                   :client ident ed-hex ed-priv "nonce-1" (fn [_] nil)
                   {:api-send! (fn [_ bs _] (reset! q-sent bs))
                    :bytes-pred fressian/bytes?
                    :env2-wrap-opts env2-wrap})
            s-cbs (ln-shared/make-statusz-query-callbacks
                   :client ident (rpc/make-rpc-req "st-1" :statusz {}) (fn [_] nil)
                   {:api-send! (fn [_ bs _] (reset! s-sent bs))
                    :bytes-pred fressian/bytes?
                    :env2-wrap-opts env2-wrap})]
        ((:on-open q-cbs) {:channel-id 1})
        ((:on-open s-cbs) {:channel-id 1})
        (is (= 2 (:v (fressian/decode-wire @q-sent))) "WebRTC :query-chain-state MUST emit :v 2 when peer is v2-capable")
        (is (= 2 (:v (fressian/decode-wire @s-sent))) "WebRTC :statusz MUST emit :v 2 when peer is v2-capable")))

    (testing "Leak #3: post-artifact-to-relay! & fetch-remote-pointer-seq! emit :v 2 Storage RPC wire bytes"
      (let [st-atom (atom base-st)
            ptr-sent (atom nil)
            put-sent (atom nil)]
        (ln-shared/fetch-remote-pointer-seq!
         st-atom ident relay-url "bitecho.org/dev" "patches/test.txt"
         {:bytes-pred fressian/bytes?
          :conn-opts cli-opts
          :send-http-rpc! (fn [_ wb _ cb]
                            (reset! ptr-sent wb)
                            (cb {:ok? true :rpc-res (rpc/make-rpc-res "r1" true {:found false})}))
          :url-encode identity
          :parse-json identity
          :http-get-pointer! (fn [_ _ cb] (cb {:status 404}))}
         (fn [_] nil))
        (let [hello-bs (fressian/utf8->bytes "hello")
              hello-cid (basalt/bytes->hex (crypto/sha256 hello-bs))]
          (ln-shared/post-artifact-to-relay!
           relay-url "artifact-put"
           {"ok" true
            "subnet_id" "bitecho.org/dev"
            :blob {:blob/cid hello-cid
                   :blob/bytes hello-bs}
            :pointer {:pointer/subnet "bitecho.org/dev" :pointer/path "patches/test.txt" :pointer/seq 1
                      :pointer/target hello-cid :pointer/authority ed-hex :pointer/sig "aa"}
            :blob-auth-identity ident
            :storage-rpc-state-snapshot base-st
            :env2-cli-opts cli-opts}
           {:bytes-pred fressian/bytes?
            :state-atom st-atom
            :conn-opts cli-opts
            :send-http-rpc! (fn [_ wb _ cb]
                              (swap! put-sent (fnil conj []) wb)
                              (cb {:ok? true :rpc-res (rpc/make-rpc-res "r2" true {:stored true})}))
            :legacy-upload! (fn [_ cb] (cb {:ok? true}))}
           (fn [_] nil)))
        (is (= 2 (:v (fressian/decode-wire @ptr-sent))) "fetch-remote-pointer-seq! MUST emit :v 2 Storage RPC")
        (is (pos? (count @put-sent)))
        (is (every? #(= 2 (:v (fressian/decode-wire %))) @put-sent)
            "post-artifact-to-relay! MUST emit :v 2 Storage RPC")))

    (testing "Leak #6c: run-serve-reconnect! upgrades recovery home-set envelopes to :v 2"
      (let [st-atom (atom (assoc base-st :home-set ["ns1"]))
            conn-opts-atom (atom cli-opts)
            sent (atom [])]
        (ln-shared/run-serve-reconnect!
         st-atom nil conn-opts-atom ident {:nodes [{:id "ns1"}]}
         {:apply-conn-event! (fn [_ _ _] nil)
          :connect-validators! (fn [_ _ _ cb] (cb {:ok? true :node {:id "ns1"} :send-fn :mock-send}))
          :sync-conn-diagnostics! (fn [_ _] nil)
          :build-recovery-envelopes ln-shared/build-reconnect-recovery-envelopes
          :send-all-envelopes! (fn [_ envs] (swap! sent into envs) true)}
         (fn [_] nil))
        (is (= 2 (count @sent)))
        (is (every? #(= 2 (:v %)) @sent)
            "run-serve-reconnect! MUST upgrade recovery home-set envelopes to :v 2")))

    (testing "Gate G-A: server_shared unconditionally rejects :rx-v1 with :env2-v1-wire-retired & bounded :downgrade-diag"
      (let [m0 (-> (server-shared/init-server-env2-metrics)
                   (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id (:pid dsa) :authenticated? true} {:epoch 362400}))
            r1 (server-shared/record-server-env2-metric-detailed
                m0 {:type :rx-v1 :peer-id (:pid dsa) :authenticated? true :event-type :register-home-set} {:epoch 362400})
            sz (server-shared/server-env2-metrics->statusz-map (:metrics r1))]
        (is (and (true? (:downgrade-rejected? r1))
                 (= :env2-v1-wire-retired (get-in r1 [:downgrade-diag :reason]))
                 (= 1 (get sz "env2_rejected_count"))
                 (= 1 (get sz "env2_v1_wire_retired_count"))))
        (is (string? (get-in r1 [:downgrade-diag :peer-hash])))))))

;; =============================================================================
;; Wave 45c (Finding D — Strict TDD RED-first):
;; Correlate rotated ML-DSA-65 `echp1...` `:v 2` Storage-RPC senders & readers
;; against allowlisted / `:self-path-owner` Ed25519 SPKI entries via
;; `:rotation-registry` + `principal/principal-equal?` across `core/subnet`,
;; `core/data`, `core/protocol/relay`, `core/infra`, `rpc/server_ctx`, and
;; `shell/server_shared` (including standalone infra relays where `:validator-node`
;; is nil!).
;; =============================================================================

(defspec ^{:doc "Wave 45c Finding D: rotated ML-DSA-65 echp1... senders & readers correlate via :rotation-registry across subnet gate, reduce-subnet, and read ACLs while rogue echp1... fails closed."}
  prop-finding-d-v2-rotated-principal-subnet-gate-and-acl 20
  (prop/for-all [seed-id (gen/such-that #(>= (count %) 4) gen/string-alphanumeric 50)
                 rogue-id (gen/such-that #(>= (count %) 4) gen/string-alphanumeric 50)
                 payload-str (gen/such-that #(>= (count %) 2) gen/string-alphanumeric 50)]
                (let [{:keys [ed-kp ed-spki v1-pid rot-reg]} (make-rotated-identity (str "w45c-" seed-id))
                      rot-pid v1-pid
                      rogue-pid (:v1-pid (make-rotated-identity (str "w45c-rogue-" seed-id "-" rogue-id)))
                      policy (-> (core-infra/default-infra-policy {:subnet-id "bitecho.org/dev" :trust-anchors #{ed-spki}})
                                 (dissoc :subnet/genesis-policy-cid)
                                 (assoc :subnet/path-acl [{:pattern "reports/*"
                                                           :principal {:type :allowlist :signers #{ed-spki}}}
                                                          {:pattern "storage/<pubkey>/*"
                                                           :principal {:type :self-path-owner}}]))
                      init-res (subnet/init-subnet-instance policy)
                      inst (assoc (:instance init-res) :rotation-registry rot-reg)
                      bs (fressian/utf8->bytes payload-str)
                      cid (basalt/bytes->hex (crypto/sha256 bs))
                      blob {:blob/cid cid :blob/bytes bs :blob/media-type "application/edn"}
                      ptr (record/sign-pointer
                           (:private ed-kp)
                           {:pointer/subnet "bitecho.org/dev"
                            :pointer/path (str "reports/" seed-id ".edn")
                            :pointer/seq 1
                            :pointer/target cid
                            :pointer/authority ed-spki
                            :pointer/timestamp 1798225000000})
          ;; 1. Gate admission admits rotated echp1... sender when rot-reg is in verified state, rejects rogue echp1...
                      adm-ok (subnet/check-gate-admission policy inst {:type :put-blob :blob blob :sender rot-pid})
                      adm-rogue (subnet/check-gate-admission policy inst {:type :put-blob :blob blob :sender rogue-pid})
          ;; 2. Full subnet/reduce-subnet :put-blob + :publish-pointer with rotated echp1... sender
                      r-blob (subnet/reduce-subnet inst {:type :put-blob :blob blob :sender rot-pid :now-ms 1798225000000})
                      r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender rot-pid :now-ms 1798225000000})
          ;; 3. Read ACL admits rotated echp1... reader on private allowlist subnet, rejects rogue echp1...
                      read-base {:subnet-id "bitecho.org/dev" :artifact-path (str "reports/" seed-id ".edn") :cid cid
                                 :subnet-policies {"bitecho.org/dev" {:read-policy :allowlist :allowlist #{ed-spki}}}
                                 :read-auth-ok? true :rotation-registry rot-reg :current-epoch 362850 :enforce-read-acl? true}
                      read-ok (core-infra/evaluate-artifact-read-acl (assoc read-base :reader-pubkey rot-pid))
                      read-rogue (core-infra/evaluate-artifact-read-acl (assoc read-base :reader-pubkey rogue-pid))]
                  (and (:admitted? adm-ok)
                       (not (:admitted? adm-rogue))
                       (= :not-in-allowlist (:error adm-rogue))
                       (:applied? r-blob)
                       (:applied? r-ptr)
                       (:admitted? read-ok)
                       (not (:admitted? read-rogue))))))

(deftest wave45c-finding-d-v2-storage-rpc-self-owner-and-relay-rot-reg-test
  (let [{:keys [ed-kp ed-spki ed-raw v1-pid rot-reg]} (make-rotated-identity "w45c-vector")
        rot-pid v1-pid
        other-spki (:ed-spki (make-rotated-identity "w45c-other"))
        rogue-pid (:v1-pid (make-rotated-identity "w45c-rogue"))
        ;; Policy where ONLY other-spki is allowlisted; ed-spki must enter via :self-path-owner
        self-policy (-> (core-infra/default-infra-policy {:subnet-id "bitecho.org/infra" :trust-anchors #{other-spki}})
                        (dissoc :subnet/genesis-policy-cid)
                        (assoc :subnet/path-acl [{:pattern "reports/*"
                                                  :principal {:type :allowlist :signers #{other-spki}}}
                                                 {:pattern "storage/<pubkey>/*"
                                                  :principal {:type :self-path-owner}}]))
        dev-policy (-> (core-infra/default-infra-policy {:subnet-id "bitecho.org/dev" :trust-anchors #{ed-spki}})
                       (dissoc :subnet/genesis-policy-cid)
                       (assoc :subnet/path-acl [{:pattern "reports/*"
                                                 :principal {:type :allowlist :signers #{ed-spki}}}]))]
    (testing "Finding D1: :self-path-owner write & read admit rotated echp1... owner and reject cross-owner"
      (let [inst (assoc (:instance (subnet/init-subnet-instance self-policy)) :rotation-registry rot-reg)
            bs (fressian/utf8->bytes "encrypted-backup-payload")
            cid (basalt/bytes->hex (crypto/sha256 bs))
            blob {:blob/cid cid :blob/bytes bs :blob/media-type "application/x-bitecho-e2ee-fressian"}
            self-path (str "storage/" ed-raw "/backup.enc")
            ptr (record/sign-pointer
                 (:private ed-kp)
                 {:pointer/subnet "bitecho.org/infra"
                  :pointer/path self-path
                  :pointer/seq 1
                  :pointer/target cid
                  :pointer/authority ed-spki
                  :pointer/timestamp 1798225000000})
            r-blob (subnet/reduce-subnet inst {:type :put-blob :blob blob :sender rot-pid :now-ms 1798225000000})
            r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender rot-pid :now-ms 1798225000000})
            r-cross (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender rogue-pid :now-ms 1798225000000})
            b-acl {:cid cid :matching-ptrs [{:subnet "bitecho.org/infra" :path self-path}] :default-subnet "bitecho.org/infra"
                   :subnet-policies {"bitecho.org/infra" {:read-policy :allowlist :allowlist #{other-spki}}}
                   :read-auth-ok? true :rotation-registry rot-reg :current-epoch 362850 :enforce-read-acl? true}
            read-self (core-infra/evaluate-blob-read-acl (assoc b-acl :reader-pubkey rot-pid))
            read-cross (core-infra/evaluate-blob-read-acl (assoc b-acl :reader-pubkey rogue-pid))]
        (is (:applied? r-blob) "Rotated echp1... owner MUST be admitted for :self-path-owner :put-blob")
        (is (:applied? r-ptr) "Rotated echp1... owner MUST be admitted for :self-path-owner :publish-pointer")
        (is (not (:applied? r-cross)) "Unrelated echp1... MUST be rejected on cross-owner :self-path-owner pointer")
        (is (:admitted? read-self) "Rotated echp1... owner MUST be admitted for :self-path-owner blob read")
        (is (not (:admitted? read-cross)) "Unrelated echp1... MUST be rejected for :self-path-owner blob read")))

    (testing "Finding D2: server_ctx :blob-put + :pointer-put with :v 2 echp1... sender succeeds end-to-end"
      (let [sub-atom (atom (assoc (:instance (subnet/init-subnet-instance dev-policy)) :rotation-registry rot-reg))
            meter-atom (atom {})
            handlers (:handlers
                      (server-ctx/build-server-rpc-ctx
                       {:runtime-name "test-ns1"
                        :config {:subnet-id "bitecho.org/dev"}
                        :subnet-read-fn #(deref sub-atom)
                        :rotation-registry-fn (constantly rot-reg)
                        :current-epoch-fn (constantly 362850)
                        :now-ms-fn (constantly 1798225000000)
                        :meter-step-fn #(driver/swap-transition! meter-atom %)
                        :meter-read-fn #(deref meter-atom)
                        :submit-event-fn (fn [ev]
                                           (let [ev' (if (= :publish-blob (:type ev)) (assoc ev :type :put-blob) ev)
                                                 r (subnet/reduce-subnet @sub-atom ev')]
                                             (when (:applied? r) (reset! sub-atom (:state r)))
                                             r))}))
            bs (fressian/utf8->bytes "{:soak :green}")
            cid (basalt/bytes->hex (crypto/sha256 bs))
            ptr (record/sign-pointer
                 (:private ed-kp)
                 {:pointer/subnet "bitecho.org/dev"
                  :pointer/path "reports/wave45b-soak-suite-v1-14.edn"
                  :pointer/seq 1
                  :pointer/target cid
                  :pointer/authority ed-spki
                  :pointer/timestamp 1798225000000})
            b-res ((:blob-put handlers) {:bytes bs :media-type "application/edn" :subnet "bitecho.org/dev"} {:sender rot-pid})
            p-res ((:pointer-put handlers) {:pointer ptr :subnet-id "bitecho.org/dev" :path "reports/wave45b-soak-suite-v1-14.edn"} {:sender rot-pid})]
        (is (:ok? b-res) (str "server_ctx :blob-put with rotated echp1... MUST succeed: " b-res))
        (is (:ok? p-res) (str "server_ctx :pointer-put with rotated echp1... MUST succeed: " p-res))))

    (testing "Finding D3: server_shared/resolve-rotation-registry & verified state precedence over event :rotation-registry"
      (is (and (= rot-reg (server-shared/resolve-rotation-registry nil {:rotation-registry rot-reg} nil nil))
               (= rot-reg (server-shared/resolve-rotation-registry nil nil nil {:rotation-registry rot-reg}))
               (nil? (server-shared/resolve-rotation-registry nil {} {} {}))))
      (let [inst-with-reg (assoc (:instance (subnet/init-subnet-instance dev-policy)) :rotation-registry rot-reg)
            forged-reg (assoc (principal/init-rotation-registry)
                              :prev->new {ed-spki {:v1-id rogue-pid :epoch 10}}
                              :new->prev {rogue-pid ed-spki})
            adm-forged (subnet/check-gate-admission
                        dev-policy inst-with-reg
                        {:type :put-blob :sender rogue-pid :rotation-registry forged-reg})]
        (is (not (:admitted? adm-forged))
            "Forged event :rotation-registry MUST NOT override verified server (:rotation-registry state)")))))

;; =============================================================================
;; Wave 45d (Finding E): Reactive & RTO Maintenance Emit Paths Upgrade to Envelope v2
;; =============================================================================

(defn- make-finding-e-session-fixture
  "Builds a real open two-party session (`alice` = rotated ML-DSA-65 light-node under test,
   `bob` = peer) via `offer -> accept -> send`, yielding:
   - `alice-st`: `:connected? true`, `:envelope-v2-emit? true`, `:peer-caps` recording `:v2`
     for `relay-url`, and an authentic unacked `:outbox` entry (`:last-sent-ms 0`) eligible
     for 30s RTO retransmit.
   - `bob-wire`: a real signed `:v 1` `:sealed-message` from `bob` to `alice` that triggers
     an automatic `:session-ack` reply inside `handle-wire-payload`."
  [seed-str relay-url]
  (let [alice-id (make-rotated-identity (str seed-str "-alice"))
        bob-id (make-rotated-identity (str seed-str "-bob"))
        alice-dsa (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "dsa-a-" seed-str))))
        alice-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key alice-dsa)))
        alice-pub (:ed-spki alice-id)
        alice-sk (:private (:ed-kp alice-id))
        alice-rot-reg (assoc (principal/init-rotation-registry)
                             :prev->new {alice-pub {:v1-id alice-pid :epoch 10}
                                         (:v0-pid alice-id) {:v1-id alice-pid :epoch 10}}
                             :new->prev {alice-pid alice-pub})
        bob-pub (:ed-spki bob-id)
        bob-sk (:private (:ed-kp bob-id))
        a0 (-> (hub-pers/init-light-state {:pubkey-hex alice-pub}
                                          {:epoch 363500 :economy-enabled? false :subnet-id "devnet.bitecho.org"})
               (assoc :connected? true :finalized-epoch 363500 :balance 500000 :relay-url relay-url))
        b0 (-> (hub-pers/init-light-state {:pubkey-hex bob-pub}
                                          {:epoch 363500 :economy-enabled? false :subnet-id "devnet.bitecho.org"})
               (assoc :connected? true :finalized-epoch 363500 :balance 500000 :relay-url relay-url))
        extract-gossip-msg (fn [envs]
                             (some (fn [e]
                                     (when-let [p (get-in e [:event :message :payload])]
                                       (fressian/decode-wire p)))
                                   envs))
        off (hub-dispatch/handle-command a0 {"cmd" "offer" "callee" bob-pub "price" 0 "burn" 0} alice-sk)
        sid (hub-common/fx-reply off "session_id")
        b1 (first (hub-session/handle-wire-offer b0 (extract-gossip-msg (hub-common/fx-envelopes off)) bob-sk))
        acc (hub-dispatch/handle-command b1 {"cmd" "accept" "session_id" sid} bob-sk)
        a1 (first (hub-session/handle-wire-accept (:state off) (extract-gossip-msg (hub-common/fx-envelopes acc)) alice-sk))
        a2-send (hub-dispatch/handle-command a1 {"cmd" "send" "session_id" sid "text" (str "rto-" seed-str)} alice-sk)
        alice-st (-> (:state a2-send)
                     (update-in [:sessions sid :outbox]
                                (fn [ob] (into {} (map (fn [[k v]] [k (assoc v :last-sent-ms 0 :sent-at 0)]) ob))))
                     (assoc :security-flags {:envelope-v2-emit? true :envelope-v2-pin-persist? true}
                            :env2-state {:peer-caps {(ln-shared/normalize-env2-peer-key relay-url)
                                                     {:max-v 2 :supports-v2? true :source :probe}}}))
        bob-send (hub-dispatch/handle-command (:state acc) {"cmd" "send" "session_id" sid "text" (str "hi-alice-" seed-str)} bob-sk)
        bob-env (first (hub-common/fx-envelopes bob-send))
        bob-dsa (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "bob-dsa-" seed-str))))
        bob-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key bob-dsa)))
        bob-v2-signed (core-mesh/wrap-agent-event-detailed
                       (:event bob-env) bob-pub bob-sk nil
                       {:envelope-v2-emit? true
                        :mldsa65-signer {:signer-alg :mldsa65 :principal-id bob-pid
                                         :signer-pk (:public-key bob-dsa)
                                         :signer-sk (:private-key bob-dsa)}
                        :env2-state {:peer-caps {relay-url {:min-v 1 :max-v 2}}}
                        :peer-id relay-url
                        :epoch 363500})
        bob-wire (core-mesh/encode-agent-envelope-wire (:envelope bob-v2-signed))
        alice-identity {:pubkey-hex alice-pub
                        :privkey-bytes alice-sk
                        :principal-id alice-pid
                        :mldsa65-pk-hex (basalt/bytes->hex (:public-key alice-dsa))
                        :mldsa65-privkey-bytes (:private-key alice-dsa)}]
    {:alice-id (assoc alice-id :v1-pid alice-pid :rot-reg alice-rot-reg)
     :bob-id bob-id
     :sid sid
     :alice-st alice-st
     :alice-identity alice-identity
     :bob-env bob-env
     :bob-wire bob-wire
     :bob-hex (basalt/bytes->hex bob-wire)}))

(defspec ^{:doc "Wave 45d Finding E: verifies all reactive & RTO maintenance emit paths upgrade outbound unicast :receive-gossip envelopes to Envelope v2 with zero relay downgrades."}
  prop-finding-e-reactive-and-rto-envelopes-upgrade-to-v2-zero-downgrade 15
  (prop/for-all [seed-id (gen/fmap #(str "w45d-e-" %) gen/nat)]
                (let [relay-url "https://ns2.bitecho.org/relay/v1"
                      {:keys [alice-st alice-identity bob-hex bob-wire]}
                      (make-finding-e-session-fixture seed-id relay-url)
                      cli-opts {:envelope-v2-emit? true :relay-url relay-url}
                      verify-no-downgrade (fn [emitted-envs]
                                            (and (seq emitted-envs)
                                                 (every? #(= 2 (:v %)) emitted-envs)
                                                 (every?
                                                  (fn [e]
                                                    (let [wb (core-mesh/encode-agent-envelope-wire e)
                                                          res (env2/decode-envelope-v2-wire
                                                               wb {:envelope-v2-read? true :channel :http :allow-v0? false})]
                                                      (and (:ok? res)
                                                           (= 2 (:wire-version res)))))
                                                  emitted-envs)))
                      ;; 1. run-serve-maintenance-tick! (30s RTO retransmit-unacked-outbox)
                      sa1 (atom alice-st)
                      rto-sent (atom [])
                      _ (ln-shared/run-serve-maintenance-tick!
                         sa1 (atom {:transport :http-relay :relay-url relay-url :send-fn (constantly true)})
                         (atom {}) (atom {}) alice-identity nil cli-opts
                         {:save-state-async! (fn [_ _] nil)
                          :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! rto-sent into envs))
                          :emit! (fn [_] nil)
                          :dispatch-cmd! (fn [_] nil)})
                      ;; 2. ingest-relay-poll-batch! (inbound :sealed-message -> auto :session-ack)
                      sa2 (atom alice-st)
                      poll-routed (atom [])
                      poll-sub (atom [])
                      _ (ln-shared/ingest-relay-poll-batch!
                         {"messages" [{"seq" 1 "envelope_hex" bob-hex}] "broadcasts" []}
                         0 0 sa2 nil alice-identity (atom {}) (atom {}) (atom {})
                         {:transport :validator-dc :send-fn (constantly true)} relay-url
                         {:hex->bytes basalt/hex->bytes
                          :event-out (fn [_] nil)
                          :opts cli-opts
                          :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! poll-routed into envs))
                          :submit-relay! (fn [_ env] (swap! poll-sub conj env))})
                      ;; 3. poll-and-ingest-relay-once! (auto-envs returned to run-ctl!)
                      sa3 (atom alice-st)
                      once-envs (atom nil)
                      _ (ln-shared/poll-and-ingest-relay-once!
                         relay-url alice-identity sa3 nil cli-opts
                         {:poll-relay! (fn [_ _ _ _ cb] (cb {"messages" [{"seq" 1 "envelope_hex" bob-hex}] "broadcasts" []}))
                          :hex->bytes basalt/hex->bytes
                          :ack-relay! (fn [_ _ _ _ _] nil)}
                         (fn [envs] (reset! once-envs envs)))
                      ;; 4. make-client-callbacks :on-message (validator DataChannel inbound)
                      sa4 (atom alice-st)
                      dc-sent (atom [])
                      cbs (ln-shared/make-client-callbacks
                           :fake-node (atom 1) (fn [_] nil) (atom (constantly true))
                           (assoc cli-opts :identity alice-identity :state-atom sa4 :peer-id relay-url
                                  :p2p-peers-atom (atom {}) :ingress-peers-atom (atom {}))
                           {:with-state-lock! (fn [_ f] (f))
                            :node-transport-ip (constantly "127.0.0.1")
                            :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! dc-sent into envs))
                            :dispatch-auto-reply! (fn [envs _ _ _ _ _ _] (swap! dc-sent into envs))})
                      _ ((:on-message cbs) {:payload bob-wire})]
                  (and (verify-no-downgrade @rto-sent)
                       (pos? (schema/long0 (get-in @sa1 [:diagnostics :env2-tx-count])))
                       (verify-no-downgrade @poll-routed)
                       (verify-no-downgrade @poll-sub)
                       (verify-no-downgrade @once-envs)
                       (verify-no-downgrade @dc-sent)))))

(deftest wave45d-finding-e-p2p-ingress-direct-n1-and-d5-preservation-test
  (let [relay-url "https://ns3.bitecho.org/relay/v1"
        {:keys [alice-id bob-id alice-st alice-identity bob-wire bob-hex]}
        (make-finding-e-session-fixture "w45d-unit" relay-url)
        cli-opts {:envelope-v2-emit? true :envelope-v2-pin-persist? true :relay-url relay-url}
        env2-ctx {:identity alice-identity :opts cli-opts :peer-id relay-url}]
    (testing "Finding E5 (M1): ingest-p2p-https-poll-batch! and make-p2p-dc-peer-handlers thread :env2-ctx to upgrade mesh-routed auto-replies to :v 2"
      (let [sa-https (atom alice-st)
            sent-https (atom [])
            _ (ln-shared/ingest-p2p-https-poll-batch!
               sa-https {"messages" [{"seq" 1 "envelope_hex" bob-hex}] "broadcasts" []}
               relay-url (:privkey-bytes alice-identity) nil
               (fn [envs _ _ _ _ _] (swap! sent-https into envs))
               (atom {}) (atom {}) 0 0 basalt/hex->bytes nil env2-ctx)
            sa-dc (atom alice-st)
            sent-dc (atom [])
            dc-h (ln-shared/make-p2p-dc-peer-handlers
                  {:state-atom sa-dc :p2p-peers-atom (atom {}) :ingress-peers-atom (atom {})
                   :peer-pk (:ed-spki bob-id) :sid "s-dc" :privkey-bytes (:privkey-bytes alice-identity)
                   :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! sent-dc into envs))
                   :cand {:host "127.0.0.1" :port 9000}
                   :dial-info {:peer-pk (:ed-spki bob-id) :env2-ctx env2-ctx}
                   :normalize-fingerprint identity :client-node nil
                   :get-channel-id (constantly 1) :assigned-gen (atom 1)
                   :on-close-fired? (atom false) :bytes-pred (constantly false)
                   :api-send! (constantly true) :api-close! (constantly nil)})
            _ ((:on-message dc-h) {:payload bob-wire})]
        (is (and (seq @sent-https) (every? #(= 2 (:v %)) @sent-https))
            "HTTPS P2P poll caller MUST upgrade mesh-routed :session-ack to Envelope v2")
        (is (and (seq @sent-dc) (every? #(= 2 (:v %)) @sent-dc))
            "DataChannel P2P handler caller MUST upgrade mesh-routed :session-ack via (:env2-ctx dial-info)")))

    (testing "Finding E6 + L2: direct P2P N-1 preservation on open leg, AND automatic :v 2 upgrade if direct-send fails mid-flight onto mesh"
      (let [sa (atom alice-st)
            bob-norm (hub-common/normalize-pubkey-hex (:ed-spki bob-id))
            p2p-peers (atom {bob-norm {:send-fn (constantly false)}})
            direct-env (assoc (hub-common/build-gossip-envelope
                               (:ed-spki alice-id) (:private (:ed-kp alice-id))
                               (hub-common/freeze-payload {:bitecho/type :session-ack :session-id "s1"})
                               0 "devnet.bitecho.org")
                              :p2p-direct? true :p2p-peer bob-norm)
            out-with-leg (ln-shared/upgrade-reactive-envelopes!
                          sa [direct-env] alice-identity cli-opts relay-url p2p-peers (atom {}))
            out-no-leg (ln-shared/upgrade-reactive-envelopes!
                        sa [direct-env] alice-identity cli-opts relay-url (atom {}) (atom {}))
            mesh-captured (atom [])
            _ (ln-shared/route-net-envelope!
               (first out-with-leg) (fn [e] (swap! mesh-captured conj e) true)
               p2p-peers (atom {}) sa (:privkey-bytes alice-identity))]
        (is (= 2 (:v (first out-with-leg)))
            "Wave 49 H2: open direct P2P leg upgrades to :v 2 while preserving routing hints via metadata")
        (is (true? (hub-dispatch/env-routing-hint (first out-with-leg) :p2p-direct?))
            "Wave 49 H2: :p2p-direct? hint is preserved via Clojure metadata on upgraded :v 2 envelope")
        (is (not (contains? (first out-with-leg) :p2p-direct?))
            "Wave 49 H2: routing hints MUST NOT pollute :v 2 outer wire keys")
        (is (= 2 (:v (first out-no-leg)))
            "When NO direct P2P leg is open, envelope falls back to mesh and MUST upgrade to :v 2")
        (is (= 2 (:v (first @mesh-captured)))
            "L2: When direct-send returns false and route-net-envelope! falls back to mesh, mesh submission MUST upgrade to :v 2")))

    (testing "Finding E7 (Wave 49 post-D5 deletion): broadcast unconditionally upgrades to :v 2 when :envelope-v2-emit? is true"
      (let [sa (atom alice-st)
            bcast-env (hub-common/build-gossip-envelope
                       (:ed-spki alice-id) (:private (:ed-kp alice-id))
                       (hub-common/freeze-payload {:bitecho/type :p2p-broadcast
                                                   :type :p2p-broadcast
                                                   :subnet-id "chat/simon-nexus-axiom"
                                                   :sender (:ed-spki alice-id)
                                                   :seq 1 :text "mixed" :epoch 363500})
                       0 "chat/simon-nexus-axiom")
            out (ln-shared/upgrade-reactive-envelopes!
                 sa [bcast-env] alice-identity
                 (assoc cli-opts :subnet-subscriber-ids ["unpinned-browser-v1"])
                 relay-url (atom {}) (atom {}))]
        (is (= 2 (:v (first out)))
            "Wave 49: broadcast MUST upgrade unconditionally to :v 2 (D5 mixed-subnet exemption deleted)")))

    (testing "Finding E8 (M2): merge-diagnostics-deltas! preserves concurrent sibling diagnostic increments without full-map clobber"
      (let [sa (atom (assoc alice-st :diagnostics {:env2-tx-count 10 :auto-sync-failed 3}))
            ;; Simulate a concurrent thread incrementing :auto-sync-failed and :env2-tx-count between snapshot and merge
            before-diag (:diagnostics @sa)
            _ (swap! sa #(-> % (update-in [:diagnostics :auto-sync-failed] inc)
                             (update-in [:diagnostics :env2-tx-count] inc)))
            after-diag (update before-diag :env2-tx-count inc)]
        (ln-shared/merge-diagnostics-deltas! sa before-diag after-diag)
        (is (= 4 (get-in @sa [:diagnostics :auto-sync-failed]))
            "Concurrent sibling counter increment MUST NOT be overwritten")
        (is (= 12 (get-in @sa [:diagnostics :env2-tx-count]))
            "Delta (+1) MUST compose cleanly with concurrent increment (+1) => 12")))))

;; =============================================================================
;; Wave 45e (Finding F — Strict TDD RED-first):
;; Storage-RPC reads/writes (`:pointer-get`, `:blob-get-chunk`, `:blob-put-chunk`,
;; `:pointer-put`, `fetch-relay-pointer-seq-result`) MUST honor state-hydrated
;; startup CLI `:envelope-v2-*` flags (preserving `CLI > config-pointer > default-OFF`
;; precedence!) and match `peer-caps` across full URL (`/relay/v1`) and origin URL.
;; =============================================================================

(defspec ^{:doc "Wave 45e Finding F: Storage-RPC reads/writes honor state-hydrated CLI --envelope-v2-emit=true and match full/origin relay peer-caps while preserving CLI > config-pointer > default-OFF precedence."}
  prop-finding-f-storage-rpc-honors-state-hydrated-cli-policy-and-origin-caps 20
  (prop/for-all [seed-n gen/nat]
                (let [origin-url (str "https://ns" (inc (mod seed-n 3)) ".bitecho.org")
                      relay-url (str origin-url "/relay/v1")
                      {:keys [alice-identity]} (make-finding-e-session-fixture (str "w45e-f-" seed-n) relay-url)
                      ;; Hydrate startup state with CLI --envelope-v2-emit=true and NO config-pointer-env2-override
                      hyd (conn-core/hydrate-startup-state
                           nil alice-identity {:nodes [] :economy-enabled? false}
                           {:envelope-v2-read? true
                            :envelope-v2-emit? true
                            :envelope-v2-pin-persist? true
                            :envelope-v2-pin-enforce? false
                            :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist?}
                            :relay-url relay-url})
                      ;; Record peer capability ONLY on full /relay/v1 URL (as /statusz probe does)
                      st-emit (ln-shared/record-peer-env2-capability (:state hyd) relay-url true)
                      sa (atom st-emit)
                      captured-vers (atom [])
                      capture-http-rpc! (fn [_ep wire-bytes _opts on-res]
                                          (let [d (env2/decode-envelope-v2-wire
                                                   wire-bytes {:envelope-v2-read? true :channel :http :allow-v0? false})]
                                            (swap! captured-vers conj (:wire-version d))
                                            (on-res {:ok? false :status 404 :error :not-found})))
                      bare-rpc-opts {:identity alice-identity
                                     :pubkey-hex (:pubkey-hex alice-identity)
                                     :privkey-bytes (:privkey-bytes alice-identity)}
                      ;; 1. fetch-and-hydrate-artifact-pointer! with origin URL + bare rpc-opts (no CLI env2 flags!)
                      _ (ln-shared/fetch-and-hydrate-artifact-pointer!
                         sa [origin-url] "bitecho.org/dev" "reviews/probe.edn" bare-rpc-opts
                         {:bytes-pred fressian/bytes? :send-http-rpc! capture-http-rpc!
                          :legacy-get-pointer! (fn [_ _ cb] (cb nil))}
                         (fn [_] nil))
                      ;; 2. fetch-and-hydrate-artifact-blob! with origin URL + bare rpc-opts
                      dummy-bytes (fressian/utf8->bytes (str "blob-" seed-n))
                      dummy-cid (basalt/bytes->hex (crypto/sha256 dummy-bytes))
                      _ (ln-shared/fetch-and-hydrate-artifact-blob!
                         nil sa origin-url dummy-cid bare-rpc-opts
                         {:bytes-pred fressian/bytes? :send-http-rpc! capture-http-rpc!
                          :legacy-get-blob! (fn [_ _ cb] (cb {:ok? false}))}
                         (fn [_] nil))
                      ;; 3. post-artifact-to-relay! with :storage-rpc-state-snapshot (no :conn-opts!)
                      ptr (:pointer (record/sign-record-pointer
                                     (:privkey-bytes alice-identity)
                                     {:pointer/authority (:pubkey-hex alice-identity)
                                      :pointer/subnet "bitecho.org/dev"
                                      :pointer/path "reviews/probe.edn"
                                      :pointer/seq 1
                                      :pointer/target dummy-cid
                                      :pointer/leader-term 1
                                      :pointer/proof {:proof/type :self}}))
                      snap (select-keys @sa ln-shared/env2-snapshot-keys)
                      _ (ln-shared/post-artifact-to-relay!
                         origin-url "artifact-put"
                         {"ok" true
                          "blob" {:blob/cid dummy-cid :blob/bytes dummy-bytes :blob/media-type "application/edn"}
                          "pointer" ptr
                          "subnet_id" "bitecho.org/dev"
                          :blob-auth-identity alice-identity
                          :storage-rpc-state-snapshot snap}
                         {:bytes-pred fressian/bytes? :send-http-rpc! capture-http-rpc!
                          :legacy-upload! (fn [_ cb] (cb {:ok? false}))}
                         (fn [_] nil))
                      ;; 4. Precedence invariants (N4: --envelope-v2-emit retired; test active --envelope-v2-pin-enforce precedence):
                      ;;    explicit CLI false beats config-pointer true; config-pointer true beats non-explicit default false.
                      st-default-off (:state (conn-core/hydrate-startup-state
                                              nil alice-identity {:nodes [] :economy-enabled? false}
                                              {:envelope-v2-read? true :envelope-v2-pin-enforce? false
                                               :envelope-v2-explicit-cli-keys #{}}))
                      st-cli-false-vs-ptr (assoc (:state (conn-core/hydrate-startup-state
                                                          nil alice-identity {:nodes [] :economy-enabled? false}
                                                          {:envelope-v2-read? true :envelope-v2-pin-enforce? false
                                                           :envelope-v2-explicit-cli-keys #{:envelope-v2-pin-enforce?}}))
                                                 :config-pointer-env2-override {:envelope-v2-pin-enforce? true})
                      st-ptr-true (assoc st-default-off :config-pointer-env2-override {:envelope-v2-pin-enforce? true})
                      pol-default (ln-shared/resolve-light-node-effective-env2-policy st-default-off nil)
                      pol-cli-false (ln-shared/resolve-light-node-effective-env2-policy st-cli-false-vs-ptr nil)
                      pol-ptr-true (ln-shared/resolve-light-node-effective-env2-policy st-ptr-true nil)]
                  (and (= 3 (count @captured-vers))
                       (every? #(= 2 %) @captured-vers)
                       (false? (:envelope-v2-pin-enforce? pol-default))
                       (false? (:envelope-v2-pin-enforce? pol-cli-false))
                       (true? (:envelope-v2-pin-enforce? pol-ptr-true))))))

;; =============================================================================
;; BIP-078A: Canonical Record-Table Capability/Tombstone & Legacy Read Parity
;; =============================================================================

(defspec ^{:fast true
           :doc "BIP-078A: Canonical :record-table capability/tombstone writes, legacy snapshot restart-safe read parity, and read-index/record-table helpers."}
  prop-bip078a-canonical-record-table-and-legacy-read-parity 40
  (prop/for-all [sub (gen/elements ["bitecho.org/dev" "global"])
                 hex-ch (gen/elements [\a \b \c \d \e \f \1 \2])
                 wrapped? gen/boolean
                 s1 (gen/choose 1 20)]
                (let [c1 (apply str (repeat 64 hex-ch))
                      c2 (apply str (repeat 64 \9))
                      mk #(hash-map :pointer/subnet sub :pointer/path %1 :pointer/target %2 :pointer/seq %3 :pointer/leader-term 1 :pointer/authority "alice")
                      cp "capability/alice/svc"
                      st1 (:state (record/apply-pointer-record {} (mk cp c1 s1) {:capability? true :strict-delta? false}))
                      st2 (:state (record/apply-pointer-record st1 (mk "docs/a.md" nil (inc s1)) {:strict-delta? false}))
                      st3 (:state (record/apply-pointer-record st2 (mk "docs/a.md" c2 (+ s1 2)) {:strict-delta? false}))
                      b1 (mk "bounty/b1" c2 s1)
                      leg {:artifact-pointers {[sub "docs/l.md"] (mk "docs/l.md" c1 s1)}
                           :pointers {[sub "docs/tp.md"] (mk "docs/tp.md" nil (inc s1))}
                           :artifact-tombstones {[sub "docs/tm.md"] (mk "docs/tm.md" nil (inc s1))}
                           :capabilities {[sub "bounty/b1"] (if wrapped? {:pointer b1} b1)}}
                      lifted (record/lift-and-strip-legacy-pointers leg)
                      folded (:state (record/fold-tombstones {} (:artifact-tombstones leg)))
                      ri {:idx s1}
                      rs (record/attach-read-index {:x 1} ri)
                      rt (record/init-record-table)]
                  (and (nil? (:capabilities st1)) (nil? (:artifact-tombstones st2)) (nil? (:artifact-tombstones folded))
                       (= c1 (:pointer/target (record/state-resolve-capability st1 sub cp)))
                       (contains? (record/collect-state-pinned-cids st1) c1)
                       (some? (record/state-resolve-tombstone st2 sub "docs/a.md"))
                       (nil? (record/state-resolve-tombstone st3 sub "docs/a.md"))
                       (= c2 (:pointer/target (record/state-resolve-pointer st3 sub "docs/a.md")))
                       (every? #(and (= c1 (:pointer/target (record/state-resolve-pointer % sub "docs/l.md")))
                                     (some? (record/state-resolve-tombstone % sub "docs/tp.md"))
                                     (some? (record/state-resolve-tombstone % sub "docs/tm.md"))
                                     (= c2 (:pointer/target (record/state-resolve-capability % sub "bounty/b1"))))
                               [leg lifted])
                       (some? (record/state-resolve-tombstone folded sub "docs/tm.md"))
                       (identical? rs (record/attach-read-index rs ri))
                       (not (contains? (record/strip-read-index rs) :read-index))
                       (= rt (:record-table (record/set-record-table {} rt)))))))
