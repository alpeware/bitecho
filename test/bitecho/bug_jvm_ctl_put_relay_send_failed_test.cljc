(ns bitecho.bug-jvm-ctl-put-relay-send-failed-test
  "Strict TDD tests for BUG-JVM-CTL-PUT-RELAY-SEND-FAILED:
   1. Pure classification of HTTP relay `/relay/v1/send` transport failures vs semantic/application
      rejections (`insufficient-burn`, `invalid-signature`, `stale-pointer-seq`, HTTP 4xx).
   2. Single-Authority connection lifecycle reducer (`conn/transition-conn`) invariant:
      `:send-rejected` never transitions `:open` -> `:failed`, preserves `:send-fn`, emits zero
      `:close-node` effects, and records counted Rule 5 `:diagnose`.
   3. Shared `handle-serve-line!` & JVM `--relay-url` `ctl put` / `artifact-put` integration:
      surfaces structured upstream error (`insufficient-burn`, `stale-pointer-seq`) instead of
      masking as `send-failed` and keeps daemon connection `:open` / `:connected? true`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?@(:clj [[bitecho.shell.light-node :as light-shell]
                      [clojure.data.json :as json]
                      [clojure.string :as str]]))
  #?(:clj (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
                   [java.net InetSocketAddress]
                   [java.nio.charset StandardCharsets])))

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
      (is (false? (:ok? r1)))
      (is (= :transport-failure (:kind r1)))
      (is (false? (:permanent? r1)))
      (is (= 429 (:status r1)))
      (is (= 1500 (:retry-after-ms r1)))
      (is (= "server-busy-backpressure" (:error r1)))

      (is (false? (:ok? r2)))
      (is (= :transport-failure (:kind r2)))
      (is (false? (:permanent? r2)))
      (is (= 429 (:status r2)))
      (is (= 3000 (:retry-after-ms r2)))))

  (testing "L1: {:ok true} never overrides non-2xx HTTP error status (4xx/5xx fails closed)"
    (let [r400 (hub-storage/classify-relay-send-result {"ok" true "status" 400})
          r429 (hub-storage/classify-relay-send-result {"ok" true "status" 429 "retry_after_ms" 500})
          r503 (hub-storage/classify-relay-send-result {:ok true :status 503})]
      (is (false? (:ok? r400)))
      (is (= :semantic-rejection (:kind r400)))
      (is (true? (:permanent? r400)))
      (is (= 400 (:status r400)))

      (is (false? (:ok? r429)))
      (is (= :transport-failure (:kind r429)))
      (is (false? (:permanent? r429)))
      (is (= 500 (:retry-after-ms r429)))

      (is (false? (:ok? r503)))
      (is (= :transport-failure (:kind r503)))
      (is (false? (:permanent? r503)))
      (is (= 503 (:status r503))))))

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
                                close-effs (filter #(= :close-node (:effect %)) effs)]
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
                                 (= :ignore-stale (:effect (first effs)))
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
      (is (= 1 (:dropped @conn-atom)))
      (is (= "insufficient-burn" (:last-error @conn-atom)))
      (is (= 1 (count @diag-events)))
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
                 conn-atom (atom (light-shell/init-conn-state))
                 conn-opts {:relay-url url :state-atom state-atom}
                 ;; Connect to mock relay using real JVM connect-validators!
                 _ (light-shell/apply-conn-event! conn-atom {:type :dial-started :generation 1} conn-opts)
                 conn-res (light-shell/connect-validators! ident {} conn-opts)
                 _ (is (true? (:ok? conn-res)))
                 _ (light-shell/apply-conn-event! conn-atom (assoc conn-res :type :dial-ok :generation 1) conn-opts)
                 _ (is (= :open (:phase @conn-atom)))
                 out-sw (java.io.StringWriter.)
                 ctx {:state-atom state-atom
                      :conn-atom conn-atom
                      :identity ident
                      :bootstrap {:relay-url url}
                      :conn-opts conn-opts
                      :out-writer (java.io.PrintWriter. out-sw true)}
                 ;; 1. artifact-put with burn 10 -> relay rejects with HTTP 400 {"ok":false,"error":"insufficient-burn"}
                 resp1 (light-shell/handle-serve-line!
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
             (let [resp2 (light-shell/handle-serve-line!
                          {"cmd" "put"
                           "path" "/test/good-burn.txt"
                           "text" "hello world"
                           "burn" 100}
                          ctx)]
               (is (true? (get resp2 "ok")) (pr-str resp2))
               (is (= [url] (get resp2 "confirmed_replicas")) (pr-str resp2))
               (is (= :open (:phase @conn-atom)))
               (is (true? (:connected? @state-atom)))
               (is (some #(= "/artifact/v1/blob" (:path %)) @req-log-atom))
               (is (some #(= "/artifact/v1/pointer" (:path %)) @req-log-atom)))

             ;; 3. Pointer upload HTTP 409 stale-pointer-seq surfaces upstream error detail and keeps :open
             (reset! ptr-resp-atom {:status 409 :body {"ok" false "error" "stale-pointer-seq"}})
             (let [resp3 (light-shell/handle-serve-line!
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
