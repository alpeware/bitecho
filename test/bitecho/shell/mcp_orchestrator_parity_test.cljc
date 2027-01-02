(ns bitecho.shell.mcp-orchestrator-parity-test
  "Automation & parity guard suite for FOLLOWUP-MCP-SHARED-ORCHESTRATOR-PARITY:
   - Rule 6 verb-class parity across `run-one-shot!` and `execute-mcp-command-async!`
     via `ln-shared/execute-hydrated-command-async!`.
   - Shared async JSON-RPC / Streamable HTTP / stdio line dispatchers across JVM, Node.js, and Browser.
   - Live JVM `run-mcp-http!` (`--mcp-port` loopback/CORS/Origin-guard/413/202/200) and `run-mcp!` stdio."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.schema :as schema]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [bitecho.shell.light-node :as light-node]
               :cljs [bitecho.browser-main :as browser-main])
            #?(:clj [clojure.data.json :as json])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]]))
  #?(:clj (:import [java.io BufferedReader StringReader StringWriter PrintWriter]
                   [java.net Socket URI]
                   [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
                   [java.nio.charset StandardCharsets]
                   [java.nio.file Files])))

(defn- make-test-identity []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (fressian/bytes->hex (:public-key kp))
     :pubkey (fressian/bytes->hex (:public-key kp))
     :privkey-bytes (:private-key kp)}))

(defn- make-test-state [id]
  (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"}))

(defn- call-mcp-sync
  [state-atom id cmd-map io & [opts]]
  (let [out (atom ::pending)]
    (schema/execute-mcp-command-async!
     nil state-atom id nil "https://relay.example/relay/v1"
     cmd-map (or opts {})
     (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
     #(reset! out %))
    @out))

(deftest test-execute-mcp-command-async-full-verb-class-parity
  (let [id (make-test-identity)
        delegate-noop (fn [_sd _m _o cb] (cb nil))]
    (testing "faucet-claim, statusz, stage-c, chunked artifact, net storage/artifact-put, and directory-lookup all route identically through execute-hydrated-command-async!"
      (let [calls (atom [])
            state-atom (atom (make-test-state id))
            io {:try-delegate-to-daemon! delegate-noop
                :handle-faucet-claim! (fn [m _sa _id cb]
                                        (swap! calls conj [:faucet-claim (get m "cmd")])
                                        (cb {:response {"ok" true "verb" "faucet-claim"}}))
                :handle-statusz! (fn [_m _sa _id rurl _o cb]
                                   (swap! calls conj [:statusz rurl])
                                   (cb {:response {"ok" true "verb" "statusz"}}))
                :handle-stage-c-verb! (fn [v _m _sa _id _sf _rurl _o cb]
                                        (swap! calls conj [:stage-c v])
                                        (cb {:response {"ok" true "verb" (str v)}}))
                :handle-artifact-put-chunked! (fn [m _sa _id _rurl cb]
                                                (swap! calls conj [:chunk-put (get m "path")])
                                                (cb {:response {"ok" true "verb" "artifact-put-chunked"}}))
                :handle-artifact-get-chunked! (fn [m _sa _id _rurl cb]
                                                (swap! calls conj [:chunk-get (get m "path")])
                                                (cb {:response {"ok" true "verb" "artifact-get-chunked"}}))
                :post-artifact! (fn [rurl verb intent cb]
                                  (swap! calls conj [:post-artifact verb rurl (some? (:cid intent))])
                                  (cb {:ok? true :endpoints [rurl] :confirmed-replicas [rurl]}))
                :fetch-directory-descriptor! (fn [dom nick _o cb]
                                               (swap! calls conj [:dir-fetch dom nick])
                                               (cb {"nickname" nick
                                                    "domain" dom
                                                    "pubkey" (:pubkey-hex id)}))
                :enrich-artifact-cmd-map (fn [v m]
                                           (when (= v "directory-lookup")
                                             (swap! calls conj [:dir-enriched (some? (get m "descriptor"))]))
                                           m)}]
        (is (and (= {"ok" true "verb" "faucet-claim"}
                    (call-mcp-sync state-atom id {"cmd" "faucet-claim"} io))
                 (= {"ok" true "verb" "statusz"}
                    (call-mcp-sync state-atom id {"cmd" "statusz"} io))
                 (= {"ok" true "verb" "rotate-principal"}
                    (call-mcp-sync state-atom id {"cmd" "rotate-principal"} io))
                 (= {"ok" true "verb" "artifact-put-chunked"}
                    (call-mcp-sync state-atom id {"cmd" "artifact-put-chunked" "path" "p/a.bin"} io))
                 (= {"ok" true "verb" "artifact-get-chunked"}
                    (call-mcp-sync state-atom id {"cmd" "artifact-get-chunked" "path" "p/a.bin"} io))))
        (let [st-resp (call-mcp-sync state-atom id {"cmd" "storage-put" "text" "hello"} io)
              art-resp (call-mcp-sync state-atom id {"cmd" "artifact-put" "path" "docs/a.txt" "text" "hi"} io)
              _dir-resp (call-mcp-sync state-atom id {"cmd" "directory-lookup" "nickname" "lumen" "domain" "bitecho.org"} io)]
          (is (true? (get st-resp "ok")))
          (is (true? (get art-resp "ok"))))
        (is (= [[:faucet-claim "faucet-claim"]
                [:statusz "https://relay.example/relay/v1"]
                [:stage-c "rotate-principal"]
                [:chunk-put "p/a.bin"]
                [:chunk-get "p/a.bin"]
                [:post-artifact "storage-put" "https://relay.example/relay/v1" true]
                [:post-artifact "artifact-put" "https://relay.example/relay/v1" true]
                [:dir-fetch "bitecho.org" "lumen"]
                [:dir-enriched true]]
               @calls))))

    (testing "optional runtime-specific IO ports fail closed with unsupported-in-runtime when omitted"
      (let [state-atom (atom (make-test-state id))
            minimal-io {:try-delegate-to-daemon! delegate-noop}]
        (doseq [verb ["faucet-claim" "statusz" "rotate-principal" "artifact-put-chunked" "artifact-get-chunked" "storage-put" "artifact-put"]]
          (let [resp (call-mcp-sync state-atom id {"cmd" verb} minimal-io)]
            (is (= false (get resp "ok")) (str "expected false for omitted port on " verb))
            (is (= "unsupported-in-runtime" (get resp "error")) (str "expected unsupported-in-runtime for " verb))
            (is (= verb (get resp "verb")))))))

    (testing "fails closed with missing-delegate-fn when no delegate port is provided"
      (let [state-atom (atom (make-test-state id))]
        (is (= {"ok" false "error" "missing-delegate-fn"}
               (call-mcp-sync state-atom id {"cmd" "status"} {})))))))

(deftest test-shared-async-jsonrpc-and-http-line-dispatchers
  (let [write-json (fn [m]
                     #?(:clj (json/write-str m)
                        :cljs (.stringify js/JSON (clj->js m))))
        parse-json (fn [s]
                     #?(:clj (try (json/read-str s) (catch Exception _ nil))
                        :cljs (try (let [v (js->clj (.parse js/JSON s) :keywordize-keys false)]
                                     (when (map? v) v))
                                   (catch :default _ nil))))
        async-exec (fn [cmd-map cb]
                     (if (= (get cmd-map "cmd") "boom")
                       (throw (ex-info "boom-err" {}))
                       (cb {"ok" true "echo" (get cmd-map "cmd")})))]
    (testing "schema/handle-jsonrpc-request-async handles initialize, tools/list, tools/call, notification, errors"
      (let [res-init (atom nil)
            res-notif (atom ::unset)
            res-call (atom nil)
            res-boom (atom nil)]
        (schema/handle-jsonrpc-request-async {"jsonrpc" "2.0" "id" 1 "method" "initialize"} async-exec write-json #(reset! res-init %))
        (schema/handle-jsonrpc-request-async {"jsonrpc" "2.0" "method" "notifications/initialized"} async-exec write-json #(reset! res-notif %))
        (schema/handle-jsonrpc-request-async {"jsonrpc" "2.0" "id" 2 "method" "tools/call" "params" {"name" "bitecho_identity" "arguments" {"action" "status"}}}
                                             async-exec write-json #(reset! res-call %))
        (schema/handle-jsonrpc-request-async {"jsonrpc" "2.0" "id" 3 "method" "tools/call" "params" {"name" "bitecho_ctl" "arguments" {"cmd" "boom"}}}
                                             async-exec write-json #(reset! res-boom %))
        (is (and (= schema/mcp-protocol-version (get-in @res-init ["result" "protocolVersion"]))
                 (nil? @res-notif)
                 (= false (get-in @res-call ["result" "isError"]))))
        (is (= true (get-in @res-boom ["result" "isError"])))))

    (testing "schema/handle-mcp-http-jsonrpc-body-async maps parse errors -> 400, notifications -> 202 nil, valid -> 200"
      (let [r400 (atom nil) r202 (atom nil) r200 (atom nil)]
        (schema/handle-mcp-http-jsonrpc-body-async "{not-json" parse-json async-exec write-json #(reset! r400 %))
        (schema/handle-mcp-http-jsonrpc-body-async "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"
                                                   parse-json async-exec write-json #(reset! r202 %))
        (schema/handle-mcp-http-jsonrpc-body-async "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}"
                                                   parse-json async-exec write-json #(reset! r200 %))
        (is (and (= 400 (:status @r400))
                 (= -32700 (get-in @r400 [:body "error" "code"]))
                 (= {:status 202 :body nil} @r202)
                 (= 200 (:status @r200))))
        (is (= (count schema/curated-mcp-tools)
               (count (get-in @r200 [:body "result" "tools"]))))))

    (testing "schema/handle-mcp-jsonrpc-line-async! ignores blank lines, reports -32700, and dispatches async"
      (let [rb (atom ::unset) rm (atom nil) rc (atom nil)]
        (schema/handle-mcp-jsonrpc-line-async! "   \n" parse-json write-json async-exec #(reset! rb %))
        (schema/handle-mcp-jsonrpc-line-async! "bad" parse-json write-json async-exec #(reset! rm %))
        (schema/handle-mcp-jsonrpc-line-async! "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"bitecho_identity\",\"arguments\":{\"action\":\"status\"}}}"
                                               parse-json write-json async-exec #(reset! rc %))
        (is (and (nil? @rb)
                 (= -32700 (get-in @rm ["error" "code"]))
                 (= 9 (get @rc "id"))))
        (is (= false (get-in @rc ["result" "isError"])))))))

#?(:clj
   (defn- http-req
     [^HttpClient client ^String method ^String url ^String body headers]
     (let [builder (-> (HttpRequest/newBuilder)
                       (.uri (URI/create url)))
           _ (doseq [[k v] headers]
               (.header builder (str k) (str v)))
           pub (if (some? body)
                 (HttpRequest$BodyPublishers/ofString body StandardCharsets/UTF_8)
                 (HttpRequest$BodyPublishers/noBody))
           req (-> builder (.method method pub) (.build))]
       (.send client req (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8)))))

#?(:clj
   (defn- raw-http-post
     [port raw-req]
     (with-open [sock (Socket. "127.0.0.1" (int port))]
       (.setSoTimeout sock 3000)
       (let [os (.getOutputStream sock)]
         (.write os (.getBytes raw-req StandardCharsets/UTF_8))
         (.flush os))
       (let [br (BufferedReader. (java.io.InputStreamReader. (.getInputStream sock) StandardCharsets/UTF_8))
             status-line (.readLine br)]
         (loop [headers {}]
           (let [ln (.readLine br)]
             (if (or (nil? ln) (str/blank? ln))
               (let [cl (some-> (get headers "content-length") Long/parseLong)
                     body (if (and cl (pos? cl))
                            (let [cbuf (char-array (int (min cl 8192)))
                                  n (.read br cbuf 0 (alength cbuf))]
                              (if (pos? n) (String. cbuf 0 n) ""))
                            "")]
                 (str status-line "\n" body))
               (let [[k v] (str/split ln #":" 2)]
                 (recur (assoc headers (str/lower-case (str/trim k)) (str/trim (or v ""))))))))))))

#?(:clj
   (deftest test-jvm-run-mcp-http-and-stdio-parity
     (testing "run-mcp-http! rejects non-loopback host fail-closed"
       (let [sd (.toFile (Files/createTempDirectory "bitecho-d85-reject" (make-array java.nio.file.attribute.FileAttribute 0)))]
         (try
           (let [res (light-node/run-mcp-http! {:state-dir (.getAbsolutePath sd)
                                                :mcp-host "0.0.0.0"
                                                :mcp-port 7878})]
             (is (false? (:ok? res)))
             (is (= :non-loopback-mcp-bind-rejected (:error res))))
           (finally
             (doseq [f (reverse (file-seq sd))] (.delete f))))))

     (testing "JVM run-mcp-http! serves /healthz, OPTIONS preflight, Origin 403, 400 parse-error, 202 notification, and 200 tools/list + tools/call"
       (let [sd (.toFile (Files/createTempDirectory "bitecho-d85-http" (make-array java.nio.file.attribute.FileAttribute 0)))
             srv (light-node/run-mcp! {:state-dir (.getAbsolutePath sd)
                                       :ephemeral-keystore? true
                                       :mcp-host "127.0.0.1"
                                       :mcp-port 0
                                       :non-blocking? true})]
         (try
           (is (true? (:ok? srv)))
           (let [port (:port srv)
                 base (str "http://127.0.0.1:" port)
                 client (HttpClient/newHttpClient)]
             (is (pos? port))
             (let [hz (http-req client "GET" (str base "/healthz") nil nil)
                   hz-map (json/read-str (.body hz))]
               (is (and (= 200 (.statusCode hz))
                        (= "mcp-http" (get hz-map "mode"))
                        (= port (get hz-map "port")))))
             (let [pref (http-req client "OPTIONS" (str base "/mcp") nil {"Origin" "http://127.0.0.1:5173"})]
               (is (= 204 (.statusCode pref))))
             (let [evil (http-req client "POST" (str base "/mcp") "{}" {"Origin" "https://evil.example"})]
               (is (= 403 (.statusCode evil)))
               (is (= "mcp-http-origin-rejected" (get (json/read-str (.body evil)) "error"))))
             (let [bad (http-req client "POST" (str base "/mcp") "{" {"Content-Type" "application/json"})]
               (is (= 400 (.statusCode bad)))
               (is (= -32700 (get-in (json/read-str (.body bad)) ["error" "code"]))))
             (let [notif (http-req client "POST" (str base "/mcp")
                                   (json/write-str {"jsonrpc" "2.0" "method" "notifications/initialized"})
                                   {"Content-Type" "application/json"})]
               (is (= 202 (.statusCode notif)))
               (is (str/blank? (.body notif))))
             (let [tl (http-req client "POST" (str base "/mcp")
                                (json/write-str {"jsonrpc" "2.0" "id" 1 "method" "tools/list"})
                                {"Content-Type" "application/json"})
                   tl-map (json/read-str (.body tl))]
               (is (= 200 (.statusCode tl)))
               (is (= (count schema/curated-mcp-tools) (count (get-in tl-map ["result" "tools"])))))
             (let [tc (http-req client "POST" (str base "/mcp")
                                (json/write-str {"jsonrpc" "2.0" "id" 2 "method" "tools/call"
                                                 "params" {"name" "bitecho_identity" "arguments" {"action" "status"}}})
                                {"Content-Type" "application/json"})
                   tc-map (json/read-str (.body tc))
                   text-json (get-in tc-map ["result" "content" 0 "text"])]
               (is (and (= 200 (.statusCode tc))
                        (= false (get-in tc-map ["result" "isError"]))
                        (true? (get (json/read-str text-json) "ok")))))
             (testing "Axiom seq 2345 L2: Content-Length Long/MAX_VALUE returns HTTP 413 and >Long fails closed (400/413, never 500)"
               (let [resp-max (raw-http-post
                               port
                               (str "POST /mcp HTTP/1.1\r\n"
                                    "Host: 127.0.0.1:" port "\r\n"
                                    "Content-Length: 9223372036854775807\r\n"
                                    "Connection: close\r\n\r\n"))
                     resp-over (raw-http-post
                                port
                                (str "POST /mcp HTTP/1.1\r\n"
                                     "Host: 127.0.0.1:" port "\r\n"
                                     "Content-Length: 999999999999999999999999999\r\n"
                                     "Connection: close\r\n\r\n"))]
                 (is (and (str/includes? resp-max "413")
                          (str/includes? resp-max "mcp-http-body-too-large")
                          (or (str/includes? resp-over "400")
                              (str/includes? resp-over "413"))
                          (not (str/includes? resp-over "500"))))))
             (testing "Axiom seq 2345 L1: single-thread executor serializes concurrent HTTP tools/call requests"
               (let [in-flight (atom 0)
                     max-in-flight (atom 0)
                     orig-exec schema/execute-mcp-command-async!]
                 (with-redefs [schema/execute-mcp-command-async!
                               (fn [sd sa id bs rel cmd o io-map cb]
                                 (let [cur (swap! in-flight inc)]
                                   (swap! max-in-flight max cur)
                                   (try
                                     (Thread/sleep 40)
                                     (orig-exec sd sa id bs rel cmd o io-map cb)
                                     (finally
                                       (swap! in-flight dec)))))]
                   (let [body-a (json/write-str {"jsonrpc" "2.0" "id" 21 "method" "tools/call"
                                                 "params" {"name" "bitecho_identity" "arguments" {"action" "status"}}})
                         body-b (json/write-str {"jsonrpc" "2.0" "id" 22 "method" "tools/call"
                                                 "params" {"name" "bitecho_identity" "arguments" {"action" "status"}}})
                         f1 (future (http-req client "POST" (str base "/mcp") body-a {"Content-Type" "application/json"}))
                         f2 (future (http-req client "POST" (str base "/mcp") body-b {"Content-Type" "application/json"}))
                         r1 @f1
                         r2 @f2]
                     (is (and (= 200 (.statusCode r1))
                              (= 200 (.statusCode r2))
                              (= false (get-in (json/read-str (.body r1)) ["result" "isError"]))
                              (= false (get-in (json/read-str (.body r2)) ["result" "isError"]))))
                     (is (= 1 @max-in-flight)))))))
           (finally
             (when-let [stop! (:stop! srv)] (stop!))
             (doseq [f (reverse (file-seq sd))] (.delete f))))))

     (testing "JVM run-mcp! stdio uses handle-mcp-jsonrpc-line-async! and emits strictly JSON-RPC frames"
       (let [sd (.toFile (Files/createTempDirectory "bitecho-d85-stdio" (make-array java.nio.file.attribute.FileAttribute 0)))
             input-lines (str "\n"
                              "not-json\n"
                              (json/write-str {"jsonrpc" "2.0" "id" 10 "method" "tools/list"}) "\n"
                              (json/write-str {"jsonrpc" "2.0" "id" 11 "method" "tools/call"
                                               "params" {"name" "bitecho_identity" "arguments" {"action" "status"}}}) "\n")
             sw (StringWriter.)
             pw (PrintWriter. sw true)
             br (BufferedReader. (StringReader. input-lines))]
         (try
           (light-node/run-mcp! {:state-dir (.getAbsolutePath sd)
                                 :ephemeral-keystore? true
                                 :in-reader br
                                 :out-writer pw})
           (let [out-lines (->> (str/split-lines (.toString sw))
                                (remove str/blank?)
                                (mapv json/read-str))]
             (is (and (= 3 (count out-lines))
                      (= -32700 (get-in (nth out-lines 0) ["error" "code"]))
                      (= 10 (get (nth out-lines 1) "id"))
                      (= 11 (get (nth out-lines 2) "id"))))
             (is (= false (get-in (nth out-lines 2) ["result" "isError"]))))
           (finally
             (doseq [f (reverse (file-seq sd))] (.delete f))))))))

(deftest test-parse-mcp-content-length
  (testing "parse-mcp-content-length handles missing/invalid/valid and clamps >Long/unsafe integers cleanly to 413"
    (is (and (and (= 0 (schema/parse-mcp-content-length nil))
                  (= 0 (schema/parse-mcp-content-length ""))
                  (= 0 (schema/parse-mcp-content-length "abc"))
                  (= 0 (schema/parse-mcp-content-length "-10"))
                  (= 256 (schema/parse-mcp-content-length " 256 ")))
             (= schema/max-mcp-http-body-bytes
                (schema/parse-mcp-content-length (str schema/max-mcp-http-body-bytes)))
             (> (schema/parse-mcp-content-length "999999999999999999999999999")
                schema/max-mcp-http-body-bytes)))
    (let [pre (schema/validate-mcp-http-request
               {:method "POST"
                :path "/mcp"
                :body-bytes (schema/parse-mcp-content-length "999999999999999999999999999")})]
      (is (and (false? (:ok? pre))
               (= 413 (:status pre))
               (= :mcp-http-body-too-large (:error pre)))))))

;; Static source-slurp audit retired in Wave 9B.

#?(:cljs
   (deftest test-browser-mcp-adapter-parity
     (testing "BitechoLightNode.mcp and BitechoBrowser.mcp preserve fn? parity and expose MCP JSON-RPC tools/request/requestJson"
       (let [ln-mcp (aget (aget js/globalThis "BitechoLightNode") "mcp")
             bb-mcp (aget (aget js/globalThis "BitechoBrowser") "mcp")
             adapter (browser-main/build-browser-mcp-adapter
                      (fn [verb cmd _opts]
                        (js/Promise.resolve (clj->js {"ok" true "verb" verb "cmd" cmd})))
                      (fn [& _args]
                        (js/Promise.resolve #js {:ok true :via "verb-fn"})))]
         (is (and (fn? ln-mcp)
                  (fn? bb-mcp)
                  (fn? (aget ln-mcp "tools"))
                  (fn? (aget ln-mcp "request"))
                  (fn? (aget ln-mcp "requestJson"))
                  (fn? adapter)))
         (async done
                (-> (.tools adapter)
                    (.then (fn [tools-js]
                             (is (= (count schema/curated-mcp-tools) (alength tools-js)))
                             (.request adapter #js {"jsonrpc" "2.0"
                                                    "id" 42
                                                    "method" "tools/call"
                                                    "params" #js {"name" "bitecho_identity"
                                                                  "arguments" #js {"action" "status"}}})))
                    (.then (fn [resp-js]
                             (let [resp (js->clj resp-js :keywordize-keys false)]
                               (is (and (= 42 (get resp "id"))
                                        (= false (get-in resp ["result" "isError"]))
                                        (= "status" (get-in resp ["result" "structuredContent" "verb"])))))
                             (.requestJson adapter "{bad")))
                    (.then (fn [bad-json-str]
                             (let [bad-map (js->clj (.parse js/JSON bad-json-str) :keywordize-keys false)]
                               (is (= -32700 (get-in bad-map ["error" "code"]))))
                             (done)))
                    (.catch (fn [err]
                              (is (nil? err) (str "Unexpected rejection: " err))
                              (done)))))))))
