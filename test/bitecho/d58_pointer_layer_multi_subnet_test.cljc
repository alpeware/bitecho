(ns bitecho.d58-pointer-layer-multi-subnet-test
  "P0 Pointer-Layer Mechanism (Multi-Subnet Hosting + WS2 Policy Hook + GET /artifact/v1/pointer
   + Fail-Closed Light-Node HTTP Read-Through):
   Strict-TDD generative and behavioral contract tests."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.light-node :as jvm-light])
            #?(:clj [clojure.java.io :as io])))

(def ^:private test-now-ms 1796058000000)

(defn- str->utf8-bytes
  [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-test-kp
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (str/lower-case (basalt/bytes->hex (:public kp)))
     :privkey-bytes (:private kp)}))

(defn- make-signed-ptr
  [kp subnet-id path target-cid seq-num]
  (data/sign-pointer
   (:privkey-bytes kp)
   {:pointer/authority (:pubkey-hex kp)
    :pointer/subnet subnet-id
    :pointer/path path
    :pointer/target target-cid
    :pointer/seq seq-num
    :pointer/proof {:proof/type :self}}))

(deftest prop-multi-subnet-hosted-pointer-admission-and-isolation
  (testing "Hosted subnets admit authorized pointers at [subnet path], reject unhosted subnets fail-closed, and isolate lookups by subnet"
    (let [signer-kp (make-test-kp)
          rogue-kp (make-test-kp)
          policy (core-infra/default-infra-policy
                  {:subnet-id "bitecho.org/infra"
                   :trust-anchors [(:pubkey-hex signer-kp)]
                   :hosted-subnets #{"bitecho.org/infra" "bitecho.org/dev" "bitecho.org/team"}})
          inst0 (:instance (subnet/init-subnet-instance policy {:now-ms test-now-ms}))
          prefix-gen (gen/elements ["patches" "docs" "plans" "policy" "reviews"])
          slug-gen (gen/fmap #(str "item-" %) (gen/choose 1 999))
          hosted-sub-gen (gen/elements ["bitecho.org/dev" "bitecho.org/team"])
          prop-fn
          (prop/for-all
           [prefix prefix-gen
            slug slug-gen
            hosted-sub hosted-sub-gen
            payload-str (gen/not-empty gen/string-alphanumeric)]
           (let [path (str prefix "/" slug ".edn")
                 blob (data/make-blob (str->utf8-bytes payload-str) "application/edn")
                 inst1 (:state (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender (:pubkey-hex signer-kp) :now-ms test-now-ms}))
                 good-ptr (make-signed-ptr signer-kp hosted-sub path (:blob/cid blob) 1)
                 res-ok (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer good-ptr :sender (:pubkey-hex signer-kp) :now-ms test-now-ms})
                 inst2 (:state res-ok)
                 unhosted-ptr (make-signed-ptr signer-kp "evil.example/unhosted" path (:blob/cid blob) 1)
                 res-unhosted (subnet/reduce-subnet inst2 {:type :publish-pointer :pointer unhosted-ptr :sender (:pubkey-hex signer-kp) :now-ms test-now-ms})
                 rogue-ptr (make-signed-ptr rogue-kp hosted-sub path (:blob/cid blob) 1)
                 res-rogue (subnet/reduce-subnet inst2 {:type :publish-pointer :pointer rogue-ptr :sender (:pubkey-hex rogue-kp) :now-ms test-now-ms})
                 found-exact (core-infra/lookup-hosted-pointer inst2 hosted-sub (str "/" path))
                 other-sub (if (= hosted-sub "bitecho.org/dev") "bitecho.org/team" "bitecho.org/dev")
                 found-wrong-sub (core-infra/lookup-hosted-pointer inst2 other-sub path)]
             (and (true? (:applied? res-ok))
                  (false? (:applied? res-unhosted))
                  (= :pointer-subnet-mismatch (:error res-unhosted))
                  (false? (:applied? res-rogue))
                  (= (:blob/cid blob) (:pointer/target found-exact))
                  (= hosted-sub (:pointer/subnet found-exact))
                  (nil? found-wrong-sub))))
          res (tc/quick-check 25 prop-fn)]
      (is (:pass? res) (pr-str res)))))

(deftest prop-ws2-publish-policy-hook-replaces-acls-cleanly
  (testing "core-infra/apply-publish-policy-hook cleanly plugs declarative WS2 publish scopes into subnet policy"
    (let [anchor-kp (make-test-kp)
          custom-kp (make-test-kp)
          rogue-kp (make-test-kp)
          base-pol (core-infra/default-infra-policy
                    {:subnet-id "bitecho.org/infra"
                     :trust-anchors [(:pubkey-hex anchor-kp)]})
          ws2-pol (core-infra/apply-publish-policy-hook
                   base-pol
                   {:hosted-subnets #{"bitecho.org/ws2-test"}
                    :path-acl [{:pattern "ws2/*"
                                :principal {:type :allowlist :signers #{(:pubkey-hex custom-kp)}}}]})
          inst0 (:instance (subnet/init-subnet-instance ws2-pol {:now-ms test-now-ms}))
          blob (data/make-blob #?(:clj (.getBytes "ws2-policy-body" "UTF-8")
                                  :cljs (js/Uint8Array.from [119 115 50]))
                               "text/plain")
          inst1 (:state (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender (:pubkey-hex anchor-kp) :now-ms test-now-ms}))
          ok-ptr (make-signed-ptr custom-kp "bitecho.org/ws2-test" "ws2/policy-v1.edn" (:blob/cid blob) 1)
          rogue-ptr (make-signed-ptr rogue-kp "bitecho.org/ws2-test" "ws2/policy-v1.edn" (:blob/cid blob) 1)
          r-ok (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer ok-ptr :sender (:pubkey-hex custom-kp) :now-ms test-now-ms})
          r-bad (subnet/reduce-subnet inst1 {:type :publish-pointer :pointer rogue-ptr :sender (:pubkey-hex rogue-kp) :now-ms test-now-ms})]
      (is (true? (:applied? r-ok)))
      (is (false? (:applied? r-bad)))))

  (testing "merge-upgraded-policy propagates :subnet/hosted-subnets into restored legacy snapshots"
    (let [kp (make-test-kp)
          def-pol (core-infra/default-infra-policy
                   {:subnet-id "bitecho.org/infra"
                    :trust-anchors [(:pubkey-hex kp)]})
          legacy-snap-pol (dissoc def-pol :subnet/hosted-subnets)
          upgraded (core-infra/merge-upgraded-policy def-pol legacy-snap-pol)]
      (is (contains? (:subnet/hosted-subnets upgraded) "bitecho.org/dev")
          "Restored legacy snapshot policy must inherit :subnet/hosted-subnets on upgrade"))))

(deftest test-verify-fetched-artifact-pointer-fail-closed
  (testing "verify-fetched-artifact-pointer validates Ed25519 signature, subnet, and path fail-closed"
    (let [kp (make-test-kp)
          cid (apply str (repeat 64 "a"))
          ptr (make-signed-ptr kp "bitecho.org/dev" "patches/v1.patch" cid 1)
          ok-res (core-infra/verify-fetched-artifact-pointer ptr "bitecho.org/dev" "/patches/v1.patch")
          bad-sig (core-infra/verify-fetched-artifact-pointer (assoc ptr :pointer/sig "0000") "bitecho.org/dev" "patches/v1.patch")
          bad-sub (core-infra/verify-fetched-artifact-pointer ptr "bitecho.org/team" "patches/v1.patch")
          bad-path (core-infra/verify-fetched-artifact-pointer ptr "bitecho.org/dev" "patches/other.patch")
          bad-nil (core-infra/verify-fetched-artifact-pointer nil "bitecho.org/dev" "patches/v1.patch")]
      (is (true? (:ok? ok-res)))
      (is (= cid (get-in ok-res [:pointer :pointer/target])))
      (is (false? (:ok? bad-sig)))
      (is (false? (:ok? bad-sub)))
      (is (false? (:ok? bad-path)))
      (is (false? (:ok? bad-nil))))))

#?(:clj
   (deftest test-d58-drivers-and-call-sites-wired
     (testing "All mechanism drivers and call sites are wired in full_node_main.cljs, shell/http.clj, node_main.cljs, and shell/light_node.clj"
       (let [fn-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
             http-src (slurp (io/file "src/bitecho/shell/http.clj"))
             shared-src (slurp (io/file "src/bitecho/shell/server_shared.cljc"))
             nm-src (slurp (io/file "src/bitecho/node_main.cljs"))
             ln-src (slurp (io/file "src/bitecho/shell/light_node.clj"))]
         (is (or (str/includes? fn-src "core-infra/lookup-hosted-pointer")
                 (and (str/includes? fn-src "server-shared/execute-artifact-pointer-get!")
                      (str/includes? shared-src "core-infra/lookup-hosted-pointer")))
             "full_node_main.cljs must serve GET /artifact/v1/pointer via lookup-hosted-pointer")
         (is (or (str/includes? http-src "core-infra/lookup-hosted-pointer")
                 (and (str/includes? http-src "server-shared/execute-artifact-pointer-get!")
                      (str/includes? shared-src "core-infra/lookup-hosted-pointer")))
             "shell/http.clj must serve GET /artifact/v1/pointer via lookup-hosted-pointer")
         (is (str/includes? nm-src "core-infra/verify-fetched-artifact-pointer")
             "node_main.cljs must verify fetched pointers fail-closed on artifact-get read-through")
         (is (str/includes? nm-src "/artifact/v1/pointer?")
             "node_main.cljs must query GET /artifact/v1/pointer on local miss")
         (is (str/includes? nm-src "/artifact/v1/blob/")
             "node_main.cljs must read-through GET /artifact/v1/blob/<cid> on local cache miss")
         (is (str/includes? ln-src "core-infra/verify-fetched-artifact-pointer")
             "shell/light_node.clj must verify fetched pointers fail-closed on artifact-get read-through")
         (is (str/includes? ln-src "/artifact/v1/pointer?")
             "shell/light_node.clj must query GET /artifact/v1/pointer on local miss")))

     (testing "JVM light-node fetch-and-hydrate-artifact-pointer! verifies remote pointer and hydrates state-atom fail-closed"
       (let [kp (make-test-kp)
             payload (.getBytes "hello-pointer-readthrough" "UTF-8")
             blob (data/make-blob payload "text/plain")
             ptr (make-signed-ptr kp "bitecho.org/dev" "patches/live.patch" (:blob/cid blob) 1)
             srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress srv))
             tmp-dir (java.nio.file.Files/createTempDirectory "d58-readthrough-" (into-array java.nio.file.attribute.FileAttribute []))]
         (try
           (.createContext
            srv "/artifact/v1/pointer"
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (let [body (.getBytes (pr-str {:ok true :pointer ptr}) "UTF-8")]
                  (.add (.getResponseHeaders ex) "Content-Type" "application/edn; charset=utf-8")
                  (.sendResponseHeaders ex 200 (alength body))
                  (with-open [os (.getResponseBody ex)] (.write os body))))))
           (.createContext
            srv (str "/artifact/v1/blob/" (:blob/cid blob))
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (.add (.getResponseHeaders ex) "Content-Type" "text/plain")
                (.sendResponseHeaders ex 200 (alength payload))
                (with-open [os (.getResponseBody ex)] (.write os payload)))))
           (.start srv)
           (let [st-atom (atom {:artifact-pointers {} :artifact-blobs {} :diagnostics {}})
                 cmd-map {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "/patches/live.patch"}
                 hydrated (jvm-light/maybe-hydrate-state-for-read!
                           (.toString tmp-dir) st-atom "artifact-get" cmd-map
                           [(str "http://127.0.0.1:" port)])]
             (is (= (:blob/cid blob)
                    (get-in @st-atom [:artifact-pointers ["bitecho.org/dev" "patches/live.patch"] :pointer/target]))
                 "Verified remote pointer must be hydrated into state-atom :artifact-pointers")
             (is (= (:blob/cid blob)
                    (get-in hydrated [:artifact-blobs (:blob/cid blob) :blob/cid]))
                 "Verified remote blob must be hydrated into transient read state"))
           (finally
             (.stop srv 0)
             (doseq [f (reverse (file-seq (.toFile tmp-dir)))]
               (.delete f))))))

     (testing "Axiom M2: JVM fetch-and-hydrate-artifact-blob! rejects tampered HTTP blob bytes fail-closed with :remote-blob-cid-mismatch"
       (let [kp (make-test-kp)
             good-payload (.getBytes "expected-good-bytes" "UTF-8")
             tampered-payload (.getBytes "evil-tampered-bytes" "UTF-8")
             blob (data/make-blob good-payload "text/plain")
             ptr (make-signed-ptr kp "bitecho.org/dev" "patches/tampered.patch" (:blob/cid blob) 1)
             srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress srv))
             tmp-dir (java.nio.file.Files/createTempDirectory "d58-tampered-" (into-array java.nio.file.attribute.FileAttribute []))]
         (try
           (.createContext
            srv "/artifact/v1/pointer"
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (let [body (.getBytes (pr-str {:ok true :pointer ptr}) "UTF-8")]
                  (.add (.getResponseHeaders ex) "Content-Type" "application/edn; charset=utf-8")
                  (.sendResponseHeaders ex 200 (alength body))
                  (with-open [os (.getResponseBody ex)] (.write os body))))))
           (.createContext
            srv (str "/artifact/v1/blob/" (:blob/cid blob))
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (.add (.getResponseHeaders ex) "Content-Type" "text/plain")
                (.sendResponseHeaders ex 200 (alength tampered-payload))
                (with-open [os (.getResponseBody ex)] (.write os tampered-payload)))))
           (.start srv)
           (let [st-atom (atom {:artifact-pointers {} :artifact-blobs {} :diagnostics {}})
                 cmd-map {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "/patches/tampered.patch"}
                 hydrated (jvm-light/maybe-hydrate-state-for-read!
                           (.toString tmp-dir) st-atom "artifact-get" cmd-map
                           [(str "http://127.0.0.1:" port)])]
             (is (= 1 (get-in @st-atom [:diagnostics :remote-blob-cid-mismatch]))
                 "Tampered HTTP blob must increment :remote-blob-cid-mismatch")
             (is (nil? (get-in hydrated [:artifact-blobs (:blob/cid blob)]))
                 "Tampered HTTP blob must NEVER be injected into hydrated state"))
           (finally
             (.stop srv 0)
             (doseq [f (reverse (file-seq (.toFile tmp-dir)))]
               (.delete f))))))

     (testing "Axiom M3: Node.js dist/bitecho-light-node.cjs hydrate-artifact-get-async! end-to-end loopback (valid + tampered blob)"
       (let [bundle (io/file "dist/bitecho-light-node.cjs")]
         (when (.exists bundle)
           (let [kp (make-test-kp)
                 good-payload (.getBytes "node-readthrough-ok" "UTF-8")
                 tampered-payload (.getBytes "node-tampered-bytes" "UTF-8")
                 good-blob (data/make-blob good-payload "text/plain")
                 good-ptr (make-signed-ptr kp "bitecho.org/dev" "patches/node-ok.patch" (:blob/cid good-blob) 1)
                 bad-blob (data/make-blob (.getBytes "expected-node-bad" "UTF-8") "text/plain")
                 bad-ptr (make-signed-ptr kp "bitecho.org/dev" "patches/node-bad.patch" (:blob/cid bad-blob) 1)
                 srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
                 port (.getPort (.getAddress srv))
                 tmp-dir (java.nio.file.Files/createTempDirectory "d58-node-m3-" (into-array java.nio.file.attribute.FileAttribute []))]
             (try
               (.createContext
                srv "/artifact/v1/pointer"
                (reify com.sun.net.httpserver.HttpHandler
                  (handle [_ ex]
                    (let [q (str (.getQuery (.getRequestURI ex)))
                          ptr (if (str/includes? q "node-bad") bad-ptr good-ptr)
                          body (.getBytes (pr-str {:ok true :pointer ptr}) "UTF-8")]
                      (.add (.getResponseHeaders ex) "Content-Type" "application/edn; charset=utf-8")
                      (.sendResponseHeaders ex 200 (alength body))
                      (with-open [os (.getResponseBody ex)] (.write os body))))))
               (.createContext
                srv (str "/artifact/v1/blob/" (:blob/cid good-blob))
                (reify com.sun.net.httpserver.HttpHandler
                  (handle [_ ex]
                    (.add (.getResponseHeaders ex) "Content-Type" "text/plain")
                    (.sendResponseHeaders ex 200 (alength good-payload))
                    (with-open [os (.getResponseBody ex)] (.write os good-payload)))))
               (.createContext
                srv (str "/artifact/v1/blob/" (:blob/cid bad-blob))
                (reify com.sun.net.httpserver.HttpHandler
                  (handle [_ ex]
                    (.add (.getResponseHeaders ex) "Content-Type" "text/plain")
                    (.sendResponseHeaders ex 200 (alength tampered-payload))
                    (with-open [os (.getResponseBody ex)] (.write os tampered-payload)))))
               (.start srv)
               (let [run-node! (fn [path]
                                 (let [pb (ProcessBuilder.
                                           ^java.util.List
                                           ["node" (.getPath bundle) "light-node" "artifact-get"
                                            "--state-dir" (.toString tmp-dir)
                                            "--relay-url" (str "http://127.0.0.1:" port)
                                            "--subnet-id" "bitecho.org/dev"
                                            "--path" path])
                                       proc (.start pb)
                                       out (slurp (.getInputStream proc))
                                       code (.waitFor proc)]
                                   {:exit code :out out}))
                     ok-res (run-node! "/patches/node-ok.patch")
                     bad-res (run-node! "/patches/node-bad.patch")]
                 (is (= 0 (:exit ok-res)) (str "Node artifact-get valid must exit 0: " (:out ok-res)))
                 (is (str/includes? (:out ok-res) "node-readthrough-ok")
                     "Node hydrate-artifact-get-async! must return verified payload")
                 (is (not= 0 (:exit bad-res))
                     "Node artifact-get on tampered blob must fail closed (non-zero exit)")
                 (is (str/includes? (:out bad-res) "missing-artifact")
                     "Node hydrate-artifact-get-async! must reject tampered blob bytes fail-closed"))
               (finally
                 (.stop srv 0)
                 (doseq [f (reverse (file-seq (.toFile tmp-dir)))]
                   (.delete f))))))))))
