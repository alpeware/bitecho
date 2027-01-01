(ns bitecho.ctl-statusz-cli-test
  "Strict-TDD (Rules 1, 2, 5, 6) generative & E2E tests for the `ctl statusz` CLI verb
   (follow-up to Patch 1 `20c783a`, wiring production CLI callers onto `query-statusz!`):
   - `statusz` verb parsing, desugaring to canonical `get` (preserving 13 canonical verbs),
     and `:statusz-verb?` execution classification
   - Pure `hub-ops/prepare-statusz-query` & `hub-ops/format-statusz-response`
   - Live JVM `light-node/handle-jvm-statusz!` wire-first -> HTTP `/statusz` fallback with
     counted `:statusz-http-fallback` and explicit `--relay-only` support."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.shell.light-node :as light-node]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.net InetSocketAddress]
           [java.nio.charset StandardCharsets]))

(defn- start-test-statusz-server
  [payload-map]
  (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        port (.getPort (.getAddress srv))
        body-bytes (.getBytes (json/write-str payload-map) StandardCharsets/UTF_8)]
    (.createContext srv "/statusz"
                    (reify HttpHandler
                      (handle [_ ex]
                        (-> (.getResponseHeaders ex) (.set "Content-Type" "application/json; charset=utf-8"))
                        (.sendResponseHeaders ex 200 (alength body-bytes))
                        (with-open [os (.getResponseBody ex)]
                          (.write os body-bytes)))))
    (.start srv)
    {:port port :stop! #(.stop srv 0)}))

(defspec ^{:doc "Pure `statusz` CLI parsing, desugaring to `get`, classification, and `prepare-statusz-query` invariants."}
  prop-statusz-cli-parse-and-prepare 30
  (prop/for-all [relay-url (gen/elements ["https://ns1.bitecho.org" "https://ns2.bitecho.org/relay/v1" "https://ns3.bitecho.org"])
                 relay-only? gen/boolean
                 peer (gen/elements [nil "ns1" "ns2" "node1"])
                 timeout-ms (gen/choose 1000 10000)]
                (let [cmd-str (str "statusz --relay-url " relay-url
                                   (when relay-only? " --relay-only")
                                   (when peer (str " --peer " peer))
                                   " --timeout-ms " timeout-ms)
                      parsed (cli/parse-cli-command cmd-str)
                      cmd-map (:cmd-map parsed)
                      desugared (cli/desugar-cli-cmd-map cmd-map)
                      cls (light-rt/classify-command-execution "statusz" cmd-map {} relay-url)
                      prep (hub-ops/prepare-statusz-query {} cmd-map {:relay-url relay-url})]
                  (and (true? (:ok? parsed))
                       (= "statusz" (get cmd-map "cmd"))
                       (= "get" (get desugared "canonical_cmd"))
                       (= "statusz" (get desugared "cmd"))
                       (contains? cli/all-recognized-cli-verbs-set "statusz")
                       (= 13 (count cli/canonical-cli-verbs))
                       (true? (:statusz-verb? cls))
                       (= relay-url (:http-url prep))
                       (= relay-only? (:relay-only? prep))
                       (= (long timeout-ms) (:timeout-ms prep))
                       (= peer (:node-id prep))))))

(defspec ^{:doc "Pure `hub-ops/format-statusz-response` formats wire, HTTP fallback, explicit HTTP, and error outcomes cleanly."}
  prop-format-statusz-response-invariants 40
  (prop/for-all [ok? gen/boolean
                 transport (gen/elements [:wire :http])
                 fallback? gen/boolean
                 epoch (gen/choose 1 500000)]
                (let [outcome (if ok?
                                {:ok? true :transport transport :fallback? fallback?
                                 :statusz {"ok" true "epoch" epoch "role" "relay"}}
                                {:ok? false :transport transport :fallback? fallback?
                                 :error :statusz-http-failed})
                      resp (hub-ops/format-statusz-response outcome)]
                  (and (= ok? (get resp "ok"))
                       (= "statusz" (get resp "cmd"))
                       (= (name transport) (get resp "transport"))
                       (= fallback? (get resp "fallback"))
                       (if ok?
                         (= epoch (get-in resp ["statusz" "epoch"]))
                         (string? (get resp "error")))))))

(deftest test-jvm-handle-statusz-wire-first-and-http-fallback-e2e
  (testing "JVM handle-jvm-statusz! prefers wire :rpc-req :statusz, falls back to live HTTP /statusz with counted :statusz-http-fallback, and honors --relay-only"
    (let [kp (crypto/generate-keypair "ctl-statusz-e2e")
          pk (env2-h/kp->pk-hex kp)
          ident {:pubkey-hex pk :privkey-bytes (:private kp)}
          srv (start-test-statusz-server {"ok" true "role" "relay" "epoch" 222900 "node_id" "ns1"})]
      (try
        (let [base-url (str "http://127.0.0.1:" (:port srv))
              ;; 1. Wire succeeds -> 0 HTTP calls
              st1 (atom (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"}))
              res1 (light-node/handle-jvm-statusz!
                    {"cmd" "statusz" "relay_url" base-url}
                    st1 ident base-url
                    {:wire-send! (fn [req cb]
                                   (is (= :rpc-req (:type req)))
                                   (is (= :statusz (:op req)))
                                   (cb {:ok? true :data {"ok" true "role" "relay" "epoch" 222901 "via" "wire"}}))})
              ;; 2. Wire fails -> live HTTP /statusz fallback + counted :statusz-http-fallback
              st2 (atom (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"}))
              res2 (light-node/handle-jvm-statusz!
                    {"cmd" "statusz" "relay_url" base-url}
                    st2 ident base-url
                    {:wire-send! (fn [_req cb] (cb {:ok? false :error :wire-timeout}))})
              ;; 3. Explicit --relay-only -> live HTTP /statusz directly, 0 fallback diagnostics
              st3 (atom (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"}))
              res3 (light-node/handle-jvm-statusz!
                    {"cmd" "statusz" "relay_url" base-url "relay_only" true}
                    st3 ident base-url
                    {:wire-send! (fn [_req _cb] (throw (ex-info "should-not-call-wire" {})))})]
          (is (and (and (true? (hub-common/fx-reply res1 "ok"))
                        (= "wire" (hub-common/fx-reply res1 "transport"))
                        (false? (hub-common/fx-reply res1 "fallback"))
                        (= 222901 (get-in (hub-common/fx-reply res1) ["statusz" "epoch"]))
                        (nil? (get-in @st1 [:diagnostics :statusz-http-fallback])))
                   (and (true? (hub-common/fx-reply res2 "ok"))
                        (= "http" (hub-common/fx-reply res2 "transport"))
                        (true? (hub-common/fx-reply res2 "fallback"))
                        (= 222900 (get-in (hub-common/fx-reply res2) ["statusz" "epoch"]))
                        (= 1 (get-in @st2 [:diagnostics :statusz-http-fallback])))
                   (and (true? (hub-common/fx-reply res3 "ok"))
                        (= "http" (hub-common/fx-reply res3 "transport"))
                        (false? (hub-common/fx-reply res3 "fallback"))
                        (= 222900 (get-in (hub-common/fx-reply res3) ["statusz" "epoch"])))
                   (nil? (get-in @st3 [:diagnostics :statusz-http-fallback])))))
        (finally
          ((:stop! srv)))))))

(deftest test-resolve-statusz-target-node-map-bootstrap-and-relay-url
  (testing "resolve-statusz-target-node handles map-shaped bootstrap :nodes (never MapEntry), honors --peer, infers --relay-url peer, and prefers ns1..ns3 over node1..node3"
    (let [map-bootstrap {:nodes {:node1 {:node-id "node1" :ip "10.0.0.1" :port 5010}
                                 :ns2   {:ip "10.0.0.2" :port 5010}
                                 :ns3   {:node-id "ns3" :ip "10.0.0.3" :port 5010}
                                 :ns1   {:node-id "ns1" :ip "10.0.0.4" :port 5010}}}
          st {:bootstrap map-bootstrap}
          ;; 1. Explicit --peer ns2 resolves to map (even when :node-id omitted inside value)
          n-peer (hub-ops/resolve-statusz-target-node
                  st (hub-ops/prepare-statusz-query st {"cmd" "statusz" "peer" "ns2" "relay_url" "https://ns1.bitecho.org"} {}) {})
          ;; 2. No --peer, --relay-url https://ns3.bitecho.org/relay/v1 -> resolves to ns3
          n-url (hub-ops/resolve-statusz-target-node
                 st (hub-ops/prepare-statusz-query st {"cmd" "statusz" "relay_url" "https://ns3.bitecho.org/relay/v1"} {}) {})
          ;; 3. No --peer, apex URL https://bitecho.org -> prefers infra ns1 ahead of node1
          n-apex (hub-ops/resolve-statusz-target-node
                  st (hub-ops/prepare-statusz-query st {"cmd" "statusz" "relay_url" "https://bitecho.org"} {}) {})
          ;; 4. Explicit unknown --peer -> returns nil (never silently substitutes another peer)
          n-unknown (hub-ops/resolve-statusz-target-node
                     st (hub-ops/prepare-statusz-query st {"cmd" "statusz" "peer" "ns9" "relay_url" "https://ns1.bitecho.org"} {}) {})]
      (is (and (map? n-peer)
               (not (map-entry? n-peer))
               (= "ns2" (:node-id n-peer))
               (= "10.0.0.2" (:ip n-peer))
               (map? n-url)
               (= "ns3" (:node-id n-url))
               (= "10.0.0.3" (:ip n-url))
               (map? n-apex)
               (= "ns1" (:node-id n-apex))))
      (is (nil? n-unknown)))))

(deftest test-node-and-jvm-shells-wire-handle-statusz
  (testing "node_main.cljs and shell/light_node.clj wire :handle-statusz!, query-validator-statusz!, and resolve-statusz-target-node"
    (let [node-src (slurp "src/bitecho/node_main.cljs")
          jvm-src (slurp "src/bitecho/shell/light_node.clj")
          shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")]
      (is (and (str/includes? node-src "query-validator-statusz!")
               (str/includes? node-src "resolve-statusz-target-node")
               (str/includes? node-src ":handle-statusz!")
               (str/includes? jvm-src "handle-jvm-statusz!")
               (str/includes? jvm-src "resolve-statusz-target-node")
               (str/includes? jvm-src ":handle-statusz!")
               (str/includes? shared-src ":statusz-verb?")
               (str/includes? shared-src ":handle-statusz!")
               (str/includes? node-src "ln-shared/make-statusz-query-callbacks")))
      (is (str/includes? jvm-src "ln-shared/make-statusz-query-callbacks")))))

(deftest test-make-statusz-query-callbacks-dtls-arity-and-roundtrip
  (testing "make-statusz-query-callbacks uses 1-arity [evt], 3-arg api/send!, signs :agent-event accepted by unwrap-authenticated-agent-event, decodes :rpc-res from (:payload evt), and settles nil on error/close"
    (let [kp (crypto/generate-keypair "statusz-cb-test")
          pk (env2-h/kp->pk-hex kp)
          ident {:pubkey-hex pk :privkey-bytes (:private kp)}
          req (rpc/make-rpc-req "stz-cb-1" :statusz {})
          sent (atom nil)
          settled (atom :unset)
          cbs (ln-shared/make-statusz-query-callbacks
               :mock-client ident req #(reset! settled %)
               {:api-send! (fn [node bytes cid] (reset! sent {:node node :bytes bytes :cid cid}))
                :bytes-pred bytes?})]
      ;; 1. :on-open takes 1-arity [evt], extracts :channel-id, calls 3-arg api-send! with valid signed :agent-event
      ((:on-open cbs) {:channel-id 7})
      (is (and (= :mock-client (:node @sent))
               (= 7 (:cid @sent))
               (bytes? (:bytes @sent))))
      (let [unwrapped (when (bytes? (:bytes @sent))
                        (:event (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/decode-wire (:bytes @sent)))))]
        (is (and (map? unwrapped)
                 (= :rpc-req (:type unwrapped))
                 (= :statusz (:op unwrapped))))
        (is (= "stz-cb-1" (:req-id unwrapped))))

      ;; 2. :on-message takes 1-arity [evt] with (:payload evt) Fressian bytes and settles matching :rpc-res
      (let [rpc-res (rpc/make-rpc-res "stz-cb-1" true {"ok" true "epoch" 223000})]
        ((:on-message cbs) {:channel-id 7 :payload (fressian/encode-wire rpc-res)})
        (is (and (map? @settled)
                 (true? (:ok? @settled))
                 (= 223000 (get-in @settled [:data "epoch"])))))

      ;; 3. :on-error and :on-close settle nil
      (let [err-settled (atom :unset)
            close-settled (atom :unset)
            cbs-err (ln-shared/make-statusz-query-callbacks :c ident req #(reset! err-settled %) {:api-send! (fn [_ _ _] nil) :bytes-pred bytes?})
            cbs-cls (ln-shared/make-statusz-query-callbacks :c ident req #(reset! close-settled %) {:api-send! (fn [_ _ _] nil) :bytes-pred bytes?})]
        ((:on-error cbs-err) {:error "dtls-reset"})
        ((:on-close cbs-cls) {:channel-id 7})
        (is (nil? @err-settled))
        (is (nil? @close-settled))))))
