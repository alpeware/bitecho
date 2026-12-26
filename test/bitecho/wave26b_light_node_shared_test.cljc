(ns bitecho.wave26b-light-node-shared-test
  "Wave 26B (Northstar S2/S6 payback): RED-first generative & contract tests for
   MCP HTTP routing/payloads, relay HTTP request runners (submit/poll/ack/chain-state),
   unified `post-artifact-to-relay!` RPC-primary + legacy fallback orchestration,
   directory custom-fetcher resolution, and JSONL event enrichment in
   `bitecho.shell.light-node-shared`, plus static Northstar ratchets."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (clojure.test.check — Rule 1 RED-first)
;; =============================================================================

(defspec ^{:doc "MCP HTTP response/CORS headers, healthz payload, and ready event preserve canonical fields."}
  prop-mcp-http-headers-and-ready-event-invariants 40
  (prop/for-all [origin (gen/one-of [(gen/return nil)
                                     (gen/return "")
                                     (gen/return "http://127.0.0.1:3000")
                                     (gen/return "http://localhost:8080")])
                 host (gen/elements ["127.0.0.1" "::1"])
                 port (gen/choose 1024 65535)]
                (let [hdrs (mcp/mcp-http-response-headers origin)
                      pre (mcp/mcp-http-cors-preflight-headers origin)
                      hz (mcp/mcp-http-healthz-payload host port "pk-hex" "devnet.bitecho.org")
                      rdy (mcp/mcp-http-ready-event
                           {:host host :port port :pubkey "pk-hex"
                            :url (str "http://" host ":" port "/mcp")
                            :http-config {"mcpServers" {}}})]
                  (and (= "application/json; charset=utf-8" (get hdrs "Content-Type"))
                       (= "no-store" (get hdrs "Cache-Control"))
                       (if (and (string? origin) (seq origin))
                         (= origin (get hdrs "Access-Control-Allow-Origin"))
                         (not (contains? hdrs "Access-Control-Allow-Origin")))
                       (= (if (and (string? origin) (seq origin)) origin "*")
                          (get pre "Access-Control-Allow-Origin"))
                       (true? (get hz "ok"))
                       (= "mcp-http" (get hz "mode"))
                       (= port (get hz "port"))
                       (= "mcp-http-ready" (get rdy "event"))
                       (if (= host "::1")
                         (= (str "http://[::1]:" port "/healthz") (get rdy "healthz"))
                         (= (str "http://" host ":" port "/healthz") (get rdy "healthz")))))))

(defspec ^{:doc "enrich-event-jsonl-record preserves existing timestamp_ms and stamps missing ones."}
  prop-enrich-event-jsonl-record-idempotent 40
  (prop/for-all [has-ts? gen/boolean
                 ts (gen/choose 1000 999999999)
                 now-ms (gen/choose 1000 999999999)]
                (let [rec (cond-> {"event" "ping"} has-ts? (assoc "timestamp_ms" ts))
                      enriched (ln-shared/enrich-event-jsonl-record rec now-ms)]
                  (if has-ts?
                    (= ts (get enriched "timestamp_ms"))
                    (= now-ms (get enriched "timestamp_ms"))))))

(defspec ^{:doc "submit-relay-envelope! normalizes hex, bytes, and map envelopes to canonical relay submit payloads."}
  prop-submit-relay-envelope-normalizes-inputs 40
  (prop/for-all [hex-body (gen/fmap #(apply str (repeat (inc %) "ab")) (gen/choose 1 12))
                 kind (gen/elements [:hex :bytes :map])]
                (let [seen-spec (volatile! nil)
                      out (volatile! nil)
                      env (case kind
                            :hex hex-body
                            :bytes (fressian/hex->bytes hex-body)
                            :map {:k hex-body})]
                  (ln-shared/submit-relay-envelope!
                   "https://ns1.bitecho.org/relay/v1" env {:timeout-ms 1234}
                   {:bytes-pred fressian/bytes?
                    :bytes->hex fressian/bytes->hex
                    :encode-map (fn [_] (fressian/hex->bytes hex-body))
                    :post-json! (fn [spec timeout-ms on-res]
                                  (vreset! seen-spec {:spec spec :timeout-ms timeout-ms})
                                  (on-res {:ok true :hex (get-in spec [:body-map "envelope_hex"])}))}
                   #(vreset! out %))
                  (and (= 1234 (:timeout-ms @seen-spec))
                       (true? (:ok @out))
                       (= hex-body (:hex @out))))))

(defspec ^{:doc "poll-relay-envelopes! and ack-relay-envelopes! build signed PoP requests and subnet headers."}
  prop-poll-and-ack-relay-envelopes-build-requests 30
  (prop/for-all [up-to-seq (gen/choose 1 500)
                 sub-count (gen/choose 0 3)]
                (let [kp (crypto/generate-keypair)
                      pk-hex (fressian/bytes->hex (:public-key kp))
                      sk (:private-key kp)
                      subs (mapv #(str "sub/" %) (range sub-count))
                      poll-out (volatile! nil)
                      ack-out (volatile! nil)
                      poll-hdrs (volatile! nil)]
                  (ln-shared/poll-relay-envelopes!
                   "https://ns1.bitecho.org/relay/v1" pk-hex sk
                   {:subnets subs :poll-epoch 42 :timeout-ms 0}
                   {:bytes-pred fressian/bytes?
                    :bytes->hex fressian/bytes->hex
                    :now-ms (constantly 1700000000000)
                    :gen-nonce (constantly "deadbeef01020304")
                    :run-with-v1-fallback! (fn [attempt! done] (attempt! false (fn [res _ep] (done res))))
                    :send-poll! (fn [spec headers _timeout on-res]
                                  (vreset! poll-hdrs headers)
                                  (on-res {:ok true :url (:url spec)} (:ep-used spec)))}
                   #(vreset! poll-out %))
                  (ln-shared/ack-relay-envelopes!
                   "https://ns1.bitecho.org/relay/v1" pk-hex sk up-to-seq
                   {:poll-epoch 42 :timeout-ms 2500}
                   {:bytes-pred fressian/bytes?
                    :bytes->hex fressian/bytes->hex
                    :now-ms (constantly 1700000000000)
                    :gen-nonce (constantly "deadbeef01020304")
                    :run-with-v1-fallback! (fn [attempt! done] (attempt! false (fn [res _ep] (done res))))
                    :send-ack! (fn [spec _timeout on-res]
                                 (on-res {:ok true :up_to_seq (get-in spec [:body-map "up_to_seq"])} (:ep-used spec)))}
                   #(vreset! ack-out %))
                  (and (true? (:ok @poll-out))
                       (if (seq subs)
                         (= (str/join "," subs) (get @poll-hdrs "X-Bitecho-Subnets"))
                         (nil? (get @poll-hdrs "X-Bitecho-Subnets")))
                       (true? (:ok @ack-out))
                       (= up-to-seq (:up_to_seq @ack-out))))))

(defspec ^{:doc "resolve-custom-directory-fetcher resolves qualified nicknames against custom fetchers."}
  prop-resolve-custom-directory-fetcher-fallback 30
  (prop/for-all [nick (gen/elements ["alice" "bob" "vector"])]
                (let [calls (volatile! [])
                      res (ln-shared/resolve-custom-directory-fetcher
                           (fn [d n]
                             (vswap! calls conj [d n])
                             (when (= n nick) {:pubkey (str "pk-" n)}))
                           "bitecho.org"
                           (str "bitecho.org/" nick))]
                  (and (= {:pubkey (str "pk-" nick)} res)
                       (= 1 (count @calls))))))

;; =============================================================================
;; 2. Deterministic Contract Tests (MCP HTTP Router & post-artifact-to-relay!)
;; =============================================================================

(deftest handle-mcp-http-request-routes-and-guards-test
  (let [sent (volatile! nil)
        diags (volatile! [])
        base-io {:host "127.0.0.1"
                 :port-fn (constantly 8765)
                 :pubkey "pk-mcp"
                 :subnet-id-fn (constantly "devnet.bitecho.org")
                 :parse-json (fn [_] nil)
                 :write-json pr-str
                 :exec-cmd-async! (fn [_ cb] (cb {"ok" true}))
                 :emit-diag! #(vswap! diags conj %)
                 :send-json! (fn [status payload origin] (vreset! sent {:status status :payload payload :origin origin}))
                 :send-cors-preflight! (fn [origin] (vreset! sent {:status 204 :origin origin}))
                 :send-empty! (fn [status] (vreset! sent {:status status :empty? true}))}]
    (testing "GET /healthz returns canonical 200 payload"
      (vreset! sent nil)
      (mcp/handle-mcp-http-request!
       {:method "GET" :path "/healthz" :origin "http://localhost:3000" :content-length nil}
       base-io)
      (is (= 200 (:status @sent)))
      (is (= "mcp-http" (get-in @sent [:payload "mode"])))
      (is (= 8765 (get-in @sent [:payload "port"]))))

    (testing "OPTIONS preflight dispatches 204 CORS headers"
      (vreset! sent nil)
      (mcp/handle-mcp-http-request!
       {:method "OPTIONS" :path "/mcp" :origin "http://localhost:3000" :content-length nil}
       base-io)
      (is (= 204 (:status @sent))))

    (testing "Evil Origin is rejected 403 with counted diagnose"
      (vreset! sent nil)
      (vreset! diags [])
      (mcp/handle-mcp-http-request!
       {:method "POST" :path "/mcp" :origin "https://evil.example.com" :content-length "10"}
       base-io)
      (is (= 403 (:status @sent)))
      (is (= 1 (count @diags))))))

(deftest post-artifact-to-relay-rpc-primary-and-fallback-test
  (testing "fails closed on missing relay URL"
    (let [res (volatile! nil)]
      (ln-shared/post-artifact-to-relay!
       nil "artifact-put" {"ok" true "cid" "abc"}
       {:missing-relay-res (fn [raw resp] {:ok? false :error "missing-relay-url" :raw raw :cid (get resp "cid")})
        :legacy-upload! (fn [_] (throw (ex-info "should-not-run" {})))}
       #(vreset! res %))
      (is (false? (:ok? @res)))
      (is (= "missing-relay-url" (:error @res)))))

  (testing "falls back to legacy upload when storage RPC identity is absent"
    (let [res (volatile! nil)
          legacy-called? (volatile! false)]
      (ln-shared/post-artifact-to-relay!
       "https://ns1.bitecho.org/relay/v1"
       "artifact-put"
       {"ok" true "cid" "abc" "pointer" {:seq 1}}
       {:legacy-upload! (fn [{:keys [base-url]} cb]
                          (vreset! legacy-called? true)
                          (cb {:ok? true :endpoints [base-url] :legacy? true}))}
       #(vreset! res %))
      (is (true? @legacy-called?))
      (is (true? (:ok? @res)))
      (is (= ["https://ns1.bitecho.org"] (:endpoints @res)))))

  (testing "fails closed without calling legacy upload on payment/enforce RPC rejection"
    (let [res (volatile! nil)
          legacy-called? (volatile! false)]
      (ln-shared/post-artifact-to-relay!
       "https://ns1.bitecho.org/relay/v1"
       "artifact-put"
       {"ok" true
        "cid" "abc"
        "blob" {:blob/cid "abc" :blob/bytes (fressian/utf8->bytes "hi")}
        "pointer" {:seq 1 :pointer/subnet "bitecho.org/dev"}
        :blob-auth-identity {:pubkey-hex "pk1" :privkey-bytes (fressian/utf8->bytes "sk")}}
       {:bytes-pred fressian/bytes?
        :storage-rpc-put! (fn [_ _ _ _ cb]
                            (cb {:ok? false :status 402 :rpc-error :payment-required :stage :blob}))
        :format-rpc-error (fn [base-url rpc-res _resp]
                            {:ok? false :status (:status rpc-res) :error "artifact-storage-rpc-failed" :relay-url base-url})
        :legacy-upload! (fn [_ _] (vreset! legacy-called? true))}
       #(vreset! res %))
      (is (false? @legacy-called?))
      (is (false? (:ok? @res)))
      (is (= 402 (:status @res)))
      (is (= "artifact-storage-rpc-failed" (:error @res))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

#?(:clj
   (deftest wave26b-static-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")]
       (testing "Wave 26B lifted/delegated symbols are no longer duplicate defns across both shells"
         (doseq [sym ["run-mcp!"
                      "submit-relay-envelope!"
                      "poll-relay-envelopes!"
                      "ack-relay-envelopes!"
                      "fetch-relay-chain-state!"
                      "post-artifact-to-relay!"
                      "fetch-directory-descriptor!"
                      "emit-json-line!"
                      "append-event-jsonl!"
                      "dial-single-node!"
                      "detect-lan-ipv4"]]
           (let [pat (re-pattern (str "(?m)^\\(defn-?\\s+" (java.util.regex.Pattern/quote sym) "\\b"))]
             (is (not (re-find pat nm)) (str sym " must not be a defn in node_main.cljs"))
             (is (not (re-find pat ln)) (str sym " must not be a defn in shell/light_node.clj")))))

       (testing "both shells wire Wave 26B MCP, relay, artifact, directory, and JSONL helpers"
         (doseq [call ["mcp/handle-mcp-http-request!"
                       "mcp/mcp-http-ready-event"
                       "ln-shared/submit-relay-envelope!"
                       "ln-shared/poll-relay-envelopes!"
                       "ln-shared/ack-relay-envelopes!"
                       "ln-shared/fetch-relay-chain-state!"
                       "ln-shared/post-artifact-to-relay!"
                       "ln-shared/resolve-custom-directory-fetcher"
                       "ln-shared/enrich-event-jsonl-record"]]
           (is (str/includes? nm call) (str "Missing in node_main.cljs: " call))
           (is (str/includes? ln call) (str "Missing in shell/light_node.clj: " call))))

       (testing "zero new atoms across light-node shells and shared helper"
         (is (<= (count (re-seq #"\(atom(?:[\s\)]|$)" nm)) 2))
         (is (<= (count (re-seq #"\(atom(?:[\s\)]|$)" ln)) 8))
         (is (<= (count (re-seq #"\(atom(?:[\s\)]|$)" sh)) 2))))))
