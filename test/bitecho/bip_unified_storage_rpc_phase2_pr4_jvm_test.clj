(ns bitecho.bip-unified-storage-rpc-phase2-pr4-jvm-test
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4 — Strict TDD JVM Integration & Parity Suite (Rules 1, 5, 6):
   - JVM `build-jvm-rpc-ctx` + `try-dispatch-relay-rpc-envelope`:
     * Default safe `:shadow` mode allows unpaid `:blob-put-chunk` (HTTP 200) and exports
       `storage_rpc_metering` on `:statusz` RPC.
     * Explicit `:storage-rpc-enforce? true` / `:storage-rpc-metering-mode :enforce` fails
       closed on unpaid `:blob-put-chunk` with HTTP 402 + `:storage-voucher-insufficient` +
       `:diagnose`, while valid paid requests succeed and deduplicate cleanly.
   - Live JVM `http/start-http-servers!` HTTP integration:
     * Loopback `GET /statusz` (plain + `Accept: application/json`) exports `storage_rpc_metering`.
     * `:storage-rpc-enforce? true` rejects client `POST /artifact/v1/blob` and non-allowlisted
       `GET /artifact/v1/blob/<cid>` fail-closed with HTTP 402 + counted diagnostics, while
       keeping `/healthz`, `/statusz`, and allowlisted public blob CIDs served (HTTP 200).
   - Flag-inventory & wiring parity audit across `src/bitecho/full_node_main.cljs` and `src/bitecho/main.clj`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.shell.http :as jvm-http]
            [bitecho.shell.infra :as shell-infra]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]])
  (:import [java.net URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [javax.net.ssl SSLContext]))

(defn- gen-kp []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- make-bytes [n fill-byte]
  (let [arr (byte-array n)]
    (when (pos? n)
      (java.util.Arrays/fill arr (unchecked-byte fill-byte)))
    arr))

(defn- temp-dir [prefix]
  (.toFile (Files/createTempDirectory prefix (make-array FileAttribute 0))))

(defn- delete-tree! [^java.io.File f]
  (when (and f (.exists f))
    (when (.isDirectory f)
      (doseq [c (.listFiles f)]
        (delete-tree! c)))
    (.delete f)))

;; =============================================================================
;; 1. JVM RPC Shadow vs Enforce + HTTP 402 + /statusz RPC Telemetry Export
;; =============================================================================

(deftest jvm-rpc-shadow-default-and-statusz-telemetry-test
  (testing "Default config stays in :shadow, returns HTTP 200 for unpaid :blob-put-chunk, and exports :storage_rpc_metering on :statusz"
    (let [agent (gen-kp)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          voucher-atom (atom (rpc/init-voucher-ledger-state))
          subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 12 :data {:blobs {:entries {}} :pointers {}}})
          chunk (make-bytes 2048 0x22)
          cid (crypto/sha256-hex chunk)
          put-req (rpc/make-rpc-req "pr4-sh-1" :blob-put-chunk {:cid cid :bytes chunk})
          put-env (fressian/encode-wire (env2-h/wrap-v2 put-req (:pubkey-hex agent) (:privkey-bytes agent)))
          st-req (rpc/make-rpc-req "pr4-st-1" :statusz {})
          st-env (fressian/encode-wire (env2-h/wrap-v2 st-req (:pubkey-hex agent) (:privkey-bytes agent)))
          cfg {:storage-metering-atom meter-atom
               :voucher-ledger-atom voucher-atom
               :storage-metering-policy {:write-ech-per-kib 4}}]
      (with-redefs [shell-infra/submit-event! (fn [_ _] {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom {:subnet-atom subnet-atom} cfg)
              out-put (rpc/try-dispatch-relay-rpc-envelope put-env rpc-ctx {})
              out-st (rpc/try-dispatch-relay-rpc-envelope st-env rpc-ctx {})
              m-sum (get-in out-st [:rpc-res :data :storage_rpc_metering])]
          (is (= 200 (:status out-put)))
          (is (true? (get-in out-put [:rpc-res :ok?])))
          (is (= 200 (:status out-st)))
          (is (= "shadow" (:mode m-sum)))
          (is (false? (:enforce_enabled m-sum)))
          (is (= 1 (:total_requests m-sum)))
          (is (= 1 (:would_charge_count m-sum)))
          (is (= 0 (:rejected_unpaid_count m-sum)))
          (is (= 8 (:total_ech_metered m-sum))))))))

(deftest jvm-rpc-enforce-flag-returns-402-with-diagnose-and-dedupes-paid-test
  (testing ":storage-rpc-enforce? true fails closed with HTTP 402 + :diagnose on unpaid :blob-put-chunk, and succeeds+dedupes when paid"
    (let [agent (gen-kp)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          voucher-atom (atom (rpc/init-voucher-ledger-state))
          subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 12 :data {:blobs {:entries {}} :pointers {}}})
          chunk (make-bytes 2048 0x33)
          cid (crypto/sha256-hex chunk)
          unpaid-req (rpc/make-rpc-req "pr4-enf-unpaid" :blob-put-chunk {:cid cid :bytes chunk})
          unpaid-env (fressian/encode-wire (env2-h/wrap-v2 unpaid-req (:pubkey-hex agent) (:privkey-bytes agent)))
          paid-dac (spend-dac/issue-spend-dac
                    (:pubkey-hex agent)
                    (:privkey-bytes agent)
                    {:dac-id "dac-pr4-enf-1"
                     :holder (:principal-id (env2-h/signer-for-key (:privkey-bytes agent)))
                     :cap 100
                     :issued-epoch 10
                     :expiry-epoch 500
                     :allowed-ops spend-dac/default-faucet-allowed-ops})
          paid-req (assoc (rpc/make-rpc-req "pr4-enf-paid" :blob-put-chunk {:cid cid :bytes chunk})
                          :voucher (assoc paid-dac :seq 1 :nonce "pr4-enf-paid"))
          paid-env (fressian/encode-wire (env2-h/wrap-v2 paid-req (:pubkey-hex agent) (:privkey-bytes agent)))
          st-req (rpc/make-rpc-req "pr4-st-enf" :statusz {})
          st-env (fressian/encode-wire (env2-h/wrap-v2 st-req (:pubkey-hex agent) (:privkey-bytes agent)))
          cfg {:storage-metering-atom meter-atom
               :voucher-ledger-atom voucher-atom
               :trusted-dac-anchors #{(:pubkey-hex agent)}
               :storage-rpc-enforce? true
               :storage-metering-policy {:write-ech-per-kib 5}}]
      (with-redefs [shell-infra/submit-event! (fn [_ _] {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom {:subnet-atom subnet-atom} cfg)
              out-unpaid (rpc/try-dispatch-relay-rpc-envelope unpaid-env rpc-ctx {})
              out-paid1 (rpc/try-dispatch-relay-rpc-envelope paid-env rpc-ctx {})
              out-paid2 (rpc/try-dispatch-relay-rpc-envelope unpaid-env rpc-ctx {})
              out-st (rpc/try-dispatch-relay-rpc-envelope st-env rpc-ctx {})
              m-sum (get-in out-st [:rpc-res :data :storage_rpc_metering])]
          ;; Unpaid rejected fail-closed with HTTP 402 + counted :diagnose
          (is (= 402 (:status out-unpaid)))
          (is (false? (get-in out-unpaid [:rpc-res :ok?])))
          (is (= :storage-voucher-insufficient (get-in out-unpaid [:rpc-res :error])))
          (is (= :fx/diagnose (get-in out-unpaid [:rpc-res :diagnose :fx/type])))
          ;; Paid succeeds (HTTP 200), retry deduplicates cleanly
          (is (= 200 (:status out-paid1)))
          (is (true? (get-in out-paid1 [:rpc-res :ok?])))
          (is (= 200 (:status out-paid2)))
          (is (true? (get-in out-paid2 [:rpc-res :ok?])))
          ;; /statusz telemetry reflects enforce mode & counters
          (is (= "enforce" (:mode m-sum)))
          (is (true? (:enforce_enabled m-sum)))
          (is (= 1 (:rejected_unpaid_count m-sum)))
          (is (= 1 (:charged_count m-sum)))
          (is (= 1 (:dedupe_hits m-sum)))
          (is (= 10 (:total_ech_metered m-sum))))))))

;; =============================================================================
;; 2. Live JVM HTTP Server /statusz Telemetry + /artifact/v1/blob Enforcement
;; =============================================================================

(deftest jvm-http-statusz-and-artifact-enforcement-integration-test
  (testing "Live JVM HTTP server exports storage_rpc_metering on /statusz and enforces /artifact/v1/blob fail-closed when :storage-rpc-enforce? true"
    (let [sd (temp-dir "pr4-http-enf-")
          meter-atom (atom (-> (rpc/init-storage-metering-state)
                               (assoc-in [:diagnostics :shadow-logged] 3)
                               (assoc-in [:diagnostics :total-would-charge-ech] 15)))
          pub-bytes (.getBytes "public-allowlisted-blob" "UTF-8")
          pub-cid (crypto/sha256-hex pub-bytes)
          priv-bytes (.getBytes "private-blob-content" "UTF-8")
          priv-cid (crypto/sha256-hex priv-bytes)
          rt (shell-infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath sd)
               :policy {:subnet/id "devnet.bitecho.org"
                        :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                        :subnet/economy {:economy/mode :none :economy/burn-floor 0}
                        :subnet/path-acl [{:pattern "dir/*" :principal {:type :open}}]
                        :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}})
          _ (shell-infra/submit-event! rt {:type :put-blob
                                           :blob {:blob/cid pub-cid :blob/bytes pub-bytes :blob/media-type "text/plain"}
                                           :sender "seed"
                                           :now-ms (System/currentTimeMillis)})
          _ (shell-infra/submit-event! rt {:type :put-blob
                                           :blob {:blob/cid priv-cid :blob/bytes priv-bytes :blob/media-type "text/plain"}
                                           :sender "seed"
                                           :now-ms (System/currentTimeMillis)})
          cfg {:http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0 :relay-validator-bridge? false}
               :storage-metering-atom meter-atom
               :storage-rpc-enforce? true
               :public-blob-cids #{pub-cid}}
          srv (jvm-http/start-http-servers!
               cfg
               {:ssl-context-atom (atom (SSLContext/getDefault))}
               rt)]
      (try
        (let [port (int (:http-port srv))
              client (HttpClient/newHttpClient)
              ;; 1. /healthz stays 200
              r-health (.send client
                              (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/healthz")))
                                  (.GET) (.build))
                              (HttpResponse$BodyHandlers/ofString))
              ;; 2. /statusz plain includes storage_rpc_mode=enforce
              r-st-txt (.send client
                              (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/statusz")))
                                  (.GET) (.build))
                              (HttpResponse$BodyHandlers/ofString))
              ;; 3. /statusz JSON includes storage_rpc_metering object
              r-st-json (.send client
                               (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/statusz")))
                                   (.header "Accept" "application/json")
                                   (.GET) (.build))
                               (HttpResponse$BodyHandlers/ofString))
              st-parsed (json/read-str (.body r-st-json))
              ;; 4. Client POST /artifact/v1/blob rejected fail-closed with 402
              r-post (.send client
                            (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob")))
                                (.POST (HttpRequest$BodyPublishers/ofByteArray pub-bytes))
                                (.build))
                            (HttpResponse$BodyHandlers/ofString))
              ;; 5. Private GET /artifact/v1/blob/<priv-cid> rejected fail-closed with 402
              r-priv (.send client
                            (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob/" priv-cid)))
                                (.GET) (.build))
                            (HttpResponse$BodyHandlers/ofString))
              ;; 6. Allowlisted public GET /artifact/v1/blob/<pub-cid> served with 200
              r-pub (.send client
                           (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob/" pub-cid)))
                               (.GET) (.build))
                           (HttpResponse$BodyHandlers/ofString))
              ;; 7. H1: Spoofed X-Bitecho-Artifact-Replicated: true on GET/HEAD private blob MUST fail closed with 402
              r-spoof-get (.send client
                                 (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob/" priv-cid)))
                                     (.header "X-Bitecho-Artifact-Replicated" "true")
                                     (.GET) (.build))
                                 (HttpResponse$BodyHandlers/ofString))
              r-spoof-head (.send client
                                  (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob/" priv-cid)))
                                      (.header "X-Bitecho-Artifact-Replicated" "true")
                                      (.method "HEAD" (HttpRequest$BodyPublishers/noBody))
                                      (.build))
                                  (HttpResponse$BodyHandlers/ofString))
              ;; 8. H1: Spoofed X-Bitecho-Artifact-Replicated: true on POST without valid peer HMAC MUST fail closed with 402
              r-spoof-post-noauth (.send client
                                         (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob")))
                                             (.header "X-Bitecho-Artifact-Replicated" "true")
                                             (.POST (HttpRequest$BodyPublishers/ofByteArray pub-bytes))
                                             (.build))
                                         (HttpResponse$BodyHandlers/ofString))
              r-spoof-post-badauth (.send client
                                          (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/blob")))
                                              (.header "X-Bitecho-Artifact-Replicated" "true")
                                              (.header "X-Bitecho-Artifact-Auth" "deadbeef0000")
                                              (.POST (HttpRequest$BodyPublishers/ofByteArray pub-bytes))
                                              (.build))
                                          (HttpResponse$BodyHandlers/ofString))]
          (is (= 200 (.statusCode r-health)))
          (is (= 200 (.statusCode r-st-txt)))
          (is (str/includes? (.body r-st-txt) "storage_rpc_mode=enforce"))
          (is (= 200 (.statusCode r-st-json)))
          (is (= "enforce" (get-in st-parsed ["storage_rpc_metering" "mode"])))
          (is (true? (get-in st-parsed ["storage_rpc_metering" "enforce_enabled"])))
          (is (= 3 (get-in st-parsed ["storage_rpc_metering" "would_charge_count"])))
          (is (= 402 (.statusCode r-post)))
          (is (= "storage-rpc-enforcement-required" (get (json/read-str (.body r-post)) "error")))
          (is (= 402 (.statusCode r-priv)))
          (is (= "blob-not-in-public-allowlist" (get (json/read-str (.body r-priv)) "error")))
          (is (= 200 (.statusCode r-pub)))
          (is (= "public-allowlisted-blob" (.body r-pub)))
          ;; H1 assertions
          (is (= 402 (.statusCode r-spoof-get)))
          (is (= "blob-not-in-public-allowlist" (get (json/read-str (.body r-spoof-get)) "error")))
          (is (= 402 (.statusCode r-spoof-head)))
          (is (= 402 (.statusCode r-spoof-post-noauth)))
          (is (= "storage-rpc-enforcement-required" (get (json/read-str (.body r-spoof-post-noauth)) "error")))
          (is (= 402 (.statusCode r-spoof-post-badauth)))
          (is (= "storage-rpc-enforcement-required" (get (json/read-str (.body r-spoof-post-badauth)) "error"))))
        (finally
          (jvm-http/stop-http-servers! srv)
          (shell-infra/stop-subnet-runtime! rt)
          (delete-tree! sd))))))

;; =============================================================================
;; 3. CLI Flag Inventory & Node/JVM Wiring Parity Audit (Rule 6)
;; =============================================================================

(deftest pr4-cli-flag-inventory-and-node-jvm-wiring-audit-test
  (testing "full_node_main.cljs and main.clj wire storage RPC enforcement flags, telemetry export, and HTTP enforcement gate"
    (let [node-src (slurp "src/bitecho/full_node_main.cljs")
          shared-src (slurp "src/bitecho/shell/server_shared.cljc")
          jvm-main-src (slurp "src/bitecho/main.clj")
          bip-doc (slurp "docs/bips/bip-unified-storage-rpc-phase2.md")]
      (is (str/includes? node-src "parse-storage-rpc-cli-flags"))
      (is (str/includes? node-src "resolve-storage-metering-policy"))
      (is (or (str/includes? node-src "storage-metering-status-summary")
              (and (str/includes? node-src "server-shared/build-full-node-statusz-payload")
                   (str/includes? shared-src "storage-metering-status-summary"))))
      (is (or (str/includes? node-src ":storage-rpc-metering")
              (and (str/includes? node-src "server-shared/build-full-node-statusz-payload")
                   (str/includes? shared-src ":storage-rpc-metering"))))
      (is (str/includes? shared-src "evaluate-http-artifact-enforcement"))
      (is (str/includes? shared-src ":public-web-pointer-target?"))
      (is (str/includes? shared-src ":authenticated-keybox-target?"))
      (is (str/includes? node-src ":peer-auth-verified?"))
      (is (str/includes? jvm-main-src "parse-storage-rpc-cli-flags"))
      (is (str/includes? jvm-main-src "--storage-rpc-enforce"))
      (is (str/includes? bip-doc "--storage-rpc-enforce"))
      (is (str/includes? bip-doc "storage_rpc_metering")))))
