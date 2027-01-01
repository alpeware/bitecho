(ns bitecho.storage.rpc-jvm-test
  "Consolidated JVM integration & parity test suite for Unified Storage RPC:
   - `build-jvm-rpc-ctx` `:blob-put-chunk` (192 KiB binary, verified outer sender, shadow/enforce metering, HTTP 402)
   - `:pointer-put` ACL multisig quorum signers & anti-spoof fail-closed
   - Live JVM `http/start-http-servers!` `/statusz` telemetry & `/artifact/v1/blob` enforcement gate
   - Node/JVM CLI flag & wiring parity audit (Rule 6)."
  (:require [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.shell.http :as jvm-http]
            [bitecho.shell.infra :as shell-infra]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]])
  (:import [java.net URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [javax.net.ssl SSLContext]))

(defn- temp-dir [prefix]
  (.toFile (Files/createTempDirectory prefix (make-array FileAttribute 0))))

(defn- delete-tree! [^java.io.File f]
  (when (and f (.exists f))
    (when (.isDirectory f)
      (doseq [c (.listFiles f)] (delete-tree! c)))
    (.delete f)))

(deftest jvm-rpc-blob-put-pointer-put-and-metering-test
  (testing "extract-quorum-signers-for-pointer, :blob-put-chunk 192 KiB shadow metering, :enforce HTTP 402 + paid dedupe, and :pointer-put multisig ACL"
    (let [pol {:subnet/path-acl [{:pattern "config/devnet/*" :principal {:type :quorum :threshold 2 :signers #{"nexus-pk" "vector-pk" "axiom-pk"}}}
                                 {:pattern "plans/*" :principal {:type :allowlist :signers #{"lumen-pk"}}}]}]
      (is (and (= #{"nexus-pk" "vector-pk" "axiom-pk"} (rpc/extract-quorum-signers-for-pointer pol {:pointer/path "config/devnet/active.edn"}))
               (= #{"lumen-pk"} (rpc/extract-quorum-signers-for-pointer pol {:pointer/path "plans/foo.md"}))
               (empty? (rpc/extract-quorum-signers-for-pointer pol {:pointer/path "other/bar.md"}))))
      (is (empty? (rpc/extract-quorum-signers-for-pointer nil {:pointer/path "config/devnet/active.edn"}))))

    ;; 192 KiB shadow metering + verified outer sender + /statusz telemetry
    (let [agent (env2-h/gen-kp-hex)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          voucher-atom (atom (rpc/init-voucher-ledger-state))
          submitted (atom [])
          subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 12 :data {:blobs {:entries {}} :pointers {}}})
          chunk-192k (env2-h/make-filled-bytes rpc/max-blob-chunk-bytes 0x42)
          cid (crypto/sha256-hex chunk-192k)
          put-env (fressian/encode-wire (env2-h/wrap-v2 (rpc/make-rpc-req "put-192k" :blob-put-chunk {:cid cid :bytes chunk-192k :sender "spoofed" :media-type "application/octet-stream"})
                                                        (:pubkey-hex agent) (:privkey-bytes agent)))
          st-env (fressian/encode-wire (env2-h/wrap-v2 (rpc/make-rpc-req "st-1" :statusz {}) (:pubkey-hex agent) (:privkey-bytes agent)))
          cfg {:storage-metering-atom meter-atom :voucher-ledger-atom voucher-atom :storage-metering-policy {:write-ech-per-kib 2 :read-ech-per-kib 1}}]
      (with-redefs [shell-infra/submit-event! (fn [_ ev] (swap! submitted conj ev) {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom {:subnet-atom subnet-atom} cfg)
              out1 (rpc/try-dispatch-relay-rpc-envelope put-env rpc-ctx {})
              out2 (rpc/try-dispatch-relay-rpc-envelope put-env rpc-ctx {})
              out-st (rpc/try-dispatch-relay-rpc-envelope st-env rpc-ctx {})
              m-sum (get-in out-st [:rpc-res :data :storage_rpc_metering])]
          (is (and (and (true? (:handled? out1)) (= 200 (:status out1)) (true? (get-in out1 [:rpc-res :ok?]))
                        (= cid (get-in out1 [:rpc-res :data :cid])) (= rpc/max-blob-chunk-bytes (get-in out1 [:rpc-res :data :bytes_received])))
                   (= (:principal-id (env2-h/signer-for-key (:privkey-bytes agent))) (:sender (first @submitted)))
                   (and (true? (get-in out2 [:rpc-res :ok?])) (= 1 (get-in @meter-atom [:diagnostics :shadow-logged])) (= 1 (get-in @meter-atom [:diagnostics :idempotent-hits])))
                   (and (= "shadow" (:mode m-sum)) (false? (:enforce_enabled m-sum)) (= 2 (:total_requests m-sum)) (= 1 (:would_charge_count m-sum)) (= 0 (:rejected_unpaid_count m-sum))))))))

    ;; :storage-rpc-enforce? true -> HTTP 402 unpaid, HTTP 200 paid + dedupe
    (let [agent (env2-h/gen-kp-hex)
          relay-atom (atom (relay/init-relay-state))
          meter-atom (atom (rpc/init-storage-metering-state))
          voucher-atom (atom (rpc/init-voucher-ledger-state))
          submitted (atom [])
          subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 12 :data {:blobs {:entries {}} :pointers {}}})
          chunk (env2-h/make-filled-bytes 2048 0x33)
          cid (crypto/sha256-hex chunk)
          unpaid-env (fressian/encode-wire (env2-h/wrap-v2 (rpc/make-rpc-req "enf-unpaid" :blob-put-chunk {:cid cid :bytes chunk}) (:pubkey-hex agent) (:privkey-bytes agent)))
          paid-dac (spend-dac/issue-spend-dac (:pubkey-hex agent) (:privkey-bytes agent)
                                              {:dac-id "dac-enf-1" :holder (:principal-id (env2-h/signer-for-key (:privkey-bytes agent)))
                                               :cap 100 :issued-epoch 10 :expiry-epoch 500 :allowed-ops spend-dac/default-faucet-allowed-ops})
          paid-env (fressian/encode-wire (env2-h/wrap-v2 (assoc (rpc/make-rpc-req "enf-paid" :blob-put-chunk {:cid cid :bytes chunk})
                                                                :voucher (assoc paid-dac :seq 1 :nonce "enf-paid"))
                                                         (:pubkey-hex agent) (:privkey-bytes agent)))
          st-env (fressian/encode-wire (env2-h/wrap-v2 (rpc/make-rpc-req "st-enf" :statusz {}) (:pubkey-hex agent) (:privkey-bytes agent)))
          cfg {:storage-metering-atom meter-atom :voucher-ledger-atom voucher-atom
               :trusted-dac-anchors #{(:pubkey-hex agent)} :storage-rpc-enforce? true :storage-metering-policy {:write-ech-per-kib 5}}]
      (with-redefs [shell-infra/submit-event! (fn [_ ev] (swap! submitted conj ev) {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx relay-atom {:subnet-atom subnet-atom} cfg)
              out-unpaid (rpc/try-dispatch-relay-rpc-envelope unpaid-env rpc-ctx {})
              out-paid1 (rpc/try-dispatch-relay-rpc-envelope paid-env rpc-ctx {})
              out-paid2 (rpc/try-dispatch-relay-rpc-envelope unpaid-env rpc-ctx {})
              m-sum (get-in (rpc/try-dispatch-relay-rpc-envelope st-env rpc-ctx {}) [:rpc-res :data :storage_rpc_metering])]
          (is (and (and (= 402 (:status out-unpaid)) (false? (get-in out-unpaid [:rpc-res :ok?]))
                        (= :storage-voucher-insufficient (get-in out-unpaid [:rpc-res :error]))
                        (= :fx/diagnose (get-in out-unpaid [:rpc-res :diagnose :fx/type])))
                   (and (= 200 (:status out-paid1) (:status out-paid2))
                        (true? (get-in out-paid1 [:rpc-res :ok?])) (true? (get-in out-paid2 [:rpc-res :ok?])))
                   (= ["enforce" true 1 1 1 10]
                      (mapv m-sum [:mode :enforce_enabled :rejected_unpaid_count :charged_count :dedupe_hits :total_ech_metered])))))))

    ;; :pointer-put multisig ACL + anti-spoof
    (let [nexus (env2-h/gen-kp-hex)
          attacker (env2-h/gen-kp-hex)
          submitted (atom [])
          subnet-atom (atom {:subnet-id "bitecho.org/infra" :epoch 10
                             :policy {:subnet/path-acl [{:pattern "config/devnet/*"
                                                         :principal {:type :quorum :threshold 2
                                                                     :signers #{(:pubkey-hex nexus)
                                                                                (:principal-id (env2-h/signer-for-key (:privkey-bytes nexus)))}}}]}
                             :data {:blobs {:entries {}} :pointers {}}})
          ms-ptr {:pointer/subnet "bitecho.org/infra" :pointer/path "config/devnet/active.edn" :pointer/authority "w4-multisig-root"
                  :pointer/seq 73 :pointer/target (crypto/sha256-hex (env2-h/make-filled-bytes 8 1))
                  :pointer/proof {:proof/type :quorum :signatures {(:pubkey-hex nexus) "sig1" (:pubkey-hex attacker) "forged"}}}
          env-nexus (fressian/encode-wire (env2-h/wrap-v2 (rpc/make-rpc-req "ptr-ok" :pointer-put {:pointer ms-ptr :sender "spoof"}) (:pubkey-hex nexus) (:privkey-bytes nexus)))
          env-att (fressian/encode-wire (env2-h/wrap-v2 (rpc/make-rpc-req "ptr-bad" :pointer-put {:pointer ms-ptr :sender (:pubkey-hex nexus)}) (:pubkey-hex attacker) (:privkey-bytes attacker)))
          cfg {:storage-metering-atom (atom (rpc/init-storage-metering-state)) :storage-metering-policy {:metering-mode :shadow :pointer-write-ech 1}}]
      (with-redefs [shell-infra/submit-event! (fn [_ ev] (swap! submitted conj ev) {:ok? true})]
        (let [rpc-ctx (jvm-http/build-jvm-rpc-ctx (atom (relay/init-relay-state)) {:subnet-atom subnet-atom} cfg)
              out-att (rpc/try-dispatch-relay-rpc-envelope env-att rpc-ctx {})
              out-nexus (rpc/try-dispatch-relay-rpc-envelope env-nexus rpc-ctx {})]
          (is (and (false? (get-in out-att [:rpc-res :ok?])) (= :unauthorized-pointer-sender (get-in out-att [:rpc-res :error]))))
          (is (and (true? (get-in out-nexus [:rpc-res :ok?])) (= 1 (count @submitted))
                   (= (:principal-id (env2-h/signer-for-key (:privkey-bytes nexus))) (:sender (first @submitted))))))))))

(deftest jvm-http-statusz-and-artifact-enforcement-integration-test
  (testing "Live JVM HTTP server exports storage_rpc_metering on /statusz and enforces /artifact/v1/blob fail-closed when :storage-rpc-enforce? true"
    (let [sd (temp-dir "storage-rpc-http-enf-")
          meter-atom (atom (-> (rpc/init-storage-metering-state)
                               (assoc-in [:diagnostics :shadow-logged] 3)
                               (assoc-in [:diagnostics :total-would-charge-ech] 15)))
          pub-bytes (.getBytes "public-allowlisted-blob" "UTF-8")
          pub-cid (crypto/sha256-hex pub-bytes)
          priv-bytes (.getBytes "private-blob-content" "UTF-8")
          priv-cid (crypto/sha256-hex priv-bytes)
          rt (shell-infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath sd)
               :policy {:subnet/id "devnet.bitecho.org" :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                        :subnet/economy {:economy/mode :none :economy/burn-floor 0}
                        :subnet/path-acl [{:pattern "dir/*" :principal {:type :open}}]
                        :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}})
          _ (shell-infra/submit-event! rt {:type :put-blob :blob {:blob/cid pub-cid :blob/bytes pub-bytes :blob/media-type "text/plain"} :sender "seed" :now-ms (System/currentTimeMillis)})
          _ (shell-infra/submit-event! rt {:type :put-blob :blob {:blob/cid priv-cid :blob/bytes priv-bytes :blob/media-type "text/plain"} :sender "seed" :now-ms (System/currentTimeMillis)})
          srv (jvm-http/start-http-servers!
               {:http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0 :relay-validator-bridge? false}
                :storage-metering-atom meter-atom :storage-rpc-enforce? true :public-blob-cids #{pub-cid}}
               {:ssl-context-atom (atom (SSLContext/getDefault))} rt)]
      (try
        (let [port (int (:http-port srv))
              client (HttpClient/newHttpClient)
              req! (fn [method path headers body]
                     (let [b (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port path)))]
                       (doseq [[k v] headers] (.header b k v))
                       (case method
                         :GET (.GET b)
                         :HEAD (.method b "HEAD" (HttpRequest$BodyPublishers/noBody))
                         :POST (.POST b (HttpRequest$BodyPublishers/ofByteArray body)))
                       (.send client (.build b) (HttpResponse$BodyHandlers/ofString))))
              r-health (req! :GET "/healthz" nil nil)
              r-st-txt (req! :GET "/statusz" nil nil)
              r-st-json (req! :GET "/statusz" {"Accept" "application/json"} nil)
              st-parsed (json/read-str (.body r-st-json))
              r-post (req! :POST "/artifact/v1/blob" nil pub-bytes)
              r-priv (req! :GET (str "/artifact/v1/blob/" priv-cid) nil nil)
              r-pub (req! :GET (str "/artifact/v1/blob/" pub-cid) nil nil)
              r-spoof-get (req! :GET (str "/artifact/v1/blob/" priv-cid) {"X-Bitecho-Artifact-Replicated" "true"} nil)
              r-spoof-head (req! :HEAD (str "/artifact/v1/blob/" priv-cid) {"X-Bitecho-Artifact-Replicated" "true"} nil)
              r-spoof-post1 (req! :POST "/artifact/v1/blob" {"X-Bitecho-Artifact-Replicated" "true"} pub-bytes)
              r-spoof-post2 (req! :POST "/artifact/v1/blob" {"X-Bitecho-Artifact-Replicated" "true" "X-Bitecho-Artifact-Auth" "deadbeef0000"} pub-bytes)]
          (is (and (= [200 200 200] [(.statusCode r-health) (.statusCode r-st-txt) (.statusCode r-st-json)])
                   (str/includes? (.body r-st-txt) "storage_rpc_mode=enforce")
                   (= ["enforce" true 3] [(get-in st-parsed ["storage_rpc_metering" "mode"])
                                          (get-in st-parsed ["storage_rpc_metering" "enforce_enabled"])
                                          (get-in st-parsed ["storage_rpc_metering" "would_charge_count"])])
                   (and (= 200 (.statusCode r-pub)) (= "public-allowlisted-blob" (.body r-pub)))
                   (every? #(= 402 (.statusCode %)) [r-post r-priv r-spoof-get r-spoof-head r-spoof-post1 r-spoof-post2])
                   (= "storage-rpc-enforcement-required"
                      (get (json/read-str (.body r-post)) "error")
                      (get (json/read-str (.body r-spoof-post1)) "error")
                      (get (json/read-str (.body r-spoof-post2)) "error"))
                   (= "blob-not-in-public-allowlist"
                      (get (json/read-str (.body r-priv)) "error")
                      (get (json/read-str (.body r-spoof-get)) "error")))))
        (finally
          (jvm-http/stop-http-servers! srv)
          (shell-infra/stop-subnet-runtime! rt)
          (delete-tree! sd))))))

(deftest storage-rpc-cli-flag-inventory-and-wiring-audit-test
  (testing "full_node_main.cljs and main.clj wire storage RPC enforcement flags, telemetry export, and HTTP enforcement gate"
    (let [node-src (slurp "src/bitecho/full_node_main.cljs")
          shared-src (slurp "src/bitecho/shell/server_shared.cljc")
          jvm-main-src (slurp "src/bitecho/main.clj")
          bip-doc (slurp "docs/bips/bip-unified-storage-rpc-phase2.md")]
      (is (and (str/includes? node-src "parse-storage-rpc-cli-flags")
               (str/includes? node-src "resolve-storage-metering-policy")
               (or (str/includes? node-src "storage-metering-status-summary")
                   (and (str/includes? node-src "server-shared/build-full-node-statusz-payload")
                        (str/includes? shared-src "storage-metering-status-summary")))
               (or (str/includes? node-src ":storage-rpc-metering")
                   (and (str/includes? node-src "server-shared/build-full-node-statusz-payload")
                        (str/includes? shared-src ":storage-rpc-metering")))
               (and (str/includes? shared-src "evaluate-http-artifact-enforcement")
                    (str/includes? shared-src ":public-web-pointer-target?")
                    (str/includes? shared-src ":authenticated-keybox-target?")
                    (str/includes? node-src ":peer-auth-verified?")
                    (str/includes? jvm-main-src "parse-storage-rpc-cli-flags")
                    (str/includes? jvm-main-src "--storage-rpc-enforce")
                    (str/includes? bip-doc "--storage-rpc-enforce"))
               (str/includes? bip-doc "storage_rpc_metering"))))))
