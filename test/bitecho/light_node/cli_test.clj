(ns bitecho.light-node.cli-test
  "JVM CLI control-server, statusz, faucet-claim, directory HTTP, and escrow/artifact E2E tests (Rules 1-6)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.primitive.blob :as data]
            [bitecho.schema :as schema]
            [bitecho.sci.sandbox]
            [bitecho.shell.http :as http]
            [bitecho.shell.infra :as infra]
            [bitecho.shell.light-node :as shell]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.state-machine :as sm]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.core.async :as async]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
           [java.net InetSocketAddress URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [javax.net.ssl SSLContext]))

(deftest test-jvm-control-server-and-help-e2e
  (testing "JVM start-control-server! handles ctl status/send/wait/argv and --help never creates state-dir"
    (let [state-dir (.toFile (Files/createTempDirectory "bitecho-ctl-test-" (into-array FileAttribute [])))
          no-mkdir (io/file state-dir "no-create")
          identity (shell/load-or-create-light-identity! (str state-dir) {:ephemeral-keystore? true})
          state-atom (atom (hub-pers/init-light-state identity {}))
          conn-atom (atom {:phase :disconnected})
          cmd-lock (Object.)
          ctrl-svc (shell/start-control-server!
                    (str state-dir)
                    {:state-atom state-atom :conn-atom conn-atom :identity identity
                     :state-file (str (io/file state-dir "state.fressian"))
                     :cmd-lock cmd-lock :serve-cmd-lock cmd-lock}
                    {:control-port 0})]
      (try
        (let [help-res (shell/run-light-node-cli! ["--help" "--state-dir" (str no-mkdir)])
              st-res (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "status"])]
          (is (and (true? (get help-res "help")) (false? (.exists no-mkdir)) (true? (get st-res "ok")))))
        (swap! state-atom assoc-in [:sessions "sess-1"]
               {:state "open" :peer "02112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00"
                :tx-key (byte-array 32) :rx-key (byte-array 32) :outbox {}})
        (let [send-res (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "send" "--session-id" "sess-1" "--text" "hi"])
              wait-res (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "120"])]
          (is (and (true? (get send-res "queued")) (true? (get wait-res "ok")) (empty? (get wait-res "events")))))
        (swap! state-atom assoc :account {:balance 5000 :spendable 5000 :seq 0} :connected? true)
        (reset! conn-atom {:ok? true :phase :open :transport :http-relay :send-fn (fn [_] true)})
        (let [ctl-info (json/read-str (slurp (io/file state-dir "control.json")))
              argv-res (shell/post-control-request!
                        (get ctl-info "port") (get ctl-info "token")
                        {"argv" ["--state-dir" (str state-dir) "broadcast" "--subnet-id" "homebrew-cafe" "--text" "hi" "--burn" "100"]}
                        5000)]
          (is (and (true? (get argv-res "mesh_submitted")) (= 4900 (get-in @state-atom [:account :spendable])))))
        (finally
          (when ctrl-svc (try ((:stop! ctrl-svc)) (catch Exception _ nil)))
          (env2-h/delete-dir-recursively! state-dir))))))

(defspec ^{:doc "Pure hub-ops/format-statusz-response formats wire, HTTP fallback, and error outcomes cleanly."}
  prop-format-statusz-response-invariants 30
  (prop/for-all [ok? gen/boolean
                 transport (gen/elements [:wire :http])
                 fallback? gen/boolean
                 epoch (gen/choose 1 500000)]
                (let [resp (hub-ops/format-statusz-response
                            (if ok?
                              {:ok? true :transport transport :fallback? fallback? :statusz {"ok" true "epoch" epoch}}
                              {:ok? false :transport transport :fallback? fallback? :error :statusz-http-failed}))]
                  (and (= [ok? "statusz" (name transport) fallback?]
                          [(get resp "ok") (get resp "cmd") (get resp "transport") (get resp "fallback")])
                       (if ok? (= epoch (get-in resp ["statusz" "epoch"])) (string? (get resp "error")))))))

(deftest test-jvm-statusz-wire-http-fallback-and-callbacks
  (let [kp (crypto/generate-keypair "ctl-statusz-e2e")
        pk (env2-h/kp->pk-hex kp)
        ident {:pubkey-hex pk :privkey-bytes (:private kp)}
        srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        body (.getBytes (json/write-str {"ok" true "role" "relay" "epoch" 222900}) StandardCharsets/UTF_8)]
    (.createContext srv "/statusz"
                    (reify HttpHandler
                      (handle [_ ex]
                        (.set (.getResponseHeaders ex) "Content-Type" "application/json; charset=utf-8")
                        (.sendResponseHeaders ex 200 (alength body))
                        (with-open [os (.getResponseBody ex)] (.write os body)))))
    (.start srv)
    (try
      (let [u (str "http://127.0.0.1:" (.getPort (.getAddress srv)))
            mk-st #(atom (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"}))
            [s1 s2 s3] [(mk-st) (mk-st) (mk-st)]
            r1 (shell/handle-jvm-statusz! {"cmd" "statusz" "relay_url" u} s1 ident u
                                          {:wire-send! (fn [_ cb] (cb {:ok? true :data {"ok" true "epoch" 222901}}))})
            r2 (shell/handle-jvm-statusz! {"cmd" "statusz" "relay_url" u} s2 ident u
                                          {:wire-send! (fn [_ cb] (cb {:ok? false :error :wire-timeout}))})
            r3 (shell/handle-jvm-statusz! {"cmd" "statusz" "relay_url" u "relay_only" true} s3 ident u
                                          {:wire-send! (fn [_ _] (throw (ex-info "unexpected" {})))})
            st-map {:bootstrap {:nodes {:node1 {:node-id "node1" :ip "10.0.0.1" :port 5010}
                                        :ns2 {:ip "10.0.0.2" :port 5010}
                                        :ns1 {:node-id "ns1" :ip "10.0.0.4" :port 5010}}}}
            sent (atom nil)
            settled (atom :unset)
            cbs (ln-shared/make-statusz-query-callbacks
                 :mc ident (rpc/make-rpc-req "stz-1" :statusz {}) #(reset! settled %)
                 {:api-send! (fn [n bs cid] (reset! sent [n bs cid])) :bytes-pred bytes?})]
        ((:on-open cbs) {:channel-id 7})
        ((:on-message cbs) {:channel-id 7 :payload (fressian/encode-wire (rpc/make-rpc-res "stz-1" true {"ok" true "epoch" 99}))})
        (is (and (= ["wire" false nil] [(hub-common/fx-reply r1 "transport") (hub-common/fx-reply r1 "fallback") (get-in @s1 [:diagnostics :statusz-http-fallback])])
                 (= ["http" true 1] [(hub-common/fx-reply r2 "transport") (hub-common/fx-reply r2 "fallback") (get-in @s2 [:diagnostics :statusz-http-fallback])])
                 (= ["http" false] [(hub-common/fx-reply r3 "transport") (hub-common/fx-reply r3 "fallback")])
                 (= "ns2" (:node-id (hub-ops/resolve-statusz-target-node st-map (hub-ops/prepare-statusz-query st-map {"cmd" "statusz" "peer" "ns2"} {}) {})))
                 (= "ns1" (:node-id (hub-ops/resolve-statusz-target-node st-map (hub-ops/prepare-statusz-query st-map {"cmd" "statusz" "relay_url" "https://bitecho.org"} {}) {})))
                 (= 7 (nth @sent 2))
                 (= 99 (get-in @settled [:data "epoch"])))))
      (finally (.stop srv 0)))))

(defspec ^{:doc "Pure faucet challenge replay determinism and build-spend-dac-claim-request acceptance + fail-closed validation."}
  prop-faucet-claim-challenge-and-pop-invariants 25
  (prop/for-all [seed (gen/not-empty gen/string-alphanumeric)
                 now-ms gen/nat]
                (let [fkp (crypto/generate-keypair (str "fc-f-" seed))
                      hkp (crypto/generate-keypair (str "fc-h-" seed))
                      fpk (env2-h/kp->pk-hex fkp)
                      hpk (env2-h/kp->pk-hex hkp)
                      fst (:state (faucet/register-faucet-invite
                                   (faucet/init-faucet-state {:network-uri "devnet.bitecho.org" :network-genesis-cid "abcd"
                                                              :spend-dac-endpoint-enabled? true :faucet-vault-id "v1"
                                                              :treasury-pubkey fpk :treasury-privkey (:private fkp)})
                                   {:invite-code "INV-1" :expires-epoch 1000}))
                      ch1 (faucet/issue-faucet-challenge fst {:network-uri "devnet.bitecho.org"} now-ms)
                      ch1b (faucet/issue-faucet-challenge fst {:network-uri "devnet.bitecho.org"} now-ms)
                      nonce (get-in ch1 [:challenge :nonce])
                      req (hub-sync/build-spend-dac-claim-request
                           {:holder-privkey (:private hkp) :holder-pubkey hpk :network-uri "devnet.bitecho.org" :nonce nonce :invite-code "INV-1"})
                      bad (hub-sync/build-spend-dac-claim-request
                           {:holder-privkey nil :holder-pubkey hpk :network-uri "devnet.bitecho.org" :nonce nonce :invite-code "INV-1"})
                      body (:body req)
                      iss (faucet/reduce-faucet-spend-dac-issue
                           (:state ch1) {:nonce (get body "nonce") :network-uri "devnet.bitecho.org"
                                         :holder-pubkey (get body "holder_pubkey") :holder-pop-sig (get body "holder_pop_sig")
                                         :invite-code "INV-1" :epoch 10}
                           (inc now-ms))]
                  (and (= ch1 ch1b) (:ok? req) (:ok? iss) (false? (:ok? bad))
                       (some #(= :fx/diagnose (:fx/type %)) (:effects bad))))))

(deftest test-jvm-handle-faucet-claim-e2e
  (let [fkp (crypto/generate-keypair "fc-e2e-f")
        hkp (crypto/generate-keypair "fc-e2e-h")
        fpk (env2-h/kp->pk-hex fkp)
        hpk (env2-h/kp->pk-hex hkp)
        f-atom (atom (:state (faucet/register-faucet-invite
                              (faucet/init-faucet-state {:network-uri "devnet.bitecho.org" :network-genesis-cid "abcd"
                                                         :spend-dac-endpoint-enabled? true :faucet-vault-id "v-e2e"
                                                         :treasury-pubkey fpk :treasury-privkey (:private fkp)})
                              {:invite-code "E2E-42" :expires-epoch 1000})))
        srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)]
    (.createContext srv "/faucet/v1/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [u (.getRequestURI ex)]
                          (http/handle-faucet-endpoint
                           ex {:request/method (keyword (.getRequestMethod ex))
                               :request/uri {:path (.getPath u) :query (.getRawQuery u)}
                               :request/remote-ip "127.0.0.1"}
                           f-atom {:network-uri "devnet.bitecho.org"} nil nil)))))
    (.start srv)
    (try
      (let [base-url (str "http://127.0.0.1:" (.getPort (.getAddress srv)))
            sa (atom (hub-pers/init-light-state {:pubkey-hex hpk} {:subnet-id "devnet.bitecho.org"}))
            id {:pubkey-hex hpk :privkey-bytes (:private hkp)}
            cm {"cmd" "faucet-claim" "faucet_url" base-url "invite_code" "E2E-42" "subnet_id" "devnet.bitecho.org"}
            r1 (shell/handle-jvm-faucet-claim! cm sa id)
            r2 (shell/handle-jvm-faucet-claim! cm sa id)]
        (is (and (true? (hub-common/fx-reply r1 "claimed"))
                 (false? (hub-common/fx-reply r2 "claimed"))
                 (= 1 (get-in @sa [:diagnostics :faucet-claim-failed])))))
      (finally (.stop srv 0)))))

;; Graduated from test/bitecho/bip026_cli_hardening_test.clj (Wave 9B)

(defn- gen-kp
  []
  (let [kp (crypto/generate-keypair)]
    {:public (:public kp)
     :private (:private kp)
     :hex (basalt/bytes->hex (:public kp))}))

(defn- temp-dir
  [prefix]
  (.toFile (Files/createTempDirectory prefix (make-array java.nio.file.attribute.FileAttribute 0))))

(deftest scen-b8-s1-1-http-relay-forwards-wrap-agent-event-receipts-test
  (testing "Baseline sanity & B8-a: JVM /relay/v1/send forwards wrap-agent-event :lock-intent/:release-intent into colocated validator :network-in"
    (let [payer (gen-kp)
          receiver (gen-kp)
          val-kp (gen-kp)
          net-in (async/chan 16)
          colocated-val {:identity {:pubkey-hex (:hex val-kp)}
                         :shell-node {:network-in net-in}}
          sd (temp-dir "bip026-b8-relay-")
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath sd)
               :policy {:subnet/id "devnet.bitecho.org"
                        :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                        :subnet/economy {:economy/mode :none :economy/burn-floor 0}
                        :subnet/path-acl [{:pattern "dir/*" :principal {:type :open}}]
                        :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}})
          rt-with-val (assoc rt :validator-node colocated-val)
          srv (http/start-http-servers!
               {:http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0 :relay-validator-bridge? false}}
               {:ssl-context-atom (atom (SSLContext/getDefault))}
               rt-with-val)]
      (try
        (let [port (int (:http-port srv))
              client (HttpClient/newHttpClient)
              ;; Baseline sanity: GET /healthz returns 200
              health-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/healthz")))
                             (.GET)
                             (.build))
              health-resp (.send client health-req (HttpResponse$BodyHandlers/ofString))]
          (is (= 200 (.statusCode health-resp)) "Baseline sanity: /healthz returns 200")

          ;; Trigger B8-a: POST wrap-agent-event :lock-intent (no :message field!)
          (let [preimage "bip026-secret-preimage"
                d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes preimage)))
                lock-payload {:type :lock-intent
                              :escrow-id "escrow-b8-relay-1"
                              :payer (:hex payer)
                              :receiver (:hex receiver)
                              :amount 1000
                              :deliverable-hash d-hash
                              :puzzle-hash (schema/standard-htlc-cid)
                              :created-epoch 1
                              :expires-epoch 20
                              :epoch 1
                              :receipt-id "lock:escrow-b8-relay-1"}
                env (env2-h/wrap-v2 lock-payload (:hex payer) (:private payer))
                wire-bytes (fressian/encode-wire env)
                post-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/relay/v1/send")))
                             (.header "Content-Type" "application/fressian")
                             (.POST (HttpRequest$BodyPublishers/ofByteArray wire-bytes))
                             (.build))
                post-resp (.send client post-req (HttpResponse$BodyHandlers/ofString))
                forwarded (async/alt!!
                            net-in ([v] v)
                            (async/timeout 1500) :timeout)]
            (is (= 200 (.statusCode post-resp)))
            (is (not= :timeout forwarded)
                "B8-a: wrap-agent-event :lock-intent MUST be forwarded to colocated validator :network-in (never silently dropped)")
            (when (map? forwarded)
              (is (= :lock-intent (:type forwarded))
                  "B8-a: forwarded event preserves :lock-intent type")
              (is (= "escrow-b8-relay-1" (:escrow-id forwarded)))
              (is (= (:principal-id (env2-h/signer-for-key (:private payer))) (:sender forwarded))))))
        (finally
          (http/stop-http-servers! srv)
          (async/close! net-in)
          (env2-h/delete-dir-recursively! sd))))))

(deftest scen-b8-s1-2-to-s1-5-state-machine-and-light-node-test
  (testing "B8-b: pending-lock awareness in handle-release-intent & same-block lock-before-release ordering"
    (let [payer (gen-kp)
          receiver (gen-kp)
          val-kp (gen-kp)
          preimage "bip026-htlc-secret"
          d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes preimage)))
          eid "escrow-b8-pending-1"
          s0 (-> (sm/init-state [] (:hex val-kp))
                 (assoc :epoch 5
                        :peers-map {(:hex val-kp) {:stake 1000}}
                        :total-burned 0
                        :sunset-custody-burned 0
                        :ledger {(:hex payer) (account/map->AccountState {:balance 5000 :seq 0 :deps []})
                                 (:hex receiver) (account/map->AccountState {:balance 0 :seq 0 :deps []})}))
          lock-rcpt {:receipt-id (str "lock:" eid)
                     :type :lock-intent
                     :escrow-id eid
                     :payer (:hex payer)
                     :receiver (:hex receiver)
                     :amount 1000
                     :deliverable-hash d-hash
                     :puzzle-hash (schema/standard-htlc-cid)
                     :created-epoch 5
                     :expires-epoch 25
                     :epoch 5}
          ;; Stage lock-intent in :pending-receipts (epochs 1-2 before 3-chain finality)
          s-pending (update s0 :pending-receipts (fnil conj []) lock-rcpt)
          ;; Submit release-intent BEFORE lock is finalized, with JSON string "preimage" mode & omitted :puzzle-source
          rel-ev {:type :release-intent
                  :escrow-id eid
                  :solution {:mode "preimage" :preimage preimage}
                  :sender (:hex receiver)
                  :epoch 5}
          rel-res (sm/handle-release-intent s-pending rel-ev)
          staged-rel (first (filter #(= :release-intent (:type %)) (:pending-receipts (:state rel-res))))]
      (is (some? staged-rel)
          "B8-b: handle-release-intent MUST check :pending-receipts and stage release before lock finality")

      ;; Same-block ordering: place :release-intent BEFORE :lock-intent in the same finalized block
      (let [blk-hash "b8sameblockhash0000000000000000000000000000000000000000000000001"
            rel-rcpt (or staged-rel
                         {:receipt-id (str "release:" eid)
                          :type :release-intent
                          :escrow-id eid
                          :solution {:mode "preimage" :preimage preimage}
                          :sender (:hex receiver)
                          :epoch 5})
            blk {:hash blk-hash
                 :parent-hash "genesis"
                 :epoch 6
                 :proposer (:hex val-kp)
                 :payload [rel-rcpt lock-rcpt]}
            s-blk (-> s0
                      (assoc-in [:blocks blk-hash] blk)
                      (update :finalized-blocks (fnil conj #{}) blk-hash))
            s-after (sm/execute-finalized-blocks s-blk)]
        (is (= 995 (get-in s-after [:ledger (:hex receiver) :balance]))
            "B8-b: same-block lock-before-release + JSON mode normalization MUST credit receiver 995 ECH (1000 - 5 take)")
        (is (and (= 4000 (get-in s-after [:ledger (:hex payer) :balance]))
                 (= 5 (:total-burned s-after))
                 (= :released (get-in s-after [:escrows eid :status])))))))

  (testing "B8-c: verify-chain-state-snapshot preserves :puzzle-hash/:puzzle-source & receiver-safe local eval-puzzle pre-check"
    (let [val-kp (gen-kp)
          payer (gen-kp)
          receiver (gen-kp)
          preimage "bip026-snap-secret"
          d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes preimage)))
          htlc-cid (schema/standard-htlc-cid)
          eid "escrow-b8-snap-1"
          val-state (-> (sm/init-state [] (:hex val-kp))
                        (assoc :epoch 10
                               :ledger {(:hex payer) (account/map->AccountState {:balance 4000 :seq 1 :deps []})
                                        (:hex receiver) (account/map->AccountState {:balance 0 :seq 0 :deps []})})
                        (assoc-in [:escrows eid] {:escrow-id eid
                                                  :payer (:hex payer)
                                                  :receiver (:hex receiver)
                                                  :amount 1000
                                                  :deliverable-hash d-hash
                                                  :puzzle-hash htlc-cid
                                                  :puzzle-source schema/standard-htlc-puzzle-source
                                                  :created-epoch 5
                                                  :expires-epoch 25
                                                  :status :locked}))
          snap (core-mesh/build-validator-chain-state-snapshot val-state
                                                               {:pubkey-hex (:hex val-kp)
                                                                :privkey-bytes (:private val-kp)}
                                                               (:hex receiver)
                                                               "n-b8")
          ver (hub-sync/verify-chain-state-snapshot snap {:trusted-validators #{(:hex val-kp)}
                                                          :expected-pubkey (:hex receiver)
                                                          :expected-nonce "n-b8"})
          synced-esc (first (:escrows (:snapshot ver)))]
      (is (:ok? ver) "Baseline sanity: validator chain-state snapshot verifies cleanly")
      (is (= htlc-cid (:puzzle-hash synced-esc))
          "B8-c: verify-chain-state-snapshot MUST preserve :puzzle-hash")
      (is (= schema/standard-htlc-puzzle-source (:puzzle-source synced-esc))
          "B8-c: verify-chain-state-snapshot MUST preserve :puzzle-source")

      ;; Receiver-safe local eval-puzzle pre-check
      (let [st-recv-nil (hub-pers/init-light-state {:pubkey-hex (:hex receiver)} {})
            ;; (i) Receiver claim when local-escrow is nil MUST succeed (not falsely blocked!)
            res-nil (hub-dispatch/handle-command st-recv-nil
                                                 {"cmd" "release-intent"
                                                  "escrow_id" eid
                                                  "preimage" preimage}
                                                 (:private receiver))
            ;; (ii) Receiver claim with JSON solution {"mode" "preimage" "preimage" preimage} normalizes :mode -> :preimage
            st-recv-synced (assoc-in st-recv-nil [:escrows eid]
                                     {:escrow-id eid
                                      :payer (:hex payer)
                                      :receiver (:hex receiver)
                                      :amount 1000
                                      :deliverable-hash d-hash
                                      :puzzle-hash htlc-cid
                                      :puzzle-source schema/standard-htlc-puzzle-source
                                      :created-epoch 5
                                      :expires-epoch 25
                                      :status :locked})
            res-json-ok (hub-dispatch/handle-command st-recv-synced
                                                     {"cmd" "release-intent"
                                                      "escrow_id" eid
                                                      "solution" "{\"mode\":\"preimage\",\"preimage\":\"bip026-snap-secret\"}"}
                                                     (:private receiver))
            ;; (iii) Invalid preimage with complete escrow context MUST fail closed locally with :net-envelopes []
            res-bad (hub-dispatch/handle-command st-recv-synced
                                                 {"cmd" "release-intent"
                                                  "escrow_id" eid
                                                  "solution" "{\"mode\":\"preimage\",\"preimage\":\"WRONG-SECRET\"}"}
                                                 (:private receiver))]
        (is (true? (hub-common/fx-reply res-nil "ok"))
            "B8-c(i): receiver claim with local-escrow=nil MUST be permitted")
        (is (= 1 (count (hub-common/fx-envelopes res-nil))))
        (is (true? (hub-common/fx-reply res-json-ok "ok"))
            "B8-c(ii): valid JSON solution with string \"preimage\" mode MUST pass local eval-puzzle")
        (is (= :preimage (get-in (first (hub-common/fx-envelopes res-json-ok)) [:event :solution :mode]))
            "B8-c(ii): JSON string \"preimage\" MUST be normalized to :preimage in wire payload")
        (is (false? (hub-common/fx-reply res-bad "ok"))
            "B8-c(iii): invalid puzzle/preimage with complete escrow context MUST fail closed locally")
        (is (empty? (hub-common/fx-envelopes res-bad))
            "B8-c(iii): failed local eval-puzzle MUST emit zero net-envelopes")
        (is (= :locked (get-in (:state res-bad) [:escrows eid :status]))
            "B8-c(iii): failed local eval-puzzle MUST NOT mutate local escrow status")))))

(deftest scen-b9-s5-1-directory-http-and-hierarchical-uri-test
  (testing "Baseline sanity: valid-petname? remains strict leaf-only"
    (is (true? (schema/valid-petname? "alice")))
    (is (false? (schema/valid-petname? "alice/bob"))))

  (testing "B9: cli parses --subnet/--subnet-id on directory-register and directory-lookup"
    (let [reg-cmd (schema/build-cmd-map "directory-register" ["--subnet" "devnet.bitecho.org" "--name" "root/protocol/dev/lumen"])
          lkp-cmd (schema/build-cmd-map "directory-lookup" ["--subnet-id" "devnet.bitecho.org" "--name" "root/protocol/dev/lumen"])]
      (is (= "devnet.bitecho.org" (get reg-cmd "domain"))
          "B9: directory-register --subnet MUST set domain/subnet")
      (is (= "root/protocol/dev/lumen" (get reg-cmd "nickname")))
      (is (= "devnet.bitecho.org" (get lkp-cmd "domain"))
          "B9: directory-lookup --subnet-id MUST set domain/subnet")
      (is (= "root/protocol/dev/lumen" (get lkp-cmd "nickname")))))

  (testing "B9: verify-directory-pop, sign-directory-descriptor, verify-directory-descriptor support hierarchical / paths"
    (let [agent (gen-kp)
          dir-auth (gen-kp)
          st (hub-pers/init-light-state {:pubkey-hex (:hex agent)} {})
          reg (hub-dispatch/handle-command st {"cmd" "directory-register"
                                               "domain" "devnet.bitecho.org"
                                               "nickname" "root/protocol/dev/lumen"}
                                           (:private agent))
          pop-map (hub-common/fx-reply reg "pop")]
      (is (true? (hub-common/fx-reply reg "ok")))
      (is (true? (hub-identity/verify-directory-pop pop-map))
          "B9: verify-directory-pop MUST accept hierarchical directory path root/protocol/dev/lumen")
      (let [desc (hub-identity/sign-directory-descriptor (:private dir-auth) (:hex dir-auth) pop-map
                                                         {:issued-epoch 1 :expires-epoch 1000})]
        (is (some? desc) "B9: sign-directory-descriptor MUST succeed for hierarchical path")
        (is (:ok? (hub-identity/verify-directory-descriptor desc (:hex dir-auth) 10))
            "B9: verify-directory-descriptor MUST verify hierarchical path"))))

  (testing "B9: JVM full-node POST /directory/v1/* returns HTTP 200 and stores descriptor for GET"
    (let [agent (gen-kp)
          dir-auth (gen-kp)
          sd (temp-dir "bip026-b9-dir-")
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath sd)
               :peer-identity {:pubkey-hex (:hex dir-auth) :privkey-bytes (:private dir-auth)}
               :policy {:subnet/id "devnet.bitecho.org"
                        :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                        :subnet/economy {:economy/mode :none :economy/burn-floor 0}
                        :subnet/path-acl [{:pattern "dir/*" :principal {:type :pubkey :pubkey (:hex dir-auth)}}]
                        :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}})
          srv (http/start-http-servers!
               {:http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0 :relay-validator-bridge? false}
                :network-uri "devnet.bitecho.org"}
               {:ssl-context-atom (atom (SSLContext/getDefault))}
               rt)]
      (try
        (let [port (int (:http-port srv))
              client (HttpClient/newHttpClient)
              st (hub-pers/init-light-state {:pubkey-hex (:hex agent)} {})
              reg (hub-dispatch/handle-command st {"cmd" "directory-register"
                                                   "domain" "devnet.bitecho.org"
                                                   "nickname" "root/protocol/dev/lumen"}
                                               (:private agent))
              pop-map (hub-common/fx-reply reg "pop")
              post-body (json/write-str pop-map)
              url (str "http://127.0.0.1:" port "/directory/v1/devnet.bitecho.org/root/protocol/dev/lumen")
              post-req (-> (HttpRequest/newBuilder (URI/create url))
                           (.header "Content-Type" "application/json")
                           (.POST (HttpRequest$BodyPublishers/ofString post-body))
                           (.build))
              post-resp (.send client post-req (HttpResponse$BodyHandlers/ofString))
              get-req (-> (HttpRequest/newBuilder (URI/create url))
                          (.GET)
                          (.build))
              get-resp (.send client get-req (HttpResponse$BodyHandlers/ofString))]
          (is (= 200 (.statusCode post-resp))
              (str "B9: POST /directory/v1/* MUST return HTTP 200 (got " (.statusCode post-resp) ": " (.body post-resp) ")"))
          (is (= 200 (.statusCode get-resp))
              "B9: subsequent GET /directory/v1/* MUST return HTTP 200 with registered entry")
          (when (= 200 (.statusCode get-resp))
            (let [body-map (json/read-str (.body get-resp))]
              (is (= (:hex agent) (get body-map "pubkey"))))))
        (finally
          (http/stop-http-servers! srv)
          (env2-h/delete-dir-recursively! sd))))))

(deftest scen-b10-s2-verify-subnet-anchor-auto-resolve-test
  (testing "B10-a (S2): anchor-subnet -> verify-subnet-anchor auto-resolves 2-tuple [parent anchor/sub] & returns anchor-not-found when missing"
    (let [kp (gen-kp)
          st0 (-> (hub-pers/init-light-state {:pubkey-hex (:hex kp)} {:subnet-id "devnet.bitecho.org"})
                  (assoc :epoch 5))
          anch-res (hub-dispatch/handle-command st0
                                                {"cmd" "anchor-subnet"
                                                 "subnet_id" "devnet.bitecho.org/sub1"}
                                                (:private kp))
          st1 (:state anch-res)]
      (is (true? (hub-common/fx-reply anch-res "ok")) "Baseline sanity: anchor-subnet succeeds")
      ;; S4.1 check: parent subnet derived from hierarchical sub-id is devnet.bitecho.org, NOT "global"
      (is (contains? (:subnets st1) "devnet.bitecho.org")
          "S4.1: anchor-subnet MUST derive hierarchical parent devnet.bitecho.org (not hardcoded global)")
      ;; S2.1: verify-subnet-anchor without manual --pointer/--blob
      (let [ver-res (hub-dispatch/handle-command st1
                                                 {"cmd" "verify-subnet-anchor"
                                                  "subnet_id" "devnet.bitecho.org/sub1"
                                                  "parent_subnet" "devnet.bitecho.org"}
                                                 (:private kp))
            miss-res (hub-dispatch/handle-command st1
                                                  {"cmd" "verify-subnet-anchor"
                                                   "subnet_id" "devnet.bitecho.org/missing"
                                                   "parent_subnet" "devnet.bitecho.org"}
                                                  (:private kp))]
        (is (true? (hub-common/fx-reply ver-res "ok"))
            (str "S2.1: verify-subnet-anchor MUST auto-resolve stored anchor (got: " (hub-common/fx-reply ver-res) ")"))
        (is (false? (hub-common/fx-reply miss-res "ok")))
        (is (= "anchor-not-found" (hub-common/fx-reply miss-res "error"))
            "S2.2: unanchored subnet MUST return anchor-not-found (not :invalid-blob-cid)")))))

(deftest scen-b10-s3-artifact-get-read-through-and-cid-verify-test
  (testing "S3: artifact-get --cid fetches from HTTP relay on local cache miss & rejects tampered CID"
    (let [good-bytes (fressian/utf8->bytes "bip026-s3-read-through-payload")
          good-cid (data/compute-cid good-bytes)
          tampered-bytes (fressian/utf8->bytes "TAMPERED-PAYLOAD")
          bad-cid (data/compute-cid (fressian/utf8->bytes "expected-other-payload"))
          mock-srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
          _ (.createContext mock-srv "/artifact/v1/blob/"
                            (reify HttpHandler
                              (^void handle [_ ^HttpExchange ex]
                                (let [p (.getPath (.getRequestURI ex))
                                      req-cid (subs p (count "/artifact/v1/blob/"))]
                                  (cond
                                    (= req-cid good-cid)
                                    (do
                                      (.sendResponseHeaders ex 200 (alength ^bytes good-bytes))
                                      (with-open [os (.getResponseBody ex)] (.write os ^bytes good-bytes)))

                                    (= req-cid bad-cid)
                                    (do
                                      (.sendResponseHeaders ex 200 (alength ^bytes tampered-bytes))
                                      (with-open [os (.getResponseBody ex)] (.write os ^bytes tampered-bytes)))

                                    :else
                                    (do
                                      (.sendResponseHeaders ex 404 0)
                                      (.close (.getResponseBody ex))))
                                  nil))))
          _ (.start mock-srv)
          port (.getPort (.getAddress mock-srv))
          relay-url (str "http://127.0.0.1:" port)
          sd (temp-dir "bip026-s3-cache-")]
      (try
        (let [kp (gen-kp)
              st-atom (atom (hub-pers/init-light-state {:pubkey-hex (:hex kp)} {}))
              fetch-fn (resolve 'bitecho.shell.light-node/fetch-and-hydrate-artifact-blob!)
              _ (is (some? fetch-fn) "S3: jvm-light/fetch-and-hydrate-artifact-blob! MUST exist")
              ;; Good CID read-through
              good-res (when fetch-fn
                         (fetch-fn (.getAbsolutePath sd) st-atom relay-url good-cid))
              ;; Tampered CID read-through
              bad-res (when fetch-fn
                        (fetch-fn (.getAbsolutePath sd) st-atom relay-url bad-cid))]
          (is (:ok? good-res) "S3: valid remote blob fetch succeeds and hydrates state")
          (is (some? (get-in @st-atom [:artifact-blobs good-cid]))
              "S3: fetched blob is hydrated into :artifact-blobs")
          (is (false? (:ok? bad-res)) "S3: tampered blob MUST fail closed")
          (is (= "blob-cid-mismatch" (:error bad-res))
              "S3: tampered blob MUST return blob-cid-mismatch")
          (is (pos? (long (get-in @st-atom [:diagnostics :remote-blob-cid-mismatch] 0)))
              "S3: tampered blob MUST increment :remote-blob-cid-mismatch diagnostic"))
        (finally
          (.stop mock-srv 0)
          (env2-h/delete-dir-recursively! sd))))))

(deftest scen-b10-s5-2-and-s5-3-bounty-and-dac-validation-test
  (testing "B10-d (S5.2): bounty-create rejects blank bounty-id and gross <= 0; bounty-settle rejects 0{64}/non-64-hex patch-cid with zero burn"
    (let [kp (gen-kp)
          st0 (-> (hub-pers/init-light-state {:pubkey-hex (:hex kp)} {})
                  (assoc :account {:balance 5000 :spendable 5000 :seq 0}))
          blank-id-res (hub-dispatch/handle-command st0 {"cmd" "bounty-create" "bounty_id" "" "amount" 100} (:private kp))
          zero-amt-res (hub-dispatch/handle-command st0 {"cmd" "bounty-create" "bounty_id" "b1" "amount" 0} (:private kp))
          zero-cid-res (hub-dispatch/handle-command st0 {"cmd" "bounty-settle"
                                                         "bounty_id" "b1"
                                                         "patch_cid" "0000000000000000000000000000000000000000000000000000000000000000"
                                                         "burn" 100}
                                                    (:private kp))
          bad-cid-res (hub-dispatch/handle-command st0 {"cmd" "bounty-settle"
                                                        "bounty_id" "b1"
                                                        "patch_cid" "not-a-64-hex-cid"
                                                        "burn" 100}
                                                   (:private kp))]
      (is (and (false? (hub-common/fx-reply blank-id-res "ok"))
               (= "missing-bounty-id" (hub-common/fx-reply blank-id-res "error"))
               (false? (hub-common/fx-reply zero-amt-res "ok"))
               (= "invalid-bounty-amount" (hub-common/fx-reply zero-amt-res "error"))
               (false? (hub-common/fx-reply zero-cid-res "ok"))
               (= "invalid-patch-cid" (hub-common/fx-reply zero-cid-res "error"))))
      (is (= 5000 (get-in (:state zero-cid-res) [:account :spendable]))
          "S5.2: invalid-patch-cid MUST NOT deduct burn before validation")
      (is (and (false? (hub-common/fx-reply bad-cid-res "ok"))
               (= "invalid-patch-cid" (hub-common/fx-reply bad-cid-res "error"))
               (= 5000 (get-in (:state bad-cid-res) [:account :spendable]))))))

  (testing "B10-e (S5.3): dac-attach and dac-revoke parse all flags & are registered in known-command-flags"
    (let [attach-cmd (schema/build-cmd-map "dac-attach" ["--dac-file" "/tmp/d.json"])
          revoke-cmd (schema/build-cmd-map "dac-revoke"
                                           ["--dac-id" "d1"
                                            "--agent-pubkey" "abcd"
                                            "--revoked-epoch" "50"
                                            "--signature" "beef"
                                            "--anchor-pubkey" "cafe"])
          known (set schema/known-command-flags)]
      (is (= "/tmp/d.json" (get attach-cmd "dac_file"))
          "S5.3: dac-attach MUST parse --dac-file")
      (is (= "d1" (get revoke-cmd "dac_id"))
          "S5.3: dac-revoke MUST parse --dac-id")
      (is (= "abcd" (get revoke-cmd "agent_pubkey"))
          "S5.3: dac-revoke MUST parse --agent-pubkey")
      (is (= 50 (get revoke-cmd "revoked_epoch"))
          "S5.3: dac-revoke MUST parse --revoked-epoch")
      (is (= "beef" (get revoke-cmd "signature"))
          "S5.3: dac-revoke MUST parse --signature")
      (is (= "cafe" (get revoke-cmd "anchor_pubkey"))
          "S5.3: dac-revoke MUST parse --anchor-pubkey")
      (doseq [f ["--dac" "--dac-file" "--revocation" "--revocation-file" "--dac-id"
                 "--agent-pubkey" "--revoked-epoch" "--anchor-pubkey"]]
        (is (contains? known f) (str "Rule 6 flag inventory MUST contain " f))))))

(defspec ^{:doc "S5.2: bounty-settle rejects all non-64-hex and all-zero patch-cids with zero burn."}
  prop-s5-patch-cid-validation-fails-closed
  40
  (let [kp (gen-kp)
        st0 (-> (hub-pers/init-light-state {:pubkey-hex (:hex kp)} {})
                (assoc :account {:balance 5000 :spendable 5000 :seq 0}))]
    (prop/for-all [bad-cid (gen/one-of [(gen/return "")
                                        (gen/return "0000000000000000000000000000000000000000000000000000000000000000")
                                        (gen/return "cid-patch-short")
                                        (gen/fmap #(str "ZZ" %) (gen/such-that #(not= 64 (count %)) gen/string-alphanumeric))])]
                  (let [res (hub-dispatch/handle-command st0
                                                         {"cmd" "bounty-settle"
                                                          "bounty_id" "b-prop"
                                                          "patch_cid" bad-cid
                                                          "burn" 100}
                                                         (:private kp))]
                    (and (false? (hub-common/fx-reply res "ok"))
                         (= "invalid-patch-cid" (hub-common/fx-reply res "error"))
                         (= 5000 (get-in (:state res) [:account :spendable])))))))

(defspec ^{:doc "S5.1: valid-directory-path? admits multi-segment paths and rejects traversal / leading-trailing slashes."}
  prop-s5-directory-path-validation
  50
  (let [seg-gen (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 2 8))]
    (prop/for-all [segs (gen/vector seg-gen 1 4)]
                  (let [good-path (str/join "/" segs)
                        bad-trav (str (first segs) "/../" (last segs))
                        bad-lead (str "/" good-path)
                        bad-trail (str good-path "/")]
                    (and (true? (hub-identity/valid-directory-path? good-path))
                         (false? (hub-identity/valid-directory-path? bad-trav))
                         (false? (hub-identity/valid-directory-path? bad-lead))
                         (false? (hub-identity/valid-directory-path? bad-trail)))))))
