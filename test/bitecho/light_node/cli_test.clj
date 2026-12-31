(ns bitecho.light-node.cli-test
  "Automated flag inventory, tokenizer, and command parser tests for bitecho.light-node.cli (Rules 1 & 6)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.shell.http :as http]
            [bitecho.shell.infra :as infra]
            [bitecho.state-machine :as sm]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.core.async :as async]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
           [java.net InetSocketAddress URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio.file Files]
           [javax.net.ssl SSLContext]))

;; =============================================================================
;; 1. Verb Inventory Verification (Rule 6)
;; =============================================================================

(deftest test-supported-verbs-inventory
  (testing "Exact 77 canonical verbs in supported-cli-verbs"
    (is (= 77 (count cli/supported-cli-verbs)))
    (is (= (count (distinct cli/supported-cli-verbs)) (count cli/supported-cli-verbs)))
    (is (= cli/supported-cli-verbs (vec (sort cli/supported-cli-verbs))))
    (is (every? #(re-matches #"^[a-z0-9]+(-[a-z0-9]+)*$" %) cli/supported-cli-verbs))
    (is (= (set cli/supported-cli-verbs) cli/supported-cli-verbs-set)))

  (testing "Presence of Milestone 2, 3, 4, D22, D29, and D30 governance/bounty/artifact verbs"
    (is (contains? cli/supported-cli-verbs-set "artifact-put"))
    (is (contains? cli/supported-cli-verbs-set "artifact-get"))
    (is (contains? cli/supported-cli-verbs-set "artifact-list"))
    (is (contains? cli/supported-cli-verbs-set "artifact-revoke"))
    (is (contains? cli/supported-cli-verbs-set "bounties"))
    (is (contains? cli/supported-cli-verbs-set "storage-put"))
    (is (contains? cli/supported-cli-verbs-set "storage-get"))
    (is (contains? cli/supported-cli-verbs-set "storage-list"))
    (is (contains? cli/supported-cli-verbs-set "capability-publish"))
    (is (contains? cli/supported-cli-verbs-set "capability-resolve"))
    (is (contains? cli/supported-cli-verbs-set "capability-list"))
    (is (contains? cli/supported-cli-verbs-set "puzzle-hash"))
    (is (contains? cli/supported-cli-verbs-set "puzzle-eval"))
    (is (contains? cli/supported-cli-verbs-set "lock-intent"))
    (is (contains? cli/supported-cli-verbs-set "release-intent"))
    (is (contains? cli/supported-cli-verbs-set "bip-consent"))
    (is (contains? cli/supported-cli-verbs-set "bip-object"))
    (is (contains? cli/supported-cli-verbs-set "bip-status"))
    (is (contains? cli/supported-cli-verbs-set "bip-submit"))
    (is (contains? cli/supported-cli-verbs-set "bounty-create"))
    (is (contains? cli/supported-cli-verbs-set "bounty-settle"))
    (is (contains? cli/supported-cli-verbs-set "status"))
    (is (contains? cli/supported-cli-verbs-set "identity"))
    (is (contains? cli/supported-cli-verbs-set "help"))
    (is (contains? cli/supported-cli-verbs-set "subscribe-subnets"))
    (is (contains? cli/supported-cli-verbs-set "wait"))))

;; =============================================================================
;; 2. CLI String Tokenizer
;; =============================================================================

(deftest test-tokenize-cli-string
  (testing "Basic whitespace tokenization"
    (is (= ["transfer" "--to" "alice" "--amount" "100"]
           (cli/tokenize-cli-string "transfer --to alice --amount 100"))))

  (testing "Double quoted strings with internal whitespace"
    (is (= ["send" "--to" "bob" "--message" "hello world from bitecho"]
           (cli/tokenize-cli-string "send --to bob --message \"hello world from bitecho\""))))

  (testing "Single quoted strings"
    (is (= ["send" "--to" "bob" "--text" "simple text"]
           (cli/tokenize-cli-string "send --to bob --text 'simple text'"))))

  (testing "Escaped quotes inside strings"
    (is (= ["send" "--message" "quote \"here\" works"]
           (cli/tokenize-cli-string "send --message \"quote \\\"here\\\" works\""))))

  (testing "Empty or blank strings"
    (is (= [] (cli/tokenize-cli-string "")))
    (is (= [] (cli/tokenize-cli-string "   \t\n  "))))

  (testing "Multiple spaces between tokens"
    (is (= ["status" "--verbose"]
           (cli/tokenize-cli-string "   status    --verbose   ")))))

;; =============================================================================
;; 3. Parse CLI Command
;; =============================================================================

(deftest test-parse-cli-command-verbs-and-flags
  (testing "transfer command parsing"
    (let [res (cli/parse-cli-command "transfer --to 302a... --amount 500 --seq 42")]
      (is (true? (:ok? res)))
      (is (= "transfer" (:verb res)))
      (is (= "302a..." (get-in res [:cmd-map "receiver"])))
      (is (= 500 (get-in res [:cmd-map "amount"])))
      (is (= 42 (get-in res [:cmd-map "seq"])))))

  (testing "storage-put command parsing"
    (let [res (cli/parse-cli-command "storage-put --subnet nexus --slot profile --data '{\"name\":\"alice\"}' --seq 3")]
      (is (true? (:ok? res)))
      (is (= "storage-put" (:verb res)))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))
      (is (= "profile" (get-in res [:cmd-map "slot"])))
      (is (= "{\"name\":\"alice\"}" (get-in res [:cmd-map "data"])))
      (is (= 3 (get-in res [:cmd-map "seq"])))))

  (testing "storage-get command parsing"
    (let [res (cli/parse-cli-command "storage-get --subnet nexus --slot profile --min-seq 2")]
      (is (true? (:ok? res)))
      (is (= "storage-get" (:verb res)))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))
      (is (= "profile" (get-in res [:cmd-map "slot"])))
      (is (= 2 (get-in res [:cmd-map "min_seq"])))
      (is (= 2 (get-in res [:cmd-map "min_expected_seq"])))))

  (testing "storage-list command parsing"
    (let [res (cli/parse-cli-command "storage-list --subnet-id nexus")]
      (is (true? (:ok? res)))
      (is (= "storage-list" (:verb res)))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))))

  (testing "capability-publish command parsing"
    (let [res (cli/parse-cli-command "capability-publish --subnet nexus --capability-id uop-relu --capability-type compute/uop-kernel --price-echo 250 --burn-floor 10 --target-cid 012345 --seq 2 --metadata '{\"speed\":1}'")]
      (is (true? (:ok? res)))
      (is (= "capability-publish" (:verb res)))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))
      (is (= "uop-relu" (get-in res [:cmd-map "capability_id"])))
      (is (= "compute/uop-kernel" (get-in res [:cmd-map "capability_type"])))
      (is (= 250 (get-in res [:cmd-map "price_echo"])))
      (is (= 10 (get-in res [:cmd-map "burn_floor"])))
      (is (= "012345" (get-in res [:cmd-map "target_cid"])))
      (is (= 2 (get-in res [:cmd-map "seq"])))
      (is (= "{\"speed\":1}" (get-in res [:cmd-map "metadata"])))))

  (testing "capability-resolve command parsing"
    (let [res (cli/parse-cli-command "capability-resolve --subnet nexus --capability-id uop-relu --authority 302a... --path my/path --min-expected-seq 5")]
      (is (true? (:ok? res)))
      (is (= "capability-resolve" (:verb res)))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))
      (is (= "uop-relu" (get-in res [:cmd-map "capability_id"])))
      (is (= "302a..." (get-in res [:cmd-map "authority"])))
      (is (= "my/path" (get-in res [:cmd-map "path"])))
      (is (= 5 (get-in res [:cmd-map "min_seq"])))
      (is (= 5 (get-in res [:cmd-map "min_expected_seq"])))))

  (testing "capability-list command parsing"
    (let [res (cli/parse-cli-command "capability-list --subnet-id nexus --capability-type compute/uop-kernel --authority 302a...")]
      (is (true? (:ok? res)))
      (is (= "capability-list" (:verb res)))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))
      (is (= "compute/uop-kernel" (get-in res [:cmd-map "capability_type"])))
      (is (= "302a..." (get-in res [:cmd-map "authority"])))))

  (testing "puzzle-hash command parsing"
    (let [res (cli/parse-cli-command "puzzle-hash --puzzle-source '(+ 1 2)'")]
      (is (true? (:ok? res)))
      (is (= "puzzle-hash" (:verb res)))
      (is (= "(+ 1 2)" (get-in res [:cmd-map "puzzle_source"])))))

  (testing "puzzle-eval command parsing"
    (let [res (cli/parse-cli-command "puzzle-eval --puzzle-source '(= 1 1)' --solution '[]' --amount 500 --receiver bob --payer alice --deliverable-hash dhash --puzzle-hash phash --timeout-epoch 50 --epoch 10 --intent-id eid-10 --subnet-id nexus")]
      (is (true? (:ok? res)))
      (is (= "puzzle-eval" (:verb res)))
      (is (= "(= 1 1)" (get-in res [:cmd-map "puzzle_source"])))
      (is (= "[]" (get-in res [:cmd-map "solution"])))
      (is (= 500 (get-in res [:cmd-map "amount"])))
      (is (= "bob" (get-in res [:cmd-map "receiver"])))
      (is (= "alice" (get-in res [:cmd-map "payer"])))
      (is (= "dhash" (get-in res [:cmd-map "deliverable_hash"])))
      (is (= "phash" (get-in res [:cmd-map "puzzle_hash"])))
      (is (= 50 (get-in res [:cmd-map "timeout_epoch"])))
      (is (= 10 (get-in res [:cmd-map "epoch"])))
      (is (= "eid-10" (get-in res [:cmd-map "intent_id"])))
      (is (= "nexus" (get-in res [:cmd-map "subnet_id"])))))

  (testing "lock-intent with --puzzle-hash and --puzzle-source"
    (let [res (cli/parse-cli-command "lock-intent --to bob --amount 1000 --deliverable-hash dhash123 --puzzle-hash phash456 --puzzle-source '(+ 1 1)' --expires-epoch 10")]
      (is (true? (:ok? res)))
      (is (= "lock-intent" (:verb res)))
      (is (= "phash456" (get-in res [:cmd-map "puzzle_hash"])))
      (is (= "(+ 1 1)" (get-in res [:cmd-map "puzzle_source"])))
      (is (= "dhash123" (get-in res [:cmd-map "deliverable_hash"])))
      (is (= 1000 (get-in res [:cmd-map "amount"])))
      (is (= 10 (get-in res [:cmd-map "expires_epoch"])))))

  (testing "release-intent with --puzzle-source and --solution"
    (let [res (cli/parse-cli-command "release-intent --escrow-id eid-1 --puzzle-source '(and true true)' --solution '{\"x\":1}'")]
      (is (true? (:ok? res)))
      (is (= "release-intent" (:verb res)))
      (is (= "eid-1" (get-in res [:cmd-map "escrow_id"])))
      (is (= "(and true true)" (get-in res [:cmd-map "puzzle_source"])))
      (is (= "{\"x\":1}" (get-in res [:cmd-map "solution"])))))

  (testing "Map input parsing"
    (let [res (cli/parse-cli-command {"cmd" "status"})]
      (is (true? (:ok? res)))
      (is (= "status" (:verb res)))
      (is (true? (:deprecated? res)))
      (is (= {"cmd" "status" "canonical_cmd" "get"} (:cmd-map res))))
    (let [res2 (cli/parse-cli-command {:verb "transfer" :to "alice" :amount 100})]
      (is (true? (:ok? res2)))
      (is (= "transfer" (:verb res2)))
      (is (= "alice" (get-in res2 [:cmd-map "to"])))))

  (testing "Unknown verb rejected with structured error (Rule 5)"
    (let [res (cli/parse-cli-command "unknown-hack --flag 1")]
      (is (false? (:ok? res)))
      (is (= :invalid-verb (:error res)))
      (is (= "unknown-hack" (:verb res)))
      (is (vector? (:supported-verbs res))))))

;; =============================================================================
;; 4. Generative Invariant Property Checks (Rule 1)
;; =============================================================================

(defspec ^{:doc "Property: All supported verbs parse cleanly from vector and string format"}
  prop-all-supported-verbs-parse 55
  (prop/for-all [idx (gen/choose 0 (dec (count cli/supported-cli-verbs)))]
                (let [verb (nth cli/supported-cli-verbs idx)
                      res-vec (cli/parse-cli-command [verb])
                      res-str (cli/parse-cli-command verb)]
                  (and (true? (:ok? res-vec))
                       (true? (:ok? res-str))
                       (= verb (:verb res-vec))
                       (= verb (:verb res-str))
                       (= verb (get-in res-vec [:cmd-map "cmd"]))
                       (= verb (get-in res-str [:cmd-map "cmd"]))))))

(defspec ^{:doc "Property: Arbitrary unrecognized strings fail closed with :invalid-verb"}
  prop-unrecognized-verbs-fail-closed 30
  (prop/for-all [rnd-name (gen/fmap #(str "x-" %) (gen/not-empty gen/string-alphanumeric))]
                (if (cli/supported-cli-verbs-set (str/lower-case rnd-name))
                  true
                  (let [res (cli/parse-cli-command rnd-name)]
                    (and (false? (:ok? res))
                         (= :invalid-verb (:error res))
                         (= (str/lower-case rnd-name) (:verb res)))))))

;; =============================================================================
;; Graduated from Standalone MCP HTTP & Flag Contracts (Wave 9B)
;; =============================================================================

(defspec ^{:doc "validate-mcp-http-bind accepts strictly loopback hosts with valid ports 0..65535 and fails closed on non-loopback hosts."}
  prop-validate-mcp-http-bind-loopback-and-fail-closed 100
  (prop/for-all [host (gen/elements ["127.0.0.1" "::1" "localhost" " 127.0.0.1 " nil])
                 bad-host (gen/elements ["0.0.0.0" "::" "192.168.1.5" "10.0.0.1" "evil.example.com" "127.0.0.2"])
                 port (gen/choose 1 65535)]
                (let [ok-r (mcp/validate-mcp-http-bind host port)
                      bad-r (mcp/validate-mcp-http-bind bad-host port)]
                  (and (:ok? ok-r)
                       (contains? #{"127.0.0.1" "::1" "localhost"} (:host ok-r))
                       (= port (:port ok-r))
                       (empty? (:effects ok-r))
                       (false? (:ok? bad-r))
                       (= :non-loopback-mcp-bind-rejected (:error bad-r))
                       (some #(= :non-loopback-mcp-bind-rejected (:reason %)) (:effects bad-r))))))

(defspec ^{:doc "validate-mcp-http-request accepts loopback origins within body ceiling and rejects non-loopback origins with 403 + :diagnose."}
  prop-validate-mcp-http-request-origin-and-body-bounds 100
  (prop/for-all [origin (gen/elements [nil "" "null" "http://127.0.0.1:7878" "http://localhost:3000" "http://[::1]:7878"])
                 bad-origin (gen/elements ["https://evil.com" "http://192.168.1.10:8080" "http://localhost.evil.com" "https://127.0.0.1.attacker.tld"])
                 body-len (gen/choose 0 mcp/max-mcp-http-body-bytes)]
                (let [ok-r (mcp/validate-mcp-http-request {:method "POST" :path "/mcp" :origin origin :body-bytes body-len})
                      bad-r (mcp/validate-mcp-http-request {:method "POST" :path "/mcp" :origin bad-origin :body-bytes 128})]
                  (and (:ok? ok-r)
                       (= :mcp-rpc (:route ok-r))
                       (empty? (:effects ok-r))
                       (false? (:ok? bad-r))
                       (= 403 (:status bad-r))
                       (= :mcp-http-origin-rejected (:error bad-r))
                       (some #(= :mcp-http-origin-rejected (:reason %)) (:effects bad-r))))))

(deftest mcp-http-bind-request-snippet-and-flags-test
  (testing "out-of-range ports, oversized body, /healthz, OPTIONS preflight, and unknown route"
    (let [neg (mcp/validate-mcp-http-bind "127.0.0.1" -1)
          hi (mcp/validate-mcp-http-bind "127.0.0.1" 70000)
          big (mcp/validate-mcp-http-request {:method "POST" :path "/mcp" :body-bytes (inc mcp/max-mcp-http-body-bytes)})
          hz (mcp/validate-mcp-http-request {:method "GET" :path "/healthz" :body-bytes 0})
          opt (mcp/validate-mcp-http-request {:method "OPTIONS" :path "/mcp" :origin "http://localhost:3000" :body-bytes 0})
          bad-path (mcp/validate-mcp-http-request {:method "GET" :path "/unknown" :body-bytes 0})
          snip (mcp/build-claude-mcp-config-snippet {:host "127.0.0.1" :port 7878 :binary-path "/Applications/bitecho-mcp-darwin-arm64"})
          parsed (light-args/parse-light-node-args ["light-node" "mcp" "--mcp-port" "7878" "--mcp-host" "127.0.0.1" "--state-dir" "/tmp/dave"]
                                                   {:default-state-dir "/tmp/dave"})
          flag-names (set (map :flag flags/flag-registry))]
      (is (false? (:ok? neg)))
      (is (= :invalid-mcp-port (:error neg)))
      (is (false? (:ok? hi)))
      (is (= 413 (:status big)))
      (is (= :mcp-http-body-too-large (:error big)))
      (is (= :healthz (:route hz)))
      (is (= :cors-preflight (:route opt)))
      (is (= 404 (:status bad-path)))
      (is (= "http://127.0.0.1:7878/mcp" (:url snip)))
      (is (= "/Applications/bitecho-mcp-darwin-arm64" (get-in snip [:stdio-config "mcpServers" "bitecho" "command"])))
      (is (= :mcp (:mode parsed)))
      (is (= 7878 (:mcp-port parsed)))
      (is (= "127.0.0.1" (:mcp-host parsed)))
      (is (contains? (set cli/known-command-flags) "--mcp-port"))
      (is (contains? flag-names "--mcp-port"))
      (is (contains? flag-names "--mcp-host")))))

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
                              :puzzle-hash (puzzle/standard-htlc-cid)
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
                     :puzzle-hash (puzzle/standard-htlc-cid)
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
        (is (= 4000 (get-in s-after [:ledger (:hex payer) :balance])))
        (is (= 5 (:total-burned s-after)))
        (is (= :released (get-in s-after [:escrows eid :status]))))))

  (testing "B8-c: verify-chain-state-snapshot preserves :puzzle-hash/:puzzle-source & receiver-safe local eval-puzzle pre-check"
    (let [val-kp (gen-kp)
          payer (gen-kp)
          receiver (gen-kp)
          preimage "bip026-snap-secret"
          d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes preimage)))
          htlc-cid (puzzle/standard-htlc-cid)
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
                                                  :puzzle-source puzzle/standard-htlc-puzzle-source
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
      (is (= puzzle/standard-htlc-puzzle-source (:puzzle-source synced-esc))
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
                                      :puzzle-source puzzle/standard-htlc-puzzle-source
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
    (is (true? (hub-common/valid-petname? "alice")))
    (is (false? (hub-common/valid-petname? "alice/bob"))))

  (testing "B9: cli parses --subnet/--subnet-id on directory-register and directory-lookup"
    (let [reg-cmd (cli/build-cmd-map "directory-register" ["--subnet" "devnet.bitecho.org" "--name" "root/protocol/dev/lumen"])
          lkp-cmd (cli/build-cmd-map "directory-lookup" ["--subnet-id" "devnet.bitecho.org" "--name" "root/protocol/dev/lumen"])]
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
      (is (false? (hub-common/fx-reply blank-id-res "ok")))
      (is (= "missing-bounty-id" (hub-common/fx-reply blank-id-res "error")))
      (is (false? (hub-common/fx-reply zero-amt-res "ok")))
      (is (= "invalid-bounty-amount" (hub-common/fx-reply zero-amt-res "error")))
      (is (false? (hub-common/fx-reply zero-cid-res "ok")))
      (is (= "invalid-patch-cid" (hub-common/fx-reply zero-cid-res "error")))
      (is (= 5000 (get-in (:state zero-cid-res) [:account :spendable]))
          "S5.2: invalid-patch-cid MUST NOT deduct burn before validation")
      (is (false? (hub-common/fx-reply bad-cid-res "ok")))
      (is (= "invalid-patch-cid" (hub-common/fx-reply bad-cid-res "error")))
      (is (= 5000 (get-in (:state bad-cid-res) [:account :spendable])))))

  (testing "B10-e (S5.3): dac-attach and dac-revoke parse all flags & are registered in known-command-flags"
    (let [attach-cmd (cli/build-cmd-map "dac-attach" ["--dac-file" "/tmp/d.json"])
          revoke-cmd (cli/build-cmd-map "dac-revoke"
                                        ["--dac-id" "d1"
                                         "--agent-pubkey" "abcd"
                                         "--revoked-epoch" "50"
                                         "--signature" "beef"
                                         "--anchor-pubkey" "cafe"])
          known (set cli/known-command-flags)]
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
