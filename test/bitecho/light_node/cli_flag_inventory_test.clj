(ns bitecho.light-node.cli-flag-inventory-test
  "Automated CLI flag inventory and options parser tests (Rule 6 & Rule 1).
   Verifies CLI and daemon protocol verbs: `ctl`, `export-poll`, `import-poll`, `import`,
   `export-offer`, `export-send`, `export-ack`, `wait`, `retransmit-outbox`, and flags:
   `--since-seq`, `--since-broadcast-seq`, `--control-port`, `--max-epoch-skew`, etc."
  (:require [bitecho.browser-cli :as browser-cli]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.shell.light-node :as shell]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]))

;; =============================================================================
;; 1. Daemon Control Verb (`ctl`) & Subverb Dispatch
;; =============================================================================

(deftest test-ctl-verb-dispatch
  (testing "ctl subverbs and flag ordering flexibility"
    (doseq [[argv expected]
            [[["ctl" "status"] {:mode :ctl :ctl-subverb "status" :ctl-args []}]
             [["ctl" "send" "--to" "alice" "--text" "hello daemon"] {:mode :ctl :ctl-subverb "send" :ctl-args ["--to" "alice" "--text" "hello daemon"]}]
             [["ctl" "wait" "--timeout-ms" "3000"] {:mode :ctl :ctl-subverb "wait" :ctl-args ["--timeout-ms" "3000"]}]
             [["ctl" "--state-dir" "/tmp/st1" "status"] {:mode :ctl :ctl-subverb "status" :state-dir "/tmp/st1" :ctl-args []}]
             [["ctl" "status" "--state-dir" "/tmp/st2"] {:mode :ctl :ctl-subverb "status" :state-dir "/tmp/st2" :ctl-args []}]
             [["ctl" "--state-dir" "/tmp/st3" "ensure"] {:mode :daemon :daemon-action "ensure" :state-dir "/tmp/st3"}]
             [["ctl" "--state-dir" "/tmp/st5" "send" "--to" "alice" "--text" "hi"] {:mode :ctl :ctl-subverb "send" :ctl-args ["--to" "alice" "--text" "hi"]}]]]
      (let [p (shell/parse-light-node-args argv)]
        (is (= expected (select-keys p (keys expected))))))
    (is (not= :daemon (:mode (shell/parse-light-node-args ["daemon" "--state-dir" "/tmp/st4" "status"])))
        "Retired 'daemon' alias must not dispatch :daemon mode (BIP-046 W1c 4.1)"))

  (testing "ctl wait --block and --until-event flags"
    (doseq [[args expected] [[["--block"] {"cmd" "wait" "block" true}]
                             [["--until-event"] {"cmd" "wait" "block" true}]
                             [["--min-seq" "100" "--block"] {"cmd" "wait" "min_seq" 100 "block" true}]]]
      (let [c (shell/build-one-shot-cmd-map "wait" args)]
        (is (= expected (select-keys c (keys expected))))))))

(deftest test-jvm-control-server-e2e
  (testing "JVM start-control-server! handles real HTTP requests without hanging or slurp errors"
    (let [temp-path (Files/createTempDirectory "bitecho-ctl-test-" (into-array FileAttribute []))
          state-dir (.toFile temp-path)
          state-file (str (io/file state-dir "state.fressian"))
          identity (shell/load-or-create-light-identity! (str state-dir) {:ephemeral-keystore? true})
          state-atom (atom (hub-pers/init-light-state identity {}))
          conn-atom (atom {:phase :disconnected})
          cmd-lock (Object.)
          ctx {:state-atom state-atom
               :conn-atom conn-atom
               :identity identity
               :state-file state-file
               :cmd-lock cmd-lock
               :serve-cmd-lock cmd-lock}
          ctrl-svc (shell/start-control-server! (str state-dir) ctx {:control-port 0})]
      (try
        ;; 1. ctl status with --state-dir before status
        (let [status-res1 (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "status"])]
          (is (and (map? status-res1)
                   (true? (or (get status-res1 "ok") (:ok status-res1)))
                   (contains? (or status-res1 {}) "pubkey"))))

        ;; 2. ctl status with --state-dir after status
        (let [status-res2 (shell/run-light-node-cli! ["ctl" "status" "--state-dir" (str state-dir)])]
          (is (map? status-res2))
          (is (true? (or (get status-res2 "ok") (:ok status-res2)))))

        ;; 3. ctl send via control server (transport fails since disconnected -> returns ok: true, queued: true)
        (swap! state-atom assoc-in [:sessions "sess-1"] {:state "open"
                                                         :peer "02112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00"
                                                         :tx-key (byte-array 32)
                                                         :rx-key (byte-array 32)
                                                         :outbox {}})
        (let [send-res (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir)
                                                   "send" "--session-id" "sess-1"
                                                   "--text" "hello control socket"])]
          (is (and (map? send-res)
                   (true? (or (get send-res "ok") (:ok send-res)))
                   (true? (or (get send-res "queued") (:queued send-res))))))

        ;; 4. ctl wait with short timeout on empty queue -> returns ok: true, events: []
        (let [wait-res (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "150"])]
          (is (and (map? wait-res)
                   (true? (or (get wait-res "ok") (:ok wait-res)))
                   (empty? (or (get wait-res "events") (:events wait-res))))))

        ;; 5. Concurrent ctl wait callers popping distinct events
        (let [waiter1 (future (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "3000"]))
              waiter2 (future (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "3000"]))]
          (Thread/sleep 100)
          (locking cmd-lock
            (swap! state-atom hub-common/enqueue-actionable-events [{"event" "message-received" "text" "ev1"}
                                                                    {"event" "message-received" "text" "ev2"}]))
          (let [res1 (deref waiter1 5000 {:error "timeout1"})
                res2 (deref waiter2 5000 {:error "timeout2"})
                evs1 (vec (or (get res1 "events") (:events res1) []))
                evs2 (vec (or (get res2 "events") (:events res2) []))
                all-evs (into evs1 evs2)]
            (is (and (true? (or (get res1 "ok") (:ok res1)))
                     (true? (or (get res2 "ok") (:ok res2)))
                     (= 2 (count all-evs))))
            (is (= 2 (count (distinct all-evs))))))

        ;; 6. D18 + BIP-020-STAGE4-F2: POST /ctl with {"argv": [...]} on live http-relay commits delivery_telemetry
        (swap! state-atom assoc :account {:balance 5000 :spendable 5000 :seq 0} :connected? true)
        (reset! conn-atom {:ok? true :phase :open :transport :http-relay :send-fn (fn [_] true)})
        (let [ctl-info (json/read-str (slurp (io/file state-dir "control.json")))
              port (get ctl-info "port")
              token (get ctl-info "token")
              argv-res (shell/post-control-request!
                        port token
                        {"argv" ["--state-dir" (str state-dir)
                                 "broadcast" "--subnet-id" "homebrew-cafe"
                                 "--text" "hello from argv" "--burn" "100"]}
                        5000)]
          (is (and (true? (or (get argv-res "ok") (:ok argv-res)))
                   (true? (get argv-res "mesh_submitted"))
                   (= "homebrew-cafe" (get argv-res "subnet_id"))
                   (= 100 (get argv-res "burn"))
                   (= 4900 (get-in @state-atom [:account :spendable]))
                   (= 1 (get-in @state-atom [:delivery-telemetry :sent]))))
          (is (= 1 (get-in @state-atom [:delivery-telemetry :fanout :mesh-submitted]))))

        ;; 7. D18: run-light-node-cli! one-shot command auto-delegates when control.json is reachable
        (let [oneshot-res (shell/run-light-node-cli! ["put" "--state-dir" (str state-dir)
                                                      "--petname" "bob"
                                                      "--pubkey" "302a300506032b65700321006642f780b64b85fac5728e8f2dd4a98e6e53b1722a2c0917c0c7ef0189c19b08"
                                                      "--overwrite"])]
          (is (true? (or (get oneshot-res "ok") (:ok oneshot-res))))
          (is (= "302a300506032b65700321006642f780b64b85fac5728e8f2dd4a98e6e53b1722a2c0917c0c7ef0189c19b08"
                 (get-in @state-atom [:petnames "bob"]))))
        (finally
          (when ctrl-svc
            (try ((:stop! ctrl-svc)) (catch Exception _ nil)))
          (try (run! io/delete-file (reverse (file-seq state-dir))) (catch Exception _ nil)))))))

;; =============================================================================
;; 2. Shuttle Air-Gap Verbs & Flag Inventory
;; =============================================================================

(deftest test-shuttle-verbs-inventory
  (testing "export-poll flags (via ctl subverb / wire build-cmd-map)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-poll" "--since-seq" "42" "--since-broadcast-seq" "17"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (and (= :ctl (:mode parsed))
               (= "export-poll" (get cmd "cmd"))
               (= 42 (get cmd "since_seq"))))
      (is (= 17 (get cmd "since_broadcast_seq")))))

  (testing "import-poll payload and file args (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "import-poll" "--payload" "{\"messages\":[]}"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (and (= :ctl (:mode parsed))
               (= "import-poll" (get cmd "cmd"))
               (= "{\"messages\":[]}" (get cmd "file_content"))))))

  (testing "import raw hex (canonical inbox --hex)"
    (let [parsed (shell/parse-light-node-args ["inbox" "--hex" "deadbeef01020304"])
          cmd (:cmd-map parsed)]
      (is (= "import" (get cmd "cmd")))
      (is (= "deadbeef01020304" (get cmd "hex")))))

  (testing "export-offer flags (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-offer" "--to" "bob-pubkey" "--price" "25" "--burn" "500" "--epoch" "100"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (and (= :ctl (:mode parsed))
               (= "export-offer" (get cmd "cmd"))
               (= "bob-pubkey" (get cmd "callee"))
               (= "bob-pubkey" (get cmd "to"))
               (= 25 (get cmd "price"))
               (= 500 (get cmd "burn"))))
      (is (= 100 (get cmd "epoch")))))

  (testing "export-send flags (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-send" "--to" "carol-pubkey" "--message" "offline hello" "--burn" "500"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (and (= :ctl (:mode parsed))
               (= "export-send" (get cmd "cmd"))
               (= "carol-pubkey" (get cmd "to"))
               (= "carol-pubkey" (get cmd "session_id"))
               (= "offline hello" (get cmd "message"))))
      (is (= 500 (get cmd "burn")))))

  (testing "export-ack flags (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-ack" "--up-to-seq" "99" "--up-to-broadcast-seq" "33"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (and (= :ctl (:mode parsed))
               (= "export-ack" (get cmd "cmd"))
               (= 99 (get cmd "up_to_seq"))))
      (is (= 33 (get cmd "up_to_broadcast_seq")))))

  (testing "wait flag"
    (let [parsed (shell/parse-light-node-args ["wait" "--timeout-ms" "4500"])
          cmd (:cmd-map parsed)]
      (is (= "wait" (get cmd "cmd")))
      (is (= 4500 (get cmd "timeout_ms")))))

  (testing "retransmit-outbox flag (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "retransmit-outbox" "--session-id" "sess-xyz"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (and (= :ctl (:mode parsed))
               (= "retransmit-outbox" (get cmd "cmd"))
               (= "sess-xyz" (get cmd "session_id")))))))

;; =============================================================================
;; 3. Send Verb Target & Message Synonyms
;; =============================================================================

(deftest test-send-flag-synonyms
  (testing "--to and --message"
    (let [cmd (shell/build-one-shot-cmd-map "send" ["--to" "alice" "--message" "msg-text"])]
      (is (and (= "send" (get cmd "cmd"))
               (= "alice" (get cmd "to"))
               (= "alice" (get cmd "session_id"))
               (= "msg-text" (get cmd "message"))))
      (is (= "msg-text" (get cmd "text")))))

  (testing "--peer and --text"
    (let [cmd (shell/build-one-shot-cmd-map "send" ["--peer" "bob" "--text" "text-body"])]
      (is (and (= "send" (get cmd "cmd"))
               (= "bob" (get cmd "to"))
               (= "bob" (get cmd "session_id"))))
      (is (= "text-body" (get cmd "text"))))))

;; =============================================================================
;; 4. Daemon Flags: --control-port and --max-epoch-skew
;; =============================================================================

(deftest test-daemon-flags
  (testing "serve with explicit control port and max epoch skew"
    (let [parsed (shell/parse-light-node-args ["serve" "--control-port" "5055" "--max-epoch-skew" "25"])]
      (is (and (= :serve (:mode parsed))
               (= 5055 (:control-port parsed))
               (= 25 (:max-epoch-skew parsed))))))

  (testing "serve with default control port when omitted"
    (let [parsed (shell/parse-light-node-args ["serve"])]
      (is (and (= :serve (:mode parsed))
               (= 5020 (:control-port parsed))
               (nil? (:max-epoch-skew parsed))))))

  (testing "serve with non-positive max-epoch-skew clamps to 1"
    (let [p0 (shell/parse-light-node-args ["serve" "--max-epoch-skew" "0"])
          p-neg (shell/parse-light-node-args ["serve" "--max-epoch-skew" "-5"])]
      (is (= 1 (:max-epoch-skew p0)))
      (is (= 1 (:max-epoch-skew p-neg)))))

  (testing "serve --daemon mode dispatch"
    (let [parsed (shell/parse-light-node-args ["serve" "--daemon" "--control-port" "5020"])]
      (is (= :daemon (:mode parsed)))
      (is (= "start" (:daemon-action parsed)))))

  (testing "ctl ensure mode dispatch"
    (let [parsed (shell/parse-light-node-args ["ctl" "ensure"])]
      (is (= :daemon (:mode parsed)))
      (is (= "ensure" (:daemon-action parsed)))))

  (testing "retired daemon alias is absent from CLI verb inventory and does not dispatch :daemon (BIP-046 W1c 4.1)"
    (is (not (contains? cli/runner-alias-desugar-table "daemon")))
    (is (not (contains? cli/all-recognized-cli-verbs-set "daemon")))
    (doseq [action ["start" "stop" "status" "restart"]]
      (let [parsed (shell/parse-light-node-args ["daemon" action])]
        (is (not= :daemon (:mode parsed)))
        (is (nil? (:daemon-action parsed))))))

  (testing "ctl wait flags --timeout-ms and --min-seq"
    (let [cmd (shell/build-one-shot-cmd-map "wait" ["--timeout-ms" "45000" "--min-seq" "10"])]
      (is (and (= "wait" (get cmd "cmd"))
               (= 45000 (get cmd "timeout_ms"))
               (= 10 (get cmd "min_seq")))))
    (let [cmd-def (shell/build-one-shot-cmd-map "wait" [])]
      (is (= 30000 (get cmd-def "timeout_ms")))))

  (testing "one-shot parsing for storage-list, capability-list, puzzle-hash, and puzzle-eval"
    (doseq [[v args expected]
            [["storage-list" ["--subnet-id" "nexus"] {"cmd" "storage-list" "subnet_id" "nexus"}]
             ["capability-list" ["--subnet-id" "nexus" "--capability-type" "compute/uop-kernel" "--authority" "pk1"]
              {"cmd" "capability-list" "subnet_id" "nexus" "capability_type" "compute/uop-kernel" "authority" "pk1"}]
             ["puzzle-hash" ["--puzzle-source" "(+ 1 2)"] {"cmd" "puzzle-hash" "puzzle_source" "(+ 1 2)"}]
             ["puzzle-eval" ["--puzzle-source" "(+ 1 2)" "--solution" "[3]" "--amount" "100"]
              {"cmd" "puzzle-eval" "puzzle_source" "(+ 1 2)" "solution" "[3]" "amount" 100}]
             ["lock-intent" ["--to" "bob" "--amount" "10" "--puzzle-source" "(= 1 1)"] {"puzzle_source" "(= 1 1)"}]
             ["storage-get" ["--min-expected-seq" "4"] {"min_seq" 4 "min_expected_seq" 4}]
             ["capability-publish" ["--burn-floor" "15" "--target-cid" "cid1" "--seq" "3" "--metadata" "{\"a\":1}"]
              {"burn_floor" 15 "target_cid" "cid1" "seq" 3 "metadata" "{\"a\":1}"}]
             ["capability-resolve" ["--path" "cap/1" "--min-expected-seq" "2"]
              {"path" "cap/1" "min_seq" 2 "min_expected_seq" 2}]]]
      (let [c (shell/build-one-shot-cmd-map v args)]
        (is (= expected (select-keys c (keys expected))))))
    (doseq [[v args expected]
            [["broadcast" ["--subnet-id" "homebrew-cafe" "--text" "hi" "--burn" "100"] {"burn" 100 "subnet_id" "homebrew-cafe"}]
             ["storage-put" ["--slot-id" "notes" "--data" "v1" "--burn" "100"] {"burn" 100}]
             ["capability-publish" ["--capability-id" "cap1" "--price" "50" "--burn" "100"] {"burn" 100}]
             ["inbox" ["--subnet-id" "homebrew-cafe"] {"subnet_id" "homebrew-cafe"}]
             ["inbox" ["--subnet" "homebrew-cafe"] {"subnet_id" "homebrew-cafe"}]
             ;; Milestone D22: offer --wait-open-ms and 6 governance/bounty verbs
             ["offer" ["--callee" "bob" "--price" "10" "--burn" "500" "--wait-open-ms" "2500"]
              {"wait_open_ms" 2500}]
             ["bip-submit" ["--bip-id" "BIP-001" "--title" "Pareto v2.2" "--subnet-id" "bitecho-dev" "--policy-edn" "{:k-bps 4582}" "--activate-at-epoch" "50" "--defspec-vars" "v1,v2" "--burn" "100"]
              {"bip_id" "BIP-001" "title" "Pareto v2.2" "subnet_id" "bitecho-dev" "policy_edn" "{:k-bps 4582}" "activate_at_epoch" 50 "defspec_vars" "v1,v2" "burn" 100}]
             ["bip-consent" ["--bip-id" "BIP-001" "--circle" "builders-stewards" "--subnet-id" "bitecho-dev" "--weight" "15" "--comment" "LGTM" "--burn" "100"]
              {"bip_id" "BIP-001" "circle" "builders-stewards" "subnet_id" "bitecho-dev" "weight" 15 "comment" "LGTM" "burn" 100}]
             ["bip-object" ["--bip-id" "BIP-001-draft" "--circle" "mesh-validators" "--counterexample-edn" "{:type :vopr-seed :seed 7 :failing-invariant :INV-1}" "--subnet-id" "bitecho-dev" "--weight" "10" "--burn" "100"]
              {"bip_id" "BIP-001-draft" "circle" "mesh-validators" "counterexample_edn" "{:type :vopr-seed :seed 7 :failing-invariant :INV-1}" "subnet_id" "bitecho-dev" "weight" 10 "burn" 100}]
             ["bip-status" ["--bip-id" "BIP-001" "--subnet-id" "bitecho-dev"]
              {"bip_id" "BIP-001" "subnet_id" "bitecho-dev"}]
             ["bounty-create" ["--bounty-id" "b-1" "--bip-id" "BIP-001" "--amount" "10000" "--subnet-id" "bitecho-dev" "--builder-bps" "8500" "--auditor-bps" "1500" "--burn" "100"]
              {"bounty_id" "b-1" "bip_id" "BIP-001" "amount" 10000 "subnet_id" "bitecho-dev" "builder_bps" 8500 "auditor_bps" 1500 "burn" 100}]
             ["bounty-settle" ["--bounty-id" "b-1" "--builder" "euler" "--auditor" "noether" "--patch-cid" "cid123" "--sha256" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" "--subnet-id" "bitecho-dev" "--burn" "100"]
              {"bounty_id" "b-1" "builder" "euler" "auditor" "noether" "patch_cid" "cid123" "sha256" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" "subnet_id" "bitecho-dev" "burn" 100}]]]
      (let [m1 (shell/build-one-shot-cmd-map v args)
            m2 (cli/build-cmd-map v args)]
        (is (= m1 m2))
        (is (= expected (select-keys m1 (keys expected))))))))

;; =============================================================================
;; 5. Generative Property Checks (Rule 1 Strict TDD)
;; =============================================================================

(defspec ^{:doc "Property: Arbitrary sequence numbers parse strictly in ctl export-poll"}
  prop-export-poll-flag-parsing 50
  (prop/for-all [sseq gen/nat
                 bseq gen/nat]
                (let [parsed (shell/parse-light-node-args ["ctl" "export-poll"
                                                           "--since-seq" (str sseq)
                                                           "--since-broadcast-seq" (str bseq)])
                      cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
                  (and (= :ctl (:mode parsed))
                       (= "export-poll" (get cmd "cmd"))
                       (= (long sseq) (get cmd "since_seq"))
                       (= (long bseq) (get cmd "since_broadcast_seq"))))))

(defspec ^{:doc "Property: Arbitrary control ports and epoch skews parse strictly in serve mode"}
  prop-control-port-and-epoch-skew 50
  (prop/for-all [port (gen/choose 1024 65535)
                 skew (gen/choose 1 100)]
                (let [parsed (shell/parse-light-node-args ["serve"
                                                           "--control-port" (str port)
                                                           "--max-epoch-skew" (str skew)])]
                  (and (= :serve (:mode parsed))
                       (= (long port) (:control-port parsed))
                       (= (long skew) (:max-epoch-skew parsed))))))

;; =============================================================================
;; 6. Milestone D25 Command & Flag Inventory Verifications (Rule 6)
;; =============================================================================

(deftest test-d25-flag-inventory-and-help
  (testing "cli/known-command-flags contains all expected D25 flags"
    (let [flags (set cli/known-command-flags)]
      (is (and (contains? flags "--peek")
               (contains? flags "--no-poll")
               (contains? flags "--subnets")
               (contains? flags "--subscribe-subnets")
               (contains? flags "--subnet-id")))
      (is (contains? flags "--help"))))

  (testing "inbox --peek builds peek: true without draining state"
    (let [m1 (shell/build-one-shot-cmd-map "inbox" ["--peek"])
          m2 (cli/build-cmd-map "inbox" ["--peek"])]
      (is (and (= "inbox" (get m1 "cmd"))
               (true? (get m1 "peek"))
               (= m1 m2))))
    (let [m1 (shell/build-one-shot-cmd-map "inbox" ["--subnet-id" "devnet" "--peek"])
          m2 (cli/build-cmd-map "inbox" ["--subnet-id" "devnet" "--peek"])]
      (is (and (= "inbox" (get m1 "cmd"))
               (= "devnet" (get m1 "subnet_id"))
               (true? (get m1 "peek"))))
      (is (= m1 m2))))

  (testing "subscribe-subnets parses multiple comma-separated subnets"
    (let [m1 (shell/build-one-shot-cmd-map "subscribe-subnets" ["--subnets" "sub1,sub2,sub3"])
          m2 (cli/build-cmd-map "subscribe-subnets" ["--subnets" "sub1,sub2,sub3"])]
      (is (and (= "subscribe-subnets" (get m1 "cmd"))
               (= ["sub1" "sub2" "sub3"] (get m1 "subnets"))
               (= m1 m2)))))

  (testing "help verb and --help flag set :mode :help and return non-mutating help map"
    (let [p1 (shell/parse-light-node-args ["help"])
          p2 (shell/parse-light-node-args ["--help"])
          p3 (shell/parse-light-node-args ["-h"])]
      (is (and (= :help (:mode p1))
               (= :help (:mode p2))
               (= :help (:mode p3)))))
    (let [temp-path (Files/createTempDirectory "bitecho-help-test-" (into-array FileAttribute []))
          state-dir (.toFile temp-path)
          non-existent-sub (io/file state-dir "should-not-exist")]
      (try
        (let [res (shell/run-light-node-cli! ["--help" "--state-dir" (str non-existent-sub)])]
          (is (and (map? res)
                   (true? (get res "ok"))
                   (true? (get res "help"))
                   (vector? (get res "verbs"))
                   (vector? (get res "flags"))))
          (is (false? (.exists non-existent-sub))))
        (finally
          (doseq [f (reverse (file-seq state-dir))]
            (try (.delete ^java.io.File f) (catch Exception _ nil))))))

    (testing "Flags before verb ordering flexibility"
      (let [parsed (shell/parse-light-node-args ["--state-dir" "/tmp/custom" "--relay-url" "http://relay.org" "--subnet-id" "axiom" "inbox" "--peek"])]
        (is (and (= :one-shot (:mode parsed))
                 (= "inbox" (:verb parsed))
                 (= "/tmp/custom" (:state-dir parsed))
                 (= "http://relay.org" (:relay-url parsed))
                 (= "axiom" (get-in parsed [:cmd-map "subnet_id"]))))
        (is (true? (get-in parsed [:cmd-map "peek"])))))

    (testing "D30 BIP-004 artifact-put, artifact-get, artifact-list, and artifact-revoke CLI flag parity"
      (let [flags (set cli/known-command-flags)]
        (doseq [f ["--path" "--file" "--text" "--hex" "--seq" "--burn" "--relay-url"
                   "--authority" "--subnet-id" "--no-sync" "--local-only" "--cid" "--mcp" "--endpoint"]]
          (is (contains? flags f))))
      (doseq [[v args expected]
              [["artifact-put" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--text" "# Skill" "--seq" "5" "--burn" "0" "--relay-url" "https://bitecho.org"]
                {"cmd" "artifact-put" "subnet_id" "bitecho.org/infra" "path" "web/SKILL.md" "text" "# Skill" "seq" 5 "burn" 0 "relay_url" "https://bitecho.org"}]
               ["artifact-get" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--authority" "pk1" "--no-sync" "--local-only"]
                {"cmd" "artifact-get" "subnet_id" "bitecho.org/infra" "path" "web/SKILL.md" "authority" "pk1" "no_sync" true "local_only" true}]
               ["artifact-list" ["--subnet-id" "bitecho.org/infra" "--authority" "pk1"]
                {"cmd" "artifact-list" "subnet_id" "bitecho.org/infra" "authority" "pk1"}]
               ["artifact-revoke" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--seq" "6" "--relay-url" "https://bitecho.org"]
                {"cmd" "artifact-revoke" "subnet_id" "bitecho.org/infra" "path" "web/SKILL.md" "seq" 6 "relay_url" "https://bitecho.org"}]
               ["get" ["--cid" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
                {"cmd" "artifact-get" "cid" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]
               ["p2p-offer" ["--to" "nexus" "--endpoint" "https://ns1.bitecho.org/relay/v1"]
                {"candidates" ["https://ns1.bitecho.org/relay/v1"] "to" "nexus"}]]]
        (let [m1 (shell/build-one-shot-cmd-map v args)
              m2 (cli/build-cmd-map v args)]
          (is (= m1 m2))
          (is (= expected (select-keys m1 (keys expected))))))
      (is (= :mcp (:mode (shell/parse-light-node-args ["--mcp" "--state-dir" "/tmp/mcp-flag-test"]))))
      (is (= :mcp (:mode (shell/parse-light-node-args ["mcp" "--state-dir" "/tmp/mcp-flag-test"])))))

    (let [flags (set cli/known-command-flags)]
      (testing "BIP-017b web-release-publish, web-release-rollback, web-release-verify verbs and flags"
        (doseq [f ["--release-cid" "--genesis-anchor-cid" "--lkg-release-cid" "--headers-config-cid"]]
          (is (contains? flags f)))
        (doseq [v ["web-release-publish" "web-release-rollback" "web-release-verify"]]
          (is (contains? cli/all-recognized-cli-verbs-set v)))
        (let [[rcid gcid lcid hcid] (map #(apply str (repeat 64 %)) ["a" "b" "c" "d"])
              pub1 (cli/build-cmd-map "web-release-publish"
                                      ["--release-cid" rcid "--genesis-anchor-cid" gcid
                                       "--lkg-release-cid" lcid "--headers-config-cid" hcid "--seq" "2" "--max-bytes" "1048576"])
              rb1 (cli/build-cmd-map "web-release-rollback" ["--release-cid" rcid "--lkg-release-cid" lcid "--seq" "3"])
              ver1 (cli/build-cmd-map "web-release-verify" ["--release-cid" rcid "--genesis-anchor-cid" gcid "--headers-config-cid" hcid])]
          (is (and (= {"cmd" "web-release-publish" "release_cid" rcid "genesis_anchor_cid" gcid
                       "lkg_release_cid" lcid "headers_config_cid" hcid "seq" 2}
                      (select-keys pub1 ["cmd" "release_cid" "genesis_anchor_cid" "lkg_release_cid" "headers_config_cid" "seq"]))
                   (= {"cmd" "web-release-rollback" "seq" 3} (select-keys rb1 ["cmd" "seq"]))
                   (= "web-release-verify" (get ver1 "cmd"))
                   (= ["put" "put" "get"] (mapv #(get (cli/desugar-cli-cmd-map %) "canonical_cmd") [pub1 rb1 ver1]))))))

      (testing "BIP-020 wait cursor, subnet, min-broadcast-seq, and --non-destructive flags"
        (let [w (cli/build-cmd-map "wait" ["--cursor" "12" "--min-broadcast-seq" "5" "--subnet-id" "bitecho.org/dev"
                                           "--session-id" "sess-1" "--after-ts" "1795000000000" "--non-destructive"])]
          (is (contains? flags "--non-destructive"))
          (is (= {"cmd" "wait" "cursor" 12 "min_broadcast_seq" 5 "subnet_id" "bitecho.org/dev"
                  "session_id" "sess-1" "after_ts" 1795000000000 "non_destructive" true}
                 (select-keys w ["cmd" "cursor" "min_broadcast_seq" "subnet_id" "session_id" "after_ts" "non_destructive"])))))

      (testing "BIP-021 --trusted-deploy-authorities flag parsing (CSV pubkeys, empty string, and 'none' -> #{})"
        (let [[pk1 pk2] (map #(apply str (repeat 64 %)) ["a" "b"])]
          (is (and (contains? flags "--trusted-deploy-authorities")
                   (= #{pk1 pk2} (:trusted-deploy-authorities (shell/parse-light-node-args ["serve" "--trusted-deploy-authorities" (str pk1 "," pk2)])))
                   (= #{} (:trusted-deploy-authorities (shell/parse-light-node-args ["serve" "--trusted-deploy-authorities" ""])))
                   (= #{} (:trusted-deploy-authorities (shell/parse-light-node-args ["serve" "--trusted-deploy-authorities" "none"])))))
          (is (not (contains? (shell/parse-light-node-args ["serve"]) :trusted-deploy-authorities)))))

      (testing "BIP-022 Stage C backup/identity verbs and --keystore-passphrase-file / --slot flags"
        (let [p-ks (shell/parse-light-node-args ["serve" "--keystore-passphrase-file" "/etc/bitecho/ks.pw" "--slot" "state-backup-v1"])]
          (is (every? flags ["--keystore-passphrase-file" "--slot"]))
          (is (= {:keystore-passphrase-file "/etc/bitecho/ks.pw" :slot "state-backup-v1"}
                 (select-keys p-ks [:keystore-passphrase-file :slot])))
          (doseq [v ["backup-put" "backup-restore" "backup-status" "identity-migrate" "rotate-principal"]]
            (is (contains? cli/all-recognized-cli-verbs-set v))
            (is (some? (get (cli/desugar-cli-cmd-map {"cmd" v}) "canonical_cmd"))))))

      (testing "BIP-022 Stage D.1 --auto-update-force-http flag inventory & parsing"
        (is (and (contains? flags "--auto-update-force-http")
                 (true? (:auto-update-force-http? (shell/parse-light-node-args ["serve" "--auto-update-pointer" "https://bitecho.org/pointer.edn" "--auto-update-force-http"])))
                 (not (:auto-update-force-http? (shell/parse-light-node-args ["serve" "--auto-update-pointer" "https://bitecho.org/pointer.edn"]))))))

      (testing "BIP-024 --cold-root-recovery-cid & Option B --network-genesis-cid flag inventory & parsing"
        (let [cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
              p-rec (shell/parse-light-node-args ["serve" "--cold-root-recovery-cid" cid "--network-genesis-cid" cid])
              p-def (shell/parse-light-node-args ["serve"])]
          (is (and (every? flags ["--cold-root-recovery-cid" "--network-genesis-cid"])
                   (= {:cold-root-recovery-cid cid :network-genesis-cid cid}
                      (select-keys p-rec [:cold-root-recovery-cid :network-genesis-cid]))
                   (not-any? p-def [:cold-root-recovery-cid :network-genesis-cid])))))

      (testing "BIP-025 cache, events-log rotation, and latency warning threshold flags"
        (let [parsed (shell/parse-light-node-args
                      ["serve" "--max-cache-bytes" "536870912" "--min-free-disk-bytes" "268435456"
                       "--min-free-disk-pct" "10" "--max-events-log-bytes" "16777216"
                       "--state-save-warn-ms" "200" "--ctl-warn-ms" "150"
                       "--event-loop-lag-warn-ms" "400" "--snapshot-encode-warn-ms" "220"])
              exp {:max-cache-bytes 536870912 :min-free-disk-bytes 268435456 :min-free-disk-pct 10
                   :max-events-log-bytes 16777216 :state-save-warn-ms 200 :ctl-warn-ms 150
                   :event-loop-lag-warn-ms 400 :snapshot-encode-warn-ms 220}]
          (is (every? flags ["--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
                             "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
                             "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"]))
          (is (= exp (select-keys parsed (keys exp))))))

      (testing "Step 3 Ceremony Window 1 PQC identity & CNDL purge flags"
        (let [pid "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
              parsed (shell/parse-light-node-args
                      ["serve" "--principal-id" pid "--sig-alg" "mldsa65" "--require-pqc-identity" "--require-pqc"])]
          (is (every? flags ["--principal-id" "--sig-alg" "--require-pqc-identity" "--require-pqc"]))
          (is (= {:principal-id pid :sig-alg "mldsa65" :require-pqc-identity? true :require-pqc? true}
                 (select-keys parsed [:principal-id :sig-alg :require-pqc-identity? :require-pqc?]))))))))

;; =============================================================================
;; 7. BIP-060 Wave 4A: Single-Source `schema/cli-verb-catalog` Parity & Roundtrip
;; =============================================================================

(deftest test-single-source-cli-verb-catalog-parity
  (let [cat schema/cli-verb-catalog
        proj (fn [grp]
               (into {} (keep (fn [[v e]]
                                (when (= grp (:group e))
                                  [v (select-keys e [:canonical :domain-cmd])]))
                              cat)))
        group-tables [[:legacy cli/legacy-verb-desugar-table]
                      [:runner cli/runner-alias-desugar-table]
                      [:memento cli/memento-verb-desugar-table]
                      [:chunked cli/chunked-artifact-verb-desugar-table]
                      [:web-release cli/web-release-verb-desugar-table]
                      [:backup cli/backup-identity-verb-desugar-table]
                      [:faucet cli/faucet-verb-desugar-table]
                      [:statusz cli/statusz-verb-desugar-table]
                      [:telemetry cli/telemetry-archive-verb-desugar-table]
                      [:vcs cli/vcs-verb-desugar-table]
                      [:peer-rpc cli/peer-rpc-verb-desugar-table]
                      [:htlc cli/htlc-verb-desugar-table]]]
    (is (map? cat))
    (is (pos? (count cat)))
    (doseq [[grp tbl] group-tables]
      (is (= (proj grp) tbl) (str "Drift in desugar table for group " grp)))
    (is (and (= (into #{} (keep (fn [[v e]] (when (not= :schema-alias (:group e)) v)) cat))
                cli/all-recognized-cli-verbs-set)
             (= (vec (sort (keep (fn [[v e]] (when (:supported? e) v)) cat)))
                schema/supported-cli-verbs)
             (= (into {} (keep (fn [[v e]] (when (:schema-op e) [v (:schema-op e)])) cat))
                schema/cli-verb->schema-op)))
    (doseq [v cli/all-recognized-cli-verbs-set]
      (is (= (get-in cat [v :canonical])
             (get-in browser-cli/browser-cli-verb-inventory [v :canonical]))
          (str "browser-cli-verb-inventory :canonical drift for " v)))))

(defspec ^{:doc "BIP-060 W4-A: Canonical and legacy verbs in schema/cli-verb-catalog round-trip cleanly through parse-cli-command, build-cmd-map, and desugar-cli-cmd-map."}
  prop-cli-verb-catalog-roundtrip 60
  (let [verbs (vec (sort (keep (fn [[v e]] (when (not= :schema-alias (:group e)) v))
                               schema/cli-verb-catalog)))]
    (prop/for-all [v (gen/elements verbs)]
                  (let [expected-canon (get-in schema/cli-verb-catalog [v :canonical])
                        parsed (cli/parse-cli-command [v])
                        built (cli/build-cmd-map v [])
                        desug (cli/desugar-cli-cmd-map built)]
                    (and (:ok? parsed)
                         (map? built)
                         (string? (get built "cmd"))
                         (contains? cli/canonical-cli-verbs-set (get desug "canonical_cmd"))
                         (= expected-canon (get desug "canonical_cmd"))
                         (= expected-canon (get-in parsed [:cmd-map "canonical_cmd"])))))))

;; =============================================================================
;; 8. BIP-060 Wave 4B: Single-Source Hub Routes, Signing Set & Zero Fallback
;; =============================================================================

(let [w4b-st (hub-pers/init-light-state {:pubkey-hex "0000000000000000000000000000000000000000000000000000000000000001"}
                                        {:subnet-id "devnet.bitecho.org"})
      w4b-k0 (kernel/init-kernel-state {:genesis-cid kernel/zero-genesis-cid})
      hub-ns-set #{"hub.storage" "hub.economy" "hub.msg" "hub.sync" "hub.identity" "hub.ops" "hub.session" "hub.airgap"}]
  (defspec ^{:doc "BIP-060 W4-B: Every verb in schema/cli-verb-catalog with a :hub-route dispatches natively through kernel :light/command with zero :dispatch-fn fallback."}
    prop-catalog-hub-routes-dispatch-without-fallback 120
    (prop/for-all [v (gen/elements (vec (sort (keep (fn [[k e]] (when (:hub-route e) k)) schema/cli-verb-catalog))))]
                  (let [route (get-in schema/cli-verb-catalog [v :hub-route])
                        [_ fx] (kernel/step-one w4b-k0 {:op :light/command :genesis-cid kernel/zero-genesis-cid
                                                        :light-state w4b-st :cmd-map {"cmd" v}
                                                        :subnet-id "devnet.bitecho.org"})
                        reply (some #(when (= :reply (:op %)) %) fx)]
                    (and (keyword? route)
                         (contains? hub-ns-set (namespace route))
                         (some? reply)
                         (not= "unknown-command" (get-in reply [:payload "error"]))
                         (not (some #(and (= :fx/diagnose (:fx/type %)) (keyword? (:code %))
                                          (.endsWith (name (:code %)) "-hub-op"))
                                    fx))))))

  (defspec ^{:doc "BIP-060 W4-B: Every :signing? true verb in schema/cli-verb-catalog fails closed with keystore-locked and counted :keystore-locked-write-rejected diagnose effect when privkey-bytes is nil."}
    prop-catalog-signing-verbs-fail-closed-when-locked 60
    (prop/for-all [v (gen/elements (vec (sort (keep (fn [[k e]] (when (:signing? e) k)) schema/cli-verb-catalog))))]
                  (let [res (hub-dispatch/handle-command w4b-st {"cmd" v} nil)]
                    (and (= {"ok" false "error" "keystore-locked"} (select-keys (hub-common/fx-reply res) ["ok" "error"]))
                         (= 1 (get-in res [:state :diagnostics :keystore-locked-write-rejected]))
                         (boolean (some #(= :keystore-locked-write-rejected (:reason %)) (:effects res)))))))

  (defspec ^{:doc "BIP-060 W4-B: Unknown verbs fail closed with unknown-command, protocol-mismatch, and counted :protocol-mismatch diagnose effect."}
    prop-unknown-verbs-fail-closed-with-protocol-mismatch 40
    (prop/for-all [suffix gen/string-alphanumeric]
                  (let [v (str "unknown-w4b-" suffix)
                        res (hub-dispatch/handle-command w4b-st {"cmd" v} nil)
                        [k1 fx] (kernel/step-one w4b-k0 {:op :light/command :genesis-cid kernel/zero-genesis-cid
                                                         :light-state w4b-st :cmd-map {"cmd" v}})
                        reply (some #(when (= :reply (:op %)) %) fx)
                        exp {"ok" false "error" "unknown-command" "failure_type" "protocol-mismatch"}]
                    (and (= exp (select-keys (hub-common/fx-reply res) ["ok" "error" "failure_type"]))
                         (= 1 (get-in res [:state :diagnostics :protocol-mismatch]))
                         (boolean (some #(= :protocol-mismatch (:reason %)) (:effects res)))
                         (= exp (select-keys (:payload reply) ["ok" "error" "failure_type"]))
                         (= 1 (get-in k1 [:durable :light :diagnostics :protocol-mismatch]))
                         (boolean (some #(and (= :fx/diagnose (:fx/type %)) (= :protocol-mismatch (:code %))) fx)))))))
