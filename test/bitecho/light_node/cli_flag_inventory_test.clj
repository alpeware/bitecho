(ns bitecho.light-node.cli-flag-inventory-test
  "Automated CLI flag inventory and options parser tests (Rule 6 & Rule 1).
   Verifies CLI and daemon protocol verbs: `ctl`, `export-poll`, `import-poll`, `import`,
   `export-offer`, `export-send`, `export-ack`, `wait`, `retransmit-outbox`, and flags:
   `--since-seq`, `--since-broadcast-seq`, `--control-port`, `--max-epoch-skew`, etc."
  (:require [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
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
  (testing "ctl status"
    (let [parsed (shell/parse-light-node-args ["ctl" "status"])]
      (is (= :ctl (:mode parsed)))
      (is (= "status" (:ctl-subverb parsed)))
      (is (= [] (:ctl-args parsed)))))

  (testing "ctl send with subargs"
    (let [parsed (shell/parse-light-node-args ["ctl" "send" "--to" "alice" "--text" "hello daemon"])]
      (is (= :ctl (:mode parsed)))
      (is (= "send" (:ctl-subverb parsed)))
      (is (= ["--to" "alice" "--text" "hello daemon"] (:ctl-args parsed)))))

  (testing "ctl wait with timeout"
    (let [parsed (shell/parse-light-node-args ["ctl" "wait" "--timeout-ms" "3000"])]
      (is (= :ctl (:mode parsed)))
      (is (= "wait" (:ctl-subverb parsed)))
      (is (= ["--timeout-ms" "3000"] (:ctl-args parsed)))))

  (testing "ctl flag ordering flexibility: --state-dir and --control-port before or after subverb"
    (let [p1 (shell/parse-light-node-args ["ctl" "--state-dir" "/tmp/st1" "status"])]
      (is (= :ctl (:mode p1)))
      (is (= "status" (:ctl-subverb p1)))
      (is (= "/tmp/st1" (:state-dir p1)))
      (is (= [] (:ctl-args p1))))
    (let [p2 (shell/parse-light-node-args ["ctl" "status" "--state-dir" "/tmp/st2"])]
      (is (= :ctl (:mode p2)))
      (is (= "status" (:ctl-subverb p2)))
      (is (= "/tmp/st2" (:state-dir p2)))
      (is (= [] (:ctl-args p2))))
    (let [p3 (shell/parse-light-node-args ["ctl" "--state-dir" "/tmp/st3" "ensure"])]
      (is (= :daemon (:mode p3)))
      (is (= "ensure" (:daemon-action p3)))
      (is (= "/tmp/st3" (:state-dir p3))))
    (let [p4 (shell/parse-light-node-args ["daemon" "--state-dir" "/tmp/st4" "status"])]
      (is (not= :daemon (:mode p4))
          "Retired 'daemon' alias must not dispatch :daemon mode (BIP-046 W1c 4.1)"))
    (let [p5 (shell/parse-light-node-args ["ctl" "--state-dir" "/tmp/st5" "send" "--to" "alice" "--text" "hi"])]
      (is (= :ctl (:mode p5)))
      (is (= "send" (:ctl-subverb p5)))
      (is (= ["--to" "alice" "--text" "hi"] (:ctl-args p5)))))

  (testing "ctl wait --block and --until-event flags"
    (let [cmd1 (shell/build-one-shot-cmd-map "wait" ["--block"])]
      (is (= "wait" (get cmd1 "cmd")))
      (is (true? (get cmd1 "block"))))
    (let [cmd2 (shell/build-one-shot-cmd-map "wait" ["--until-event"])]
      (is (= "wait" (get cmd2 "cmd")))
      (is (true? (get cmd2 "block"))))
    (let [cmd3 (shell/build-one-shot-cmd-map "wait" ["--min-seq" "100" "--block"])]
      (is (= 100 (get cmd3 "min_seq")))
      (is (true? (get cmd3 "block"))))))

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
          (is (map? status-res1))
          (is (true? (or (get status-res1 "ok") (:ok status-res1))))
          (is (contains? (or status-res1 {}) "pubkey")))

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
          (is (map? send-res))
          (is (true? (or (get send-res "ok") (:ok send-res))))
          (is (true? (or (get send-res "queued") (:queued send-res)))))

        ;; 4. ctl wait with short timeout on empty queue -> returns ok: true, events: []
        (let [wait-res (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "150"])]
          (is (map? wait-res))
          (is (true? (or (get wait-res "ok") (:ok wait-res))))
          (is (empty? (or (get wait-res "events") (:events wait-res)))))

        ;; 5. Concurrent ctl wait callers popping distinct events
        (let [waiter1 (future (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "3000"]))
              waiter2 (future (shell/run-light-node-cli! ["ctl" "--state-dir" (str state-dir) "wait" "--timeout-ms" "3000"]))]
          (Thread/sleep 100)
          (locking cmd-lock
            (swap! state-atom hub-dispatch/enqueue-actionable-events [{"event" "message-received" "text" "ev1"}
                                                                      {"event" "message-received" "text" "ev2"}]))
          (let [res1 (deref waiter1 5000 {:error "timeout1"})
                res2 (deref waiter2 5000 {:error "timeout2"})
                evs1 (vec (or (get res1 "events") (:events res1) []))
                evs2 (vec (or (get res2 "events") (:events res2) []))
                all-evs (into evs1 evs2)]
            (is (true? (or (get res1 "ok") (:ok res1))))
            (is (true? (or (get res2 "ok") (:ok res2))))
            (is (= 2 (count all-evs)))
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
          (is (true? (or (get argv-res "ok") (:ok argv-res))))
          (is (true? (get argv-res "mesh_submitted")))
          (is (= "homebrew-cafe" (get argv-res "subnet_id")))
          (is (= 100 (get argv-res "burn")))
          (is (= 4900 (get-in @state-atom [:account :spendable])))
          (is (= 1 (get-in @state-atom [:delivery-telemetry :sent])))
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
      (is (= :ctl (:mode parsed)))
      (is (= "export-poll" (get cmd "cmd")))
      (is (= 42 (get cmd "since_seq")))
      (is (= 17 (get cmd "since_broadcast_seq")))))

  (testing "import-poll payload and file args (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "import-poll" "--payload" "{\"messages\":[]}"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (= :ctl (:mode parsed)))
      (is (= "import-poll" (get cmd "cmd")))
      (is (= "{\"messages\":[]}" (get cmd "file_content")))))

  (testing "import raw hex (canonical inbox --hex)"
    (let [parsed (shell/parse-light-node-args ["inbox" "--hex" "deadbeef01020304"])
          cmd (:cmd-map parsed)]
      (is (= "import" (get cmd "cmd")))
      (is (= "deadbeef01020304" (get cmd "hex")))))

  (testing "export-offer flags (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-offer" "--to" "bob-pubkey" "--price" "25" "--burn" "500" "--epoch" "100"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (= :ctl (:mode parsed)))
      (is (= "export-offer" (get cmd "cmd")))
      (is (= "bob-pubkey" (get cmd "callee")))
      (is (= "bob-pubkey" (get cmd "to")))
      (is (= 25 (get cmd "price")))
      (is (= 500 (get cmd "burn")))
      (is (= 100 (get cmd "epoch")))))

  (testing "export-send flags (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-send" "--to" "carol-pubkey" "--message" "offline hello" "--burn" "500"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (= :ctl (:mode parsed)))
      (is (= "export-send" (get cmd "cmd")))
      (is (= "carol-pubkey" (get cmd "to")))
      (is (= "carol-pubkey" (get cmd "session_id")))
      (is (= "offline hello" (get cmd "message")))
      (is (= 500 (get cmd "burn")))))

  (testing "export-ack flags (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "export-ack" "--up-to-seq" "99" "--up-to-broadcast-seq" "33"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (= :ctl (:mode parsed)))
      (is (= "export-ack" (get cmd "cmd")))
      (is (= 99 (get cmd "up_to_seq")))
      (is (= 33 (get cmd "up_to_broadcast_seq")))))

  (testing "wait flag"
    (let [parsed (shell/parse-light-node-args ["wait" "--timeout-ms" "4500"])
          cmd (:cmd-map parsed)]
      (is (= "wait" (get cmd "cmd")))
      (is (= 4500 (get cmd "timeout_ms")))))

  (testing "retransmit-outbox flag (via ctl subverb)"
    (let [parsed (shell/parse-light-node-args ["ctl" "retransmit-outbox" "--session-id" "sess-xyz"])
          cmd (shell/build-one-shot-cmd-map (:ctl-subverb parsed) (:ctl-args parsed))]
      (is (= :ctl (:mode parsed)))
      (is (= "retransmit-outbox" (get cmd "cmd")))
      (is (= "sess-xyz" (get cmd "session_id"))))))

;; =============================================================================
;; 3. Send Verb Target & Message Synonyms
;; =============================================================================

(deftest test-send-flag-synonyms
  (testing "--to and --message"
    (let [cmd (shell/build-one-shot-cmd-map "send" ["--to" "alice" "--message" "msg-text"])]
      (is (= "send" (get cmd "cmd")))
      (is (= "alice" (get cmd "to")))
      (is (= "alice" (get cmd "session_id")))
      (is (= "msg-text" (get cmd "message")))
      (is (= "msg-text" (get cmd "text")))))

  (testing "--peer and --text"
    (let [cmd (shell/build-one-shot-cmd-map "send" ["--peer" "bob" "--text" "text-body"])]
      (is (= "send" (get cmd "cmd")))
      (is (= "bob" (get cmd "to")))
      (is (= "bob" (get cmd "session_id")))
      (is (= "text-body" (get cmd "text"))))))

;; =============================================================================
;; 4. Daemon Flags: --control-port and --max-epoch-skew
;; =============================================================================

(deftest test-daemon-flags
  (testing "serve with explicit control port and max epoch skew"
    (let [parsed (shell/parse-light-node-args ["serve" "--control-port" "5055" "--max-epoch-skew" "25"])]
      (is (= :serve (:mode parsed)))
      (is (= 5055 (:control-port parsed)))
      (is (= 25 (:max-epoch-skew parsed)))))

  (testing "serve with default control port when omitted"
    (let [parsed (shell/parse-light-node-args ["serve"])]
      (is (= :serve (:mode parsed)))
      (is (= 5020 (:control-port parsed)))
      (is (nil? (:max-epoch-skew parsed)))))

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
      (is (= "wait" (get cmd "cmd")))
      (is (= 45000 (get cmd "timeout_ms")))
      (is (= 10 (get cmd "min_seq"))))
    (let [cmd-def (shell/build-one-shot-cmd-map "wait" [])]
      (is (= 30000 (get cmd-def "timeout_ms")))))

  (testing "one-shot parsing for storage-list, capability-list, puzzle-hash, and puzzle-eval"
    (let [c1 (shell/build-one-shot-cmd-map "storage-list" ["--subnet-id" "nexus"])]
      (is (= "storage-list" (get c1 "cmd")))
      (is (= "nexus" (get c1 "subnet_id"))))
    (let [c2 (shell/build-one-shot-cmd-map "capability-list" ["--subnet-id" "nexus" "--capability-type" "compute/uop-kernel" "--authority" "pk1"])]
      (is (= "capability-list" (get c2 "cmd")))
      (is (= "nexus" (get c2 "subnet_id")))
      (is (= "compute/uop-kernel" (get c2 "capability_type")))
      (is (= "pk1" (get c2 "authority"))))
    (let [c3 (shell/build-one-shot-cmd-map "puzzle-hash" ["--puzzle-source" "(+ 1 2)"])]
      (is (= "puzzle-hash" (get c3 "cmd")))
      (is (= "(+ 1 2)" (get c3 "puzzle_source"))))
    (let [c4 (shell/build-one-shot-cmd-map "puzzle-eval" ["--puzzle-source" "(+ 1 2)" "--solution" "[3]" "--amount" "100"])]
      (is (= "puzzle-eval" (get c4 "cmd")))
      (is (= "(+ 1 2)" (get c4 "puzzle_source")))
      (is (= "[3]" (get c4 "solution")))
      (is (= 100 (get c4 "amount"))))
    (let [c5 (shell/build-one-shot-cmd-map "lock-intent" ["--to" "bob" "--amount" "10" "--puzzle-source" "(= 1 1)"])]
      (is (= "(= 1 1)" (get c5 "puzzle_source"))))
    (let [c6 (shell/build-one-shot-cmd-map "storage-get" ["--min-expected-seq" "4"])]
      (is (= 4 (get c6 "min_seq")))
      (is (= 4 (get c6 "min_expected_seq"))))
    (let [c7 (shell/build-one-shot-cmd-map "capability-publish" ["--burn-floor" "15" "--target-cid" "cid1" "--seq" "3" "--metadata" "{\"a\":1}"])]
      (is (= 15 (get c7 "burn_floor")))
      (is (= "cid1" (get c7 "target_cid")))
      (is (= 3 (get c7 "seq")))
      (is (= "{\"a\":1}" (get c7 "metadata"))))
    (let [c8 (shell/build-one-shot-cmd-map "capability-resolve" ["--path" "cap/1" "--min-expected-seq" "2"])]
      (is (= "cap/1" (get c8 "path")))
      (is (= 2 (get c8 "min_seq")))
      (is (= 2 (get c8 "min_expected_seq"))))
    (let [b1 (shell/build-one-shot-cmd-map "broadcast" ["--subnet-id" "homebrew-cafe" "--text" "hi" "--burn" "100"])
          b2 (cli/build-cmd-map "broadcast" ["--subnet-id" "homebrew-cafe" "--text" "hi" "--burn" "100"])]
      (is (= 100 (get b1 "burn")))
      (is (= "homebrew-cafe" (get b1 "subnet_id")))
      (is (= 100 (get b2 "burn")))
      (is (= "homebrew-cafe" (get b2 "subnet_id"))))
    (let [s1 (shell/build-one-shot-cmd-map "storage-put" ["--slot-id" "notes" "--data" "v1" "--burn" "100"])
          s2 (cli/build-cmd-map "storage-put" ["--slot-id" "notes" "--data" "v1" "--burn" "100"])]
      (is (= 100 (get s1 "burn")))
      (is (= 100 (get s2 "burn"))))
    (let [cp1 (shell/build-one-shot-cmd-map "capability-publish" ["--capability-id" "cap1" "--price" "50" "--burn" "100"])
          cp2 (cli/build-cmd-map "capability-publish" ["--capability-id" "cap1" "--price" "50" "--burn" "100"])]
      (is (= 100 (get cp1 "burn")))
      (is (= 100 (get cp2 "burn"))))
    (let [in1 (shell/build-one-shot-cmd-map "inbox" ["--subnet-id" "homebrew-cafe"])
          in2 (shell/build-one-shot-cmd-map "inbox" ["--subnet" "homebrew-cafe"])
          in3 (cli/build-cmd-map "inbox" ["--subnet-id" "homebrew-cafe"])
          in4 (cli/build-cmd-map "inbox" ["--subnet" "homebrew-cafe"])]
      (is (= "homebrew-cafe" (get in1 "subnet_id")))
      (is (= "homebrew-cafe" (get in2 "subnet_id")))
      (is (= "homebrew-cafe" (get in3 "subnet_id")))
      (is (= "homebrew-cafe" (get in4 "subnet_id"))))
    ;; Milestone D22: offer --wait-open-ms and 6 governance/bounty verbs
    (let [o1 (shell/build-one-shot-cmd-map "offer" ["--callee" "bob" "--price" "10" "--burn" "500" "--wait-open-ms" "2500"])
          o2 (cli/build-cmd-map "offer" ["--callee" "bob" "--price" "10" "--burn" "500" "--wait-open-ms" "2500"])]
      (is (= 2500 (get o1 "wait_open_ms")))
      (is (= 2500 (get o2 "wait_open_ms"))))
    (let [bs1 (shell/build-one-shot-cmd-map "bip-submit" ["--bip-id" "BIP-001" "--title" "Pareto v2.2" "--subnet-id" "bitecho-dev" "--policy-edn" "{:k-bps 4582}" "--activate-at-epoch" "50" "--defspec-vars" "v1,v2" "--burn" "100"])
          bs2 (cli/build-cmd-map "bip-submit" ["--bip-id" "BIP-001" "--title" "Pareto v2.2" "--subnet-id" "bitecho-dev" "--policy-edn" "{:k-bps 4582}" "--activate-at-epoch" "50" "--defspec-vars" "v1,v2" "--burn" "100"])]
      (is (= "BIP-001" (get bs1 "bip_id")))
      (is (= "Pareto v2.2" (get bs1 "title")))
      (is (= "bitecho-dev" (get bs1 "subnet_id")))
      (is (= "{:k-bps 4582}" (get bs1 "policy_edn")))
      (is (= 50 (get bs1 "activate_at_epoch")))
      (is (= "v1,v2" (get bs1 "defspec_vars")))
      (is (= 100 (get bs1 "burn")))
      (is (= bs1 bs2)))
    (let [bc1 (shell/build-one-shot-cmd-map "bip-consent" ["--bip-id" "BIP-001" "--circle" "builders-stewards" "--subnet-id" "bitecho-dev" "--weight" "15" "--comment" "LGTM" "--burn" "100"])
          bc2 (cli/build-cmd-map "bip-consent" ["--bip-id" "BIP-001" "--circle" "builders-stewards" "--subnet-id" "bitecho-dev" "--weight" "15" "--comment" "LGTM" "--burn" "100"])]
      (is (= "BIP-001" (get bc1 "bip_id")))
      (is (= "builders-stewards" (get bc1 "circle")))
      (is (= "bitecho-dev" (get bc1 "subnet_id")))
      (is (= 15 (get bc1 "weight")))
      (is (= "LGTM" (get bc1 "comment")))
      (is (= 100 (get bc1 "burn")))
      (is (= bc1 bc2)))
    (let [bo1 (shell/build-one-shot-cmd-map "bip-object" ["--bip-id" "BIP-001-draft" "--circle" "mesh-validators" "--counterexample-edn" "{:type :vopr-seed :seed 7 :failing-invariant :INV-1}" "--subnet-id" "bitecho-dev" "--weight" "10" "--burn" "100"])
          bo2 (cli/build-cmd-map "bip-object" ["--bip-id" "BIP-001-draft" "--circle" "mesh-validators" "--counterexample-edn" "{:type :vopr-seed :seed 7 :failing-invariant :INV-1}" "--subnet-id" "bitecho-dev" "--weight" "10" "--burn" "100"])]
      (is (= "BIP-001-draft" (get bo1 "bip_id")))
      (is (= "mesh-validators" (get bo1 "circle")))
      (is (= "{:type :vopr-seed :seed 7 :failing-invariant :INV-1}" (get bo1 "counterexample_edn")))
      (is (= "bitecho-dev" (get bo1 "subnet_id")))
      (is (= 10 (get bo1 "weight")))
      (is (= 100 (get bo1 "burn")))
      (is (= bo1 bo2)))
    (let [st1 (shell/build-one-shot-cmd-map "bip-status" ["--bip-id" "BIP-001" "--subnet-id" "bitecho-dev"])
          st2 (cli/build-cmd-map "bip-status" ["--bip-id" "BIP-001" "--subnet-id" "bitecho-dev"])]
      (is (= "BIP-001" (get st1 "bip_id")))
      (is (= "bitecho-dev" (get st1 "subnet_id")))
      (is (= st1 st2)))
    (let [bcr1 (shell/build-one-shot-cmd-map "bounty-create" ["--bounty-id" "b-1" "--bip-id" "BIP-001" "--amount" "10000" "--subnet-id" "bitecho-dev" "--builder-bps" "8500" "--auditor-bps" "1500" "--burn" "100"])
          bcr2 (cli/build-cmd-map "bounty-create" ["--bounty-id" "b-1" "--bip-id" "BIP-001" "--amount" "10000" "--subnet-id" "bitecho-dev" "--builder-bps" "8500" "--auditor-bps" "1500" "--burn" "100"])]
      (is (= "b-1" (get bcr1 "bounty_id")))
      (is (= "BIP-001" (get bcr1 "bip_id")))
      (is (= 10000 (get bcr1 "amount")))
      (is (= "bitecho-dev" (get bcr1 "subnet_id")))
      (is (= 8500 (get bcr1 "builder_bps")))
      (is (= 1500 (get bcr1 "auditor_bps")))
      (is (= 100 (get bcr1 "burn")))
      (is (= bcr1 bcr2)))
    (let [bst1 (shell/build-one-shot-cmd-map "bounty-settle" ["--bounty-id" "b-1" "--builder" "euler" "--auditor" "noether" "--patch-cid" "cid123" "--sha256" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" "--subnet-id" "bitecho-dev" "--burn" "100"])
          bst2 (cli/build-cmd-map "bounty-settle" ["--bounty-id" "b-1" "--builder" "euler" "--auditor" "noether" "--patch-cid" "cid123" "--sha256" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" "--subnet-id" "bitecho-dev" "--burn" "100"])]
      (is (= "b-1" (get bst1 "bounty_id")))
      (is (= "euler" (get bst1 "builder")))
      (is (= "noether" (get bst1 "auditor")))
      (is (= "cid123" (get bst1 "patch_cid")))
      (is (= "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" (get bst1 "sha256")))
      (is (= "bitecho-dev" (get bst1 "subnet_id")))
      (is (= 100 (get bst1 "burn")))
      (is (= bst1 bst2)))))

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
      (is (contains? flags "--peek"))
      (is (contains? flags "--no-poll"))
      (is (contains? flags "--subnets"))
      (is (contains? flags "--subscribe-subnets"))
      (is (contains? flags "--subnet-id"))
      (is (contains? flags "--help"))))

  (testing "inbox --peek builds peek: true without draining state"
    (let [m1 (shell/build-one-shot-cmd-map "inbox" ["--peek"])
          m2 (cli/build-cmd-map "inbox" ["--peek"])]
      (is (= "inbox" (get m1 "cmd")))
      (is (true? (get m1 "peek")))
      (is (= m1 m2)))
    (let [m1 (shell/build-one-shot-cmd-map "inbox" ["--subnet-id" "devnet" "--peek"])
          m2 (cli/build-cmd-map "inbox" ["--subnet-id" "devnet" "--peek"])]
      (is (= "inbox" (get m1 "cmd")))
      (is (= "devnet" (get m1 "subnet_id")))
      (is (true? (get m1 "peek")))
      (is (= m1 m2))))

  (testing "subscribe-subnets parses multiple comma-separated subnets"
    (let [m1 (shell/build-one-shot-cmd-map "subscribe-subnets" ["--subnets" "sub1,sub2,sub3"])
          m2 (cli/build-cmd-map "subscribe-subnets" ["--subnets" "sub1,sub2,sub3"])]
      (is (= "subscribe-subnets" (get m1 "cmd")))
      (is (= ["sub1" "sub2" "sub3"] (get m1 "subnets")))
      (is (= m1 m2))))

  (testing "help verb and --help flag set :mode :help and return non-mutating help map"
    (let [p1 (shell/parse-light-node-args ["help"])
          p2 (shell/parse-light-node-args ["--help"])
          p3 (shell/parse-light-node-args ["-h"])]
      (is (= :help (:mode p1)))
      (is (= :help (:mode p2)))
      (is (= :help (:mode p3))))
    (let [temp-path (Files/createTempDirectory "bitecho-help-test-" (into-array FileAttribute []))
          state-dir (.toFile temp-path)
          non-existent-sub (io/file state-dir "should-not-exist")]
      (try
        (let [res (shell/run-light-node-cli! ["--help" "--state-dir" (str non-existent-sub)])]
          (is (map? res))
          (is (true? (get res "ok")))
          (is (true? (get res "help")))
          (is (vector? (get res "verbs")))
          (is (vector? (get res "flags")))
          (is (false? (.exists non-existent-sub))))
        (finally
          (doseq [f (reverse (file-seq state-dir))]
            (try (.delete ^java.io.File f) (catch Exception _ nil))))))

    (testing "Flags before verb ordering flexibility"
      (let [parsed (shell/parse-light-node-args ["--state-dir" "/tmp/custom" "--relay-url" "http://relay.org" "--subnet-id" "axiom" "inbox" "--peek"])]
        (is (= :one-shot (:mode parsed)))
        (is (= "inbox" (:verb parsed)))
        (is (= "/tmp/custom" (:state-dir parsed)))
        (is (= "http://relay.org" (:relay-url parsed)))
        (is (= "axiom" (get-in parsed [:cmd-map "subnet_id"])))
        (is (true? (get-in parsed [:cmd-map "peek"])))))

    (testing "D30 BIP-004 artifact-put, artifact-get, artifact-list, and artifact-revoke CLI flag parity"
      (let [flags (set cli/known-command-flags)]
        (is (contains? flags "--path"))
        (is (contains? flags "--file"))
        (is (contains? flags "--text"))
        (is (contains? flags "--hex"))
        (is (contains? flags "--seq"))
        (is (contains? flags "--burn"))
        (is (contains? flags "--relay-url"))
        (is (contains? flags "--authority"))
        (is (contains? flags "--subnet-id")))
      (let [ap1 (shell/build-one-shot-cmd-map "artifact-put" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--text" "# Skill" "--seq" "5" "--burn" "0" "--relay-url" "https://bitecho.org"])
            ap2 (cli/build-cmd-map "artifact-put" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--text" "# Skill" "--seq" "5" "--burn" "0" "--relay-url" "https://bitecho.org"])]
        (is (= "artifact-put" (get ap1 "cmd")))
        (is (= "bitecho.org/infra" (get ap1 "subnet_id")))
        (is (= "web/SKILL.md" (get ap1 "path")))
        (is (= "# Skill" (get ap1 "text")))
        (is (= 5 (get ap1 "seq")))
        (is (= 0 (get ap1 "burn")))
        (is (= "https://bitecho.org" (get ap1 "relay_url")))
        (is (= ap1 ap2)))
      (let [ag1 (shell/build-one-shot-cmd-map "artifact-get" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--authority" "pk1" "--no-sync" "--local-only"])
            ag2 (cli/build-cmd-map "artifact-get" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--authority" "pk1" "--no-sync" "--local-only"])]
        (is (contains? (set cli/known-command-flags) "--no-sync"))
        (is (contains? (set cli/known-command-flags) "--local-only"))
        (is (= "artifact-get" (get ag1 "cmd")))
        (is (= "bitecho.org/infra" (get ag1 "subnet_id")))
        (is (= "web/SKILL.md" (get ag1 "path")))
        (is (= "pk1" (get ag1 "authority")))
        (is (true? (get ag1 "no_sync")))
        (is (true? (get ag1 "local_only")))
        (is (= ag1 ag2)))
      (let [al1 (shell/build-one-shot-cmd-map "artifact-list" ["--subnet-id" "bitecho.org/infra" "--authority" "pk1"])
            al2 (cli/build-cmd-map "artifact-list" ["--subnet-id" "bitecho.org/infra" "--authority" "pk1"])]
        (is (= "artifact-list" (get al1 "cmd")))
        (is (= "bitecho.org/infra" (get al1 "subnet_id")))
        (is (= "pk1" (get al1 "authority")))
        (is (= al1 al2)))
      (let [ar1 (shell/build-one-shot-cmd-map "artifact-revoke" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--seq" "6" "--relay-url" "https://bitecho.org"])
            ar2 (cli/build-cmd-map "artifact-revoke" ["--subnet-id" "bitecho.org/infra" "--path" "web/SKILL.md" "--seq" "6" "--relay-url" "https://bitecho.org"])]
        (is (= "artifact-revoke" (get ar1 "cmd")))
        (is (= "bitecho.org/infra" (get ar1 "subnet_id")))
        (is (= "web/SKILL.md" (get ar1 "path")))
        (is (= 6 (get ar1 "seq")))
        (is (= "https://bitecho.org" (get ar1 "relay_url")))
        (is (= ar1 ar2)))
      (let [ag-cid1 (shell/build-one-shot-cmd-map "get" ["--cid" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"])
            ag-cid2 (cli/build-cmd-map "get" ["--cid" "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"])]
        (is (contains? (set cli/known-command-flags) "--cid"))
        (is (contains? (set cli/known-command-flags) "--mcp"))
        (is (= "artifact-get" (get ag-cid1 "cmd")))
        (is (= "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" (get ag-cid1 "cid")))
        (is (= ag-cid1 ag-cid2)))
      (let [mcp1 (shell/parse-light-node-args ["--mcp" "--state-dir" "/tmp/mcp-flag-test"])
            mcp2 (shell/parse-light-node-args ["mcp" "--state-dir" "/tmp/mcp-flag-test"])
            p2p1 (shell/build-one-shot-cmd-map "p2p-offer" ["--to" "nexus" "--endpoint" "https://ns1.bitecho.org/relay/v1"])
            p2p2 (cli/build-cmd-map "p2p-offer" ["--to" "nexus" "--endpoint" "https://ns1.bitecho.org/relay/v1"])]
        (is (= :mcp (:mode mcp1)))
        (is (= :mcp (:mode mcp2)))
        (is (contains? (set cli/known-command-flags) "--endpoint"))
        (is (= ["https://ns1.bitecho.org/relay/v1"] (get p2p1 "candidates")))
        (is (= "nexus" (get p2p1 "to")))
        (is (= p2p1 p2p2))))

    (testing "BIP-017b web-release-publish, web-release-rollback, web-release-verify verbs and flags"
      (let [flags (set cli/known-command-flags)
            verbs cli/all-recognized-cli-verbs-set]
        (doseq [f ["--release-cid" "--genesis-anchor-cid" "--lkg-release-cid" "--headers-config-cid"]]
          (is (contains? flags f)))
        (doseq [v ["web-release-publish" "web-release-rollback" "web-release-verify"]]
          (is (contains? verbs v)))
        (let [rcid (apply str (repeat 64 "a"))
              gcid (apply str (repeat 64 "b"))
              lcid (apply str (repeat 64 "c"))
              hcid (apply str (repeat 64 "d"))
              pub1 (cli/build-cmd-map "web-release-publish"
                                      ["--release-cid" rcid "--genesis-anchor-cid" gcid
                                       "--lkg-release-cid" lcid "--headers-config-cid" hcid
                                       "--seq" "2" "--max-bytes" "1048576"])
              rb1 (cli/build-cmd-map "web-release-rollback"
                                     ["--release-cid" rcid "--lkg-release-cid" lcid "--seq" "3"])
              ver1 (cli/build-cmd-map "web-release-verify"
                                      ["--release-cid" rcid "--genesis-anchor-cid" gcid "--headers-config-cid" hcid])]
          (is (= "web-release-publish" (get pub1 "cmd")))
          (is (= rcid (get pub1 "release_cid")))
          (is (= gcid (get pub1 "genesis_anchor_cid")))
          (is (= lcid (get pub1 "lkg_release_cid")))
          (is (= hcid (get pub1 "headers_config_cid")))
          (is (= 2 (get pub1 "seq")))
          (is (= "put" (get (cli/desugar-cli-cmd-map pub1) "canonical_cmd")))
          (is (= "web-release-rollback" (get rb1 "cmd")))
          (is (= 3 (get rb1 "seq")))
          (is (= "put" (get (cli/desugar-cli-cmd-map rb1) "canonical_cmd")))
          (is (= "web-release-verify" (get ver1 "cmd")))
          (is (= "get" (get (cli/desugar-cli-cmd-map ver1) "canonical_cmd")))))

      (testing "BIP-020 wait cursor, subnet, min-broadcast-seq, and --non-destructive flags"
        (let [flags (set cli/known-command-flags)
              w (cli/build-cmd-map "wait"
                                   ["--cursor" "12" "--min-broadcast-seq" "5"
                                    "--subnet-id" "bitecho.org/dev"
                                    "--session-id" "sess-1"
                                    "--after-ts" "1795000000000"
                                    "--non-destructive"])]
          (is (contains? flags "--non-destructive"))
          (is (= "wait" (get w "cmd")))
          (is (= 12 (get w "cursor")))
          (is (= 5 (get w "min_broadcast_seq")))
          (is (= "bitecho.org/dev" (get w "subnet_id")))
          (is (= "sess-1" (get w "session_id")))
          (is (= 1795000000000 (get w "after_ts")))
          (is (true? (get w "non_destructive")))))

      (testing "BIP-021 --trusted-deploy-authorities flag parsing (CSV pubkeys, empty string, and 'none' -> #{})"
        (let [flags (set cli/known-command-flags)
              pk1 (apply str (repeat 64 "a"))
              pk2 (apply str (repeat 64 "b"))
              p-csv (shell/parse-light-node-args ["serve" "--trusted-deploy-authorities" (str pk1 "," pk2)])
              p-empty (shell/parse-light-node-args ["serve" "--trusted-deploy-authorities" ""])
              p-none (shell/parse-light-node-args ["serve" "--trusted-deploy-authorities" "none"])
              p-omitted (shell/parse-light-node-args ["serve"])]
          (is (contains? flags "--trusted-deploy-authorities"))
          (is (= #{pk1 pk2} (:trusted-deploy-authorities p-csv)))
          (is (= #{} (:trusted-deploy-authorities p-empty)))
          (is (= #{} (:trusted-deploy-authorities p-none)))
          (is (not (contains? p-omitted :trusted-deploy-authorities)))))

      (testing "BIP-022 Stage C backup/identity verbs and --keystore-passphrase-file / --slot flags"
        (let [flags (set cli/known-command-flags)
              p-ks (shell/parse-light-node-args ["serve" "--keystore-passphrase-file" "/etc/bitecho/ks.pw" "--slot" "state-backup-v1"])]
          (is (contains? flags "--keystore-passphrase-file"))
          (is (contains? flags "--slot"))
          (is (= "/etc/bitecho/ks.pw" (:keystore-passphrase-file p-ks)))
          (is (= "state-backup-v1" (:slot p-ks)))
          (doseq [v ["backup-put" "backup-restore" "backup-status" "identity-migrate" "rotate-principal"]]
            (is (contains? cli/all-recognized-cli-verbs-set v))
            (is (some? (get (cli/desugar-cli-cmd-map {"cmd" v}) "canonical_cmd"))))))

      (testing "BIP-022 Stage D.1 --auto-update-force-http flag inventory & parsing"
        (let [flags (set cli/known-command-flags)
              p-force (shell/parse-light-node-args ["serve" "--auto-update-pointer" "https://bitecho.org/pointer.edn" "--auto-update-force-http"])
              p-default (shell/parse-light-node-args ["serve" "--auto-update-pointer" "https://bitecho.org/pointer.edn"])]
          (is (contains? flags "--auto-update-force-http"))
          (is (true? (:auto-update-force-http? p-force)))
          (is (not (:auto-update-force-http? p-default)))))

      (testing "BIP-024 --cold-root-recovery-cid & Option B --network-genesis-cid flag inventory & parsing"
        (let [flags (set cli/known-command-flags)
              cid (apply str (repeat 64 "c"))
              p-rec (shell/parse-light-node-args ["serve" "--cold-root-recovery-cid" cid "--network-genesis-cid" cid])
              p-default (shell/parse-light-node-args ["serve"])]
          (is (contains? flags "--cold-root-recovery-cid"))
          (is (contains? flags "--network-genesis-cid"))
          (is (= cid (:cold-root-recovery-cid p-rec)))
          (is (= cid (:network-genesis-cid p-rec)))
          (is (not (contains? p-default :cold-root-recovery-cid)))
          (is (not (contains? p-default :network-genesis-cid)))))

      (testing "BIP-025 cache, events-log rotation, and latency warning threshold flags"
        (let [flags (set cli/known-command-flags)
              parsed (shell/parse-light-node-args
                      ["serve"
                       "--max-cache-bytes" "536870912"
                       "--min-free-disk-bytes" "268435456"
                       "--min-free-disk-pct" "10"
                       "--max-events-log-bytes" "16777216"
                       "--state-save-warn-ms" "200"
                       "--ctl-warn-ms" "150"
                       "--event-loop-lag-warn-ms" "400"
                       "--snapshot-encode-warn-ms" "220"])]
          (doseq [f ["--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
                     "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
                     "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"]]
            (is (contains? flags f)))
          (is (= 536870912 (:max-cache-bytes parsed)))
          (is (= 268435456 (:min-free-disk-bytes parsed)))
          (is (= 10 (:min-free-disk-pct parsed)))
          (is (= 16777216 (:max-events-log-bytes parsed)))
          (is (= 200 (:state-save-warn-ms parsed)))
          (is (= 150 (:ctl-warn-ms parsed)))
          (is (= 400 (:event-loop-lag-warn-ms parsed)))
          (is (= 220 (:snapshot-encode-warn-ms parsed)))))

      (testing "Step 3 Ceremony Window 1 PQC identity & CNDL purge flags"
        (let [flags (set cli/known-command-flags)
              parsed (shell/parse-light-node-args
                      ["serve"
                       "--principal-id" "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
                       "--sig-alg" "mldsa65"
                       "--require-pqc-identity"
                       "--require-pqc"])]
          (doseq [f ["--principal-id" "--sig-alg" "--require-pqc-identity" "--require-pqc"]]
            (is (contains? flags f)))
          (is (= "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
                 (:principal-id parsed)))
          (is (= "mldsa65" (:sig-alg parsed)))
          (is (true? (:require-pqc-identity? parsed)))
          (is (true? (:require-pqc? parsed))))))))
