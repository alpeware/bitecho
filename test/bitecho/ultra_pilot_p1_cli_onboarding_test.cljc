(ns bitecho.ultra-pilot-p1-cli-onboarding-test
  "Strict TDD generative & unit tests for Ultra Pilot Onboarding Patch 1:
   1. `serve` stdin-EOF keep-alive (`--keep-alive-eof`, `--foreground`, `--no-stdio`, `--cmd-file`)
      and zero spurious `:legacy-verb-used` on canonical status probes.
   2. `ctl wait --after-ts` + `--until-event` + `--min-broadcast-seq` + `--cursor` with
      consistent `timestamp_ms` stamping on ring-buffer events.
   3. HTTP 401/403 artifact upload rejection surfacing as `artifact-pointer-upload-rejected`
      instead of masking as `artifact-replica-quorum-unmet`.
   4. Per-verb `help <verb>`, `faucet-claim` help registration, and non-zero exit code on `\"ok\": false`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (fressian/bytes->hex (:public kp))]
    {:pubkey-hex pk :pubkey pk :privkey-bytes (:private kp)}))

;; =============================================================================
;; 1. serve stdin-EOF keep-alive, --foreground/--no-stdio flags, zero legacy-verb-used
;; =============================================================================

(deftest prop-serve-keep-alive-on-stdin-eof-test
  (testing "Generative (Rule 1): keep-alive-on-stdin-eof? is true iff any of --keep-alive-eof, --foreground, --no-stdio, or --cmd-file is set"
    (let [res (tc/quick-check
               50
               (prop/for-all [ka? gen/boolean
                              fg? gen/boolean
                              ns? gen/boolean
                              cf? gen/boolean]
                             (let [argv (cond-> ["serve" "--state-dir" "/tmp/p1-test"]
                                          ka? (conj "--keep-alive-eof")
                                          fg? (conj "--foreground")
                                          ns? (conj "--no-stdio")
                                          cf? (into ["--cmd-file" "/tmp/p1-cmd.jsonl"]))
                                   parsed (args/parse-light-node-args argv {:default-state-dir "/tmp/default"})
                                   expected? (boolean (or ka? fg? ns? cf?))]
                               (and (= :serve (:mode parsed))
                                    (= expected? (args/keep-alive-on-stdin-eof? parsed))
                                    (= fg? (boolean (:foreground? parsed)))
                                    (= ns? (boolean (:no-stdio? parsed)))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest serve-flags-in-inventory-and-canonical-status-no-legacy-count-test
  (testing "Rule 6: --foreground, --no-stdio, and --keep-alive-eof are registered in cli/known-command-flags"
    (let [known (set cli/known-command-flags)]
      (is (contains? known "--foreground"))
      (is (contains? known "--no-stdio"))
      (is (contains? known "--keep-alive-eof"))))
  (testing "Canonical `get` status probe does not increment :legacy-verb-used"
    (let [id (make-id "ultra-p1-serve-status")
          st0 (hub-pers/init-light-state id {})
          res (hub-dispatch/handle-command st0 {"cmd" "get"} (:privkey-bytes id))]
      (is (true? (get-in res [:response "ok"])))
      (is (nil? (get-in res [:state :diagnostics :legacy-verb-used])))
      (is (not-any? #(= :legacy-verb-used (:reason %)) (:effects res))))))

;; =============================================================================
;; 2. ctl wait --after-ts + --until-event + --min-broadcast-seq + --cursor
;; =============================================================================

(deftest prop-enqueue-actionable-events-stamps-timestamp-ms-test
  (testing "Generative (Rule 1): enqueue-actionable-events always stamps positive timestamp_ms on ring-buffer events"
    (let [id (make-id "ultra-p1-ts-stamp")
          st0 (hub-pers/init-light-state id {})
          res (tc/quick-check
               40
               (prop/for-all [bseq (gen/choose 1 1000)
                              ts-arg (gen/one-of [(gen/return nil) (gen/choose 1700000000000 1800000000000)])
                              explicit-ts? gen/boolean]
                             (let [ev (cond-> {"event" "broadcast-received"
                                               "subnet_id" "devnet.bitecho.org"
                                               "broadcast_seq" bseq
                                               "text" (str "msg-" bseq)}
                                        explicit-ts? (assoc "timestamp_ms" 1750000000123))
                                   st1 (if ts-arg
                                         (hub-dispatch/enqueue-actionable-events st0 [ev] ts-arg)
                                         (hub-dispatch/enqueue-actionable-events st0 [ev]))
                                   q-ev (first (:event-queue st1))
                                   h-ev (first (:event-history st1))
                                   q-ts (get q-ev "timestamp_ms")
                                   h-ts (get h-ev "timestamp_ms")]
                               (and (number? q-ts)
                                    (pos? q-ts)
                                    (= q-ts h-ts)
                                    (= q-ts (:timestamp-ms q-ev))
                                    (if explicit-ts?
                                      (= 1750000000123 q-ts)
                                      (if ts-arg
                                        (= ts-arg q-ts)
                                        (pos? q-ts)))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest ctl-wait-after-ts-until-event-min-bseq-cursor-test
  (testing "cli/build-cmd-map parses --after-ts, --until-event <type>, --min-broadcast-seq, --cursor, and bare --until-event"
    (let [m1 (cli/build-cmd-map "wait" ["--block" "--after-ts" "1700000000000"
                                        "--until-event" "broadcast-received"
                                        "--min-broadcast-seq" "5"
                                        "--cursor" "2"])
          m2 (cli/build-cmd-map "wait" ["--until-event"])]
      (is (= "wait" (get m1 "cmd")))
      (is (true? (get m1 "block")))
      (is (= 1700000000000 (get m1 "after_ts")))
      (is (= "broadcast-received" (get m1 "until_event")))
      (is (= 5 (get m1 "min_broadcast_seq")))
      (is (= 2 (get m1 "cursor")))
      (is (true? (get m2 "block")))
      (is (nil? (get m2 "until_event")))))

  (testing "exec-wait with after_ts + until_event + min_broadcast_seq + cursor wakes on live event and does not drop it into after_ts_filter"
    (let [id (make-id "ultra-p1-wait-filter")
          st0 (hub-pers/init-light-state id {})
          base-ts 1700000000000
          ;; Event 1: older than after-ts (high broadcast_seq so it specifically hits after-ts-filter)
          st1 (hub-dispatch/enqueue-actionable-events
               st0
               [{"event" "broadcast-received" "subnet_id" "devnet.bitecho.org" "broadcast_seq" 10 "text" "old"}]
               (- base-ts 500))
          ;; Event 2: newer than after-ts, wrong event type -> dropped by event-type-mismatch
          st2 (hub-dispatch/enqueue-actionable-events
               st1
               [{"event" "message-received" "session_id" "s1" "seq" 1 "text" "dm"}]
               (+ base-ts 100))
          ;; Event 3: newer than after-ts, broadcast-received, broadcast_seq 2 < min_broadcast_seq 5 -> dropped by min-broadcast-seq-filter
          st3 (hub-dispatch/enqueue-actionable-events
               st2
               [{"event" "broadcast-received" "subnet_id" "devnet.bitecho.org" "broadcast_seq" 2 "text" "low-bseq"}]
               (+ base-ts 200))
          ;; Event 4: live matching broadcast-received (no explicit timestamp in raw event, stamped at enqueue time!)
          st4 (hub-dispatch/enqueue-actionable-events
               st3
               [{"event" "broadcast-received" "subnet_id" "devnet.bitecho.org" "broadcast_seq" 5 "text" "live-match"}]
               (+ base-ts 300))
          [_ fx1] (hub-ops/exec-wait st4 {"cmd" "wait"
                                          "block" true
                                          "after_ts" base-ts
                                          "until_event" "broadcast-received"
                                          "min_broadcast_seq" 5
                                          "cursor" 1})
          resp1 (:payload (first fx1))
          evs (get resp1 "events")]
      (is (true? (get resp1 "ok")))
      (is (= 1 (count evs)))
      (is (= "live-match" (get (first evs) "text")))
      (is (= 5 (get (first evs) "broadcast_seq")))
      (is (= (+ base-ts 300) (get (first evs) "timestamp_ms")))
      (is (= 4 (get resp1 "cursor")))
      ;; Live event was NOT dropped into after-ts-filter; only the old event was skipped by cursor (eid 1 <= cursor 1).
      ;; Verify live wait with cursor 0 drops old event into after-ts-filter and still matches Event 4.
      (let [[st2 fx2] (hub-ops/exec-wait st4 {"cmd" "wait"
                                              "block" true
                                              "after_ts" base-ts
                                              "until_event" "broadcast-received"
                                              "min_broadcast_seq" 5
                                              "cursor" 0})
            resp2 (:payload (first fx2))
            sup (get-in st2 [:delivery-telemetry :received-but-not-emitted])]
        (is (= 1 (count (get resp2 "events"))))
        (is (= "live-match" (get (first (get resp2 "events")) "text")))
        (is (= 1 (:after-ts-filter sup)))
        (is (= 1 (:event-type-mismatch sup)))
        (is (= 1 (:min-broadcast-seq-filter sup)))))))

;; =============================================================================
;; 3. HTTP 401/403 artifact upload rejections surfaced cleanly
;; =============================================================================

(deftest prop-artifact-upload-401-403-surfaced-as-rejected-test
  (testing "Generative (Rule 1): HTTP 401/403 upload failures surface artifact-pointer-upload-rejected; non-auth failures preserve artifact-replica-quorum-unmet"
    (let [id (make-id "ultra-p1-art-403")
          st0 (hub-pers/init-light-state id {})
          prep (hub-dispatch/prepare-artifact-put
                st0
                {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "reports/test.json" "text" "hello"}
                (:privkey-bytes id)
                "bitecho.org/dev")
          _ (is (true? (:ok? prep)))
          res (tc/quick-check
               40
               (prop/for-all [status (gen/elements [401 403 400 500 502 503 504 nil])]
                             (let [receipt {:ok? false
                                            :error "artifact-pointer-upload-failed"
                                            :status status
                                            :detail (str "http-" status)
                                            :confirmed-replicas []}
                                   out (hub-storage/commit-artifact-put-outcome st0 (:publish-intent prep) receipt)
                                   resp (:response out)
                                   auth-rejected? (contains? #{401 403} status)]
                               (and (false? (:ok? out))
                                    (false? (get resp "ok"))
                                    (empty? (:artifact-pointers (:state out)))
                                    (if auth-rejected?
                                      (and (= "artifact-pointer-upload-rejected" (get resp "error"))
                                           (= status (get resp "status"))
                                           (= status (get-in resp ["diagnose" "status"]))
                                           (string? (get-in resp ["diagnose" "hint"]))
                                           (not (str/blank? (get-in resp ["diagnose" "hint"])))
                                           (= 1 (get-in out [:state :diagnostics :artifact-pointer-upload-rejected]))
                                           (nil? (get-in out [:state :diagnostics :artifact-replica-quorum-unmet])))
                                      (and (= "artifact-replica-quorum-unmet" (get resp "error"))
                                           (= 1 (get-in out [:state :diagnostics :artifact-replica-quorum-unmet]))
                                           (nil? (get-in out [:state :diagnostics :artifact-pointer-upload-rejected]))))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "Multi-replica mixed failure (403 + 503) stays artifact-replica-quorum-unmet; all-403 surfaces artifact-pointer-upload-rejected"
    (let [id (make-id "ultra-p1-art-multi")
          st0 (hub-pers/init-light-state id {})
          prep (hub-dispatch/prepare-artifact-put
                st0
                {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "reports/m.json" "text" "multi"}
                (:privkey-bytes id)
                "bitecho.org/dev")
          all-403 (hub-storage/commit-artifact-put-outcome
                   st0 (:publish-intent prep)
                   {:ok? false :status 403 :confirmed-replicas []
                    :replica-errors [{:status 403} {:status 403}]})
          mixed (hub-storage/commit-artifact-put-outcome
                 st0 (:publish-intent prep)
                 {:ok? false :status 403 :confirmed-replicas []
                  :replica-errors [{:status 403} {:status 503}]})]
      (is (= "artifact-pointer-upload-rejected" (get-in all-403 [:response "error"])))
      (is (= "artifact-replica-quorum-unmet" (get-in mixed [:response "error"]))))))

;; =============================================================================
;; 4. Per-verb help <verb>, faucet-claim registration, non-zero exit on ok=false
;; =============================================================================

(deftest prop-per-verb-help-and-faucet-claim-registration-test
  (testing "Top-level public-help-payload preserves 13 canonical verbs and lists faucet-claim in onboarding_verbs"
    (let [hp (cli/public-help-payload)]
      (is (true? (get hp "ok")))
      (is (true? (get hp "help")))
      (is (= 13 (count (get hp "verbs"))))
      (is (some #{"faucet-claim"} (get hp "onboarding_verbs")))
      (is (string? (get hp "usage")))))

  (testing "Generative (Rule 1): every canonical verb + faucet-claim has concise usage, key_flags, and example via (public-help-payload verb)"
    (let [verbs (conj cli/canonical-cli-verbs "faucet-claim")
          res (tc/quick-check
               50
               (prop/for-all [v (gen/elements verbs)]
                             (let [hp (cli/public-help-payload v)]
                               (and (true? (get hp "ok"))
                                    (true? (get hp "help"))
                                    (= v (get hp "verb"))
                                    (string? (get hp "summary"))
                                    (not (str/blank? (get hp "summary")))
                                    (string? (get hp "usage"))
                                    (not (str/blank? (get hp "usage")))
                                    (vector? (get hp "key_flags"))
                                    (seq (get hp "key_flags"))
                                    (string? (get hp "example"))
                                    (not (str/blank? (get hp "example")))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "args/parse-light-node-args extracts :help-verb for `help <verb>` and `<verb> --help`"
    (let [p1 (args/parse-light-node-args ["help" "serve"] {:default-state-dir "/tmp/s"})
          p2 (args/parse-light-node-args ["help" "faucet-claim"] {:default-state-dir "/tmp/s"})
          p3 (args/parse-light-node-args ["serve" "--help"] {:default-state-dir "/tmp/s"})
          p4 (args/parse-light-node-args ["faucet-claim" "--help"] {:default-state-dir "/tmp/s"})
          p5 (args/parse-light-node-args ["--help"] {:default-state-dir "/tmp/s"})]
      (is (= :help (:mode p1)))
      (is (= "serve" (:help-verb p1)))
      (is (= :help (:mode p2)))
      (is (= "faucet-claim" (:help-verb p2)))
      (is (= :help (:mode p3)))
      (is (= "serve" (:help-verb p3)))
      (is (= :help (:mode p4)))
      (is (= "faucet-claim" (:help-verb p4)))
      (is (= :help (:mode p5)))
      (is (nil? (:help-verb p5))))))

(deftest prop-response-exit-code-and-run-one-shot-nonzero-exit-test
  (testing "Generative (Rule 1): response->exit-code returns 1 iff response map has ok=false"
    (let [res (tc/quick-check
               50
               (prop/for-all [ok? gen/boolean
                              err-str gen/string-alphanumeric]
                             (let [r1 {"ok" ok? "error" err-str}
                                   r2 {:ok ok? :error err-str}]
                               (and (= (if ok? 0 1) (ln-shared/response->exit-code r1))
                                    (= (if ok? 0 1) (ln-shared/response->exit-code r2))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "run-one-shot! passes exit code 1 to :finish-exit! when command returns {\"ok\" false \"error\" \"untrusted-directory-authority\"}"
    (let [id (make-id "ultra-p1-exit-code")
          st0 (hub-pers/init-light-state id {})
          exit-codes (atom [])
          emitted (atom [])]
      (ln-shared/run-one-shot!
       {:state-dir "/tmp/p1-exit"
        :bootstrap nil
        :cmd-map {"cmd" "directory-lookup" "nickname" "alice" "domain" "bitecho.org"}}
       {:try-delegate! (fn [_ _ _ cb] (cb nil))
        :state-file-path (fn [sd] (str sd "/state.fressian"))
        :load-identity! (fn [_ _] id)
        :load-bootstrap! (fn [_ cb] (cb {:ok? true :descriptor {}}))
        :load-state! (fn [_ _] st0)
        :apply-startup-diagnostics! (fn [st _] st)
        :emit-stderr! (fn [_] nil)
        :save-state! (fn [_ _] nil)
        :make-state-atom atom
        :resolve-relay-url (fn [_ _] nil)
        :fetch-directory-descriptor! (fn [_ _ _ cb] (cb nil))
        :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
        :enrich-artifact-cmd-map (fn [_ cm _] cm)
        :emit! (fn [m] (swap! emitted conj m))
        :finish-exit! (fn [_resp code] (swap! exit-codes conj code))
        :on-subnet-blocked! (fn [_] (swap! exit-codes conj 1))})
      (is (= [1] @exit-codes))
      (is (false? (get (last @emitted) "ok"))))))

;; =============================================================================
;; 5. ctl wait-event HTTP timeout parity with ctl wait (BUG-CTL-WAIT-EVENT-HTTP-TIMEOUT)
;; =============================================================================

(deftest prop-ctl-wait-and-wait-event-timeout-parity-test
  (testing "Generative (Rule 1): compute-ctl-timeout-ms and compute-ctl-request-timeout-ms treat wait and wait-event identically across --timeout-ms and --block"
    (let [res (tc/quick-check
               50
               (prop/for-all [subverb (gen/elements ["wait" "wait-event"])
                              timeout-ms (gen/choose 0 600000)
                              block? gen/boolean]
                             (let [cm (cond-> {"cmd" subverb "timeout_ms" timeout-ms}
                                        block? (assoc "block" true))
                                   t-wait (ln-shared/compute-ctl-timeout-ms "wait" (assoc cm "cmd" "wait"))
                                   t-we (ln-shared/compute-ctl-timeout-ms subverb cm)
                                   t-cmd (ln-shared/compute-ctl-timeout-ms nil cm)
                                   r-wait (cli/compute-ctl-request-timeout-ms "wait" (assoc cm "cmd" "wait"))
                                   r-we (cli/compute-ctl-request-timeout-ms subverb cm)]
                               (and (= t-wait t-we t-cmd)
                                    (= r-wait r-we)
                                    (if block?
                                      (and (= (* 365 24 3600 1000) t-we)
                                           (= 0 r-we))
                                      (and (= (+ 5000 timeout-ms) t-we)
                                           (= (+ 5000 timeout-ms) r-we)))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "run-ctl! passes 485000ms (not default 10000ms) for `ctl wait-event --timeout-ms 480000` and 365d for `--block`"
    (let [seen-timeouts (atom [])
          make-io (fn []
                    {:emit! (fn [_] nil)
                     :emit-raw! (fn [_] nil)
                     :finish! (fn [r _code] r)
                     :control-exists? (fn [_] true)
                     :read-control-json (fn [_] {"port" 5020 "token" "tok"})
                     :build-cmd-map (fn [sv sa] (cli/build-cmd-map sv sa))
                     :parse-json-or-raw (fn [s] s)
                     :http-post-ctl! (fn [_port _token _cm timeout-ms on-res]
                                       (swap! seen-timeouts conj timeout-ms)
                                       (on-res {:ok? true :status 200 :body {"ok" true}}))})]
      (ln-shared/run-ctl! {:state-dir "/tmp/ctl-we-test"
                           :ctl-subverb "wait-event"
                           :ctl-args ["--after-ts" "1000" "--timeout-ms" "480000"]}
                          (make-io))
      (ln-shared/run-ctl! {:state-dir "/tmp/ctl-we-test"
                           :ctl-subverb "wait-event"
                           :ctl-args ["--block"]}
                          (make-io))
      (ln-shared/run-ctl! {:state-dir "/tmp/ctl-we-test"
                           :ctl-subverb nil
                           :ctl-cmd-map {"cmd" "wait-event" "timeout_ms" 45000}}
                          (make-io))
      (is (= [485000 (* 365 24 3600 1000) 50000] @seen-timeouts)))))

;; =============================================================================
;; 6. ctl wait / wait-event server default timeout with --block (BUG-CTL-WAIT-BLOCK-DEFAULT-TIMEOUT)
;; =============================================================================

(deftest prop-ctl-wait-server-timeout-ms-test
  (testing "Generative (Rule 1): explicit timeout_ms (numeric or string, any key spelling) is always honored and clamped to >= 0 regardless of --block/--until-event"
    (let [res (tc/quick-check
               60
               (prop/for-all [timeout-val (gen/choose -5000 600000)
                              as-str? gen/boolean
                              t-key (gen/elements ["timeout_ms" "timeout-ms" :timeout_ms :timeout-ms])
                              block? gen/boolean
                              until-ev (gen/elements [nil "" "broadcast-received" "message-received"])]
                             (let [cm (cond-> {"cmd" "wait"
                                               t-key (if as-str? (str timeout-val) timeout-val)}
                                        block? (assoc "block" true)
                                        (some? until-ev) (assoc "until_event" until-ev))
                                   expected (max 0 (long timeout-val))]
                               (= expected (ln-shared/compute-ctl-wait-server-timeout-ms cm)))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "Generative (Rule 1): omitted timeout_ms returns 365d when --block or non-blank --until-event is set, else 30000ms"
    (let [year-ms (* 365 24 3600 1000)
          res (tc/quick-check
               60
               (prop/for-all [subverb (gen/elements ["wait" "wait-event"])
                              block-key (gen/elements ["block" :block])
                              block-val (gen/elements [nil false true "true" "false"])
                              until-key (gen/elements ["until_event" "until-event" :until-event :until_event])
                              until-val (gen/elements [nil "" "   " "broadcast-received" "message-received"])]
                             (let [cm (cond-> {"cmd" subverb}
                                        (some? block-val) (assoc block-key block-val)
                                        (some? until-val) (assoc until-key until-val))
                                   eff-block? (or (true? block-val)
                                                  (= "true" block-val)
                                                  (and (string? until-val) (not (str/blank? until-val))))
                                   expected (if eff-block? year-ms 30000)]
                               (= expected (ln-shared/compute-ctl-wait-server-timeout-ms cm)))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest ctl-wait-server-timeout-unit-and-wiring-test
  (let [year-ms (* 365 24 3600 1000)]
    (testing "Unit edge cases for compute-ctl-wait-server-timeout-ms"
      (is (= year-ms (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true})))
      (is (= year-ms (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait-event" "until_event" "broadcast-received"})))
      (is (= year-ms (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" :until-event "message-received"})))
      (is (= 30000 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait"})))
      (is (= 30000 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" false})))
      (is (= 30000 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "until_event" "   "})))
      (is (= 30000 (ln-shared/compute-ctl-wait-server-timeout-ms nil)))
      (is (= 15000 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true "timeout_ms" 15000})))
      (is (= 0 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true "timeout_ms" 0})))
      (is (= 0 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "timeout_ms" -50})))
      (is (= 45000 (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "timeout_ms" "45000"})))
      (is (= year-ms (ln-shared/compute-ctl-wait-server-timeout-ms {"cmd" "wait" "block" true "timeout_ms" "not-a-num"})))))

  #?(:clj
     (testing "Both JVM light_node.clj and Node node_main.cljs wire ln-shared wait loops delegating to compute-ctl-wait-server-timeout-ms"
       (let [shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
             clj-src (slurp "src/bitecho/shell/light_node.clj")
             cljs-src (slurp "src/bitecho/node_main.cljs")]
         (is (str/includes? shared-src "(compute-ctl-wait-server-timeout-ms cmd-map)"))
         (is (str/includes? clj-src "ln-shared/run-ctl-wait-sync!"))
         (is (str/includes? cljs-src "ln-shared/run-ctl-wait-async!"))))))

(deftest ctl-non-wait-explicit-timeout-test
  (testing "Non-wait ctl verbs honor explicit timeout_ms/timeout-ms while preserving transfer floors and defaults"
    (is (= 10000 (ln-shared/compute-ctl-timeout-ms "send" {"cmd" "send"})))
    (is (= 10000 (ln-shared/compute-ctl-timeout-ms "status" {"cmd" "status" "timeout_ms" "not-a-num"})))
    (is (= 60000 (ln-shared/compute-ctl-timeout-ms "get" {"cmd" "get" "timeout_ms" "not-a-num"})))
    (is (= 26000 (ln-shared/compute-ctl-timeout-ms "send" {"cmd" "send" "timeout_ms" 25000})))
    (is (= 46000 (ln-shared/compute-ctl-timeout-ms "status" {"cmd" "status" "timeout-ms" "45000"})))
    (is (= 60000 (ln-shared/compute-ctl-timeout-ms "get" {"cmd" "get" "timeout-ms" "45000"})))
    (is (= 121000 (ln-shared/compute-ctl-timeout-ms "get" {"cmd" "get" "timeout-ms" "120000"})))
    (is (= 6000 (ln-shared/compute-ctl-timeout-ms "send" {"cmd" "send" :timeout_ms 5000})))
    (is (= 60000 (ln-shared/compute-ctl-timeout-ms "put" {"cmd" "put"})))
    (is (= 121000 (ln-shared/compute-ctl-timeout-ms "put" {"cmd" "put" "timeout_ms" 120000})))
    (is (= 30000 (ln-shared/compute-ctl-timeout-ms "export-state" {"cmd" "export-state"})))
    (is (= 46000 (ln-shared/compute-ctl-timeout-ms "import-state" {"cmd" "import-state" "timeout-ms" 45000})))))
