(ns bitecho.bip053-pr1-peer-rpc-policy-and-sci-test
  "BIP-053 PR 1 Strict-TDD Generative & Unit Suite:
   1. Zero-trust default-deny allowlist, no subnet->:devops-admin escalation, sender-mismatch
      rejection, expired grant rejection, and op-extensibility (`:mealy/launch` etc. for Step 4).
   2. Server-side single-authority reducer (`reduce-peer-rpc-server`): per-sender bounded
      `seen-req-ids` anti-replay, stale timestamp rejection, bounded per-peer rate-limiting,
      redacted audit records (`:expr-sha256` + scrubbed preview, never raw secrets).
   3. Closed `:devops-admin` parameter allowlists (zero raw shell; fixed services, emerge atoms,
      idempotency key enforcement, dry-run default).
   4. Sandboxed tiered SCI REPL (`sci-repl/eval-repl` via `puzzle-ops/eval-repl`):
      - Non-terminating / escape expressions (`(loop [] (recur))`, `(while true 1)`, `(iterate inc 0)`,
        `(eval ...)`, `(js/eval ...)`, `(System/exit 1)`) rejected statically without wedging!
      - Host-fn fuel step limit + output byte cap + secret-redacting snapshot sanitizer.
      - Lazy unloaded SCI runtime fails closed with `:sci-runtime-not-loaded`."
  (:require [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.sci-repl :as sci-repl]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])))

(def ^:private pk-nexus "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")
(def ^:private pk-stranger "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(deftest prop-default-deny-and-no-subnet-admin-escalation-test
  (testing "Generative: empty policy denies all peers/ops, and subnet grants can NEVER escalate to :devops-admin"
    (let [pk-gen (gen/elements [pk-nexus pk-stranger "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"])
          op-gen (gen/elements [:statusz :peer-diag :sci-eval :mealy/launch :mealy/chat :custom/op])
          res (tc/quick-check
               60
               (prop/for-all [pk pk-gen
                              op op-gen]
                             (let [empty-pol (peer-rpc/init-peer-rpc-policy)
                                   r-empty (peer-rpc/authorize-peer-rpc empty-pol {:authenticated-sender pk :op op})
                                   bad-sub-pol (peer-rpc/init-peer-rpc-policy
                                                {:enable-devops-admin? true
                                                 :subnets {"bitecho.org/dev" {:allow #{op}
                                                                              :sci-tier :devops-admin
                                                                              :require-verified-member? true}}})
                                   r-sub (peer-rpc/authorize-peer-rpc
                                          bad-sub-pol
                                          {:authenticated-sender pk
                                           :op op
                                           :member-subnets #{"bitecho.org/dev"}})]
                               (and (false? (:ok? r-empty))
                                    (= :peer-rpc-op-denied (:error r-empty))
                                    (false? (:ok? r-sub))
                                    (= :peer-rpc-subnet-admin-forbidden (:error r-sub))))))]
      (is (:pass? res) (pr-str res)))))

(deftest allowlist-op-extensibility-and-sender-binding-test
  (testing "Op-extensible allowlist supports Step 4 namespaced ops (:mealy/*) and enforces ratchet sender binding"
    (let [pol (peer-rpc/init-peer-rpc-policy
               {:peers {pk-nexus {:allow #{:peer-diag :sci-eval :mealy/launch :mealy/chat}
                                  :sci-tier :browser-diag}}})
          r-mealy (peer-rpc/authorize-peer-rpc pol {:authenticated-sender pk-nexus :op :mealy/launch})
          r-str-op (peer-rpc/authorize-peer-rpc pol {:authenticated-sender pk-nexus :op "mealy/chat"})
          r-spoof (peer-rpc/authorize-peer-rpc pol {:authenticated-sender pk-stranger
                                                    :inner-sender pk-nexus
                                                    :op :peer-diag})
          r-unauth (peer-rpc/authorize-peer-rpc pol {:authenticated-sender nil :op :peer-diag})
          req-mealy (peer-rpc/make-peer-rpc-req "req-m1" :mealy/launch {:agent "greeter"}
                                                {:app-id "mealy-ui"
                                                 :app-origin "pubkey://abc/index.html"
                                                 :capability-scope :mealy-only})
          val-mealy (peer-rpc/validate-peer-rpc-req req-mealy)]
      (is (true? (:ok? r-mealy)))
      (is (= :mealy/launch (:op r-mealy)))
      (is (true? (:ok? r-str-op)))
      (is (= :mealy/chat (:op r-str-op)))
      (is (false? (:ok? r-spoof)))
      (is (= :peer-rpc-sender-mismatch (:error r-spoof)))
      (is (false? (:ok? r-unauth)))
      (is (= :peer-rpc-unauthenticated (:error r-unauth)))
      (is (true? (:ok? val-mealy)))
      (is (= "mealy-ui" (get-in val-mealy [:req :app-id])))
      (is (= "pubkey://abc/index.html" (get-in val-mealy [:req :app-origin])))))

  (testing ":devops-admin requires BOTH per-peer grant AND explicit :enable-devops-admin? opt-in"
    (let [pol-off (peer-rpc/init-peer-rpc-policy
                   {:enable-devops-admin? false
                    :peers {pk-nexus {:allow #{:sci-eval} :sci-tier :devops-admin}}})
          pol-on (peer-rpc/init-peer-rpc-policy
                  {:enable-devops-admin? true
                   :peers {pk-nexus {:allow #{:sci-eval} :sci-tier :devops-admin :expires-epoch 500}}})
          r-off (peer-rpc/authorize-peer-rpc pol-off {:authenticated-sender pk-nexus :op :sci-eval})
          r-on (peer-rpc/authorize-peer-rpc pol-on {:authenticated-sender pk-nexus :op :sci-eval :current-epoch 400})
          r-exp (peer-rpc/authorize-peer-rpc pol-on {:authenticated-sender pk-nexus :op :sci-eval :current-epoch 501})]
      (is (false? (:ok? r-off)))
      (is (= :peer-rpc-devops-admin-disabled (:error r-off)))
      (is (true? (:ok? r-on)))
      (is (= :devops-admin (:sci-tier r-on)))
      (is (false? (:ok? r-exp)))
      (is (= :peer-rpc-grant-expired (:error r-exp))))))

(deftest server-reducer-anti-replay-rate-limit-and-audit-redaction-test
  (testing "Single-authority server reducer enforces per-sender seen-req-id anti-replay, rate limit, and redacted audits"
    (let [st0 (peer-rpc/init-peer-rpc-server-state
               {:policy {:peers {pk-nexus {:allow #{:sci-eval :peer-diag}
                                           :sci-tier :browser-diag
                                           :rate-limit {:max-per-min 2}}}}})
          t0 1797754000000
          [st1 fx1] (peer-rpc/reduce-peer-rpc-server
                     st0
                     {:type :admit-req :req-id "r1" :authenticated-sender pk-nexus
                      :op :sci-eval :now-ms t0 :req-ts-ms t0 :expr "(repl/epoch)"})
          ;; Replay of same req-id must fail closed
          [st2 fx2] (peer-rpc/reduce-peer-rpc-server
                     st1
                     {:type :admit-req :req-id "r1" :authenticated-sender pk-nexus
                      :op :sci-eval :now-ms (+ t0 1000) :req-ts-ms t0
                      :expr "passphrase=super-secret-xyz (repl/epoch)"})
          ;; Stale timestamp outside replay window must fail closed
          [st3 fx3] (peer-rpc/reduce-peer-rpc-server
                     st2
                     {:type :admit-req :req-id "r2" :authenticated-sender pk-nexus
                      :op :sci-eval :now-ms (+ t0 2000) :req-ts-ms (- t0 600000)})
          ;; Second valid request within 1 min succeeds; third hits rate limit
          [st4 fx4] (peer-rpc/reduce-peer-rpc-server
                     st3
                     {:type :admit-req :req-id "r3" :authenticated-sender pk-nexus
                      :op :peer-diag :now-ms (+ t0 3000) :req-ts-ms (+ t0 3000)})
          [st5 fx5] (peer-rpc/reduce-peer-rpc-server
                     st4
                     {:type :admit-req :req-id "r4" :authenticated-sender pk-nexus
                      :op :peer-diag :now-ms (+ t0 4000) :req-ts-ms (+ t0 4000)})
          replay-audit (second fx2)]
      (is (= :execute-peer-rpc (:effect (first fx1))))
      (is (= :peer-rpc-replay-detected (:reason (first fx2))))
      (is (= :audit (:effect replay-audit)))
      (is (string? (get-in replay-audit [:record :expr-sha256])))
      (is (not (str/includes? (str (get-in replay-audit [:record :expr-preview])) "super-secret-xyz")))
      (is (= :peer-rpc-stale-timestamp (:reason (first fx3))))
      (is (= :execute-peer-rpc (:effect (first fx4))))
      (is (= :peer-rpc-rate-limited (:reason (first fx5))))
      (is (= 2 (get-in st5 [:diagnostics :allowed])))
      (is (= 2 (get-in st5 [:diagnostics :replayed])))
      (is (= 1 (get-in st5 [:diagnostics :rate-limited])))))

  (testing "Ephemeral grant-peer with TTL auto-expires and revoke-peer removes immediately"
    (let [st0 (peer-rpc/init-peer-rpc-server-state)
          t0 1797754000000
          [st1 _] (peer-rpc/reduce-peer-rpc-server
                   st0 {:type :grant-peer :peer pk-nexus :allow #{:sci-eval}
                        :sci-tier :browser-diag :ttl-ms 60000 :now-ms t0})
          [_ fx-ok] (peer-rpc/reduce-peer-rpc-server
                     st1 {:type :admit-req :req-id "g1" :authenticated-sender pk-nexus
                          :op :sci-eval :now-ms (+ t0 5000)})
          [_ fx-exp] (peer-rpc/reduce-peer-rpc-server
                      st1 {:type :admit-req :req-id "g2" :authenticated-sender pk-nexus
                           :op :sci-eval :now-ms (+ t0 61000)})
          [st2 _] (peer-rpc/reduce-peer-rpc-server st1 {:type :revoke-peer :peer pk-nexus})
          [_ fx-rev] (peer-rpc/reduce-peer-rpc-server
                      st2 {:type :admit-req :req-id "g3" :authenticated-sender pk-nexus
                           :op :sci-eval :now-ms (+ t0 6000)})]
      (is (= :execute-peer-rpc (:effect (first fx-ok))))
      (is (= :peer-rpc-grant-expired (:reason (first fx-exp))))
      (is (= :peer-rpc-op-denied (:reason (first fx-rev)))))))

(deftest closed-devops-admin-parameter-allowlists-test
  (testing "Closed :devops-admin validator rejects arbitrary services/packages/missing idempotency keys"
    (is (false? (:ok? (peer-rpc/validate-devops-admin-op {:verb :service-restart :service "sshd" :idempotency-key "k1"}))))
    (is (false? (:ok? (peer-rpc/validate-devops-admin-op {:verb :service-restart :service "bitecho-infra"}))))
    (let [r-ok (peer-rpc/validate-devops-admin-op {:verb :service-restart :service "bitecho-infra" :idempotency-key "k1"})]
      (is (true? (:ok? r-ok)))
      (is (= ["/sbin/rc-service" "bitecho-infra" "restart"] (:argv r-ok))))
    (let [r-dry (peer-rpc/validate-devops-admin-op {:verb :gentoo-emerge-update})]
      (is (true? (:ok? r-dry)))
      (is (true? (:dry-run? r-dry)))
      (is (= ["/usr/bin/emerge" "--pretend" "--update" "--deep" "--newuse" "@world"] (:argv r-dry))))
    (is (false? (:ok? (peer-rpc/validate-devops-admin-op {:verb :gentoo-emerge-update :dry-run? false}))))
    (is (false? (:ok? (peer-rpc/validate-devops-admin-op {:verb :gentoo-emerge-update :target "; rm -rf /"}))))))

(deftest sandboxed-sci-repl-tiers-non-termination-and-redaction-test
  (testing "Non-terminating and escape expressions fail closed statically without wedging (Axiom M1)"
    (doseq [evil ["(loop [] (recur))"
                  "(while true 1)"
                  "(doall (iterate inc 0))"
                  "(repeat 1)"
                  "(eval '(+ 1 2))"
                  "(js/eval \"1+1\")"
                  "(System/exit 1)"
                  "(def x 1)"
                  "(fn [x] x)"]]
      (let [r (puzzle-ops/eval-repl {:expr evil :tier :readonly :snapshot {:epoch 42}})]
        (is (false? (:ok? r)) (str "Expected rejection for: " evil))
        (is (= :sci-eval-forbidden-symbol (:error r)) (pr-str r)))))

  (testing "Immutable sanitized snapshot strips all secret material before SCI binding (Lumen M2)"
    (let [dirty-snap {:epoch 316999
                      :version "0.23.28"
                      :status {:connected true :finalized-epoch 316999}
                      :webrtc-stats {:open-peers 6}
                      :privkey-bytes "deadbeef"
                      :seed-hex "0123456789abcdef"
                      :kem-member-keys {:x25519-priv "secret-x25519" :mlkem768-dk "secret-mlkem"}
                      :ratchet {:root-key "secret-rk"}
                      :passphrase "my-pass"
                      :control-token "tok-123"}
          r-ro (puzzle-ops/eval-repl {:expr "{:ep (repl/epoch) :st (repl/status) :help (repl/help)}"
                                      :tier :readonly
                                      :snapshot dirty-snap})
          r-browser (puzzle-ops/eval-repl {:expr "(repl/webrtc-stats)"
                                           :tier :browser-diag
                                           :snapshot dirty-snap})
          r-ro-no-browser (puzzle-ops/eval-repl {:expr "(repl/webrtc-stats)"
                                                 :tier :readonly
                                                 :snapshot dirty-snap})
          r-step-cap (puzzle-ops/eval-repl {:expr "(vec (map (fn [_] (repl/epoch)) (range 20)))"
                                            :tier :readonly
                                            :snapshot dirty-snap
                                            :bounds {:max-steps 10}})]
      (is (true? (:ok? r-ro)) (pr-str r-ro))
      (is (= 316999 (get-in r-ro [:result :ep])))
      (is (not (str/includes? (:result-str r-ro) "secret-x25519")))
      (is (not (str/includes? (:result-str r-ro) "my-pass")))
      (is (true? (:ok? r-browser)))
      (is (= {:open-peers 6} (:result r-browser)))
      (is (false? (:ok? r-ro-no-browser)))
      ;; fn is statically rejected too
      (is (false? (:ok? r-step-cap)))))

  (testing "Runtime host-fn fuel counter enforces :max-steps cleanly"
    (let [expr (str "[" (str/join " " (repeat 15 "(repl/epoch)")) "]")
          r (sci-repl/eval-repl {:expr expr :tier :readonly :snapshot {:epoch 7} :bounds {:max-steps 10}})]
      (is (false? (:ok? r)))
      (is (= :sci-eval-step-limit (:error r)))))

  (testing "Unloaded SCI REPL runtime fails closed with :sci-runtime-not-loaded"
    (let [saved @puzzle-ops/sci-runtime-atom]
      (try
        (reset! puzzle-ops/sci-runtime-atom nil)
        (binding [puzzle-ops/*disable-auto-clj-sci* true]
          (let [r (puzzle-ops/eval-repl {:expr "(repl/epoch)" :tier :readonly :snapshot {:epoch 1}})]
            (is (false? (:ok? r)))
            (is (= :sci-runtime-not-loaded (:error r)))))
        (finally
          (reset! puzzle-ops/sci-runtime-atom saved)))))

  (testing "PR 2 M1 hardening: core loop/range/seq-forcing constructs rejected at AST validation"
    (doseq [expr ["(dotimes [i 100] i)"
                  "(doseq [x (range 100)] (+ x 1))"
                  "(dorun (range 100))"
                  "(doall (range 100))"
                  "(lazy-seq (cons 1 nil))"
                  "(for [x [1 2 3]] (* x x))"
                  "(letfn [(f [n] (f n))] (f 1))"
                  "(range 1000000000)"
                  "(reductions + [1 2 3])"
                  "(tree-seq coll? seq [[1]])"]]
      (let [r (sci-repl/eval-repl {:expr expr :tier :readonly :snapshot {:epoch 1}})]
        (is (false? (:ok? r)) (str "Must reject: " expr))
        (is (= :sci-eval-forbidden-symbol (:error r)) (str "Expected forbidden-symbol for: " expr)))))

  (testing "PR 2 Lumen L1: bare :token and \"token\" keys stripped from snapshots"
    (let [clean (peer-rpc/sanitize-repl-snapshot {:token "ctrl-secret-1"
                                                  "token" "ctrl-secret-2"
                                                  :control-token "ctrl-secret-3"
                                                  :status {:ok true :token "nested-secret"}})]
      (is (not (contains? clean :token)))
      (is (not (contains? clean "token")))
      (is (not (contains? clean :control-token)))
      (is (not (contains? (:status clean) :token)))
      (is (= {:ok true} (:status clean)))))

  (testing "PR 2 Lumen L2: stale-ts, replayed, and rate-limited audits preserve app-origin & capability-scope"
    (let [st0 (-> (peer-rpc/init-peer-rpc-server-state {:max-rate-peers 16})
                  (peer-rpc/reduce-peer-rpc-server {:type :grant-peer
                                                    :peer "aa11"
                                                    :allow #{:status}
                                                    :rate-limit {:max-per-min 1}})
                  first)
          base-ev {:type :admit-req
                   :authenticated-sender "aa11"
                   :op :status
                   :now-ms 1000000
                   :app-origin "https://app.bitecho.org"
                   :capability-scope "diag:read"}
          [_ fx-stale] (peer-rpc/reduce-peer-rpc-server st0 (assoc base-ev :req-id "r-stale" :req-ts-ms 1))
          stale-audit (some #(when (= :audit (:effect %)) (:record %)) fx-stale)
          [st1 _] (peer-rpc/reduce-peer-rpc-server st0 (assoc base-ev :req-id "r-ok" :req-ts-ms 1000000))
          [_ fx-rep] (peer-rpc/reduce-peer-rpc-server st1 (assoc base-ev :req-id "r-ok" :req-ts-ms 1000000))
          rep-audit (some #(when (= :audit (:effect %)) (:record %)) fx-rep)
          [_ fx-rl] (peer-rpc/reduce-peer-rpc-server st1 (assoc base-ev :req-id "r-rl" :req-ts-ms 1000000))
          rl-audit (some #(when (= :audit (:effect %)) (:record %)) fx-rl)]
      (doseq [rec [stale-audit rep-audit rl-audit]]
        (is (= "https://app.bitecho.org" (:app-origin rec)))
        (is (= "diag:read" (:capability-scope rec))))))

  (testing "PR 2 Axiom L1: durable devops-admin idempotency-key dedup survives seen-req-ids eviction"
    (let [st0 (peer-rpc/init-peer-rpc-server-state {:max-seen-req-ids 2 :max-devops-idempotency 64})
          [st1 r1] (peer-rpc/check-and-record-devops-idempotency st0 "idem-svc-restart-1" :service-restart 1000)
          [_ r2] (peer-rpc/check-and-record-devops-idempotency st1 "idem-svc-restart-1" :service-restart 2000)]
      (is (true? (:ok? r1)))
      (is (false? (:ok? r2)))
      (is (= :devops-admin-idempotency-replay (:error r2)))))

  (testing "PR 2 Axiom L2: host-op log-tail oversized output is bounded before redaction"
    (let [big-log (apply str (repeat 2000 "token=SUPERSECRET1234567890 line-of-log-output "))
          r (sci-repl/eval-repl {:expr "(repl/log-tail 50)"
                                 :tier :devops-ro
                                 :snapshot {}
                                 :bounds {:max-output-bytes 1024}
                                 :host-ops {:log-tail (fn [_n] big-log)}})]
      (is (true? (:ok? r)))
      (is (<= (count (:result-str r)) 1024))
      (is (not (clojure.string/includes? (:result-str r) "SUPERSECRET1234567890")))))

  (testing "PR 2 wire framing: BPR1 encode/decode round-trips peer-rpc frames and ignores normal chat text"
    (let [req {:bitecho/type :peer-rpc-req :req-id "req-1" :op :status :ts-ms 12345}
          wire (peer-rpc/encode-peer-rpc-frame req)
          decoded (peer-rpc/decode-peer-rpc-frame wire)]
      (is (string? wire))
      (is (clojure.string/starts-with? wire "BPR1:"))
      (is (= req decoded))
      (is (nil? (peer-rpc/decode-peer-rpc-frame "Hello normal chat message!")))
      (is (nil? (peer-rpc/decode-peer-rpc-frame "BPR1:{:not-a-valid-type true}")))))

  (testing "Gate HH-4a (V-HH4-4): SCI REPL :classes {} lockdown and expanded :deny symbols"
    (doseq [expr ["(System/exit 1)"
                  "(java.lang.Runtime/getRuntime)"
                  "(js/process.exit 1)"
                  "(fn* [x] x)"
                  "(future 1)"
                  "(agent 0)"
                  "(pmap inc [1 2])"
                  "(pcalls (fn [] 1))"
                  "(pvalues 1 2)"
                  "(re-find #\"a\" \"abc\")"
                  "(re-matches #\"a\" \"a\")"
                  "(re-seq #\"a\" \"aaa\")"
                  "(re-pattern \"a\")"
                  "(apply + [1 2])"
                  "(comp inc inc)"
                  "(partial + 1)"
                  "(memoize inc)"
                  "(delay 1)"
                  "(force 1)"
                  "(bigint 1)"
                  "(bigdec 1)"
                  "(read-string \"1\")"
                  "(volatile! 1)"
                  "(vswap! x inc)"]]
      (let [r (sci-repl/eval-repl {:expr expr :tier :readonly :snapshot {:epoch 1}})]
        (is (false? (:ok? r)) (str "V-HH4-4 must reject: " expr))))))
