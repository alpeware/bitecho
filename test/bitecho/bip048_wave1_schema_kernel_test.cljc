(ns bitecho.bip048-wave1-schema-kernel-test
  "BIP-048 Wave 1 Strict-TDD verification suite (SC-1..SC-5, SC-4a, SC-4b):
   - :w1/unknown-cli-flag-rejected (SC-2 strict local ingress vs open-world :wire)
   - :w1/stale-generation-central-fence (SC-3 stale + missing-generation fencing)
   - :w1/diagnose-conservation-shape (SC-3 :dropped == sum(vals(:causes)))
   - :w1/fx-persist-secret-redaction-and-crypto-event (SC-4a closed secret rejection + typed crypto events)
   - SC-4b pure persist reducer model-based test.check command sequences
   - SC-1 static CI zero-atom purity check on bitecho.schema and bitecho.kernel."
  (:require [bitecho.kernel :as kernel]
            [bitecho.light-node.args :as ln-args]
            [bitecho.light-node.cli :as cli]
            #?(:clj [bitecho.main :as main])
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(def ^:private sample-cid
  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")

(deftest w1-unknown-cli-flag-rejected-and-wire-open-world-test
  (testing ":w1/unknown-cli-flag-rejected (SC-2): strict fail-closed on :cli/:rpc/:mcp/missing ingress, open-world on versioned :wire"
    (let [st0 (kernel/init-kernel-state)
          cli-ev {:op :storage/get
                  :ingress :cli
                  :genesis-cid sample-genesis-cid
                  :cid sample-cid
                  :unknown-test-flag "foo"}
          rpc-ev (assoc cli-ev :ingress :rpc)
          missing-ingress-ev (dissoc cli-ev :ingress)
          wire-ev {:op :storage/get
                   :ingress :wire
                   :schema-version 1
                   :genesis-cid sample-genesis-cid
                   :cid sample-cid
                   :future-optional-field "v2-ext"}
          r-cli (kernel/step st0 [cli-ev])
          r-rpc (kernel/step st0 [rpc-ev])
          r-miss (kernel/step st0 [missing-ingress-ev])
          r-wire (kernel/step st0 [wire-ev])
          diag-cli (first (:effects r-cli))
          diag-wire (first (filter #(= :unknown-wire-keys (:code %)) (:effects r-wire)))]
      (is (= :fx/diagnose (:fx/type diag-cli)))
      (is (= :unknown-cli-flag (:code diag-cli)))
      (is (some #{:unknown-test-flag} (:flags diag-cli)))
      ;; Prism seq 28: self-correcting valid-flags hints included
      (is (seq (:valid-flags diag-cli)))
      (is (= 1 (get-in r-cli [:state :diagnostics :dropped])))
      (is (= :unknown-cli-flag (:code (first (:effects r-rpc)))))
      (is (= :unknown-cli-flag (:code (first (:effects r-miss)))))
      ;; Open-world wire keeps unknown key in :excess, emits info diagnostic, does NOT drop
      (is (= :info (:severity diag-wire)))
      (is (= [:future-optional-field] (:keys diag-wire)))
      (is (= 0 (get-in r-wire [:state :diagnostics :dropped])))))

  (testing "Legacy CLI alias table maps legacy verbs onto canonical verb-registry with counted :legacy-verb-used"
    (let [resolved (schema/resolve-cli-verb "artifact-get")]
      (is (= :storage/get (:op resolved)))
      (is (true? (:legacy-alias? resolved))))
    (let [inv (schema/derive-cli-flag-inventory)]
      (is (contains? inv "put"))
      (is (contains? inv "get"))
      (is (contains? inv "send"))
      (is (contains? inv "status")))))

(deftest w1-stale-generation-central-fence-test
  (testing ":w1/stale-generation-central-fence (SC-3): drops gen < cur pre-dispatch and fails closed on missing :generation on async completions"
    (let [st0 (-> (kernel/init-kernel-state)
                  (assoc-in [:ephemeral :kernel/generations [sample-genesis-cid :conn]] 5))
          stale-ev {:op :node/status
                    :ingress :cli
                    :genesis-cid sample-genesis-cid
                    :scope :conn
                    :generation 4}
          missing-gen-ev {:op :crypto/done
                          :ingress :shell
                          :genesis-cid sample-genesis-cid
                          :scope :conn
                          :req-id "sig-1"
                          :result {:ok? true}}
          r-stale (kernel/step st0 [stale-ev])
          r-miss (kernel/step st0 [missing-gen-ev])]
      (is (= :stale-generation-ignored (:code (first (:effects r-stale)))))
      (is (= 1 (get-in r-stale [:state :diagnostics :dropped])))
      (is (= 1 (get-in r-stale [:state :diagnostics :causes :stale-generation-ignored])))
      (is (= :missing-generation (:code (first (:effects r-miss)))))
      (is (= 1 (get-in r-miss [:state :diagnostics :dropped])))
      (is (= 1 (get-in r-miss [:state :diagnostics :causes :missing-generation]))))))

(deftest w1-fx-persist-secret-redaction-and-crypto-event-test
  (testing ":w1/fx-persist-secret-redaction-and-crypto-event (SC-4a): rejects secret keys on :fx/persist fail-closed and dispatches typed :crypto/done / :crypto/failed events"
    (let [st0 (kernel/init-kernel-state)
          bad-persist {:op :persist/save
                       :ingress :shell
                       :genesis-cid sample-genesis-cid
                       :scope :persist
                       :generation 0
                       :payload {:durable {:epoch 100 :epoch-master-key "SECRET"}}}
          bad-nested {:op :persist/save
                      :ingress :shell
                      :genesis-cid sample-genesis-cid
                      :scope :persist
                      :generation 0
                      :payload {:durable {:nested {:mlkem768-dk "SECRET"}}}}
          ok-persist {:op :persist/save
                      :ingress :shell
                      :genesis-cid sample-genesis-cid
                      :scope :persist
                      :generation 0
                      :payload {:durable {:epoch 100 :keybox-known-epochs {"chat/a" {:key-epoch 2}}}}}
          crypto-ok {:op :crypto/done
                     :ingress :shell
                     :genesis-cid sample-genesis-cid
                     :scope :crypto
                     :generation 0
                     :req-id "req-1"
                     :result {:sig-hex "abcd"}}
          crypto-fail {:op :crypto/failed
                       :ingress :shell
                       :genesis-cid sample-genesis-cid
                       :scope :crypto
                       :generation 0
                       :req-id "req-2"
                       :error :hardware-locked}
          r-bad (kernel/step st0 [bad-persist])
          r-nested (kernel/step st0 [bad-nested])
          r-ok (kernel/step st0 [ok-persist])
          r-cok (kernel/step st0 [crypto-ok])
          r-cfail (kernel/step st0 [crypto-fail])]
      (is (= :secret-persist-rejected (:code (first (:effects r-bad)))))
      (is (= 1 (get-in r-bad [:state :diagnostics :dropped])))
      (is (= :secret-persist-rejected (:code (first (:effects r-nested)))))
      (is (some #(= :fx/persist (:fx/type %)) (:effects r-ok)))
      (is (= 0 (get-in r-ok [:state :diagnostics :dropped])))
      (is (= {:sig-hex "abcd"} (get-in r-cok [:state :ephemeral :crypto-results "req-1"])))
      (is (= :crypto-failed (:code (first (:effects r-cfail)))))
      (is (= 1 (get-in r-cfail [:state :diagnostics :dropped]))))))

(deftest w1-diagnose-conservation-generative-prop-test
  (testing ":w1/diagnose-conservation-shape (SC-3): :dropped == sum(vals(:causes)) holds under 50-trial generative fuzzing"
    (let [ev-gen (gen/one-of
                  [(gen/return {:op :unknown/verb :ingress :cli :genesis-cid sample-genesis-cid})
                   (gen/return {:op :storage/get :ingress :cli :genesis-cid sample-genesis-cid :cid sample-cid :bogus 1})
                   (gen/return {:op :storage/get :ingress :cli :genesis-cid "not-a-cid" :cid sample-cid})
                   (gen/return {:op :node/status :ingress :cli :genesis-cid sample-genesis-cid :scope :conn :generation 1})
                   (gen/return {:op :crypto/done :ingress :shell :genesis-cid sample-genesis-cid :scope :conn :req-id "x" :result {}})
                   (gen/return {:op :persist/save :ingress :shell :genesis-cid sample-genesis-cid :scope :persist :generation 5 :payload {:durable {:seed-bytes "leak"}}})
                   (gen/return {:op :storage/get :ingress :wire :schema-version 1 :genesis-cid sample-genesis-cid :cid sample-cid :extra-v2 true})
                   (gen/return {:op :node/status :ingress :cli :genesis-cid sample-genesis-cid :scope :conn :generation 5})])
          res (tc/quick-check
               50
               (prop/for-all [evs (gen/vector ev-gen 1 20)]
                             (let [st0 (-> (kernel/init-kernel-state)
                                           (assoc-in [:ephemeral :kernel/generations [sample-genesis-cid :conn]] 5))
                                   {:keys [state]} (kernel/step st0 evs)
                                   diag (:diagnostics state)
                                   dropped (long (or (:dropped diag) 0))
                                   causes-sum (reduce + 0 (vals (:causes diag)))]
                               (= dropped causes-sum)))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest sc4b-persist-reducer-command-sequence-prop-test
  (testing "SC-4b pure persist reducer: <=1 persist in flight, coalesced :queued, :saved releases pending-sends <= seq, :failed rolls back :durable := :committed + gen++ + stale callback fence (60 seeded trials)"
    (let [cmd-gen (gen/one-of
                   [(gen/fmap (fn [[ep send-id]] {:cmd :request :durable {:epoch ep} :send {:id send-id}})
                              (gen/tuple (gen/choose 1 1000) (gen/choose 1 100)))
                    (gen/return {:cmd :saved-current})
                    (gen/return {:cmd :failed-current})
                    (gen/fmap (fn [stale-delta] {:cmd :saved-stale :delta stale-delta}) (gen/choose 1 3))
                    (gen/fmap (fn [bad-seq] {:cmd :saved-unmatched-seq :seq bad-seq}) (gen/choose 900 999))])
          res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector cmd-gen 1 30)]
                             (loop [pconn (kernel/init-persist-conn {:epoch 0})
                                    rem-cmds cmds]
                               (if (empty? rem-cmds)
                                 (let [d (:diagnostics pconn)]
                                   (and (= (:dropped d) (reduce + 0 (vals (:causes d))))
                                        (or (nil? (:in-flight pconn))
                                            (map? (:in-flight pconn)))))
                                 (let [c (first rem-cmds)
                                       ev (case (:cmd c)
                                            :request {:op :persist/request
                                                      :durable (:durable c)
                                                      :pending-send (:send c)}
                                            :saved-current {:op :persist/saved
                                                            :generation (:gen pconn)
                                                            :seq (or (get-in pconn [:in-flight :seq]) (:seq pconn))}
                                            :failed-current {:op :persist/failed
                                                             :generation (:gen pconn)
                                                             :seq (or (get-in pconn [:in-flight :seq]) (:seq pconn))
                                                             :error :disk-full}
                                            :saved-stale {:op :persist/saved
                                                          :generation (max 0 (- (:gen pconn) (:delta c)))
                                                          :seq (:seq pconn)}
                                            :saved-unmatched-seq {:op :persist/saved
                                                                  :generation (:gen pconn)
                                                                  :seq (:seq c)})
                                       [pconn' fx] (kernel/transition-persist pconn ev)
                                       save-fx (filter #(= :fx/persist (:fx/type %)) fx)
                                       release-fx (filter #(= :fx/release-sends (:fx/type %)) fx)
                                       inv-ok? (and
                                                ;; Never more than 1 persist effect dispatched at once
                                                (<= (count save-fx) 1)
                                                ;; On :failed-current with active in-flight, :durable rolls back to :committed and gen increments
                                                (if (and (= :failed-current (:cmd c)) (:in-flight pconn))
                                                  (and (= (:durable pconn') (:committed pconn'))
                                                       (> (:gen pconn') (:gen pconn))
                                                       (empty? release-fx))
                                                  true)
                                                ;; Released sends never exceed committed seq
                                                (every? #(<= (long (:seq %)) (long (:committed-seq pconn')))
                                                        (mapcat :sends release-fx))
                                                ;; Diagnostic conservation holds at every step
                                                (= (get-in pconn' [:diagnostics :dropped])
                                                   (reduce + 0 (vals (get-in pconn' [:diagnostics :causes])))))]
                                   (if-not inv-ok?
                                     false
                                     (recur pconn' (rest rem-cmds)))))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

#?(:clj
   (deftest sc1-zero-atom-purity-ci-gate-test
     (testing "SC-1 CI gate: src/bitecho/schema.cljc and src/bitecho/kernel.cljc have 0 atoms, 0 wall-clock calls, and 0 unseeded rand calls"
       (doseq [path ["src/bitecho/schema.cljc" "src/bitecho/kernel.cljc"]]
         (let [src (slurp path)]
           (is (not (re-find #"\(\s*atom\b|\(\s*swap!\b|\(\s*reset!\b" src)) (str path " must have 0 atoms"))
           (is (not (re-find #"System/currentTimeMillis|js/Date\.now|\.now\s+js/Date" src)) (str path " must have 0 wall-clock calls"))
           (is (not (re-find #"\(\s*rand\b|\(\s*rand-int\b|\(\s*rand-nth\b" src)) (str path " must have 0 unseeded rand calls")))))))

(deftest w1-p2-persist-non-integer-seq-m1-test
  (testing "Lumen M1 (Wave 1 Patch 2): non-integer :seq (nil, string, keyword, bool, map) on :persist/saved & :persist/failed returns counted :unmatched-persist-seq identically on JVM & CLJS (zero NPE/CCE)"
    (let [res (tc/quick-check
               30
               (prop/for-all [bad-seq (gen/elements [nil "1" :one true false {} [] 1.5])
                              ev-op (gen/elements [:persist/saved :persist/failed])]
                             (let [p0 (kernel/init-persist-conn {:epoch 1})
                                   [p1 _] (kernel/transition-persist p0 {:op :persist/request :durable {:epoch 2}})
                                   [p2 fx] (kernel/transition-persist p1 {:op ev-op :generation (:gen p1) :seq bad-seq})]
                               (and (= 1 (count fx))
                                    (= :fx/diagnose (:fx/type (first fx)))
                                    (= :unmatched-persist-seq (:code (first fx)))
                                    (= 1 (get-in p2 [:diagnostics :causes :unmatched-persist-seq]))
                                    (= (:in-flight p1) (:in-flight p2)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w1-p2-strict-cli-flag-conformance-test
  (testing "BIP-048 Wave 1 Patch 2 (SC-2): unknown CLI flags fail closed with :unknown-cli-flag and self-correcting :valid-flags hints across get/status/put/send/broadcast/wait, while valid flags and flag values pass"
    (let [res (tc/quick-check
               30
               (prop/for-all [verb (gen/elements ["get" "status" "put" "send" "broadcast" "wait"])
                              suffix (gen/fmap #(apply str %) (gen/vector gen/char-alpha 4 10))]
                             (let [bad-flag (str "--unknown-test-" suffix)
                                   bad-res (cli/validate-ctl-flags verb ["--state-dir" "/tmp/x" bad-flag "val"])
                                   good-res (cli/validate-ctl-flags verb ["--state-dir" "/tmp/x" "--subnet" "bitecho.org/dev"])
                                   msg-val-res (cli/validate-ctl-flags "broadcast" ["--subnet" "chat/simon-nexus-axiom" "--message" "--not-a-flag"])]
                               (and (false? (:ok? bad-res))
                                    (= :unknown-cli-flag (:error bad-res))
                                    (= [bad-flag] (:unknown-flags bad-res))
                                    (vector? (:valid-flags bad-res))
                                    (seq (:valid-flags bad-res))
                                    (= (:valid-flags bad-res) (vec (sort (:valid-flags bad-res))))
                                    (true? (:ok? good-res))
                                    (true? (:ok? msg-val-res)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w1-p2-run-ctl-unknown-flag-fail-closed-test
  (testing "BIP-048 Wave 1 Patch 2: ln-shared/run-ctl! rejects `ctl get --unknown-test-flag foo` fail-closed with exit code 1 and :valid-flags before touching control.json or HTTP"
    (let [emitted (atom [])
          exit-code (atom nil)
          http-called? (atom false)]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/nonexistent-ctl-dir"
        :ctl-subverb "get"
        :ctl-args ["--unknown-test-flag" "foo"]}
       {:emit! (fn [p] (swap! emitted conj p))
        :finish! (fn [_r code] (reset! exit-code code))
        :control-exists? (fn [_] true)
        :read-control-json (fn [_] {"port" 9999 "token" "tok"})
        :build-cmd-map (fn [_ _] {"cmd" "get"})
        :http-post-ctl! (fn [& _] (reset! http-called? true))})
      (is (= 1 @exit-code))
      (is (false? @http-called?))
      (is (= 1 (count @emitted)))
      (is (false? (get (first @emitted) "ok")))
      (is (= "unknown-cli-flag" (get (first @emitted) "error")))
      (is (= ["--unknown-test-flag"] (get (first @emitted) "unknown_flags")))
      (is (seq (get (first @emitted) "valid_flags"))))))

;; =============================================================================
;; BIP-048 Wave 2: Strict CLI Conformance Parity (closes W1-P2 M1/L1/L2)
;; =============================================================================

(deftest w2-cli-verb-op-registry-consistency-test
  (testing "W2 L1: every op in schema/cli-verb->schema-op exists in schema/verb-registry, send/broadcast map to :stream/send, and :storage/get hints include --out"
    (is (every? #(contains? schema/verb-registry %) (vals schema/cli-verb->schema-op)))
    (is (= :stream/send (get schema/cli-verb->schema-op "send")))
    (is (= :stream/send (get schema/cli-verb->schema-op "broadcast")))
    (let [bad (cli/validate-ctl-flags "get" ["--bogus-flag"])]
      (is (false? (:ok? bad)))
      (is (some #{"--out"} (:valid-flags bad))))))

(deftest w2-single-dash-sentinel-and-valued-flags-prop-test
  (testing "W2 M1+L2: unknown single-dash flags fail closed; negative numbers, bare '-', and post-'--' tokens pass; numeric/port valued flags skip their value and --port is accepted"
    (let [res (tc/quick-check
               40
               (prop/for-all [verb (gen/elements ["get" "status" "put" "send" "broadcast" "wait"])
                              ch (gen/elements ["x" "z" "q" "k" "v"])
                              num-flag (gen/elements ["--timeout-ms" "--cap" "--limit" "--seq" "--burn" "--min-seq" "--port"])
                              n (gen/choose 1 50000)]
                             (let [bad-short (str "-" ch)
                                   r-short (cli/validate-ctl-flags verb [bad-short])
                                   r-neg (cli/validate-ctl-flags verb ["--seq" (str "-" n)])
                                   r-dash (cli/validate-ctl-flags verb ["-"])
                                   r-sentinel (cli/validate-ctl-flags verb ["--subnet" "bitecho.org/dev" "--" "--not-a-flag" bad-short])
                                   r-num (cli/validate-ctl-flags verb [num-flag (str n)])
                                   r-num-neg (cli/validate-ctl-flags verb [num-flag (str "-" n)])]
                               (and (false? (:ok? r-short))
                                    (= :unknown-cli-flag (:error r-short))
                                    (= [bad-short] (:unknown-flags r-short))
                                    (true? (:ok? r-neg))
                                    (true? (:ok? r-dash))
                                    (true? (:ok? r-sentinel))
                                    (true? (:ok? r-num))
                                    (true? (:ok? r-num-neg)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w2-extract-flag-equals-and-sentinel-prop-test
  (testing "W2 M1: downstream cli/build-cmd-map honors --flag=val and stops flag extraction at '--' sentinel"
    (let [res (tc/quick-check
               30
               (prop/for-all [sub (gen/elements ["bitecho.org/dev" "chat/simon-nexus-axiom" "bitecho.org/ops"])
                              path (gen/elements ["patches/a.patch" "plans/tracker/a.edn"])]
                             (let [m-eq (cli/build-cmd-map "get" [(str "--subnet=" sub) (str "--path=" path)])
                                   m-sent (cli/build-cmd-map "artifact-get" ["--subnet" sub "--" "--path" path])]
                               (and (= sub (get m-eq "subnet_id"))
                                    (= path (get m-eq "path"))
                                    (= sub (get m-sent "subnet_id"))
                                    (nil? (get m-sent "path")))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w2-pre-subverb-and-one-shot-fail-closed-test
  (testing "W2 M1: pre-subverb unknown flags on ctl and unknown flags on run-one-shot! fail closed with exit 1 before I/O"
    (let [parsed-ctl-pre (ln-args/parse-light-node-args
                          ["ctl" "--unknown-pre" "get" "--cid" sample-cid]
                          {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})
          parsed-before-ctl (ln-args/parse-light-node-args
                             ["--unknown-before-ctl" "ctl" "status"]
                             {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})
          parsed-oneshot (ln-args/parse-light-node-args
                          ["get" "--unknown-oneshot" "foo"]
                          {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})]
      (is (= ["--unknown-pre"] (:ctl-pre-args parsed-ctl-pre)))
      (is (= ["--unknown-before-ctl"] (:ctl-pre-args parsed-before-ctl)))
      (is (= ["--unknown-oneshot" "foo"] (:cli-args parsed-oneshot)))
      ;; run-ctl! rejects pre-subverb unknown flag before control.json / HTTP
      (let [emitted (atom [])
            exit-code (atom nil)
            http-called? (atom false)]
        (ln-shared/run-ctl!
         (assoc parsed-ctl-pre :state-dir "/tmp/nonexistent-w2-ctl")
         {:emit! (fn [p] (swap! emitted conj p))
          :finish! (fn [_r code] (reset! exit-code code))
          :control-exists? (fn [_] true)
          :read-control-json (fn [_] {"port" 9999 "token" "tok"})
          :build-cmd-map (fn [_ _] {"cmd" "get"})
          :http-post-ctl! (fn [& _] (reset! http-called? true))})
        (is (= 1 @exit-code))
        (is (false? @http-called?))
        (is (= "unknown-cli-flag" (get (first @emitted) "error")))
        (is (= ["--unknown-pre"] (get (first @emitted) "unknown_flags"))))
      ;; run-one-shot! rejects unknown flag before try-delegate! / hydration
      (let [emitted (atom [])
            exit-code (atom nil)
            delegated? (atom false)]
        (ln-shared/run-one-shot!
         (assoc parsed-oneshot :state-dir "/tmp/nonexistent-w2-os")
         {:emit! (fn [p] (swap! emitted conj p))
          :finish-exit! (fn [_r code] (reset! exit-code code))
          :try-delegate! (fn [& _] (reset! delegated? true))})
        (is (= 1 @exit-code))
        (is (false? @delegated?))
        (is (= "unknown-cli-flag" (get (first @emitted) "error")))
        (is (= ["--unknown-oneshot"] (get (first @emitted) "unknown_flags")))))))

(deftest w2-serve-mcp-wait-daemon-strict-cli-prop-test
  (testing "W2 M1 (pre-light-node-roll): unknown flags on serve, mcp, wait --events-out, and daemon modes fail closed with :mode :invalid-cli-flags before binding sockets or disk I/O"
    (let [res (tc/quick-check
               40
               (prop/for-all [mode-argv (gen/elements [["serve" "--require-pqc"]
                                                       ["mcp"]
                                                       ["wait" "--events-out" "/tmp/w2-events.jsonl" "--timeout-ms" "1000"]
                                                       ["serve" "--daemon"]])
                              suffix (gen/fmap #(apply str %) (gen/vector gen/char-alpha 4 10))
                              pre? gen/boolean]
                             (let [bad-flag (str "--typo-" suffix)
                                   argv (if pre?
                                          (into [bad-flag] mode-argv)
                                          (conj mode-argv bad-flag))
                                   p-bad (ln-args/parse-light-node-args
                                          argv
                                          {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "get"})
                                   p-ok (ln-args/parse-light-node-args
                                         mode-argv
                                         {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "get"})]
                               (and (= :invalid-cli-flags (:mode p-bad))
                                    (= "unknown-cli-flag" (get-in p-bad [:cli-flag-error "error"]))
                                    (= [bad-flag] (get-in p-bad [:cli-flag-error "unknown_flags"]))
                                    (not= :invalid-cli-flags (:mode p-ok)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w2-args-extract-equals-sentinel-and-leading-short-flag-test
  (testing "W2 L1+L2: args/extract-flag-value honors --flag=val and '--' sentinel, leading '-x' before ctl lands in :ctl-pre-args, and scientific negatives pass"
    (is (= "/tmp/eq-dir" (ln-args/extract-flag-value ["--state-dir=/tmp/eq-dir" "status"] "--state-dir" nil)))
    (is (nil? (ln-args/extract-flag-value ["status" "--" "--state-dir" "/tmp/after-sentinel"] "--state-dir" nil)))
    (let [p-short-ctl (ln-args/parse-light-node-args
                       ["-x" "ctl" "status"]
                       {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})]
      (is (= :ctl (:mode p-short-ctl)))
      (is (= ["-x"] (:ctl-pre-args p-short-ctl))))
    (is (true? (:ok? (cli/validate-ctl-flags "status" ["--seq" "-1e5" "--amount" "-3.14e-2"]))))
    #?(:clj
       (let [shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
             jvm-src (slurp "src/bitecho/shell/light_node.clj")
             node-src (slurp "src/bitecho/node_main.cljs")]
         (is (str/includes? shared-src ":invalid-cli-flags"))
         (is (str/includes? jvm-src "ln-shared/run-light-node-cli!"))
         (is (str/includes? node-src "ln-shared/run-light-node-cli!"))))))

(deftest w2-p7-jvm-exit1-and-bool-sentinel-test
  (testing "W2 Patch 7 (Axiom M1 + Lumen L1): args/has-bool-flag? honors '--' sentinel and --flag=true/false, empty --state-dir= falls back to default, and JVM main exits 1 on unknown-cli-flag"
    (is (true? (ln-args/has-bool-flag? ["serve" "--require-pqc"] "--require-pqc")))
    (is (true? (ln-args/has-bool-flag? ["serve" "--require-pqc=true"] "--require-pqc")))
    (is (false? (ln-args/has-bool-flag? ["serve" "--require-pqc=false"] "--require-pqc")))
    (is (false? (ln-args/has-bool-flag? ["serve" "--" "--require-pqc"] "--require-pqc")))
    (let [p-sent (ln-args/parse-light-node-args
                  ["serve" "--" "--require-pqc"]
                  {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})
          p-empty (ln-args/parse-light-node-args
                   ["get" "--state-dir="]
                   {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})]
      (is (not (:require-pqc? p-sent)))
      (is (= "/tmp/def" (:state-dir p-empty))))
    #?(:clj
       (let [bad-res (with-out-str (jvm-ln/run-light-node-cli! ["serve" "--require-pqcc"]))
             res-map (let [r (atom nil)]
                       (with-out-str (reset! r (jvm-ln/run-light-node-cli! ["serve" "--require-pqcc"])))
                       @r)]
         (is (str/includes? bad-res "unknown-cli-flag"))
         (is (= 1 (main/light-node-result->exit-code ["serve" "--require-pqcc"] res-map)))
         (is (= 1 (main/light-node-result->exit-code ["wait" "--events-out" "/tmp/e.jsonl"] {:ok? false})))
         (is (= 0 (main/light-node-result->exit-code ["get"] {"ok" true})))))))

(deftest w2-p10-strict-bool-values-last-wins-and-empty-flags-prop-test
  (testing "W2 Patch 10 (Axiom+Prism M1/L1/L2): bool flags strictly accept only true/false, last occurrence wins on duplicates, empty string flags fall back to nil/default, and JVM exit-code maps all ok=false errors to 1"
    (let [res (tc/quick-check
               40
               (prop/for-all [flag (gen/elements ["--autonomous" "--require-pqc" "--reset-network-state" "--auto-sync" "--relay-only"])
                              bad-val (gen/elements ["" "0" "1" "no" "off" "yes" "garbage" "tru" "fals"])
                              mode-argv (gen/elements [["serve"] ["mcp"] ["wait" "--events-out" "/tmp/e.jsonl"] ["ctl" "status"] ["get"]])]
                             (let [bad-tok (str flag "=" bad-val)
                                   argv-bad (conj mode-argv bad-tok)
                                   p-bad (ln-args/parse-light-node-args
                                          argv-bad
                                          {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})
                                   ;; Value-taking flag containing a bool-looking string must NOT trigger bool rejection
                                   v-ok (ln-args/validate-bool-flag-values "send" ["--message" bad-tok])
                                   ;; Post-sentinel token must NOT trigger bool rejection
                                   s-ok (ln-args/validate-bool-flag-values "serve" ["serve" "--" bad-tok])]
                               (and (false? (ln-args/has-bool-flag? argv-bad flag))
                                    (= :invalid-cli-flags (:mode p-bad))
                                    (= "invalid-bool-flag-value" (get-in p-bad [:cli-flag-error "error"]))
                                    (= [bad-tok] (get-in p-bad [:cli-flag-error "invalid_flags"]))
                                    (true? (:ok? v-ok))
                                    (true? (:ok? s-ok)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))
    ;; Last-wins duplicate precedence
    (is (true? (ln-args/has-bool-flag? ["serve" "--require-pqc=false" "--require-pqc"] "--require-pqc")))
    (is (true? (ln-args/has-bool-flag? ["serve" "--require-pqc=false" "--require-pqc=true"] "--require-pqc")))
    (is (false? (ln-args/has-bool-flag? ["serve" "--require-pqc" "--require-pqc=false"] "--require-pqc")))
    (is (false? (ln-args/has-bool-flag? ["serve" "--require-pqc=true" "--require-pqc=false"] "--require-pqc")))
    ;; Value-taking flag argument does not flip boolean flag
    (is (false? (ln-args/has-bool-flag? ["send" "--message" "--require-pqc"] "--require-pqc")))
    ;; L2: empty string flags do not leak "" downstream
    (let [p-empties (ln-args/parse-light-node-args
                     ["serve" "--pin-version=" "--principal-id=" "--sig-alg=" "--deploy-crl-url=" "--transport="]
                     {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})]
      (is (= :serve (:mode p-empties)))
      (is (nil? (:pin-version p-empties)))
      (is (nil? (:principal-id p-empties)))
      (is (nil? (:sig-alg p-empties)))
      (is (nil? (:deploy-crl-url p-empties)))
      (is (= :udp (:transport p-empties))))
    ;; L1: behavioral JVM run-light-node-cli! for invalid bool & other modes + generic ok=false exit 1
    #?(:clj
       (let [run-capture (fn [argv]
                           (let [r (atom nil)
                                 s (with-out-str (reset! r (jvm-ln/run-light-node-cli! argv)))]
                             {:out s :res @r}))
             bool-bad (run-capture ["serve" "--require-pqc=0"])
             mcp-bad (run-capture ["mcp" "--unknown-mcp-flag"])
             wait-bad (run-capture ["wait" "--events-out" "/tmp/e.jsonl" "--unknown-wait-flag"])]
         (is (str/includes? (:out bool-bad) "invalid-bool-flag-value"))
         (is (= 1 (main/light-node-result->exit-code ["serve" "--require-pqc=0"] (:res bool-bad))))
         (is (= 1 (main/light-node-result->exit-code ["mcp" "--unknown-mcp-flag"] (:res mcp-bad))))
         (is (= 1 (main/light-node-result->exit-code ["wait" "--events-out" "/tmp/e.jsonl" "--unknown-wait-flag"] (:res wait-bad))))
         (is (= 1 (main/light-node-result->exit-code ["get"] {"ok" false "error" "some-other-error"})))
         (is (= 1 (main/light-node-result->exit-code ["get"] {:ok? false})))))))

(deftest w25-sc4c-keystore-state-desync-and-tmp-guard-prop-test
  (testing "BIP-048 Wave 2.5 SC-4c: mismatched keystore/state principal or pubkey fails closed :keystore-state-desync; /tmp prohibited for validators/relays and warned for ephemeral light-nodes; Patch 10 L1/L2 case-typo bool & --proxy= handled"
    (let [res (tc/quick-check
               40
               (prop/for-all [p1 (gen/elements ["echp1aaa" "echp1bbb" "echp1ccc"])
                              p2 (gen/elements ["echp1ddd" "echp1eee" "echp1fff"])
                              tmp-dir (gen/elements ["/tmp" "/tmp/validator" "/var/tmp/node" "/dev/shm/state"])
                              safe-dir (gen/elements ["/var/lib/bitecho/ns1" "/home/user/.bitecho/light-node"])]
                             (let [ok-match (runtime/validate-cold-start-keystore-state
                                             {:keystore-principal p1 :state-principal p1})
                                   bad-desync (runtime/validate-cold-start-keystore-state
                                               {:keystore-principal p1 :state-principal p2})
                                   bad-missing (runtime/validate-cold-start-keystore-state
                                                {:keystore-principal nil :state-principal p1})
                                   val-tmp (runtime/validate-state-dir-durability
                                            {:node-role :validator :state-dir tmp-dir})
                                   rel-tmp (runtime/validate-state-dir-durability
                                            {:node-role :relay :state-dir tmp-dir})
                                   ln-tmp (runtime/validate-state-dir-durability
                                           {:node-role :light-node :state-dir tmp-dir})
                                   val-safe (runtime/validate-state-dir-durability
                                             {:node-role :validator :state-dir safe-dir})]
                               (and (true? (:ok? ok-match))
                                    (false? (:ok? bad-desync))
                                    (= :keystore-state-desync (:error bad-desync))
                                    (= :keystore-state-desync (get-in bad-desync [:diagnose :code]))
                                    (false? (:ok? bad-missing))
                                    (= :keystore-missing-for-state (:error bad-missing))
                                    (false? (:ok? val-tmp))
                                    (= :volatile-state-dir-prohibited (:error val-tmp))
                                    (false? (:ok? rel-tmp))
                                    (true? (:ok? ln-tmp))
                                    (= :ephemeral-tmp-state-dir (:warning ln-tmp))
                                    (true? (:ok? val-safe))
                                    (nil? (:warning val-safe)))))
               :seed 20261219)]
      (is (:pass? res) (pr-str res)))
    ;; Patch 10 L1/L2: case-typo'd bool flag fails closed in ctl/one-shot; --proxy= falls back to nil
    (let [p-case (ln-args/parse-light-node-args
                  ["ctl" "status" "--Autonomous=garbage"]
                  {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "status"})
          p-proxy (ln-args/parse-light-node-args
                   ["serve" "--proxy="]
                   {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "status"})]
      (is (= :invalid-cli-flags (:mode p-case)))
      (is (= "invalid-bool-flag-value" (get-in p-case [:cli-flag-error "error"])))
      (is (= :serve (:mode p-proxy)))
      (is (nil? (:proxy p-proxy))))
    ;; Wave 2.5 Patch 4 (Axiom seq 2616 + Prism seq 18 M1/L1/L2):
    ;; M1: partial/malformed bindings fail closed; pubkey mismatch fails closed
    (is (= :keystore-missing-for-state
           (:error (runtime/validate-cold-start-keystore-state
                    {:keystore-principal "echp1aaa" :keystore-pubkey nil
                     :state-principal "echp1aaa" :state-pubkey "pk-1"}))))
    (is (= :keystore-missing-for-state
           (:error (runtime/validate-cold-start-keystore-state
                    {:keystore-principal "echp1aaa" :state-pubkey "pk-1"}))))
    (is (= :malformed-state-binding
           (:error (runtime/validate-cold-start-keystore-state
                    {:keystore-principal "echp1aaa" :state-principal 12345}))))
    (is (= :malformed-state-binding
           (:error (runtime/validate-cold-start-keystore-state
                    {:keystore-principal "echp1aaa" :state-principal "   "}))))
    (is (= :keystore-state-desync
           (:error (runtime/validate-cold-start-keystore-state
                    {:keystore-principal "echp1aaa" :keystore-pubkey "pk-1"
                     :state-principal "echp1aaa" :state-pubkey "pk-2"}))))
    ;; L1: string/nil role normalization + /private/tmp, /run/user/*, relative tmp/, case variants
    (is (= :volatile-state-dir-prohibited
           (:error (runtime/validate-state-dir-durability {:node-role "validator" :state-dir "/TMP/node"}))))
    (is (= :volatile-state-dir-prohibited
           (:error (runtime/validate-state-dir-durability {:node-role nil :state-dir "/private/tmp/ns1"}))))
    (is (= :volatile-state-dir-prohibited
           (:error (runtime/validate-state-dir-durability {:node-role :validator :state-dir "tmp/node"}))))
    (is (= :volatile-state-dir-prohibited
           (:error (runtime/validate-state-dir-durability {:node-role :relay :state-dir "/run/user/1000/node"}))))
    (is (= :ephemeral-tmp-state-dir
           (:warning (runtime/validate-state-dir-durability {:node-role "light-node" :state-dir "/private/tmp/ln"}))))
    ;; L2: case-insensitive bool flag consistency
    (is (true? (ln-args/has-bool-flag? ["ctl" "status" "--Autonomous=true"] "--autonomous")))
    (is (false? (ln-args/has-bool-flag? ["ctl" "status" "--Autonomous=true" "--autonomous=false"] "--autonomous")))))
