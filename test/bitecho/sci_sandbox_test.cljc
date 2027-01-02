(ns bitecho.sci-sandbox-test
  "Unified generative & unit tests for `bitecho.sci.sandbox` + zero-SCI `bitecho.schema`
   boundary (`BIP-082-W2b` & `FEAT-BROWSER-BUNDLE-SCI-SPLIT`):
   - `prop-sci-sandbox-unified-fuel-and-ast-isolation`: proves `:max-steps` fuel exhaustion,
     AST forbidden-symbol rejection, secret redaction, and 0 wall-clock calls across puzzle
     evaluation, behavior-CID verification/execution, tiered REPL, and plugin evaluation.
   - Canonical AST content-addressing, tokenomic conservation, UOp/Oracle split, escrow B-P23-1
     bypass defense, unloaded-SCI fail-closed dispatch, and browser static-dependency isolation."
  (:require #?(:clj [bitecho.governance.integrity :as integrity])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.cap.witness :as witness]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.primitive.blob :as data]
            [bitecho.schema :as schema]
            [bitecho.sci.sandbox :as sandbox]
            [bitecho.state-machine :as sm]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

#?(:clj
   (defn- read-text-file
     [path]
     (with-open [r (io/reader (io/file path))]
       (str/join "\n" (line-seq r)))))

(defspec ^{:doc "Proves unified bitecho.sci.sandbox enforces :max-steps fuel exhaustion, AST forbidden-symbol rejection, secret redaction, and 0 wall-clock calls across puzzle, behavior-CID executor, tiered REPL, and plugin evaluation."}
  prop-sci-sandbox-unified-fuel-and-ast-isolation
  40
  (prop/for-all
   [step-budget (gen/choose 12 40)
    forbidden-form (gen/elements ["(eval '(+ 1 2))"
                                  "(resolve 'slurp)"
                                  "(requiring-resolve 'clojure.java.io/file)"
                                  "(System/exit 0)"
                                  "(loop [x 0] (recur (inc x)))"
                                  "(def leaked 1)"
                                  "(slurp \"/etc/passwd\")"])
    secret-hex (gen/fmap #(apply str (repeat 96 %)) (gen/elements ["a" "b" "c" "f"]))
    tier (gen/elements [:readonly :browser-diag :devops-ro :devops-admin])
    t0 (gen/choose 1000 50000)
    dt (gen/choose 1 25)]
   (let [env {:amount 500 :receiver "alice" :payer "bob"}
         expensive-src "(reduce + 0 (range 600))"
         exp-cid (schema/puzzle-cid expensive-src)
         repl-expensive (str "(do " (str/join " " (repeat 55 "(repl/status)")) ")")
         plug-expensive "(defn handle [ctx payload] {:ok? true :data {:v (mapv inc (get payload :nums []))}})"
         ;; 1. Fuel exhaustion across puzzle, behavior-CID executor, REPL, and plugin
         puz-fuel (schema/eval-puzzle expensive-src {} env {:max-steps step-budget})
         exec-req (schema/make-exec-request {:behavior-cid exp-cid
                                             :behavior-source expensive-src
                                             :message {}
                                             :env env
                                             :fuel-budget step-budget})
         cid-check (sandbox/verify-behavior-cid exp-cid expensive-src)
         cid-bad (sandbox/verify-behavior-cid (apply str (repeat 64 "0")) expensive-src)
         exec-fuel (schema/execute-sci-puzzle exec-req)
         repl-fuel (schema/eval-repl {:tier tier
                                      :expr repl-expensive
                                      :bounds {:max-steps step-budget}
                                      :snapshot {:status {:subnet-id "bitecho.org/test"}}})
         plug-fuel (sandbox/eval-plugin-invocation
                    {:source plug-expensive
                     :handler-symbol "handle"
                     :payload {:nums (vec (range 45))}
                     :bounds {:max-steps step-budget :max-output-bytes 4096}})
         ;; 2. AST forbidden-symbol isolation across puzzle, REPL, and plugin validator
         puz-forbid (schema/eval-puzzle forbidden-form {} env)
         repl-forbid (schema/eval-repl {:tier tier :expr forbidden-form :snapshot {}})
         plug-ast (sandbox/validate-plugin-source (str "(defn handle [ctx payload] " forbidden-form ")") "handle")
         ;; 3. Secret redaction + pure injected :now-ms-fn (0 wall-clock calls)
         ticks (volatile! [t0 (+ t0 dt)])
         now-fn (fn []
                  (let [cur (first @ticks)]
                    (vswap! ticks #(if (next %) (vec (next %)) %))
                    cur))
         repl-redact (schema/eval-repl
                      {:tier :readonly
                       :expr "(repl/status)"
                       :now-ms-fn now-fn
                       :snapshot {:private-key secret-hex
                                  :status {:private-seed secret-hex
                                           :note (str "token=" secret-hex)
                                           :epoch 7}}})
         repl-no-clock (schema/eval-repl
                        {:tier :readonly
                         :expr "(+ 20 22)"
                         :snapshot {}})]
     (and (false? (:valid? puz-fuel))
          (= :puzzle-budget-exceeded (:error puz-fuel))
          (true? (:ok? cid-check))
          (false? (:ok? cid-bad))
          (= :behavior-cid-mismatch (:error cid-bad))
          (false? (:ok? exec-fuel))
          (= :fuel-exhausted (:error exec-fuel))
          (false? (:ok? repl-fuel))
          (= :sci-eval-step-limit (:error repl-fuel))
          (false? (:ok? plug-fuel))
          (= :plugin-step-limit (:error plug-fuel))
          (false? (:valid? puz-forbid))
          (= :puzzle-eval-error (:error puz-forbid))
          (false? (:ok? repl-forbid))
          (false? (:ok? plug-ast))
          (true? (:ok? repl-redact))
          (= dt (:duration-ms repl-redact))
          (not (str/includes? (str (:result-str repl-redact)) secret-hex))
          (true? (:ok? repl-no-clock))
          (= "42" (:result-str repl-no-clock))
          (= 0 (:duration-ms repl-no-clock))))))

(defspec ^{:doc "Invariantly preserves token conservation: conditions release + refund equals original amount."}
  prop-puzzle-tokenomic-conservation
  30
  (prop/for-all [total-amount (gen/choose 100 10000)
                 pct1 (gen/choose 10 50)
                 pct2 (gen/choose 10 40)]
                (let [amt1 (quot (* total-amount pct1) 100)
                      amt2 (quot (* total-amount pct2) 100)
                      src (str "[{:type :release :receiver \"recipient-1\" :amount " amt1 "}\n"
                               " {:type :release :receiver \"recipient-2\" :amount " amt2 "}]")
                      env {:amount total-amount :receiver "recipient-1" :payer "payer-1"}
                      res (schema/eval-puzzle src {} env)]
                  (and (true? (:valid? res))
                       (= total-amount (reduce + 0 (map :amount (:conditions res))))))))

(defspec ^{:doc "Invariantly preserves canonical puzzle-cid under arbitrary comments and whitespace additions."}
  prop-puzzle-comments-and-whitespace-invariance
  30
  (prop/for-all [comment-text (gen/fmap (partial apply str) (gen/vector gen/char-alphanumeric 0 32))
                 whitespace (gen/elements [" " "   " "\n  \t\n" "\n\n   "])]
                (let [base-src "(fn [env solution] [[:release (:amount env) (:receiver env)]])"
                      decorated-src (str whitespace base-src " ;; " comment-text "\n" whitespace)]
                  (= (schema/puzzle-cid base-src) (schema/puzzle-cid decorated-src)))))

(defspec ^{:doc "Invariantly detects and rejects any tampering with puzzle source AST forms."}
  prop-puzzle-content-address-tamper-resistance
  30
  (prop/for-all [val (gen/choose 1 1000)]
                (let [canonical-cid (schema/puzzle-cid "(and true true)")
                      tampered-src (str "(and true " val ")")
                      env {:amount 100 :receiver "alice" :payer "bob" :puzzle-hash canonical-cid}
                      res (schema/eval-puzzle tampered-src {} env)]
                  (and (false? (:valid? res))
                       (= :puzzle-hash-mismatch (:error res))))))

(defspec ^{:doc "Generative classification: SCI verbs and puzzle_source locks require SCI; status/storage/tracker do not"}
  prop-command-requires-sci-classification-test
  50
  (let [sci-verb-gen (gen/elements ["puzzle-eval" "puzzle-hash" "spend" "settle" "settle-intent" "release-intent"])
        non-sci-verb-gen (gen/elements ["status" "account" "inbox" "storage-get" "storage-put"
                                        "artifact-get" "tracker-live-fold" "datalog-query" "discover"])
        psrc-gen (gen/elements ["(fn [e s] [])" "(fn [e s] [[:release 1 (:receiver e)]])"])]
    (prop/for-all [sv sci-verb-gen
                   nv non-sci-verb-gen
                   psrc psrc-gen]
                  (and (true? (schema/command-requires-sci? sv {}))
                       (true? (schema/command-requires-sci? "lock-intent" {"puzzle_source" psrc}))
                       (true? (schema/command-requires-sci? "lock" {"puzzle-source" psrc}))
                       (true? (schema/command-requires-sci? "refund-intent" {"puzzle_source" psrc}))
                       (false? (schema/command-requires-sci? "lock-intent" {"amount" 10 "receiver" "abc"}))
                       (false? (schema/command-requires-sci? "lock-intent" {"puzzle_source" "   "}))
                       (false? (schema/command-requires-sci? nv {"subnet_id" "bitecho.org/dev"}))))))

(deftest puzzle-canonicalization-htlc-and-budget-bounds-test
  (testing "Canonical AST blob CID, disjoint collections, HTLC preimage/payer release, recursion/alloc/size bounds, and overspend"
    (let [src "(and (= (get solution :x) 42) true)"
          cid (schema/puzzle-cid src)
          blob (data/make-blob (fressian/encode-canonical (schema/canonicalize-puzzle-ast src))
                               "application/x-bitecho-sci-puzzle")
          secret "bitecho-secret-deliverable-data"
          d-hash (crypto/sha256-hex (fressian/utf8->bytes secret))
          env {:amount 1000 :receiver "alice" :payer "bob" :deliverable-hash d-hash}]
      (is (and (= 64 (count cid))
               (= cid (:blob/cid blob))
               (= (schema/puzzle-cid "(fn [e s]\n;; c\n{:b 2 :a 1})")
                  (schema/puzzle-cid " (fn [e s] {:a 1 :b 2}) "))
               (not= (schema/puzzle-cid "(+ 1 2)") (schema/puzzle-cid "[+ 1 2]"))
               (= (schema/puzzle-cid schema/standard-htlc-puzzle-source) (schema/standard-htlc-cid))
               (= (schema/puzzle-cid schema/canonical-bounty-puzzle-source) (schema/canonical-bounty-cid))
               (= (schema/puzzle-cid witness/witness-slash-puzzle-source) (witness/slash-puzzle-cid))
               (true? (schema/sci-loaded?))
               (true? (schema/repl-loaded?))
               (= [{:type :release :amount 1000 :receiver "alice"}]
                  (:conditions (schema/eval-puzzle schema/standard-htlc-puzzle-source {:mode :payer-authorized} env))
                  (:conditions (schema/eval-puzzle schema/standard-htlc-puzzle-source {:mode :preimage :preimage secret} env)))
               (= :invalid-puzzle-conditions
                  (:error (schema/eval-puzzle schema/standard-htlc-puzzle-source {:mode :preimage :preimage "bad"} env)))
               (= [{:type :release :receiver "alice" :amount 1000}]
                  (:conditions (schema/eval-puzzle "(= (get solution :s) \"ok\")" {:s "ok"} env)))
               (= :puzzle-returned-false
                  (:error (schema/eval-puzzle "(= (get solution :s) \"ok\")" {:s "no"} env)))
               (= :puzzle-size-exceeded
                  (:error (schema/eval-puzzle (apply str (repeat 1200 " ")) {} env {:max-bytes 1000})))
               (= :puzzle-budget-exceeded
                  (:error (schema/eval-puzzle "((fn [x] (x x)) (fn [x] (x x)))" {} env {:max-steps 100}))
                  (:error (schema/eval-puzzle "(vec (range 200))" {} env {:max-bytes 50})))
               (= :puzzle-overspend-violation
                  (:error (schema/eval-puzzle "[{:type :release :receiver \"alice\" :amount 800} {:type :release :receiver \"c\" :amount 300}]" {} env)))
               (= [{:type :release :receiver "alice" :amount 700}
                   {:type :refund-remainder :receiver "bob" :amount 300}]
                  (:conditions (schema/eval-puzzle "[{:type :release :receiver \"alice\" :amount 700}]" {} env))))))))

(deftest uop-oracle-split-and-escrow-preimage-bypass-test
  (testing "UOp kernel + Oracle attestation split & B-P23-1 puzzle-locked escrow preimage bypass rejection"
    (let [oracle-kp (crypto/generate-keypair)
          oracle-pub (platform/bytes->hex (:public oracle-kp))
          kernel-src "float sigmoid(float x) { return 1.0f / (1.0f + expf(-x)); }"
          kernel-hash (crypto/sha256-hex (fressian/utf8->bytes kernel-src))
          oracle-sig (platform/bytes->hex (crypto/sign (:private oracle-kp) (fressian/utf8->bytes kernel-src)))
          puzzle-code (str "(and (= (sha256 (get solution :uop-kernel-source)) (get env :deliverable-hash))\n"
                           "     (verify-signature \"" oracle-pub "\" (get solution :uop-kernel-source) (get solution :oracle-sig))\n"
                           "     [{:type :release :receiver (:receiver env) :amount 900}\n"
                           "      {:type :release :receiver \"" oracle-pub "\" :amount 100}])")
          env {:amount 1000 :receiver "alice" :payer "bob" :deliverable-hash kernel-hash :puzzle-hash (schema/puzzle-cid puzzle-code)}
          res (schema/eval-puzzle puzzle-code {:uop-kernel-source kernel-src :oracle-sig oracle-sig} env)
          bad-res (schema/eval-puzzle puzzle-code {:uop-kernel-source kernel-src :oracle-sig (platform/bytes->hex (platform/make-bytes 64))} env)
          client-pub "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111"
          author-pub "302a300506032b65700321002222222222222222222222222222222222222222222222222222222222222222"
          init-st (assoc-in (sm/init-state [] "val-1" (assoc config/default-config :settlement-take-bps 50))
                            [:ledger client-pub]
                            (account/map->AccountState {:balance 2000 :seq 0 :deps []}))
          escrow-id (escrow/compute-escrow-id client-pub author-pub 1000 kernel-hash 1 100 "test-bypass-escrow")
          st-locked (:state (sm/handle-event init-st {:type :lock-intent
                                                      :escrow-id escrow-id
                                                      :payer client-pub
                                                      :receiver author-pub
                                                      :amount 1000
                                                      :deliverable-hash kernel-hash
                                                      :puzzle-hash (schema/puzzle-cid "(= (get solution :secret) 42)")
                                                      :created-epoch 1
                                                      :expires-epoch 100
                                                      :epoch 1
                                                      :sender client-pub}))
          bypass-res (sm/handle-event st-locked {:type :release-intent
                                                 :escrow-id escrow-id
                                                 :preimage kernel-src
                                                 :sender author-pub
                                                 :epoch 2})]
      (is (and (true? (:valid? res))
               (= [{:type :release :receiver "alice" :amount 900}
                   {:type :release :receiver oracle-pub :amount 100}]
                  (:conditions res))
               (= :puzzle-returned-false (:error bad-res))
               (= :locked
                  (:status (cell-shadow/get-escrow st-locked escrow-id))
                  (:status (cell-shadow/get-escrow (:state bypass-res) escrow-id))))))))

(deftest unloaded-sci-boundary-and-static-isolation-test
  (testing "When SCI runtime is unloaded, schema puzzle/executor verbs, escrow, and hub-dispatch fail closed cleanly"
    (let [test-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
      (binding [schema/*disable-auto-clj-sci* true]
        (let [eval-out (schema/eval-puzzle "(fn [_ _] [])" {} {})
              exec-out (schema/execute-sci-puzzle
                        (schema/make-exec-request {:behavior-cid test-pk
                                                   :behavior-source "(fn [_ _] [])"
                                                   :message {}
                                                   :env {:amount 10}}))
              boundary-out (schema/eval-puzzle-via-boundary "(fn [_ _] [])" {} {})
              bounty-out (escrow/build-bounty-escrow-predicate
                          {:bounty-id "b1" :claimant-pubkey test-pk :expires-epoch 100})
              st (hub-pers/init-light-state {:pubkey test-pk} {:subnet-id "devnet.bitecho.org"})
              ph-res (hub-dispatch/handle-command st {"cmd" "puzzle-hash" "puzzle_source" "(fn [_ _] [])"} :defer-crypto)
              pe-res (hub-dispatch/handle-command st {"cmd" "puzzle-eval" "puzzle_source" "(fn [_ _] [])"} :defer-crypto)
              lk-res (hub-dispatch/handle-command st {"cmd" "lock-intent" "amount" 10 "puzzle_source" "(fn [_ _] [])"} :defer-crypto)
              rel-res (hub-dispatch/handle-command st {"cmd" "release-intent" "escrow_id" "e1" "puzzle_source" "(fn [_ _] [])"} :defer-crypto)]
          (is (and (false? (:valid? eval-out))
                   (= :sci-runtime-not-loaded (:error eval-out))
                   (false? (:ok? exec-out))
                   (= :sci-runtime-not-loaded (:error exec-out))
                   (false? (:valid? boundary-out))
                   (= :sci-runtime-not-loaded (:error boundary-out))
                   (false? (:ok? bounty-out))
                   (= :sci-runtime-not-loaded (:error bounty-out))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply ph-res "error"))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply pe-res "error"))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply lk-res "error"))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply rel-res "error"))))))))
  #?(:clj
     (testing "Browser base modules never statically require bitecho.sci.sandbox, sci.core, or edamame.core"
       (let [base-paths ["src/bitecho/browser_main.cljs" "src/bitecho/schema.cljc"
                         "src/bitecho/economy/cell_shadow.cljc" "src/bitecho/economy/escrow.cljc"
                         "src/bitecho/circles/vault.cljc" "src/bitecho/state_machine.cljc"
                         "src/bitecho/hub/dispatch.cljc" "src/bitecho/hub/economy.cljc"
                         "src/bitecho/hub/ops.cljc" "src/bitecho/hub/persistence.cljc"
                         "src/bitecho/transport/peer_rpc.cljc" "src/bitecho/primitive/grant.cljc"]
             cluster-sh (read-text-file "scripts/cluster.sh")
             infra-sh (read-text-file "scripts/infra_cluster.sh")]
         (is (and (every? (fn [p]
                            (let [hdr (subs (read-text-file p) 0 1800)]
                              (not (re-find #"\[(?:bitecho\.sci\.sandbox|sci\.core|edamame\.core)" hdr))))
                          base-paths)
                  (every? (set integrity/required-release-pointers)
                          ["dist/bitecho-sci.js" "web/app/bitecho-sci.js"])
                  (str/includes? cluster-sh "web/app/bitecho-sci.js")
                  (str/includes? infra-sh "web/app/bitecho-sci.js")
                  (every? (fn [hp]
                            (let [h (read-text-file hp)]
                              (and (str/includes? h "name=\"bitecho-sci-src\"")
                                   (boolean (re-find #"name=\"bitecho-sci-sri\"\s+content=\"sha384-[A-Za-z0-9+/=]+\"" h)))))
                          ["resources/public/index.html" "resources/public/ceremony.html"])))))))
