(ns bitecho.bip056-wave1-plugin-rpc-test
  "Strict-TDD Generative & Property Test Suite for BIP-056 Wave 1
   (`bitecho.transport.plugin-rpc`, 0 Shell LOC, 0 Atoms, 0 Static `sci.core`).

   Covers executable RED scenario contracts `S-BIP056-R1` through `S-BIP056-R4`,
   including all Circle Stage-1 carried wave-1 gates:
   - `Axiom M1` / `Prism M1`: `:applied-req-ids` keyed by `[sender service-id op req-id]`
     with fail-closed `:plugin-idempotency-payload-mismatch` on payload-hash reuse.
   - `Axiom L1`: `mapv`/`filterv`/`reduce` allow ONLY top-level acyclic `defn` or
     allowlisted core primitive symbols in fn position (zero anonymous `fn`);
     strict vector realization of `concat`/`keys`/`vals` inside `alloc!` accounting.
   - `Lumen L1` / `Axiom L2` / `Prism L1`: metered `split` takes literal substring
     delimiter only (never regex `Pattern`), bounded by `step!` + `alloc!`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.transport.plugin-rpc :as prpc]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pk-auth-a
  "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private pk-auth-b
  "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private pk-caller-1
  "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111")
(def ^:private pk-caller-2
  "302a300506032b65700321002222222222222222222222222222222222222222222222222222222222222222")

(def ^:private valid-calc-source
  "(defn add-one [x] (+ x 1))
   (defn handle [ctx payload]
     {:ok? true
      :data {:val (add-one (get payload :n 0))}
      :next-state (:state ctx)})")

(defn- make-bundle
  [{:keys [service-id version ops requested-capabilities caller-policy
           price-ech payment-mode bounds source handler-symbol]
    :or {service-id "echo-calc"
         version 1
         ops [{:op :plugin.echo-calc/eval :readonly? true}
              {:op :plugin.echo-calc/set :readonly? false}]
         requested-capabilities #{:cap/none}
         caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
         price-ech 0
         payment-mode :free
         bounds {:max-eval-ms 1500 :max-steps 20000 :max-call-depth 32
                 :max-alloc-bytes 524288 :max-output-bytes 65536 :max-state-bytes 262144}
         source valid-calc-source
         handler-symbol "handle"}}]
  (let [src-bytes (fressian/utf8->bytes source)
        src-cid (crypto/sha256-hex src-bytes)
        manifest {:schema prpc/plugin-manifest-schema
                  :service-id service-id
                  :version version
                  :ops ops
                  :requested-capabilities requested-capabilities
                  :caller-policy caller-policy
                  :price-ech price-ech
                  :payment-mode payment-mode
                  :bounds bounds
                  :source-cid src-cid
                  :handler-symbol handler-symbol}
        manifest-bytes (fressian/utf8->bytes (pr-str manifest))
        manifest-cid (crypto/sha256-hex manifest-bytes)]
    {:manifest manifest
     :manifest-bytes manifest-bytes
     :manifest-cid manifest-cid
     :source source
     :source-bytes src-bytes
     :source-cid src-cid}))

;; =============================================================================
;; S-BIP056-R1: Manifest, Dual-CID/Authority Pinning, Namespace & Billing Guard
;; =============================================================================

(deftest s-bip056-r1-manifest-dual-cid-namespace-and-billing-test
  (testing "Valid manifest + dual-CID + authority passes cleanly"
    (let [b (make-bundle {})
          res (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b)
                :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a
                :actual-authority pk-auth-a})]
      (is (true? (:ok? res)) (pr-str res))
      (is (= "echo-calc" (get-in res [:manifest :service-id])))
      (is (= (:manifest-cid b) (:manifest-cid res)))
      (is (= (:source-cid b) (:source-cid res)))))

  (testing "Tampered manifest CID, tampered source CID, and wrong authority fail closed"
    (let [b (make-bundle {})
          bad-cid (apply str (repeat 64 "0"))
          r-m (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid bad-cid
                :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a
                :actual-authority pk-auth-a})
          r-s (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b)
                :source-bytes (fressian/utf8->bytes "(defn handle [ctx p] {:ok? true})")
                :expected-authority pk-auth-a
                :actual-authority pk-auth-a})
          r-a (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b)
                :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a
                :actual-authority pk-auth-b})]
      (is (= :plugin-manifest-cid-mismatch (:error r-m)))
      (is (= :plugin-source-cid-mismatch (:error r-s)))
      (is (= :plugin-authority-mismatch (:error r-a)))))

  (testing "Reserved service IDs, non-:plugin/<service>/<op> ops, missing :readonly?, and :price-ech > 0 fail closed"
    (doseq [bad-svc ["mealy" "plugin" "devops" "sci-eval" "statusz" "describe"]]
      (let [b (make-bundle {:service-id bad-svc
                            :ops [{:op (keyword (str "plugin." bad-svc) "run") :readonly? true}]})
            r (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b)
                :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a
                :actual-authority pk-auth-a})]
        (is (false? (:ok? r)))
        (is (= :plugin-reserved-service-id (:error r)) (str "svc=" bad-svc))))
    (let [b-bad-op (make-bundle {:ops [{:op :echo-calc/eval :readonly? true}]})
          r-bad-op (prpc/validate-plugin-manifest
                    (:manifest-bytes b-bad-op)
                    {:expected-manifest-cid (:manifest-cid b-bad-op)
                     :source-bytes (:source-bytes b-bad-op)
                     :expected-authority pk-auth-a
                     :actual-authority pk-auth-a})
          b-no-ro (make-bundle {:ops [{:op :plugin.echo-calc/eval}]})
          r-no-ro (prpc/validate-plugin-manifest
                   (:manifest-bytes b-no-ro)
                   {:expected-manifest-cid (:manifest-cid b-no-ro)
                    :source-bytes (:source-bytes b-no-ro)
                    :expected-authority pk-auth-a
                    :actual-authority pk-auth-a})
          b-priced (make-bundle {:price-ech 100 :payment-mode :spend-dac})
          r-priced (prpc/validate-plugin-manifest
                    (:manifest-bytes b-priced)
                    {:expected-manifest-cid (:manifest-cid b-priced)
                     :source-bytes (:source-bytes b-priced)
                     :expected-authority pk-auth-a
                     :actual-authority pk-auth-a})]
      (is (= :plugin-invalid-op (:error r-bad-op)))
      (is (= :plugin-invalid-op (:error r-no-ro)))
      (is (= :plugin-billing-not-wired (:error r-priced)))))

  (testing "Generative property: any positive :price-ech fails closed with :plugin-billing-not-wired"
    (let [res (tc/quick-check
               30
               (prop/for-all [price (gen/choose 1 1000000)]
                             (let [b (make-bundle {:price-ech price})
                                   r (prpc/validate-plugin-manifest
                                      (:manifest-bytes b)
                                      {:expected-manifest-cid (:manifest-cid b)
                                       :source-bytes (:source-bytes b)
                                       :expected-authority pk-auth-a
                                       :actual-authority pk-auth-a})]
                               (and (false? (:ok? r))
                                    (= :plugin-billing-not-wired (:error r))))))]
      (is (true? (:pass? res)) (pr-str res)))))

;; =============================================================================
;; S-BIP056-R2: Static Escape/Acyclicity, Reader Safety & Synchronous Metering
;; =============================================================================

(deftest s-bip056-r2-static-ast-reader-and-metering-test
  (testing "Rejects Y-combinator, anonymous fn, direct & mutual recursion, forbidden ops, ReDoS regex, #= read-eval, untrusted tags"
    (let [bad-sources
          [["anonymous-fn-y-comb" "(defn handle [ctx p] ((fn [f x] (f f x)) (fn [f x] (f f x)) 1))" :plugin-invalid-call-head]
           ["anonymous-fn-literal" "(defn handle [ctx p] (fn [x] x))" :plugin-forbidden-symbol]
           ["direct-recursion" "(defn f [x] (f x)) (defn handle [ctx p] {:ok? true :data {:v (f 1)}})" :plugin-recursion-forbidden]
           ["mutual-recursion" "(defn f [x] (g x)) (defn g [x] (f x)) (defn handle [ctx p] {:ok? true :data {:v (f 1)}})" :plugin-recursion-forbidden]
           ["apply-banned" "(defn handle [ctx p] {:ok? true :data {:v (apply + [1 2])}})" :plugin-forbidden-symbol]
           ["comp-banned" "(defn handle [ctx p] {:ok? true :data {:v (comp inc inc)}})" :plugin-forbidden-symbol]
           ["partial-banned" "(defn handle [ctx p] {:ok? true :data {:v (partial + 1)}})" :plugin-forbidden-symbol]
           ["memoize-banned" "(defn handle [ctx p] {:ok? true :data {:v (memoize inc)}})" :plugin-forbidden-symbol]
           ["bigint-banned" "(defn handle [ctx p] {:ok? true :data {:v (bigint 999)}})" :plugin-forbidden-symbol]
           ["loop-recur-banned" "(defn handle [ctx p] (loop [i 0] (recur (inc i))))" :plugin-forbidden-symbol]
           ["js-escape-banned" "(defn handle [ctx p] (js/eval \"1+1\"))" :plugin-forbidden-symbol]
           ["java-escape-banned" "(defn handle [ctx p] (java.lang.System/exit 1))" :plugin-forbidden-symbol]
           ["redos-regex-literal" "(defn handle [ctx p] {:ok? true :data {:r #\"(a+)+$\"}})" :plugin-reader-rejected]
           ["edamame-read-eval" "(defn handle [ctx p] #=(+ 1 2))" :plugin-reader-rejected]
           ["reader-fn-macro" "(defn handle [ctx p] (mapv #(+ % 1) [1 2]))" :plugin-reader-rejected]
           ["untrusted-tagged-lit" "(defn handle [ctx p] #evil/tag {:a 1})" :plugin-reader-rejected]
           ["mapv-non-symbol-fn" "(defn handle [ctx p] {:ok? true :data {:v (mapv (get p :f) [1 2])}})" :plugin-invalid-higher-order-fn]]]
      (doseq [[label src expected-err] bad-sources]
        (let [r (prpc/validate-plugin-source src)]
          (is (false? (:ok? r)) (str label " should fail: " (pr-str r)))
          (is (= expected-err (:error r)) (str label " got " (pr-str r)))))))

  (testing "Axiom L1: mapv/filterv/reduce accept ONLY named acyclic defn or allowlisted primitive symbol"
    (let [ok-src "(defn double-it [x] (* x 2))
                  (defn sum2 [a b] (+ a b))
                  (defn handle [ctx p]
                    {:ok? true
                     :data {:doubled (mapv double-it [1 2 3])
                            :incd (mapv inc [1 2 3])
                            :total (reduce sum2 0 [1 2 3])}})"
          r (prpc/validate-plugin-source ok-src)]
      (is (true? (:ok? r)) (pr-str r))))

  (testing "Synchronous metering: 30-step exponential str doubling aborts with :plugin-alloc-limit"
    (let [m (prpc/make-meter {:max-steps 20000 :max-call-depth 32 :max-alloc-bytes 65536})
          err (try
                (loop [i 0 s "abcdefghij"]
                  (if (= i 30)
                    s
                    (recur (inc i) (prpc/metered-str m s s))))
                nil
                (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                  (:error (ex-data e))))]
      (is (= :plugin-alloc-limit err))))

  (testing "Synchronous metering: call-depth > 32 and step-budget overflow abort deterministically"
    (let [m-depth (prpc/make-meter {:max-steps 20000 :max-call-depth 32 :max-alloc-bytes 524288})
          depth-err (try
                      ((fn dive [n]
                         (prpc/with-metered-call m-depth
                           (fn [] (if (zero? n) :ok (dive (dec n))))))
                       40)
                      nil
                      (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                        (:error (ex-data e))))
          m-step (prpc/make-meter {:max-steps 5 :max-call-depth 32 :max-alloc-bytes 524288})
          step-err (try
                     (prpc/metered-mapv m-step inc (vec (range 20)))
                     nil
                     (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                       (:error (ex-data e))))]
      (is (= :plugin-call-depth-limit depth-err))
      (is (= :plugin-step-limit step-err))))

  (testing "Lumen L1 / Axiom L2: metered-split uses literal substring delimiter only (never regex) and meters steps/alloc"
    (let [m (prpc/make-meter {:max-steps 1000 :max-call-depth 32 :max-alloc-bytes 65536})
          ;; Regex metacharacters "." and "(a+)+$" must be treated literally!
          parts-dot (prpc/metered-split m "a.b.c" ".")
          parts-re (prpc/metered-split m "x(a+)+$y" "(a+)+$")
          non-str-err (try
                        (prpc/metered-split m "a,b" #",")
                        nil
                        (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                          (:error (ex-data e))))]
      (is (= ["a" "b" "c"] parts-dot))
      (is (= ["x" "y"] parts-re))
      (is (= :plugin-split-literal-delimiter-required non-str-err))))

  (testing "Axiom L1: metered-concat/keys/vals return strictly realized vectors inside alloc accounting"
    (let [m (prpc/make-meter {:max-steps 1000 :max-call-depth 32 :max-alloc-bytes 65536})
          c (prpc/metered-concat m [1 2] [3 4])
          ks (prpc/metered-keys m {:a 1 :b 2})
          vs (prpc/metered-vals m {:a 1 :b 2})]
      (is (vector? c))
      (is (= [1 2 3 4] c))
      (is (vector? ks))
      (is (vector? vs))
      (is (pos? (:alloc-bytes (prpc/meter-stats m)))))))

;; =============================================================================
;; S-BIP056-R3: Stateful Command-Sequence Model, Scoped Idempotency & Rollback
;; =============================================================================

(deftest s-bip056-r3-registry-idempotency-serialization-and-rollback-test
  (testing "Axiom M1: [sender service-id op req-id] idempotency caches same-payload retries, rejects payload mismatch, isolates callers"
    (let [b (make-bundle {:requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}}
          s0 (prpc/init-plugin-registry)
          [s1 fx1] (prpc/transition-plugin-registry
                    s0 {:type :install-plugin
                        :manifest-bytes (:manifest-bytes b)
                        :expected-manifest-cid (:manifest-cid b)
                        :source-bytes (:source-bytes b)
                        :expected-authority pk-auth-a
                        :actual-authority pk-auth-a
                        :operator-policy op-pol
                        :now-ms 1000})
          _ (is (some #(= :persist-plugin-pins (:op %)) fx1))
          [s2 _] (prpc/transition-plugin-registry
                  s1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          ;; Caller 1 invokes req-1 with payload {:n 10}
          [s3 fx3] (prpc/transition-plugin-registry
                    s2 {:type :admit-invoke
                        :sender pk-caller-1
                        :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/set
                        :req-id "req-1"
                        :payload {:n 10}
                        :now-ms 1010})
          _ (is (= :execute-plugin-invoke (:op (first fx3))))
          ;; Complete req-1 committing :kv-state {:counter 1}
          [s4 fx4] (prpc/transition-plugin-registry
                    s3 {:type :complete-invoke
                        :service-id "echo-calc"
                        :op :plugin.echo-calc/set
                        :sender pk-caller-1
                        :req-id "req-1"
                        :generation (:generation s3)
                        :ok? true
                        :data {:saved 10}
                        :next-state {:counter 1}
                        :steps 12
                        :alloc-bytes 128
                        :duration-ms 2
                        :now-ms 1012})
          _ (is (some #(= :send-peer-rpc-res (:op %)) fx4))
          _ (is (= {:counter 1} (get-in s4 [:plugins "echo-calc" :kv-state])))
          _ (is (not (contains? (get-in s4 [:plugins "echo-calc"]) :applied-req-ids)))
          ;; BIP-063 Wave 1: completed-invocation idempotency is single-authority in rpc/pipeline!
          p0 (:gateway (prpc/register-reloaded-plugins-in-gateway (pipeline/init-pipeline-state {:role :light-node}) s4))
          [p1 pfx1] (pipeline/admit-call p0 {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/set
                                             :req-id "req-1" :payload {:n 10} :now-ms 1010 :current-epoch 1})
          pexec1 (first (filter #(= :fx/exec (:fx/type %)) pfx1))
          [p2 _] (pipeline/complete-execution p1 {:lease-id (:lease-id pexec1)
                                                  :lease-generation (:lease-generation pexec1)
                                                  :service-generation (:service-generation pexec1)
                                                  :ok? true :result {:saved 10} :now-ms 1012 :current-epoch 1})
          ;; Retry 1: same caller, same op, same req-id, SAME payload -> returns cached response via pipeline!
          [_ pfx-dup] (pipeline/admit-call p2 {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/set
                                               :req-id "req-1" :payload {:n 10} :now-ms 1020 :current-epoch 1})
          cached-fx (first (filter #(and (= :fx/send (:fx/type %)) (true? (:idempotent-replay? %))) pfx-dup))
          _ (is (some? cached-fx))
          _ (is (= {:saved 10} (:result cached-fx)))
          ;; Retry 2 (Axiom M1): same caller/service/op/req-id, DIFFERENT payload -> FAIL CLOSED!
          [_ pfx-mis] (pipeline/admit-call p2 {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/set
                                               :req-id "req-1" :payload {:n 999} :now-ms 1025 :current-epoch 1})
          mismatch-diag (first (filter fx/diagnose? pfx-mis))
          _ (is (= :rpc-idempotency-payload-mismatch (:code mismatch-diag)))
          ;; Caller 2 using SAME req-id "req-1" MUST NOT collide with Caller 1!
          [s7 fx7] (prpc/transition-plugin-registry
                    s4 {:type :admit-invoke
                        :sender pk-caller-2
                        :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/set
                        :req-id "req-1"
                        :payload {:n 42}
                        :now-ms 1030})]
      (is (= :execute-plugin-invoke (:op (first fx7))))
      (is (= pk-caller-2 (:sender (first fx7))))
      ;; Stale generation completion is ignored with counted :diagnose
      (let [[s8 fx8] (prpc/transition-plugin-registry
                      s7 {:type :complete-invoke
                          :service-id "echo-calc"
                          :op :plugin.echo-calc/set
                          :sender pk-caller-2
                          :req-id "req-1"
                          :generation 0
                          :ok? true
                          :data {:stale true}
                          :now-ms 1035})]
        (is (= :stale-generation-ignored (:reason (first (filter fx/diagnose? fx8)))))
        (is (= 1 (get-in s8 [:diagnostics :stale-generation-ignored]))))))

  (testing "Single-flight serialization, bounded queue <= 8 overflow, atomic rollback on failure, upgrade & .lkg rollback"
    (let [b1 (make-bundle {:version 1 :requested-capabilities #{:cap/kv-scoped}})
          b2 (make-bundle {:version 2 :requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev"}}
          [s1 _] (prpc/transition-plugin-registry
                  (prpc/init-plugin-registry)
                  {:type :install-plugin
                   :manifest-bytes (:manifest-bytes b1)
                   :expected-manifest-cid (:manifest-cid b1)
                   :source-bytes (:source-bytes b1)
                   :expected-authority pk-auth-a
                   :actual-authority pk-auth-a
                   :operator-policy op-pol
                   :now-ms 1000})
          [s2 _] (prpc/transition-plugin-registry s1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          ;; Fill 1 in-flight + 8 queued = 9 admitted; 10th overflows with :plugin-service-busy
          [s-q _] (reduce
                   (fn [[st _] i]
                     (prpc/transition-plugin-registry
                      st {:type :admit-invoke
                          :sender pk-caller-1
                          :member-subnets #{"bitecho.org/dev"}
                          :op :plugin.echo-calc/eval
                          :req-id (str "q-" i)
                          :payload {:i i}
                          :now-ms (+ 2000 i)}))
                   [s2 []]
                   (range 9))
          [s-ov fx-ov] (prpc/transition-plugin-registry
                        s-q {:type :admit-invoke
                             :sender pk-caller-1
                             :member-subnets #{"bitecho.org/dev"}
                             :op :plugin.echo-calc/eval
                             :req-id "q-overflow"
                             :payload {:i 99}
                             :now-ms 2100})
          ;; Failed completion leaves :kv-state untouched
          [s-fail _] (prpc/transition-plugin-registry
                      s-ov {:type :complete-invoke
                            :service-id "echo-calc"
                            :op :plugin.echo-calc/eval
                            :sender pk-caller-1
                            :req-id "q-0"
                            :generation (:generation s-ov)
                            :ok? false
                            :error :plugin-step-limit
                            :next-state {:corrupted true}
                            :now-ms 2105})
          ;; Upgrade v1 -> v2, then rollback v2 -> v1 (.lkg)
          [s-v2 _] (prpc/transition-plugin-registry
                    s-fail {:type :install-plugin
                            :manifest-bytes (:manifest-bytes b2)
                            :expected-manifest-cid (:manifest-cid b2)
                            :source-bytes (:source-bytes b2)
                            :expected-authority pk-auth-a
                            :actual-authority pk-auth-a
                            :operator-policy op-pol
                            :now-ms 3000})
          ;; Downgrade attempt v2 -> v1 via :install-plugin MUST fail closed
          [_ fx-down] (prpc/transition-plugin-registry
                       s-v2 {:type :install-plugin
                             :manifest-bytes (:manifest-bytes b1)
                             :expected-manifest-cid (:manifest-cid b1)
                             :source-bytes (:source-bytes b1)
                             :expected-authority pk-auth-a
                             :actual-authority pk-auth-a
                             :operator-policy op-pol
                             :now-ms 3005})
          ;; Explicit operator rollback restores v1 from .lkg
          [s-rb _] (prpc/transition-plugin-registry
                    s-v2 {:type :rollback-plugin :service-id "echo-calc" :now-ms 3010})]
      (is (= :plugin-service-busy (:reason (first (filter fx/diagnose? fx-ov)))))
      (is (nil? (get-in s-fail [:plugins "echo-calc" :kv-state])))
      (is (= 2 (get-in s-v2 [:plugins "echo-calc" :active :manifest :version])))
      (is (= :plugin-version-downgrade-rejected (:reason (first (filter fx/diagnose? fx-down)))))
      (is (= 1 (get-in s-rb [:plugins "echo-calc" :active :manifest :version])))))

  (testing "Generative command-sequence model on transition-plugin-registry preserves invariants & :diagnose conservation"
    (let [b1 (make-bundle {:version 1 :requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev"}}
          cmd-gen (gen/one-of
                   [(gen/return {:cmd :enable})
                    (gen/return {:cmd :disable})
                    (gen/fmap (fn [n] {:cmd :invoke :req-id (str "r-" n) :n n}) (gen/choose 1 5))
                    (gen/return {:cmd :stale-complete})
                    (gen/return {:cmd :describe})])
          prop-res (tc/quick-check
                    35
                    (prop/for-all [cmds (gen/vector cmd-gen 1 20)]
                                  (let [[s0 _] (prpc/transition-plugin-registry
                                                (prpc/init-plugin-registry)
                                                {:type :install-plugin
                                                 :manifest-bytes (:manifest-bytes b1)
                                                 :expected-manifest-cid (:manifest-cid b1)
                                                 :source-bytes (:source-bytes b1)
                                                 :expected-authority pk-auth-a
                                                 :actual-authority pk-auth-a
                                                 :operator-policy op-pol
                                                 :now-ms 1000})
                                        {:keys [state diag-emitted]}
                                        (reduce
                                         (fn [{:keys [state diag-emitted t]} c]
                                           (let [ev (case (:cmd c)
                                                      :enable {:type :enable-plugin :service-id "echo-calc" :now-ms t}
                                                      :disable {:type :disable-plugin :service-id "echo-calc" :now-ms t}
                                                      :invoke {:type :admit-invoke
                                                               :sender pk-caller-1
                                                               :member-subnets #{"bitecho.org/dev"}
                                                               :op :plugin.echo-calc/eval
                                                               :req-id (:req-id c)
                                                               :payload {:n (:n c)}
                                                               :now-ms t}
                                                      :stale-complete {:type :complete-invoke
                                                                       :service-id "echo-calc"
                                                                       :op :plugin.echo-calc/eval
                                                                       :sender pk-caller-1
                                                                       :req-id "r-1"
                                                                       :generation 0
                                                                       :ok? true
                                                                       :data {}
                                                                       :now-ms t}
                                                      :describe {:type :describe-plugins
                                                                 :sender pk-caller-1
                                                                 :member-subnets #{"bitecho.org/dev"}
                                                                 :now-ms t})
                                                 [st' fx] (prpc/transition-plugin-registry state ev)
                                                 dc (count (filter fx/diagnose? fx))]
                                             {:state st'
                                              :diag-emitted (+ diag-emitted dc)
                                              :t (+ t 10)}))
                                         {:state s0 :diag-emitted 0 :t 2000}
                                         cmds)
                                        diag-total (reduce + 0 (vals (dissoc (:diagnostics state) :last-error)))]
                                    (and (<= (count (get-in state [:plugins "echo-calc" :queue])) prpc/max-service-queue)
                                         (not (contains? (get-in state [:plugins "echo-calc"]) :applied-req-ids))
                                         (= diag-emitted diag-total)))))]
      (is (true? (:pass? prop-res)) (pr-str prop-res)))))

;; =============================================================================
;; S-BIP056-R4: Operator-Tightened Dual-Key AuthZ & Scoped Capabilities
;; =============================================================================

(deftest s-bip056-r4-dual-key-authz-and-scoped-capabilities-test
  (testing "Unsupported v1 capabilities (:cap/subprocess-allowlisted, :cap/devops-admin) fail closed"
    (doseq [bad-cap [:cap/subprocess-allowlisted :cap/devops-admin :cap/keystore :cap/consensus]]
      (let [b (make-bundle {:requested-capabilities #{bad-cap}})
            r (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b)
                :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a
                :actual-authority pk-auth-a})]
        (is (false? (:ok? r)))
        (is (= :plugin-capability-unsupported (:error r)) (str bad-cap)))))

  (testing "Operator-tightened intersection: author cannot widen callers or raise bounds"
    (let [b (make-bundle {:requested-capabilities #{:cap/snapshot-ro}
                          :bounds {:max-eval-ms 5000 :max-steps 100000 :max-alloc-bytes 1048576}
                          :caller-policy {:allowed-peers #{pk-caller-1 pk-caller-2}
                                          :allow-dac-scope? true}})
          ;; Operator did NOT grant :cap/snapshot-ro -> fail closed
          r-denied (prpc/intersect-operator-policy (:manifest b) {:granted-capabilities #{:cap/none}})
          ;; Operator tightened bounds & callers
          r-ok (prpc/intersect-operator-policy
                (:manifest b)
                {:granted-capabilities #{:cap/snapshot-ro}
                 :bounds {:max-eval-ms 800 :max-steps 5000 :max-alloc-bytes 131072}
                 :caller-policy {:allowed-peers #{pk-caller-1}
                                 :allow-dac-scope? false}})]
      (is (= :plugin-capability-denied (:error r-denied)))
      (is (true? (:ok? r-ok)))
      (is (= 800 (get-in r-ok [:effective-bounds :max-eval-ms])))
      (is (= 5000 (get-in r-ok [:effective-bounds :max-steps])))
      (is (= 131072 (get-in r-ok [:effective-bounds :max-alloc-bytes])))
      (is (= #{pk-caller-1} (get-in r-ok [:effective-caller-policy :allowed-peers])))
      (is (false? (get-in r-ok [:effective-caller-policy :allow-dac-scope?])))))

  (testing ":cap/artifact-ro enforces CID XOR path, <= 192 KiB, <= 2000ms, and operator+caller subnet intersection"
    (let [op-art {:allowed-subnets #{"bitecho.org/dev" "bitecho.org/ops"}
                  :allowed-prefixes ["plans/"]}
          caller-subs #{"bitecho.org/dev"}
          cid64 (apply str (repeat 64 "a"))
          r-both (prpc/scope-artifact-ro-request op-art caller-subs {:subnet "bitecho.org/dev" :cid cid64 :path "plans/x.edn"})
          r-unauth-sub (prpc/scope-artifact-ro-request op-art caller-subs {:subnet "bitecho.org/ops" :cid cid64})
          r-bad-prefix (prpc/scope-artifact-ro-request op-art caller-subs {:subnet "bitecho.org/dev" :path "secrets/k.edn"})
          r-ok-cid (prpc/scope-artifact-ro-request op-art caller-subs {:subnet "bitecho.org/dev" :cid cid64 :max-bytes 999999 :timeout-ms 99999})]
      (is (= :plugin-artifact-ro-ambiguous-ref (:error r-both)))
      (is (= :plugin-artifact-ro-subnet-denied (:error r-unauth-sub)))
      (is (= :plugin-artifact-ro-prefix-denied (:error r-bad-prefix)))
      (is (true? (:ok? r-ok-cid)))
      (is (= prpc/max-artifact-ro-bytes (:max-bytes r-ok-cid)))
      (is (= prpc/max-artifact-ro-timeout-ms (:timeout-ms r-ok-cid)))))

  (testing ":cap/snapshot-ro strips peer IPs/hostnames (PII rule)"
    (let [san (prpc/sanitize-plugin-snapshot
               {:status {:finalized-epoch 100 :lan-ip "192.168.1.5"}
                :peers {"p1" {:phase :open :ip "10.0.0.1" :hostname "box.local" :endpoint "udp://1.2.3.4:5011"}}})]
      (is (= 100 (get-in san [:status :finalized-epoch])))
      (is (nil? (get-in san [:status :lan-ip])))
      (is (nil? (get-in san [:peers "p1" :ip])))
      (is (nil? (get-in san [:peers "p1" :hostname])))
      (is (nil? (get-in san [:peers "p1" :endpoint])))))

  (testing "BIP-026 DAC :capability-invoke scope grants authorized caller; :plugin/describe is opt-in & authenticated"
    (let [pol {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
          r-no-sub (prpc/authorize-plugin-caller pol {:sender pk-caller-1 :member-subnets #{} :service-id "echo-calc" :op :plugin.echo-calc/eval})
          r-dac-ok (prpc/authorize-plugin-caller
                    pol {:sender pk-caller-1
                         :member-subnets #{}
                         :service-id "echo-calc"
                         :op :plugin.echo-calc/eval
                         :dac {:verified? true
                               :subject pk-caller-1
                               :ops #{:capability-invoke}
                               :plugin-scopes #{[:plugin "echo-calc"]}}})
          [_ fx-desc-off] (prpc/transition-plugin-registry
                           (prpc/init-plugin-registry)
                           {:type :describe-plugins :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"} :now-ms 100})]
      (is (false? (:ok? r-no-sub)))
      (is (true? (:ok? r-dac-ok)))
      (is (= :plugin-describe-disabled (:reason (first (filter fx/diagnose? fx-desc-off))))))))

;; =============================================================================
;; Lumen Stage-2 r1 Adversarial Probe Regressions (M1, M2, M3, L1, L2, L3)
;; =============================================================================

(deftest lumen-r1-adversarial-regressions-test
  (testing "M1: rejects :or destructuring defaults, value-position op aliasing, and computed call heads"
    (let [probes
          [["defn-or-default" "(defn handle [ctx {:keys [a] :or {a (js/eval \"1\")}}] a)" :plugin-invalid-binding-pattern]
           ["let-or-default" "(defn handle [ctx p] (let [{:keys [a] :or {a (apply + [1 2])}} p] a))" :plugin-invalid-binding-pattern]
           ["alias-mapv-val" "(defn handle [ctx p] (let [m mapv] (m inc [1 2])))" :plugin-forbidden-symbol]
           ["computed-call-head" "(defn handle [ctx p] ((get p :f) ctx p))" :plugin-invalid-call-head]
           ["local-call-head" "(defn handle [ctx p] (p 1 2))" :plugin-forbidden-symbol]]]
      (doseq [[label src expected] probes]
        (let [r (prpc/validate-plugin-source src)]
          (is (false? (:ok? r)) (str label " must fail"))
          (is (= expected (:error r)) (str label " got " (pr-str r)))))))

  (testing "L3: parameter shadowing a defn name does not falsely trigger :plugin-recursion-forbidden"
    (let [r (prpc/validate-plugin-source "(defn handle [handle p] {:ok? true :data {:v (+ handle 1)}})")]
      (is (true? (:ok? r)) (pr-str r))))

  (testing "M2 + M3 + L1: concurrent pending duplicate req-id, lifecycle in-flight drain, and :max-output-bytes enforcement"
    (let [b (make-bundle {:requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :bounds {:max-output-bytes 256}
                  :caller-policy {:required-subnet "bitecho.org/dev"}}
          [s1 _] (prpc/transition-plugin-registry
                  (prpc/init-plugin-registry)
                  {:type :install-plugin
                   :manifest-bytes (:manifest-bytes b)
                   :expected-manifest-cid (:manifest-cid b)
                   :source-bytes (:source-bytes b)
                   :expected-authority pk-auth-a
                   :actual-authority pk-auth-a
                   :operator-policy op-pol
                   :now-ms 1000})
          [s2 _] (prpc/transition-plugin-registry s1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          [s3 _] (prpc/transition-plugin-registry
                  s2 {:type :admit-invoke
                      :sender pk-caller-1
                      :member-subnets #{"bitecho.org/dev"}
                      :op :plugin.echo-calc/set
                      :req-id "dup-1"
                      :payload {:n 1}
                      :now-ms 1010})
          ;; M2: same req-id in-flight with DIFFERENT payload -> :plugin-idempotency-payload-mismatch
          [s4 fx-diff] (prpc/transition-plugin-registry
                        s3 {:type :admit-invoke
                            :sender pk-caller-1
                            :member-subnets #{"bitecho.org/dev"}
                            :op :plugin.echo-calc/set
                            :req-id "dup-1"
                            :payload {:n 999}
                            :now-ms 1011})
          ;; M2: same req-id in-flight with SAME payload -> :plugin-invoke-already-in-flight
          [s5 fx-same] (prpc/transition-plugin-registry
                        s4 {:type :admit-invoke
                            :sender pk-caller-1
                            :member-subnets #{"bitecho.org/dev"}
                            :op :plugin.echo-calc/set
                            :req-id "dup-1"
                            :payload {:n 1}
                            :now-ms 1012})
          ;; L1: oversized output > 256 bytes rejected with :plugin-output-too-large & KV untouched
          [s6 fx-big] (prpc/transition-plugin-registry
                       s5 {:type :complete-invoke
                           :service-id "echo-calc"
                           :op :plugin.echo-calc/set
                           :sender pk-caller-1
                           :req-id "dup-1"
                           :generation (:generation s5)
                           :ok? true
                           :data {:big (apply str (repeat 400 "x"))}
                           :next-state {:should-not-commit true}
                           :now-ms 1015})
          ;; M3: admit new req, disable plugin (bumps gen), confirm in-flight is cleared & re-enable works!
          [s7 _] (prpc/transition-plugin-registry
                  s6 {:type :admit-invoke
                      :sender pk-caller-1
                      :member-subnets #{"bitecho.org/dev"}
                      :op :plugin.echo-calc/eval
                      :req-id "flight-2"
                      :payload {:n 2}
                      :now-ms 1020})
          [s8 fx-dis] (prpc/transition-plugin-registry s7 {:type :disable-plugin :service-id "echo-calc" :now-ms 1021})
          [s9 _] (prpc/transition-plugin-registry s8 {:type :enable-plugin :service-id "echo-calc" :now-ms 1022})
          [_ fx-after] (prpc/transition-plugin-registry
                        s9 {:type :admit-invoke
                            :sender pk-caller-1
                            :member-subnets #{"bitecho.org/dev"}
                            :op :plugin.echo-calc/eval
                            :req-id "flight-3"
                            :payload {:n 3}
                            :now-ms 1023})]
      (is (= :plugin-idempotency-payload-mismatch (:reason (first (filter fx/diagnose? fx-diff)))))
      (is (= :plugin-invoke-already-in-flight (:reason (first (filter fx/diagnose? fx-same)))))
      (is (empty? (get-in s5 [:plugins "echo-calc" :queue])))
      (is (= :plugin-output-too-large (:reason (first (filter fx/diagnose? fx-big)))))
      (is (nil? (get-in s6 [:plugins "echo-calc" :kv-state])))
      (is (nil? (get-in s8 [:plugins "echo-calc" :in-flight])))
      (is (some #(= :plugin-cancelled-by-lifecycle (:reason %)) fx-dis))
      (is (= :execute-plugin-invoke (:op (first fx-after))))))

  (testing "L2: scope-artifact-ro-request rejects .. traversal and empty/omitted :allowed-prefixes"
    (let [r-trav (prpc/scope-artifact-ro-request
                  {:allowed-subnets #{"bitecho.org/dev"} :allowed-prefixes ["plans/"]}
                  #{"bitecho.org/dev"}
                  {:subnet "bitecho.org/dev" :path "plans/../secrets/k.edn"})
          r-empty (prpc/scope-artifact-ro-request
                   {:allowed-subnets #{"bitecho.org/dev"} :allowed-prefixes []}
                   #{"bitecho.org/dev"}
                   {:subnet "bitecho.org/dev" :path "plans/x.edn"})]
      (is (= :plugin-artifact-ro-invalid-path (:error r-trav)))
      (is (= :plugin-artifact-ro-prefix-denied (:error r-empty))))))
