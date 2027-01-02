(ns bitecho.transport.plugin-rpc-test
  "Consolidated generative & property test suite for Plugin RPC (`bitecho.transport.plugin-rpc`
   and `bitecho.sci.sandbox`): manifest dual-CID/authority pinning, static AST/reader
   escape & acyclicity guards, synchronous metering, registry lifecycle/idempotency/rollback,
   operator-tightened dual-key AuthZ & capabilities, live metered SCI evaluation, PQC pointer
   rotation/expiry, Rule 6 flags, and DAC grant enforcement."
  (:require [bitecho.config.flags :as flags]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as light-cli]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.pointer :as data]
            [bitecho.primitive.principal :as principal]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.schema :as schema]
            [bitecho.sci.sandbox :as sci-plugin]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as prpc]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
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

(def ^:private echo-calc-v1-source
  "(defn double-n [x] (* x 2))
   (defn add2 [a b] (+ a b))
   (defn handle [ctx payload]
     (let [op (:op ctx)
           prev (or (:state ctx) {:count 0})]
       (cond
         (= op :plugin.echo-calc/eval)
         (let [nums (get payload :nums [1 2 3])
               doubled (mapv double-n nums)
               total (reduce add2 0 doubled)
               parts (split (get payload :csv \"a.b.c\") \".\")
               joined (concat [0] doubled)
               ks (keys prev)]
           {:ok? true
            :data {:version 1
                   :doubled doubled
                   :total total
                   :parts parts
                   :joined joined
                   :state-keys ks}
            :next-state {:count (+ (:count prev) 1)}})

         :else
         {:ok? false :error :unknown-op})))")

(def ^:private echo-calc-v2-source
  "(defn handle [ctx payload]
     {:ok? true
      :data {:version 2 :echo (get payload :msg \"hi\")}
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
        manifest-bytes (fressian/utf8->bytes (pr-str manifest))]
    {:manifest manifest
     :manifest-bytes manifest-bytes
     :manifest-cid (crypto/sha256-hex manifest-bytes)
     :source source
     :source-bytes src-bytes
     :source-cid src-cid}))

(defn- install-event
  [bundle op-pol now-ms]
  {:type :install-plugin
   :manifest-bytes (:manifest-bytes bundle)
   :expected-manifest-cid (:manifest-cid bundle)
   :source-bytes (:source-bytes bundle)
   :expected-authority pk-auth-a
   :actual-authority pk-auth-a
   :operator-policy op-pol
   :now-ms now-ms})

(defn- make-mldsa65-signer
  [seed-str]
  (let [dsa-prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:signer-alg :mldsa65
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :principal-id pid
     :dsa-provider dsa-prov}))

(defn- make-rotation-reg
  [prev-id new-id epoch]
  {:prev->new {prev-id {:v1-id new-id :epoch epoch}}
   :new->prev {new-id {:prev-id prev-id :epoch epoch}}})

;; =============================================================================
;; Generative Properties (defspecs)
;; =============================================================================

(defspec ^{:doc "Positive price fails closed."}
  prop-positive-price-fails-closed 30
  (prop/for-all [price (gen/choose 1 1000000)]
                (let [b (make-bundle {:price-ech price})
                      r (prpc/validate-plugin-manifest
                         (:manifest-bytes b)
                         {:expected-manifest-cid (:manifest-cid b)
                          :source-bytes (:source-bytes b)
                          :expected-authority pk-auth-a
                          :actual-authority pk-auth-a})]
                  (and (false? (:ok? r))
                       (= :plugin-billing-not-wired (:error r))))))

(defspec ^{:doc "Registry command sequence preserves invariants."}
  prop-registry-command-sequence-preserves-invariants 35
  (let [b1 (make-bundle {:version 1 :requested-capabilities #{:cap/kv-scoped}})
        op-pol {:granted-capabilities #{:cap/kv-scoped}
                :caller-policy {:required-subnet "bitecho.org/dev"}}
        cmd-gen (gen/one-of
                 [(gen/return {:cmd :enable})
                  (gen/return {:cmd :disable})
                  (gen/fmap (fn [n] {:cmd :invoke :req-id (str "r-" n) :n n}) (gen/choose 1 5))
                  (gen/return {:cmd :stale-complete})
                  (gen/return {:cmd :describe})])]
    (prop/for-all [cmds (gen/vector cmd-gen 1 20)]
                  (let [[s0 _] (prpc/transition-plugin-registry (prpc/init-plugin-registry) (install-event b1 op-pol 1000))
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
                                 [st' fx-out] (prpc/transition-plugin-registry state ev)]
                             {:state st'
                              :diag-emitted (+ diag-emitted (count (filter schema/diagnose? fx-out)))
                              :t (+ t 10)}))
                         {:state s0 :diag-emitted 0 :t 2000}
                         cmds)
                        diag-total (reduce + 0 (vals (dissoc (:diagnostics state) :last-error)))]
                    (and (<= (count (get-in state [:plugins "echo-calc" :queue])) prpc/max-service-queue)
                         (not (contains? (get-in state [:plugins "echo-calc"]) :applied-req-ids))
                         (= diag-emitted diag-total))))))

(defspec ^{:doc "Pqc pointer install expiry boundary."}
  prop-pqc-pointer-install-expiry-boundary 20
  (let [pqc-s (make-mldsa65-signer "hh3a-mldsa65-prop-101")
        b1 (make-bundle {:version 1 :source echo-calc-v1-source})
        pqc-body {:pointer/subnet "bitecho.org/dev"
                  :pointer/path "plugins/echo-calc.edn"
                  :pointer/seq 1
                  :pointer/authority (:principal-id pqc-s)
                  :pointer/target (:manifest-cid b1)
                  :pointer/expires-epoch 100
                  :pointer/leader-term 1
                  :pointer/proof {:proof/type :self}}
        pqc-payload (data/canonical-pointer-signing-payload (data/canonical-pointer-map pqc-body))
        pqc-proof (:proof (principal/sign-principal-proof
                           (assoc pqc-s :context :pointer)
                           (crypto/canonical-signing-bytes pqc-payload)
                           (:dsa-provider pqc-s)))
        pqc-ptr (assoc pqc-body :pointer/sig-alg :mldsa65 :pointer/principal-proof pqc-proof)]
    (prop/for-all [now-ep (gen/choose 1 150)]
                  (let [r (prpc/verify-signed-pointer-for-plugin-install
                           pqc-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                           {:require-pqc-identity? true :now-epoch now-ep :dsa-provider (:dsa-provider pqc-s)})]
                    (if (< now-ep 100)
                      (true? (:ok? r))
                      (and (false? (:ok? r))
                           (= :pointer-expired (get-in r [:detail :detail]))))))))

(defspec ^{:doc "Allowed peers rotation alias symmetry."}
  prop-allowed-peers-rotation-alias-symmetry 15
  (let [v0-hex (fressian/bytes->hex (:public (crypto/generate-keypair)))
        v1-id (:principal-id (make-mldsa65-signer "hh3a-mldsa65-prop-202"))
        rot-reg (make-rotation-reg v0-hex v1-id 5)]
    (prop/for-all [use-v1-caller? gen/boolean
                   use-v1-allow? gen/boolean]
                  (let [pol {:allowed-peers #{(if use-v1-allow? v1-id v0-hex)}
                             :allow-dac-scope? false}
                        caller (if use-v1-caller? v1-id v0-hex)]
                    (true? (:ok? (prpc/authorize-plugin-caller pol {:sender caller :rotation-registry rot-reg})))))))

(defspec ^{:doc "Sci plugin next state hex purity."}
  prop-sci-plugin-next-state-hex-purity 20
  (let [src "(defn handle [ctx payload]
               {:ok? true
                :data {:ok true}
                :next-state {:raw (:raw payload) :nested {:inner (:raw payload)}}})"]
    (prop/for-all [bs (gen/not-empty (gen/vector (gen/choose 0 255) 1 32))]
                  (let [raw-bytes (fressian/utf8->bytes (apply str (map (comp char #(mod % 95)) bs)))
                        res (sci-plugin/eval-plugin-invocation
                             {:source src
                              :handler-symbol "handle"
                              :ctx {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/eval :req-id "r1"}
                              :payload {:raw raw-bytes}
                              :capabilities #{:cap/kv-scoped}
                              :bounds {:max-eval-ms 1000 :max-steps 5000}})
                        ns-str (pr-str (:next-state res))
                        rt (edn/read-string {:readers {}} ns-str)]
                    (and (true? (:ok? res))
                         (not (str/includes? ns-str "#object"))
                         (string? (:raw rt))
                         (= (fressian/bytes->hex raw-bytes) (:raw rt))
                         (= (:raw rt) (get-in rt [:nested :inner])))))))

(defspec ^{:doc "Unauthorized plugin ops fail closed."}
  prop-unauthorized-plugin-ops-fail-closed 30
  (let [pol-on (get-in (hub-ops/enable-plugin-rpc-policy {} true false) [:peer-rpc-state :policy])]
    (prop/for-all [svc (gen/elements ["echo-calc" "kv-svc" "math-1" "foo"])
                   op-name (gen/elements ["eval" "invoke" "set" "run"])]
                  (let [op (keyword (str "plugin." svc) op-name)
                        r (peer-rpc/authorize-peer-rpc pol-on {:authenticated-sender pk-caller-1 :op op :now-ms 1000})]
                    (and (false? (:ok? r))
                         (= :peer-rpc-op-denied (:error r))
                         (= :fx/diagnose (get-in r [:diagnose :fx/type])))))))

;; =============================================================================
;; Manifest, Static AST/Reader Guards & Synchronous Metering
;; =============================================================================

(deftest manifest-ast-and-metering-test
  (testing "Valid manifest + dual-CID + authority passes; tampered CID/source/authority fail closed"
    (let [b (make-bundle {})
          bad-cid "0000000000000000000000000000000000000000000000000000000000000000"
          ok-r (prpc/validate-plugin-manifest
                (:manifest-bytes b)
                {:expected-manifest-cid (:manifest-cid b) :source-bytes (:source-bytes b)
                 :expected-authority pk-auth-a :actual-authority pk-auth-a})
          r-m (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid bad-cid :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a :actual-authority pk-auth-a})
          r-s (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b)
                :source-bytes (fressian/utf8->bytes "(defn handle [ctx p] {:ok? true})")
                :expected-authority pk-auth-a :actual-authority pk-auth-a})
          r-a (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b) :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a :actual-authority pk-auth-b})]
      (is (true? (:ok? ok-r)) (pr-str ok-r))
      (is (and (= "echo-calc" (get-in ok-r [:manifest :service-id]))
               (= (:manifest-cid b) (:manifest-cid ok-r))
               (= (:source-cid b) (:source-cid ok-r))
               (= :plugin-manifest-cid-mismatch (:error r-m))
               (= :plugin-source-cid-mismatch (:error r-s))))
      (is (= :plugin-authority-mismatch (:error r-a)))))

  (testing "Reserved service IDs, invalid ops, missing :readonly?, and :price-ech > 0 fail closed"
    (doseq [bad-svc ["mealy" "plugin" "devops" "sci-eval" "statusz" "describe"]]
      (let [b (make-bundle {:service-id bad-svc
                            :ops [{:op (keyword (str "plugin." bad-svc) "run") :readonly? true}]})
            r (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b) :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a :actual-authority pk-auth-a})]
        (is (= :plugin-reserved-service-id (:error r)) (str "svc=" bad-svc))))
    (doseq [[opts expected] [[{:ops [{:op :echo-calc/eval :readonly? true}]} :plugin-invalid-op]
                             [{:ops [{:op :plugin.echo-calc/eval}]} :plugin-invalid-op]
                             [{:price-ech 100 :payment-mode :spend-dac} :plugin-billing-not-wired]
                             [{:requested-capabilities #{:cap/subprocess-allowlisted}} :plugin-capability-unsupported]
                             [{:requested-capabilities #{:cap/devops-admin}} :plugin-capability-unsupported]
                             [{:requested-capabilities #{:cap/keystore}} :plugin-capability-unsupported]
                             [{:requested-capabilities #{:cap/consensus}} :plugin-capability-unsupported]]]
      (let [b (make-bundle opts)
            r (prpc/validate-plugin-manifest
               (:manifest-bytes b)
               {:expected-manifest-cid (:manifest-cid b) :source-bytes (:source-bytes b)
                :expected-authority pk-auth-a :actual-authority pk-auth-a})]
        (is (= expected (:error r)) (pr-str opts)))))

  (testing "Static AST & reader safety rejects escape/recursion/shadowing probes; allows named acyclic defn & parameter shadowing"
    (doseq [[label src expected]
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
             ["mapv-non-symbol-fn" "(defn handle [ctx p] {:ok? true :data {:v (mapv (get p :f) [1 2])}})" :plugin-invalid-higher-order-fn]
             ["defn-or-default" "(defn handle [ctx {:keys [a] :or {a (js/eval \"1\")}}] a)" :plugin-invalid-binding-pattern]
             ["let-or-default" "(defn handle [ctx p] (let [{:keys [a] :or {a (apply + [1 2])}} p] a))" :plugin-invalid-binding-pattern]
             ["alias-mapv-val" "(defn handle [ctx p] (let [m mapv] (m inc [1 2])))" :plugin-forbidden-symbol]
             ["computed-call-head" "(defn handle [ctx p] ((get p :f) ctx p))" :plugin-invalid-call-head]
             ["local-call-head" "(defn handle [ctx p] (p 1 2))" :plugin-forbidden-symbol]
             ["shadow-mapv" "(defn handle [ctx p] (let [mapv (get p :f)] (mapv inc [1 2])))" :plugin-invalid-binding-pattern]
             ["shadow-let" "(defn handle [let p] p)" :plugin-invalid-binding-pattern]
             ["shadow-reduce" "(defn handle [ctx {:keys [reduce]}] reduce)" :plugin-invalid-binding-pattern]
             ["defn-__enter__" "(defn __enter__ [] nil) (defn handle [ctx p] {:ok? true})" :plugin-invalid-top-level-form]
             ["param-__enter__" "(defn f1 [__enter__ __exit__] 1) (defn handle [ctx p] {:ok? true})" :plugin-invalid-binding-pattern]
             ["defn-str" "(defn str [x] x) (defn handle [ctx p] {:ok? true})" :plugin-invalid-top-level-form]]]
      (let [r (sci-plugin/validate-plugin-source src)]
        (is (false? (:ok? r)) (str label " must fail"))
        (is (= expected (:error r)) (str label " got " (pr-str r)))))
    (is (true? (:ok? (sci-plugin/validate-plugin-source
                      "(defn double-it [x] (* x 2))
                       (defn sum2 [a b] (+ a b))
                       (defn handle [ctx p]
                         {:ok? true
                          :data {:doubled (mapv double-it [1 2 3])
                                 :incd (mapv inc [1 2 3])
                                 :total (reduce sum2 0 [1 2 3])}})"))))
    (is (true? (:ok? (sci-plugin/validate-plugin-source "(defn handle [handle p] {:ok? true :data {:v (+ handle 1)}})")))))

  (testing "Synchronous metering: alloc/depth/step aborts, literal split, and strict vector concat/keys/vals"
    (let [catch-err (fn [f]
                      (try (f) nil
                           (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                             (:error (ex-data e)))))
          m-alloc (sci-plugin/make-meter {:max-steps 20000 :max-call-depth 32 :max-alloc-bytes 65536})
          m-depth (sci-plugin/make-meter {:max-steps 20000 :max-call-depth 32 :max-alloc-bytes 524288})
          m-step (sci-plugin/make-meter {:max-steps 5 :max-call-depth 32 :max-alloc-bytes 524288})
          m-ok (sci-plugin/make-meter {:max-steps 1000 :max-call-depth 32 :max-alloc-bytes 65536})]
      (is (and (= :plugin-alloc-limit
                  (catch-err #(loop [i 0 s "abcdefghij"]
                                (if (= i 30) s (recur (inc i) (sci-plugin/metered-str m-alloc s s))))))
               (= :plugin-call-depth-limit
                  (catch-err #((fn dive [n]
                                 (sci-plugin/with-metered-call m-depth (fn [] (if (zero? n) :ok (dive (dec n))))))
                               40)))
               (and (= :plugin-step-limit (catch-err #(sci-plugin/metered-mapv m-step inc (vec (range 20)))))
                    (= ["a" "b" "c"] (sci-plugin/metered-split m-ok "a.b.c" "."))
                    (= ["x" "y"] (sci-plugin/metered-split m-ok "x(a+)+$y" "(a+)+$"))
                    (= :plugin-split-literal-delimiter-required (catch-err #(sci-plugin/metered-split m-ok "a,b" #","))))))
      (let [c (sci-plugin/metered-concat m-ok [1 2] [3 4])
            ks (sci-plugin/metered-keys m-ok {:a 1 :b 2})
            vs (sci-plugin/metered-vals m-ok {:a 1 :b 2})]
        (is (and (vector? c) (= [1 2 3 4] c) (vector? ks) (vector? vs) (pos? (:alloc-bytes (sci-plugin/meter-stats m-ok)))))))))

;; =============================================================================
;; Registry Lifecycle, Idempotency, Serialization, Rollback & Durable Reload
;; =============================================================================

(deftest registry-lifecycle-idempotency-and-rollback-test
  (testing "Pipeline idempotency replay/mismatch, caller isolation, stale generation, in-flight duplicates & output limit"
    (let [b (make-bundle {:requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :bounds {:max-output-bytes 256}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}}
          [s1 fx1] (prpc/transition-plugin-registry (prpc/init-plugin-registry) (install-event b op-pol 1000))
          _ (is (some #(= :plugin-pins (:kind %)) fx1))
          [s2 _] (prpc/transition-plugin-registry s1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          [s3 fx3] (prpc/transition-plugin-registry
                    s2 {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/set :req-id "req-1" :payload {:n 10} :now-ms 1010})
          _ (is (= :execute-plugin-invoke (:action (first fx3))))
          ;; In-flight duplicate req-id with different vs same payload
          [s3b fx-diff] (prpc/transition-plugin-registry
                         s3 {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                             :op :plugin.echo-calc/set :req-id "req-1" :payload {:n 999} :now-ms 1011})
          [s3c fx-same] (prpc/transition-plugin-registry
                         s3b {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                              :op :plugin.echo-calc/set :req-id "req-1" :payload {:n 10} :now-ms 1011})
          _ (is (= :plugin-idempotency-payload-mismatch (:reason (first (filter schema/diagnose? fx-diff)))))
          _ (is (= :plugin-invoke-already-in-flight (:reason (first (filter schema/diagnose? fx-same)))))
          _ (is (empty? (get-in s3c [:plugins "echo-calc" :queue])))
          ;; Complete req-1 committing :kv-state {:counter 1}
          [s4 fx4] (prpc/transition-plugin-registry
                    s3c {:type :complete-invoke :service-id "echo-calc" :op :plugin.echo-calc/set
                         :sender pk-caller-1 :req-id "req-1" :generation (:generation s3c)
                         :ok? true :data {:saved 10} :next-state {:counter 1}
                         :steps 12 :alloc-bytes 128 :duration-ms 2 :now-ms 1012})
          _ (is (some #(= :send-peer-rpc-res (:kind %)) fx4))
          _ (is (= {:counter 1} (get-in s4 [:plugins "echo-calc" :kv-state])))
          _ (is (not (contains? (get-in s4 [:plugins "echo-calc"]) :applied-req-ids)))
          ;; Single-authority idempotency in rpc/pipeline
          p0 (:gateway (prpc/register-reloaded-plugins-in-gateway (pipeline/init-pipeline-state {:role :light-node}) s4))
          [p1 pfx1] (env2-h/admit-call p0 {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/set
                                           :req-id "req-1" :payload {:n 10} :now-ms 1010 :current-epoch 1})
          pexec1 (first (filter #(= :fx/host (:fx/type %)) pfx1))
          [p2 _] (pipeline/complete-execution p1 {:lease-id (:lease-id pexec1)
                                                  :lease-generation (:lease-generation pexec1)
                                                  :service-generation (:service-generation pexec1)
                                                  :ok? true :result {:saved 10} :now-ms 1012 :current-epoch 1})
          [_ pfx-dup] (env2-h/admit-call p2 {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/set
                                             :req-id "req-1" :payload {:n 10} :now-ms 1020 :current-epoch 1})
          cached-fx (first (filter #(and (= :fx/send (:fx/type %)) (true? (:idempotent-replay? %))) pfx-dup))
          [_ pfx-mis] (env2-h/admit-call p2 {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/set
                                             :req-id "req-1" :payload {:n 999} :now-ms 1025 :current-epoch 1})
          ;; Caller 2 using same req-id does not collide; stale generation ignored; oversized output rejected
          [s5 fx5] (prpc/transition-plugin-registry
                    s4 {:type :admit-invoke :sender pk-caller-2 :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/set :req-id "req-1" :payload {:n 42} :now-ms 1030})
          [s6 fx6] (prpc/transition-plugin-registry
                    s5 {:type :complete-invoke :service-id "echo-calc" :op :plugin.echo-calc/set
                        :sender pk-caller-2 :req-id "req-1" :generation 0
                        :ok? true :data {:stale true} :now-ms 1035})
          [s7 fx-big] (prpc/transition-plugin-registry
                       s6 {:type :complete-invoke :service-id "echo-calc" :op :plugin.echo-calc/set
                           :sender pk-caller-2 :req-id "req-1" :generation (:generation s6)
                           :ok? true :data {:big (apply str (repeat 400 "x"))}
                           :next-state {:should-not-commit true} :now-ms 1040})
          ;; Disable drains in-flight & re-enable admits cleanly
          [s8 _] (prpc/transition-plugin-registry
                  s7 {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                      :op :plugin.echo-calc/eval :req-id "flight-2" :payload {:n 2} :now-ms 1050})
          [s9 fx-dis] (prpc/transition-plugin-registry s8 {:type :disable-plugin :service-id "echo-calc" :now-ms 1051})
          [s10 _] (prpc/transition-plugin-registry s9 {:type :enable-plugin :service-id "echo-calc" :now-ms 1052})
          [_ fx-after] (prpc/transition-plugin-registry
                        s10 {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                             :op :plugin.echo-calc/eval :req-id "flight-3" :payload {:n 3} :now-ms 1053})]
      (is (and (= {:saved 10} (:result cached-fx))
               (= :rpc-idempotency-payload-mismatch (:code (first (filter schema/diagnose? pfx-mis))))
               (= :execute-plugin-invoke (:action (first fx5)))
               (= pk-caller-2 (:sender (first fx5)))
               (= :stale-generation-ignored (:reason (first (filter schema/diagnose? fx6))))
               (= 1 (get-in s6 [:diagnostics :stale-generation-ignored]))
               (= :plugin-output-too-large (:reason (first (filter schema/diagnose? fx-big))))
               (= {:counter 1} (get-in s7 [:plugins "echo-calc" :kv-state]))
               (nil? (get-in s9 [:plugins "echo-calc" :in-flight]))
               (some #(= :plugin-cancelled-by-lifecycle (:reason %)) fx-dis)))
      (is (= :execute-plugin-invoke (:action (first fx-after))))))

  (testing "Single-flight queue overflow, atomic rollback on failure, upgrade v1->v2, downgrade reject & .lkg rollback"
    (let [b1 (make-bundle {:version 1 :requested-capabilities #{:cap/kv-scoped}})
          b2 (make-bundle {:version 2 :requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped} :caller-policy {:required-subnet "bitecho.org/dev"}}
          [s1 _] (prpc/transition-plugin-registry (prpc/init-plugin-registry) (install-event b1 op-pol 1000))
          [s2 _] (prpc/transition-plugin-registry s1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          [s-q _] (reduce (fn [[st _] i]
                            (prpc/transition-plugin-registry
                             st {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                                 :op :plugin.echo-calc/eval :req-id (str "q-" i) :payload {:i i} :now-ms (+ 2000 i)}))
                          [s2 []] (range 9))
          [s-ov fx-ov] (prpc/transition-plugin-registry
                        s-q {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                             :op :plugin.echo-calc/eval :req-id "q-overflow" :payload {:i 99} :now-ms 2100})
          [s-fail _] (prpc/transition-plugin-registry
                      s-ov {:type :complete-invoke :service-id "echo-calc" :op :plugin.echo-calc/eval
                            :sender pk-caller-1 :req-id "q-0" :generation (:generation s-ov)
                            :ok? false :error :plugin-step-limit :next-state {:corrupted true} :now-ms 2105})
          [s-v2 _] (prpc/transition-plugin-registry s-fail (install-event b2 op-pol 3000))
          [_ fx-down] (prpc/transition-plugin-registry s-v2 (install-event b1 op-pol 3005))
          [s-rb _] (prpc/transition-plugin-registry s-v2 {:type :rollback-plugin :service-id "echo-calc" :now-ms 3010})]
      (is (and (= :plugin-service-busy (:reason (first (filter schema/diagnose? fx-ov))))
               (nil? (get-in s-fail [:plugins "echo-calc" :kv-state]))
               (= 2 (get-in s-v2 [:plugins "echo-calc" :active :manifest :version]))
               (= :plugin-version-downgrade-rejected (:reason (first (filter schema/diagnose? fx-down))))))
      (is (= 1 (get-in s-rb [:plugins "echo-calc" :active :manifest :version])))))

  (testing "reload-durable-pins restores verified plugins, fails closed on tampered blobs, and prune-cancelled-reply-routes"
    (let [b1 (make-bundle {:version 1 :source echo-calc-v1-source :requested-capabilities #{:cap/kv-scoped}})
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}}
          [r1 _] (prpc/transition-plugin-registry (prpc/init-plugin-registry {:allow-describe? true}) (install-event b1 op-pol 1000))
          [_ fx-en] (prpc/transition-plugin-registry r1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          pins (:pins (first (filter #(= :plugin-pins (:kind %)) fx-en)))
          blobs {(:manifest-cid b1) (:manifest-bytes b1) (:source-cid b1) (:source-bytes b1)}
          reloaded (prpc/reload-durable-pins {:allow-describe? true} pins blobs 2000)
          tampered (prpc/reload-durable-pins {:allow-describe? true} pins
                                             (assoc blobs (:source-cid b1) (fressian/utf8->bytes "(defn handle [c p] {})"))
                                             2000)
          r0 {[pk-caller-1 :plugin.echo-calc/eval "q-1"] {:session-id "s1" :op-str "plugin.echo-calc/eval"}
              [pk-caller-1 :plugin.echo-calc/eval "q-2"] {:session-id "s2" :op-str "plugin.echo-calc/eval"}}
          r1-routes (prpc/prune-cancelled-reply-routes
                     r0 [{:fx/type :fx/emit :op :reply :kind :send-peer-rpc-res :sender pk-caller-1
                          :rpc-op :plugin.echo-calc/eval :req-id "q-1"
                          :response {:ok? false :error :plugin-cancelled-by-lifecycle}}])]
      (is (and (true? (get-in reloaded [:registry :allow-describe?]))
               (true? (get-in reloaded [:registry :plugins "echo-calc" :enabled?]))
               (= (:source b1) (get-in reloaded [:sources (:source-cid b1)]))
               (empty? (:diagnostics reloaded))
               (nil? (get-in tampered [:registry :plugins "echo-calc"]))
               (= :plugin-source-cid-mismatch (:reason (first (:diagnostics tampered))))
               (= 1 (count r1-routes))))
      (is (contains? r1-routes [pk-caller-1 :plugin.echo-calc/eval "q-2"])))))

;; =============================================================================
;; AuthZ, Scoped Capabilities, PQC Pointer Verification & Rotation Aliasing
;; =============================================================================

(deftest authz-capabilities-and-pqc-pointer-test
  (testing "Operator-tightened policy intersection, :cap/artifact-ro scoping, and :cap/snapshot-ro PII strip"
    (let [b (make-bundle {:requested-capabilities #{:cap/snapshot-ro}
                          :bounds {:max-eval-ms 5000 :max-steps 100000 :max-alloc-bytes 1048576}
                          :caller-policy {:allowed-peers #{pk-caller-1 pk-caller-2} :allow-dac-scope? true}})
          r-denied (prpc/intersect-operator-policy (:manifest b) {:granted-capabilities #{:cap/none}})
          r-ok (prpc/intersect-operator-policy
                (:manifest b)
                {:granted-capabilities #{:cap/snapshot-ro}
                 :bounds {:max-eval-ms 800 :max-steps 5000 :max-alloc-bytes 131072}
                 :caller-policy {:allowed-peers #{pk-caller-1} :allow-dac-scope? false}})
          op-art {:allowed-subnets #{"bitecho.org/dev" "bitecho.org/ops"} :allowed-prefixes ["plans"]}
          cid64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          san (schema/sanitize-plugin-snapshot
               {:status {:finalized-epoch 100 :lan-ip "192.168.1.5"}
                :peers {"p1" {:phase :open :ip "10.0.0.1" :hostname "box.local" :endpoint "udp://1.2.3.4:5011"}}})]
      (is (and (and (= :plugin-capability-denied (:error r-denied))
                    (true? (:ok? r-ok))
                    (= 800 (get-in r-ok [:effective-bounds :max-eval-ms]))
                    (= 5000 (get-in r-ok [:effective-bounds :max-steps]))
                    (= 131072 (get-in r-ok [:effective-bounds :max-alloc-bytes]))
                    (= #{pk-caller-1} (get-in r-ok [:effective-caller-policy :allowed-peers]))
                    (false? (get-in r-ok [:effective-caller-policy :allow-dac-scope?])))
               (= :plugin-artifact-ro-ambiguous-ref
                  (:error (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"} {:subnet "bitecho.org/dev" :cid cid64 :path "plans/x.edn"})))
               (= :plugin-artifact-ro-subnet-denied
                  (:error (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"} {:subnet "bitecho.org/ops" :cid cid64})))
               (= :plugin-artifact-ro-prefix-denied
                  (:error (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"} {:subnet "bitecho.org/dev" :path "secrets/k.edn"})))
               (= :plugin-artifact-ro-prefix-denied
                  (:error (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"} {:subnet "bitecho.org/dev" :path "plans-evil/secret.edn"})))
               (= :plugin-artifact-ro-invalid-path
                  (:error (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"} {:subnet "bitecho.org/dev" :path "plans/../secrets/k.edn"})))
               (= :plugin-artifact-ro-prefix-denied
                  (:error (schema/scope-artifact-ro-request {:allowed-subnets #{"bitecho.org/dev"} :allowed-prefixes []}
                                                            #{"bitecho.org/dev"} {:subnet "bitecho.org/dev" :path "plans/x.edn"})))
               (true? (:ok? (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"} {:subnet "bitecho.org/dev" :path "plans/ok.edn"})))))
      (let [r-ok-cid (schema/scope-artifact-ro-request op-art #{"bitecho.org/dev"}
                                                       {:subnet "bitecho.org/dev" :cid cid64 :max-bytes 999999 :timeout-ms 99999})]
        (is (and (true? (:ok? r-ok-cid))
                 (= schema/max-artifact-ro-bytes (:max-bytes r-ok-cid))
                 (= schema/max-artifact-ro-timeout-ms (:timeout-ms r-ok-cid)))))
      (is (and (= 100 (get-in san [:status :finalized-epoch]))
               (nil? (get-in san [:status :lan-ip]))
               (nil? (get-in san [:peers "p1" :ip]))
               (nil? (get-in san [:peers "p1" :hostname]))))
      (is (nil? (get-in san [:peers "p1" :endpoint])))))

  (testing "DAC :capability-invoke scope, :plugin/describe default-OFF, and :allowed-peers rotation/revocation"
    (let [pol {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
          v0-hex (fressian/bytes->hex (:public (crypto/generate-keypair)))
          v1-id (:principal-id (make-mldsa65-signer "hh3a-mldsa65-202"))
          other-id (:principal-id (make-mldsa65-signer "hh3a-mldsa65-203"))
          rot-reg (make-rotation-reg v0-hex v1-id 5)
          pol-v0 {:allowed-peers #{v0-hex} :allow-dac-scope? false}
          pol-v1 {:allowed-peers #{v1-id} :allow-dac-scope? false}
          [_ fx-desc-off] (prpc/transition-plugin-registry
                           (prpc/init-plugin-registry)
                           {:type :describe-plugins :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"} :now-ms 100})]
      (is (and (false? (:ok? (prpc/authorize-plugin-caller pol {:sender pk-caller-1 :member-subnets #{} :service-id "echo-calc" :op :plugin.echo-calc/eval})))
               (true? (:ok? (prpc/authorize-plugin-caller
                             pol {:sender pk-caller-1 :member-subnets #{} :service-id "echo-calc" :op :plugin.echo-calc/eval
                                  :dac {:verified? true :subject pk-caller-1 :ops #{:capability-invoke}
                                        :plugin-scopes #{[:plugin "echo-calc"]}}})))
               (and (= :plugin-describe-disabled (:reason (first (filter schema/diagnose? fx-desc-off))))
                    (true? (:ok? (prpc/authorize-plugin-caller pol-v0 {:sender v1-id :rotation-registry rot-reg})))
                    (true? (:ok? (prpc/authorize-plugin-caller pol-v1 {:sender v0-hex :rotation-registry rot-reg})))
                    (false? (:ok? (prpc/authorize-plugin-caller pol-v0 {:sender v1-id})))
                    (false? (:ok? (prpc/authorize-plugin-caller pol-v0 {:sender other-id :rotation-registry rot-reg}))))
               (= :plugin-caller-revoked
                  (:error (prpc/authorize-plugin-caller pol-v0 {:sender v1-id :rotation-registry rot-reg :revocation-ids #{v0-hex}})))))))

  (testing "verify-signed-pointer-for-plugin-install checks signature, target, expiry, PQC requirement, and rotation"
    (let [ed-kp (crypto/generate-keypair)
          ed-hex (fressian/bytes->hex (:public ed-kp))
          pqc-s (make-mldsa65-signer "hh3a-mldsa65-101")
          b1 (make-bundle {:version 1 :source echo-calc-v1-source})
          ed-ptr (data/sign-pointer (:private ed-kp)
                                    {:pointer/subnet "bitecho.org/dev" :pointer/path "plugins/echo-calc.edn"
                                     :pointer/seq 1 :pointer/authority ed-hex :pointer/target (:manifest-cid b1)
                                     :pointer/expires-epoch 50 :pointer/expires 2000 :pointer/leader-term 1
                                     :pointer/proof {:proof/type :self}})
          pqc-body {:pointer/subnet "bitecho.org/dev" :pointer/path "plugins/echo-calc.edn"
                    :pointer/seq 1 :pointer/authority (:principal-id pqc-s) :pointer/target (:manifest-cid b1)
                    :pointer/expires-epoch 100 :pointer/leader-term 1 :pointer/proof {:proof/type :self}}
          pqc-payload (data/canonical-pointer-signing-payload (data/canonical-pointer-map pqc-body))
          pqc-proof (:proof (principal/sign-principal-proof
                             (assoc pqc-s :context :pointer)
                             (crypto/canonical-signing-bytes pqc-payload)
                             (:dsa-provider pqc-s)))
          pqc-ptr (assoc pqc-body :pointer/sig-alg :mldsa65 :pointer/principal-proof pqc-proof)
          rot-reg (make-rotation-reg ed-hex (:principal-id pqc-s) 10)]
      (is (and (true? (:ok? (prpc/verify-signed-pointer-for-plugin-install ed-ptr (:manifest-cid b1))))
               (= :plugin-pointer-target-mismatch (:error (prpc/verify-signed-pointer-for-plugin-install ed-ptr "0000000000000000000000000000000000000000000000000000000000000000")))
               (= :plugin-pointer-signature-invalid (:error (prpc/verify-signed-pointer-for-plugin-install (assoc ed-ptr :pointer/sig "0000") (:manifest-cid b1))))
               (= :pointer-expired (get-in (prpc/verify-signed-pointer-for-plugin-install ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn" {:now-epoch 50}) [:detail :detail]))
               (true? (:ok? (prpc/verify-signed-pointer-for-plugin-install ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn" {:now-ms 99999999})))
               (= :pqc-identity-required (get-in (prpc/verify-signed-pointer-for-plugin-install ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn" {:require-pqc? true :now-epoch 10}) [:detail :detail]))
               (= :plugin-pointer-authority-rotated (:error (prpc/verify-signed-pointer-for-plugin-install ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn" {:rotation-registry rot-reg :now-epoch 10})))))
      (let [r-pqc (prpc/verify-signed-pointer-for-plugin-install
                   pqc-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                   {:require-pqc-identity? true :rotation-registry rot-reg :now-epoch 20 :dsa-provider (:dsa-provider pqc-s)})]
        (is (true? (:ok? r-pqc)) (pr-str r-pqc))
        (is (= (:principal-id pqc-s) (:actual-authority r-pqc)))))))

;; =============================================================================
;; Live Metered SCI Evaluation, End-to-End Lifecycle & CLI/Flag/Grant Wiring
;; =============================================================================

(deftest live-sci-eval-lifecycle-and-wiring-test
  (testing "Live SCI evaluation, RED aborts (alloc/step/depth), and :cap/snapshot-ro binding"
    (let [res (sci-plugin/eval-plugin-invocation
               {:source echo-calc-v1-source :handler-symbol "handle"
                :ctx {:sender pk-caller-1 :service-id "echo-calc" :op :plugin.echo-calc/eval
                      :req-id "r-1" :service-seq 1 :ts-ms 1000 :state {:count 4}}
                :payload {:nums [2 3 4] :csv "x.y.z"}
                :bounds {:max-eval-ms 1500 :max-steps 20000 :max-call-depth 32
                         :max-alloc-bytes 524288 :max-output-bytes 65536}})
          bomb "(defn dbl [s] (str s s))
                (defn handle [ctx p]
                  (let [s0 (get p :seed \"abcdefghij\")
                        s1 (dbl s0) s2 (dbl s1) s3 (dbl s2) s4 (dbl s3) s5 (dbl s4)
                        s6 (dbl s5) s7 (dbl s6) s8 (dbl s7) s9 (dbl s8) s10 (dbl s9)
                        s11 (dbl s10) s12 (dbl s11) s13 (dbl s12) s14 (dbl s13) s15 (dbl s14)]
                    {:ok? true :data {:len (count s15)}}))"
          r-alloc (sci-plugin/eval-plugin-invocation
                   {:source bomb :handler-symbol "handle" :ctx {:op :plugin.bomb/run}
                    :payload {:seed "abcdefghij"} :bounds {:max-alloc-bytes 32768 :max-steps 20000 :max-call-depth 32}})
          r-step (sci-plugin/eval-plugin-invocation
                  {:source "(defn handle [ctx p] {:ok? true :data {:v (mapv inc (get p :xs))}})"
                   :handler-symbol "handle" :ctx {:op :plugin.step/run}
                   :payload {:xs (vec (range 50))} :bounds {:max-steps 10 :max-alloc-bytes 524288 :max-call-depth 32}})
          r-depth (sci-plugin/eval-plugin-invocation
                   {:source "(defn f1 [x] (+ x 1)) (defn f2 [x] (f1 x)) (defn f3 [x] (f2 x)) (defn handle [ctx p] {:ok? true :data {:v (f3 1)}})"
                    :handler-symbol "handle" :ctx {:op :plugin.depth/run} :payload {}
                    :bounds {:max-call-depth 2 :max-steps 1000 :max-alloc-bytes 65536}})
          snap-src "(defn handle [ctx p] {:ok? true :data {:snap (get-in ctx [:caps :snapshot])}})"
          raw-snap {:status {:finalized-epoch 555 :lan-ip "192.168.1.99"} :peers {"p1" {:phase :open :ip "10.0.0.2"}}}
          r-snap-on (sci-plugin/eval-plugin-invocation
                     {:source snap-src :handler-symbol "handle" :ctx {:op :plugin.snap/run} :payload {}
                      :capabilities #{:cap/snapshot-ro} :snapshot raw-snap :bounds {:max-steps 1000 :max-alloc-bytes 65536}})
          r-snap-off (sci-plugin/eval-plugin-invocation
                      {:source snap-src :handler-symbol "handle" :ctx {:op :plugin.snap/run} :payload {}
                       :capabilities #{:cap/none} :snapshot raw-snap :bounds {:max-steps 1000 :max-alloc-bytes 65536}})]
      (is (and (true? (:ok? res))
               (= [4 6 8] (get-in res [:data :doubled]))
               (= 18 (get-in res [:data :total]))
               (= ["x" "y" "z"] (get-in res [:data :parts]))
               (and (vector? (get-in res [:data :joined])) (= [0 4 6 8] (get-in res [:data :joined])))
               (vector? (get-in res [:data :state-keys]))
               (= {:count 5} (:next-state res))
               (and (pos? (:steps res)) (pos? (:alloc-bytes res)))
               (= :plugin-alloc-limit (:error r-alloc))
               (= :plugin-step-limit (:error r-step))
               (= :plugin-call-depth-limit (:error r-depth))
               (= 555 (get-in r-snap-on [:data :snap :status :finalized-epoch]))
               (nil? (get-in r-snap-on [:data :snap :status :lan-ip]))
               (nil? (get-in r-snap-on [:data :snap :peers "p1" :ip]))))
      (is (nil? (get-in r-snap-off [:data :snap])))))

  (testing "Zero-roll install -> enable -> live SCI invoke -> upgrade v2 -> rollback v1 -> disable"
    (let [b1 (make-bundle {:version 1 :source echo-calc-v1-source :requested-capabilities #{:cap/kv-scoped}
                           :ops [{:op :plugin.echo-calc/eval :readonly? false}]})
          b2 (make-bundle {:version 2 :source echo-calc-v2-source :requested-capabilities #{:cap/kv-scoped}
                           :ops [{:op :plugin.echo-calc/eval :readonly? false}]})
          op-pol {:granted-capabilities #{:cap/kv-scoped} :caller-policy {:required-subnet "bitecho.org/dev"}}
          [r1 _] (prpc/transition-plugin-registry (prpc/init-plugin-registry) (install-event b1 op-pol 1000))
          [r2 _] (prpc/transition-plugin-registry r1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          [r3 fx3] (prpc/transition-plugin-registry
                    r2 {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/eval :req-id "live-1" :payload {:nums [5 10]} :now-ms 1010})
          exec-fx (first fx3)
          eval-res (sci-plugin/eval-plugin-invocation
                    {:source (:source b1) :handler-symbol "handle"
                     :ctx {:sender (:sender exec-fx) :service-id (:service-id exec-fx) :op (:rpc-op exec-fx)
                           :req-id (:req-id exec-fx) :service-seq (:service-seq exec-fx) :ts-ms 1010 :state (:state exec-fx)}
                     :payload (:payload exec-fx) :capabilities (:capabilities exec-fx) :bounds (:bounds exec-fx)})
          [r4 fx4] (prpc/transition-plugin-registry
                    r3 (merge {:type :complete-invoke :service-id "echo-calc" :sender pk-caller-1
                               :req-id "live-1" :generation (:generation exec-fx) :now-ms 1015}
                              eval-res))
          res-fx (first (filter #(= :send-peer-rpc-res (:kind %)) fx4))
          [r5 _] (prpc/transition-plugin-registry r4 (install-event b2 op-pol 2000))
          [r6 _] (prpc/transition-plugin-registry r5 {:type :rollback-plugin :service-id "echo-calc" :now-ms 2005})
          [r7 _] (prpc/transition-plugin-registry r6 {:type :disable-plugin :service-id "echo-calc" :now-ms 2010})
          [_ fx8] (prpc/transition-plugin-registry
                   r7 {:type :admit-invoke :sender pk-caller-1 :member-subnets #{"bitecho.org/dev"}
                       :op :plugin.echo-calc/eval :req-id "live-2" :payload {:nums [1]} :now-ms 2015})]
      (is (and (true? (get-in res-fx [:response :ok?]))
               (= 30 (get-in res-fx [:response :data :total]))
               (= {:count 1} (get-in r4 [:plugins "echo-calc" :kv-state]))
               (= 2 (get-in r5 [:plugins "echo-calc" :active :manifest :version]))
               (= 1 (get-in r6 [:plugins "echo-calc" :active :manifest :version]))))
      (is (= :plugin-disabled (:reason (first (filter schema/diagnose? fx8)))))))

  (testing "Rule 6 flags, CLI parsing, /statusz wire keys, peer-rpc gating, plugin-op replay bypass & PQC grant authZ"
    (let [reg-by-flag (into {} (map (juxt :flag identity)) flags/flag-registry)
          parsed-off (light-args/parse-light-node-args ["serve" "--state-dir" "/tmp/x"] {})
          parsed-on (light-args/parse-light-node-args ["serve" "--state-dir" "/tmp/x" "--enable-plugin-rpc" "--plugin-allow-describe"] {})
          cmd-inst (light-cli/build-cmd-map "plugin" ["install" "--name" "echo-calc" "--file" "/tmp/m.edn"
                                                      "--in" "/tmp/s.cljc" "--cid" "abc" "--authority" pk-auth-a
                                                      "--subnet" "bitecho.org/dev" "--mode" "cap/kv-scoped"])
          parsed-cmd (light-cli/parse-cli-command ["plugin" "list"])
          help (light-cli/public-help-payload "plugin")
          w-off (flags/security-flags->wire (flags/build-security-flags-echo {}))
          w-on (flags/security-flags->wire (flags/build-security-flags-echo {:enable-plugin-rpc? true :plugin-allow-describe? true}))
          cli-off (server-shared/parse-window1-pqc-cli-flags [])
          cli-on (server-shared/parse-window1-pqc-cli-flags ["--enable-plugin-rpc" "--plugin-allow-describe"])
          sz-off (server-shared/build-full-node-statusz-payload {:cfg {}})
          sz-on (server-shared/build-full-node-statusz-payload {:cfg {:enable-plugin-rpc? true :plugin-allow-describe? true}})
          st-off (hub-ops/enable-plugin-rpc-policy {} false false)
          st-on (hub-ops/enable-plugin-rpc-policy {} true false)
          st-desc (hub-ops/enable-plugin-rpc-policy {} true true)
          [st-granted _] (peer-rpc/reduce-peer-rpc-server (:peer-rpc-state st-on)
                                                          {:type :grant-peer :peer pk-caller-1
                                                           :allow #{:plugin.echo-calc/eval :plugin.svc-a/eval :plugin.svc-b/eval}})
          [st-deny fx-deny] (peer-rpc/reduce-peer-rpc-server (:peer-rpc-state st-off)
                                                             {:type :admit-req :req-id "p-off" :authenticated-sender pk-caller-1
                                                              :op :plugin.echo-calc/eval :now-ms 1000})
          [st-unauth fx-unauth] (peer-rpc/reduce-peer-rpc-server (:peer-rpc-state st-on)
                                                                 {:type :admit-req :req-id "p-unauth" :authenticated-sender pk-caller-1
                                                                  :op :plugin.echo-calc/eval :now-ms 1000})
          [st-a1 fx-a1] (peer-rpc/reduce-peer-rpc-server st-granted {:type :admit-req :req-id "r-1" :authenticated-sender pk-caller-1 :op :plugin.svc-a/eval :now-ms 1000})
          [st-a2 fx-a2] (peer-rpc/reduce-peer-rpc-server st-a1 {:type :admit-req :req-id "r-1" :authenticated-sender pk-caller-1 :op :plugin.svc-a/eval :now-ms 1005})
          [_ fx-b1] (peer-rpc/reduce-peer-rpc-server st-a2 {:type :admit-req :req-id "r-1" :authenticated-sender pk-caller-1 :op :plugin.svc-b/eval :now-ms 1010})
          issuer (make-mldsa65-signer "gate0b-n6-issuer")
          caller (make-mldsa65-signer "gate0b-n6-caller")
          other (make-mldsa65-signer "gate0b-n6-other")
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          good-grant (:grant (grant/issue-grant
                              issuer
                              {:grant/kind :peer-rpc :grant/issuer (:principal-id issuer) :grant/subject (:principal-id caller)
                               :grant/subnet "bitecho.org/dev" :grant/ops #{:plugin.echo-calc/eval :capability-invoke}
                               :grant/budget {:kind :none} :grant/not-before 1 :grant/expires 100
                               :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid gen-cid}
                              (:dsa-provider issuer)))
          base-ctx {:authenticated-sender (:principal-id caller) :op :plugin.echo-calc/eval
                    :trust-anchors #{(:principal-id issuer)} :current-epoch 20
                    :network-uri "devnet.bitecho.org" :genesis-cid gen-cid
                    :dsa-provider (:dsa-provider issuer) :now-ms 1000}
          pol-on (get-in st-on [:peer-rpc-state :policy])
          pol-desc (get-in st-desc [:peer-rpc-state :policy])]
      (doseq [[fl k] [["--enable-plugin-rpc" :enable-plugin-rpc?] ["--plugin-allow-describe" :plugin-allow-describe?]]]
        (let [entry (get reg-by-flag fl)]
          (is (and (some? entry) (= k (:config-key entry)) (false? (:default entry)) (true? (:security-relevant? entry))))
          (is (some #{fl} light-cli/known-command-flags))))
      (is (and (and (and (not (:enable-plugin-rpc? parsed-off)) (not (:plugin-allow-describe? parsed-off)))
                    (and (true? (:enable-plugin-rpc? parsed-on)) (true? (:plugin-allow-describe? parsed-on)))
                    (and (= "plugin" (get cmd-inst "cmd")) (= "install" (get cmd-inst "subcommand")) (= "echo-calc" (get cmd-inst "service_id")))
                    (and (true? (:ok? parsed-cmd)) (= "plugin" (:verb parsed-cmd)) (true? (get help "ok")) (= "plugin" (get help "verb"))))
               (and (false? (get w-off "plugin_rpc_enabled")) (false? (get w-off "plugin_allow_describe"))
                    (true? (get w-on "plugin_rpc_enabled")) (true? (get w-on "plugin_allow_describe")))
               (and (not (:enable-plugin-rpc? cli-off)) (not (:plugin-allow-describe? cli-off))
                    (true? (:enable-plugin-rpc? cli-on)) (true? (:plugin-allow-describe? cli-on)))
               (and (false? (get-in sz-off [:security_flags "plugin_rpc_enabled"])) (false? (get-in sz-off [:security_flags "plugin_allow_describe"]))
                    (true? (get-in sz-on [:security_flags "plugin_rpc_enabled"])) (true? (get-in sz-on [:security_flags "plugin_allow_describe"])))
               (and (false? (get-in st-off [:peer-rpc-state :policy :enable-plugin-rpc?]))
                    (true? (get-in st-desc [:peer-rpc-state :policy :plugin-allow-describe?])))
               (and (= :plugin-rpc-disabled (:reason (first (filter schema/diagnose? fx-deny))))
                    (= 1 (get-in st-deny [:diagnostics :denied]))
                    (= :peer-rpc-op-denied (:reason (first (filter schema/diagnose? fx-unauth))))
                    (= 1 (get-in st-unauth [:diagnostics :denied])))
               (= [:execute-peer-rpc :execute-peer-rpc :execute-peer-rpc]
                  (mapv #(:kind (first %)) [fx-a1 fx-a2 fx-b1]))
               (and (= :plugin-describe-disabled (:error (peer-rpc/authorize-peer-rpc pol-on {:authenticated-sender pk-caller-1 :op :plugin/describe :now-ms 1000})))
                    (true? (:ok? (peer-rpc/authorize-peer-rpc pol-desc {:authenticated-sender pk-caller-1 :op :plugin/describe :now-ms 1000})))
                    (true? (:ok? (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :grant good-grant))))
                    (true? (:ok? (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :dac good-grant))))
                    (false? (:ok? (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :grant (assoc good-grant :grant/expires 999))))))
               (false? (:ok? (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :authenticated-sender (:principal-id other) :grant good-grant)))))))))
