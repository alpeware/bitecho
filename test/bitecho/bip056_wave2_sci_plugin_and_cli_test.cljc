(ns bitecho.bip056-wave2-sci-plugin-and-cli-test
  "Strict-TDD Test Suite for BIP-056 Wave 2:
   - Lumen/Axiom L1 (local binding shadowing special-forms/higher-order ops rejected)
     & L2 (segment-boundary prefix match in `scope-artifact-ro-request`).
   - Lazy metered SCI sandbox evaluator (`bitecho.transport.sci-plugin/eval-plugin-invocation`)
     running live across JVM and Node CLJS: pure compute (`echo-calc`), `mapv`/`reduce`/
     `split`/`concat`/`keys`/`vals`, `:cap/kv-scoped` state update, `:cap/snapshot-ro` PII strip,
     and live synchronous `RED` aborts (`30`-step `str` doubling `:plugin-alloc-limit`,
     `:plugin-step-limit`, `:plugin-call-depth-limit`, literal-delimiter `split`).
   - `S-BIP056-R5`: End-to-end zero-roll lifecycle (`install -> enable -> invoke ->
     upgrade -> rollback -> disable`) + `--enable-plugin-rpc` CLI args/flag inventory."
  (:require [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as light-cli]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as prpc]
            [bitecho.transport.sci-plugin :as sci-plugin]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private pk-auth
  "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private pk-caller
  "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111")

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
  [version source]
  (let [src-bytes (fressian/utf8->bytes source)
        src-cid (crypto/sha256-hex src-bytes)
        manifest {:schema prpc/plugin-manifest-schema
                  :service-id "echo-calc"
                  :version version
                  :ops [{:op :plugin.echo-calc/eval :readonly? false}]
                  :requested-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                  :price-ech 0
                  :payment-mode :free
                  :bounds {:max-eval-ms 1500 :max-steps 20000 :max-call-depth 32
                           :max-alloc-bytes 524288 :max-output-bytes 65536 :max-state-bytes 262144}
                  :source-cid src-cid
                  :handler-symbol "handle"}
        mbytes (fressian/utf8->bytes (pr-str manifest))]
    {:manifest manifest
     :manifest-bytes mbytes
     :manifest-cid (crypto/sha256-hex mbytes)
     :source source
     :source-bytes src-bytes
     :source-cid src-cid}))

;; =============================================================================
;; 1. Lumen/Axiom Wave-1 Hardening Carry-Over L1 & L2
;; =============================================================================

(deftest wave2-prewire-l1-and-l2-test
  (testing "L1: binding names matching special-forms or higher-order-collection-ops are rejected"
    (let [r1 (prpc/validate-plugin-source "(defn handle [ctx p] (let [mapv (get p :f)] (mapv inc [1 2])))")
          r2 (prpc/validate-plugin-source "(defn handle [let p] p)")
          r3 (prpc/validate-plugin-source "(defn handle [ctx {:keys [reduce]}] reduce)")]
      (is (= :plugin-invalid-binding-pattern (:error r1)))
      (is (= :plugin-invalid-binding-pattern (:error r2)))
      (is (= :plugin-invalid-binding-pattern (:error r3)))))

  (testing "L2: scope-artifact-ro-request uses segment-boundary prefix matching"
    (let [op-art {:allowed-subnets #{"bitecho.org/dev"} :allowed-prefixes ["plans"]}
          r-evil (prpc/scope-artifact-ro-request op-art #{"bitecho.org/dev"}
                                                 {:subnet "bitecho.org/dev" :path "plans-evil/secret.edn"})
          r-ok (prpc/scope-artifact-ro-request op-art #{"bitecho.org/dev"}
                                               {:subnet "bitecho.org/dev" :path "plans/ok.edn"})]
      (is (= :plugin-artifact-ro-prefix-denied (:error r-evil)))
      (is (true? (:ok? r-ok))))))

;; =============================================================================
;; 2. Live Metered SCI Sandbox Evaluation (`sci_plugin/eval-plugin-invocation`)
;; =============================================================================

(deftest sci-plugin-live-metered-eval-and-red-aborts-test
  (testing "Valid echo-calc plugin executes in isolated metered SCI with strict vector concat/keys and literal split"
    (let [res (sci-plugin/eval-plugin-invocation
               {:source echo-calc-v1-source
                :handler-symbol "handle"
                :ctx {:sender pk-caller
                      :service-id "echo-calc"
                      :op :plugin.echo-calc/eval
                      :req-id "r-1"
                      :service-seq 1
                      :ts-ms 1000
                      :state {:count 4}}
                :payload {:nums [2 3 4] :csv "x.y.z"}
                :bounds {:max-eval-ms 1500 :max-steps 20000 :max-call-depth 32
                         :max-alloc-bytes 524288 :max-output-bytes 65536}})]
      (is (true? (:ok? res)) (pr-str res))
      (is (= [4 6 8] (get-in res [:data :doubled])))
      (is (= 18 (get-in res [:data :total])))
      (is (= ["x" "y" "z"] (get-in res [:data :parts])))
      (is (vector? (get-in res [:data :joined])))
      (is (= [0 4 6 8] (get-in res [:data :joined])))
      (is (vector? (get-in res [:data :state-keys])))
      (is (= {:count 5} (:next-state res)))
      (is (pos? (:steps res)))
      (is (pos? (:alloc-bytes res)))))

  (testing "Live RED abort inside SCI: 20-step exponential str doubling hits :plugin-alloc-limit synchronously"
    (let [bomb "(defn dbl [s] (str s s))
                (defn handle [ctx p]
                  (let [s0 (get p :seed \"abcdefghij\")
                        s1 (dbl s0) s2 (dbl s1) s3 (dbl s2) s4 (dbl s3) s5 (dbl s4)
                        s6 (dbl s5) s7 (dbl s6) s8 (dbl s7) s9 (dbl s8) s10 (dbl s9)
                        s11 (dbl s10) s12 (dbl s11) s13 (dbl s12) s14 (dbl s13) s15 (dbl s14)]
                    {:ok? true :data {:len (count s15)}}))"
          res (sci-plugin/eval-plugin-invocation
               {:source bomb
                :handler-symbol "handle"
                :ctx {:op :plugin.bomb/run}
                :payload {:seed "abcdefghij"}
                :bounds {:max-alloc-bytes 32768 :max-steps 20000 :max-call-depth 32}})]
      (is (false? (:ok? res)))
      (is (= :plugin-alloc-limit (:error res)))))

  (testing "Live RED abort inside SCI: step-budget overflow hits :plugin-step-limit"
    (let [src "(defn handle [ctx p] {:ok? true :data {:v (mapv inc (get p :xs))}})"
          res (sci-plugin/eval-plugin-invocation
               {:source src
                :handler-symbol "handle"
                :ctx {:op :plugin.step/run}
                :payload {:xs (vec (range 50))}
                :bounds {:max-steps 10 :max-alloc-bytes 524288 :max-call-depth 32}})]
      (is (false? (:ok? res)))
      (is (= :plugin-step-limit (:error res)))))

  (testing "Live RED abort inside SCI: call-depth > max-call-depth hits :plugin-call-depth-limit"
    (let [src "(defn f1 [x] (+ x 1))
               (defn f2 [x] (f1 x))
               (defn f3 [x] (f2 x))
               (defn handle [ctx p] {:ok? true :data {:v (f3 1)}})"
          res (sci-plugin/eval-plugin-invocation
               {:source src
                :handler-symbol "handle"
                :ctx {:op :plugin.depth/run}
                :payload {}
                :bounds {:max-call-depth 2 :max-steps 1000 :max-alloc-bytes 65536}})]
      (is (false? (:ok? res)))
      (is (= :plugin-call-depth-limit (:error res)))))

  (testing ":cap/snapshot-ro binds PII-stripped snapshot when granted, absent when not granted"
    (let [src "(defn handle [ctx p] {:ok? true :data {:snap (get-in ctx [:caps :snapshot])}})"
          raw-snap {:status {:finalized-epoch 555 :lan-ip "192.168.1.99"}
                    :peers {"p1" {:phase :open :ip "10.0.0.2"}}}
          r-granted (sci-plugin/eval-plugin-invocation
                     {:source src
                      :handler-symbol "handle"
                      :ctx {:op :plugin.snap/run}
                      :payload {}
                      :capabilities #{:cap/snapshot-ro}
                      :snapshot raw-snap
                      :bounds {:max-steps 1000 :max-alloc-bytes 65536}})
          r-denied (sci-plugin/eval-plugin-invocation
                    {:source src
                     :handler-symbol "handle"
                     :ctx {:op :plugin.snap/run}
                     :payload {}
                     :capabilities #{:cap/none}
                     :snapshot raw-snap
                     :bounds {:max-steps 1000 :max-alloc-bytes 65536}})]
      (is (true? (:ok? r-granted)) (pr-str r-granted))
      (is (= 555 (get-in r-granted [:data :snap :status :finalized-epoch])))
      (is (nil? (get-in r-granted [:data :snap :status :lan-ip])))
      (is (nil? (get-in r-granted [:data :snap :peers "p1" :ip])))
      (is (nil? (get-in r-denied [:data :snap]))))))

;; =============================================================================
;; 3. S-BIP056-R5: Zero-Roll Lifecycle & CLI/Policy Wiring
;; =============================================================================

(deftest s-bip056-r5-zero-roll-lifecycle-and-cli-flags-test
  (testing "Zero-roll install -> enable -> live SCI invoke -> upgrade v2 -> rollback v1 (.lkg) -> disable"
    (let [b1 (make-bundle 1 echo-calc-v1-source)
          b2 (make-bundle 2 echo-calc-v2-source)
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev"}}
          [r1 _] (prpc/transition-plugin-registry
                  (prpc/init-plugin-registry)
                  {:type :install-plugin
                   :manifest-bytes (:manifest-bytes b1)
                   :expected-manifest-cid (:manifest-cid b1)
                   :source-bytes (:source-bytes b1)
                   :expected-authority pk-auth
                   :actual-authority pk-auth
                   :operator-policy op-pol
                   :now-ms 1000})
          [r2 _] (prpc/transition-plugin-registry r1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          [r3 fx3] (prpc/transition-plugin-registry
                    r2 {:type :admit-invoke
                        :sender pk-caller
                        :member-subnets #{"bitecho.org/dev"}
                        :op :plugin.echo-calc/eval
                        :req-id "live-1"
                        :payload {:nums [5 10]}
                        :now-ms 1010})
          exec-fx (first fx3)
          eval-res (sci-plugin/eval-plugin-invocation
                    {:source (:source b1)
                     :handler-symbol "handle"
                     :ctx {:sender (:sender exec-fx)
                           :service-id (:service-id exec-fx)
                           :op (:rpc-op exec-fx)
                           :req-id (:req-id exec-fx)
                           :service-seq (:service-seq exec-fx)
                           :ts-ms 1010
                           :state (:state exec-fx)}
                     :payload (:payload exec-fx)
                     :capabilities (:capabilities exec-fx)
                     :bounds (:bounds exec-fx)})
          [r4 fx4] (prpc/transition-plugin-registry
                    r3 (merge {:type :complete-invoke
                               :service-id "echo-calc"
                               :sender pk-caller
                               :req-id "live-1"
                               :generation (:generation exec-fx)
                               :now-ms 1015}
                              eval-res))
          res-fx (first (filter #(= :send-peer-rpc-res (:op %)) fx4))
          ;; Upgrade to v2 and rollback to v1 (.lkg)
          [r5 _] (prpc/transition-plugin-registry
                  r4 {:type :install-plugin
                      :manifest-bytes (:manifest-bytes b2)
                      :expected-manifest-cid (:manifest-cid b2)
                      :source-bytes (:source-bytes b2)
                      :expected-authority pk-auth
                      :actual-authority pk-auth
                      :operator-policy op-pol
                      :now-ms 2000})
          [r6 _] (prpc/transition-plugin-registry r5 {:type :rollback-plugin :service-id "echo-calc" :now-ms 2005})
          [r7 _] (prpc/transition-plugin-registry r6 {:type :disable-plugin :service-id "echo-calc" :now-ms 2010})
          [_ fx8] (prpc/transition-plugin-registry
                   r7 {:type :admit-invoke
                       :sender pk-caller
                       :member-subnets #{"bitecho.org/dev"}
                       :op :plugin.echo-calc/eval
                       :req-id "live-2"
                       :payload {:nums [1]}
                       :now-ms 2015})]
      (is (true? (get-in res-fx [:response :ok?])))
      (is (= 30 (get-in res-fx [:response :data :total])))
      (is (= {:count 1} (get-in r4 [:plugins "echo-calc" :kv-state])))
      (is (= 2 (get-in r5 [:plugins "echo-calc" :active :manifest :version])))
      (is (= 1 (get-in r6 [:plugins "echo-calc" :active :manifest :version])))
      (is (= :plugin-disabled (:reason (first (filter #(= :fx/diagnose (:fx/type %)) fx8)))))))

  (testing "peer-rpc & CLI --enable-plugin-rpc flag is default OFF and gates :plugin.*/* fail-closed"
    (let [parsed-off (light-args/parse-light-node-args ["serve" "--state-dir" "/tmp/x"] {})
          parsed-on (light-args/parse-light-node-args ["serve" "--state-dir" "/tmp/x" "--enable-plugin-rpc"] {})
          cmd-inst (light-cli/build-cmd-map "plugin" ["install" "--name" "echo-calc" "--file" "/tmp/m.edn"
                                                      "--in" "/tmp/s.cljc" "--cid" "abc" "--authority" pk-auth
                                                      "--subnet" "bitecho.org/dev" "--mode" "cap/kv-scoped"])
          st-off (hub-ops/enable-plugin-rpc-policy {} false)
          st-on (hub-ops/enable-plugin-rpc-policy {} true)
          [st-on-granted _] (peer-rpc/reduce-peer-rpc-server
                             (:peer-rpc-state st-on)
                             {:type :grant-peer :peer pk-caller :allow #{:plugin.echo-calc/eval}})
          [st-deny fx-deny] (peer-rpc/reduce-peer-rpc-server
                             (:peer-rpc-state st-off)
                             {:type :admit-req
                              :req-id "p-off-1"
                              :authenticated-sender pk-caller
                              :op :plugin.echo-calc/eval
                              :now-ms 1000})
          [st-unauth fx-unauth] (peer-rpc/reduce-peer-rpc-server
                                 (:peer-rpc-state st-on)
                                 {:type :admit-req
                                  :req-id "p-on-unauth"
                                  :authenticated-sender pk-caller
                                  :op :plugin.echo-calc/eval
                                  :now-ms 1000})
          [_ fx-allow] (peer-rpc/reduce-peer-rpc-server
                        st-on-granted
                        {:type :admit-req
                         :req-id "p-on-1"
                         :authenticated-sender pk-caller
                         :op :plugin.echo-calc/eval
                         :now-ms 1000})]
      (is (not (:enable-plugin-rpc? parsed-off)))
      (is (true? (:enable-plugin-rpc? parsed-on)))
      (is (some #{"--enable-plugin-rpc"} light-cli/known-command-flags))
      (is (= "plugin" (get cmd-inst "cmd")))
      (is (= "install" (get cmd-inst "subcommand")))
      (is (= "echo-calc" (get cmd-inst "service_id")))
      (is (= :plugin-rpc-disabled (:reason (first (filter #(= :fx/diagnose (:fx/type %)) fx-deny)))))
      (is (= 1 (get-in st-deny [:diagnostics :denied])))
      (is (= :peer-rpc-op-denied (:reason (first (filter #(= :fx/diagnose (:fx/type %)) fx-unauth)))))
      (is (= 1 (get-in st-unauth [:diagnostics :denied])))
      (is (= :execute-peer-rpc (:op (first fx-allow)))))))

(deftest lumen-wave2-r1-regressions-test
  (testing "M1: peer-rpc lets plugin-op? bypass global [sender req-id] replay so plugin_rpc scoped idempotency is authoritative"
    (let [[st0 _] (peer-rpc/reduce-peer-rpc-server
                   (:peer-rpc-state (hub-ops/enable-plugin-rpc-policy {} true))
                   {:type :grant-peer :peer pk-caller :allow #{:plugin.svc-a/eval :plugin.svc-b/eval}})
          [st1 fx1] (peer-rpc/reduce-peer-rpc-server
                     st0 {:type :admit-req
                          :req-id "r-1"
                          :authenticated-sender pk-caller
                          :op :plugin.svc-a/eval
                          :now-ms 1000})
          [st2 fx2] (peer-rpc/reduce-peer-rpc-server
                     st1 {:type :admit-req
                          :req-id "r-1"
                          :authenticated-sender pk-caller
                          :op :plugin.svc-a/eval
                          :now-ms 1005})
          [_ fx3] (peer-rpc/reduce-peer-rpc-server
                   st2 {:type :admit-req
                        :req-id "r-1"
                        :authenticated-sender pk-caller
                        :op :plugin.svc-b/eval
                        :now-ms 1010})]
      (is (= :execute-peer-rpc (:op (first fx1))))
      (is (= :execute-peer-rpc (:op (first fx2))))
      (is (= :execute-peer-rpc (:op (first fx3))))))

  (testing "L1: __enter__, __exit__, and allowed-core-symbols are rejected as defn names and binding params"
    (let [r1 (prpc/validate-plugin-source "(defn __enter__ [] nil) (defn handle [ctx p] {:ok? true})")
          r2 (prpc/validate-plugin-source "(defn f1 [__enter__ __exit__] 1) (defn handle [ctx p] {:ok? true})")
          r3 (prpc/validate-plugin-source "(defn str [x] x) (defn handle [ctx p] {:ok? true})")]
      (is (= :plugin-invalid-top-level-form (:error r1)))
      (is (= :plugin-invalid-binding-pattern (:error r2)))
      (is (= :plugin-invalid-top-level-form (:error r3)))))

  (testing "L2: cli/parse-cli-command and cli/public-help-payload recognize plugin verb"
    (let [parsed (light-cli/parse-cli-command ["plugin" "list"])
          help (light-cli/public-help-payload "plugin")]
      (is (true? (:ok? parsed)) (pr-str parsed))
      (is (= "plugin" (:verb parsed)))
      (is (true? (get help "ok")) (pr-str help))
      (is (= "plugin" (get help "verb"))))))

(deftest wave2b-pre-enablement-hardening-test
  (testing "M1: reload-durable-pins restores verified plugins & fails closed on tampered/missing blobs"
    (let [b1 (make-bundle 1 echo-calc-v1-source)
          op-pol {:granted-capabilities #{:cap/kv-scoped}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}}
          [r1 _] (prpc/transition-plugin-registry
                  (prpc/init-plugin-registry {:allow-describe? true})
                  {:type :install-plugin
                   :manifest-bytes (:manifest-bytes b1)
                   :expected-manifest-cid (:manifest-cid b1)
                   :source-bytes (:source-bytes b1)
                   :expected-authority pk-auth
                   :actual-authority pk-auth
                   :operator-policy op-pol
                   :now-ms 1000})
          [_ fx-en] (prpc/transition-plugin-registry r1 {:type :enable-plugin :service-id "echo-calc" :now-ms 1001})
          pins (:pins (first (filter #(= :persist-plugin-pins (:op %)) fx-en)))
          blobs {(:manifest-cid b1) (:manifest-bytes b1)
                 (:source-cid b1) (:source-bytes b1)}
          reloaded (prpc/reload-durable-pins {:allow-describe? true} pins blobs 2000)
          tampered (prpc/reload-durable-pins {:allow-describe? true} pins
                                             (assoc blobs (:source-cid b1) (fressian/utf8->bytes "(defn handle [c p] {})"))
                                             2000)]
      (is (true? (get-in reloaded [:registry :allow-describe?])))
      (is (true? (get-in reloaded [:registry :plugins "echo-calc" :enabled?])))
      (is (= (:source b1) (get-in reloaded [:sources (:source-cid b1)])))
      (is (empty? (:diagnostics reloaded)))
      (is (nil? (get-in tampered [:registry :plugins "echo-calc"])))
      (is (= :plugin-source-cid-mismatch (:reason (first (:diagnostics tampered)))))))

  (testing "M2: verify-signed-pointer-for-plugin-install verifies cryptographic pointer signature & target"
    (let [kp (crypto/generate-keypair)
          auth-hex (fressian/bytes->hex (:public kp))
          b1 (make-bundle 1 echo-calc-v1-source)
          ptr (data/sign-pointer (:private kp)
                                 {:pointer/subnet "bitecho.org/dev"
                                  :pointer/path "plugins/echo-calc.edn"
                                  :pointer/seq 1
                                  :pointer/authority auth-hex
                                  :pointer/target (:manifest-cid b1)
                                  :pointer/leader-term 1
                                  :pointer/proof {:proof/type :self}})
          v-ok (prpc/verify-signed-pointer-for-plugin-install ptr (:manifest-cid b1))
          v-bad-target (prpc/verify-signed-pointer-for-plugin-install ptr (apply str (repeat 64 "0")))
          v-bad-sig (prpc/verify-signed-pointer-for-plugin-install (assoc ptr :pointer/sig "0000") (:manifest-cid b1))]
      (is (true? (:ok? v-ok)) (pr-str v-ok))
      (is (= auth-hex (:actual-authority v-ok)))
      (is (= :plugin-pointer-target-mismatch (:error v-bad-target)))
      (is (= :plugin-pointer-signature-invalid (:error v-bad-sig)))))

  (testing "L1 + --plugin-allow-describe: prune-cancelled-reply-routes & opt-in flag"
    (let [r0 {[pk-caller :plugin.echo-calc/eval "q-1"] {:session-id "s1" :op-str "plugin.echo-calc/eval"}
              [pk-caller :plugin.echo-calc/eval "q-2"] {:session-id "s2" :op-str "plugin.echo-calc/eval"}}
          r1 (prpc/prune-cancelled-reply-routes
              r0 [{:fx/type :fx/emit
                   :op :send-peer-rpc-res
                   :sender pk-caller
                   :rpc-op :plugin.echo-calc/eval
                   :req-id "q-1"
                   :response {:ok? false :error :plugin-cancelled-by-lifecycle}}])
          p-off (light-args/parse-light-node-args ["serve" "--state-dir" "/tmp/x"] {})
          p-on (light-args/parse-light-node-args ["serve" "--state-dir" "/tmp/x" "--plugin-allow-describe"] {})]
      (is (= 1 (count r1)))
      (is (contains? r1 [pk-caller :plugin.echo-calc/eval "q-2"]))
      (is (not (:plugin-allow-describe? p-off)))
      (is (true? (:plugin-allow-describe? p-on)))
      (is (some #{"--plugin-allow-describe"} light-cli/known-command-flags)))))

(defn- make-mldsa65-signer
  [seed-n]
  (let [dsa-prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "hh3a-mldsa65-" seed-n))))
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

(deftest gate-hh3a-pointer-install-pqc-rotation-expiry-test
  (testing "Gate HH-3a #1: verify-signed-pointer-for-plugin-install enforces PQC, rotation-registry, and expiry"
    (let [ed-kp (crypto/generate-keypair)
          ed-hex (fressian/bytes->hex (:public ed-kp))
          pqc-s (make-mldsa65-signer 101)
          b1 (make-bundle 1 echo-calc-v1-source)
          ed-ptr (data/sign-pointer (:private ed-kp)
                                    {:pointer/subnet "bitecho.org/dev"
                                     :pointer/path "plugins/echo-calc.edn"
                                     :pointer/seq 1
                                     :pointer/authority ed-hex
                                     :pointer/target (:manifest-cid b1)
                                     :pointer/expires-epoch 50
                                     :pointer/expires 2000
                                     :pointer/leader-term 1
                                     :pointer/proof {:proof/type :self}})
          pqc-body {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "plugins/echo-calc.edn"
                    :pointer/seq 1
                    :pointer/authority (:principal-id pqc-s)
                    :pointer/target (:manifest-cid b1)
                    :pointer/expires-epoch 100
                    :pointer/leader-term 1
                    :pointer/proof {:proof/type :self}}
          pqc-canon (data/canonical-pointer-map pqc-body)
          pqc-payload (data/canonical-pointer-signing-payload pqc-canon)
          pqc-proof (:proof (principal/sign-principal-proof
                             (assoc pqc-s :context :pointer)
                             (crypto/canonical-signing-bytes pqc-payload)
                             (:dsa-provider pqc-s)))
          pqc-ptr (assoc pqc-body
                         :pointer/sig-alg :mldsa65
                         :pointer/principal-proof pqc-proof)
          rot-reg (make-rotation-reg ed-hex (:principal-id pqc-s) 10)]
      ;; Expired by epoch
      (let [r-exp-ep (prpc/verify-signed-pointer-for-plugin-install
                      ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                      {:now-epoch 50})]
        (is (false? (:ok? r-exp-ep)))
        (is (= :pointer-expired (get-in r-exp-ep [:detail :detail]))))
      ;; Expired by ms
      (let [r-exp-ms (prpc/verify-signed-pointer-for-plugin-install
                      ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                      {:now-ms 99999999})]
        (is (false? (:ok? r-exp-ms)))
        (is (= :pointer-expired (get-in r-exp-ms [:detail :detail]))))
      ;; Classical Ed25519 rejected under :require-pqc? true
      (let [r-pqc-req (prpc/verify-signed-pointer-for-plugin-install
                       ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                       {:require-pqc? true :now-epoch 10})]
        (is (false? (:ok? r-pqc-req)))
        (is (= :pqc-identity-required (get-in r-pqc-req [:detail :detail]))))
      ;; Rotated-away authority rejected fail-closed
      (let [r-rot (prpc/verify-signed-pointer-for-plugin-install
                   ed-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                   {:rotation-registry rot-reg :now-epoch 10})]
        (is (false? (:ok? r-rot)))
        (is (= :plugin-pointer-authority-rotated (:error r-rot))))
      ;; PQC 0x03 ML-DSA-65 pointer succeeds under :require-pqc-identity? true
      (let [r-pqc-ok (prpc/verify-signed-pointer-for-plugin-install
                      pqc-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                      {:require-pqc-identity? true :rotation-registry rot-reg :now-epoch 20
                       :dsa-provider (:dsa-provider pqc-s)})]
        (is (true? (:ok? r-pqc-ok)) (pr-str r-pqc-ok))
        (is (= (:principal-id pqc-s) (:actual-authority r-pqc-ok))))
      ;; Generative expiry boundary check
      (let [prop-res (tc/quick-check
                      20
                      (prop/for-all [now-ep (gen/choose 1 150)]
                                    (let [r (prpc/verify-signed-pointer-for-plugin-install
                                             pqc-ptr (:manifest-cid b1) "bitecho.org/dev" "plugins/echo-calc.edn"
                                             {:require-pqc-identity? true :now-epoch now-ep
                                              :dsa-provider (:dsa-provider pqc-s)})]
                                      (if (< now-ep 100)
                                        (true? (:ok? r))
                                        (and (false? (:ok? r))
                                             (= :pointer-expired (get-in r [:detail :detail])))))))]
        (is (:pass? prop-res) (pr-str prop-res))))))

(deftest gate-hh3a-allowed-peers-rotation-alias-test
  (testing "Gate HH-3a #3 (V-HH3-2): :allowed-peers rotation-registry alias matching (v0 <-> v1 0x03/0x04)"
    (let [v0-kp (crypto/generate-keypair)
          v0-hex (fressian/bytes->hex (:public v0-kp))
          v1-s (make-mldsa65-signer 202)
          v1-id (:principal-id v1-s)
          other-id (:principal-id (make-mldsa65-signer 203))
          rot-reg (make-rotation-reg v0-hex v1-id 5)
          pol-v0 {:allowed-peers #{v0-hex} :allow-dac-scope? false}
          pol-v1 {:allowed-peers #{v1-id} :allow-dac-scope? false}]
      (is (true? (:ok? (prpc/authorize-plugin-caller pol-v0 {:sender v1-id :rotation-registry rot-reg}))))
      (is (true? (:ok? (prpc/authorize-plugin-caller pol-v1 {:sender v0-hex :rotation-registry rot-reg}))))
      (is (false? (:ok? (prpc/authorize-plugin-caller pol-v0 {:sender v1-id}))))
      (is (false? (:ok? (prpc/authorize-plugin-caller pol-v0 {:sender other-id :rotation-registry rot-reg}))))
      (let [rev-res (prpc/authorize-plugin-caller
                     pol-v0 {:sender v1-id :rotation-registry rot-reg :revoked-ids #{v0-hex}})]
        (is (false? (:ok? rev-res)))
        (is (= :plugin-caller-revoked (:error rev-res))))
      (let [prop-res (tc/quick-check
                      15
                      (prop/for-all [use-v1-caller? gen/boolean
                                     use-v1-allow? gen/boolean]
                                    (let [pol {:allowed-peers #{(if use-v1-allow? v1-id v0-hex)}
                                               :allow-dac-scope? false}
                                          caller (if use-v1-caller? v1-id v0-hex)
                                          r (prpc/authorize-plugin-caller
                                             pol {:sender caller :rotation-registry rot-reg})]
                                      (true? (:ok? r)))))]
        (is (:pass? prop-res) (pr-str prop-res))))))

(deftest gate-hh3a-sci-plugin-next-state-hex-purity-test
  (testing "Gate HH-3a #7: sci_plugin hex-normalizes raw byte arrays in :next-state (0 #object in EDN)"
    (let [src "(defn handle [ctx payload]
                 {:ok? true
                  :data {:ok true}
                  :next-state {:raw (:raw payload) :nested {:inner (:raw payload)}}})"
          prop-res (tc/quick-check
                    20
                    (prop/for-all [bs (gen/not-empty (gen/vector (gen/choose 0 255) 1 32))]
                                  (let [raw-bytes (fressian/utf8->bytes (apply str (map char (map #(mod % 95) bs))))
                                        res (sci-plugin/eval-plugin-invocation
                                             {:source src
                                              :handler-symbol "handle"
                                              :ctx {:sender pk-caller :service-id "echo-calc" :op :plugin.echo-calc/eval :req-id "r1"}
                                              :payload {:raw raw-bytes}
                                              :capabilities #{:cap/kv-scoped}
                                              :bounds {:max-eval-ms 1000 :max-steps 5000}})
                                        ns-str (pr-str (:next-state res))
                                        rt (edn/read-string {:readers {}} ns-str)]
                                    (and (true? (:ok? res))
                                         (not (str/includes? ns-str "#object"))
                                         (string? (:raw rt))
                                         (= (fressian/bytes->hex raw-bytes) (:raw rt))
                                         (= (:raw rt) (get-in rt [:nested :inner]))))))]
      (is (:pass? prop-res) (pr-str prop-res)))))

(deftest gate-hh3a-rule6-flags-and-statusz-observability-test
  (testing "Gate HH-3a #6 & #7: Rule 6 flags, CLI parsing, /statusz wire keys, and hub-ops policy parity (strictly default-OFF)"
    (let [reg-by-flag (into {} (map (juxt :flag identity)) flags/flag-registry)]
      (doseq [[fl k] [["--enable-plugin-rpc" :enable-plugin-rpc?]
                      ["--plugin-allow-describe" :plugin-allow-describe?]]]
        (let [entry (get reg-by-flag fl)]
          (is (some? entry) (str "missing flag in registry: " fl))
          (is (= k (:config-key entry)))
          (is (false? (:default entry)))
          (is (true? (:security-relevant? entry))))))
    (let [w-off (flags/security-flags->wire (flags/build-security-flags-echo {}))
          w-on (flags/security-flags->wire
                (flags/build-security-flags-echo {:enable-plugin-rpc? true
                                                  :plugin-allow-describe? true}))
          cli-off (server-shared/parse-window1-pqc-cli-flags [])
          cli-on (server-shared/parse-window1-pqc-cli-flags ["--enable-plugin-rpc" "--plugin-allow-describe"])
          sz-off (server-shared/build-full-node-statusz-payload {:cfg {}})
          sz-on (server-shared/build-full-node-statusz-payload
                 {:cfg {:enable-plugin-rpc? true :plugin-allow-describe? true}})
          pol-off (hub-ops/enable-plugin-rpc-policy {} false false)
          pol-on (hub-ops/enable-plugin-rpc-policy {} true true)]
      (is (false? (get w-off "plugin_rpc_enabled")))
      (is (false? (get w-off "plugin_allow_describe")))
      (is (true? (get w-on "plugin_rpc_enabled")))
      (is (true? (get w-on "plugin_allow_describe")))
      (is (not (:enable-plugin-rpc? cli-off)))
      (is (not (:plugin-allow-describe? cli-off)))
      (is (true? (:enable-plugin-rpc? cli-on)))
      (is (true? (:plugin-allow-describe? cli-on)))
      (is (false? (get-in sz-off [:security_flags "plugin_rpc_enabled"])))
      (is (false? (get-in sz-off [:security_flags "plugin_allow_describe"])))
      (is (true? (get-in sz-on [:security_flags "plugin_rpc_enabled"])))
      (is (true? (get-in sz-on [:security_flags "plugin_allow_describe"])))
      (is (false? (get-in pol-off [:peer-rpc-state :policy :enable-plugin-rpc?])))
      (is (false? (get-in pol-off [:peer-rpc-state :policy :plugin-allow-describe?])))
      (is (true? (get-in pol-on [:peer-rpc-state :policy :enable-plugin-rpc?])))
      (is (true? (get-in pol-on [:peer-rpc-state :policy :plugin-allow-describe?]))))))

(deftest gate-0b-n6-jvm-light-plugin-rpc-fail-closed-grant-and-dac-test
  (testing "N6: peer-rpc rejects unauthorized :plugin.*/* and :plugin/describe fail-closed even when --enable-plugin-rpc is true"
    (let [pol-on (get-in (hub-ops/enable-plugin-rpc-policy {} true false) [:peer-rpc-state :policy])
          pol-desc (get-in (hub-ops/enable-plugin-rpc-policy {} true true) [:peer-rpc-state :policy])
          r-unauth-invoke (peer-rpc/authorize-peer-rpc
                           pol-on {:authenticated-sender pk-caller
                                   :op :plugin.echo-calc/eval
                                   :now-ms 1000})
          r-desc-off (peer-rpc/authorize-peer-rpc
                      pol-on {:authenticated-sender pk-caller
                              :op :plugin/describe
                              :now-ms 1000})
          r-desc-on (peer-rpc/authorize-peer-rpc
                     pol-desc {:authenticated-sender pk-caller
                               :op :plugin/describe
                               :now-ms 1000})]
      (is (false? (:ok? r-unauth-invoke)))
      (is (= :peer-rpc-op-denied (:error r-unauth-invoke)))
      (is (= :fx/diagnose (get-in r-unauth-invoke [:diagnose :fx/type])))
      (is (false? (:ok? r-desc-off)))
      (is (= :plugin-describe-disabled (:error r-desc-off)))
      (is (true? (:ok? r-desc-on)))))

  (testing "N6: verified PQC :grant-v1 authorizes plugin invoke; forged/wrong-grantee grant fails closed"
    (let [prov (pqc/default-mldsa65-provider)
          mk-dsa (fn [tag]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp) :principal-id pid}))
          issuer (mk-dsa "gate0b-n6-issuer")
          caller (mk-dsa "gate0b-n6-caller")
          other (mk-dsa "gate0b-n6-other")
          issuer-id (:principal-id issuer)
          caller-id (:principal-id caller)
          other-id (:principal-id other)
          pol-on (get-in (hub-ops/enable-plugin-rpc-policy {} true false) [:peer-rpc-state :policy])
          gen-cid (apply str (repeat 64 "a"))
          good-grant (:grant
                      (grant/issue-grant
                       issuer
                       {:grant/kind :peer-rpc
                        :grant/issuer issuer-id
                        :grant/subject caller-id
                        :grant/subnet "bitecho.org/dev"
                        :grant/ops #{:plugin.echo-calc/eval :capability-invoke}
                        :grant/budget {:kind :none}
                        :grant/not-before 1
                        :grant/expires 100
                        :grant/network-uri "devnet.bitecho.org"
                        :grant/genesis-cid gen-cid}
                       prov))
          forged-grant (assoc good-grant :grant/expires 999)
          base-ctx {:authenticated-sender caller-id
                    :op :plugin.echo-calc/eval
                    :trust-anchors #{issuer-id}
                    :current-epoch 20
                    :network-uri "devnet.bitecho.org"
                    :genesis-cid gen-cid
                    :dsa-provider prov
                    :now-ms 1000}
          r-good (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :grant good-grant))
          r-good-dac-key (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :dac good-grant))
          r-forged (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :grant forged-grant))
          r-wrong-grantee (peer-rpc/authorize-peer-rpc pol-on (assoc base-ctx :authenticated-sender other-id :grant good-grant))]
      (is (true? (:ok? r-good)) (pr-str r-good))
      (is (true? (:ok? r-good-dac-key)) (pr-str r-good-dac-key))
      (is (false? (:ok? r-forged)))
      (is (false? (:ok? r-wrong-grantee)))))

  (testing "N6 generative: random unauthorized plugin ops always fail closed when --enable-plugin-rpc is true"
    (let [pol-on (get-in (hub-ops/enable-plugin-rpc-policy {} true false) [:peer-rpc-state :policy])
          prop-res (tc/quick-check
                    30
                    (prop/for-all [svc (gen/elements ["echo-calc" "kv-svc" "math-1" "foo"])
                                   op-name (gen/elements ["eval" "invoke" "set" "run"])]
                                  (let [op (keyword (str "plugin." svc) op-name)
                                        r (peer-rpc/authorize-peer-rpc
                                           pol-on {:authenticated-sender pk-caller
                                                   :op op
                                                   :now-ms 1000})]
                                    (and (false? (:ok? r))
                                         (= :peer-rpc-op-denied (:error r))
                                         (= :fx/diagnose (get-in r [:diagnose :fx/type]))))))]
      (is (:pass? prop-res) (pr-str prop-res)))))
