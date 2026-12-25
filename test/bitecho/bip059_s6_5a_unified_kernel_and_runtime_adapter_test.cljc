(ns bitecho.bip059-s6-5a-unified-kernel-and-runtime-adapter-test
  "BIP-059-S6-5a Strict TDD invariants:
   - Unconditional integer :generation fencing across all generation-bound shell lifecycle callbacks
   - Strict :persist-ack :req-id binding (zero :persist-committed on mismatch, counted :fx/diagnose)
   - Unified kernel/step :light/command dispatch with M1 untrusted ingress guard (:wire/:rpc/:mcp),
     Axiom L1 :privkey-bytes non-leakage, Axiom L2 unknown-verb fail-closed & hub equivalence
   - Static acyclicity, 4-shell live runtime_adapter wiring, and DIAG/ATOMS ratchet"
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])))

(def ^:private test-genesis-cid
  "95702ef4259809ad7b6000e6a39f398ccc86ad781b096fffe85a33a7b38584f2")

(defn- fresh-light-state
  []
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    {:state (hub-pers/init-light-state pub-hex {:subnet-id "devnet.bitecho.org"})
     :privkey (:private kp)
     :pubkey pub-hex}))

;; =============================================================================
;; 1. Unconditional Integer :generation Fence & Strict :persist-ack :req-id
;; =============================================================================

(deftest runtime-adapter-unconditional-generation-fence-test
  (testing "All generation-bound callbacks fail closed on nil or non-integer :generation even at cur-gen == 0"
    (let [gen-bound-ops [:dial-open :dial-fail :close :persist-ack :persist-fail]
          bad-gens [nil "0" "1" :gen 1.5 true []]]
      (doseq [st0 [(rt-adapter/init-shell-lifecycle {:peer-id :test})
                   (first (rt-adapter/transition-shell-lifecycle
                           (rt-adapter/init-shell-lifecycle {:peer-id :test})
                           {:op :dial-start}))]
              op gen-bound-ops
              bad-gen bad-gens]
        (let [ev (cond-> {:op op}
                   (some? bad-gen) (assoc :generation bad-gen)
                   (= op :persist-ack) (assoc :req-id "req-1"))
              [st1 fx] (rt-adapter/transition-shell-lifecycle st0 ev)
              diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
          (is (= (:phase st0) (:phase st1)) (str "phase must not change for " op " bad-gen=" (pr-str bad-gen)))
          (is (= (:pending-persist st0) (:pending-persist st1)))
          (is (= (inc (:ignored-stale st0)) (:ignored-stale st1)))
          (is (= (inc (:dropped st0)) (:dropped st1)))
          (is (some? diag) (str "expected :fx/diagnose for " op " bad-gen=" (pr-str bad-gen)))
          (is (= :missing-or-stale-generation (:code diag))
              (str "expected :missing-or-stale-generation for " op " bad-gen=" (pr-str bad-gen)))
          (is (not (some #(= :persist-committed (:op %)) fx))))))))

(deftest runtime-adapter-persist-ack-strict-req-id-test
  (testing "Mismatched :persist-ack :req-id fails closed: keeps :pending-persist, increments :dropped, emits :fx/diagnose, never :persist-committed"
    (let [st0 (rt-adapter/init-shell-lifecycle {:peer-id :test})
          [st1 _] (rt-adapter/transition-shell-lifecycle st0 {:op :dial-start})
          [st2 _] (rt-adapter/transition-shell-lifecycle st1 {:op :persist-start :req-id "req-expected"})
          [st-mismatch fx-mismatch] (rt-adapter/transition-shell-lifecycle
                                     st2 {:op :persist-ack :generation (:generation st2) :req-id "req-other"})
          diag (first (filter #(= :fx/diagnose (:fx/type %)) fx-mismatch))]
      (is (= {:req-id "req-expected" :generation 1} (:pending-persist st-mismatch)))
      (is (= (inc (:dropped st2)) (:dropped st-mismatch)))
      (is (= :persist-ack-req-id-mismatch (:code diag)))
      (is (= "req-expected" (:expected-req-id diag)))
      (is (= "req-other" (:actual-req-id diag)))
      (is (not (some #(= :persist-committed (:op %)) fx-mismatch)))
      ;; Now matching ack commits cleanly
      (let [[st-ok fx-ok] (rt-adapter/transition-shell-lifecycle
                           st-mismatch {:op :persist-ack :generation (:generation st-mismatch) :req-id "req-expected"})]
        (is (nil? (:pending-persist st-ok)))
        (is (some #(= :persist-committed (:op %)) fx-ok))
        ;; Second ack with nil :pending-persist MUST also fail closed
        (let [[st-dup fx-dup] (rt-adapter/transition-shell-lifecycle
                               st-ok {:op :persist-ack :generation (:generation st-ok) :req-id "req-expected"})
              diag-dup (first (filter #(= :fx/diagnose (:fx/type %)) fx-dup))]
          (is (= (inc (:dropped st-ok)) (:dropped st-dup)))
          (is (= :persist-ack-req-id-mismatch (:code diag-dup)))
          (is (not (some #(= :persist-committed (:op %)) fx-dup))))))))

(def ^:private gen-lifecycle-cmd
  (gen/one-of
   [(gen/return {:op :dial-start})
    (gen/return {:op :reconnect})
    (gen/fmap (fn [g] {:op :dial-open :generation g}) (gen/one-of [(gen/return nil) (gen/return "bad") (gen/choose 0 5)]))
    (gen/fmap (fn [g] {:op :dial-fail :generation g :error :timeout}) (gen/one-of [(gen/return nil) (gen/choose 0 5)]))
    (gen/fmap (fn [g] {:op :close :generation g :reason :eof}) (gen/one-of [(gen/return nil) (gen/choose 0 5)]))
    (gen/fmap (fn [r] {:op :persist-start :req-id r}) (gen/elements ["r1" "r2" "r3"]))
    (gen/fmap (fn [[g r]] {:op :persist-ack :generation g :req-id r})
              (gen/tuple (gen/one-of [(gen/return nil) (gen/return :bad) (gen/choose 0 5)])
                         (gen/elements ["r1" "r2" "r3" nil])))
    (gen/fmap (fn [[g r]] {:op :persist-fail :generation g :req-id r :error :io})
              (gen/tuple (gen/one-of [(gen/return nil) (gen/choose 0 5)])
                         (gen/elements ["r1" "r2"])))]))

(deftest runtime-adapter-model-based-command-sequence-prop-test
  (let [res (tc/quick-check
             120
             (prop/for-all
              [cmds (gen/vector gen-lifecycle-cmd 1 30)]
              (loop [st (rt-adapter/init-shell-lifecycle {:peer-id :prop})
                     rem cmds]
                (if (empty? rem)
                  true
                  (let [ev (first rem)
                        [st' fx] (rt-adapter/transition-shell-lifecycle st ev)
                        cur-gen (long (:generation st))
                        ev-gen (:generation ev)
                        gen-bound? (contains? #{:dial-open :dial-fail :close :persist-ack :persist-fail} (:op ev))
                        gen-ok? (and (integer? ev-gen) (= (long ev-gen) cur-gen))
                        req-mismatch? (and (= :persist-ack (:op ev))
                                           gen-ok?
                                           (or (nil? (:pending-persist st))
                                               (not= (:req-id ev) (get-in st [:pending-persist :req-id]))))]
                    (and
                     ;; Monotonic generation
                     (>= (long (:generation st')) cur-gen)
                     ;; Derived connected? invariant
                     (= (rt-adapter/connected? st') (= :open (:phase st')))
                     ;; Unconditional gen fence
                     (if (and gen-bound? (not gen-ok?))
                       (and (= (:phase st) (:phase st'))
                            (= (inc (:ignored-stale st)) (:ignored-stale st'))
                            (= (inc (:dropped st)) (:dropped st'))
                            (some #(= :fx/diagnose (:fx/type %)) fx))
                       true)
                     ;; Strict :persist-ack req-id binding
                     (if req-mismatch?
                       (and (= (:pending-persist st) (:pending-persist st'))
                            (= (inc (:dropped st)) (:dropped st'))
                            (some #(and (= :fx/diagnose (:fx/type %))
                                        (= :persist-ack-req-id-mismatch (:code %))) fx)
                            (not (some #(= :persist-committed (:op %)) fx)))
                       true)
                     (recur st' (rest rem))))))))]
    (is (:pass? res) (pr-str res))))

;; =============================================================================
;; 2. Unified kernel/step :light/command Dispatch, M1 Guard & L1/L2 Invariants
;; =============================================================================

(defn- tree-contains-privkey-leak?
  [x sentinel]
  (cond
    (identical? x sentinel) true
    (and (string? x) (str/includes? x "SENSITIVE-PRIVKEY-SENTINEL")) true
    (map? x) (boolean
              (some (fn [[k v]]
                      (or (contains? #{:privkey-bytes "privkey-bytes" "privkey_bytes"} k)
                          (tree-contains-privkey-leak? k sentinel)
                          (tree-contains-privkey-leak? v sentinel)))
                    x))
    (coll? x) (boolean (some #(tree-contains-privkey-leak? % sentinel) x))
    :else false))

(deftest kernel-light-command-untrusted-ingress-m1-test
  (testing "M1: :light/command rejects :wire, :rpc, and :mcp fail-closed, never mutating state or invoking :dispatch-fn"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      (doseq [bad-ingress [:wire :rpc :mcp]]
        (let [dispatch-calls (volatile! 0)
              [k1 fx] (kernel/step-one
                       k0
                       {:op :light/command
                        :genesis-cid test-genesis-cid
                        :ingress bad-ingress
                        :light-state state
                        :cmd-map {"cmd" "identity"}
                        :privkey-bytes privkey
                        :dispatch-fn (fn [& _] (vswap! dispatch-calls inc) {:state state :response {"ok" true}})})
              diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
          (is (= 0 @dispatch-calls) (str "dispatch-fn MUST NOT run for ingress=" bad-ingress))
          (is (= (:durable k0) (:durable k1)) "durable kernel state unchanged on untrusted ingress")
          (is (= :light-command-untrusted-ingress (:code diag)))
          (is (= bad-ingress (:ingress diag)))
          (is (not (tree-contains-privkey-leak? fx privkey)))
          (is (not (tree-contains-privkey-leak? k1 privkey))))))))

(deftest kernel-light-command-privkey-non-leakage-l1-test
  (testing "Axiom L1: :privkey-bytes NEVER leaks into effects, diagnostics, responses, or kernel state across all paths"
    (let [{:keys [state]} (fresh-light-state)
          sentinel #?(:clj (byte-array [1 2 3 4 5 6 7 8])
                      :cljs (js/Uint8Array. #js [1 2 3 4 5 6 7 8]))
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      ;; 1) Unknown verb path
      (let [[k1 fx1] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :light-state state
                       :cmd-map {"cmd" "totally-unknown-verb-xyz"}
                       :privkey-bytes sentinel})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :unknown-light-command (:code %))) fx1))
        (is (not (tree-contains-privkey-leak? fx1 sentinel)))
        (is (not (tree-contains-privkey-leak? k1 sentinel))))
      ;; 2) Untrusted ingress path
      (let [[k2 fx2] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :ingress :wire
                       :light-state state
                       :cmd-map {"cmd" "storage-list"}
                       :privkey-bytes sentinel})]
        (is (not (tree-contains-privkey-leak? fx2 sentinel)))
        (is (not (tree-contains-privkey-leak? k2 sentinel))))
      ;; 3) Dispatch-fn attempting to echo secret keys across response/effects/net-envelopes/extras gets scrubbed
      (let [[k3 fx3] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :light-state state
                       :cmd-map {"cmd" "custom-test-verb"}
                       :privkey-bytes sentinel
                       :dispatch-fn (fn [st _ sk _]
                                      {:state st
                                       :response {"ok" true "privkey_bytes" sk "mldsa65_privkey_bytes" "secret"}
                                       :privkey-bytes sk
                                       :fanout-intent {:route :mesh :peers 2 :mldsa65-privkey-bytes sk}
                                       :p2p-dial {:peer "peer-1" :ephemeral-priv "secret"}
                                       :p2p-dials [{:peer "peer-2"}]
                                       :net-envelopes [{:type :test :privkey-bytes sk :ok true}]
                                       :effects [{:fx/type :fx/diagnose :code :test-leak :privkey-bytes sk}]
                                       :stdout-events []})})
            reply3 (first (filter #(and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) fx3))]
        (is (not (tree-contains-privkey-leak? fx3 sentinel)))
        (is (not (tree-contains-privkey-leak? k3 sentinel)))
        ;; H1 regression: :fanout-intent, :p2p-dial, :p2p-dials survive intact (with secret keys scrubbed!)
        (is (= {:route :mesh :peers 2} (get-in reply3 [:payload :extra :fanout-intent])))
        (is (= {:peer "peer-1"} (get-in reply3 [:payload :extra :p2p-dial])))
        (is (= [{:peer "peer-2"}] (get-in reply3 [:payload :extra :p2p-dials])))
        (is (= [{:type :test :ok true}] (get-in reply3 [:payload :net-envelopes])))
        (is (nil? (get-in reply3 [:payload :response "mldsa65_privkey_bytes"])))))))

(deftest handle-command-preserves-fanout-intent-and-p2p-dial-h1-test
  (testing "H1: handle-command via kernel/step preserves :fanout-intent (broadcast) and never drops extra keys"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          st-funded (-> (hub-pers/init-light-state pub-hex
                                                   {:epoch 85690
                                                    :subnet-id "s65a.test/soak"
                                                    :subscribed-subnets #{"s65a.test/soak"}})
                        (assoc :account {:balance 100000 :spendable 100000 :finalized-epoch 85690}))
          b-res (hub-dispatch/handle-command
                 st-funded
                 {"cmd" "broadcast" "subnet_id" "s65a.test/soak" "text" "hello-h1" "now_ms" 1795000000000}
                 (:private kp))]
      (is (true? (get-in b-res [:response "ok"])) (pr-str (:response b-res)))
      (is (map? (:fanout-intent b-res)) "broadcast MUST preserve :fanout-intent through kernel/step"))))

(deftest kernel-light-command-hub-routing-and-unknown-verb-l2-test
  (testing "Axiom L2: hub-owned storage/sync/messaging verbs route directly in kernel without calling :dispatch-fn, matching handle-command"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      (doseq [cmd [{"cmd" "storage-list"}
                   {"cmd" "artifact-list"}
                   {"cmd" "capability-list"}
                   {"cmd" "bounties"}
                   {"cmd" "bip-status" "bip_id" "BIP-059"}
                   {"cmd" "p2p-channel-state" "session_id" "missing-sid" "open" false}]]
        (let [fallback-calls (volatile! 0)
              [k1 fx] (kernel/step-one
                       k0
                       {:op :light/command
                        :genesis-cid test-genesis-cid
                        :light-state state
                        :cmd-map cmd
                        :privkey-bytes privkey
                        :subnet-id "devnet.bitecho.org"
                        :dispatch-fn (fn [& _] (vswap! fallback-calls inc) {:state state :response {"ok" false}})})
              reply (first (filter #(and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) fx))
              direct (hub-dispatch/handle-command state cmd privkey)]
          (is (= 0 @fallback-calls) (str "Hub-owned cmd " (get cmd "cmd") " MUST route directly in kernel, not fallback"))
          (is (some? reply) (str "Expected :light/command-result emit for " (get cmd "cmd")))
          (is (= (:response direct) (get-in reply [:payload :response]))
              (str "Response parity mismatch for " (get cmd "cmd")))
          (is (map? (get-in k1 [:ephemeral :light/last-state]))))))
    (testing "Unknown verb fails closed with :unknown-light-command diagnostic and ok=false response"
      (let [{:keys [state]} (fresh-light-state)
            k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
            [_ fx] (kernel/step-one
                    k0
                    {:op :light/command
                     :genesis-cid test-genesis-cid
                     :light-state state
                     :cmd-map {"cmd" "nonexistent-op-999"}})
            reply (first (filter #(and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) fx))
            diag (first (filter #(and (= :fx/diagnose (:fx/type %)) (= :unknown-light-command (:code %))) fx))]
        (is (some? diag))
        (is (= false (get-in reply [:payload :response "ok"])))
        (is (= "unknown-command" (get-in reply [:payload :response "error"])))))))

;; =============================================================================
;; 3. Static Acyclicity, Live 4-Shell Wiring & Metrics Ratchet (JVM)
;; =============================================================================

#?(:clj
   (deftest static-s6-5a-acyclicity-live-wiring-and-ratchet-test
     (let [kernel-src (slurp "src/bitecho/kernel.cljc")
           adapter-src (slurp "src/bitecho/shell/runtime_adapter.cljc")
           core-src (slurp "src/bitecho/hub/dispatch.cljc")
           shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
           jvm-src (slurp "src/bitecho/shell/light_node.clj")
           node-src (slurp "src/bitecho/node_main.cljs")
           browser-src (slurp "src/bitecho/browser_main.cljs")
           src-files (filter #(and (.isFile ^java.io.File %)
                                   (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                       (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                       (str/ends-with? (.getName ^java.io.File %) ".cljs")))
                             (file-seq (io/file "src/bitecho")))]
       (testing "Strict acyclicity: kernel NEVER requires light_node.core; light_node.core delegates via kernel"
         (is (not (str/includes? kernel-src "bitecho.light-node.core")))
         (is (str/includes? core-src "bitecho.kernel"))
         (is (str/includes? core-src ":light/command")))

       (testing "Purity: 0 atoms, 0 wall-clock calls in kernel & runtime_adapter; 0 direct :diagnostics in runtime_adapter (only canonical fold-diagnostics in kernel)"
         (doseq [[label s] [["kernel.cljc" kernel-src] ["runtime_adapter.cljc" adapter-src]]]
           (is (not (re-find #"\(atom\b" s)) (str "Found atom in " label))
           (is (not (re-find #"System/currentTimeMillis|js/Date\.now|\.now js/Date" s)) (str "Found wall-clock in " label)))
         (is (not (re-find #"update-in.*:diagnostics" adapter-src)) "Found direct :diagnostics update in runtime_adapter.cljc")
         (is (<= (count (re-seq #"update-in[^\n]*:diagnostics" kernel-src)) 5)
             "kernel.cljc must not add direct :diagnostics mutations beyond pre-existing fold/persist baseline"))

       (testing "Live runtime_adapter wiring in all 4 shells (closes Axiom 2893 L1 + Lumen 455 L1)"
         (doseq [[label s] [["shell/light_node_shared.cljc" shared-src]
                            ["browser_main.cljs" browser-src]]]
           (is (str/includes? s "bitecho.shell.runtime-adapter") (str label " must require runtime-adapter"))
           (is (or (str/includes? s "init-shell-lifecycle")
                   (str/includes? s "transition-shell-lifecycle")
                   (str/includes? s "apply-shell-lifecycle-event!"))
               (str label " must invoke runtime-adapter lifecycle live")))
         (doseq [[label s] [["shell/light_node.clj" jvm-src]
                            ["node_main.cljs" node-src]]]
           (is (str/includes? s "ln-shared/apply-conn-event!")
               (str label " must delegate lifecycle transitions via ln-shared/apply-conn-event!"))))

       (testing "Browser SCI-free invariant preserved"
         (is (not (str/includes? adapter-src "sci.core")))
         (is (not (str/includes? (slurp "src/bitecho/shell.cljc") "sci.core"))))

       (testing "Metrics Ratchet: DIAG_UPDATE_IN <= 710 and ATOMS (grep) <= 286"
         (let [diag-count (reduce + 0 (map #(count (re-seq #"update-in[^\n]*:diagnostics" (slurp %))) src-files))
               atom-grep-count (reduce + 0 (map #(count (re-seq #"\(atom " (slurp %))) src-files))]
           (is (<= diag-count 710) (str "DIAG_UPDATE_IN ratchet exceeded: " diag-count " > 710"))
           (is (<= atom-grep-count 286) (str "ATOMS ratchet exceeded: " atom-grep-count " > 286")))))))
