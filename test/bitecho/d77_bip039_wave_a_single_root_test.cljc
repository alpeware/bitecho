(ns bitecho.d77-bip039-wave-a-single-root-test
  "BIP-039 Wave A — Strict TDD (Rule 1, Rule 4, Rule 5):
   1. Hard CI Gate (Axiom L2): `src/bitecho/node_main.cljs` must contain `<= 3` `(atom ...)` constructors.
   2. Generative `clojure.test.check` model-based command-sequence tests for the pure Sans-IO
      single-root runtime reducer (`bitecho.light-node.runtime/init-node-runtime` & `reduce-runtime-event`),
      covering stale-generation callbacks, RPC settlement idempotency, P2P/ingress peer lifecycle,
      control queue serialization, and idempotent shutdown."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.light-node.runtime :as light-rt]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

#?(:clj
   (deftest bip039-wave-a-node-main-atom-budget-gate-test
     (testing "BIP-039 Wave A Hard CI Gate (Axiom L2): src/bitecho/node_main.cljs has <= 3 (atom ...) constructors"
       (let [src (slurp "src/bitecho/node_main.cljs")
             ctors (vec (re-seq #"\(atom\b" src))]
         (is (<= (count ctors) 3)
             (str "Expected <= 3 (atom ...) constructors in src/bitecho/node_main.cljs, found "
                  (count ctors)))))))

(def ^:private gen-runtime-cmd
  (gen/one-of
   [(gen/tuple (gen/return :conn-start)
               (gen/elements [:udp :tcp :http])
               (gen/elements ["node1" "ns1" "ns2"]))
    (gen/tuple (gen/return :conn-open)
               (gen/choose 0 6))
    (gen/tuple (gen/return :conn-close)
               (gen/choose 0 6)
               (gen/elements [:eof :timeout :remote-reset]))
    (gen/tuple (gen/return :rpc-register)
               (gen/elements ["req-1" "req-2" "req-3"])
               (gen/elements [:chain-state :blob-get-chunk :pointer-get]))
    (gen/tuple (gen/return :rpc-complete)
               (gen/elements ["req-1" "req-2" "req-3" "req-unknown"]))
    (gen/tuple (gen/return :rpc-timeout)
               (gen/elements ["req-1" "req-2" "req-3"]))
    (gen/tuple (gen/return :p2p-peer-put)
               (gen/elements ["sid-a" "sid-b"])
               (gen/elements [:udp :tcp]))
    (gen/tuple (gen/return :p2p-peer-remove)
               (gen/elements ["sid-a" "sid-b"]))
    (gen/tuple (gen/return :ingress-peer-put)
               (gen/elements ["peer-1" "peer-2"]))
    (gen/tuple (gen/return :ingress-peer-remove)
               (gen/elements ["peer-1" "peer-2"]))
    (gen/tuple (gen/return :control-enqueue)
               (gen/elements ["{\"cmd\":\"status\"}" "{\"cmd\":\"inbox\"}"]))
    (gen/return [:control-complete])
    (gen/return [:shutdown])]))

(defn- cmd->event
  [cmd]
  (case (first cmd)
    :conn-start {:type :conn-start :transport (nth cmd 1) :target (nth cmd 2)}
    :conn-open {:type :conn-open :generation (nth cmd 1)}
    :conn-close {:type :conn-close :generation (nth cmd 1) :reason (nth cmd 2)}
    :rpc-register {:type :rpc-register :req-id (nth cmd 1) :op (nth cmd 2)}
    :rpc-complete {:type :rpc-complete :req-id (nth cmd 1)}
    :rpc-timeout {:type :rpc-timeout :req-id (nth cmd 1)}
    :p2p-peer-put {:type :p2p-peer-put :session-id (nth cmd 1) :peer {:transport (nth cmd 2)}}
    :p2p-peer-remove {:type :p2p-peer-remove :session-id (nth cmd 1)}
    :ingress-peer-put {:type :ingress-peer-put :peer-id (nth cmd 1) :peer {:open? true}}
    :ingress-peer-remove {:type :ingress-peer-remove :peer-id (nth cmd 1)}
    :control-enqueue {:type :control-enqueue :line (nth cmd 1)}
    :control-complete {:type :control-complete}
    :shutdown {:type :shutdown}))

(deftest prop-bip039-wave-a-single-root-lifecycle-invariants-test
  (testing "Generative (Rule 1, Rule 4, Rule 5): single-root runtime reducer preserves monotonic generation, stale-gen rejection with :diagnose, RPC idempotency, and idempotent shutdown"
    (let [res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector gen-runtime-cmd 1 35)]
                             (loop [rt (light-rt/init-node-runtime {:core {:pubkey "pk-test"}})
                                    remaining cmds
                                    shutdown-emits 0]
                               (if (empty? remaining)
                                 (and (<= shutdown-emits 1)
                                      (map? (light-rt/runtime-atom-summary rt)))
                                 (let [ev (cmd->event (first remaining))
                                       prev-gen (get-in rt [:conn :generation])
                                       prev-conn (:conn rt)
                                       prev-stale (long (get-in rt [:diagnostics :ignored-stale] 0))
                                       [rt' effs] (light-rt/reduce-runtime-event rt ev)
                                       next-gen (get-in rt' [:conn :generation])
                                       stale-ev? (and (contains? #{:conn-open :conn-close} (:type ev))
                                                      (< (long (:generation ev)) (long prev-gen)))
                                       sh-count (count (filter #(= :shutdown-cleanup (:effect %)) effs))
                                       gen-mono? (>= (long next-gen) (long prev-gen))
                                       stale-ok? (if stale-ev?
                                                   (and (= prev-conn (:conn rt'))
                                                        (= (inc prev-stale) (long (get-in rt' [:diagnostics :ignored-stale] 0)))
                                                        (some #(and (= :fx/diagnose (:fx/type %))
                                                                    (= :stale-runtime-generation (:reason %)))
                                                              effs))
                                                   true)
                                       rpc-idemp-ok?
                                       (if (and (contains? #{:rpc-complete :rpc-timeout} (:type ev))
                                                (not (contains? (get-in rt [:rpc :pending]) (:req-id ev))))
                                         (some #(and (= :fx/diagnose (:fx/type %))
                                                     (= :rpc-unknown-or-settled (:reason %)))
                                               effs)
                                         true)
                                       rpc-dup-ok?
                                       (if (and (= :rpc-register (:type ev))
                                                (contains? (get-in rt [:rpc :pending]) (:req-id ev)))
                                         (and (= (get-in rt [:rpc :pending (:req-id ev)])
                                                 (get-in rt' [:rpc :pending (:req-id ev)]))
                                              (some #(and (= :fx/diagnose (:fx/type %))
                                                          (= :rpc-duplicate-register (:reason %)))
                                                    effs))
                                         true)
                                       reopen-ok?
                                       (if (and (= :conn-open (:type ev))
                                                (= (long (:generation ev)) (long prev-gen))
                                                (not= :connecting (get-in rt [:conn :phase])))
                                         (and (= prev-conn (:conn rt'))
                                              (some #(and (= :fx/diagnose (:fx/type %))
                                                          (= :unexpected-runtime-phase (:reason %)))
                                                    effs))
                                         true)
                                       ctrl-ok?
                                       (case (:type ev)
                                         :control-enqueue
                                         (if (true? (get-in rt [:control :processing?]))
                                           (and (empty? effs)
                                                (= (inc (count (get-in rt [:control :queue])))
                                                   (count (get-in rt' [:control :queue]))))
                                           (and (true? (get-in rt' [:control :processing?]))
                                                (= 1 (count (filter #(= :process-control-line (:effect %)) effs)))))
                                         :control-complete
                                         (if (empty? (get-in rt [:control :queue]))
                                           (and (false? (get-in rt' [:control :processing?]))
                                                (empty? effs))
                                           (and (true? (get-in rt' [:control :processing?]))
                                                (= 1 (count (filter #(= :process-control-line (:effect %)) effs)))))
                                         true)]
                                   (if (and gen-mono? stale-ok? rpc-idemp-ok? rpc-dup-ok? reopen-ok? ctrl-ok?)
                                     (recur rt' (rest remaining) (+ shutdown-emits sh-count))
                                     false))))))]
      (is (:pass? res) (pr-str res)))))

(deftest bip039-wave-a-single-root-concrete-edge-cases-test
  (testing "Concrete edge cases: shape-preserving :conn-start (M1), no same-gen reopen after close (L1), duplicate :rpc-register diagnose (L2), stale gen, and double shutdown"
    (let [rt0 (light-rt/init-node-runtime {:core {:pubkey "pk-1"}
                                           :conn {:node :live-handle :validator-cursor 2}})
          [rt1 eff1] (light-rt/reduce-runtime-event rt0 {:type :conn-start :transport :udp :target "ns1"})
          [rt2 _] (light-rt/reduce-runtime-event rt1 {:type :conn-open :generation 1})
          ;; Stale generation callback (gen 0 < 1) must not mutate :conn and must emit :diagnose
          [rt3 eff3] (light-rt/reduce-runtime-event rt2 {:type :conn-close :generation 0 :reason :eof})
          ;; Same-gen close then same-gen reopen must fail-closed with :unexpected-runtime-phase (L1)
          [rt3c _] (light-rt/reduce-runtime-event rt3 {:type :conn-close :generation 1 :reason :eof})
          [rt3r eff3r] (light-rt/reduce-runtime-event rt3c {:type :conn-open :generation 1})
          ;; Register, duplicate register (L2), settle, then duplicate settle must diagnose
          [rt4 _] (light-rt/reduce-runtime-event rt3r {:type :rpc-register :req-id "r-1" :op :chain-state})
          [rt4d eff4d] (light-rt/reduce-runtime-event rt4 {:type :rpc-register :req-id "r-1" :op :pointer-get})
          [rt5 _] (light-rt/reduce-runtime-event rt4d {:type :rpc-complete :req-id "r-1"})
          [rt6 eff6] (light-rt/reduce-runtime-event rt5 {:type :rpc-complete :req-id "r-1"})
          ;; Double shutdown emits cleanup exactly once
          [rt7 eff7] (light-rt/reduce-runtime-event rt6 {:type :shutdown})
          [rt8 eff8] (light-rt/reduce-runtime-event rt7 {:type :shutdown})]
      (is (= 1 (get-in rt1 [:conn :generation])))
      ;; M1: shape-preserving merge keeps :node and :validator-cursor intact
      (is (= :live-handle (get-in rt1 [:conn :node])))
      (is (= 2 (get-in rt1 [:conn :validator-cursor])))
      (is (some #(= :dial-transport (:effect %)) eff1))
      (is (= :open (get-in rt2 [:conn :phase])))
      (is (= :open (get-in rt3 [:conn :phase])))
      (is (= 1 (get-in rt3 [:diagnostics :ignored-stale])))
      (is (some #(= :stale-runtime-generation (:reason %)) eff3))
      ;; L1: closed conn cannot reopen on same gen
      (is (= :closed (get-in rt3r [:conn :phase])))
      (is (some #(= :unexpected-runtime-phase (:reason %)) eff3r))
      ;; L2: duplicate rpc-register preserves original op and diagnoses
      (is (= :chain-state (get-in rt4d [:rpc :pending "r-1" :op])))
      (is (some #(= :rpc-duplicate-register (:reason %)) eff4d))
      (is (empty? (get-in rt5 [:rpc :pending])))
      (is (some #(= :rpc-unknown-or-settled (:reason %)) eff6))
      (is (true? (get-in rt7 [:control :shutting-down?])))
      (is (= 1 (count (filter #(= :shutdown-cleanup (:effect %)) eff7))))
      (is (empty? eff8))
      (is (= true (:shutting_down (light-rt/runtime-atom-summary rt8)))))))
