(ns bitecho.p1-2a-single-authority-conn-lifecycle-test
  "Slice P1-2A (BIP-059 Gap Re-Assessment #2, Item #10):
   Strict TDD generative model-based tests verifying:
   1. Single `:generation` authority on `conn-atom`: `(:generation c) == (get-in c [:shell-lifecycle :generation])`
      across every event sequence (explicit `:generation`, omitted `:generation`, out-of-order stale callbacks,
      failure injection).
   2. `ln-shared/apply-conn-event!` performs ONE atomic `swap-transition!` on `conn-atom`
      (no second `swap!` / `apply-shell-lifecycle-event!` call inside `apply-conn-event!`).
   3. Every `:fx/diagnose` / `:diagnose` / `:ignore-stale` emitted by lifecycle transitions
      reaches `:on-diagnose!`, and when `opts` is `nil`, a non-silent default fallback
      records/handles diagnostics instead of dropping them silently (Rule 5).
   4. Zero `(constantly nil)` `:diagnose` sinks in `browser_main.cljs` and `light_node_shared.cljc`,
      and non-silent default `on-diagnose-fn` in `shell/infra.clj`."
  (:require [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            #?(:clj [bitecho.shell.infra :as shell-infra])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Model-Based Command-Sequence Tests (Rules 1, 4, 5)
;; =============================================================================

(def ^:private gen-opt-gen
  (gen/one-of [(gen/return ::omit)
               (gen/choose 0 8)]))

(def ^:private gen-event
  (gen/let [ev-type (gen/elements [:dial-started :dial-ok :dial-failed :on-close
                                   :shutdown :send-failed :encode-failed
                                   :persist-failed :disco/floor-loaded :unknown-ev])
            g gen-opt-gen
            node-id (gen/elements [nil :n1 :n2 :n3])
            err (gen/elements ["timeout" "reset" "broken-pipe"])
            fail-close? gen/boolean
            fail-handler? gen/boolean]
    (let [base (cond-> {:type ev-type}
                 (not= g ::omit) (assoc :generation g)
                 (= ev-type :dial-ok) (assoc :node node-id :validator-id :v1)
                 (contains? #{:dial-failed :on-close :send-failed :encode-failed :persist-failed} ev-type)
                 (assoc :error err)
                 (= ev-type :disco/floor-loaded) (assoc :cold? true))]
      {:event base
       :fail-close? fail-close?
       :fail-handler? fail-handler?})))

(defspec ^{:doc "P1-2A: Single :generation authority, single atomic swap-transition!, and zero silent diagnostic drops across arbitrary command sequences with stale callbacks and failure injection."}
  prop-p1-2a-single-authority-conn-lifecycle-model 50
  (prop/for-all [cmds (gen/vector gen-event 1 25)]
                (let [conn-atom (atom (ln-shared/init-conn-state :p1-2a-peer))
                      swap-count (volatile! 0)
                      _ (add-watch conn-atom ::swap-counter (fn [_ _ _ _] (vswap! swap-count inc)))]
                  (loop [remaining cmds
                         prev-gen 0]
                    (if (empty? remaining)
                      true
                      (let [{:keys [event fail-close? fail-handler?]} (first remaining)
                            diags (volatile! [])
                            swaps-before @swap-count
                            close-fn (fn [_node]
                                       (when fail-close?
                                         (throw (ex-info "injected-close-failure" {}))))
                            handlers (when fail-handler?
                                       {:stream (fn [_ _] (throw (ex-info "injected-stream-failure" {})))})
                ;; Capture pure expectation from the single-authority reducer when available
                            c-before @conn-atom
                            next-c (ln-shared/apply-conn-event!
                                    :p1-2a-peer
                                    close-fn
                                    conn-atom
                                    event
                                    {:on-diagnose! #(vswap! diags conj %)
                                     :handlers handlers})
                            swaps-delta (- @swap-count swaps-before)
                            top-gen (:generation next-c)
                            lc-gen (get-in next-c [:shell-lifecycle :generation])
                ;; Expected diagnostic-producing conditions:
                ;; - stale generation (< ev-gen cur-gen)
                ;; - diagnostic-emitting conn-core events
                ;; - omitted or mismatched generation on generation-checked lifecycle events
                            cur-gen (long (:generation c-before 0))
                            ev-gen (:generation event)
                            has-gen? (contains? event :generation)
                            stale? (and has-gen? (some? ev-gen) (< ev-gen cur-gen))
                            diag-event? (contains? #{:dial-failed :on-close :send-failed :encode-failed :persist-failed}
                                                   (:type event))
                            gen-checked-lc? (contains? #{:dial-ok :dial-failed :on-close :shutdown} (:type event))
                            missing-lc-gen? (and gen-checked-lc? (not has-gen?))
                            expect-diag? (or stale? diag-event? missing-lc-gen?)]
                        (if (and (= top-gen lc-gen)
                                 (>= top-gen prev-gen)
                                 (= 1 swaps-delta)
                                 (or (not expect-diag?) (pos? (count @diags))))
                          (recur (rest remaining) top-gen)
                          false)))))))

;; =============================================================================
;; 2. Non-Silent Default Fallback When opts Is nil (Rule 5)
;; =============================================================================

(deftest default-non-silent-diagnose-fallback-test
  (testing "apply-conn-event! with nil opts performs ONE swap and records all diagnostics non-silently"
    (let [conn-atom (atom (ln-shared/init-conn-state :fallback-peer))
          swaps (volatile! 0)]
      (add-watch conn-atom ::cnt (fn [_ _ _ _] (vswap! swaps inc)))
      ;; 1) :dial-started with explicit :generation 3
      (let [c1 (ln-shared/apply-conn-event! :fallback-peer (fn [_] nil) conn-atom {:type :dial-started :generation 3})]
        (is (= 1 @swaps) "apply-conn-event! must execute ONE atomic swap-transition!")
        (is (= 3 (:generation c1)))
        (is (= 3 (get-in c1 [:shell-lifecycle :generation]))))
      ;; 2) :dial-ok with omitted :generation -> emits :fx/diagnose (:missing-or-stale-generation), recorded in :diagnostics
      (let [c2 (ln-shared/apply-conn-event! :fallback-peer (fn [_] nil) conn-atom {:type :dial-ok})]
        (is (= 2 @swaps) "still ONE atomic swap even when default fallback handles diagnostics")
        (is (= 3 (:generation c2)))
        (is (= 3 (get-in c2 [:shell-lifecycle :generation])))
        (is (some #(= :missing-or-stale-generation (:code %)) (:diagnostics c2))
            "missing-generation :fx/diagnose MUST be recorded in conn :diagnostics even when opts is nil"))
      ;; 3) Stale :dial-started with :generation 1 -> rejected, generation stays 3 on both, diagnostic recorded
      (let [c3 (ln-shared/apply-conn-event! :fallback-peer (fn [_] nil) conn-atom {:type :dial-started :generation 1})]
        (is (= 3 @swaps))
        (is (= 3 (:generation c3)))
        (is (= 3 (get-in c3 [:shell-lifecycle :generation])))
        (is (some #(= :ignore-stale (:effect %)) (:diagnostics c3))))))

  (testing "apply-shell-lifecycle-event! with nil opts records :fx/diagnose instead of dropping silently"
    (let [conn-atom (atom {:shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id :direct-peer})})]
      (ln-shared/apply-shell-lifecycle-event! conn-atom :direct-peer {:type :dial-started})
      (let [lc (ln-shared/apply-shell-lifecycle-event! conn-atom :direct-peer {:type :dial-ok})]
        (is (= :dialing (:phase lc)))
        (is (= 1 (:ignored-stale lc)))
        (is (= 1 (:dropped lc)))
        (is (some #(= :missing-or-stale-generation (:code %)) (:diagnostics @conn-atom))
            "apply-shell-lifecycle-event! with nil opts MUST record :fx/diagnose non-silently")))))

;; =============================================================================
;; 3. JVM shell/infra.clj Non-Silent apply-shell-event! & Static Invariants
;; =============================================================================

#?(:clj
   (deftest infra-apply-shell-event-non-silent-diagnose-test
     (testing "shell/infra/apply-shell-event! forwards :diagnose effects to default non-silent sink and custom on-diagnose-fn"
       (let [sa (atom (shell-infra/init-shell-state))
             captured (volatile! [])]
         ;; Trigger a :diagnose effect via :drop event with custom 4-arity sink
         (shell-infra/apply-shell-event! sa {:type :drop :reason :test-drop} nil #(vswap! captured conj %))
         (is (some #(= :fx/diagnose (:fx/type %)) @captured)
             "4-arity apply-shell-event! must forward :diagnose effects to on-diagnose-fn")
         ;; Trigger with 2-arity default -> must emit non-silently to *err*
         (let [err-buf (java.io.StringWriter.)]
           (binding [*err* err-buf]
             (shell-infra/apply-shell-event! sa {:type :drop :reason :default-sink-check}))
           (is (not (str/blank? (str err-buf)))
               "2-arity apply-shell-event! must use a non-silent default on-diagnose-fn"))))))

#?(:clj
   (deftest static-p1-2a-zero-silent-diagnose-sinks-and-single-swap-test
     (let [browser-src (slurp (io/file "src/bitecho/browser_main.cljs"))
           shared-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))
           infra-src (slurp (io/file "src/bitecho/shell/infra.clj"))]
       (testing "Zero (constantly nil) :diagnose sinks in browser_main.cljs and light_node_shared.cljc"
         (is (zero? (count (re-seq #":diagnose\s+\(constantly\s+nil\)" browser-src)))
             "browser_main.cljs must have 0 `:diagnose (constantly nil)` sinks")
         (is (zero? (count (re-seq #":diagnose\s+\(constantly\s+nil\)" shared-src)))
             "light_node_shared.cljc must have 0 `:diagnose (constantly nil)` sinks"))
       (testing "apply-conn-event! in light_node_shared.cljc does NOT perform a second swap via apply-shell-lifecycle-event!"
         (let [m (re-find #"(?s)\(defn apply-conn-event!.*?\n\(defn " shared-src)]
           (is (some? m) "Found apply-conn-event! definition")
           (is (not (str/includes? (or m "") "apply-shell-lifecycle-event!"))
               "apply-conn-event! must NOT call apply-shell-lifecycle-event! as a second swap!")))
       (testing "browser_main.cljs wires :on-diagnose! into apply-shell-lifecycle-event!"
         (let [m (re-find #"(?s)\(ln-shared/apply-shell-lifecycle-event!.*?\n\s*\(kernel-exec/" browser-src)]
           (is (some? m))
           (is (str/includes? (or m "") ":on-diagnose!")
               "browser_main.cljs must pass :on-diagnose! into apply-shell-lifecycle-event!")))
       (testing "shell/infra.clj apply-shell-event! does not pass nil as on-diagnose-fn"
         (let [m (re-find #"(?s)\(defn apply-shell-event!.*?\n;;" infra-src)]
           (is (some? m))
           (is (not (re-find #"server-shared/apply-shell-event!\s+shell-atom\s+event\s+\S+\s+nil\)" (or m "")))
               "shell/infra.clj apply-shell-event! must wire a non-silent default on-diagnose-fn"))))))
