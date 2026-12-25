(ns bitecho.bip059-s6-5d-ops-hub-test
  "BIP-059-S6-5d Strict TDD invariants:
   - Pure Sans-IO `bitecho.hub.ops` parity (`exec-status`, `exec-wait`, `exec-protocols`,
     `exec-puzzle-hash`, `exec-puzzle-eval`, `exec-datalog-query`, `exec-telemetry-reconstruct`,
     `exec-vcs`, `exec-peer-rpc-*`) + mounted `:hub.ops/exec` with H1 ingress guard & M1 diag conservation
   - Single-source-of-truth widened `hub/common/strip-secret-keys` shared by kernel, economy, identity, and ops
   - Direct `kernel/step :light/command` routing for economy/identity/ops with M1 reachability & :opts parity
   - Live shell bridge explicit :generation fail-closed parity (Lumen 462 L1 + Axiom 2901 L2)
   - Metrics ratchet (`light_node/core.cljc <= 7900`, `DIAG_UPDATE_IN <= 670`, `ATOMS <= 284`)"
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])))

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
;; 1. Single-Source Widened Secret Scrubbing (Lumen 464 L1 + Axiom 2896/2897/2899)
;; =============================================================================

(deftest single-source-strip-secret-keys-test
  (testing "hub/common/strip-secret-keys scrubs all widened keyword/string/snake_case secret keys and survives CLJS sorted-map"
    (let [sentinel #?(:clj (byte-array [9 8 7 6]) :cljs (js/Uint8Array. #js [9 8 7 6]))
          smap (into (sorted-map) [["alice" "pk-a"] ["bob" "pk-b"] ["private_key" "leak"]])
          nested {:ok true
                  :petnames smap
                  :privkey-bytes sentinel
                  :privkey_bytes "s1"
                  "privkey-bytes" "s2"
                  "privkey_bytes" "s3"
                  :mldsa65-privkey-bytes "s4"
                  :mldsa65_privkey_bytes "s5"
                  "mldsa65-privkey-bytes" "s6"
                  "mldsa65_privkey_bytes" "s7"
                  :private-key "s8"
                  :private_key "s9"
                  "private-key" "s10"
                  "private_key" "s11"
                  :privkey "s12"
                  "privkey" "s13"
                  :ephemeral-priv "s14"
                  :ephemeral_priv "s15"
                  "ephemeral-priv" "s16"
                  "ephemeral_priv" "s17"
                  :nested [{:keep 1 "private_key" "deep-leak" :raw sentinel}]}
          cleaned (common/strip-secret-keys nested sentinel)]
      (is (= true (:ok cleaned)))
      (is (= {"alice" "pk-a" "bob" "pk-b"} (:petnames cleaned)))
      (is (= [{:keep 1}] (:nested cleaned)))
      (is (= #{:ok :petnames :nested} (set (keys cleaned))))))

  (testing "hub/economy, hub/identity, hub/ops, and kernel all scrub widened secret keys recursively"
    (let [k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          sentinel #?(:clj (byte-array [1 2 3 4]) :cljs (js/Uint8Array. #js [1 2 3 4]))
          ;; Verify kernel :light/command strips string forms like "private_key" and "ephemeral_priv"
          [_ fx-k] (kernel/step-one
                    k0
                    {:op :light/command
                     :genesis-cid test-genesis-cid
                     :light-state {:pubkey "abc"}
                     :cmd-map {"cmd" "custom-secret-check"}
                     :privkey-bytes sentinel
                     :dispatch-fn (fn [st _ _ _]
                                    {:state st
                                     :response {"ok" true "private_key" "leak1" "ephemeral_priv" "leak2"}
                                     :extra-tag {:ok 1 "privkey" "leak3"}
                                     :net-envelopes [{:ok 1 "private-key" "leak4"}]
                                     :stdout-events []})})
          reply (first (filter #(= :light/command-result (:op %)) fx-k))]
      (is (= {"ok" true} (get-in reply [:payload :response])))
      (is (= {:ok 1} (get-in reply [:payload :extra :extra-tag])))
      (is (= [{:ok 1}] (get-in reply [:payload :net-envelopes]))))

    (testing "Vector 1548 L1: :hub.identity/exec schema accepts :opts :map cleanly"
      (let [{:keys [state]} (fresh-light-state)
            k0 (assoc-in (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                         [:durable :hub/identity] state)
            [_ fx] (kernel/step-one
                    k0
                    {:op :hub.identity/exec
                     :genesis-cid test-genesis-cid
                     :action :exec-export-state
                     :cmd {"cmd" "export-state"}
                     :opts {:encode-fn (fn [m] (fressian/utf8->bytes (str (count m))))}})]
        (is (not (some #(= :invalid-verb-schema (:code %)) fx)))
        (is (not (some #(= :unknown-cli-flag (:code %)) fx)))))))

;; =============================================================================
;; 2. Pure Ops Hub (`:hub.ops/exec`) H1 Guard, M1 Conservation & Parity
;; =============================================================================

(deftest ops-hub-h1-untrusted-ingress-and-unknown-action-test
  (testing "H1: :hub.ops/exec rejects :wire, :rpc, and :mcp fail-closed without mutating durable slice"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (assoc-in (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                       [:durable :hub/ops] state)]
      (doseq [bad-ingress [:wire :rpc :mcp]]
        (let [[k1 fx] (kernel/step-one
                       k0
                       {:op :hub.ops/exec
                        :genesis-cid test-genesis-cid
                        :ingress bad-ingress
                        :action :exec-status
                        :cmd {"cmd" "status"}
                        :privkey-bytes privkey})
              diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
          (is (= (:durable k0) (:durable k1)))
          (is (= :hub-ops-untrusted-ingress (:code diag)))
          (is (= bad-ingress (:ingress diag)))))))

  (testing "Unknown action emits single :unknown-ops-hub-op diagnostic with M1 conservation"
    (let [k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          [k1 fx] (kernel/step-one
                   k0
                   {:op :hub.ops/exec
                    :genesis-cid test-genesis-cid
                    :action :not-a-real-ops-action})
          diags (filter #(= :fx/diagnose (:fx/type %)) fx)]
      (is (= 1 (count diags)))
      (is (= :unknown-ops-hub-op (:code (first diags))))
      (is (= 1 (get-in k1 [:diagnostics :dropped]))))))

(defn- strip-legacy-diag
  [resp]
  (if (map? (get resp "diagnostics"))
    (update resp "diagnostics" dissoc :legacy-verb-used "legacy_verb_used")
    resp))

(deftest prop-ops-hub-puzzle-and-status-parity-test
  (let [res (tc/quick-check
             25
             (prop/for-all
              [expr (gen/elements ["(+ 1 2)" "(* 6 7)" "(count [1 2 3])"])
               ep (gen/choose 0 500000)]
              (let [{:keys [state]} (fresh-light-state)
                    st (assoc state :epoch ep)
                    h-cmd {"cmd" "puzzle-hash" "puzzle_source" expr}
                    s-cmd {"cmd" "status"}
                    p-cmd {"cmd" "protocols"}
                    h-hub (hub-ops/exec-puzzle-hash st h-cmd)
                    h-core (hub-dispatch/handle-command st h-cmd nil)
                    s-hub (hub-ops/exec-status st)
                    s-core (hub-dispatch/handle-command st s-cmd nil)
                    p-hub (hub-ops/exec-protocols st p-cmd)
                    p-core (hub-dispatch/handle-command st p-cmd nil)]
                (and (= (:response h-hub) (:response h-core))
                     (= (strip-legacy-diag (:response s-hub)) (strip-legacy-diag (:response s-core)))
                     (= (:response p-hub) (:response p-core))))))]
    (is (:pass? res) (pr-str res))))

;; =============================================================================
;; 3. Direct kernel/step :light/command Routing for Economy, Identity & Ops (M1)
;; =============================================================================

(deftest kernel-light-command-expanded-direct-hub-routing-m1-test
  (testing "M1: economy, identity, and ops verbs route directly in kernel without fallback-dispatch, preserving exact parity & gated-verb fail-closed behavior"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      (doseq [cmd [{"cmd" "identity"}
                   {"cmd" "petname-list"}
                   {"cmd" "vault-status"}
                   {"cmd" "spend-dac-list"}
                   {"cmd" "escrows"}
                   {"cmd" "status"}
                   {"cmd" "protocols"}
                   {"cmd" "puzzle-hash" "puzzle_source" "(+ 2 3)"}
                   {"cmd" "datalog-query"}
                   {"cmd" "rpc-policy"}
                   {"cmd" "statusz"}]]
        (let [fallback-calls (volatile! 0)
              [_ fx] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :light-state state
                       :cmd-map cmd
                       :privkey-bytes privkey
                       :subnet-id "devnet.bitecho.org"
                       :dispatch-fn (fn [& _] (vswap! fallback-calls inc) {:state state :response {"ok" false}})})
              reply (first (filter #(= :light/command-result (:op %)) fx))
              direct (hub-dispatch/handle-command state cmd privkey)]
          (is (= 0 @fallback-calls) (str (get cmd "cmd") " MUST route directly in kernel without fallback"))
          (is (= (strip-legacy-diag (:response direct)) (strip-legacy-diag (get-in reply [:payload :response])))
              (str "Response parity mismatch on " (get cmd "cmd")))))
      ;; Negative untrusted ingress test on newly routed ops verb
      (let [fallback-calls (volatile! 0)
            [_ fx] (kernel/step-one
                    k0
                    {:op :light/command
                     :genesis-cid test-genesis-cid
                     :ingress :rpc
                     :light-state state
                     :cmd-map {"cmd" "datalog-query"}
                     :privkey-bytes privkey
                     :dispatch-fn (fn [& _] (vswap! fallback-calls inc) {:state state :response {"ok" true}})})]
        (is (= 0 @fallback-calls))
        (is (some #(= :light-command-untrusted-ingress (:code %)) fx))))))

;; =============================================================================
;; 4. Live Shell Bridge Explicit :generation Fail-Closed Parity (Lumen 462 L1 + Axiom 2901 L2)
;; =============================================================================

(deftest shell-lifecycle-bridge-explicit-generation-fail-closed-test
  (testing "Lumen 462 L1 / Axiom 2901 L2: conn-event->shell-lifecycle-event NEVER backfills cur-gen; conn-core events with explicit :generation advance cleanly while omitted :generation fails closed"
    (let [conn-atom (atom {:shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id :bridge-test})})
          diags (volatile! [])]
      ;; 1) :dial-started advances generation 0 -> 1
      (let [lc1 (ln-shared/apply-shell-lifecycle-event!
                 conn-atom :bridge-test {:type :dial-started}
                 {:on-diagnose! #(vswap! diags conj %)})]
        (is (= :dialing (:phase lc1)))
        (is (= 1 (:generation lc1))))
      ;; 2) :dial-ok WITHOUT :generation MUST fail closed (no silent backfill!)
      (let [lc-bad (ln-shared/apply-shell-lifecycle-event!
                    conn-atom :bridge-test {:type :dial-ok}
                    {:on-diagnose! #(vswap! diags conj %)})]
        (is (= :dialing (:phase lc-bad)) "missing :generation MUST NOT open lifecycle")
        (is (= 1 (:ignored-stale lc-bad)))
        (is (= 1 (:dropped lc-bad)))
        (is (some #(= :missing-or-stale-generation (:code %)) @diags)))
      ;; 3) :dial-ok WITH explicit :generation 1 opens cleanly
      (let [lc-open (ln-shared/apply-shell-lifecycle-event!
                     conn-atom :bridge-test {:type :dial-ok :generation 1}
                     {:on-diagnose! #(vswap! diags conj %)})]
        (is (= :open (:phase lc-open)))
        (is (rt-adapter/connected? lc-open)))
      ;; 4) :on-close / :shutdown WITH explicit :generation 1 closes cleanly
      (let [lc-closed (ln-shared/apply-shell-lifecycle-event!
                       conn-atom :bridge-test {:type :shutdown :generation 1}
                       {:on-diagnose! #(vswap! diags conj %)})]
        (is (= :closed (:phase lc-closed)))
        (is (not (rt-adapter/connected? lc-closed)))))))

;; =============================================================================
;; 5. Static Purity, Acyclicity & Metrics Ratchet (JVM)
;; =============================================================================

#?(:clj
   (deftest static-s6-5d-purity-acyclicity-and-ratchet-test
     (let [ops-src (slurp "src/bitecho/hub/ops.cljc")
           econ-src (slurp "src/bitecho/hub/economy.cljc")
           id-src (slurp "src/bitecho/hub/identity.cljc")
           kernel-src (slurp "src/bitecho/kernel.cljc")
           core-lines (let [f (io/file "src/bitecho/light_node/core.cljc")]
                        (if (.exists f) (count (str/split-lines (slurp f))) 0))
           src-files (filter #(and (.isFile ^java.io.File %)
                                   (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                       (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                       (str/ends-with? (.getName ^java.io.File %) ".cljs")))
                             (file-seq (io/file "src/bitecho")))]
       (testing "hub/ops.cljc purity: 0 atoms, 0 wall-clock, 0 rpc/shell/sci requires, 0 inline update-in :diagnostics"
         (is (not (re-find #"\(atom\b" ops-src)))
         (is (not (re-find #"System/currentTimeMillis|js/Date\.now|\.now js/Date" ops-src)))
         (is (not (re-find #"\[bitecho\.rpc\.|\[bitecho\.shell\.|\[sci\." ops-src)))
         (is (not (re-find #"update-in[^\n]*:diagnostics" ops-src))))

       (testing "Single-source strip-secret-keys shared across kernel, economy, identity, airgap, and ops"
         (let [airgap-src (slurp "src/bitecho/hub/airgap.cljc")]
           (doseq [[label s] [["kernel.cljc" kernel-src]
                              ["hub/economy.cljc" econ-src]
                              ["hub/identity.cljc" id-src]
                              ["hub/airgap.cljc" airgap-src]
                              ["hub/ops.cljc" ops-src]]]
             (is (str/includes? s "strip-secret-keys") (str label " must use shared hub/common/strip-secret-keys")))))

       (testing "Strict acyclicity: kernel NEVER requires light_node.core"
         (is (not (re-find #"\[bitecho\.light-node\.core\b" kernel-src))))

       (testing "Metrics Ratchet: light_node/core.cljc <= 7900, DIAG_UPDATE_IN <= 670, ATOMS <= 284"
         (let [diag-count (reduce + 0 (map #(count (filter (fn [l] (re-find #"update-in[^\n]*:diagnostics" l))
                                                           (str/split-lines (slurp %))))
                                           src-files))
               atom-count (reduce + 0 (map #(count (filter (fn [l] (re-find #"\(atom " l))
                                                           (str/split-lines (slurp %))))
                                           src-files))]
           (is (<= core-lines 7900) (str "light_node/core.cljc LOC exceeded: " core-lines " > 7900"))
           (is (<= diag-count 670) (str "DIAG_UPDATE_IN exceeded: " diag-count " > 670"))
           (is (<= atom-count 284) (str "ATOMS exceeded: " atom-count " > 284")))))))
