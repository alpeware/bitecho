(ns bitecho.fast-test-plan
  "Pure Sans-IO planner for the cloud-VM `:fast` test group (`FAST-TEST-GROUP-CLOUD-VM-SHARDS`).

   Provides:
   - Versioned, categorized exclusion list (`fast-excluded-namespaces` + prefix exclusions)
     so socket-binding, subprocess/bundle, Jepsen/knossos/rhizome, and multi-minute soak
     suites stay cleanly out of headless cloud-VM `:fast` runs while remaining comparable
     across disjoint reviewer shards.
   - Fail-closed argument parser (`parse-fast-args`) with counted `:diagnose` entries.
   - Deterministic namespace selection & disjoint `--shard k/N` partitioning (`select-fast-namespaces`)."
  (:require [clojure.string :as str]))

(def ^:const fast-group-version
  "Version identifier for the `:fast` cloud-VM test group & exclusion list."
  "fast-group-v2")

(def fast-excluded-prefixes
  "Namespace prefixes excluded from `:fast` by default (Jepsen/knossos, stress, e2e)."
  [["bitecho.sim." :jepsen-or-rhizome]
   ["bitecho.stress." :stress-soak]
   ["bitecho.e2e." :e2e-integration]])

(def fast-excluded-namespaces
  "Versioned exclusion map (`ns-sym -> reason-kw`) for `:fast` cloud-VM runs.
   Full-rig seats (`Vector`, `Nexus`) continue running all excluded suites pre-merge."
  {'bitecho.d46-bip019-fepoch1-test :slow-soak
   'bitecho.stress-e2e-test :e2e-integration
   'bitecho.tokenomics-v2-e2e-test :e2e-integration
   'bitecho.node-bundle-test :dist-bundle-subprocess
   'bitecho.experiments-test :jepsen-or-rhizome
   'bitecho.shell.http-relay-test :socket-or-network
   'bitecho.shell.http-test :socket-or-network
   'bitecho.shell.infra-shells-test :socket-or-network
   'bitecho.shell.light-node-test :socket-or-network
   'bitecho.shell.mesh-test :socket-or-network
   'bitecho.shell.discovery-test :socket-or-network
   'bitecho.shell.repo-fetch-test :socket-or-network
   'bitecho.shell.persistence-test :disk-or-shell-io
   'bitecho.batch3-faucet-spend-dac-test :socket-or-network
   'bitecho.bip026-cli-hardening-test :socket-or-network
   'bitecho.bip026-gate-test :slow-soak
   'bitecho.bip041-dns-delegation-test :socket-or-network
   'bitecho.bip-unified-storage-rpc-phase2-pr4-test :slow-soak
   'bitecho.bip-unified-storage-rpc-phase2-pr4-jvm-test :socket-or-network
   'bitecho.ctl-statusz-cli-test :socket-or-network
   'bitecho.d24-remediation-scenarios-test :socket-or-network
   'bitecho.d25-remediation-scenarios-test :socket-or-network
   'bitecho.d26-remediation-scenarios-test :socket-or-network
   'bitecho.d27-publishing-and-remediation-test :socket-or-network
   'bitecho.d28-autosync-and-p2p-ack-hotfix-test :socket-or-network
   'bitecho.d30-artifact-publishing-scenarios-test :socket-or-network
   'bitecho.d31-unification-iii-scenarios-test :socket-or-network
   'bitecho.d32-bip006-onboarding-and-network-test :socket-or-network
   'bitecho.d32-mcp-surface-and-standalone-test :socket-or-network
   'bitecho.d33-bip007-low-latency-and-infra-test :socket-or-network
   'bitecho.d34-bip008-contagion-and-soak-test :slow-soak
   'bitecho.d36-bip010-yubikey-faucet-and-node-infra-test :socket-or-network
   'bitecho.d36-nodejs-infra-parity-test :dist-bundle-subprocess
   'bitecho.d38-bip013-observability-defense-and-autoupdate-test :socket-or-network
   'bitecho.d40-pupd1-self-update-test :socket-or-network
   'bitecho.d41-bip015-governance-and-docs-test :subprocess-or-docs
   'bitecho.d52-bip022-stage-d1-mesh-updater-test :full-tree-static-audit
   'bitecho.d54-bip024-integration-test :socket-or-network
   'bitecho.d54-standalone-mcp-http-and-bun-test :socket-or-network
   'bitecho.d56-bip028-phase2-shells-test :full-tree-static-audit
   'bitecho.d57-bip028-phase3-jvm-shells-test :full-tree-static-audit
   'bitecho.d85-mcp-shared-orchestrator-parity-test :socket-or-network
   'bitecho.bip040-wave-b-test :full-tree-static-audit
   'bitecho.bip044-replication-backpressure-test :full-tree-static-audit
   'bitecho.shell.agent-sim-test :e2e-integration
   'bitecho.window2-transport-delivery-and-ceremony-test :timing-or-relay-flaky
   'bitecho.faucet-claim-cli-test :socket-or-network
   'bitecho.ledger5-maint-hygiene-test :subprocess-or-docs
   'bitecho.light-node.core-test :socket-or-network
   'bitecho.state-machine-test :socket-or-network
   'bitecho.state-machine-ttl-test :socket-or-network
   'bitecho.track-a-matrix-v3-07-08-test :socket-or-network
   'bitecho.wire-first-statusz-chain-state-test :socket-or-network
   'bitecho.economy.account-fuzz-test :fuzz-heavy
   'bitecho.state-machine-fuzz-test :fuzz-heavy
   'bitecho.streamlet.fuzz-test :fuzz-heavy})

(def cljs-fast-excluded-namespaces
  "Versioned exclusion map (`ns-sym -> reason-kw`) for CLJS `--fast` cloud-VM runs.
   Full-rig seats (`Nexus`, `Vector`) run all CLJS namespaces via `clojure -M:test-cljs`."
  {'bitecho.d46-bip019-fepoch1-test :slow-soak})

(defn exclusion-reason
  "Returns the exclusion reason keyword for `ns-sym`, or `nil` if `ns-sym` is in `:fast`."
  [ns-sym]
  (let [sym (if (symbol? ns-sym) ns-sym (symbol (str ns-sym)))
        s (name sym)]
    (or (get fast-excluded-namespaces sym)
        (some (fn [[prefix reason]]
                (when (str/starts-with? s prefix)
                  reason))
              fast-excluded-prefixes))))

(defn cljs-exclusion-reason
  "Returns the exclusion reason keyword for `ns-sym` in CLJS `--fast`, or `nil`."
  [ns-sym]
  (let [sym (if (symbol? ns-sym) ns-sym (symbol (str ns-sym)))
        s (name sym)]
    (or (get cljs-fast-excluded-namespaces sym)
        (some (fn [[prefix reason]]
                (when (str/starts-with? s prefix)
                  reason))
              fast-excluded-prefixes))))

(defn parse-shard-spec
  "Parses a `k/N` 1-based shard spec string (`1 <= k <= N`).
   Returns `{:ok? true :shard {:index k :total N}}` or fail-closed error map."
  [s]
  (let [raw (str s)
        m (re-matches #"([1-9][0-9]*)/([1-9][0-9]*)" raw)]
    (if-not m
      {:ok? false
       :error :invalid-shard-spec
       :diagnostics [{:reason :invalid-shard-spec :value raw}]}
      (let [k #?(:clj (Long/parseLong (nth m 1))
                 :cljs (js/parseInt (nth m 1) 10))
            n #?(:clj (Long/parseLong (nth m 2))
                 :cljs (js/parseInt (nth m 2) 10))]
        (if (and (>= k 1) (<= k n))
          {:ok? true
           :shard {:index k :total n}}
          {:ok? false
           :error :invalid-shard-spec
           :diagnostics [{:reason :invalid-shard-spec :value raw :index k :total n}]})))))

(defn- add-unique-ns
  "Appends `ns-sym` to `:namespaces` only if not already present, preserving first-seen order."
  [acc ns-sym]
  (if (some #(= % ns-sym) (:namespaces acc))
    acc
    (update acc :namespaces conj ns-sym)))

(defn parse-fast-args
  "Pure, fail-closed CLI argument parser for `bitecho.fast-test-runner` & `bitecho.cljs-runner`.
   Supports:
   - `-n <ns>` / `--ns <ns>` (repeatable, deduplicated preserving first-seen order)
   - `--shard k/N` (1-based disjoint shard)
   - `--list` (print selected namespaces & exit 0 without executing)
   - `--fast` (enable fast exclusion filtering / CLJS fast env)
   - `--include-excluded` (do not filter excluded namespaces)
   - `--include-integration` (do not skip `^:integration` vars)
   - `--skip-integration` (explicit default)"
  [args]
  (loop [xs (seq args)
         acc {:ok? true
              :namespaces []
              :shard nil
              :list? false
              :fast? false
              :include-excluded? false
              :skip-integration? true
              :diagnostics []}]
    (if-not xs
      acc
      (let [tok (first xs)
            more (next xs)]
        (cond
          (or (= tok "-n") (= tok "--ns"))
          (let [v (first more)]
            (if (or (nil? v) (str/blank? v) (str/starts-with? v "-"))
              {:ok? false
               :error :missing-namespace-arg
               :diagnostics [{:reason :missing-namespace-arg :flag tok}]}
              (recur (next more) (add-unique-ns acc (symbol v)))))

          (= tok "--shard")
          (let [v (first more)
                res (parse-shard-spec (or v ""))]
            (if-not (:ok? res)
              res
              (recur (next more) (assoc acc :shard (:shard res)))))

          (= tok "--list")
          (recur more (assoc acc :list? true))

          (= tok "--fast")
          (recur more (assoc acc :fast? true))

          (= tok "--include-excluded")
          (recur more (assoc acc :include-excluded? true))

          (= tok "--include-integration")
          (recur more (assoc acc :skip-integration? false))

          (= tok "--skip-integration")
          (recur more (assoc acc :skip-integration? true))

          (str/starts-with? (str tok) "bitecho.")
          (recur more (add-unique-ns acc (symbol tok)))

          :else
          {:ok? false
           :error :unknown-flag
           :diagnostics [{:reason :unknown-flag :flag tok}]})))))

(defn validate-target-selection
  "Fails closed when `selection` itself is invalid (`:ok? false`) or yields zero target namespaces unless `--list` was requested."
  [selection {:keys [list? shard fast? explicit? include-excluded?]}]
  (let [nses (:namespaces selection)]
    (cond
      (false? (:ok? selection))
      (cond-> selection
        (empty? (:diagnostics selection))
        (assoc :diagnostics [{:reason (or (:error selection) :invalid-test-selection)
                              :shard (or shard (:shard selection))
                              :fast? (boolean fast?)
                              :explicit? (boolean explicit?)
                              :include-excluded? (boolean include-excluded?)}]))

      (or list? (seq nses))
      {:ok? true
       :namespaces (vec nses)
       :diagnostics []}

      :else
      {:ok? false
       :error :empty-test-selection
       :fast-group-version (:fast-group-version selection)
       :shard (or shard (:shard selection))
       :excluded-count (:excluded-count selection 0)
       :diagnostics [{:reason :empty-test-selection
                      :shard (or shard (:shard selection))
                      :fast? (boolean fast?)
                      :explicit? (boolean explicit?)
                      :include-excluded? (boolean include-excluded?)}]})))

(defn extract-cljs-runner-namespaces
  "Purely extracts distinct sorted `bitecho.*-test` namespace symbols declared in
   `cljs_test_runner.cljs` source text so CLJS `--fast`/`--shard` selection only compiles
   portable CLJS namespaces."
  [runner-src]
  (->> (re-seq #"\[\s*(bitecho\.[a-zA-Z0-9_.*-]+-test)\s*\]" (str runner-src))
       (map (comp symbol second))
       distinct
       (sort-by name)
       vec))

(defn- select-namespaces-with-exclusion
  [exclusion-fn discovered-nses {:keys [namespaces shard include-excluded?]}]
  (let [explicit? (boolean (seq namespaces))
        uniq-discovered (->> discovered-nses
                             (map #(if (symbol? %) % (symbol (str %))))
                             distinct
                             (sort-by name)
                             vec)
        {:keys [eligible excluded]}
        (if (or explicit? include-excluded?)
          {:eligible (if explicit?
                       (->> namespaces
                            (map #(if (symbol? %) % (symbol (str %))))
                            distinct
                            (sort-by name)
                            vec)
                       uniq-discovered)
           :excluded []}
          (reduce (fn [m ns-sym]
                    (if-let [reason (exclusion-fn ns-sym)]
                      (update m :excluded conj {:ns ns-sym :reason reason})
                      (update m :eligible conj ns-sym)))
                  {:eligible [] :excluded []}
                  uniq-discovered))
        final-nses
        (if-let [{:keys [index total]} shard]
          (vec
           (keep-indexed (fn [idx ns-sym]
                           (when (= (dec index) (mod idx total))
                             ns-sym))
                         eligible))
          eligible)]
    {:ok? true
     :fast-group-version fast-group-version
     :namespaces final-nses
     :eligible-count (count eligible)
     :selected-count (count final-nses)
     :excluded excluded
     :excluded-count (count excluded)
     :shard shard
     :diagnostics []}))

(defn select-fast-namespaces
  "Purely selects and optionally shards test namespaces from `discovered-nses`.
   - When `:namespaces` is non-empty, runs ONLY those explicitly requested namespaces
     (sorted & deduplicated) without eagerly loading the rest of the suite.
   - Otherwise filters `discovered-nses` against `exclusion-reason` (unless `:include-excluded?`),
     sorts deterministically, and applies `--shard k/N` via exact modulo partitioning
     (`(= (dec k) (mod idx N))`)."
  [discovered-nses opts]
  (select-namespaces-with-exclusion exclusion-reason discovered-nses opts))

(defn select-cljs-fast-namespaces
  "Purely selects and optionally shards CLJS test namespaces using `cljs-exclusion-reason`."
  [discovered-nses opts]
  (select-namespaces-with-exclusion cljs-exclusion-reason discovered-nses opts))

(defn render-cljs-targeted-runner-source
  "Purely renders a targeted/sharded Node.js CLJS test entrypoint `.cljs` source string
   requiring ONLY `target-nses` so cloud VMs avoid compiling the entire 150+ namespace graph."
  [target-nses & [{:keys [main-ns]}]]
  (let [runner-sym (or main-ns 'bitecho.cljs-targeted-runner)
        nses (->> target-nses
                  (map #(if (symbol? %) % (symbol (str %))))
                  distinct
                  (sort-by name)
                  vec)
        req-lines (str/join "\n            "
                            (concat ["[cljs.test :as test :refer-macros [run-tests]]"]
                                    (mapv #(str "[" (name %) "]") nses)))
        quoted-nses (str/join "\n             " (mapv #(str "'" (name %)) nses))]
    (str "(ns " (name runner-sym) "\n"
         "  (:require " req-lines "))\n\n"
         "(defonce summary (atom {:fail 0 :error 0 :pass 0 :test 0}))\n\n"
         "(defmethod test/report [::test/default :summary] [m]\n"
         "  (reset! summary {:fail (:fail m 0) :error (:error m 0) :pass (:pass m 0) :test (:test m 0)})\n"
         "  (println \"\\nRan\" (:test m) \"tests containing\" (+ (:pass m) (:fail m) (:error m)) \"assertions.\")\n"
         "  (println (:fail m) \"failures,\" (:error m) \"errors.\"))\n\n"
         "(defmethod test/report [::test/default :end-run-tests] [_m]\n"
         "  (let [{:keys [test pass fail error]} @summary]\n"
         "    (println \"CLJS-FAST-SUMMARY:\"\n"
         "             (pr-str {:namespaces-run " (count nses)
         " :tests test :assertions (+ pass fail error) :pass pass :fail fail :error error}))\n"
         "    (if (and (zero? fail) (zero? error))\n"
         "      (.exit js/process 0)\n"
         "      (.exit js/process 1))))\n\n"
         "(defn -main [& _args]\n"
         "  (run-tests " quoted-nses "))\n\n"
         "(set! *main-cli-fn* -main)\n")))
