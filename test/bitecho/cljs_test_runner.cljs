(ns bitecho.cljs-test-runner
  "Node.js ClojureScript test runner for Bitecho portable core namespaces."
  (:require [bitecho.ab-dedup-cache-test]
            [bitecho.anchor-webauthn-test]
            [bitecho.basalt.core-test]
            [bitecho.bridge.htlc-test]
            [bitecho.browser-bundle-sci-split-test]
            [bitecho.browser-cli-and-webrtc-diagnostics-test]
            [bitecho.browser-keystore-locked-and-cli-hygiene-test]
            [bitecho.browser-multichunk-reassembly-test]
            [bitecho.capability-publish-and-cross-subnet-query-test]
            [bitecho.chunked-artifact-put-get-fix-test]
            [bitecho.cold-start-keybox-hydration-test]
            [bitecho.contagion.core-test]
            [bitecho.core.anchoring-test]
            [bitecho.core.data-test]
            [bitecho.core.genesis-and-schema-test]
            [bitecho.core.protocol-test]
            [bitecho.core.protocol.dns-test]
            [bitecho.core.protocol.relay-test]
            [bitecho.core.relay-and-read-isolation-test]
            [bitecho.core.subnet-test]
            [bitecho.crypto-salsa20-parity-test]
            [bitecho.crypto.ceremony-and-crl-test]
            [bitecho.crypto.hybrid-pqc-test]
            [bitecho.crypto.principal-test]
            [bitecho.crypto.trust-grant-test]
            [bitecho.dave-pilot-mcp-ux-and-redaction-test]
            [bitecho.economy.account-test]
            [bitecho.economy.bootstrap-sunset-test]
            [bitecho.economy.burn-and-accountability-test]
            [bitecho.economy.burn-test]
            [bitecho.economy.cell-cutover-test]
            [bitecho.economy.cell-shadow-test]
            [bitecho.economy.puzzle]
            [bitecho.economy.rollup-test]
            [bitecho.economy.treasury-test]
            [bitecho.fast-test-plan-test]
            [bitecho.fractal-federation-test]
            [bitecho.fressian-test]
            [bitecho.http-compression-test]
            [bitecho.hub-persistence-test]
            [bitecho.hub-wire-ingress-test]
            [bitecho.index.datalog-mode-b-test]
            [bitecho.index.datalog-projections-test]
            [bitecho.index.datalog-rolodex-test]
            [bitecho.index.datalog-test]
            [bitecho.index.entity-envelope-test]
            [bitecho.index.telemetry-hydration-test]
            [bitecho.kernel-direct-hub-routes-test]
            [bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test]
            [bitecho.light-node.unification-test]
            [bitecho.live-tracker-artifact-fold-test]
            [bitecho.lumen0196-sync-stale-pointer-cache-test]
            [bitecho.marketplace-datalog-bounty-sci-test]
            [bitecho.mcp-bridge-test]
            [bitecho.memento-golden-vectors-test]
            [bitecho.murmur.core-test]
            [bitecho.node-mesh-open-peers-test]
            [bitecho.rendezvous.core-test]
            [bitecho.rpc.envelope-pipeline-test]
            [bitecho.rpc.epoch-auth-test]
            [bitecho.rpc.paid-service-test]
            [bitecho.shell.browser-and-cli-ux-test]
            [bitecho.shell.browser-test]
            [bitecho.shell.epoch-soak-test]
            [bitecho.shell.mcp-orchestrator-parity-test]
            [bitecho.shell.mesh-updater-audit-test]
            [bitecho.shell.operator-safety-and-updater-test]
            [bitecho.shell.relay-defense-and-pointers-test]
            [bitecho.shell.server-shared-test]
            [bitecho.state-machine-portability-test]
            [bitecho.statusz-dashboard-test]
            [bitecho.storage-pr4-client-voucher-test]
            [bitecho.storage-rpc-multichunk-put-test]
            [bitecho.storage.app-release-test]
            [bitecho.storage.chunk-fetch-test]
            [bitecho.storage.rpc-test]
            [bitecho.storage.sync-and-pinning-regressions-test]
            [bitecho.streamlet.core-test]
            [bitecho.track1b-agent-conns-tombstone-reap-test]
            [bitecho.tracker-dashboard-test]
            [bitecho.transport.mealy-rpc-test]
            [bitecho.transport.peer-resilience-test]
            [bitecho.transport.peer-rpc-test]
            [bitecho.transport.plugin-rpc-test]
            [bitecho.transport.rpc-unification-test]
            [bitecho.vcs.core-test]
            [bitecho.wire-negotiation-test]
            [cljs.test :as test :refer-macros [run-tests]]))

(def ^{:doc "Atom holding aggregate test run summary across CLJS test batches."} summary-atom (atom {:fail 0 :error 0 :pass 0 :test 0}))
(def ^{:doc "Atom tracking remaining CLJS `run-tests` batches before process exit."} pending-runs-atom (atom 1))

(defmethod test/report [::test/default :summary] [m]
  (swap! summary-atom
         (fn [acc]
           {:test (+ (:test acc 0) (:test m 0))
            :pass (+ (:pass acc 0) (:pass m 0))
            :fail (+ (:fail acc 0) (:fail m 0))
            :error (+ (:error acc 0) (:error m 0))}))
  (println "\nRan" (:test m) "tests containing"
           (+ (:pass m) (:fail m) (:error m)) "assertions.")
  (println (:fail m) "failures," (:error m) "errors."))

(defmethod test/report [::test/default :end-run-tests] [_m]
  (let [remaining (swap! pending-runs-atom dec)]
    (if (pos? remaining)
      ;; Schedule d46 soak batch strictly AFTER batch 1's async suite + clear-env! completes (Lumen M1).
      (js/setTimeout #(run-tests 'bitecho.shell.epoch-soak-test) 0)
      (let [{:keys [test pass fail error]} @summary-atom]
        (println "\nCLJS-AGGREGATE-SUMMARY:"
                 (pr-str {:tests test :assertions (+ pass fail error) :pass pass :fail fail :error error}))
        (if (and (zero? fail) (zero? error))
          (.exit js/process 0)
          (.exit js/process 1))))))

(defn -main
  "Main entry point for Node.js ClojureScript test runner."
  [& _args]
  (let [fast? (= "1" (some-> js/process .-env .-BITECHO_CLJS_FAST))]
    (reset! summary-atom {:fail 0 :error 0 :pass 0 :test 0})
    (reset! pending-runs-atom (if fast? 1 2))
    (println (if fast?
               "Running Bitecho ClojureScript tests on Node.js (:fast mode, skipping d46 soak)..."
               "Running Bitecho ClojureScript tests on Node.js..."))
    (run-tests 'bitecho.ab-dedup-cache-test
               'bitecho.anchor-webauthn-test
               'bitecho.storage.rpc-test
               'bitecho.storage-pr4-client-voucher-test
               'bitecho.storage-rpc-multichunk-put-test
               'bitecho.browser-multichunk-reassembly-test
               'bitecho.crypto.hybrid-pqc-test
               'bitecho.economy.rollup-test
               'bitecho.bridge.htlc-test
               'bitecho.storage.sync-and-pinning-regressions-test
               'bitecho.browser-cli-and-webrtc-diagnostics-test
               'bitecho.browser-keystore-locked-and-cli-hygiene-test
               'bitecho.fressian-test
               'bitecho.memento-golden-vectors-test
               'bitecho.basalt.core-test
               'bitecho.murmur.core-test
               'bitecho.contagion.core-test
               'bitecho.streamlet.core-test
               'bitecho.rendezvous.core-test
               'bitecho.economy.burn-test
               'bitecho.economy.account-test
               'bitecho.economy.treasury-test
               'bitecho.shell.browser-test
               'bitecho.shell.server-shared-test
               'bitecho.state-machine-portability-test
               'bitecho.storage.app-release-test
               'bitecho.storage.chunk-fetch-test
               'bitecho.wire-negotiation-test
               'bitecho.fractal-federation-test
               'bitecho.core.anchoring-test
               'bitecho.core.genesis-and-schema-test
               'bitecho.core.data-test
               'bitecho.core.protocol-test
               'bitecho.core.protocol.dns-test
               'bitecho.core.protocol.relay-test
               'bitecho.core.relay-and-read-isolation-test
               'bitecho.core.subnet-test
               'bitecho.crypto-salsa20-parity-test
               'bitecho.crypto.principal-test
               'bitecho.shell.operator-safety-and-updater-test
               'bitecho.shell.mesh-updater-audit-test
               'bitecho.index.datalog-projections-test
               'bitecho.index.datalog-rolodex-test
               'bitecho.index.datalog-test
               'bitecho.index.entity-envelope-test
               'bitecho.marketplace-datalog-bounty-sci-test
               'bitecho.light-node.unification-test
               'bitecho.transport.rpc-unification-test
               'bitecho.shell.mcp-orchestrator-parity-test
               'bitecho.shell.browser-and-cli-ux-test
               'bitecho.dave-pilot-mcp-ux-and-redaction-test
               'bitecho.browser-bundle-sci-split-test
               'bitecho.http-compression-test
               'bitecho.live-tracker-artifact-fold-test
               'bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test
               'bitecho.lumen0196-sync-stale-pointer-cache-test
               'bitecho.economy.bootstrap-sunset-test
               'bitecho.node-mesh-open-peers-test
               'bitecho.capability-publish-and-cross-subnet-query-test
               'bitecho.cold-start-keybox-hydration-test
               'bitecho.tracker-dashboard-test
               'bitecho.statusz-dashboard-test
               'bitecho.mcp-bridge-test
               'bitecho.vcs.core-test
               'bitecho.transport.peer-rpc-test
               'bitecho.transport.mealy-rpc-test
               'bitecho.rpc.paid-service-test
               'bitecho.transport.plugin-rpc-test
               'bitecho.hub-persistence-test
               'bitecho.hub-wire-ingress-test
               'bitecho.kernel-direct-hub-routes-test
               'bitecho.track1b-agent-conns-tombstone-reap-test
               'bitecho.chunked-artifact-put-get-fix-test
               'bitecho.fast-test-plan-test
               'bitecho.crypto.ceremony-and-crl-test
               'bitecho.crypto.trust-grant-test
               'bitecho.economy.burn-and-accountability-test
               'bitecho.economy.cell-cutover-test
               'bitecho.economy.cell-shadow-test
               'bitecho.index.datalog-mode-b-test
               'bitecho.index.telemetry-hydration-test
               'bitecho.rpc.envelope-pipeline-test
               'bitecho.rpc.epoch-auth-test
               'bitecho.shell.relay-defense-and-pointers-test
               'bitecho.transport.peer-resilience-test)))

(set! *main-cli-fn* -main)
