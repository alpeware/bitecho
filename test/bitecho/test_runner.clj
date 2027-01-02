(ns bitecho.test-runner
  "Test runner for Bitecho"
  (:require [bitecho.ab-dedup-cache-test]
            [bitecho.anchor-webauthn-test]
            [bitecho.architecture-invariants-test]
            [bitecho.basalt.core-test]
            [bitecho.batch3-faucet-spend-dac-test]
            [bitecho.bridge.htlc-test]
            [bitecho.browser-cli-and-webrtc-diagnostics-test]
            [bitecho.browser-keystore-locked-and-cli-hygiene-test]
            [bitecho.browser-multichunk-reassembly-test]
            [bitecho.browser-single-transport-test]
            [bitecho.capability-publish-and-cross-subnet-query-test]
            [bitecho.chunked-artifact-put-get-fix-test]
            [bitecho.contagion.core-test]
            [bitecho.core.anchoring-test]
            [bitecho.core.data-test]
            [bitecho.core.genesis-and-schema-test]
            [bitecho.core.protocol-test]
            [bitecho.core.protocol.relay-test]
            [bitecho.core.relay-and-read-isolation-test]
            [bitecho.core.storage-test]
            [bitecho.core.subnet-test]
            [bitecho.cors-header-inventory-test]
            [bitecho.crypto-salsa20-parity-test]
            [bitecho.crypto-test]
            [bitecho.crypto.ceremony-and-crl-test]
            [bitecho.crypto.hybrid-pqc-test]
            [bitecho.crypto.principal-test]
            [bitecho.crypto.sealed-test]
            [bitecho.crypto.trust-grant-test]
            [bitecho.ctl-statusz-cli-test]
            [bitecho.dave-pilot-mcp-ux-and-redaction-test]
            [bitecho.e2e.remediation-and-tokenomics-test]
            [bitecho.economy.account-fuzz-test]
            [bitecho.economy.account-test]
            [bitecho.economy.attestation-test]
            [bitecho.economy.bootstrap-sunset-test]
            [bitecho.economy.bundle-test]
            [bitecho.economy.burn-and-accountability-test]
            [bitecho.economy.burn-test]
            [bitecho.economy.cell-cutover-test]
            [bitecho.economy.cell-shadow-test]
            [bitecho.economy.escrow-test]
            [bitecho.economy.rollup-test]
            [bitecho.economy.treasury-test]
            [bitecho.experiments-test]
            [bitecho.fast-test-plan-test]
            [bitecho.faucet-claim-cli-test]
            [bitecho.fix-16-leave-and-6-cold-readthrough-test]
            [bitecho.fractal-federation-test]
            [bitecho.fressian-test]
            [bitecho.governance.core-test]
            [bitecho.homoiconic-compression-ratchet-test]
            [bitecho.http-compression-test]
            [bitecho.hub-persistence-test]
            [bitecho.hub-wire-ingress-test]
            [bitecho.index.datalog-mode-b-test]
            [bitecho.index.datalog-projections-test]
            [bitecho.index.datalog-rolodex-test]
            [bitecho.index.datalog-test]
            [bitecho.index.entity-envelope-test]
            [bitecho.index.telemetry-hydration-test]
            [bitecho.index.tracker-test]
            [bitecho.kernel-direct-hub-routes-test]
            [bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test]
            [bitecho.ledger5-maint-hygiene-test]
            [bitecho.light-node.cli-flag-inventory-test]
            [bitecho.light-node.cli-test]
            [bitecho.light-node.core-test]
            [bitecho.light-node.unification-test]
            [bitecho.live-tracker-artifact-fold-test]
            [bitecho.marketplace-datalog-bounty-sci-test]
            [bitecho.mcp-bridge-test]
            [bitecho.murmur.core-test]
            [bitecho.node-bundle-test]
            [bitecho.node-mesh-open-peers-test]
            [bitecho.post-rotation-unified-test]
            [bitecho.rendezvous.core-test]
            [bitecho.rpc.envelope-pipeline-test]
            [bitecho.rpc.epoch-auth-test]
            [bitecho.rpc.paid-service-test]
            [bitecho.sci-sandbox-test]
            [bitecho.shell-test]
            [bitecho.shell.agent-sim-test]
            [bitecho.shell.browser-and-cli-ux-test]
            [bitecho.shell.browser-test]
            [bitecho.shell.discovery-test]
            [bitecho.shell.epoch-soak-test]
            [bitecho.shell.http-relay-test]
            [bitecho.shell.http-test]
            [bitecho.shell.infra-shells-test]
            [bitecho.shell.infra-test]
            [bitecho.shell.jvm-runtime-regressions-test]
            [bitecho.shell.jvm-state-and-rollout-test]
            [bitecho.shell.light-node-test]
            [bitecho.shell.mcp-orchestrator-parity-test]
            [bitecho.shell.mesh-test]
            [bitecho.shell.mesh-updater-audit-test]
            [bitecho.shell.network-and-mcp-integration-test]
            [bitecho.shell.nodejs-infra-parity-test]
            [bitecho.shell.operator-safety-and-updater-test]
            [bitecho.shell.persistence-test]
            [bitecho.shell.relay-defense-and-pointers-test]
            [bitecho.shell.remediation-scenarios-test]
            [bitecho.shell.server-shared-test]
            [bitecho.shell.soak-and-contagion-test]
            [bitecho.sieve.core-test]
            [bitecho.sim.vopr-test]
            [bitecho.smtp-starttls-test]
            [bitecho.state-machine-fuzz-test]
            [bitecho.state-machine-portability-test]
            [bitecho.state-machine-test]
            [bitecho.state-machine-ttl-test]
            [bitecho.statusz-dashboard-test]
            [bitecho.storage-pr4-client-voucher-test]
            [bitecho.storage-rpc-multichunk-put-test]
            [bitecho.storage.app-release-test]
            [bitecho.storage.rpc-jvm-test]
            [bitecho.storage.rpc-test]
            [bitecho.storage.sync-and-pinning-regressions-test]
            [bitecho.streamlet.core-test]
            [bitecho.streamlet.fuzz-test]
            [bitecho.stress-e2e-test]
            [bitecho.stress.monte-carlo-test]
            [bitecho.stress.protocol-sim-test]
            [bitecho.stress.release-proof-test]
            [bitecho.track1b-agent-conns-tombstone-reap-test]
            [bitecho.tracker-dashboard-test]
            [bitecho.transport.mealy-rpc-test]
            [bitecho.transport.peer-resilience-test]
            [bitecho.transport.peer-rpc-test]
            [bitecho.transport.plugin-rpc-test]
            [bitecho.transport.rpc-unification-test]
            [bitecho.vcs.core-test]
            [bitecho.web-skill-alias-parity-test]
            [bitecho.wire-first-statusz-chain-state-test]
            [bitecho.wire-negotiation-test]
            [clojure.string :as str]
            [clojure.test :as t]))

(defn- parse-args [args]
  (let [args-vec (vec args)
        skip-int? (or (some #{"--skip-integration"} args-vec)
                      (= "1" (System/getenv "BITECHO_SKIP_INTEGRATION")))
        explicit-nses (->> args-vec
                           (remove #(or (= % "--skip-integration")
                                        (= % "-n")
                                        (= % "--ns")))
                           (filter #(str/starts-with? % "bitecho."))
                           (map symbol)
                           vec)]
    {:skip-integration? skip-int?
     :namespaces (if (seq explicit-nses) explicit-nses nil)}))

(defn -main
  "Main entry point for running tests.
   Supports --skip-integration or BITECHO_SKIP_INTEGRATION=1 to skip ^:integration test vars/namespaces.
   Accepts targeted namespace names to run a subset of tests."
  [& args]
  (let [{:keys [skip-integration? namespaces]} (parse-args args)
        target-nses (or (seq namespaces)
                        (->> (all-ns)
                             (filter #(re-matches #"bitecho\..*" (name (ns-name %))))
                             (map ns-name)
                             sort))
        target-nses (if skip-integration?
                      (remove #{'bitecho.node-bundle-test 'bitecho.shell.http-relay-test} target-nses)
                      target-nses)
        orig-test-var t/test-var
        results (if skip-integration?
                  (with-redefs [t/test-var (fn [v]
                                             (if (:integration (meta v))
                                               (println "Skipping integration test:" (str (ns-name (:ns (meta v)))) "/" (:name (meta v)))
                                               (orig-test-var v)))]
                    (apply t/run-tests target-nses))
                  (apply t/run-tests target-nses))]
    (System/exit (+ (:fail results 0) (:error results 0)))))
