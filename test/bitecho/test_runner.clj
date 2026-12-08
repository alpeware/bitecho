(ns bitecho.test-runner
  "Test runner for Bitecho"
  (:require [bitecho.anchor-webauthn-test]
            [bitecho.basalt.core-test]
            [bitecho.batch2-matrix-v2-fixes-test]
            [bitecho.batch3-faucet-spend-dac-test]
            [bitecho.bip016-shaped-sim-test]
            [bitecho.bip040-wave-a-test]
            [bitecho.bip040-wave-b-test]
            [bitecho.bip040-wave-c-test]
            [bitecho.bip041-dns-delegation-test]
            [bitecho.bip042-transport-discovery-test]
            [bitecho.browser-cli-and-webrtc-diagnostics-test]
            [bitecho.contagion.core-test]
            [bitecho.core.anchoring-test]
            [bitecho.core.data-test]
            [bitecho.core.protocol-test]
            [bitecho.core.protocol.relay-test]
            [bitecho.core.storage-test]
            [bitecho.core.subnet-test]
            [bitecho.cors-header-inventory-test]
            [bitecho.crypto-test]
            [bitecho.crypto.sealed-test]
            [bitecho.d24-remediation-scenarios-test]
            [bitecho.d25-remediation-scenarios-test]
            [bitecho.d26-remediation-scenarios-test]
            [bitecho.d27-publishing-and-remediation-test]
            [bitecho.d28-autosync-and-p2p-ack-hotfix-test]
            [bitecho.d30-artifact-publishing-scenarios-test]
            [bitecho.d31-unification-iii-scenarios-test]
            [bitecho.d32-bip006-onboarding-and-network-test]
            [bitecho.d32-mcp-surface-and-standalone-test]
            [bitecho.d33-bip007-low-latency-and-infra-test]
            [bitecho.d34-bip008-contagion-and-soak-test]
            [bitecho.d35-bip009-cluster-deployment-test]
            [bitecho.d36-bip010-yubikey-faucet-and-node-infra-test]
            [bitecho.d36-nodejs-infra-parity-test]
            [bitecho.d37-bip011-gentoo-host-and-unified-rollout-test]
            [bitecho.d38-bip013-observability-defense-and-autoupdate-test]
            [bitecho.d39-bip014-async-io-and-ice-diagnostics-test]
            [bitecho.d40-pupd1-self-update-test]
            [bitecho.d41-bip015-governance-and-docs-test]
            [bitecho.d45-bip018-hardening-and-failover-test]
            [bitecho.d46-bip019-fepoch1-test]
            [bitecho.d47-bip020-delivery-telemetry-test]
            [bitecho.d47-bip027-s1-state-diet-test]
            [bitecho.d48-bip021-subnet-session-updater-test]
            [bitecho.d48-bip027-wave-a-runtime-test]
            [bitecho.d49-bip022-stage-a-operator-safety-test]
            [bitecho.d50-bip022-stage-b-contracts-test]
            [bitecho.d51-bip022-stage-c-state-identity-test]
            [bitecho.d52-bip022-stage-d1-mesh-updater-test]
            [bitecho.d53-bip025-cache-persistence-telemetry-test]
            [bitecho.d54-bip024-circles-on-subnets-test]
            [bitecho.d54-bip024-integration-test]
            [bitecho.d55-bip028-phase1-state-root-test]
            [bitecho.d56-bip028-phase2-shells-test]
            [bitecho.d57-bip028-phase3-jvm-shells-test]
            [bitecho.d58-pointer-layer-multi-subnet-test]
            [bitecho.d59-burn-receipt-catchup-test]
            [bitecho.d60-bip028-phase4-accountability-test]
            [bitecho.d61-bip030-relay-defense-test]
            [bitecho.d62-bip031-spend-dac-cose-closeout-test]
            [bitecho.d63-bip030-shell-wiring-test]
            [bitecho.d64-fd-diagnostics-test]
            [bitecho.d65-d3-d4-preeval-and-vault-ctl-test]
            [bitecho.d66-d2-pointer-readthrough-test]
            [bitecho.d67-p2p-transport-routing-redial-test]
            [bitecho.d68-p2p-stun-udp-and-taxonomy-test]
            [bitecho.d69-datachannel-keepalive-and-live-count-test]
            [bitecho.d70-bip033-pr1-persistence-and-resilience-test]
            [bitecho.d71-bip033-pr2-telemetry-and-attribution-test]
            [bitecho.d72-bip035-delta-storage-pointers-test]
            [bitecho.d73-unification-iv-cljs-seam-test]
            [bitecho.d74-unification-iv-wave4-test]
            [bitecho.d75-unification-iv-wave5-executor-test]
            [bitecho.d76-wave6-shell-diet-test]
            [bitecho.d77-bip039-wave-a-single-root-test]
            [bitecho.d78-bip039-wave-b-13-verbs-test]
            [bitecho.d79-bip039-wave-c-rpc-transport-test]
            [bitecho.d80-bip039-wave-d-rpc-hardening-test]
            [bitecho.d81-escrow-canonical-and-refund-guard-test]
            [bitecho.d82-bip039-wave-e-rpc-over-relay-test]
            [bitecho.d83-bip038-spend-dac-hardening-test]
            [bitecho.e2e.d29-remediation-scenario-test]
            [bitecho.economy.account-fuzz-test]
            [bitecho.economy.account-test]
            [bitecho.economy.attestation-test]
            [bitecho.economy.bundle-test]
            [bitecho.economy.burn-test]
            [bitecho.economy.escrow-test]
            [bitecho.economy.puzzle-test]
            [bitecho.economy.treasury-test]
            [bitecho.experiments-test]
            [bitecho.faucet-claim-cli-test]
            [bitecho.fix-16-leave-and-6-cold-readthrough-test]
            [bitecho.fractal-federation-test]
            [bitecho.fressian-test]
            [bitecho.governance.core-test]
            [bitecho.index.datalog-projections-test]
            [bitecho.index.datalog-rolodex-test]
            [bitecho.index.datalog-test]
            [bitecho.light-node.cli-flag-inventory-test]
            [bitecho.light-node.cli-test]
            [bitecho.light-node.core-test]
            [bitecho.memento-golden-vectors-test]
            [bitecho.memento-lumen-wakeup-sim-test]
            [bitecho.murmur.core-test]
            [bitecho.node-bundle-test]
            [bitecho.rendezvous.core-test]
            [bitecho.shell.agent-sim-test]
            [bitecho.shell.browser-test]
            [bitecho.shell.discovery-test]
            [bitecho.shell.http-relay-test]
            [bitecho.shell.http-test]
            [bitecho.shell.infra-shells-test]
            [bitecho.shell.infra-test]
            [bitecho.shell.light-node-test]
            [bitecho.shell.mesh-test]
            [bitecho.shell.persistence-test]
            [bitecho.sieve.core-test]
            [bitecho.sim.vopr-test]
            [bitecho.smtp-starttls-test]
            [bitecho.state-machine-fuzz-test]
            [bitecho.state-machine-portability-test]
            [bitecho.state-machine-test]
            [bitecho.state-machine-ttl-test]
            [bitecho.storage.app-release-test]
            [bitecho.storage.chunk-fetch-test]
            [bitecho.streamlet.core-test]
            [bitecho.streamlet.fuzz-test]
            [bitecho.stress-e2e-test]
            [bitecho.stress.bip001-sim-test]
            [bitecho.stress.monte-carlo-test]
            [bitecho.stress.release-proof-test]
            [bitecho.tokenomics-v2-e2e-test]
            [bitecho.track1-p1-faucet-and-revoke-test]
            [bitecho.v02322-hotfix-test]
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
