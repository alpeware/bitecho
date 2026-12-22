(ns bitecho.cljs-test-runner
  "Node.js ClojureScript test runner for Bitecho portable core namespaces."
  (:require [bitecho.ab-dedup-cache-test]
            [bitecho.anchor-webauthn-test]
            [bitecho.basalt.core-test]
            [bitecho.bip-a-wave1b-relay-hardening-test]
            [bitecho.bip-a-wave2-read-isolation-red-test]
            [bitecho.bip-unified-storage-rpc-phase2-pr1-test]
            [bitecho.bip-unified-storage-rpc-phase2-pr3-test]
            [bitecho.bip-unified-storage-rpc-phase2-pr3b-test]
            [bitecho.bip-unified-storage-rpc-phase2-pr4-test]
            [bitecho.bip044-replication-backpressure-test]
            [bitecho.bip047-phase1b-hybrid-handshake-test]
            [bitecho.bip047-phase2a-hybrid-signatures-test]
            [bitecho.bip047-phase2b-live-hybrid-wiring-test]
            [bitecho.bip047-phase2c-bft-hybrid-qc-test]
            [bitecho.bip047-phase2d-shell-pointer-ingress-test]
            [bitecho.bip047-phase3c-test]
            [bitecho.bip047-pqc-crypto-agility-test]
            [bitecho.bip048-wave1-schema-kernel-test]
            [bitecho.bip048-wave2-sc4-sim-shell-test]
            [bitecho.bip049-wave1a-receipt-rollup-test]
            [bitecho.bip049-wave1b-manifest-storage-stream-test]
            [bitecho.bip049-wave2a-wiring-and-flags-test]
            [bitecho.bip049-wave2b-kernel-rpc-cutover-test]
            [bitecho.bip050-wave1a-datalog-mode-b-test]
            [bitecho.bip050-wave1a-trust-root-and-lkg-test]
            [bitecho.bip050-wave1b-archival-telemetry-test]
            [bitecho.bip050-wave1b-witness-election-test]
            [bitecho.bip050-wave2a-trust-root-and-updater-test]
            [bitecho.bip050-wave2b-mode-b-and-lkg-test]
            [bitecho.bip050-wave2c-witness-archive-browser-canary-test]
            [bitecho.bip051-wave1-bridge-fx-htlc-test]
            [bitecho.bip051-wave2-kernel-and-swap-test]
            [bitecho.bip052-phase-a-vcs-cli-and-fetch-test]
            [bitecho.bip052-wave1-vcs-patch-and-gate-test]
            [bitecho.bip052-wave2-checkout-and-hardening-test]
            [bitecho.bip053-m1-devops-idempotency-and-host-ops-test]
            [bitecho.bip053-pr1-peer-rpc-policy-and-sci-test]
            [bitecho.bip053-pr2-e2ee-peer-rpc-and-shells-test]
            [bitecho.bip054-pr1-mealy-rpc-and-hosted-html-test]
            [bitecho.bip054-pr2-shells-and-studio-app-test]
            [bitecho.bip055-pr1-artifact-browser-core-test]
            [bitecho.bip055-pr2-artifact-browser-assets-test]
            [bitecho.bip055-pr3-app-grants-and-hardening-test]
            [bitecho.bip056-wave1-plugin-rpc-test]
            [bitecho.bip056-wave2-sci-plugin-and-cli-test]
            [bitecho.bip057-phase1a-service-gateway-test]
            [bitecho.bip057-phase1b-shell-and-framing-test]
            [bitecho.bip057-phase2-capability-and-browser-test]
            [bitecho.bip057-phase3-dormant-enablement-test]
            [bitecho.bip057-phase3-native-datalog-pilot-test]
            [bitecho.bip057-pre-gate-test]
            [bitecho.bip059-cell-shadow-test]
            [bitecho.bip059-phase-a-hygiene-test]
            [bitecho.bip059-s0-safety-and-metrics-test]
            [bitecho.bip059-s1-step-effect-algebra-test]
            [bitecho.bip059-s2-trust-grant-test]
            [bitecho.bip059-s3-record-internal-test]
            [bitecho.bip059-s4-call-pipeline-model-test]
            [bitecho.bip059-s4a2-live-wiring-test]
            [bitecho.bip059-s4b-server-ctx-and-envelope-v2-test]
            [bitecho.bip059-s5-1b-dual-read-test]
            [bitecho.bip059-s5-envelope-v2-test]
            [bitecho.bip059-s5b1-grant-issuance-test]
            [bitecho.bip059-s5b2-record-codec-test]
            [bitecho.bip059-s5b3-tracker-marker-test]
            [bitecho.bip059-s6-1-storage-hub-test]
            [bitecho.bip059-s6-2-messaging-hub-test]
            [bitecho.bip059-s6-3-sync-hub-test]
            [bitecho.bip059-s6-4-ishell-convergence-test]
            [bitecho.bip059-s6-5a-unified-kernel-and-runtime-adapter-test]
            [bitecho.bip059-s6-5b-economy-hub-test]
            [bitecho.bip059-s6-5c-identity-hub-test]
            [bitecho.bip059-s6-5d-ops-hub-test]
            [bitecho.bip059-s6-5e-session-hub-test]
            [bitecho.bip059-s6-5f-airgap-hub-test]
            [bitecho.bip059-s6-6c-federation-hub-test]
            [bitecho.browser-bundle-sci-split-test]
            [bitecho.browser-cli-and-webrtc-diagnostics-test]
            [bitecho.browser-keystore-locked-and-cli-hygiene-test]
            [bitecho.browser-multichunk-reassembly-test]
            [bitecho.bug-jvm-ctl-put-relay-send-failed-test]
            [bitecho.bug-offer-consensus-burn-test]
            [bitecho.capability-publish-and-cross-subnet-query-test]
            [bitecho.cold-start-keybox-hydration-test]
            [bitecho.contagion.core-test]
            [bitecho.core.anchoring-test]
            [bitecho.core.bip043-test]
            [bitecho.core.data-test]
            [bitecho.core.protocol-test]
            [bitecho.core.protocol.dns-test]
            [bitecho.core.protocol.relay-test]
            [bitecho.core.subnet-test]
            [bitecho.crypto-salsa20-parity-test]
            [bitecho.crypto.principal-test]
            [bitecho.crypto.principal-wave1c-test]
            [bitecho.crypto.principal-wave1d-test]
            [bitecho.d45-bip018-hardening-and-failover-test]
            [bitecho.d46-bip019-fepoch1-test]
            [bitecho.d47-bip020-delivery-telemetry-test]
            [bitecho.d48-bip021-subnet-session-updater-test]
            [bitecho.d49-bip022-stage-a-operator-safety-test]
            [bitecho.d50-bip022-stage-b-contracts-test]
            [bitecho.d51-bip022-stage-c-state-identity-test]
            [bitecho.d52-bip022-stage-d1-mesh-updater-test]
            [bitecho.d53-bip025-cache-persistence-telemetry-test]
            [bitecho.d54-bip024-circles-on-subnets-test]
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
            [bitecho.d84-broadcast-burn-enforcement-test]
            [bitecho.d85-mcp-shared-orchestrator-parity-test]
            [bitecho.d86-bip037-wave8-shared-helpers-test]
            [bitecho.d87-chain-state-vdac-snapshot-test]
            [bitecho.d88-pqc-at-birth-and-jvm-rotate-test]
            [bitecho.d89-browser-yubikey-mldsa65-upgrade-test]
            [bitecho.d89-prism-dx-cli-followups-test]
            [bitecho.d90-browser-directory-http-parity-test]
            [bitecho.d91-bip-a-wave1a-directory-and-speak-gating-test]
            [bitecho.d92-bip-b-phase0-subnet-broadcast-encryption-test]
            [bitecho.d93-bip-b-phase1b-kem-directory-and-decrypt-test]
            [bitecho.dave-pilot-mcp-ux-and-redaction-test]
            [bitecho.economy.account-test]
            [bitecho.economy.bootstrap-sunset-test]
            [bitecho.economy.burn-test]
            [bitecho.economy.puzzle]
            [bitecho.economy.treasury-test]
            [bitecho.fast-test-plan-test]
            [bitecho.fractal-federation-test]
            [bitecho.fressian-test]
            [bitecho.http-compression-test]
            [bitecho.hub-persistence-test]
            [bitecho.hub-wire-ingress-test]
            [bitecho.index.datalog-projections-test]
            [bitecho.index.datalog-rolodex-test]
            [bitecho.index.datalog-test]
            [bitecho.index.entity-envelope-test]
            [bitecho.kernel-direct-hub-routes-test]
            [bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test]
            [bitecho.live-tracker-artifact-fold-test]
            [bitecho.lumen0196-sync-stale-pointer-cache-test]
            [bitecho.marketplace-datalog-bounty-sci-test]
            [bitecho.mcp-bridge-test]
            [bitecho.memento-golden-vectors-test]
            [bitecho.murmur.core-test]
            [bitecho.node-mesh-open-peers-test]
            [bitecho.node18-webcrypto-and-daemon-execargv-test]
            [bitecho.rendezvous.core-test]
            [bitecho.shell.browser-test]
            [bitecho.state-machine-portability-test]
            [bitecho.statusz-dashboard-test]
            [bitecho.storage-pr4-client-voucher-test]
            [bitecho.storage-rpc-multichunk-put-test]
            [bitecho.storage.app-release-test]
            [bitecho.storage.chunk-fetch-test]
            [bitecho.streamlet.core-test]
            [bitecho.track1b-agent-conns-tombstone-reap-test]
            [bitecho.tracker-dashboard-test]
            [bitecho.ultra-pilot-p1-cli-onboarding-test]
            [bitecho.v02322-hotfix-test]
            [bitecho.wave10a-epoch-poll-auth-test]
            [bitecho.wave10b-epoch-http-auth-test]
            [bitecho.wave10c-epoch-expiry-and-faucet-bucket-test]
            [bitecho.wave11a-autosync-dtls-slim-and-poll-v2-test]
            [bitecho.wave7a-streamlet-cache-and-l1-polish-test]
            [bitecho.wave9a-ancestor-ingest-shortcircuit-test]
            [bitecho.wave9c-relay-poll-cursor-test]
            [bitecho.window1-ceremony-prep-test]
            [bitecho.window1-step2-mldsa65-shell-test]
            [bitecho.window1-step2b-fleet-mldsa65-test]
            [bitecho.window2-bootstrap-and-browser-pqc-test]
            [bitecho.window2-deploy-crl-shell-wiring-test]
            [bitecho.window2-deploy-quorum-crl-floor-test]
            [bitecho.window2-principal-proof-prep-test]
            [bitecho.window2-transport-delivery-and-ceremony-test]
            [bitecho.window3-prf-mldsa65-seat-test]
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
      (js/setTimeout #(run-tests 'bitecho.d46-bip019-fepoch1-test) 0)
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
               'bitecho.bip-unified-storage-rpc-phase2-pr1-test
               'bitecho.bip-unified-storage-rpc-phase2-pr3-test
               'bitecho.bip-unified-storage-rpc-phase2-pr3b-test
               'bitecho.bip-unified-storage-rpc-phase2-pr4-test
               'bitecho.storage-pr4-client-voucher-test
               'bitecho.storage-rpc-multichunk-put-test
               'bitecho.browser-multichunk-reassembly-test
               'bitecho.bip047-phase1b-hybrid-handshake-test
               'bitecho.bip047-phase2a-hybrid-signatures-test
               'bitecho.bip047-phase2b-live-hybrid-wiring-test
               'bitecho.bip047-phase2c-bft-hybrid-qc-test
               'bitecho.bip047-phase2d-shell-pointer-ingress-test
               'bitecho.bip047-phase3c-test
               'bitecho.bip047-pqc-crypto-agility-test
               'bitecho.bip048-wave1-schema-kernel-test
               'bitecho.bip048-wave2-sc4-sim-shell-test
               'bitecho.bip049-wave1a-receipt-rollup-test
               'bitecho.bip049-wave1b-manifest-storage-stream-test
               'bitecho.bip049-wave2a-wiring-and-flags-test
               'bitecho.bip049-wave2b-kernel-rpc-cutover-test
               'bitecho.bip050-wave1a-datalog-mode-b-test
               'bitecho.bip050-wave1a-trust-root-and-lkg-test
               'bitecho.bip050-wave1b-archival-telemetry-test
               'bitecho.bip050-wave1b-witness-election-test
               'bitecho.bip051-wave1-bridge-fx-htlc-test
               'bitecho.bip051-wave2-kernel-and-swap-test
               'bitecho.bug-jvm-ctl-put-relay-send-failed-test
               'bitecho.bug-offer-consensus-burn-test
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
               'bitecho.state-machine-portability-test
               'bitecho.storage.app-release-test
               'bitecho.storage.chunk-fetch-test
               'bitecho.wire-negotiation-test
               'bitecho.fractal-federation-test
               'bitecho.core.anchoring-test
               'bitecho.core.bip043-test
               'bitecho.core.data-test
               'bitecho.core.protocol-test
               'bitecho.core.protocol.dns-test
               'bitecho.core.protocol.relay-test
               'bitecho.bip-a-wave1b-relay-hardening-test
               'bitecho.core.subnet-test
               'bitecho.bip044-replication-backpressure-test
               'bitecho.crypto-salsa20-parity-test
               'bitecho.crypto.principal-test
               'bitecho.crypto.principal-wave1c-test
               'bitecho.crypto.principal-wave1d-test
               'bitecho.window1-ceremony-prep-test
               'bitecho.window1-step2-mldsa65-shell-test
               'bitecho.window1-step2b-fleet-mldsa65-test
               'bitecho.window2-bootstrap-and-browser-pqc-test
               'bitecho.window2-deploy-quorum-crl-floor-test
               'bitecho.window2-deploy-crl-shell-wiring-test
               'bitecho.window2-principal-proof-prep-test
               'bitecho.window2-transport-delivery-and-ceremony-test
               'bitecho.window3-prf-mldsa65-seat-test
               'bitecho.d45-bip018-hardening-and-failover-test
               'bitecho.d47-bip020-delivery-telemetry-test
               'bitecho.d48-bip021-subnet-session-updater-test
               'bitecho.d49-bip022-stage-a-operator-safety-test
               'bitecho.d50-bip022-stage-b-contracts-test
               'bitecho.d51-bip022-stage-c-state-identity-test
               'bitecho.d52-bip022-stage-d1-mesh-updater-test
               'bitecho.d53-bip025-cache-persistence-telemetry-test
               'bitecho.d54-bip024-circles-on-subnets-test
               'bitecho.d55-bip028-phase1-state-root-test
               'bitecho.d56-bip028-phase2-shells-test
               'bitecho.d57-bip028-phase3-jvm-shells-test
               'bitecho.d58-pointer-layer-multi-subnet-test
               'bitecho.d59-burn-receipt-catchup-test
               'bitecho.d60-bip028-phase4-accountability-test
               'bitecho.d61-bip030-relay-defense-test
               'bitecho.d62-bip031-spend-dac-cose-closeout-test
               'bitecho.d63-bip030-shell-wiring-test
               'bitecho.d64-fd-diagnostics-test
               'bitecho.d65-d3-d4-preeval-and-vault-ctl-test
               'bitecho.d66-d2-pointer-readthrough-test
               'bitecho.d67-p2p-transport-routing-redial-test
               'bitecho.d68-p2p-stun-udp-and-taxonomy-test
               'bitecho.d69-datachannel-keepalive-and-live-count-test
               'bitecho.d70-bip033-pr1-persistence-and-resilience-test
               'bitecho.d71-bip033-pr2-telemetry-and-attribution-test
               'bitecho.index.datalog-projections-test
               'bitecho.index.datalog-rolodex-test
               'bitecho.index.datalog-test
               'bitecho.index.entity-envelope-test
               'bitecho.marketplace-datalog-bounty-sci-test
               'bitecho.d72-bip035-delta-storage-pointers-test
               'bitecho.d73-unification-iv-cljs-seam-test
               'bitecho.d74-unification-iv-wave4-test
               'bitecho.d75-unification-iv-wave5-executor-test
               'bitecho.d76-wave6-shell-diet-test
               'bitecho.d77-bip039-wave-a-single-root-test
               'bitecho.d78-bip039-wave-b-13-verbs-test
               'bitecho.d79-bip039-wave-c-rpc-transport-test
               'bitecho.d80-bip039-wave-d-rpc-hardening-test
               'bitecho.d84-broadcast-burn-enforcement-test
               'bitecho.d85-mcp-shared-orchestrator-parity-test
               'bitecho.d86-bip037-wave8-shared-helpers-test
               'bitecho.d87-chain-state-vdac-snapshot-test
               'bitecho.d88-pqc-at-birth-and-jvm-rotate-test
               'bitecho.d89-prism-dx-cli-followups-test
               'bitecho.d89-browser-yubikey-mldsa65-upgrade-test
               'bitecho.d90-browser-directory-http-parity-test
               'bitecho.d91-bip-a-wave1a-directory-and-speak-gating-test
               'bitecho.d92-bip-b-phase0-subnet-broadcast-encryption-test
               'bitecho.d93-bip-b-phase1b-kem-directory-and-decrypt-test
               'bitecho.bip-a-wave2-read-isolation-red-test
               'bitecho.dave-pilot-mcp-ux-and-redaction-test
               'bitecho.browser-bundle-sci-split-test
               'bitecho.http-compression-test
               'bitecho.live-tracker-artifact-fold-test
               'bitecho.l2b-backup-put-and-jvm-put-storage-rpc-test
               'bitecho.lumen0196-sync-stale-pointer-cache-test
               'bitecho.economy.bootstrap-sunset-test
               'bitecho.ultra-pilot-p1-cli-onboarding-test
               'bitecho.v02322-hotfix-test
               'bitecho.node-mesh-open-peers-test
               'bitecho.node18-webcrypto-and-daemon-execargv-test
               'bitecho.capability-publish-and-cross-subnet-query-test
               'bitecho.cold-start-keybox-hydration-test
               'bitecho.tracker-dashboard-test
               'bitecho.statusz-dashboard-test
               'bitecho.mcp-bridge-test
               'bitecho.bip052-wave1-vcs-patch-and-gate-test
               'bitecho.bip052-wave2-checkout-and-hardening-test
               'bitecho.bip052-phase-a-vcs-cli-and-fetch-test
               'bitecho.bip050-wave2a-trust-root-and-updater-test
               'bitecho.bip050-wave2b-mode-b-and-lkg-test
               'bitecho.bip050-wave2c-witness-archive-browser-canary-test
               'bitecho.bip053-m1-devops-idempotency-and-host-ops-test
               'bitecho.bip053-pr1-peer-rpc-policy-and-sci-test
               'bitecho.bip053-pr2-e2ee-peer-rpc-and-shells-test
               'bitecho.bip054-pr1-mealy-rpc-and-hosted-html-test
               'bitecho.bip054-pr2-shells-and-studio-app-test
               'bitecho.bip055-pr1-artifact-browser-core-test
               'bitecho.bip055-pr2-artifact-browser-assets-test
               'bitecho.bip055-pr3-app-grants-and-hardening-test
               'bitecho.bip056-wave1-plugin-rpc-test
               'bitecho.bip056-wave2-sci-plugin-and-cli-test
               'bitecho.bip057-pre-gate-test
               'bitecho.bip057-phase1a-service-gateway-test
               'bitecho.bip057-phase1b-shell-and-framing-test
               'bitecho.bip057-phase2-capability-and-browser-test
               'bitecho.bip057-phase3-dormant-enablement-test
               'bitecho.bip057-phase3-native-datalog-pilot-test
               'bitecho.bip059-cell-shadow-test
               'bitecho.bip059-phase-a-hygiene-test
               'bitecho.bip059-s0-safety-and-metrics-test
               'bitecho.bip059-s1-step-effect-algebra-test
               'bitecho.bip059-s2-trust-grant-test
               'bitecho.bip059-s3-record-internal-test
               'bitecho.bip059-s4-call-pipeline-model-test
               'bitecho.bip059-s4a2-live-wiring-test
               'bitecho.bip059-s4b-server-ctx-and-envelope-v2-test
               'bitecho.bip059-s5-1b-dual-read-test
               'bitecho.bip059-s6-1-storage-hub-test
               'bitecho.bip059-s6-2-messaging-hub-test
               'bitecho.bip059-s6-3-sync-hub-test
               'bitecho.bip059-s6-4-ishell-convergence-test
               'bitecho.bip059-s6-5a-unified-kernel-and-runtime-adapter-test
               'bitecho.bip059-s6-5b-economy-hub-test
               'bitecho.bip059-s6-5c-identity-hub-test
               'bitecho.bip059-s6-5d-ops-hub-test
               'bitecho.bip059-s6-5e-session-hub-test
               'bitecho.bip059-s6-5f-airgap-hub-test
               'bitecho.bip059-s6-6c-federation-hub-test
               'bitecho.hub-persistence-test
               'bitecho.bip059-s5-envelope-v2-test
               'bitecho.bip059-s5b1-grant-issuance-test
               'bitecho.bip059-s5b2-record-codec-test
               'bitecho.bip059-s5b3-tracker-marker-test
               'bitecho.wave7a-streamlet-cache-and-l1-polish-test
               'bitecho.wave9a-ancestor-ingest-shortcircuit-test
               'bitecho.hub-wire-ingress-test
               'bitecho.kernel-direct-hub-routes-test
               'bitecho.track1b-agent-conns-tombstone-reap-test
               'bitecho.wave9c-relay-poll-cursor-test
               'bitecho.wave10a-epoch-poll-auth-test
               'bitecho.wave10b-epoch-http-auth-test
               'bitecho.wave10c-epoch-expiry-and-faucet-bucket-test
               'bitecho.wave11a-autosync-dtls-slim-and-poll-v2-test
               'bitecho.fast-test-plan-test)))

(set! *main-cli-fn* -main)
