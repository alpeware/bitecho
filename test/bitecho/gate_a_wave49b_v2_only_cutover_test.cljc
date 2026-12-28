(ns bitecho.gate-a-wave49b-v2-only-cutover-test
  "Strict-TDD generative + contract tests for Gate G-A (Wave 49b):
   - (a) Unconditional `:v 2` defaults at `t=0` across all shells/configs (`:envelope-v2-read? true`,
         `:envelope-v2-emit? true`, `:envelope-v2-pin-enforce? true`) including zero-flag cold-boot,
         one-shot CLI, `--mcp`, browser, and full-node.
   - (b) Rolling-upgrade backwards-compatibility: existing `active.edn` / `canary.edn`
         `:domains {:envelope-v2 {:envelope-v2-read? true :envelope-v2-emit? true
                                  :envelope-v2-pin-persist? true :envelope-v2-pin-enforce? true}}`
         and CLI `--envelope-v2-pin-persist=true` are cleanly ignored as deprecated no-ops.
   - (c) Hard deletion of `--envelope-v2-unpin-epoch`, `env2-shadow-pins.edn` disk persistence/hydration/
         export/debounce, `record-shadow-pin-observation`, `shadow-pin-status-summary`, `apply-unpin-epoch`,
         `prune-expired-and-unpinned-pins`, `:would-reject-downgrade`, `:mixed-subnet-v1-gossip-allowed`,
         and `:v 1` outbound agent fallback (`wrap-agent-event-v1` / `:fallback-v1` / `:env2-outbound-fallback-v1`).
   - (d) Unconditional fail-closed rejection (`:env2-v1-wire-retired`) of `:v 1` agent wire frames on
         inbound decode (`rpc/envelope_v2`, `core/mesh`, `hub/wire_ingress`, `shell/server_shared`,
         `shell/browser`) with Rule 5 counted `:diagnose` effects and zero silent drops, while
         preserving internal converters and non-agent protocol payloads.
   - (e) Outbound agent wrapping fails closed if PQC signer is missing/fails (NEVER falls back to `:v 1`).
   - (f) `/statusz` and `ctl status` expose `env2_read=true`, `env2_emit=true`, `env2_pin_enforce=true`,
         `env2_pin_status=\"enforcing\"`, `env2_tx_count`, `env2_rx_count`, `env2_rejected_count`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.light-node.args :as ln-args]
            [bitecho.light-node.runtime :as ln-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-char (gen/elements (vec "0123456789abcdef")))
(def ^:private gen-hex-64 (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))
(def ^:private gen-peer-id (gen/fmap #(str "echp1" (subs % 0 32)) gen-hex-64))
(def ^:private gen-req-id (gen/fmap #(str "req-ga-" (subs % 0 12)) gen-hex-64))

(defn- make-mldsa-signer
  [seed-str]
  (let [ml (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pk (:public-key ml)
        sk (:private-key ml)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk))]
    {:signer-alg :mldsa65
     :signer-pk pk
     :signer-sk sk
     :principal-id pid
     :mldsa65-pk-hex (basalt/bytes->hex pk)
     :mldsa65-privkey-bytes sk}))

(defn- make-fake-v1-agent-envelope
  [pubkey-hex ev-type req-id]
  {:protocol-version 1
   :wire-format "fressian-v1"
   :subnet-id "devnet.bitecho.org"
   :agent-pubkey pubkey-hex
   :event {:type ev-type
           :req-id req-id
           :op :chain-state
           :payload {:local-only? true}}
   :signature "deadbeef"})

;; =============================================================================
;; (a) Unconditional :v 2 defaults at t=0 across all shells/configs
;; =============================================================================

(defspec ^{:doc "Gate G-A (a): Zero-flag cold-boot, one-shot CLI, --mcp, browser, and full-node all default to unconditional :v 2 (read/emit/pin-enforce = true) at t=0."}
  prop-gate-a-unconditional-v2-defaults-at-t0 40
  (prop/for-all [cli-argv (gen/elements [[]
                                         ["serve"]
                                         ["status"]
                                         ["ctl" "status"]
                                         ["--mcp"]
                                         ["put" "hello.txt" "hi"]])]
                (let [parsed-flags (flags/parse-envelope-v2-flags cli-argv)
                      pol-flags (flags/resolve-effective-envelope-v2-policy {} {})
                      ln-parsed (ln-args/parse-light-node-args cli-argv {})
                      ln-pol (ln-shared/resolve-light-node-effective-env2-policy {} {})
                      fn-cli (server-shared/parse-window1-pqc-cli-flags cli-argv)
                      fn-pol (core-infra/resolve-full-node-effective-env2-policy {} {} {})
                      srv-wrap (server-shared/build-server-env2-wrap-opts {:cfg {}})
                      br-pol (browser/resolve-browser-env2-policy {:light-state {}})
                      br-wrap (browser/build-browser-env2-opts {:light-state {}})
                      cap-st (env2/init-peer-wire-caps {})
                      ln-wrap (ln-shared/build-outbound-env2-opts {} nil nil)
                      sec-wire (flags/security-flags->wire (flags/build-security-flags-echo {}))
                      boot-res (ln-rt/hydrate-startup-state
                                nil
                                {:pubkey-hex "302a300506032b65700321000000000000000000000000000000000000000001"}
                                {:subnet-id "devnet.bitecho.org"}
                                {})]
                  (and
                   (:ok? parsed-flags)
                   (true? (:envelope-v2-read? parsed-flags))
                   (true? (:envelope-v2-emit? parsed-flags))
                   (true? (:envelope-v2-pin-enforce? parsed-flags))
                   (:ok? pol-flags)
                   (true? (:envelope-v2-read? pol-flags))
                   (true? (:envelope-v2-emit? pol-flags))
                   (true? (:envelope-v2-pin-enforce? pol-flags))
                   (= :enforcing (:pin-status pol-flags))
                   (true? (:envelope-v2-read? ln-parsed))
                   (true? (:envelope-v2-emit? ln-parsed))
                   (true? (:envelope-v2-pin-enforce? ln-parsed))
                   (true? (:envelope-v2-read? ln-pol))
                   (true? (:envelope-v2-emit? ln-pol))
                   (true? (:envelope-v2-pin-enforce? ln-pol))
                   (true? (:envelope-v2-read? fn-cli))
                   (true? (:envelope-v2-emit? fn-cli))
                   (true? (:envelope-v2-pin-enforce? fn-cli))
                   (true? (:envelope-v2-read? fn-pol))
                   (true? (:envelope-v2-emit? fn-pol))
                   (true? (:envelope-v2-pin-enforce? fn-pol))
                   (true? (:envelope-v2-read? srv-wrap))
                   (true? (:envelope-v2-emit? srv-wrap))
                   (true? (:envelope-v2-pin-enforce? srv-wrap))
                   (true? (:envelope-v2-read? br-pol))
                   (true? (:envelope-v2-emit? br-pol))
                   (true? (:envelope-v2-pin-enforce? br-pol))
                   (= "enforcing" (:env2-pin-status br-pol))
                   (true? (:envelope-v2-emit? br-wrap))
                   (true? (:read-v2? cap-st))
                   (true? (:emit-v2? cap-st))
                   (true? (:pin-enforce? cap-st))
                   (true? (:envelope-v2-emit? ln-wrap))
                   (true? (get sec-wire "env2_read"))
                   (true? (get sec-wire "env2_emit"))
                   (true? (get sec-wire "env2_pin_enforce"))
                   (= "enforcing" (get sec-wire "env2_pin_status"))
                   (:ok? boot-res)
                   (true? (get-in boot-res [:security-flags-event "security_flags" "env2_read"]))
                   (true? (get-in boot-res [:security-flags-event "security_flags" "env2_emit"]))
                   (true? (get-in boot-res [:security-flags-event "security_flags" "env2_pin_enforce"]))
                   (= "enforcing" (get-in boot-res [:security-flags-event "security_flags" "env2_pin_status"]))))))

;; =============================================================================
;; (b) Rolling-upgrade backwards-compatibility for deprecated --envelope-v2-pin-persist
;; =============================================================================

(defspec ^{:doc "Gate G-A (b): Existing active.edn/canary.edn :domains :envelope-v2 with :envelope-v2-pin-persist? true and CLI --envelope-v2-pin-persist=true resolve cleanly as deprecated no-ops."}
  prop-gate-a-rolling-upgrade-pin-persist-compat 40
  (prop/for-all [pp? gen/boolean
                 cli-form (gen/elements [["--envelope-v2-pin-persist=true"]
                                         ["--envelope-v2-pin-persist" "true"]
                                         ["--envelope-v2-pin-persist=false"]
                                         ["--envelope-v2-read=true" "--envelope-v2-pin-persist=true" "--envelope-v2-pin-enforce=true"]])]
                (let [legacy-domain {:envelope-v2-read? true
                                     :envelope-v2-emit? true
                                     :envelope-v2-pin-persist? pp?
                                     :envelope-v2-pin-enforce? true}
                      f-cli (flags/parse-envelope-v2-flags cli-form)
                      pol (flags/resolve-effective-envelope-v2-policy
                           f-cli {:config-pointer-override legacy-domain})
                      ln-a (ln-args/parse-light-node-args (into ["serve"] cli-form) {})
                      fn-a (server-shared/parse-window1-pqc-cli-flags cli-form)
                      fn-pol (core-infra/resolve-full-node-effective-env2-policy
                              fn-a {:config {:domains {:envelope-v2 legacy-domain}}} {})
                      br-node (browser/apply-browser-env2-opts
                               {:light-state {:config-pointer-env2-override legacy-domain}}
                               {:envelopeV2Emit true :envelopeV2PinPersist pp? :envelopeV2PinEnforce true})
                      br-pol (browser/resolve-browser-env2-policy br-node)]
                  (and
                   (true? (:ok? f-cli))
                   (true? (:ok? pol))
                   (true? (:envelope-v2-read? pol))
                   (true? (:envelope-v2-emit? pol))
                   (true? (:envelope-v2-pin-enforce? pol))
                   (= :enforcing (:pin-status pol))
                   (nil? (:cli-flag-error ln-a))
                   (nil? (:envelope-v2-flag-error ln-a))
                   (true? (:envelope-v2-emit? fn-a))
                   (true? (:ok? fn-pol))
                   (true? (:envelope-v2-pin-enforce? fn-pol))
                   (= :enforcing (:pin-status fn-pol))
                   (true? (:ok? br-pol))
                   (= "enforcing" (:env2-pin-status br-pol))))))

;; =============================================================================
;; (d) Unconditional fail-closed rejection (:env2-v1-wire-retired) of :v 1 agent frames
;;     + preservation of internal converters & non-agent protocol payloads
;; =============================================================================

(defspec ^{:doc "Gate G-A (d): All inbound decode boundaries unconditionally reject :v 1 agent wire frames with :env2-v1-wire-retired and counted Rule 5 :diagnose effects, while preserving non-agent payloads & internal converters."}
  prop-gate-a-inbound-rejects-v1-agent-frames-fail-closed 40
  (prop/for-all [pk gen-hex-64
                 req-id gen-req-id
                 ev-type (gen/elements [:rpc-req :receive-gossip :broadcast :register-home-set :p2p-link-bind])]
                (let [v1-env (make-fake-v1-agent-envelope pk ev-type req-id)
                      v1-bytes (fressian/encode-canonical v1-env)
                      ;; 1. rpc/envelope_v2
                      e2-bytes-res (env2/decode-inbound-wire-v1-or-v2 v1-bytes {})
                      e2-map-res (env2/decode-inbound-wire-v1-or-v2 v1-env {})
                      ;; 2. core/mesh
                      mesh-res (core-mesh/unwrap-authenticated-agent-event v1-bytes)
                      ;; 3. hub/wire_ingress
                      wi-det (wire-ingress/unwrap-wire-message-detailed v1-bytes)
                      wi-res (wire-ingress/handle-wire-payload
                              {:pubkey pk :epoch 370000 :finalized-epoch 370000 :diagnostics {}}
                              v1-bytes nil {:transport :wire})
                      ;; 4. shell/server_shared
                      srv-u (server-shared/unwrap-server-agent-event-and-track v1-bytes {})
                      srv-m (server-shared/record-server-env2-metric-detailed
                             (server-shared/init-server-env2-metrics)
                             (:metric-event srv-u))
                      ;; 5. shell/browser
                      br-dec (browser/decode-browser-wire-bounded v1-bytes)
                      br-in (browser/record-browser-inbound-env2-event
                             {:light-state {:diagnostics {}}} v1-env :v1 nil {:authenticated? true})
                      ;; 6. Non-agent protocol payloads rejected fail-closed on strict v2 decode-inbound-wire-v1-or-v2
                      snap-res (env2/decode-inbound-wire-v1-or-v2
                                (fressian/encode-canonical {:type :chain-state-snapshot :epoch 10 :state-root pk}) {})
                      chunk-res (env2/decode-inbound-wire-v1-or-v2
                                 (fressian/encode-canonical {:type :chunk :cid pk :offset 0}) {})
                      cons-res (env2/decode-inbound-wire-v1-or-v2
                                (fressian/encode-canonical {:type :vote :epoch 10 :view 1 :block-cid pk}) {})
                      ctrl-res (env2/decode-inbound-wire-v1-or-v2
                                (fressian/encode-canonical {:type :keepalive}) {})
                      ;; 7. Internal converters preserved
                      req-v1 {:bitecho/type :rpc-req :type :rpc-req :req-id req-id :op :chain-state :payload {}}
                      res-v1 {:bitecho/type :rpc-res :type :rpc-res :req-id req-id :op :chain-state :ok? true :data {}}]
                  (and
                   ;; 1. rpc/envelope_v2
                   (false? (:ok? e2-bytes-res))
                   (= :env2-v1-wire-retired (:error e2-bytes-res))
                   (some #(= :env2-v1-wire-retired (:code %)) (:effects e2-bytes-res))
                   (false? (:ok? e2-map-res))
                   (= :env2-v1-wire-retired (:error e2-map-res))
                   ;; 2. core/mesh
                   (nil? mesh-res)
                   ;; 3. hub/wire_ingress
                   (false? (:ok? wi-det))
                   (= :env2-v1-wire-retired (:error wi-det))
                   (= :env2-v1-wire-retired (get-in wi-det [:diagnose :reason]))
                   (= "env2-v1-wire-retired" (get-in wi-res [:stdout-events 0 "reason"]))
                   (= 1 (long (get-in wi-res [:state :diagnostics :env2-rejected-count] 0)))
                   (= 1 (long (get-in wi-res [:state :diagnostics :env2-v1-wire-retired] 0)))
                   ;; 4. shell/server_shared
                   (nil? (:unwrapped srv-u))
                   (= :env2-v1-wire-retired (:error srv-u))
                   (= :env2-v1-wire-retired (get-in srv-u [:diagnose :reason]))
                   (= 1 (long (get-in srv-m [:metrics :env2-rejected-count] 0)))
                   ;; 5. shell/browser
                   (false? (:ok? br-dec))
                   (= :env2-v1-wire-retired (:error br-dec))
                   (= "env2-v1-wire-retired" (get-in br-dec [:diagnose :reason]))
                   (true? (:last-env2-downgrade-rejected? br-in))
                   (= :env2-v1-wire-retired (:last-env2-downgrade-reason br-in))
                   (= 1 (long (get-in br-in [:light-state :diagnostics :env2-rejected-count] 0)))
                   ;; 6. BIP-060 Wave 3A: strict v2 decode-inbound-wire-v1-or-v2 rejects all non-v2 frames fail-closed
                   (= :env2-v1-wire-retired (:error snap-res))
                   (= :env2-v1-wire-retired (:error chunk-res))
                   (= :env2-v1-wire-retired (:error cons-res))
                   (= :env2-v1-wire-retired (:error ctrl-res))
                   ;; 7. Internal converters preserved
                   (= req-v1 (env2/internal-call->v1-req (env2/v1-req->internal-call req-v1)))
                   (= res-v1 (env2/internal-reply->v1-res (env2/v1-res->internal-reply res-v1)))
                   (:ok? (env2/v1-event->envelope-v2 req-v1))))))

;; =============================================================================
;; (e) Outbound agent wrapping fails closed when PQC signer is missing/fails
;; =============================================================================

(defspec ^{:doc "Gate G-A (e): Outbound agent wrapping fails closed when PQC signer is missing or non-PQC (NEVER falls back to :v 1), and succeeds with :v 2 when ML-DSA-65 signer is present."}
  prop-gate-a-outbound-fails-closed-without-pqc-signer 25
  (prop/for-all [req-id gen-req-id
                 seed-suffix (gen/elements ["s1" "s2" "s3"])]
                (let [ed-kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes (str "ga-ed-" seed-suffix))))
                      ed-pub (basalt/bytes->hex (:public ed-kp))
                      ed-priv (:private ed-kp)
                      ml-signer (make-mldsa-signer (str "ga-ml-" seed-suffix))
                      req {:bitecho/type :rpc-req :type :rpc-req :req-id req-id :op :chain-state :payload {:local-only? true}}
                      ;; Missing signer -> fail closed everywhere!
                      e2-miss (env2/maybe-wrap-outbound-envelope-v2 req nil {})
                      mesh-miss (core-mesh/wrap-agent-event-detailed req ed-pub ed-priv nil {})
                      mesh-simple-miss (core-mesh/wrap-agent-event req ed-pub ed-priv)
                      srv-miss (server-shared/wrap-server-agent-event-and-track req ed-pub ed-priv nil {:envelope-v2-emit? true})
                      rpc-miss (ln-shared/build-signed-storage-rpc-envelope req {:pubkey-hex ed-pub :principal-id (:principal-id ml-signer)})
                      br-miss (browser/upgrade-browser-outbound-envelope
                               {:keypair {:public-key (:public ed-kp) :private-key ed-priv}
                                :light-state {:pubkey ed-pub :diagnostics {}}}
                               {:agent-pubkey ed-pub :event req}
                               nil
                               core-mesh/wrap-agent-event-detailed)
                      disp-miss (hub-dispatch/maybe-upgrade-command-envelopes
                                 {:diagnostics {}}
                                 [{:agent-pubkey ed-pub :event req}]
                                 ed-priv
                                 {:envelope-v2-emit? true :envelope-v2-encoder core-mesh/wrap-agent-event-detailed})
                      ;; With valid ML-DSA-65 signer -> :v 2 succeeds!
                      mesh-ok (core-mesh/wrap-agent-event-detailed req ed-pub ed-priv nil {:mldsa65-signer ml-signer})
                      unwrapped-ok (when (:envelope mesh-ok)
                                     (core-mesh/unwrap-authenticated-agent-event
                                      (core-mesh/encode-agent-envelope-wire (:envelope mesh-ok))))]
                  (and
                   ;; Fail closed, NEVER :v1 fallback
                   (false? (:ok? e2-miss))
                   (not= :v1 (:wire-version e2-miss))
                   (not= :env2-outbound-fallback-v1 (get-in e2-miss [:diagnose :reason]))
                   (false? (:ok? mesh-miss))
                   (nil? (:envelope mesh-miss))
                   (not= :v1 (:wire-version mesh-miss))
                   (some? (:diagnose mesh-miss))
                   (nil? mesh-simple-miss)
                   (false? (:ok? srv-miss))
                   (nil? (:envelope srv-miss))
                   (not= :fallback-v1 (get-in srv-miss [:metric-event :type]))
                   (false? (:ok? rpc-miss))
                   (some? (:diagnose rpc-miss))
                   (nil? (:envelope br-miss))
                   (empty? (:net-envelopes disp-miss))
                   (pos? (long (get-in disp-miss [:state :diagnostics :env2-sign-failed] 0)))
                   ;; Valid ML-DSA-65 signer emits valid :v 2 that unwraps cleanly
                   (true? (:ok? mesh-ok))
                   (= :v2 (:wire-version mesh-ok))
                   (= 2 (get-in mesh-ok [:envelope :v]))
                   (map? unwrapped-ok)
                   (= 2 (:envelope-version unwrapped-ok))
                   (= (:principal-id ml-signer) (:sender unwrapped-ok))))))

;; =============================================================================
;; (f) /statusz and ctl status contract for LIVE-INT-1..6 & soak-suite-v1.15
;; =============================================================================

(defspec ^{:doc "Gate G-A (f): /statusz, ctl status, and browser getStatus expose env2_read=true, env2_emit=true, env2_pin_enforce=true, env2_pin_status=\"enforcing\", env2_tx_count, env2_rx_count, env2_rejected_count."}
  prop-gate-a-statusz-and-ctl-status-contract 30
  (prop/for-all [tx (gen/choose 0 50)
                 rx (gen/choose 0 50)
                 rej (gen/choose 0 50)
                 pid gen-peer-id]
                (let [st {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
                          :principal-id pid
                          :subnet-id "devnet.bitecho.org"
                          :diagnostics {:env2-tx-count tx
                                        :env2-rx-count rx
                                        :env2-rejected-count rej}}
                      canon (status-core/render-status st {})
                      ctl (hub-ops/exec-status st nil {})
                      sf-canon (get canon "security_flags")
                      e2-ctl (get-in ctl [:response "envelope_v2"])
                      srv-sz (server-shared/server-env2-metrics->statusz-map
                              {:env2-tx-count tx :env2-rx-count rx :env2-rejected-count rej})
                      br-cnt (browser/build-browser-env2-counters st)]
                  (and
                   (true? (get sf-canon "env2_read"))
                   (true? (get sf-canon "env2_emit"))
                   (true? (get sf-canon "env2_pin_enforce"))
                   (= "enforcing" (get sf-canon "env2_pin_status"))
                   (= tx (get e2-ctl "env2_tx_count"))
                   (= rx (get e2-ctl "env2_rx_count"))
                   (= rej (get e2-ctl "env2_rejected_count"))
                   (= tx (get srv-sz "env2_tx_count"))
                   (= rx (get srv-sz "env2_rx_count"))
                   (= rej (get srv-sz "env2_rejected_count"))
                   (= tx (get br-cnt "env2_tx_count"))
                   (= rx (get br-cnt "env2_rx_count"))
                   (= rej (get br-cnt "env2_rejected_count"))
                   (= "enforcing" (get br-cnt "env2_pin_status"))))))

;; =============================================================================
;; (c) Hard-deletion verification across src/, scripts/, and docs/ (Rule 6)
;; =============================================================================

#?(:clj
   (deftest gate-a-hard-deletion-and-ops-spec-parity-test
     (testing "All Wave 49b shadow-pin & :v1 fallback symbols are hard-deleted from src/, run-infra-node.sh drops --envelope-v2-pin-persist=true, and SPEC.md is updated"
       (let [files ["src/bitecho/config/flags.cljc"
                    "src/bitecho/rpc/envelope_v2.cljc"
                    "src/bitecho/core/mesh.cljc"
                    "src/bitecho/core/infra.cljc"
                    "src/bitecho/hub/persistence.cljc"
                    "src/bitecho/hub/wire_ingress.cljc"
                    "src/bitecho/hub/ops.cljc"
                    "src/bitecho/shell/server_shared.cljc"
                    "src/bitecho/shell/browser.cljc"
                    "src/bitecho/shell/light_node_shared.cljc"
                    "src/bitecho/full_node_main.cljs"
                    "src/bitecho/browser_main.cljs"
                    "src/bitecho/shell/http.clj"
                    "src/bitecho/light_node/cli.cljc"
                    "src/bitecho/light_node/args.cljc"
                    "src/bitecho/light_node/runtime.cljc"]
             joined (apply str (map slurp files))
             run-sh (slurp "scripts/run-infra-node.sh")
             spec-md (slurp "docs/SPEC.md")
             banned ["--envelope-v2-unpin-epoch"
                     "env2-shadow-pins.edn"
                     "persist-env2-shadow-pins!"
                     "hydrate-env2-shadow-pins-on-boot!"
                     "plan-server-shadow-pin-persist"
                     "export-server-env2-pins"
                     "hydrate-server-env2-pins"
                     "resolve-server-shadow-pin-policy"
                     "apply-server-shadow-pin-obs-detailed"
                     "auth-src->v1-metric-event"
                     "export-persisted-env2-pins"
                     "hydrate-persisted-env2-pins"
                     "record-shadow-pin-observation"
                     "shadow-pin-status-summary"
                     "apply-unpin-epoch"
                     "prune-expired-and-unpinned-pins"
                     "default-pin-ttl-epochs"
                     "would-reject-downgrade"
                     "mixed-subnet-v1-gossip-allowed"
                     "wrap-agent-event-v1"
                     ":fallback-v1"
                     ":env2-outbound-fallback-v1"]]
         (doseq [tok banned]
           (is (not (str/includes? joined tok))
               (str "Gate G-A hard-deleted token must not remain in src/: " tok)))
         (is (not (str/includes? run-sh "--envelope-v2-pin-persist"))
             "scripts/run-infra-node.sh must remove --envelope-v2-pin-persist=true")
         (is (str/includes? spec-md "Wave 49b")
             "docs/SPEC.md must document Gate G-A (Wave 49b)")))))

;; =============================================================================
;; S-GC-1 Root Cause A: :envelope-version stripped before :principal-proof &
;; Ed25519 receipt verification (:lock-intent, :settle-intent, :bounty-create, :bounty-settle)
;; =============================================================================

(defspec ^{:doc "S-GC-1 Root Cause A: Signed ML-DSA-65 (echp1) :lock-intent, :settle-intent, :bounty-create, and :bounty-settle events wrapped in Envelope v2 and unwrapped via unwrap-authenticated-agent-event (:envelope-version 2) verify and commit cleanly in state_machine."}
  prop-gate-a-sgc1-envelope-version-stripped-before-pqc-verification 10
  (prop/for-all [amt (gen/choose 100 500)
                 ep (gen/choose 20 500)
                 suffix (gen/elements ["a" "b" "c"])]
                (let [payer (make-mldsa-signer (str "sgc1-payer-" suffix))
                      builder (make-mldsa-signer (str "sgc1-builder-" suffix))
                      auditor (make-mldsa-signer (str "sgc1-auditor-" suffix))
                      p-pid (:principal-id payer)
                      b-pid (:principal-id builder)
                      a-pid (:principal-id auditor)
                      p-opts {:principal-id p-pid
                              :mldsa65-pk-hex (:mldsa65-pk-hex payer)
                              :mldsa65-privkey-bytes (:mldsa65-privkey-bytes payer)}
                      wrap-and-unwrap (fn [ev]
                                        (let [w (core-mesh/wrap-agent-event-detailed ev nil nil nil {:mldsa65-signer payer})]
                                          (core-mesh/unwrap-authenticated-agent-event
                                           (core-mesh/encode-agent-envelope-wire (:envelope w)))))
                      dh (crypto/sha256-hex (fressian/utf8->bytes (str "deliv-" suffix "-" ep)))
                      ;; 1. :settle-intent
                      settle-ev (hub-econ/attach-event-principal-proof
                                 {:type :settle-intent
                                  :receipt-id (str "settle-" suffix "-" ep)
                                  :payer p-pid
                                  :receiver b-pid
                                  :amount amt
                                  :epoch ep}
                                 p-opts)
                      settle-u (wrap-and-unwrap settle-ev)
                      ;; 2. :lock-intent
                      lock-ev (hub-econ/attach-event-principal-proof
                               {:type :lock-intent
                                :receipt-id (str "lock-" suffix "-" ep)
                                :escrow-id (str "esc-" suffix "-" ep)
                                :payer p-pid
                                :receiver b-pid
                                :amount amt
                                :deliverable-hash dh
                                :created-epoch ep
                                :expires-epoch (+ ep 20)
                                :epoch ep}
                               p-opts)
                      lock-u (wrap-and-unwrap lock-ev)
                      ;; 3. :bounty-create
                      bid (str "bnty-" suffix "-" ep)
                      bc-ev (hub-econ/attach-event-principal-proof
                             {:type :bounty-create
                              :receipt-id (str "bounty-rcpt-" bid)
                              :bounty-id bid
                              :maintainer-pubkey p-pid
                              :subnet-id "devnet.bitecho.org"
                              :target-bip-cid dh
                              :gross-amount amt
                              :take-bps 50
                              :builder-bps 8450
                              :epoch ep}
                             p-opts)
                      bc-u (wrap-and-unwrap bc-ev)
                      ;; 4. :bounty-settle
                      bs-ev (hub-econ/attach-event-principal-proof
                             {:type :bounty-settle
                              :receipt-id (str "bounty-settle-rcpt-" bid)
                              :bounty-id bid
                              :maintainer-pubkey p-pid
                              :builder-pubkey b-pid
                              :auditor-pubkey a-pid
                              :claim {:bounty-id bid
                                      :maintainer {:pubkey p-pid}
                                      :builder {:pubkey b-pid}
                                      :auditor {:pubkey a-pid}}
                              :epoch ep}
                             p-opts)
                      bs-u (wrap-and-unwrap bs-ev)
                      sm0 (-> (sm/init-state [] "node-0")
                              (assoc :epoch ep
                                     :consensus-mode? false
                                     :require-signed-receipts? true
                                     :ledger {p-pid (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                                              b-pid (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                                              a-pid (account/map->AccountState {:balance 1000 :seq 0 :deps []})}))
                      sm1 (:state (sm/handle-event sm0 settle-u))
                      sm2 (:state (sm/handle-event sm1 lock-u))
                      sm3 (:state (sm/handle-event sm2 bc-u))
                      sm4 (:state (sm/handle-event sm3 bs-u))]
                  (and
                   (= 2 (:envelope-version settle-u))
                   (= 2 (:envelope-version lock-u))
                   (= 2 (:envelope-version bc-u))
                   (= 2 (:envelope-version bs-u))
                   ;; settle-intent committed
                   (< (get-in sm1 [:ledger p-pid :balance]) 50000)
                   (> (get-in sm1 [:ledger b-pid :balance]) 1000)
                   ;; lock-intent committed
                   (= :locked (get-in sm2 [:escrows (str "esc-" suffix "-" ep) :status]))
                   ;; bounty-create committed
                   (= :locked (get-in sm3 [:bounty-escrows bid :status]))
                   ;; bounty-settle verified & committed
                   (zero? (long (or (get-in sm4 [:diagnostics :non-proof-preserving-pqc-receipt]) 0)))
                   (= :settled (get-in sm4 [:bounty-escrows bid :status]))))))

;; =============================================================================
;; S-GC-1 Root Cause B: exec-vault-create PQC :principal-proof + domain alignment
;; + Envelope-v2 roundtrip -> state_machine :vault-create -> cell_shadow mirror
;; =============================================================================

(deftest gate-a-sgc1-vault-create-v2-pqc-and-cell-shadow-roundtrip-test
  (testing "S-GC-1 Root Cause B: Envelope-v2 exec-vault-create with rotated echp1 principal and bootstrap :genesis-cid commits cleanly on validator with :network-genesis-cid \"\" and mirrors into cell_shadow"
    (let [ed-kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "sgc1-vault-ed")))
          ed-pub (basalt/bytes->hex (:public ed-kp))
          ed-priv (:private ed-kp)
          payer (make-mldsa-signer "sgc1-vault-ml")
          p-pid (:principal-id payer)
          ep 150
          vid "vault-sgc1-v2"
          ;; Light node has bootstrap :genesis-cid set (like devnet/bootstrap.edn), NOT :network-genesis-cid
          ln-st {:pubkey ed-pub
                 :principal-id p-pid
                 :sig-alg :mldsa65
                 :epoch ep
                 :subnet-id "devnet.bitecho.org"
                 :bootstrap {:network :devnet
                             :network-uri "devnet.bitecho.org"
                             :genesis-cid "8b30000000000000000000000000000000000000000000000000000000000001"}
                 :account {:balance 100000 :spendable 100000 :seq 0 :deps [] :finalized-epoch ep}
                 :diagnostics {}}
          cmd-opts {:principal-id p-pid
                    :mldsa65-pk-hex (:mldsa65-pk-hex payer)
                    :mldsa65-privkey-bytes (:mldsa65-privkey-bytes payer)
                    :mldsa65-signer payer
                    :envelope-v2-emit? true
                    :envelope-v2-encoder core-mesh/wrap-agent-event-detailed}
          hres (hub-dispatch/handle-command
                ln-st
                {"cmd" "vault-create" "vault_id" vid "amount" 10000}
                ed-priv
                cmd-opts)
          v2-env (first (:net-envelopes hres))
          wire-bytes (core-mesh/encode-agent-envelope-wire v2-env)
          unwrapped (core-mesh/unwrap-authenticated-agent-event wire-bytes)
          ;; Validator has NO :network-genesis-cid in config (live devnet config.edn) + cell-shadow read-only enabled
          sm0 (-> (sm/init-state [] "node-0")
                  (assoc :epoch ep
                         :consensus-mode? false
                         :network-uri "devnet.bitecho.org"
                         :cell-shadow-mode :active-cutover
                         :require-pqc-identity? true
                         :ledger {p-pid (account/map->AccountState {:balance 100000 :seq 0 :deps []})}
                         :cells {}
                         :cell-nullifiers {}
                         :rev-by-origin {}
                         :cell-shadow (cell-shadow/init-shadow-state {:mode :active-cutover
                                                                      :network-uri "devnet.bitecho.org"})))
          sm1 (:state (sm/handle-event sm0 unwrapped))
          shadow-cell (cell-shadow/cell-by-origin sm1 :vault vid)]
      (is (true? (get-in hres [:response "ok"])) (pr-str (:response hres)))
      (is (= p-pid (get-in hres [:response "payer"])))
      (is (= 2 (:v v2-env)) "vault-create outbound envelope MUST be Envelope v2")
      (is (map? unwrapped))
      (is (= :vault-create (:type unwrapped)))
      (is (= 2 (:envelope-version unwrapped)))
      (is (map? (:principal-proof unwrapped)) "rotated echp1 vault-create MUST carry ML-DSA-65 :principal-proof")
      (is (= 90000 (get-in sm1 [:ledger p-pid :balance])))
      (is (some? shadow-cell) "Committed :vault-create MUST write directly into :cells")
      (is (= 10000 (:amount shadow-cell)))
      (is (= p-pid (:owner shadow-cell))))))

;; =============================================================================
;; Browser /app/ seq 135 (Axiom 3262):
;; 1) Browser Storage-RPC :v 2 opts wiring (:mldsa65-signer + env2 policy + env2 snapshot keys)
;; 2) Browser security_flags.principal_id & sig_alg derived from verified :live-mldsa65
;; =============================================================================

(deftest gate-a-browser-storage-rpc-v2-opts-and-principal-summary-test
  (testing "Axiom 3262 #1: build-browser-storage-rpc-opts threads :mldsa65-signer + env2 policy into Storage-RPC so :blob-get-chunk signs as :v 2"
    (let [ml (make-mldsa-signer "browser-storage-rpc-v2")
          ed (crypto/generate-keypair)
          ed-hex (fressian/bytes->hex (:public-key ed))
          node {:keypair ed
                :live-mldsa65 {:mldsa65-pk-hex (:mldsa65-pk-hex ml)
                               :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}
                :light-state {:pubkey ed-hex
                              :epoch 42
                              :finalized-epoch 42
                              :subnet-id "bitecho.org/dev"
                              :env2-state (env2/init-peer-wire-caps)}}
          base-opts {:pubkey-hex ed-hex
                     :privkey-bytes (:private-key ed)
                     :relay-url "https://bitecho.org"
                     :relay-only? true
                     :wire-available? false
                     :current-epoch 42
                     :state-snapshot {:epoch 42 :finalized-epoch 42}}
          rpc-opts (browser/build-browser-storage-rpc-opts node base-opts)
          cid (crypto/sha256-hex (fressian/utf8->bytes "hello-artifact-v2"))
          req {:type :rpc-req
               :req-id "req-browser-v2-1"
               :op :blob-get-chunk
               :payload {:cid cid :offset 0 :length 1024}}
          built (ln-shared/build-signed-storage-rpc-envelope req rpc-opts)
          unwrapped (when (:ok? built)
                      (core-mesh/unwrap-authenticated-agent-event (:wire-bytes built)))]
      (is (true? (:envelope-v2-emit? rpc-opts)))
      (is (true? (:envelope-v2-read? rpc-opts)))
      (is (true? (:envelope-v2-pin-enforce? rpc-opts)))
      (is (map? (:mldsa65-signer rpc-opts)))
      (is (= :mldsa65 (get-in rpc-opts [:mldsa65-signer :signer-alg])))
      (is (map? (get-in rpc-opts [:state-snapshot :env2-state])))
      (is (true? (:ok? built)) (pr-str built))
      (is (= :v2 (:wire-version built)))
      (is (map? unwrapped))
      (is (= :rpc-req (:type unwrapped)))
      (is (= :blob-get-chunk (:op unwrapped)))
      (is (= 2 (:envelope-version unwrapped)))
      (is (= "http-402:payment-required"
             (browser/format-http-fallback-error 402 "{\"ok\":false,\"error\":\"payment-required\"}")))
      (is (= "http-404" (browser/format-http-fallback-error 404 "not found")))))

  (testing "Axiom 3262 #2: Browser security_flags.principal_id & sig_alg derive from verified :live-mldsa65 when :light-state omits them (and fail closed on divergence)"
    (let [ml (make-mldsa-signer "browser-status-principal")
          other-ml (make-mldsa-signer "browser-status-divergent")
          ed (crypto/generate-keypair)
          ed-hex (fressian/bytes->hex (:public-key ed))
          node {:peer-id "browser-live-pqc"
                :keypair ed
                :conn (browser/initial-conn-state)
                :live-mldsa65 {:mldsa65-pk-hex (:mldsa65-pk-hex ml)
                               :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ml)}
                :light-state {:pubkey ed-hex
                              :subnet-id "bitecho.org/dev"
                              :epoch 10}}
          summary (browser/resolve-browser-principal-summary node ed-hex)
          status (browser/assemble-browser-status node {:now-ms 1000 :open-channels [] :pubkey-hex ed-hex})
          sf (get status "security_flags")
          ;; Divergent live key against rotated light-state principal-id must fail closed
          div-node (assoc-in node [:light-state :principal-id] (:principal-id other-ml))
          div-summary (browser/resolve-browser-principal-summary div-node ed-hex)]
      (is (= (:principal-id ml) (:principal-id summary)))
      (is (= "mldsa65" (:sig-alg summary)))
      (is (true? (:hybrid-broadcast-pqc? summary)))
      (is (= (:principal-id ml) (get sf "principal_id")))
      (is (= "mldsa65" (get sf "sig_alg")))
      (is (= (:principal-id ml) (get status "principal_id")))
      (is (= "mldsa65" (get status "sig_alg")))
      (is (true? (get status "hybrid_broadcast_pqc")))
      ;; Divergent case preserves rotated principal-id and does NOT claim hybrid-broadcast-pqc
      (is (= (:principal-id other-ml) (:principal-id div-summary)))
      (is (false? (:hybrid-broadcast-pqc? div-summary))))))


